use crate::controller::ControllerClient;
use crate::helper_client;
use crate::process::{self, MihomoSupervisor, TunInheritance};
use crate::profile::{Profile, ProfileManager};
use crate::redact::redact;
use crate::runtime::{self, PreparedProfile, TunPlan, TUN_FD};
use crate::subscription;
use obsidian_common::{
    ConnectionDiagnosticsInfo, DnsInfo, EngineDiagnosticsInfo, EngineRequest, EngineResponse,
    FeatureSupport, NetworkStatusInfo, ProfileInfo, ProviderInfo, ProxyGroupInfo, ProxyInfo,
    RoutingRuleInfo, TunInfo,
};
use serde_json::Value;
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::RawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct OpError {
    pub code: String,
    pub message: String,
}

impl OpError {
    fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
        }
    }
    fn invalid(message: impl Into<String>) -> Self {
        Self::new("INVALID_CONFIG", message)
    }
    fn not_found(message: impl Into<String>) -> Self {
        Self::new("NOT_FOUND", message)
    }
    fn engine(message: impl Into<String>) -> Self {
        Self::new("ENGINE", message)
    }
    fn helper(message: impl Into<String>) -> Self {
        Self::new("HELPER", message)
    }
    fn internal(message: impl Into<String>) -> Self {
        Self::new("INTERNAL", message)
    }
}

impl From<String> for OpError {
    fn from(value: String) -> Self {
        OpError::engine(value)
    }
}

type OpResult<T> = Result<T, OpError>;

#[derive(Debug, Clone)]
pub struct CurrentProfile {
    pub id: String,
    pub name: String,
    pub yaml: String,
    pub tun: TunPlan,
}

#[derive(Debug, Clone)]
struct TunState {
    plan: TunPlan,
    active: bool,
    fd: Option<RawFd>,
    name: Option<String>,
}

impl Default for TunState {
    fn default() -> Self {
        Self {
            plan: TunPlan::default(),
            active: false,
            fd: None,
            name: None,
        }
    }
}

pub struct AdapterService {
    profiles: Mutex<ProfileManager>,
    supervisor: MihomoSupervisor,
    controller: ControllerClient,
    helper_socket: String,
    #[allow(dead_code)]
    runtime_dir: PathBuf,
    config_path: PathBuf,
    controller_socket: String,
    current: Mutex<Option<CurrentProfile>>,
    tun: Mutex<TunState>,
    mutation: Mutex<()>,
    desired_running: AtomicBool,
    restarts: AtomicU32,
    last_error: Mutex<Option<String>>,
    last_recovery: Mutex<Option<Instant>>,
    started_at: Instant,
}

fn json_from(body: &str) -> OpResult<Value> {
    serde_json::from_str(body).map_err(|e| OpError::engine(format!("invalid controller JSON: {}", e)))
}

fn controller_error(status: u16, body: &str) -> String {
    let snippet: String = redact(body).chars().take(512).collect();
    format!("mihomo controller error ({}): {}", status, snippet)
}

fn delay_history(p: &Value) -> Option<u64> {
    p.get("history")
        .and_then(|h| h.as_array())
        .and_then(|arr| arr.last())
        .and_then(|last| last.get("delay"))
        .and_then(|d| d.as_u64())
        .filter(|d| *d > 0)
}

fn proxy_healthy(p: &Value) -> bool {
    if let Some(alive) = p.get("alive").and_then(|v| v.as_bool()) {
        return alive;
    }
    delay_history(p).is_some()
}

fn parse_port(v: &Value) -> u16 {
    if let Some(n) = v.as_u64() {
        return n as u16;
    }
    v.as_str()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0)
}

fn parse_usize(v: Option<&Value>) -> usize {
    match v {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0) as usize,
        Some(Value::String(s)) => s.parse::<usize>().unwrap_or(0),
        _ => 0,
    }
}

fn controller_ok(status: u16, body: &str) -> OpResult<()> {
    if matches!(status, 200 | 204) {
        return Ok(());
    }
    if status == 404 {
        return Err(OpError::not_found("not found in Mihomo"));
    }
    Err(OpError::engine(controller_error(status, body)))
}

impl AdapterService {
    pub fn new(
        data_dir: PathBuf,
        mihomo_bin: String,
        helper_socket: String,
        runtime_dir: String,
        controller_socket: String,
    ) -> io::Result<Self> {
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        Self::new_with_run_user(
            data_dir,
            mihomo_bin,
            helper_socket,
            runtime_dir,
            controller_socket,
            uid,
            gid,
        )
    }

    pub fn new_with_run_user(
        data_dir: PathBuf,
        mihomo_bin: String,
        helper_socket: String,
        runtime_dir: String,
        controller_socket: String,
        uid: u32,
        gid: u32,
    ) -> io::Result<Self> {
        fs::create_dir_all(&data_dir)?;
        let _ = fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700));
        let profiles_dir = data_dir.join("profiles");
        fs::create_dir_all(&profiles_dir)?;
        let _ = fs::set_permissions(&profiles_dir, fs::Permissions::from_mode(0o700));
        let runtime_path = PathBuf::from(&runtime_dir);
        fs::create_dir_all(&runtime_path)?;
        let _ = fs::set_permissions(&runtime_path, fs::Permissions::from_mode(0o700));
        let config_path = runtime_path.join("mihomo.yaml");
        let supervisor = MihomoSupervisor::new(
            mihomo_bin.clone(),
            config_path.to_string_lossy().to_string(),
            runtime_dir.clone(),
            controller_socket.clone(),
            uid,
            gid,
        );
        let profiles = ProfileManager::new(profiles_dir, mihomo_bin);
        let controller = ControllerClient::new(controller_socket.clone());
        Ok(Self {
            profiles: Mutex::new(profiles),
            supervisor,
            controller,
            helper_socket,
            runtime_dir: runtime_path,
            config_path,
            controller_socket,
            current: Mutex::new(None),
            tun: Mutex::new(TunState::default()),
            mutation: Mutex::new(()),
            desired_running: AtomicBool::new(false),
            restarts: AtomicU32::new(0),
            last_error: Mutex::new(None),
            last_recovery: Mutex::new(None),
            started_at: Instant::now(),
        })
    }

    fn set_last_error(&self, msg: Option<String>) {
        *self.last_error.lock().unwrap() = msg.map(|m| redact(&m));
    }

    fn load_error(&self) -> Option<String> {
        self.profiles.lock().unwrap().load_error.clone()
    }

    pub fn start_initial(&self) {
        let _guard = self.mutation.lock().unwrap();
        if let Some(err) = self.load_error() {
            self.set_last_error(Some(format!("profile store failed to load: {}", err)));
            return;
        }
        let active = self.profiles.lock().unwrap().active().cloned();
        if let Some(profile) = active {
            if let Err(e) = self.apply_profile_inner(&profile) {
                self.set_last_error(Some(format!(
                    "failed to activate persisted profile: {}",
                    e.message
                )));
            }
        }
    }

    fn destroy_tun_state(&self) {
        let mut st = self.tun.lock().unwrap();
        if let Some(fd) = st.fd.take() {
            unsafe {
                libc::close(fd);
            }
        }
        if let Some(name) = st.name.take() {
            let _ = helper_client::destroy_tun_at(&self.helper_socket, &name);
        }
        st.active = false;
        st.fd = None;
        st.name = None;
        st.plan = TunPlan::default();
    }

    fn stop_all(&self) {
        let _ = self.supervisor.stop();
        self.destroy_tun_state();
    }

    fn start_with_plan(&self, plan: &TunPlan) -> OpResult<Option<RawFd>> {
        if !plan.enabled {
            self.supervisor
                .start_with_tun(None)
                .map_err(OpError::engine)?;
            return Ok(None);
        }
        let fd = helper_client::create_tun_at(
            &self.helper_socket,
            &plan.name,
            plan.mtu,
            plan.auto_route,
        )
        .map_err(OpError::helper)?;
        if let Err(e) = process::set_fd_nonblock(fd).and_then(|_| process::set_fd_cloexec(fd)) {
            unsafe {
                libc::close(fd);
            }
            let _ = helper_client::destroy_tun_at(&self.helper_socket, &plan.name);
            return Err(OpError::helper(format!("TUN descriptor setup: {}", e)));
        }
        let inherit = TunInheritance {
            fd,
            expected_name: plan.name.clone(),
        };
        if let Err(e) = self.supervisor.start_with_tun(Some(inherit)) {
            unsafe {
                libc::close(fd);
            }
            let _ = helper_client::destroy_tun_at(&self.helper_socket, &plan.name);
            return Err(OpError::engine(e));
        }
        Ok(Some(fd))
    }

    /// Validate and transactionally apply a profile. Caller must hold `mutation`.
    fn apply_profile_inner(&self, profile: &Profile) -> OpResult<()> {
        let prepared: PreparedProfile = runtime::prepare_profile(
            &profile.original_yaml,
            &self.controller_socket,
            TUN_FD,
        )
        .map_err(OpError::invalid)?;
        self.supervisor
            .validate_text(&prepared.runtime_yaml)
            .map_err(OpError::invalid)?;

        let prev_current = self.current.lock().unwrap().clone();
        let had_config = Path::new(self.supervisor.config_path()).exists();
        if had_config {
            self.supervisor
                .backup_current_config()
                .map_err(|e| OpError::internal(format!("backup last-known-good: {}", e)))?;
        }
        let _ = self.supervisor.stop();
        self.destroy_tun_state();
        if let Err(e) = self
            .supervisor
            .write_config_atomic(&prepared.runtime_yaml)
        {
            self.rollback_to(&prev_current);
            return Err(OpError::internal(format!(
                "write runtime config: {}",
                e
            )));
        }
        let new_fd = match self.start_with_plan(&prepared.tun) {
            Ok(fd) => fd,
            Err(e) => {
                self.rollback_to(&prev_current);
                return Err(e);
            }
        };
        *self.tun.lock().unwrap() = TunState {
            plan: prepared.tun.clone(),
            active: prepared.tun.enabled,
            fd: new_fd,
            name: if prepared.tun.enabled {
                Some(prepared.tun.name.clone())
            } else {
                None
            },
        };
        *self.current.lock().unwrap() = Some(CurrentProfile {
            id: profile.id.clone(),
            name: profile.name.clone(),
            yaml: profile.original_yaml.clone(),
            tun: prepared.tun.clone(),
        });
        self.desired_running.store(true, Ordering::SeqCst);
        self.supervisor.set_last_error(None);
        self.set_last_error(None);
        Ok(())
    }

    /// Best-effort rollback to the previous active profile. Never silently
    /// keeps a failed configuration running.
    fn rollback_to(&self, prev: &Option<CurrentProfile>) {
        let _ = self.supervisor.stop();
        self.destroy_tun_state();
        let Some(prev) = prev.as_ref() else {
            let _ = fs::remove_file(&self.config_path);
            let _ = fs::remove_file(self.supervisor.last_known_good_path());
            *self.current.lock().unwrap() = None;
            self.desired_running.store(false, Ordering::SeqCst);
            return;
        };
        let prep = runtime::prepare_profile(
            &prev.yaml,
            &self.controller_socket,
            TUN_FD,
        )
        .map_err(OpError::invalid);
        let lkg = self.supervisor.last_known_good_path();
        if Path::new(&lkg).exists() {
            let _ = self.supervisor.restore_config_file_from_lkg();
        }
        if let Ok(p) = &prep {
            let need_write = fs::read_to_string(self.supervisor.config_path())
                .map(|c| c != p.runtime_yaml)
                .unwrap_or(true);
            if need_write {
                let _ = self.supervisor.write_config_atomic(&p.runtime_yaml);
            }
        }
        match prep.and_then(|p| self.start_with_plan(&p.tun).map(|fd| (p, fd))) {
            Ok((p, fd)) => {
                *self.tun.lock().unwrap() = TunState {
                    plan: p.tun.clone(),
                    active: p.tun.enabled,
                    fd,
                    name: if p.tun.enabled {
                        Some(p.tun.name.clone())
                    } else {
                        None
                    },
                };
                *self.current.lock().unwrap() = Some(prev.clone());
                self.desired_running.store(true, Ordering::SeqCst);
                self.set_last_error(Some(
                    "activation failed; previous last-known-good profile restored".into(),
                ));
            }
            Err(e) => {
                *self.current.lock().unwrap() = Some(prev.clone());
                self.desired_running.store(false, Ordering::SeqCst);
                self.set_last_error(Some(format!(
                    "activation failed and last-known-good rollback failed: {}",
                    e.message
                )));
            }
        }
    }

    pub fn monitor_once(&self) {
        if !self.desired_running.load(Ordering::SeqCst) {
            return;
        }
        if let Some(msg) = self.supervisor.check_exited() {
            self.set_last_error(Some(msg));
        } else if self.supervisor.pid().is_some() {
            return;
        }
        let Some(cur) = self.current.lock().unwrap().clone() else {
            self.desired_running.store(false, Ordering::SeqCst);
            return;
        };
        {
            let mut last = self.last_recovery.lock().unwrap();
            if let Some(t) = *last {
                if t.elapsed() < Duration::from_secs(2) {
                    return;
                }
            }
            *last = Some(Instant::now());
        }
        let Ok(_guard) = self.mutation.try_lock() else {
            return;
        };
        let prep = match runtime::prepare_profile(&cur.yaml, &self.controller_socket, TUN_FD) {
            Ok(p) => p,
            Err(e) => {
                self.set_last_error(Some(format!("recovery config error: {}", e)));
                return;
            }
        };
        let mut fd_for_spawn: Option<RawFd> = None;
        let mut created_new = false;
        if prep.tun.enabled {
            let st = self.tun.lock().unwrap().clone();
            if let (Some(fd), Some(name)) = (st.fd, st.name.clone()) {
                if st.plan == prep.tun
                    && process::tun_name_from_fd(fd).ok().as_deref() == Some(name.as_str())
                {
                    fd_for_spawn = Some(fd);
                }
            }
            if fd_for_spawn.is_none() {
                self.destroy_tun_state();
                match helper_client::create_tun_at(
                    &self.helper_socket,
                    &prep.tun.name,
                    prep.tun.mtu,
                    prep.tun.auto_route,
                ) {
                    Ok(fd) => {
                        if let Err(e) = process::set_fd_nonblock(fd)
                            .and_then(|_| process::set_fd_cloexec(fd))
                        {
                            unsafe {
                                libc::close(fd);
                            }
                            let _ = helper_client::destroy_tun_at(
                                &self.helper_socket,
                                &prep.tun.name,
                            );
                            self.set_last_error(Some(format!("TUN recovery descriptor: {}", e)));
                            return;
                        }
                        fd_for_spawn = Some(fd);
                        created_new = true;
                    }
                    Err(e) => {
                        self.set_last_error(Some(format!("TUN recovery failed: {}", e)));
                        return;
                    }
                }
            }
        }
        let inherit = fd_for_spawn.map(|fd| TunInheritance {
            fd,
            expected_name: prep.tun.name.clone(),
        });
        match self.supervisor.start_with_tun(inherit) {
            Ok(()) => {
                if prep.tun.enabled {
                    *self.tun.lock().unwrap() = TunState {
                        plan: prep.tun.clone(),
                        active: true,
                        fd: fd_for_spawn,
                        name: Some(prep.tun.name.clone()),
                    };
                } else {
                    *self.tun.lock().unwrap() = TunState::default();
                }
                self.restarts.fetch_add(1, Ordering::SeqCst);
                self.set_last_error(None);
            }
            Err(e) => {
                if created_new {
                    if let Some(fd) = fd_for_spawn {
                        unsafe {
                            libc::close(fd);
                        }
                    }
                    let _ = helper_client::destroy_tun_at(&self.helper_socket, &prep.tun.name);
                }
                self.set_last_error(Some(format!("Mihomo recovery failed: {}", e)));
            }
        }
    }

    pub fn shutdown(&self) {
        let _guard = self.mutation.lock().unwrap();
        self.desired_running.store(false, Ordering::SeqCst);
        self.stop_all();
    }

    fn network_stop_inner(&self) {
        self.desired_running.store(false, Ordering::SeqCst);
        self.stop_all();
    }

    fn current_profile_for_start(&self) -> Option<Profile> {
        if let Some(p) = self.profiles.lock().unwrap().active().cloned() {
            return Some(p);
        }
        self.current.lock().unwrap().as_ref().map(|c| Profile {
            id: c.id.clone(),
            name: c.name.clone(),
            source: "local".into(),
            subscription_url: None,
            original_yaml: c.yaml.clone(),
            active: true,
            last_updated: None,
            update_history: vec![],
        })
    }

    fn profile_validate(&self, yaml: &str) -> (bool, String) {
        let pm = self.profiles.lock().unwrap();
        match pm.validate_yaml(yaml) {
            Ok(()) => (true, "configuration valid".into()),
            Err(e) => (false, redact(&e)),
        }
    }

    fn profile_list(&self) -> OpResult<Vec<ProfileInfo>> {
        let pm = self.profiles.lock().unwrap();
        if let Some(e) = &pm.load_error {
            return Err(OpError::internal(format!(
                "profile store failed to load: {}",
                e
            )));
        }
        Ok(pm.list())
    }

    fn get_profile(&self, id: &str) -> OpResult<Profile> {
        let pm = self.profiles.lock().unwrap();
        if let Some(e) = &pm.load_error {
            return Err(OpError::internal(format!(
                "profile store failed to load: {}",
                e
            )));
        }
        pm.get(id)
            .cloned()
            .ok_or_else(|| OpError::not_found(format!("profile {}", id)))
    }

    fn profile_import(&self, name: &str, content: &str) -> OpResult<ProfileInfo> {
        let mut pm = self.profiles.lock().unwrap();
        pm.import(name, content, "local")
            .map(|p| p.to_info())
            .map_err(OpError::invalid)
    }

    async fn profile_import_url(&self, name: &str, url: &str) -> OpResult<ProfileInfo> {
        let yaml = subscription::fetch_subscription(url)
            .await
            .map_err(OpError::invalid)?;
        let mut pm = self.profiles.lock().unwrap();
        pm.import_with_url(name, &yaml, url)
            .map(|p| p.to_info())
            .map_err(OpError::invalid)
    }

    fn profile_export(&self, id: &str) -> OpResult<String> {
        Ok(self.get_profile(id)?.export_yaml())
    }

    fn profile_show(&self, id: &str) -> OpResult<ProfileInfo> {
        Ok(self.get_profile(id)?.to_info())
    }

    fn profile_use(&self, id: &str) -> OpResult<()> {
        let profile = self.get_profile(id)?;
        let _guard = self.mutation.lock().unwrap();
        let prev_current = self.current.lock().unwrap().clone();
        let prev_active = self.profiles.lock().unwrap().active_id();
        self.apply_profile_inner(&profile)?;
        let act_res = self.profiles.lock().unwrap().activate(id);
        if let Err(e) = act_res {
            self.rollback_to(&prev_current);
            let mut pm = self.profiles.lock().unwrap();
            if let Some(prev) = prev_active {
                let _ = pm.activate(&prev);
            } else {
                pm.deactivate();
            }
            drop(pm);
            return Err(OpError::internal(format!("persist active profile: {}", e)));
        }
        Ok(())
    }

    async fn profile_update(&self, id: &str) -> OpResult<()> {
        let profile = self.get_profile(id)?;
        let url = profile
            .subscription_url
            .clone()
            .ok_or_else(|| OpError::invalid("profile has no subscription URL"))?;
        let yaml = subscription::fetch_subscription(&url)
            .await
            .map_err(OpError::invalid)?;
        self.profiles
            .lock()
            .unwrap()
            .validate_yaml(&yaml)
            .map_err(OpError::invalid)?;
        let updated = Profile {
            original_yaml: yaml.clone(),
            last_updated: Some(chrono::Utc::now()),
            ..profile.clone()
        };
        let is_active = self.profiles.lock().unwrap().active_id().as_deref() == Some(id);
        let _guard = self.mutation.lock().unwrap();
        let prev_current = self.current.lock().unwrap().clone();
        if is_active {
            if let Err(e) = self.apply_profile_inner(&updated) {
                self.rollback_to(&prev_current);
                let _ = self
                    .profiles
                    .lock()
                    .unwrap()
                    .restore_profile(profile.clone());
                return Err(e);
            }
        }
        let upd_res = self
            .profiles
            .lock()
            .unwrap()
            .update_from_yaml(id, &yaml);
        if let Err(e) = upd_res {
            if is_active {
                self.rollback_to(&prev_current);
            }
            let _ = self
                .profiles
                .lock()
                .unwrap()
                .restore_profile(profile.clone());
            return Err(OpError::invalid(e));
        }
        Ok(())
    }

    fn profile_delete(&self, id: &str) -> OpResult<()> {
        let _guard = self.mutation.lock().unwrap();
        let is_active = self.profiles.lock().unwrap().active_id().as_deref() == Some(id);
        if is_active {
            self.desired_running.store(false, Ordering::SeqCst);
            self.stop_all();
            *self.current.lock().unwrap() = None;
        }
        self.profiles
            .lock()
            .unwrap()
            .delete(id)
            .map_err(|e| {
                if e.contains("not found") {
                    OpError::not_found(e)
                } else {
                    OpError::internal(e)
                }
            })
    }

    fn network_start(&self) -> OpResult<()> {
        let _guard = self.mutation.lock().unwrap();
        if self.supervisor.pid().is_some() && self.desired_running.load(Ordering::SeqCst) {
            return Ok(());
        }
        let Some(profile) = self.current_profile_for_start() else {
            self.desired_running.store(false, Ordering::SeqCst);
            return Ok(());
        };
        self.apply_profile_inner(&profile)
    }

    fn network_restart(&self) -> OpResult<()> {
        let _guard = self.mutation.lock().unwrap();
        let current = self.current.lock().unwrap().clone();
        let Some(profile) = self.current_profile_for_start() else {
            self.network_stop_inner();
            if let Some(cur) = current {
                let p = Profile {
                    id: cur.id.clone(),
                    name: cur.name.clone(),
                    source: "local".into(),
                    subscription_url: None,
                    original_yaml: cur.yaml.clone(),
                    active: true,
                    last_updated: None,
                    update_history: vec![],
                };
                return self.apply_profile_inner(&p);
            }
            return Ok(());
        };
        self.network_stop_inner();
        self.apply_profile_inner(&profile)
    }

    fn status(&self) -> NetworkStatusInfo {
        let cur = self.current.lock().unwrap().clone();
        let pid = self.supervisor.pid();
        let running = pid.is_some() && self.desired_running.load(Ordering::SeqCst);
        let (proxies, groups) = cur
            .as_ref()
            .and_then(|c| runtime::profile_summary(&c.yaml).ok())
            .map(|s| (s.proxies_count, s.groups_count))
            .unwrap_or((0, 0));
        let last_error = self
            .last_error
            .lock()
            .unwrap()
            .clone()
            .or_else(|| self.supervisor.last_error());
        NetworkStatusInfo {
            running,
            engine_pid: pid,
            restarts: self.restarts.load(Ordering::SeqCst),
            last_error: last_error.map(|e| redact(&e)),
            active_profile: cur.map(|c| c.id),
            proxies_count: proxies,
            groups_count: groups,
        }
    }

    fn proc_memory_bytes(pid: u32) -> u64 {
        let Ok(statm) = fs::read_to_string(format!("/proc/{}/statm", pid)) else {
            return 0;
        };
        let pages = statm
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        pages * 4096
    }

    fn proc_open_files(pid: u32) -> usize {
        fs::read_dir(format!("/proc/{}/fd", pid))
            .map(|d| d.count())
            .unwrap_or(0)
    }

    fn diagnostics(&self) -> EngineDiagnosticsInfo {
        let version = match self.controller.get_version() {
            Ok((200, body)) => json_from(&body)
                .ok()
                .and_then(|v| v.get("version").and_then(|x| x.as_str()).map(str::to_string))
                .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string()),
            _ => env!("CARGO_PKG_VERSION").to_string(),
        };
        let pid = self.supervisor.pid();
        EngineDiagnosticsInfo {
            version,
            uptime_secs: self.started_at.elapsed().as_secs(),
            goroutines: 0,
            memory_bytes: pid.map(Self::proc_memory_bytes).unwrap_or(0),
            cpu_percent: 0.0,
            open_files: pid.map(Self::proc_open_files).unwrap_or(0),
        }
    }

    fn compatibility(&self) -> Vec<FeatureSupport> {
        fn f(category: &str, feature: &str, status: &str, note: &str) -> FeatureSupport {
            FeatureSupport {
                category: category.to_string(),
                feature: feature.to_string(),
                status: status.to_string(),
                note: note.to_string(),
            }
        }
        vec![
            f("protocol", "Shadowsocks (TCP, UDP)", "full", "Executed by pinned Mihomo v1.19.36; real TCP/UDP traffic verified in adapter integration tests"),
            f("protocol", "VLESS (TCP, UDP)", "full", "Executed by pinned Mihomo v1.19.36; real TCP/UDP traffic verified in adapter integration tests"),
            f("protocol", "VMess (TCP, UDP)", "full", "Executed by pinned Mihomo v1.19.36; real TCP/UDP traffic verified in adapter integration tests"),
            f("transport", "TCP and UDP, IPv4 and IPv6", "full", "Handled by Mihomo; domain-based destinations resolved by Mihomo DNS/rules"),
            f("profiles", "Canonical YAML import/export", "full", "Exact original YAML stored and exported; directives conflicting with Obsidian security boundary are rejected explicitly"),
            f("profiles", "Validation, activation and last-known-good rollback", "full", "mihomo -t validation before activation; atomic persistence; failed activation restores previous active profile"),
            f("profiles", "Subscription import and update", "full", "Single Obsidian subscription fetch path with SSRF checks; transactional update; no adapter/Mihomo subscription updater"),
            f("controller", "Private Unix controller", "full", "external-controller empty, Unix socket only in 0700 runtime dir, socket mode 0600, no TCP listener"),
            f("groups", "Proxy groups and group-specific selection", "full", "Mihomo select/url-test/fallback/load-balance; selection via /proxies/{group}"),
            f("groups", "Latency testing", "full", "Mihomo delay endpoints for proxies and groups"),
            f("routing", "Rules and rule precedence", "full", "DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, IP-CIDR/IP-CIDR6, DST-PORT/SRC-PORT, NETWORK, RULE-SET, MATCH executed by Mihomo"),
            f("routing", "DIRECT, PROXY and REJECT", "full", "Mihomo built-in policies"),
            f("providers", "Rule providers and proxy providers", "full", "Passed through to Mihomo with local file or HTTP(S) validation; updates through Mihomo provider API"),
            f("dns", "Forwarding, caching and IPv4/IPv6", "full", "Mihomo DNS executes resolution; internal listener only; public default resolvers are not injected"),
            f("tun", "Helper-owned TUN with fixed-fd handoff", "full", "Obsidian helper creates/configures TUN, routes and cleanup; Mihomo receives only file-descriptor 100; auto-route/auto-redirect disabled"),
            f("routing", "RoutingTest traffic probe", "partial", "Requires active TUN; opens real TCP connection and reports the matched rule/chains observed in Mihomo /connections. Very short-lived REJECT flows may close before observation and then report NO_TRAFFIC instead of fabricating a result"),
            f("diagnostics", "Connection statistics", "partial", "Snapshot from Mihomo /connections (active connections, downloaded/uploaded totals); cumulative totals and DNS query counters are not available"),
            f("dns", "DNS cache enumeration", "unsupported", "Removed: pinned Mihomo controller exposes DNS cache flush but no reliable cache enumeration API"),
            f("inbound", "Local SOCKS/HTTP inbounds", "unsupported", "Inbound listeners are disabled by design; traffic enters through helper-owned TUN"),
        ]
    }

    fn current_yaml(&self) -> String {
        self.current
            .lock()
            .unwrap()
            .as_ref()
            .map(|c| c.yaml.clone())
            .unwrap_or_default()
    }

    fn proxy_list(&self) -> OpResult<Vec<ProxyInfo>> {
        let (status, body) = self
            .controller
            .get_proxies()
            .map_err(|e| OpError::engine(e.to_string()))?;
        controller_ok(status, &body)?;
        let root = json_from(&body)?;
        let Some(map) = root.get("proxies").and_then(|v| v.as_object()) else {
            return Err(OpError::engine("controller /proxies response missing proxies map"));
        };
        let meta = runtime::proxy_metadata(&self.current_yaml());
        let mut out = Vec::new();
        for (name, p) in map {
            if p.get("all").is_some() {
                continue;
            }
            if matches!(
                name.as_str(),
                "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE" | "GLOBAL"
            ) {
                continue;
            }
            let proxy_type = p
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_ascii_lowercase();
            let (server, port) = meta.get(name).cloned().unwrap_or_default();
            out.push(ProxyInfo {
                name: name.clone(),
                proxy_type,
                server,
                port,
                latency_ms: delay_history(p),
                healthy: proxy_healthy(p),
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    fn select_group_proxy(&self, group: &str, proxy: &str) -> OpResult<()> {
        let (status, body) = self
            .controller
            .select_proxy(group, proxy)
            .map_err(|e| OpError::engine(e.to_string()))?;
        if status == 404 {
            return Err(OpError::not_found(format!(
                "group {} or proxy {} not found",
                group, proxy
            )));
        }
        controller_ok(status, &body)
    }

    fn proxy_test(
        &self,
        group: bool,
        name: &str,
        url: Option<&str>,
    ) -> OpResult<EngineResponse> {
        let target = url.unwrap_or("http://www.gstatic.com/generate_204");
        let res = if group {
            self.controller.group_delay(name, target, 5000)
        } else {
            self.controller.proxy_delay(name, target, 5000)
        };
        let (status, body) = res.map_err(|e| OpError::engine(e.to_string()))?;
        if status == 404 {
            return Err(OpError::not_found(format!(
                "{} {} not found",
                if group { "group" } else { "proxy" },
                name
            )));
        }
        if status != 200 {
            return Ok(EngineResponse::ProxyTest {
                proxy: name.to_string(),
                latency_ms: None,
                healthy: false,
                message: controller_error(status, &body),
            });
        }
        let root = json_from(&body)?;
        if group {
            let mut best: Option<(String, u64)> = None;
            if let Some(map) = root.as_object() {
                for (proxy, delay) in map {
                    if let Some(d) = delay.as_u64() {
                        if best.as_ref().map(|(_, bd)| d < *bd).unwrap_or(true) {
                            best = Some((proxy.clone(), d));
                        }
                    }
                }
            }
            match best {
                Some((proxy, delay)) => Ok(EngineResponse::ProxyTest {
                    proxy: format!("{}:{}", name, proxy),
                    latency_ms: Some(delay),
                    healthy: true,
                    message: format!("group {} healthy via {}", name, proxy),
                }),
                None => Ok(EngineResponse::ProxyTest {
                    proxy: name.to_string(),
                    latency_ms: None,
                    healthy: false,
                    message: "no healthy proxies in group".into(),
                }),
            }
        } else {
            match root.get("delay").and_then(|v| v.as_u64()) {
                Some(delay) if delay > 0 => Ok(EngineResponse::ProxyTest {
                    proxy: name.to_string(),
                    latency_ms: Some(delay),
                    healthy: true,
                    message: "ok".into(),
                }),
                _ => Ok(EngineResponse::ProxyTest {
                    proxy: name.to_string(),
                    latency_ms: None,
                    healthy: false,
                    message: "delay test returned no delay".into(),
                }),
            }
        }
    }

    fn group_info_from_value(v: &Value) -> ProxyGroupInfo {
        ProxyGroupInfo {
            name: v
                .get("name")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            group_type: v
                .get("type")
                .and_then(|x| x.as_str())
                .unwrap_or("unknown")
                .to_ascii_lowercase(),
            now: v
                .get("now")
                .and_then(|x| x.as_str())
                .map(str::to_string),
            proxies: v
                .get("all")
                .and_then(|x| x.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default(),
        }
    }

    fn group_list(&self) -> OpResult<Vec<ProxyGroupInfo>> {
        let (status, body) = self
            .controller
            .get_groups()
            .map_err(|e| OpError::engine(e.to_string()))?;
        controller_ok(status, &body)?;
        let root = json_from(&body)?;
        let seq = root
            .get("proxies")
            .and_then(|v| v.as_array())
            .or_else(|| root.as_array())
            .ok_or_else(|| OpError::engine("controller /group response missing proxies list"))?;
        let mut out: Vec<ProxyGroupInfo> = seq
            .iter()
            .filter(|v| v.get("all").is_some())
            .map(Self::group_info_from_value)
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    fn group_show(&self, group: &str) -> OpResult<ProxyGroupInfo> {
        let (status, body) = self
            .controller
            .get_group(group)
            .map_err(|e| OpError::engine(e.to_string()))?;
        controller_ok(status, &body)?;
        let root = json_from(&body)?;
        Ok(Self::group_info_from_value(&root))
    }

    fn routing_rules(&self) -> OpResult<Vec<RoutingRuleInfo>> {
        let (status, body) = self
            .controller
            .get_rules()
            .map_err(|e| OpError::engine(e.to_string()))?;
        controller_ok(status, &body)?;
        let root = json_from(&body)?;
        let Some(seq) = root.get("rules").and_then(|v| v.as_array()) else {
            return Err(OpError::engine("controller /rules response missing rules list"));
        };
        Ok(seq
            .iter()
            .map(|r| RoutingRuleInfo {
                index: parse_usize(r.get("index")),
                rule_type: r
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                payload: r
                    .get("payload")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                target: r
                    .get("proxy")
                    .or_else(|| r.get("target"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            })
            .collect())
    }

    fn providers(&self) -> OpResult<Vec<ProviderInfo>> {
        let (status, body) = self
            .controller
            .get_providers()
            .map_err(|e| OpError::engine(e.to_string()))?;
        controller_ok(status, &body)?;
        let root = json_from(&body)?;
        let mut out = Vec::new();
        let mut push_provider = |name: &str, v: &Value| {
            let vehicle = v
                .get("vehicleType")
                .or_else(|| v.get("vehicle-type"))
                .or_else(|| v.get("vehicle_type"))
                .and_then(|x| x.as_str())
                .unwrap_or("unknown")
                .to_string();
            let ptype = v
                .get("behavior")
                .or_else(|| v.get("type"))
                .and_then(|x| x.as_str())
                .unwrap_or("unknown")
                .to_string();
            let updated_at = v
                .get("updatedAt")
                .or_else(|| v.get("updated_at"))
                .and_then(|x| {
                    x.as_str()
                        .map(str::to_string)
                        .or_else(|| x.as_u64().map(|n| n.to_string()))
                });
            out.push(ProviderInfo {
                name: v
                    .get("name")
                    .and_then(|x| x.as_str())
                    .unwrap_or(name)
                    .to_string(),
                provider_type: ptype,
                vehicle_type: vehicle,
                updated_at,
            });
        };
        if let Some(map) = root.get("providers").and_then(|v| v.as_object()) {
            for (name, v) in map {
                push_provider(name, v);
            }
        } else if let Some(seq) = root.as_array() {
            for v in seq {
                push_provider("", v);
            }
        } else {
            return Err(OpError::engine(
                "controller /providers/proxies response missing providers",
            ));
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    fn dns_status(&self) -> OpResult<DnsInfo> {
        let yaml = self.current_yaml();
        if yaml.is_empty() {
            return Ok(DnsInfo {
                enable: false,
                listen: None,
                enhanced_mode: None,
                nameservers: vec![],
            });
        }
        let d = runtime::dns_summary(&yaml).map_err(OpError::invalid)?;
        Ok(DnsInfo {
            enable: d.enable,
            listen: d.listen,
            enhanced_mode: d.enhanced_mode,
            nameservers: d.nameservers,
        })
    }

    fn dns_test(&self, domain: &str) -> OpResult<String> {
        let mut answers: Vec<String> = Vec::new();
        let mut last_error: Option<OpError> = None;
        for qtype in ["A", "AAAA"] {
            let (status, body) = self
                .controller
                .dns_query(domain, qtype)
                .map_err(|e| OpError::engine(e.to_string()))?;
            if status != 200 {
                last_error = Some(OpError::engine(controller_error(status, &body)));
                continue;
            }
            let root = json_from(&body)?;
            if let Some(st) = root.get("Status").and_then(|v| v.as_i64()) {
                if st != 0 {
                    last_error = Some(OpError::engine(format!(
                        "Mihomo DNS {} query returned status {}",
                        qtype, st
                    )));
                    continue;
                }
            }
            if let Some(ans) = root.get("Answer").and_then(|v| v.as_array()) {
                for x in ans {
                    if let Some(data) = x.get("data").and_then(|d| d.as_str()) {
                        if !answers.iter().any(|a| a == data) {
                            answers.push(data.to_string());
                        }
                    }
                }
            }
        }
        if answers.is_empty() {
            return Err(last_error.unwrap_or_else(|| {
                OpError::new("NO_ANSWER", format!("no A/AAAA answer for {}", domain))
            }));
        }
        Ok(format!("{} -> {}", domain, answers.join(", ")))
    }

    fn tun_status(&self) -> TunInfo {
        let st = self.tun.lock().unwrap().clone();
        let enable = st.active && st.fd.is_some() && self.supervisor.pid().is_some();
        TunInfo {
            enable,
            stack: Some("gvisor".into()),
            auto_route: st.plan.auto_route && enable,
            auto_redirect: false,
        }
    }

    fn connection_diagnostics(&self) -> OpResult<ConnectionDiagnosticsInfo> {
        let (status, body) = self
            .controller
            .get_connections()
            .map_err(|e| OpError::engine(e.to_string()))?;
        controller_ok(status, &body)?;
        let root = json_from(&body)?;
        let count = root
            .get("connections")
            .and_then(|v| v.as_array())
            .map(|a| a.len() as u64)
            .unwrap_or(0);
        Ok(ConnectionDiagnosticsInfo {
            total_connections: count,
            active_connections: count,
            bytes_up: root
                .get("uploadTotal")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            bytes_down: root
                .get("downloadTotal")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            dns_queries: 0,
            errors: 0,
        })
    }

    fn connection_matches(c: &Value, ip: IpAddr, port: u16, host: &str) -> bool {
        let Some(meta) = c.get("metadata") else {
            return false;
        };
        let dip = meta
            .get("destinationIP")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<IpAddr>().ok());
        let dport = meta
            .get("destinationPort")
            .map(parse_port)
            .unwrap_or(0);
        let chost = meta.get("host").and_then(|v| v.as_str()).unwrap_or("");
        if dip == Some(ip) && dport == port {
            return true;
        }
        !host.is_empty() && chost.eq_ignore_ascii_case(host) && dport == port
    }

    fn find_connection(&self, ip: IpAddr, port: u16, host: &str) -> Option<Value> {
        let (status, body) = self.controller.get_connections().ok()?;
        if status != 200 {
            return None;
        }
        let root: Value = serde_json::from_str(&body).ok()?;
        let conns = root.get("connections")?.as_array()?;
        conns
            .iter()
            .find(|c| Self::connection_matches(c, ip, port, host))
            .cloned()
    }

    fn parse_destination(dest: &str) -> OpResult<(String, u16)> {
        let d = dest.trim();
        if d.is_empty() || d.chars().any(|c| c.is_whitespace()) {
            return Err(OpError::invalid("destination must be host:port"));
        }
        let (host, port_s) = if let Some(rest) = d.strip_prefix('[') {
            let Some((h, tail)) = rest.split_once(']') else {
                return Err(OpError::invalid("invalid bracketed IPv6 destination"));
            };
            let Some(p) = tail.strip_prefix(':') else {
                return Err(OpError::invalid("destination must be host:port"));
            };
            (h, p)
        } else {
            let Some((h, p)) = d.rsplit_once(':') else {
                return Err(OpError::invalid("destination must be host:port"));
            };
            (h, p)
        };
        if host.is_empty() {
            return Err(OpError::invalid("destination host is empty"));
        }
        let port: u16 = port_s
            .parse()
            .map_err(|_| OpError::invalid("destination port is invalid"))?;
        if port == 0 {
            return Err(OpError::invalid("destination port must be nonzero"));
        }
        Ok((host.to_string(), port))
    }

    fn resolve_target_ip(&self, host: &str) -> OpResult<IpAddr> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(ip);
        }
        for qtype in ["A", "AAAA"] {
            let Ok((status, body)) = self.controller.dns_query(host, qtype) else {
                continue;
            };
            if status != 200 {
                continue;
            }
            let Ok(root) = serde_json::from_str::<Value>(&body) else {
                continue;
            };
            if let Some(ans) = root.get("Answer").and_then(|v| v.as_array()) {
                for a in ans {
                    if let Some(ip) = a
                        .get("data")
                        .and_then(|v| v.as_str())
                        .and_then(|s| s.parse::<IpAddr>().ok())
                    {
                        return Ok(ip);
                    }
                }
            }
        }
        Err(OpError::engine(format!(
            "could not resolve destination host {} through Mihomo DNS",
            host
        )))
    }

    fn routing_test(&self, destination: &str) -> OpResult<String> {
        let (host, port) = Self::parse_destination(destination)?;
        let (tun_active, pid) = {
            let st = self.tun.lock().unwrap();
            (st.active && st.fd.is_some(), self.supervisor.pid())
        };
        if !tun_active || pid.is_none() {
            return Err(OpError::new(
                "UNSUPPORTED",
                "routing test requires an active helper-created TUN and running Mihomo",
            ));
        }
        let ip = self.resolve_target_ip(&host)?;
        let addr = SocketAddr::new(ip, port);
        let (tx, rx) = std::sync::mpsc::channel::<bool>();
        std::thread::spawn(move || {
            let ok = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok();
            let _ = tx.send(ok);
            // Keep the flow alive briefly so /connections can expose it.
            std::thread::sleep(Duration::from_millis(800));
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut found: Option<Value> = None;
        let mut finished = false;
        while Instant::now() < deadline {
            if let Some(c) = self.find_connection(ip, port, &host) {
                found = Some(c);
                break;
            }
            if !finished && rx.try_recv().is_ok() {
                finished = true;
                // Give /connections one more poll after the connect attempt settles.
                if let Some(c) = self.find_connection(ip, port, &host) {
                    found = Some(c);
                    break;
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(80));
        }
        match found {
            Some(c) => {
                let rule = c
                    .get("rule")
                    .and_then(|v| v.as_str())
                    .unwrap_or("UNKNOWN");
                let payload = c
                    .get("rulePayload")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let chains = c
                    .get("chains")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str())
                            .collect::<Vec<_>>()
                            .join(" -> ")
                    })
                    .unwrap_or_default();
                Ok(format!(
                    "{}:{} -> {} {} via {}",
                    host, port, rule, payload, chains
                ))
            }
            None => Err(OpError::new(
                "NO_TRAFFIC",
                "no matching Mihomo connection observed; the flow may have been rejected or closed before observation",
            )),
        }
    }

    fn routing_validate(&self) -> OpResult<EngineResponse> {
        let yaml = self.current_yaml();
        if yaml.is_empty() {
            return Err(OpError::not_found("no active profile"));
        }
        let (valid, message) = self.profile_validate(&yaml);
        Ok(EngineResponse::Validation { valid, message })
    }

    pub async fn handle(&self, req: EngineRequest) -> EngineResponse {
        let res: OpResult<EngineResponse> = match req {
            EngineRequest::Hello => Ok(EngineResponse::Ok),
            EngineRequest::Shutdown => {
                self.shutdown();
                Ok(EngineResponse::Ok)
            }
            EngineRequest::Status => Ok(EngineResponse::Status(self.status())),
            EngineRequest::Diagnostics => Ok(EngineResponse::Diagnostics(self.diagnostics())),
            EngineRequest::Compatibility => Ok(EngineResponse::Compatibility(self.compatibility())),
            EngineRequest::ProfileList => Ok(EngineResponse::ProfileList(self.profile_list()?)),
            EngineRequest::ProfileImport { name, content } => Ok(EngineResponse::Profile(
                self.profile_import(&name, &content)?,
            )),
            EngineRequest::ProfileImportUrl { name, url } => Ok(EngineResponse::Profile(
                self.profile_import_url(&name, &url).await?,
            )),
            EngineRequest::ProfileExport { id } => {
                Ok(EngineResponse::ProfileContent(self.profile_export(&id)?))
            }
            EngineRequest::ProfileShow { id } => {
                Ok(EngineResponse::Profile(self.profile_show(&id)?))
            }
            EngineRequest::ProfileUse { id } => {
                self.profile_use(&id)?;
                Ok(EngineResponse::Ok)
            }
            EngineRequest::ProfileUpdate { id } => {
                self.profile_update(&id).await?;
                Ok(EngineResponse::Ok)
            }
            EngineRequest::ProfileDelete { id } => {
                self.profile_delete(&id)?;
                Ok(EngineResponse::Ok)
            }
            EngineRequest::ProfileValidate { content } => {
                let (valid, message) = self.profile_validate(&content);
                Ok(EngineResponse::Validation { valid, message })
            }
            EngineRequest::ProxyList => Ok(EngineResponse::ProxyList(self.proxy_list()?)),
            EngineRequest::ProxySelect { group, proxy } => {
                self.select_group_proxy(&group, &proxy)?;
                Ok(EngineResponse::Ok)
            }
            EngineRequest::GroupSelect { group, proxy } => {
                self.select_group_proxy(&group, &proxy)?;
                Ok(EngineResponse::Ok)
            }
            EngineRequest::ProxyTest { proxy, url } => {
                self.proxy_test(false, &proxy, url.as_deref())
            }
            EngineRequest::GroupList => Ok(EngineResponse::GroupList(self.group_list()?)),
            EngineRequest::ProxyGroupShow { group } => {
                Ok(EngineResponse::ProxyGroup(self.group_show(&group)?))
            }
            EngineRequest::ProxyGroupTest { group, url } => {
                self.proxy_test(true, &group, url.as_deref())
            }
            EngineRequest::RoutingRulesList => {
                Ok(EngineResponse::RoutingRules(self.routing_rules()?))
            }
            EngineRequest::RoutingTest { destination } => Ok(EngineResponse::RoutingDecision(
                self.routing_test(&destination)?,
            )),
            EngineRequest::RoutingValidate => self.routing_validate(),
            EngineRequest::ProviderList => Ok(EngineResponse::ProviderList(self.providers()?)),
            EngineRequest::ProviderUpdate { name } => {
                let (status, body) = self
                    .controller
                    .update_provider(&name)
                    .map_err(|e| OpError::engine(e.to_string()))?;
                if status == 404 {
                    return EngineResponse::Error {
                        code: "NOT_FOUND".into(),
                        message: format!("provider {}", name),
                    };
                }
                controller_ok(status, &body)?;
                Ok(EngineResponse::Ok)
            }
            EngineRequest::DnsStatus => Ok(EngineResponse::Dns(self.dns_status()?)),
            EngineRequest::DnsCacheClear => {
                let (status, body) = self
                    .controller
                    .flush_dns()
                    .map_err(|e| OpError::engine(e.to_string()))?;
                controller_ok(status, &body)?;
                Ok(EngineResponse::Ok)
            }
            EngineRequest::DnsTest { domain } => {
                Ok(EngineResponse::DnsTest(self.dns_test(&domain)?))
            }
            EngineRequest::TunStatus => Ok(EngineResponse::Tun(self.tun_status())),
            EngineRequest::ConnectionDiagnostics => Ok(EngineResponse::ConnectionDiagnostics(
                self.connection_diagnostics()?,
            )),
            // Legacy variant deliberately not handled/no longer present in IPC.
        };
        match res {
            Ok(resp) => resp,
            Err(e) => EngineResponse::Error {
                code: e.code,
                message: redact(&e.message),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::AdapterService;

    #[test]
    fn destination_parser_accepts_domains_and_ipv6() {
        assert_eq!(
            AdapterService::parse_destination("example.com:443").unwrap(),
            ("example.com".to_string(), 443)
        );
        assert_eq!(
            AdapterService::parse_destination("[2001:db8::1]:80").unwrap(),
            ("2001:db8::1".to_string(), 80)
        );
        assert!(AdapterService::parse_destination("example.com").is_err());
        assert!(AdapterService::parse_destination("example.com:0").is_err());
    }
}
