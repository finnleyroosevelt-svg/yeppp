use obsidian_common::{
    ConnectionDiagnosticsInfo, DnsInfo, EngineDiagnosticsInfo, EngineRequest, EngineResponse,
    FeatureSupport, IpcResponse, NetworkStatusInfo, ObsidianError, ProfileInfo, ProviderInfo,
    ProxyGroupInfo, ProxyInfo, Result, RoutingRuleInfo, TunInfo,
};
use std::os::unix::io::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct EngineSupervisor {
    binary: String,
    socket_path: String,
    data_dir: String,
    mihomo_bin: String,
    helper_path: String,
    child: Mutex<Option<Child>>,
    restarts: Mutex<u32>,
    started_at: Mutex<Option<Instant>>,
    last_error: Mutex<Option<String>>,
    last_restart: Mutex<Option<Instant>>,
    desired_running: AtomicBool,
}

fn clear_child_privileges() -> std::io::Result<()> {
    // Clear ambient capabilities and set no_new_privs before exec. The engine
    // binary itself also performs full capability clearing, non-dumpable and
    // parent-death setup at startup; doing it here shrinks the pre-main window.
    unsafe {
        const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
        const PR_CAP_AMBIENT: libc::c_int = 47;
        const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_int = 4;
        let _ = libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
        // Drop all capabilities using capset(cap_user_header_t, cap_user_data_t).
        #[repr(C)]
        struct CapHeader {
            version: u32,
            pid: i32,
        }
        #[repr(C)]
        struct CapData {
            effective: u32,
            permitted: u32,
            inheritable: u32,
        }
        let header = CapHeader {
            version: 0x2008_0522,
            pid: 0,
        };
        let data = [
            CapData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
            CapData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
        ];
        let _ = libc::syscall(libc::SYS_capset, &header as *const CapHeader, data.as_ptr());
        let r = libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        if r != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

impl EngineSupervisor {
    pub fn new(
        binary: String,
        socket_path: String,
        data_dir: String,
        mihomo_bin: String,
    ) -> Self {
        Self {
            binary,
            socket_path,
            data_dir,
            mihomo_bin,
            helper_path: "/run/obsidian/helper.sock".to_string(),
            child: Mutex::new(None),
            restarts: Mutex::new(0),
            started_at: Mutex::new(None),
            last_error: Mutex::new(None),
            last_restart: Mutex::new(None),
            desired_running: AtomicBool::new(false),
        }
    }

    pub fn socket_path(&self) -> &str {
        &self.socket_path
    }

    /// PID of the adapter child, if a child is currently managed. Does not reap
    /// the process so the helper's SO_PEERCRED/PID checks keep working until
    /// the supervisor monitor handles exit.
    pub fn child_pid(&self) -> Option<u32> {
        self.child.lock().unwrap().as_ref().map(|c| c.id())
    }

    pub fn restart_count(&self) -> u32 {
        *self.restarts.lock().unwrap()
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().unwrap().clone()
    }

    fn verify_child_exe(&self, pid: u32) -> bool {
        use std::os::unix::fs::MetadataExt;
        // Resolve the executable through /proc/pid/exe and compare the kernel
        // file identity (device + inode) against the configured binary. Basename
        // matching alone is not sufficient.
        let Ok(link) = std::fs::read_link(format!("/proc/{}/exe", pid)) else {
            return false;
        };
        let proc_meta = match std::fs::File::open(format!("/proc/{}/exe", pid)) {
            Ok(f) => f.metadata().ok(),
            Err(_) => None,
        };
        let Some(proc_meta) = proc_meta else {
            return false;
        };
        let binary_meta = std::fs::metadata(&self.binary).ok();
        let Some(binary_meta) = binary_meta else {
            // Fail closed if the configured binary cannot be stat'd.
            return false;
        };
        if proc_meta.dev() != binary_meta.dev() || proc_meta.ino() != binary_meta.ino() {
            return false;
        }
        // Canonical path equality as a secondary check.
        if let Ok(canon) = std::fs::canonicalize(&self.binary) {
            let actual_clean = link
                .to_string_lossy()
                .trim_end_matches(" (deleted)")
                .to_string();
            if let Ok(actual_canon) = std::fs::canonicalize(&actual_clean) {
                if actual_canon != canon {
                    return false;
                }
            }
        }
        true
    }

    pub fn start(&self) -> Result<()> {
        let mut child = self.child.lock().unwrap();
        if let Some(c) = child.as_mut() {
            match c.try_wait() {
                Ok(None) => {
                    self.desired_running.store(true, Ordering::SeqCst);
                    return Ok(());
                }
                Ok(Some(status)) => {
                    *self.last_error.lock().unwrap() = Some(format!("adapter exited: {}", status));
                    *child = None;
                }
                Err(e) => {
                    *self.last_error.lock().unwrap() = Some(e.to_string());
                }
            }
        }
        let _ = std::fs::remove_file(&self.socket_path);
        let mut cmd = Command::new(&self.binary);
        cmd.arg("--socket")
            .arg(&self.socket_path)
            .arg("--data")
            .arg(&self.data_dir)
            .arg("--helper")
            .arg(&self.helper_path)
            .arg("--mihomo")
            .arg(&self.mihomo_bin)
            .arg("--runtime-dir")
            .arg("/run/obsidian/mihomo")
            .arg("--controller-socket")
            .arg("/run/obsidian/mihomo/mihomo.sock")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        unsafe {
            cmd.pre_exec(clear_child_privileges);
        }
        let spawned = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                *self.last_error.lock().unwrap() = Some(e.to_string());
                self.desired_running.store(false, Ordering::SeqCst);
                return Err(ObsidianError::Internal(e.to_string()));
            }
        };
        let pid = spawned.id();
        if !self.verify_child_exe(pid) {
            let mut s = spawned;
            let _ = s.kill();
            let _ = s.wait();
            let msg = format!("adapter executable identity check failed for pid {}", pid);
            *self.last_error.lock().unwrap() = Some(msg.clone());
            self.desired_running.store(false, Ordering::SeqCst);
            return Err(ObsidianError::Internal(msg));
        }
        *child = Some(spawned);
        *self.started_at.lock().unwrap() = Some(Instant::now());
        *self.last_error.lock().unwrap() = None;
        drop(child);

        // Wait for the engine Unix socket to accept connections.
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if std::os::unix::net::UnixStream::connect(&self.socket_path).is_ok() {
                self.desired_running.store(true, Ordering::SeqCst);
                return Ok(());
            }
            // Check whether the child exited early.
            {
                let mut guard = self.child.lock().unwrap();
                if let Some(c) = guard.as_mut() {
                    if let Ok(Some(status)) = c.try_wait() {
                        let msg = format!("adapter exited during startup: {}", status);
                        *self.last_error.lock().unwrap() = Some(msg.clone());
                        *guard = None;
                        self.desired_running.store(false, Ordering::SeqCst);
                        return Err(ObsidianError::Internal(msg));
                    }
                } else {
                    return Err(ObsidianError::Internal("adapter child disappeared".into()));
                }
            }
            if Instant::now() >= deadline {
                let msg = "adapter did not become ready within timeout".to_string();
                *self.last_error.lock().unwrap() = Some(msg.clone());
                let _ = self.stop();
                return Err(ObsidianError::Internal(msg));
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    fn stop_internal(&self, clear_desired: bool) -> Result<()> {
        if clear_desired {
            self.desired_running.store(false, Ordering::SeqCst);
        }
        // Only send Shutdown when the child is alive/managed.
        if self.child_pid().is_some() {
            let _ = self.rpc(&EngineRequest::Shutdown);
        }
        let mut child = self.child.lock().unwrap();
        if let Some(mut c) = child.take() {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                match c.try_wait() {
                    Ok(Some(_)) => break,
                    _ if Instant::now() >= deadline => {
                        let _ = c.kill();
                        let _ = c.wait();
                        break;
                    }
                    _ => std::thread::sleep(Duration::from_millis(25)),
                }
            }
        }
        let _ = std::fs::remove_file(&self.socket_path);
        Ok(())
    }

    pub fn stop(&self) -> Result<()> {
        self.stop_internal(true)
    }

    pub fn restart(&self) -> Result<()> {
        self.stop_internal(false)?;
        *self.restarts.lock().unwrap() += 1;
        *self.last_restart.lock().unwrap() = Some(Instant::now());
        self.start()
    }

    /// Called periodically by the daemon. Reaps an exited engine and restarts
    /// it when the engine is supposed to be running. Returns true if a
    /// recovery restart was attempted.
    pub fn check_and_recover(&self) -> Result<bool> {
        let exited = {
            let mut guard = self.child.lock().unwrap();
            match guard.as_mut() {
                Some(c) => match c.try_wait() {
                    Ok(Some(status)) => {
                        *self.last_error.lock().unwrap() =
                            Some(format!("adapter exited unexpectedly: {}", status));
                        *guard = None;
                        true
                    }
                    Ok(None) => false,
                    Err(e) => {
                        *self.last_error.lock().unwrap() = Some(e.to_string());
                        false
                    }
                },
                None => false,
            }
        };
        if !self.desired_running.load(Ordering::SeqCst) {
            return Ok(false);
        }
        if !exited && self.child_pid().is_some() {
            return Ok(false);
        }
        // Rate-limit crash restarts.
        if let Some(last) = *self.last_restart.lock().unwrap() {
            if last.elapsed() < Duration::from_secs(2) {
                return Ok(false);
            }
        }
        *self.last_restart.lock().unwrap() = Some(Instant::now());
        *self.restarts.lock().unwrap() += 1;
        let _ = self.stop_internal(false);
        crate::helper::cleanup_active_tun();
        self.start()?;
        Ok(true)
    }

    pub fn status_process(&self) -> bool {
        self.child_pid().is_some()
    }

    fn rpc(&self, req: &EngineRequest) -> Result<EngineResponse> {
        use obsidian_common::{read_frame, write_frame};
        let stream = std::os::unix::net::UnixStream::connect(&self.socket_path)
            .map_err(|e| ObsidianError::Internal(e.to_string()))?;
        // Verify the adapter server's credentials match our managed child.
        let expected_pid = self
            .child_pid()
            .ok_or_else(|| ObsidianError::Internal("adapter not running".into()))?;
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let ret = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut cred as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        if ret != 0 {
            return Err(ObsidianError::Internal(
                "adapter peer credentials unavailable".into(),
            ));
        }
        let daemon_uid = unsafe { libc::geteuid() };
        if cred.uid != daemon_uid || cred.pid as u32 != expected_pid {
            return Err(ObsidianError::Internal(
                "adapter socket peer identity mismatch (fail closed)".into(),
            ));
        }
        let mut stream = stream;
        stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
        stream.set_write_timeout(Some(Duration::from_secs(5))).ok();
        let payload = serde_json::to_vec(req).map_err(ObsidianError::Serde)?;
        write_frame(&mut stream, &payload).map_err(ObsidianError::Io)?;
        let resp_bytes = read_frame(&mut stream).map_err(ObsidianError::Io)?;
        let resp: EngineResponse =
            serde_json::from_slice(&resp_bytes).map_err(ObsidianError::Serde)?;
        Ok(resp)
    }

    fn unwrap_ok(resp: EngineResponse) -> Result<()> {
        match resp {
            EngineResponse::Ok => Ok(()),
            EngineResponse::Error { message, .. } => Err(ObsidianError::Internal(message)),
            _ => Err(ObsidianError::Internal("unexpected engine response".into())),
        }
    }

    // --- Delegated operations ---
    pub fn status(&self) -> Result<NetworkStatusInfo> {
        match self.rpc(&EngineRequest::Status)? {
            EngineResponse::Status(s) => Ok(s),
            EngineResponse::Error { message, .. } => Err(ObsidianError::Internal(message)),
            _ => Err(ObsidianError::Internal("unexpected".into())),
        }
    }
    pub fn diagnostics(&self) -> Result<EngineDiagnosticsInfo> {
        match self.rpc(&EngineRequest::Diagnostics)? {
            EngineResponse::Diagnostics(d) => Ok(d),
            EngineResponse::Error { message, .. } => Err(ObsidianError::Internal(message)),
            _ => Err(ObsidianError::Internal("unexpected".into())),
        }
    }
    pub fn compatibility(&self) -> Result<Vec<FeatureSupport>> {
        match self.rpc(&EngineRequest::Compatibility)? {
            EngineResponse::Compatibility(v) => Ok(v),
            EngineResponse::Error { message, .. } => Err(ObsidianError::Internal(message)),
            _ => Err(ObsidianError::Internal("unexpected".into())),
        }
    }
    pub fn profile_list(&self) -> Result<Vec<ProfileInfo>> {
        match self.rpc(&EngineRequest::ProfileList)? {
            EngineResponse::ProfileList(v) => Ok(v),
            EngineResponse::Error { message, .. } => Err(ObsidianError::Internal(message)),
            _ => Err(ObsidianError::Internal("unexpected".into())),
        }
    }
    pub fn profile_import(&self, name: &str, content: &str) -> Result<ProfileInfo> {
        match self.rpc(&EngineRequest::ProfileImport {
            name: name.to_string(),
            content: content.to_string(),
        })? {
            EngineResponse::Profile(p) => Ok(p),
            EngineResponse::Error { message, .. } => Err(ObsidianError::Internal(message)),
            _ => Err(ObsidianError::Internal("unexpected".into())),
        }
    }
    pub fn profile_import_url(&self, name: &str, url: &str) -> Result<ProfileInfo> {
        match self.rpc(&EngineRequest::ProfileImportUrl {
            name: name.to_string(),
            url: url.to_string(),
        })? {
            EngineResponse::Profile(p) => Ok(p),
            EngineResponse::Error { message, .. } => Err(ObsidianError::Internal(message)),
            _ => Err(ObsidianError::Internal("unexpected".into())),
        }
    }
    pub fn profile_export(&self, id: &str) -> Result<String> {
        match self.rpc(&EngineRequest::ProfileExport { id: id.to_string() })? {
            EngineResponse::ProfileContent(s) => Ok(s),
            EngineResponse::Error { message, .. } => Err(ObsidianError::Internal(message)),
            _ => Err(ObsidianError::Internal("unexpected".into())),
        }
    }
    pub fn profile_show(&self, id: &str) -> Result<ProfileInfo> {
        match self.rpc(&EngineRequest::ProfileShow { id: id.to_string() })? {
            EngineResponse::Profile(p) => Ok(p),
            EngineResponse::Error { message, .. } => Err(ObsidianError::Internal(message)),
            _ => Err(ObsidianError::Internal("unexpected".into())),
        }
    }
    pub fn profile_use(&self, id: &str) -> Result<()> {
        Self::unwrap_ok(self.rpc(&EngineRequest::ProfileUse { id: id.to_string() })?)
    }
    pub fn profile_update(&self, id: &str) -> Result<()> {
        Self::unwrap_ok(self.rpc(&EngineRequest::ProfileUpdate { id: id.to_string() })?)
    }
    pub fn profile_delete(&self, id: &str) -> Result<()> {
        Self::unwrap_ok(self.rpc(&EngineRequest::ProfileDelete { id: id.to_string() })?)
    }
    pub fn proxy_list(&self) -> Result<Vec<ProxyInfo>> {
        match self.rpc(&EngineRequest::ProxyList)? {
            EngineResponse::ProxyList(v) => Ok(v),
            EngineResponse::Error { message, .. } => Err(ObsidianError::Internal(message)),
            _ => Err(ObsidianError::Internal("unexpected".into())),
        }
    }
    pub fn proxy_select(&self, group: &str, proxy: &str) -> Result<()> {
        Self::unwrap_ok(self.rpc(&EngineRequest::ProxySelect {
            group: group.to_string(),
            proxy: proxy.to_string(),
        })?)
    }
    pub fn group_list(&self) -> Result<Vec<ProxyGroupInfo>> {
        match self.rpc(&EngineRequest::GroupList)? {
            EngineResponse::GroupList(v) => Ok(v),
            EngineResponse::Error { message, .. } => Err(ObsidianError::Internal(message)),
            _ => Err(ObsidianError::Internal("unexpected".into())),
        }
    }
    pub fn group_select(&self, group: &str, proxy: &str) -> Result<()> {
        Self::unwrap_ok(self.rpc(&EngineRequest::GroupSelect {
            group: group.to_string(),
            proxy: proxy.to_string(),
        })?)
    }
    pub fn routing_rules(&self) -> Result<Vec<RoutingRuleInfo>> {
        match self.rpc(&EngineRequest::RoutingRulesList)? {
            EngineResponse::RoutingRules(v) => Ok(v),
            EngineResponse::Error { message, .. } => Err(ObsidianError::Internal(message)),
            _ => Err(ObsidianError::Internal("unexpected".into())),
        }
    }
    pub fn provider_list(&self) -> Result<Vec<ProviderInfo>> {
        match self.rpc(&EngineRequest::ProviderList)? {
            EngineResponse::ProviderList(v) => Ok(v),
            EngineResponse::Error { message, .. } => Err(ObsidianError::Internal(message)),
            _ => Err(ObsidianError::Internal("unexpected".into())),
        }
    }
    pub fn provider_update(&self, name: &str) -> Result<()> {
        Self::unwrap_ok(self.rpc(&EngineRequest::ProviderUpdate {
            name: name.to_string(),
        })?)
    }
    pub fn dns_status(&self) -> Result<DnsInfo> {
        match self.rpc(&EngineRequest::DnsStatus)? {
            EngineResponse::Dns(d) => Ok(d),
            EngineResponse::Error { message, .. } => Err(ObsidianError::Internal(message)),
            _ => Err(ObsidianError::Internal("unexpected".into())),
        }
    }
    pub fn tun_status(&self) -> Result<TunInfo> {
        match self.rpc(&EngineRequest::TunStatus)? {
            EngineResponse::Tun(t) => Ok(t),
            EngineResponse::Error { message, .. } => Err(ObsidianError::Internal(message)),
            _ => Err(ObsidianError::Internal("unexpected".into())),
        }
    }
    pub fn connection_diagnostics(&self) -> Result<ConnectionDiagnosticsInfo> {
        match self.rpc(&EngineRequest::ConnectionDiagnostics)? {
            EngineResponse::ConnectionDiagnostics(c) => Ok(c),
            EngineResponse::Error { message, .. } => Err(ObsidianError::Internal(message)),
            _ => Err(ObsidianError::Internal("unexpected".into())),
        }
    }
    pub fn profile_validate(&self, content: &str) -> Result<(bool, String)> {
        match self.rpc(&EngineRequest::ProfileValidate {
            content: content.to_string(),
        })? {
            EngineResponse::Validation { valid, message } => Ok((valid, message)),
            EngineResponse::Error { message, .. } => Ok((false, message)),
            _ => Ok((false, "unexpected".into())),
        }
    }
    pub fn proxy_test(&self, proxy: &str, url: Option<&str>) -> Result<IpcResponse> {
        Ok(
            match self.rpc(&EngineRequest::ProxyTest {
                proxy: proxy.to_string(),
                url: url.map(str::to_string),
            })? {
                EngineResponse::ProxyTest {
                    proxy,
                    latency_ms,
                    healthy,
                    message,
                } => IpcResponse::ProxyTest {
                    proxy,
                    latency_ms,
                    healthy,
                    message,
                },
                EngineResponse::Error { message, .. } => IpcResponse::Error {
                    code: "ENGINE".into(),
                    message,
                },
                _ => IpcResponse::Error {
                    code: "ENGINE".into(),
                    message: "unexpected".into(),
                },
            },
        )
    }
    pub fn proxy_latency(&self, proxy: &str, url: Option<&str>) -> Result<IpcResponse> {
        self.proxy_test(proxy, url)
    }
    pub fn proxy_group_show(&self, group: &str) -> Result<ProxyGroupInfo> {
        match self.rpc(&EngineRequest::ProxyGroupShow {
            group: group.to_string(),
        })? {
            EngineResponse::ProxyGroup(v) => Ok(v),
            EngineResponse::Error { message, .. } => Err(ObsidianError::Internal(message)),
            _ => Err(ObsidianError::Internal("unexpected".into())),
        }
    }
    pub fn proxy_group_test(&self, group: &str, url: Option<&str>) -> Result<IpcResponse> {
        Ok(
            match self.rpc(&EngineRequest::ProxyGroupTest {
                group: group.to_string(),
                url: url.map(str::to_string),
            })? {
                EngineResponse::ProxyTest {
                    proxy,
                    latency_ms,
                    healthy,
                    message,
                } => IpcResponse::ProxyTest {
                    proxy,
                    latency_ms,
                    healthy,
                    message,
                },
                EngineResponse::Error { message, .. } => IpcResponse::Error {
                    code: "ENGINE".into(),
                    message,
                },
                _ => IpcResponse::Error {
                    code: "ENGINE".into(),
                    message: "unexpected".into(),
                },
            },
        )
    }
    pub fn routing_test(&self, destination: &str) -> Result<String> {
        match self.rpc(&EngineRequest::RoutingTest {
            destination: destination.to_string(),
        })? {
            EngineResponse::RoutingDecision(v) => Ok(v),
            EngineResponse::Error { message, .. } => Err(ObsidianError::Internal(message)),
            _ => Err(ObsidianError::Internal("unexpected".into())),
        }
    }
    pub fn routing_validate(&self) -> Result<IpcResponse> {
        match self.rpc(&EngineRequest::RoutingValidate)? {
            EngineResponse::Validation { valid, message } => {
                Ok(IpcResponse::Validation { valid, message })
            }
            EngineResponse::Error { message, .. } => Err(ObsidianError::Internal(message)),
            _ => Err(ObsidianError::Internal("unexpected".into())),
        }
    }
    pub fn dns_cache_clear(&self) -> Result<()> {
        Self::unwrap_ok(self.rpc(&EngineRequest::DnsCacheClear)?)
    }
    pub fn dns_test(&self, domain: &str) -> Result<String> {
        match self.rpc(&EngineRequest::DnsTest {
            domain: domain.to_string(),
        })? {
            EngineResponse::DnsTest(v) => Ok(v),
            EngineResponse::Error { message, .. } => Err(ObsidianError::Internal(message)),
            _ => Err(ObsidianError::Internal("unexpected".into())),
        }
    }
}
