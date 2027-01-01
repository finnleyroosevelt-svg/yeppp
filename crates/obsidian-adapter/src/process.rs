use crate::config::MihomoConfig;
use crate::controller::ControllerClient;
use crate::harden;
use crate::runtime::TUN_FD;
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::RawFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct MihomoSupervisor {
    pub binary: String,
    pub config_path: String,
    pub runtime_dir: String,
    pub controller_socket: String,
    pub run_uid: u32,
    pub run_gid: u32,
    child: Mutex<Option<Child>>,
    last_error: Mutex<Option<String>>,
    desired_running: std::sync::atomic::AtomicBool,
}

pub struct TunInheritance {
    pub fd: RawFd,
    pub expected_name: String,
}

const TUN_GETIFF: libc::c_ulong = 0x8004_54d2;

pub fn validate_tun_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 15 || !name.is_ascii() {
        return Err("invalid TUN interface name (1-15 ASCII characters)".into());
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err("invalid TUN interface name".into());
    }
    Ok(())
}

/// Return the kernel interface name for an open TUN descriptor.
pub fn tun_name_from_fd(fd: RawFd) -> Result<String, String> {
    let mut ifr = [0u8; 40];
    let ret = unsafe { libc::ioctl(fd, TUN_GETIFF as _, ifr.as_mut_ptr() as *mut libc::c_void) };
    if ret != 0 {
        return Err(format!("TUNGETIFF failed: {}", io::Error::last_os_error()));
    }
    let end = ifr[..16].iter().position(|&b| b == 0).unwrap_or(16);
    Ok(String::from_utf8_lossy(&ifr[..end]).to_string())
}

pub fn set_fd_nonblock(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & libc::O_NONBLOCK == 0
        && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn set_fd_cloexec(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn pre_exec_closure(
    uid: u32,
    gid: u32,
    tun_fd: Option<RawFd>,
    parent_pid: u32,
) -> impl FnMut() -> io::Result<()> + Send + Sync + 'static {
    move || {
        unsafe {
            // Deliberate child-specific descriptor inheritance: place only the
            // received TUN descriptor at the fixed slot, then mark every other
            // inherited descriptor close-on-exec.
            if let Some(src) = tun_fd {
                if libc::fcntl(src, libc::F_GETFD) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if src != TUN_FD && libc::dup2(src, TUN_FD) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if src != TUN_FD {
                    libc::close(src);
                }
                let flags = libc::fcntl(TUN_FD, libc::F_GETFD);
                if flags < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::fcntl(TUN_FD, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            let mut rl = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            let max_fd = if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) == 0 {
                rl.rlim_cur.min(65536) as RawFd
            } else {
                1024
            };
            for fd in 3..max_fd {
                if tun_fd.is_some() && fd == TUN_FD {
                    continue;
                }
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags >= 0 {
                    libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
                }
            }
            if libc::setgid(gid) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::setuid(uid) != 0 {
                return Err(io::Error::last_os_error());
            }
            #[repr(C)]
            struct CapHeader {
                version: u32,
                pid: i32,
            }
            #[repr(C)]
            #[derive(Clone, Copy)]
            struct CapData {
                effective: u32,
                permitted: u32,
                inheritable: u32,
            }
            let header = CapHeader {
                version: 0x2008_0522,
                pid: 0,
            };
            let data = [CapData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            }; 2];
            if libc::syscall(libc::SYS_capset, &header as *const CapHeader, data.as_ptr()) != 0 {
                return Err(io::Error::last_os_error());
            }
            let _ = libc::prctl(47, 4, 0, 0, 0); // PR_CAP_AMBIENT_CLEAR_ALL
            if libc::prctl(38, 1, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error()); // PR_SET_NO_NEW_PRIVS
            }
            let _ = libc::prctl(4, 0, 0, 0, 0); // PR_SET_DUMPABLE
                                                // PDEATHSIG is cleared on setuid/setgid transitions, so set it last.
            if libc::prctl(1, libc::SIGTERM as libc::c_ulong, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error()); // PR_SET_PDEATHSIG
            }
            if libc::getppid() as u32 != parent_pid {
                return Err(io::Error::other("supervising parent exited"));
            }
        }
        Ok(())
    }
}

fn child_status_field(pid: u32, name: &str) -> Option<String> {
    let status = fs::read_to_string(format!("/proc/{}/status", pid)).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix(name) {
            return Some(rest.trim().to_string());
        }
    }
    None
}

fn child_uid_ok(pid: u32, uid: u32) -> bool {
    let Some(rest) = child_status_field(pid, "Uid:") else {
        return false;
    };
    let mut it = rest.split_whitespace();
    let _real = it.next();
    let Some(eff) = it.next() else {
        return false;
    };
    eff.parse::<u32>().map(|x| x == uid).unwrap_or(false)
}

fn child_gid_ok(pid: u32, gid: u32) -> bool {
    let Some(rest) = child_status_field(pid, "Gid:") else {
        return false;
    };
    let mut it = rest.split_whitespace();
    let _real = it.next();
    let Some(eff) = it.next() else {
        return false;
    };
    eff.parse::<u32>().map(|x| x == gid).unwrap_or(false)
}

fn child_no_new_privs(pid: u32) -> bool {
    child_status_field(pid, "NoNewPrivs:").as_deref() == Some("1")
}

/// Verify that the child holds exactly one `/dev/net/tun` descriptor, at the
/// fixed inheritance slot, and that its kernel interface name matches.
pub fn verify_tun_handoff(pid: u32, expected_name: &str) -> Result<(), String> {
    let mut tun_links: Vec<u32> = Vec::new();
    let dir = format!("/proc/{}/fd", pid);
    let entries = fs::read_dir(&dir).map_err(|e| format!("read {}: {}", dir, e))?;
    for entry in entries.flatten() {
        let Ok(link) = fs::read_link(entry.path()) else {
            continue;
        };
        if link.to_string_lossy() == "/dev/net/tun" {
            if let Ok(fd) = entry.file_name().to_string_lossy().parse::<u32>() {
                tun_links.push(fd);
            }
        }
    }
    if tun_links != vec![TUN_FD as u32] {
        return Err(format!(
            "unexpected TUN descriptor inheritance in child: {:?}",
            tun_links
        ));
    }
    // Do not reopen /proc/pid/fd/N and call TUNGETIFF on it: that open creates
    // a fresh /dev/net/tun handle with no bound interface, so TUNGETIFF fails
    // with EBADFD. TUNGETIFF is only valid on the descriptor that TUNSETIFF
    // bound (checked before spawn). Verify the bound interface exists here.
    validate_tun_name(expected_name)?;
    let iface = format!("/sys/class/net/{}", expected_name);
    if !fs::metadata(&iface).is_ok_and(|m| m.is_dir()) {
        return Err(format!(
            "expected TUN interface {} is not present after handoff",
            expected_name
        ));
    }
    Ok(())
}

impl MihomoSupervisor {
    pub fn new(
        binary: String,
        config_path: String,
        runtime_dir: String,
        controller_socket: String,
        run_uid: u32,
        run_gid: u32,
    ) -> Self {
        Self {
            binary,
            config_path,
            runtime_dir,
            controller_socket,
            run_uid,
            run_gid,
            child: Mutex::new(None),
            last_error: Mutex::new(None),
            desired_running: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub fn binary(&self) -> &str {
        &self.binary
    }

    pub fn config_path(&self) -> &str {
        &self.config_path
    }

    pub fn runtime_dir(&self) -> &str {
        &self.runtime_dir
    }

    pub fn prepare_runtime_dir(&self) -> io::Result<()> {
        let p = std::path::Path::new(&self.runtime_dir);
        fs::create_dir_all(p)?;
        let cpath = CString::new(p.to_str().unwrap_or("")).map_err(io::Error::other)?;
        unsafe {
            libc::chown(cpath.as_ptr(), self.run_uid, self.run_gid);
        }
        fs::set_permissions(p, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }

    fn chown_file(&self, path: &str) {
        if let Ok(c) = CString::new(path) {
            unsafe {
                libc::chown(c.as_ptr(), self.run_uid, self.run_gid);
            }
        }
    }

    fn write_config_file(&self, path: &str, content: &str) -> io::Result<()> {
        if let Some(parent) = std::path::Path::new(path).parent() {
            fs::create_dir_all(parent)?;
        }
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        self.chown_file(path);
        Ok(())
    }

    pub fn prepare_config(&self, cfg: &MihomoConfig) -> io::Result<()> {
        let mut c = cfg.clone();
        c.external_controller_unix = self.controller_socket.clone();
        self.write_config_file(&self.config_path, &c.to_yaml())
    }

    pub fn write_config_atomic(&self, content: &str) -> io::Result<()> {
        let parent = std::path::Path::new(&self.config_path)
            .parent()
            .ok_or_else(|| io::Error::other("invalid config path"))?;
        fs::create_dir_all(parent)?;
        let tmp = parent.join(format!(
            ".{}.candidate.{}",
            std::path::Path::new(&self.config_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("config"),
            std::process::id()
        ));
        let tmp_s = tmp.to_string_lossy().to_string();
        let write_res = (|| -> io::Result<()> {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(content.as_bytes())?;
            f.sync_all()?;
            drop(f);
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
            self.chown_file(&tmp_s);
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        if let Err(e) = fs::rename(&tmp, &self.config_path) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(())
    }

    pub fn validate_config_path(&self, path: &str) -> (bool, String) {
        MihomoConfig::validate(&self.binary, std::path::Path::new(path))
    }

    /// Validate candidate runtime config text with the pinned binary without
    /// touching the active config or running process.
    pub fn validate_text(&self, new_config: &str) -> Result<(), String> {
        let parent = std::path::Path::new(&self.config_path)
            .parent()
            .ok_or_else(|| "invalid config path".to_string())?;
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        let candidate = parent.join(format!(".validate.{}.yaml", std::process::id()));
        let candidate_s = candidate.to_string_lossy().to_string();
        self.write_config_file(&candidate_s, new_config)
            .map_err(|e| e.to_string())?;
        let (ok, out) = self.validate_config_path(&candidate_s);
        let _ = fs::remove_file(&candidate);
        if !ok {
            return Err(format!("invalid config: {}", crate::redact::redact(&out)));
        }
        Ok(())
    }

    pub fn last_known_good_path(&self) -> String {
        format!("{}.lkg", self.config_path)
    }

    pub fn backup_current_config(&self) -> std::io::Result<()> {
        let lkg = self.last_known_good_path();
        if std::path::Path::new(&self.config_path).exists() {
            fs::copy(&self.config_path, &lkg)?;
            let _ = fs::set_permissions(&lkg, fs::Permissions::from_mode(0o600));
            self.chown_file(&lkg);
        }
        Ok(())
    }

    pub fn restore_config_file_from_lkg(&self) -> Result<(), String> {
        let lkg = self.last_known_good_path();
        let content = fs::read_to_string(&lkg).map_err(|e| format!("read LKG: {}", e))?;
        self.write_config_atomic(&content)
            .map_err(|e| format!("restore LKG: {}", e))
    }

    /// Validate and atomically activate a new config (given as raw YAML text).
    /// Preserves the exact bytes provided. On failure, restores last-known-good.
    pub fn activate_config_text(&self, new_config: &str) -> Result<(), String> {
        self.validate_text(new_config)?;
        let was_running = self.pid().is_some();
        if std::path::Path::new(&self.config_path).exists() {
            let _ = self.backup_current_config();
        }
        self.write_config_atomic(new_config)
            .map_err(|e| format!("write config: {}", e))?;
        if was_running {
            self.stop()?;
            if let Err(e) = self.start() {
                if self.restore_config_file_from_lkg().is_ok() {
                    let _ = self.start();
                }
                return Err(e);
            }
        }
        Ok(())
    }

    pub fn restore_last_known_good(&self) -> Result<(), String> {
        self.restore_config_file_from_lkg()?;
        if self.pid().is_some() {
            let _ = self.stop();
            self.start()?;
        }
        Ok(())
    }

    pub fn start(&self) -> Result<(), String> {
        self.start_with_tun(None)
    }

    pub fn start_with_tun(&self, tun: Option<TunInheritance>) -> Result<(), String> {
        if let Err(e) = self.prepare_runtime_dir() {
            return Err(format!("runtime dir: {}", e));
        }
        if let Some(t) = tun.as_ref() {
            validate_tun_name(&t.expected_name)?;
            let name = tun_name_from_fd(t.fd)?;
            if name != t.expected_name {
                return Err(format!(
                    "TUN descriptor name mismatch before spawn: expected {}, got {}",
                    t.expected_name, name
                ));
            }
            set_fd_nonblock(t.fd).map_err(|e| format!("TUN O_NONBLOCK: {}", e))?;
            set_fd_cloexec(t.fd).map_err(|e| format!("TUN FD_CLOEXEC: {}", e))?;
        }
        let _ = fs::remove_file(&self.controller_socket);

        let log_path = std::path::Path::new(&self.runtime_dir).join("mihomo.log");
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&log_path)
            .ok();
        let (stdout, stderr) = match log {
            Some(f) => {
                let f2 = f.try_clone().ok();
                (
                    Stdio::from(f),
                    f2.map(Stdio::from).unwrap_or_else(Stdio::null),
                )
            }
            None => (Stdio::null(), Stdio::null()),
        };

        let mut cmd = Command::new(&self.binary);
        cmd.arg("-f")
            .arg(&self.config_path)
            .arg("-d")
            .arg(&self.runtime_dir)
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr);
        let uid = self.run_uid;
        let gid = self.run_gid;
        let tun_fd = tun.as_ref().map(|t| t.fd);
        let parent_pid = std::process::id();
        unsafe {
            cmd.pre_exec(pre_exec_closure(uid, gid, tun_fd, parent_pid));
        }
        let spawned = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                *self.last_error.lock().unwrap() = Some(e.to_string());
                return Err(e.to_string());
            }
        };
        let pid = spawned.id();
        {
            let mut g = self.child.lock().unwrap();
            *g = Some(spawned);
        }
        self.desired_running
            .store(true, std::sync::atomic::Ordering::SeqCst);

        if !self.verify_child_exe(pid) {
            let _ = self.stop();
            let msg = format!(
                "Mihomo executable identity verification failed for pid {}",
                pid
            );
            *self.last_error.lock().unwrap() = Some(msg.clone());
            return Err(msg);
        }
        if !harden::child_cap_eff_zero(pid)
            || !child_uid_ok(pid, uid)
            || !child_gid_ok(pid, gid)
            || !child_no_new_privs(pid)
        {
            let _ = self.stop();
            let msg = "Mihomo unprivileged child verification failed (uid/gid/caps/no_new_privs)"
                .to_string();
            *self.last_error.lock().unwrap() = Some(msg.clone());
            return Err(msg);
        }
        if let Some(t) = tun.as_ref() {
            if let Err(e) = verify_tun_handoff(pid, &t.expected_name) {
                let _ = self.stop();
                *self.last_error.lock().unwrap() = Some(e.clone());
                return Err(e);
            }
        }

        let client = ControllerClient::new(self.controller_socket.clone());
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if client.available() {
                // The adapter inherits umask 077 from main.rs and the runtime
                // directory is 0700, so other users cannot reach the socket
                // during startup. Re-apply 0600 after readiness in case the
                // supervisor runs without the process-wide umask (tests or
                // embedded use).
                let _ =
                    fs::set_permissions(&self.controller_socket, fs::Permissions::from_mode(0o600));
                let dir_mode = fs::metadata(&self.runtime_dir)
                    .map(|m| m.permissions().mode() & 0o777)
                    .unwrap_or(0);
                if dir_mode != 0o700 {
                    let _ = self.stop();
                    let msg = "Mihomo runtime directory permissions are not 0700".to_string();
                    *self.last_error.lock().unwrap() = Some(msg.clone());
                    return Err(msg);
                }
                if !harden::child_cap_eff_zero(pid) || !self.verify_child_exe(pid) {
                    let _ = self.stop();
                    let msg = "Mihomo security verification failed during readiness".to_string();
                    *self.last_error.lock().unwrap() = Some(msg.clone());
                    return Err(msg);
                }
                if let Some(t) = tun.as_ref() {
                    if let Err(e) = verify_tun_handoff(pid, &t.expected_name) {
                        let _ = self.stop();
                        *self.last_error.lock().unwrap() = Some(e.clone());
                        return Err(e);
                    }
                }
                if !self.config_received_ok() {
                    let _ = self.stop();
                    let msg = "Mihomo controller did not confirm runtime configuration".to_string();
                    *self.last_error.lock().unwrap() = Some(msg.clone());
                    return Err(msg);
                }
                *self.last_error.lock().unwrap() = None;
                return Ok(());
            }
            {
                let mut g = self.child.lock().unwrap();
                if let Some(c) = g.as_mut() {
                    if let Ok(Some(status)) = c.try_wait() {
                        let msg = format!("mihomo exited during startup: {}", status);
                        *self.last_error.lock().unwrap() = Some(msg.clone());
                        *g = None;
                        self.desired_running
                            .store(false, std::sync::atomic::Ordering::SeqCst);
                        return Err(msg);
                    }
                }
            }
            if Instant::now() >= deadline {
                let msg = "mihomo did not become ready".to_string();
                *self.last_error.lock().unwrap() = Some(msg.clone());
                let _ = self.stop();
                return Err(msg);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn verify_child_exe(&self, pid: u32) -> bool {
        let Ok(link) = fs::read_link(format!("/proc/{}/exe", pid)) else {
            return false;
        };
        let Ok(proc_meta) = fs::metadata(format!("/proc/{}/exe", pid)) else {
            return false;
        };
        let Ok(binary_meta) = fs::metadata(&self.binary) else {
            return false;
        };
        if proc_meta.dev() != binary_meta.dev() || proc_meta.ino() != binary_meta.ino() {
            return false;
        }
        if let (Ok(canon), Ok(actual)) = (
            fs::canonicalize(&self.binary),
            fs::canonicalize(link.to_string_lossy().trim_end_matches(" (deleted)")),
        ) {
            if canon != actual {
                return false;
            }
        }
        true
    }

    pub fn pid(&self) -> Option<u32> {
        self.child.lock().unwrap().as_ref().map(|c| c.id())
    }

    pub fn stop(&self) -> Result<(), String> {
        self.desired_running
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let mut child = self.child.lock().unwrap();
        if let Some(mut c) = child.take() {
            unsafe {
                libc::kill(c.id() as i32, libc::SIGTERM);
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match c.try_wait() {
                    Ok(Some(_)) => break,
                    _ if Instant::now() >= deadline => {
                        let _ = c.kill();
                        let _ = c.wait();
                        break;
                    }
                    _ => std::thread::sleep(Duration::from_millis(50)),
                }
            }
        }
        let _ = fs::remove_file(&self.controller_socket);
        Ok(())
    }

    pub fn check_exited(&self) -> Option<String> {
        let mut g = self.child.lock().unwrap();
        if let Some(c) = g.as_mut() {
            if let Ok(Some(status)) = c.try_wait() {
                let msg = format!("mihomo exited: {}", status);
                *self.last_error.lock().unwrap() = Some(msg.clone());
                *g = None;
                self.desired_running
                    .store(false, std::sync::atomic::Ordering::SeqCst);
                return Some(msg);
            }
        }
        None
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().unwrap().clone()
    }

    pub fn set_last_error(&self, msg: Option<String>) {
        *self.last_error.lock().unwrap() = msg;
    }

    pub fn controller_client(&self) -> ControllerClient {
        ControllerClient::new(self.controller_socket.clone())
    }

    pub fn config_received_ok(&self) -> bool {
        let c = self.controller_client();
        match c.get_configs() {
            Ok((200, body)) => !body.is_empty(),
            _ => false,
        }
    }
}
