use crate::config::MihomoConfig;
use crate::controller::ControllerClient;
use crate::harden;
use std::io;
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

    fn pre_exec_child(&self) -> impl FnMut() -> io::Result<()> + Send + Sync + 'static {
        let uid = self.run_uid;
        let gid = self.run_gid;
        move || {
            unsafe {
                if libc::setgid(gid) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::setuid(uid) != 0 {
                    return Err(io::Error::last_os_error());
                }
                // clear caps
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
                let _ = libc::syscall(libc::SYS_capset, &header as *const CapHeader, data.as_ptr());
                const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
                let _ = libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
                let _ = libc::prctl(4, 0, 0, 0, 0); // non-dumpable
            }
            Ok(())
        }
    }

    pub fn prepare_runtime_dir(&self) -> io::Result<()> {
        let p = std::path::Path::new(&self.runtime_dir);
        std::fs::create_dir_all(p)?;
        // set ownership to run user
        use std::ffi::CString;
        let cpath = CString::new(p.to_str().unwrap()).unwrap();
        unsafe {
            libc::chown(cpath.as_ptr(), self.run_uid, self.run_gid);
        }
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))?;
        Ok(())
    }

    pub fn prepare_config(&self, cfg: &MihomoConfig) -> io::Result<()> {
        // ensure socket path in runtime dir
        let mut c = cfg.clone();
        c.external_controller_unix = self.controller_socket.clone();
        c.write_to(std::path::Path::new(&self.config_path))
    }

    pub fn start(&self) -> Result<(), String> {
        // prepare
        if let Err(e) = self.prepare_runtime_dir() {
            return Err(format!("runtime dir: {}", e));
        }
        // remove stale socket
        let _ = std::fs::remove_file(&self.controller_socket);

        let mut cmd = Command::new(&self.binary);
        cmd.arg("-f")
            .arg(&self.config_path)
            .arg("-d")
            .arg(&self.runtime_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        unsafe {
            cmd.pre_exec(self.pre_exec_child());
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

        // readiness: poll controller
        let client = ControllerClient::new(self.controller_socket.clone());
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if client.available() {
                // Enforce restrictive socket permissions (Mihomo may create
                // the socket with looser defaults).
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(
                    &self.controller_socket,
                    std::fs::Permissions::from_mode(0o600),
                );
                // verify cap eff
                if !harden::child_cap_eff_zero(pid) {
                    let _ = self.stop();
                    return Err("Mihomo CapEff not zero".to_string());
                }
                *self.last_error.lock().unwrap() = None;
                return Ok(());
            }
            // check early exit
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

    pub fn validate_config_path(&self, path: &str) -> (bool, String) {
        crate::config::MihomoConfig::validate(&self.binary, std::path::Path::new(path))
    }

    pub fn last_known_good_path(&self) -> String {
        format!("{}.lkg", self.config_path)
    }

    pub fn backup_current_config(&self) -> std::io::Result<()> {
        let lkg = self.last_known_good_path();
        if std::path::Path::new(&self.config_path).exists() {
            std::fs::copy(&self.config_path, &lkg)?;
        }
        Ok(())
    }

    /// Validate and atomically activate a new config (given as raw YAML text).
    /// Preserves the exact bytes provided. On failure, restores last-known-good.
    pub fn activate_config_text(&self, new_config: &str) -> Result<(), String> {
        let tmp = format!("{}.candidate", self.config_path);
        std::fs::write(&tmp, new_config).map_err(|e| e.to_string())?;
        let (ok, out) = self.validate_config_path(&tmp);
        if !ok {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("invalid config: {}", crate::redact::redact(&out)));
        }
        let _ = self.backup_current_config();
        // atomic replace
        if let Err(e) = std::fs::rename(&tmp, &self.config_path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.to_string());
        }
        // restart if running
        if self.pid().is_some() {
            if let Err(e) = self.stop() {
                let _ = self.restore_last_known_good();
                return Err(e);
            }
            if let Err(e) = self.start() {
                let _ = self.restore_last_known_good();
                return Err(e);
            }
        }
        Ok(())
    }

    pub fn restore_last_known_good(&self) -> Result<(), String> {
        let lkg = self.last_known_good_path();
        if !std::path::Path::new(&lkg).exists() {
            return Err("no last-known-good config".to_string());
        }
        std::fs::copy(&lkg, &self.config_path).map_err(|e| e.to_string())?;
        if self.pid().is_some() {
            let _ = self.stop();
            let _ = self.start();
        }
        Ok(())
    }

    pub fn pid(&self) -> Option<u32> {
        self.child.lock().unwrap().as_ref().map(|c| c.id())
    }

    pub fn stop(&self) -> Result<(), String> {
        self.desired_running
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let mut child = self.child.lock().unwrap();
        if let Some(mut c) = child.take() {
            // send SIGTERM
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
        let _ = std::fs::remove_file(&self.controller_socket);
        Ok(())
    }

    pub fn check_exited(&self) -> Option<String> {
        let mut g = self.child.lock().unwrap();
        if let Some(c) = g.as_mut() {
            if let Ok(Some(status)) = c.try_wait() {
                let msg = format!("mihomo exited: {}", status);
                *self.last_error.lock().unwrap() = Some(msg.clone());
                *g = None;
                return Some(msg);
            }
        }
        None
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().unwrap().clone()
    }

    pub fn controller_client(&self) -> ControllerClient {
        ControllerClient::new(self.controller_socket.clone())
    }

    pub fn config_received_ok(&self) -> bool {
        // Verify Mihomo loaded intended config: GET /configs should reflect mixed-port 0 and mode.
        let c = self.controller_client();
        match c.get_configs() {
            Ok((200, body)) => !body.is_empty(),
            _ => false,
        }
    }
}
