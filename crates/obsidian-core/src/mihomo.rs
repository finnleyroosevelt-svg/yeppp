use obsidian_common::{MihomoStatus, ObsidianError, Result};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::Instant;

pub struct MihomoSupervisor {
    binary: String,
    config_path: String,
    child: Mutex<Option<Child>>,
    restarts: Mutex<u32>,
    started_at: Mutex<Option<Instant>>,
    last_error: Mutex<Option<String>>,
}

impl MihomoSupervisor {
    pub fn new(binary: String, config_path: String) -> Self {
        Self {
            binary,
            config_path,
            child: Mutex::new(None),
            restarts: Mutex::new(0),
            started_at: Mutex::new(None),
            last_error: Mutex::new(None),
        }
    }

    pub fn start(&self) -> Result<()> {
        let mut child = self.child.lock().unwrap();
        if child.is_some() {
            return Ok(());
        }
        match Command::new(&self.binary)
            .arg("-f")
            .arg(&self.config_path)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => {
                *child = Some(c);
                *self.started_at.lock().unwrap() = Some(Instant::now());
                Ok(())
            }
            Err(e) => {
                *self.last_error.lock().unwrap() = Some(e.to_string());
                Err(ObsidianError::Internal(e.to_string()))
            }
        }
    }

    pub fn stop(&self) -> Result<()> {
        let mut child = self.child.lock().unwrap();
        if let Some(mut c) = child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        Ok(())
    }

    pub fn restart(&self) -> Result<()> {
        self.stop()?;
        *self.restarts.lock().unwrap() += 1;
        self.start()
    }

    pub fn status(&self) -> MihomoStatus {
        let mut child = self.child.lock().unwrap();
        let running = if let Some(c) = child.as_mut() {
            match c.try_wait() {
                Ok(Some(_)) => {
                    // exited
                    child.take();
                    false
                }
                Ok(None) => true,
                Err(_) => false,
            }
        } else {
            false
        };
        MihomoStatus {
            running,
            pid: child.as_ref().map(|c| c.id()),
            version: None,
            restarts: *self.restarts.lock().unwrap(),
            last_error: self.last_error.lock().unwrap().clone(),
        }
    }

    pub fn generate_config(&self, _listen_port: u16) -> Result<String> {
        // Conservative: TUN disabled by default until verified. No auto-redirect.
        let cfg = r#"
mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
external-controller: 127.0.0.1:9090
dns:
  enable: true
  listen: 127.0.0.1:1053
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
tun:
  enable: false
  stack: gvisor
  auto-route: false
  auto-redirect: false
"#;
        Ok(cfg.to_string())
    }
}
