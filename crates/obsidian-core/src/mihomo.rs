use obsidian_common::{MihomoStatus, ObsidianError, Result, MihomoHealthInfo, ProxyGroupInfo, ProviderInfo, DnsInfo, TunInfo};
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::Instant;

pub struct MihomoSupervisor {
    binary: String,
    config_path: String,
    controller_addr: String,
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
            controller_addr: "127.0.0.1:9090".to_string(),
            child: Mutex::new(None),
            restarts: Mutex::new(0),
            started_at: Mutex::new(None),
            last_error: Mutex::new(None),
        }
    }

    pub fn config_path(&self) -> &str {
        &self.config_path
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
            version: self.version(),
            restarts: *self.restarts.lock().unwrap(),
            last_error: self.last_error.lock().unwrap().clone(),
        }
    }

    pub fn version(&self) -> Option<String> {
        // Try external controller first
        if let Ok(v) = self.http_get("/version") {
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(&v) {
                if let Some(ver) = json.get("version").and_then(|x| x.as_str()) {
                    return Some(ver.to_string());
                }
            }
        }
        // Fall back to binary --version
        Command::new(&self.binary)
            .arg("-v")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
    }

    pub fn generate_config(&self, _listen_port: u16) -> Result<String> {
        let cfg = r#"mixed-port: 7890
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

    pub fn controller_reachable(&self) -> bool {
        self.http_get("/version").is_ok()
    }

    pub fn validate_config(&self) -> Result<bool> {
        // Check file exists and is readable YAML-ish
        let path = std::path::Path::new(&self.config_path);
        if !path.exists() {
            return Ok(false);
        }
        let content = std::fs::read_to_string(path).map_err(ObsidianError::Io)?;
        // Basic validation: must contain external-controller
        Ok(content.contains("external-controller"))
    }

    pub fn proxy_groups(&self) -> Result<Vec<ProxyGroupInfo>> {
        let body = self.http_get("/proxies")?;
        let json: serde_json::Value = serde_json::from_str(&body)
            .map_err(|e| ObsidianError::Internal(e.to_string()))?;
        let mut out = Vec::new();
        if let Some(proxies) = json.get("proxies").and_then(|x| x.as_object()) {
            for (name, info) in proxies {
                // Only include groups (those with "all" array)
                if let Some(all) = info.get("all").and_then(|x| x.as_array()) {
                    let group_type = info.get("type").and_then(|x| x.as_str()).unwrap_or("unknown").to_string();
                    let now = info.get("now").and_then(|x| x.as_str()).map(|s| s.to_string());
                    let proxies: Vec<String> = all.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect();
                    out.push(ProxyGroupInfo {
                        name: name.clone(),
                        group_type,
                        now,
                        proxies,
                    });
                }
            }
        }
        Ok(out)
    }

    pub fn select_proxy(&self, group: &str, proxy: &str) -> Result<()> {
        let url = format!("/proxies/{}", group);
        let body = serde_json::json!({ "name": proxy }).to_string();
        self.http_put(&url, &body)?;
        Ok(())
    }

    pub fn providers(&self) -> Result<Vec<ProviderInfo>> {
        let body = self.http_get("/providers/proxies")?;
        let json: serde_json::Value = serde_json::from_str(&body)
            .map_err(|e| ObsidianError::Internal(e.to_string()))?;
        let mut out = Vec::new();
        if let Some(providers) = json.get("providers").and_then(|x| x.as_object()) {
            for (name, info) in providers {
                let ptype = info.get("type").and_then(|x| x.as_str()).unwrap_or("unknown").to_string();
                let vehicle = info.get("vehicleType").and_then(|x| x.as_str()).unwrap_or("unknown").to_string();
                let updated = info.get("updatedAt").and_then(|x| x.as_str()).map(|s| s.to_string());
                out.push(ProviderInfo {
                    name: name.clone(),
                    provider_type: ptype,
                    vehicle_type: vehicle,
                    updated_at: updated,
                });
            }
        }
        Ok(out)
    }

    pub fn update_provider(&self, name: &str) -> Result<()> {
        let url = format!("/providers/proxies/{}", name);
        self.http_put(&url, "")?;
        Ok(())
    }

    pub fn dns_info(&self) -> Result<DnsInfo> {
        let body = self.http_get("/config")?;
        let json: serde_json::Value = serde_json::from_str(&body)
            .map_err(|e| ObsidianError::Internal(e.to_string()))?;
        let dns = json.get("dns");
        let enable = dns.and_then(|d| d.get("enable")).and_then(|x| x.as_bool()).unwrap_or(false);
        let listen = dns.and_then(|d| d.get("listen")).and_then(|x| x.as_str()).map(|s| s.to_string());
        let enhanced = dns.and_then(|d| d.get("enhanced-mode")).and_then(|x| x.as_str()).map(|s| s.to_string());
        let mut nameservers = Vec::new();
        if let Some(ns) = dns.and_then(|d| d.get("nameserver")).and_then(|x| x.as_array()) {
            for n in ns {
                if let Some(s) = n.as_str() {
                    nameservers.push(s.to_string());
                }
            }
        }
        Ok(DnsInfo {
            enable,
            listen,
            enhanced_mode: enhanced,
            nameservers,
        })
    }

    pub fn tun_info(&self) -> Result<TunInfo> {
        let body = self.http_get("/config")?;
        let json: serde_json::Value = serde_json::from_str(&body)
            .map_err(|e| ObsidianError::Internal(e.to_string()))?;
        let tun = json.get("tun");
        let enable = tun.and_then(|t| t.get("enable")).and_then(|x| x.as_bool()).unwrap_or(false);
        let stack = tun.and_then(|t| t.get("stack")).and_then(|x| x.as_str()).map(|s| s.to_string());
        let auto_route = tun.and_then(|t| t.get("auto-route")).and_then(|x| x.as_bool()).unwrap_or(false);
        let auto_redirect = tun.and_then(|t| t.get("auto-redirect")).and_then(|x| x.as_bool()).unwrap_or(false);
        Ok(TunInfo {
            enable,
            stack,
            auto_route,
            auto_redirect,
        })
    }

    // --- HTTP helpers for Mihomo external controller ---

    fn http_get(&self, path: &str) -> Result<String> {
        let addr = &self.controller_addr;
        let mut stream = std::net::TcpStream::connect_timeout(
            &addr.parse().map_err(|e| ObsidianError::Internal(format!("bad addr {}: {}", addr, e)))?,
            std::time::Duration::from_secs(3),
        )
        .map_err(|e| ObsidianError::Internal(format!("connect {}: {}", addr, e)))?;
        stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok();
        stream.set_write_timeout(Some(std::time::Duration::from_secs(3))).ok();
        let req = format!("GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", path, addr);
        stream.write_all(req.as_bytes()).map_err(ObsidianError::Io)?;
        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader.read_line(&mut status_line).map_err(ObsidianError::Io)?;
        // Read headers
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).map_err(ObsidianError::Io)?;
            if line == "\r\n" || line == "\n" || line.is_empty() {
                break;
            }
        }
        let mut body = String::new();
        // Limit response size to 1MB
        let mut buf = [0u8; 4096];
        let mut total = 0usize;
        loop {
            let n = reader.read(&mut buf).map_err(ObsidianError::Io)?;
            if n == 0 { break; }
            total += n;
            if total > 1_048_576 {
                return Err(ObsidianError::Internal("response too large".into()));
            }
            body.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        // Check status
        if !status_line.contains("200") {
            return Err(ObsidianError::Internal(format!("http status: {}", status_line.trim())));
        }
        Ok(body)
    }

    fn http_put(&self, path: &str, body: &str) -> Result<String> {
        let addr = &self.controller_addr;
        let mut stream = std::net::TcpStream::connect_timeout(
            &addr.parse().map_err(|e| ObsidianError::Internal(format!("bad addr {}: {}", addr, e)))?,
            std::time::Duration::from_secs(3),
        )
        .map_err(|e| ObsidianError::Internal(format!("connect {}: {}", addr, e)))?;
        stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok();
        stream.set_write_timeout(Some(std::time::Duration::from_secs(3))).ok();
        let req = format!(
            "PUT {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            path, addr, body.len(), body
        );
        stream.write_all(req.as_bytes()).map_err(ObsidianError::Io)?;
        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader.read_line(&mut status_line).map_err(ObsidianError::Io)?;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).map_err(ObsidianError::Io)?;
            if line == "\r\n" || line == "\n" || line.is_empty() {
                break;
            }
        }
        let mut resp_body = String::new();
        let mut buf = [0u8; 4096];
        let mut total = 0usize;
        loop {
            let n = reader.read(&mut buf).map_err(ObsidianError::Io)?;
            if n == 0 { break; }
            total += n;
            if total > 1_048_576 {
                return Err(ObsidianError::Internal("response too large".into()));
            }
            resp_body.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        if !status_line.contains("200") && !status_line.contains("204") {
            return Err(ObsidianError::Internal(format!("http status: {}", status_line.trim())));
        }
        Ok(resp_body)
    }
}

