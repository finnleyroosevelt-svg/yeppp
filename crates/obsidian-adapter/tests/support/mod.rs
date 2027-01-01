#![allow(dead_code)]

use obsidian_adapter::service::AdapterService;
use obsidian_common::EngineResponse;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use tempfile::{tempdir, TempDir};

// Pinned slim Mihomo v1.19.36 build produced by patches/0001-slim-mihomo.patch
// with Go 1.26.12 and -X Version/BuildTime metadata.
pub const MIHOMO_BIN_SHA: &str = "ef40e6f3dde0589422595189f9f476b08f04f963f6e14a495fa6942d947388e5";

fn sha256_file(p: &Path) -> String {
    let out = Command::new("sha256sum")
        .arg(p)
        .output()
        .expect("sha256sum");
    let s = String::from_utf8_lossy(&out.stdout);
    s.split_whitespace().next().unwrap_or("").to_string()
}

pub fn ensure_mihomo() -> PathBuf {
    if let Ok(v) = std::env::var("MIHOMO_BIN") {
        let p = PathBuf::from(v);
        assert!(p.exists(), "MIHOMO_BIN does not exist: {}", p.display());
        assert_eq!(
            sha256_file(&p),
            MIHOMO_BIN_SHA,
            "MIHOMO_BIN does not match the pinned slim Mihomo build: {}",
            p.display()
        );
        return p;
    }
    let cache = std::env::var("MIHOMO_CACHE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp/mihomo-v1.19.36-slim"));
    if cache.exists() && sha256_file(&cache) == MIHOMO_BIN_SHA {
        return cache;
    }
    panic!(
        "slim Mihomo v1.19.36 binary not found; set MIHOMO_BIN or place the pinned build (sha256 {}) at {}",
        MIHOMO_BIN_SHA,
        cache.display()
    );
}

pub fn nobody() -> (u32, u32) {
    (65534, 65534)
}

pub fn set_uid_gid(uid: u32, gid: u32) {
    unsafe {
        assert_eq!(libc::setgid(gid), 0, "setgid failed");
        assert_eq!(libc::setuid(uid), 0, "setuid failed");
    }
}

pub struct ServiceHarness {
    pub dir: TempDir,
    pub data: PathBuf,
    pub runtime: PathBuf,
    pub controller_socket: PathBuf,
    pub helper_socket: PathBuf,
    pub config_path: PathBuf,
    pub bin: PathBuf,
    pub service: Arc<AdapterService>,
    pub uid: u32,
    pub gid: u32,
}

impl ServiceHarness {
    pub fn new() -> Self {
        let bin = ensure_mihomo();
        Self::with_bin(bin)
    }

    pub fn with_bin(bin: PathBuf) -> Self {
        let dir = tempdir().unwrap();
        let _ = std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755));
        let data = dir.path().join("data");
        let runtime = dir.path().join("run");
        let controller_socket = runtime.join("mihomo.sock");
        let helper_socket = dir.path().join("helper.sock");
        let config_path = runtime.join("mihomo.yaml");
        let (uid, gid) = nobody();
        std::fs::create_dir_all(&runtime).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
        crate::common::spawn_fake_helper(&helper_socket);
        let service = Arc::new(
            AdapterService::new_with_run_user(
                data.clone(),
                bin.to_string_lossy().to_string(),
                helper_socket.to_string_lossy().to_string(),
                runtime.to_string_lossy().to_string(),
                controller_socket.to_string_lossy().to_string(),
                uid,
                gid,
            )
            .expect("service"),
        );
        Self {
            dir,
            data,
            runtime,
            controller_socket,
            helper_socket,
            config_path,
            bin,
            service,
            uid,
            gid,
        }
    }
}

impl Drop for ServiceHarness {
    fn drop(&mut self) {
        self.service.shutdown();
    }
}

pub async fn wait_until<F: Fn() -> bool>(timeout_ms: u64, f: F, label: &str) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
    loop {
        if f() {
            return;
        }
        if std::time::Instant::now() >= deadline {
            panic!("timed out waiting for {}", label);
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

pub fn expect_ok(resp: EngineResponse) {
    match resp {
        EngineResponse::Ok => {}
        other => panic!("expected Ok, got {:?}", other),
    }
}

pub fn expect_error(resp: EngineResponse) -> (String, String) {
    match resp {
        EngineResponse::Error { code, message } => (code, message),
        other => panic!("expected Error, got {:?}", other),
    }
}

pub fn profile_yaml_with_proxy(proxy_block: &str, rules: &str, tun_enabled: bool) -> String {
    let mut members = Vec::new();
    for (name, key) in [
        ("ss-a", "type: ss\n"),
        ("vl-a", "type: vless\n"),
        ("vm-a", "type: vmess\n"),
    ] {
        if proxy_block.contains(key) {
            members.push(name);
        }
    }
    members.push("DIRECT");
    let group = members
        .iter()
        .map(|m| format!("      - {}\n", m))
        .collect::<String>();
    format!(
        "mixed-port: 0\nallow-lan: false\nipv6: true\nmode: rule\nlog-level: warning\nproxies:\n{proxy_block}proxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n{group}rules:\n{rules}{tun_block}",
        tun_block = if tun_enabled {
            "tun:\n  enable: true\n  stack: system\n  auto-route: true\n  auto-redirect: false\n  device: obsittest0\n  mtu: 1500\n"
        } else {
            ""
        }
    )
}

pub fn ss_proxy_block(port: u16) -> String {
    format!(
        "  - name: ss-a\n    type: ss\n    server: 127.0.0.1\n    port: {}\n    cipher: aes-128-gcm\n    password: matrix-password\n    udp: true\n",
        port
    )
}

pub fn vl_proxy_block(port: u16, uuid: &str) -> String {
    format!(
        "  - name: vl-a\n    type: vless\n    server: 127.0.0.1\n    port: {}\n    uuid: {}\n    network: tcp\n    tls: false\n    udp: true\n    packet-encoding: packetaddr\n",
        port, uuid
    )
}

pub fn vm_proxy_block(port: u16, uuid: &str) -> String {
    format!(
        "  - name: vm-a\n    type: vmess\n    server: 127.0.0.1\n    port: {}\n    uuid: {}\n    alterId: 0\n    cipher: aes-128-gcm\n    network: tcp\n    tls: false\n    udp: true\n",
        port, uuid
    )
}
