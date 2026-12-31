#![allow(dead_code)]

use obsidian_adapter::service::AdapterService;
use obsidian_common::EngineResponse;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use tempfile::{tempdir, TempDir};

pub const MIHOMO_GZ_SHA: &str = "05b3d60ccfd828ce62f5b70e1e24f15b8e4cda312e4795d82775ed3ce0c0ffcf";
pub const MIHOMO_BIN_SHA: &str = "63e07c9ba9de49c6f5433bfeb4690a4b79e7542f1c8f50f14d708b3399fbeff9";
pub const MIHOMO_URL: &str =
    "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.36/mihomo-linux-amd64-v1.19.36.gz";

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
        if p.exists() && sha256_file(&p) == MIHOMO_BIN_SHA {
            return p;
        }
    }
    let cache = std::env::var("MIHOMO_CACHE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp/mihomo-v1.19.36-support"));
    if cache.exists() && sha256_file(&cache) == MIHOMO_BIN_SHA {
        return cache;
    }
    let gz = PathBuf::from(format!("{}.gz", cache.display()));
    let status = Command::new("curl")
        .args(["-fsSL", "-o"])
        .arg(&gz)
        .arg(MIHOMO_URL)
        .status()
        .expect("curl");
    assert!(status.success(), "mihomo download failed");
    assert_eq!(sha256_file(&gz), MIHOMO_GZ_SHA, "gz checksum mismatch");
    let tmpbin = PathBuf::from(format!("{}.tmp", cache.display()));
    let status = Command::new("bash")
        .arg("-c")
        .arg(format!(
            "gunzip -c '{}' > '{}'",
            gz.display(),
            tmpbin.display()
        ))
        .status()
        .expect("gunzip");
    assert!(status.success(), "gunzip failed");
    assert_eq!(
        sha256_file(&tmpbin),
        MIHOMO_BIN_SHA,
        "binary checksum mismatch"
    );
    let _ = std::fs::remove_file(&cache);
    std::fs::rename(&tmpbin, &cache).expect("rename");
    let _ = std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o755));
    cache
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
