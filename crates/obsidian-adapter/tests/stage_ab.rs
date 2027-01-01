use obsidian_adapter::config::MihomoConfig;
use obsidian_adapter::harden;
use obsidian_adapter::process::MihomoSupervisor;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::tempdir;

// Pinned slim Mihomo v1.19.36 build produced by patches/0001-slim-mihomo.patch
// with Go 1.26.12 and -X Version/BuildTime metadata.
const MIHOMO_BIN_SHA: &str = "ef40e6f3dde0589422595189f9f476b08f04f963f6e14a495fa6942d947388e5";

fn sha256_file(p: &Path) -> String {
    let out = Command::new("sha256sum")
        .arg(p)
        .output()
        .expect("sha256sum");
    let s = String::from_utf8_lossy(&out.stdout);
    s.split_whitespace().next().unwrap_or("").to_string()
}

static MIHOMO_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn ensure_mihomo() -> PathBuf {
    let _guard = MIHOMO_LOCK.lock().unwrap();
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

fn nobody_uid_gid() -> (u32, u32) {
    // nobody is 65534 on Fedora
    (65534, 65534)
}

#[tokio::test]
async fn stage_a_start_stop_cap_config() {
    let bin = ensure_mihomo();
    let dir = tempdir().unwrap();
    let _ = std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755));
    let runtime_dir = dir.path().join("run");
    let config_path = runtime_dir.join("config.yaml");
    let socket_path = runtime_dir.join("mihomo.sock");
    let (uid, gid) = nobody_uid_gid();

    let cfg = MihomoConfig {
        external_controller_unix: socket_path.to_string_lossy().to_string(),
        ..Default::default()
    };
    let sup = MihomoSupervisor::new(
        bin.to_string_lossy().to_string(),
        config_path.to_string_lossy().to_string(),
        runtime_dir.to_string_lossy().to_string(),
        socket_path.to_string_lossy().to_string(),
        uid,
        gid,
    );
    sup.prepare_config(&cfg).unwrap();
    sup.start().expect("start failed");
    let pid = sup.pid().expect("no pid");
    assert!(harden::child_cap_eff_zero(pid), "CapEff not zero");
    assert!(
        sup.controller_client().available(),
        "controller not available"
    );
    assert!(sup.config_received_ok(), "config not received");
    // socket perms
    let meta = std::fs::metadata(&socket_path).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let rmeta = std::fs::metadata(&runtime_dir).unwrap();
    assert_eq!(rmeta.permissions().mode() & 0o777, 0o700);
    sup.stop().unwrap();
    assert!(!socket_path.exists(), "socket not removed");
    // process gone
    assert!(sup.check_exited().is_some() || sup.pid().is_none());
}

#[tokio::test]
async fn stage_a_exit_detection() {
    let bin = ensure_mihomo();
    let dir = tempdir().unwrap();
    let _ = std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755));
    let runtime_dir = dir.path().join("run");
    let config_path = runtime_dir.join("config.yaml");
    let socket_path = runtime_dir.join("mihomo.sock");
    let (uid, gid) = nobody_uid_gid();
    let sup = MihomoSupervisor::new(
        bin.to_string_lossy().to_string(),
        config_path.to_string_lossy().to_string(),
        runtime_dir.to_string_lossy().to_string(),
        socket_path.to_string_lossy().to_string(),
        uid,
        gid,
    );
    let c = MihomoConfig {
        external_controller_unix: socket_path.to_string_lossy().to_string(),
        ..Default::default()
    };
    sup.prepare_config(&c).unwrap();
    sup.start().expect("start");
    let pid = sup.pid().unwrap();
    // kill
    unsafe {
        libc::kill(pid as i32, libc::SIGKILL);
    }
    // wait for detection
    for _ in 0..50 {
        if sup.check_exited().is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(sup.check_exited().is_some() || sup.pid().is_none());
    sup.stop().ok();
}

#[tokio::test]
async fn stage_b_version_and_configs() {
    let bin = ensure_mihomo();
    let dir = tempdir().unwrap();
    let _ = std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755));
    let runtime_dir = dir.path().join("run");
    let config_path = runtime_dir.join("config.yaml");
    let socket_path = runtime_dir.join("mihomo.sock");
    let (uid, gid) = nobody_uid_gid();
    let sup = MihomoSupervisor::new(
        bin.to_string_lossy().to_string(),
        config_path.to_string_lossy().to_string(),
        runtime_dir.to_string_lossy().to_string(),
        socket_path.to_string_lossy().to_string(),
        uid,
        gid,
    );
    let cfg = MihomoConfig {
        external_controller_unix: socket_path.to_string_lossy().to_string(),
        ..Default::default()
    };
    sup.prepare_config(&cfg).unwrap();
    sup.start().expect("start");
    let client = sup.controller_client();
    let (status, body) = client.get_version().unwrap();
    assert_eq!(status, 200);
    assert!(body.contains("1.19.36"), "version body: {}", body);
    let (s2, body2) = client.get_configs().unwrap();
    assert_eq!(s2, 200);
    assert!(!body2.is_empty());
    sup.stop().unwrap();
}

#[tokio::test]
async fn stage_b_no_tcp_listener() {
    let bin = ensure_mihomo();
    let dir = tempdir().unwrap();
    let _ = std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755));
    let runtime_dir = dir.path().join("run");
    let config_path = runtime_dir.join("config.yaml");
    let socket_path = runtime_dir.join("mihomo.sock");
    let (uid, gid) = nobody_uid_gid();
    let sup = MihomoSupervisor::new(
        bin.to_string_lossy().to_string(),
        config_path.to_string_lossy().to_string(),
        runtime_dir.to_string_lossy().to_string(),
        socket_path.to_string_lossy().to_string(),
        uid,
        gid,
    );
    let cfg = MihomoConfig {
        external_controller_unix: socket_path.to_string_lossy().to_string(),
        ..Default::default()
    };
    sup.prepare_config(&cfg).unwrap();
    // config must not contain TCP external-controller
    let yaml = std::fs::read_to_string(&config_path).unwrap();
    assert!(
        !yaml.contains("external-controller: 127")
            && !yaml.contains("external-controller: 0.0.0.0")
    );
    // empty external-controller means no TCP listener
    sup.start().expect("start");
    // check no :9090 (0x2382) in /proc/net/tcp
    let tcp = std::fs::read_to_string("/proc/net/tcp").unwrap_or_default();
    let tcp6 = std::fs::read_to_string("/proc/net/tcp6").unwrap_or_default();
    assert!(!tcp.contains(":2382"), "TCP 9090 listening");
    assert!(!tcp6.contains(":2382"), "TCP6 9090 listening");
    sup.stop().unwrap();
}

#[tokio::test]
async fn stage_b_unauthorized_access() {
    let bin = ensure_mihomo();
    let dir = tempdir().unwrap();
    let _ = std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755));
    let runtime_dir = dir.path().join("run");
    let config_path = runtime_dir.join("config.yaml");
    let socket_path = runtime_dir.join("mihomo.sock");
    let (uid, gid) = nobody_uid_gid();
    let sup = MihomoSupervisor::new(
        bin.to_string_lossy().to_string(),
        config_path.to_string_lossy().to_string(),
        runtime_dir.to_string_lossy().to_string(),
        socket_path.to_string_lossy().to_string(),
        uid,
        gid,
    );
    let cfg = MihomoConfig {
        external_controller_unix: socket_path.to_string_lossy().to_string(),
        ..Default::default()
    };
    sup.prepare_config(&cfg).unwrap();
    sup.start().expect("start");
    // attempt connect as uid 1 (bin) should fail due to 0600/0700 perms
    let sock = socket_path.to_string_lossy().to_string();
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe {
            libc::setgid(1);
            libc::setuid(1);
        }
        use std::os::unix::net::UnixStream;
        let rc = match UnixStream::connect(&sock) {
            Ok(_) => 0,
            Err(_) => 1,
        };
        std::process::exit(rc);
    } else {
        let mut status: libc::c_int = 0;
        unsafe {
            libc::waitpid(pid, &mut status, 0);
        }
        assert_ne!(status, 0, "unauthorized access succeeded");
    }
    sup.stop().unwrap();
}

#[tokio::test]
async fn stage_b_socket_perms() {
    let bin = ensure_mihomo();
    let dir = tempdir().unwrap();
    let _ = std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755));
    let runtime_dir = dir.path().join("run");
    let config_path = runtime_dir.join("config.yaml");
    let socket_path = runtime_dir.join("mihomo.sock");
    let (uid, gid) = nobody_uid_gid();
    let sup = MihomoSupervisor::new(
        bin.to_string_lossy().to_string(),
        config_path.to_string_lossy().to_string(),
        runtime_dir.to_string_lossy().to_string(),
        socket_path.to_string_lossy().to_string(),
        uid,
        gid,
    );
    let cfg = MihomoConfig {
        external_controller_unix: socket_path.to_string_lossy().to_string(),
        ..Default::default()
    };
    sup.prepare_config(&cfg).unwrap();
    sup.start().expect("start");
    let meta = std::fs::metadata(&socket_path).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let rmeta = std::fs::metadata(&runtime_dir).unwrap();
    assert_eq!(rmeta.permissions().mode() & 0o777, 0o700);
    sup.stop().unwrap();
}
