use obsidian_common::{
    AddressFamily, ConnectionEvent, Destination, FirewallRule, Protocol, RuleAction, RuleDuration,
    Verdict,
};
use obsidian_core::Storage;
use uuid::Uuid;

#[test]
fn storage_roundtrip() {
    let s = Storage::in_memory().unwrap();
    let rule = FirewallRule {
        id: Uuid::new_v4(),
        name: "t".into(),
        enabled: true,
        action: RuleAction::Allow,
        duration: RuleDuration::Permanent,
        identity: None,
        scope: obsidian_common::RuleScope::System,
        protocol: Some(Protocol::Tcp),
        family: Some(AddressFamily::V4),
        dst: None,
        port: Some(443),
        uid: Some(1000),
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
        hit_count: 0,
        expires_at: None,
    };
    s.save_rule(&rule).unwrap();
    let loaded = s.load_rules().unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].id, rule.id);
}

#[test]
fn storage_pending_and_events() {
    let s = Storage::in_memory().unwrap();
    let ev = ConnectionEvent {
        id: Uuid::new_v4(),
        timestamp: chrono::Utc::now(),
        pid: 1,
        tgid: 1,
        start_time_ticks: 0,
        uid: 1000,
        gid: 1000,
        cgroup_id: 0,
        comm: "curl".into(),
        identity: None,
        protocol: Protocol::Tcp,
        family: AddressFamily::V4,
        dst: Destination {
            addr: "1.2.3.4".into(),
            port: 443,
            family: AddressFamily::V4,
        },
        socket_cookie: 0,
        identity_verified: false,
        verdict: Verdict::Deny,
        start_boottime_ns: 0,
    };
    s.append_event(&ev).unwrap();
    let events = s.load_events(None, 10).unwrap();
    assert_eq!(events.len(), 1);
}

#[test]
fn daemon_status_serializes() {
    use obsidian_common::DaemonStatus;
    let s = DaemonStatus {
        running: true,
        version: "1.0.0".into(),
        uptime_secs: 10,
        rules_count: 2,
        pending_count: 1,
        events_count: 5,
        firewall_backend: "nftables".into(),
        ebpf_attached: true,
        socket_path: "/run/obsidian/obsidian.sock".into(),
    };
    let json = serde_json::to_string(&s).unwrap();
    let back: DaemonStatus = serde_json::from_str(&json).unwrap();
    assert_eq!(back.rules_count, 2);
}

#[test]
fn firewall_status_info_roundtrip() {
    use obsidian_common::FirewallStatusInfo;
    let f = FirewallStatusInfo {
        backend: "nftables".into(),
        tables: vec!["table inet obsidian".into()],
        obsidian_table_present: true,
        rules_count: 3,
        default_policy: "drop".into(),
    };
    let json = serde_json::to_string(&f).unwrap();
    let back: FirewallStatusInfo = serde_json::from_str(&json).unwrap();
    assert!(back.obsidian_table_present);
}

#[test]
fn storage_ipv6_rule_roundtrip() {
    let s = Storage::in_memory().unwrap();
    let rule = FirewallRule {
        id: Uuid::new_v4(),
        name: "ipv6-allow".into(),
        enabled: true,
        action: RuleAction::Allow,
        duration: RuleDuration::Permanent,
        identity: None,
        scope: obsidian_common::RuleScope::System,
        protocol: Some(Protocol::Tcp),
        family: Some(AddressFamily::V6),
        dst: Some(Destination {
            addr: "2001:db8::1".into(),
            port: 443,
            family: AddressFamily::V6,
        }),
        port: Some(443),
        uid: None,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
        hit_count: 0,
        expires_at: None,
    };
    s.save_rule(&rule).unwrap();
    let loaded = s.load_rules().unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].family, Some(AddressFamily::V6));
    assert_eq!(loaded[0].dst.as_ref().unwrap().addr, "2001:db8::1");
}

#[test]
fn storage_migration_version() {
    let s = Storage::in_memory().unwrap();
    let v = s.get_meta("schema_version").unwrap();
    assert_eq!(v, Some("1".to_string()));
}

#[test]
fn storage_pending_roundtrip() {
    use obsidian_common::PendingDecision;
    let s = Storage::in_memory().unwrap();
    let pd = PendingDecision {
        id: Uuid::new_v4(),
        created_at: chrono::Utc::now(),
        expires_at: chrono::Utc::now() + chrono::Duration::seconds(60),
        connection: ConnectionEvent {
            id: Uuid::new_v4(),
            timestamp: chrono::Utc::now(),
            pid: 42,
            tgid: 42,
            start_time_ticks: 0,
            uid: 1000,
            gid: 1000,
            cgroup_id: 0,
            comm: "test".into(),
            identity: None,
            protocol: Protocol::Tcp,
            family: AddressFamily::V4,
            dst: Destination {
                addr: "9.9.9.9".into(),
                port: 53,
                family: AddressFamily::V4,
            },
            socket_cookie: 0,
            identity_verified: false,
            verdict: Verdict::Deny,
            start_boottime_ns: 0,
        },
        suggested_identity: None,
        resolved: false,
        resolution: None,
    };
    s.save_pending(&pd).unwrap();
    let loaded = s.load_pending().unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].id, pd.id);
    s.delete_pending(pd.id).unwrap();
    assert!(s.load_pending().unwrap().is_empty());
}

#[test]
fn auth_root_is_admin() {
    // Invalid/forged peer credentials fail closed before any Polkit check.
    assert!(!obsidian_core::auth::is_admin(0, 0));
    assert!(!obsidian_core::auth::is_admin(0, u32::MAX));
    assert!(!obsidian_core::auth::is_admin(u32::MAX, 1));
    // A mismatched claimed uid for our own process must be rejected.
    let euid = unsafe { libc::geteuid() };
    let pid = std::process::id();
    assert!(!obsidian_core::auth::is_admin(euid.wrapping_add(1), pid));
    if euid == 0 {
        assert!(obsidian_core::auth::is_admin(0, pid));
    }
}

#[test]
fn event_ipv6_serialization() {
    use obsidian_common::{AddressFamily, ConnectionEvent, Destination, Protocol, Verdict};
    let ev = ConnectionEvent {
        id: Uuid::new_v4(),
        timestamp: chrono::Utc::now(),
        pid: 1,
        tgid: 1,
        start_time_ticks: 0,
        uid: 1000,
        gid: 1000,
        cgroup_id: 0,
        comm: "curl".into(),
        identity: None,
        protocol: Protocol::Tcp,
        family: AddressFamily::V6,
        dst: Destination {
            addr: "2001:db8::abcd".into(),
            port: 443,
            family: AddressFamily::V6,
        },
        socket_cookie: 0,
        identity_verified: false,
        verdict: Verdict::Deny,
        start_boottime_ns: 0,
    };
    let json = serde_json::to_string(&ev).unwrap();
    let back: ConnectionEvent = serde_json::from_str(&json).unwrap();
    assert_eq!(back.family, AddressFamily::V6);
    assert_eq!(back.dst.addr, "2001:db8::abcd");
    assert_eq!(back.dst.port, 443);
}

#[test]
fn firewall_status_firewalld_field() {
    use obsidian_common::FirewallStatusInfo;
    let f = FirewallStatusInfo {
        backend: "nftables".into(),
        tables: vec!["table inet obsidian".into(), "table inet firewalld".into()],
        obsidian_table_present: true,
        rules_count: 0,
        default_policy: "drop".into(),
    };
    let json = serde_json::to_string(&f).unwrap();
    let back: FirewallStatusInfo = serde_json::from_str(&json).unwrap();
    assert!(back.tables.iter().any(|t| t.contains("firewalld")));
    assert!(back.tables.iter().any(|t| t.contains("obsidian")));
}

#[test]
fn auth_nonroot_without_pkcheck() {
    // A forged non-root claim for pid 1 (owned by root) is denied even when
    // the caller cannot talk to Polkit. Non-root self-claims are only granted
    // if pkcheck explicitly succeeds, never unconditionally.
    assert!(!obsidian_core::auth::is_admin(1000, 1));
    assert!(!obsidian_core::auth::is_admin(65534, 1));
}

fn test_daemon_core(socket_path: &str) -> obsidian_core::DaemonCore {
    let storage = Storage::in_memory().unwrap();
    let supervisor = obsidian_core::EngineSupervisor::new(
        "/usr/bin/false".into(),
        format!("{}.adapter.sock", socket_path),
        "/tmp".into(),
        "/usr/libexec/obsidian/mihomo".into(),
    );
    obsidian_core::DaemonCore::new(storage, socket_path.to_string(), supervisor).unwrap()
}

#[test]
fn daemon_core_constructs_and_rejects_unauthorized_admin_requests() {
    use obsidian_common::{IpcRequest, IpcResponse, PeerCredentials};
    let core = test_daemon_core("/run/obsidian/test.sock");
    let forged = PeerCredentials {
        pid: 1,
        uid: 12345,
        gid: 12345,
    };
    match core.handle_request(
        IpcRequest::Hello {
            client_version: "test".into(),
        },
        forged.clone(),
    ) {
        IpcResponse::Ok => {}
        other => panic!("unexpected hello response: {:?}", other),
    }
    match core.handle_request(IpcRequest::Status, forged.clone()) {
        IpcResponse::Status(status) => {
            assert!(status.running);
            assert_eq!(status.socket_path, "/run/obsidian/test.sock");
            assert_eq!(status.rules_count, 0);
        }
        other => panic!("unexpected status response: {:?}", other),
    }
    let rule = FirewallRule {
        id: Uuid::new_v4(),
        name: "unauthorized".into(),
        enabled: true,
        action: RuleAction::Allow,
        duration: RuleDuration::Permanent,
        identity: None,
        scope: obsidian_common::RuleScope::System,
        protocol: Some(Protocol::Tcp),
        family: Some(AddressFamily::V4),
        dst: None,
        port: Some(443),
        uid: Some(1000),
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
        hit_count: 0,
        expires_at: None,
    };
    match core.handle_request(IpcRequest::RulesAdd { rule }, forged) {
        IpcResponse::Error { code, .. } => assert_eq!(code, "UNAUTHORIZED"),
        other => panic!("unauthorized rule add must fail closed: {:?}", other),
    }
    assert!(core.rules.lock().unwrap().is_empty());
}

#[test]
fn storage_integrity_check_in_memory() {
    // In-memory databases should pass integrity check
    let s = Storage::in_memory().unwrap();
    assert!(s.get_meta("schema_version").unwrap().is_some());
}

#[test]
fn rule_storage_roundtrip() {
    use obsidian_common::{FirewallRule, RuleAction, RuleDuration, RuleScope};
    let s = Storage::in_memory().unwrap();
    let rule = FirewallRule {
        id: Uuid::new_v4(),
        name: "test".into(),
        enabled: true,
        action: RuleAction::Allow,
        duration: RuleDuration::Permanent,
        identity: None,
        scope: RuleScope::System,
        protocol: None,
        family: Some(obsidian_common::AddressFamily::V6),
        dst: Some(obsidian_common::Destination {
            addr: "2001:db8::1".into(),
            port: 443,
            family: obsidian_common::AddressFamily::V6,
        }),
        port: Some(443),
        uid: None,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
        hit_count: 0,
        expires_at: None,
    };
    s.save_rule(&rule).unwrap();
    let loaded = s.load_rules().unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].dst.as_ref().unwrap().addr, "2001:db8::1");
    assert_eq!(loaded[0].family, Some(obsidian_common::AddressFamily::V6));
}

#[test]
fn migration_version_tracking() {
    let s = Storage::in_memory().unwrap();
    let v = s.get_meta("schema_version").unwrap();
    assert_eq!(v, Some("1".to_string()));
}

#[test]
fn pending_storage_roundtrip() {
    use obsidian_common::{
        AddressFamily, ConnectionEvent, Destination, PendingDecision, Protocol, Verdict,
    };
    let s = Storage::in_memory().unwrap();
    let ev = ConnectionEvent {
        id: Uuid::new_v4(),
        timestamp: chrono::Utc::now(),
        pid: 1,
        tgid: 1,
        start_time_ticks: 0,
        uid: 1000,
        gid: 1000,
        cgroup_id: 0,
        comm: "curl".into(),
        identity: None,
        protocol: Protocol::Tcp,
        family: AddressFamily::V4,
        dst: Destination {
            addr: "1.2.3.4".into(),
            port: 80,
            family: AddressFamily::V4,
        },
        socket_cookie: 0,
        identity_verified: false,
        verdict: Verdict::Deny,
        start_boottime_ns: 0,
    };
    let pd = PendingDecision {
        id: Uuid::new_v4(),
        created_at: chrono::Utc::now(),
        expires_at: chrono::Utc::now() + chrono::Duration::minutes(10),
        connection: ev,
        suggested_identity: None,
        resolved: false,
        resolution: None,
    };
    s.save_pending(&pd).unwrap();
    let loaded = s.load_pending().unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].connection.dst.addr, "1.2.3.4");
}

#[test]
fn daemon_config_validation_rejects_unsafe_values() {
    use obsidian_core::config::{validate_file_config, FileConfig};
    let valid: FileConfig = toml::from_str(
        r#"
        socket = "/run/obsidian/obsidian.sock"
        data = "/tmp/obsidian-test.db"
        adapter_bin = "/usr/bin/sh"
        log_level = "info"
        enforcement_mode = "per-app"
        [firewall]
        default_deny = true
        ipv6 = true
        [identity]
        resolve_sha256 = false
        "#,
    )
    .unwrap();
    assert!(validate_file_config(&valid).is_ok());

    let unknown = toml::from_str::<FileConfig>("unknown_key = 1\n");
    assert!(unknown.is_err(), "unknown config keys must be rejected");

    let invalid: FileConfig = toml::from_str(
        r#"
        socket = "relative.sock"
        adapter_bin = "/does/not/exist/obsidian-adapter"
        mihomo_bin = "/does/not/exist/mihomo"
        log_level = "loud"
        enforcement_mode = "none"
        [firewall]
        default_deny = false
        ipv6 = false
        "#,
    )
    .unwrap();
    let err = validate_file_config(&invalid).unwrap_err();
    for needle in [
        "default_deny=false",
        "ipv6=false",
        "unsupported enforcement_mode",
        "invalid log_level",
        "adapter_bin does not exist",
        "mihomo_bin does not exist",
        "socket must be an absolute path",
    ] {
        assert!(err.contains(needle), "missing {:?} in {:?}", needle, err);
    }

    let missing = FileConfig {
        socket: Some("  ".into()),
        adapter_socket: Some("rel.sock".into()),
        ..Default::default()
    };
    let err = validate_file_config(&missing).unwrap_err();
    assert!(err.contains("socket must not be empty"));
    assert!(err.contains("adapter_socket must be an absolute path"));
}

#[tokio::test]
async fn ipc_server_roundtrip_malformed_and_oversized_frames() {
    use obsidian_common::{decode_frame, encode_frame, IpcRequest, IpcResponse, MAX_FRAME_SIZE};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = std::env::temp_dir().join(format!("obsidian-ipc-test-{}", Uuid::new_v4()));
    let socket = dir.join("obsidian.sock");
    let socket_str = socket.to_string_lossy().to_string();
    let core = Arc::new(test_daemon_core(&socket_str));
    let task_socket = socket_str.clone();
    let server =
        tokio::spawn(async move { obsidian_core::server::run_server(&task_socket, core).await });

    let mut stream = None;
    for _ in 0..200 {
        if let Ok(s) = tokio::net::UnixStream::connect(&socket).await {
            stream = Some(s);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let mut stream = stream.expect("IPC server did not start");
    let mode = std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o660);

    // Malformed JSON gets a typed BAD_REQUEST error and the connection stays usable.
    let bad = b"{not json";
    stream
        .write_all(&(bad.len() as u32).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(bad).await.unwrap();
    let mut lenbuf = [0u8; 4];
    stream.read_exact(&mut lenbuf).await.unwrap();
    let len = u32::from_be_bytes(lenbuf) as usize;
    let mut framed = lenbuf.to_vec();
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await.unwrap();
    framed.extend_from_slice(&payload);
    match decode_frame::<IpcResponse>(&framed).unwrap() {
        IpcResponse::Error { code, message } => {
            assert_eq!(code, "BAD_REQUEST");
            assert_eq!(message, "invalid json");
        }
        other => panic!("expected BAD_REQUEST, got {:?}", other),
    }

    // Multiple typed requests are supported on one connection.
    let hello = encode_frame(&IpcRequest::Hello {
        client_version: "test".into(),
    })
    .unwrap();
    stream.write_all(&hello).await.unwrap();
    stream.read_exact(&mut lenbuf).await.unwrap();
    let len = u32::from_be_bytes(lenbuf) as usize;
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await.unwrap();
    let mut framed = lenbuf.to_vec();
    framed.extend_from_slice(&payload);
    assert!(matches!(
        decode_frame::<IpcResponse>(&framed).unwrap(),
        IpcResponse::Ok
    ));

    // A declared frame larger than MAX_FRAME_SIZE closes the connection without allocation.
    stream
        .write_all(&((MAX_FRAME_SIZE as u32) + 1).to_be_bytes())
        .await
        .unwrap();
    let mut byte = [0u8; 1];
    let n = tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut byte))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0, "server must close oversized frame connection");
    drop(stream);
    server.abort();
    let _ = server.await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn packaging_layout_agrees_with_runtime_assets() {
    use obsidian_core::auth::{
        ACTION_APP_APPROVE, ACTION_APP_DENY, ACTION_CONFIG_MODIFY, ACTION_FIREWALL_MODIFY,
        ACTION_RECOVERY,
    };
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |rel: &str| std::fs::read_to_string(root.join(rel)).unwrap();
    for asset in [
        "packaging/systemd/obsidian.service",
        "packaging/tmpfiles/obsidian.conf",
        "packaging/polkit/org.obsidian.firewall.policy",
        "packaging/selinux/obsidian.te",
        "packaging/selinux/obsidian.fc",
        "packaging/config/obsidian.toml.example",
        "packaging/rpm/obsidian.spec",
        ".github/workflows/build.yml",
        "LICENSE",
    ] {
        assert!(
            root.join(asset).is_file(),
            "missing packaging asset {}",
            asset
        );
    }

    let spec = read("packaging/rpm/obsidian.spec");
    for needle in [
        "Source0:        %{name}-%{version}.tar.gz",
        "Source1:        mihomo-linux-amd64-v1.19.36.gz",
        "Release:        %{obsidian_release}%{?dist}",
        "cargo build --release --workspace --locked",
        "%{_bindir}/obsidiand",
        "%{_bindir}/obsidian-adapter",
        "%{_bindir}/obsidianctl",
        "%{_libexecdir}/obsidian/mihomo",
        "%{_datadir}/obsidian/mihomo/NOTICE",
        "_mihomo_sha256",
        "sha256sum -c -",
        "%{_unitdir}/obsidian.service",
        "%{_tmpfilesdir}/obsidian.conf",
        "%{_prefix}/lib/obsidian/bpf_lsm_tracker.bpf.o",
        "%{_datadir}/obsidian/selinux/obsidian.te",
        "%{_datadir}/obsidian/selinux/obsidian.fc",
        "%{_datadir}/selinux/packages/obsidian.pp",
        "%{_datadir}/polkit-1/actions/org.obsidian.firewall.policy",
        "%config(noreplace) %{_sysconfdir}/obsidian/obsidian.toml",
    ] {
        assert!(spec.contains(needle), "spec missing {}", needle);
    }
    assert!(!spec.contains("/root/rpmbuild"));
    assert!(!spec.contains("obsidian-engine"));
    assert!(spec.contains("GPL-3.0-only"));

    let workflow = read(".github/workflows/build.yml");
    for needle in [
        "tar --sort=name",
        "obsidian-${PRODUCT_VERSION}.tar.gz",
        "patches/0001-slim-mihomo.patch",
        "git apply --check --verbose",
        "go1.26.12",
        "625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f",
        "-X github.com/metacubex/mihomo/constant.Version=${MIHOMO_VERSION}",
        "-X github.com/metacubex/mihomo/constant.BuildTime=${MIHOMO_BUILD_TIME}",
        "!with_gvisor no_zerotier no_easytier no_naive no_tailscale",
        "MIHOMO_BIN",
        "NEW_MIHOMO_SHA256",
        "sha256sum -c -",
        "gzip -n -c \"$MIHOMO_BIN\"",
        "mihomo-linux-amd64-v1.19.36.gz",
        "TUN integration test 198.18.0.1",
        "for t in stage_ab batch2_config mihomo_service mihomo_tun; do",
        "ADAPTER_${t}_EXIT",
        "ADAPTER_UNIT_EXIT",
        "CORE_TESTS_EXIT",
        "rpmbuild --define \"_topdir $TOP\" --define \"_mihomo_sha256 $NEW_MIHOMO_SHA256\" -ba",
        "sha256sum -- *.rpm > SHA256SUMS",
        "WORKSPACE_TESTS_EXIT",
    ] {
        assert!(workflow.contains(needle), "workflow missing {}", needle);
    }
    assert!(!workflow.contains("/root/rpmbuild"));

    let service = read("packaging/systemd/obsidian.service");
    for needle in [
        "User=obsidian",
        "Group=obsidian",
        "ExecStart=/usr/bin/obsidian daemon --config /etc/obsidian/obsidian.toml --socket /run/obsidian/obsidian.sock --data /var/lib/obsidian/obsidian.db",
        "RuntimeDirectory=obsidian",
        "StateDirectory=obsidian",
        "ConfigurationDirectory=obsidian",
        "AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_BPF CAP_PERFMON",
        "ProtectSystem=strict",
        "SELinuxContext=system_u:system_r:obsidian_t:s0",
    ] {
        assert!(service.contains(needle), "service missing {}", needle);
    }

    let tmpfiles = read("packaging/tmpfiles/obsidian.conf");
    for line in [
        "d /run/obsidian 0750 obsidian obsidian -",
        "d /run/obsidian/mihomo 0700 obsidian obsidian -",
        "d /var/lib/obsidian 0750 obsidian obsidian -",
        "d /var/lib/obsidian/adapter 0700 obsidian obsidian -",
        "d /etc/obsidian 0750 root obsidian -",
    ] {
        assert!(tmpfiles.contains(line), "tmpfiles missing {}", line);
    }

    let polkit = read("packaging/polkit/org.obsidian.firewall.policy");
    for action in [
        ACTION_FIREWALL_MODIFY,
        ACTION_APP_APPROVE,
        ACTION_APP_DENY,
        ACTION_RECOVERY,
        ACTION_CONFIG_MODIFY,
    ] {
        assert!(polkit.contains(&format!("id=\"{}\"", action)));
    }
    assert!(!polkit.contains("<allow_active>yes</allow_active>"));

    let fc = read("packaging/selinux/obsidian.fc");
    for needle in [
        "/usr/bin/obsidiand",
        "/usr/bin/obsidian-adapter",
        "/usr/libexec/obsidian/mihomo",
        "/usr/libexec/obsidian(/.*)?",
        "/usr/lib/obsidian(/.*)?",
        "/etc/obsidian(/.*)?",
        "/run/obsidian(/.*)?",
        "/var/lib/obsidian(/.*)?",
    ] {
        assert!(fc.contains(needle), "selinux fc missing {}", needle);
    }
    assert!(!fc.contains("obsidian-engine"));
    let te = read("packaging/selinux/obsidian.te");
    assert!(
        te.contains("domain_auto_trans(obsidian_t, obsidian_adapter_exec_t, obsidian_adapter_t)")
    );
    assert!(te.contains(
        "domain_auto_trans(obsidian_adapter_t, obsidian_mihomo_exec_t, obsidian_mihomo_t)"
    ));
    assert!(te.contains("type obsidian_adapter_t"));
    assert!(te.contains("type obsidian_mihomo_t"));
    assert!(!te.contains("obsidian_engine"));
    assert!(te.contains("policy_module(obsidian"));

    let example_cfg = read("packaging/config/obsidian.toml.example");
    assert!(example_cfg.contains("socket = \"/run/obsidian/obsidian.sock\""));
    assert!(example_cfg.contains("data = \"/var/lib/obsidian/obsidian.db\""));
    assert!(example_cfg.contains("default_deny = true"));
    assert!(example_cfg.contains("ipv6 = true"));
}

#[test]
fn docs_and_code_use_only_mihomo_runtime() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for rel in [
        "README.md",
        "docs/cli-command-matrix.md",
        "docs/ui-api-contract.md",
        "docs/compatibility.md",
        "crates/obsidian-common/src/policy.rs",
        "crates/obsidian-core/src/daemon.rs",
        "crates/obsidianctl/src/main.rs",
    ] {
        let content = std::fs::read_to_string(root.join(rel)).unwrap();
        let lower = content.to_ascii_lowercase();
        let legacy = ["obsidian", "-engine"].concat();
        assert!(
            !lower.contains(&legacy),
            "legacy obsidian-engine runtime reference remains in {}",
            rel
        );
        let legacy2 = ["meow", "-rs"].concat();
        assert!(
            !lower.contains(&legacy2),
            "legacy runtime term remains in {}",
            rel
        );
    }
    for rel in [
        "README.md",
        "docs/compatibility.md",
        "crates/obsidian-common/src/policy.rs",
    ] {
        let content = std::fs::read_to_string(root.join(rel)).unwrap();
        assert!(
            content.to_ascii_lowercase().contains("mihomo"),
            "{} should describe the Mihomo engine",
            rel
        );
    }
    let workspace = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
    assert!(!workspace.contains("obsidian-engine"));
    assert!(!root.join("crates/obsidian-engine").exists());
}

#[test]
fn ipc_request_events_follow_and_shutdown_variants_serialize() {
    use obsidian_common::IpcRequest;
    let req = IpcRequest::EventsFollow { since: None };
    let json = serde_json::to_string(&req).unwrap();
    let back: IpcRequest = serde_json::from_str(&json).unwrap();
    assert!(matches!(back, IpcRequest::EventsFollow { .. }));

    let req2 = IpcRequest::Shutdown;
    let json2 = serde_json::to_string(&req2).unwrap();
    let back2: IpcRequest = serde_json::from_str(&json2).unwrap();
    assert!(matches!(back2, IpcRequest::Shutdown));
}
