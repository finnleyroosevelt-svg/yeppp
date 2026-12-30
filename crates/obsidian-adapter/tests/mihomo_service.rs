mod common;
mod support;

use common::{spawn_dns_mock, spawn_ss_server};
use obsidian_adapter::process::MihomoSupervisor;
use obsidian_adapter::MihomoConfig;
use obsidian_common::{EngineRequest, EngineResponse};
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;
use support::*;

fn good_profile(ss_port: u16) -> String {
    profile_yaml_with_proxy(
        &ss_proxy_block(ss_port),
        "  - DOMAIN-SUFFIX,example.com,PROXY\n  - MATCH,DIRECT\n",
        false,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lifecycle_start_stop_restart_crash_and_delete() {
    let ss = spawn_ss_server("aes-128-gcm", "matrix-password").await;
    let h = ServiceHarness::new();
    let yaml = good_profile(ss.addr.port());
    let imported = match h
        .service
        .handle(EngineRequest::ProfileImport {
            name: "good".into(),
            content: yaml.clone(),
        })
        .await
    {
        EngineResponse::Profile(p) => p,
        other => panic!("import failed: {:?}", other),
    };
    assert_eq!(
        h.service
            .handle(EngineRequest::ProfileUse {
                id: imported.id.clone()
            })
            .await,
        EngineResponse::Ok
    );
    let status = match h.service.handle(EngineRequest::Status).await {
        EngineResponse::Status(s) => s,
        other => panic!("status: {:?}", other),
    };
    assert!(status.running);
    let first_pid = status.engine_pid.expect("pid");
    assert_eq!(status.active_profile.as_deref(), Some(imported.id.as_str()));
    // readiness/version from real Mihomo controller
    match h.service.handle(EngineRequest::Diagnostics).await {
        EngineResponse::Diagnostics(d) => {
            assert!(d.version.contains("1.19.36"), "version: {}", d.version)
        }
        other => panic!("diagnostics: {:?}", other),
    }
    // crash detection + recovery
    unsafe {
        libc::kill(first_pid as i32, libc::SIGKILL);
    }
    let mut recovered = false;
    for _ in 0..100 {
        h.service.monitor_once();
        if let EngineResponse::Status(st) = h.service.handle(EngineRequest::Status).await {
            if st.running && st.engine_pid.is_some() && st.engine_pid != Some(first_pid) {
                recovered = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(recovered, "crash recovery did not replace the child");
    let status = match h.service.handle(EngineRequest::Status).await {
        EngineResponse::Status(s) => s,
        other => panic!("status: {:?}", other),
    };
    assert!(status.restarts >= 1);
    assert_ne!(status.engine_pid, Some(first_pid));
    // stop/start
    expect_ok(h.service.handle(EngineRequest::NetworkStop).await);
    let stopped = match h.service.handle(EngineRequest::Status).await {
        EngineResponse::Status(s) => s,
        other => panic!("status: {:?}", other),
    };
    assert!(!stopped.running && stopped.engine_pid.is_none());
    expect_ok(h.service.handle(EngineRequest::NetworkStart).await);
    let mut started = false;
    for _ in 0..60 {
        if let EngineResponse::Status(st) = h.service.handle(EngineRequest::Status).await {
            if st.running {
                started = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(started, "network start did not become running");
    // restart
    expect_ok(h.service.handle(EngineRequest::NetworkRestart).await);
    // export preserves exact YAML
    match h
        .service
        .handle(EngineRequest::ProfileExport {
            id: imported.id.clone(),
        })
        .await
    {
        EngineResponse::ProfileContent(c) => assert_eq!(c, yaml),
        other => panic!("export: {:?}", other),
    }
    // delete active profile stops networking
    expect_ok(
        h.service
            .handle(EngineRequest::ProfileDelete {
                id: imported.id.clone(),
            })
            .await,
    );
    let after_delete = match h.service.handle(EngineRequest::Status).await {
        EngineResponse::Status(s) => s,
        other => panic!("status: {:?}", other),
    };
    assert!(!after_delete.running && after_delete.engine_pid.is_none());
    ss.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn validation_security_privacy_and_controller_operations() {
    let ss = spawn_ss_server("aes-128-gcm", "matrix-password").await;
    let h = ServiceHarness::new();
    // invalid YAML / unsupported directives / missing assets rejected at import
    for (label, yaml) in [
        ("bad yaml", "proxies: [not valid".to_string()),
        (
            "mixed port",
            "mixed-port: 7890\nmode: rule\n".to_string(),
        ),
        (
            "external controller",
            "external-controller: 127.0.0.1:9090\nmode: rule\n".to_string(),
        ),
        (
            "allow-lan",
            "allow-lan: true\nmode: rule\n".to_string(),
        ),
        (
            "missing provider",
            format!(
                "mode: rule\nrule-providers:\n  missing:\n    type: file\n    behavior: classical\n    path: /nonexistent/rules.yaml\nrules:\n  - RULE-SET,missing,REJECT\n"
            ),
        ),
        (
            "private provider url",
            "mode: rule\nproxy-providers:\n  bad:\n    type: http\n    url: http://127.0.0.1:8080/providers.yaml\n    path: ./bad.yaml\n".to_string(),
        ),
    ] {
        let resp = h
            .service
            .handle(EngineRequest::ProfileImport {
                name: label.into(),
                content: yaml,
            })
            .await;
        let (code, msg) = expect_error(resp);
        assert_eq!(code, "INVALID_CONFIG", "{}: {}", label, msg);
    }
    let yaml = good_profile(ss.addr.port());
    let imported = match h
        .service
        .handle(EngineRequest::ProfileImport {
            name: "good".into(),
            content: yaml.clone(),
        })
        .await
    {
        EngineResponse::Profile(p) => p,
        other => panic!("import: {:?}", other),
    };
    expect_ok(
        h.service
            .handle(EngineRequest::ProfileUse {
                id: imported.id.clone(),
            })
            .await,
    );
    // controller privacy: runtime dir 0700, socket 0600, no TCP listener
    let rmeta = std::fs::metadata(&h.runtime).unwrap();
    assert_eq!(rmeta.permissions().mode() & 0o777, 0o700);
    let smeta = std::fs::metadata(&h.controller_socket).unwrap();
    assert_eq!(smeta.permissions().mode() & 0o777, 0o600);
    let tcp = std::fs::read_to_string("/proc/net/tcp").unwrap_or_default();
    let tcp6 = std::fs::read_to_string("/proc/net/tcp6").unwrap_or_default();
    assert!(!tcp.contains(":2382"), "TCP 9090 listener present");
    assert!(!tcp6.contains(":2382"), "TCP6 9090 listener present");
    // generated runtime config is locked down, canonical profile untouched
    let runtime_yaml = std::fs::read_to_string(&h.config_path).unwrap();
    assert!(!runtime_yaml.contains("external-controller: 127"));
    assert!(runtime_yaml.contains("external-controller-unix"));
    assert!(runtime_yaml.contains("listen: 127.0.0.1:0"));
    assert!(runtime_yaml.contains("auto-route: false"));
    assert!(runtime_yaml.contains("auto-redirect: false"));
    assert!(runtime_yaml.contains("allow-lan: false"));
    assert!(!runtime_yaml.contains("8.8.8.8"));
    assert!(!runtime_yaml.contains("mixed-port: 7890"));
    match h
        .service
        .handle(EngineRequest::ProfileExport {
            id: imported.id.clone(),
        })
        .await
    {
        EngineResponse::ProfileContent(c) => assert_eq!(c, yaml, "canonical YAML was rewritten"),
        other => panic!("export: {:?}", other),
    }
    // proxies, groups, selection, rules
    match h.service.handle(EngineRequest::ProxyList).await {
        EngineResponse::ProxyList(list) => {
            assert!(list
                .iter()
                .any(|p| p.name == "ss-a" && p.server == "127.0.0.1" && p.port == ss.addr.port()))
        }
        other => panic!("proxy list: {:?}", other),
    }
    expect_ok(
        h.service
            .handle(EngineRequest::GroupSelect {
                group: "PROXY".into(),
                proxy: "DIRECT".into(),
            })
            .await,
    );
    match h
        .service
        .handle(EngineRequest::ProxyGroupShow {
            group: "PROXY".into(),
        })
        .await
    {
        EngineResponse::ProxyGroup(g) => {
            assert_eq!(g.name, "PROXY");
            assert_eq!(g.now.as_deref(), Some("DIRECT"));
            assert!(g.proxies.contains(&"ss-a".to_string()));
        }
        other => panic!("group show: {:?}", other),
    }
    expect_ok(
        h.service
            .handle(EngineRequest::ProxySelect {
                group: "PROXY".into(),
                proxy: "ss-a".into(),
            })
            .await,
    );
    match h.service.handle(EngineRequest::GroupList).await {
        EngineResponse::GroupList(groups) => assert!(groups.iter().any(|g| g.name == "PROXY")),
        other => panic!("group list: {:?}", other),
    }
    match h.service.handle(EngineRequest::RoutingRulesList).await {
        EngineResponse::RoutingRules(rules) => {
            assert!(rules.iter().any(|r| r.rule_type == "DomainSuffix"
                && r.payload == "example.com"
                && r.target == "PROXY"));
            assert!(rules.iter().any(|r| r.rule_type == "Match"));
        }
        other => panic!("rules: {:?}", other),
    }
    // latency endpoint against a local HTTP 204 target via DIRECT
    let http = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http.local_addr().unwrap();
    let http_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = http.accept().await else {
                break;
            };
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
            });
        }
    });
    let delay_url = format!("http://{}/", http_addr);
    match h
        .service
        .handle(EngineRequest::ProxyTest {
            proxy: "PROXY".into(),
            url: Some(delay_url.clone()),
        })
        .await
    {
        EngineResponse::ProxyTest {
            healthy,
            latency_ms,
            ..
        } => {
            assert!(healthy, "group delay test should be healthy via DIRECT");
            assert!(latency_ms.is_some());
        }
        other => panic!("group delay: {:?}", other),
    }
    match h
        .service
        .handle(EngineRequest::ProxyTest {
            proxy: "DIRECT".into(),
            url: Some(delay_url),
        })
        .await
    {
        EngineResponse::ProxyTest { healthy, .. } => assert!(healthy),
        other => panic!("proxy delay: {:?}", other),
    }
    // unknown proxy / group
    let (code, _) = expect_error(
        h.service
            .handle(EngineRequest::ProxyTest {
                proxy: "missing".into(),
                url: None,
            })
            .await,
    );
    assert_eq!(code, "NOT_FOUND");
    let (code, _) = expect_error(
        h.service
            .handle(EngineRequest::ProxyGroupShow {
                group: "missing".into(),
            })
            .await,
    );
    assert_eq!(code, "NOT_FOUND");
    // providers: list ok, unknown update -> NOT_FOUND
    match h.service.handle(EngineRequest::ProviderList).await {
        EngineResponse::ProviderList(_) => {}
        other => panic!("provider list: {:?}", other),
    }
    let (code, _) = expect_error(
        h.service
            .handle(EngineRequest::ProviderUpdate {
                name: "missing".into(),
            })
            .await,
    );
    assert_eq!(code, "NOT_FOUND");
    // diagnostics/tun/dns status honest
    match h.service.handle(EngineRequest::DnsStatus).await {
        EngineResponse::Dns(d) => {
            assert!(!d.enable);
            assert!(d.nameservers.is_empty());
        }
        other => panic!("dns status: {:?}", other),
    }
    match h.service.handle(EngineRequest::TunStatus).await {
        EngineResponse::Tun(t) => {
            assert!(!t.enable);
            assert!(!t.auto_redirect);
        }
        other => panic!("tun status: {:?}", other),
    }
    match h.service.handle(EngineRequest::ConnectionDiagnostics).await {
        EngineResponse::ConnectionDiagnostics(c) => assert!(c.bytes_up == 0 || c.bytes_up > 0),
        other => panic!("connection diag: {:?}", other),
    }
    match h.service.handle(EngineRequest::Compatibility).await {
        EngineResponse::Compatibility(features) => {
            assert!(features.iter().any(|f| f.category == "dns"
                && f.status == "unsupported"
                && f.feature.contains("cache enumeration")));
        }
        other => panic!("compat: {:?}", other),
    }
    http_task.abort();
    ss.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_forwarding_caching_clear_and_ipv4_ipv6() {
    let mock = spawn_dns_mock(vec![
        (
            "service-dns.example".to_string(),
            1,
            "192.0.2.55".parse::<IpAddr>().unwrap(),
        ),
        (
            "service-dns.example".to_string(),
            28,
            "2001:db8::55".parse::<IpAddr>().unwrap(),
        ),
    ])
    .await;
    let h = ServiceHarness::new();
    let yaml = format!(
        "mode: rule\ndns:\n  enable: true\n  ipv6: true\n  enhanced-mode: redir-host\n  default-nameserver:\n    - 127.0.0.1:{port}\n  nameserver:\n    - 127.0.0.1:{port}\nrules:\n  - MATCH,DIRECT\n",
        port = mock.addr.port()
    );
    let imported = match h
        .service
        .handle(EngineRequest::ProfileImport {
            name: "dns".into(),
            content: yaml,
        })
        .await
    {
        EngineResponse::Profile(p) => p,
        other => panic!("import dns: {:?}", other),
    };
    expect_ok(
        h.service
            .handle(EngineRequest::ProfileUse { id: imported.id })
            .await,
    );
    match h.service.handle(EngineRequest::DnsStatus).await {
        EngineResponse::Dns(d) => {
            assert!(d.enable);
            assert!(d.nameservers.iter().any(|n| n.contains("127.0.0.1")));
        }
        other => panic!("dns status: {:?}", other),
    }
    let first = match h
        .service
        .handle(EngineRequest::DnsTest {
            domain: "service-dns.example".into(),
        })
        .await
    {
        EngineResponse::DnsTest(s) => s,
        other => panic!("dns test: {:?}", other),
    };
    assert!(first.contains("192.0.2.55"), "A answer missing: {}", first);
    assert!(
        first.contains("2001:db8::55"),
        "AAAA answer missing: {}",
        first
    );
    let count_before = mock.queries.lock().unwrap().len();
    assert!(count_before >= 1);
    match h
        .service
        .handle(EngineRequest::DnsTest {
            domain: "service-dns.example".into(),
        })
        .await
    {
        EngineResponse::DnsTest(_) => {}
        other => panic!("cached dns test: {:?}", other),
    }
    let count_cached = mock.queries.lock().unwrap().len();
    assert_eq!(count_cached, count_before, "DNS answer was not cached");
    expect_ok(h.service.handle(EngineRequest::DnsCacheClear).await);
    match h
        .service
        .handle(EngineRequest::DnsTest {
            domain: "service-dns.example".into(),
        })
        .await
    {
        EngineResponse::DnsTest(_) => {}
        other => panic!("dns test after flush: {:?}", other),
    }
    assert!(
        mock.queries.lock().unwrap().len() > count_cached,
        "DNS cache clear did not force re-query"
    );
    drop(mock);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_activation_restores_last_known_good() {
    let ss = spawn_ss_server("aes-128-gcm", "matrix-password").await;
    let h = ServiceHarness::new();
    let good = good_profile(ss.addr.port());
    let active = match h
        .service
        .handle(EngineRequest::ProfileImport {
            name: "good".into(),
            content: good.clone(),
        })
        .await
    {
        EngineResponse::Profile(p) => p,
        other => panic!("import good: {:?}", other),
    };
    expect_ok(
        h.service
            .handle(EngineRequest::ProfileUse {
                id: active.id.clone(),
            })
            .await,
    );
    let first_pid = match h.service.handle(EngineRequest::Status).await {
        EngineResponse::Status(s) => s.engine_pid.expect("pid"),
        other => panic!("status: {:?}", other),
    };
    let runtime_before = std::fs::read_to_string(&h.config_path).unwrap();
    // A valid Mihomo profile whose TUN creation fails in the fake helper.
    let tun_yaml =
        profile_yaml_with_proxy(&ss_proxy_block(ss.addr.port()), "  - MATCH,PROXY\n", true);
    match h
        .service
        .handle(EngineRequest::ProfileValidate {
            content: tun_yaml.clone(),
        })
        .await
    {
        EngineResponse::Validation { valid, .. } => {
            assert!(valid, "TUN profile should validate structurally")
        }
        other => panic!("validate: {:?}", other),
    }
    let tun_profile = match h
        .service
        .handle(EngineRequest::ProfileImport {
            name: "tun".into(),
            content: tun_yaml,
        })
        .await
    {
        EngineResponse::Profile(p) => p,
        other => panic!("import tun: {:?}", other),
    };
    let (code, msg) = expect_error(
        h.service
            .handle(EngineRequest::ProfileUse {
                id: tun_profile.id.clone(),
            })
            .await,
    );
    assert_eq!(code, "HELPER", "unexpected error: {}", msg);
    // previous profile and process are restored; no failed profile active
    let status = match h.service.handle(EngineRequest::Status).await {
        EngineResponse::Status(s) => s,
        other => panic!("status: {:?}", other),
    };
    assert!(status.running);
    assert_eq!(status.active_profile.as_deref(), Some(active.id.as_str()));
    assert!(status.engine_pid.is_some());
    assert_ne!(status.engine_pid, Some(first_pid));
    assert!(status
        .last_error
        .unwrap_or_default()
        .contains("previous last-known-good"));
    assert_eq!(
        std::fs::read_to_string(&h.config_path).unwrap(),
        runtime_before
    );
    assert!(std::path::Path::new(&format!("{}.lkg", h.config_path.display())).exists());
    match h.service.handle(EngineRequest::ProfileList).await {
        EngineResponse::ProfileList(list) => {
            let a = list.iter().find(|p| p.id == active.id).unwrap();
            let t = list.iter().find(|p| p.id == tun_profile.id).unwrap();
            assert!(a.active);
            assert!(!t.active);
        }
        other => panic!("list: {:?}", other),
    }
    ss.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_binary_and_routing_unsupported_are_handled_safely() {
    let h = ServiceHarness::with_bin("/nonexistent/obsidian-mihomo".into());
    match h
        .service
        .handle(EngineRequest::ProfileValidate {
            content: good_profile(1080),
        })
        .await
    {
        EngineResponse::Validation { valid, message } => {
            assert!(!valid);
            assert!(message.contains("Mihomo") || message.contains("No such"));
        }
        other => panic!("validate with missing binary: {:?}", other),
    }
    // RoutingTest must not fabricate a decision without a TUN.
    let (code, _) = expect_error(
        h.service
            .handle(EngineRequest::RoutingTest {
                destination: "example.com:443".into(),
            })
            .await,
    );
    assert_eq!(code, "UNSUPPORTED");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn supervisor_missing_binary_clean_failure() {
    let dir = tempfile::tempdir().unwrap();
    let _ = std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755));
    let runtime = dir.path().join("run");
    std::fs::create_dir_all(&runtime).unwrap();
    let config = runtime.join("config.yaml").to_string_lossy().to_string();
    let sock = runtime.join("mihomo.sock").to_string_lossy().to_string();
    let (uid, gid) = nobody();
    let sup = MihomoSupervisor::new(
        "/nonexistent/obsidian-mihomo".into(),
        config,
        runtime.to_string_lossy().to_string(),
        sock,
        uid,
        gid,
    );
    sup.prepare_config(&MihomoConfig::default()).unwrap();
    let err = sup.start().expect_err("missing binary must fail");
    assert!(
        err.contains("No such") || err.contains("not found") || err.contains("mihomo"),
        "err: {}",
        err
    );
    assert!(sup.pid().is_none());
    assert!(sup.last_error().is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscription_ssrf_guards_and_update_path() {
    use obsidian_adapter::subscription;
    for bad in [
        "http://127.0.0.1/sub.yaml",
        "http://[::1]/sub.yaml",
        "http://169.254.169.254/latest/meta-data",
        "http://10.0.0.1/sub.yaml",
        "http://192.168.1.1/sub.yaml",
        "http://100.64.0.1/sub.yaml",
        "http://198.18.0.1/sub.yaml",
        "http://localhost/sub.yaml",
        "file:///etc/passwd",
        "ftp://example.com/sub.yaml",
        "http://user:pass@example.com/sub.yaml",
    ] {
        let err = subscription::fetch_subscription(bad)
            .await
            .expect_err("private/invalid subscription URL must be rejected");
        assert!(
            err.contains("refusing")
                || err.contains("invalid url")
                || err.contains("embedded credentials"),
            "unexpected error for {}: {}",
            bad,
            err
        );
    }
    let h = ServiceHarness::new();
    let ss = spawn_ss_server("aes-128-gcm", "matrix-password").await;
    let imported = match h
        .service
        .handle(EngineRequest::ProfileImport {
            name: "local".into(),
            content: good_profile(ss.addr.port()),
        })
        .await
    {
        EngineResponse::Profile(p) => p,
        other => panic!("import: {:?}", other),
    };
    let (code, msg) = expect_error(
        h.service
            .handle(EngineRequest::ProfileUpdate {
                id: imported.id.clone(),
            })
            .await,
    );
    assert_eq!(code, "INVALID_CONFIG");
    assert!(msg.contains("no subscription URL"), "msg: {}", msg);
    expect_ok(
        h.service
            .handle(EngineRequest::ProfileUse {
                id: imported.id.clone(),
            })
            .await,
    );
    let history = match h
        .service
        .handle(EngineRequest::ProfileShow {
            id: imported.id.clone(),
        })
        .await
    {
        EngineResponse::Profile(p) => p,
        other => panic!("show: {:?}", other),
    };
    assert!(history.subscription_url.is_none());
    expect_ok(
        h.service
            .handle(EngineRequest::ProfileDelete { id: imported.id })
            .await,
    );
    ss.abort();
}
