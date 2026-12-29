use obsidian_engine::profile::ProfileManager;
use obsidian_engine::subscription::{fetch_subscription, is_global_ip};
use tempfile::tempdir;

#[tokio::test]
async fn subscription_rejects_loopback_ipv4() {
    let err = fetch_subscription("http://127.0.0.1/subscription.yaml")
        .await
        .unwrap_err();
    assert!(err.contains("refusing") || err.contains("forbidden"));
}

#[tokio::test]
async fn subscription_rejects_loopback_ipv6() {
    let err = fetch_subscription("http://[::1]/subscription.yaml")
        .await
        .unwrap_err();
    assert!(err.contains("refusing") || err.contains("forbidden"));
}

#[tokio::test]
async fn subscription_rejects_link_local_metadata() {
    let err = fetch_subscription("http://169.254.169.254/latest/meta-data/")
        .await
        .unwrap_err();
    assert!(err.contains("refusing") || err.contains("forbidden"));
}

#[tokio::test]
async fn subscription_rejects_localhost_hostname() {
    let err = fetch_subscription("http://localhost/subscription.yaml")
        .await
        .unwrap_err();
    assert!(err.contains("refusing") || err.contains("forbidden"));
}

#[tokio::test]
async fn subscription_rejects_private_and_embedded_credentials() {
    for url in [
        "http://10.0.0.1/sub.yaml",
        "http://172.16.0.1/sub.yaml",
        "http://192.168.1.1/sub.yaml",
        "http://100.64.0.1/sub.yaml",
        "http://[fc00::1]/sub.yaml",
        "http://[fe80::1]/sub.yaml",
        "http://[::ffff:127.0.0.1]/sub.yaml",
        "ftp://example.com/sub.yaml",
        "https://user:secret@example.com/sub.yaml",
    ] {
        let err = fetch_subscription(url).await.unwrap_err();
        assert!(
            err.contains("refusing")
                || err.contains("forbidden")
                || err.contains("invalid subscription scheme")
                || err.contains("embedded credentials"),
            "unexpected error for {}: {}",
            url,
            err
        );
    }
}

#[test]
fn subscription_global_ip_classification() {
    for ip in [
        "127.0.0.1",
        "0.0.0.0",
        "10.1.2.3",
        "100.64.0.1",
        "169.254.1.1",
        "172.16.0.1",
        "192.168.0.1",
        "192.0.2.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "::1",
        "::",
        "fc00::1",
        "fe80::1",
        "2001:db8::1",
        "ff02::1",
        "::ffff:10.0.0.1",
    ] {
        assert!(
            !is_global_ip(ip.parse().unwrap()),
            "{} must not be treated as globally routable",
            ip
        );
    }
    for ip in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
        assert!(
            is_global_ip(ip.parse().unwrap()),
            "{} must be treated as globally routable",
            ip
        );
    }
}

#[test]
fn profile_import_valid() {
    let dir = tempdir().unwrap();
    let mut pm = ProfileManager::new(dir.path().to_path_buf());
    let yaml = r#"
mode: rule
proxies:
  - name: direct-out
    type: direct
  - name: ss-out
    type: ss
    server: 192.0.2.20
    port: 8388
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: manual
    type: select
    proxies: [direct-out, ss-out]
rules:
  - DOMAIN-SUFFIX,example.org,manual
  - MATCH,direct-out
"#;
    let profile = pm.import("valid", yaml, "local").unwrap();
    assert_eq!(profile.name, "valid");
    assert_eq!(profile.config.proxies.len(), 2);
    assert_eq!(profile.config.proxies[1].proxy_type, "ss");
    assert_eq!(
        profile.config.proxy_groups[0].proxies,
        ["direct-out", "ss-out"]
    );
    assert_eq!(profile.config.rules.len(), 2);
    assert_eq!(profile.export_yaml(), yaml);
    assert!(pm.get(&profile.id).is_some());

    let info = profile.to_info();
    assert_eq!(info.proxies_count, 2);
    assert_eq!(info.groups_count, 1);
    assert_eq!(info.rules_count, 2);
}

#[test]
fn profile_import_url_redacts_credentials_in_info() {
    let dir = tempdir().unwrap();
    let mut pm = ProfileManager::new(dir.path().to_path_buf());
    let yaml = "mode: rule\n";
    let url = "https://alice:supersecret@example.com/sub?token=abc";
    let profile = pm.import_with_url("sub", yaml, url).unwrap();
    assert_eq!(profile.subscription_url.as_deref(), Some(url));
    let info = profile.to_info();
    let redacted = info.subscription_url.unwrap();
    assert_eq!(redacted, "https://example.com/<redacted>");
    assert!(!redacted.contains("alice"));
    assert!(!redacted.contains("supersecret"));
    assert!(!redacted.contains("token"));
}

#[test]
fn profile_update_is_transactional_and_cleans_up() {
    let dir = tempdir().unwrap();
    let mut pm = ProfileManager::new(dir.path().to_path_buf());
    let original = "mode: rule\nrules:\n  - DOMAIN,keep.example,DIRECT\n";
    let profile = pm.import("tx", original, "local").unwrap();
    let id = profile.id.clone();
    assert!(pm.update_from_yaml(&id, "not: [yaml").is_err());
    assert!(pm.update_from_yaml(&id, "bogus: true\n").is_err());
    assert_eq!(pm.get(&id).unwrap().export_yaml(), original);
    let p2 = pm.import("other", "mode: direct\n", "local").unwrap();
    let new_yaml = "mode: direct\n";
    pm.update_from_yaml(&id, new_yaml).unwrap();
    assert_eq!(pm.get(&id).unwrap().export_yaml(), new_yaml);
    assert_eq!(pm.get(&id).unwrap().update_history.len(), 1);
    pm.delete(&p2.id).unwrap();
    assert!(pm.get(&p2.id).is_none());
    pm.delete(&id).unwrap();
    assert!(pm.list().is_empty());
    let reloaded = ProfileManager::new(dir.path().to_path_buf());
    assert!(reloaded.list().is_empty());
    assert!(reloaded.load_error.is_none());
}

#[tokio::test]
async fn engine_profile_lifecycle_apply_rollback_and_cleanup() {
    use obsidian_common::{EngineRequest, EngineResponse};
    use obsidian_engine::engine::Engine;
    use std::sync::Arc;

    let dir = tempdir().unwrap();
    let engine = Arc::new(Engine::new(dir.path().join("data")));
    engine.register_self();

    let profile_a = r#"
mode: rule
proxies:
  - name: out-a
    type: direct
rules:
  - DOMAIN-SUFFIX,alpha.example,out-a
  - MATCH,DIRECT
"#;
    let resp = engine
        .handle(EngineRequest::ProfileImport {
            name: "a".into(),
            content: profile_a.into(),
        })
        .await;
    let id_a = match resp {
        EngineResponse::Profile(p) => p.id,
        other => panic!("unexpected import response: {:?}", other),
    };
    assert!(matches!(
        engine
            .handle(EngineRequest::ProfileUse { id: id_a.clone() })
            .await,
        EngineResponse::Ok
    ));
    assert_eq!(
        engine.active_profile().map(|p| p.id).as_deref(),
        Some(id_a.as_str())
    );
    match engine.handle(EngineRequest::ProxyList).await {
        EngineResponse::ProxyList(list) => {
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].name, "out-a");
        }
        other => panic!("unexpected proxy list: {:?}", other),
    }
    match engine.handle(EngineRequest::RoutingRulesList).await {
        EngineResponse::RoutingRules(rules) => assert_eq!(rules.len(), 2),
        other => panic!("unexpected rules list: {:?}", other),
    }

    // Occupy a TCP port so applying profile B fails during preflight binding.
    let blocker = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied = blocker.local_addr().unwrap().port();
    let profile_b = format!(
        "mode: rule\nport: {}\nproxies:\n  - name: out-b\n    type: direct\nrules:\n  - MATCH,out-b\n",
        occupied
    );
    let resp = engine
        .handle(EngineRequest::ProfileImport {
            name: "b".into(),
            content: profile_b,
        })
        .await;
    let id_b = match resp {
        EngineResponse::Profile(p) => p.id,
        other => panic!("unexpected import B response: {:?}", other),
    };
    match engine
        .handle(EngineRequest::ProfileUse { id: id_b.clone() })
        .await
    {
        EngineResponse::Error { code, message } => {
            assert_eq!(code, "APPLY");
            assert!(message.contains("bind"), "unexpected error: {}", message);
        }
        other => panic!("profile B apply must fail, got {:?}", other),
    }
    // Rollback: A must still be active and its runtime rules intact.
    assert_eq!(
        engine.active_profile().map(|p| p.id).as_deref(),
        Some(id_a.as_str())
    );
    match engine.handle(EngineRequest::ProxyList).await {
        EngineResponse::ProxyList(list) => {
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].name, "out-a");
        }
        other => panic!("unexpected proxy list after rollback: {:?}", other),
    }

    // Deleting the active profile stops services and clears runtime state.
    assert!(matches!(
        engine
            .handle(EngineRequest::ProfileDelete { id: id_a.clone() })
            .await,
        EngineResponse::Ok
    ));
    assert!(engine.active_profile().is_none());
    match engine.handle(EngineRequest::ProxyList).await {
        EngineResponse::ProxyList(list) => assert!(list.is_empty()),
        other => panic!("unexpected proxy list after delete: {:?}", other),
    }
    engine.stop_services().await;
    drop(blocker);
}

#[tokio::test]
async fn engine_dns_test_reports_missing_nameservers_without_blocking() {
    use obsidian_common::{EngineRequest, EngineResponse};
    use obsidian_engine::engine::Engine;
    let dir = tempdir().unwrap();
    let engine = Engine::new(dir.path().join("data"));
    match engine
        .handle(EngineRequest::DnsTest {
            domain: "example.com".into(),
        })
        .await
    {
        EngineResponse::Error { code, message } => {
            assert_eq!(code, "DNS");
            assert!(message.contains("no nameservers configured"), "{}", message);
        }
        other => panic!("unexpected dns test response: {:?}", other),
    }
}
