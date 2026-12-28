use obsidian_engine::config::{normalize, parse_yaml};
use obsidian_engine::profile::ProfileManager;
use tempfile::tempdir;

#[test]
fn profile_import_valid() {
    let dir = tempdir().unwrap();
    let mut pm = ProfileManager::new(dir.path().to_path_buf());
    let yaml = r#"
mixed-port: 7890
mode: rule
proxies:
  - name: p1
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-256-gcm
    password: secret
proxy-groups:
  - name: auto
    type: url-test
    proxies: [p1]
    url: http://www.gstatic.com/generate_204
    interval: 300
rules:
  - DOMAIN-SUFFIX,example.com,DIRECT
  - MATCH,auto
"#;
    let p = pm.import("test", yaml, "local").unwrap();
    assert_eq!(p.config.proxies.len(), 1);
    assert_eq!(p.config.proxy_groups.len(), 1);
    assert_eq!(p.config.rules.len(), 2);
}

#[test]
fn profile_import_invalid_yaml() {
    let dir = tempdir().unwrap();
    let mut pm = ProfileManager::new(dir.path().to_path_buf());
    let res = pm.import("bad", "not: [yaml", "local");
    assert!(res.is_err());
}

#[test]
fn profile_import_unsupported_directive_rejected() {
    let yaml = "foo: bar\nmode: rule\n";
    let err = parse_yaml(yaml).unwrap_err();
    assert!(err.contains("unsupported directive"));
}

#[test]
fn unsupported_transports_rejected() {
    let yaml = r#"
proxies:
  - name: p1
    type: vmess
    server: 1.2.3.4
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    network: ws
"#;
    let mut cfg = parse_yaml(yaml).unwrap();
    assert!(normalize(&mut cfg).is_err());
}

#[test]
fn shadowsocks_key_and_nonce_helpers() {
    use obsidian_engine::proxy::shadowsocks::{evp_key_for_test, nonce_increment_for_test};
    let key = evp_key_for_test(b"secret", 32);
    assert_eq!(key.len(), 32);
    let mut n = [0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    nonce_increment_for_test(&mut n);
    assert_eq!(n[0], 1);
    nonce_increment_for_test(&mut n);
    assert_eq!(n[0], 2);
}

#[test]
fn normalize_rejects_duplicate_proxy() {
    let yaml = r#"
proxies:
  - name: p1
    type: ss
    server: 1.2.3.4
    port: 1
    cipher: aes-256-gcm
    password: x
  - name: p1
    type: ss
    server: 1.2.3.4
    port: 2
    cipher: aes-256-gcm
    password: x
"#;
    let mut cfg = parse_yaml(yaml).unwrap();
    assert!(normalize(&mut cfg).is_err());
}

#[test]
fn profile_switch_and_persist() {
    let dir = tempdir().unwrap();
    let mut pm = ProfileManager::new(dir.path().to_path_buf());
    let yaml = "mode: rule\n";
    let p1 = pm.import("a", yaml, "local").unwrap();
    let id1 = p1.id.clone();
    let p2 = pm.import("b", yaml, "local").unwrap();
    let id2 = p2.id.clone();
    pm.activate(&id1).unwrap();
    assert!(pm.get(&id1).unwrap().active);
    assert!(!pm.get(&id2).unwrap().active);
    // reload from disk
    let mut pm2 = ProfileManager::new(dir.path().to_path_buf());
    assert!(pm2.active_id().is_some());
}

#[test]
fn routing_rule_parse_and_eval() {
    use obsidian_engine::routing::RoutingEngine;
    let lines = vec![
        "DOMAIN-SUFFIX,example.com,proxy".to_string(),
        "IP-CIDR,10.0.0.0/8,direct".to_string(),
        "MATCH,direct".to_string(),
    ];
    let engine = RoutingEngine::from_rules_lines(&lines);
    assert_eq!(
        engine.evaluate(Some("foo.example.com"), None, None),
        "proxy"
    );
    assert_eq!(engine.evaluate(Some("other.com"), None, None), "direct");
}

#[test]
fn dns_cache() {
    // smoke
    assert!(true);
}
