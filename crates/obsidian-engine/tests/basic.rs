use obsidian_engine::config::{normalize, parse_yaml};
use obsidian_engine::dns::DnsResolver;
use obsidian_engine::profile::ProfileManager;
use obsidian_engine::routing::RoutingEngine;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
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
    assert_eq!(p.config.proxies[0].server, "1.2.3.4");
    assert_eq!(p.config.proxies[0].port, 8388);
    assert_eq!(p.config.proxy_groups.len(), 1);
    assert_eq!(p.config.proxy_groups[0].group_type, "url-test");
    assert_eq!(p.config.rules.len(), 2);
    assert_eq!(p.export_yaml(), yaml);
    let routing = RoutingEngine::from_rules_lines(&p.config.rules);
    assert_eq!(
        routing.evaluate(Some("www.example.com"), None, None),
        "DIRECT"
    );
    assert_eq!(routing.evaluate(Some("other.test"), None, None), "auto");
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
    let err = normalize(&mut cfg).unwrap_err();
    assert!(err.contains("unsupported transport network ws"));
}

#[test]
fn shadowsocks_key_and_nonce_helpers() {
    use obsidian_engine::proxy::shadowsocks::{evp_key_for_test, nonce_increment_for_test};
    let key = evp_key_for_test(b"secret", 32);
    assert_eq!(key.len(), 32);
    assert_eq!(
        hex::encode(&key),
        "5ebe2294ecd0e0f08eab7690d2a6ee6926ae5cc854e36b6bdfca366848dea6bb"
    );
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
    let err = normalize(&mut cfg).unwrap_err();
    assert!(err.contains("duplicate proxy name: p1"));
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
    let pm2 = ProfileManager::new(dir.path().to_path_buf());
    assert_eq!(pm2.active_id().as_deref(), Some(id1.as_str()));
    pm.activate(&id2).unwrap();
    assert!(pm.get(&id2).unwrap().active);
    assert!(!pm.get(&id1).unwrap().active);
    pm.delete(&id2).unwrap();
    assert!(pm.active_id().is_none());
    assert!(pm.get(&id2).is_none());
    assert!(!dir.path().join(format!("{}.json", id2)).exists());
}

#[test]
fn profile_store_fails_closed_on_corrupt_file() {
    let dir = tempdir().unwrap();
    std::fs::write(dir.path().join("broken.json"), "{ not json").unwrap();
    let mut pm = ProfileManager::new(dir.path().to_path_buf());
    assert!(pm.load_error.is_some());
    assert!(pm.import("a", "mode: rule\n", "local").is_err());
}

#[test]
fn routing_rule_parse_and_eval() {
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
fn routing_precedence_and_rule_types() {
    use obsidian_engine::routing::RouteQuery;
    let lines: Vec<String> = [
        "DOMAIN,exact.example,exact",
        "DOMAIN-SUFFIX,example.com,suffix",
        "DOMAIN-KEYWORD,tracker,keyword",
        "DOMAIN-REGEX,^ads[0-9]+\\.net$,regex",
        "IP-CIDR,10.0.0.0/8,cidr4,no-resolve",
        "IP-CIDR6,2001:db8::/32,cidr6,no-resolve",
        "SRC-PORT,1000-2000,srcport",
        "DST-PORT,443,https",
        "PROCESS-NAME,curl,proc",
        "MATCH,DIRECT",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let engine = RoutingEngine::from_rules_lines(&lines);

    // First-match precedence and domain-suffix label boundary.
    assert_eq!(engine.evaluate(Some("exact.example"), None, None), "exact");
    assert_eq!(engine.evaluate(Some("a.example.com"), None, None), "suffix");
    assert_eq!(engine.evaluate(Some("example.com"), None, None), "suffix");
    assert_eq!(
        engine.evaluate(Some("badexample.com"), None, None),
        "DIRECT"
    );
    assert_eq!(
        engine.evaluate(Some("cdn-tracker.test"), None, None),
        "keyword"
    );
    assert_eq!(engine.evaluate(Some("ads12.net"), None, None), "regex");
    assert_eq!(engine.evaluate(Some("adsx.net"), None, None), "DIRECT");

    // IPv4 and IPv6 CIDRs.
    let v4: IpAddr = "10.20.30.40".parse().unwrap();
    let v6: IpAddr = "2001:db8::1".parse().unwrap();
    let outside_v6: IpAddr = "2001:db9::1".parse().unwrap();
    assert_eq!(engine.evaluate(None, Some(v4), None), "cidr4");
    assert_eq!(engine.evaluate(None, Some(v6), None), "cidr6");
    assert_eq!(engine.evaluate(None, Some(outside_v6), None), "DIRECT");

    // Port ranges and process name.
    let q = RouteQuery {
        domain: None,
        ip: None,
        src_port: Some(1500),
        dst_port: Some(80),
        process_name: Some("curl"),
    };
    assert_eq!(engine.evaluate_query(&q), "srcport");
    let q = RouteQuery {
        domain: None,
        ip: None,
        src_port: Some(999),
        dst_port: Some(443),
        process_name: Some("curl"),
    };
    assert_eq!(engine.evaluate_query(&q), "https");
    let q = RouteQuery {
        domain: None,
        ip: None,
        src_port: Some(999),
        dst_port: Some(80),
        process_name: Some("curl"),
    };
    assert_eq!(engine.evaluate_query(&q), "proc");
    let q = RouteQuery {
        domain: None,
        ip: None,
        src_port: Some(999),
        dst_port: Some(80),
        process_name: Some("other"),
    };
    assert_eq!(engine.evaluate_query(&q), "DIRECT");
}

#[test]
fn routing_no_resolve_and_multi_address() {
    use obsidian_engine::routing::RouteQuery;
    let q = RouteQuery {
        domain: Some("host.test"),
        ip: None,
        src_port: None,
        dst_port: None,
        process_name: None,
    };
    let resolved_ip: IpAddr = "203.0.113.5".parse().unwrap();

    let engine = RoutingEngine::from_rules_lines(&[
        "IP-CIDR,203.0.113.0/24,resolved".to_string(),
        "MATCH,DIRECT".to_string(),
    ]);
    let mut calls = 0;
    let target = engine.evaluate_query_with(&q, &mut |_| {
        calls += 1;
        Some(resolved_ip)
    });
    assert_eq!(target, "resolved");
    assert_eq!(calls, 1);

    let engine = RoutingEngine::from_rules_lines(&[
        "IP-CIDR,203.0.113.0/24,resolved,no-resolve".to_string(),
        "MATCH,DIRECT".to_string(),
    ]);
    let mut calls = 0;
    let target = engine.evaluate_query_with(&q, &mut |_| {
        calls += 1;
        Some(resolved_ip)
    });
    assert_eq!(target, "DIRECT");
    assert_eq!(calls, 0);

    let engine = RoutingEngine::from_rules_lines(&[
        "IP-CIDR6,2001:db8::/32,out6".to_string(),
        "MATCH,DIRECT".to_string(),
    ]);
    let target = engine.evaluate_query_with_multi(&q, &mut |_| {
        vec![
            "192.0.2.10".parse().unwrap(),
            "2001:db8::10".parse().unwrap(),
        ]
    });
    assert_eq!(target, "out6");
}

#[test]
fn routing_rule_set_lookup_and_validation() {
    use obsidian_engine::routing::RuleSetData;
    use std::collections::HashMap;

    let domain_set = RuleSetData::parse("domain", "payload:\n  - '*.ads.example'\n").unwrap();
    let cidr_set = RuleSetData::parse("ipcidr", "203.0.113.0/24\n2001:db8::/32\n").unwrap();
    let classical = RuleSetData::parse(
        "classical",
        "DOMAIN,blocked.example\nIP-CIDR,198.51.100.0/24\n",
    )
    .unwrap();
    assert!(classical.needs_ip());

    let mut engine = RoutingEngine::new();
    engine.rules = RoutingEngine::validate_rules(&[
        "RULE-SET,domains,REJECT".to_string(),
        "RULE-SET,cidrs,proxy".to_string(),
        "RULE-SET,classic,blocked".to_string(),
        "MATCH,DIRECT".to_string(),
    ])
    .unwrap();
    engine.set_providers(HashMap::from([
        ("domains".to_string(), domain_set),
        ("cidrs".to_string(), cidr_set),
        ("classic".to_string(), classical),
    ]));

    assert_eq!(
        engine.evaluate(Some("banner.ads.example"), None, None),
        "REJECT"
    );
    assert_eq!(
        engine.evaluate(
            Some("safe.example"),
            Some("203.0.113.7".parse().unwrap()),
            None
        ),
        "proxy"
    );
    assert_eq!(
        engine.evaluate(None, Some("2001:db8::1".parse().unwrap()), None),
        "proxy"
    );
    assert_eq!(
        engine.evaluate(Some("blocked.example"), None, None),
        "blocked"
    );
    assert_eq!(
        engine.evaluate(Some("x.test"), Some("198.51.100.9".parse().unwrap()), None),
        "blocked"
    );
    assert_eq!(engine.evaluate(Some("x.test"), None, None), "DIRECT");

    for bad in [
        "DOMAIN,only-two",
        "MATCH",
        "MATCH,DIRECT,extra",
        "DOMAIN,foo,bar,unknown-option",
        "IP-CIDR,10.0.0.0/33,direct",
        "IP-CIDR,2001:db8::/32,direct",
        "IP-CIDR6,10.0.0.0/8,direct",
        "DOMAIN-REGEX,[,direct",
    ] {
        assert!(
            obsidian_engine::routing::RoutingRule::parse(bad).is_err(),
            "rule should be rejected: {}",
            bad
        );
    }
    assert!(RuleSetData::parse("domain", "bad entry/thing").is_err());
    assert!(RuleSetData::parse("unsupported", "x").is_err());
    assert!(RuleSetData::parse("domain", "payload: []\nextra: 1\n").is_err());
    assert!(RuleSetData::parse("classical", "RULE-SET,nested,x").is_err());
}

#[test]
fn config_rejects_unsupported_and_conflicting_directives() {
    let check = |yaml: &str, needle: &str| {
        let mut cfg = parse_yaml(yaml).unwrap();
        let err = normalize(&mut cfg).unwrap_err();
        assert!(
            err.contains(needle),
            "expected {:?} in error {:?} for YAML:\n{}",
            needle,
            err,
            yaml
        );
    };

    check("allow-lan: true\n", "allow-lan");
    check(
        "mixed-port: 7890\nsocks-port: 7890\n",
        "conflicting listener ports",
    );
    check("port: 80\n", "unprivileged");
    check("redir-port: 7890\n", "redir-port/tproxy-port");
    check("tproxy-port: 7890\n", "redir-port/tproxy-port");
    check(
        "external-controller: 127.0.0.1:9090\n",
        "external-controller",
    );
    check("secret: x\n", "external-controller");
    check("mode: bogus\n", "unsupported mode");
    check("log-level: loud\n", "unsupported log-level");
    check("rules:\n  - DOMAIN,a.example,UNKNOWN\n", "unknown target");
    check("rules:\n  - DOMAIN,a.example\n", "rule #0");
    check(
        "rules:\n  - RULE-SET,missing,REJECT\n",
        "unknown rule-provider",
    );
    check(
        "proxies:\n  - name: p\n    type: vmess\n    server: 1.2.3.4\n    port: 443\n    uuid: nope\n",
        "invalid uuid",
    );
    check(
        "proxies:\n  - name: p\n    type: vmess\n    server: 1.2.3.4\n    port: 443\n    uuid: 11111111-1111-1111-1111-111111111111\n    alterId: 1\n",
        "alterId",
    );
    check(
        "proxies:\n  - name: p\n    type: vmess\n    server: 1.2.3.4\n    port: 443\n    uuid: 11111111-1111-1111-1111-111111111111\n    cipher: rc4\n",
        "unsupported vmess cipher",
    );
    check(
        "proxies:\n  - name: p\n    type: vmess\n    server: 1.2.3.4\n    port: 443\n    uuid: 11111111-1111-1111-1111-111111111111\n    ws-opts:\n      path: /x\n",
        "ws-opts",
    );
    check(
        "proxies:\n  - name: p\n    type: vless\n    server: 1.2.3.4\n    port: 443\n    uuid: 11111111-1111-1111-1111-111111111111\n    flow: xtls-rprx-vision\n",
        "flow",
    );
    check(
        "proxies:\n  - name: p\n    type: ss\n    server: 1.2.3.4\n    port: 8388\n    cipher: rc4-md5\n    password: x\n",
        "unsupported shadowsocks cipher",
    );
    check(
        "proxies:\n  - name: p\n    type: ss\n    server: 1.2.3.4\n    port: 8388\n    cipher: aes-256-gcm\n",
        "password is required",
    );
    check(
        "proxies:\n  - name: p\n    type: ss\n    server: 1.2.3.4\n    port: 8388\n    cipher: aes-256-gcm\n    password: x\n    plugin: obfs\n",
        "shadowsocks plugin",
    );
    check(
        "proxies:\n  - name: p\n    type: ss\n    server: 1.2.3.4\n    port: 8388\n    cipher: aes-256-gcm\n    password: x\n    tls: true\n",
        "tls is not supported",
    );
    check(
        "proxy-groups:\n  - name: g\n    type: select\n    proxies: [missing]\n",
        "unknown proxy",
    );
    check(
        "proxy-groups:\n  - name: g\n    type: select\n    proxies: []\n",
        "must reference proxies or providers",
    );
    check(
        "proxy-groups:\n  - name: a\n    type: select\n    proxies: [b]\n  - name: b\n    type: select\n    proxies: [a]\n",
        "cycle",
    );
    check(
        "proxy-groups:\n  - name: g\n    type: load-balance\n    proxies: [DIRECT]\n    strategy: random\n",
        "unsupported load-balance strategy",
    );
    check(
        "proxy-groups:\n  - name: g\n    type: select\n    proxies: [DIRECT]\n    strategy: round-robin\n",
        "only valid for load-balance",
    );
    check(
        "proxy-providers:\n  p:\n    type: http\n",
        "url is required",
    );
    check(
        "proxy-providers:\n  p:\n    type: file\n",
        "path is required",
    );
    check(
        "proxy-providers:\n  p:\n    type: file\n    path: ../escape.yaml\n",
        "path",
    );
    check(
        "rule-providers:\n  r:\n    type: http\n    behavior: bogus\n    url: https://example.com/a.yaml\n",
        "unsupported behavior",
    );
    check(
        "dns:\n  enable: true\n  listen: 127.0.0.1:1053\n  fallback-filter: {}\n",
        "fallback-filter",
    );
    check(
        "dns:\n  enable: true\n  listen: 127.0.0.1:53\n",
        "unprivileged",
    );
    check(
        "dns:\n  enable: true\n  listen: 127.0.0.1:1053\n  enhanced-mode: fake-ip\n  fake-ip-filter: ['geosite:cn']\n",
        "unsupported fake-ip-filter",
    );
    check(
        "tun:\n  enable: true\n  stack: system\n",
        "unsupported stack system",
    );
    check("tun:\n  enable: true\n  dns-hijack: ['any']\n", "any:53");
    check(
        "tun:\n  enable: true\n  dns-hijack: ['1.1.1.1:5353']\n",
        "only supports port 53",
    );
}

#[test]
fn valid_profile_normalization_sets_defaults() {
    let yaml = r#"
mixed-port: 7890
mode: rule
log-level: WARNING
proxies:
  - name: vm
    type: vmess
    server: 192.0.2.10
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    cipher: chacha20-poly1305
    tls: true
    server-name: example.com
  - name: vl
    type: vless
    server: 192.0.2.11
    port: 443
    uuid: 22222222-2222-2222-2222-222222222222
  - name: ss
    type: ss
    server: 192.0.2.12
    port: 8388
    cipher: chacha20-ietf-poly1305
    password: secret
proxy-groups:
  - name: auto
    type: url-test
    proxies: [vm, vl, ss]
    url: https://example.com/generate_204
    interval: 60
rules:
  - DOMAIN-SUFFIX,example.com,auto
"#;
    let mut cfg = parse_yaml(yaml).unwrap();
    normalize(&mut cfg).unwrap();
    assert_eq!(cfg.mode, "rule");
    assert_eq!(cfg.log_level, "warning");
    assert_eq!(cfg.mixed_port, Some(7890));
    assert_eq!(cfg.proxies.len(), 3);
    assert_eq!(cfg.proxies[0].server_name.as_deref(), Some("example.com"));
    assert_eq!(
        cfg.rules.last().map(String::as_str),
        Some("MATCH,DIRECT"),
        "normalize appends implicit MATCH,DIRECT"
    );
}

fn build_dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in name.trim_end_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

fn parse_a_answers(resp: &[u8]) -> Vec<Ipv4Addr> {
    assert!(resp.len() >= 12);
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        while pos < resp.len() && resp[pos] != 0 {
            pos += 1 + resp[pos] as usize;
        }
        pos += 1 + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        if resp[pos] & 0xC0 == 0xC0 {
            pos += 2;
        } else {
            while resp[pos] != 0 {
                pos += 1 + resp[pos] as usize;
            }
            pos += 1;
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10;
        if rtype == 1 && rdlen == 4 {
            out.push(Ipv4Addr::new(
                resp[pos],
                resp[pos + 1],
                resp[pos + 2],
                resp[pos + 3],
            ));
        }
        pos += rdlen;
    }
    out
}

fn spawn_dns_upstream(
    answer: Ipv4Addr,
    ttl: u32,
) -> (
    std::net::SocketAddr,
    Arc<AtomicUsize>,
    Arc<AtomicBool>,
    std::thread::JoinHandle<()>,
) {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let addr = sock.local_addr().unwrap();
    let queries = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let q_clone = queries.clone();
    let s_clone = stop.clone();
    let handle = std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while !s_clone.load(Ordering::SeqCst) {
            let Ok((n, peer)) = sock.recv_from(&mut buf) else {
                continue;
            };
            if n < 16 {
                continue;
            }
            let mut pos = 12;
            while pos < n && buf[pos] != 0 {
                pos += 1 + buf[pos] as usize;
            }
            if pos + 5 > n {
                continue;
            }
            pos += 1;
            let qtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
            if qtype != 1 && qtype != 28 {
                continue;
            }
            let qend = pos + 4;
            let mut resp = Vec::new();
            resp.extend_from_slice(&buf[..2]);
            resp.extend_from_slice(&0x8180u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&(if qtype == 1 { 1u16 } else { 0u16 }).to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&buf[12..qend]);
            if qtype == 1 {
                resp.extend_from_slice(&[0xC0, 0x0C]);
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&ttl.to_be_bytes());
                resp.extend_from_slice(&4u16.to_be_bytes());
                resp.extend_from_slice(&answer.octets());
            }
            q_clone.fetch_add(1, Ordering::SeqCst);
            let _ = sock.send_to(&resp, peer);
        }
    });
    (addr, queries, stop, handle)
}

#[test]
fn dns_resolver_uses_configured_upstream_and_caches() {
    let answer = Ipv4Addr::new(93, 184, 216, 34);
    let (addr, queries, stop, handle) = spawn_dns_upstream(answer, 120);
    let mut resolver = DnsResolver::new(obsidian_engine::config::DnsConfig {
        enable: true,
        nameserver: vec![addr.to_string()],
        ..Default::default()
    });
    let first = resolver.resolve("Example.COM.").unwrap();
    assert_eq!(first, vec![IpAddr::V4(answer)]);
    assert_eq!(queries.load(Ordering::SeqCst), 1);
    // Cached lookup must not contact the upstream again.
    let second = resolver.resolve("example.com").unwrap();
    assert_eq!(second, first);
    assert_eq!(queries.load(Ordering::SeqCst), 1);
    assert!(resolver
        .cache_entries()
        .iter()
        .any(|e| e.starts_with("example.com ->")));
    resolver.clear_cache();
    assert!(resolver.cache_entries().is_empty());
    let third = resolver.resolve("example.com").unwrap();
    assert_eq!(third, first);
    assert_eq!(queries.load(Ordering::SeqCst), 2);
    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();
}

#[test]
fn dns_fake_ip_allocation_reverse_and_filter() {
    let real = Ipv4Addr::new(203, 0, 113, 9);
    let (addr, queries, stop, handle) = spawn_dns_upstream(real, 60);
    let mut resolver = DnsResolver::new(obsidian_engine::config::DnsConfig {
        enable: true,
        enhanced_mode: Some("fake-ip".into()),
        fake_ip_range: Some("198.18.0.1/16".into()),
        fake_ip_filter: vec!["filtered.example".into()],
        nameserver: vec![addr.to_string()],
        ..Default::default()
    });
    assert!(resolver.is_fake_ip());
    assert!(resolver.fake_ip_filtered("filtered.example"));
    assert!(!resolver.fake_ip_filtered("other.example"));

    let query = build_dns_query(0x1234, "fake.example", 1);
    let resp = resolver.handle_raw_query(&query).unwrap();
    let fake_ips = parse_a_answers(&resp);
    assert_eq!(fake_ips.len(), 1);
    let fake_ip = IpAddr::V4(fake_ips[0]);
    assert!(fake_ips[0].octets()[0] == 198 && fake_ips[0].octets()[1] == 18);
    assert_eq!(
        resolver.reverse_fake_ip(fake_ip).as_deref(),
        Some("fake.example")
    );
    assert_eq!(queries.load(Ordering::SeqCst), 0);

    // AAAA in fake-IP mode returns NODATA without an upstream query.
    let aaaa = build_dns_query(0x1235, "fake.example", 28);
    let resp = resolver.handle_raw_query(&aaaa).unwrap();
    assert!(parse_a_answers(&resp).is_empty());
    assert_eq!(queries.load(Ordering::SeqCst), 0);

    // Filtered names bypass fake-IP and use the configured upstream.
    let filtered = build_dns_query(0x1236, "filtered.example", 1);
    let resp = resolver.handle_raw_query(&filtered).unwrap();
    assert_eq!(parse_a_answers(&resp), vec![real]);
    assert_eq!(queries.load(Ordering::SeqCst), 1);

    // Malformed packets are ignored.
    assert!(resolver.handle_raw_query(&[0u8; 5]).is_none());
    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();
}

#[tokio::test]
async fn dns_local_server_handles_udp_and_tcp() {
    use obsidian_engine::dns::bind as bind_dns;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let answer = Ipv4Addr::new(192, 0, 2, 53);
    let (addr, _queries, stop, handle) = spawn_dns_upstream(answer, 60);
    let resolver = Arc::new(Mutex::new(DnsResolver::new(
        obsidian_engine::config::DnsConfig {
            enable: true,
            nameserver: vec![addr.to_string()],
            ..Default::default()
        },
    )));
    let server = bind_dns("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let server_addr = server.local_addr();
    assert_ne!(server_addr.port(), 0);
    let query_count = Arc::new(AtomicU64::new(0));
    let task = tokio::spawn(server.run(resolver.clone(), query_count.clone()));

    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(server_addr).await.unwrap();
    let query = build_dns_query(0x4242, "local.test", 1);
    client.send(&query).await.unwrap();
    let mut buf = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(parse_a_answers(&buf[..n]), vec![answer]);

    let mut stream = tokio::net::TcpStream::connect(server_addr).await.unwrap();
    let tcp_query = build_dns_query(0x4243, "tcp.test", 1);
    stream
        .write_all(&(tcp_query.len() as u16).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&tcp_query).await.unwrap();
    let mut lenbuf = [0u8; 2];
    stream.read_exact(&mut lenbuf).await.unwrap();
    let len = u16::from_be_bytes(lenbuf) as usize;
    let mut resp = vec![0u8; len];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(parse_a_answers(&resp), vec![answer]);
    assert!(query_count.load(Ordering::SeqCst) >= 2);

    task.abort();
    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();
}

#[test]
fn dns_cache() {
    // Replaced placeholder: see dns_resolver_uses_configured_upstream_and_caches,
    // dns_fake_ip_allocation_reverse_and_filter and dns_local_server_handles_udp_and_tcp.
    let resolver = DnsResolver::new(obsidian_engine::config::DnsConfig::default());
    assert!(resolver.cache_entries().is_empty());
}
