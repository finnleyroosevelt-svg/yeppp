use obsidian_common::{ConnectionEvent, FirewallRule, RuleAction, RuleDuration, Protocol, AddressFamily, Destination, Verdict};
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
        uid: 1000,
        gid: 1000,
        cgroup_id: 0,
        comm: "curl".into(),
        identity: None,
        protocol: Protocol::Tcp,
        family: AddressFamily::V4,
        dst: Destination { addr: "1.2.3.4".into(), port: 443, family: AddressFamily::V4 },
        socket_cookie: 0,
        identity_verified: false,
        verdict: Verdict::Deny,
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
        mihomo_running: false,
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
