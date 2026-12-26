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
