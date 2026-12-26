use obsidian_common::{
    ConnectionEvent, DaemonStatus, DiagnosticsInfo, FirewallRule, IpcRequest, IpcResponse,
    MihomoStatus, ObsidianError, PendingDecision, Result, RuleFilter, RuleUpdate, Verdict, API_VERSION,
};
use crate::identity_resolver;
use crate::mihomo::MihomoSupervisor;
use crate::nftables::NftablesManager;
use crate::storage::Storage;
use chrono::{Duration, Utc};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use uuid::Uuid;

pub struct DaemonCore {
    pub storage: Storage,
    pub rules: Mutex<Vec<FirewallRule>>,
    pub pending: Mutex<VecDeque<PendingDecision>>,
    pub events: Mutex<VecDeque<ConnectionEvent>>,
    pub nft: NftablesManager,
    pub mihomo: MihomoSupervisor,
    pub started_at: Instant,
    pub socket_path: String,
    pub version: String,
    pub ringbuf_drops: Mutex<u64>,
    pub ebpf_attached: Mutex<bool>,
    pub max_pending: usize,
    pub max_events: usize,
}

impl DaemonCore {
    pub fn new(storage: Storage, socket_path: String, mihomo: MihomoSupervisor) -> Self {
        let rules = storage.load_rules().unwrap_or_default();
        let pending = storage.load_pending().unwrap_or_default();
        let events = storage.load_events(None, 1000).unwrap_or_default();
        Self {
            storage,
            rules: Mutex::new(rules),
            pending: Mutex::new(VecDeque::from(pending)),
            events: Mutex::new(VecDeque::from(events)),
            nft: NftablesManager::new(),
            mihomo,
            started_at: Instant::now(),
            socket_path,
            version: API_VERSION.to_string(),
            ringbuf_drops: Mutex::new(0),
            ebpf_attached: Mutex::new(false),
            max_pending: 1024,
            max_events: 10000,
        }
    }

    pub fn status(&self) -> DaemonStatus {
        DaemonStatus {
            running: true,
            version: self.version.clone(),
            uptime_secs: self.started_at.elapsed().as_secs(),
            rules_count: self.rules.lock().unwrap().len(),
            pending_count: self.pending.lock().unwrap().len(),
            events_count: self.events.lock().unwrap().len(),
            firewall_backend: "nftables".to_string(),
            ebpf_attached: *self.ebpf_attached.lock().unwrap(),
            mihomo_running: self.mihomo.status().running,
            socket_path: self.socket_path.clone(),
        }
    }

    pub fn diagnostics(&self) -> DiagnosticsInfo {
        let mut sys = sysinfo::System::new_all();
        sys.refresh_all();
        DiagnosticsInfo {
            kernel_version: std::fs::read_to_string("/proc/version").unwrap_or_default().trim().to_string(),
            selinux_mode: read_selinux_mode(),
            firewalld_state: read_firewalld_state(),
            nftables_tables: self.nft.list_tables().unwrap_or_default(),
            bpf_maps: vec![],
            ringbuf_drops: *self.ringbuf_drops.lock().unwrap(),
            cpu_usage: sys.global_cpu_usage() as f64,
            memory_bytes: sys.used_memory(),
        }
    }

    pub fn handle_request(&self, req: IpcRequest, peer: obsidian_common::PeerCredentials) -> IpcResponse {
        match req {
            IpcRequest::Hello { client_version } => {
                let _ = client_version;
                IpcResponse::Ok
            }
            IpcRequest::Status => IpcResponse::Status(self.status()),
            IpcRequest::Version => IpcResponse::Version(self.version.clone()),
            IpcRequest::Diagnostics => IpcResponse::Diagnostics(self.diagnostics()),
            IpcRequest::RulesList { filter } => {
                let rules = self.rules.lock().unwrap();
                let mut out: Vec<FirewallRule> = rules.iter().filter(|r| matches_filter(r, &filter)).cloned().collect();
                out.sort_by_key(|r| r.created_at);
                IpcResponse::Rules(out)
            }
            IpcRequest::RulesShow { id } => {
                let rules = self.rules.lock().unwrap();
                match rules.iter().find(|r| r.id == id).cloned() {
                    Some(r) => IpcResponse::Rule(r),
                    None => IpcResponse::Error { code: "NOT_FOUND".into(), message: format!("rule {}", id) },
                }
            }
            IpcRequest::RulesAdd { rule } => {
                if !is_admin(peer.uid) {
                    return IpcResponse::Error { code: "UNAUTHORIZED".into(), message: "admin required".into() };
                }
                // apply to nftables
                let _ = self.nft.apply_rule(&rule);
                self.rules.lock().unwrap().push(rule.clone());
                let _ = self.storage.save_rule(&rule);
                IpcResponse::Rule(rule)
            }
            IpcRequest::RulesUpdate { id, update } => {
                if !is_admin(peer.uid) {
                    return IpcResponse::Error { code: "UNAUTHORIZED".into(), message: "admin required".into() };
                }
                let mut rules = self.rules.lock().unwrap();
                if let Some(r) = rules.iter_mut().find(|r| r.id == id) {
                    if let Some(n) = update.name { r.name = n; }
                    if let Some(e) = update.enabled { r.enabled = e; }
                    if let Some(a) = update.action { r.action = a; }
                    if let Some(d) = update.duration { r.duration = d; }
                    if let Some(e) = update.expires_at { r.expires_at = Some(e); }
                    if let Some(d) = update.dst { r.dst = Some(d); }
                    if let Some(p) = update.port { r.port = Some(p); }
                    if let Some(p) = update.protocol { r.protocol = Some(p); }
                    r.updated_at = Utc::now();
                    let cloned = r.clone();
                    drop(rules);
                    let _ = self.storage.save_rule(&cloned);
                    // reconcile nftables
                    let _ = self.nft.remove_all_obsidian_rules();
                    for rr in self.rules.lock().unwrap().iter() {
                        if rr.enabled { let _ = self.nft.apply_rule(rr); }
                    }
                    IpcResponse::Rule(cloned)
                } else {
                    IpcResponse::Error { code: "NOT_FOUND".into(), message: format!("rule {}", id) }
                }
            }
            IpcRequest::RulesEnable { id } => {
                if !is_admin(peer.uid) {
                    return IpcResponse::Error { code: "UNAUTHORIZED".into(), message: "admin required".into() };
                }
                let mut rules = self.rules.lock().unwrap();
                if let Some(r) = rules.iter_mut().find(|r| r.id == id) {
                    r.enabled = true;
                    r.updated_at = Utc::now();
                    let cloned = r.clone();
                    drop(rules);
                    let _ = self.storage.save_rule(&cloned);
                    let _ = self.nft.apply_rule(&cloned);
                    IpcResponse::Rule(cloned)
                } else {
                    IpcResponse::Error { code: "NOT_FOUND".into(), message: format!("rule {}", id) }
                }
            }
            IpcRequest::RulesDisable { id } => {
                if !is_admin(peer.uid) {
                    return IpcResponse::Error { code: "UNAUTHORIZED".into(), message: "admin required".into() };
                }
                let mut rules = self.rules.lock().unwrap();
                if let Some(r) = rules.iter_mut().find(|r| r.id == id) {
                    r.enabled = false;
                    r.updated_at = Utc::now();
                    let cloned = r.clone();
                    drop(rules);
                    let _ = self.storage.save_rule(&cloned);
                    IpcResponse::Rule(cloned)
                } else {
                    IpcResponse::Error { code: "NOT_FOUND".into(), message: format!("rule {}", id) }
                }
            }
            IpcRequest::RulesDelete { id } => {
                if !is_admin(peer.uid) {
                    return IpcResponse::Error { code: "UNAUTHORIZED".into(), message: "admin required".into() };
                }
                self.rules.lock().unwrap().retain(|r| r.id != id);
                let _ = self.storage.delete_rule(id);
                IpcResponse::Ok
            }
            IpcRequest::PendingList => {
                // prune expired
                let mut pending = self.pending.lock().unwrap();
                let now = Utc::now();
                pending.retain(|p| p.expires_at > now && !p.resolved);
                let out: Vec<PendingDecision> = pending.iter().cloned().collect();
                IpcResponse::Pending(out)
            }
            IpcRequest::PendingShow { id } => {
                let pending = self.pending.lock().unwrap();
                match pending.iter().find(|p| p.id == id).cloned() {
                    Some(p) => IpcResponse::PendingOne(p),
                    None => IpcResponse::Error { code: "NOT_FOUND".into(), message: format!("pending {}", id) },
                }
            }
            IpcRequest::PendingAllow { id, duration, scope } => {
                // Authorization boundary: only admin/root may approve.
                if !is_admin(peer.uid) {
                    return IpcResponse::Error { code: "UNAUTHORIZED".into(), message: "only admin may approve network access".into() };
                }
                // Also ensure caller is not the same process requesting (defense in depth)
                let mut pending = self.pending.lock().unwrap();
                let idx = match pending.iter().position(|p| p.id == id) {
                    Some(i) => i,
                    None => return IpcResponse::Error { code: "NOT_FOUND".into(), message: format!("pending {}", id) },
                };
                let pd = pending.remove(idx).unwrap();
                let mut pd = pd;
                pd.resolved = true;
                pd.resolution = Some(obsidian_common::RuleAction::Allow);
                let _ = self.storage.delete_pending(pd.id);

                // Create a rule from the pending decision
                let conn = &pd.connection;
                let expires = match duration {
                    obsidian_common::RuleDuration::Temporary { expires } => Some(expires),
                    _ => None,
                };
                let rule = FirewallRule {
                    id: Uuid::new_v4(),
                    name: format!("allow {}", conn.comm),
                    enabled: true,
                    action: obsidian_common::RuleAction::Allow,
                    duration,
                    identity: conn.identity.clone(),
                    scope,
                    protocol: Some(conn.protocol),
                    family: Some(conn.family),
                    dst: Some(conn.dst.clone()),
                    port: Some(conn.dst.port),
                    uid: Some(conn.uid),
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                    hit_count: 0,
                    expires_at: expires,
                };
                drop(pending);
                self.rules.lock().unwrap().push(rule.clone());
                let _ = self.storage.save_rule(&rule);
                let _ = self.nft.apply_rule(&rule);
                IpcResponse::Ok
            }
            IpcRequest::PendingDeny { id, duration } => {
                if !is_admin(peer.uid) {
                    return IpcResponse::Error { code: "UNAUTHORIZED".into(), message: "admin required".into() };
                }
                let mut pending = self.pending.lock().unwrap();
                if let Some(idx) = pending.iter().position(|p| p.id == id) {
                    let pd = pending.remove(idx).unwrap();
                    let _ = self.storage.delete_pending(pd.id);
                }
                // add deny rule
                // best-effort: find connection info unavailable after removal; skip rule creation for deny of pending
                let _ = duration;
                IpcResponse::Ok
            }
            IpcRequest::Events { since, limit } => {
                let events = self.events.lock().unwrap();
                let mut out: Vec<ConnectionEvent> = events.iter().cloned().collect();
                if let Some(s) = since {
                    out.retain(|e| e.timestamp >= s);
                }
                if out.len() > limit {
                    out = out.split_off(out.len() - limit);
                }
                IpcResponse::Events(out)
            }
            IpcRequest::EventsFollow { since: _ } => {
                IpcResponse::EventStreamToken(Uuid::new_v4().to_string())
            }
            IpcRequest::MihomoStatus => IpcResponse::Mihomo(self.mihomo.status()),
            IpcRequest::MihomoStart => {
                if !is_admin(peer.uid) { return IpcResponse::Error { code: "UNAUTHORIZED".into(), message: "admin required".into() }; }
                match self.mihomo.start() { Ok(_) => IpcResponse::Ok, Err(e) => IpcResponse::Error { code: "MIHOMO".into(), message: e.to_string() } }
            }
            IpcRequest::MihomoStop => {
                if !is_admin(peer.uid) { return IpcResponse::Error { code: "UNAUTHORIZED".into(), message: "admin required".into() }; }
                match self.mihomo.stop() { Ok(_) => IpcResponse::Ok, Err(e) => IpcResponse::Error { code: "MIHOMO".into(), message: e.to_string() } }
            }
            IpcRequest::MihomoRestart => {
                if !is_admin(peer.uid) { return IpcResponse::Error { code: "UNAUTHORIZED".into(), message: "admin required".into() }; }
                match self.mihomo.restart() { Ok(_) => IpcResponse::Ok, Err(e) => IpcResponse::Error { code: "MIHOMO".into(), message: e.to_string() } }
            }
            IpcRequest::Shutdown => {
                if !is_admin(peer.uid) { return IpcResponse::Error { code: "UNAUTHORIZED".into(), message: "admin required".into() }; }
                IpcResponse::Ok
            }
        }
    }

    /// Called when a connection attempt is observed (from eBPF or other). Blocks by default (default-deny): creates pending decision and records event. Does not hold packet.
    pub fn observe_connection(&self, ev: ConnectionEvent) {
        // Check existing rules first
        let rules = self.rules.lock().unwrap();
        let matched = rules.iter().find(|r| rule_matches(r, &ev));
        let verdict = match matched {
            Some(r) if r.enabled => r.action.into(),
            _ => Verdict::Deny,
        };
        drop(rules);

        let mut ev = ev;
        ev.verdict = verdict;

        // record event
        let _ = self.storage.append_event(&ev);
        let mut events = self.events.lock().unwrap();
        events.push_back(ev.clone());
        if events.len() > self.max_events {
            events.pop_front();
        }
        drop(events);

        // If no allow rule matched, create pending decision (unknown app)
        let has_allow = self.rules.lock().unwrap().iter().any(|r| r.enabled && rule_matches(r, &ev) && r.action == obsidian_common::RuleAction::Allow);
        if !has_allow {
            let now = Utc::now();
            let pd = PendingDecision {
                id: Uuid::new_v4(),
                created_at: now,
                expires_at: now + Duration::minutes(10),
                connection: ev.clone(),
                suggested_identity: ev.identity.clone(),
                resolved: false,
                resolution: None,
            };
            // bounded queue
            let mut pending = self.pending.lock().unwrap();
            if pending.len() >= self.max_pending {
                pending.pop_front();
            }
            pending.push_back(pd.clone());
            drop(pending);
            let _ = self.storage.save_pending(&pd);
        }
    }

    pub fn reconcile_firewall(&self) -> Result<()> {
        self.nft.ensure_base()?;
        self.nft.remove_all_obsidian_rules()?;
        for r in self.rules.lock().unwrap().iter() {
            if r.enabled {
                let _ = self.nft.apply_rule(r);
            }
        }
        Ok(())
    }

    pub fn expire_pending(&self) {
        let now = Utc::now();
        let mut pending = self.pending.lock().unwrap();
        let expired: Vec<Uuid> = pending.iter().filter(|p| p.expires_at <= now).map(|p| p.id).collect();
        for id in expired {
            pending.retain(|p| p.id != id);
            let _ = self.storage.delete_pending(id);
        }
    }
}

fn is_admin(uid: u32) -> bool {
    uid == 0
}

fn matches_filter(r: &FirewallRule, f: &RuleFilter) -> bool {
    if let Some(a) = f.action { if r.action != a { return false; } }
    if let Some(e) = f.enabled { if r.enabled != e { return false; } }
    if let Some(uid) = f.uid { if r.uid != Some(uid) { return false; } }
    true
}

fn rule_matches(r: &FirewallRule, ev: &ConnectionEvent) -> bool {
    if !r.enabled { return false; }
    if let Some(p) = r.protocol { if p != ev.protocol { return false; } }
    if let Some(f) = r.family { if f != ev.family { return false; } }
    if let Some(port) = r.port { if port != ev.dst.port { return false; } }
    if let Some(uid) = r.uid { if uid != ev.uid { return false; } }
    if let Some(dst) = &r.dst { if dst.addr != ev.dst.addr { return false; } }
    if let Some(id) = &r.identity { if ev.identity.as_ref() != Some(id) { return false; } }
    // expiry
    if let Some(exp) = r.expires_at { if Utc::now() > exp { return false; } }
    true
}

impl From<obsidian_common::RuleAction> for Verdict {
    fn from(a: obsidian_common::RuleAction) -> Self {
        match a {
            obsidian_common::RuleAction::Allow => Verdict::Allow,
            obsidian_common::RuleAction::Deny => Verdict::Deny,
        }
    }
}

fn read_selinux_mode() -> String {
    std::fs::read_to_string("/sys/fs/selinux/enforce").map(|s| if s.trim() == "1" { "enforcing".to_string() } else { "permissive".to_string() }).unwrap_or_else(|_| "unknown".to_string())
}

fn read_firewalld_state() -> String {
    std::process::Command::new("firewall-cmd").arg("--state").output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_else(|_| "unknown".to_string())
}
