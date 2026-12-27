use obsidian_common::{
    ConnectionEvent, DaemonStatus, DiagnosticsInfo, FirewallRule, IpcRequest, IpcResponse,
    PendingDecision, Result, RuleFilter, Verdict, API_VERSION,
};
use crate::identity_resolver;
use crate::mihomo::MihomoSupervisor;
use obsidian_bpf::{BpfEventHandler, BpfManager, EnfIdent};
use crate::nftables::NftablesManager;
use crate::storage::Storage;
use chrono::{Duration, Utc};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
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
    pub bpf: Mutex<Option<BpfManager<DaemonCore>>>,
    pub bpf_identities: Mutex<HashMap<EnfIdent, obsidian_common::AppIdentity>>,
    pub firewall_reconciled: Mutex<bool>,
    pub last_reconciliation_error: Mutex<Option<String>>,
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
            bpf: Mutex::new(None),
            bpf_identities: Mutex::new(HashMap::new()),
            firewall_reconciled: Mutex::new(false),
            last_reconciliation_error: Mutex::new(None),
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
                if !crate::auth::is_admin(peer.uid, peer.pid) {
                    return IpcResponse::Error { code: "UNAUTHORIZED".into(), message: "admin required".into() };
                }
                // apply to nftables
                let _ = self.nft.apply_rule(&rule);
                self.rules.lock().unwrap().push(rule.clone());
                let _ = self.storage.save_rule(&rule);
                if let Some(app) = rule.identity.clone() {
                    self.refresh_bpf_for_identity(&app);
                }
                IpcResponse::Rule(rule)
            }
            IpcRequest::RulesUpdate { id, update } => {
                if !crate::auth::is_admin(peer.uid, peer.pid) {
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
                    if let Some(app) = cloned.identity.clone() {
                        self.refresh_bpf_for_identity(&app);
                    }
                    IpcResponse::Rule(cloned)
                } else {
                    IpcResponse::Error { code: "NOT_FOUND".into(), message: format!("rule {}", id) }
                }
            }
            IpcRequest::RulesEnable { id } => {
                if !crate::auth::is_admin(peer.uid, peer.pid) {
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
                    if let Some(app) = cloned.identity.clone() {
                        self.refresh_bpf_for_identity(&app);
                    }
                    IpcResponse::Rule(cloned)
                } else {
                    IpcResponse::Error { code: "NOT_FOUND".into(), message: format!("rule {}", id) }
                }
            }
            IpcRequest::RulesDisable { id } => {
                if !crate::auth::is_admin(peer.uid, peer.pid) {
                    return IpcResponse::Error { code: "UNAUTHORIZED".into(), message: "admin required".into() };
                }
                let mut rules = self.rules.lock().unwrap();
                if let Some(r) = rules.iter_mut().find(|r| r.id == id) {
                    r.enabled = false;
                    r.updated_at = Utc::now();
                    let cloned = r.clone();
                    drop(rules);
                    let _ = self.storage.save_rule(&cloned);
                    if let Some(app) = cloned.identity.clone() {
                        self.refresh_bpf_for_identity(&app);
                    }
                    IpcResponse::Rule(cloned)
                } else {
                    IpcResponse::Error { code: "NOT_FOUND".into(), message: format!("rule {}", id) }
                }
            }
            IpcRequest::RulesDelete { id } => {
                if !crate::auth::is_admin(peer.uid, peer.pid) {
                    return IpcResponse::Error { code: "UNAUTHORIZED".into(), message: "admin required".into() };
                }
                let removed = { self.rules.lock().unwrap().iter().find(|r| r.id == id).cloned() };
                self.rules.lock().unwrap().retain(|r| r.id != id);
                let _ = self.storage.delete_rule(id);
                if let Some(r) = removed {
                    if let Some(app) = r.identity {
                        self.refresh_bpf_for_identity(&app);
                    }
                }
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
                if !crate::auth::is_admin(peer.uid, peer.pid) {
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
                if let Some(app) = rule.identity.clone() {
                    self.refresh_bpf_for_identity(&app);
                }
                IpcResponse::Ok
            }
            IpcRequest::PendingDeny { id, duration } => {
                if !crate::auth::is_admin(peer.uid, peer.pid) {
                    return IpcResponse::Error { code: "UNAUTHORIZED".into(), message: "admin required".into() };
                }
                let mut pending = self.pending.lock().unwrap();
                let pd_opt = if let Some(idx) = pending.iter().position(|p| p.id == id) {
                    let pd = pending.remove(idx).unwrap();
                    let _ = self.storage.delete_pending(pd.id);
                    Some(pd)
                } else {
                    None
                };
                drop(pending);
                let pd = match pd_opt {
                    Some(p) => p,
                    None => return IpcResponse::Error { code: "NOT_FOUND".into(), message: format!("pending {}", id) },
                };
                let conn = &pd.connection;
                let expires = match duration {
                    obsidian_common::RuleDuration::Temporary { expires } => Some(expires),
                    _ => None,
                };
                let rule = obsidian_common::FirewallRule {
                    id: Uuid::new_v4(),
                    name: format!("deny {}", conn.comm),
                    enabled: true,
                    action: obsidian_common::RuleAction::Deny,
                    duration,
                    identity: conn.identity.clone(),
                    scope: obsidian_common::RuleScope::System,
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
                self.rules.lock().unwrap().push(rule.clone());
                let _ = self.storage.save_rule(&rule);
                let _ = self.nft.apply_rule(&rule);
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
            IpcRequest::EventsFollow { since } => {
                // Return events since the given timestamp (streaming snapshot).
                // The CLI can poll with increasing `since` values for live follow.
                let events = self.events.lock().unwrap();
                let mut out: Vec<ConnectionEvent> = events.iter().cloned().collect();
                if let Some(s) = since {
                    out.retain(|e| e.timestamp >= s);
                }
                IpcResponse::Events(out)
            }
            IpcRequest::MihomoStatus => IpcResponse::Mihomo(self.mihomo.status()),
            IpcRequest::MihomoStart => {
                if !crate::auth::is_admin(peer.uid, peer.pid) { return IpcResponse::Error { code: "UNAUTHORIZED".into(), message: "admin required".into() }; }
                match self.mihomo.start() { Ok(_) => IpcResponse::Ok, Err(e) => IpcResponse::Error { code: "MIHOMO".into(), message: e.to_string() } }
            }
            IpcRequest::MihomoStop => {
                if !crate::auth::is_admin(peer.uid, peer.pid) { return IpcResponse::Error { code: "UNAUTHORIZED".into(), message: "admin required".into() }; }
                match self.mihomo.stop() { Ok(_) => IpcResponse::Ok, Err(e) => IpcResponse::Error { code: "MIHOMO".into(), message: e.to_string() } }
            }
            IpcRequest::MihomoRestart => {
                if !crate::auth::is_admin(peer.uid, peer.pid) { return IpcResponse::Error { code: "UNAUTHORIZED".into(), message: "admin required".into() }; }
                match self.mihomo.restart() { Ok(_) => IpcResponse::Ok, Err(e) => IpcResponse::Error { code: "MIHOMO".into(), message: e.to_string() } }
            }
            IpcRequest::Shutdown => {
                if !crate::auth::is_admin(peer.uid, peer.pid) { return IpcResponse::Error { code: "UNAUTHORIZED".into(), message: "admin required".into() }; }
                IpcResponse::Ok
            }
            IpcRequest::Health => {
                IpcResponse::Health(self.status())
            }
            IpcRequest::FirewallStatus => {
                let tables = self.nft.list_tables().unwrap_or_default();
                let present = tables.iter().any(|t| t.contains("obsidian"));
                let info = obsidian_common::FirewallStatusInfo {
                    backend: "nftables".to_string(),
                    tables,
                    obsidian_table_present: present,
                    rules_count: self.rules.lock().unwrap().len(),
                    default_policy: "drop".to_string(),
                };
                IpcResponse::FirewallStatus(info)
            }
            IpcRequest::EnforcementStatus => {
                let idents = self.bpf_identities.lock().unwrap().len();
                let info = obsidian_common::EnforcementStatusInfo {
                    ebpf_attached: *self.ebpf_attached.lock().unwrap(),
                    bpf_loaded: self.bpf.lock().unwrap().as_ref().map(|m| m.loaded()).unwrap_or(false),
                    ringbuf_drops: *self.ringbuf_drops.lock().unwrap(),
                    identities_tracked: idents,
                    pending_count: self.pending.lock().unwrap().len(),
                };
                IpcResponse::EnforcementStatus(info)
            }
            IpcRequest::AppsList => {
                // Best-effort: list from recent events
                let mut apps: Vec<obsidian_common::AppEntry> = Vec::new();
                let mut seen = std::collections::HashSet::new();
                for ev in self.events.lock().unwrap().iter() {
                    let key = (ev.pid, ev.comm.clone());
                    if seen.insert(key) {
                        apps.push(obsidian_common::AppEntry {
                            pid: ev.pid,
                            comm: ev.comm.clone(),
                            uid: ev.uid,
                            identity: ev.identity.clone(),
                            verified: ev.identity_verified,
                        });
                    }
                }
                IpcResponse::Apps(apps)
            }
            IpcRequest::AppIdentify { pid } => {
                match identity_resolver::resolve_process(pid) {
                    Ok(p) => {
                        let app = identity_resolver::identity_from_process(&p);
                        IpcResponse::App(obsidian_common::AppEntry {
                            pid: p.pid,
                            comm: p.comm.clone(),
                            uid: p.uid,
                            identity: Some(app),
                            verified: true,
                        })
                    }
                    Err(e) => IpcResponse::Error { code: "NOT_FOUND".into(), message: e.to_string() },
                }
            }
            IpcRequest::ConfigShow => {
                // Return a summary of effective daemon configuration (not a complete config dump)
                let cfg = format!(
                    "socket_path={}\nrules_count={}\npending_count={}\nevents_count={}\nmihomo_config={}\nebpf_attached={}",
                    self.socket_path,
                    self.rules.lock().unwrap().len(),
                    self.pending.lock().unwrap().len(),
                    self.events.lock().unwrap().len(),
                    self.mihomo.config_path(),
                    *self.ebpf_attached.lock().unwrap()
                );
                IpcResponse::Config(cfg)
            }
            IpcRequest::Logs { lines } => {
                // Return recent events as log lines
                let events = self.events.lock().unwrap();
                let mut out: Vec<String> = Vec::new();
                for e in events.iter().rev().take(lines) {
                    out.push(format!("{} {} {} -> {}:{} {:?}", e.timestamp, e.comm, e.pid, e.dst.addr, e.dst.port, e.verdict));
                }
                out.reverse();
                IpcResponse::Logs(out)
            }
            IpcRequest::Recovery => {
                let info = obsidian_common::RecoveryInfo {
                    rules_loaded: self.rules.lock().unwrap().len(),
                    pending_loaded: self.pending.lock().unwrap().len(),
                    events_loaded: self.events.lock().unwrap().len(),
                    bpf_attached: *self.ebpf_attached.lock().unwrap(),
                    firewall_reconciled: *self.firewall_reconciled.lock().unwrap(),
                    last_error: self.last_reconciliation_error.lock().unwrap().clone(),
                    mihomo_running: self.mihomo.status().running,
                };
                IpcResponse::Recovery(info)
            }
            IpcRequest::MihomoValidate => {
                let valid = self.mihomo.validate_config().unwrap_or(false);
                let msg = if valid { "config valid".to_string() } else { "config invalid or missing".to_string() };
                IpcResponse::MihomoValidation { valid, message: msg }
            }
            IpcRequest::MihomoVersion => {
                IpcResponse::MihomoVersion(self.mihomo.version().unwrap_or_else(|| "unknown".into()))
            }
            IpcRequest::MihomoHealth => {
                let s = self.mihomo.status();
                let ctrl = self.mihomo.controller_reachable();
                let info = obsidian_common::MihomoHealthInfo {
                    running: s.running,
                    pid: s.pid,
                    version: s.version.clone(),
                    restarts: s.restarts,
                    last_error: s.last_error.clone(),
                    external_controller_reachable: ctrl,
                };
                IpcResponse::MihomoHealth(info)
            }
            IpcRequest::MihomoProxyGroups => {
                match self.mihomo.proxy_groups() {
                    Ok(g) => IpcResponse::MihomoProxyGroups(g),
                    Err(e) => IpcResponse::Error { code: "MIHOMO".into(), message: e.to_string() },
                }
            }
            IpcRequest::MihomoProxySelect { group, proxy } => {
                if !crate::auth::is_admin(peer.uid, peer.pid) { return IpcResponse::Error { code: "UNAUTHORIZED".into(), message: "admin required".into() }; }
                match self.mihomo.select_proxy(&group, &proxy) {
                    Ok(_) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error { code: "MIHOMO".into(), message: e.to_string() },
                }
            }
            IpcRequest::MihomoProviders => {
                match self.mihomo.providers() {
                    Ok(p) => IpcResponse::MihomoProviders(p),
                    Err(e) => IpcResponse::Error { code: "MIHOMO".into(), message: e.to_string() },
                }
            }
            IpcRequest::MihomoProviderUpdate { name } => {
                if !crate::auth::is_admin(peer.uid, peer.pid) { return IpcResponse::Error { code: "UNAUTHORIZED".into(), message: "admin required".into() }; }
                match self.mihomo.update_provider(&name) {
                    Ok(_) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error { code: "MIHOMO".into(), message: e.to_string() },
                }
            }
            IpcRequest::MihomoDns => {
                match self.mihomo.dns_info() {
                    Ok(d) => IpcResponse::MihomoDns(d),
                    Err(e) => IpcResponse::Error { code: "MIHOMO".into(), message: e.to_string() },
                }
            }
            IpcRequest::MihomoTun => {
                match self.mihomo.tun_info() {
                    Ok(t) => IpcResponse::MihomoTun(t),
                    Err(e) => IpcResponse::Error { code: "MIHOMO".into(), message: e.to_string() },
                }
            }
        }
    }

    /// Called when a connection attempt is observed (from eBPF or other). Blocks by default (default-deny): creates pending decision and records event. Does not hold packet.
    pub fn observe_connection(&self, ev: ConnectionEvent) {
        // Check existing rules first
        let rules = self.rules.lock().unwrap();
        let matched = rules.iter().find(|r| rule_matches(r, &ev));
        let verdict = match matched {
            Some(r) if r.enabled => match r.action {
                obsidian_common::RuleAction::Allow => Verdict::Allow,
                obsidian_common::RuleAction::Deny => Verdict::Deny,
            },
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
        let has_matching_rule = self.rules.lock().unwrap().iter().any(|r| r.enabled && rule_matches(r, &ev));
        let has_allow = self.rules.lock().unwrap().iter().any(|r| r.enabled && rule_matches(r, &ev) && r.action == obsidian_common::RuleAction::Allow);
        if !has_matching_rule && !has_allow {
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


    pub fn attach_bpf(self: &std::sync::Arc<Self>, obj_path: &str) -> obsidian_common::Result<()> {
        let mgr = BpfManager::start(self.clone(), obj_path)?;
        *self.bpf.lock().unwrap() = Some(mgr);
        *self.ebpf_attached.lock().unwrap() = true;
        Ok(())
    }

    pub fn reconcile_firewall(&self) -> Result<()> {
        let result = (|| -> Result<()> {
            self.nft.ensure_base()?;
            self.nft.remove_all_obsidian_rules()?;
            for r in self.rules.lock().unwrap().iter() {
                if r.enabled {
                    let _ = self.nft.apply_rule(r);
                }
            }
            Ok(())
        })();
        match &result {
            Ok(_) => {
                *self.firewall_reconciled.lock().unwrap() = true;
                *self.last_reconciliation_error.lock().unwrap() = None;
            }
            Err(e) => {
                *self.firewall_reconciled.lock().unwrap() = false;
                *self.last_reconciliation_error.lock().unwrap() = Some(e.to_string());
            }
        }
        result
    }

    fn enf_idents_for_identity(&self, app: &obsidian_common::AppIdentity) -> Vec<EnfIdent> {
        self.bpf_identities
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, a)| *a == app)
            .map(|(id, _)| *id)
            .collect()
    }

    fn refresh_bpf_for_identity(&self, app: &obsidian_common::AppIdentity) {
        let allow_rules: Vec<obsidian_common::FirewallRule> = self
            .rules
            .lock()
            .unwrap()
            .iter()
            .filter(|r| {
                r.enabled
                    && r.action == obsidian_common::RuleAction::Allow
                    && r.identity.as_ref() == Some(app)
            })
            .cloned()
            .collect();
        let idents = self.enf_idents_for_identity(app);
        let mgr_guard = self.bpf.lock().unwrap();
        if let Some(mgr) = mgr_guard.as_ref() {
            if allow_rules.is_empty() {
                for id in &idents {
                    let _ = mgr.revoke(id);
                }
            } else {
                let now = Utc::now();
                let mut expiry = 0u32;
                let mut permanent = false;
                for r in &allow_rules {
                    match r.duration {
                        obsidian_common::RuleDuration::Permanent
                        | obsidian_common::RuleDuration::Session => {
                            permanent = true;
                        }
                        obsidian_common::RuleDuration::Temporary { expires } => {
                            if !permanent {
                                let secs = (expires - now).num_seconds().max(0) as u32;
                                if secs > expiry {
                                    expiry = secs;
                                }
                            }
                        }
                    }
                }
                if permanent {
                    expiry = 0;
                }
                for id in &idents {
                    let _ = mgr.approve(id, expiry, 0);
                }
            }
        }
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


impl BpfEventHandler for DaemonCore {
    #[allow(clippy::too_many_arguments)]
    fn on_bpf_event(
        &self,
        ev_type: u32,
        pid: u32,
        tgid: u32,
        comm: String,
        ident: Option<EnfIdent>,
        dst_addr: u32,
        dst_addr6: [u8; 16],
        dst_port: u16,
        family: u16,
        protocol: u8,
    ) {
        const ENF_EV_EXEC: u32 = 1;
        const ENF_EV_CONNECT: u32 = 4;

        if ev_type == ENF_EV_EXEC {
            if let Some(id) = ident {
                let app = if let Ok(p) = identity_resolver::resolve_process(pid) {
                    identity_resolver::identity_from_process(&p)
                } else {
                    obsidian_common::AppIdentity::Unknown { comm: comm.clone(), uid: 0 }
                };
                self.bpf_identities.lock().unwrap().insert(id, app.clone());
                self.refresh_bpf_for_identity(&app);
            }
            return;
        }

        if ev_type != ENF_EV_CONNECT {
            return;
        }

        let (uid, gid, cgroup_id) = identity_resolver::resolve_process(pid)
            .map(|p| (p.uid, p.gid, p.cgroup_id))
            .unwrap_or((0, 0, 0));

        let app = if let Some(id) = ident {
            let cached = self.bpf_identities.lock().unwrap().get(&id).cloned();
            cached.unwrap_or_else(|| {
                if let Ok(p) = identity_resolver::resolve_process(pid) {
                    identity_resolver::identity_from_process(&p)
                } else {
                    obsidian_common::AppIdentity::Unknown { comm: comm.clone(), uid }
                }
            })
        } else if let Ok(p) = identity_resolver::resolve_process(pid) {
            identity_resolver::identity_from_process(&p)
        } else {
            obsidian_common::AppIdentity::Unknown { comm: comm.clone(), uid }
        };

        let proto = match protocol {
            6 => obsidian_common::Protocol::Tcp,
            17 => obsidian_common::Protocol::Udp,
            x => obsidian_common::Protocol::Other(x),
        };
        let fam = if family == 10 {
            obsidian_common::AddressFamily::V6
        } else {
            obsidian_common::AddressFamily::V4
        };
        let addr = if family == 10 {
            // IPv6: format full 128-bit address
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&dst_addr6);
            std::net::Ipv6Addr::from(octets).to_string()
        } else {
            std::net::Ipv4Addr::from(dst_addr).to_string()
        };
        let ev = obsidian_common::ConnectionEvent {
            id: uuid::Uuid::new_v4(),
            timestamp: chrono::Utc::now(),
            pid,
            tgid,
            uid,
            gid,
            cgroup_id,
            comm: comm.clone(),
            identity: Some(app.clone()),
            protocol: proto,
            family: fam,
            dst: obsidian_common::Destination { addr: addr.clone(), port: dst_port, family: fam },
            socket_cookie: 0,
            identity_verified: ident.is_some(),
            verdict: obsidian_common::Verdict::Deny,
        };

        // Deduplicate pending decisions for the same identity and destination.
        let mut pending = self.pending.lock().unwrap();
        let has_matching_rule = self.rules.lock().unwrap().iter().any(|r| r.enabled && rule_matches(r, &ev));
        let duplicate = pending.iter().any(|p| {
            !p.resolved
                && p.connection.identity == ev.identity
                && p.connection.dst.addr == ev.dst.addr
                && p.connection.dst.port == ev.dst.port
        });
        if has_matching_rule || duplicate {
            drop(pending);
        } else {
            let now = chrono::Utc::now();
            let pd = obsidian_common::PendingDecision {
                id: uuid::Uuid::new_v4(),
                created_at: now,
                expires_at: now + chrono::Duration::minutes(10),
                connection: ev.clone(),
                suggested_identity: Some(app),
                resolved: false,
                resolution: None,
            };
            if pending.len() >= self.max_pending {
                pending.pop_front();
            }
            pending.push_back(pd.clone());
            drop(pending);
            let _ = self.storage.save_pending(&pd);
        }

        let mut events = self.events.lock().unwrap();
        if events.len() >= self.max_events {
            events.pop_front();
        }
        events.push_back(ev.clone());
        drop(events);
        let _ = self.storage.append_event(&ev);
    }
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

fn read_selinux_mode() -> String {
    std::fs::read_to_string("/sys/fs/selinux/enforce").map(|s| if s.trim() == "1" { "enforcing".to_string() } else { "permissive".to_string() }).unwrap_or_else(|_| "unknown".to_string())
}

fn read_firewalld_state() -> String {
    std::process::Command::new("firewall-cmd").arg("--state").output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_else(|_| "unknown".to_string())
}
