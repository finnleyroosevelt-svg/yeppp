use crate::identity_resolver;
use crate::nftables::NftablesManager;
use crate::storage::Storage;
use chrono::{Duration, Utc};
use obsidian_bpf::{BpfEventHandler, BpfManager, EnfIdent};
use obsidian_common::{
    AddressFamily, ConnectionEvent, DaemonStatus, Destination, DiagnosticsInfo, FirewallRule,
    IpcRequest, IpcResponse, ObsidianError, PeerCredentials, PendingDecision, Protocol, Result,
    RuleAction, RuleDuration, RuleFilter, RuleScope, RuleUpdate, Verdict, API_VERSION,
};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;
use tracing::{error, warn};
use uuid::Uuid;

pub struct DaemonCore {
    pub storage: Storage,
    pub rules: Mutex<Vec<FirewallRule>>,
    pub pending: Mutex<VecDeque<PendingDecision>>,
    pub events: Mutex<VecDeque<ConnectionEvent>>,
    pub nft: NftablesManager,
    pub engine: crate::engine::EngineSupervisor,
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
    /// Serializes rule/nftables mutations and firewall reconciliation.
    rule_lock: Mutex<()>,
    config_summary: Mutex<String>,
    config_path: Mutex<String>,
    uid_only_mode: Mutex<bool>,
    trusted_executables: Mutex<Vec<(String, u64, u64)>>,
    shutdown_notify: tokio::sync::Notify,
}

fn proc_effective_uid(pid: u32) -> Option<u32> {
    if pid == 0 {
        return None;
    }
    let status = std::fs::read_to_string(format!("/proc/{}/status", pid)).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut it = rest.split_whitespace();
            let _real = it.next()?;
            let effective = it.next()?;
            return effective.parse().ok();
        }
    }
    None
}

fn rule_is_active(r: &FirewallRule) -> bool {
    if !r.enabled {
        return false;
    }
    match r.expires_at {
        Some(exp) => Utc::now() <= exp,
        None => true,
    }
}

/// Validate and normalize a rule so that anything nftables cannot enforce is
/// rejected instead of silently ignored.
fn validate_and_normalize_rule(
    rule: &mut FirewallRule,
    now: chrono::DateTime<Utc>,
) -> std::result::Result<(), String> {
    if rule.id.is_nil() {
        rule.id = Uuid::new_v4();
    }
    rule.name = rule.name.trim().to_string();
    if rule.name.is_empty() {
        return Err("rule name must not be empty".into());
    }
    if rule.name.len() > 200 {
        return Err("rule name too long".into());
    }
    if let Some(uid) = rule.uid {
        if uid == u32::MAX {
            return Err("invalid uid".into());
        }
    }
    if let Some(port) = rule.port {
        if port == 0 {
            return Err("rule port must be 1..=65535".into());
        }
    }
    match rule.protocol {
        Some(Protocol::Other(v)) => {
            return Err(format!("unsupported protocol {} (cannot be enforced)", v));
        }
        Some(Protocol::Icmp) => {
            if rule.port.is_some() {
                return Err("ICMP rules cannot have a port".into());
            }
        }
        Some(Protocol::Tcp) | Some(Protocol::Udp) => {}
        None => {
            if rule.port.is_some() {
                return Err("port match requires tcp or udp protocol".into());
            }
        }
    }
    if let Some(dst) = rule.dst.as_mut() {
        let ip: IpAddr = dst
            .addr
            .parse()
            .map_err(|_| format!("invalid destination address {}", dst.addr))?;
        dst.addr = ip.to_string();
        let actual_family = match ip {
            IpAddr::V4(_) => AddressFamily::V4,
            IpAddr::V6(_) => AddressFamily::V6,
        };
        if dst.family != actual_family {
            return Err("destination family does not match address".into());
        }
        if let Some(family) = rule.family {
            if family != dst.family {
                return Err("rule family does not match destination family".into());
            }
        } else {
            rule.family = Some(dst.family);
        }
        if matches!(rule.protocol, Some(Protocol::Icmp)) {
            if dst.port != 0 || rule.port.is_some() {
                return Err("ICMP destination cannot have a port".into());
            }
        } else if dst.port == 0 {
            match rule.port {
                Some(p) => dst.port = p,
                None => return Err("destination port must be 1..=65535".into()),
            }
        } else if let Some(p) = rule.port {
            if p != dst.port {
                return Err("rule port conflicts with destination port".into());
            }
        } else {
            rule.port = Some(dst.port);
        }
    }
    match &rule.scope {
        RuleScope::System => {}
        RuleScope::User(uid) => {
            if let Some(existing) = rule.uid {
                if existing != *uid {
                    return Err("rule scope uid conflicts with rule uid".into());
                }
            } else {
                rule.uid = Some(*uid);
            }
        }
        RuleScope::Service(_) | RuleScope::Container(_) => {
            if rule.uid.is_none() {
                return Err(
                    "service/container-scoped rule requires uid so nftables can enforce it".into(),
                );
            }
        }
    }
    if rule.identity.is_some() && rule.uid.is_none() {
        return Err("identity-specific rule requires uid so nftables can enforce it".into());
    }
    match rule.duration {
        RuleDuration::Temporary { expires } => {
            if expires <= now {
                return Err("temporary rule expiry must be in the future".into());
            }
            rule.expires_at = Some(expires);
        }
        RuleDuration::Permanent | RuleDuration::Session => {
            rule.expires_at = None;
        }
    }
    Ok(())
}

impl DaemonCore {
    pub fn new(
        storage: Storage,
        socket_path: String,
        engine: crate::engine::EngineSupervisor,
    ) -> Result<Self> {
        let now = Utc::now();
        let mut loaded_rules = storage
            .load_rules()
            .map_err(|e| ObsidianError::Internal(format!("failed to load stored rules: {}", e)))?;
        let mut retained_rules = Vec::with_capacity(loaded_rules.len());
        for mut r in loaded_rules.drain(..) {
            validate_and_normalize_rule(&mut r, now).map_err(|e| {
                ObsidianError::Internal(format!("invalid stored rule {}: {}", r.id, e))
            })?;
            let expired = r.expires_at.map(|e| now > e).unwrap_or(false);
            if expired || matches!(r.duration, RuleDuration::Session) {
                if let Err(e) = storage.delete_rule(r.id) {
                    return Err(ObsidianError::Internal(format!(
                        "failed to prune rule: {}",
                        e
                    )));
                }
                continue;
            }
            retained_rules.push(r);
        }
        let mut loaded_pending = storage.load_pending().map_err(|e| {
            ObsidianError::Internal(format!("failed to load stored pending decisions: {}", e))
        })?;
        let mut retained_pending = Vec::new();
        for p in loaded_pending.drain(..) {
            if p.expires_at <= now || p.resolved {
                if let Err(e) = storage.delete_pending(p.id) {
                    return Err(ObsidianError::Internal(format!(
                        "failed to prune pending decision: {}",
                        e
                    )));
                }
                continue;
            }
            retained_pending.push(p);
        }
        let events = storage
            .load_events(None, 1000)
            .map_err(|e| ObsidianError::Internal(format!("failed to load stored events: {}", e)))?;
        Ok(Self {
            storage,
            rules: Mutex::new(retained_rules),
            pending: Mutex::new(VecDeque::from(retained_pending)),
            events: Mutex::new(VecDeque::from(events)),
            nft: NftablesManager::new(),
            engine,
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
            rule_lock: Mutex::new(()),
            config_summary: Mutex::new(String::new()),
            config_path: Mutex::new("/etc/obsidian/obsidian.toml".to_string()),
            uid_only_mode: Mutex::new(false),
            trusted_executables: Mutex::new(Vec::new()),
            shutdown_notify: tokio::sync::Notify::new(),
        })
    }

    pub fn set_config_summary(&self, summary: String) {
        *self.config_summary.lock().unwrap() = summary;
    }

    pub fn set_config_path(&self, path: String) {
        *self.config_path.lock().unwrap() = path;
    }

    pub fn config_path(&self) -> String {
        self.config_path.lock().unwrap().clone()
    }

    pub fn validate_config(&self) -> Result<(bool, String)> {
        let path = self.config_path();
        match crate::config::validate_config_file(&path) {
            Ok(()) => Ok((true, "configuration is valid".into())),
            Err(e) => Ok((false, e)),
        }
    }

    /// Register an executable that is allowed to make outbound connections
    /// without a user firewall rule (Obsidian infrastructure). Identity is
    /// captured from the installed file metadata at registration time and is
    /// later compared with the executable observed by the kernel exec event.
    /// A name or comm value is never trusted.
    pub fn register_trusted_executable(&self, path: &str) {
        let clean = path.trim();
        if clean.is_empty() {
            warn!("refusing to register empty trusted executable path");
            return;
        }
        let canonical = match std::fs::canonicalize(clean) {
            Ok(p) => p,
            Err(e) => {
                warn!("trusted executable not registered ({}): {}", clean, e);
                return;
            }
        };
        use std::os::unix::fs::MetadataExt;
        let meta = match std::fs::metadata(&canonical) {
            Ok(m) => m,
            Err(e) => {
                warn!("trusted executable not registered ({}): {}", clean, e);
                return;
            }
        };
        if !meta.is_file() {
            warn!("trusted executable is not a regular file: {}", clean);
            return;
        }
        let entry = (
            canonical.to_string_lossy().to_string(),
            meta.dev(),
            meta.ino(),
        );
        let mut list = self.trusted_executables.lock().unwrap();
        if !list
            .iter()
            .any(|(p, d, i)| *p == entry.0 && *d == entry.1 && *i == entry.2)
        {
            list.push(entry);
        }
    }

    fn is_trusted_executable(&self, exe: &obsidian_common::ExecutableIdentity) -> bool {
        // Identity is the kernel file identity (device + inode) captured at
        // registration, verified through /proc/pid/exe. The pathname is not
        // trusted on its own and is not required to match byte-for-byte (the
        // kernel may append " (deleted)").
        let list = self.trusted_executables.lock().unwrap();
        list.iter()
            .any(|(_path, device, inode)| exe.device == *device && exe.inode == *inode)
    }

    /// True only when BPF identity refinement is actually attached and loaded.
    /// Identity-specific rules must not be installed in any other mode.
    pub fn set_uid_only_mode(&self, enabled: bool) {
        *self.uid_only_mode.lock().unwrap() = enabled;
    }

    pub fn uid_only_mode(&self) -> bool {
        *self.uid_only_mode.lock().unwrap()
    }

    pub fn per_app_enforcement_available(&self) -> bool {
        if *self.uid_only_mode.lock().unwrap() {
            return false;
        }
        *self.ebpf_attached.lock().unwrap()
            && self
                .bpf
                .lock()
                .unwrap()
                .as_ref()
                .map(|m| m.loaded())
                .unwrap_or(false)
    }

    pub fn request_shutdown(&self) {
        self.shutdown_notify.notify_one();
    }

    pub async fn wait_shutdown(&self) {
        self.shutdown_notify.notified().await;
    }

    fn active_rules(&self) -> Vec<FirewallRule> {
        self.rules
            .lock()
            .unwrap()
            .iter()
            .filter(|r| rule_is_active(r))
            .cloned()
            .collect()
    }

    fn record_reconcile_result(&self, result: &Result<()>) {
        match result {
            Ok(()) => {
                *self.firewall_reconciled.lock().unwrap() = true;
                *self.last_reconciliation_error.lock().unwrap() = None;
            }
            Err(e) => {
                *self.firewall_reconciled.lock().unwrap() = false;
                *self.last_reconciliation_error.lock().unwrap() = Some(e.to_string());
            }
        }
    }

    /// Atomically replace the nftables rule chain with the supplied set.
    fn install_rules_nft(&self, rules: &[FirewallRule]) -> Result<()> {
        self.nft.replace_rules(rules)
    }

    fn rollback_nft(&self, old_active: &[FirewallRule]) {
        if let Err(e) = self.install_rules_nft(old_active) {
            let msg = format!("nftables rollback failed: {}", e);
            error!("{}", msg);
            *self.firewall_reconciled.lock().unwrap() = false;
            *self.last_reconciliation_error.lock().unwrap() = Some(msg);
        }
    }

    fn persist_rule(&self, rule: &FirewallRule) -> Result<()> {
        self.storage
            .save_rule(rule)
            .map_err(|e| ObsidianError::Internal(format!("rule persistence failed: {}", e)))
    }

    fn require_admin(&self, peer: &PeerCredentials) -> Option<IpcResponse> {
        if crate::auth::is_admin(peer.uid, peer.pid) {
            None
        } else {
            Some(IpcResponse::Error {
                code: "UNAUTHORIZED".into(),
                message: "admin required".into(),
            })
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
            socket_path: self.socket_path.clone(),
        }
    }

    pub fn diagnostics(&self) -> DiagnosticsInfo {
        let mut sys = sysinfo::System::new_all();
        sys.refresh_all();
        DiagnosticsInfo {
            kernel_version: std::fs::read_to_string("/proc/version")
                .unwrap_or_default()
                .trim()
                .to_string(),
            selinux_mode: read_selinux_mode(),
            firewalld_state: read_firewalld_state(),
            nftables_tables: self.nft.list_tables().unwrap_or_default(),
            bpf_maps: vec![],
            ringbuf_drops: *self.ringbuf_drops.lock().unwrap(),
            cpu_usage: sys.global_cpu_usage() as f64,
            memory_bytes: sys.used_memory(),
        }
    }

    pub fn handle_request(&self, req: IpcRequest, peer: PeerCredentials) -> IpcResponse {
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
                let mut out: Vec<FirewallRule> = rules
                    .iter()
                    .filter(|r| matches_filter(r, &filter))
                    .cloned()
                    .collect();
                out.sort_by_key(|r| r.created_at);
                IpcResponse::Rules(out)
            }
            IpcRequest::RulesShow { id } => {
                let rules = self.rules.lock().unwrap();
                match rules.iter().find(|r| r.id == id).cloned() {
                    Some(r) => IpcResponse::Rule(r),
                    None => IpcResponse::Error {
                        code: "NOT_FOUND".into(),
                        message: format!("rule {}", id),
                    },
                }
            }
            IpcRequest::RulesAdd { rule } => {
                if let Some(resp) = self.require_admin(&peer) {
                    return resp;
                }
                let _guard = self.rule_lock.lock().unwrap();
                let now = Utc::now();
                let mut rule = rule;
                if let Err(e) = validate_and_normalize_rule(&mut rule, now) {
                    return IpcResponse::Error {
                        code: "INVALID".into(),
                        message: e,
                    };
                }
                if rule.identity.is_some() && !self.per_app_enforcement_available() {
                    return IpcResponse::Error {
                        code: "BLOCKED".into(),
                        message: "per-application enforcement is unavailable; identity-specific rules cannot be installed in UID-only mode".into(),
                    };
                }
                rule.created_at = now;
                rule.updated_at = now;
                rule.hit_count = 0;
                let old_rules = self.rules.lock().unwrap().clone();
                if old_rules.iter().any(|r| r.id == rule.id) {
                    return IpcResponse::Error {
                        code: "CONFLICT".into(),
                        message: "rule id already exists".into(),
                    };
                }
                let old_active: Vec<FirewallRule> = old_rules
                    .iter()
                    .filter(|r| rule_is_active(r))
                    .cloned()
                    .collect();
                let mut new_rules = old_rules.clone();
                new_rules.push(rule.clone());
                let new_active: Vec<FirewallRule> = new_rules
                    .iter()
                    .filter(|r| rule_is_active(r))
                    .cloned()
                    .collect();
                if let Err(e) = self.install_rules_nft(&new_active) {
                    return IpcResponse::Error {
                        code: "FIREWALL".into(),
                        message: e.to_string(),
                    };
                }
                if let Err(e) = self.persist_rule(&rule) {
                    self.rollback_nft(&old_active);
                    return IpcResponse::Error {
                        code: "STORAGE".into(),
                        message: e.to_string(),
                    };
                }
                *self.rules.lock().unwrap() = new_rules;
                if let Some(app) = rule.identity.clone() {
                    self.refresh_bpf_for_identity(&app);
                }
                IpcResponse::Rule(rule)
            }
            IpcRequest::RulesUpdate { id, update } => {
                if let Some(resp) = self.require_admin(&peer) {
                    return resp;
                }
                let _guard = self.rule_lock.lock().unwrap();
                let old_rules = self.rules.lock().unwrap().clone();
                let Some(idx) = old_rules.iter().position(|r| r.id == id) else {
                    return IpcResponse::Error {
                        code: "NOT_FOUND".into(),
                        message: format!("rule {}", id),
                    };
                };
                let old_rule = old_rules[idx].clone();
                let mut updated = old_rule.clone();
                if let Err(e) = apply_rule_update(&mut updated, update) {
                    return IpcResponse::Error {
                        code: "INVALID".into(),
                        message: e,
                    };
                }
                if updated.identity.is_some() && !self.per_app_enforcement_available() {
                    return IpcResponse::Error {
                        code: "BLOCKED".into(),
                        message: "per-application enforcement is unavailable; identity-specific rules cannot be installed in UID-only mode".into(),
                    };
                }
                let now = Utc::now();
                if let Err(e) = validate_and_normalize_rule(&mut updated, now) {
                    return IpcResponse::Error {
                        code: "INVALID".into(),
                        message: e,
                    };
                }
                updated.updated_at = now;
                let mut new_rules = old_rules.clone();
                new_rules[idx] = updated.clone();
                let old_active: Vec<FirewallRule> = old_rules
                    .iter()
                    .filter(|r| rule_is_active(r))
                    .cloned()
                    .collect();
                let new_active: Vec<FirewallRule> = new_rules
                    .iter()
                    .filter(|r| rule_is_active(r))
                    .cloned()
                    .collect();
                if let Err(e) = self.install_rules_nft(&new_active) {
                    return IpcResponse::Error {
                        code: "FIREWALL".into(),
                        message: e.to_string(),
                    };
                }
                if let Err(e) = self.persist_rule(&updated) {
                    self.rollback_nft(&old_active);
                    return IpcResponse::Error {
                        code: "STORAGE".into(),
                        message: e.to_string(),
                    };
                }
                *self.rules.lock().unwrap() = new_rules;
                if let Some(app) = old_rule.identity.clone() {
                    self.refresh_bpf_for_identity(&app);
                }
                if let Some(app) = updated.identity.clone() {
                    self.refresh_bpf_for_identity(&app);
                }
                IpcResponse::Rule(updated)
            }
            IpcRequest::RulesEnable { id } => match self.set_rule_enabled(id, true, &peer) {
                Ok(r) => IpcResponse::Rule(r),
                Err((code, message)) => IpcResponse::Error { code, message },
            },
            IpcRequest::RulesDisable { id } => match self.set_rule_enabled(id, false, &peer) {
                Ok(r) => IpcResponse::Rule(r),
                Err((code, message)) => IpcResponse::Error { code, message },
            },
            IpcRequest::RulesDelete { id } => {
                if let Some(resp) = self.require_admin(&peer) {
                    return resp;
                }
                let _guard = self.rule_lock.lock().unwrap();
                let old_rules = self.rules.lock().unwrap().clone();
                let Some(idx) = old_rules.iter().position(|r| r.id == id) else {
                    return IpcResponse::Error {
                        code: "NOT_FOUND".into(),
                        message: format!("rule {}", id),
                    };
                };
                let removed = old_rules[idx].clone();
                let mut new_rules = old_rules.clone();
                new_rules.remove(idx);
                let old_active: Vec<FirewallRule> = old_rules
                    .iter()
                    .filter(|r| rule_is_active(r))
                    .cloned()
                    .collect();
                let new_active: Vec<FirewallRule> = new_rules
                    .iter()
                    .filter(|r| rule_is_active(r))
                    .cloned()
                    .collect();
                if let Err(e) = self.install_rules_nft(&new_active) {
                    return IpcResponse::Error {
                        code: "FIREWALL".into(),
                        message: e.to_string(),
                    };
                }
                if let Err(e) = self.storage.delete_rule(id) {
                    self.rollback_nft(&old_active);
                    return IpcResponse::Error {
                        code: "STORAGE".into(),
                        message: format!("rule deletion persistence failed: {}", e),
                    };
                }
                *self.rules.lock().unwrap() = new_rules;
                if let Some(app) = removed.identity {
                    self.refresh_bpf_for_identity(&app);
                }
                IpcResponse::Ok
            }
            IpcRequest::PendingList => {
                let mut pending = self.pending.lock().unwrap();
                let now = Utc::now();
                let expired: Vec<Uuid> = pending
                    .iter()
                    .filter(|p| p.expires_at <= now || p.resolved)
                    .map(|p| p.id)
                    .collect();
                pending.retain(|p| p.expires_at > now && !p.resolved);
                for id in expired {
                    if let Err(e) = self.storage.delete_pending(id) {
                        warn!("failed to delete expired pending {}: {}", id, e);
                    }
                }
                let out: Vec<PendingDecision> = pending.iter().cloned().collect();
                IpcResponse::Pending(out)
            }
            IpcRequest::PendingShow { id } => {
                let pending = self.pending.lock().unwrap();
                match pending.iter().find(|p| p.id == id).cloned() {
                    Some(p) => IpcResponse::PendingOne(p),
                    None => IpcResponse::Error {
                        code: "NOT_FOUND".into(),
                        message: format!("pending {}", id),
                    },
                }
            }
            IpcRequest::PendingAllow {
                id,
                duration,
                scope,
            } => {
                if let Some(resp) = self.require_admin(&peer) {
                    return resp;
                }
                let result = self.resolve_pending(id, &peer, Some((duration, scope)), true);
                match result {
                    Ok(()) => IpcResponse::Ok,
                    Err((code, message)) => IpcResponse::Error { code, message },
                }
            }
            IpcRequest::PendingDeny { id, duration } => {
                if let Some(resp) = self.require_admin(&peer) {
                    return resp;
                }
                let result =
                    self.resolve_pending(id, &peer, Some((duration, RuleScope::System)), false);
                match result {
                    Ok(()) => IpcResponse::Ok,
                    Err((code, message)) => IpcResponse::Error { code, message },
                }
            }
            IpcRequest::Events { since, limit } => {
                let events = self.events.lock().unwrap();
                let mut out: Vec<ConnectionEvent> = events.iter().cloned().collect();
                if let Some(s) = since {
                    out.retain(|e| e.timestamp > s);
                }
                if out.len() > limit {
                    out = out.split_off(out.len() - limit);
                }
                IpcResponse::Events(out)
            }
            IpcRequest::EventsFollow { since } => {
                let events = self.events.lock().unwrap();
                let mut out: Vec<ConnectionEvent> = events.iter().cloned().collect();
                if let Some(s) = since {
                    out.retain(|e| e.timestamp > s);
                }
                IpcResponse::Events(out)
            }
            IpcRequest::Shutdown => {
                if let Some(resp) = self.require_admin(&peer) {
                    return resp;
                }
                self.request_shutdown();
                IpcResponse::Ok
            }
            IpcRequest::Health => IpcResponse::Health(self.status()),
            IpcRequest::FirewallStatus => {
                let tables = self.nft.list_tables().unwrap_or_default();
                let present = tables.iter().any(|t| t.contains("obsidian"));
                let info = obsidian_common::FirewallStatusInfo {
                    backend: "nftables".to_string(),
                    tables,
                    obsidian_table_present: present,
                    rules_count: self.active_rules().len(),
                    default_policy: "drop".to_string(),
                };
                IpcResponse::FirewallStatus(info)
            }
            IpcRequest::EnforcementStatus => {
                let idents = self.bpf_identities.lock().unwrap().len();
                let ebpf_attached = *self.ebpf_attached.lock().unwrap();
                let bpf_loaded = self
                    .bpf
                    .lock()
                    .unwrap()
                    .as_ref()
                    .map(|m| m.loaded())
                    .unwrap_or(false);
                let mode = if self.uid_only_mode() {
                    "uid-only-explicit".to_string()
                } else if ebpf_attached && bpf_loaded {
                    "full-per-app".to_string()
                } else {
                    "blocked-per-app".to_string()
                };
                let info = obsidian_common::EnforcementStatusInfo {
                    ebpf_attached,
                    bpf_loaded,
                    mode,
                    ringbuf_drops: *self.ringbuf_drops.lock().unwrap(),
                    identities_tracked: idents,
                    pending_count: self.pending.lock().unwrap().len(),
                };
                IpcResponse::EnforcementStatus(info)
            }
            IpcRequest::AppsList => {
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
            IpcRequest::AppIdentify { pid } => match identity_resolver::resolve_process(pid) {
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
                Err(e) => IpcResponse::Error {
                    code: "NOT_FOUND".into(),
                    message: e.to_string(),
                },
            },
            IpcRequest::ConfigShow => {
                let cfg = self.config_summary.lock().unwrap().clone();
                let cfg = if cfg.is_empty() {
                    format!(
                        "socket_path={}\nadapter_socket={}\nhelper_socket={}\nrules_count={}\npending_count={}\nevents_count={}\nebpf_attached={}",
                        self.socket_path,
                        self.engine.socket_path(),
                        crate::helper::HELPER_SOCKET_PATH,
                        self.rules.lock().unwrap().len(),
                        self.pending.lock().unwrap().len(),
                        self.events.lock().unwrap().len(),
                        *self.ebpf_attached.lock().unwrap()
                    )
                } else {
                    cfg
                };
                IpcResponse::Config(cfg)
            }
            IpcRequest::Logs { lines } => {
                let events = self.events.lock().unwrap();
                let mut out: Vec<String> = Vec::new();
                for e in events.iter().rev().take(lines) {
                    out.push(format!(
                        "{} {} {} -> {}:{} {:?}",
                        e.timestamp, e.comm, e.pid, e.dst.addr, e.dst.port, e.verdict
                    ));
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
                };
                IpcResponse::Recovery(info)
            }
            // --- Obsidian networking engine delegation (adapter -> Mihomo) ---
            IpcRequest::NetworkStatus => match self.engine.status() {
                Ok(s) => IpcResponse::NetworkStatus(s),
                Err(e) => IpcResponse::Error {
                    code: "ENGINE".into(),
                    message: e.to_string(),
                },
            },
            IpcRequest::NetworkStart => {
                if let Some(resp) = self.require_admin(&peer) {
                    return resp;
                }
                match self.engine.start() {
                    Ok(_) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        code: "ENGINE".into(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::NetworkStop => {
                if let Some(resp) = self.require_admin(&peer) {
                    return resp;
                }
                match self.engine.stop() {
                    Ok(_) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        code: "ENGINE".into(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::NetworkRestart => {
                if let Some(resp) = self.require_admin(&peer) {
                    return resp;
                }
                match self.engine.restart() {
                    Ok(_) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        code: "ENGINE".into(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::ProfileList => match self.engine.profile_list() {
                Ok(v) => IpcResponse::ProfileList(v),
                Err(e) => IpcResponse::Error {
                    code: "ENGINE".into(),
                    message: e.to_string(),
                },
            },
            IpcRequest::ProfileImport { name, content } => {
                if let Some(resp) = self.require_admin(&peer) {
                    return resp;
                }
                match self.engine.profile_import(&name, &content) {
                    Ok(p) => IpcResponse::Profile(p),
                    Err(e) => IpcResponse::Error {
                        code: "ENGINE".into(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::ProfileImportUrl { name, url } => {
                if let Some(resp) = self.require_admin(&peer) {
                    return resp;
                }
                match self.engine.profile_import_url(&name, &url) {
                    Ok(p) => IpcResponse::Profile(p),
                    Err(e) => IpcResponse::Error {
                        code: "ENGINE".into(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::ProfileExport { id } => match self.engine.profile_export(&id) {
                Ok(s) => IpcResponse::ProfileContent(s),
                Err(e) => IpcResponse::Error {
                    code: "ENGINE".into(),
                    message: e.to_string(),
                },
            },
            IpcRequest::ProfileShow { id } => match self.engine.profile_show(&id) {
                Ok(p) => IpcResponse::Profile(p),
                Err(e) => IpcResponse::Error {
                    code: "ENGINE".into(),
                    message: e.to_string(),
                },
            },
            IpcRequest::ProfileUse { id } => {
                if let Some(resp) = self.require_admin(&peer) {
                    return resp;
                }
                match self.engine.profile_use(&id) {
                    Ok(_) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        code: "ENGINE".into(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::ProfileUpdate { id } => {
                if let Some(resp) = self.require_admin(&peer) {
                    return resp;
                }
                match self.engine.profile_update(&id) {
                    Ok(_) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        code: "ENGINE".into(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::ProfileDelete { id } => {
                if let Some(resp) = self.require_admin(&peer) {
                    return resp;
                }
                match self.engine.profile_delete(&id) {
                    Ok(_) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        code: "ENGINE".into(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::ProxyList => match self.engine.proxy_list() {
                Ok(v) => IpcResponse::ProxyList(v),
                Err(e) => IpcResponse::Error {
                    code: "ENGINE".into(),
                    message: e.to_string(),
                },
            },
            IpcRequest::ProxySelect { group, proxy } => {
                if let Some(resp) = self.require_admin(&peer) {
                    return resp;
                }
                match self.engine.proxy_select(&group, &proxy) {
                    Ok(_) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        code: "ENGINE".into(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::ProxyGroupList => match self.engine.group_list() {
                Ok(v) => IpcResponse::ProxyGroups(v),
                Err(e) => IpcResponse::Error {
                    code: "ENGINE".into(),
                    message: e.to_string(),
                },
            },
            IpcRequest::ProxyGroupSelect { group, proxy } => {
                if let Some(resp) = self.require_admin(&peer) {
                    return resp;
                }
                match self.engine.group_select(&group, &proxy) {
                    Ok(_) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        code: "ENGINE".into(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::RoutingRulesList => match self.engine.routing_rules() {
                Ok(v) => IpcResponse::RoutingRules(v),
                Err(e) => IpcResponse::Error {
                    code: "ENGINE".into(),
                    message: e.to_string(),
                },
            },
            IpcRequest::ProviderList => match self.engine.provider_list() {
                Ok(v) => IpcResponse::ProviderList(v),
                Err(e) => IpcResponse::Error {
                    code: "ENGINE".into(),
                    message: e.to_string(),
                },
            },
            IpcRequest::ProviderUpdate { name } => {
                if let Some(resp) = self.require_admin(&peer) {
                    return resp;
                }
                match self.engine.provider_update(&name) {
                    Ok(_) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        code: "ENGINE".into(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::DnsStatus => match self.engine.dns_status() {
                Ok(d) => IpcResponse::DnsStatus(d),
                Err(e) => IpcResponse::Error {
                    code: "ENGINE".into(),
                    message: e.to_string(),
                },
            },
            IpcRequest::TunStatus => match self.engine.tun_status() {
                Ok(t) => IpcResponse::TunStatus(t),
                Err(e) => IpcResponse::Error {
                    code: "ENGINE".into(),
                    message: e.to_string(),
                },
            },
            IpcRequest::ConnectionDiagnostics => match self.engine.connection_diagnostics() {
                Ok(c) => IpcResponse::ConnectionDiagnostics(c),
                Err(e) => IpcResponse::Error {
                    code: "ENGINE".into(),
                    message: e.to_string(),
                },
            },
            IpcRequest::EngineDiagnostics => match self.engine.diagnostics() {
                Ok(d) => IpcResponse::EngineDiagnostics(d),
                Err(e) => IpcResponse::Error {
                    code: "ENGINE".into(),
                    message: e.to_string(),
                },
            },
            IpcRequest::FirewallReload => {
                if let Some(resp) = self.require_admin(&peer) {
                    return resp;
                }
                match self
                    .nft
                    .ensure_base()
                    .and_then(|_| self.reconcile_firewall())
                {
                    Ok(()) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        code: "FIREWALL".into(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::FirewallReconcile => {
                if let Some(resp) = self.require_admin(&peer) {
                    return resp;
                }
                match self.reconcile_firewall() {
                    Ok(()) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        code: "FIREWALL".into(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::AppsRefresh => {
                let rules = self.rules.lock().unwrap().clone();
                for r in rules {
                    if let Some(app) = r.identity {
                        self.refresh_bpf_for_identity(&app);
                    }
                }
                IpcResponse::Ok
            }
            IpcRequest::AppShow { pid } => match identity_resolver::resolve_process(pid) {
                Ok(p) => IpcResponse::App(obsidian_common::AppEntry {
                    pid: p.pid,
                    comm: p.comm.clone(),
                    uid: p.uid,
                    identity: Some(identity_resolver::identity_from_process(&p)),
                    verified: identity_resolver::verify_identity(&p, p.start_time_ticks),
                }),
                Err(e) => IpcResponse::Error {
                    code: "NOT_FOUND".into(),
                    message: e.to_string(),
                },
            },
            IpcRequest::RulesValidateAll => {
                let rules = self.rules.lock().unwrap().clone();
                let now = Utc::now();
                let mut valid = true;
                let mut message = format!("validated {} rules", rules.len());
                for r in rules {
                    let mut rr = r;
                    if let Err(e) = validate_and_normalize_rule(&mut rr, now) {
                        valid = false;
                        message = format!("invalid rule {}: {}", rr.id, e);
                        break;
                    }
                }
                IpcResponse::Validation { valid, message }
            }
            IpcRequest::RulesValidate { rule } => {
                let mut r = rule;
                let now = Utc::now();
                match validate_and_normalize_rule(&mut r, now) {
                    Ok(()) => IpcResponse::Validation {
                        valid: true,
                        message: "rule is valid".into(),
                    },
                    Err(e) => IpcResponse::Validation {
                        valid: false,
                        message: e,
                    },
                }
            }
            IpcRequest::ProfileValidate { content } => match self.engine.profile_validate(&content)
            {
                Ok((valid, message)) => IpcResponse::Validation { valid, message },
                Err(e) => IpcResponse::Error {
                    code: "ENGINE".into(),
                    message: e.to_string(),
                },
            },
            IpcRequest::ProxyTest { proxy, url } => {
                match self.engine.proxy_test(&proxy, url.as_deref()) {
                    Ok(v) => v,
                    Err(e) => IpcResponse::Error {
                        code: "ENGINE".into(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::ProxyLatency { proxy, url } => {
                match self.engine.proxy_latency(&proxy, url.as_deref()) {
                    Ok(v) => v,
                    Err(e) => IpcResponse::Error {
                        code: "ENGINE".into(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::ProxyGroupShow { group } => match self.engine.proxy_group_show(&group) {
                Ok(v) => IpcResponse::ProxyGroup(v),
                Err(e) => IpcResponse::Error {
                    code: "ENGINE".into(),
                    message: e.to_string(),
                },
            },
            IpcRequest::ProxyGroupTest { group, url } => {
                match self.engine.proxy_group_test(&group, url.as_deref()) {
                    Ok(v) => v,
                    Err(e) => IpcResponse::Error {
                        code: "ENGINE".into(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::RoutingTest { destination } => match self.engine.routing_test(&destination)
            {
                Ok(v) => IpcResponse::RoutingDecision(v),
                Err(e) => IpcResponse::Error {
                    code: "ENGINE".into(),
                    message: e.to_string(),
                },
            },
            IpcRequest::RoutingValidate => match self.engine.routing_validate() {
                Ok(v) => v,
                Err(e) => IpcResponse::Error {
                    code: "ENGINE".into(),
                    message: e.to_string(),
                },
            },
            IpcRequest::DnsCacheClear => match self.engine.dns_cache_clear() {
                Ok(()) => IpcResponse::Ok,
                Err(e) => IpcResponse::Error {
                    code: "ENGINE".into(),
                    message: e.to_string(),
                },
            },
            IpcRequest::DnsTest { domain } => match self.engine.dns_test(&domain) {
                Ok(v) => IpcResponse::DnsTest(v),
                Err(e) => IpcResponse::Error {
                    code: "ENGINE".into(),
                    message: e.to_string(),
                },
            },
            IpcRequest::ConfigValidate => match self.validate_config() {
                Ok((valid, message)) => IpcResponse::Validation { valid, message },
                Err(e) => IpcResponse::Error {
                    code: "CONFIG".into(),
                    message: e.to_string(),
                },
            },
            IpcRequest::ConfigPath => IpcResponse::ConfigPath(self.config_path()),
            IpcRequest::EngineCompatibility => match self.engine.compatibility() {
                Ok(v) => IpcResponse::Compatibility(v),
                Err(e) => IpcResponse::Error {
                    code: "ENGINE".into(),
                    message: e.to_string(),
                },
            },
        }
    }

    fn set_rule_enabled(
        &self,
        id: Uuid,
        enable: bool,
        peer: &PeerCredentials,
    ) -> std::result::Result<FirewallRule, (String, String)> {
        if let Some(resp) = self.require_admin(peer) {
            return Err(match resp {
                IpcResponse::Error { code, message } => (code, message),
                _ => ("UNAUTHORIZED".into(), "admin required".into()),
            });
        }
        let _guard = self.rule_lock.lock().unwrap();
        let old_rules = self.rules.lock().unwrap().clone();
        let Some(idx) = old_rules.iter().position(|r| r.id == id) else {
            return Err(("NOT_FOUND".into(), format!("rule {}", id)));
        };
        let mut updated = old_rules[idx].clone();
        updated.enabled = enable;
        let now = Utc::now();
        updated.updated_at = now;
        validate_and_normalize_rule(&mut updated, now).map_err(|e| ("INVALID".to_string(), e))?;
        let mut new_rules = old_rules.clone();
        new_rules[idx] = updated.clone();
        let old_active: Vec<FirewallRule> = old_rules
            .iter()
            .filter(|r| rule_is_active(r))
            .cloned()
            .collect();
        let new_active: Vec<FirewallRule> = new_rules
            .iter()
            .filter(|r| rule_is_active(r))
            .cloned()
            .collect();
        self.install_rules_nft(&new_active)
            .map_err(|e| ("FIREWALL".to_string(), e.to_string()))?;
        if let Err(e) = self.persist_rule(&updated) {
            self.rollback_nft(&old_active);
            return Err(("STORAGE".to_string(), e.to_string()));
        }
        *self.rules.lock().unwrap() = new_rules;
        if let Some(app) = updated.identity.clone() {
            self.refresh_bpf_for_identity(&app);
        }
        Ok(updated)
    }

    /// Approve or deny a pending request transactionally. Pending removal and
    /// rule installation happen only after validation and nftables success.
    fn resolve_pending(
        &self,
        id: Uuid,
        peer: &PeerCredentials,
        params: Option<(RuleDuration, RuleScope)>,
        allow: bool,
    ) -> std::result::Result<(), (String, String)> {
        let _guard = self.rule_lock.lock().unwrap();
        let now = Utc::now();
        let (pd, duration, scope) = {
            let mut pending = self.pending.lock().unwrap();
            let Some(idx) = pending.iter().position(|p| p.id == id) else {
                return Err(("NOT_FOUND".into(), format!("pending {}", id)));
            };
            let pd = pending[idx].clone();
            if pd.expires_at <= now || pd.resolved {
                pending.remove(idx);
                drop(pending);
                if let Err(e) = self.storage.delete_pending(id) {
                    warn!("failed to delete expired pending {}: {}", id, e);
                }
                return Err((
                    "EXPIRED".into(),
                    "pending decision is expired or resolved".into(),
                ));
            }
            // Self-approval guard: the requesting process may not approve or
            // deny its own pending network access, even if it somehow has
            // admin credentials.
            if peer.pid != 0 && pd.connection.pid == peer.pid && pd.connection.uid == peer.uid {
                return Err((
                    "SELF_APPROVAL".into(),
                    "the requesting process cannot decide its own pending request".into(),
                ));
            }
            let (duration, scope) = params.ok_or_else(|| {
                (
                    "INVALID".to_string(),
                    "missing pending decision parameters".to_string(),
                )
            })?;
            (pd, duration, scope)
        };
        let conn = &pd.connection;
        if conn.identity.is_some() && !self.per_app_enforcement_available() {
            return Err((
                "BLOCKED".into(),
                "per-application enforcement is unavailable; identity-specific decisions cannot be applied in UID-only mode".into(),
            ));
        }
        if conn.identity.is_some() && conn.pid > 0 && conn.start_time_ticks > 0 {
            match identity_resolver::resolve_process(conn.pid) {
                Ok(p) => {
                    if !identity_resolver::verify_identity(&p, conn.start_time_ticks) {
                        return Err((
                            "STALE_IDENTITY".into(),
                            "process identity changed before authorization (fail closed)".into(),
                        ));
                    }
                }
                Err(_) => {
                    return Err((
                        "STALE_IDENTITY".into(),
                        "process no longer exists (fail closed)".into(),
                    ));
                }
            }
        }
        let action = if allow {
            RuleAction::Allow
        } else {
            RuleAction::Deny
        };
        let mut rule = FirewallRule {
            id: Uuid::new_v4(),
            name: format!(
                "{} {}",
                if allow { "allow" } else { "deny" },
                if conn.comm.is_empty() {
                    "unknown"
                } else {
                    &conn.comm
                }
            ),
            enabled: true,
            action,
            duration,
            identity: conn.identity.clone(),
            scope: if allow { scope } else { RuleScope::System },
            protocol: Some(conn.protocol),
            family: Some(conn.family),
            dst: Some(conn.dst.clone()),
            port: Some(conn.dst.port),
            uid: Some(conn.uid),
            created_at: now,
            updated_at: now,
            hit_count: 0,
            expires_at: None,
        };
        validate_and_normalize_rule(&mut rule, now).map_err(|e| ("INVALID".to_string(), e))?;
        let old_rules = self.rules.lock().unwrap().clone();
        let old_active: Vec<FirewallRule> = old_rules
            .iter()
            .filter(|r| rule_is_active(r))
            .cloned()
            .collect();
        let mut new_rules = old_rules.clone();
        new_rules.push(rule.clone());
        let new_active: Vec<FirewallRule> = new_rules
            .iter()
            .filter(|r| rule_is_active(r))
            .cloned()
            .collect();
        self.install_rules_nft(&new_active)
            .map_err(|e| ("FIREWALL".to_string(), e.to_string()))?;
        if let Err(e) = self.persist_rule(&rule) {
            self.rollback_nft(&old_active);
            return Err(("STORAGE".to_string(), e.to_string()));
        }
        *self.rules.lock().unwrap() = new_rules;
        if let Some(app) = rule.identity.clone() {
            self.refresh_bpf_for_identity(&app);
        }
        // Remove the pending entry only after the rule is installed.
        self.pending.lock().unwrap().retain(|p| p.id != id);
        if let Err(e) = self.storage.delete_pending(id) {
            return Err((
                "STORAGE".to_string(),
                format!(
                    "decision applied but pending persistence cleanup failed: {}",
                    e
                ),
            ));
        }
        Ok(())
    }

    /// Authorize an inbound connection proxied by the native engine. The Core
    /// remains authoritative. The helper has already verified that `pid`, if
    /// nonzero, owns the client socket and that its uid matches `uid`.
    pub fn authorize_engine_connection(
        &self,
        pid: u32,
        uid: u32,
        comm: &str,
        protocol: Protocol,
        family: AddressFamily,
        dst: Destination,
    ) -> (bool, String) {
        if pid > 0 {
            match proc_effective_uid(pid) {
                Some(pu) if pu == uid => {}
                _ => {
                    return (
                        false,
                        "process uid could not be verified (fail closed)".into(),
                    )
                }
            }
        }
        if let Err(e) = validate_destination(&protocol, &family, &dst) {
            return (false, format!("invalid authorization request: {}", e));
        }
        let resolved = if pid > 0 {
            identity_resolver::resolve_process(pid).ok()
        } else {
            None
        };
        let identity = resolved
            .as_ref()
            .map(identity_resolver::identity_from_process);
        let identity_verified = resolved
            .as_ref()
            .map(|p| identity_resolver::verify_identity(p, p.start_time_ticks))
            .unwrap_or(false);
        let ev = ConnectionEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            pid,
            tgid: resolved.as_ref().map(|p| p.tgid).unwrap_or(pid),
            start_time_ticks: resolved.as_ref().map(|p| p.start_time_ticks).unwrap_or(0),
            uid,
            gid: resolved.as_ref().map(|p| p.gid).unwrap_or(uid),
            cgroup_id: resolved.as_ref().map(|p| p.cgroup_id).unwrap_or(0),
            comm: comm.to_string(),
            identity: identity.clone(),
            protocol,
            family,
            dst: dst.clone(),
            socket_cookie: 0,
            identity_verified,
            verdict: Verdict::Deny,
            start_boottime_ns: 0,
        };
        let matched = {
            let mut rules = self.rules.lock().unwrap();
            if let Some(idx) = rules.iter().position(|r| rule_matches(r, &ev)) {
                let action = rules[idx].action;
                rules[idx].hit_count = rules[idx].hit_count.saturating_add(1);
                let cloned = rules[idx].clone();
                drop(rules);
                if let Err(e) = self.persist_rule(&cloned) {
                    warn!("failed to persist rule hit count: {}", e);
                }
                Some(action)
            } else {
                None
            }
        };
        if let Some(action) = matched {
            return match action {
                RuleAction::Allow => (true, "allowed by rule".into()),
                RuleAction::Deny => (false, "denied by rule".into()),
            };
        }
        // No matching rule: record pending (deduplicated) and deny.
        let mut ev = ev;
        ev.verdict = Verdict::Deny;
        let duplicate = {
            let mut pending = self.pending.lock().unwrap();
            let dup = pending.iter().any(|p| {
                !p.resolved
                    && p.connection.pid == ev.pid
                    && p.connection.start_time_ticks == ev.start_time_ticks
                    && p.connection.identity == ev.identity
                    && p.connection.dst.addr == ev.dst.addr
                    && p.connection.dst.port == ev.dst.port
                    && p.connection.protocol == ev.protocol
            });
            if !dup {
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
                if pending.len() >= self.max_pending {
                    pending.pop_front();
                }
                pending.push_back(pd.clone());
                drop(pending);
                if let Err(e) = self.storage.save_pending(&pd) {
                    warn!("failed to persist pending decision: {}", e);
                }
            }
            dup
        };
        let _ = duplicate;
        if let Err(e) = self.storage.append_event(&ev) {
            warn!("failed to persist connection event: {}", e);
        }
        let mut events = self.events.lock().unwrap();
        if events.len() >= self.max_events {
            events.pop_front();
        }
        events.push_back(ev);
        (
            false,
            "no matching rule; request denied and pending decision created".into(),
        )
    }

    /// Authorize a TUN-forwarded destination. The per-app nftables policy has
    /// already decided whether the packet may leave the host; this check is a
    /// fail-closed defense in depth for the engine data path and ignores
    /// uid/identity/scope because the TUN packet itself carries no identity.
    pub fn authorize_tun_connection(
        &self,
        protocol: Protocol,
        family: AddressFamily,
        dst: Destination,
    ) -> (bool, String) {
        if let Err(e) = validate_destination(&protocol, &family, &dst) {
            return (false, format!("invalid TUN authorization request: {}", e));
        }
        let now = Utc::now();
        let rules = self.rules.lock().unwrap();
        for r in rules.iter() {
            if !rule_is_active(r) {
                continue;
            }
            let expiry_ok = r.expires_at.map(|e| now <= e).unwrap_or(true);
            if !expiry_ok {
                continue;
            }
            if let Some(p) = r.protocol {
                if p != protocol {
                    continue;
                }
            }
            if let Some(f) = r.family {
                if f != family {
                    continue;
                }
            }
            if let Some(port) = r.port {
                if port != dst.port {
                    continue;
                }
            }
            if let Some(rdst) = &r.dst {
                if rdst.addr != dst.addr || rdst.family != family {
                    continue;
                }
                if rdst.port != 0 && rdst.port != dst.port {
                    continue;
                }
            }
            return match r.action {
                RuleAction::Allow => (true, "allowed by network rule".into()),
                RuleAction::Deny => (false, "denied by network rule".into()),
            };
        }
        (
            false,
            "no matching network allow rule; TUN destination denied (fail closed)".into(),
        )
    }

    /// Called when a connection attempt is observed (from eBPF). Blocks by
    /// default: records a pending decision for unknown traffic.
    pub fn observe_connection(&self, ev: ConnectionEvent) {
        let mut ev = ev;
        let now = Utc::now();
        let matched = {
            let mut rules = self.rules.lock().unwrap();
            if let Some(idx) = rules.iter().position(|r| rule_matches(r, &ev)) {
                let action = rules[idx].action;
                rules[idx].hit_count = rules[idx].hit_count.saturating_add(1);
                let cloned = rules[idx].clone();
                drop(rules);
                if let Err(e) = self.persist_rule(&cloned) {
                    warn!("failed to persist rule hit count: {}", e);
                }
                Some(action)
            } else {
                None
            }
        };
        let verdict = match matched {
            Some(RuleAction::Allow) => Verdict::Allow,
            _ => Verdict::Deny,
        };
        ev.verdict = verdict;
        if let Err(e) = self.storage.append_event(&ev) {
            warn!("failed to persist connection event: {}", e);
        }
        {
            let mut events = self.events.lock().unwrap();
            if events.len() >= self.max_events {
                events.pop_front();
            }
            events.push_back(ev.clone());
        }
        if matched.is_none() {
            let mut pending = self.pending.lock().unwrap();
            let dup = pending.iter().any(|p| {
                !p.resolved
                    && p.connection.pid == ev.pid
                    && p.connection.start_time_ticks == ev.start_time_ticks
                    && p.connection.identity == ev.identity
                    && p.connection.dst.addr == ev.dst.addr
                    && p.connection.dst.port == ev.dst.port
                    && p.connection.protocol == ev.protocol
            });
            if !dup {
                let pd = PendingDecision {
                    id: Uuid::new_v4(),
                    created_at: now,
                    expires_at: now + Duration::minutes(10),
                    connection: ev.clone(),
                    suggested_identity: ev.identity.clone(),
                    resolved: false,
                    resolution: None,
                };
                if pending.len() >= self.max_pending {
                    pending.pop_front();
                }
                pending.push_back(pd.clone());
                drop(pending);
                if let Err(e) = self.storage.save_pending(&pd) {
                    warn!("failed to persist pending decision: {}", e);
                }
            }
        }
    }

    pub fn attach_bpf(self: &std::sync::Arc<Self>, obj_path: &str) -> Result<()> {
        let mgr = BpfManager::start(self.clone(), obj_path)?;
        *self.bpf.lock().unwrap() = Some(mgr);
        *self.ebpf_attached.lock().unwrap() = true;
        Ok(())
    }

    pub fn reconcile_firewall(&self) -> Result<()> {
        let _guard = self.rule_lock.lock().unwrap();
        let result = (|| -> Result<()> {
            let active = self.active_rules();
            self.nft.replace_rules(&active)?;
            Ok(())
        })();
        self.record_reconcile_result(&result);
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
        let allow_rules: Vec<FirewallRule> = self
            .rules
            .lock()
            .unwrap()
            .iter()
            .filter(|r| {
                rule_is_active(r)
                    && r.action == RuleAction::Allow
                    && r.identity.as_ref() == Some(app)
            })
            .cloned()
            .collect();
        let idents = self.enf_idents_for_identity(app);
        let mgr_guard = self.bpf.lock().unwrap();
        let Some(mgr) = mgr_guard.as_ref() else {
            return;
        };
        if allow_rules.is_empty() {
            for id in &idents {
                let rc = mgr.revoke(id);
                if rc != 0 {
                    warn!("BPF revoke failed for {:?}: rc={}", id, rc);
                    *self.last_reconciliation_error.lock().unwrap() =
                        Some(format!("BPF revoke failed: rc={}", rc));
                }
            }
        } else {
            let now = Utc::now();
            let mut expiry = 0u32;
            let mut permanent = false;
            for r in &allow_rules {
                match r.duration {
                    RuleDuration::Permanent | RuleDuration::Session => permanent = true,
                    RuleDuration::Temporary { expires } => {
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
                let rc = mgr.approve(id, expiry, 0);
                if rc != 0 {
                    warn!("BPF approve failed for {:?}: rc={}", id, rc);
                    *self.last_reconciliation_error.lock().unwrap() =
                        Some(format!("BPF approve failed: rc={}", rc));
                }
            }
        }
    }

    pub fn expire_pending(&self) -> Result<()> {
        let now = Utc::now();
        let expired: Vec<Uuid> = {
            let pending = self.pending.lock().unwrap();
            pending
                .iter()
                .filter(|p| p.expires_at <= now)
                .map(|p| p.id)
                .collect()
        };
        let mut first_err: Option<String> = None;
        for id in &expired {
            self.pending.lock().unwrap().retain(|p| p.id != *id);
            if let Err(e) = self.storage.delete_pending(*id) {
                let msg = format!("failed to delete expired pending {}: {}", id, e);
                warn!("{}", msg);
                if first_err.is_none() {
                    first_err = Some(msg);
                }
            }
        }
        match first_err {
            Some(e) => Err(ObsidianError::Internal(e)),
            None => Ok(()),
        }
    }

    pub fn expire_rules(&self) -> Result<()> {
        let now = Utc::now();
        let _guard = self.rule_lock.lock().unwrap();
        let old_rules = self.rules.lock().unwrap().clone();
        let expired: Vec<FirewallRule> = old_rules
            .iter()
            .filter(|r| r.expires_at.map(|e| now > e).unwrap_or(false))
            .cloned()
            .collect();
        if expired.is_empty() {
            return Ok(());
        }
        let new_rules: Vec<FirewallRule> = old_rules
            .iter()
            .filter(|r| !r.expires_at.map(|e| now > e).unwrap_or(false))
            .cloned()
            .collect();
        let old_active: Vec<FirewallRule> = old_rules
            .iter()
            .filter(|r| rule_is_active(r))
            .cloned()
            .collect();
        let new_active: Vec<FirewallRule> = new_rules
            .iter()
            .filter(|r| rule_is_active(r))
            .cloned()
            .collect();
        // Replace nftables first; if this fails, keep rules and retry next cycle.
        if let Err(e) = self.install_rules_nft(&new_active) {
            let result: Result<()> = Err(e);
            self.record_reconcile_result(&result);
            return result;
        }
        let mut first_err: Option<String> = None;
        for r in &expired {
            if let Err(e) = self.storage.delete_rule(r.id) {
                let msg = format!("failed to delete expired rule {}: {}", r.id, e);
                warn!("{}", msg);
                if first_err.is_none() {
                    first_err = Some(msg);
                }
            }
        }
        // Only remove expired rules from memory once persistence succeeded for
        // them; failed ones remain in memory (inactive) and in storage so a
        // future retry can complete cleanup without losing state.
        let failed_ids: std::collections::HashSet<Uuid> = expired
            .iter()
            .filter(|r| {
                self.storage
                    .load_rules()
                    .map(|v| v.iter().any(|x| x.id == r.id))
                    .unwrap_or(true)
            })
            .map(|r| r.id)
            .collect();
        let retained: Vec<FirewallRule> = old_rules
            .iter()
            .filter(|r| {
                let is_expired = r.expires_at.map(|e| now > e).unwrap_or(false);
                !is_expired || failed_ids.contains(&r.id)
            })
            .cloned()
            .collect();
        *self.rules.lock().unwrap() = retained;
        for r in &expired {
            if let Some(app) = r.identity.clone() {
                let ident_ids = self.enf_idents_for_identity(&app);
                let mgr_guard = self.bpf.lock().unwrap();
                if let Some(mgr) = mgr_guard.as_ref() {
                    for id in &ident_ids {
                        let rc = mgr.revoke(id);
                        if rc != 0 {
                            warn!("BPF revoke failed for expired rule: rc={}", rc);
                        }
                    }
                }
            }
        }
        let _ = old_active; // rollback not needed: nft replacement already excludes expired
        match first_err {
            Some(e) => {
                let result: Result<()> = Err(ObsidianError::Internal(e));
                self.record_reconcile_result(&result);
                result
            }
            None => Ok(()),
        }
    }
}

fn validate_destination(
    protocol: &Protocol,
    family: &AddressFamily,
    dst: &Destination,
) -> std::result::Result<(), String> {
    match protocol {
        Protocol::Other(v) => return Err(format!("unsupported protocol {}", v)),
        Protocol::Tcp | Protocol::Udp => {
            if dst.port == 0 {
                return Err("destination port must be nonzero".into());
            }
        }
        Protocol::Icmp => {}
    }
    let ip: IpAddr = dst
        .addr
        .parse()
        .map_err(|_| format!("invalid destination address {}", dst.addr))?;
    let actual = match ip {
        IpAddr::V4(_) => AddressFamily::V4,
        IpAddr::V6(_) => AddressFamily::V6,
    };
    if *family != actual || dst.family != actual {
        return Err("destination family mismatch".into());
    }
    Ok(())
}

fn apply_rule_update(
    rule: &mut FirewallRule,
    update: RuleUpdate,
) -> std::result::Result<(), String> {
    if let Some(name) = update.name {
        rule.name = name;
    }
    if let Some(enabled) = update.enabled {
        rule.enabled = enabled;
    }
    if let Some(action) = update.action {
        rule.action = action;
    }
    if let Some(duration) = update.duration {
        rule.duration = duration;
        rule.expires_at = match duration {
            RuleDuration::Temporary { expires } => Some(expires),
            _ => None,
        };
    }
    if let Some(expires) = update.expires_at {
        match &mut rule.duration {
            RuleDuration::Temporary { expires: cur } => {
                *cur = expires;
                rule.expires_at = Some(expires);
            }
            _ => return Err("expires_at requires a temporary duration".into()),
        }
    }
    if let Some(dst) = update.dst {
        rule.family = Some(dst.family);
        if dst.port != 0 {
            rule.port = Some(dst.port);
        }
        rule.dst = Some(dst);
    }
    if let Some(port) = update.port {
        rule.port = Some(port);
        if let Some(dst) = rule.dst.as_mut() {
            dst.port = port;
        }
    }
    if let Some(protocol) = update.protocol {
        rule.protocol = Some(protocol);
    }
    if let Some(uid) = update.uid {
        rule.uid = Some(uid);
    }
    if let Some(identity) = update.identity {
        rule.identity = Some(identity);
    }
    if let Some(scope) = update.scope {
        rule.scope = scope;
    }
    Ok(())
}

impl BpfEventHandler for DaemonCore {
    #[allow(clippy::too_many_arguments)]
    fn on_bpf_event(
        &self,
        ev_type: u32,
        pid: u32,
        tgid: u32,
        start_boottime: u64,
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

        // The BPF exec event carries the kernel-observed process start time
        // (start_boottime, CLOCK_BOOTTIME nanoseconds) in addition to pid,
        // tgid, comm and the executable identity. Compare it against the
        // process resolved from /proc. /proc starttime is in USER_HZ (100)
        // ticks, so convert the BPF value with the kernel's fixed USER_HZ and
        // allow a small rounding tolerance. A mismatch indicates a stale event
        // or PID reuse and is rejected (fail closed).
        if ev_type == ENF_EV_EXEC {
            if let Some(id) = ident {
                if let Ok(p) = identity_resolver::resolve_process(pid) {
                    // Verify the event belongs to this exact process instance.
                    // Fail closed on any mismatch or missing start time.
                    if !identity_resolver::start_time_matches_boottime(
                        p.start_time_ticks,
                        start_boottime,
                    ) {
                        warn!(
                            "BPF exec event rejected: process {} start time mismatch (stale or reused pid)",
                            pid
                        );
                        self.bpf_identities.lock().unwrap().remove(&id);
                        let mgr_guard = self.bpf.lock().unwrap();
                        if let Some(mgr) = mgr_guard.as_ref() {
                            let _ = mgr.revoke(&id);
                        }
                        return;
                    }
                    let app = identity_resolver::identity_from_process(&p);
                    self.bpf_identities.lock().unwrap().insert(id, app.clone());

                    // Trusted infrastructure executables must be allowed to make
                    // outbound connections even when no user firewall rule names
                    // them. Otherwise BPF mode would deny the engine's own proxy
                    // traffic. Trust is based on the executable identity observed
                    // from the process (path plus device/inode captured at daemon
                    // startup), never on the process comm/name. The identity is
                    // re-verified immediately before approval to reject a stale
                    // event whose PID was reused or whose executable was replaced.
                    // The kernel-provided EnfIdent must describe the same
                    // executable as the process resolved from /proc. A mismatch
                    // means the event is stale or does not belong to this
                    // executable, so it must not authorize anything.
                    let event_matches_resolved = match (&id, &p.exe) {
                        (ident, Some(exe)) => ident.dev == exe.device && ident.ino == exe.inode,
                        _ => false,
                    };
                    let trusted = match &p.exe {
                        Some(exe) => event_matches_resolved && self.is_trusted_executable(exe),
                        None => false,
                    };
                    if trusted {
                        // Re-resolve and verify immediately before approval.
                        // This rejects PID reuse, stale events and executable
                        // replacement between the original resolution and the
                        // approval call.
                        if identity_resolver::verify_identity(&p, p.start_time_ticks) {
                            if let Some(exe) = &p.exe {
                                if self.is_trusted_executable(exe)
                                    && id.dev == exe.device
                                    && id.ino == exe.inode
                                {
                                    let mgr_guard = self.bpf.lock().unwrap();
                                    if let Some(mgr) = mgr_guard.as_ref() {
                                        let rc = mgr.approve(&id, 0, 0);
                                        if rc != 0 {
                                            warn!(
                                                "BPF approve failed for trusted executable {:?}: rc={}",
                                                id, rc
                                            );
                                        }
                                    }
                                }
                            }
                        } else {
                            warn!(
                                "trusted executable event rejected: process {} identity changed or stale",
                                pid
                            );
                        }
                    } else {
                        self.refresh_bpf_for_identity(&app);
                    }
                } else {
                    // Fail closed: an unidentifiable exec must not retain
                    // stale allow state.
                    self.bpf_identities.lock().unwrap().remove(&id);
                    let mgr_guard = self.bpf.lock().unwrap();
                    if let Some(mgr) = mgr_guard.as_ref() {
                        let rc = mgr.revoke(&id);
                        if rc != 0 {
                            warn!("BPF revoke failed on unresolved exec: rc={}", rc);
                        }
                    }
                }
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
                    obsidian_common::AppIdentity::Unknown {
                        comm: comm.clone(),
                        uid,
                    }
                }
            })
        } else if let Ok(p) = identity_resolver::resolve_process(pid) {
            identity_resolver::identity_from_process(&p)
        } else {
            obsidian_common::AppIdentity::Unknown {
                comm: comm.clone(),
                uid,
            }
        };

        let proto = match protocol {
            6 => Protocol::Tcp,
            17 => Protocol::Udp,
            x => Protocol::Other(x),
        };
        let fam = if family == 10 {
            AddressFamily::V6
        } else {
            AddressFamily::V4
        };
        let addr = if family == 10 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&dst_addr6);
            std::net::Ipv6Addr::from(octets).to_string()
        } else {
            std::net::Ipv4Addr::from(dst_addr).to_string()
        };
        let ev = ConnectionEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            pid,
            tgid,
            start_time_ticks: identity_resolver::resolve_process(pid)
                .map(|p| p.start_time_ticks)
                .unwrap_or(0),
            start_boottime_ns: start_boottime,
            uid,
            gid,
            cgroup_id,
            comm: comm.clone(),
            identity: Some(app.clone()),
            protocol: proto,
            family: fam,
            dst: Destination {
                addr,
                port: dst_port,
                family: fam,
            },
            socket_cookie: 0,
            identity_verified: ident.is_some(),
            verdict: Verdict::Deny,
        };
        self.observe_connection(ev);
    }
}

fn matches_filter(r: &FirewallRule, f: &RuleFilter) -> bool {
    if let Some(a) = f.action {
        if r.action != a {
            return false;
        }
    }
    if let Some(e) = f.enabled {
        if r.enabled != e {
            return false;
        }
    }
    if let Some(uid) = f.uid {
        if r.uid != Some(uid) {
            return false;
        }
    }
    if let Some(id) = &f.identity {
        if r.identity.as_ref() != Some(id) {
            return false;
        }
    }
    if let Some(exp) = f.expired {
        let is_expired = r.expires_at.map(|e| Utc::now() > e).unwrap_or(false);
        if exp != is_expired {
            return false;
        }
    }
    true
}

fn scope_matches(scope: &RuleScope, ev: &ConnectionEvent) -> bool {
    match scope {
        RuleScope::System => true,
        RuleScope::User(uid) => *uid == ev.uid,
        RuleScope::Service(unit) => matches!(
            ev.identity.as_ref(),
            Some(obsidian_common::AppIdentity::Service { unit: u, .. }) if u == unit
        ),
        RuleScope::Container(id) => matches!(
            ev.identity.as_ref(),
            Some(obsidian_common::AppIdentity::Container { container_id: c, .. }) if c == id
        ),
    }
}

fn rule_matches(r: &FirewallRule, ev: &ConnectionEvent) -> bool {
    if !r.enabled {
        return false;
    }
    if let Some(exp) = r.expires_at {
        if Utc::now() > exp {
            return false;
        }
    }
    if !scope_matches(&r.scope, ev) {
        return false;
    }
    if let Some(p) = r.protocol {
        if p != ev.protocol {
            return false;
        }
    }
    if let Some(f) = r.family {
        if f != ev.family {
            return false;
        }
    }
    if let Some(port) = r.port {
        if port != ev.dst.port {
            return false;
        }
    }
    if let Some(uid) = r.uid {
        if uid != ev.uid {
            return false;
        }
    }
    if let Some(dst) = &r.dst {
        if dst.addr != ev.dst.addr || dst.family != ev.family {
            return false;
        }
        if dst.port != 0 && dst.port != ev.dst.port {
            return false;
        }
    }
    if let Some(id) = &r.identity {
        if ev.identity.as_ref() != Some(id) {
            return false;
        }
    }
    true
}

fn read_selinux_mode() -> String {
    std::fs::read_to_string("/sys/fs/selinux/enforce")
        .map(|s| {
            if s.trim() == "1" {
                "enforcing".to_string()
            } else {
                "permissive".to_string()
            }
        })
        .unwrap_or_else(|_| "unknown".to_string())
}

fn read_firewalld_state() -> String {
    std::process::Command::new("firewall-cmd")
        .arg("--state")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}
