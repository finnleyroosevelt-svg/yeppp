use crate::identity::{AddressFamily, AppIdentity, Destination, Protocol, RuleScope};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum RuleAction {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum RuleDuration {
    Permanent,
    Temporary { expires: DateTime<Utc> },
    Session,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallRule {
    pub id: Uuid,
    pub name: String,
    pub enabled: bool,
    pub action: RuleAction,
    pub duration: RuleDuration,
    pub identity: Option<AppIdentity>,
    pub scope: RuleScope,
    pub protocol: Option<Protocol>,
    pub family: Option<AddressFamily>,
    pub dst: Option<Destination>,
    pub port: Option<u16>,
    pub uid: Option<u32>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub hit_count: u64,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingDecision {
    pub id: Uuid,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub connection: crate::identity::ConnectionEvent,
    pub suggested_identity: Option<AppIdentity>,
    pub resolved: bool,
    pub resolution: Option<RuleAction>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleUpdate {
    pub name: Option<String>,
    pub enabled: Option<bool>,
    pub action: Option<RuleAction>,
    pub duration: Option<RuleDuration>,
    pub expires_at: Option<DateTime<Utc>>,
    pub dst: Option<Destination>,
    pub port: Option<u16>,
    pub protocol: Option<Protocol>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RuleFilter {
    pub identity: Option<AppIdentity>,
    pub uid: Option<u32>,
    pub action: Option<RuleAction>,
    pub enabled: Option<bool>,
    pub expired: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcRequest {
    Hello { client_version: String },
    Status,
    Version,
    Diagnostics,
    RulesList { filter: RuleFilter },
    RulesShow { id: Uuid },
    RulesAdd { rule: FirewallRule },
    RulesUpdate { id: Uuid, update: RuleUpdate },
    RulesEnable { id: Uuid },
    RulesDisable { id: Uuid },
    RulesDelete { id: Uuid },
    PendingList,
    PendingShow { id: Uuid },
    PendingAllow { id: Uuid, duration: RuleDuration, scope: RuleScope },
    PendingDeny { id: Uuid, duration: RuleDuration },
    Events { since: Option<DateTime<Utc>>, limit: usize },
    EventsFollow { since: Option<DateTime<Utc>> },
    MihomoStatus,
    MihomoStart,
    MihomoStop,
    MihomoRestart,
    Shutdown,
    Health,
    FirewallStatus,
    EnforcementStatus,
    AppsList,
    AppIdentify { pid: u32 },
    ConfigShow,
    Logs { lines: usize },
    Recovery,
    MihomoValidate,
    MihomoVersion,
    MihomoHealth,
    MihomoProxyGroups,
    MihomoProxySelect { group: String, proxy: String },
    MihomoProviders,
    MihomoProviderUpdate { name: String },
    MihomoDns,
    MihomoTun,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcResponse {
    Ok,
    Error { code: String, message: String },
    Status(DaemonStatus),
    Version(String),
    Diagnostics(DiagnosticsInfo),
    Rules(Vec<FirewallRule>),
    Rule(FirewallRule),
    Pending(Vec<PendingDecision>),
    PendingOne(PendingDecision),
    Events(Vec<crate::identity::ConnectionEvent>),
    EventStreamToken(String),
    Mihomo(MihomoStatus),
    Health(DaemonStatus),
    FirewallStatus(FirewallStatusInfo),
    EnforcementStatus(EnforcementStatusInfo),
    Apps(Vec<AppEntry>),
    App(AppEntry),
    Config(String),
    Logs(Vec<String>),
    Recovery(RecoveryInfo),
    MihomoValidation { valid: bool, message: String },
    MihomoVersion(String),
    MihomoHealth(MihomoHealthInfo),
    MihomoProxyGroups(Vec<ProxyGroupInfo>),
    MihomoProviders(Vec<ProviderInfo>),
    MihomoDns(DnsInfo),
    MihomoTun(TunInfo),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub running: bool,
    pub version: String,
    pub uptime_secs: u64,
    pub rules_count: usize,
    pub pending_count: usize,
    pub events_count: usize,
    pub firewall_backend: String,
    pub ebpf_attached: bool,
    pub mihomo_running: bool,
    pub socket_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticsInfo {
    pub kernel_version: String,
    pub selinux_mode: String,
    pub firewalld_state: String,
    pub nftables_tables: Vec<String>,
    pub bpf_maps: Vec<String>,
    pub ringbuf_drops: u64,
    pub cpu_usage: f64,
    pub memory_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MihomoStatus {
    pub running: bool,
    pub pid: Option<u32>,
    pub version: Option<String>,
    pub restarts: u32,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallStatusInfo {
    pub backend: String,
    pub tables: Vec<String>,
    pub obsidian_table_present: bool,
    pub rules_count: usize,
    pub default_policy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnforcementStatusInfo {
    pub ebpf_attached: bool,
    pub bpf_loaded: bool,
    pub ringbuf_drops: u64,
    pub identities_tracked: usize,
    pub pending_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppEntry {
    pub pid: u32,
    pub comm: String,
    pub uid: u32,
    pub identity: Option<crate::identity::AppIdentity>,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryInfo {
    pub rules_loaded: usize,
    pub pending_loaded: usize,
    pub events_loaded: usize,
    pub bpf_attached: bool,
    pub firewall_reconciled: bool,
    pub last_error: Option<String>,
    pub mihomo_running: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MihomoHealthInfo {
    pub running: bool,
    pub pid: Option<u32>,
    pub version: Option<String>,
    pub restarts: u32,
    pub last_error: Option<String>,
    pub external_controller_reachable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyGroupInfo {
    pub name: String,
    pub group_type: String,
    pub now: Option<String>,
    pub proxies: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderInfo {
    pub name: String,
    pub provider_type: String,
    pub vehicle_type: String,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsInfo {
    pub enable: bool,
    pub listen: Option<String>,
    pub enhanced_mode: Option<String>,
    pub nameservers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunInfo {
    pub enable: bool,
    pub stack: Option<String>,
    pub auto_route: bool,
    pub auto_redirect: bool,
}
