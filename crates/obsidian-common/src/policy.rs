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
    Hello {
        client_version: String,
    },
    Status,
    Version,
    Diagnostics,
    RulesList {
        filter: RuleFilter,
    },
    RulesShow {
        id: Uuid,
    },
    RulesAdd {
        rule: FirewallRule,
    },
    RulesUpdate {
        id: Uuid,
        update: RuleUpdate,
    },
    RulesEnable {
        id: Uuid,
    },
    RulesDisable {
        id: Uuid,
    },
    RulesDelete {
        id: Uuid,
    },
    RulesValidate {
        rule: FirewallRule,
    },
    RulesValidateAll,
    PendingList,
    PendingShow {
        id: Uuid,
    },
    PendingAllow {
        id: Uuid,
        duration: RuleDuration,
        scope: RuleScope,
    },
    PendingDeny {
        id: Uuid,
        duration: RuleDuration,
    },
    Events {
        since: Option<DateTime<Utc>>,
        limit: usize,
    },
    EventsFollow {
        since: Option<DateTime<Utc>>,
    },
    Shutdown,
    Health,
    FirewallStatus,
    FirewallReload,
    FirewallReconcile,
    EnforcementStatus,
    AppsList,
    AppsRefresh,
    AppShow {
        pid: u32,
    },
    AppIdentify {
        pid: u32,
    },
    ConfigShow,
    ConfigValidate,
    ConfigPath,
    Logs {
        lines: usize,
    },
    Recovery,
    // --- Obsidian native network engine ---
    NetworkStatus,
    NetworkStart,
    NetworkStop,
    NetworkRestart,
    ProfileList,
    ProfileImport {
        name: String,
        content: String,
    },
    ProfileImportUrl {
        name: String,
        url: String,
    },
    ProfileExport {
        id: String,
    },
    ProfileShow {
        id: String,
    },
    ProfileUse {
        id: String,
    },
    ProfileUpdate {
        id: String,
    },
    ProfileDelete {
        id: String,
    },
    ProfileValidate {
        content: String,
    },
    ProxyList,
    ProxySelect {
        proxy: String,
    },
    ProxyTest {
        proxy: String,
        url: Option<String>,
    },
    ProxyLatency {
        proxy: String,
        url: Option<String>,
    },
    ProxyGroupList,
    ProxyGroupSelect {
        group: String,
        proxy: String,
    },
    ProxyGroupShow {
        group: String,
    },
    ProxyGroupTest {
        group: String,
        url: Option<String>,
    },
    RoutingRulesList,
    RoutingTest {
        destination: String,
    },
    RoutingValidate,
    ProviderList,
    ProviderUpdate {
        name: String,
    },
    DnsStatus,
    DnsCache,
    DnsCacheClear,
    DnsTest {
        domain: String,
    },
    TunStatus,
    ConnectionDiagnostics,
    EngineDiagnostics,
    EngineCompatibility,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcResponse {
    Ok,
    Error {
        code: String,
        message: String,
    },
    Status(DaemonStatus),
    Version(String),
    Diagnostics(DiagnosticsInfo),
    Rules(Vec<FirewallRule>),
    Rule(FirewallRule),
    Pending(Vec<PendingDecision>),
    PendingOne(PendingDecision),
    Events(Vec<crate::identity::ConnectionEvent>),
    EventStreamToken(String),
    Health(DaemonStatus),
    FirewallStatus(FirewallStatusInfo),
    EnforcementStatus(EnforcementStatusInfo),
    Apps(Vec<AppEntry>),
    App(AppEntry),
    Config(String),
    Logs(Vec<String>),
    Recovery(RecoveryInfo),
    MihomoProxyGroups(Vec<ProxyGroupInfo>),
    MihomoProviders(Vec<ProviderInfo>),
    MihomoDns(DnsInfo),
    MihomoTun(TunInfo),
    // --- Obsidian native network engine ---
    NetworkStatus(NetworkStatusInfo),
    ProfileList(Vec<ProfileInfo>),
    Profile(ProfileInfo),
    ProfileContent(String),
    Validation {
        valid: bool,
        message: String,
    },
    ProxyList(Vec<ProxyInfo>),
    ProxyTest {
        proxy: String,
        latency_ms: Option<u64>,
        healthy: bool,
        message: String,
    },
    ProxyGroup(ProxyGroupInfo),
    RoutingRules(Vec<RoutingRuleInfo>),
    RoutingDecision(String),
    DnsCache(Vec<String>),
    DnsTest(String),
    ConnectionDiagnostics(ConnectionDiagnosticsInfo),
    EngineDiagnostics(EngineDiagnosticsInfo),
    Compatibility(Vec<FeatureSupport>),
    ConfigPath(String),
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
    /// Explicit enforcement mode: "full-per-app", "degraded-uid-only" or
    /// "blocked". This is never inferred from a successful daemon startup.
    #[serde(default)]
    pub mode: String,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkStatusInfo {
    pub running: bool,
    pub engine_pid: Option<u32>,
    pub restarts: u32,
    pub last_error: Option<String>,
    pub active_profile: Option<String>,
    pub proxies_count: usize,
    pub groups_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileInfo {
    pub id: String,
    pub name: String,
    pub source: String,
    pub active: bool,
    pub proxies_count: usize,
    pub groups_count: usize,
    pub rules_count: usize,
    pub last_updated: Option<String>,
    #[serde(default)]
    pub subscription_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyInfo {
    pub name: String,
    pub proxy_type: String,
    pub server: String,
    pub port: u16,
    pub latency_ms: Option<u64>,
    pub healthy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingRuleInfo {
    pub index: usize,
    pub rule_type: String,
    pub payload: String,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionDiagnosticsInfo {
    pub total_connections: u64,
    pub active_connections: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub dns_queries: u64,
    pub errors: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineDiagnosticsInfo {
    pub version: String,
    pub uptime_secs: u64,
    pub goroutines: usize,
    pub memory_bytes: u64,
    pub cpu_percent: f64,
    pub open_files: usize,
}

/// Honest compatibility report for one feature.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureSupport {
    pub category: String,
    pub feature: String,
    /// full | partial | unsupported
    pub status: String,
    pub note: String,
}

// --- Engine IPC (daemon <-> engine process) ---
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum EngineRequest {
    Hello,
    Shutdown,
    Status,
    Diagnostics,
    Compatibility,
    ProfileList,
    ProfileImport { name: String, content: String },
    ProfileImportUrl { name: String, url: String },
    ProfileExport { id: String },
    ProfileShow { id: String },
    ProfileUse { id: String },
    ProfileUpdate { id: String },
    ProfileDelete { id: String },
    ProfileValidate { content: String },
    ProxyList,
    ProxySelect { proxy: String },
    ProxyTest { proxy: String, url: Option<String> },
    ProxyGroupShow { group: String },
    ProxyGroupTest { group: String, url: Option<String> },
    GroupList,
    GroupSelect { group: String, proxy: String },
    RoutingRulesList,
    RoutingTest { destination: String },
    RoutingValidate,
    ProviderList,
    ProviderUpdate { name: String },
    DnsStatus,
    DnsCache,
    DnsCacheClear,
    DnsTest { domain: String },
    TunStatus,
    ConnectionDiagnostics,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum EngineResponse {
    Ok,
    Error {
        code: String,
        message: String,
    },
    Status(NetworkStatusInfo),
    Diagnostics(EngineDiagnosticsInfo),
    Compatibility(Vec<FeatureSupport>),
    ProfileList(Vec<ProfileInfo>),
    Profile(ProfileInfo),
    ProfileContent(String),
    Validation {
        valid: bool,
        message: String,
    },
    ProxyList(Vec<ProxyInfo>),
    ProxyTest {
        proxy: String,
        latency_ms: Option<u64>,
        healthy: bool,
        message: String,
    },
    GroupList(Vec<ProxyGroupInfo>),
    ProxyGroup(ProxyGroupInfo),
    RoutingRules(Vec<RoutingRuleInfo>),
    RoutingDecision(String),
    ProviderList(Vec<ProviderInfo>),
    Dns(DnsInfo),
    DnsCache(Vec<String>),
    DnsTest(String),
    Tun(TunInfo),
    ConnectionDiagnostics(ConnectionDiagnosticsInfo),
}

// --- Narrow privileged helper protocol (engine -> daemon) ---
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HelperRequest {
    /// Ask the daemon to create a TUN interface. The daemon returns the TUN fd
    /// with SCM_RIGHTS, and nothing else in the frame.
    CreateTun {
        name: String,
        mtu: u16,
        auto_route: bool,
    },
    /// Ask the daemon to remove TUN routing policy for the interface.
    DestroyTun { name: String },
    /// Ask the daemon (authoritative policy) whether an inbound connection
    /// from an identified local process may be proxied.
    Authorize {
        pid: u32,
        uid: u32,
        comm: String,
        protocol: Protocol,
        family: AddressFamily,
        dst: Destination,
        /// Local socket 4-tuple of the inbound client connection, used by the
        /// helper to verify the claimed uid against the kernel socket table.
        #[serde(default)]
        source: Option<AuthorizeSource>,
    },
    /// Ask Core whether a TUN-forwarded destination has any matching allow
    /// rule. The TUN packet path has no per-app identity; nftables enforces
    /// the per-app rule before packets reach TUN, and this check is a
    /// fail-closed defense in depth for the engine data path.
    AuthorizeTun {
        protocol: Protocol,
        family: AddressFamily,
        dst: Destination,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizeSource {
    pub peer_ip: String,
    pub peer_port: u16,
    pub local_ip: String,
    pub local_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HelperResponse {
    Ok,
    Error { message: String },
    Authorized { allowed: bool, reason: String },
}
