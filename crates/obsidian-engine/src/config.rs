use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// Top-level Clash-compatible profile configuration.
///
/// Unknown fields are rejected (deny_unknown_fields) so that no directive that
/// changes routing, DNS, proxy, security or connection behavior is ignored.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileConfig {
    #[serde(rename = "mixed-port", default)]
    pub mixed_port: Option<u16>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(rename = "socks-port", default)]
    pub socks_port: Option<u16>,
    #[serde(rename = "redir-port", default)]
    pub redir_port: Option<u16>,
    #[serde(rename = "tproxy-port", default)]
    pub tproxy_port: Option<u16>,
    #[serde(rename = "allow-lan", default)]
    pub allow_lan: bool,
    #[serde(default)]
    pub mode: String, // rule/global/direct
    #[serde(rename = "log-level", default)]
    pub log_level: String,
    #[serde(default)]
    pub ipv6: bool,
    #[serde(rename = "external-controller", default)]
    pub external_controller: Option<String>,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub proxies: Vec<ProxyDef>,
    #[serde(rename = "proxy-groups", default)]
    pub proxy_groups: Vec<ProxyGroupDef>,
    #[serde(rename = "proxy-providers", default)]
    pub proxy_providers: BTreeMap<String, ProviderDef>,
    #[serde(rename = "rule-providers", default)]
    pub rule_providers: BTreeMap<String, RuleProviderDef>,
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(default)]
    pub dns: Option<DnsConfig>,
    #[serde(default)]
    pub tun: Option<TunConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyDef {
    pub name: String,
    #[serde(rename = "type")]
    pub proxy_type: String,
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub port: u16,
    // VMess / VLESS
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default, alias = "alterId")]
    pub alter_id: Option<u16>,
    #[serde(default)]
    pub cipher: Option<String>,
    #[serde(default)]
    pub tls: bool,
    #[serde(rename = "skip-cert-verify", default)]
    pub skip_cert_verify: bool,
    #[serde(rename = "server-name", alias = "servername", alias = "sni", default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub network: Option<String>, // tcp supported; ws/grpc/h2 rejected
    #[serde(rename = "ws-opts", default)]
    pub ws_opts: Option<WsOpts>,
    #[serde(rename = "grpc-opts", default)]
    pub grpc_opts: Option<GrpcOpts>,
    // VLESS
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(rename = "reality-opts", default)]
    pub reality_opts: Option<RealityOpts>,
    // Shadowsocks
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default = "default_true")]
    pub udp: bool,
    // plugin
    #[serde(default)]
    pub plugin: Option<String>,
    #[serde(rename = "plugin-opts", default)]
    pub plugin_opts: Option<serde_json::Value>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WsOpts {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrpcOpts {
    #[serde(rename = "grpc-service-name", default)]
    pub grpc_service_name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealityOpts {
    #[serde(rename = "public-key", default)]
    pub public_key: String,
    #[serde(rename = "short-id", default)]
    pub short_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyGroupDef {
    pub name: String,
    #[serde(rename = "type")]
    pub group_type: String,
    #[serde(default)]
    pub proxies: Vec<String>,
    #[serde(rename = "use", default)]
    pub use_providers: Vec<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub interval: Option<u64>,
    #[serde(default)]
    pub tolerance: Option<u64>,
    #[serde(default)]
    pub lazy: bool,
    #[serde(rename = "disable-udp", default)]
    pub disable_udp: bool,
    #[serde(default)]
    pub strategy: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderDef {
    #[serde(rename = "type")]
    pub provider_type: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub interval: Option<u64>,
    #[serde(rename = "health-check", default)]
    pub health_check: Option<HealthCheck>,
    #[serde(default)]
    pub filter: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthCheck {
    #[serde(default)]
    pub enable: bool,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub interval: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleProviderDef {
    #[serde(rename = "type")]
    pub provider_type: String,
    #[serde(default)]
    pub behavior: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub interval: Option<u64>,
    #[serde(default)]
    pub format: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    #[serde(default)]
    pub enable: bool,
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub ipv6: bool,
    #[serde(rename = "enhanced-mode", default)]
    pub enhanced_mode: Option<String>,
    #[serde(rename = "fake-ip-range", default)]
    pub fake_ip_range: Option<String>,
    #[serde(rename = "fake-ip-filter", default)]
    pub fake_ip_filter: Vec<String>,
    #[serde(rename = "default-nameserver", default)]
    pub default_nameserver: Vec<String>,
    #[serde(default)]
    pub nameserver: Vec<String>,
    #[serde(default)]
    pub fallback: Vec<String>,
    #[serde(rename = "fallback-filter", default)]
    pub fallback_filter: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunConfig {
    #[serde(default)]
    pub enable: bool,
    #[serde(default)]
    pub stack: Option<String>,
    #[serde(rename = "dns-hijack", default)]
    pub dns_hijack: Vec<String>,
    #[serde(rename = "auto-route", default)]
    pub auto_route: bool,
    #[serde(rename = "auto-redirect", default)]
    pub auto_redirect: bool,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub gso: bool,
    #[serde(rename = "gso-max-size", default)]
    pub gso_max_size: Option<u32>,
}

/// Validate and normalize a parsed config. Rejects every unsupported directive
/// with an explicit error instead of silently ignoring it.
pub fn normalize(cfg: &mut ProfileConfig) -> Result<(), String> {
    if cfg.mode.is_empty() {
        cfg.mode = "rule".to_string();
    }
    match cfg.mode.as_str() {
        "rule" | "global" | "direct" => {}
        other => return Err(format!("unsupported mode: {}", other)),
    }
    if cfg.log_level.is_empty() {
        cfg.log_level = "info".to_string();
    }
    match cfg.log_level.to_ascii_lowercase().as_str() {
        "trace" | "debug" | "info" | "warning" | "warn" | "error" | "silent" => {}
        other => return Err(format!("unsupported log-level: {}", other)),
    }
    cfg.log_level = cfg.log_level.to_ascii_lowercase();
    if cfg.redir_port.is_some() || cfg.tproxy_port.is_some() {
        return Err(
            "unsupported directive: redir-port/tproxy-port (transparent proxy is not implemented)"
                .into(),
        );
    }
    if cfg.external_controller.is_some() || cfg.secret.is_some() {
        return Err(
            "unsupported directive: external-controller/secret (no REST controller is exposed)"
                .into(),
        );
    }
    if cfg.allow_lan {
        return Err(
            "unsupported directive: allow-lan (local inbound authorization requires a local process identity; use TUN forwarding for other hosts)"
                .into(),
        );
    }
    let mut seen_listener_ports: BTreeMap<u16, &str> = BTreeMap::new();
    for (label, port) in [
        ("mixed-port", cfg.mixed_port),
        ("port", cfg.port),
        ("socks-port", cfg.socks_port),
    ] {
        if let Some(p) = port {
            if p == 0 || p < 1024 {
                return Err(format!(
                    "unsupported {} {}: engine is unprivileged; use a port >= 1024",
                    label, p
                ));
            }
            if let Some(previous) = seen_listener_ports.insert(p, label) {
                return Err(format!(
                    "conflicting listener ports: {} and {} both use port {}",
                    previous, label, p
                ));
            }
        }
    }

    // --- proxies ---
    let mut names = HashSet::new();
    for p in &cfg.proxies {
        let ptype_check = p.proxy_type.to_ascii_lowercase();
        if p.name.trim().is_empty() {
            return Err("proxy name must not be empty".into());
        }
        if !names.insert(p.name.clone()) {
            return Err(format!("duplicate proxy name: {}", p.name));
        }
        let ptype = p.proxy_type.to_ascii_lowercase();
        match ptype.as_str() {
            "ss" | "shadowsocks" => {
                if p.server.trim().is_empty() || p.port == 0 {
                    return Err(format!("proxy {}: server and port are required", p.name));
                }
                let cipher = p.cipher.as_deref().unwrap_or("").to_ascii_lowercase();
                match cipher.as_str() {
                    "aes-128-gcm"
                    | "aes-256-gcm"
                    | "chacha20-ietf-poly1305"
                    | "xchacha20-ietf-poly1305" => {}
                    "" => return Err(format!("proxy {}: shadowsocks cipher is required", p.name)),
                    other => {
                        return Err(format!(
                            "proxy {}: unsupported shadowsocks cipher {}",
                            p.name, other
                        ))
                    }
                }
                if p.password.as_deref().unwrap_or("").is_empty() {
                    return Err(format!(
                        "proxy {}: shadowsocks password is required",
                        p.name
                    ));
                }
                if p.tls {
                    return Err(format!(
                        "proxy {}: shadowsocks tls is not supported",
                        p.name
                    ));
                }
            }
            "vmess" => {
                if p.server.trim().is_empty() || p.port == 0 {
                    return Err(format!("proxy {}: server and port are required", p.name));
                }
                let uuid = p.uuid.as_deref().unwrap_or("");
                uuid::Uuid::parse_str(uuid)
                    .map_err(|_| format!("proxy {}: invalid uuid", p.name))?;
                if let Some(alter) = p.alter_id {
                    if alter != 0 {
                        return Err(format!(
                            "proxy {}: unsupported alterId {} (legacy MD5 auth is not implemented)",
                            p.name, alter
                        ));
                    }
                }
                let cipher = p.cipher.as_deref().unwrap_or("auto").to_ascii_lowercase();
                match cipher.as_str() {
                    "auto" | "aes-128-gcm" | "chacha20-poly1305" => {}
                    other => {
                        return Err(format!(
                            "proxy {}: unsupported vmess cipher {}",
                            p.name, other
                        ))
                    }
                }
            }
            "vless" => {
                if p.server.trim().is_empty() || p.port == 0 {
                    return Err(format!("proxy {}: server and port are required", p.name));
                }
                let uuid = p.uuid.as_deref().unwrap_or("");
                uuid::Uuid::parse_str(uuid)
                    .map_err(|_| format!("proxy {}: invalid uuid", p.name))?;
                if let Some(c) = p.cipher.as_deref() {
                    if !c.is_empty() && !c.eq_ignore_ascii_case("none") {
                        return Err(format!(
                            "proxy {}: unsupported vless cipher/encryption {}",
                            p.name, c
                        ));
                    }
                }
            }
            "direct" => {
                // outbound direct entry: nothing else required
            }
            other => {
                return Err(format!(
                    "proxy {}: unsupported proxy type {}",
                    p.name, other
                ));
            }
        }
        if p.ws_opts.is_some() {
            return Err(format!(
                "proxy {}: unsupported directive: ws-opts (WebSocket transport not implemented)",
                p.name
            ));
        }
        if p.grpc_opts.is_some() {
            return Err(format!(
                "proxy {}: unsupported directive: grpc-opts (gRPC transport not implemented)",
                p.name
            ));
        }
        if p.reality_opts.is_some() {
            return Err(format!(
                "proxy {}: unsupported directive: reality-opts (REALITY not implemented)",
                p.name
            ));
        }
        if p.plugin.is_some() || p.plugin_opts.is_some() {
            return Err(format!(
                "proxy {}: unsupported directive: shadowsocks plugin",
                p.name
            ));
        }
        if ptype_check != "vmess" {
            if let Some(alter) = p.alter_id {
                if alter != 0 {
                    return Err(format!(
                        "proxy {}: alterId is only supported for vmess (and only 0)",
                        p.name
                    ));
                }
            }
        }
        if p.skip_cert_verify && !p.tls {
            return Err(format!(
                "proxy {}: skip-cert-verify requires tls: true",
                p.name
            ));
        }
        if p.server_name
            .as_deref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
            && !p.tls
        {
            return Err(format!("proxy {}: server-name requires tls: true", p.name));
        }
        let network = p.network.as_deref().unwrap_or("tcp").to_ascii_lowercase();
        if network != "tcp" {
            return Err(format!(
                "proxy {}: unsupported transport network {}",
                p.name, network
            ));
        }
        if let Some(flow) = p.flow.as_deref() {
            if !flow.is_empty() {
                return Err(format!(
                    "proxy {}: unsupported directive: flow={} (Vision not implemented)",
                    p.name, flow
                ));
            }
        }
        if p.tls && p.proxy_type.eq_ignore_ascii_case("direct") {
            return Err(format!(
                "proxy {}: direct proxy does not support tls",
                p.name
            ));
        }
    }

    // --- groups ---
    let proxy_names: HashSet<String> = cfg.proxies.iter().map(|p| p.name.clone()).collect();
    let group_names: HashSet<String> = cfg.proxy_groups.iter().map(|g| g.name.clone()).collect();
    let mut seen_groups: HashSet<String> = HashSet::new();
    for g in &cfg.proxy_groups {
        if g.name.trim().is_empty() {
            return Err("group name must not be empty".into());
        }
        if names.contains(&g.name) || !seen_groups.insert(g.name.clone()) {
            return Err(format!("duplicate/conflicting group name: {}", g.name));
        }
        match g.group_type.as_str() {
            "select" | "url-test" | "fallback" | "load-balance" => {}
            other => {
                return Err(format!(
                    "group {}: unsupported group type {}",
                    g.name, other
                ))
            }
        }
        if g.group_type == "load-balance" {
            if let Some(s) = g.strategy.as_deref() {
                if s != "round-robin" {
                    return Err(format!(
                        "group {}: unsupported load-balance strategy {}",
                        g.name, s
                    ));
                }
            }
        } else if let Some(s) = g.strategy.as_deref() {
            return Err(format!(
                "group {}: strategy is only valid for load-balance groups (got {})",
                g.name, s
            ));
        }
        if let Some(u) = g.url.as_deref() {
            crate::proxy::parse_http_url_full(u)
                .map_err(|e| format!("group {}: invalid url: {}", g.name, e))?;
        }
        if let Some(i) = g.interval {
            if i == 0 {
                return Err(format!("group {}: interval must be > 0", g.name));
            }
        }
        if g.proxies.is_empty() && g.use_providers.is_empty() {
            return Err(format!(
                "group {}: must reference proxies or providers",
                g.name
            ));
        }
        for p in &g.proxies {
            if p != "DIRECT"
                && p != "REJECT"
                && !proxy_names.contains(p)
                && !group_names.contains(p)
            {
                return Err(format!("group {} references unknown proxy {}", g.name, p));
            }
        }
        for prov in &g.use_providers {
            if !cfg.proxy_providers.contains_key(prov) {
                return Err(format!(
                    "group {} references unknown proxy-provider {}",
                    g.name, prov
                ));
            }
        }
    }
    // Detect cycles in nested groups with a DFS recursion stack. Groups that
    // are merely shared by two branches (a DAG) are not cycles.
    fn has_cycle(
        name: &str,
        groups: &[ProxyGroupDef],
        group_names: &HashSet<String>,
        visiting: &mut HashSet<String>,
        done: &mut HashSet<String>,
    ) -> bool {
        if done.contains(name) {
            return false;
        }
        if !visiting.insert(name.to_string()) {
            return true;
        }
        if let Some(def) = groups.iter().find(|x| x.name == name) {
            for p in &def.proxies {
                if group_names.contains(p) && has_cycle(p, groups, group_names, visiting, done) {
                    return true;
                }
            }
        }
        visiting.remove(name);
        done.insert(name.to_string());
        false
    }
    let mut gvisiting = HashSet::new();
    let mut gdone = HashSet::new();
    for g in &cfg.proxy_groups {
        if has_cycle(
            &g.name,
            &cfg.proxy_groups,
            &group_names,
            &mut gvisiting,
            &mut gdone,
        ) {
            return Err(format!("proxy group cycle detected at {}", g.name));
        }
    }

    // --- proxy providers ---
    for (name, def) in &cfg.proxy_providers {
        match def.provider_type.as_str() {
            "http" | "file" => {}
            other => {
                return Err(format!(
                    "proxy-provider {}: unsupported type {}",
                    name, other
                ))
            }
        }
        if def.provider_type == "http" && def.url.is_none() {
            return Err(format!(
                "proxy-provider {}: url is required for http provider",
                name
            ));
        }
        if let Some(p) = &def.path {
            validate_relative_path(p).map_err(|e| format!("proxy-provider {}: {}", name, e))?;
        }
        if def.provider_type == "file" && def.path.is_none() {
            return Err(format!(
                "proxy-provider {}: path is required for file provider",
                name
            ));
        }
        if let Some(f) = &def.filter {
            regex::Regex::new(f)
                .map_err(|e| format!("proxy-provider {}: invalid filter: {}", name, e))?;
        }
        if let Some(hc) = &def.health_check {
            if hc.enable {
                let u = hc.url.as_deref().ok_or_else(|| {
                    format!("proxy-provider {}: health-check.url is required", name)
                })?;
                crate::proxy::parse_http_url_full(u).map_err(|e| {
                    format!("proxy-provider {}: invalid health-check url: {}", name, e)
                })?;
            }
            if let Some(i) = hc.interval {
                if i == 0 {
                    return Err(format!(
                        "proxy-provider {}: health-check.interval must be > 0",
                        name
                    ));
                }
            }
        }
        if let Some(i) = def.interval {
            if i == 0 {
                return Err(format!("proxy-provider {}: interval must be > 0", name));
            }
        }
    }

    // --- rule providers ---
    for (name, def) in &cfg.rule_providers {
        match def.provider_type.as_str() {
            "http" | "file" => {}
            other => {
                return Err(format!(
                    "rule-provider {}: unsupported type {}",
                    name, other
                ))
            }
        }
        let behavior = if def.behavior.is_empty() {
            "classical"
        } else {
            def.behavior.as_str()
        };
        match behavior {
            "classical" | "domain" | "ipcidr" => {}
            other => {
                return Err(format!(
                    "rule-provider {}: unsupported behavior {}",
                    name, other
                ))
            }
        }
        if def.provider_type == "http" && def.url.is_none() {
            return Err(format!(
                "rule-provider {}: url is required for http provider",
                name
            ));
        }
        if let Some(p) = &def.path {
            validate_relative_path(p).map_err(|e| format!("rule-provider {}: {}", name, e))?;
        }
        if def.provider_type == "file" && def.path.is_none() {
            return Err(format!(
                "rule-provider {}: path is required for file provider",
                name
            ));
        }
        if let Some(f) = &def.format {
            match f.as_str() {
                "yaml" | "text" => {}
                other => {
                    return Err(format!(
                        "rule-provider {}: unsupported format {}",
                        name, other
                    ))
                }
            }
        }
        if let Some(i) = def.interval {
            if i == 0 {
                return Err(format!("rule-provider {}: interval must be > 0", name));
            }
        }
    }

    // --- rules ---
    let mut targets: HashSet<String> = HashSet::new();
    targets.insert("DIRECT".to_string());
    targets.insert("REJECT".to_string());
    for p in &cfg.proxies {
        targets.insert(p.name.clone());
    }
    for g in &cfg.proxy_groups {
        targets.insert(g.name.clone());
    }
    for (i, line) in cfg.rules.iter().enumerate() {
        let rule =
            crate::routing::RoutingRule::parse(line).map_err(|e| format!("rule #{}: {}", i, e))?;
        if rule.rule_type == crate::routing::RuleType::RuleSet
            && !cfg.rule_providers.contains_key(&rule.payload)
        {
            return Err(format!(
                "rule #{}: unknown rule-provider {}",
                i, rule.payload
            ));
        }
        if !targets.contains(&rule.target) {
            return Err(format!("rule #{}: unknown target {}", i, rule.target));
        }
    }
    if !cfg.rules.iter().any(|l| {
        crate::routing::RoutingRule::parse(l)
            .map(|r| r.rule_type == crate::routing::RuleType::Match)
            .unwrap_or(false)
    }) {
        // Clash implicitly appends MATCH,DIRECT when no MATCH is present.
        cfg.rules.push("MATCH,DIRECT".to_string());
    }

    // --- dns ---
    if cfg.ipv6 {
        if let Some(d) = cfg.dns.as_mut() {
            d.ipv6 = true;
        }
    }
    if let Some(d) = &cfg.dns {
        if let Some(mode) = &d.enhanced_mode {
            match mode.as_str() {
                "fake-ip" | "redir-host" | "normal" => {}
                other => return Err(format!("dns: unsupported enhanced-mode {}", other)),
            }
        }
        for entry in &d.fake_ip_filter {
            let e = entry.trim();
            if e.is_empty() {
                return Err("dns: fake-ip-filter entry must not be empty".into());
            }
            if e.starts_with("geosite:") || e.starts_with("rule-set:") || e.starts_with('!') {
                return Err(format!("dns: unsupported fake-ip-filter entry {}", e));
            }
            if !e.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '*' | '?' | '+')
            }) {
                return Err(format!("dns: invalid fake-ip-filter entry {}", e));
            }
        }
        if d.fallback_filter.is_some() {
            return Err("dns: unsupported directive: fallback-filter".into());
        }
        if let Some(listen) = &d.listen {
            let addr = listen
                .parse::<std::net::SocketAddr>()
                .map_err(|_| format!("dns: invalid listen address {}", listen))?;
            if addr.port() == 0 || addr.port() < 1024 {
                return Err(format!("dns: unsupported listen port {} (engine is unprivileged; use >= 1024 or TUN dns-hijack)", addr.port()));
            }
        }
        for ns in d
            .nameserver
            .iter()
            .chain(d.fallback.iter())
            .chain(d.default_nameserver.iter())
        {
            validate_nameserver(ns)?;
        }
        if let Some(range) = &d.fake_ip_range {
            let (addr, prefix) = parse_ipv4_cidr(range)?;
            if !(8..=30).contains(&prefix) {
                return Err(format!(
                    "dns: unsupported fake-ip-range prefix /{} (use /8../30)",
                    prefix
                ));
            }
            let base = u32::from(addr);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            if base & mask == 0 {
                return Err("dns: fake-ip-range must not start at 0.0.0.0/8".into());
            }
        } else if d.enhanced_mode.as_deref() == Some("fake-ip") {
            // Default pool 198.18.0.1/16 is always valid.
        }
        if d.enable && d.listen.is_none() {
            return Err("dns: enable requires listen".into());
        }
    }

    // --- tun ---
    if let Some(t) = cfg.tun.as_mut() {
        let mut normalized_hijack = Vec::with_capacity(t.dns_hijack.len());
        for h in &t.dns_hijack {
            let h = h.trim();
            if h == "any:53" {
                normalized_hijack.push("any:53".to_string());
            } else if h == "any" {
                return Err("tun: dns-hijack 'any' must specify port 53 (any:53)".into());
            } else if let Ok(ip) = h.parse::<std::net::IpAddr>() {
                normalized_hijack.push(ip.to_string());
            } else if let Some((ip_part, port_part)) = h.rsplit_once(':') {
                let ip_str = ip_part.trim_matches(|c| c == '[' || c == ']');
                let ip: std::net::IpAddr = ip_str
                    .parse()
                    .map_err(|_| format!("tun: unsupported dns-hijack entry {}", h))?;
                if port_part.parse::<u16>().ok() != Some(53) {
                    return Err(format!("tun: dns-hijack only supports port 53: {}", h));
                }
                normalized_hijack.push(ip.to_string());
            } else {
                return Err(format!("tun: unsupported dns-hijack entry {}", h));
            }
        }
        t.dns_hijack = normalized_hijack;
        if let Some(stack) = t.stack.as_deref() {
            match stack {
                "mixed" | "gvisor" => {}
                "system" => {
                    return Err(
                        "tun: unsupported stack system (only userspace mixed stack is implemented)"
                            .into(),
                    )
                }
                other => return Err(format!("tun: unsupported stack {}", other)),
            }
        }
        if t.auto_redirect {
            return Err("tun: unsupported directive: auto-redirect (nftables redirect is not implemented; use auto-route)".into());
        }
        if t.gso || t.gso_max_size.is_some() {
            return Err("tun: unsupported directive: gso/gso-max-size".into());
        }
        if let Some(mtu) = t.mtu {
            if mtu < 576 {
                return Err("tun: mtu must be at least 576".into());
            }
        }
    }
    Ok(())
}

/// Relative cache paths from providers must stay inside the engine data
/// directory: reject absolute paths, drive prefixes and parent traversal.
pub fn validate_relative_path(p: &str) -> Result<(), String> {
    if p.trim().is_empty() {
        return Err("path must not be empty".into());
    }
    let path = std::path::Path::new(p);
    if path.is_absolute() {
        return Err("absolute cache path is not allowed".into());
    }
    for comp in path.components() {
        match comp {
            std::path::Component::Normal(_) | std::path::Component::CurDir => {}
            _ => return Err("cache path must not contain '..' or a root/prefix".into()),
        }
    }
    Ok(())
}

pub fn parse_ipv4_cidr(s: &str) -> Result<(std::net::Ipv4Addr, u8), String> {
    let (addr, prefix) = s
        .split_once('/')
        .ok_or_else(|| format!("invalid CIDR: {}", s))?;
    let a: std::net::Ipv4Addr = addr
        .parse()
        .map_err(|_| format!("invalid IPv4 address: {}", addr))?;
    let p: u8 = prefix
        .parse()
        .map_err(|_| format!("invalid prefix: {}", prefix))?;
    if p > 32 {
        return Err(format!("invalid prefix length: {}", p));
    }
    Ok((a, p))
}

pub fn validate_nameserver(ns: &str) -> Result<(), String> {
    let raw = ns
        .strip_prefix("udp://")
        .or_else(|| ns.strip_prefix("tcp://"))
        .or_else(|| ns.strip_prefix("https://"))
        .unwrap_or(ns);
    if ns.starts_with("https://") {
        return Err(format!(
            "dns: unsupported nameserver scheme (DoH not implemented): {}",
            ns
        ));
    }
    if let Ok(sa) = raw.parse::<std::net::SocketAddr>() {
        if sa.port() != 0 {
            return Ok(());
        }
        return Err(format!("dns: invalid nameserver port 0: {}", ns));
    }
    if raw.parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }
    // Allow host:port form for bootstrap nameservers only when host parses as IP.
    if let Some((host, port)) = raw.rsplit_once(':') {
        if host.parse::<std::net::IpAddr>().is_ok() {
            if let Ok(p) = port.parse::<u16>() {
                if p != 0 {
                    return Ok(());
                }
            }
        }
    }
    Err(format!(
        "dns: invalid nameserver {} (IP address required; hostnames are not resolved recursively)",
        ns
    ))
}

/// Parse YAML into ProfileConfig. Unknown top-level keys produce an explicit
/// "unsupported directive" error instead of being silently discarded.
pub fn parse_yaml(s: &str) -> Result<ProfileConfig, String> {
    let value: serde_yaml::Value =
        serde_yaml::from_str(s).map_err(|e| format!("invalid YAML: {}", e))?;
    let map = value
        .as_mapping()
        .ok_or_else(|| "profile root must be a YAML mapping".to_string())?;
    const SUPPORTED_TOP: &[&str] = &[
        "mixed-port",
        "port",
        "socks-port",
        "redir-port",
        "tproxy-port",
        "allow-lan",
        "mode",
        "log-level",
        "ipv6",
        "external-controller",
        "secret",
        "proxies",
        "proxy-groups",
        "proxy-providers",
        "rule-providers",
        "rules",
        "dns",
        "tun",
    ];
    for key in map.keys() {
        let k = key
            .as_str()
            .ok_or_else(|| "profile keys must be strings".to_string())?;
        if !SUPPORTED_TOP.contains(&k) {
            return Err(format!("unsupported directive: {}", k));
        }
    }
    let cfg: ProfileConfig =
        serde_yaml::from_value(value).map_err(|e| format!("invalid profile: {}", e))?;
    Ok(cfg)
}

/// Serialize ProfileConfig back to YAML.
pub fn to_yaml(cfg: &ProfileConfig) -> Result<String, String> {
    serde_yaml::to_string(cfg).map_err(|e| e.to_string())
}
