//! Canonical Mihomo profile handling.
//!
//! The imported YAML is stored and exported byte-for-byte. Runtime generation
//! parses it as YAML, rejects directives that conflict with Obsidian's security
//! boundary, and injects only the fixed runtime values (private controller,
//! internal DNS listener, helper-owned TUN descriptor and disabled automatic
//! route/redirect takeover).

use crate::subscription;
use serde_yaml::{Mapping, Value};
use std::net::IpAddr;
use std::os::unix::io::RawFd;

pub const TUN_FD: RawFd = 100;
pub const DEFAULT_TUN_NAME: &str = "obsitun0";
pub const DEFAULT_TUN_MTU: u16 = 1500;
// Mihomo derives the TUN IPv4 address from the first address of dns.fake-ip-range
// (prefix /30). Keep the helper-owned TUN address aligned with that value.
pub const TUN_INET4: &str = "198.18.0.1/30";
pub const FAKE_IP_RANGE: &str = "198.18.0.1/16";
pub const TUN_INET6: &str = "fd00:6f62:7369::1/126";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunPlan {
    pub enabled: bool,
    pub name: String,
    pub mtu: u16,
    pub auto_route: bool,
}

impl Default for TunPlan {
    fn default() -> Self {
        Self {
            enabled: false,
            name: DEFAULT_TUN_NAME.to_string(),
            mtu: DEFAULT_TUN_MTU,
            auto_route: false,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ProfileSummary {
    pub proxies_count: usize,
    pub groups_count: usize,
    pub rules_count: usize,
}

#[derive(Debug, Clone, Default)]
pub struct DnsSummary {
    pub enable: bool,
    pub listen: Option<String>,
    pub enhanced_mode: Option<String>,
    pub nameservers: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PreparedProfile {
    pub runtime_yaml: String,
    pub tun: TunPlan,
    pub summary: ProfileSummary,
    pub dns: DnsSummary,
}

fn s(v: &str) -> Value {
    Value::String(v.to_string())
}

fn b(v: bool) -> Value {
    Value::Bool(v)
}

fn n(v: u64) -> Value {
    Value::Number(v.into())
}

fn mapping<'a>(v: &'a Value, what: &str) -> Result<&'a Mapping, String> {
    v.as_mapping()
        .ok_or_else(|| format!("{} must be a YAML mapping", what))
}

fn str_value(v: &Value) -> Option<String> {
    v.as_str().map(|x| x.to_string())
}

fn non_empty_str(map: &Mapping, key: &str) -> Result<Option<String>, String> {
    let Some(v) = map.get(Value::String(key.to_string())) else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    let Some(x) = v.as_str() else {
        return Err(format!("{} must be a string", key));
    };
    if x.trim().is_empty() {
        Ok(None)
    } else {
        Ok(Some(x.to_string()))
    }
}

fn int_value(map: &Mapping, key: &str) -> Result<Option<i64>, String> {
    let Some(v) = map.get(Value::String(key.to_string())) else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    v.as_i64()
        .map(Some)
        .ok_or_else(|| format!("{} must be an integer", key))
}

fn bool_value(map: &Mapping, key: &str) -> Result<Option<bool>, String> {
    let Some(v) = map.get(Value::String(key.to_string())) else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    v.as_bool()
        .map(Some)
        .ok_or_else(|| format!("{} must be a boolean", key))
}

fn str_list(v: &Value, what: &str) -> Result<Vec<String>, String> {
    if v.is_null() {
        return Ok(Vec::new());
    }
    let Some(seq) = v.as_sequence() else {
        return Err(format!("{} must be a list of strings", what));
    };
    let mut out = Vec::with_capacity(seq.len());
    for item in seq {
        let Some(x) = item.as_str() else {
            return Err(format!("{} must contain only strings", what));
        };
        out.push(x.to_string());
    }
    Ok(out)
}

fn validate_ifname(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 15 || !name.is_ascii() {
        return Err("invalid TUN interface name (1-15 ASCII characters)".into());
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err("invalid TUN interface name".into());
    }
    if name == "lo" {
        return Err("TUN interface name must not be lo".into());
    }
    Ok(())
}

fn validate_providers(root: &Mapping) -> Result<(), String> {
    for key in ["rule-providers", "proxy-providers"] {
        let Some(v) = root.get(Value::String(key.to_string())) else {
            continue;
        };
        if v.is_null() {
            continue;
        }
        let Some(map) = v.as_mapping() else {
            return Err(format!("{} must be a mapping", key));
        };
        for (name, spec) in map {
            let Some(name) = name.as_str() else {
                return Err(format!("{} provider name must be a string", key));
            };
            let Some(spec) = spec.as_mapping() else {
                return Err(format!("{}.{} must be a mapping", key, name));
            };
            let ptype = str_value(
                spec.get(Value::String("type".to_string()))
                    .unwrap_or(&Value::Null),
            )
            .unwrap_or_default()
            .to_ascii_lowercase();
            match ptype.as_str() {
                "file" => {
                    let Some(path) = non_empty_str(spec, "path")? else {
                        return Err(format!("{}.{} is missing file path", key, name));
                    };
                    if !path.starts_with('/') {
                        return Err(format!(
                            "{}.{} file path must be absolute (Mihomo runs with a private runtime home): {}",
                            key, name, path
                        ));
                    }
                    if !std::path::Path::new(&path).is_file() {
                        return Err(format!("{}.{} file is missing: {}", key, name, path));
                    }
                }
                "http" => {
                    let Some(url) = non_empty_str(spec, "url")? else {
                        return Err(format!("{}.{} is missing provider url", key, name));
                    };
                    subscription::validate_provider_url(&url)
                        .map_err(|e| format!("{}.{}: {}", key, name, e))?;
                }
                _ => {
                    // Let `mihomo -t` produce the authoritative error for unknown types.
                }
            }
        }
    }
    Ok(())
}

fn extract_ip_literal(entry: &str) -> Option<String> {
    let t = entry.trim();
    if t.parse::<IpAddr>().is_ok() {
        return Some(t.to_string());
    }
    let t = t
        .strip_prefix("udp://")
        .or_else(|| t.strip_prefix("tcp://"))
        .unwrap_or(t);
    if t.parse::<IpAddr>().is_ok() {
        return Some(t.to_string());
    }
    if let Some(rest) = t.strip_prefix('[') {
        if let Some((host, _)) = rest.split_once(']') {
            if host.parse::<IpAddr>().is_ok() {
                return Some(host.to_string());
            }
        }
        return None;
    }
    if let Some((host, port)) = t.rsplit_once(':') {
        if !port.is_empty()
            && port.chars().all(|c| c.is_ascii_digit())
            && host.parse::<std::net::Ipv4Addr>().is_ok()
        {
            return Some(host.to_string());
        }
    }
    None
}

fn build_dns(profile_dns: Option<&Value>) -> Result<(Mapping, DnsSummary), String> {
    let mut dns = match profile_dns {
        Some(Value::Mapping(m)) => m.clone(),
        Some(v) if v.is_null() => Mapping::new(),
        Some(_) => return Err("dns must be a mapping".into()),
        None => Mapping::new(),
    };
    let enable = bool_value(&dns, "enable")?.unwrap_or(false);
    if let Some(listen) = non_empty_str(&dns, "listen")? {
        if listen != "127.0.0.1:0" {
            return Err(
                "dns.listen is managed internally by Obsidian (only 127.0.0.1:0 is accepted); use TUN dns-hijack"
                    .into(),
            );
        }
    }
    let nameservers = match dns.get(Value::String("nameserver".to_string())) {
        Some(v) => str_list(v, "dns.nameserver")?,
        None => Vec::new(),
    };
    if enable && nameservers.is_empty() {
        return Err("dns.enable requires at least one dns.nameserver".into());
    }
    let default_ns = match dns.get(Value::String("default-nameserver".to_string())) {
        Some(v) => str_list(v, "dns.default-nameserver")?,
        None => Vec::new(),
    };
    if !default_ns.is_empty() {
        dns.insert(
            s("default-nameserver"),
            Value::Sequence(default_ns.into_iter().map(Value::String).collect()),
        );
    } else if enable {
        let mut derived: Vec<Value> = Vec::new();
        for ns in &nameservers {
            if let Some(ip) = extract_ip_literal(ns) {
                let v = Value::String(ip);
                if !derived.contains(&v) {
                    derived.push(v);
                }
            }
        }
        if derived.is_empty() {
            return Err(
                "dns.enable requires an explicit dns.default-nameserver (or IP-literal nameservers); public defaults are not injected"
                    .into(),
            );
        }
        dns.insert(s("default-nameserver"), Value::Sequence(derived));
    } else {
        // Mihomo's parser requires at least one entry even when DNS is off.
        // Loopback is never used because the resolver is disabled.
        dns.insert(
            s("default-nameserver"),
            Value::Sequence(vec![s("127.0.0.1")]),
        );
    }
    for key in [
        "nameserver",
        "fallback",
        "proxy-server-nameserver",
        "direct-nameserver",
        "fake-ip-filter",
    ] {
        if !dns.contains_key(Value::String(key.to_string())) {
            dns.insert(s(key), Value::Sequence(Vec::new()));
        }
    }
    if !dns.contains_key(Value::String("fallback-filter".to_string())) {
        let mut ff = Mapping::new();
        ff.insert(s("geoip"), b(false));
        ff.insert(s("ipcidr"), Value::Sequence(Vec::new()));
        dns.insert(s("fallback-filter"), Value::Mapping(ff));
    } else if !matches!(
        dns.get(Value::String("fallback-filter".to_string())),
        Some(Value::Mapping(_)) | Some(Value::Null)
    ) {
        return Err("dns.fallback-filter must be a mapping".into());
    }
    let enhanced_mode = non_empty_str(&dns, "enhanced-mode")?.unwrap_or_else(|| "fake-ip".into());
    if !enhanced_mode.eq_ignore_ascii_case("fake-ip") {
        return Err(format!(
            "dns.enhanced-mode={} is unsupported; fake-ip is the standard DNS mode",
            enhanced_mode
        ));
    }
    dns.insert(s("enhanced-mode"), s("fake-ip"));
    // Mihomo's parseTun uses the first address of fake-ip-range as the TUN IPv4
    // address (prefix /30). Reject any mismatch with the helper-owned TUN
    // address instead of letting Mihomo fail later with a bind error.
    let tun_inet4_addr = TUN_INET4.split('/').next().unwrap_or("198.18.0.1");
    match non_empty_str(&dns, "fake-ip-range")? {
        Some(range) => {
            let range_addr = range.split('/').next().unwrap_or("");
            if range_addr != tun_inet4_addr {
                return Err(format!(
                    "dns.fake-ip-range must start at {} to match the Obsidian TUN address (got {})",
                    tun_inet4_addr, range
                ));
            }
        }
        None => {
            dns.insert(s("fake-ip-range"), s(FAKE_IP_RANGE));
        }
    }
    if !dns.contains_key(Value::String("ipv6".to_string())) {
        dns.insert(s("ipv6"), b(false));
    }
    // Internal resolver only. Port 0 means Mihomo creates the resolver without
    // a public UDP/TCP DNS listener.
    dns.insert(s("listen"), s("127.0.0.1:0"));
    dns.insert(s("enable"), b(enable));
    let summary = DnsSummary {
        enable,
        listen: None,
        enhanced_mode: str_value(
            dns.get(Value::String("enhanced-mode".to_string()))
                .unwrap_or(&Value::Null),
        ),
        nameservers,
    };
    Ok((dns, summary))
}

fn build_tun(profile_tun: Option<&Value>, dns_enabled: bool) -> Result<(Mapping, TunPlan), String> {
    let mut tun = match profile_tun {
        Some(Value::Mapping(m)) => m.clone(),
        Some(v) if v.is_null() => Mapping::new(),
        Some(_) => return Err("tun must be a mapping".into()),
        None => Mapping::new(),
    };
    let enabled = bool_value(&tun, "enable")?.unwrap_or(false);
    if bool_value(&tun, "auto-redirect")?.unwrap_or(false) {
        return Err(
            "tun.auto-redirect=true is unsupported: Obsidian helper owns routing, redirect and firewall policy"
                .into(),
        );
    }
    if bool_value(&tun, "gso")?.unwrap_or(false) {
        return Err(
            "tun.gso=true is unsupported: helper-created TUN descriptors use no offload".into(),
        );
    }
    let stack = non_empty_str(&tun, "stack")?
        .unwrap_or_else(|| "system".to_string())
        .to_ascii_lowercase();
    if stack != "system" {
        return Err(format!(
            "tun.stack={} is unsupported; system is required for helper-owned TUN descriptors",
            stack
        ));
    }
    if let Some(fd) = int_value(&tun, "file-descriptor")? {
        if fd != 0 {
            return Err(
                "tun.file-descriptor is managed by the Obsidian adapter; remove it from the profile"
                    .into(),
            );
        }
    }
    if let Some(mode) = non_empty_str(&tun, "dns-mode")? {
        if !mode.eq_ignore_ascii_case("disabled") {
            return Err(
                "tun.dns-mode must be disabled; Obsidian/Mihomo must not modify system DNS configuration from the TUN device"
                    .into(),
            );
        }
    }
    let device = non_empty_str(&tun, "device")?.unwrap_or_else(|| DEFAULT_TUN_NAME.to_string());
    validate_ifname(&device)?;
    let mtu_i = int_value(&tun, "mtu")?.unwrap_or(DEFAULT_TUN_MTU as i64);
    if !(576..=16384).contains(&mtu_i) {
        return Err("tun.mtu must be between 576 and 16384".into());
    }
    let auto_route = bool_value(&tun, "auto-route")?.unwrap_or(false);
    let dns_hijack_present = tun.contains_key(Value::String("dns-hijack".to_string()));
    let dns_hijack = match tun.get(Value::String("dns-hijack".to_string())) {
        Some(v) => str_list(v, "tun.dns-hijack")?,
        None => Vec::new(),
    };
    let plan = TunPlan {
        enabled,
        name: device.clone(),
        mtu: mtu_i as u16,
        auto_route,
    };
    tun.insert(s("enable"), b(enabled));
    tun.insert(s("device"), s(&device));
    tun.insert(s("stack"), s("system"));
    // Mihomo must never take over system routing/redirect management or
    // interface detection. The helper owns routes and interface setup.
    tun.insert(s("auto-route"), b(false));
    tun.insert(s("auto-redirect"), b(false));
    tun.insert(s("auto-detect-interface"), b(false));
    tun.insert(s("gso"), b(false));
    tun.insert(
        s("file-descriptor"),
        n(if enabled { TUN_FD as u64 } else { 0 }),
    );
    tun.insert(s("dns-mode"), s("disabled"));
    tun.insert(s("mtu"), n(mtu_i as u64));
    if !dns_hijack_present {
        let hijack = if enabled && dns_enabled {
            vec![s("any:53")]
        } else {
            Vec::new()
        };
        tun.insert(s("dns-hijack"), Value::Sequence(hijack));
    } else if dns_hijack.is_empty() && !enabled {
        tun.insert(s("dns-hijack"), Value::Sequence(Vec::new()));
    }
    if !tun.contains_key(Value::String("inet4-address".to_string())) {
        tun.insert(s("inet4-address"), Value::Sequence(vec![s(TUN_INET4)]));
    }
    if !tun.contains_key(Value::String("inet6-address".to_string())) {
        tun.insert(s("inet6-address"), Value::Sequence(vec![s(TUN_INET6)]));
    }
    Ok((tun, plan))
}

/// Validate structure and generate the runtime Mihomo configuration.
pub fn prepare_profile(
    original_yaml: &str,
    controller_socket: &str,
    _tun_fd: RawFd,
) -> Result<PreparedProfile, String> {
    let parsed: Value =
        serde_yaml::from_str(original_yaml).map_err(|e| format!("invalid YAML: {}", e))?;
    let root = mapping(&parsed, "profile root")?;

    // Directives that would create listeners, take over controller/system
    // policy, or conflict with Obsidian ownership are rejected explicitly.
    for key in [
        "external-controller",
        "external-controller-tls",
        "external-controller-pipe",
        "external-controller-unix",
        "secret",
        "external-ui",
        "external-ui-url",
        "external-doh-server",
    ] {
        if let Some(_v) = non_empty_str(root, key)? {
            return Err(format!(
                "{} is managed by Obsidian and must not be set in the profile",
                key
            ));
        }
    }
    for key in [
        "mixed-port",
        "port",
        "socks-port",
        "redir-port",
        "tproxy-port",
    ] {
        if let Some(v) = int_value(root, key)? {
            if v != 0 {
                return Err(format!(
                    "{}={} is unsupported: inbounds are disabled; use Obsidian TUN",
                    key, v
                ));
            }
        }
    }
    if bool_value(root, "allow-lan")?.unwrap_or(false) {
        return Err("allow-lan=true is unsupported: inbound listeners are disabled".into());
    }
    for key in ["ss-config", "vmess-config"] {
        if let Some(_v) = non_empty_str(root, key)? {
            return Err(format!(
                "{} is unsupported: Mihomo inbounds are disabled",
                key
            ));
        }
    }
    for key in ["listeners", "tunnels"] {
        if let Some(v) = root.get(Value::String(key.to_string())) {
            if !v.is_null() {
                let list = str_list(v, key).or_else(|_| match v.as_sequence() {
                    Some(seq) if seq.is_empty() => Ok(Vec::new()),
                    _ => Err(format!("{} is unsupported: inbounds are disabled", key)),
                })?;
                if !list.is_empty() {
                    return Err(format!("{} is unsupported: inbounds are disabled", key));
                }
            }
        }
    }
    if let Some(ip) = root.get(Value::String("iptables".to_string())) {
        if !ip.is_null() {
            let m = mapping(ip, "iptables")?;
            if bool_value(m, "enable")?.unwrap_or(false) {
                return Err(
                    "iptables.enable=true is unsupported: Obsidian owns firewall policy".into(),
                );
            }
        }
    }
    if let Some(tuic) = root.get(Value::String("tuic-server".to_string())) {
        if !tuic.is_null() {
            let m = mapping(tuic, "tuic-server")?;
            if bool_value(m, "enable")?.unwrap_or(false) {
                return Err("tuic-server.enable=true is unsupported: inbounds are disabled".into());
            }
        }
    }
    if let Some(geo) = bool_value(root, "geo-auto-update")? {
        if geo {
            return Err(
                "geo-auto-update=true is unsupported: update databases with the package manager"
                    .into(),
            );
        }
    }
    validate_providers(root)?;

    let (dns_map, dns_summary) = build_dns(root.get(Value::String("dns".to_string())))?;
    let (tun_map, tun_plan) = build_tun(
        root.get(Value::String("tun".to_string())),
        dns_summary.enable,
    )?;

    let summary = ProfileSummary {
        proxies_count: root
            .get(Value::String("proxies".to_string()))
            .and_then(|v| v.as_sequence())
            .map(|v| v.len())
            .unwrap_or(0),
        groups_count: root
            .get(Value::String("proxy-groups".to_string()))
            .and_then(|v| v.as_sequence())
            .map(|v| v.len())
            .unwrap_or(0),
        rules_count: root
            .get(Value::String("rules".to_string()))
            .and_then(|v| v.as_sequence())
            .map(|v| v.len())
            .unwrap_or(0),
    };

    let mut out = root.clone();
    let put = |map: &mut Mapping, key: &str, val: Value| {
        map.insert(s(key), val);
    };
    put(&mut out, "port", n(0));
    put(&mut out, "socks-port", n(0));
    put(&mut out, "redir-port", n(0));
    put(&mut out, "tproxy-port", n(0));
    put(&mut out, "mixed-port", n(0));
    put(&mut out, "ss-config", s(""));
    put(&mut out, "vmess-config", s(""));
    put(&mut out, "allow-lan", b(false));
    put(&mut out, "bind-address", s("127.0.0.1"));
    put(&mut out, "external-controller", s(""));
    put(&mut out, "external-controller-tls", s(""));
    put(&mut out, "external-controller-pipe", s(""));
    put(&mut out, "external-controller-unix", s(controller_socket));
    put(&mut out, "external-ui", s(""));
    put(&mut out, "external-ui-url", s(""));
    put(&mut out, "external-doh-server", s(""));
    put(&mut out, "secret", s(""));
    put(&mut out, "listeners", Value::Sequence(Vec::new()));
    put(&mut out, "tunnels", Value::Sequence(Vec::new()));
    put(&mut out, "geo-auto-update", b(false));
    if !out.contains_key(Value::String("log-level".to_string())) {
        put(&mut out, "log-level", s("warning"));
    }
    if !out.contains_key(Value::String("mode".to_string())) {
        put(&mut out, "mode", s("rule"));
    }
    if !out.contains_key(Value::String("ipv6".to_string())) {
        put(&mut out, "ipv6", b(true));
    }
    let mut ipt = match root.get(Value::String("iptables".to_string())) {
        Some(Value::Mapping(m)) => m.clone(),
        _ => Mapping::new(),
    };
    ipt.insert(s("enable"), b(false));
    put(&mut out, "iptables", Value::Mapping(ipt));
    let mut tuic = match root.get(Value::String("tuic-server".to_string())) {
        Some(Value::Mapping(m)) => m.clone(),
        _ => Mapping::new(),
    };
    tuic.insert(s("enable"), b(false));
    put(&mut out, "tuic-server", Value::Mapping(tuic));
    put(&mut out, "dns", Value::Mapping(dns_map));
    put(&mut out, "tun", Value::Mapping(tun_map));
    if !out.contains_key(Value::String("profile".to_string())) {
        let mut profile = Mapping::new();
        profile.insert(s("store-selected"), b(true));
        put(&mut out, "profile", Value::Mapping(profile));
    }
    let runtime_yaml = serde_yaml::to_string(&Value::Mapping(out))
        .map_err(|e| format!("serialize runtime config: {}", e))?;

    Ok(PreparedProfile {
        runtime_yaml,
        tun: tun_plan,
        summary,
        dns: dns_summary,
    })
}

pub fn profile_summary(yaml: &str) -> Result<ProfileSummary, String> {
    let parsed: Value = serde_yaml::from_str(yaml).map_err(|e| format!("invalid YAML: {}", e))?;
    let root = mapping(&parsed, "profile root")?;
    Ok(ProfileSummary {
        proxies_count: root
            .get(Value::String("proxies".to_string()))
            .and_then(|v| v.as_sequence())
            .map(|v| v.len())
            .unwrap_or(0),
        groups_count: root
            .get(Value::String("proxy-groups".to_string()))
            .and_then(|v| v.as_sequence())
            .map(|v| v.len())
            .unwrap_or(0),
        rules_count: root
            .get(Value::String("rules".to_string()))
            .and_then(|v| v.as_sequence())
            .map(|v| v.len())
            .unwrap_or(0),
    })
}

pub fn dns_summary(yaml: &str) -> Result<DnsSummary, String> {
    let parsed: Value = serde_yaml::from_str(yaml).map_err(|e| format!("invalid YAML: {}", e))?;
    let root = mapping(&parsed, "profile root")?;
    let Some(dns) = root.get(Value::String("dns".to_string())) else {
        return Ok(DnsSummary::default());
    };
    if dns.is_null() {
        return Ok(DnsSummary::default());
    }
    let m = mapping(dns, "dns")?;
    let enable = bool_value(m, "enable")?.unwrap_or(false);
    let listen = non_empty_str(m, "listen")?;
    let enhanced_mode = non_empty_str(m, "enhanced-mode")?;
    let nameservers = match m.get(Value::String("nameserver".to_string())) {
        Some(v) => str_list(v, "dns.nameserver")?,
        None => Vec::new(),
    };
    Ok(DnsSummary {
        enable,
        listen,
        enhanced_mode,
        nameservers,
    })
}

/// Parse proxy server/port metadata from canonical YAML for display alongside
/// Mihomo's authoritative controller proxy list.
pub fn proxy_metadata(yaml: &str) -> std::collections::HashMap<String, (String, u16)> {
    let mut out = std::collections::HashMap::new();
    let Ok(parsed) = serde_yaml::from_str::<Value>(yaml) else {
        return out;
    };
    let Some(root) = parsed.as_mapping() else {
        return out;
    };
    let Some(seq) = root
        .get(Value::String("proxies".to_string()))
        .and_then(|v| v.as_sequence())
    else {
        return out;
    };
    for item in seq {
        let Some(m) = item.as_mapping() else {
            continue;
        };
        let Some(name) = m
            .get(Value::String("name".to_string()))
            .and_then(|v| v.as_str())
        else {
            continue;
        };
        let server = m
            .get(Value::String("server".to_string()))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let port = m
            .get(Value::String("port".to_string()))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u16;
        out.insert(name.to_string(), (server, port));
    }
    out
}
