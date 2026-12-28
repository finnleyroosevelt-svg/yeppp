use crate::config::ProfileConfig;
use obsidian_common::RoutingRuleInfo;
use regex::Regex;
use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleType {
    Domain,
    DomainSuffix,
    DomainKeyword,
    DomainRegex,
    IpCidr,
    IpCidr6,
    SrcPort,
    DstPort,
    ProcessName,
    RuleSet,
    Match,
}

impl RuleType {
    pub fn label(&self) -> &'static str {
        match self {
            RuleType::Domain => "DOMAIN",
            RuleType::DomainSuffix => "DOMAIN-SUFFIX",
            RuleType::DomainKeyword => "DOMAIN-KEYWORD",
            RuleType::DomainRegex => "DOMAIN-REGEX",
            RuleType::IpCidr => "IP-CIDR",
            RuleType::IpCidr6 => "IP-CIDR6",
            RuleType::SrcPort => "SRC-PORT",
            RuleType::DstPort => "DST-PORT",
            RuleType::ProcessName => "PROCESS-NAME",
            RuleType::RuleSet => "RULE-SET",
            RuleType::Match => "MATCH",
        }
    }
}

#[derive(Debug, Clone)]
pub struct RoutingRule {
    pub rule_type: RuleType,
    pub payload: String,
    pub target: String,
    pub no_resolve: bool,
    regex: Option<Regex>,
    cidr: Option<(IpAddr, u8)>,
}

#[derive(Clone, Copy)]
pub struct RouteQuery<'a> {
    pub domain: Option<&'a str>,
    pub ip: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub process_name: Option<&'a str>,
}

fn parse_port_range(payload: &str) -> Result<Vec<(u16, u16)>, String> {
    if payload.is_empty() {
        return Err("empty port payload".into());
    }
    let mut out = Vec::new();
    for part in payload.split('/') {
        if let Some((a, b)) = part.split_once('-') {
            let lo: u16 = a
                .parse()
                .map_err(|_| format!("invalid port range {}", part))?;
            let hi: u16 = b
                .parse()
                .map_err(|_| format!("invalid port range {}", part))?;
            if lo > hi {
                return Err(format!("invalid port range {}", part));
            }
            out.push((lo, hi));
        } else {
            let p: u16 = part.parse().map_err(|_| format!("invalid port {}", part))?;
            out.push((p, p));
        }
    }
    Ok(out)
}

fn parse_cidr(payload: &str) -> Result<(IpAddr, u8), String> {
    let (addr, prefix) = payload
        .split_once('/')
        .ok_or_else(|| format!("invalid CIDR {}", payload))?;
    let ip: IpAddr = addr
        .parse()
        .map_err(|_| format!("invalid CIDR address {}", addr))?;
    let p: u8 = prefix
        .parse()
        .map_err(|_| format!("invalid prefix {}", prefix))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if p > max {
        return Err(format!("invalid prefix length {}", p));
    }
    Ok((ip, p))
}

pub fn cidr_contains(cidr: (IpAddr, u8), ip: IpAddr) -> bool {
    match (cidr.0, ip) {
        (IpAddr::V4(net), IpAddr::V4(ip)) => {
            let p = cidr.1 as u32;
            if p == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - p);
            (u32::from(net) & mask) == (u32::from(ip) & mask)
        }
        (IpAddr::V6(net), IpAddr::V6(ip)) => {
            let p = cidr.1 as u32;
            if p == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - p);
            (u128::from(net) & mask) == (u128::from(ip) & mask)
        }
        _ => false,
    }
}

impl RoutingRule {
    pub fn parse(line: &str) -> Result<Self, String> {
        let raw = line.trim();
        if raw.is_empty() || raw.starts_with('#') {
            return Err("empty rule".into());
        }
        let parts: Vec<&str> = raw.split(',').map(|s| s.trim()).collect();
        if parts[0].eq_ignore_ascii_case("MATCH") {
            if parts.len() != 2 {
                return Err(format!("MATCH requires exactly one target: {}", line));
            }
            return Ok(Self {
                rule_type: RuleType::Match,
                payload: String::new(),
                target: parts[1].to_string(),
                no_resolve: false,
                regex: None,
                cidr: None,
            });
        }
        if parts.len() < 3 {
            return Err(format!("rule needs TYPE,PAYLOAD,TARGET: {}", line));
        }
        let mut no_resolve = false;
        for opt in &parts[3..] {
            match *opt {
                "no-resolve" => no_resolve = true,
                "" => {}
                other => return Err(format!("unsupported rule option {}", other)),
            }
        }
        let payload = parts[1].to_string();
        let target = parts[2].to_string();
        let upper = parts[0].to_ascii_uppercase();
        let (rule_type, regex, cidr) = match upper.as_str() {
            "DOMAIN" => {
                if payload.is_empty() {
                    return Err("DOMAIN requires a payload".into());
                }
                (RuleType::Domain, None, None)
            }
            "DOMAIN-SUFFIX" => {
                if payload.is_empty() {
                    return Err("DOMAIN-SUFFIX requires a payload".into());
                }
                (RuleType::DomainSuffix, None, None)
            }
            "DOMAIN-KEYWORD" => {
                if payload.is_empty() {
                    return Err("DOMAIN-KEYWORD requires a payload".into());
                }
                (RuleType::DomainKeyword, None, None)
            }
            "DOMAIN-REGEX" => {
                if payload.is_empty() {
                    return Err("DOMAIN-REGEX requires a payload".into());
                }
                let re =
                    Regex::new(&payload).map_err(|e| format!("invalid DOMAIN-REGEX: {}", e))?;
                (RuleType::DomainRegex, Some(re), None)
            }
            "IP-CIDR" => {
                let c = parse_cidr(&payload)?;
                if !c.0.is_ipv4() {
                    return Err(format!("IP-CIDR requires an IPv4 CIDR: {}", payload));
                }
                (RuleType::IpCidr, None, Some(c))
            }
            "IP-CIDR6" => {
                let c = parse_cidr(&payload)?;
                if !c.0.is_ipv6() {
                    return Err(format!("IP-CIDR6 requires an IPv6 CIDR: {}", payload));
                }
                (RuleType::IpCidr6, None, Some(c))
            }
            "SRC-PORT" => {
                let _ = parse_port_range(&payload)?;
                (RuleType::SrcPort, None, None)
            }
            "DST-PORT" => {
                let _ = parse_port_range(&payload)?;
                (RuleType::DstPort, None, None)
            }
            "PROCESS-NAME" => {
                if payload.is_empty() {
                    return Err("PROCESS-NAME requires a payload".into());
                }
                (RuleType::ProcessName, None, None)
            }
            "RULE-SET" => {
                if payload.is_empty() {
                    return Err("RULE-SET requires a provider name".into());
                }
                (RuleType::RuleSet, None, None)
            }
            "GEOIP" | "GEOSITE" => {
                return Err(format!(
                    "unsupported rule type {} (no geo database is bundled)",
                    upper
                ))
            }
            other => return Err(format!("unsupported rule type {}", other)),
        };
        Ok(Self {
            rule_type,
            payload,
            target,
            no_resolve,
            regex,
            cidr,
        })
    }

    pub fn matches_query(
        &self,
        q: &RouteQuery<'_>,
        providers: &HashMap<String, RuleSetData>,
    ) -> bool {
        match &self.rule_type {
            RuleType::Match => true,
            RuleType::Domain => q
                .domain
                .map(|d| d.eq_ignore_ascii_case(self.payload.trim_end_matches('.')))
                .unwrap_or(false),
            RuleType::DomainSuffix => q
                .domain
                .map(|d| {
                    let d = d.trim_end_matches('.').to_ascii_lowercase();
                    let s = self.payload.trim_end_matches('.').to_ascii_lowercase();
                    d == s || d.ends_with(&format!(".{}", s))
                })
                .unwrap_or(false),
            RuleType::DomainKeyword => q
                .domain
                .map(|d| {
                    d.to_ascii_lowercase()
                        .contains(&self.payload.to_ascii_lowercase())
                })
                .unwrap_or(false),
            RuleType::DomainRegex => q
                .domain
                .map(|d| self.regex.as_ref().map(|r| r.is_match(d)).unwrap_or(false))
                .unwrap_or(false),
            RuleType::IpCidr | RuleType::IpCidr6 => {
                if self.no_resolve && q.domain.is_some() && q.ip.is_none() {
                    return false;
                }
                match q.ip {
                    Some(ip) => match self.cidr {
                        Some(c) => {
                            let family_ok = match self.rule_type {
                                RuleType::IpCidr => ip.is_ipv4(),
                                RuleType::IpCidr6 => ip.is_ipv6(),
                                _ => false,
                            };
                            family_ok && cidr_contains(c, ip)
                        }
                        None => false,
                    },
                    None => false,
                }
            }
            RuleType::SrcPort => match q.src_port {
                Some(p) => parse_port_range(&self.payload)
                    .map(|ranges| ranges.iter().any(|(lo, hi)| p >= *lo && p <= *hi))
                    .unwrap_or(false),
                None => false,
            },
            RuleType::DstPort => match q.dst_port {
                Some(p) => parse_port_range(&self.payload)
                    .map(|ranges| ranges.iter().any(|(lo, hi)| p >= *lo && p <= *hi))
                    .unwrap_or(false),
                None => false,
            },
            RuleType::ProcessName => q.process_name.map(|n| n == self.payload).unwrap_or(false),
            RuleType::RuleSet => providers
                .get(&self.payload)
                .map(|set| set.matches(q))
                .unwrap_or(false),
        }
    }

    pub fn matches(&self, domain: Option<&str>, ip: Option<IpAddr>, port: Option<u16>) -> bool {
        let q = RouteQuery {
            domain,
            ip,
            src_port: None,
            dst_port: port,
            process_name: None,
        };
        self.matches_query(&q, &HashMap::new())
    }

    pub fn to_info(&self, index: usize) -> RoutingRuleInfo {
        RoutingRuleInfo {
            index,
            rule_type: self.rule_type.label().to_string(),
            payload: self.payload.clone(),
            target: self.target.clone(),
        }
    }
}

/// Match a Clash/Mihomo rule-provider domain pattern against a normalized
/// lowercase domain (no trailing dot):
/// - `+.example.com`: apex and all subdomains
/// - `.example.com`: strict subdomains only
/// - `*.example.com`: exactly one extra label
/// - `?` matches one character within a label; exact match otherwise.
pub fn domain_pattern_matches(pattern: &str, domain: &str) -> bool {
    let p = pattern.trim_end_matches('.').to_ascii_lowercase();
    let d = domain.trim_end_matches('.').to_ascii_lowercase();
    if p.is_empty() || d.is_empty() {
        return false;
    }
    if let Some(rest) = p.strip_prefix("+.") {
        return !rest.is_empty() && (d == rest || d.ends_with(&format!(".{}", rest)));
    }
    if let Some(rest) = p.strip_prefix('.') {
        return !rest.is_empty() && d.ends_with(&format!(".{}", rest));
    }
    if let Some(rest) = p.strip_prefix("*.") {
        if rest.is_empty() || !d.ends_with(&format!(".{}", rest)) {
            return false;
        }
        let prefix = &d[..d.len() - rest.len() - 1];
        return !prefix.is_empty() && !prefix.contains('.');
    }
    // Generic label-aware '?' wildcard; '*' matches one whole label.
    if p.contains('*') || p.contains('?') {
        let plabels: Vec<&str> = p.split('.').collect();
        let dlabels: Vec<&str> = d.split('.').collect();
        if plabels.len() != dlabels.len() {
            return false;
        }
        return plabels.iter().zip(dlabels.iter()).all(|(pl, dl)| {
            if *pl == "*" {
                return true;
            }
            if !pl.contains('?') {
                return pl == dl;
            }
            let pb = pl.as_bytes();
            let db = dl.as_bytes();
            if pb.len() != db.len() {
                return false;
            }
            pb.iter().zip(db.iter()).all(|(a, b)| *a == b'?' || a == b)
        });
    }
    p == d
}

#[derive(Debug, Clone)]
pub struct RuleSetData {
    pub behavior: String,
    pub lines: Vec<String>,
    pub rules: Vec<RoutingRule>,
    pub domains: Vec<String>,
    pub cidrs: Vec<(IpAddr, u8)>,
}

impl RuleSetData {
    #[allow(clippy::needless_borrow)]
    pub fn parse(behavior: &str, content: &str) -> Result<Self, String> {
        let mut lines = Vec::new();
        let mut rules = Vec::new();
        let mut domains = Vec::new();
        let mut cidrs = Vec::new();
        // Support YAML payload lists (rule-provider format, possibly preceded
        // by comments) and plain text lines.
        let is_yaml = content
            .lines()
            .any(|l| l.trim_start().starts_with("payload:"));
        let entries: Vec<String> = if is_yaml {
            let v: serde_yaml::Value = serde_yaml::from_str(content)
                .map_err(|e| format!("invalid rule-provider yaml: {}", e))?;
            let map = v
                .as_mapping()
                .ok_or_else(|| "rule-provider yaml root must be a mapping".to_string())?;
            for key in map.keys() {
                let k = key
                    .as_str()
                    .ok_or_else(|| "rule-provider keys must be strings".to_string())?;
                if k != "payload" {
                    return Err(format!("unsupported rule-provider yaml key: {}", k));
                }
            }
            let payload = map
                .get(&serde_yaml::Value::String("payload".into()))
                .and_then(|p| p.as_sequence())
                .ok_or_else(|| "rule-provider missing payload list".to_string())?;
            let mut out = Vec::with_capacity(payload.len());
            for item in payload {
                let s = item
                    .as_str()
                    .ok_or_else(|| "rule-provider payload entries must be strings".to_string())?;
                out.push(s.to_string());
            }
            out
        } else {
            content
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect()
        };
        for entry in entries {
            let entry = entry.trim().to_string();
            if entry.is_empty() {
                return Err("empty rule-provider entry".into());
            }
            match behavior {
                "domain" => {
                    if entry.contains(',') || entry.chars().any(|c| c.is_whitespace()) {
                        return Err(format!("invalid domain rule-provider entry {}", entry));
                    }
                    if !entry.chars().all(|c| {
                        c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '*' | '?' | '+')
                    }) {
                        return Err(format!("invalid domain rule-provider entry {}", entry));
                    }
                    domains.push(entry.to_ascii_lowercase());
                }
                "ipcidr" => {
                    let norm = if entry.contains('/') {
                        entry.clone()
                    } else if let Ok(ip) = entry.parse::<IpAddr>() {
                        match ip {
                            IpAddr::V4(_) => format!("{}/32", entry),
                            IpAddr::V6(_) => format!("{}/128", entry),
                        }
                    } else {
                        return Err(format!("invalid ipcidr rule-provider entry {}", entry));
                    };
                    cidrs.push(parse_cidr(&norm)?);
                }
                "classical" => {
                    // Classical entries can be full TYPE,PAYLOAD,TARGET rules,
                    // TYPE,PAYLOAD entries (target-less) or bare domain/IP lines.
                    let fields: Vec<&str> = entry.split(',').map(|s| s.trim()).collect();
                    let rule = if fields.len() >= 3 {
                        RoutingRule::parse(&entry)?
                    } else if fields.len() == 2 {
                        let synthetic = format!("{},{},DIRECT", fields[0], fields[1]);
                        RoutingRule::parse(&synthetic)?
                    } else if entry.parse::<IpAddr>().is_ok() {
                        match entry.parse::<IpAddr>().unwrap() {
                            IpAddr::V4(_) => cidrs.push(parse_cidr(&format!("{}/32", entry))?),
                            IpAddr::V6(_) => cidrs.push(parse_cidr(&format!("{}/128", entry))?),
                        }
                        lines.push(entry);
                        continue;
                    } else if entry.contains('/') {
                        cidrs.push(
                            parse_cidr(&entry)
                                .map_err(|_| format!("invalid ip entry {}", entry))?,
                        );
                        lines.push(entry);
                        continue;
                    } else {
                        if entry.chars().any(|c| c.is_whitespace()) {
                            return Err(format!("invalid classical rule-provider entry {}", entry));
                        }
                        let synthetic = format!("DOMAIN,{},DIRECT", entry);
                        RoutingRule::parse(&synthetic)?
                    };
                    if rule.rule_type == RuleType::RuleSet {
                        return Err("nested RULE-SET entries are not supported in a classical rule-provider".into());
                    }
                    rules.push(rule);
                }
                other => return Err(format!("unsupported rule-provider behavior {}", other)),
            }
            lines.push(entry);
        }
        Ok(Self {
            behavior: behavior.to_string(),
            lines,
            rules,
            domains,
            cidrs,
        })
    }

    /// Whether evaluating this provider ever needs a resolved IP address.
    pub fn needs_ip(&self) -> bool {
        if self.behavior == "domain" {
            return false;
        }
        !self.cidrs.is_empty()
            || self
                .rules
                .iter()
                .any(|r| matches!(r.rule_type, RuleType::IpCidr | RuleType::IpCidr6))
    }

    pub fn matches(&self, q: &RouteQuery<'_>) -> bool {
        if let Some(d) = q.domain {
            let dl = d.trim_end_matches('.').to_ascii_lowercase();
            if self.domains.iter().any(|s| domain_pattern_matches(s, &dl)) {
                return true;
            }
            // Classical DOMAIN/DOMAIN-SUFFIX rules match against the query
            // domain without requiring DNS resolution.
            if self.rules.iter().any(|r| {
                !matches!(r.rule_type, RuleType::IpCidr | RuleType::IpCidr6)
                    && r.matches_query(q, &HashMap::new())
            }) {
                return true;
            }
        }
        if let Some(ip) = q.ip {
            if self.cidrs.iter().any(|c| cidr_contains(*c, ip)) {
                return true;
            }
            if self.rules.iter().any(|r| {
                matches!(r.rule_type, RuleType::IpCidr | RuleType::IpCidr6)
                    && r.matches_query(q, &HashMap::new())
            }) {
                return true;
            }
        }
        false
    }
}

pub struct RoutingEngine {
    pub rules: Vec<RoutingRule>,
    pub providers: HashMap<String, RuleSetData>,
}

impl RoutingEngine {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            rules: Vec::new(),
            providers: HashMap::new(),
        }
    }

    pub fn load_from_config(cfg: &ProfileConfig) -> Self {
        Self::from_rules_lines(&cfg.rules)
    }

    pub fn from_rules_lines(lines: &[String]) -> Self {
        let rules = lines
            .iter()
            .filter_map(|l| RoutingRule::parse(l).ok())
            .collect();
        Self {
            rules,
            providers: HashMap::new(),
        }
    }

    pub fn validate_rules(lines: &[String]) -> Result<Vec<RoutingRule>, String> {
        let mut out = Vec::new();
        for (i, l) in lines.iter().enumerate() {
            out.push(RoutingRule::parse(l).map_err(|e| format!("rule #{}: {}", i, e))?);
        }
        Ok(out)
    }

    pub fn set_providers(&mut self, providers: HashMap<String, RuleSetData>) {
        self.providers = providers;
    }

    /// Evaluate rules in order; return target name.
    pub fn evaluate(&self, domain: Option<&str>, ip: Option<IpAddr>, port: Option<u16>) -> String {
        let q = RouteQuery {
            domain,
            ip,
            src_port: None,
            dst_port: port,
            process_name: None,
        };
        self.evaluate_query(&q)
    }

    pub fn evaluate_query(&self, q: &RouteQuery<'_>) -> String {
        let mut noop = |_: &str| None;
        self.evaluate_query_with(q, &mut noop)
    }

    /// Evaluate rules in order, resolving the domain lazily only for IP rules
    /// (and RULE-SET entries) that do not carry `no-resolve`. This gives
    /// `no-resolve` correct semantics and avoids resolution when a domain rule
    /// matches first.
    pub fn evaluate_query_with(
        &self,
        q: &RouteQuery<'_>,
        resolve: &mut dyn FnMut(&str) -> Option<IpAddr>,
    ) -> String {
        self.evaluate_query_with_multi(q, &mut |domain| resolve(domain).into_iter().collect())
    }

    /// Evaluate rules in order with access to all resolved addresses for a
    /// domain. Resolution is skipped entirely when the rule or rule-provider
    /// only inspects the domain name or when `no-resolve` is set.
    pub fn evaluate_query_with_multi(
        &self,
        q: &RouteQuery<'_>,
        resolve: &mut dyn FnMut(&str) -> Vec<IpAddr>,
    ) -> String {
        let mut resolved: Option<Vec<IpAddr>> = q.ip.map(|ip| vec![ip]);
        for r in &self.rules {
            let qq = RouteQuery {
                domain: q.domain,
                ip: q.ip,
                src_port: q.src_port,
                dst_port: q.dst_port,
                process_name: q.process_name,
            };
            let needs_ip = match r.rule_type {
                RuleType::IpCidr | RuleType::IpCidr6 => true,
                RuleType::RuleSet => self
                    .providers
                    .get(&r.payload)
                    .map(|p| p.needs_ip())
                    .unwrap_or(false),
                _ => false,
            };
            if needs_ip && !r.no_resolve && q.ip.is_none() {
                if let Some(domain) = q.domain {
                    if resolved.is_none() {
                        let mut ips = resolve(domain);
                        // Never use a fake-IP allocation as a routing target.
                        ips.retain(|ip| !ip.is_unspecified());
                        resolved = Some(ips);
                    }
                }
            }
            if r.rule_type == RuleType::RuleSet {
                let Some(set) = self.providers.get(&r.payload) else {
                    continue;
                };
                if qq.domain.is_some() && set.matches(&qq) {
                    return r.target.clone();
                }
                if let Some(ips) = &resolved {
                    for ip in ips {
                        let qip = RouteQuery {
                            ip: Some(*ip),
                            ..qq
                        };
                        if set.matches(&qip) {
                            return r.target.clone();
                        }
                    }
                }
                continue;
            }
            if let Some(ips) = &resolved {
                if matches!(r.rule_type, RuleType::IpCidr | RuleType::IpCidr6) {
                    for ip in ips {
                        let qip = RouteQuery {
                            ip: Some(*ip),
                            ..qq
                        };
                        if r.matches_query(&qip, &self.providers) {
                            return r.target.clone();
                        }
                    }
                    continue;
                }
            }
            if r.matches_query(&qq, &self.providers) {
                return r.target.clone();
            }
        }
        "DIRECT".to_string()
    }

    pub fn list(&self) -> Vec<RoutingRuleInfo> {
        self.rules
            .iter()
            .enumerate()
            .map(|(i, r)| r.to_info(i))
            .collect()
    }
}
