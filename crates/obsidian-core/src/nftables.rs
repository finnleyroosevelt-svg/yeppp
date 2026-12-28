use obsidian_common::{AddressFamily, FirewallRule, ObsidianError, Protocol, Result, RuleAction};
use std::io::Write;
use std::net::IpAddr;
use std::process::{Command, Stdio};

pub struct NftablesManager {
    table: String,
}

impl NftablesManager {
    pub fn new() -> Self {
        Self {
            table: "obsidian".to_string(),
        }
    }

    fn run_output(args: &[&str]) -> std::io::Result<std::process::Output> {
        Command::new("nft").args(args).stdin(Stdio::null()).output()
    }

    fn run_checked(args: &[&str]) -> Result<()> {
        let out = Self::run_output(args).map_err(ObsidianError::Io)?;
        if !out.status.success() {
            return Err(ObsidianError::Internal(format!(
                "nft {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(())
    }

    fn chain_exists(&self, chain: &str) -> Result<bool> {
        let out = Self::run_output(&["list", "chain", "inet", &self.table, chain])
            .map_err(ObsidianError::Io)?;
        Ok(out.status.success())
    }

    fn table_exists(&self) -> Result<bool> {
        let out =
            Self::run_output(&["list", "table", "inet", &self.table]).map_err(ObsidianError::Io)?;
        Ok(out.status.success())
    }

    /// Idempotent fail-closed base setup. Structure:
    ///   output -> jump obsidian_output
    ///   obsidian_output: lo accept; daemon/engine euid accept; jump obsidian_rules; drop
    ///   obsidian_rules: per-app allow/deny rules (atomically rebuilt on change)
    ///
    /// Every command is checked; any failure is returned so callers can refuse
    /// to run with a partially installed policy.
    pub fn ensure_base(&self) -> Result<()> {
        let t = self.table.as_str();
        if !self.table_exists()? {
            Self::run_checked(&["add", "table", "inet", t])?;
        }
        for chain in ["obsidian_output", "obsidian_rules"] {
            if !self.chain_exists(chain)? {
                Self::run_checked(&["add", "chain", "inet", t, chain])?;
            }
        }
        if !self.chain_exists("output")? {
            Self::run_checked(&[
                "add", "chain", "inet", t, "output", "{", "type", "filter", "hook", "output",
                "priority", "0", ";", "policy", "accept", ";", "}",
            ])?;
        }
        // Rebuild the base chain deterministically and idempotently.
        Self::run_checked(&["flush", "chain", "inet", t, "output"])?;
        Self::run_checked(&[
            "add",
            "rule",
            "inet",
            t,
            "output",
            "jump",
            "obsidian_output",
        ])?;

        Self::run_checked(&["flush", "chain", "inet", t, "obsidian_output"])?;
        Self::run_checked(&[
            "add",
            "rule",
            "inet",
            t,
            "obsidian_output",
            "oifname",
            "lo",
            "accept",
        ])?;
        // The trusted daemon/engine service euid (which runs no user
        // workloads) may make outbound connections. The unprivileged engine
        // cannot set SO_MARK (needs CAP_NET_ADMIN/CAP_NET_RAW), so loop
        // prevention uses the routing uidrange selector; SO_MARK is never used
        // as identity proof.
        let euid_s = unsafe { libc::geteuid() }.to_string();
        Self::run_checked(&[
            "add",
            "rule",
            "inet",
            t,
            "obsidian_output",
            "meta",
            "skuid",
            euid_s.as_str(),
            "accept",
        ])?;
        Self::run_checked(&[
            "add",
            "rule",
            "inet",
            t,
            "obsidian_output",
            "jump",
            "obsidian_rules",
        ])?;
        Self::run_checked(&["add", "rule", "inet", t, "obsidian_output", "drop"])?;
        Ok(())
    }

    fn rule_tokens(&self, rule: &FirewallRule) -> Result<Vec<String>> {
        // Validate fields and enforce fail-closed scope requirements.
        if rule.name.trim().is_empty() {
            return Err(ObsidianError::Internal(
                "rule name must not be empty".into(),
            ));
        }
        let effective_uid: Option<u32> = match &rule.scope {
            obsidian_common::RuleScope::System => rule.uid,
            obsidian_common::RuleScope::User(uid) => {
                if let Some(ru) = rule.uid {
                    if ru != *uid {
                        return Err(ObsidianError::Internal(
                            "rule scope uid conflicts with rule uid".into(),
                        ));
                    }
                }
                Some(*uid)
            }
            obsidian_common::RuleScope::Service(_) | obsidian_common::RuleScope::Container(_) => {
                // nftables cannot match service/container identity directly.
                // Require the owning uid so the rule is enforced in nftables;
                // otherwise the rule would be silently unenforced. The BPF LSM
                // layer additionally refines identity where available.
                match rule.uid {
                    Some(uid) => Some(uid),
                    None => {
                        return Err(ObsidianError::Internal(
                            "identity-scoped rule requires uid for nftables enforcement".into(),
                        ))
                    }
                }
            }
        };
        if rule.identity.is_some() && effective_uid.is_none() {
            return Err(ObsidianError::Internal(
                "executable-identity rule requires uid for nftables enforcement".into(),
            ));
        }

        if let Some(dst) = &rule.dst {
            let ip: IpAddr = dst.addr.parse().map_err(|_| {
                ObsidianError::Internal(format!("invalid rule destination address {}", dst.addr))
            })?;
            let addr_family = match ip {
                IpAddr::V4(_) => AddressFamily::V4,
                IpAddr::V6(_) => AddressFamily::V6,
            };
            if dst.family != addr_family {
                return Err(ObsidianError::Internal(
                    "rule destination family does not match address".into(),
                ));
            }
            if let Some(family) = rule.family {
                if family != dst.family {
                    return Err(ObsidianError::Internal(
                        "rule family does not match destination family".into(),
                    ));
                }
            }
            if matches!(rule.protocol, Some(Protocol::Icmp)) {
                if dst.port != 0 || rule.port.is_some() {
                    return Err(ObsidianError::Internal(
                        "ICMP destination cannot have a port".into(),
                    ));
                }
            } else if dst.port != 0 {
                if let Some(port) = rule.port {
                    if port != dst.port {
                        return Err(ObsidianError::Internal(
                            "rule port does not match destination port".into(),
                        ));
                    }
                }
            }
        }
        let effective_port = match (rule.port, &rule.dst) {
            (Some(p), _) => Some(p),
            (None, Some(d)) if d.port != 0 => Some(d.port),
            _ => None,
        };
        if let Some(p) = effective_port {
            if p == 0 {
                return Err(ObsidianError::Internal("rule port 0 is invalid".into()));
            }
        }
        match rule.protocol {
            Some(Protocol::Other(v)) => {
                return Err(ObsidianError::Internal(format!(
                    "unsupported protocol {} for nftables rule",
                    v
                )))
            }
            Some(Protocol::Icmp) | None if effective_port.is_some() => {
                return Err(ObsidianError::Internal(
                    "port match requires tcp or udp protocol".into(),
                ));
            }
            _ => {}
        }

        let mut args: Vec<String> = vec![
            "add".into(),
            "rule".into(),
            "inet".into(),
            self.table.clone(),
            "obsidian_rules".into(),
        ];
        if let Some(uid) = effective_uid {
            args.extend(
                ["meta", "skuid", &uid.to_string()]
                    .iter()
                    .map(|s| s.to_string()),
            );
        }
        match rule.protocol {
            Some(Protocol::Tcp) => {
                if effective_port.is_some() {
                    args.extend(["tcp", "dport"].iter().map(|s| s.to_string()));
                } else {
                    args.extend(["meta", "l4proto", "tcp"].iter().map(|s| s.to_string()));
                }
            }
            Some(Protocol::Udp) => {
                if effective_port.is_some() {
                    args.extend(["udp", "dport"].iter().map(|s| s.to_string()));
                } else {
                    args.extend(["meta", "l4proto", "udp"].iter().map(|s| s.to_string()));
                }
            }
            Some(Protocol::Icmp) => match rule.family {
                Some(AddressFamily::V6) => args.extend(
                    ["meta", "l4proto", "ipv6-icmp"]
                        .iter()
                        .map(|s| s.to_string()),
                ),
                Some(AddressFamily::V4) => {
                    args.extend(["meta", "l4proto", "icmp"].iter().map(|s| s.to_string()))
                }
                None => args.extend(
                    ["meta", "l4proto", "{", "icmp,", "ipv6-icmp", "}"]
                        .iter()
                        .map(|s| s.to_string()),
                ),
            },
            Some(Protocol::Other(_)) => unreachable!(),
            None => {}
        }
        if let Some(port) = effective_port {
            args.push(port.to_string());
        } else if rule.protocol.is_none() {
            // no protocol constraint
        }
        if let Some(dst) = &rule.dst {
            match dst.family {
                AddressFamily::V4 => {
                    args.extend(["ip", "daddr", &dst.addr].iter().map(|s| s.to_string()));
                }
                AddressFamily::V6 => {
                    args.extend(["ip6", "daddr", &dst.addr].iter().map(|s| s.to_string()));
                }
            }
        } else if let Some(family) = rule.family {
            match family {
                AddressFamily::V4 => {
                    args.extend(["meta", "nfproto", "ipv4"].iter().map(|s| s.to_string()));
                }
                AddressFamily::V6 => {
                    args.extend(["meta", "nfproto", "ipv6"].iter().map(|s| s.to_string()));
                }
            }
        }
        args.push(match rule.action {
            RuleAction::Allow => "accept".into(),
            RuleAction::Deny => "drop".into(),
        });
        Ok(args)
    }

    pub fn apply_rule(&self, rule: &FirewallRule) -> Result<()> {
        let tokens = self.rule_tokens(rule)?;
        let refs: Vec<&str> = tokens.iter().map(|s| s.as_str()).collect();
        Self::run_checked(&refs)
    }

    /// Atomically replace the complete per-app rule chain in one nftables
    /// transaction. If any rule fails to parse/apply, the kernel rolls the
    /// whole batch back and the previous chain stays in force.
    pub fn replace_rules(&self, rules: &[FirewallRule]) -> Result<()> {
        self.ensure_base()?;
        let mut script = String::new();
        script.push_str(&format!("flush chain inet {} obsidian_rules\n", self.table));
        for rule in rules {
            if !rule.enabled {
                continue;
            }
            let tokens = self.rule_tokens(rule)?;
            script.push_str(&tokens.join(" "));
            script.push('\n');
        }
        let mut child = Command::new("nft")
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(ObsidianError::Io)?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(script.as_bytes())
                .map_err(ObsidianError::Io)?;
        }
        let out = child.wait_with_output().map_err(ObsidianError::Io)?;
        if !out.status.success() {
            return Err(ObsidianError::Internal(format!(
                "nft batch replace failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(())
    }

    /// Remove all per-app rules; the base chain keeps its final default drop.
    pub fn remove_all_obsidian_rules(&self) -> Result<()> {
        let t = self.table.as_str();
        Self::run_checked(&["flush", "chain", "inet", t, "obsidian_rules"])
    }

    pub fn teardown(&self) -> Result<()> {
        let t = self.table.as_str();
        let out = Self::run_output(&["delete", "table", "inet", t]).map_err(ObsidianError::Io)?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            if err.contains("No such file or directory") || err.contains("No such file") {
                return Ok(());
            }
            return Err(ObsidianError::Internal(format!(
                "nft delete table failed: {}",
                err.trim()
            )));
        }
        Ok(())
    }

    pub fn list_tables(&self) -> Result<Vec<String>> {
        let out = Self::run_output(&["list", "tables"]).map_err(ObsidianError::Io)?;
        if !out.status.success() {
            return Err(ObsidianError::Internal(format!(
                "nft list tables failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        let s = String::from_utf8_lossy(&out.stdout);
        Ok(s.lines().map(|l| l.to_string()).collect())
    }
}

impl Default for NftablesManager {
    fn default() -> Self {
        Self::new()
    }
}
