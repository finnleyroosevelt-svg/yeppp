use obsidian_common::{FirewallRule, ObsidianError, Result, RuleAction, Protocol, AddressFamily};
use std::process::Command;

pub struct NftablesManager {
    table: String,
}

impl NftablesManager {
    pub fn new() -> Self {
        Self { table: "obsidian".to_string() }
    }

    pub fn ensure_base(&self) -> Result<()> {
        // Create table if missing (idempotent - ignore if exists)
        let _ = Command::new("nft")
            .args(["add", "table", "inet", &self.table])
            .status();
        // base chain for output filtering (ignore if exists)
        let _ = Command::new("nft")
            .args([
                "add", "chain", "inet", &self.table, "output",
                "{", "type", "filter", "hook", "output", "priority", "0", ";", "policy", "accept", ";", "}",
            ])
            .status();
        // obsidian decisions chain (ignore if exists)
        let _ = Command::new("nft")
            .args(["add", "chain", "inet", &self.table, "obsidian_output"])
            .status();

        // Flush only obsidian_output to remove stale rules (preserve output chain hook)
        let _ = Command::new("nft")
            .args(["flush", "chain", "inet", &self.table, "obsidian_output"])
            .status();

        // Add jump from output to obsidian_output only if not already present
        let output_chain = Command::new("nft")
            .args(["list", "chain", "inet", &self.table, "output"])
            .output();
        let has_jump = output_chain
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("jump obsidian_output"))
            .unwrap_or(false);
        if !has_jump {
            let _ = Command::new("nft")
                .args(["add", "rule", "inet", &self.table, "output", "jump", "obsidian_output"])
                .status();
        }

        // Allow loopback traffic
        let _ = Command::new("nft")
            .args(["add", "rule", "inet", &self.table, "obsidian_output", "oifname", "lo", "accept"])
            .status();
        // default deny rule at end
        let _ = Command::new("nft")
            .args(["add", "rule", "inet", &self.table, "obsidian_output", "drop"])
            .status();
        Ok(())
    }

    pub fn apply_rule(&self, rule: &FirewallRule) -> Result<()> {
        let mut args: Vec<String> = vec![
            "add".into(), "rule".into(), "inet".into(), self.table.clone(), "obsidian_output".into(),
        ];
        if let Some(uid) = rule.uid {
            args.extend(["meta", "skuid", &uid.to_string()].iter().map(|s| s.to_string()));
        }
        if let Some(p) = rule.protocol {
            let proto = match p {
                Protocol::Tcp => "tcp",
                Protocol::Udp => "udp",
                Protocol::Icmp => "icmp",
                Protocol::Other(_) => "ip",
            };
            args.extend(["meta", "l4proto", proto].iter().map(|s| s.to_string()));
        }
        if let Some(dst) = &rule.dst {
            match dst.family {
                AddressFamily::V4 => {
                    args.extend(["ip", "daddr", &dst.addr.clone()].iter().map(|s| s.to_string()));
                }
                AddressFamily::V6 => {
                    args.extend(["ip6", "daddr", &dst.addr.clone()].iter().map(|s| s.to_string()));
                }
            }
        }
        if let Some(port) = rule.port {
            args.extend(["th", "dport", &port.to_string()].iter().map(|s| s.to_string()));
        }
        let verdict = match rule.action {
            RuleAction::Allow => "accept",
            RuleAction::Deny => "drop",
        };
        args.push(verdict.to_string());
        let status = Command::new("nft").args(&args).status().map_err(ObsidianError::Io)?;
        if !status.success() {
            return Err(ObsidianError::Internal("nft add rule failed".into()));
        }
        Ok(())
    }

    pub fn remove_all_obsidian_rules(&self) -> Result<()> {
        let _ = Command::new("nft")
            .args(["flush", "chain", "inet", &self.table, "obsidian_output"])
            .status();
        // Re-add loopback allow and default drop
        let _ = Command::new("nft")
            .args(["add", "rule", "inet", &self.table, "obsidian_output", "oifname", "lo", "accept"])
            .status();
        let _ = Command::new("nft")
            .args(["add", "rule", "inet", &self.table, "obsidian_output", "drop"])
            .status();
        Ok(())
    }

    pub fn teardown(&self) -> Result<()> {
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", &self.table])
            .status();
        Ok(())
    }

    pub fn list_tables(&self) -> Result<Vec<String>> {
        let out = Command::new("nft").args(["list", "tables"]).output().map_err(ObsidianError::Io)?;
        let s = String::from_utf8_lossy(&out.stdout);
        Ok(s.lines().map(|l| l.to_string()).collect())
    }
}
