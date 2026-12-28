use std::process::{Command, Stdio};

/// Polkit action IDs for Obsidian administrative operations.
pub const ACTION_FIREWALL_MODIFY: &str = "org.obsidian.firewall.modify";
pub const ACTION_APP_APPROVE: &str = "org.obsidian.firewall.approve";
pub const ACTION_APP_DENY: &str = "org.obsidian.firewall.deny";
pub const ACTION_RECOVERY: &str = "org.obsidian.firewall.recovery";
pub const ACTION_CONFIG_MODIFY: &str = "org.obsidian.firewall.config";

fn proc_real_uid(pid: u32) -> Option<u32> {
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

/// Check whether the peer identified by (uid, pid) is authorized for
/// administrative operations.
///
/// The kernel-provided SO_PEERCRED uid/pid is cross-checked against procfs
/// first; a mismatch (PID reuse, forged/missing proc entry) fails closed.
/// Root is authorized after that check. Non-root callers must pass Polkit via
/// `pkcheck`; if pkcheck is unavailable, non-root callers are denied.
pub fn is_admin(uid: u32, pid: u32) -> bool {
    // Cross-check claimed uid with the kernel process table.
    let Some(real_uid) = proc_real_uid(pid) else {
        return false;
    };
    if real_uid != uid {
        return false;
    }
    if uid == 0 {
        return true;
    }

    let output = Command::new("pkcheck")
        .args([
            "--action-id",
            ACTION_FIREWALL_MODIFY,
            "--process",
            &pid.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match output {
        Ok(s) if s.success() => true,
        Ok(_) => false,
        Err(_) => false,
    }
}
