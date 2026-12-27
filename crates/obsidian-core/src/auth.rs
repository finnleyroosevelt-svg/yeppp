use std::process::Command;

/// Polkit action IDs for Obsidian administrative operations.
pub const ACTION_FIREWALL_MODIFY: &str = "org.obsidian.firewall.modify";
pub const ACTION_APP_APPROVE: &str = "org.obsidian.firewall.approve";
pub const ACTION_APP_DENY: &str = "org.obsidian.firewall.deny";
pub const ACTION_RECOVERY: &str = "org.obsidian.firewall.recovery";
pub const ACTION_CONFIG_MODIFY: &str = "org.obsidian.firewall.config";

/// Check whether the peer identified by (uid, pid) is authorized for administrative operations.
///
/// Authorization strategy:
/// 1. Root (uid == 0) is always authorized.
/// 2. Otherwise, attempt Polkit authorization via `pkcheck` for the firewall admin action.
/// 3. If pkcheck is unavailable, fall back to checking membership in the `wheel` group.
///
/// Fails closed: if authorization cannot be established, returns false.
pub fn is_admin(uid: u32, pid: u32) -> bool {
    if uid == 0 {
        return true;
    }

    // Try Polkit via pkcheck
    let status = Command::new("pkcheck")
        .args([
            "--action-id",
            ACTION_FIREWALL_MODIFY,
            "--process",
            &pid.to_string(),
        ])
        .status();
    match status {
        Ok(s) if s.success() => return true,
        Ok(_) => return false, // pkcheck found but denied
        Err(_) => {
            // pkcheck not available: fail closed for non-root users.
            // Only root is authorized when Polkit infrastructure is absent.
            // Do not silently grant privileges via group membership.
        }
    }

    false
}

