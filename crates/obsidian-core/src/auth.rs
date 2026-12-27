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
        Err(_) => {} // pkcheck not available; fall through
    }

    // Fallback: check wheel group membership
    check_wheel_membership(uid)
}

fn check_wheel_membership(uid: u32) -> bool {
    // Read /etc/group to find wheel group members
    if let Ok(content) = std::fs::read_to_string("/etc/group") {
        for line in content.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 4 && parts[0] == "wheel" {
                let members = parts[3];
                // We can't map uid to username here without passwd; check gid instead
                // wheel is typically gid 10
                if parts[2] == "10" {
                    // Check if the user's primary group or supplementary groups include wheel
                    // Best-effort: read /proc/<pid>/status for Groups
                    return check_proc_groups(uid, 10);
                }
                let _ = members;
            }
        }
    }
    false
}

fn check_proc_groups(_uid: u32, target_gid: u32) -> bool {
    // Scan /proc for a process with matching uid and target_gid in supplementary groups
    // This is a best-effort fallback
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if !name_str.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let status_path = entry.path().join("status");
            if let Ok(content) = std::fs::read_to_string(&status_path) {
                let mut uid_match = false;
                let mut has_gid = false;
                for line in content.lines() {
                    if line.starts_with("Uid:") {
                        let parts: Vec<&str> = line.split_whitespace().collect();
                        if parts.len() >= 2 && parts[1].parse::<u32>().ok() == Some(_uid) {
                            uid_match = true;
                        }
                    }
                    if line.starts_with("Groups:") {
                        for g in line.split_whitespace().skip(1) {
                            if g.parse::<u32>().ok() == Some(target_gid) {
                                has_gid = true;
                            }
                        }
                    }
                }
                if uid_match && has_gid {
                    return true;
                }
            }
        }
    }
    let _ = target_gid;
    false
}
