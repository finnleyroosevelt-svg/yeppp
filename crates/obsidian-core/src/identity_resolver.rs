use obsidian_common::{AppIdentity, ExecutableIdentity, ObsidianError, ProcessIdentity, Result};
use std::fs;
use std::path::PathBuf;

pub fn resolve_process(pid: u32) -> Result<ProcessIdentity> {
    let proc_path = PathBuf::from(format!("/proc/{}", pid));
    if !proc_path.exists() {
        return Err(ObsidianError::NotFound(format!("pid {}", pid)));
    }
    // Read start time first (race-resistant: re-check after reading exe)
    let stat = fs::read_to_string(proc_path.join("stat")).map_err(ObsidianError::Io)?;
    let start_ticks = parse_start_ticks(&stat).unwrap_or(0);
    let comm = fs::read_to_string(proc_path.join("comm"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let (uid, gid) = read_uid_gid(&proc_path).unwrap_or((0, 0));
    let cgroup_id = read_cgroup_id(&proc_path).unwrap_or(0);
    // Re-read stat to detect PID reuse
    let stat2 = fs::read_to_string(proc_path.join("stat")).map_err(ObsidianError::Io)?;
    let start_ticks2 = parse_start_ticks(&stat2).unwrap_or(0);
    if start_ticks != start_ticks2 {
        return Err(ObsidianError::Conflict("pid reused during resolution".into()));
    }
    let exe = resolve_executable(&proc_path).ok();
    let tgid = read_tgid(&proc_path).unwrap_or(pid);
    Ok(ProcessIdentity {
        pid,
        tgid,
        uid,
        gid,
        exe,
        cgroup_id,
        start_time_ticks: start_ticks,
        comm,
    })
}

fn parse_start_ticks(stat: &str) -> Option<u64> {
    // stat format: pid (comm) state ppid ... field 22 is starttime
    let rparen = stat.rfind(')')?;
    let rest = &stat[rparen + 1..];
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // fields[0] is state (field 3), starttime is field 22 => index 19 in rest (field 22-3=19)
    fields.get(19)?.parse().ok()
}

fn read_uid_gid(proc_path: &PathBuf) -> Option<(u32, u32)> {
    let status = fs::read_to_string(proc_path.join("status")).ok()?;
    let mut uid = 0u32;
    let mut gid = 0u32;
    for line in status.lines() {
        if line.starts_with("Uid:") {
            uid = line.split_whitespace().nth(1)?.parse().ok()?;
        } else if line.starts_with("Gid:") {
            gid = line.split_whitespace().nth(1)?.parse().ok()?;
        }
    }
    Some((uid, gid))
}

fn read_tgid(proc_path: &PathBuf) -> Option<u32> {
    let status = fs::read_to_string(proc_path.join("status")).ok()?;
    for line in status.lines() {
        if line.starts_with("Tgid:") {
            return line.split_whitespace().nth(1)?.parse().ok();
        }
    }
    None
}

fn read_cgroup_id(proc_path: &PathBuf) -> Option<u64> {
    // Parse /proc/pid/cgroup and resolve the cgroup directory under the appropriate mount.
    // Supports cgroup v2 (single "0::/path" line) and v1/hybrid (multiple "hierarchy:controllers:/path" lines).
    let cgroup_file = fs::read_to_string(proc_path.join("cgroup")).ok()?;
    // Prefer v2 line (hierarchy id 0)
    for line in cgroup_file.lines() {
        let parts: Vec<&str> = line.splitn(3, ':').collect();
        if parts.len() < 3 {
            continue;
        }
        let hierarchy = parts[0].trim();
        let cg_path = parts[2].trim();
        if cg_path.is_empty() {
            continue;
        }
        // v2: hierarchy == "0"
        if hierarchy == "0" {
            let full = std::path::Path::new("/sys/fs/cgroup").join(cg_path.trim_start_matches('/'));
            if let Ok(meta) = fs::metadata(&full) {
                use std::os::unix::fs::MetadataExt;
                return Some(meta.ino());
            }
        }
    }
    // v1/hybrid fallback: use the first non-empty controller line
    for line in cgroup_file.lines() {
        let parts: Vec<&str> = line.splitn(3, ':').collect();
        if parts.len() < 3 {
            continue;
        }
        let cg_path = parts[2].trim();
        if cg_path.is_empty() {
            continue;
        }
        // Try common v1 mount points
        for base in ["/sys/fs/cgroup", "/sys/fs/cgroup/unified"] {
            let full = std::path::Path::new(base).join(cg_path.trim_start_matches('/'));
            if let Ok(meta) = fs::metadata(&full) {
                use std::os::unix::fs::MetadataExt;
                return Some(meta.ino());
            }
        }
    }
    None
}

fn resolve_executable(proc_path: &PathBuf) -> Result<ExecutableIdentity> {
    let exe_link = proc_path.join("exe");
    let real_path = fs::read_link(&exe_link).map_err(ObsidianError::Io)?;
    let meta = fs::metadata(&real_path).map_err(ObsidianError::Io)?;
    let (device, inode) = file_ids(&real_path).unwrap_or((0, 0));
    // fingerprint hash (optional, skip heavy hashing for now; compute sha256 of small? skip)
    Ok(ExecutableIdentity {
        path: real_path.clone(),
        real_path,
        device,
        inode,
        size: meta.len(),
        mtime_secs: meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() as i64).unwrap_or(0),
        sha256: None,
    })
}

fn file_ids(path: &PathBuf) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = fs::metadata(path).ok()?;
    Some((m.dev(), m.ino()))
}

pub fn identity_from_process(p: &ProcessIdentity) -> AppIdentity {
    // Resolve service/flatpak/container hints from cgroup
    if let Some(exe) = &p.exe {
        // Check cgroup for container/flatpak/service indicators
        let cgroup = fs::read_to_string(format!("/proc/{}/cgroup", p.pid)).unwrap_or_default();
        if cgroup.contains("flatpak") {
            // extract app id best-effort
            return AppIdentity::Flatpak { app_id: p.comm.clone() };
        }
        if cgroup.contains("docker") || cgroup.contains("containerd") || cgroup.contains("podman") {
            return AppIdentity::Container { container_id: p.pid.to_string(), image: None };
        }
        if cgroup.contains(".service") {
            // extract unit name
            for line in cgroup.lines() {
                if line.contains(".service") {
                    if let Some(unit) = line.split('/').last() {
                        return AppIdentity::Service { unit: unit.to_string(), user: p.uid.to_string() };
                    }
                }
            }
        }
        return AppIdentity::Executable(exe.clone());
    }
    AppIdentity::Unknown { comm: p.comm.clone(), uid: p.uid }
}

pub fn verify_identity(p: &ProcessIdentity, original_start: u64) -> bool {
    // Race-resistant check: process still exists with same start time
    if let Ok(stat) = fs::read_to_string(format!("/proc/{}/stat", p.pid)) {
        if let Some(st) = parse_start_ticks(&stat) {
            return st == original_start && st == p.start_time_ticks;
        }
    }
    false
}
