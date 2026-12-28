use obsidian_common::{AppIdentity, ExecutableIdentity, ObsidianError, ProcessIdentity, Result};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

static HASH_EXECUTABLES: AtomicBool = AtomicBool::new(false);

/// Configure whether resolving an executable computes its SHA-256 digest.
/// Disabled by default because hashing large binaries is expensive.
pub fn set_hash_executables(enabled: bool) {
    HASH_EXECUTABLES.store(enabled, Ordering::Relaxed);
}

pub fn resolve_process(pid: u32) -> Result<ProcessIdentity> {
    let proc_path = PathBuf::from(format!("/proc/{}", pid));
    if !proc_path.exists() {
        return Err(ObsidianError::NotFound(format!("pid {}", pid)));
    }
    // Read start time first (race-resistant: re-check after reading exe)
    let stat = fs::read_to_string(proc_path.join("stat")).map_err(ObsidianError::Io)?;
    let start_ticks = parse_start_ticks(&stat)
        .ok_or_else(|| ObsidianError::Internal("invalid /proc stat format".into()))?;
    let comm = fs::read_to_string(proc_path.join("comm"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let (uid, gid) = read_uid_gid(&proc_path)
        .ok_or_else(|| ObsidianError::Internal("cannot read process uid/gid".into()))?;
    let cgroup_id = read_cgroup_id(&proc_path).unwrap_or(0);
    // Re-read stat to detect PID reuse
    let stat2 = fs::read_to_string(proc_path.join("stat")).map_err(ObsidianError::Io)?;
    let start_ticks2 = parse_start_ticks(&stat2)
        .ok_or_else(|| ObsidianError::Internal("invalid /proc stat format".into()))?;
    if start_ticks != start_ticks2 {
        return Err(ObsidianError::Conflict(
            "pid reused during resolution".into(),
        ));
    }
    let exe = resolve_executable(&proc_path, HASH_EXECUTABLES.load(Ordering::Relaxed)).ok();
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
    // fields[0] is state (field 3), starttime is field 22 => index 19.
    fields.get(19)?.parse().ok()
}

fn read_uid_gid(proc_path: &Path) -> Option<(u32, u32)> {
    let status = fs::read_to_string(proc_path.join("status")).ok()?;
    let mut uid = None;
    let mut gid = None;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut it = rest.split_whitespace();
            let _real = it.next()?;
            uid = it.next()?.parse().ok();
        } else if let Some(rest) = line.strip_prefix("Gid:") {
            let mut it = rest.split_whitespace();
            let _real = it.next()?;
            gid = it.next()?.parse().ok();
        }
    }
    Some((uid?, gid?))
}

fn read_tgid(proc_path: &Path) -> Option<u32> {
    let status = fs::read_to_string(proc_path.join("status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Tgid:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

fn read_cgroup_id(proc_path: &Path) -> Option<u64> {
    let cgroup_file = fs::read_to_string(proc_path.join("cgroup")).ok()?;
    // Prefer cgroup v2 line (hierarchy id 0).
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
        if hierarchy == "0" {
            let full = std::path::Path::new("/sys/fs/cgroup").join(cg_path.trim_start_matches('/'));
            if let Ok(meta) = fs::metadata(&full) {
                use std::os::unix::fs::MetadataExt;
                return Some(meta.ino());
            }
        }
    }
    // v1/hybrid fallback.
    for line in cgroup_file.lines() {
        let parts: Vec<&str> = line.splitn(3, ':').collect();
        if parts.len() < 3 {
            continue;
        }
        let cg_path = parts[2].trim();
        if cg_path.is_empty() {
            continue;
        }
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

fn sha256_file(file: &mut fs::File) -> Option<String> {
    use std::io::Seek;
    let _ = file.seek(std::io::SeekFrom::Start(0));
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

fn resolve_executable(proc_path: &Path, hash: bool) -> Result<ExecutableIdentity> {
    let exe_link = proc_path.join("exe");
    let real_path = fs::read_link(&exe_link).map_err(ObsidianError::Io)?;
    let clean_path = strip_deleted_suffix(&real_path);
    // Open the executable through /proc/pid/exe so identity and hashing use
    // the same kernel-established file description, not a path that can be
    // swapped between readlink and stat.
    let mut file = fs::File::open(&exe_link).map_err(ObsidianError::Io)?;
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata().map_err(ObsidianError::Io)?;
    let device = meta.dev();
    let inode = meta.ino();
    let sha256 = if hash { sha256_file(&mut file) } else { None };
    Ok(ExecutableIdentity {
        path: clean_path.clone(),
        real_path,
        device,
        inode,
        size: meta.len(),
        mtime_secs: meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0),
        sha256,
    })
}

/// /proc/pid/exe shows "/path (deleted)" after an update/unlink. Keep the
/// original path for identity stability while the underlying inode still
/// identifies the running binary.
fn strip_deleted_suffix(path: &std::path::Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(stripped) = s.strip_suffix(" (deleted)") {
        PathBuf::from(stripped)
    } else {
        path.to_path_buf()
    }
}

fn is_hex_id(s: &str) -> bool {
    s.len() >= 12 && s.len() <= 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Extract a container ID from common cgroup naming conventions:
/// docker-<id>.scope, libpod-<id>.scope, cri-containerd-<id>.scope,
/// crio-<id>.scope, kubepods.../<64hex>, or a bare 64-hex directory.
fn extract_container_id(cgroup: &str) -> Option<String> {
    for comp in cgroup.split('/') {
        let comp = comp.trim();
        if comp.is_empty() {
            continue;
        }
        let base = comp.strip_suffix(".scope").unwrap_or(comp);
        for prefix in [
            "docker-",
            "libpod-",
            "cri-containerd-",
            "containerd-",
            "crio-",
            "cri-o-",
            "podman-",
        ] {
            if let Some(rest) = base.strip_prefix(prefix) {
                let id = rest.split('.').next().unwrap_or(rest);
                if is_hex_id(id) {
                    return Some(id.to_string());
                }
            }
        }
        if is_hex_id(base) {
            return Some(base.to_string());
        }
    }
    None
}

fn extract_flatpak_id(cgroup: &str) -> Option<String> {
    for comp in cgroup.split('/') {
        let base = comp.strip_suffix(".scope").unwrap_or(comp);
        if let Some(rest) = base.strip_prefix("app-flatpak-") {
            // app-flatpak-org.example.App-1234.scope
            if let Some(idx) = rest.rfind('-') {
                let (id_part, tail) = rest.split_at(idx);
                if !id_part.is_empty() && tail[1..].chars().all(|c| c.is_ascii_digit()) {
                    return Some(id_part.to_string());
                }
            }
            if !rest.is_empty() {
                return Some(rest.to_string());
            }
        }
        if let Some(rest) = base.strip_prefix("flatpak-") {
            if !rest.is_empty() {
                return Some(rest.to_string());
            }
        }
    }
    None
}

fn extract_service_unit(cgroup: &str) -> Option<String> {
    let mut last: Option<String> = None;
    for comp in cgroup.split('/') {
        if comp.ends_with(".service") && comp.len() > ".service".len() {
            last = Some(comp.to_string());
        }
    }
    last
}

pub fn identity_from_process(p: &ProcessIdentity) -> AppIdentity {
    let cgroup = fs::read_to_string(format!("/proc/{}/cgroup", p.pid)).unwrap_or_default();
    // Flatpak applications run inside flatpak scope units.
    if cgroup.to_ascii_lowercase().contains("flatpak") {
        if let Some(app_id) = extract_flatpak_id(&cgroup) {
            return AppIdentity::Flatpak { app_id };
        }
    }
    // Container runtimes use recognizable cgroup paths/scope names.
    let lower = cgroup.to_ascii_lowercase();
    if lower.contains("docker")
        || lower.contains("containerd")
        || lower.contains("podman")
        || lower.contains("libpod")
        || lower.contains("crio")
        || lower.contains("kubepods")
    {
        if let Some(container_id) = extract_container_id(&cgroup) {
            return AppIdentity::Container {
                container_id,
                image: None,
            };
        }
    }
    if let Some(unit) = extract_service_unit(&cgroup) {
        return AppIdentity::Service {
            unit,
            user: p.uid.to_string(),
        };
    }
    if let Some(exe) = &p.exe {
        return AppIdentity::Executable(exe.clone());
    }
    AppIdentity::Unknown {
        comm: p.comm.clone(),
        uid: p.uid,
    }
}

/// Compare a /proc starttime (USER_HZ ticks) against the kernel BPF event's
/// start_boottime (CLOCK_BOOTTIME nanoseconds). Linux /proc reports starttime
/// in USER_HZ (100) ticks since boot; convert the nanosecond value with that
/// fixed factor and allow a small rounding tolerance. Returns true only when
/// the two agree within tolerance. A BPF value of 0 (unavailable/legacy)
/// disables the check and returns true so callers can decide separately.
pub fn start_time_matches_boottime(proc_ticks: u64, bpf_boottime_ns: u64) -> bool {
    if bpf_boottime_ns == 0 {
        return true;
    }
    // USER_HZ is fixed at 100 for /proc starttime on Linux.
    const USER_HZ: u64 = 100;
    let bpf_ticks = bpf_boottime_ns / (1_000_000_000 / USER_HZ);
    let diff = bpf_ticks.abs_diff(proc_ticks);
    diff <= 2
}

pub fn verify_identity(p: &ProcessIdentity, original_start: u64) -> bool {
    // Re-read process state at authorization time. A PID may have been
    // reused or its executable replaced; both must still match the identity
    // captured when the event was created.
    let stat = match fs::read_to_string(format!("/proc/{}/stat", p.pid)) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let start = match parse_start_ticks(&stat) {
        Some(s) => s,
        None => return false,
    };
    if start != original_start || start != p.start_time_ticks {
        return false;
    }
    // Re-resolve the executable through the same fd-based path and compare
    // device/inode so a replaced binary cannot inherit authorization.
    if let Some(exe) = &p.exe {
        let proc_path = PathBuf::from(format!("/proc/{}", p.pid));
        let exe_link = proc_path.join("exe");
        if let Ok(file) = fs::File::open(&exe_link) {
            use std::os::unix::fs::MetadataExt;
            if let Ok(meta) = file.metadata() {
                if meta.dev() != exe.device || meta.ino() != exe.inode {
                    return false;
                }
            } else {
                return false;
            }
        } else {
            return false;
        }
    }
    true
}
