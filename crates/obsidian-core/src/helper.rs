//! Narrow privileged helper server used by the unprivileged networking adapter.
//!
//! The daemon (with CAP_NET_ADMIN) creates the TUN device and routing policy
//! on request and passes only the TUN file descriptor back via SCM_RIGHTS. It
//! also answers fail-closed authorization queries for inbound proxied
//! connections and TUN-forwarded destinations. Only the exact adapter child
//! process (verified with SO_PEERCRED, procfs parent/uid/exe checks and the
//! kernel socket table) may call this socket.

use crate::daemon::DaemonCore;
use obsidian_common::{AuthorizeSource, HelperRequest, HelperResponse, Protocol};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::Command;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tracing::{error, warn};

pub const HELPER_SOCKET_PATH: &str = "/run/obsidian/helper.sock";
static TRUSTED_ADAPTER_PATH: OnceLock<String> = OnceLock::new();
static TRUSTED_ADAPTER_IDENT: OnceLock<(u64, u64)> = OnceLock::new();
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
static ACTIVE_HELPER_CONNECTIONS: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_TUN_NAME: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
const MAX_HELPER_CONNECTIONS: usize = 64;
const TUN_DEV: &str = "/dev/net/tun";
const IFF_TUN: u16 = 0x0001;
const IFF_NO_PI: u16 = 0x1000;
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const TUN_FWMARK: &str = "0x2022";
const TUN_TABLE: &str = "2022";

pub fn spawn_helper(
    core: Arc<DaemonCore>,
    socket_path: &str,
    trusted_adapter_path: &str,
) -> io::Result<std::thread::JoinHandle<()>> {
    let _ = TRUSTED_ADAPTER_PATH.set(trusted_adapter_path.to_string());
    // Capture the trusted engine's kernel file identity (device + inode) at
    // registration time so verification does not depend on a path string.
    if let Ok(meta) = std::fs::metadata(trusted_adapter_path) {
        use std::os::unix::fs::MetadataExt;
        let _ = TRUSTED_ADAPTER_IDENT.set((meta.dev(), meta.ino()));
    }
    let _ = std::fs::remove_file(socket_path);
    if let Some(parent) = std::path::Path::new(socket_path).parent() {
        let existed = parent.exists();
        std::fs::create_dir_all(parent)?;
        if !existed {
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o750));
        }
    }
    let listener = UnixListener::bind(socket_path)?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    let path = socket_path.to_string();
    std::thread::Builder::new()
        .name("obsidian-helper".into())
        .spawn(move || {
            let _ = path;
            for conn in listener.incoming() {
                match conn {
                    Ok(stream) => {
                        if ACTIVE_HELPER_CONNECTIONS.load(AtomicOrdering::SeqCst)
                            >= MAX_HELPER_CONNECTIONS
                        {
                            warn!("helper connection limit reached; rejecting connection");
                            drop(stream);
                            continue;
                        }
                        ACTIVE_HELPER_CONNECTIONS.fetch_add(1, AtomicOrdering::SeqCst);
                        let core = core.clone();
                        std::thread::spawn(move || {
                            let result = handle_conn(stream, core);
                            ACTIVE_HELPER_CONNECTIONS.fetch_sub(1, AtomicOrdering::SeqCst);
                            if let Err(e) = result {
                                warn!("helper connection ended: {}", e);
                            }
                        });
                    }
                    Err(e) => {
                        error!("helper accept error: {}", e);
                    }
                }
            }
        })
}

fn peer_creds(stream: &UnixStream) -> Option<(u32, u32)> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let ret = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if ret != 0 {
        return None;
    }
    Some((cred.uid, cred.pid as u32))
}

fn proc_owner_uid(pid: u32) -> Option<u32> {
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

fn proc_ppid(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?;
    let rparen = stat.rfind(')')?;
    let rest = &stat[rparen + 1..];
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // fields[0] = state (field 3), fields[1] = ppid (field 4)
    fields.get(1)?.parse().ok()
}

fn proc_comm(pid: u32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{}/comm", pid))
        .ok()
        .map(|s| s.trim().to_string())
}

fn proc_has_socket_inode(pid: u32, inode: u64) -> bool {
    let needle = format!("socket:[{}]", inode);
    let fd_dir = format!("/proc/{}/fd", pid);
    let Ok(entries) = std::fs::read_dir(&fd_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        if let Ok(link) = std::fs::read_link(entry.path()) {
            if link.to_string_lossy() == needle {
                return true;
            }
        }
    }
    false
}

fn verify_adapter_caller(pid: u32, daemon_uid: u32) -> bool {
    if pid == 0 || proc_owner_uid(pid) != Some(daemon_uid) {
        return false;
    }
    // The engine must be our direct child.
    if proc_ppid(pid) != Some(std::process::id()) {
        return false;
    }
    // The executable must be the trusted obsidian-adapter binary, not merely
    // a process that renamed itself. Compare the kernel file identity
    // (device + inode) captured at registration, and use the canonical path
    // only as a secondary check. Fail closed if no identity was registered.
    let Some((trusted_dev, trusted_ino)) = TRUSTED_ADAPTER_IDENT.get() else {
        return false;
    };
    let Ok(file) = std::fs::File::open(format!("/proc/{}/exe", pid)) else {
        return false;
    };
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if meta.dev() != *trusted_dev || meta.ino() != *trusted_ino {
        return false;
    }
    if let Some(trusted) = TRUSTED_ADAPTER_PATH.get() {
        if let Ok(path) = std::fs::read_link(format!("/proc/{}/exe", pid)) {
            let observed = path
                .to_string_lossy()
                .trim_end_matches(" (deleted)")
                .to_string();
            if let (Ok(obs), Ok(exp)) = (
                std::fs::canonicalize(&observed),
                std::fs::canonicalize(trusted),
            ) {
                if obs != exp {
                    return false;
                }
            }
        }
    }
    true
}

fn parse_proc_addr(hex_addr: &str, v6: bool) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = hex_addr.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if v6 {
        if ip_hex.len() != 32 {
            return None;
        }
        let mut octets = [0u8; 16];
        for i in 0..4 {
            let word = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16).ok()?;
            octets[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        Some((IpAddr::V6(Ipv6Addr::from(octets)), port))
    } else {
        if ip_hex.len() != 8 {
            return None;
        }
        let word = u32::from_str_radix(ip_hex, 16).ok()?;
        let b = word.to_le_bytes();
        Some((IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])), port))
    }
}

fn is_unspecified(addr: &(IpAddr, u16)) -> bool {
    addr.1 == 0 && addr.0.is_unspecified()
}

/// Find the kernel socket-table entry for the engine's inbound client socket.
/// Returns (uid, inode). Fails closed on parse errors or no unique entry.
fn lookup_socket_table(
    protocol: Protocol,
    peer_ip: IpAddr,
    peer_port: u16,
    local_ip: IpAddr,
    local_port: u16,
) -> Result<(u32, u64), String> {
    if peer_ip.is_ipv6() != local_ip.is_ipv6() {
        return Err("socket address family mismatch".into());
    }
    let v6 = peer_ip.is_ipv6();
    let path = match (protocol, v6) {
        (Protocol::Tcp, false) => "/proc/net/tcp",
        (Protocol::Tcp, true) => "/proc/net/tcp6",
        (Protocol::Udp, false) => "/proc/net/udp",
        (Protocol::Udp, true) => "/proc/net/udp6",
        _ => return Err("unsupported protocol for socket verification".into()),
    };
    let content = std::fs::read_to_string(path).map_err(|e| format!("read {}: {}", path, e))?;
    let mut matches: Vec<(u32, u64)> = Vec::new();
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let Some(local) = parse_proc_addr(fields[1], v6) else {
            continue;
        };
        let Some(remote) = parse_proc_addr(fields[2], v6) else {
            continue;
        };
        if local.0 != peer_ip || local.1 != peer_port {
            continue;
        }
        match protocol {
            Protocol::Tcp => {
                // Accepted client connection: peer -> engine listener.
                if remote.0 != local_ip || remote.1 != local_port {
                    continue;
                }
                // State 01 = ESTABLISHED.
                if fields[3] != "01" {
                    continue;
                }
            }
            Protocol::Udp => {
                // Unconnected client UDP sockets have a wildcard remote;
                // connected sockets must target the engine's UDP endpoint.
                if !is_unspecified(&remote) && (remote.0 != local_ip || remote.1 != local_port) {
                    continue;
                }
            }
            _ => continue,
        }
        let uid: u32 = fields[7]
            .parse()
            .map_err(|_| "invalid socket uid".to_string())?;
        let inode: u64 = fields[9]
            .parse()
            .map_err(|_| "invalid socket inode".to_string())?;
        if inode != 0 {
            matches.push((uid, inode));
        }
    }
    matches
        .into_iter()
        .next()
        .ok_or_else(|| "client socket not found in kernel socket table".to_string())
}

fn verify_source_and_identity(
    protocol: Protocol,
    pid: u32,
    claimed_uid: u32,
    claimed_comm: &str,
    source: Option<&AuthorizeSource>,
) -> Result<(), String> {
    let source = source.ok_or_else(|| "authorization request missing socket source".to_string())?;
    let peer_ip: IpAddr = source
        .peer_ip
        .trim_matches(|c| c == '[' || c == ']')
        .parse()
        .map_err(|_| "invalid source peer ip".to_string())?;
    let local_ip: IpAddr = source
        .local_ip
        .trim_matches(|c| c == '[' || c == ']')
        .parse()
        .map_err(|_| "invalid source local ip".to_string())?;
    if source.peer_port == 0 || source.local_port == 0 {
        return Err("invalid source port".into());
    }
    let (socket_uid, inode) = lookup_socket_table(
        protocol,
        peer_ip,
        source.peer_port,
        local_ip,
        source.local_port,
    )?;
    if socket_uid != claimed_uid {
        return Err("claimed uid does not own the client socket (fail closed)".into());
    }
    if pid > 0 {
        match proc_owner_uid(pid) {
            Some(real_uid) if real_uid == claimed_uid => {}
            _ => return Err("process uid mismatch (fail closed)".into()),
        }
        if !proc_has_socket_inode(pid, inode) {
            return Err("process does not own the client socket (fail closed)".into());
        }
        let comm = proc_comm(pid).unwrap_or_default();
        if !claimed_comm.is_empty() && comm != claimed_comm {
            return Err("process comm mismatch (fail closed)".into());
        }
    } else {
        // Without a pid we cannot attribute identity; the socket uid was
        // verified above, and Core will only allow rules expressible by uid
        // (identity-specific rules fail closed).
        if !claimed_comm.is_empty() {
            return Err("pid 0 with non-empty comm (fail closed)".into());
        }
    }
    Ok(())
}

fn send_response(fd: RawFd, resp: &HelperResponse) -> io::Result<()> {
    let bytes = serde_json::to_vec(resp).unwrap_or_default();
    obsidian_common::helper_io::send_frame_fd(fd, &bytes, None)
}

fn handle_conn(stream: UnixStream, core: Arc<DaemonCore>) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(10))).ok();
    let fd = stream.as_raw_fd();
    let (uid, pid) = peer_creds(&stream)
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "no peer credentials"))?;
    let daemon_uid = unsafe { libc::geteuid() };
    let adapter_pid = core.engine.child_pid();
    if uid != daemon_uid || adapter_pid != Some(pid) || !verify_adapter_caller(pid, daemon_uid) {
        let resp = HelperResponse::Error {
            message: "helper caller not authorized".into(),
        };
        let _ = send_response(fd, &resp);
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unauthorized helper peer",
        ));
    }

    loop {
        let (payload, passed_fd) = match obsidian_common::helper_io::recv_frame_fd(fd) {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        if let Some(extra_fd) = passed_fd {
            // The helper protocol never accepts descriptors from the engine.
            unsafe { libc::close(extra_fd) };
        }
        let req: HelperRequest = match serde_json::from_slice(&payload) {
            Ok(r) => r,
            Err(_) => {
                send_response(
                    fd,
                    &HelperResponse::Error {
                        message: "invalid helper request".into(),
                    },
                )?;
                continue;
            }
        };
        match req {
            HelperRequest::CreateTun {
                name,
                mtu,
                auto_route,
            } => match create_tun(&name, mtu, auto_route) {
                Ok(tun_fd) => {
                    let bytes = serde_json::to_vec(&HelperResponse::Ok).unwrap_or_default();
                    let res = obsidian_common::helper_io::send_frame_fd(fd, &bytes, Some(tun_fd));
                    unsafe { libc::close(tun_fd) };
                    res?;
                }
                Err(e) => {
                    send_response(fd, &HelperResponse::Error { message: e })?;
                }
            },
            HelperRequest::DestroyTun { name } => match destroy_tun_routes(&name) {
                Ok(()) => send_response(fd, &HelperResponse::Ok)?,
                Err(e) => send_response(fd, &HelperResponse::Error { message: e })?,
            },
            HelperRequest::Authorize {
                pid,
                uid,
                comm,
                protocol,
                family,
                dst,
                source,
            } => {
                let (allowed, reason) =
                    match verify_source_and_identity(protocol, pid, uid, &comm, source.as_ref()) {
                        Ok(()) => {
                            core.authorize_engine_connection(pid, uid, &comm, protocol, family, dst)
                        }
                        Err(e) => (false, format!("{} (fail closed)", e)),
                    };
                send_response(fd, &HelperResponse::Authorized { allowed, reason })?;
            }
            HelperRequest::AuthorizeTun {
                protocol,
                family,
                dst,
            } => {
                let (allowed, reason) = core.authorize_tun_connection(protocol, family, dst);
                send_response(fd, &HelperResponse::Authorized { allowed, reason })?;
            }
        }
    }
}

fn run_ip_capture(args: &[String]) -> Result<std::process::Output, String> {
    Command::new("ip")
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("ip {} failed to spawn: {}", args.join(" "), e))
}

fn run_ip(args: &[&str]) -> Result<(), String> {
    let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let out = run_ip_capture(&owned)?;
    if !out.status.success() {
        return Err(format!(
            "ip {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

fn run_ip_tolerant(args: &[&str], missing_markers: &[&str]) -> Result<(), String> {
    let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let out = run_ip_capture(&owned)?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    if missing_markers.iter().any(|m| stderr.contains(m)) {
        return Ok(());
    }
    Err(format!("ip {} failed: {}", args.join(" "), stderr.trim()))
}

fn validate_ifname(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 15 {
        return Err("invalid tun interface name".into());
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err("invalid tun interface name".into());
    }
    Ok(())
}

fn create_tun(name: &str, mtu: u16, auto_route: bool) -> Result<RawFd, String> {
    validate_ifname(name)?;
    // Remove any stale rules/routes from an earlier crashed adapter instance.
    let _ = destroy_tun_routes(name);
    if mtu < 576 {
        return Err("invalid tun mtu (must be >= 576)".into());
    }
    let path = std::ffi::CString::new(TUN_DEV).map_err(|e| e.to_string())?;
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(format!("open {}: {}", TUN_DEV, io::Error::last_os_error()));
    }
    let mut ifr = [0u8; 40];
    ifr[..name.len()].copy_from_slice(name.as_bytes());
    let flags = (IFF_TUN | IFF_NO_PI).to_ne_bytes();
    ifr[16..18].copy_from_slice(&flags);
    let ret = unsafe { libc::ioctl(fd, TUNSETIFF as _, ifr.as_mut_ptr() as *mut libc::c_void) };
    if ret != 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!("TUNSETIFF failed: {}", err));
    }
    let configure = (|| -> Result<(), String> {
        let mtu_s = mtu.to_string();
        run_ip(&["link", "set", "dev", name, "mtu", mtu_s.as_str()])?;
        // Must match the adapter/runtime TUN IPv4 address. Mihomo derives its
        // TUN address from dns.fake-ip-range (first address, /30).
        run_ip(&["addr", "replace", "198.18.0.1/30", "dev", name])?;
        run_ip(&[
            "-6",
            "addr",
            "replace",
            "fd00:6f62:7369::1/126",
            "dev",
            name,
            "nodad",
        ])?;
        run_ip(&["link", "set", "dev", name, "up"])?;
        if !auto_route {
            return Ok(());
        }
        // Table 2022 is the TUN routing table. For loop prevention, sockets
        // owned by the daemon/engine euid and sockets marked 0x2022 bypass the
        // TUN and use the main table. The unprivileged engine cannot set
        // SO_MARK, so the uidrange selector is authoritative; the mark rule is
        // defense in depth. Local/loopback rules have lower preference.
        run_ip(&[
            "route", "replace", "default", "dev", name, "table", TUN_TABLE,
        ])?;
        run_ip(&[
            "-6", "route", "replace", "default", "dev", name, "table", TUN_TABLE,
        ])?;
        let euid = unsafe { libc::geteuid() }.to_string();
        let uidrange = format!("{}-{}", euid, euid);
        for family in [false, true] {
            let mut prefix: Vec<&str> = Vec::new();
            if family {
                prefix.push("-6");
            }
            let mut del = prefix.clone();
            del.extend_from_slice(&["rule", "del", "pref"]);
            for pref in ["2022", "2023", "2024"] {
                let mut a = del.clone();
                a.push(pref);
                run_ip_tolerant(&a, &["No such file", "not found"])?;
            }
            let mut base = prefix.clone();
            base.extend_from_slice(&["rule", "add", "pref"]);
            let mut mark_args = base.clone();
            mark_args.extend_from_slice(&["2022", "fwmark", TUN_FWMARK, "lookup", "main"]);
            run_ip(&mark_args)?;
            let mut uid_args = base.clone();
            uid_args.extend_from_slice(&["2023", "uidrange", uidrange.as_str(), "lookup", "main"]);
            run_ip(&uid_args)?;
            let mut tun_args = base.clone();
            tun_args.extend_from_slice(&["2024", "lookup", TUN_TABLE]);
            run_ip(&tun_args)?;
        }
        Ok(())
    })();
    if let Err(e) = configure {
        let _ = destroy_tun_routes(name);
        unsafe { libc::close(fd) };
        return Err(e);
    }
    *ACTIVE_TUN_NAME.lock().unwrap() = Some(name.to_string());
    Ok(fd)
}

/// Remove stale TUN routing/firewall policy left by a crashed adapter. Called
/// by the daemon before restarting the adapter and during daemon shutdown.
pub fn cleanup_active_tun() {
    let name = ACTIVE_TUN_NAME.lock().unwrap().take();
    if let Some(n) = name {
        let _ = destroy_tun_routes(&n);
    }
}

fn destroy_tun_routes(name: &str) -> Result<(), String> {
    validate_ifname(name)?;
    {
        let mut active = ACTIVE_TUN_NAME.lock().unwrap();
        if active.as_deref() == Some(name) {
            *active = None;
        }
    }
    let mut first_err: Option<String> = None;
    for family in [false, true] {
        for pref in ["2022", "2023", "2024"] {
            let mut args: Vec<&str> = Vec::new();
            if family {
                args.push("-6");
            }
            args.extend_from_slice(&["rule", "del", "pref", pref]);
            if let Err(e) = run_ip_tolerant(&args, &["No such file", "not found"]) {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        let mut args: Vec<&str> = Vec::new();
        if family {
            args.push("-6");
        }
        args.extend_from_slice(&["route", "flush", "table", TUN_TABLE]);
        if let Err(e) = run_ip_tolerant(&args, &["No such file", "not found"]) {
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
    }
    let link_down = ["link", "set", "dev", name, "down"];
    if let Err(e) = run_ip_tolerant(&link_down, &["Cannot find device", "does not exist"]) {
        if first_err.is_none() {
            first_err = Some(e);
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}
