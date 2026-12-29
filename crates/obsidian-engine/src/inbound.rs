//! Local proxy inbounds: SOCKS5 (CONNECT + UDP ASSOCIATE) and HTTP
//! (CONNECT + plain HTTP). Every proxied connection is authorized by the
//! privileged Core through the helper socket before any outbound connection is
//! made; authorization failure fails closed.
//!
//! The local source process is identified from /proc for loopback TCP clients
//! (uid from the kernel socket table, pid/comm when readable). The helper
//! independently verifies the claimed uid against /proc/net/{tcp,udp}{,6} and
//! the pid's descriptor table before Core evaluates policy.

use crate::config::ProfileConfig;
use crate::engine::{Engine, ProcessInfo};
use crate::proxy::BoxStream;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::{JoinHandle, JoinSet};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ListenerKind {
    Mixed,
    Http,
    Socks,
}

/// A bound local proxy listener; binding is separated from spawning so a
/// failed profile apply never leaves listen sockets open or replaces a
/// working profile.
pub struct BoundListener {
    pub listener: TcpListener,
    pub kind: ListenerKind,
}

pub async fn bind_listeners(cfg: &ProfileConfig) -> Result<Vec<BoundListener>, String> {
    let mut specs: Vec<(u16, ListenerKind)> = Vec::new();
    if let Some(p) = cfg.mixed_port {
        specs.push((p, ListenerKind::Mixed));
    }
    if let Some(p) = cfg.port {
        if !specs.iter().any(|(port, _)| *port == p) {
            specs.push((p, ListenerKind::Http));
        }
    }
    if let Some(p) = cfg.socks_port {
        if !specs.iter().any(|(port, _)| *port == p) {
            specs.push((p, ListenerKind::Socks));
        }
    }
    let mut bound = Vec::new();
    let mut seen_listen: Vec<SocketAddr> = Vec::new();
    for (port, kind) in specs {
        let addrs: Vec<SocketAddr> = if cfg.allow_lan {
            let mut v = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)];
            if cfg.ipv6 {
                v.push(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port));
            }
            v
        } else {
            let mut v = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)];
            if cfg.ipv6 {
                v.push(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port));
            }
            v
        };
        for addr in addrs {
            if seen_listen.contains(&addr) {
                continue;
            }
            let listener = bind_tcp(addr).await?;
            seen_listen.push(addr);
            bound.push(BoundListener { listener, kind });
        }
    }
    Ok(bound)
}

pub fn spawn_listeners(engine: Arc<Engine>, bound: Vec<BoundListener>) -> Vec<JoinHandle<()>> {
    let mut handles = Vec::new();
    for BoundListener { listener, kind } in bound {
        let engine_cl = engine.clone();
        let h = tokio::spawn(async move {
            // Track connection tasks in a JoinSet so aborting the listener on
            // profile stop/shutdown also aborts all live inbound connections.
            let mut conns: JoinSet<()> = JoinSet::new();
            loop {
                tokio::select! {
                    Some(_) = conns.join_next(), if !conns.is_empty() => {}
                    res = listener.accept() => {
                        match res {
                            Ok((stream, peer)) => {
                                let engine = engine_cl.clone();
                                conns.spawn(async move {
                                    let local = stream.local_addr().ok();
                                    let src = tokio::task::spawn_blocking(move || {
                                        identify_local_process(peer, local)
                                    })
                                    .await
                                    .unwrap_or_else(|_| unknown_process(Some(peer), local));
                                    let res = match kind {
                                        ListenerKind::Mixed => {
                                            handle_mixed(stream, engine.clone(), src).await
                                        }
                                        ListenerKind::Http => {
                                            handle_http(stream, engine.clone(), src).await
                                        }
                                        ListenerKind::Socks => {
                                            handle_socks5(stream, engine.clone(), src).await
                                        }
                                    };
                                    if let Err(e) = res {
                                        tracing::debug!("inbound connection error: {}", e);
                                    }
                                });
                            }
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
        });
        handles.push(h);
    }
    handles
}

pub async fn start_listeners(
    engine: Arc<Engine>,
    cfg: &ProfileConfig,
) -> Result<Vec<JoinHandle<()>>, String> {
    let bound = bind_listeners(cfg).await?;
    Ok(spawn_listeners(engine, bound))
}

async fn bind_tcp(addr: SocketAddr) -> Result<TcpListener, String> {
    let domain = if addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
        .map_err(|e| e.to_string())?;
    sock.set_reuse_address(true).ok();
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        sock.set_only_v6(true).ok();
    }
    sock.bind(&addr.into())
        .map_err(|e| format!("bind {}: {}", addr, e))?;
    sock.listen(1024).map_err(|e| e.to_string())?;
    let std_listener: std::net::TcpListener = sock.into();
    std_listener
        .set_nonblocking(true)
        .map_err(|e| e.to_string())?;
    TcpListener::from_std(std_listener).map_err(|e| e.to_string())
}

fn unknown_process(peer: Option<SocketAddr>, local: Option<SocketAddr>) -> ProcessInfo {
    ProcessInfo {
        pid: 0,
        uid: 65534,
        comm: String::new(),
        peer,
        local,
        protocol: crate::engine::SourceProtocol::Tcp,
    }
}

fn read_proc_uid(path: std::path::PathBuf) -> Option<u32> {
    let status = std::fs::read_to_string(path).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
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

fn find_socket_inode(
    path: &str,
    v6: bool,
    local: SocketAddr,
    remote: Option<SocketAddr>,
) -> Option<(u64, u32)> {
    let content = std::fs::read_to_string(path).ok()?;
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let Some((lip, lport)) = parse_proc_addr(fields[1], v6) else {
            continue;
        };
        if lip != local.ip() || lport != local.port() {
            continue;
        }
        if let Some(remote) = remote {
            let Some((rip, rport)) = parse_proc_addr(fields[2], v6) else {
                continue;
            };
            if rip != remote.ip() || rport != remote.port() {
                continue;
            }
        }
        let uid: u32 = fields[7].parse().unwrap_or(65534);
        let inode: u64 = fields[9].parse().unwrap_or(0);
        return Some((inode, uid));
    }
    None
}

fn find_process_by_inode(inode: u64, socket_uid: u32) -> Option<(u32, String)> {
    let needle = format!("socket:[{}]", inode);
    let proc_dir = std::fs::read_dir("/proc").ok()?;
    for entry in proc_dir.flatten() {
        let name = entry.file_name();
        let pid_str = name.to_string_lossy();
        let pid: u32 = match pid_str.parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = std::fs::read_dir(&fd_dir) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(link) = std::fs::read_link(fd.path()) {
                if link.to_string_lossy() == needle {
                    let proc_uid = read_proc_uid(entry.path().join("status"));
                    if proc_uid != Some(socket_uid) {
                        // The pid table and socket owner disagree; do not
                        // attribute the socket to this process.
                        return None;
                    }
                    let comm = std::fs::read_to_string(entry.path().join("comm"))
                        .map(|s| s.trim().to_string())
                        .unwrap_or_default();
                    return Some((pid, comm));
                }
            }
        }
    }
    None
}

/// Identify the local process owning a loopback TCP connection to the engine.
/// `peer` is the client endpoint; `local` is the engine's accepted endpoint.
fn identify_local_process(peer: SocketAddr, local: Option<SocketAddr>) -> ProcessInfo {
    let v6 = peer.is_ipv6();
    let path = if v6 {
        "/proc/net/tcp6"
    } else {
        "/proc/net/tcp"
    };
    let local_addr = local.unwrap_or(peer);
    let found = find_socket_inode(path, v6, peer, Some(local_addr));
    let (inode, uid) = match found {
        Some((inode, uid)) if inode != 0 => (inode, uid),
        _ => {
            return ProcessInfo {
                pid: 0,
                uid: 65534,
                comm: String::new(),
                peer: Some(peer),
                local,
                protocol: crate::engine::SourceProtocol::Tcp,
            }
        }
    };
    match find_process_by_inode(inode, uid) {
        Some((pid, comm)) => ProcessInfo {
            pid,
            uid,
            comm,
            peer: Some(peer),
            local,
            protocol: crate::engine::SourceProtocol::Tcp,
        },
        None => ProcessInfo {
            pid: 0,
            uid,
            comm: String::new(),
            peer: Some(peer),
            local,
            protocol: crate::engine::SourceProtocol::Tcp,
        },
    }
}

/// Identify the local process owning a UDP socket (SOCKS5 UDP association).
fn identify_local_udp_process(peer: SocketAddr, local: Option<SocketAddr>) -> Option<ProcessInfo> {
    let v6 = peer.is_ipv6();
    let path = if v6 {
        "/proc/net/udp6"
    } else {
        "/proc/net/udp"
    };
    // The UDP socket is bound to the peer endpoint; its remote address is
    // unconnected (0.0.0.0:0 / :::0), so match only the local address.
    let (inode, uid) = match find_socket_inode(path, v6, peer, None) {
        Some((inode, uid)) if inode != 0 => (inode, uid),
        _ => return None,
    };
    let local = local?;
    let (pid, comm) = find_process_by_inode(inode, uid).unwrap_or((0, String::new()));
    Some(ProcessInfo {
        pid,
        uid,
        comm,
        peer: Some(peer),
        local: Some(local),
        protocol: crate::engine::SourceProtocol::Udp,
    })
}

async fn handle_mixed(
    stream: TcpStream,
    engine: Arc<Engine>,
    src: ProcessInfo,
) -> Result<(), String> {
    let mut first = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(10), stream.peek(&mut first))
        .await
        .map_err(|_| "peek timeout".to_string())?
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Ok(());
    }
    if first[0] == 0x05 {
        handle_socks5(stream, engine, src).await
    } else {
        handle_http(stream, engine, src).await
    }
}

fn map_socks_error(msg: &str) -> u8 {
    if msg.contains("denied")
        || msg.contains("rejected")
        || msg.contains("blocked")
        || msg.contains("authorization unavailable")
    {
        0x02
    } else {
        0x01
    }
}

async fn socks5_reply(
    stream: &mut TcpStream,
    rep: u8,
    addr: Option<SocketAddr>,
) -> Result<(), String> {
    let mut out = vec![5u8, rep, 0u8];
    match addr {
        Some(SocketAddr::V4(v4)) => {
            out.push(1);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        Some(SocketAddr::V6(v6)) => {
            out.push(4);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
        None => {
            out.push(1);
            out.extend_from_slice(&[0, 0, 0, 0]);
            out.extend_from_slice(&0u16.to_be_bytes());
        }
    }
    stream.write_all(&out).await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())
}

async fn read_socks_addr(stream: &mut TcpStream) -> Result<(String, u16, bool), String> {
    let mut atyp = [0u8; 1];
    stream
        .read_exact(&mut atyp)
        .await
        .map_err(|e| e.to_string())?;
    match atyp[0] {
        1 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await.map_err(|e| e.to_string())?;
            Ok((Ipv4Addr::from(b).to_string(), u16::from_be_bytes(p), false))
        }
        3 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await.map_err(|e| e.to_string())?;
            if l[0] == 0 {
                return Err("empty domain".into());
            }
            let mut host = vec![0u8; l[0] as usize];
            stream
                .read_exact(&mut host)
                .await
                .map_err(|e| e.to_string())?;
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await.map_err(|e| e.to_string())?;
            let host = String::from_utf8(host).map_err(|_| "invalid domain".to_string())?;
            if host
                .chars()
                .any(|c| c.is_whitespace() || c == '/' || c == '\\')
            {
                return Err("invalid domain".into());
            }
            Ok((host, u16::from_be_bytes(p), false))
        }
        4 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await.map_err(|e| e.to_string())?;
            Ok((Ipv6Addr::from(b).to_string(), u16::from_be_bytes(p), true))
        }
        _ => Err("unsupported address type".into()),
    }
}

async fn handle_socks5(
    mut stream: TcpStream,
    engine: Arc<Engine>,
    src: ProcessInfo,
) -> Result<(), String> {
    let control_peer = stream.peer_addr().ok();
    let control_local = stream.local_addr().ok();
    let mut head = [0u8; 2];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|e| e.to_string())?;
    if head[0] != 5 {
        return Ok(());
    }
    let nmethods = head[1] as usize;
    if nmethods == 0 || nmethods > 16 {
        return Err("invalid socks5 methods".into());
    }
    let mut methods = vec![0u8; nmethods];
    stream
        .read_exact(&mut methods)
        .await
        .map_err(|e| e.to_string())?;
    if !methods.contains(&0) {
        stream.write_all(&[5, 0xFF]).await.ok();
        return Ok(());
    }
    stream.write_all(&[5, 0]).await.map_err(|e| e.to_string())?;
    stream.flush().await.ok();

    let mut req = [0u8; 4];
    stream
        .read_exact(&mut req)
        .await
        .map_err(|e| e.to_string())?;
    if req[0] != 5 {
        return Err("invalid socks5 request version".into());
    }
    let cmd = req[1];
    let (host, port, _v6) = read_socks_addr(&mut stream).await?;
    let local_addr = control_local;
    match cmd {
        1 => {
            let remote = match engine.open_tcp(&host, port, Some(&src)).await {
                Ok(r) => r,
                Err(e) => {
                    let rep = map_socks_error(&e);
                    let _ = socks5_reply(&mut stream, rep, None).await;
                    return Err(e);
                }
            };
            socks5_reply(&mut stream, 0, local_addr).await?;
            engine
                .active_connections
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let guard = ActiveGuard(engine.clone());
            let _ = relay(engine.clone(), stream, remote, Vec::new()).await;
            drop(guard);
            Ok(())
        }
        2 => {
            // RFC 1928 UDP ASSOCIATE: the requested address/port is the
            // expected client source; wildcard means "any". Datagrams from a
            // different IP than the TCP control peer are dropped.
            let local_ip = control_local
                .map(|a| a.ip())
                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
            let bind_ip = match local_ip {
                IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
                other => other,
            };
            let bind = SocketAddr::new(bind_ip, 0);
            let udp = UdpSocket::bind(bind).await.map_err(|e| e.to_string())?;
            let bound = udp.local_addr().map_err(|e| e.to_string())?;
            socks5_reply(&mut stream, 0, Some(bound)).await?;
            let requested = Some((host.clone(), port));
            let peer_ip = control_peer.map(|a| a.ip());
            let udp_task = tokio::spawn(run_socks_udp(
                udp,
                engine.clone(),
                src.clone(),
                peer_ip,
                control_local,
                requested,
            ));
            let mut ctrl = [0u8; 16];
            loop {
                match stream.read(&mut ctrl).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            udp_task.abort();
            Ok(())
        }
        _ => {
            let _ = socks5_reply(&mut stream, 0x07, None).await;
            Ok(())
        }
    }
}

struct ActiveGuard(Arc<Engine>);
impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0
            .active_connections
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    }
}

fn requested_target_matches(requested: &Option<(String, u16)>, host: &str, port: u16) -> bool {
    let Some((rhost, rport)) = requested else {
        return true;
    };
    // Wildcard port 0 means the client did not constrain its UDP source.
    if *rport != 0 && port != *rport {
        return false;
    }
    if rhost.is_empty() || rhost == "0.0.0.0" || rhost == "::" {
        return true;
    }
    if let (Ok(a), Ok(b)) = (rhost.parse::<IpAddr>(), host.parse::<IpAddr>()) {
        return normalize_ip(a) == normalize_ip(b);
    }
    rhost.eq_ignore_ascii_case(host)
}

async fn run_socks_udp(
    udp: UdpSocket,
    engine: Arc<Engine>,
    control_src: ProcessInfo,
    control_peer_ip: Option<IpAddr>,
    _control_local: Option<SocketAddr>,
    requested: Option<(String, u16)>,
) {
    let udp = Arc::new(udp);
    let tunnels: Arc<tokio::sync::Mutex<HashMap<String, tokio::sync::mpsc::Sender<Vec<u8>>>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let mut client_addr: Option<SocketAddr> = None;
    let mut client_src: Option<ProcessInfo> = None;
    let mut buf = vec![0u8; 65535];
    loop {
        let (n, peer) = match udp.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(_) => continue,
        };
        if n < 4 {
            continue;
        }
        // The UDP sender must share the TCP control connection's peer IP.
        if let Some(ctrl_ip) = control_peer_ip {
            if normalize_ip(peer.ip()) != normalize_ip(ctrl_ip) {
                continue;
            }
        } else {
            continue;
        }
        match client_addr {
            None => {
                // Pin the association to the first verified UDP source and
                // identify its owning process from the kernel UDP table.
                let udp_local = udp.local_addr().ok();
                let identified = tokio::task::spawn_blocking(move || {
                    identify_local_udp_process(peer, udp_local)
                })
                .await
                .ok()
                .flatten();
                let Some(identified) = identified else {
                    tracing::debug!("socks udp: unable to identify client socket; dropping");
                    continue;
                };
                if identified.uid != control_src.uid {
                    tracing::debug!("socks udp: socket uid mismatch; dropping association");
                    return;
                }
                // Source address/port claimed in the ASSOCIATE request, when
                // non-wildcard, must match the first datagram source.
                let requested_ok = requested
                    .as_ref()
                    .map(|(h, p)| {
                        let host_ok = h.is_empty()
                            || h == "0.0.0.0"
                            || h == "::"
                            || h.parse::<IpAddr>()
                                .map(|ip| normalize_ip(ip) == normalize_ip(peer.ip()))
                                .unwrap_or(false);
                        let port_ok = *p == 0 || *p == peer.port();
                        host_ok && port_ok
                    })
                    .unwrap_or(true);
                if !requested_ok {
                    continue;
                }
                client_addr = Some(peer);
                client_src = Some(identified);
            }
            Some(known) if known != peer => continue,
            _ => {}
        }
        let pkt = &buf[..n];
        if pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
            // Only standard non-fragmented SOCKS5 UDP requests.
            continue;
        }
        let (host, port, consumed) = match parse_socks_udp_addr(&pkt[3..]) {
            Some(v) => v,
            None => continue,
        };
        if !requested_target_matches(&requested, &host, port) {
            continue;
        }
        let src = match &client_src {
            Some(s) => s.clone(),
            None => continue,
        };
        let data = &pkt[3 + consumed..];
        let key = format!("{}:{}", host, port);
        let sender = {
            let existing = tunnels.lock().await.get(&key).cloned();
            if let Some(s) = existing {
                s
            } else {
                let tunnel_res = engine.open_udp(&host, port, Some(&src), true).await;
                let mut tunnel = match tunnel_res {
                    Ok(t) => t,
                    Err(e) => {
                        tracing::debug!("socks udp open failed: {}", e);
                        continue;
                    }
                };
                let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
                tunnels.lock().await.insert(key.clone(), tx.clone());
                let udp_cl = udp.clone();
                let tunnels_cl = tunnels.clone();
                let dest_bytes = encode_socks_udp_addr(&host, port);
                let caddr = client_addr;
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_secs(60)) => {
                                tunnels_cl.lock().await.remove(&key);
                                break;
                            }
                            maybe = rx.recv() => {
                                match maybe {
                                    Some(d) => {
                                        if tunnel.send(&d).await.is_err() {
                                            break;
                                        }
                                    }
                                    None => break,
                                }
                            }
                            res = tunnel.recv() => {
                                match res {
                                    Ok(resp) => {
                                        if let Some(caddr) = caddr {
                                            let mut out = vec![0u8, 0u8, 0u8];
                                            out.extend_from_slice(&dest_bytes);
                                            out.extend_from_slice(&resp);
                                            let _ = udp_cl.send_to(&out, caddr).await;
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                    tunnels_cl.lock().await.remove(&key);
                });
                tx
            }
        };
        let _ = sender.send(data.to_vec()).await;
    }
}

fn parse_socks_udp_addr(buf: &[u8]) -> Option<(String, u16, usize)> {
    if buf.is_empty() {
        return None;
    }
    match buf[0] {
        1 if buf.len() >= 7 => {
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Some((ip.to_string(), port, 7))
        }
        4 if buf.len() >= 19 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&buf[1..17]);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Some((Ipv6Addr::from(o).to_string(), port, 19))
        }
        3 if buf.len() >= 2 => {
            let len = buf[1] as usize;
            if len == 0 || buf.len() < 2 + len + 2 {
                return None;
            }
            let host = String::from_utf8(buf[2..2 + len].to_vec()).ok()?;
            let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
            Some((host, port, 2 + len + 2))
        }
        _ => None,
    }
}

fn encode_socks_udp_addr(host: &str, port: u16) -> Vec<u8> {
    let mut out = Vec::new();
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            out.push(1);
            out.extend_from_slice(&v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            out.push(4);
            out.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            let b = host.as_bytes();
            out.push(3);
            out.push(b.len().min(255) as u8);
            out.extend_from_slice(&b[..b.len().min(255)]);
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    out
}

async fn handle_http(
    mut stream: TcpStream,
    engine: Arc<Engine>,
    src: ProcessInfo,
) -> Result<(), String> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = tokio::time::timeout(Duration::from_secs(15), stream.read(&mut tmp))
            .await
            .map_err(|_| "http header timeout".to_string())?
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 64 * 1024 {
            return Err("http header too large".into());
        }
        if let Some(pos) = find_header_end(&buf) {
            header_end = pos;
            break;
        }
    }
    let header_bytes = buf[..header_end].to_vec();
    let extra = buf[header_end + 4..].to_vec();
    let header_str = String::from_utf8_lossy(&header_bytes);
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().ok_or("empty request")?;
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() != 3 {
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    }
    let method = parts[0];
    let target = parts[1];
    let version = parts[2];
    if !version.starts_with("HTTP/1.") {
        let _ = stream
            .write_all(b"HTTP/1.1 505 HTTP Version Not Supported\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    }
    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_host_port(target, 443).map_err(|e| {
            let _ = e;
            "invalid CONNECT target".to_string()
        })?;
        let remote = match engine.open_tcp(&host, port, Some(&src)).await {
            Ok(r) => r,
            Err(e) => {
                let status = if e.contains("denied")
                    || e.contains("rejected")
                    || e.contains("blocked")
                    || e.contains("authorization unavailable")
                {
                    "403 Forbidden"
                } else {
                    "502 Bad Gateway"
                };
                let resp = format!("HTTP/1.1 {}\r\nConnection: close\r\n\r\n", status);
                let _ = stream.write_all(resp.as_bytes()).await;
                return Err(e);
            }
        };
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;
        stream.flush().await.ok();
        engine
            .active_connections
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let guard = ActiveGuard(engine.clone());
        let _ = relay(engine.clone(), stream, remote, extra).await;
        drop(guard);
        return Ok(());
    }
    // Plain HTTP proxy request: absolute URI required.
    let Some(rest) = target.strip_prefix("http://") else {
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    }
    let (host, port) = match parse_host_port(authority, 80) {
        Ok(v) => v,
        Err(_) => {
            let _ = stream
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
    };
    let remote = match engine.open_tcp(&host, port, Some(&src)).await {
        Ok(r) => r,
        Err(e) => {
            let status = if e.contains("denied")
                || e.contains("rejected")
                || e.contains("blocked")
                || e.contains("authorization unavailable")
            {
                "403 Forbidden"
            } else {
                "502 Bad Gateway"
            };
            let resp = format!("HTTP/1.1 {}\r\nConnection: close\r\n\r\n", status);
            let _ = stream.write_all(resp.as_bytes()).await;
            return Err(e);
        }
    };
    let mut forwarded = format!("{} {} {}\r\n", method, path, version);
    let mut has_host = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-connection:") || lower.starts_with("proxy-authorization:") {
            continue;
        }
        if lower.starts_with("host:") {
            has_host = true;
        }
        forwarded.push_str(line);
        forwarded.push_str("\r\n");
    }
    if !has_host {
        forwarded.push_str(&format!("Host: {}\r\n", authority));
    }
    forwarded.push_str("Connection: close\r\n\r\n");
    let mut initial = forwarded.into_bytes();
    initial.extend_from_slice(&extra);
    engine
        .active_connections
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let guard = ActiveGuard(engine.clone());
    let _ = relay(engine.clone(), stream, remote, initial).await;
    drop(guard);
    Ok(())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_host_port(s: &str, default_port: u16) -> Result<(String, u16), String> {
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = match tail.strip_prefix(':') {
                Some(p) => p.parse().map_err(|_| "invalid port".to_string())?,
                None => default_port,
            };
            if host.is_empty() || port == 0 {
                return Err("invalid host or port".into());
            }
            return Ok((host.to_string(), port));
        }
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && p.parse::<u16>().is_ok() => {
            let port = p.parse::<u16>().unwrap();
            if port == 0 {
                return Err("invalid port".into());
            }
            Ok((h.to_string(), port))
        }
        _ => {
            if s.is_empty() || s.contains(':') {
                Err("invalid host".into())
            } else {
                Ok((s.to_string(), default_port))
            }
        }
    }
}

async fn relay(
    engine: Arc<Engine>,
    client: TcpStream,
    remote: Box<dyn crate::proxy::AsyncReadWrite>,
    initial_to_remote: Vec<u8>,
) -> Result<(), String> {
    let remote = BoxStream(Box::pin(remote));
    let (mut rr, mut rw) = tokio::io::split(remote);
    let (mut cr, mut cw) = client.into_split();
    if !initial_to_remote.is_empty() {
        rw.write_all(&initial_to_remote)
            .await
            .map_err(|e| e.to_string())?;
        engine.add_bytes_up(initial_to_remote.len() as u64);
    }
    let up = async {
        let res = tokio::io::copy(&mut cr, &mut rw).await;
        let _ = rw.shutdown().await;
        res
    };
    let down = async {
        let res = tokio::io::copy(&mut rr, &mut cw).await;
        let _ = cw.shutdown().await;
        res
    };
    tokio::pin!(up);
    tokio::pin!(down);
    let mut up_done = false;
    let mut down_done = false;
    while !(up_done && down_done) {
        tokio::select! {
            r = &mut up, if !up_done => {
                up_done = true;
                if let Ok(n) = r {
                    engine.add_bytes_up(n);
                }
            }
            r = &mut down, if !down_done => {
                down_done = true;
                if let Ok(n) = r {
                    engine.add_bytes_down(n);
                }
            }
        }
    }
    Ok(())
}
