//! TUN datapath: userspace IPv4/IPv6 + TCP/UDP forwarding.
//!
//! Packets read from the TUN device (created by the daemon and passed as an fd)
//! are parsed, authorized by Core through the daemon helper (defense in depth
//! behind nftables), routed through the engine's routing/groups/proxies, and
//! replies are re-encoded as IP packets.
//!
//! TCP implements connection state, SYN-ACK/data/FIN retransmission with
//! exponential backoff, client ACK/window handling, out-of-order reassembly,
//! receive-window backpressure, half-close and TIME-WAIT-like retention for
//! final ACK retransmits. IPv4 fragments and IPv6 fragments are dropped (not
//! reassembled); IPv6 hop-by-hop/routing/destination extension headers are
//! skipped. This module requires runtime verification against real kernels.

use crate::engine::Engine;
use crate::proxy::{AsyncReadWrite, BoxStream, UdpTunnel};
use crate::tun::TunDevice;
use obsidian_common::Protocol;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::interval;

pub struct DnsHijackConfig {
    pub intercept_port_53: bool,
    pub extra_targets: Vec<IpAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TcpKey {
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct UdpKey {
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
}

enum TunnelMsg {
    Data(Vec<u8>),
    Fin,
}

struct TcpState {
    inner: tokio::sync::Mutex<TcpInner>,
    tx: mpsc::Sender<TunnelMsg>,
}

struct Unacked {
    seq: u32,
    flags: u8,
    payload: Vec<u8>,
    sent_at: Instant,
    retries: u8,
}

impl Unacked {
    fn len(&self) -> u32 {
        self.payload.len() as u32
            + if self.flags & (TCP_SYN | TCP_FIN) != 0 {
                1
            } else {
                0
            }
    }
}

struct TcpInner {
    client_next_seq: u32,
    server_seq: u32,
    server_isn: u32,
    mss: u16,
    syn_mss: u16,
    peer_window: u32,
    established: bool,
    client_fin: bool,
    fin_sent: bool,
    fin_acked: bool,
    fin_seq: Option<u32>,
    remote_eof: bool,
    closed: bool,
    closed_at: Option<Instant>,
    unacked: VecDeque<Unacked>,
    pending_out: Vec<u8>,
    ooo: BTreeMap<u32, Vec<u8>>,
    last_active: Instant,
}

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;

const MAX_OOO_BYTES: usize = 1 << 20;
const MAX_PENDING_OUT: usize = 512 * 1024;
const MAX_UNACKED: usize = 64;
const RETRANSMIT_TICK: Duration = Duration::from_millis(200);
const MAX_RETRIES: u8 = 8;
const CLOSED_RETENTION: Duration = Duration::from_secs(5);

fn seq_before(a: u32, b: u32) -> bool {
    a != b && b.wrapping_sub(a) < 0x8000_0000
}

fn seq_before_eq(a: u32, b: u32) -> bool {
    a == b || seq_before(a, b)
}

fn recv_window(capacity: usize) -> u16 {
    capacity.saturating_mul(64).min(65535) as u16
}

pub async fn run_tun(
    dev: TunDevice,
    engine: Arc<Engine>,
    hijack: DnsHijackConfig,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let tcp_conns: Arc<tokio::sync::Mutex<HashMap<TcpKey, Arc<TcpState>>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let udp_sessions: Arc<tokio::sync::Mutex<HashMap<UdpKey, mpsc::Sender<Vec<u8>>>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let mut buf = vec![0u8; dev.mtu().max(2048) + 64];
    let mut cleanup = interval(Duration::from_secs(5));
    cleanup.tick().await;
    let mut tasks: JoinSet<()> = JoinSet::new();
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            _ = cleanup.tick() => {
                let now = Instant::now();
                let mut conns = tcp_conns.lock().await;
                let mut to_remove = Vec::new();
                for (k, st) in conns.iter() {
                    let g = st.inner.lock().await;
                    let idle_limit = if g.closed || g.fin_sent {
                        CLOSED_RETENTION
                    } else {
                        Duration::from_secs(300)
                    };
                    if now.duration_since(g.last_active) > idle_limit
                        || (g.closed_at.map(|t| now.duration_since(t) > CLOSED_RETENTION).unwrap_or(false))
                    {
                        to_remove.push(*k);
                    }
                }
                for k in to_remove {
                    conns.remove(&k);
                }
                let mut udps = udp_sessions.lock().await;
                udps.retain(|_, tx| !tx.is_closed());
            }
            res = dev.read_packet(&mut buf) => {
                let n = res?;
                if n == 0 {
                    continue;
                }
                if n > dev.mtu() {
                    continue;
                }
                let pkt = buf[..n].to_vec();
                let parsed = match parse_ip(pkt) {
                    Some(p) => p,
                    None => continue,
                };
                match parsed.proto {
                    6 => {
                        let dev_cl = dev.clone();
                        let engine_cl = engine.clone();
                        let conns = tcp_conns.clone();
                        let shutdown_cl = shutdown.clone();
                        tasks.spawn(async move {
                            if let Err(e) = handle_tcp_packet(dev_cl, engine_cl, conns, parsed, shutdown_cl).await {
                                tracing::debug!("tun tcp packet error: {}", e);
                            }
                        });
                    }
                    17 => {
                        let dev_cl = dev.clone();
                        let engine_cl = engine.clone();
                        let sessions = udp_sessions.clone();
                        let hijack_flag = hijack.intercept_port_53;
                        let extra = hijack.extra_targets.clone();
                        let shutdown_cl = shutdown.clone();
                        tasks.spawn(async move {
                            if let Err(e) = handle_udp_packet(dev_cl, engine_cl, sessions, parsed, hijack_flag, extra, shutdown_cl).await {
                                tracing::debug!("tun udp packet error: {}", e);
                            }
                        });
                    }
                    _ => {}
                }
            }
        }
    }
    // Stop and drain every datapath task so all TunDevice clones are dropped
    // before the engine asks the daemon to destroy the interface.
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    tcp_conns.lock().await.clear();
    udp_sessions.lock().await.clear();
    Ok(())
}

struct ParsedIp {
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    pkt: Vec<u8>,
    payload_off: usize,
    payload_len: usize,
}

impl ParsedIp {
    fn payload(&self) -> &[u8] {
        &self.pkt[self.payload_off..self.payload_off + self.payload_len]
    }
}

fn parse_ip(pkt: Vec<u8>) -> Option<ParsedIp> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = (pkt[0] & 0x0F) as usize * 4;
            if ihl < 20 || pkt.len() < ihl {
                return None;
            }
            if checksum(&pkt[..ihl]) != 0 {
                return None;
            }
            let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            if total_len < ihl || total_len > pkt.len() {
                return None;
            }
            let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
            if frag & 0xBFFF != 0 {
                // More-fragments flag or fragment offset: no reassembly.
                return None;
            }
            let proto = pkt[9];
            let src = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            Some(ParsedIp {
                src,
                dst,
                proto,
                pkt,
                payload_off: ihl,
                payload_len: total_len - ihl,
            })
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            if 40 + payload_len > pkt.len() {
                return None;
            }
            let mut proto = pkt[6];
            let mut offset = 40usize;
            let end = 40 + payload_len;
            // Skip hop-by-hop (0), routing (43) and destination-options (60).
            // Fragment headers (44) are dropped.
            let mut ext_count = 0;
            while matches!(proto, 0 | 43 | 44 | 60) {
                ext_count += 1;
                if ext_count > 8 || offset + 2 > end {
                    return None;
                }
                let next = pkt[offset];
                if proto == 44 {
                    return None;
                }
                let hdr_len = (pkt[offset + 1] as usize + 1) * 8;
                if hdr_len < 8 || offset + hdr_len > end {
                    return None;
                }
                offset += hdr_len;
                proto = next;
            }
            if proto != 6 && proto != 17 {
                return None;
            }
            let mut s = [0u8; 16];
            s.copy_from_slice(&pkt[8..24]);
            let mut d = [0u8; 16];
            d.copy_from_slice(&pkt[24..40]);
            Some(ParsedIp {
                src: IpAddr::V6(Ipv6Addr::from(s)),
                dst: IpAddr::V6(Ipv6Addr::from(d)),
                proto,
                pkt,
                payload_off: offset,
                payload_len: end - offset,
            })
        }
        _ => None,
    }
}

fn verify_transport_checksum(src: IpAddr, dst: IpAddr, proto: u8, seg: &[u8]) -> bool {
    if seg.len() < 8 {
        return false;
    }
    // IPv4 UDP checksum 0 means "not computed" and is valid.
    if proto == 17 && matches!(src, IpAddr::V4(_)) && seg[6] == 0 && seg[7] == 0 {
        return true;
    }
    transport_checksum(src, dst, proto, seg) == 0
}

fn parse_mss_option(options: &[u8]) -> Option<u16> {
    let mut i = 0;
    while i < options.len() {
        match options[i] {
            0 => break,
            1 => i += 1,
            kind => {
                if i + 1 >= options.len() {
                    break;
                }
                let len = options[i + 1] as usize;
                if len < 2 || i + len > options.len() {
                    break;
                }
                if kind == 2 && len == 4 {
                    let mss = u16::from_be_bytes([options[i + 2], options[i + 3]]);
                    return Some(mss);
                }
                i += len;
            }
        }
    }
    None
}

#[allow(clippy::collapsible_if, clippy::while_let_loop)]
async fn handle_tcp_packet(
    dev: TunDevice,
    engine: Arc<Engine>,
    conns: Arc<tokio::sync::Mutex<HashMap<TcpKey, Arc<TcpState>>>>,
    pkt: ParsedIp,
    _shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let seg = pkt.payload();
    if seg.len() < 20 {
        return Ok(());
    }
    if !verify_transport_checksum(pkt.src, pkt.dst, 6, seg) {
        return Ok(());
    }
    let sport = u16::from_be_bytes([seg[0], seg[1]]);
    let dport = u16::from_be_bytes([seg[2], seg[3]]);
    let seq = u32::from_be_bytes([seg[4], seg[5], seg[6], seg[7]]);
    let ack = u32::from_be_bytes([seg[8], seg[9], seg[10], seg[11]]);
    let data_off = ((seg[12] >> 4) as usize) * 4;
    if data_off < 20 || data_off > seg.len() {
        return Ok(());
    }
    let flags = seg[13];
    let window = u16::from_be_bytes([seg[14], seg[15]]) as u32;
    let payload = &seg[data_off..];
    let key = TcpKey {
        src: pkt.src,
        dst: pkt.dst,
        sport,
        dport,
    };
    let reverse = TcpKey {
        src: pkt.dst,
        dst: pkt.src,
        sport: dport,
        dport: sport,
    };

    if flags & TCP_RST != 0 {
        if let Some(st) = conns.lock().await.remove(&key) {
            let mut g = st.inner.lock().await;
            g.closed = true;
            g.closed_at = Some(Instant::now());
        }
        return Ok(());
    }

    if flags & TCP_SYN != 0 && flags & TCP_ACK == 0 {
        if let Some(existing) = conns.lock().await.get(&key).cloned() {
            let mut g = existing.inner.lock().await;
            if g.closed {
                let (sseq, cseq, mss, wnd) = (
                    g.server_seq,
                    g.client_next_seq,
                    g.mss,
                    recv_window(existing.tx.capacity()),
                );
                drop(g);
                send_tcp(
                    &dev,
                    pkt.dst,
                    dport,
                    pkt.src,
                    sport,
                    sseq,
                    cseq,
                    TCP_RST | TCP_ACK,
                    &[],
                    mss,
                    wnd,
                )
                .await?;
                return Ok(());
            }
            g.last_active = Instant::now();
            let isn = g.server_isn;
            let cseq = g.client_next_seq;
            let mss = g.syn_mss;
            let wnd = recv_window(existing.tx.capacity());
            drop(g);
            send_tcp(
                &dev,
                pkt.dst,
                dport,
                pkt.src,
                sport,
                isn,
                cseq,
                TCP_SYN | TCP_ACK,
                &[],
                mss,
                wnd,
            )
            .await?;
            return Ok(());
        }
        // Authorize the TUN destination through Core before opening anything;
        // fail closed when the helper is unavailable.
        if let Err(e) = engine.authorize_tun(Protocol::Tcp, pkt.dst, dport).await {
            tracing::debug!("tun tcp authorization denied: {}", e);
            send_tcp(
                &dev,
                pkt.dst,
                dport,
                pkt.src,
                sport,
                0,
                seq.wrapping_add(1),
                TCP_RST | TCP_ACK,
                &[],
                1460,
                0,
            )
            .await?;
            return Ok(());
        }
        let tunnel = match engine.open_tcp_ip(pkt.dst, dport).await {
            Ok(t) => t,
            Err(_) => {
                send_tcp(
                    &dev,
                    pkt.dst,
                    dport,
                    pkt.src,
                    sport,
                    0,
                    seq.wrapping_add(1),
                    TCP_RST | TCP_ACK,
                    &[],
                    1460,
                    0,
                )
                .await?;
                return Ok(());
            }
        };
        let server_isn: u32 = rand::random();
        let ip_hdr = if pkt.src.is_ipv6() { 60usize } else { 40usize };
        let our_mss: u16 = dev.mtu().saturating_sub(ip_hdr).clamp(536, 65495) as u16;
        let client_mss = parse_mss_option(&seg[20..data_off]);
        let send_mss = client_mss.unwrap_or(our_mss).clamp(536, our_mss);
        let (tx, rx) = mpsc::channel::<TunnelMsg>(1024);
        let now = Instant::now();
        let mut unacked = VecDeque::new();
        unacked.push_back(Unacked {
            seq: server_isn,
            flags: TCP_SYN | TCP_ACK,
            payload: Vec::new(),
            sent_at: now,
            retries: 0,
        });
        let state = Arc::new(TcpState {
            inner: tokio::sync::Mutex::new(TcpInner {
                client_next_seq: seq.wrapping_add(1),
                server_seq: server_isn.wrapping_add(1),
                server_isn,
                mss: send_mss,
                syn_mss: our_mss,
                peer_window: window.max(1),
                established: false,
                client_fin: false,
                fin_sent: false,
                fin_acked: false,
                fin_seq: None,
                remote_eof: false,
                closed: false,
                closed_at: None,
                unacked,
                pending_out: Vec::new(),
                ooo: BTreeMap::new(),
                last_active: now,
            }),
            tx,
        });
        conns.lock().await.insert(key, state.clone());
        let wnd = recv_window(state.tx.capacity());
        send_tcp(
            &dev,
            pkt.dst,
            dport,
            pkt.src,
            sport,
            server_isn,
            seq.wrapping_add(1),
            TCP_SYN | TCP_ACK,
            &[],
            our_mss,
            wnd,
        )
        .await?;
        let _ = send_mss;
        let dev_cl = dev.clone();
        let conns_cl = conns.clone();
        let state_cl = state.clone();
        tokio::spawn(async move {
            tunnel_pump(dev_cl, conns_cl, key, reverse, state_cl, tunnel, rx).await;
        });
        return Ok(());
    }

    let state = {
        let map = conns.lock().await;
        map.get(&key).cloned()
    };
    let Some(state) = state else {
        if flags & TCP_ACK != 0 {
            send_tcp(
                &dev,
                pkt.dst,
                dport,
                pkt.src,
                sport,
                ack,
                seq,
                TCP_RST,
                &[],
                1460,
                0,
            )
            .await?;
        }
        return Ok(());
    };

    let mut g = state.inner.lock().await;
    g.last_active = Instant::now();
    if g.closed {
        // Retain the closed state briefly so retransmitted client FINs are
        // ACKed instead of receiving a spurious RST.
        let (sseq, cseq, mss) = (g.server_seq, g.client_next_seq, g.mss);
        drop(g);
        if flags & (TCP_FIN | TCP_SYN) != 0 || !payload.is_empty() {
            send_tcp(
                &dev,
                pkt.dst,
                dport,
                pkt.src,
                sport,
                sseq,
                cseq,
                TCP_ACK,
                &[],
                mss,
                0,
            )
            .await?;
        }
        return Ok(());
    }
    if !g.established && flags & TCP_ACK == 0 {
        // Pre-handshake non-SYN garbage.
        let (sseq, cseq, mss) = (g.server_seq, g.client_next_seq, g.mss);
        drop(g);
        send_tcp(
            &dev,
            pkt.dst,
            dport,
            pkt.src,
            sport,
            sseq,
            cseq,
            TCP_RST | TCP_ACK,
            &[],
            mss,
            0,
        )
        .await?;
        return Ok(());
    }

    let mut ack_needed = false;
    let mut fin_to_remote = false;

    if flags & TCP_ACK != 0 {
        if seq_before(g.server_isn, ack) || ack == g.server_isn.wrapping_add(1) {
            // Remove fully acknowledged segments. Wrap-safe comparison only
            // accepts ACKs up to server_seq.
            if seq_before_eq(ack, g.server_seq) {
                while let Some(front) = g.unacked.front() {
                    let end = front.seq.wrapping_add(front.len());
                    if seq_before_eq(end, ack) {
                        let done = g.unacked.pop_front().unwrap();
                        if done.flags & TCP_SYN != 0 {
                            g.established = true;
                        }
                        if done.flags & TCP_FIN != 0 {
                            g.fin_acked = true;
                        }
                    } else {
                        break;
                    }
                }
            }
            g.peer_window = window;
        }
    }

    // Out-of-order reassembly into a contiguous byte stream.
    let mut incoming: Vec<u8> = Vec::new();
    let orig_end = seq.wrapping_add(payload.len() as u32);
    if !payload.is_empty() {
        let mut start = seq;
        let mut data = payload;
        if seq_before(start, g.client_next_seq) {
            let overlap = g.client_next_seq.wrapping_sub(start) as usize;
            if overlap >= data.len() {
                data = &[];
                start = g.client_next_seq;
            } else {
                data = &data[overlap..];
                start = g.client_next_seq;
            }
        }
        if !data.is_empty() {
            if start == g.client_next_seq {
                incoming.extend_from_slice(data);
                g.client_next_seq = g.client_next_seq.wrapping_add(data.len() as u32);
                // Drain any buffered contiguous segments.
                loop {
                    let Some(front_key) = g.ooo.keys().next().copied() else {
                        break;
                    };
                    if seq_before(g.client_next_seq, front_key) {
                        break;
                    }
                    let mut buf = g.ooo.remove(&front_key).unwrap();
                    if seq_before(front_key, g.client_next_seq) {
                        let overlap = g.client_next_seq.wrapping_sub(front_key) as usize;
                        if overlap >= buf.len() {
                            continue;
                        }
                        buf.drain(..overlap);
                    }
                    g.client_next_seq = g.client_next_seq.wrapping_add(buf.len() as u32);
                    incoming.extend_from_slice(&buf);
                }
            } else {
                let distance = start.wrapping_sub(g.client_next_seq) as usize;
                let ooo_size: usize = g.ooo.values().map(|v| v.len()).sum();
                if distance < MAX_OOO_BYTES && ooo_size + data.len() <= MAX_OOO_BYTES {
                    match g.ooo.get_mut(&start) {
                        Some(existing) => {
                            if data.len() > existing.len() {
                                *existing = data.to_vec();
                            }
                        }
                        None => {
                            g.ooo.insert(start, data.to_vec());
                        }
                    }
                }
            }
        }
        ack_needed = true;
    }
    if flags & TCP_FIN != 0 {
        let fin_at = orig_end;
        if seq_before_eq(fin_at, g.client_next_seq) {
            if fin_at == g.client_next_seq && !g.client_fin {
                g.client_next_seq = g.client_next_seq.wrapping_add(1);
                g.client_fin = true;
                fin_to_remote = true;
            }
            ack_needed = true;
        } else {
            g.fin_seq = Some(fin_at);
            ack_needed = true;
        }
    }
    // A previously buffered out-of-order FIN may have become contiguous.
    if let Some(fin_at) = g.fin_seq {
        if fin_at == g.client_next_seq && !g.client_fin {
            g.client_next_seq = g.client_next_seq.wrapping_add(1);
            g.client_fin = true;
            fin_to_remote = true;
            g.fin_seq = None;
            ack_needed = true;
        }
    }

    if !incoming.is_empty() {
        if state.tx.send(TunnelMsg::Data(incoming)).await.is_err() {
            g.closed = true;
            g.closed_at = Some(Instant::now());
            let (sseq, cseq, mss) = (g.server_seq, g.client_next_seq, g.mss);
            drop(g);
            send_tcp(
                &dev,
                pkt.dst,
                dport,
                pkt.src,
                sport,
                sseq,
                cseq,
                TCP_RST | TCP_ACK,
                &[],
                mss,
                0,
            )
            .await?;
            return Ok(());
        }
    }
    if fin_to_remote {
        let _ = state.tx.send(TunnelMsg::Fin).await;
    }

    // Flush pending remote->client data after a window update/ACK.
    if flags & TCP_ACK != 0 {
        let wnd = recv_window(state.tx.capacity());
        flush_out(&dev, &reverse, &mut g, wnd).await?;
    }
    if g.established && g.client_fin && g.fin_acked {
        g.closed = true;
        g.closed_at = Some(Instant::now());
    }
    if ack_needed {
        let wnd = recv_window(state.tx.capacity());
        let (sseq, cseq, mss) = (g.server_seq, g.client_next_seq, g.mss);
        drop(g);
        send_tcp(
            &dev,
            pkt.dst,
            dport,
            pkt.src,
            sport,
            sseq,
            cseq,
            TCP_ACK,
            &[],
            mss,
            wnd,
        )
        .await?;
    }
    Ok(())
}

/// Queue a FIN to the client once all pending output has been segmented.
async fn flush_out(
    dev: &TunDevice,
    reverse: &TcpKey,
    g: &mut TcpInner,
    recv_wnd: u16,
) -> Result<(), String> {
    while !g.pending_out.is_empty() && g.peer_window > 0 && g.unacked.len() < MAX_UNACKED {
        let take = g
            .pending_out
            .len()
            .min(g.mss as usize)
            .min(g.peer_window as usize);
        if take == 0 {
            break;
        }
        let data: Vec<u8> = g.pending_out.drain(..take).collect();
        let seq = g.server_seq;
        g.server_seq = g.server_seq.wrapping_add(take as u32);
        g.peer_window -= take as u32;
        g.unacked.push_back(Unacked {
            seq,
            flags: TCP_PSH | TCP_ACK,
            payload: data.clone(),
            sent_at: Instant::now(),
            retries: 0,
        });
        let ack = g.client_next_seq;
        let mss = g.mss;
        send_tcp(
            dev,
            reverse.src,
            reverse.sport,
            reverse.dst,
            reverse.dport,
            seq,
            ack,
            TCP_PSH | TCP_ACK,
            &data,
            mss,
            recv_wnd,
        )
        .await?;
    }
    if g.remote_eof && g.pending_out.is_empty() && !g.fin_sent && g.unacked.len() < MAX_UNACKED {
        g.fin_sent = true;
        let seq = g.server_seq;
        g.server_seq = g.server_seq.wrapping_add(1);
        g.unacked.push_back(Unacked {
            seq,
            flags: TCP_FIN | TCP_ACK,
            payload: Vec::new(),
            sent_at: Instant::now(),
            retries: 0,
        });
        let ack = g.client_next_seq;
        let mss = g.mss;
        send_tcp(
            dev,
            reverse.src,
            reverse.sport,
            reverse.dst,
            reverse.dport,
            seq,
            ack,
            TCP_FIN | TCP_ACK,
            &[],
            mss,
            recv_wnd,
        )
        .await?;
    }
    Ok(())
}

async fn tunnel_pump(
    dev: TunDevice,
    conns: Arc<tokio::sync::Mutex<HashMap<TcpKey, Arc<TcpState>>>>,
    key: TcpKey,
    reverse: TcpKey,
    state: Arc<TcpState>,
    tunnel: Box<dyn AsyncReadWrite>,
    mut rx: mpsc::Receiver<TunnelMsg>,
) {
    let (mut rr, mut rw) = tokio::io::split(BoxStream(Box::pin(tunnel)));
    let mut rbuf = vec![0u8; 16384];
    let mut write_open = true;
    let mut remote_eof = false;
    let mut tick = interval(RETRANSMIT_TICK);
    tick.tick().await;
    loop {
        let (closed, can_read, buffered) = {
            let g = state.inner.lock().await;
            (
                g.closed,
                g.pending_out.len() < MAX_PENDING_OUT,
                g.pending_out.len(),
            )
        };
        if closed {
            break;
        }
        if !can_read && !remote_eof {
            // Remote data is buffered up to the limit; wait briefly for ACKs
            // to open the peer window before reading more.
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(20)) => continue,
                maybe = rx.recv(), if write_open => {
                    match maybe {
                        Some(TunnelMsg::Data(data)) => {
                            if rw.write_all(&data).await.is_err() || rw.flush().await.is_err() {
                                break;
                            }
                        }
                        Some(TunnelMsg::Fin) | None => {
                            let _ = rw.shutdown().await;
                            write_open = false;
                        }
                    }
                }
            }
            let _ = buffered;
            continue;
        }
        tokio::select! {
            _ = tick.tick() => {
                let mut g = state.inner.lock().await;
                if g.closed {
                    break;
                }
                let now = Instant::now();
                let mut resend: Option<(u32, u8, Vec<u8>, u32, u16)> = None;
                let mut abort_with_rst = false;
                if let Some(u) = g.unacked.front_mut() {
                    let shift = u.retries.min(5) as u32;
                    let rto = Duration::from_millis(200).saturating_mul(1u32 << shift);
                    if now.duration_since(u.sent_at) >= rto {
                        if u.retries >= MAX_RETRIES {
                            abort_with_rst = true;
                        } else {
                            u.retries += 1;
                            u.sent_at = now;
                            let uflags = u.flags;
                            let useq = u.seq;
                            let payload = u.payload.clone();
                            let syn_mss = if uflags & TCP_SYN != 0 { g.syn_mss } else { g.mss };
                            let client_next_seq = g.client_next_seq;
                            resend = Some((useq, uflags, payload, client_next_seq, syn_mss));
                        }
                    }
                }
                if abort_with_rst {
                    let (sseq, cseq, mss) = (g.server_seq, g.client_next_seq, g.mss);
                    g.closed = true;
                    g.closed_at = Some(now);
                    drop(g);
                    let _ = send_tcp(&dev, reverse.src, reverse.sport, reverse.dst, reverse.dport, sseq, cseq, TCP_RST | TCP_ACK, &[], mss, 0).await;
                    break;
                }
                if let Some((s, f, p, a, mss)) = resend {
                    let wnd = recv_window(state.tx.capacity());
                    let _ = send_tcp(&dev, reverse.src, reverse.sport, reverse.dst, reverse.dport, s, a, f, &p, mss, wnd).await;
                }
            }
            msg = rx.recv(), if write_open => {
                match msg {
                    Some(TunnelMsg::Data(data)) => {
                        if rw.write_all(&data).await.is_err() || rw.flush().await.is_err() {
                            break;
                        }
                    }
                    Some(TunnelMsg::Fin) | None => {
                        let _ = rw.shutdown().await;
                        write_open = false;
                    }
                }
                {
                    let g = state.inner.lock().await;
                    if g.closed {
                        break;
                    }
                    // Window update ACK after draining the bounded channel.
                    let wnd = recv_window(state.tx.capacity());
                    let (sseq, cseq, mss) = (g.server_seq, g.client_next_seq, g.mss);
                    let _ = send_tcp(&dev, reverse.src, reverse.sport, reverse.dst, reverse.dport, sseq, cseq, TCP_ACK, &[], mss, wnd).await;
                }
            }
            res = rr.read(&mut rbuf), if !remote_eof && can_read => {
                match res {
                    Ok(0) => {
                        remote_eof = true;
                        let mut g = state.inner.lock().await;
                        g.remote_eof = true;
                        let wnd = recv_window(state.tx.capacity());
                        if let Err(e) = flush_out(&dev, &reverse, &mut g, wnd).await {
                            tracing::debug!("tun tcp fin send failed: {}", e);
                        }
                    }
                    Ok(n) => {
                        let mut g = state.inner.lock().await;
                        if g.closed {
                            break;
                        }
                        g.pending_out.extend_from_slice(&rbuf[..n]);
                        let wnd = recv_window(state.tx.capacity());
                        if let Err(e) = flush_out(&dev, &reverse, &mut g, wnd).await {
                            tracing::debug!("tun tcp data send failed: {}", e);
                        }
                    }
                    Err(_) => {
                        remote_eof = true;
                        let mut g = state.inner.lock().await;
                        g.remote_eof = true;
                        let wnd = recv_window(state.tx.capacity());
                        if let Err(e) = flush_out(&dev, &reverse, &mut g, wnd).await {
                            tracing::debug!("tun tcp fin send failed: {}", e);
                        }
                    }
                }
            }
        }
    }
    {
        let mut g = state.inner.lock().await;
        g.closed = true;
        if g.closed_at.is_none() {
            g.closed_at = Some(Instant::now());
        }
    }
    // Keep closed state map entry briefly for final ACK retransmissions; the
    // cleanup task removes it. Only remove immediately on RST-driven close.
    let g = state.inner.lock().await;
    let keep = g.established && (g.fin_sent || g.client_fin);
    drop(g);
    if !keep {
        conns.lock().await.remove(&key);
    }
}

async fn handle_udp_packet(
    dev: TunDevice,
    engine: Arc<Engine>,
    sessions: Arc<tokio::sync::Mutex<HashMap<UdpKey, mpsc::Sender<Vec<u8>>>>>,
    pkt: ParsedIp,
    hijack_53: bool,
    extra_targets: Vec<IpAddr>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let seg = pkt.payload();
    if seg.len() < 8 {
        return Ok(());
    }
    if !verify_transport_checksum(pkt.src, pkt.dst, 17, seg) {
        return Ok(());
    }
    let sport = u16::from_be_bytes([seg[0], seg[1]]);
    let dport = u16::from_be_bytes([seg[2], seg[3]]);
    let ulen = u16::from_be_bytes([seg[4], seg[5]]) as usize;
    if ulen < 8 || ulen > seg.len() {
        return Ok(());
    }
    let payload = &seg[8..ulen];
    if payload.is_empty() {
        return Ok(());
    }
    // Drop datagrams that cannot fit into the TUN MTU after encapsulation.
    let ip_hdr = if pkt.src.is_ipv6() { 40 } else { 20 };
    if ip_hdr + 8 + payload.len() > dev.mtu() {
        return Ok(());
    }
    let key = UdpKey {
        src: pkt.src,
        dst: pkt.dst,
        sport,
        dport,
    };

    if dport == 53 && (hijack_53 || extra_targets.contains(&pkt.dst)) {
        let owned = payload.to_vec();
        let eng = engine.clone();
        let resp = tokio::task::spawn_blocking(move || eng.dns_handle_raw(&owned))
            .await
            .ok()
            .flatten();
        if let Some(resp) = resp {
            let pkt_out = build_udp(&pkt.dst, dport, &pkt.src, sport, &resp)?;
            if pkt_out.len() <= dev.mtu() {
                dev.write_packet(&pkt_out).await?;
                engine.add_bytes_up(payload.len() as u64);
                engine.add_bytes_down(resp.len() as u64);
            }
        }
        return Ok(());
    }

    let existing = sessions.lock().await.get(&key).cloned();
    let sender = match existing {
        Some(tx) if !tx.is_closed() => tx,
        _ => {
            // TUN traffic has no per-app identity; nftables enforces the rule
            // before packets reach TUN and Core provides a fail-closed
            // destination allow check here.
            if let Err(e) = engine.authorize_tun(Protocol::Udp, pkt.dst, dport).await {
                tracing::debug!("tun udp authorization denied: {}", e);
                return Ok(());
            }
            let tunnel_res = engine.open_udp_ip(pkt.dst, dport).await;
            let tunnel = match tunnel_res {
                Ok(t) => t,
                Err(_) => return Ok(()),
            };
            let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
            let sessions_cl = sessions.clone();
            let dev_cl = dev.clone();
            let src_ip = pkt.src;
            let dst_ip = pkt.dst;
            let engine_cl = engine.clone();
            tokio::spawn(async move {
                udp_pump(
                    dev_cl,
                    engine_cl,
                    sessions_cl,
                    key,
                    src_ip,
                    dst_ip,
                    sport,
                    dport,
                    tunnel,
                    rx,
                    shutdown,
                )
                .await;
            });
            sessions.lock().await.insert(key, tx.clone());
            tx
        }
    };
    let _ = sender.send(payload.to_vec()).await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn udp_pump(
    dev: TunDevice,
    engine: Arc<Engine>,
    sessions: Arc<tokio::sync::Mutex<HashMap<UdpKey, mpsc::Sender<Vec<u8>>>>>,
    key: UdpKey,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    sport: u16,
    dport: u16,
    mut tunnel: Box<dyn UdpTunnel>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            // The idle timer is recreated on every packet event, so traffic
            // in either direction resets it.
            _ = tokio::time::sleep(Duration::from_secs(60)) => break,
            maybe = rx.recv() => {
                match maybe {
                    Some(data) => {
                        if tunnel.send(&data).await.is_err() {
                            break;
                        }
                        engine.add_bytes_up(data.len() as u64);
                    }
                    None => break,
                }
            }
            res = tunnel.recv() => {
                match res {
                    Ok(resp) => {
                        if let Ok(pkt) = build_udp(&dst_ip, dport, &src_ip, sport, &resp) {
                            if pkt.len() <= dev.mtu() && dev.write_packet(&pkt).await.is_ok() {
                                engine.add_bytes_down(resp.len() as u64);
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }
    sessions.lock().await.remove(&key);
}

// --- packet construction helpers ---

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn pseudo_header(src: IpAddr, dst: IpAddr, proto: u8, len: u16) -> Vec<u8> {
    let mut out = Vec::new();
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
            out.push(0);
            out.push(proto);
            out.extend_from_slice(&len.to_be_bytes());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
            out.extend_from_slice(&(len as u32).to_be_bytes());
            out.extend_from_slice(&[0, 0, 0, proto]);
        }
        _ => {}
    }
    out
}

fn transport_checksum(src: IpAddr, dst: IpAddr, proto: u8, seg: &[u8]) -> u16 {
    let mut data = pseudo_header(src, dst, proto, seg.len() as u16);
    data.extend_from_slice(seg);
    checksum(&data)
}

fn build_ip(src: IpAddr, dst: IpAddr, proto: u8, payload: &[u8]) -> Result<Vec<u8>, String> {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let total = 20 + payload.len();
            if total > 0xFFFF {
                return Err("IPv4 packet too large".into());
            }
            let mut p = vec![0u8; total];
            p[0] = 0x45;
            p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            p[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
            p[8] = 64;
            p[9] = proto;
            p[12..16].copy_from_slice(&s.octets());
            p[16..20].copy_from_slice(&d.octets());
            let hc = checksum(&p[..20]);
            p[10..12].copy_from_slice(&hc.to_be_bytes());
            p[20..].copy_from_slice(payload);
            Ok(p)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            if payload.len() > 0xFFFF {
                return Err("IPv6 packet too large".into());
            }
            let mut p = vec![0u8; 40 + payload.len()];
            p[0] = 0x60;
            p[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
            p[6] = proto;
            p[7] = 64;
            p[8..24].copy_from_slice(&s.octets());
            p[24..40].copy_from_slice(&d.octets());
            p[40..].copy_from_slice(payload);
            Ok(p)
        }
        _ => Err("mismatched address family".into()),
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_tcp(
    dev: &TunDevice,
    src: IpAddr,
    sport: u16,
    dst: IpAddr,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
    mss: u16,
    window: u16,
) -> Result<(), String> {
    let mut hdr_len = 20usize;
    let mut options = Vec::new();
    if flags & TCP_SYN != 0 {
        let m = mss.max(536);
        options.extend_from_slice(&[2, 4, (m >> 8) as u8, (m & 0xFF) as u8]);
        // Window scale and SACK-permitted are not advertised.
        hdr_len += options.len();
    }
    let ip_hdr = if src.is_ipv6() { 40 } else { 20 };
    if ip_hdr + hdr_len + payload.len() > dev.mtu() {
        return Ok(());
    }
    let mut seg = vec![0u8; hdr_len + payload.len()];
    seg[0..2].copy_from_slice(&sport.to_be_bytes());
    seg[2..4].copy_from_slice(&dport.to_be_bytes());
    seg[4..8].copy_from_slice(&seq.to_be_bytes());
    seg[8..12].copy_from_slice(&ack.to_be_bytes());
    seg[12] = ((hdr_len / 4) as u8) << 4;
    seg[13] = flags;
    seg[14..16].copy_from_slice(&window.to_be_bytes());
    seg[20..hdr_len].copy_from_slice(&options);
    seg[hdr_len..].copy_from_slice(payload);
    let csum = transport_checksum(src, dst, 6, &seg);
    seg[16..18].copy_from_slice(&csum.to_be_bytes());
    let pkt = build_ip(src, dst, 6, &seg)?;
    if pkt.len() > dev.mtu() {
        return Ok(());
    }
    dev.write_packet(&pkt).await
}

fn build_udp(
    src_ip: &IpAddr,
    sport: u16,
    dst_ip: &IpAddr,
    dport: u16,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let ulen = 8 + payload.len();
    if ulen > 0xFFFF {
        return Err("UDP datagram too large".into());
    }
    let mut seg = vec![0u8; ulen];
    seg[0..2].copy_from_slice(&sport.to_be_bytes());
    seg[2..4].copy_from_slice(&dport.to_be_bytes());
    seg[4..6].copy_from_slice(&(ulen as u16).to_be_bytes());
    seg[8..].copy_from_slice(payload);
    let csum = transport_checksum(*src_ip, *dst_ip, 17, &seg);
    let csum = if csum == 0 { 0xFFFF } else { csum };
    seg[6..8].copy_from_slice(&csum.to_be_bytes());
    build_ip(*src_ip, *dst_ip, 17, &seg)
}
