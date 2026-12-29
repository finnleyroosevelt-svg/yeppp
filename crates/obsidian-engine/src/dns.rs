//! DNS module: explicit-upstream resolver (no system resolver), TTL cache,
//! fake-IP pool, and local UDP/TCP DNS server. Upstream queries are blocking
//! socket operations executed only inside `spawn_blocking`, so they never
//! block tokio worker threads. Every upstream is an IP literal from the
//! profile; hostnames are never resolved through the system resolver.

use crate::config::{parse_ipv4_cidr, DnsConfig};
use crate::routing::domain_pattern_matches;
use obsidian_common::DnsInfo;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, UdpSocket as TokioUdpSocket};
use tokio::sync::Semaphore;

const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const CACHE_MAX_ENTRIES: usize = 4096;
const MAX_CLIENT_CONCURRENCY: usize = 64;

#[derive(Debug, Clone)]
pub struct DnsCacheEntry {
    pub ips: Vec<IpAddr>,
    pub expires: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum NsProto {
    Udp,
    Tcp,
}

#[derive(Debug, Clone)]
struct NameServer {
    addr: SocketAddr,
    proto: NsProto,
}

struct FakeIpPool {
    base: u32,
    prefix: u8,
    next_host: u32,
    max_host: u32,
    domain_to_ip: HashMap<String, Ipv4Addr>,
    ip_to_domain: HashMap<Ipv4Addr, String>,
    order: VecDeque<Ipv4Addr>,
}

impl FakeIpPool {
    fn new(range: &str) -> Result<Self, String> {
        let (base_ip, prefix) = parse_ipv4_cidr(range)?;
        if !(8..=30).contains(&prefix) {
            return Err(format!(
                "fake-ip-range prefix /{} is not supported (use /8../30)",
                prefix
            ));
        }
        let host_bits = 32 - prefix as u32;
        let max_host = (1u32 << host_bits).saturating_sub(2).max(1);
        Ok(Self {
            base: u32::from(base_ip),
            prefix,
            next_host: 1,
            max_host,
            domain_to_ip: HashMap::new(),
            ip_to_domain: HashMap::new(),
            order: VecDeque::new(),
        })
    }

    fn mask(&self) -> u32 {
        if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix)
        }
    }

    fn key(domain: &str) -> String {
        domain.trim_end_matches('.').to_ascii_lowercase()
    }

    fn evict_oldest(&mut self) {
        if let Some(old_ip) = self.order.pop_front() {
            if let Some(old_dom) = self.ip_to_domain.remove(&old_ip) {
                // Only remove the reverse domain if it still points at old_ip.
                if self.domain_to_ip.get(&old_dom) == Some(&old_ip) {
                    self.domain_to_ip.remove(&old_dom);
                }
            }
        }
    }

    fn allocate(&mut self, domain: &str) -> Ipv4Addr {
        let key = Self::key(domain);
        if let Some(ip) = self.domain_to_ip.get(&key) {
            return *ip;
        }
        // Make room when the pool is full (LRU order).
        let capacity = self.max_host.min(65535) as usize;
        while self.order.len() >= capacity {
            self.evict_oldest();
            if self.order.is_empty() {
                break;
            }
        }
        // Find a host id not currently mapped to another live domain. The pool
        // is bounded, so this loop terminates in at most max_host steps.
        let mut chosen = None;
        for _ in 0..self.max_host {
            let host = self.next_host.min(self.max_host).max(1);
            self.next_host = if host >= self.max_host { 1 } else { host + 1 };
            let raw = (self.base & self.mask()) | host;
            let ip = Ipv4Addr::from(raw);
            match self.ip_to_domain.get(&ip) {
                Some(existing) if existing != &key => continue,
                _ => {
                    chosen = Some(ip);
                    break;
                }
            }
        }
        let ip = match chosen {
            Some(ip) => ip,
            None => {
                self.evict_oldest();
                let host = self.next_host.min(self.max_host).max(1);
                self.next_host = if host >= self.max_host { 1 } else { host + 1 };
                Ipv4Addr::from((self.base & self.mask()) | host)
            }
        };
        if let Some(old_dom) = self.ip_to_domain.insert(ip, key.clone()) {
            if self.domain_to_ip.get(&old_dom) == Some(&ip) {
                self.domain_to_ip.remove(&old_dom);
            }
            if let Some(pos) = self.order.iter().position(|x| *x == ip) {
                self.order.remove(pos);
            }
        }
        self.domain_to_ip.insert(key, ip);
        self.order.push_back(ip);
        ip
    }

    fn reverse(&self, ip: Ipv4Addr) -> Option<String> {
        self.ip_to_domain.get(&ip).cloned()
    }
}

pub struct DnsResolver {
    pub config: DnsConfig,
    /// Real-IP cache only. Fake-IP mappings live in `fake_ip` and are never
    /// mistaken for usable routing destination addresses.
    cache: HashMap<String, DnsCacheEntry>,
    cache_order: VecDeque<String>,
    nameservers: Vec<NameServer>,
    fallback: Vec<NameServer>,
    fake_ip: Option<FakeIpPool>,
}

impl DnsResolver {
    pub fn new(config: DnsConfig) -> Self {
        let nameservers = parse_ns_list(&config.nameserver);
        // default-nameserver has no hostname bootstrap role because nameserver
        // entries must be IP literals. It is kept as an additional last-resort
        // fallback so the configured directive is honored, not ignored.
        let mut fallback = parse_ns_list(&config.fallback);
        for ns in parse_ns_list(&config.default_nameserver) {
            if !nameservers
                .iter()
                .any(|n| n.addr == ns.addr && n.proto == ns.proto)
                && !fallback
                    .iter()
                    .any(|n| n.addr == ns.addr && n.proto == ns.proto)
            {
                fallback.push(ns);
            }
        }
        let fake_ip = if config.enhanced_mode.as_deref() == Some("fake-ip") {
            Some(
                FakeIpPool::new(config.fake_ip_range.as_deref().unwrap_or("198.18.0.1/16"))
                    .unwrap_or_else(|_| {
                        FakeIpPool::new("198.18.0.1/16").expect("valid default fake-ip range")
                    }),
            )
        } else {
            None
        };
        Self {
            config,
            cache: HashMap::new(),
            cache_order: VecDeque::new(),
            nameservers,
            fallback,
            fake_ip,
        }
    }

    pub fn to_info(&self) -> DnsInfo {
        DnsInfo {
            enable: self.config.enable,
            listen: self.config.listen.clone(),
            enhanced_mode: self.config.enhanced_mode.clone(),
            nameservers: self.config.nameserver.clone(),
        }
    }

    pub fn is_fake_ip(&self) -> bool {
        self.fake_ip.is_some()
    }

    pub fn reverse_fake_ip(&self, ip: IpAddr) -> Option<String> {
        match (self.fake_ip.as_ref(), ip) {
            (Some(pool), IpAddr::V4(v4)) => pool.reverse(v4),
            _ => None,
        }
    }

    pub fn clear_cache(&mut self) {
        self.cache.clear();
        self.cache_order.clear();
    }

    pub fn cache_entries(&self) -> Vec<String> {
        self.cache
            .iter()
            .map(|(k, v)| {
                format!(
                    "{} -> {}",
                    k,
                    v.ips
                        .iter()
                        .map(|i| i.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            })
            .collect()
    }

    /// True when the domain must bypass fake-IP and use real resolution.
    pub fn fake_ip_filtered(&self, name: &str) -> bool {
        self.config
            .fake_ip_filter
            .iter()
            .any(|pattern| domain_pattern_matches(pattern, name))
    }

    /// Resolve a domain to real addresses using only configured nameservers.
    /// Fake-IP allocation never happens here; this is used for proxy servers,
    /// DIRECT outbound connections and IP-based routing decisions.
    pub fn resolve(&mut self, name: &str) -> Result<Vec<IpAddr>, String> {
        self.resolve_real(name)
    }

    /// Resolve a real IP for an infrastructure hostname (e.g. a proxy server),
    /// bypassing the fake-IP pool so servers are never mapped to fake addresses.
    pub fn resolve_real(&mut self, name: &str) -> Result<Vec<IpAddr>, String> {
        let key = name.trim_end_matches('.').to_ascii_lowercase();
        let now = Instant::now();
        if let Some(entry) = self.cache.get(&key) {
            if now < entry.expires {
                return Ok(entry.ips.clone());
            }
        }
        if self.nameservers.is_empty() && self.fallback.is_empty() {
            return Err("dns: no nameservers configured".into());
        }
        let mut ips: Vec<IpAddr> = Vec::new();
        let mut last_err = String::from("nameserver did not answer");
        let mut ttl = 60u32;
        let qtypes: &[u16] = if self.config.ipv6 { &[1, 28] } else { &[1] };
        let mut got_any_response = false;
        for qtype in qtypes {
            match self.query_with_fallback(&key, *qtype) {
                Ok((mut found, min_ttl)) => {
                    got_any_response = true;
                    if min_ttl > 0 {
                        ttl = ttl.min(min_ttl);
                    }
                    ips.append(&mut found);
                }
                Err(e) => last_err = e,
            }
        }
        let mut seen = HashSet::new();
        ips.retain(|ip| seen.insert(*ip));
        if !got_any_response {
            return Err(last_err);
        }
        let ttl = ttl.clamp(30, 3600);
        self.insert_cache(
            key,
            DnsCacheEntry {
                ips: ips.clone(),
                expires: Instant::now() + Duration::from_secs(ttl as u64),
            },
        );
        Ok(ips)
    }

    fn insert_cache(&mut self, key: String, entry: DnsCacheEntry) {
        let now = Instant::now();
        // Drop expired entries from the front occasionally and enforce a hard
        // upper bound so long-lived processes cannot grow without limit.
        while let Some(front) = self.cache_order.front() {
            if let Some(e) = self.cache.get(front) {
                if now >= e.expires || self.cache.len() >= CACHE_MAX_ENTRIES {
                    let old = self.cache_order.pop_front().unwrap();
                    self.cache.remove(&old);
                    continue;
                }
            } else {
                self.cache_order.pop_front();
                continue;
            }
            break;
        }
        if !self.cache.contains_key(&key) {
            while self.cache_order.len() >= CACHE_MAX_ENTRIES {
                if let Some(old) = self.cache_order.pop_front() {
                    self.cache.remove(&old);
                } else {
                    break;
                }
            }
            self.cache_order.push_back(key.clone());
        }
        self.cache.insert(key, entry);
    }

    fn query_with_fallback(&self, name: &str, qtype: u16) -> Result<(Vec<IpAddr>, u32), String> {
        let mut last_err = "no nameserver answered".to_string();
        for ns in self.nameservers.iter().chain(self.fallback.iter()) {
            match query_upstream(ns, name, qtype) {
                Ok(res) => return Ok((res.ips, res.ttl)),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    /// Handle a raw DNS request (UDP or TCP payload without length prefix).
    /// Returns `None` for malformed or non-query packets.
    pub fn handle_raw_query(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        let parsed = ParsedQuery::parse(req)?;
        if parsed.is_response || parsed.opcode != 0 || parsed.qclass != 1 {
            return Some(build_error_response(&parsed, 4)); // NOTIMP
        }
        match parsed.qtype {
            1 | 28 => {
                let bypass_fake = self.fake_ip_filtered(&parsed.name);
                if !bypass_fake {
                    if let Some(pool) = self.fake_ip.as_mut() {
                        if parsed.qtype == 1 {
                            let ip = pool.allocate(&parsed.name);
                            return Some(build_address_response(&parsed, &[IpAddr::V4(ip)], 1));
                        }
                        // Fake-IP mode never answers AAAA to avoid leaking an
                        // IPv6 path around the IPv4 fake mapping.
                        return Some(build_address_response(&parsed, &[], 1));
                    }
                }
                if parsed.qtype == 28 && !self.config.ipv6 {
                    return Some(build_address_response(&parsed, &[], 60));
                }
                match self.resolve_real(&parsed.name) {
                    Ok(ips) => {
                        let filtered: Vec<IpAddr> = ips
                            .into_iter()
                            .filter(|ip| {
                                if parsed.qtype == 1 {
                                    ip.is_ipv4()
                                } else {
                                    ip.is_ipv6()
                                }
                            })
                            .collect();
                        Some(build_address_response(&parsed, &filtered, 60))
                    }
                    Err(_) => Some(build_error_response(&parsed, 2)),
                }
            }
            _ => {
                // Forward other query types (MX/TXT/SRV/PTR...) without
                // rewriting, validating the response matches the question.
                for ns in self.nameservers.iter().chain(self.fallback.iter()) {
                    if let Ok(resp) = send_raw_query(ns, req) {
                        if validate_forwarded_response(req, &resp) {
                            return Some(resp);
                        }
                    }
                }
                Some(build_error_response(&parsed, 2))
            }
        }
    }
}

fn parse_ns_list(list: &[String]) -> Vec<NameServer> {
    let mut out = Vec::new();
    for ns in list {
        let (proto, raw) = if let Some(r) = ns.strip_prefix("tcp://") {
            (NsProto::Tcp, r)
        } else if let Some(r) = ns.strip_prefix("udp://") {
            (NsProto::Udp, r)
        } else {
            (NsProto::Udp, ns.as_str())
        };
        let raw = raw.trim();
        let addr = if let Ok(a) = raw.parse::<SocketAddr>() {
            Some(a)
        } else if let Ok(ip) = raw.parse::<IpAddr>() {
            Some(SocketAddr::new(ip, 53))
        } else {
            None
        };
        if let Some(addr) = addr {
            if !out
                .iter()
                .any(|n: &NameServer| n.addr == addr && n.proto == proto)
            {
                out.push(NameServer { addr, proto });
            }
        }
    }
    out
}

struct UpstreamAnswer {
    ips: Vec<IpAddr>,
    ttl: u32,
}

fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in name.trim_end_matches('.').split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 {
            continue;
        }
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

/// Decode a possibly-compressed DNS name starting at `pos`.
/// Returns the normalized lowercase name and the offset after the name in the
/// original message (after a compression pointer, that is the pointer's end).
fn decode_name(buf: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut next_pos: Option<usize> = None;
    let mut jumps = 0usize;
    let mut visited: HashSet<usize> = HashSet::new();
    loop {
        if pos >= buf.len() {
            return None;
        }
        let len = buf[pos];
        if len == 0 {
            let end = next_pos.unwrap_or(pos + 1);
            return Some((labels.join(".").to_ascii_lowercase(), end));
        }
        if len & 0xC0 == 0xC0 {
            if pos + 1 >= buf.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | buf[pos + 1] as usize;
            if next_pos.is_none() {
                next_pos = Some(pos + 2);
            }
            if ptr >= buf.len() || !visited.insert(ptr) {
                return None;
            }
            jumps += 1;
            if jumps > 64 {
                return None;
            }
            pos = ptr;
            continue;
        }
        if len & 0xC0 != 0 {
            return None;
        }
        let n = len as usize;
        if pos + 1 + n > buf.len() || n > 63 {
            return None;
        }
        let label = std::str::from_utf8(&buf[pos + 1..pos + 1 + n]).ok()?;
        if label.is_empty() {
            return None;
        }
        labels.push(label.to_string());
        if labels.len() > 128 {
            return None;
        }
        let advance = 1 + n;
        pos += advance;
        if pos > buf.len() {
            return None;
        }
    }
}

fn read_u16(buf: &[u8], pos: usize) -> Option<u16> {
    if pos + 2 > buf.len() {
        return None;
    }
    Some(u16::from_be_bytes([buf[pos], buf[pos + 1]]))
}

fn read_u32(buf: &[u8], pos: usize) -> Option<u32> {
    if pos + 4 > buf.len() {
        return None;
    }
    Some(u32::from_be_bytes([
        buf[pos],
        buf[pos + 1],
        buf[pos + 2],
        buf[pos + 3],
    ]))
}

fn parse_upstream_response(
    buf: &[u8],
    id: u16,
    query_name: &str,
    query_type: u16,
) -> Result<UpstreamAnswer, String> {
    if buf.len() < 12 {
        return Err("short dns response".into());
    }
    let rid = u16::from_be_bytes([buf[0], buf[1]]);
    if rid != id {
        return Err("dns response id mismatch".into());
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if flags & 0x8000 == 0 {
        return Err("dns response missing QR flag".into());
    }
    if (flags >> 11) & 0x0F != 0 {
        return Err("dns response opcode mismatch".into());
    }
    if flags & 0x0200 != 0 {
        return Err("dns response truncated".into());
    }
    let rcode = flags & 0x000F;
    if rcode == 3 {
        // NXDOMAIN: a definitive negative answer.
        return Ok(UpstreamAnswer {
            ips: Vec::new(),
            ttl: 30,
        });
    }
    if rcode != 0 {
        return Err(format!("dns upstream rcode {}", rcode));
    }
    let qd = read_u16(buf, 4).unwrap_or(0) as usize;
    let an = read_u16(buf, 6).unwrap_or(0) as usize;
    if qd != 1 {
        return Err("dns response must contain exactly one question".into());
    }
    let (resp_name, qend) = decode_name(buf, 12).ok_or("bad question name")?;
    if resp_name != query_name.trim_end_matches('.').to_ascii_lowercase() {
        return Err("dns response question name mismatch".into());
    }
    let resp_qtype = read_u16(buf, qend).ok_or("truncated question")?;
    let resp_qclass = read_u16(buf, qend + 2).ok_or("truncated question")?;
    if resp_qtype != query_type || resp_qclass != 1 {
        return Err("dns response question type/class mismatch".into());
    }
    let mut pos = qend + 4;
    if pos > buf.len() {
        return Err("truncated question".into());
    }
    let mut allowed: HashSet<String> = HashSet::new();
    allowed.insert(query_name.trim_end_matches('.').to_ascii_lowercase());
    let mut ips = Vec::new();
    let mut min_ttl = u32::MAX;
    for _ in 0..an {
        let (owner, after_owner) = decode_name(buf, pos).ok_or("bad answer name")?;
        pos = after_owner;
        if pos + 10 > buf.len() {
            return Err("truncated answer".into());
        }
        let rtype = read_u16(buf, pos).ok_or("truncated answer")?;
        let rclass = read_u16(buf, pos + 2).ok_or("truncated answer")?;
        let ttl = read_u32(buf, pos + 4).ok_or("truncated answer")?;
        let rdlen = read_u16(buf, pos + 8).ok_or("truncated answer")? as usize;
        let rdata_pos = pos + 10;
        if rdata_pos + rdlen > buf.len() {
            return Err("truncated rdata".into());
        }
        pos = rdata_pos + rdlen;
        if rclass != 1 {
            continue;
        }
        if rtype == 5 {
            if let Some((target, _)) = decode_name(buf, rdata_pos) {
                if allowed.contains(&owner) {
                    allowed.insert(target);
                }
            }
            continue;
        }
        if !allowed.contains(&owner) {
            // Ignore records for unrelated names (cache-poisoning resistance).
            continue;
        }
        if rtype == 1 && rdlen == 4 {
            ips.push(IpAddr::V4(Ipv4Addr::new(
                buf[rdata_pos],
                buf[rdata_pos + 1],
                buf[rdata_pos + 2],
                buf[rdata_pos + 3],
            )));
            min_ttl = min_ttl.min(ttl);
        } else if rtype == 28 && rdlen == 16 {
            let mut o = [0u8; 16];
            o.copy_from_slice(&buf[rdata_pos..rdata_pos + 16]);
            ips.push(IpAddr::V6(Ipv6Addr::from(o)));
            min_ttl = min_ttl.min(ttl);
        }
    }
    if min_ttl == u32::MAX {
        min_ttl = 60;
    }
    Ok(UpstreamAnswer { ips, ttl: min_ttl })
}

/// Validate that a forwarded response matches the request id/question before
/// returning it unchanged to the local client.
fn validate_forwarded_response(req: &[u8], resp: &[u8]) -> bool {
    let Some(q) = ParsedQuery::parse(req) else {
        return false;
    };
    if resp.len() < 12 || resp[0] != req[0] || resp[1] != req[1] {
        return false;
    }
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    if flags & 0x8000 == 0 || (flags >> 11) & 0x0F != 0 {
        return false;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    if qd != 1 {
        return false;
    }
    let Some((name, end)) = decode_name(resp, 12) else {
        return false;
    };
    if name != q.name {
        return false;
    }
    read_u16(resp, end) == Some(q.qtype) && read_u16(resp, end + 2) == Some(q.qclass)
}

fn send_raw_query(ns: &NameServer, query: &[u8]) -> Result<Vec<u8>, String> {
    if query.len() < 12 || query.len() > 4096 {
        return Err("dns query size out of range".into());
    }
    match ns.proto {
        NsProto::Udp => {
            let bind = if ns.addr.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let sock = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
            crate::transport::mark_socket_fd(std::os::unix::io::AsRawFd::as_raw_fd(&sock));
            sock.connect(ns.addr).map_err(|e| e.to_string())?;
            sock.set_read_timeout(Some(QUERY_TIMEOUT)).ok();
            sock.set_write_timeout(Some(QUERY_TIMEOUT)).ok();
            sock.send(query).map_err(|e| e.to_string())?;
            let mut buf = vec![0u8; 4096];
            let n = sock
                .recv(&mut buf)
                .map_err(|e| format!("dns query failed: {}", e))?;
            buf.truncate(n);
            if buf.len() >= 4 && buf[2] & 0x02 != 0 {
                return send_raw_query(
                    &NameServer {
                        addr: ns.addr,
                        proto: NsProto::Tcp,
                    },
                    query,
                );
            }
            Ok(buf)
        }
        NsProto::Tcp => {
            let mut stream =
                TcpStream::connect_timeout(&ns.addr, QUERY_TIMEOUT).map_err(|e| e.to_string())?;
            crate::transport::mark_socket_fd(std::os::unix::io::AsRawFd::as_raw_fd(&stream));
            stream.set_read_timeout(Some(QUERY_TIMEOUT)).ok();
            stream.set_write_timeout(Some(QUERY_TIMEOUT)).ok();
            let mut framed = Vec::with_capacity(2 + query.len());
            framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
            framed.extend_from_slice(query);
            stream.write_all(&framed).map_err(|e| e.to_string())?;
            stream.flush().map_err(|e| e.to_string())?;
            let mut lenbuf = [0u8; 2];
            stream.read_exact(&mut lenbuf).map_err(|e| e.to_string())?;
            let len = u16::from_be_bytes(lenbuf) as usize;
            if !(12..=4096).contains(&len) {
                return Err("dns tcp response size out of range".into());
            }
            let mut buf = vec![0u8; len];
            stream.read_exact(&mut buf).map_err(|e| e.to_string())?;
            Ok(buf)
        }
    }
}

fn query_upstream(ns: &NameServer, name: &str, qtype: u16) -> Result<UpstreamAnswer, String> {
    let id: u16 = rand::random();
    let query = build_query(id, name, qtype);
    let resp = send_raw_query(ns, &query)?;
    parse_upstream_response(&resp, id, name, qtype)
}

struct ParsedQuery {
    id: u16,
    flags: u16,
    is_response: bool,
    opcode: u8,
    name: String,
    qtype: u16,
    qclass: u16,
}

impl ParsedQuery {
    fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 12 {
            return None;
        }
        let id = u16::from_be_bytes([buf[0], buf[1]]);
        let flags = u16::from_be_bytes([buf[2], buf[3]]);
        let qd = u16::from_be_bytes([buf[4], buf[5]]);
        if qd != 1 {
            return None;
        }
        let is_response = flags & 0x8000 != 0;
        let opcode = ((flags >> 11) & 0x0F) as u8;
        let (name, mut pos) = decode_name(buf, 12)?;
        if name.is_empty() {
            return None;
        }
        let qtype = read_u16(buf, pos)?;
        let qclass = read_u16(buf, pos + 2)?;
        pos += 4;
        if pos > buf.len() {
            return None;
        }
        Some(Self {
            id,
            flags,
            is_response,
            opcode,
            name,
            qtype,
            qclass,
        })
    }
}

fn build_address_response(q: &ParsedQuery, ips: &[IpAddr], ttl: u32) -> Vec<u8> {
    let ips = if ips.len() > 64 { &ips[..64] } else { ips };
    let mut out = Vec::new();
    out.extend_from_slice(&q.id.to_be_bytes());
    let rd = q.flags & 0x0100;
    out.extend_from_slice(&(0x8000u16 | 0x0400 | 0x0080 | rd).to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(ips.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    let qbuf = build_query(q.id, &q.name, q.qtype);
    if qbuf.len() >= 12 {
        out.extend_from_slice(&qbuf[12..]);
    }
    for ip in ips {
        out.extend_from_slice(&[0xC0, 0x0C]);
        match ip {
            IpAddr::V4(v4) => {
                out.extend_from_slice(&1u16.to_be_bytes());
                out.extend_from_slice(&1u16.to_be_bytes());
                out.extend_from_slice(&ttl.to_be_bytes());
                out.extend_from_slice(&4u16.to_be_bytes());
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.extend_from_slice(&28u16.to_be_bytes());
                out.extend_from_slice(&1u16.to_be_bytes());
                out.extend_from_slice(&ttl.to_be_bytes());
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&v6.octets());
            }
        }
    }
    out
}

fn build_error_response(q: &ParsedQuery, rcode: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&q.id.to_be_bytes());
    let rd = q.flags & 0x0100;
    out.extend_from_slice(&(0x8000u16 | 0x0400 | 0x0080 | rd | (rcode & 0x0F)).to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    let qbuf = build_query(q.id, &q.name, q.qtype);
    if qbuf.len() >= 12 {
        out.extend_from_slice(&qbuf[12..]);
    }
    out
}

/// Bound local DNS sockets. Binding before spawning lets `apply_profile`
/// detect port conflicts synchronously and fail instead of silently running
/// without DNS.
pub struct DnsServer {
    listen: SocketAddr,
    udp: Arc<TokioUdpSocket>,
    tcp: TcpListener,
}

pub async fn bind(listen: SocketAddr) -> Result<DnsServer, String> {
    // Bind TCP first so an ephemeral port (port 0) is allocated once and the
    // UDP socket is bound to the same address/port for UDP and TCP clients.
    let tcp = TcpListener::bind(listen)
        .await
        .map_err(|e| format!("dns tcp bind {}: {}", listen, e))?;
    let actual = tcp
        .local_addr()
        .map_err(|e| format!("dns tcp local_addr {}: {}", listen, e))?;
    let udp = TokioUdpSocket::bind(actual)
        .await
        .map_err(|e| format!("dns udp bind {}: {}", actual, e))?;
    Ok(DnsServer {
        listen: actual,
        udp: Arc::new(udp),
        tcp,
    })
}

impl DnsServer {
    pub fn local_addr(&self) -> SocketAddr {
        self.listen
    }

    /// Run the bound UDP and TCP listeners until one of them fails.
    pub async fn run(
        self,
        resolver: Arc<Mutex<DnsResolver>>,
        queries: Arc<AtomicU64>,
    ) -> Result<(), String> {
        let sem = Arc::new(Semaphore::new(MAX_CLIENT_CONCURRENCY));
        let udp_task = {
            let resolver = resolver.clone();
            let queries = queries.clone();
            let udp = self.udp.clone();
            let sem = sem.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let (n, peer) = match udp.recv_from(&mut buf).await {
                        Ok(v) => v,
                        Err(_) => continue,
                    };
                    if !(12..=4096).contains(&n) {
                        continue;
                    }
                    let req = buf[..n].to_vec();
                    let Ok(permit) = sem.clone().try_acquire_owned() else {
                        // Drop under overload; clients retry.
                        continue;
                    };
                    let resolver = resolver.clone();
                    let queries = queries.clone();
                    let udp = udp.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        queries.fetch_add(1, Ordering::Relaxed);
                        let resp = tokio::task::spawn_blocking(move || match resolver.lock() {
                            Ok(mut guard) => guard.handle_raw_query(&req),
                            Err(_) => None,
                        })
                        .await
                        .ok()
                        .flatten();
                        if let Some(resp) = resp {
                            let _ = udp.send_to(&resp, peer).await;
                        }
                    });
                }
            })
        };
        let tcp_task = {
            let tcp = self.tcp;
            tokio::spawn(async move {
                loop {
                    let (mut stream, _) = match tcp.accept().await {
                        Ok(v) => v,
                        Err(_) => continue,
                    };
                    let Ok(permit) = sem.clone().try_acquire_owned() else {
                        continue;
                    };
                    let resolver = resolver.clone();
                    let queries = queries.clone();
                    tokio::spawn(async move {
                        use tokio::io::{AsyncReadExt, AsyncWriteExt};
                        let _permit = permit;
                        let mut lenbuf = [0u8; 2];
                        if stream.read_exact(&mut lenbuf).await.is_err() {
                            return;
                        }
                        let len = u16::from_be_bytes(lenbuf) as usize;
                        if !(12..=4096).contains(&len) {
                            return;
                        }
                        let mut req = vec![0u8; len];
                        if stream.read_exact(&mut req).await.is_err() {
                            return;
                        }
                        queries.fetch_add(1, Ordering::Relaxed);
                        let resp = tokio::task::spawn_blocking(move || match resolver.lock() {
                            Ok(mut guard) => guard.handle_raw_query(&req),
                            Err(_) => None,
                        })
                        .await
                        .ok()
                        .flatten();
                        if let Some(resp) = resp {
                            if resp.len() > 65535 {
                                return;
                            }
                            let mut framed = Vec::with_capacity(2 + resp.len());
                            framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                            framed.extend_from_slice(&resp);
                            let _ = stream.write_all(&framed).await;
                            let _ = stream.flush().await;
                        }
                    });
                }
            })
        };
        tokio::select! {
            r = udp_task => { let _ = r; Err("dns udp task stopped".to_string()) }
            r = tcp_task => { let _ = r; Err("dns tcp task stopped".to_string()) }
        }
    }
}

/// Start local DNS server on UDP and TCP at the same address.
pub async fn serve(
    listen: SocketAddr,
    resolver: Arc<Mutex<DnsResolver>>,
    queries: Arc<AtomicU64>,
) -> Result<(), String> {
    let server = bind(listen).await?;
    server.run(resolver, queries).await
}
