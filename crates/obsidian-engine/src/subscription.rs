//! Hardened remote subscription fetch.
//! Only HTTP(S) Clash YAML subscriptions are supported. Redirects are limited
//! and validated on every hop. Hostnames are resolved once, every resolved
//! address is checked to be globally routable, and the connection is pinned to
//! a validated address, so DNS rebinding cannot redirect the fetch to
//! loopback, private, link-local or other special-purpose addresses. Response
//! size is capped and updates are transactional in ProfileManager.

use crate::profile::ProfileManager;
use reqwest::redirect::Policy;
use reqwest::{Client, Url};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::time::Duration;

const MAX_SUBSCRIPTION_BYTES: usize = 10 * 1024 * 1024;
const MAX_REDIRECTS: usize = 3;

/// True only for globally routable unicast addresses. Everything else
/// (loopback, private, CGNAT, link-local, broadcast, multicast, documentation,
/// benchmark, reserved, IPv4-mapped non-global IPv6) is refused as an SSRF
/// target.
pub fn is_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_global_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_global_v4(mapped);
            }
            let seg = v6.segments();
            // ::/128 unspecified and ::1/128 loopback
            if v6 == Ipv6Addr::UNSPECIFIED || v6 == Ipv6Addr::LOCALHOST {
                return false;
            }
            // ::ffff:0:0/96 handled above; IPv4-compatible ::/96 is deprecated.
            if seg[0] == 0
                && seg[1] == 0
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
            {
                return false;
            }
            // 100::/64 discard-only
            if seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 {
                return false;
            }
            // 2001:db8::/32 documentation
            if seg[0] == 0x2001 && seg[1] == 0x0db8 {
                return false;
            }
            // fc00::/7 unique local
            if seg[0] & 0xfe00 == 0xfc00 {
                return false;
            }
            // fe80::/10 link-local
            if seg[0] & 0xffc0 == 0xfe80 {
                return false;
            }
            // ff00::/8 multicast
            if seg[0] & 0xff00 == 0xff00 {
                return false;
            }
            true
        }
    }
}

fn is_global_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let a = o[0];
    let b = o[1];
    let c = o[2];
    if a == 0 || a == 10 || a == 127 || a >= 224 || a == 255 {
        return false;
    }
    if a == 100 && (64..=127).contains(&b) {
        return false; // 100.64.0.0/10 shared address space
    }
    if a == 169 && b == 254 {
        return false; // link-local
    }
    if a == 172 && (16..=31).contains(&b) {
        return false; // private
    }
    if a == 192 && b == 168 {
        return false; // private
    }
    if a == 192 && b == 0 && (c == 0 || c == 2) {
        return false; // IETF protocol assignments / TEST-NET-1
    }
    if a == 198 && (b == 18 || b == 19) {
        return false; // benchmarking
    }
    if a == 198 && b == 51 && c == 100 {
        return false; // TEST-NET-2
    }
    if a == 203 && b == 0 && c == 113 {
        return false; // TEST-NET-3
    }
    if a == 192 && b == 0 && c == 2 {
        return false;
    }
    true
}

fn host_is_forbidden(host: &str) -> bool {
    let h = host
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    if h.is_empty()
        || h == "localhost"
        || h.ends_with(".localhost")
        || h == "localhost.localdomain"
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".home.arpa")
    {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return !is_global_ip(ip);
    }
    false
}

fn validate_url(parsed: &Url) -> Result<String, String> {
    match parsed.scheme() {
        "http" | "https" => {}
        other => return Err(format!("invalid subscription scheme {}", other)),
    }
    if parsed.port() == Some(0) {
        return Err("invalid subscription port 0".into());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "subscription url has no host".to_string())?;
    if host_is_forbidden(host) {
        return Err(format!("refusing forbidden subscription target {}", host));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("subscription url with embedded credentials is not supported".into());
    }
    Ok(host.to_string())
}

fn resolve_public(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !is_global_ip(ip) {
            return Err(format!("refusing forbidden subscription address {}", ip));
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let resolved: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve subscription host {}: {}", host, e))?
        .collect();
    if resolved.is_empty() {
        return Err(format!("resolve subscription host {}: no address", host));
    }
    let public: Vec<SocketAddr> = resolved
        .into_iter()
        .filter(|a| is_global_ip(a.ip()))
        .collect();
    if public.is_empty() {
        return Err(format!(
            "refusing subscription host {}: all resolved addresses are non-global",
            host
        ));
    }
    Ok(public)
}

/// Fetch a subscription document with SSRF and resource limits.
pub async fn fetch_subscription(url: &str) -> Result<String, String> {
    let mut current = Url::parse(url).map_err(|e| format!("invalid subscription url: {}", e))?;
    for hop in 0..=MAX_REDIRECTS {
        let host = validate_url(&current)?;
        let port = current
            .port_or_known_default()
            .ok_or_else(|| "subscription url has no port".to_string())?;
        let host_cl = host.clone();
        let addrs = tokio::task::spawn_blocking(move || resolve_public(&host_cl, port))
            .await
            .map_err(|e| format!("resolve task: {}", e))??;
        let is_literal = host.parse::<IpAddr>().is_ok();
        let mut last_err = String::new();
        let mut response = None;
        for addr in addrs {
            let builder = Client::builder()
                .timeout(Duration::from_secs(30))
                .connect_timeout(Duration::from_secs(10))
                .redirect(Policy::none())
                .user_agent("obsidian-engine/0.1");
            let builder = if is_literal {
                builder
            } else {
                builder.resolve(&host, addr)
            };
            let client = match builder.build() {
                Ok(c) => c,
                Err(e) => {
                    last_err = e.to_string();
                    continue;
                }
            };
            match client.get(current.clone()).send().await {
                Ok(r) => {
                    response = Some(r);
                    break;
                }
                Err(e) => last_err = e.to_string(),
            }
        }
        let mut resp = response.ok_or_else(|| {
            if last_err.is_empty() {
                "subscription fetch failed".to_string()
            } else {
                last_err
            }
        })?;

        if resp.status().is_redirection() {
            if hop == MAX_REDIRECTS {
                return Err("too many redirects".into());
            }
            let location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| "redirect without valid Location".to_string())?;
            let next = current
                .join(location)
                .map_err(|e| format!("invalid redirect url: {}", e))?;
            validate_url(&next)?;
            current = next;
            continue;
        }
        if !resp.status().is_success() {
            return Err(format!("http status {}", resp.status()));
        }
        if let Some(len) = resp.content_length() {
            if len as usize > MAX_SUBSCRIPTION_BYTES {
                return Err("subscription too large".into());
            }
        }
        let mut bytes: Vec<u8> = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
            if bytes.len() + chunk.len() > MAX_SUBSCRIPTION_BYTES {
                return Err("subscription too large".into());
            }
            bytes.extend_from_slice(&chunk);
        }
        return String::from_utf8(bytes).map_err(|_| "subscription is not valid UTF-8".to_string());
    }
    Err("too many redirects".into())
}

/// Fetch and transactionally update a profile from its stored subscription URL.
pub async fn update_profile_from_url(
    pm: &mut ProfileManager,
    id: &str,
    url: &str,
) -> Result<(), String> {
    let yaml = fetch_subscription(url).await?;
    pm.update_from_yaml(id, &yaml)
}
