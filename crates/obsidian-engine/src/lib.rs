//! Obsidian native networking engine.
//!
//! Original implementation. No external proxy executable or third-party proxy runtime.

pub mod config;
pub mod dns;
pub mod engine;
pub mod group;
pub mod helper_client;
pub mod inbound;
pub mod netstack;
pub mod profile;
pub mod provider;
pub mod proxy;
pub mod routing;
pub mod selection;
pub mod subscription;
pub mod transport;
pub mod tun;

pub use engine::Engine;
pub use profile::{Profile, ProfileManager};

pub const ENGINE_VERSION: &str = "0.1.0";

/// Runtime log filter reload. The engine process calls `init()` once; profile
/// `log-level` is applied through `set_level` without restarting the process.
pub mod logging {
    use std::sync::OnceLock;
    use tracing_subscriber::filter::EnvFilter;
    use tracing_subscriber::prelude::*;
    use tracing_subscriber::reload;
    use tracing_subscriber::Registry;

    static HANDLE: OnceLock<reload::Handle<EnvFilter, Registry>> = OnceLock::new();

    pub fn init() {
        let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
        let (layer, handle) = reload::Layer::new(filter);
        let _ = tracing_subscriber::registry()
            .with(layer)
            .with(tracing_subscriber::fmt::layer())
            .try_init();
        let _ = HANDLE.set(handle);
    }

    pub fn set_level(level: &str) -> Result<(), String> {
        let mapped = match level.to_ascii_lowercase().as_str() {
            "silent" => "off",
            "warn" | "warning" => "warn",
            "trace" | "debug" | "info" | "error" => level,
            other => return Err(format!("unsupported log level: {}", other)),
        };
        if let Some(handle) = HANDLE.get() {
            handle
                .reload(EnvFilter::new(mapped))
                .map_err(|e| format!("log level reload failed: {}", e))?;
        }
        Ok(())
    }
}

/// Honest compatibility matrix returned by the engine diagnostics API.
pub fn compatibility_matrix() -> Vec<obsidian_common::FeatureSupport> {
    use obsidian_common::FeatureSupport;
    fn f(category: &str, feature: &str, status: &str, note: &str) -> FeatureSupport {
        FeatureSupport {
            category: category.to_string(),
            feature: feature.to_string(),
            status: status.to_string(),
            note: note.to_string(),
        }
    }
    vec![
        f("protocol", "VMess AEAD (TCP, UDP packet framing)", "partial",
          "AEAD header and chunk body implemented (AES-128-GCM, ChaCha20-Poly1305); rejects alterId>0, non-zero response commands, and frames > 16384 bytes; no MD5 legacy auth, mux, masking or padding; not runtime-verified"),
        f("protocol", "VLESS (TCP, UDP)", "partial",
          "Plaintext VLESS header with TCP/UDP commands and response validation; non-empty response addons and flow/Vision are rejected; not runtime-verified"),
        f("protocol", "Shadowsocks AEAD (TCP, UDP)", "partial",
          "Classic AEAD ciphers aes-128-gcm, aes-256-gcm, chacha20-ietf-poly1305, xchacha20-ietf-poly1305; UDP responses require the SIP004 address header; no SIP003 plugins, no SS2022; not runtime-verified"),
        f("protocol", "Direct outbound", "full", "TCP and UDP direct forwarding"),
        f("transport", "TCP", "full", "Direct TCP transport"),
        f("transport", "TLS (rustls, SNI, optional skip-cert-verify)", "partial",
          "Certificate verification enabled by default; skip-cert-verify disables it explicitly; IP server names supported; not runtime-verified"),
        f("transport", "WebSocket", "unsupported", "Import is rejected with an explicit error"),
        f("transport", "gRPC", "unsupported", "Import is rejected with an explicit error"),
        f("transport", "HTTP/2 (h2)", "unsupported", "Import is rejected with an explicit error"),
        f("transport", "REALITY", "unsupported", "Import is rejected with an explicit error"),
        f("transport", "Vision flow", "unsupported", "Non-empty flow is rejected with an explicit error"),
        f("profiles", "YAML import/export/validation", "full",
          "Strict parser rejects unknown or unsupported directives; original YAML preserved; profile log-level applied through runtime filter reload"),
        f("profiles", "Multiple profiles and activation", "full", "Persisted per profile; atomic writes with rollback on failure"),
        f("profiles", "Subscription import and update", "partial",
          "HTTP(S) Clash YAML fetch with SSRF checks (public-IP-only, pinned DNS, validated redirects) and size controls; transactional replace; base64/URI subscription formats unsupported"),
        f("profiles", "Proxy providers", "partial",
          "HTTP/file YAML provider fetch, regex filter, transactional cache, duplicate-name rejection, periodic refresh and health-check probing; URL-test targeting provider proxies shares the group scheduler; not runtime-verified"),
        f("groups", "select", "full", "Manual selection via IPC"),
        f("groups", "url-test", "partial", "Latency measured through the real tunneled HTTP(S) request; interval/tolerance honored; not runtime-verified"),
        f("groups", "fallback", "full", "First healthy proxy in declared order"),
        f("groups", "load-balance", "partial", "Per-connection round-robin across healthy proxies; not runtime-verified"),
        f("routing", "DOMAIN/DOMAIN-SUFFIX/DOMAIN-KEYWORD/DOMAIN-REGEX", "full", "Ordered matching with correct semantics"),
        f("routing", "IP-CIDR/IP-CIDR6", "full", "IPv4 and IPv6 prefix matching with multi-address evaluation"),
        f("routing", "SRC-PORT/DST-PORT", "full", "Port matching"),
        f("routing", "RULE-SET", "partial", "Local/HTTP rule-provider loading (classical/domain/ipcidr) with Clash wildcard domain semantics and periodic refresh; no GEO databases"),
        f("routing", "MATCH", "full", "Terminal fallback rule"),
        f("routing", "GEOIP/GEOSITE", "unsupported", "Rejected explicitly; no geo database"),
        f("routing", "PROCESS-NAME", "partial", "Matches when the local process can be identified; TUN traffic has no per-app identity"),
        f("dns", "Routing-aware forwarding and cache", "partial",
          "Explicit IP-literal upstream nameservers (UDP/TCP fallback, default-nameserver fallback), TTL-bounded real-IP cache with eviction, IPv4/IPv6, local UDP/TCP DNS listener bound before activation with bounded concurrency and shutdown, strict response ID/QR/opcode/question/CNAME-owner validation; DNS over proxy not implemented"),
        f("dns", "fake-IP", "partial", "Fake-IP pool with wraparound/LRU eviction and reverse mapping; fake-ip-filter bypass (domain/wildcard entries only); AAAA returns NODATA in fake-IP mode; not runtime-verified"),
        f("tun", "TUN interface via daemon privilege delegation", "partial",
          "Daemon creates TUN/fd and routes; engine runs without CAP_NET_ADMIN; loop prevention uses uidrange/fwmark routing rules (unprivileged engine cannot set SO_MARK); graceful shutdown drains datapath tasks before destroy; not runtime-verified"),
        f("tun", "TCP/UDP packet forwarding", "partial",
          "Userspace IPv4/IPv6 checksum validation, TCP connection state with retransmission/window/out-of-order reassembly/half-close, Core authorize-tun check, UDP forwarding with idle reset and MTU enforcement; IPv4/IPv6 fragments dropped, no IP fragmentation; not runtime-verified"),
        f("security", "Inbound authorization via Core", "partial",
          "Local inbound asks daemon Core before forwarding via the SO_PEERCRED helper, including kernel socket-table verification; SOCKS5 UDP source pinning; fails closed when helper is unavailable; not runtime-verified"),
        f("security", "Firewalld integration", "partial",
          "Firewalld state is observed in diagnostics only; reloads are not auto-reconciled"),
    ]
}
