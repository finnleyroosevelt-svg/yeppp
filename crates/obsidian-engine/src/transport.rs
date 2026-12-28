//! Transport helpers. Supported: plain TCP and TLS over TCP (rustls).
//! WebSocket, gRPC, HTTP/2 and REALITY are explicitly unsupported and rejected
//! during profile validation in config::normalize.
//!
//! Outbound sockets attempt SO_MARK 0x2022 for TUN loop prevention, but the
//! unprivileged engine cannot set it (needs CAP_NET_ADMIN/CAP_NET_RAW); the
//! daemon helper installs a routing rule excluding the service euid (and
//! fwmark 0x2022) from the TUN table. The mark is never identity proof.
//! Hostnames are resolved through the engine's configured DNS resolver, never
//! the system resolver when DNS is configured.

use crate::config::ProxyDef;
use crate::dns::DnsResolver;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::io::AsRawFd;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::net::{TcpStream, UdpSocket};

pub const ENGINE_FWMARK: u32 = 0x2022;

static GLOBAL_RESOLVER: OnceLock<Arc<Mutex<DnsResolver>>> = OnceLock::new();

pub fn set_global_resolver(r: Arc<Mutex<DnsResolver>>) {
    let _ = GLOBAL_RESOLVER.set(r);
}

/// Set SO_MARK on an existing socket fd (best-effort; loop prevention).
pub fn mark_socket_fd(fd: std::os::unix::io::RawFd) {
    let mark: libc::c_uint = ENGINE_FWMARK;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        );
    }
}

fn resolve_host(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    if let Some(resolver) = GLOBAL_RESOLVER.get() {
        let mut guard = resolver.lock().unwrap();
        if guard.config.enable || !guard.config.nameserver.is_empty() {
            let ips = guard.resolve_real(host)?;
            if ips.is_empty() {
                return Err(format!("dns returned no address for {}", host));
            }
            return Ok(ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect());
        }
    }
    // Only used when DNS is not configured at all.
    let addrs: Vec<SocketAddr> = std::net::ToSocketAddrs::to_socket_addrs(&(host, port))
        .map_err(|e| format!("resolve {}: {}", host, e))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("resolve {}: no address", host));
    }
    Ok(addrs)
}

pub fn resolve_host_port(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    resolve_host(host, port)
}

/// Async wrapper: configured-DNS resolution performs blocking socket I/O and
/// must run on a blocking thread, never on a tokio worker.
async fn resolve_host_async(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let host_owned = host.to_string();
    tokio::task::spawn_blocking(move || resolve_host(&host_owned, port))
        .await
        .map_err(|e| format!("resolve task: {}", e))?
}

async fn connect_addr(addr: SocketAddr) -> Result<TcpStream, String> {
    let domain = if addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
        .map_err(|e| e.to_string())?;
    sock.set_nonblocking(true).map_err(|e| e.to_string())?;
    sock.set_nodelay(true).ok();
    mark_socket_fd(sock.as_raw_fd());
    match sock.connect(&addr.into()) {
        Ok(()) => {}
        Err(e)
            if e.raw_os_error() == Some(libc::EINPROGRESS)
                || e.kind() == std::io::ErrorKind::WouldBlock => {}
        Err(e) => return Err(format!("connect {}: {}", addr, e)),
    }
    let std_stream: std::net::TcpStream = sock.into();
    let stream = TcpStream::from_std(std_stream).map_err(|e| e.to_string())?;
    stream.writable().await.map_err(|e| e.to_string())?;
    // Check for asynchronous connect failure.
    if let Some(err) = stream.take_error().map_err(|e| e.to_string())? {
        return Err(format!("connect {}: {}", addr, err));
    }
    Ok(stream)
}

pub async fn connect_tcp(host: &str, port: u16) -> Result<TcpStream, String> {
    let addrs = resolve_host_async(host, port).await?;
    let mut last = String::new();
    for addr in addrs {
        match tokio::time::timeout(Duration::from_secs(10), connect_addr(addr)).await {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) => last = e,
            Err(_) => last = format!("connect {} timed out", addr),
        }
    }
    Err(last)
}

/// Create a UDP socket bound to an ephemeral port, marked for loop prevention,
/// and connected to `host:port` (host resolved via configured DNS).
pub async fn udp_socket_connected(host: &str, port: u16) -> Result<UdpSocket, String> {
    let addrs = resolve_host_async(host, port).await?;
    let mut last = String::new();
    for addr in addrs {
        let domain = if addr.is_ipv6() {
            socket2::Domain::IPV6
        } else {
            socket2::Domain::IPV4
        };
        let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))
            .map_err(|e| e.to_string())?;
        sock.set_nonblocking(true).map_err(|e| e.to_string())?;
        mark_socket_fd(sock.as_raw_fd());
        let local: SocketAddr = if addr.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        sock.bind(&local.into()).map_err(|e| e.to_string())?;
        sock.connect(&addr.into()).map_err(|e| e.to_string())?;
        let std_sock: std::net::UdpSocket = sock.into();
        match UdpSocket::from_std(std_sock) {
            Ok(s) => return Ok(s),
            Err(e) => last = e.to_string(),
        }
    }
    Err(last)
}

#[allow(deprecated)]
fn tls_client_config(skip_cert_verify: bool) -> Result<rustls::ClientConfig, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?;
    if skip_cert_verify {
        Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier::new()))
            .with_no_client_auth())
    } else {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Ok(builder
            .with_root_certificates(root_store)
            .with_no_client_auth())
    }
}

fn tls_server_name(sni: &str) -> Result<rustls::pki_types::ServerName<'static>, String> {
    let trimmed = sni.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return Ok(rustls::pki_types::ServerName::IpAddress(
            rustls::pki_types::IpAddr::from(ip),
        ));
    }
    rustls::pki_types::ServerName::try_from(trimmed.to_string())
        .map_err(|e| format!("invalid TLS server name {}: {}", sni, e))
}

/// TLS wrapper using rustls. Certificate verification is enabled by default.
/// `skip_cert_verify` disables verification ONLY when explicitly configured.
pub async fn tls_connect(
    host: &str,
    port: u16,
    server_name: Option<&str>,
    skip_cert_verify: bool,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let config = tls_client_config(skip_cert_verify)?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = connect_tcp(host, port).await?;
    let sni = server_name.unwrap_or(host);
    let domain = tls_server_name(sni)?;
    connector
        .connect(domain, tcp)
        .await
        .map_err(|e| e.to_string())
}

/// Wrap an already-established stream (for example a stream through a proxy
/// tunnel) in TLS. Used for HTTPS health-check URLs.
pub async fn tls_wrap(
    stream: Box<dyn crate::proxy::AsyncReadWrite>,
    sni: &str,
    skip_cert_verify: bool,
) -> Result<Box<dyn crate::proxy::AsyncReadWrite>, String> {
    let config = tls_client_config(skip_cert_verify)?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let domain = tls_server_name(sni)?;
    let tls = connector
        .connect(domain, stream)
        .await
        .map_err(|e| e.to_string())?;
    Ok(Box::new(tls))
}

/// Connect to the configured proxy server using the supported transport.
pub async fn connect_proxy(
    def: &ProxyDef,
) -> Result<Box<dyn crate::proxy::AsyncReadWrite>, String> {
    let network = def.network.as_deref().unwrap_or("tcp").to_ascii_lowercase();
    if network != "tcp" {
        return Err(format!("unsupported transport network {}", network));
    }
    if def.ws_opts.is_some() || def.grpc_opts.is_some() || def.reality_opts.is_some() {
        return Err("unsupported transport options".to_string());
    }
    if def.tls {
        let tls = tls_connect(
            &def.server,
            def.port,
            def.server_name.as_deref(),
            def.skip_cert_verify,
        )
        .await?;
        Ok(Box::new(tls))
    } else {
        let tcp = connect_tcp(&def.server, def.port).await?;
        Ok(Box::new(tcp))
    }
}

/// Certificate verifier used only for the explicit skip-cert-verify option.
#[derive(Debug)]
struct NoVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl NoVerifier {
    #[allow(deprecated)]
    fn new() -> Self {
        Self {
            provider: Arc::new(rustls::crypto::ring::default_provider()),
        }
    }
}

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
