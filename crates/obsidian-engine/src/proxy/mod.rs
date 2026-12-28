use crate::config::ProxyDef;
use async_trait::async_trait;
use obsidian_common::ProxyInfo;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

#[derive(Debug, Clone)]
pub struct ProxyNode {
    pub name: String,
    pub def: ProxyDef,
    pub latency_ms: Option<u64>,
    pub healthy: bool,
}

impl ProxyNode {
    pub fn from_def(def: ProxyDef) -> Self {
        Self {
            name: def.name.clone(),
            def,
            latency_ms: None,
            healthy: true,
        }
    }

    pub fn to_info(&self) -> ProxyInfo {
        ProxyInfo {
            name: self.name.clone(),
            proxy_type: self.def.proxy_type.clone(),
            server: self.def.server.clone(),
            port: self.def.port,
            latency_ms: self.latency_ms,
            healthy: self.healthy,
        }
    }
}

pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

/// Wrapper that implements AsyncRead/AsyncWrite for a boxed stream, so it can
/// be split and relayed by tokio.
pub struct BoxStream(pub Pin<Box<dyn AsyncReadWrite>>);

impl AsyncRead for BoxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.0.as_mut().poll_read(cx, buf)
    }
}

impl AsyncWrite for BoxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.0.as_mut().poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.0.as_mut().poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.0.as_mut().poll_shutdown(cx)
    }
}

/// Datagram tunnel through a proxy. Each call to send/recv carries one datagram.
#[async_trait]
pub trait UdpTunnel: Send {
    async fn send(&mut self, data: &[u8]) -> Result<(), String>;
    async fn recv(&mut self) -> Result<Vec<u8>, String>;
}

#[async_trait]
pub trait ProxyConnector: Send + Sync {
    async fn connect_tcp(&self, target: &str, port: u16)
        -> Result<Box<dyn AsyncReadWrite>, String>;
    async fn connect_udp(&self, target: &str, port: u16) -> Result<Box<dyn UdpTunnel>, String>;
}

/// Shared HTTP-over-tunnel latency measurement. HTTPS test URLs are wrapped in
/// TLS over the tunneled stream (certificate verification enabled).
pub async fn measure_latency(connector: &dyn ProxyConnector, url: &str) -> Result<u64, String> {
    let (is_tls, host, port, path) = parse_http_url_full(url)?;
    let start = Instant::now();
    let fut = async {
        let raw = connector.connect_tcp(&host, port).await?;
        let mut stream: Box<dyn AsyncReadWrite> = if is_tls {
            crate::transport::tls_wrap(raw, &host, false).await?
        } else {
            raw
        };
        let host_header = if host.contains(':') && !host.starts_with('[') {
            format!("[{}]", host)
        } else {
            host.clone()
        };
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: obsidian-engine/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            path, host_header
        );
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        stream.flush().await.map_err(|e| e.to_string())?;
        let mut buf = [0u8; 128];
        let mut acc = Vec::new();
        loop {
            let n = stream.read(&mut buf).await.map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            acc.extend_from_slice(&buf[..n]);
            if acc.windows(2).any(|w| w == b"\r\n") || acc.len() >= 512 {
                break;
            }
        }
        let line_end = acc
            .windows(2)
            .position(|w| w == b"\r\n")
            .unwrap_or(acc.len());
        let status_line = String::from_utf8_lossy(&acc[..line_end]);
        let mut parts = status_line.split_whitespace();
        let version = parts.next().unwrap_or("");
        let code: u16 = parts
            .next()
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| "no HTTP status through tunnel".to_string())?;
        if !version.starts_with("HTTP/") {
            return Err("no HTTP response through tunnel".to_string());
        }
        if (200..400).contains(&code) {
            Ok(())
        } else {
            Err(format!("http status {}", code))
        }
    };
    match tokio::time::timeout(Duration::from_secs(10), fut).await {
        Ok(Ok(())) => Ok(start.elapsed().as_millis() as u64),
        Ok(Err(e)) => Err(e),
        Err(_) => Err("latency test timeout".to_string()),
    }
}

pub fn parse_http_url_full(url: &str) -> Result<(bool, String, u16, String), String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("invalid url: {}", url))?;
    let (is_tls, default_port) = match scheme.to_ascii_lowercase().as_str() {
        "http" => (false, 80),
        "https" => (true, 443),
        _ => return Err(format!("unsupported test url scheme: {}", scheme)),
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (h, tail) = rest
            .split_once(']')
            .ok_or_else(|| "invalid bracketed host".to_string())?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| "invalid port".to_string())?,
            None => default_port,
        };
        (h.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if p.parse::<u16>().is_ok() => (h.to_string(), p.parse::<u16>().unwrap()),
            _ => (authority.to_string(), default_port),
        }
    };
    if host.is_empty() || port == 0 {
        return Err("invalid host or port".to_string());
    }
    Ok((is_tls, host, port, path))
}

pub fn parse_http_url(url: &str) -> Result<(String, u16, String), String> {
    let (_, host, port, path) = parse_http_url_full(url)?;
    Ok((host, port, path))
}

pub fn build_connector(def: &ProxyDef) -> Result<Box<dyn ProxyConnector>, String> {
    match def.proxy_type.to_ascii_lowercase().as_str() {
        "vmess" => Ok(Box::new(vmess::VmessConnector { def: def.clone() })),
        "vless" => Ok(Box::new(vless::VlessConnector { def: def.clone() })),
        "ss" | "shadowsocks" => Ok(Box::new(shadowsocks::SsConnector { def: def.clone() })),
        "direct" => Ok(Box::new(direct::DirectConnector)),
        other => Err(format!("unsupported proxy type {}", other)),
    }
}

pub mod direct;
pub mod shadowsocks;
pub mod vless;
pub mod vmess;
