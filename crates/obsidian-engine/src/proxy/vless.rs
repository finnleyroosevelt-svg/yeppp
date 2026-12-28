//! VLESS client (TCP and UDP over the VLESS stream framing).
//! Version 0, plaintext header, no flow control (Vision rejected in config).

use super::{measure_latency, AsyncReadWrite, ProxyConnector, UdpTunnel};
use crate::config::ProxyDef;
use crate::transport;
use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

pub struct VlessConnector {
    pub def: ProxyDef,
}

fn build_header(uuid: &Uuid, cmd: u8, target: &str, port: u16) -> Result<Vec<u8>, String> {
    let mut header = Vec::new();
    header.push(0); // version
    header.extend_from_slice(uuid.as_bytes());
    header.push(0); // addons length
    header.push(cmd); // 1=TCP, 2=UDP
    header.extend_from_slice(&port.to_be_bytes());
    match target.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            header.push(1);
            header.extend_from_slice(&v4.octets());
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            header.push(3);
            header.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            let b = target.as_bytes();
            if b.is_empty() || b.len() > 255 {
                return Err("invalid target domain length".into());
            }
            header.push(2);
            header.push(b.len() as u8);
            header.extend_from_slice(b);
        }
    }
    Ok(header)
}

async fn open_stream(
    def: &ProxyDef,
    cmd: u8,
    target: &str,
    port: u16,
) -> Result<Box<dyn AsyncReadWrite>, String> {
    let uuid = Uuid::parse_str(def.uuid.as_deref().unwrap_or(""))
        .map_err(|e| format!("invalid vless uuid: {}", e))?;
    let mut stream: Box<dyn AsyncReadWrite> = transport::connect_proxy(def).await?;
    let header = build_header(&uuid, cmd, target, port)?;
    stream.write_all(&header).await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;
    // Response header: version(1) + addons_len(1) + addons
    let mut resp = [0u8; 2];
    stream
        .read_exact(&mut resp)
        .await
        .map_err(|e| e.to_string())?;
    if resp[0] != 0 {
        return Err(format!("vless: unexpected response version {}", resp[0]));
    }
    let addl_len = resp[1] as usize;
    if addl_len > 0 {
        let mut addl = vec![0u8; addl_len];
        stream
            .read_exact(&mut addl)
            .await
            .map_err(|e| e.to_string())?;
        // Response addons with flow control are not supported. An empty or
        // zero-length addons block is accepted; a non-empty one is rejected
        // explicitly instead of being silently discarded.
        return Err("vless: non-empty response addons are not supported".into());
    }
    Ok(stream)
}

#[async_trait]
impl ProxyConnector for VlessConnector {
    async fn connect_tcp(
        &self,
        target: &str,
        port: u16,
    ) -> Result<Box<dyn AsyncReadWrite>, String> {
        open_stream(&self.def, 1, target, port).await
    }

    async fn connect_udp(&self, target: &str, port: u16) -> Result<Box<dyn UdpTunnel>, String> {
        let stream = open_stream(&self.def, 2, target, port).await?;
        Ok(Box::new(VlessUdp { stream }))
    }
}

/// VLESS UDP over stream: each datagram is a 2-byte big-endian length followed
/// by the payload bytes.
struct VlessUdp {
    stream: Box<dyn AsyncReadWrite>,
}

#[async_trait]
impl UdpTunnel for VlessUdp {
    async fn send(&mut self, data: &[u8]) -> Result<(), String> {
        if data.is_empty() || data.len() > 65535 {
            return Err("invalid udp payload length".into());
        }
        let mut frame = Vec::with_capacity(2 + data.len());
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        frame.extend_from_slice(data);
        self.stream
            .write_all(&frame)
            .await
            .map_err(|e| e.to_string())?;
        self.stream.flush().await.map_err(|e| e.to_string())?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Vec<u8>, String> {
        let mut lenbuf = [0u8; 2];
        self.stream
            .read_exact(&mut lenbuf)
            .await
            .map_err(|e| e.to_string())?;
        let len = u16::from_be_bytes(lenbuf) as usize;
        if len == 0 {
            return Err("vless udp empty frame".into());
        }
        let mut buf = vec![0u8; len];
        self.stream
            .read_exact(&mut buf)
            .await
            .map_err(|e| e.to_string())?;
        Ok(buf)
    }
}

pub async fn vless_latency(def: &ProxyDef, url: &str) -> Result<u64, String> {
    let connector = VlessConnector { def: def.clone() };
    measure_latency(&connector, url).await
}
