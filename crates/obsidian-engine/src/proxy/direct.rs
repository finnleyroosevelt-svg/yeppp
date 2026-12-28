use super::{measure_latency, AsyncReadWrite, ProxyConnector, UdpTunnel};
use async_trait::async_trait;
use tokio::net::UdpSocket;

pub struct DirectConnector;

#[async_trait]
impl ProxyConnector for DirectConnector {
    async fn connect_tcp(
        &self,
        target: &str,
        port: u16,
    ) -> Result<Box<dyn AsyncReadWrite>, String> {
        let stream = crate::transport::connect_tcp(target, port)
            .await
            .map_err(|e| format!("direct connect {}:{} failed: {}", target, port, e))?;
        Ok(Box::new(stream))
    }

    async fn connect_udp(&self, target: &str, port: u16) -> Result<Box<dyn UdpTunnel>, String> {
        let sock = crate::transport::udp_socket_connected(target, port).await?;
        Ok(Box::new(DirectUdp { sock }))
    }
}

pub async fn direct_latency(url: &str) -> Result<u64, String> {
    measure_latency(&DirectConnector, url).await
}

struct DirectUdp {
    sock: UdpSocket,
}

#[async_trait]
impl UdpTunnel for DirectUdp {
    async fn send(&mut self, data: &[u8]) -> Result<(), String> {
        self.sock.send(data).await.map_err(|e| e.to_string())?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; 65535];
        let n = self.sock.recv(&mut buf).await.map_err(|e| e.to_string())?;
        buf.truncate(n);
        Ok(buf)
    }
}
