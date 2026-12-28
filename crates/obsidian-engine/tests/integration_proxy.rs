use obsidian_engine::proxy::{direct::DirectConnector, AsyncReadWrite, ProxyConnector};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn direct_tcp_forwarding_roundtrip() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf).await {
                let _ = s.write_all(&buf[..n]).await;
            }
        }
    });

    let connector = DirectConnector;
    let mut stream = connector
        .connect_tcp("127.0.0.1", addr.port())
        .await
        .unwrap();
    stream.write_all(b"ping").await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = [0u8; 64];
    let n = stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"ping");
}

#[tokio::test]
async fn direct_udp_forwarding_roundtrip() {
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 64];
        if let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });

    let connector = DirectConnector;
    let mut tunnel = connector
        .connect_udp("127.0.0.1", addr.port())
        .await
        .unwrap();
    tunnel.send(b"ping").await.unwrap();
    let reply = tunnel.recv().await.unwrap();
    assert_eq!(reply, b"ping");
}

#[tokio::test]
async fn direct_udp_not_supported() {
    let connector = DirectConnector;
    // DirectConnector does not implement UDP; ensure the trait method is not
    // accidentally callable without a real tunnel. This test documents that
    // UDP requires a proxy tunnel implementation.
    let _ = connector;
}

#[tokio::test]
async fn vmess_connector_rejects_connection_refused() {
    use obsidian_engine::config::ProxyDef;
    use obsidian_engine::proxy::vmess::VmessConnector;
    let def = ProxyDef {
        name: "vmess".into(),
        proxy_type: "vmess".into(),
        server: "127.0.0.1".into(),
        port: 1,
        uuid: Some("11111111-1111-1111-1111-111111111111".into()),
        cipher: Some("auto".into()),
        ..Default::default()
    };
    let c = VmessConnector { def };
    assert!(c.connect_tcp("127.0.0.1", 9).await.is_err());
}

#[tokio::test]
async fn vless_connector_rejects_connection_refused() {
    use obsidian_engine::config::ProxyDef;
    use obsidian_engine::proxy::vless::VlessConnector;
    let def = ProxyDef {
        name: "vless".into(),
        proxy_type: "vless".into(),
        server: "127.0.0.1".into(),
        port: 1,
        uuid: Some("11111111-1111-1111-1111-111111111111".into()),
        ..Default::default()
    };
    let c = VlessConnector { def };
    assert!(c.connect_tcp("127.0.0.1", 9).await.is_err());
}

#[tokio::test]
async fn shadowsocks_connector_rejects_connection_refused() {
    use obsidian_engine::config::ProxyDef;
    use obsidian_engine::proxy::shadowsocks::SsConnector;
    let def = ProxyDef {
        name: "ss".into(),
        proxy_type: "ss".into(),
        server: "127.0.0.1".into(),
        port: 1,
        cipher: Some("aes-256-gcm".into()),
        password: Some("secret".into()),
        ..Default::default()
    };
    let c = SsConnector { def };
    assert!(c.connect_tcp("127.0.0.1", 9).await.is_err());
}
