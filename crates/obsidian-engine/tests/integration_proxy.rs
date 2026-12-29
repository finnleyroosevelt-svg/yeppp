use obsidian_engine::proxy::direct::DirectConnector;
use obsidian_engine::proxy::{
    build_connector, measure_latency, parse_http_url_full, ProxyConnector,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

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
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 64];
        for _ in 0..2 {
            if let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let _ = sock.send_to(&buf[..n], peer).await;
            }
        }
    });

    let connector = DirectConnector;
    let mut tunnel = connector
        .connect_udp("127.0.0.1", addr.port())
        .await
        .unwrap();
    tunnel.send(b"first").await.unwrap();
    assert_eq!(tunnel.recv().await.unwrap(), b"first");
    tunnel.send(b"second").await.unwrap();
    assert_eq!(tunnel.recv().await.unwrap(), b"second");
}

#[tokio::test]
async fn direct_udp_ipv6_roundtrip() {
    let sock = match UdpSocket::bind("[::1]:0").await {
        Ok(s) => s,
        Err(e) => panic!("IPv6 loopback is required for IPv6 datapath test: {}", e),
    };
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 64];
        if let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    let connector = DirectConnector;
    let mut tunnel = connector.connect_udp("::1", addr.port()).await.unwrap();
    tunnel.send(b"ipv6-ping").await.unwrap();
    assert_eq!(tunnel.recv().await.unwrap(), b"ipv6-ping");
}

#[tokio::test]
async fn direct_udp_not_supported() {
    // Replaced placeholder: direct UDP is supported and verified above.
    // Verify that an invalid/unresolvable target fails explicitly instead of
    // silently producing a dead tunnel.
    let connector = DirectConnector;
    let err = connector
        .connect_udp("invalid host name with spaces", 9)
        .await
        .err()
        .expect("invalid host must fail");
    assert!(!err.is_empty());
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
    assert!(c.connect_udp("127.0.0.1", 9).await.is_err());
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
    assert!(c.connect_udp("127.0.0.1", 9).await.is_err());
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
    // UDP connect is connectionless and succeeds locally; the closed server port
    // must surface as an error on the first send or receive.
    let mut tunnel = c
        .connect_udp("127.0.0.1", 9)
        .await
        .expect("UDP connect must not require a handshake");
    if tunnel.send(b"probe").await.is_ok() {
        let err = tokio::time::timeout(std::time::Duration::from_secs(2), tunnel.recv())
            .await
            .expect("shadowsocks UDP receive timed out")
            .unwrap_err();
        assert!(!err.is_empty());
    }
}

#[tokio::test]
async fn shadowsocks_invalid_cipher_rejected_before_connect() {
    use obsidian_engine::config::ProxyDef;
    use obsidian_engine::proxy::shadowsocks::SsConnector;
    let def = ProxyDef {
        name: "ss".into(),
        proxy_type: "ss".into(),
        server: "192.0.2.1".into(),
        port: 8388,
        cipher: Some("rc4-md5".into()),
        password: Some("secret".into()),
        ..Default::default()
    };
    let c = SsConnector { def };
    let err = match c.connect_tcp("192.0.2.2", 80).await {
        Ok(_) => panic!("invalid shadowsocks cipher must be rejected"),
        Err(e) => e,
    };
    assert!(err.contains("unsupported shadowsocks cipher"), "{}", err);
}

#[test]
fn build_connector_rejects_unknown_proxy_type() {
    use obsidian_engine::config::ProxyDef;
    let def = ProxyDef {
        name: "http".into(),
        proxy_type: "http".into(),
        server: "192.0.2.1".into(),
        port: 8080,
        ..Default::default()
    };
    let err = build_connector(&def).err().unwrap();
    assert!(err.contains("unsupported proxy type http"));
}

#[test]
fn parse_http_url_full_handles_ipv6_and_rejects_bad_scheme() {
    let (tls, host, port, path) =
        parse_http_url_full("https://[2001:db8::1]:8443/check?q=1").unwrap();
    assert!(tls);
    assert_eq!(host, "2001:db8::1");
    assert_eq!(port, 8443);
    assert_eq!(path, "/check?q=1");
    assert!(parse_http_url_full("ftp://example.com/x").is_err());
    assert!(parse_http_url_full("http://example.com:0/x").is_err());
    assert!(parse_http_url_full("not-a-url").is_err());
}

#[tokio::test]
async fn measure_latency_http_status_validation() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        for status in ["204 No Content", "500 Internal Server Error"] {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await;
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                status
            );
            let _ = s.write_all(response.as_bytes()).await;
            let _ = s.shutdown().await;
        }
    });
    let url = format!("http://127.0.0.1:{}/generate_204", addr.port());
    let latency = measure_latency(&DirectConnector, &url).await.unwrap();
    assert!(latency < 5000);
    let err = measure_latency(&DirectConnector, &url).await.unwrap_err();
    assert!(err.contains("http status 500"), "{}", err);
}
