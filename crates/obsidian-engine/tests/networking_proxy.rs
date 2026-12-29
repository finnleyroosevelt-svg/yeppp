#![allow(unused_imports, clippy::all)]
mod common;

use common::{
    read_with_timeout, spawn_ss_server, spawn_vless_server, spawn_vmess_server, TestServer,
};
use obsidian_engine::config::ProxyDef;
use obsidian_engine::proxy::shadowsocks::SsConnector;
use obsidian_engine::proxy::vless::VlessConnector;
use obsidian_engine::proxy::vmess::VmessConnector;
use obsidian_engine::proxy::ProxyConnector;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

const VLESS_UUID: &str = "11111111-1111-4111-8111-111111111111";
const VMESS_UUID: &str = "22222222-2222-4222-8222-222222222222";

async fn tcp_roundtrip(
    connector: &dyn ProxyConnector,
    target: &str,
    port: u16,
    payload: &[u8],
    label: &str,
) {
    let mut stream =
        tokio::time::timeout(Duration::from_secs(5), connector.connect_tcp(target, port))
            .await
            .unwrap_or_else(|_| panic!("{}: connect_tcp timed out", label))
            .unwrap_or_else(|e| panic!("{}: connect_tcp failed: {}", label, e));
    stream
        .write_all(payload)
        .await
        .unwrap_or_else(|e| panic!("{}: write failed: {}", label, e));
    stream
        .flush()
        .await
        .unwrap_or_else(|e| panic!("{}: flush failed: {}", label, e));
    let mut got = vec![0u8; payload.len()];
    read_with_timeout(&mut *stream, &mut got, label).await;
    assert_eq!(got, payload, "{}: TCP echo mismatch", label);
    drop(stream);
}

async fn udp_roundtrip(
    connector: &dyn ProxyConnector,
    target: &str,
    port: u16,
    payload: &[u8],
    label: &str,
) {
    let mut tunnel =
        tokio::time::timeout(Duration::from_secs(5), connector.connect_udp(target, port))
            .await
            .unwrap_or_else(|_| panic!("{}: connect_udp timed out", label))
            .unwrap_or_else(|e| panic!("{}: connect_udp failed: {}", label, e));
    tunnel
        .send(payload)
        .await
        .unwrap_or_else(|e| panic!("{}: UDP send failed: {}", label, e));
    let got = tokio::time::timeout(Duration::from_secs(5), tunnel.recv())
        .await
        .unwrap_or_else(|_| panic!("{}: UDP recv timed out", label))
        .unwrap_or_else(|e| panic!("{}: UDP recv failed: {}", label, e));
    assert_eq!(got, payload, "{}: UDP echo mismatch", label);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_real_tcp_and_udp_all_ciphers() {
    for cipher in [
        "aes-128-gcm",
        "aes-256-gcm",
        "chacha20-ietf-poly1305",
        "xchacha20-ietf-poly1305",
    ] {
        let server = spawn_ss_server(cipher, "matrix-password").await;
        let def = ProxyDef {
            name: "ss".into(),
            proxy_type: "ss".into(),
            server: "127.0.0.1".into(),
            port: server.addr.port(),
            cipher: Some(cipher.into()),
            password: Some("matrix-password".into()),
            ..Default::default()
        };
        let connector = SsConnector { def };
        let label = format!("shadowsocks {}", cipher);
        tcp_roundtrip(
            &connector,
            "192.0.2.10",
            443,
            b"shadowsocks-tcp-payload",
            &format!("{} TCP", label),
        )
        .await;
        udp_roundtrip(
            &connector,
            "192.0.2.10",
            5353,
            b"shadowsocks-udp-payload",
            &format!("{} UDP", label),
        )
        .await;
        assert!(
            server.target_seen("192.0.2.10", 443),
            "{}: server did not see TCP target",
            label
        );
        assert!(
            server.target_seen("192.0.2.10", 5353),
            "{}: server did not see UDP target",
            label
        );
        TestServer::wait_idle(&server.active, &label).await;
        assert!(server.accepted.load(std::sync::atomic::Ordering::SeqCst) >= 1);
        assert!(server.datagrams.load(std::sync::atomic::Ordering::SeqCst) >= 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_ipv6_and_domain_targets() {
    let server = spawn_ss_server("aes-256-gcm", "ipv6-password").await;
    let def = ProxyDef {
        name: "ss6".into(),
        proxy_type: "ss".into(),
        server: "127.0.0.1".into(),
        port: server.addr.port(),
        cipher: Some("aes-256-gcm".into()),
        password: Some("ipv6-password".into()),
        ..Default::default()
    };
    let connector = SsConnector { def };
    tcp_roundtrip(
        &connector,
        "2001:db8::7",
        8443,
        b"ss-ipv6-tcp",
        "shadowsocks IPv6 TCP",
    )
    .await;
    udp_roundtrip(
        &connector,
        "ss.example.test",
        53,
        b"ss-domain-udp",
        "shadowsocks domain UDP",
    )
    .await;
    assert!(server.target_seen("2001:db8::7", 8443));
    assert!(server.target_seen("ss.example.test", 53));
    TestServer::wait_idle(&server.active, "shadowsocks IPv6/domain").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_domain_tcp_focus() {
    let server = spawn_ss_server("aes-256-gcm", "domain-tcp-password").await;
    let def = ProxyDef {
        name: "ssd".into(),
        proxy_type: "ss".into(),
        server: "127.0.0.1".into(),
        port: server.addr.port(),
        cipher: Some("aes-256-gcm".into()),
        password: Some("domain-tcp-password".into()),
        ..Default::default()
    };
    let connector = SsConnector { def };
    tcp_roundtrip(
        &connector,
        "ss.example.test",
        443,
        b"ss-domain-tcp-payload",
        "shadowsocks domain TCP focus",
    )
    .await;
    assert!(server.target_seen("ss.example.test", 443));
    TestServer::wait_idle(&server.active, "shadowsocks domain TCP focus").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_real_tcp_and_udp() {
    let server = spawn_vless_server(VLESS_UUID).await;
    let def = ProxyDef {
        name: "vless".into(),
        proxy_type: "vless".into(),
        server: "127.0.0.1".into(),
        port: server.addr.port(),
        uuid: Some(VLESS_UUID.into()),
        ..Default::default()
    };
    let connector = VlessConnector { def };
    tcp_roundtrip(
        &connector,
        "vless.example.test",
        443,
        b"vless-tcp-payload",
        "VLESS TCP",
    )
    .await;
    let mut tunnel = connector
        .connect_udp("vless.example.test", 5353)
        .await
        .expect("VLESS UDP connect");
    tunnel
        .send(b"vless-udp-one")
        .await
        .expect("VLESS UDP send 1");
    let first = tokio::time::timeout(Duration::from_secs(5), tunnel.recv())
        .await
        .expect("VLESS UDP recv 1 timeout")
        .expect("VLESS UDP recv 1");
    assert_eq!(first, b"vless-udp-one");
    tunnel
        .send(b"vless-udp-two")
        .await
        .expect("VLESS UDP send 2");
    let second = tokio::time::timeout(Duration::from_secs(5), tunnel.recv())
        .await
        .expect("VLESS UDP recv 2 timeout")
        .expect("VLESS UDP recv 2");
    assert_eq!(second, b"vless-udp-two");
    drop(tunnel);
    assert!(server.target_seen("vless.example.test", 443));
    assert!(server.target_seen("vless.example.test", 5353));
    TestServer::wait_idle(&server.active, "VLESS").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_rejects_wrong_uuid_and_connection_failure() {
    let server = spawn_vless_server(VLESS_UUID).await;
    let bad = VlessConnector {
        def: ProxyDef {
            name: "vless-bad".into(),
            proxy_type: "vless".into(),
            server: "127.0.0.1".into(),
            port: server.addr.port(),
            uuid: Some("33333333-3333-4333-8333-333333333333".into()),
            ..Default::default()
        },
    };
    assert!(bad.connect_tcp("example.test", 443).await.is_err());
    let closed = VlessConnector {
        def: ProxyDef {
            name: "vless-closed".into(),
            proxy_type: "vless".into(),
            server: "127.0.0.1".into(),
            port: 1,
            uuid: Some(VLESS_UUID.into()),
            ..Default::default()
        },
    };
    assert!(closed.connect_tcp("example.test", 443).await.is_err());
    assert!(closed.connect_udp("example.test", 5353).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vmess_real_tcp_and_udp_aes_and_chacha() {
    for cipher in ["aes-128-gcm", "chacha20-poly1305"] {
        let server = spawn_vmess_server(VMESS_UUID).await;
        let def = ProxyDef {
            name: "vmess".into(),
            proxy_type: "vmess".into(),
            server: "127.0.0.1".into(),
            port: server.addr.port(),
            uuid: Some(VMESS_UUID.into()),
            cipher: Some(cipher.into()),
            ..Default::default()
        };
        let connector = VmessConnector { def };
        let label = format!("VMess {}", cipher);
        tcp_roundtrip(
            &connector,
            "vmess.example.test",
            443,
            b"vmess-tcp-small",
            &format!("{} TCP small", label),
        )
        .await;
        // Exercise multiple ChunkStream frames in each direction.
        let mut large = Vec::with_capacity(20_000);
        for i in 0..20_000usize {
            large.push(b'a' + (i % 26) as u8);
        }
        tcp_roundtrip(
            &connector,
            "vmess.example.test",
            8443,
            &large,
            &format!("{} TCP large", label),
        )
        .await;
        udp_roundtrip(
            &connector,
            "vmess.example.test",
            5353,
            b"vmess-udp-payload",
            &format!("{} UDP", label),
        )
        .await;
        assert!(
            server.target_seen("vmess.example.test", 443),
            "{}: missing TCP 443 target",
            label
        );
        assert!(
            server.target_seen("vmess.example.test", 8443),
            "{}: missing TCP 8443 target",
            label
        );
        assert!(
            server.target_seen("vmess.example.test", 5353),
            "{}: missing UDP target",
            label
        );
        TestServer::wait_idle(&server.active, &label).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn protocol_servers_clean_up_after_client_disconnect() {
    let ss = spawn_ss_server("aes-128-gcm", "cleanup").await;
    let ss_connector = SsConnector {
        def: ProxyDef {
            name: "ss".into(),
            proxy_type: "ss".into(),
            server: "127.0.0.1".into(),
            port: ss.addr.port(),
            cipher: Some("aes-128-gcm".into()),
            password: Some("cleanup".into()),
            ..Default::default()
        },
    };
    for i in 0..3 {
        tcp_roundtrip(
            &ss_connector,
            "192.0.2.20",
            1000 + i,
            b"cleanup-ss",
            "cleanup ss",
        )
        .await;
    }
    TestServer::wait_idle(&ss.active, "shadowsocks cleanup").await;
    assert_eq!(ss.accepted.load(std::sync::atomic::Ordering::SeqCst), 3);

    let vless = spawn_vless_server(VLESS_UUID).await;
    let vl_connector = VlessConnector {
        def: ProxyDef {
            name: "vl".into(),
            proxy_type: "vless".into(),
            server: "127.0.0.1".into(),
            port: vless.addr.port(),
            uuid: Some(VLESS_UUID.into()),
            ..Default::default()
        },
    };
    for _ in 0..3 {
        tcp_roundtrip(
            &vl_connector,
            "cleanup.example.test",
            443,
            b"cleanup-vless",
            "cleanup vless",
        )
        .await;
    }
    TestServer::wait_idle(&vless.active, "VLESS cleanup").await;
    assert_eq!(vless.accepted.load(std::sync::atomic::Ordering::SeqCst), 3);

    let vmess = spawn_vmess_server(VMESS_UUID).await;
    let vm_connector = VmessConnector {
        def: ProxyDef {
            name: "vm".into(),
            proxy_type: "vmess".into(),
            server: "127.0.0.1".into(),
            port: vmess.addr.port(),
            uuid: Some(VMESS_UUID.into()),
            cipher: Some("aes-128-gcm".into()),
            ..Default::default()
        },
    };
    for _ in 0..3 {
        tcp_roundtrip(
            &vm_connector,
            "cleanup.example.test",
            443,
            b"cleanup-vmess",
            "cleanup vmess",
        )
        .await;
    }
    TestServer::wait_idle(&vmess.active, "VMess cleanup").await;
    assert_eq!(vmess.accepted.load(std::sync::atomic::Ordering::SeqCst), 3);
}
