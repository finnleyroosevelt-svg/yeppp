#![allow(unused_imports, clippy::all)]
mod common;

use common::{
    build_dns_query, parse_dns_answers, spawn_dns_mock, spawn_ss_server, spawn_ss_server_at,
    spawn_tcp_echo, spawn_udp_echo, spawn_vless_server, spawn_vmess_server, TestServer,
};
use obsidian_common::{EngineRequest, EngineResponse};
use obsidian_engine::config::DnsConfig;
use obsidian_engine::dns::DnsResolver;
use obsidian_engine::engine::Engine;
use obsidian_engine::Profile;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const VLESS_UUID: &str = "44444444-4444-4444-8444-444444444444";
const VMESS_UUID: &str = "55555555-5555-4555-8555-555555555555";

async fn run_blocking<F, T>(f: F) -> T
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .expect("blocking task panicked")
}

async fn engine_tcp(engine: &Engine, host: &str, port: u16, payload: &[u8]) {
    let mut stream =
        tokio::time::timeout(Duration::from_secs(5), engine.open_tcp(host, port, None))
            .await
            .unwrap_or_else(|_| panic!("open_tcp {}:{} timed out", host, port))
            .unwrap_or_else(|e| panic!("open_tcp {}:{} failed: {}", host, port, e));
    stream
        .write_all(payload)
        .await
        .unwrap_or_else(|e| panic!("TCP write {}:{} failed: {}", host, port, e));
    stream
        .flush()
        .await
        .unwrap_or_else(|e| panic!("TCP flush {}:{} failed: {}", host, port, e));
    let mut got = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut got))
        .await
        .unwrap_or_else(|_| panic!("TCP read {}:{} timed out", host, port))
        .unwrap_or_else(|e| panic!("TCP read {}:{} failed: {}", host, port, e));
    assert_eq!(got, payload, "engine TCP echo mismatch for {}", host);
}

async fn engine_udp(engine: &Engine, host: &str, port: u16, payload: &[u8]) {
    let mut tunnel = tokio::time::timeout(
        Duration::from_secs(5),
        engine.open_udp(host, port, None, false),
    )
    .await
    .unwrap_or_else(|_| panic!("open_udp {}:{} timed out", host, port))
    .unwrap_or_else(|e| panic!("open_udp {}:{} failed: {}", host, port, e));
    tunnel
        .send(payload)
        .await
        .unwrap_or_else(|e| panic!("UDP send {}:{} failed: {}", host, port, e));
    let got = tokio::time::timeout(Duration::from_secs(5), tunnel.recv())
        .await
        .unwrap_or_else(|_| panic!("UDP recv {}:{} timed out", host, port))
        .unwrap_or_else(|e| panic!("UDP recv {}:{} failed: {}", host, port, e));
    assert_eq!(got, payload, "engine UDP echo mismatch for {}", host);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_configured_upstream_udp_tcp_cache_and_no_system_resolver_leak() {
    let v4 = Ipv4Addr::new(203, 0, 113, 7);
    let leak = Ipv4Addr::new(192, 0, 2, 99);
    let v6: Ipv6Addr = "2001:db8::7".parse().unwrap();
    let mock = spawn_dns_mock(vec![
        ("real.test".into(), 1, IpAddr::V4(v4)),
        ("leak-check.invalid".into(), 1, IpAddr::V4(leak)),
        ("v6.test".into(), 28, IpAddr::V6(v6)),
    ])
    .await;
    let addr = mock.addr;

    let mut resolver = DnsResolver::new(DnsConfig {
        nameserver: vec![addr.to_string()],
        ..Default::default()
    });
    let (mut resolver, first) = run_blocking(move || {
        let r = resolver.resolve_real("REAL.TEST.");
        (resolver, r)
    })
    .await;
    assert_eq!(first.unwrap(), vec![IpAddr::V4(v4)]);
    let (mut resolver, second) = run_blocking(move || {
        let r = resolver.resolve_real("real.test");
        (resolver, r)
    })
    .await;
    assert_eq!(second.unwrap(), vec![IpAddr::V4(v4)]);
    {
        let queries = mock.queries.lock().unwrap();
        assert_eq!(
            queries.len(),
            1,
            "cached lookup must not query upstream: {:?}",
            *queries
        );
        assert_eq!(queries[0], ("real.test".to_string(), 1, "udp".to_string()));
    }
    drop(resolver);

    let mut resolver = DnsResolver::new(DnsConfig {
        nameserver: vec![format!("tcp://{}", addr)],
        ..Default::default()
    });
    let result = run_blocking(move || resolver.resolve_real("real.test")).await;
    assert_eq!(result.unwrap(), vec![IpAddr::V4(v4)]);
    assert!(
        mock.queries
            .lock()
            .unwrap()
            .iter()
            .any(|(name, qtype, proto)| name == "real.test" && *qtype == 1 && proto == "tcp"),
        "TCP upstream query was not recorded"
    );

    let dead_port = {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.local_addr().unwrap().port()
    };
    let mut resolver = DnsResolver::new(DnsConfig {
        nameserver: vec![format!("udp://127.0.0.1:{}", dead_port)],
        fallback: vec![format!("tcp://{}", addr)],
        ..Default::default()
    });
    let result = run_blocking(move || resolver.resolve_real("leak-check.invalid")).await;
    assert_eq!(result.unwrap(), vec![IpAddr::V4(leak)]);

    let mut resolver = DnsResolver::new(DnsConfig {
        nameserver: vec![addr.to_string()],
        ipv6: true,
        ..Default::default()
    });
    let result = run_blocking(move || resolver.resolve_real("v6.test")).await;
    assert_eq!(result.unwrap(), vec![IpAddr::V6(v6)]);

    let mut resolver = DnsResolver::new(DnsConfig::default());
    let result = run_blocking(move || resolver.resolve_real("leak-check.invalid")).await;
    assert!(
        result.unwrap_err().contains("no nameservers configured"),
        "no-nameserver resolution must fail instead of using the system resolver"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dns_fake_ip_filter_ipv6_and_local_server_no_leak() {
    let real = Ipv4Addr::new(203, 0, 113, 9);
    let v6real: Ipv6Addr = "2001:db8::9".parse().unwrap();
    let mock = spawn_dns_mock(vec![
        ("filtered.example".into(), 1, IpAddr::V4(real)),
        ("v6filtered.example".into(), 28, IpAddr::V6(v6real)),
    ])
    .await;
    let mock_addr = mock.addr;

    let mut resolver = DnsResolver::new(DnsConfig {
        enhanced_mode: Some("fake-ip".into()),
        fake_ip_filter: vec!["filtered.example".into()],
        nameserver: vec![mock_addr.to_string()],
        ..Default::default()
    });
    assert!(resolver.is_fake_ip());
    let fake_resp = resolver
        .handle_raw_query(&build_dns_query(0x2001, "fake.example", 1))
        .expect("fake-IP A response");
    let fake_answers = parse_dns_answers(&fake_resp);
    assert_eq!(fake_answers.len(), 1);
    let fake_ip = fake_answers[0];
    match fake_ip {
        IpAddr::V4(v4) => {
            assert_eq!(v4.octets()[0], 198);
            assert_eq!(v4.octets()[1], 18);
        }
        other => panic!("expected IPv4 fake address, got {}", other),
    }
    assert_eq!(
        resolver.reverse_fake_ip(fake_ip).as_deref(),
        Some("fake.example")
    );
    let aaaa_resp = resolver
        .handle_raw_query(&build_dns_query(0x2002, "fake.example", 28))
        .expect("fake-IP AAAA response");
    assert!(
        parse_dns_answers(&aaaa_resp).is_empty(),
        "fake-IP mode must return NODATA for AAAA"
    );
    assert!(
        mock.queries.lock().unwrap().is_empty(),
        "fake-IP allocation and AAAA NODATA must not contact upstream"
    );

    let filtered = resolver
        .handle_raw_query(&build_dns_query(0x2003, "filtered.example", 1))
        .expect("filtered A response");
    assert_eq!(parse_dns_answers(&filtered), vec![IpAddr::V4(real)]);
    {
        let queries = mock.queries.lock().unwrap();
        assert_eq!(queries.len(), 1, "filtered name must query upstream once");
        assert_eq!(queries[0].0, "filtered.example");
    }
    let _ = resolver.handle_raw_query(&build_dns_query(0x2004, "filtered.example", 1));
    assert_eq!(
        mock.queries.lock().unwrap().len(),
        1,
        "filtered real result must be cached"
    );
    drop(resolver);

    let mut v6_resolver = DnsResolver::new(DnsConfig {
        enhanced_mode: Some("fake-ip".into()),
        fake_ip_filter: vec!["v6filtered.example".into()],
        nameserver: vec![mock_addr.to_string()],
        ipv6: true,
        ..Default::default()
    });
    let v6_resp = v6_resolver
        .handle_raw_query(&build_dns_query(0x2005, "v6filtered.example", 28))
        .expect("filtered AAAA response");
    assert_eq!(parse_dns_answers(&v6_resp), vec![IpAddr::V6(v6real)]);
    drop(v6_resolver);

    let before_local = mock.queries.lock().unwrap().len();
    let local_resolver = Arc::new(Mutex::new(DnsResolver::new(DnsConfig {
        enhanced_mode: Some("fake-ip".into()),
        fake_ip_filter: vec!["filtered.example".into()],
        nameserver: vec![mock_addr.to_string()],
        ..Default::default()
    })));
    let server = obsidian_engine::dns::bind("127.0.0.1:0".parse().unwrap())
        .await
        .expect("bind local DNS");
    let server_addr = server.local_addr();
    let query_count = Arc::new(AtomicU64::new(0));
    let task = tokio::spawn(server.run(local_resolver.clone(), query_count.clone()));

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(server_addr).await.unwrap();
    client
        .send(&build_dns_query(0x3001, "localfake.example", 1))
        .await
        .unwrap();
    let mut buf = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(5), client.recv(&mut buf))
        .await
        .expect("local DNS UDP timeout")
        .expect("local DNS UDP recv");
    let answers = parse_dns_answers(&buf[..n]);
    assert_eq!(answers.len(), 1);
    assert!(matches!(answers[0], IpAddr::V4(v4) if v4.octets()[0..2] == [198, 18]));
    assert_eq!(
        mock.queries.lock().unwrap().len(),
        before_local,
        "local fake-IP UDP query must not leak to upstream"
    );

    let mut tcp = TcpStream::connect(server_addr).await.unwrap();
    let query = build_dns_query(0x3002, "filtered.example", 1);
    tcp.write_all(&(query.len() as u16).to_be_bytes())
        .await
        .unwrap();
    tcp.write_all(&query).await.unwrap();
    let mut lenbuf = [0u8; 2];
    tcp.read_exact(&mut lenbuf).await.unwrap();
    let len = u16::from_be_bytes(lenbuf) as usize;
    let mut resp = vec![0u8; len];
    tcp.read_exact(&mut resp).await.unwrap();
    assert_eq!(parse_dns_answers(&resp), vec![IpAddr::V4(real)]);
    assert_eq!(
        mock.queries.lock().unwrap().len(),
        before_local + 1,
        "local filtered TCP query must use configured upstream once"
    );
    assert!(
        query_count.load(Ordering::SeqCst) >= 2,
        "local DNS server must count UDP and TCP queries"
    );
    task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn engine_routes_by_resolved_ip_through_configured_dns() {
    let mock = spawn_dns_mock(vec![(
        "iproute.example".into(),
        1,
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77)),
    )])
    .await;
    let data_dir = tempfile::tempdir().unwrap();
    let yaml = format!(
        r#"
mode: rule
log-level: silent
dns:
  nameserver:
    - {}
rules:
  - IP-CIDR,203.0.113.0/24,REJECT
  - MATCH,DIRECT
"#,
        mock.addr
    );
    let engine = Arc::new(Engine::new(data_dir.path().to_path_buf()));
    let profile = Profile::from_yaml("dns-route", &yaml, "local").expect("profile");
    engine.apply_profile(&profile).await.expect("apply profile");
    let err = engine
        .open_tcp("iproute.example", 443, None)
        .await
        .err()
        .expect("IP rule must reject after resolving through configured DNS");
    assert!(err.contains("blocked by routing rule (REJECT)"), "{}", err);
    assert!(
        mock.queries
            .lock()
            .unwrap()
            .iter()
            .any(|(name, qtype, _)| name == "iproute.example" && *qtype == 1),
        "routing resolution did not use the configured upstream"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn engine_direct_reject_group_and_all_protocols_real_traffic() {
    let direct_tcp = spawn_tcp_echo("127.0.0.1:0").await;
    let direct_udp = spawn_udp_echo("127.0.0.1:0").await;
    let ss = spawn_ss_server("aes-256-gcm", "engine-ss").await;
    let vl = spawn_vless_server(VLESS_UUID).await;
    let vm = spawn_vmess_server(VMESS_UUID).await;
    let data_dir = tempfile::tempdir().unwrap();
    let yaml = format!(
        r#"
mode: rule
log-level: silent
proxies:
  - name: ss
    type: ss
    server: 127.0.0.1
    port: {}
    cipher: aes-256-gcm
    password: engine-ss
  - name: vl
    type: vless
    server: 127.0.0.1
    port: {}
    uuid: {}
  - name: vm
    type: vmess
    server: 127.0.0.1
    port: {}
    uuid: {}
    cipher: aes-128-gcm
proxy-groups:
  - name: PROXY
    type: select
    proxies: [ss, vl]
rules:
  - IP-CIDR,127.0.0.1/32,DIRECT
  - DOMAIN,ss.example.test,ss
  - DOMAIN,vl.example.test,vl
  - DOMAIN,vm.example.test,vm
  - DOMAIN,group.example.test,PROXY
  - DOMAIN,reject.example.test,REJECT
  - MATCH,DIRECT
"#,
        ss.addr.port(),
        vl.addr.port(),
        VLESS_UUID,
        vm.addr.port(),
        VMESS_UUID
    );
    let engine = Arc::new(Engine::new(data_dir.path().to_path_buf()));
    let profile = Profile::from_yaml("matrix", &yaml, "local").expect("profile");
    engine.apply_profile(&profile).await.expect("apply profile");

    engine_tcp(
        &engine,
        "127.0.0.1",
        direct_tcp.addr.port(),
        b"engine-direct-tcp",
    )
    .await;
    engine_udp(
        &engine,
        "127.0.0.1",
        direct_udp.addr.port(),
        b"engine-direct-udp",
    )
    .await;
    assert_eq!(
        direct_tcp.accepted.load(Ordering::SeqCst),
        1,
        "direct TCP did not use the direct connector"
    );
    assert!(
        direct_udp.datagrams.load(Ordering::SeqCst) >= 1,
        "direct UDP did not use the direct connector"
    );

    for (host, server) in [
        ("ss.example.test", &ss),
        ("vl.example.test", &vl),
        ("vm.example.test", &vm),
    ] {
        engine_tcp(&engine, host, 443, b"engine-proxy-tcp").await;
        engine_udp(&engine, host, 5353, b"engine-proxy-udp").await;
        assert!(
            server.target_seen(host, 443),
            "{}: proxy did not receive TCP target",
            host
        );
        assert!(
            server.target_seen(host, 5353),
            "{}: proxy did not receive UDP target",
            host
        );
    }

    engine_tcp(&engine, "group.example.test", 443, b"group-default-ss").await;
    assert!(
        ss.target_seen("group.example.test", 443),
        "select group must default to its first proxy"
    );
    let response = engine
        .handle(EngineRequest::GroupSelect {
            group: "PROXY".into(),
            proxy: "vl".into(),
        })
        .await;
    assert!(
        matches!(response, EngineResponse::Ok),
        "group selection failed: {:?}",
        response
    );
    engine_tcp(&engine, "group.example.test", 443, b"group-selected-vl").await;
    assert!(
        vl.target_seen("group.example.test", 443),
        "selected group proxy did not receive TCP traffic"
    );
    engine_udp(
        &engine,
        "group.example.test",
        5353,
        b"group-selected-vl-udp",
    )
    .await;
    assert!(
        vl.target_seen("group.example.test", 5353),
        "selected group proxy did not receive UDP traffic"
    );

    let tcp_err = engine
        .open_tcp("reject.example.test", 80, None)
        .await
        .err()
        .expect("REJECT rule must block TCP");
    assert!(
        tcp_err.contains("blocked by routing rule (REJECT)"),
        "unexpected TCP reject error: {}",
        tcp_err
    );
    let udp_err = engine
        .open_udp("reject.example.test", 53, None, false)
        .await
        .err()
        .expect("REJECT rule must block UDP");
    assert!(
        udp_err.contains("blocked by routing rule (REJECT)"),
        "unexpected UDP reject error: {}",
        udp_err
    );

    TestServer::wait_idle(&direct_tcp.active, "direct TCP cleanup").await;
    TestServer::wait_idle(&ss.active, "shadowsocks cleanup").await;
    TestServer::wait_idle(&vl.active, "VLESS cleanup").await;
    TestServer::wait_idle(&vm.active, "VMess cleanup").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn engine_connection_failure_reconnect_and_cleanup() {
    let closed_port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let ss_port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let data_dir = tempfile::tempdir().unwrap();
    let yaml = format!(
        r#"
mode: rule
log-level: silent
proxies:
  - name: ss
    type: ss
    server: 127.0.0.1
    port: {}
    cipher: aes-128-gcm
    password: reconnect-password
rules:
  - IP-CIDR,127.0.0.1/32,DIRECT
  - DOMAIN,ss.example.test,ss
  - MATCH,DIRECT
"#,
        ss_port
    );
    let engine = Arc::new(Engine::new(data_dir.path().to_path_buf()));
    let profile = Profile::from_yaml("reconnect", &yaml, "local").expect("profile");
    engine.apply_profile(&profile).await.expect("apply profile");

    let direct_err = engine
        .open_tcp("127.0.0.1", closed_port, None)
        .await
        .err()
        .expect("direct connection to a closed port must fail");
    assert!(!direct_err.is_empty());
    let proxy_err = engine
        .open_tcp("ss.example.test", 443, None)
        .await
        .err()
        .expect("proxy connection to a closed port must fail");
    assert!(!proxy_err.is_empty());

    let direct = spawn_tcp_echo(&format!("127.0.0.1:{}", closed_port)).await;
    engine_tcp(&engine, "127.0.0.1", closed_port, b"direct-reconnected").await;
    assert_eq!(direct.accepted.load(Ordering::SeqCst), 1);

    let ss = spawn_ss_server_at("aes-128-gcm", "reconnect-password", ss_port).await;
    engine_tcp(&engine, "ss.example.test", 443, b"proxy-reconnected").await;
    engine_tcp(&engine, "ss.example.test", 443, b"proxy-second").await;
    assert!(ss.target_seen("ss.example.test", 443));
    assert_eq!(ss.accepted.load(Ordering::SeqCst), 2);
    TestServer::wait_idle(&direct.active, "direct reconnect cleanup").await;
    TestServer::wait_idle(&ss.active, "proxy reconnect cleanup").await;
}
