mod common;
mod support;

use common::{
    build_dns_query, parse_dns_answers, spawn_dns_mock, spawn_ss_server, spawn_vless_server,
    spawn_vmess_server,
};
use obsidian_adapter::service::AdapterService;
use obsidian_common::{EngineRequest, EngineResponse, HelperRequest, HelperResponse};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use support::*;

const VLESS_UUID: &str = "11111111-1111-4111-8111-111111111111";
const VMESS_UUID: &str = "22222222-2222-4222-8222-222222222222";
const TUN_DEV: &str = "/dev/net/tun";
const IFF_TUN: u16 = 0x0001;
const IFF_NO_PI: u16 = 0x1000;
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

fn can_tun() -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("test process is not root".into());
    }
    if !std::path::Path::new(TUN_DEV).exists() {
        return Err("/dev/net/tun is missing".into());
    }
    let ok = std::process::Command::new("ip")
        .arg("-V")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !ok {
        return Err("ip command unavailable".into());
    }
    Ok(())
}

fn run_ip(args: &[String]) -> Result<std::process::Output, String> {
    std::process::Command::new("ip")
        .args(args)
        .output()
        .map_err(|e| format!("ip {}: {}", args.join(" "), e))
}

fn ip_ok(args: &[&str]) -> Result<(), String> {
    let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let out = run_ip(&owned)?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "ip {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

fn ip_tolerant(args: &[&str], markers: &[&str]) -> Result<(), String> {
    let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let out = run_ip(&owned)?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    if markers.iter().any(|m| stderr.contains(m)) {
        Ok(())
    } else {
        Err(format!("ip {} failed: {}", args.join(" "), stderr.trim()))
    }
}

/// Test-only mirror of the daemon helper's TUN setup. It excludes the Mihomo
/// run uid (65534) from TUN routing so proxy outbound traffic cannot loop,
/// while the adapter (root in tests) and client (uid 1000) enter the TUN.
fn create_tun_real(name: &str, mtu: u16, auto_route: bool) -> Result<i32, String> {
    let path = std::ffi::CString::new(TUN_DEV).map_err(|e| e.to_string())?;
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(format!(
            "open {}: {}",
            TUN_DEV,
            std::io::Error::last_os_error()
        ));
    }
    let mut ifr = [0u8; 40];
    ifr[..name.len()].copy_from_slice(name.as_bytes());
    let flags = (IFF_TUN | IFF_NO_PI).to_ne_bytes();
    ifr[16..18].copy_from_slice(&flags);
    let ret = unsafe { libc::ioctl(fd, TUNSETIFF as _, ifr.as_mut_ptr() as *mut libc::c_void) };
    if ret != 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!("TUNSETIFF {}: {}", name, err));
    }
    let configure = (|| -> Result<(), String> {
        let mtu_s = mtu.to_string();
        ip_ok(&["link", "set", "dev", name, "mtu", mtu_s.as_str()])?;
        ip_ok(&["addr", "replace", "172.19.0.1/30", "dev", name])?;
        ip_ok(&[
            "-6",
            "addr",
            "replace",
            "fd00:6f62:7369::1/126",
            "dev",
            name,
            "nodad",
        ])?;
        ip_ok(&["link", "set", "dev", name, "up"])?;
        if !auto_route {
            return Ok(());
        }
        ip_ok(&["route", "replace", "default", "dev", name, "table", "2022"])?;
        ip_ok(&[
            "-6", "route", "replace", "default", "dev", name, "table", "2022",
        ])?;
        for family in [false, true] {
            let mut prefix: Vec<&str> = Vec::new();
            if family {
                prefix.push("-6");
            }
            for pref in ["2022", "2023", "2024"] {
                let mut del = prefix.clone();
                del.extend_from_slice(&["rule", "del", "pref", pref]);
                ip_tolerant(&del, &["No such file", "not found"])?;
            }
            let mut mark = prefix.clone();
            mark.extend_from_slice(&[
                "rule", "add", "pref", "2022", "fwmark", "0x2022", "lookup", "main",
            ]);
            ip_ok(&mark)?;
            let mut uid = prefix.clone();
            uid.extend_from_slice(&[
                "rule",
                "add",
                "pref",
                "2023",
                "uidrange",
                "65534-65534",
                "lookup",
                "main",
            ]);
            ip_ok(&uid)?;
            let mut tun = prefix.clone();
            tun.extend_from_slice(&["rule", "add", "pref", "2024", "lookup", "2022"]);
            ip_ok(&tun)?;
        }
        Ok(())
    })();
    if let Err(e) = configure {
        let _ = destroy_tun_real(name);
        unsafe { libc::close(fd) };
        return Err(e);
    }
    Ok(fd)
}

fn destroy_tun_real(name: &str) -> Result<(), String> {
    let _ = ip_tolerant(
        &["link", "set", "dev", name, "down"],
        &["Cannot find device", "does not exist"],
    );
    for family in [false, true] {
        for pref in ["2022", "2023", "2024"] {
            let mut args: Vec<&str> = Vec::new();
            if family {
                args.push("-6");
            }
            args.extend_from_slice(&["rule", "del", "pref", pref]);
            let _ = ip_tolerant(&args, &["No such file", "not found"]);
        }
        let mut args: Vec<&str> = Vec::new();
        if family {
            args.push("-6");
        }
        args.extend_from_slice(&["route", "flush", "table", "2022"]);
        let _ = ip_tolerant(&args, &["No such file", "not found"]);
    }
    Ok(())
}

fn spawn_real_helper(socket_path: &std::path::Path) {
    let _ = std::fs::remove_file(socket_path);
    let listener = std::os::unix::net::UnixListener::bind(socket_path).expect("bind real helper");
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(conn) = conn else { continue };
            std::thread::spawn(move || {
                use std::os::unix::io::AsRawFd;
                while let Ok((bytes, passed)) =
                    obsidian_common::helper_io::recv_frame_fd(conn.as_raw_fd())
                {
                    if let Some(fd) = passed {
                        unsafe { libc::close(fd) };
                    }
                    let Ok(req) = serde_json::from_slice::<HelperRequest>(&bytes) else {
                        break;
                    };
                    match req {
                        HelperRequest::CreateTun {
                            name,
                            mtu,
                            auto_route,
                        } => match create_tun_real(&name, mtu, auto_route) {
                            Ok(fd) => {
                                let out = serde_json::to_vec(&HelperResponse::Ok).unwrap();
                                let res = obsidian_common::helper_io::send_frame_fd(
                                    conn.as_raw_fd(),
                                    &out,
                                    Some(fd),
                                );
                                unsafe { libc::close(fd) };
                                if res.is_err() {
                                    break;
                                }
                            }
                            Err(e) => {
                                let out = serde_json::to_vec(&HelperResponse::Error { message: e })
                                    .unwrap();
                                if obsidian_common::helper_io::send_frame_fd(
                                    conn.as_raw_fd(),
                                    &out,
                                    None,
                                )
                                .is_err()
                                {
                                    break;
                                }
                            }
                        },
                        HelperRequest::DestroyTun { name } => {
                            let _ = destroy_tun_real(&name);
                            let out = serde_json::to_vec(&HelperResponse::Ok).unwrap();
                            if obsidian_common::helper_io::send_frame_fd(
                                conn.as_raw_fd(),
                                &out,
                                None,
                            )
                            .is_err()
                            {
                                break;
                            }
                        }
                        HelperRequest::Authorize { .. } | HelperRequest::AuthorizeTun { .. } => {
                            let resp = HelperResponse::Authorized {
                                allowed: true,
                                reason: "test".into(),
                            };
                            let out = serde_json::to_vec(&resp).unwrap();
                            if obsidian_common::helper_io::send_frame_fd(
                                conn.as_raw_fd(),
                                &out,
                                None,
                            )
                            .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
}

fn tls_in_profile_yaml(proxy_block: &str, rules: &str, device: &str, dns_port: u16) -> String {
    let mut members = Vec::new();
    for (name, key) in [
        ("ss-a", "type: ss\n"),
        ("vl-a", "type: vless\n"),
        ("vm-a", "type: vmess\n"),
    ] {
        if proxy_block.contains(key) {
            members.push(name);
        }
    }
    members.push("DIRECT");
    let group = members
        .iter()
        .map(|m| format!("      - {}\n", m))
        .collect::<String>();
    format!(
        "mixed-port: 0\nallow-lan: false\nipv6: true\nmode: rule\nlog-level: debug\ndns:\n  enable: true\n  ipv6: true\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.1/16\n  fake-ip-range6: fc00::/18\n  default-nameserver:\n    - 127.0.0.1:{dns_port}\n  nameserver:\n    - 127.0.0.1:{dns_port}\nproxies:\n{proxy_block}proxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n{group}rules:\n{rules}tun:\n  enable: true\n  stack: gvisor\n  auto-route: true\n  auto-redirect: false\n  device: {device}\n  mtu: 1500\n"
    )
}

#[test]
fn tun_client_helper() {
    let Ok(spec_raw) = std::env::var("TUN_CLIENT_SPEC") else {
        return;
    };
    let spec: serde_json::Value = serde_json::from_str(&spec_raw).expect("spec json");
    let domain = spec["domain"].as_str().expect("domain").to_string();
    let dns_server: SocketAddr = spec["dns_server"]
        .as_str()
        .expect("dns")
        .parse()
        .expect("dns addr");
    let tcp_port = spec["tcp_port"].as_u64().expect("tcp port") as u16;
    let udp_port = spec["udp_port"].as_u64().expect("udp port") as u16;
    let tag = spec["tag"].as_str().expect("tag");
    // Client traffic must not use the excluded Mihomo uid.
    set_uid_gid(1000, 1000);
    let deadline = Duration::from_secs(6);
    // Raw DNS query into TUN (destination port 53 is hijacked by Mihomo).
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").expect("DNS client bind");
    sock.set_read_timeout(Some(deadline)).ok();
    let q = build_dns_query(0x4242, &domain, 1);
    sock.send_to(&q, dns_server).expect("send DNS query");
    let mut buf = [0u8; 4096];
    let (n, _) = sock.recv_from(&mut buf).expect("recv DNS answer");
    let ips = parse_dns_answers(&buf[..n]);
    let v4 = ips
        .iter()
        .find(|ip| ip.is_ipv4())
        .copied()
        .expect("A answer through TUN DNS hijack");
    assert!(
        matches!(v4, IpAddr::V4(v) if v.octets()[0] == 198 && v.octets()[1] == 18),
        "unexpected fake-ip: {}",
        v4
    );
    // IPv4 TCP echo through proxy
    let tcp_payload = format!("tun-{}-tcp", tag);
    let mut stream = std::net::TcpStream::connect_timeout(&SocketAddr::new(v4, tcp_port), deadline)
        .expect("TCP connect through TUN");
    stream.set_read_timeout(Some(deadline)).ok();
    stream.set_write_timeout(Some(deadline)).ok();
    use std::io::{Read, Write};
    stream.write_all(tcp_payload.as_bytes()).expect("TCP write");
    let mut got = vec![0u8; tcp_payload.len()];
    stream.read_exact(&mut got).expect("TCP read echo");
    assert_eq!(got, tcp_payload.as_bytes(), "TCP echo mismatch");
    drop(stream);
    // IPv4 UDP echo through proxy
    let udp_payload = format!("tun-{}-udp", tag);
    let us = std::net::UdpSocket::bind("0.0.0.0:0").expect("UDP client bind");
    us.set_read_timeout(Some(deadline)).ok();
    us.send_to(udp_payload.as_bytes(), SocketAddr::new(v4, udp_port))
        .expect("UDP send");
    let mut ubuf = [0u8; 2048];
    let (un, _) = us.recv_from(&mut ubuf).expect("UDP recv echo");
    assert_eq!(&ubuf[..un], udp_payload.as_bytes(), "UDP echo mismatch");
    // IPv6 TCP echo using fake IPv6 from DNS hijack (AAAA).
    let q6 = build_dns_query(0x4343, &domain, 28);
    sock.send_to(&q6, dns_server).expect("send AAAA query");
    let (n6, _) = sock.recv_from(&mut buf).expect("recv AAAA answer");
    let ips6 = parse_dns_answers(&buf[..n6]);
    if let Some(v6) = ips6.iter().find(|ip| ip.is_ipv6()).copied() {
        let p6 = format!("tun-{}-tcp6", tag);
        let mut s6 = std::net::TcpStream::connect_timeout(&SocketAddr::new(v6, tcp_port), deadline)
            .expect("TCP6 connect through TUN");
        s6.set_read_timeout(Some(deadline)).ok();
        s6.set_write_timeout(Some(deadline)).ok();
        s6.write_all(p6.as_bytes()).expect("TCP6 write");
        let mut g6 = vec![0u8; p6.len()];
        s6.read_exact(&mut g6).expect("TCP6 read echo");
        assert_eq!(g6, p6.as_bytes(), "TCP6 echo mismatch");
    }
    println!("TUN_CLIENT_OK tag={}", tag);
}

fn run_client(domain: &str, tcp_port: u16, udp_port: u16, tag: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let spec = serde_json::json!({
        "domain": domain,
        "dns_server": "198.18.0.53:53",
        "tcp_port": tcp_port,
        "udp_port": udp_port,
        "tag": tag,
    });
    let out = std::process::Command::new(exe)
        .args(["--exact", "tun_client_helper", "--nocapture"])
        .env("TUN_CLIENT_SPEC", spec.to_string())
        .output()
        .map_err(|e| format!("spawn tun client: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "tun client failed: {}\n{}{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

fn shell_has_rule() -> bool {
    let out = std::process::Command::new("ip")
        .args(["rule", "show"])
        .output();
    out.map(|o| {
        String::from_utf8_lossy(&o.stdout)
            .lines()
            .any(|l| l.contains("lookup 2022") || l.contains("pref 2024"))
    })
    .unwrap_or(false)
}

fn interface_exists(name: &str) -> bool {
    std::process::Command::new("ip")
        .args(["link", "show", "dev", name])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mihomo_tun_real_traffic_dns_rules_and_cleanup() {
    if let Err(reason) = can_tun() {
        if std::env::var("OBSIDIAN_REQUIRE_TUN").as_deref() == Ok("1") {
            panic!("TUN_TEST_BLOCKED: {}", reason);
        }
        println!("TUN_TEST_BLOCKED: {}", reason);
        return;
    }
    let bin = ensure_mihomo();
    let ss = spawn_ss_server("aes-128-gcm", "matrix-password").await;
    let vless = spawn_vless_server(VLESS_UUID).await;
    let vmess = spawn_vmess_server(VMESS_UUID).await;
    let mock_dns = spawn_dns_mock(vec![
        (
            "unused-upstream.example".to_string(),
            1,
            "192.0.2.9".parse::<IpAddr>().unwrap(),
        ),
        (
            "tun-target.test".to_string(),
            1,
            "192.0.2.99".parse::<IpAddr>().unwrap(),
        ),
    ])
    .await;

    let dir = tempfile::tempdir().unwrap();
    let _ = std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755));
    let data = dir.path().join("data");
    let runtime = dir.path().join("run");
    std::fs::create_dir_all(&runtime).unwrap();
    let controller_socket = runtime.join("mihomo.sock");
    let helper_socket = dir.path().join("helper.sock");
    spawn_real_helper(&helper_socket);
    let (uid, gid) = nobody();
    let data_s = data.to_string_lossy().to_string();
    let bin_s = bin.to_string_lossy().to_string();
    let helper_s = helper_socket.to_string_lossy().to_string();
    let runtime_s = runtime.to_string_lossy().to_string();
    let ctrl_s = controller_socket.to_string_lossy().to_string();
    let service = Arc::new(
        tokio::task::spawn_blocking(move || {
            AdapterService::new_with_run_user(
                std::path::PathBuf::from(data_s),
                bin_s,
                helper_s,
                runtime_s,
                ctrl_s,
                uid,
                gid,
            )
        })
        .await
        .expect("join")
        .expect("service"),
    );

    let device = "obsittest0";
    // Profile with all three protocol proxies; rule selection switches proxy by
    // target domain, and REJECT blocks blocked.test.
    let proxy_block = format!(
        "{}{}{}",
        ss_proxy_block(ss.addr.port()),
        vl_proxy_block(vless.addr.port(), VLESS_UUID),
        vm_proxy_block(vmess.addr.port(), VMESS_UUID)
    );
    let rules = "  - DOMAIN-SUFFIX,blocked.test,REJECT\n  - DOMAIN,tun-target.test,PROXY\n  - IP-CIDR,192.0.2.0/24,PROXY\n  - MATCH,DIRECT\n";
    let yaml = tls_in_profile_yaml(&proxy_block, rules, device, mock_dns.addr.port());
    let imported = match service
        .handle(EngineRequest::ProfileImport {
            name: "tun".into(),
            content: yaml.clone(),
        })
        .await
    {
        EngineResponse::Profile(p) => p,
        other => panic!("import tun profile: {:?}", other),
    };
    match service
        .handle(EngineRequest::ProfileValidate {
            content: yaml.clone(),
        })
        .await
    {
        EngineResponse::Validation { valid, message } => {
            assert!(valid, "TUN profile validation: {}", message)
        }
        other => panic!("validate: {:?}", other),
    }
    support::expect_ok(
        service
            .handle(EngineRequest::ProfileUse {
                id: imported.id.clone(),
            })
            .await,
    );
    // TUN status and handoff state
    match service.handle(EngineRequest::TunStatus).await {
        EngineResponse::Tun(t) => {
            assert!(t.enable, "TUN not active");
            assert_eq!(t.stack.as_deref(), Some("gvisor"));
            assert!(t.auto_route);
            assert!(!t.auto_redirect);
        }
        other => panic!("tun status: {:?}", other),
    }
    assert!(interface_exists(device), "helper TUN interface missing");
    assert!(shell_has_rule(), "helper routing rules missing");
    let runtime_yaml = std::fs::read_to_string(runtime.join("mihomo.yaml")).unwrap();
    assert!(runtime_yaml.contains("file-descriptor: 100"));
    assert!(runtime_yaml.contains("auto-route: false"));
    assert!(runtime_yaml.contains("auto-redirect: false"));
    // select each protocol and run real TCP+UDP+IPv6 client traffic through TUN
    for (proxy, server, tag) in [
        ("ss-a", &ss, "ss"),
        ("vl-a", &vless, "vless"),
        ("vm-a", &vmess, "vmess"),
    ] {
        support::expect_ok(
            service
                .handle(EngineRequest::GroupSelect {
                    group: "PROXY".into(),
                    proxy: proxy.into(),
                })
                .await,
        );
        if let Err(err) = run_client("tun-target.test", 80, 5353, tag) {
            let mihomo_log =
                std::fs::read_to_string(runtime.join("mihomo.log")).unwrap_or_default();
            let runtime_cfg =
                std::fs::read_to_string(runtime.join("mihomo.yaml")).unwrap_or_default();
            let seen = server.targets.lock().unwrap().clone();
            panic!(
                "real TUN client traffic failed tag={}:\n{}\n--- server targets={:?} accepted={} datagrams={} ---\n--- mihomo.log ---\n{}\n--- mihomo.yaml ---\n{}",
                tag,
                err,
                seen,
                server.accepted.load(Ordering::SeqCst),
                server.datagrams.load(Ordering::SeqCst),
                mihomo_log,
                runtime_cfg
            );
        }
        assert!(
            server.target_seen("tun-target.test", 80),
            "{}: proxy server did not observe TCP target",
            tag
        );
        // UDP destinations are resolved by Mihomo before proxy UDP send, so
        // the proxy sees the resolved IP rather than the fake-IP hostname.
        assert!(
            server.target_seen("192.0.2.99", 5353),
            "{}: proxy server did not observe UDP target",
            tag
        );
        assert!(
            server.accepted.load(Ordering::SeqCst) >= 1,
            "{}: no TCP accepted",
            tag
        );
        assert!(
            server.datagrams.load(Ordering::SeqCst) >= 1,
            "{}: no UDP datagram",
            tag
        );
    }
    // Actual routing probe through TUN reports the real rule/proxy path.
    match service
        .handle(EngineRequest::RoutingTest {
            destination: "tun-target.test:80".into(),
        })
        .await
    {
        EngineResponse::RoutingDecision(decision) => {
            assert!(
                decision.contains("IPCIDR") && decision.contains("PROXY"),
                "unexpected routing decision: {}",
                decision
            );
            assert!(
                decision.contains("vm-a"),
                "proxy chain missing vm-a: {}",
                decision
            );
        }
        other => {
            let mihomo_log =
                std::fs::read_to_string(runtime.join("mihomo.log")).unwrap_or_default();
            let lines: Vec<&str> = mihomo_log.lines().collect();
            let tail = lines[lines.len().saturating_sub(80)..].join("\n");
            panic!(
                "routing test: {:?}\n--- mihomo.log tail ---\n{}",
                other, tail
            );
        }
    }
    // REJECT rule: client must fail to establish TCP echo.
    let rej = run_client("blocked.test", 80, 5353, "reject");
    assert!(rej.is_err(), "REJECT rule unexpectedly forwarded traffic");
    // Profile switch (same TUN settings, new config) must restart cleanly with
    // a fresh descriptor and leave exactly one TUN interface/rules.
    let second = tls_in_profile_yaml(&proxy_block, rules, device, mock_dns.addr.port());
    let p2 = match service
        .handle(EngineRequest::ProfileImport {
            name: "tun2".into(),
            content: second,
        })
        .await
    {
        EngineResponse::Profile(p) => p,
        other => panic!("import second: {:?}", other),
    };
    support::expect_ok(
        service
            .handle(EngineRequest::ProfileUse { id: p2.id.clone() })
            .await,
    );
    assert!(interface_exists(device));
    // Shutdown must destroy interface, routes and rules.
    service.shutdown();
    assert!(!interface_exists(device), "TUN interface left behind");
    assert!(!shell_has_rule(), "TUN routing rules left behind");
    // Router table should be empty after destroy
    let route = std::process::Command::new("ip")
        .args(["route", "show", "table", "2022"])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&route.stdout).trim().is_empty(),
        "TUN table still has routes"
    );
    ss.abort();
    vless.abort();
    vmess.abort();
    drop(mock_dns);
}
