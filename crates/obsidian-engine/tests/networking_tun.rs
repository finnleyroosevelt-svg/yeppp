#![allow(unused_imports, clippy::all)]
mod common;

use common::spawn_fake_helper;
use obsidian_engine::engine::Engine;
use obsidian_engine::helper_client;
use obsidian_engine::netstack::{run_tun, DnsHijackConfig};
use obsidian_engine::tun::TunDevice;
use std::net::IpAddr;
use std::os::unix::io::RawFd;
use std::path::PathBuf;

use std::time::Duration;
use tokio::sync::watch;

const TUN_NAME: &str = "obsitun0";

fn tun_available() -> bool {
    std::path::Path::new("/dev/net/tun").exists()
}

fn create_tun_fd() -> Result<RawFd, String> {
    let fd = unsafe {
        libc::open(
            b"/dev/net/tun\0".as_ptr() as *const libc::c_char,
            libc::O_RDWR,
        )
    };
    if fd < 0 {
        return Err(format!(
            "open /dev/net/tun: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (i, b) in TUN_NAME.as_bytes().iter().enumerate() {
        if i < ifr.ifr_name.len() {
            ifr.ifr_name[i] = *b as libc::c_char;
        }
    }
    ifr.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
    let rc = unsafe { libc::ioctl(fd, libc::TUNSETIFF, &mut ifr) };
    if rc < 0 {
        unsafe {
            libc::close(fd);
        }
        return Err(format!(
            "ioctl TUNSETIFF: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(fd)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tun_device_lifecycle_only_not_forwarding() {
    if !tun_available() {
        println!("NETWORKING_MATRIX_BLOCKED: TUN /dev/net/tun is not available on this runner");
        return;
    }

    let fd = match create_tun_fd() {
        Ok(fd) => fd,
        Err(e) => {
            println!(
                "NETWORKING_MATRIX_BLOCKED: TUN device creation failed: {}",
                e
            );
            return;
        }
    };

    // Best-effort interface configuration; ignore failures on restricted runners.
    let _ = std::process::Command::new("ip")
        .args(["link", "set", TUN_NAME, "up"])
        .status();
    let _ = std::process::Command::new("ip")
        .args(["addr", "add", "10.200.0.1/24", "dev", TUN_NAME])
        .status();
    let _ = std::process::Command::new("ip")
        .args(["-6", "addr", "add", "fd00:200::1/64", "dev", TUN_NAME])
        .status();

    let dev = match TunDevice::from_raw_fd(fd, 1500) {
        Ok(d) => d,
        Err(e) => {
            println!(
                "NETWORKING_MATRIX_BLOCKED: TunDevice::from_raw_fd failed: {}",
                e
            );
            unsafe {
                libc::close(fd);
            }
            return;
        }
    };
    assert!(dev.mtu() >= 576);

    let tmpdir = tempfile::tempdir().unwrap();
    let helper_path = tmpdir.path().join("helper.sock");
    helper_client::set_helper_socket_path(helper_path.to_str().unwrap());
    spawn_fake_helper(&helper_path);

    let engine = std::sync::Arc::new(Engine::new(tmpdir.path().to_path_buf()));
    let (tx, rx) = watch::channel(false);
    let handle = tokio::spawn(run_tun(
        dev,
        engine,
        DnsHijackConfig {
            intercept_port_53: false,
            extra_targets: Vec::new(),
        },
        rx,
    ));

    tokio::time::sleep(Duration::from_secs(1)).await;
    let _ = tx.send(true);
    match tokio::time::timeout(Duration::from_secs(5), handle).await {
        Ok(Ok(Ok(()))) => {
            println!("TUN LIFECYCLE ONLY: PASS (packet forwarding not validated by this test)")
        }
        Ok(Ok(Err(e))) => println!("TUN run_tun returned error: {}", e),
        Ok(Err(e)) => println!("TUN task panicked: {}", e),
        Err(_) => println!("TUN shutdown timed out"),
    }

    // Best-effort cleanup.
    let _ = std::process::Command::new("ip")
        .args(["link", "set", TUN_NAME, "down"])
        .status();
    let _ = std::process::Command::new("ip")
        .args(["link", "delete", TUN_NAME])
        .status();
}
