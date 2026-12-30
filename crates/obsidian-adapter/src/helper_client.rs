//! Client for the daemon's narrow privileged helper socket.
//! Only TUN creation/destruction are used by the adapter; the daemon owns the
//! actual TUN interface, routes, firewall policy and cleanup.

use obsidian_common::{HelperRequest, HelperResponse};
use std::os::unix::io::{IntoRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

pub const HELPER_SOCKET: &str = "/run/obsidian/helper.sock";

static HELPER_PATH: std::sync::OnceLock<String> = std::sync::OnceLock::new();

pub fn set_helper_socket_path(path: &str) {
    let _ = HELPER_PATH.set(path.to_string());
}

fn helper_path() -> &'static str {
    HELPER_PATH
        .get()
        .map(|s| s.as_str())
        .unwrap_or(HELPER_SOCKET)
}

fn call_at(path: &str, req: &HelperRequest) -> Result<(HelperResponse, Option<RawFd>), String> {
    let payload = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    let stream = UnixStream::connect(path)
        .map_err(|e| format!("privileged helper unavailable: {}", e))?;
    stream.set_read_timeout(Some(Duration::from_secs(15))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(5))).ok();
    let fd = stream.into_raw_fd();
    let res = (|| -> Result<(HelperResponse, Option<RawFd>), String> {
        obsidian_common::helper_io::send_frame_fd(fd, &payload, None)
            .map_err(|e| format!("helper send: {}", e))?;
        let (resp_bytes, passed_fd) = obsidian_common::helper_io::recv_frame_fd(fd)
            .map_err(|e| format!("helper recv: {}", e))?;
        let resp: HelperResponse = match serde_json::from_slice(&resp_bytes) {
            Ok(r) => r,
            Err(e) => {
                if let Some(f) = passed_fd {
                    unsafe { libc::close(f) };
                }
                return Err(format!("helper response: {}", e));
            }
        };
        Ok((resp, passed_fd))
    })();
    unsafe { libc::close(fd) };
    if let Ok((_, Some(f))) = &res {
        // Received descriptors must not leak into unrelated children.
        unsafe {
            let flags = libc::fcntl(*f, libc::F_GETFD);
            if flags >= 0 {
                libc::fcntl(*f, libc::F_SETFD, flags | libc::FD_CLOEXEC);
            }
        }
    }
    res
}

fn call(req: &HelperRequest) -> Result<(HelperResponse, Option<RawFd>), String> {
    call_at(helper_path(), req)
}

pub fn create_tun_at(
    socket: &str,
    name: &str,
    mtu: u16,
    auto_route: bool,
) -> Result<RawFd, String> {
    let req = HelperRequest::CreateTun {
        name: name.to_string(),
        mtu,
        auto_route,
    };
    let (resp, fd) = call_at(socket, &req)?;
    match resp {
        HelperResponse::Ok => match fd {
            Some(fd) => Ok(fd),
            None => Err("helper did not return a TUN descriptor".into()),
        },
        HelperResponse::Error { message } => {
            if let Some(fd) = fd {
                unsafe { libc::close(fd) };
            }
            Err(message)
        }
        _ => {
            if let Some(fd) = fd {
                unsafe { libc::close(fd) };
            }
            Err("unexpected helper response".into())
        }
    }
}

pub fn create_tun(name: &str, mtu: u16, auto_route: bool) -> Result<RawFd, String> {
    create_tun_at(helper_path(), name, mtu, auto_route)
}

pub fn destroy_tun_at(socket: &str, name: &str) -> Result<(), String> {
    match call_at(
        socket,
        &HelperRequest::DestroyTun {
            name: name.to_string(),
        },
    )?
    .0
    {
        HelperResponse::Ok => Ok(()),
        HelperResponse::Error { message } => Err(message),
        _ => Err("unexpected helper response".into()),
    }
}

pub fn destroy_tun(name: &str) -> Result<(), String> {
    destroy_tun_at(helper_path(), name)
}
