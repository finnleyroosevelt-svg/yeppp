//! Client for the daemon's narrow privileged helper socket.
//! Used for TUN creation and authorization of inbound proxied connections.

use obsidian_common::{AuthorizeSource, HelperRequest, HelperResponse};
use std::os::unix::io::RawFd;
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

fn call(req: &HelperRequest) -> Result<(HelperResponse, Option<RawFd>), String> {
    let payload = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    let stream = UnixStream::connect(helper_path())
        .map_err(|e| format!("privileged helper unavailable: {}", e))?;
    stream.set_read_timeout(Some(Duration::from_secs(15))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(5))).ok();
    let fd = stream.into_raw_fd_std();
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
    res
}

trait RawFdExt {
    fn into_raw_fd_std(self) -> RawFd;
}

impl RawFdExt for UnixStream {
    fn into_raw_fd_std(self) -> RawFd {
        use std::os::unix::io::IntoRawFd;
        self.into_raw_fd()
    }
}

pub fn create_tun(name: &str, mtu: u16, auto_route: bool) -> Result<RawFd, String> {
    let req = HelperRequest::CreateTun {
        name: name.to_string(),
        mtu,
        auto_route,
    };
    let (resp, fd) = call(&req)?;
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

pub fn destroy_tun(name: &str) {
    let _ = call(&HelperRequest::DestroyTun {
        name: name.to_string(),
    });
}

pub fn authorize(
    pid: u32,
    uid: u32,
    comm: &str,
    protocol: obsidian_common::Protocol,
    family: obsidian_common::AddressFamily,
    dst: obsidian_common::Destination,
    source: Option<AuthorizeSource>,
) -> Result<(bool, String), String> {
    let req = HelperRequest::Authorize {
        pid,
        uid,
        comm: comm.to_string(),
        protocol,
        family,
        dst,
        source,
    };
    match call(&req)?.0 {
        HelperResponse::Authorized { allowed, reason } => Ok((allowed, reason)),
        HelperResponse::Error { message } => Err(message),
        _ => Err("unexpected helper response".into()),
    }
}

/// Ask Core whether a TUN-forwarded destination is allowed by an explicit
/// allow rule. Fails closed if the helper is unavailable.
pub fn authorize_tun(
    protocol: obsidian_common::Protocol,
    family: obsidian_common::AddressFamily,
    dst: obsidian_common::Destination,
) -> Result<(bool, String), String> {
    let req = HelperRequest::AuthorizeTun {
        protocol,
        family,
        dst,
    };
    match call(&req)?.0 {
        HelperResponse::Authorized { allowed, reason } => Ok((allowed, reason)),
        HelperResponse::Error { message } => Err(message),
        _ => Err("unexpected helper response".into()),
    }
}
