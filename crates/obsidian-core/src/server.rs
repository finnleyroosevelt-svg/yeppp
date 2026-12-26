use obsidian_common::{IpcRequest, IpcResponse, ObsidianError, PeerCredentials, Result, encode_frame, read_frame, write_frame};
use crate::daemon::DaemonCore;
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials as PeerCred};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::thread;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener as TokioUnixListener;

pub fn peer_credentials(stream: &UnixStream) -> Result<PeerCredentials> {
    let creds = getsockopt(stream.as_raw_fd(), PeerCred).map_err(|e| ObsidianError::Internal(e.to_string()))?;
    Ok(PeerCredentials {
        pid: creds.pid() as u32,
        uid: creds.uid(),
        gid: creds.gid(),
    })
}

pub async fn run_server(socket_path: &str, core: Arc<DaemonCore>) -> Result<()> {
    // remove stale socket
    let _ = std::fs::remove_file(socket_path);
    if let Some(parent) = std::path::Path::new(socket_path).parent() {
        std::fs::create_dir_all(parent).map_err(ObsidianError::Io)?;
    }
    let listener = TokioUnixListener::bind(socket_path).map_err(ObsidianError::Io)?;
    // set permissions 0660
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o660));
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let core = core.clone();
                tokio::spawn(async move {
                    handle_conn(stream, core).await;
                });
            }
            Err(_) => continue,
        }
    }
}

async fn handle_conn(mut stream: tokio::net::UnixStream, core: Arc<DaemonCore>) {
    // get peer creds via std stream? We need raw fd. Use nix on the tokio stream's fd.
    let peer = peer_creds_from_tokio(&stream).unwrap_or(PeerCredentials { pid: 0, uid: 65534, gid: 65534 });
    loop {
        // read 4-byte length
        let mut lenbuf = [0u8; 4];
        if stream.read_exact(&mut lenbuf).await.is_err() {
            break;
        }
        let len = u32::from_be_bytes(lenbuf) as usize;
        if len > obsidian_common::MAX_FRAME_SIZE {
            break;
        }
        let mut payload = vec![0u8; len];
        if stream.read_exact(&mut payload).await.is_err() {
            break;
        }
        let req: IpcRequest = match serde_json::from_slice(&payload) {
            Ok(r) => r,
            Err(_) => {
                let resp = IpcResponse::Error { code: "BAD_REQUEST".into(), message: "invalid json".into() };
                let _ = write_resp(&mut stream, &resp).await;
                continue;
            }
        };
        // handle EventsFollow streaming: send token then close? For simplicity, treat as one-shot returning recent events.
        let resp = core.handle_request(req, peer.clone());
        if write_resp(&mut stream, &resp).await.is_err() {
            break;
        }
    }
}

async fn write_resp(stream: &mut tokio::net::UnixStream, resp: &IpcResponse) -> std::io::Result<()> {
    let payload = serde_json::to_vec(resp).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(&payload);
    stream.write_all(&buf).await?;
    stream.flush().await?;
    Ok(())
}

fn peer_creds_from_tokio(stream: &tokio::net::UnixStream) -> Option<PeerCredentials> {
    // Use std conversion
    let std_stream = stream.as_fd();
    // nix getsockopt needs AsRawFd; use std::os::unix::io::AsRawFd on the borrowed fd via try_clone? 
    // Simpler: use libc getsockopt on the fd.
    use std::os::unix::io::AsRawFd;
    let fd = std_stream.as_raw_fd();
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let ret = unsafe {
        libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, &mut cred as *mut _ as *mut _, &mut len)
    };
    if ret != 0 { return None; }
    Some(PeerCredentials { pid: cred.pid as u32, uid: cred.uid, gid: cred.gid })
}
