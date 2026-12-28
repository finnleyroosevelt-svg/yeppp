use crate::daemon::DaemonCore;
use obsidian_common::{IpcRequest, IpcResponse, ObsidianError, PeerCredentials, Result};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub fn peer_credentials(stream: &UnixStream) -> Result<PeerCredentials> {
    let fd = stream.as_raw_fd();
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if ret != 0 {
        return Err(ObsidianError::Internal("getsockopt failed".into()));
    }
    Ok(PeerCredentials {
        pid: cred.pid as u32,
        uid: cred.uid,
        gid: cred.gid,
    })
}

fn peer_creds_from_tokio(stream: &tokio::net::UnixStream) -> Option<PeerCredentials> {
    let fd = stream.as_raw_fd();
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if ret != 0 {
        return None;
    }
    Some(PeerCredentials {
        pid: cred.pid as u32,
        uid: cred.uid,
        gid: cred.gid,
    })
}

pub async fn run_server(socket_path: &str, core: Arc<DaemonCore>) -> Result<()> {
    // Refuse to replace a live daemon's socket; remove only a stale socket.
    if std::path::Path::new(socket_path).exists() {
        match std::os::unix::net::UnixStream::connect(socket_path) {
            Ok(_) => {
                return Err(ObsidianError::Conflict(format!(
                    "IPC socket {} is already in use",
                    socket_path
                )));
            }
            Err(_) => {
                std::fs::remove_file(socket_path).map_err(ObsidianError::Io)?;
            }
        }
    }
    if let Some(parent) = std::path::Path::new(socket_path).parent() {
        std::fs::create_dir_all(parent).map_err(ObsidianError::Io)?;
    }
    let listener = tokio::net::UnixListener::bind(socket_path).map_err(ObsidianError::Io)?;
    // Group-accessible so unprivileged clients can reach the authorization
    // endpoints; all privileged operations require Polkit/root in Core.
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o660))
        .map_err(ObsidianError::Io)?;
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let core = core.clone();
                tokio::spawn(async move {
                    handle_conn(stream, core).await;
                });
            }
            Err(e) => {
                tracing::warn!("IPC accept error: {}", e);
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
    }
}

async fn handle_conn(mut stream: tokio::net::UnixStream, core: Arc<DaemonCore>) {
    let Some(peer) = peer_creds_from_tokio(&stream) else {
        return;
    };
    loop {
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
                let resp = IpcResponse::Error {
                    code: "BAD_REQUEST".into(),
                    message: "invalid json".into(),
                };
                let _ = write_resp(&mut stream, &resp).await;
                continue;
            }
        };
        match req {
            IpcRequest::EventsFollow { since } => {
                // Server-side streaming: push new events as they arrive,
                // advancing `since` to the last delivered timestamp.
                let mut last_ts = since;
                loop {
                    let core_poll = core.clone();
                    let peer_poll = peer.clone();
                    let resp = tokio::task::spawn_blocking(move || {
                        core_poll
                            .handle_request(IpcRequest::EventsFollow { since: last_ts }, peer_poll)
                    })
                    .await
                    .unwrap_or_else(|_| IpcResponse::Error {
                        code: "INTERNAL".into(),
                        message: "event poll task failed".into(),
                    });
                    match resp {
                        IpcResponse::Events(evs) => {
                            if !evs.is_empty() {
                                if write_resp(&mut stream, &IpcResponse::Events(evs.clone()))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                                if let Some(last) = evs.last() {
                                    last_ts = Some(last.timestamp);
                                }
                            }
                        }
                        other => {
                            if write_resp(&mut stream, &other).await.is_err() {
                                break;
                            }
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
            }
            _ => {
                let core_req = core.clone();
                let peer_req = peer.clone();
                let resp =
                    tokio::task::spawn_blocking(move || core_req.handle_request(req, peer_req))
                        .await
                        .unwrap_or_else(|_| IpcResponse::Error {
                            code: "INTERNAL".into(),
                            message: "request handler failed".into(),
                        });
                if write_resp(&mut stream, &resp).await.is_err() {
                    break;
                }
            }
        }
    }
}

async fn write_resp(
    stream: &mut tokio::net::UnixStream,
    resp: &IpcResponse,
) -> std::io::Result<()> {
    let payload = serde_json::to_vec(resp).map_err(std::io::Error::other)?;
    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(&payload);
    stream.write_all(&buf).await?;
    stream.flush().await?;
    Ok(())
}
