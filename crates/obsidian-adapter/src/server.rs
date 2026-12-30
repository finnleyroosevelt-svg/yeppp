use crate::service::AdapterService;
use obsidian_common::{EngineRequest, EngineResponse, MAX_FRAME_SIZE};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::sync::watch;
use tracing::{info, warn};

fn peer_creds(stream: &tokio::net::UnixStream) -> Option<(u32, u32)> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let ret = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if ret != 0 {
        return None;
    }
    Some((cred.uid, cred.pid as u32))
}

async fn write_engine_resp(
    stream: &mut tokio::net::UnixStream,
    resp: &EngineResponse,
) -> std::io::Result<()> {
    let payload = serde_json::to_vec(resp).map_err(std::io::Error::other)?;
    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(&payload);
    stream.write_all(&buf).await?;
    stream.flush().await?;
    Ok(())
}

/// Serve typed EngineRequest operations on the adapter Unix socket. Only the
/// direct parent daemon (same uid, expected pid) may connect.
pub async fn serve(
    socket_path: &str,
    service: Arc<AdapterService>,
    parent_pid: u32,
    uid: u32,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let sock_path = std::path::Path::new(socket_path);
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if sock_path.exists() {
        match std::os::unix::net::UnixStream::connect(sock_path) {
            Ok(_) => anyhow::bail!(
                "another obsidian-adapter is already listening on {}",
                socket_path
            ),
            Err(_) => {
                let _ = std::fs::remove_file(sock_path);
            }
        }
    }
    let listener = UnixListener::bind(sock_path)?;
    std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600))?;
    let mut parent_tick = tokio::time::interval(std::time::Duration::from_secs(1));
    info!("obsidian-adapter listening on {}", socket_path);

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = parent_tick.tick() => {
                if unsafe { libc::getppid() } as u32 != parent_pid {
                    info!("supervising daemon exited; shutting down adapter");
                    let _ = shutdown_tx.send(true);
                    break;
                }
            }
            res = listener.accept() => {
                let (mut stream, _) = match res {
                    Ok(v) => v,
                    Err(_) => {
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        continue;
                    }
                };
                if peer_creds(&stream) != Some((uid, parent_pid)) {
                    warn!("rejected adapter socket connection with unexpected peer credentials");
                    drop(stream);
                    continue;
                }
                let service = service.clone();
                let shutdown_tx = shutdown_tx.clone();
                tokio::spawn(async move {
                    loop {
                        let mut lenbuf = [0u8; 4];
                        if stream.read_exact(&mut lenbuf).await.is_err() {
                            break;
                        }
                        let len = u32::from_be_bytes(lenbuf) as usize;
                        if len > MAX_FRAME_SIZE {
                            break;
                        }
                        let mut payload = vec![0u8; len];
                        if stream.read_exact(&mut payload).await.is_err() {
                            break;
                        }
                        let req: EngineRequest = match serde_json::from_slice(&payload) {
                            Ok(r) => r,
                            Err(_) => {
                                let resp = EngineResponse::Error {
                                    code: "BAD_REQUEST".into(),
                                    message: "invalid json".into(),
                                };
                                if write_engine_resp(&mut stream, &resp).await.is_err() {
                                    break;
                                }
                                continue;
                            }
                        };
                        let is_shutdown = matches!(req, EngineRequest::Shutdown);
                        let resp = service.handle(req).await;
                        if write_engine_resp(&mut stream, &resp).await.is_err() {
                            break;
                        }
                        if is_shutdown {
                            let _ = shutdown_tx.send(true);
                            break;
                        }
                    }
                });
            }
        }
    }
    let _ = std::fs::remove_file(socket_path);
    Ok(())
}
