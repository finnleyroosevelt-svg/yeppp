use crate::daemon::DaemonCore;
use obsidian_common::{IpcRequest, IpcResponse, ObsidianError, PeerCredentials, Result};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// SD_LISTEN_FDS_START: first passed fd number from systemd.
const SD_LISTEN_FDS_START: i32 = 3;

/// Check whether systemd socket activation is in effect.
/// Returns true only if LISTEN_FDS and LISTEN_PID are set and match this process.
/// Validates LISTEN_FDS count >= 1 and LISTEN_PID matches current process.
#[allow(clippy::bool_assert_comparison)]
pub fn is_socket_activated() -> bool {
    match (std::env::var("LISTEN_FDS"), std::env::var("LISTEN_PID")) {
        (Ok(fds_str), Ok(pid_str)) => {
            // Non-numeric values must return false, not silently convert to 0.
            let fds: usize = match fds_str.parse() {
                Ok(v) => v,
                Err(_) => return false,
            };
            let pid: u32 = match pid_str.parse() {
                Ok(v) => v,
                Err(_) => return false,
            };
            pid == std::process::id() && fds >= 1 && fds <= 128
        }
        _ => false,
    }
}

/// Return the number of file descriptors passed by systemd, or 0 if not activated.
pub fn listen_fds_count() -> usize {
    if !is_socket_activated() {
        return 0;
    }
    std::env::var("LISTEN_FDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

/// Parse LISTEN_FDNAMES (colon-separated) into a list of names.
/// Returns an empty vec if LISTEN_FDNAMES is not set.
pub fn listen_fd_names() -> Vec<String> {
    std::env::var("LISTEN_FDNAMES")
        .ok()
        .map(|s| s.split(':').map(|n| n.to_string()).collect())
        .unwrap_or_default()
}

/// Select the fd index for the main listener.
/// If LISTEN_FDNAMES is set, find the index of the name matching `target`.
/// Otherwise, use index 0 (the first fd, fd 3).
/// Returns the raw fd number (SD_LISTEN_FDS_START + index).
pub fn select_listener_fd(target: &str) -> Option<i32> {
    if !is_socket_activated() {
        return None;
    }
    let count = listen_fds_count();
    if count == 0 {
        return None;
    }
    let names = listen_fd_names();
    let idx = if names.is_empty() {
        0
    } else {
        // Find matching name; fall back to index 0 if not found.
        names.iter().position(|n| n == target).unwrap_or(0)
    };
    if idx >= count {
        return None;
    }
    Some(SD_LISTEN_FDS_START + idx as i32)
}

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
    // Socket activation (systemd): if LISTEN_FDS/LISTEN_PID are set and match
    // this process, use the passed file descriptor instead of binding ourselves.
    let socket_activated = is_socket_activated();

    let listener = if socket_activated {
        // Select the correct fd based on LISTEN_FDNAMES or default to index 0.
        let fd_idx = select_listener_fd("obsidian")
            .or_else(|| select_listener_fd("obsidianctl"))
            .unwrap_or(SD_LISTEN_FDS_START);
        use std::os::unix::io::FromRawFd;
        let std_listener = unsafe { std::os::unix::net::UnixListener::from_raw_fd(fd_idx) };
        tokio::net::UnixListener::from_std(std_listener).map_err(ObsidianError::Io)?
    } else {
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
        let l = tokio::net::UnixListener::bind(socket_path).map_err(ObsidianError::Io)?;
        // Group-accessible so unprivileged clients can reach the authorization
        // endpoints; all privileged operations require Polkit/root in Core.
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o660))
            .map_err(ObsidianError::Io)?;
        l
    };
    // Idle-exit: if no connection arrives within 30 seconds, request shutdown
    // so the daemon returns to 0 MiB RSS and systemd socket-activation can
    // re-launch it on the next request.
    // Uses biased select to prefer accepting connections over the idle timer,
    // plus a final short accept window on timeout to avoid dropping a connection
    // that arrived at the exact moment the timer fired.
    let idle_timeout = std::time::Duration::from_secs(30);
    let final_window = std::time::Duration::from_millis(50);
    let mut idle_timer = Box::pin(tokio::time::sleep(idle_timeout));
    loop {
        tokio::select! {
            biased;
            result = listener.accept() => {
                match result {
                    Ok((stream, _)) => {
                        // Reset idle timer on every accepted connection.
                        idle_timer = Box::pin(tokio::time::sleep(idle_timeout));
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
            _ = &mut idle_timer => {
                // Timer fired: do one final short accept to catch a connection
                // that arrived at the boundary.
                match tokio::time::timeout(final_window, listener.accept()).await {
                    Ok(Ok((stream, _))) => {
                        idle_timer = Box::pin(tokio::time::sleep(idle_timeout));
                        let core = core.clone();
                        tokio::spawn(async move {
                            handle_conn(stream, core).await;
                        });
                    }
                    _ => {
                        tracing::info!("idle timeout expired, requesting shutdown");
                        core.request_shutdown();
                        return Ok(());
                    }
                }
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
                    match &resp {
                        IpcResponse::Events(evs) => {
                            if !evs.is_empty() {
                                if write_resp(&mut stream, &resp).await.is_err() {
                                    break;
                                }
                                if let Some(last) = evs.last() {
                                    last_ts = Some(last.timestamp);
                                }
                            }
                        }
                        other => {
                            if write_resp(&mut stream, other).await.is_err() {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    #[test]
    fn test_is_socket_activated_no_fds() {
        // When LISTEN_FDS is not set, socket activation is off.
        let _ = env::remove_var("LISTEN_FDS");
        let _ = env::remove_var("LISTEN_PID");
        assert!(!is_socket_activated(), "LISTEN_FDS unset => not activated");
    }

    #[test]
    fn test_is_socket_activated_matching_pid() {
        // When LISTEN_FDS=1 and LISTEN_PID matches current PID, activation is on.
        let _ = env::set_var("LISTEN_FDS", "1");
        let _ = env::set_var("LISTEN_PID", std::process::id().to_string());
        assert!(
            is_socket_activated(),
            "matching PID + LISTEN_FDS=1 => activated"
        );
        // Cleanup
        let _ = env::remove_var("LISTEN_FDS");
        let _ = env::remove_var("LISTEN_PID");
    }

    #[test]
    fn test_is_socket_activated_non_matching_pid() {
        // LISTEN_FDS set but PID mismatch => not activated.
        let _ = env::set_var("LISTEN_FDS", "1");
        let _ = env::set_var("LISTEN_PID", "999999");
        assert!(!is_socket_activated(), "non-matching PID => not activated");
        // Cleanup
        let _ = env::remove_var("LISTEN_FDS");
        let _ = env::remove_var("LISTEN_PID");
    }

    #[test]
    fn test_is_socket_activated_zero_fds() {
        // LISTEN_FDS=0 means no fds => not activated.
        let _ = env::set_var("LISTEN_FDS", "0");
        let _ = env::set_var("LISTEN_PID", std::process::id().to_string());
        assert!(!is_socket_activated(), "LISTEN_FDS=0 => not activated");
        // Cleanup
        let _ = env::remove_var("LISTEN_FDS");
        let _ = env::remove_var("LISTEN_PID");
    }

    #[test]
    fn test_is_socket_activated_multi_fds() {
        // LISTEN_FDS=3 means 3 fds, activation on if PID matches.
        let _ = env::set_var("LISTEN_FDS", "3");
        let _ = env::set_var("LISTEN_PID", std::process::id().to_string());
        assert!(
            is_socket_activated(),
            "matching PID + LISTEN_FDS=3 => activated"
        );
        // Cleanup
        let _ = env::remove_var("LISTEN_FDS");
        let _ = env::remove_var("LISTEN_PID");
    }

    #[test]
    fn test_is_socket_activated_invalid_fds() {
        // LISTEN_FDS=abc (non-numeric) => not activated.
        let _ = env::set_var("LISTEN_FDS", "abc");
        let _ = env::set_var("LISTEN_PID", std::process::id().to_string());
        assert!(
            !is_socket_activated(),
            "non-numeric LISTEN_FDS => not activated"
        );
        // Cleanup
        let _ = env::remove_var("LISTEN_FDS");
        let _ = env::remove_var("LISTEN_PID");
    }

    #[test]
    fn test_listen_fds_count_zero_when_not_activated() {
        let _ = env::remove_var("LISTEN_FDS");
        let _ = env::remove_var("LISTEN_PID");
        assert_eq!(listen_fds_count(), 0, "not activated => 0 fds");
    }

    #[test]
    fn test_listen_fds_count_matching() {
        let _ = env::set_var("LISTEN_FDS", "3");
        let _ = env::set_var("LISTEN_PID", std::process::id().to_string());
        assert_eq!(listen_fds_count(), 3, "matching => 3 fds");
        let _ = env::remove_var("LISTEN_FDS");
        let _ = env::remove_var("LISTEN_PID");
    }

    #[test]
    fn test_listen_fd_names_empty() {
        let _ = env::remove_var("LISTEN_FDNAMES");
        assert!(listen_fd_names().is_empty(), "unset => empty");
    }

    #[test]
    fn test_listen_fd_names_parsed() {
        let _ = env::set_var("LISTEN_FDNAMES", "obsidian:obsidianctl");
        let names = listen_fd_names();
        assert_eq!(
            names,
            vec!["obsidian".to_string(), "obsidianctl".to_string()]
        );
        let _ = env::remove_var("LISTEN_FDNAMES");
    }

    #[test]
    fn test_select_listener_fd_not_activated() {
        let _ = env::remove_var("LISTEN_FDS");
        let _ = env::remove_var("LISTEN_PID");
        assert!(
            select_listener_fd("obsidian").is_none(),
            "not activated => None"
        );
    }

    #[test]
    fn test_select_listener_fd_default_index() {
        let _ = env::set_var("LISTEN_FDS", "2");
        let _ = env::set_var("LISTEN_PID", std::process::id().to_string());
        let _ = env::remove_var("LISTEN_FDNAMES");
        assert_eq!(select_listener_fd("obsidian"), Some(3), "default => fd 3");
        let _ = env::remove_var("LISTEN_FDS");
        let _ = env::remove_var("LISTEN_PID");
    }

    #[test]
    fn test_select_listener_fd_by_name() {
        let _ = env::set_var("LISTEN_FDS", "2");
        let _ = env::set_var("LISTEN_PID", std::process::id().to_string());
        let _ = env::set_var("LISTEN_FDNAMES", "obsidianctl:obsidian");
        assert_eq!(select_listener_fd("obsidian"), Some(4), "named => fd 4");
        let _ = env::remove_var("LISTEN_FDS");
        let _ = env::remove_var("LISTEN_PID");
        let _ = env::remove_var("LISTEN_FDNAMES");
    }

    #[test]
    fn test_select_listener_fd_out_of_bounds() {
        let _ = env::set_var("LISTEN_FDS", "1");
        let _ = env::set_var("LISTEN_PID", std::process::id().to_string());
        let _ = env::set_var("LISTEN_FDNAMES", "obsidianctl:obsidian");
        // idx=1 but count=1 => out of bounds => None
        assert!(
            select_listener_fd("obsidian").is_none(),
            "out of bounds => None"
        );
        let _ = env::remove_var("LISTEN_FDS");
        let _ = env::remove_var("LISTEN_PID");
        let _ = env::remove_var("LISTEN_FDNAMES");
    }

    #[test]
    fn test_is_socket_activated_upper_bound() {
        let _ = env::set_var("LISTEN_FDS", "129");
        let _ = env::set_var("LISTEN_PID", std::process::id().to_string());
        assert!(!is_socket_activated(), "LISTEN_FDS > 128 => not activated");
        let _ = env::remove_var("LISTEN_FDS");
        let _ = env::remove_var("LISTEN_PID");
    }
}
