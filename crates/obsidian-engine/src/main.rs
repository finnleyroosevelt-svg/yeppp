use clap::Parser;
use obsidian_common::{EngineRequest, EngineResponse};
use obsidian_engine::Engine;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use tracing::info;

#[derive(Parser, Debug)]
#[command(name = "obsidian-engine", version)]
struct Args {
    #[arg(long, default_value = "/run/obsidian/engine.sock")]
    socket: String,
    #[arg(long, default_value = "/var/lib/obsidian/engine")]
    data: PathBuf,
    #[arg(long, default_value = "/run/obsidian/helper.sock")]
    helper: String,
}

/// Drop all capabilities, set no_new_privs, mark the process non-dumpable and
/// make sure it receives SIGTERM if the supervising daemon dies. The engine
/// must never hold CAP_NET_ADMIN/CAP_NET_RAW; privileged TUN creation is
/// delegated to the daemon over the helper socket.
fn harden_process(parent_pid: u32) {
    unsafe {
        // PR_SET_PDEATHSIG = 1
        if libc::prctl(1, libc::SIGTERM as libc::c_ulong, 0, 0, 0) != 0 {
            eprintln!("obsidian-engine: failed to set parent-death signal");
            std::process::exit(1);
        }
        // The parent may already have exited before PR_SET_PDEATHSIG.
        if libc::getppid() as u32 != parent_pid {
            eprintln!("obsidian-engine: supervising parent is gone");
            std::process::exit(1);
        }
        // PR_SET_DUMPABLE = 4
        if libc::prctl(4, 0, 0, 0, 0) != 0 {
            eprintln!("obsidian-engine: failed to disable core dumps/dumpability");
            std::process::exit(1);
        }
        // PR_CAP_AMBIENT = 47, PR_CAP_AMBIENT_CLEAR_ALL = 4
        if libc::prctl(47, 4, 0, 0, 0) != 0 {
            eprintln!("obsidian-engine: failed to clear ambient capabilities");
            std::process::exit(1);
        }
        // PR_SET_NO_NEW_PRIVS = 38
        if libc::prctl(38, 1, 0, 0, 0) != 0 {
            eprintln!("obsidian-engine: failed to set no_new_privs");
            std::process::exit(1);
        }
        #[repr(C)]
        struct CapHeader {
            version: u32,
            pid: i32,
        }
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct CapData {
            effective: u32,
            permitted: u32,
            inheritable: u32,
        }
        let header = CapHeader {
            version: 0x2008_0522,
            pid: 0,
        };
        let data = [CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        }; 2];
        if libc::syscall(libc::SYS_capset, &header as *const CapHeader, data.as_ptr()) != 0 {
            eprintln!("obsidian-engine: failed to drop capabilities");
            std::process::exit(1);
        }
        // Verify the capability sets are actually empty.
        let mut flat = [CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        }; 2];
        if libc::syscall(
            libc::SYS_capget,
            &header as *const CapHeader,
            flat.as_mut_ptr(),
        ) != 0
        {
            eprintln!("obsidian-engine: failed to verify dropped capabilities");
            std::process::exit(1);
        }
        if flat
            .iter()
            .any(|d| d.effective != 0 || d.permitted != 0 || d.inheritable != 0)
        {
            eprintln!("obsidian-engine: capabilities remain after drop");
            std::process::exit(1);
        }
        if libc::geteuid() == 0 {
            eprintln!("obsidian-engine: refusing to run as root");
            std::process::exit(1);
        }
    }
}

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

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    obsidian_engine::logging::init();
    let args = Args::parse();
    let parent_pid = unsafe { libc::getppid() } as u32;
    unsafe {
        libc::umask(0o077);
    }
    harden_process(parent_pid);
    obsidian_engine::helper_client::set_helper_socket_path(&args.helper);
    info!("starting obsidian-engine");

    let engine = Arc::new(Engine::new(args.data));
    engine.register_self();
    engine.load_active_profile().await;

    let sock_path = std::path::Path::new(&args.socket);
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if sock_path.exists() {
        // Refuse to unlink a live engine socket; remove only stale sockets.
        match std::os::unix::net::UnixStream::connect(sock_path) {
            Ok(_) => anyhow::bail!(
                "another obsidian-engine is already listening on {}",
                args.socket
            ),
            Err(_) => {
                let _ = std::fs::remove_file(sock_path);
            }
        }
    }
    let listener = UnixListener::bind(sock_path)?;
    std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600))?;
    let uid = unsafe { libc::geteuid() };
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

    // SIGTERM/SIGINT trigger a clean shutdown (drain TUN datapath and remove
    // the TUN interface through the daemon helper before exiting).
    {
        let tx = shutdown_tx.clone();
        tokio::spawn(async move {
            use tokio::signal::unix::{signal, SignalKind};
            let mut term = signal(SignalKind::terminate()).ok();
            let mut int = signal(SignalKind::interrupt()).ok();
            match (&mut term, &mut int) {
                (Some(t), Some(i)) => {
                    tokio::select! {
                        _ = t.recv() => {}
                        _ = i.recv() => {}
                    }
                }
                (Some(t), None) => {
                    let _ = t.recv().await;
                }
                (None, Some(i)) => {
                    let _ = i.recv().await;
                }
                (None, None) => loop {
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                },
            }
            let _ = tx.send(true);
        });
    }

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        if unsafe { libc::getppid() } as u32 != parent_pid {
            info!("supervising parent exited; shutting down");
            break;
        }
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            res = listener.accept() => {
                let (mut stream, _) = match res {
                    Ok(v) => v,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                // Only the supervising daemon (same uid, direct parent) may
                // control the engine.
                if peer_creds(&stream) != Some((uid, parent_pid)) {
                    drop(stream);
                    continue;
                }
                let engine = engine.clone();
                let shutdown_tx = shutdown_tx.clone();
                tokio::spawn(async move {
                    loop {
                        let mut lenbuf = [0u8; 4];
                        if stream.read_exact(&mut lenbuf).await.is_err() { break; }
                        let len = u32::from_be_bytes(lenbuf) as usize;
                        if len > obsidian_common::MAX_FRAME_SIZE { break; }
                        let mut payload = vec![0u8; len];
                        if stream.read_exact(&mut payload).await.is_err() { break; }
                        let req: EngineRequest = match serde_json::from_slice(&payload) {
                            Ok(r) => r,
                            Err(_) => {
                                let resp = EngineResponse::Error { code: "BAD_REQUEST".into(), message: "invalid json".into() };
                                if write_engine_resp(&mut stream, &resp).await.is_err() { break; }
                                continue;
                            }
                        };
                        let is_shutdown = matches!(req, EngineRequest::Shutdown);
                        let resp = engine.handle(req).await;
                        if write_engine_resp(&mut stream, &resp).await.is_err() { break; }
                        if is_shutdown {
                            let _ = shutdown_tx.send(true);
                            break;
                        }
                    }
                });
            }
        }
    }
    engine.stop_services().await;
    let _ = std::fs::remove_file(&args.socket);
    Ok(())
}

async fn write_engine_resp(
    stream: &mut tokio::net::UnixStream,
    resp: &EngineResponse,
) -> std::io::Result<()> {
    let payload =
        serde_json::to_vec(resp).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(&payload);
    stream.write_all(&buf).await?;
    stream.flush().await?;
    Ok(())
}
