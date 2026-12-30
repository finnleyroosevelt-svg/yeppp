use clap::Parser;
use obsidian_adapter::helper_client;
use obsidian_adapter::server;
use obsidian_adapter::service::AdapterService;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tracing::info;

#[derive(Parser, Debug)]
#[command(name = "obsidian-adapter", version)]
struct Args {
    #[arg(long, default_value = "/run/obsidian/adapter.sock")]
    socket: String,
    #[arg(long, default_value = "/var/lib/obsidian/adapter")]
    data: PathBuf,
    #[arg(long, default_value = "/run/obsidian/helper.sock")]
    helper: String,
    #[arg(long, default_value = "/usr/libexec/obsidian/mihomo")]
    mihomo: String,
    #[arg(long, default_value = "/run/obsidian/mihomo")]
    runtime_dir: String,
    #[arg(long, default_value = "/run/obsidian/mihomo/mihomo.sock")]
    controller_socket: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let filter = std::env::var("RUST_LOG").unwrap_or_else(|_| "info".to_string());
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_new(&filter)
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .json()
        .init();
    let args = Args::parse();
    let parent_pid = unsafe { libc::getppid() } as u32;
    unsafe {
        libc::umask(0o077);
    }
    obsidian_adapter::harden::harden_current_process(parent_pid)
        .map_err(|e| anyhow::anyhow!("adapter hardening failed: {}", e))?;
    helper_client::set_helper_socket_path(&args.helper);
    let uid = unsafe { libc::geteuid() };
    info!("starting obsidian-adapter");

    let service = Arc::new(AdapterService::new(
        args.data,
        args.mihomo,
        args.helper,
        args.runtime_dir,
        args.controller_socket,
    )?);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    {
        let init_service = service.clone();
        tokio::task::spawn_blocking(move || init_service.start_initial());
    }
    let monitor_service = service.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;
            monitor_service.monitor_once();
        }
    });
    let signal_tx = shutdown_tx.clone();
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
        let _ = signal_tx.send(true);
    });

    let res = server::serve(
        &args.socket,
        service.clone(),
        parent_pid,
        uid,
        shutdown_tx,
        shutdown_rx,
    )
    .await;
    service.shutdown();
    res
}
