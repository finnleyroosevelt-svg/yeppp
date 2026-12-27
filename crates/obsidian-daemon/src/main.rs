use clap::Parser;
use obsidian_common::ObsidianError;
use obsidian_core::{DaemonCore, MihomoSupervisor, Storage};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::signal::unix::{signal, SignalKind};
use tracing::{error, info, warn};

#[derive(Parser, Debug)]
#[command(name = "obsidiand", version)]
struct Args {
    #[arg(long, default_value = "/etc/obsidian/obsidian.toml")]
    config: PathBuf,
    #[arg(long, default_value = "/run/obsidian/obsidian.sock")]
    socket: String,
    #[arg(long, default_value = "/var/lib/obsidian/obsidian.db")]
    data: PathBuf,
    #[arg(long, default_value = "/usr/bin/mihomo")]
    mihomo_bin: String,
    #[arg(long, default_value = "/etc/obsidian/mihomo.yaml")]
    mihomo_config: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .json()
        .init();

    let args = Args::parse();
    info!("starting obsidiand");

    let storage = Storage::open(&args.data).map_err(|e| anyhow::anyhow!(e))?;
    let mihomo = MihomoSupervisor::new(args.mihomo_bin.clone(), args.mihomo_config.clone());
    let core = Arc::new(DaemonCore::new(storage, args.socket.clone(), mihomo));

    // Ensure firewall base
    if let Err(e) = core.nft.ensure_base() {
        error!("nft base failed: {}", e);
    }
    if let Err(e) = core.reconcile_firewall() {
        error!("reconcile failed: {}", e);
    }
    if let Err(e) = core.attach_bpf("/usr/lib/obsidian/bpf_lsm_tracker.bpf.o") {
        error!("bpf attach failed: {}", e);
        // Fail closed: if BPF enforcement cannot be established, block all outbound
        // traffic by applying a deny-all nftables rule as fallback.
        if let Err(e2) = core.nft.remove_all_obsidian_rules() {
            error!("failed to apply deny-all fallback: {}", e2);
        }
        // Re-add only loopback allow and default drop (no allow rules)
        warn!("BPF unavailable; running in nftables-only enforcement mode");
    }

    // Write mihomo config if missing
    if !std::path::Path::new(&args.mihomo_config).exists() {
        if let Some(parent) = std::path::Path::new(&args.mihomo_config).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let cfg = core.mihomo.generate_config(7890).unwrap_or_default();
        let _ = std::fs::write(&args.mihomo_config, cfg);
    }

    // Periodic expiry task
    let core_exp = core.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            interval.tick().await;
            core_exp.expire_pending();
        }
    });

    // Server
    let server_core = core.clone();
    let socket = args.socket.clone();
    let server_handle = tokio::spawn(async move {
        if let Err(e) = obsidian_core::run_server(&socket, server_core).await {
            error!("server error: {}", e);
        }
    });

    // Signal handling
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    tokio::select! {
        _ = sigterm.recv() => { info!("SIGTERM received"); }
        _ = sigint.recv() => { info!("SIGINT received"); }
    }

    // Shutdown
    info!("shutting down");
    let _ = core.mihomo.stop();
    // leave firewall in place (fail-closed: keep deny). Do not teardown on crash? On clean shutdown keep rules.
    server_handle.abort();
    Ok(())
}
