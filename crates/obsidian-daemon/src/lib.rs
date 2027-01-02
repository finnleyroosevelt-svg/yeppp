use anyhow::{anyhow, bail};
use clap::Parser;
use obsidian_core::config::{self, validate_log_level, FileConfig};
use obsidian_core::{DaemonCore, EngineSupervisor, Storage};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::signal::unix::{signal, SignalKind};
use tracing::{error, info, warn};
use tracing_subscriber;

#[derive(Parser, Debug)]
#[command(name = "obsidian", version)]
pub struct Args {
    #[arg(long, default_value = "/etc/obsidian/obsidian.toml")]
    pub config: PathBuf,
    #[arg(long)]
    pub socket: Option<String>,
    #[arg(long)]
    pub data: Option<PathBuf>,
    #[arg(long)]
    pub adapter_bin: Option<String>,
    #[arg(long)]
    pub adapter_socket: Option<String>,
    #[arg(long)]
    pub adapter_data: Option<PathBuf>,
    #[arg(long)]
    pub mihomo_bin: Option<String>,
    #[arg(long)]
    pub bpf_object: Option<String>,
    #[arg(long)]
    pub enforcement_mode: Option<String>,
    #[arg(long)]
    pub log_level: Option<String>,
}

fn load_config(path: &Path) -> anyhow::Result<FileConfig> {
    config::load_config(path)
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    let file_cfg = load_config(&args.config)?;

    let log_level = validate_log_level(
        &args
            .log_level
            .or(file_cfg.log_level.clone())
            .unwrap_or_else(|| "info".to_string()),
    )?;
    let filter = std::env::var("RUST_LOG").unwrap_or_else(|_| log_level.clone());
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_new(&filter)
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .json()
        .init();

    // Fail-closed configuration validation. These settings are not supported
    // when disabled, so reject them instead of silently ignoring them.
    let default_deny = file_cfg.firewall.default_deny.unwrap_or(true);
    if !default_deny {
        bail!("firewall.default_deny=false is unsupported: Obsidian is fail-closed only");
    }
    let ipv6_enabled = file_cfg.firewall.ipv6.unwrap_or(true);
    if !ipv6_enabled {
        bail!("firewall.ipv6=false is unsupported: IPv4 and IPv6 are enforced together");
    }
    let resolve_sha256 = file_cfg.identity.resolve_sha256.unwrap_or(false);

    let enforcement_mode = args
        .enforcement_mode
        .or(file_cfg.enforcement_mode.clone())
        .unwrap_or_else(|| "per-app".to_string());
    match enforcement_mode.as_str() {
        "per-app" | "uid-only" => {}
        _ => bail!(
            "unsupported enforcement_mode '{}' (use per-app or uid-only)",
            enforcement_mode
        ),
    }
    let uid_only_mode = enforcement_mode == "uid-only";

    let socket_path = args
        .socket
        .or(file_cfg.socket)
        .unwrap_or_else(|| "/run/obsidian/obsidian.sock".to_string());
    let data_path = args
        .data
        .or(file_cfg.data)
        .unwrap_or_else(|| PathBuf::from("/var/lib/obsidian/obsidian.db"));
    let adapter_bin = args
        .adapter_bin
        .or(file_cfg.adapter_bin)
        .unwrap_or_else(|| "/usr/bin/obsidian".to_string());
    let adapter_socket = args
        .adapter_socket
        .or(file_cfg.adapter_socket)
        .unwrap_or_else(|| "/run/obsidian/adapter.sock".to_string());
    let adapter_data = args
        .adapter_data
        .or(file_cfg.adapter_data)
        .unwrap_or_else(|| PathBuf::from("/var/lib/obsidian/adapter"));
    let mihomo_bin = args
        .mihomo_bin
        .or(file_cfg.mihomo_bin)
        .unwrap_or_else(|| "/usr/libexec/obsidian/mihomo".to_string());
    let bpf_object = args
        .bpf_object
        .or(file_cfg.bpf_object)
        .unwrap_or_else(|| "/usr/lib/obsidian/bpf_lsm_tracker.bpf.o".to_string());

    // Protect files created by the daemon (database, runtime files).
    unsafe {
        libc::umask(0o077);
        // Best-effort: raise the locked-memory limit so libbpf can load the
        // BPF object. Failure is non-fatal; systemd LimitMEMLOCK is the
        // authoritative setting.
        let rlim = libc::rlimit {
            rlim_cur: libc::RLIM_INFINITY,
            rlim_max: libc::RLIM_INFINITY,
        };
        let _ = libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim);
    }
    obsidian_core::identity_resolver::set_hash_executables(resolve_sha256);

    info!("starting obsidiand");
    let storage = Storage::open(&data_path).map_err(|e| anyhow!("storage open failed: {}", e))?;
    let engine = EngineSupervisor::new(
        adapter_bin.clone(),
        adapter_socket.clone(),
        adapter_data.display().to_string(),
        mihomo_bin.clone(),
    );
    let core = Arc::new(
        DaemonCore::new(storage, socket_path.clone(), engine)
            .map_err(|e| anyhow!("failed to initialize daemon state: {}", e))?,
    );
    core.set_config_path(args.config.display().to_string());
    // Register Obsidian's own infrastructure executables by their installed
    // identity so BPF can authorize their outbound traffic without trusting a
    // process name.
    if let Ok(self_exe) = std::env::current_exe() {
        core.register_trusted_executable(&self_exe.display().to_string());
    }
    core.register_trusted_executable(&adapter_bin);
    core.register_trusted_executable(&mihomo_bin);
    core.set_config_summary(format!(
        "config_file={}\nsocket={}\ndata={}\nlog_level={}\nfirewall.default_deny={}\nfirewall.ipv6={}\nidentity.resolve_sha256={}\nadapter_socket={}\nadapter_binary={}\nmihomo_binary={}\nbpf_object={}",
        args.config.display(),
        socket_path,
        data_path.display(),
        log_level,
        default_deny,
        ipv6_enabled,
        resolve_sha256,
        adapter_socket,
        adapter_bin,
        mihomo_bin,
        bpf_object,
    ));

    // 1. Firewall base first: table/chain/final default drop. Failure is fatal
    // so the daemon never serves with a partially installed policy.
    core.nft
        .ensure_base()
        .map_err(|e| anyhow!("nftables base setup failed (fail closed): {}", e))?;
    core.reconcile_firewall()
        .map_err(|e| anyhow!("nftables rule reconciliation failed (fail closed): {}", e))?;

    core.set_uid_only_mode(uid_only_mode);
    if uid_only_mode {
        info!("running in explicit UID-only enforcement mode (per-application rules disabled)");
    } else {
        // 2. BPF identity enforcement is defense in depth. If it cannot be
        // attached, the nftables default-drop policy remains active and enforces
        // fail-closed behavior; log the failure and keep running.
        match core.attach_bpf(&bpf_object) {
            Ok(()) => info!("BPF LSM tracker attached"),
            Err(e) => {
                error!("BPF attach failed: {}", e);
                warn!(
                    "running in nftables-only fail-closed mode (identity refinement unavailable)"
                );
            }
        }
    }

    // 3. The narrow privileged helper MUST start before the adapter so adapter
    // startup profile apply can create a TUN. Failure is fatal.
    let helper_path = obsidian_core::helper::HELPER_SOCKET_PATH.to_string();
    obsidian_core::helper::spawn_helper(core.clone(), &helper_path, &adapter_bin)
        .map_err(|e| anyhow!("privileged helper failed to start (fail closed): {}", e))?;

    // 4. Start the unprivileged adapter (which supervises Mihomo) only after
    // enforcement and helper authentication are ready. Failure does not grant
    // traffic; the admin can retry with `obsidianctl network start`.
    if let Err(e) = core.engine.start() {
        error!("failed to start networking adapter: {}", e);
    }

    // Periodic maintenance: pending/rule expiry and engine crash recovery.
    let core_exp = core.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            interval.tick().await;
            if let Err(e) = core_exp.expire_pending() {
                warn!("pending expiry error: {}", e);
            }
            if let Err(e) = core_exp.expire_rules() {
                error!("rule expiry error: {}", e);
            }
        }
    });
    let core_mon = core.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));
        loop {
            interval.tick().await;
            match core_mon.engine.check_and_recover() {
                Ok(true) => warn!("networking adapter was restarted after an unexpected exit"),
                Ok(false) => {}
                Err(e) => error!("networking adapter recovery failed: {}", e),
            }
        }
    });

    // IPC server.
    let server_core = core.clone();
    let socket = socket_path.clone();
    let server_handle = tokio::spawn(async move {
        if let Err(e) = obsidian_core::run_server(&socket, server_core).await {
            error!("server error: {}", e);
        }
    });

    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    tokio::select! {
        _ = sigterm.recv() => { info!("SIGTERM received"); }
        _ = sigint.recv() => { info!("SIGINT received"); }
        _ = core.wait_shutdown() => { info!("shutdown requested through IPC"); }
    }

    info!("shutting down");
    let _ = core.engine.stop();
    obsidian_core::helper::cleanup_active_tun();
    server_handle.abort();
    let _ = std::fs::remove_file(&socket_path);
    let _ = std::fs::remove_file(&helper_path);
    // Leave the firewall in place (base chain with final drop) so the system
    // stays fail-closed while Obsidian is stopped.
    Ok(())
}
