use clap::Parser;
use obsidian_adapter::config::MihomoConfig;
use obsidian_adapter::process::MihomoSupervisor;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "obsidian-adapter", version)]
struct Args {
    #[arg(long, default_value = "mihomo")]
    mihomo: String,
    #[arg(long, default_value = "/tmp/obsidian-adapter/config.yaml")]
    config: PathBuf,
    #[arg(long, default_value = "/tmp/obsidian-adapter/run")]
    runtime_dir: String,
    #[arg(long, default_value = "/tmp/obsidian-adapter/mihomo.sock")]
    controller_socket: String,
    #[arg(long, default_value = "65534")]
    uid: u32,
    #[arg(long, default_value = "65534")]
    gid: u32,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    obsidian_adapter::harden::harden_current_process(std::process::id()).ok();
    let args = Args::parse();
    let cfg = MihomoConfig::default();
    let _ = &cfg;
    let sup = MihomoSupervisor::new(
        args.mihomo,
        args.config.to_string_lossy().to_string(),
        args.runtime_dir,
        args.controller_socket,
        args.uid,
        args.gid,
    );
    sup.prepare_config(&cfg).map_err(|e| anyhow::anyhow!(e))?;
    sup.start().map_err(|e| anyhow::anyhow!(e))?;
    println!("mihomo started pid={:?}", sup.pid());
    // wait for signal
    tokio::signal::ctrl_c().await.ok();
    sup.stop().ok();
    Ok(())
}
