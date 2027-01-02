use clap::Parser;
use obsidian_daemon::Args;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    obsidian_daemon::run(args).await
}
