use clap::Parser;
use obsidian_adapter::Args;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    obsidian_adapter::run(args).await
}
