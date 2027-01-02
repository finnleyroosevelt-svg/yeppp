use clap::Parser;
use obsidian_ctl::Cli;

fn main() {
    let cli = Cli::parse();
    let res = obsidian_ctl::run(cli);
    if let Err(e) = res {
        eprintln!("error: {}", e);
        std::process::exit(1);
    }
}
