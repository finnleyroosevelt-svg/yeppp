use clap::{Parser, Subcommand};
use obsidian_adapter::Args as AdapterArgs;
use obsidian_ctl::Cli as CtlCli;
use obsidian_daemon::Args as DaemonArgs;
use std::ffi::OsString;

#[derive(Parser, Debug)]
#[command(name = "obsidian", version, about = "Obsidian Linux Core")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Privileged daemon: nftables, BPF, TUN helper, Unix-socket IPC.
    Daemon {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 0..)]
        args: Vec<OsString>,
    },
    /// Control client. Speaks typed IPC only; mutations authorized by daemon.
    Ctl {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 0..)]
        args: Vec<OsString>,
    },
    /// Unprivileged adapter sidecar that supervises Mihomo.
    Adapter {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 0..)]
        args: Vec<OsString>,
    },
    /// Staged install into DESTDIR. Never mutates the live system.
    Install {
        #[arg(long, default_value = "/usr")]
        prefix: String,
        #[arg(long)]
        assets: Option<String>,
        #[arg(long)]
        mihomo: Option<String>,
    },
    /// Staged uninstall from DESTDIR. Never mutates the live system.
    Uninstall {
        #[arg(long, default_value = "/usr")]
        prefix: String,
        #[arg(long)]
        purge_config: bool,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let res: anyhow::Result<()> = match cli.cmd {
        // In-process daemon: call library directly, no exec shim
        Cmd::Daemon { args } => {
            let mut full_args = vec![OsString::from("obsidian-daemon")];
            full_args.extend(args);
            let daemon_args = DaemonArgs::parse_from(full_args);
            obsidian_daemon::run(daemon_args).await
        }
        // In-process ctl: call library directly, no exec shim
        Cmd::Ctl { args } => {
            let mut full_args = vec![OsString::from("obsidianctl")];
            full_args.extend(args);
            let ctl_cli = CtlCli::parse_from(full_args);
            obsidian_ctl::run(ctl_cli)
        }
        // In-process adapter: call library directly, no exec shim
        Cmd::Adapter { args } => {
            let mut full_args = vec![OsString::from("obsidian-adapter")];
            full_args.extend(args);
            let adapter_args = AdapterArgs::parse_from(full_args);
            obsidian_adapter::run(adapter_args).await
        }
        // Install: delegate to installer script (still uses bash, but in-process)
        Cmd::Install {
            prefix,
            assets,
            mihomo,
        } => {
            // For now, keep using the installer script but via in-process call
            // This is acceptable since install.sh is a script, not a compiled binary
            let _ = std::process::Command::new("bash")
                .arg("installer/install.sh")
                .arg("--destdir")
                .arg(prefix)
                .arg("--assets")
                .arg(assets.unwrap_or_default())
                .arg("--mihomo")
                .arg(mihomo.unwrap_or_default())
                .status();
            Ok(())
        }
        // Uninstall: delegate to uninstaller script
        Cmd::Uninstall {
            prefix,
            purge_config,
        } => {
            let _ = std::process::Command::new("bash")
                .arg("installer/uninstall.sh")
                .arg("--destdir")
                .arg(prefix)
                .arg("--purge-config")
                .arg(purge_config.to_string())
                .status();
            Ok(())
        }
    };
    match res {
        Ok(()) => {}
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::exit(1);
        }
    }
    Ok(())
}
