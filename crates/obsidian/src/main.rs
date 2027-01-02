use clap::{Parser, Subcommand};
use obsidian_adapter::Args as AdapterArgs;
use obsidian_ctl::Cli as CtlCli;
use obsidian_daemon::Args as DaemonArgs;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Command;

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

/// Resolve an installer script from the repo checkout, the install prefix, or
/// an explicit OBSIDIAN_INSTALLER_DIR override.
fn find_script(name: &str) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(dir) = std::env::var("OBSIDIAN_INSTALLER_DIR") {
        candidates.push(PathBuf::from(dir).join(name));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("installer").join(name));
            candidates.push(dir.join("../share/obsidian/installer").join(name));
            candidates.push(dir.join("../../installer").join(name));
            candidates.push(dir.join("../../../installer").join(name));
        }
    }
    candidates.push(PathBuf::from("installer").join(name));
    candidates.into_iter().find(|p| p.is_file())
}

/// Run an installer script, propagate its environment and exit status.
fn run_installer(script: &str, envs: &[(&str, String)]) -> anyhow::Result<()> {
    let path = find_script(script)
        .ok_or_else(|| anyhow::anyhow!("{script} not found (set OBSIDIAN_INSTALLER_DIR)"))?;
    let mut cmd = Command::new("bash");
    cmd.arg(&path);
    cmd.env("DESTDIR", std::env::var("DESTDIR").unwrap_or_default());
    for (key, value) in envs {
        cmd.env(key, value);
    }
    let status = cmd.status()?;
    if !status.success() {
        std::process::exit(status.code().unwrap_or(1));
    }
    Ok(())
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
        // Install: pass configuration through environment variables.
        Cmd::Install {
            prefix,
            assets,
            mihomo,
        } => {
            let bin = std::env::var("OBSIDIAN_BIN").ok().or_else(|| {
                std::env::current_exe()
                    .ok()
                    .and_then(|p| p.to_str().map(str::to_string))
            });
            let mut envs: Vec<(&str, String)> = vec![("PREFIX", prefix)];
            if let Some(bin) = bin {
                envs.push(("OBSIDIAN_BIN", bin));
            }
            if let Some(assets) = assets {
                envs.push(("OBSIDIAN_ASSETS", assets));
            }
            if let Some(mihomo) = mihomo {
                envs.push(("MIHOMO_BIN", mihomo));
            }
            run_installer("install.sh", &envs)
        }
        // Uninstall: pass configuration through environment variables.
        Cmd::Uninstall {
            prefix,
            purge_config,
        } => {
            let envs = vec![
                ("PREFIX", prefix),
                ("PURGE_DATA", if purge_config { "1" } else { "0" }.to_string()),
            ];
            run_installer("uninstall.sh", &envs)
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
