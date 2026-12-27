use clap::{Parser, Subcommand};
use obsidian_common::{IpcRequest, IpcResponse, PeerCredentials, encode_frame, read_frame};
use std::os::unix::net::UnixStream;
use uuid::Uuid;

#[derive(Parser, Debug)]
#[command(name = "obsidianctl", version, about = "Obsidian Linux Core control")]
struct Cli {
    #[arg(long, default_value = "/run/obsidian/obsidian.sock")]
    socket: String,
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    Status,
    Version,
    Health,
    Diagnostics,
    Firewall,
    Enforcement,
    Apps,
    AppIdentify { pid: u32 },
    Config,
    Logs { #[arg(long, default_value = "50")] lines: usize },
    Recovery,
    Rules {
        #[command(subcommand)]
        action: RuleAction,
    },
    Pending {
        #[command(subcommand)]
        action: PendingAction,
    },
    Events {
        #[arg(long)]
        follow: bool,
        #[arg(long, default_value = "50")]
        limit: usize,
    },
    Mihomo {
        #[command(subcommand)]
        action: MihomoAction,
    },
}

#[derive(Subcommand, Debug)]
enum RuleAction {
    List,
    Show { id: Uuid },
    Add {
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "allow")]
        action: String,
        #[arg(long)]
        uid: Option<u32>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        dst: Option<String>,
        #[arg(long)]
        protocol: Option<String>,
        #[arg(long, default_value = "permanent")]
        duration: String,
    },
    Update { id: Uuid },
    Enable { id: Uuid },
    Disable { id: Uuid },
    Delete { id: Uuid },
}

#[derive(Subcommand, Debug)]
enum PendingAction {
    List,
    Show { id: Uuid },
    Allow {
        id: Uuid,
        #[arg(long, default_value = "permanent")]
        duration: String,
        #[arg(long, default_value = "user")]
        scope: String,
    },
    Deny { id: Uuid },
}

#[derive(Subcommand, Debug)]
enum MihomoAction {
    Status,
    Start,
    Stop,
    Restart,
    Validate,
    Version,
    Health,
    Groups,
    Select { group: String, proxy: String },
    Providers,
    ProviderUpdate { name: String },
    Dns,
    Tun,
}

fn send_request(socket: &str, req: &IpcRequest) -> anyhow::Result<IpcResponse> {
    let mut stream = UnixStream::connect(socket)?;
    let payload = serde_json::to_vec(req)?;
    obsidian_common::write_frame(&mut stream, &payload)?;
    let resp_bytes = obsidian_common::read_frame(&mut stream)?;
    let resp: IpcResponse = serde_json::from_slice(&resp_bytes)?;
    Ok(resp)
}

fn proto_str(p: &obsidian_common::Protocol) -> &'static str {
    match p {
        obsidian_common::Protocol::Tcp => "tcp",
        obsidian_common::Protocol::Udp => "udp",
        obsidian_common::Protocol::Icmp => "icmp",
        _ => "other",
    }
}

fn main() {
    let cli = Cli::parse();
    let res = run(cli);
    if let Err(e) = res {
        eprintln!("error: {}", e);
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> anyhow::Result<()> {
    match cli.cmd {
        Command::Status => {
            let resp = send_request(&cli.socket, &IpcRequest::Status)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let IpcResponse::Status(s) = resp {
                println!("Obsidian daemon: {}", if s.running { "running" } else { "stopped" });
                println!("Version: {}", s.version);
                println!("Uptime: {}s", s.uptime_secs);
                println!("Rules: {}", s.rules_count);
                println!("Pending: {}", s.pending_count);
                println!("Events: {}", s.events_count);
                println!("Firewall: {}", s.firewall_backend);
                println!("eBPF: {}", s.ebpf_attached);
                println!("Mihomo: {}", s.mihomo_running);
                println!("Socket: {}", s.socket_path);
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
        Command::Version => {
            let resp = send_request(&cli.socket, &IpcRequest::Version)?;
            if let IpcResponse::Version(v) = resp { println!("{}", v); } else { print_resp(&resp, cli.json)?; }
        }
        Command::Health => {
            let resp = send_request(&cli.socket, &IpcRequest::Health)?;
            if cli.json { println!("{}", serde_json::to_string_pretty(&resp)?); }
            else if let IpcResponse::Health(s) = resp {
                println!("Obsidian daemon: {}", if s.running { "running" } else { "stopped" });
                println!("Version: {}", s.version);
                println!("Uptime: {}s", s.uptime_secs);
                println!("Rules: {}", s.rules_count);
                println!("Pending: {}", s.pending_count);
                println!("Events: {}", s.events_count);
                println!("eBPF: {}", s.ebpf_attached);
                println!("Mihomo: {}", s.mihomo_running);
            } else { print_resp(&resp, cli.json)?; }
        }
        Command::Firewall => {
            let resp = send_request(&cli.socket, &IpcRequest::FirewallStatus)?;
            if cli.json { println!("{}", serde_json::to_string_pretty(&resp)?); }
            else if let IpcResponse::FirewallStatus(f) = resp {
                println!("Backend: {}", f.backend);
                println!("Obsidian table present: {}", f.obsidian_table_present);
                println!("Rules: {}", f.rules_count);
                println!("Default policy: {}", f.default_policy);
                println!("Tables: {:?}", f.tables);
            } else { print_resp(&resp, cli.json)?; }
        }
        Command::Enforcement => {
            let resp = send_request(&cli.socket, &IpcRequest::EnforcementStatus)?;
            if cli.json { println!("{}", serde_json::to_string_pretty(&resp)?); }
            else if let IpcResponse::EnforcementStatus(e) = resp {
                println!("eBPF attached: {}", e.ebpf_attached);
                println!("BPF loaded: {}", e.bpf_loaded);
                println!("Ringbuf drops: {}", e.ringbuf_drops);
                println!("Identities tracked: {}", e.identities_tracked);
                println!("Pending: {}", e.pending_count);
            } else { print_resp(&resp, cli.json)?; }
        }
        Command::Apps => {
            let resp = send_request(&cli.socket, &IpcRequest::AppsList)?;
            if cli.json { println!("{}", serde_json::to_string_pretty(&resp)?); }
            else if let IpcResponse::Apps(apps) = resp {
                for a in apps {
                    println!("{} {} uid={} verified={}", a.pid, a.comm, a.uid, a.verified);
                }
            } else { print_resp(&resp, cli.json)?; }
        }
        Command::AppIdentify { pid } => {
            let resp = send_request(&cli.socket, &IpcRequest::AppIdentify { pid })?;
            if cli.json { println!("{}", serde_json::to_string_pretty(&resp)?); }
            else if let IpcResponse::App(a) = resp {
                println!("pid: {}", a.pid);
                println!("comm: {}", a.comm);
                println!("uid: {}", a.uid);
                println!("verified: {}", a.verified);
                if let Some(id) = a.identity { println!("identity: {:?}", id); }
            } else { print_resp(&resp, cli.json)?; }
        }
        Command::Config => {
            let resp = send_request(&cli.socket, &IpcRequest::ConfigShow)?;
            if cli.json { println!("{}", serde_json::to_string_pretty(&resp)?); }
            else if let IpcResponse::Config(c) = resp { println!("{}", c); }
            else { print_resp(&resp, cli.json)?; }
        }
        Command::Logs { lines } => {
            let resp = send_request(&cli.socket, &IpcRequest::Logs { lines })?;
            if cli.json { println!("{}", serde_json::to_string_pretty(&resp)?); }
            else if let IpcResponse::Logs(ls) = resp {
                for l in ls { println!("{}", l); }
            } else { print_resp(&resp, cli.json)?; }
        }
        Command::Recovery => {
            let resp = send_request(&cli.socket, &IpcRequest::Recovery)?;
            if cli.json { println!("{}", serde_json::to_string_pretty(&resp)?); }
            else if let IpcResponse::Recovery(r) = resp {
                println!("rules_loaded: {}", r.rules_loaded);
                println!("pending_loaded: {}", r.pending_loaded);
                println!("events_loaded: {}", r.events_loaded);
                println!("bpf_attached: {}", r.bpf_attached);
                println!("firewall_reconciled: {}", r.firewall_reconciled);
                if let Some(e) = &r.last_error { println!("last_error: {}", e); }
                println!("mihomo_running: {}", r.mihomo_running);
            } else { print_resp(&resp, cli.json)?; }
        }
        Command::Diagnostics => {
            let resp = send_request(&cli.socket, &IpcRequest::Diagnostics)?;
            if cli.json { println!("{}", serde_json::to_string_pretty(&resp)?); }
            else if let IpcResponse::Diagnostics(d) = resp {
                println!("Kernel: {}", d.kernel_version);
                println!("SELinux: {}", d.selinux_mode);
                println!("Firewalld: {}", d.firewalld_state);
                println!("Tables: {:?}", d.nftables_tables);
                println!("Ringbuf drops: {}", d.ringbuf_drops);
                println!("CPU: {:.1}%", d.cpu_usage);
                println!("Memory: {} bytes", d.memory_bytes);
            } else { print_resp(&resp, cli.json)?; }
        }
        Command::Rules { action } => match action {
            RuleAction::List => {
                let resp = send_request(&cli.socket, &IpcRequest::RulesList { filter: Default::default() })?;
                if let IpcResponse::Rules(rs) = resp {
                    if cli.json { println!("{}", serde_json::to_string_pretty(&rs)?); }
                    else {
                        for r in rs {
                            println!("{} [{}] {} {:?} (hits={})", r.id, if r.enabled { "on" } else { "off" }, r.name, r.action, r.hit_count);
                        }
                    }
                } else { print_resp(&resp, cli.json)?; }
            }
            RuleAction::Show { id } => {
                let resp = send_request(&cli.socket, &IpcRequest::RulesShow { id })?;
                if cli.json { println!("{}", serde_json::to_string_pretty(&resp)?); }
                else if let IpcResponse::Rule(r) = resp {
                    println!("{}", serde_json::to_string_pretty(&r)?);
                } else { print_resp(&resp, cli.json)?; }
            }
            RuleAction::Add { name, action, uid, port, dst, protocol, duration } => {
                use obsidian_common::{FirewallRule, RuleAction as RA, RuleDuration, Protocol, AddressFamily, Destination};
                let ra = if action == "deny" { RA::Deny } else { RA::Allow };
                let dur = parse_duration(&duration);
                let proto = protocol.as_ref().and_then(|p| match p.as_str() { "tcp" => Some(Protocol::Tcp), "udp" => Some(Protocol::Udp), _ => None });
                let dst_obj = dst.map(|d| Destination { addr: d, port: port.unwrap_or(0), family: AddressFamily::V4 });
                let rule = FirewallRule {
                    id: Uuid::new_v4(),
                    name,
                    enabled: true,
                    action: ra,
                    duration: dur,
                    identity: None,
                    scope: obsidian_common::RuleScope::System,
                    protocol: proto,
                    family: None,
                    dst: dst_obj,
                    port,
                    uid,
                    created_at: chrono::Utc::now(),
                    updated_at: chrono::Utc::now(),
                    hit_count: 0,
                    expires_at: None,
                };
                let resp = send_request(&cli.socket, &IpcRequest::RulesAdd { rule })?;
                if cli.json { println!("{}", serde_json::to_string_pretty(&resp)?); }
                else { println!("added"); }
            }
            RuleAction::Update { id } => {
                // minimal: toggle not supported via flags; require daemon-side. Print hint.
                println!("use rules enable/disable or delete; update flags not implemented in CLI v1");
                let _ = id;
            }
            RuleAction::Enable { id } => {
                let resp = send_request(&cli.socket, &IpcRequest::RulesEnable { id })?;
                if cli.json { println!("{}", serde_json::to_string_pretty(&resp)?); } else { println!("enabled"); }
            }
            RuleAction::Disable { id } => {
                let resp = send_request(&cli.socket, &IpcRequest::RulesDisable { id })?;
                if cli.json { println!("{}", serde_json::to_string_pretty(&resp)?); } else { println!("disabled"); }
            }
            RuleAction::Delete { id } => {
                // confirmation
                eprintln!("Deleting rule {}. Continue? (y/N)", id);
                let mut input = String::new();
                std::io::stdin().read_line(&mut input)?;
                if !input.trim().eq_ignore_ascii_case("y") {
                    println!("aborted");
                    return Ok(());
                }
                let resp = send_request(&cli.socket, &IpcRequest::RulesDelete { id })?;
                if cli.json { println!("{}", serde_json::to_string_pretty(&resp)?); } else { println!("deleted"); }
            }
        },
        Command::Pending { action } => match action {
            PendingAction::List => {
                let resp = send_request(&cli.socket, &IpcRequest::PendingList)?;
                if let IpcResponse::Pending(ps) = resp {
                    if cli.json { println!("{}", serde_json::to_string_pretty(&ps)?); }
                    else {
                        for p in ps {
                            println!("{} {} {}:{} (uid={})", p.id, p.connection.comm, p.connection.dst.addr, p.connection.dst.port, p.connection.uid);
                        }
                    }
                } else { print_resp(&resp, cli.json)?; }
            }
            PendingAction::Show { id } => {
                let resp = send_request(&cli.socket, &IpcRequest::PendingShow { id })?;
                if cli.json { println!("{}", serde_json::to_string_pretty(&resp)?); }
                else if let IpcResponse::PendingOne(p) = resp { println!("{}", serde_json::to_string_pretty(&p)?); }
                else { print_resp(&resp, cli.json)?; }
            }
            PendingAction::Allow { id, duration, scope } => {
                use obsidian_common::{RuleDuration, RuleScope};
                let dur = parse_duration(&duration);
                let sc = match scope.as_str() { "system" => RuleScope::System, _ => RuleScope::User(0) };
                let resp = send_request(&cli.socket, &IpcRequest::PendingAllow { id, duration: dur, scope: sc })?;
                if cli.json { println!("{}", serde_json::to_string_pretty(&resp)?); } else { println!("allowed (subsequent attempts)"); }
            }
            PendingAction::Deny { id } => {
                let resp = send_request(&cli.socket, &IpcRequest::PendingDeny { id, duration: obsidian_common::RuleDuration::Permanent })?;
                if cli.json { println!("{}", serde_json::to_string_pretty(&resp)?); } else { println!("denied"); }
            }
        },
        Command::Events { follow, limit } => {
            let resp = send_request(&cli.socket, &IpcRequest::Events { since: None, limit })?;
            if let IpcResponse::Events(es) = resp {
                if cli.json { println!("{}", serde_json::to_string_pretty(&es)?); }
                else {
                    for e in es {
                        println!("{} {} {} -> {}:{}", e.timestamp, e.comm, proto_str(&e.protocol), e.dst.addr, e.dst.port);
                    }
                }
            } else { print_resp(&resp, cli.json)?; }
            if follow {
                // Use EventsFollow for streaming
                let mut last_ts = None;
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(2));
                    let resp = send_request(&cli.socket, &IpcRequest::EventsFollow { since: last_ts })?;
                    if let IpcResponse::Events(es) = resp {
                        for e in &es { println!("{} {} -> {}:{}", e.timestamp, e.comm, e.dst.addr, e.dst.port); }
                        if let Some(last) = es.last() {
                            last_ts = Some(last.timestamp);
                        }
                    }
                }
            }
        }
        Command::Mihomo { action } => match action {
            MihomoAction::Status => {
                let resp = send_request(&cli.socket, &IpcRequest::MihomoStatus)?;
                if cli.json { println!("{}", serde_json::to_string_pretty(&resp)?); }
                else if let IpcResponse::Mihomo(m) = resp {
                    println!("running: {}", m.running);
                    println!("pid: {:?}", m.pid);
                    println!("restarts: {}", m.restarts);
                    if let Some(e) = m.last_error { println!("last_error: {}", e); }
                } else { print_resp(&resp, cli.json)?; }
            }
            MihomoAction::Start => {
                let resp = send_request(&cli.socket, &IpcRequest::MihomoStart)?;
                print_resp(&resp, cli.json)?;
            }
            MihomoAction::Stop => {
                let resp = send_request(&cli.socket, &IpcRequest::MihomoStop)?;
                print_resp(&resp, cli.json)?;
            }
            MihomoAction::Restart => {
                let resp = send_request(&cli.socket, &IpcRequest::MihomoRestart)?;
                print_resp(&resp, cli.json)?;
            }
            MihomoAction::Validate => {
                let resp = send_request(&cli.socket, &IpcRequest::MihomoValidate)?;
                if cli.json { println!("{}", serde_json::to_string_pretty(&resp)?); }
                else if let IpcResponse::MihomoValidation { valid, message } = resp { println!("valid: {} - {}", valid, message); }
                else { print_resp(&resp, cli.json)?; }
            }
            MihomoAction::Version => {
                let resp = send_request(&cli.socket, &IpcRequest::MihomoVersion)?;
                if let IpcResponse::MihomoVersion(v) = resp { println!("{}", v); } else { print_resp(&resp, cli.json)?; }
            }
            MihomoAction::Health => {
                let resp = send_request(&cli.socket, &IpcRequest::MihomoHealth)?;
                if cli.json { println!("{}", serde_json::to_string_pretty(&resp)?); }
                else if let IpcResponse::MihomoHealth(h) = resp {
                    println!("running: {}", h.running);
                    println!("pid: {:?}", h.pid);
                    println!("version: {:?}", h.version);
                    println!("restarts: {}", h.restarts);
                    println!("controller reachable: {}", h.external_controller_reachable);
                    if let Some(e) = h.last_error { println!("last_error: {}", e); }
                } else { print_resp(&resp, cli.json)?; }
            }
            MihomoAction::Groups => {
                let resp = send_request(&cli.socket, &IpcRequest::MihomoProxyGroups)?;
                if cli.json { println!("{}", serde_json::to_string_pretty(&resp)?); }
                else if let IpcResponse::MihomoProxyGroups(gs) = resp {
                    for g in gs {
                        println!("{} ({}) now={:?} proxies={:?}", g.name, g.group_type, g.now, g.proxies);
                    }
                } else { print_resp(&resp, cli.json)?; }
            }
            MihomoAction::Select { group, proxy } => {
                let resp = send_request(&cli.socket, &IpcRequest::MihomoProxySelect { group, proxy })?;
                print_resp(&resp, cli.json)?;
            }
            MihomoAction::Providers => {
                let resp = send_request(&cli.socket, &IpcRequest::MihomoProviders)?;
                if cli.json { println!("{}", serde_json::to_string_pretty(&resp)?); }
                else if let IpcResponse::MihomoProviders(ps) = resp {
                    for p in ps {
                        println!("{} type={} vehicle={} updated={:?}", p.name, p.provider_type, p.vehicle_type, p.updated_at);
                    }
                } else { print_resp(&resp, cli.json)?; }
            }
            MihomoAction::ProviderUpdate { name } => {
                let resp = send_request(&cli.socket, &IpcRequest::MihomoProviderUpdate { name })?;
                print_resp(&resp, cli.json)?;
            }
            MihomoAction::Dns => {
                let resp = send_request(&cli.socket, &IpcRequest::MihomoDns)?;
                if cli.json { println!("{}", serde_json::to_string_pretty(&resp)?); }
                else if let IpcResponse::MihomoDns(d) = resp {
                    println!("enable: {}", d.enable);
                    println!("listen: {:?}", d.listen);
                    println!("enhanced-mode: {:?}", d.enhanced_mode);
                    println!("nameservers: {:?}", d.nameservers);
                } else { print_resp(&resp, cli.json)?; }
            }
            MihomoAction::Tun => {
                let resp = send_request(&cli.socket, &IpcRequest::MihomoTun)?;
                if cli.json { println!("{}", serde_json::to_string_pretty(&resp)?); }
                else if let IpcResponse::MihomoTun(t) = resp {
                    println!("enable: {}", t.enable);
                    println!("stack: {:?}", t.stack);
                    println!("auto-route: {}", t.auto_route);
                    println!("auto-redirect: {}", t.auto_redirect);
                } else { print_resp(&resp, cli.json)?; }
            }
        },
    }
    Ok(())
}

fn print_resp(resp: &IpcResponse, _json: bool) -> anyhow::Result<()> {
    println!("{:?}", resp);
    Ok(())
}

fn parse_duration(s: &str) -> obsidian_common::RuleDuration {
    use obsidian_common::RuleDuration;
    match s {
        "session" => RuleDuration::Session,
        "permanent" => RuleDuration::Permanent,
        other => {
            // try seconds
            if let Ok(secs) = other.parse::<i64>() {
                RuleDuration::Temporary { expires: chrono::Utc::now() + chrono::Duration::seconds(secs) }
            } else {
                RuleDuration::Permanent
            }
        }
    }
}

