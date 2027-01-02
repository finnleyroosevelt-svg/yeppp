use clap::{Parser, Subcommand};
use obsidian_common::{IpcRequest, IpcResponse};
use std::os::unix::net::UnixStream;
use uuid::Uuid;

#[derive(Parser, Debug)]
#[command(name = "obsidianctl", version, about = "Obsidian Linux Core control")]
pub struct Cli {
    #[arg(long, default_value = "/run/obsidian/obsidian.sock", global = true)]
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
    FirewallReset,
    FirewallReload,
    FirewallReconcile,
    Enforcement,
    Apps,
    AppsRefresh,
    AppShow {
        pid: u32,
    },
    AppIdentify {
        pid: u32,
    },
    Config,
    ConfigSet {
        key: String,
        value: String,
    },
    ConfigValidate,
    ConfigPath,
    Logs {
        #[arg(long, default_value = "50")]
        lines: usize,
    },
    Recovery,
    Rules {
        #[command(subcommand)]
        action: RuleAction,
    },
    PolicyValidate {
        id: Option<Uuid>,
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
        #[arg(long)]
        since: Option<String>,
    },
    Network {
        #[command(subcommand)]
        action: NetworkAction,
    },
    Profile {
        #[command(subcommand)]
        action: ProfileAction,
    },
    ProfileValidate {
        file: String,
    },
    Subscriptions {
        #[command(subcommand)]
        action: SubscriptionAction,
    },
    Proxy {
        #[command(subcommand)]
        action: ProxyAction,
    },
    Routing,
    RoutingTest {
        destination: String,
    },
    RoutingValidate,
    Provider {
        #[command(subcommand)]
        action: ProviderAction,
    },
    Dns,
    DnsCacheClear,
    DnsTest {
        domain: String,
    },
    Tun,
    ConnectionDiagnostics,
    EngineDiagnostics,
    Compatibility,
    Shutdown,
}

#[derive(Subcommand, Debug)]
enum RuleAction {
    List {
        #[arg(long)]
        uid: Option<u32>,
        #[arg(long)]
        action: Option<String>,
        #[arg(long)]
        enabled: Option<bool>,
        #[arg(long)]
        expired: Option<bool>,
        #[arg(long)]
        identity: Option<String>,
    },
    Show {
        id: Uuid,
    },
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
        #[arg(long)]
        identity: Option<String>,
        #[arg(long, default_value = "system")]
        scope: String,
        #[arg(long)]
        family: Option<String>,
    },
    Update {
        id: Uuid,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        action: Option<String>,
        #[arg(long)]
        enabled: Option<bool>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        dst: Option<String>,
        #[arg(long)]
        protocol: Option<String>,
        #[arg(long)]
        duration: Option<String>,
        #[arg(long)]
        uid: Option<u32>,
        #[arg(long)]
        identity: Option<String>,
        #[arg(long)]
        scope: Option<String>,
    },
    Enable {
        id: Uuid,
    },
    Disable {
        id: Uuid,
    },
    Delete {
        id: Uuid,
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        force: bool,
    },
    Validate {
        id: Option<Uuid>,
    },
}

#[derive(Subcommand, Debug)]
enum PendingAction {
    List,
    Show {
        id: Uuid,
    },
    Allow {
        id: Uuid,
        #[arg(long, default_value = "permanent")]
        duration: String,
        #[arg(
            long,
            default_value = "system",
            help = "system | user:<uid> | service:<unit> | container:<id>"
        )]
        scope: String,
    },
    Deny {
        id: Uuid,
        #[arg(long, default_value = "permanent")]
        duration: String,
    },
}

#[derive(Subcommand, Debug)]
enum NetworkAction {
    Status,
    Start,
    Stop,
    Restart,
}

#[derive(Subcommand, Debug)]
enum ProfileAction {
    List,
    Import { name: String, file: String },
    ImportUrl { name: String, url: String },
    Export { id: String },
    Show { id: String },
    Use { id: String },
    Update { id: String },
    Delete { id: String },
}

#[derive(Subcommand, Debug)]
enum SubscriptionAction {
    List,
    Show { id: String },
    Refresh { id: String },
    Remove { id: String },
    Status,
}

#[derive(Subcommand, Debug)]
enum ProxyAction {
    List,
    Select {
        group: String,
        proxy: String,
    },
    Test {
        proxy: String,
        #[arg(long)]
        url: Option<String>,
    },
    Latency {
        proxy: String,
        #[arg(long)]
        url: Option<String>,
    },
    GroupList,
    GroupShow {
        group: String,
    },
    GroupSelect {
        group: String,
        proxy: String,
    },
    GroupTest {
        group: String,
        #[arg(long)]
        url: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum ProviderAction {
    List,
    Update { name: String },
}

fn send_request(socket: &str, req: &IpcRequest) -> anyhow::Result<IpcResponse> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(std::time::Duration::from_secs(10)))?;
    let payload = serde_json::to_vec(req)?;
    obsidian_common::write_frame(&mut stream, &payload)?;
    let resp_bytes = obsidian_common::read_frame(&mut stream)?;
    let resp: IpcResponse = serde_json::from_slice(&resp_bytes)?;
    if let IpcResponse::Error { code, message } = &resp {
        anyhow::bail!("server error [{}]: {}", code, message);
    }
    Ok(resp)
}

fn parse_protocol(s: &str) -> anyhow::Result<obsidian_common::Protocol> {
    match s.trim().to_ascii_lowercase().as_str() {
        "tcp" => Ok(obsidian_common::Protocol::Tcp),
        "udp" => Ok(obsidian_common::Protocol::Udp),
        "icmp" => Ok(obsidian_common::Protocol::Icmp),
        other => anyhow::bail!("invalid protocol '{}': use tcp, udp or icmp", other),
    }
}

fn parse_rule_action(s: &str) -> anyhow::Result<obsidian_common::RuleAction> {
    match s.trim().to_ascii_lowercase().as_str() {
        "allow" => Ok(obsidian_common::RuleAction::Allow),
        "deny" => Ok(obsidian_common::RuleAction::Deny),
        other => anyhow::bail!("invalid action '{}': use allow or deny", other),
    }
}

fn parse_dst_addr(d: &str) -> anyhow::Result<(String, obsidian_common::AddressFamily)> {
    use obsidian_common::AddressFamily;
    let ip: std::net::IpAddr = d
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid destination address '{}'", d))?;
    let family = match ip {
        std::net::IpAddr::V4(_) => AddressFamily::V4,
        std::net::IpAddr::V6(_) => AddressFamily::V6,
    };
    Ok((ip.to_string(), family))
}

fn proto_str(p: &obsidian_common::Protocol) -> &'static str {
    match p {
        obsidian_common::Protocol::Tcp => "tcp",
        obsidian_common::Protocol::Udp => "udp",
        obsidian_common::Protocol::Icmp => "icmp",
        _ => "other",
    }
}

pub fn run(cli: Cli) -> anyhow::Result<()> {
    match cli.cmd {
        Command::Status => {
            let resp = send_request(&cli.socket, &IpcRequest::Status)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let IpcResponse::Status(s) = resp {
                println!(
                    "Obsidian daemon: {}",
                    if s.running { "running" } else { "stopped" }
                );
                println!("Version: {}", s.version);
                println!("Uptime: {}s", s.uptime_secs);
                println!("Rules: {}", s.rules_count);
                println!("Pending: {}", s.pending_count);
                println!("Events: {}", s.events_count);
                println!("Firewall: {}", s.firewall_backend);
                println!("eBPF: {}", s.ebpf_attached);
                println!("Socket: {}", s.socket_path);
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
        Command::Version => {
            let resp = send_request(&cli.socket, &IpcRequest::Version)?;
            if let IpcResponse::Version(v) = resp {
                println!("{}", v);
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
        Command::Health => {
            let resp = send_request(&cli.socket, &IpcRequest::Health)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let IpcResponse::Health(s) = resp {
                println!(
                    "Obsidian daemon: {}",
                    if s.running { "running" } else { "stopped" }
                );
                println!("Version: {}", s.version);
                println!("Uptime: {}s", s.uptime_secs);
                println!("Rules: {}", s.rules_count);
                println!("Pending: {}", s.pending_count);
                println!("Events: {}", s.events_count);
                println!("eBPF: {}", s.ebpf_attached);
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
        Command::Firewall => {
            let resp = send_request(&cli.socket, &IpcRequest::FirewallStatus)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let IpcResponse::FirewallStatus(f) = resp {
                println!("Backend: {}", f.backend);
                println!("Obsidian table present: {}", f.obsidian_table_present);
                println!("Rules: {}", f.rules_count);
                println!("Default policy: {}", f.default_policy);
                println!("Tables: {:?}", f.tables);
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
        Command::Enforcement => {
            let resp = send_request(&cli.socket, &IpcRequest::EnforcementStatus)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let IpcResponse::EnforcementStatus(e) = resp {
                println!("eBPF attached: {}", e.ebpf_attached);
                println!("BPF loaded: {}", e.bpf_loaded);
                println!("Enforcement mode: {}", e.mode);
                println!("Ringbuf drops: {}", e.ringbuf_drops);
                println!("Identities tracked: {}", e.identities_tracked);
                println!("Pending: {}", e.pending_count);
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
        Command::Apps => {
            let resp = send_request(&cli.socket, &IpcRequest::AppsList)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let IpcResponse::Apps(apps) = resp {
                for a in apps {
                    println!("{} {} uid={} verified={}", a.pid, a.comm, a.uid, a.verified);
                }
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
        Command::AppIdentify { pid } => {
            let resp = send_request(&cli.socket, &IpcRequest::AppIdentify { pid })?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let IpcResponse::App(a) = resp {
                println!("pid: {}", a.pid);
                println!("comm: {}", a.comm);
                println!("uid: {}", a.uid);
                println!("verified: {}", a.verified);
                if let Some(id) = a.identity {
                    println!("identity: {:?}", id);
                }
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
        Command::Config => {
            let resp = send_request(&cli.socket, &IpcRequest::ConfigShow)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let IpcResponse::Config(c) = resp {
                println!("{}", c);
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
        Command::Logs { lines } => {
            let resp = send_request(&cli.socket, &IpcRequest::Logs { lines })?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let IpcResponse::Logs(ls) = resp {
                for l in ls {
                    println!("{}", l);
                }
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
        Command::Recovery => {
            let resp = send_request(&cli.socket, &IpcRequest::Recovery)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let IpcResponse::Recovery(r) = resp {
                println!("rules_loaded: {}", r.rules_loaded);
                println!("pending_loaded: {}", r.pending_loaded);
                println!("events_loaded: {}", r.events_loaded);
                println!("bpf_attached: {}", r.bpf_attached);
                println!("firewall_reconciled: {}", r.firewall_reconciled);
                if let Some(e) = &r.last_error {
                    println!("last_error: {}", e);
                }
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
        Command::Diagnostics => {
            let resp = send_request(&cli.socket, &IpcRequest::Diagnostics)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let IpcResponse::Diagnostics(d) = resp {
                println!("Kernel: {}", d.kernel_version);
                println!("SELinux: {}", d.selinux_mode);
                println!("Firewalld: {}", d.firewalld_state);
                println!("Tables: {:?}", d.nftables_tables);
                println!("Ringbuf drops: {}", d.ringbuf_drops);
                println!("CPU: {:.1}%", d.cpu_usage);
                println!("Memory: {} bytes", d.memory_bytes);
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
        Command::Rules { action } => match action {
            RuleAction::List {
                uid,
                action,
                enabled,
                expired,
                identity,
            } => {
                use obsidian_common::AppIdentity;
                let mut filter: obsidian_common::RuleFilter = Default::default();
                filter.uid = uid;
                if let Some(a) = action {
                    filter.action = Some(parse_rule_action(&a)?);
                }
                filter.enabled = enabled;
                filter.expired = expired;
                filter.identity = identity.map(|s| AppIdentity::Unknown { comm: s, uid: uid.unwrap_or(0) });
                let resp = send_request(
                    &cli.socket,
                    &IpcRequest::RulesList { filter },
                )?;
                if let IpcResponse::Rules(rs) = resp {
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&rs)?);
                    } else {
                        for r in rs {
                            println!(
                                "{} [{}] {} {:?} (hits={})",
                                r.id,
                                if r.enabled { "on" } else { "off" },
                                r.name,
                                r.action,
                                r.hit_count
                            );
                        }
                    }
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
            RuleAction::Show { id } => {
                let resp = send_request(&cli.socket, &IpcRequest::RulesShow { id })?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                } else if let IpcResponse::Rule(r) = resp {
                    println!("{}", serde_json::to_string_pretty(&r)?);
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
            RuleAction::Add {
                name,
                action,
                uid,
                port,
                dst,
                protocol,
                duration,
                identity,
                scope,
                family,
            } => {
                use obsidian_common::{AddressFamily, AppIdentity, Destination, FirewallRule, RuleScope};
                let ra = parse_rule_action(&action)?;
                if let Some(p) = port {
                    if p == 0 {
                        anyhow::bail!("port must be 1..=65535");
                    }
                }
                let dur = parse_duration(&duration)?;
                let proto = protocol.as_deref().map(parse_protocol).transpose()?;
                if port.is_some() && proto.is_none() {
                    anyhow::bail!("--port requires --protocol tcp or udp");
                }
                let rule_identity = identity.map(|s| AppIdentity::Unknown { comm: s, uid: uid.unwrap_or(0) });
                let rule_scope = if scope == "system" {
                    RuleScope::System
                } else if let Some(uid) = scope.strip_prefix("user:").and_then(|v| v.parse::<u32>().ok()) {
                    RuleScope::User(uid)
                } else if let Some(unit) = scope.strip_prefix("service:") {
                    RuleScope::Service(unit.to_string())
                } else if let Some(cid) = scope.strip_prefix("container:") {
                    RuleScope::Container(cid.to_string())
                } else {
                    anyhow::bail!("invalid scope '{}': use system, user:<uid>, service:<unit> or container:<id>", scope);
                };
                let rule_family = family.as_deref().map(|s| match s.trim().to_ascii_lowercase().as_str() {
                    "ipv4" | "v4" => AddressFamily::V4,
                    "ipv6" | "v6" => AddressFamily::V6,
                    other => panic!("invalid family {}", other),
                });
                let dst_obj = match dst {
                    Some(d) => {
                        let (addr, family) = parse_dst_addr(&d)?;
                        let p = match port {
                            Some(p) => p,
                            None if proto == Some(obsidian_common::Protocol::Icmp) => 0,
                            None => anyhow::bail!("--dst requires --port"),
                        };
                        Some(Destination {
                            addr,
                            port: p,
                            family,
                        })
                    }
                    None => None,
                };
                let expires_at = match dur {
                    obsidian_common::RuleDuration::Temporary { expires } => Some(expires),
                    _ => None,
                };
                let rule = FirewallRule {
                    id: Uuid::new_v4(),
                    name,
                    enabled: true,
                    action: ra,
                    duration: dur,
                    identity: rule_identity,
                    scope: rule_scope,
                    protocol: proto,
                    family: rule_family.or_else(|| dst_obj.as_ref().map(|d| d.family)),
                    dst: dst_obj,
                    port,
                    uid,
                    created_at: chrono::Utc::now(),
                    updated_at: chrono::Utc::now(),
                    hit_count: 0,
                    expires_at,
                };
                let resp = send_request(&cli.socket, &IpcRequest::RulesAdd { rule })?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                } else if let IpcResponse::Rule(r) = resp {
                    println!("added {}", r.id);
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
            RuleAction::Update {
                id,
                name,
                action,
                enabled,
                port,
                dst,
                protocol,
                duration,
                uid,
                identity,
                scope,
            } => {
                use obsidian_common::{Destination, RuleUpdate};
                if let Some(p) = port {
                    if p == 0 {
                        anyhow::bail!("port must be 1..=65535");
                    }
                }
                let ra = action.as_deref().map(parse_rule_action).transpose()?;
                let proto = protocol.as_deref().map(parse_protocol).transpose()?;
                let dst_obj = match dst {
                    Some(d) => {
                        let (addr, family) = parse_dst_addr(&d)?;
                        Some(Destination {
                            addr,
                            port: port.unwrap_or(0),
                            family,
                        })
                    }
                    None => None,
                };
                let dur = duration.as_deref().map(parse_duration).transpose()?;
                let expires_at = match dur {
                    Some(obsidian_common::RuleDuration::Temporary { expires }) => Some(expires),
                    _ => None,
                };
                let update_uid = uid;
                let update_identity = identity.map(|s| obsidian_common::AppIdentity::Unknown { comm: s, uid: uid.unwrap_or(0) });
                let update_scope = scope.as_deref().map(|s| {
                    if s == "system" {
                        obsidian_common::RuleScope::System
                    } else if let Some(uid) = s.strip_prefix("user:").and_then(|v| v.parse::<u32>().ok()) {
                        obsidian_common::RuleScope::User(uid)
                    } else if let Some(unit) = s.strip_prefix("service:") {
                        obsidian_common::RuleScope::Service(unit.to_string())
                    } else if let Some(cid) = s.strip_prefix("container:") {
                        obsidian_common::RuleScope::Container(cid.to_string())
                    } else {
                        obsidian_common::RuleScope::System
                    }
                });
                let update = RuleUpdate {
                    name,
                    enabled,
                    action: ra,
                    duration: dur,
                    expires_at,
                    dst: dst_obj,
                    port,
                    protocol: proto,
                    uid: update_uid,
                    identity: update_identity,
                    scope: update_scope,
                };
                let resp = send_request(&cli.socket, &IpcRequest::RulesUpdate { id, update })?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
            RuleAction::Validate { id } => {
                if let Some(id) = id {
                    let show = send_request(&cli.socket, &IpcRequest::RulesShow { id })?;
                    match show {
                        IpcResponse::Rule(rule) => {
                            let resp = send_request(&cli.socket, &IpcRequest::RulesValidate { rule })?;
                            if cli.json {
                                println!("{}", serde_json::to_string_pretty(&resp)?);
                            } else if let IpcResponse::Validation { valid, message } = resp {
                                println!("policy {}: valid: {} - {}", id, valid, message);
                            } else {
                                print_resp(&resp, cli.json)?;
                            }
                        }
                        other => print_resp(&other, cli.json)?,
                    }
                } else {
                    let resp = send_request(&cli.socket, &IpcRequest::RulesValidateAll)?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&resp)?);
                    } else if let IpcResponse::Validation { valid, message } = resp {
                        println!("valid: {} - {}", valid, message);
                    } else {
                        print_resp(&resp, cli.json)?;
                    }
                }
            }
            RuleAction::Enable { id } => {
                let resp = send_request(&cli.socket, &IpcRequest::RulesEnable { id })?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                } else if let IpcResponse::Rule(r) = resp {
                    println!("enabled {}", r.id);
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
            RuleAction::Disable { id } => {
                let resp = send_request(&cli.socket, &IpcRequest::RulesDisable { id })?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                } else if let IpcResponse::Rule(r) = resp {
                    println!("disabled {}", r.id);
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
            RuleAction::Delete { id, yes, force } => {
                if !(yes || force) {
                    eprintln!("Deleting rule {}. Continue? (y/N)", id);
                    let mut input = String::new();
                    std::io::stdin().read_line(&mut input)?;
                    if !input.trim().eq_ignore_ascii_case("y") {
                        println!("aborted");
                        return Ok(());
                    }
                }
                let resp = send_request(&cli.socket, &IpcRequest::RulesDelete { id })?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                } else if matches!(resp, IpcResponse::Ok) {
                    println!("deleted");
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
        },
        Command::Pending { action } => match action {
            PendingAction::List => {
                let resp = send_request(&cli.socket, &IpcRequest::PendingList)?;
                if let IpcResponse::Pending(ps) = resp {
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&ps)?);
                    } else {
                        for p in ps {
                            println!(
                                "{} {} {}:{} (uid={})",
                                p.id,
                                p.connection.comm,
                                p.connection.dst.addr,
                                p.connection.dst.port,
                                p.connection.uid
                            );
                        }
                    }
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
            PendingAction::Show { id } => {
                let resp = send_request(&cli.socket, &IpcRequest::PendingShow { id })?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                } else if let IpcResponse::PendingOne(p) = resp {
                    println!("{}", serde_json::to_string_pretty(&p)?);
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
            PendingAction::Allow {
                id,
                duration,
                scope,
            } => {
                use obsidian_common::RuleScope;
                let dur = parse_duration(&duration)?;
                let sc = if scope == "system" {
                    RuleScope::System
                } else if let Some(uid) = scope
                    .strip_prefix("user:")
                    .and_then(|v| v.parse::<u32>().ok())
                {
                    RuleScope::User(uid)
                } else if let Some(unit) = scope.strip_prefix("service:") {
                    RuleScope::Service(unit.to_string())
                } else if let Some(cid) = scope.strip_prefix("container:") {
                    RuleScope::Container(cid.to_string())
                } else {
                    anyhow::bail!("invalid scope '{}': use system, user:<uid>, service:<unit> or container:<id>", scope);
                };
                let resp = send_request(
                    &cli.socket,
                    &IpcRequest::PendingAllow {
                        id,
                        duration: dur,
                        scope: sc,
                    },
                )?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                } else if matches!(resp, IpcResponse::Ok) {
                    println!("allowed (subsequent attempts)");
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
            PendingAction::Deny { id, duration } => {
                let dur = parse_duration(&duration)?;
                let resp =
                    send_request(&cli.socket, &IpcRequest::PendingDeny { id, duration: dur })?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                } else if matches!(resp, IpcResponse::Ok) {
                    println!("denied");
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
        },
        Command::Events { follow, limit, since } => {
            let since_ts = if let Some(s) = since {
                if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(&s) {
                    Some(dt.with_timezone(&chrono::Utc))
                } else if let Ok(secs) = s.parse::<i64>() {
                    use chrono::TimeZone;
                    chrono::Utc.timestamp_opt(secs, 0).single()
                } else {
                    anyhow::bail!("invalid --since timestamp '{}': use RFC3339 or Unix seconds", s);
                }
            } else {
                None
            };
            let resp = send_request(&cli.socket, &IpcRequest::Events { since: since_ts, limit })?;
            let mut last_ts: Option<chrono::DateTime<chrono::Utc>> = None;
            if let IpcResponse::Events(es) = resp {
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&es)?);
                } else {
                    for e in &es {
                        println!(
                            "{} {} {} -> {}:{}",
                            e.timestamp,
                            e.comm,
                            proto_str(&e.protocol),
                            e.dst.addr,
                            e.dst.port
                        );
                    }
                }
                last_ts = es.last().map(|e| e.timestamp);
            } else {
                print_resp(&resp, cli.json)?;
            }
            if follow {
                // Use server-side streaming: open a persistent connection and
                // read event frames as they arrive. Start after the last event
                // already printed by the initial snapshot to avoid duplicates.
                use obsidian_common::{read_frame, write_frame};
                use std::os::unix::net::UnixStream;
                let mut stream = UnixStream::connect(&cli.socket)?;
                let payload = serde_json::to_vec(&IpcRequest::EventsFollow { since: last_ts })?;
                write_frame(&mut stream, &payload)?;
                while let Ok(resp_bytes) = read_frame(&mut stream) {
                    let resp: IpcResponse = match serde_json::from_slice(&resp_bytes) {
                        Ok(r) => r,
                        Err(_) => break,
                    };
                    if let IpcResponse::Events(es) = resp {
                        if cli.json {
                            for e in &es {
                                println!("{}", serde_json::to_string(e)?);
                            }
                        } else {
                            for e in &es {
                                println!(
                                    "{} {} -> {}:{}",
                                    e.timestamp, e.comm, e.dst.addr, e.dst.port
                                );
                            }
                        }
                    }
                }
            }
        }
        Command::Network { action } => match action {
            NetworkAction::Status => {
                let resp = send_request(&cli.socket, &IpcRequest::NetworkStatus)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                } else if let IpcResponse::NetworkStatus(s) = resp {
                    println!("running: {}", s.running);
                    println!("pid: {:?}", s.engine_pid);
                    println!("restarts: {}", s.restarts);
                    println!("active_profile: {:?}", s.active_profile);
                    println!("proxies: {}", s.proxies_count);
                    println!("groups: {}", s.groups_count);
                    if let Some(e) = s.last_error {
                        println!("last_error: {}", e);
                    }
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
            NetworkAction::Start => {
                let resp = send_request(&cli.socket, &IpcRequest::NetworkStart)?;
                print_resp(&resp, cli.json)?;
            }
            NetworkAction::Stop => {
                let resp = send_request(&cli.socket, &IpcRequest::NetworkStop)?;
                print_resp(&resp, cli.json)?;
            }
            NetworkAction::Restart => {
                let resp = send_request(&cli.socket, &IpcRequest::NetworkRestart)?;
                print_resp(&resp, cli.json)?;
            }
        },
        Command::Profile { action } => match action {
            ProfileAction::List => {
                let resp = send_request(&cli.socket, &IpcRequest::ProfileList)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                    return Ok(());
                }
                if let IpcResponse::ProfileList(ps) = resp {
                    for p in ps {
                        println!(
                            "{} {} active={} proxies={} groups={} rules={}",
                            p.id, p.name, p.active, p.proxies_count, p.groups_count, p.rules_count
                        );
                    }
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
            ProfileAction::Import { name, file } => {
                let content = std::fs::read_to_string(&file)?;
                let resp = send_request(&cli.socket, &IpcRequest::ProfileImport { name, content })?;
                print_resp(&resp, cli.json)?;
            }
            ProfileAction::Export { id } => {
                let resp = send_request(&cli.socket, &IpcRequest::ProfileExport { id })?;
                if let IpcResponse::ProfileContent(c) = resp {
                    println!("{}", c);
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
            ProfileAction::Show { id } => {
                let resp = send_request(&cli.socket, &IpcRequest::ProfileShow { id })?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                    return Ok(());
                }
                if let IpcResponse::Profile(p) = resp {
                    println!("{}", serde_json::to_string_pretty(&p)?);
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
            ProfileAction::ImportUrl { name, url } => {
                let resp = send_request(&cli.socket, &IpcRequest::ProfileImportUrl { name, url })?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                } else if let IpcResponse::Profile(p) = resp {
                    println!("{}", serde_json::to_string_pretty(&p)?);
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
            ProfileAction::Use { id } => {
                let resp = send_request(&cli.socket, &IpcRequest::ProfileUse { id })?;
                print_resp(&resp, cli.json)?;
            }
            ProfileAction::Update { id } => {
                let resp = send_request(&cli.socket, &IpcRequest::ProfileUpdate { id })?;
                print_resp(&resp, cli.json)?;
            }
            ProfileAction::Delete { id } => {
                let resp = send_request(&cli.socket, &IpcRequest::ProfileDelete { id })?;
                print_resp(&resp, cli.json)?;
            }
        },
        Command::Routing => {
            let resp = send_request(&cli.socket, &IpcRequest::RoutingRulesList)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
                return Ok(());
            }
            if let IpcResponse::RoutingRules(rs) = resp {
                for r in rs {
                    println!("{} {} {} -> {}", r.index, r.rule_type, r.payload, r.target);
                }
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
        Command::Provider { action } => match action {
            ProviderAction::List => {
                let resp = send_request(&cli.socket, &IpcRequest::ProviderList)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                    return Ok(());
                }
                if let IpcResponse::ProviderList(ps) = resp {
                    for p in ps {
                        println!(
                            "{} type={} vehicle={} updated={:?}",
                            p.name, p.provider_type, p.vehicle_type, p.updated_at
                        );
                    }
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
            ProviderAction::Update { name } => {
                let resp = send_request(&cli.socket, &IpcRequest::ProviderUpdate { name })?;
                print_resp(&resp, cli.json)?;
            }
        },
        Command::Dns => {
            let resp = send_request(&cli.socket, &IpcRequest::DnsStatus)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
                return Ok(());
            }
            if let IpcResponse::DnsStatus(d) = resp {
                println!("enable: {}", d.enable);
                println!("listen: {:?}", d.listen);
                println!("enhanced: {:?}", d.enhanced_mode);
                println!("nameservers: {:?}", d.nameservers);
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
        Command::Tun => {
            let resp = send_request(&cli.socket, &IpcRequest::TunStatus)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
                return Ok(());
            }
            if let IpcResponse::TunStatus(t) = resp {
                println!("enable: {}", t.enable);
                println!("stack: {:?}", t.stack);
                println!("auto-route: {}", t.auto_route);
                println!("auto-redirect: {}", t.auto_redirect);
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
        Command::ConnectionDiagnostics => {
            let resp = send_request(&cli.socket, &IpcRequest::ConnectionDiagnostics)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
                return Ok(());
            }
            if let IpcResponse::ConnectionDiagnostics(c) = resp {
                println!(
                    "total: {} active: {} up: {} down: {} dns: {} errors: {}",
                    c.total_connections,
                    c.active_connections,
                    c.bytes_up,
                    c.bytes_down,
                    c.dns_queries,
                    c.errors
                );
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
        Command::EngineDiagnostics => {
            let resp = send_request(&cli.socket, &IpcRequest::EngineDiagnostics)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
                return Ok(());
            }
            if let IpcResponse::EngineDiagnostics(d) = resp {
                println!(
                    "version: {} uptime: {}s mem: {}",
                    d.version, d.uptime_secs, d.memory_bytes
                );
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
        Command::FirewallReload => {
            let resp = send_request(&cli.socket, &IpcRequest::FirewallReload)?;
            print_resp(&resp, cli.json)?;
        }
        Command::FirewallReconcile => {
            let resp = send_request(&cli.socket, &IpcRequest::FirewallReconcile)?;
            print_resp(&resp, cli.json)?;
        }
        Command::AppsRefresh => {
            let resp = send_request(&cli.socket, &IpcRequest::AppsRefresh)?;
            print_resp(&resp, cli.json)?;
        }
        Command::AppShow { pid } => {
            let resp = send_request(&cli.socket, &IpcRequest::AppShow { pid })?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let IpcResponse::App(a) = resp {
                println!(
                    "pid: {} comm: {} uid: {} verified: {}",
                    a.pid, a.comm, a.uid, a.verified
                );
                if let Some(id) = a.identity {
                    println!("identity: {:?}", id);
                }
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
        Command::PolicyValidate { id } => {
            if let Some(id) = id {
                let show = send_request(&cli.socket, &IpcRequest::RulesShow { id })?;
                match show {
                    IpcResponse::Rule(rule) => {
                        let resp = send_request(&cli.socket, &IpcRequest::RulesValidate { rule })?;
                        if cli.json {
                            println!("{}", serde_json::to_string_pretty(&resp)?);
                        } else if let IpcResponse::Validation { valid, message } = resp {
                            println!("policy {}: valid: {} - {}", id, valid, message);
                        } else {
                            print_resp(&resp, cli.json)?;
                        }
                    }
                    other => print_resp(&other, cli.json)?,
                }
            } else {
                let resp = send_request(&cli.socket, &IpcRequest::RulesValidateAll)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                } else if let IpcResponse::Validation { valid, message } = resp {
                    println!("valid: {} - {}", valid, message);
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
        }
        Command::ProfileValidate { file } => {
            let content = std::fs::read_to_string(&file)?;
            let resp = send_request(&cli.socket, &IpcRequest::ProfileValidate { content })?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let IpcResponse::Validation { valid, message } = resp {
                println!("valid: {} - {}", valid, message);
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
        Command::Subscriptions { action } => match action {
            SubscriptionAction::List => {
                let resp = send_request(&cli.socket, &IpcRequest::ProfileList)?;
                if let IpcResponse::ProfileList(ps) = resp {
                    let subs: Vec<_> = ps
                        .into_iter()
                        .filter(|p| p.subscription_url.is_some() || p.source == "subscription")
                        .collect();
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&subs)?);
                    } else {
                        for p in subs {
                            println!("{} {}", p.id, p.name);
                        }
                    }
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
            SubscriptionAction::Show { id } => {
                let resp = send_request(&cli.socket, &IpcRequest::ProfileShow { id: id.clone() })?;
                print_resp(&resp, cli.json)?;
            }
            SubscriptionAction::Refresh { id } => {
                let resp = send_request(&cli.socket, &IpcRequest::ProfileUpdate { id })?;
                print_resp(&resp, cli.json)?;
            }
            SubscriptionAction::Remove { id } => {
                let resp = send_request(&cli.socket, &IpcRequest::ProfileDelete { id })?;
                print_resp(&resp, cli.json)?;
            }
            SubscriptionAction::Status => {
                let resp = send_request(&cli.socket, &IpcRequest::ProfileList)?;
                if let IpcResponse::ProfileList(ps) = resp {
                    let subs: Vec<_> = ps
                        .into_iter()
                        .filter(|p| p.subscription_url.is_some() || p.source == "subscription")
                        .collect();
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&subs)?);
                    } else {
                        for p in subs {
                            println!("{} {}", p.id, p.name);
                        }
                    }
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
        },
        Command::Proxy { action } => match action {
            ProxyAction::List => {
                let resp = send_request(&cli.socket, &IpcRequest::ProxyList)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                } else if let IpcResponse::ProxyList(ps) = resp {
                    for p in ps {
                        println!(
                            "{} {} {}:{} healthy={}",
                            p.name, p.proxy_type, p.server, p.port, p.healthy
                        );
                    }
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
            ProxyAction::Select { group, proxy } => {
                let resp = send_request(&cli.socket, &IpcRequest::ProxySelect { group, proxy })?;
                print_resp(&resp, cli.json)?;
            }
            ProxyAction::Test { proxy, url } => {
                let resp = send_request(
                    &cli.socket,
                    &IpcRequest::ProxyTest {
                        proxy: proxy.clone(),
                        url,
                    },
                )?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                } else if let IpcResponse::ProxyTest {
                    proxy,
                    latency_ms,
                    healthy,
                    message,
                } = resp
                {
                    println!(
                        "{} healthy={} latency={:?} {}",
                        proxy, healthy, latency_ms, message
                    );
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
            ProxyAction::Latency { proxy, url } => {
                let resp = send_request(
                    &cli.socket,
                    &IpcRequest::ProxyLatency {
                        proxy: proxy.clone(),
                        url,
                    },
                )?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                } else if let IpcResponse::ProxyTest {
                    proxy,
                    latency_ms,
                    healthy,
                    message,
                } = resp
                {
                    println!(
                        "{} healthy={} latency={:?} {}",
                        proxy, healthy, latency_ms, message
                    );
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
            ProxyAction::GroupList => {
                let resp = send_request(&cli.socket, &IpcRequest::ProxyGroupList)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                } else if let IpcResponse::ProxyGroups(gs) = resp {
                    for g in gs {
                        println!("{} ({}) now={:?}", g.name, g.group_type, g.now);
                    }
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
            ProxyAction::GroupShow { group } => {
                let resp = send_request(
                    &cli.socket,
                    &IpcRequest::ProxyGroupShow {
                        group: group.clone(),
                    },
                )?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                } else if let IpcResponse::ProxyGroup(g) = resp {
                    println!("{} ({}) now={:?}", g.name, g.group_type, g.now);
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
            ProxyAction::GroupSelect { group, proxy } => {
                let resp =
                    send_request(&cli.socket, &IpcRequest::ProxyGroupSelect { group, proxy })?;
                print_resp(&resp, cli.json)?;
            }
            ProxyAction::GroupTest { group, url } => {
                let resp = send_request(
                    &cli.socket,
                    &IpcRequest::ProxyGroupTest {
                        group: group.clone(),
                        url,
                    },
                )?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                } else if let IpcResponse::ProxyTest {
                    proxy,
                    latency_ms,
                    healthy,
                    message,
                } = resp
                {
                    println!(
                        "{} healthy={} latency={:?} {}",
                        proxy, healthy, latency_ms, message
                    );
                } else {
                    print_resp(&resp, cli.json)?;
                }
            }
        },
        Command::RoutingTest { destination } => {
            let resp = send_request(&cli.socket, &IpcRequest::RoutingTest { destination })?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let IpcResponse::RoutingDecision(d) = resp {
                println!("{}", d);
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
        Command::RoutingValidate => {
            let resp = send_request(&cli.socket, &IpcRequest::RoutingValidate)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let IpcResponse::Validation { valid, message } = resp {
                println!("valid: {} - {}", valid, message);
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
        Command::DnsCacheClear => {
            let resp = send_request(&cli.socket, &IpcRequest::DnsCacheClear)?;
            print_resp(&resp, cli.json)?;
        }
        Command::DnsTest { domain } => {
            let resp = send_request(&cli.socket, &IpcRequest::DnsTest { domain })?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let IpcResponse::DnsTest(d) = resp {
                println!("{}", d);
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
        Command::FirewallReset => {
            anyhow::bail!("firewall reset is not yet implemented in this build")
        }
        Command::ConfigSet { key, value } => {
            anyhow::bail!("config set {} {} is not yet implemented in this build", key, value)
        }
        Command::ConfigValidate => {
            let resp = send_request(&cli.socket, &IpcRequest::ConfigValidate)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let IpcResponse::Validation { valid, message } = resp {
                println!("valid: {} - {}", valid, message);
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
        Command::ConfigPath => {
            let resp = send_request(&cli.socket, &IpcRequest::ConfigPath)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let IpcResponse::ConfigPath(p) = resp {
                println!("{}", p);
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
        Command::Compatibility => {
            let resp = send_request(&cli.socket, &IpcRequest::EngineCompatibility)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let IpcResponse::Compatibility(items) = resp {
                println!("{:<10} {:<48} {:<11} NOTE", "CATEGORY", "FEATURE", "STATUS");
                for i in items {
                    println!(
                        "{:<10} {:<48} {:<11} {}",
                        i.category, i.feature, i.status, i.note
                    );
                }
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
        Command::Shutdown => {
            let resp = send_request(&cli.socket, &IpcRequest::Shutdown)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if matches!(resp, IpcResponse::Ok) {
                println!("shutdown requested");
            } else {
                print_resp(&resp, cli.json)?;
            }
        }
    }
    Ok(())
}

fn print_resp(resp: &IpcResponse, json: bool) -> anyhow::Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(resp)?);
    } else {
        println!("{:?}", resp);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn help_has_only_active_slim_commands() {
        let help = Cli::command()
            .render_long_help()
            .to_string()
            .to_ascii_lowercase();
        for removed in [
            "redir-host",
            "prefer-h3",
            "doq",
            "grpc",
            "hysteria",
            "tuic",
            "wireguard",
            "trojan",
            "snell",
            "socks5",
            "anytls",
            "mieru",
            "load-balance",
        ] {
            assert!(
                !help.contains(removed),
                "removed slim feature '{}' still appears in CLI help",
                removed
            );
        }
    }

    #[test]
    fn active_commands_parse_and_removed_subcommands_fail() {
        for args in [
            vec!["obsidianctl", "dns"],
            vec!["obsidianctl", "tun"],
            vec!["obsidianctl", "proxy", "list"],
            vec!["obsidianctl", "proxy", "group-select", "PROXY", "ss-a"],
            vec!["obsidianctl", "proxy", "group-test", "PROXY"],
            vec!["obsidianctl", "profile", "list"],
            vec!["obsidianctl", "compatibility"],
        ] {
            assert!(
                Cli::try_parse_from(&args).is_ok(),
                "active command failed to parse: {:?}",
                args
            );
        }
        for args in [
            vec!["obsidianctl", "redir-host"],
            vec!["obsidianctl", "prefer-h3"],
            vec!["obsidianctl", "doq"],
            vec!["obsidianctl", "grpc"],
        ] {
            assert!(
                Cli::try_parse_from(&args).is_err(),
                "removed command unexpectedly parsed: {:?}",
                args
            );
        }
    }
}

fn parse_duration(s: &str) -> anyhow::Result<obsidian_common::RuleDuration> {
    use obsidian_common::RuleDuration;
    let t = s.trim().to_ascii_lowercase();
    if t == "session" {
        return Ok(RuleDuration::Session);
    }
    if t == "permanent" {
        return Ok(RuleDuration::Permanent);
    }
    let (num_part, multiplier): (&str, i64) = if let Some(v) = t.strip_suffix('s') {
        (v, 1)
    } else if let Some(v) = t.strip_suffix('m') {
        (v, 60)
    } else if let Some(v) = t.strip_suffix('h') {
        (v, 3600)
    } else if let Some(v) = t.strip_suffix('d') {
        (v, 86400)
    } else {
        (t.as_str(), 1)
    };
    let n: i64 = num_part.parse().map_err(|_| {
        anyhow::anyhow!(
            "invalid duration '{}': use permanent, session, or <n>[s|m|h|d]",
            s
        )
    })?;
    let secs = n
        .checked_mul(multiplier)
        .filter(|v| *v > 0)
        .ok_or_else(|| anyhow::anyhow!("duration must be positive"))?;
    let expires = chrono::Utc::now()
        .checked_add_signed(chrono::Duration::seconds(secs))
        .ok_or_else(|| anyhow::anyhow!("duration out of range"))?;
    Ok(RuleDuration::Temporary { expires })
}
