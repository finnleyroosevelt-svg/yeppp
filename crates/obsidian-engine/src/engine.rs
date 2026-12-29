use crate::config::{ProfileConfig, ProxyDef, RuleProviderDef};
use crate::dns::DnsResolver;
use crate::group::ProxyGroup;
use crate::profile::{atomic_write, Profile, ProfileManager};
use crate::provider::{fetch_provider_content, parse_provider_content, ProviderManager};
use crate::proxy::{build_connector, AsyncReadWrite, ProxyConnector, UdpTunnel};
use crate::routing::{RouteQuery, RoutingEngine, RuleSetData};
use crate::tun::{TunDevice, TunManager, TUN_DEFAULT_MTU, TUN_NAME};
use obsidian_common::{
    AddressFamily, AuthorizeSource, ConnectionDiagnosticsInfo, Destination, EngineDiagnosticsInfo,
    EngineRequest, EngineResponse, NetworkStatusInfo, Protocol,
};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio::task::JoinHandle;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceProtocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone)]
pub struct ProcessInfo {
    pub pid: u32,
    pub uid: u32,
    pub comm: String,
    pub peer: Option<SocketAddr>,
    pub local: Option<SocketAddr>,
    pub protocol: SourceProtocol,
}

struct RuntimeState {
    tasks: Vec<JoinHandle<()>>,
    tun_task: Option<JoinHandle<()>>,
    shutdown_tx: Option<watch::Sender<bool>>,
    tun_active: bool,
    tun_name: Option<String>,
}

impl RuntimeState {
    fn empty() -> Self {
        Self {
            tasks: vec![],
            tun_task: None,
            shutdown_tx: None,
            tun_active: false,
            tun_name: None,
        }
    }
}

#[allow(clippy::large_enum_variant)]
enum Resolved {
    Direct,
    Reject,
    Proxy(ProxyDef),
}

#[allow(clippy::large_enum_variant)]
enum HealthProbe {
    Direct,
    Proxy(ProxyDef),
}

pub struct Engine {
    pub profile_manager: Mutex<ProfileManager>,
    pub groups: Mutex<Vec<ProxyGroup>>,
    pub routing: Mutex<RoutingEngine>,
    pub dns: Arc<Mutex<DnsResolver>>,
    pub tun: Mutex<TunManager>,
    pub providers: Mutex<ProviderManager>,
    pub started_at: Instant,
    pub data_dir: PathBuf,
    // stats
    pub total_connections: Arc<AtomicU64>,
    pub active_connections: Arc<AtomicU64>,
    pub bytes_up: Arc<AtomicU64>,
    pub bytes_down: Arc<AtomicU64>,
    pub dns_queries: Arc<AtomicU64>,
    pub errors: Arc<AtomicU64>,
    pub restarts: u32,
    pub last_error: Mutex<Option<String>>,
    runtime: Mutex<RuntimeState>,
    mutation: tokio::sync::Mutex<()>,
    proxy_health: Mutex<HashMap<String, (Option<u64>, bool)>>,
    self_ref: OnceLock<Weak<Engine>>,
}

impl Engine {
    pub fn new(data_dir: PathBuf) -> Self {
        let profile_dir = data_dir.join("profiles");
        let _ = std::fs::create_dir_all(&profile_dir);
        let pm = ProfileManager::new(profile_dir);
        let profile_load_error = pm.load_error.clone();
        let provider_dir = data_dir.join("providers");
        let _ = std::fs::create_dir_all(&provider_dir);
        let dns = Arc::new(Mutex::new(DnsResolver::new(
            crate::config::DnsConfig::default(),
        )));
        crate::transport::set_global_resolver(dns.clone());
        Self {
            profile_manager: Mutex::new(pm),
            groups: Mutex::new(vec![]),
            routing: Mutex::new(RoutingEngine::new()),
            dns,
            tun: Mutex::new(TunManager::new(crate::config::TunConfig::default())),
            providers: Mutex::new(ProviderManager::new(provider_dir)),
            started_at: Instant::now(),
            data_dir,
            total_connections: Arc::new(AtomicU64::new(0)),
            active_connections: Arc::new(AtomicU64::new(0)),
            bytes_up: Arc::new(AtomicU64::new(0)),
            bytes_down: Arc::new(AtomicU64::new(0)),
            dns_queries: Arc::new(AtomicU64::new(0)),
            errors: Arc::new(AtomicU64::new(0)),
            restarts: 0,
            last_error: Mutex::new(profile_load_error),
            runtime: Mutex::new(RuntimeState::empty()),
            mutation: tokio::sync::Mutex::new(()),
            proxy_health: Mutex::new(HashMap::new()),
            self_ref: OnceLock::new(),
        }
    }

    pub fn register_self(self: &Arc<Self>) {
        let _ = self.self_ref.set(Arc::downgrade(self));
    }

    fn arc(&self) -> Option<Arc<Engine>> {
        self.self_ref.get().and_then(|w| w.upgrade())
    }

    pub fn active_profile(&self) -> Option<Profile> {
        self.profile_manager.lock().unwrap().active().cloned()
    }

    fn profile_store_error(&self) -> Option<String> {
        self.profile_manager.lock().unwrap().load_error.clone()
    }

    pub async fn load_active_profile(&self) {
        if let Some(err) = self.profile_store_error() {
            *self.last_error.lock().unwrap() = Some(format!(
                "stored profiles failed validation (fail closed): {}",
                err
            ));
            tracing::error!("stored profiles failed validation (fail closed): {}", err);
            return;
        }
        if let Some(p) = self.active_profile() {
            if let Err(e) = self.apply_profile(&p).await {
                *self.last_error.lock().unwrap() = Some(e.clone());
                tracing::error!("failed to apply active profile: {}", e);
            }
        }
    }

    fn rule_cache_dir(&self) -> PathBuf {
        self.data_dir.join("rule_providers")
    }

    fn rule_cache_path(&self, name: &str, def: &RuleProviderDef) -> Result<PathBuf, String> {
        let dir = self.rule_cache_dir();
        if let Some(rel) = &def.path {
            crate::config::validate_relative_path(rel)?;
            Ok(dir.join(rel))
        } else {
            let safe: String = name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            Ok(dir.join(format!("{}.yaml", safe)))
        }
    }

    async fn load_one_rule_provider(
        &self,
        name: &str,
        def: &RuleProviderDef,
    ) -> Result<RuleSetData, String> {
        let cache_path = self.rule_cache_path(name, def)?;
        let content: String = match def.provider_type.as_str() {
            "file" => {
                let path = cache_path.clone();
                tokio::task::spawn_blocking(move || std::fs::read_to_string(&path))
                    .await
                    .map_err(|e| format!("rule-provider {}: read task: {}", name, e))?
                    .map_err(|e| format!("rule-provider {}: {}", name, e))?
            }
            "http" => {
                let url = def
                    .url
                    .clone()
                    .ok_or_else(|| format!("rule-provider {}: url missing", name))?;
                match crate::subscription::fetch_subscription(&url).await {
                    Ok(c) => {
                        atomic_write(&cache_path, c.as_bytes())
                            .map_err(|e| format!("rule-provider {}: cache write: {}", name, e))?;
                        c
                    }
                    Err(e) => {
                        let path = cache_path.clone();
                        match tokio::task::spawn_blocking(move || std::fs::read_to_string(&path))
                            .await
                        {
                            Ok(Ok(c)) => c,
                            _ => return Err(format!("rule-provider {}: {}", name, e)),
                        }
                    }
                }
            }
            other => {
                return Err(format!(
                    "rule-provider {}: unsupported type {}",
                    name, other
                ))
            }
        };
        let behavior = if def.behavior.is_empty() {
            "classical"
        } else {
            def.behavior.as_str()
        };
        RuleSetData::parse(behavior, &content).map_err(|e| format!("rule-provider {}: {}", name, e))
    }

    async fn load_rule_providers(
        &self,
        cfg: &ProfileConfig,
    ) -> Result<HashMap<String, RuleSetData>, String> {
        let mut out = HashMap::new();
        for (name, def) in &cfg.rule_providers {
            out.insert(name.clone(), self.load_one_rule_provider(name, def).await?);
        }
        Ok(out)
    }

    /// Apply a validated profile. Preflight work (provider/rule-provider
    /// loading, parsing, group construction, DNS/TUN/listener socket binding)
    /// completes before old services are stopped. If anything fails, the error
    /// is returned to the caller, which restores the previous active profile
    /// for profile activation/update paths.
    pub async fn apply_profile(&self, p: &Profile) -> Result<(), String> {
        // Ensure the applied profile is registered as the active profile in the
        // profile manager. Runtime resolution (direct proxies, health probes)
        // looks up proxies through the active profile, so applying a profile
        // must make it active even when callers bypass the ProfileUse flow.
        {
            let mut pm = self.profile_manager.lock().unwrap();
            if !pm.profiles.contains_key(&p.id) {
                pm.profiles.insert(p.id.clone(), p.clone());
            }
            let _ = pm.activate(&p.id);
        }
        let _guard = self.mutation.lock().await;
        self.apply_profile_locked(p).await
    }

    async fn apply_profile_locked(&self, p: &Profile) -> Result<(), String> {
        let cfg = &p.config;

        // Preflight 1: rule providers.
        let rule_providers = self.load_rule_providers(cfg).await?;

        // Preflight 2: proxy providers (load file/cached content, fetch HTTP
        // providers that have no cached copy yet).
        let provider_dir = self.data_dir.join("providers");
        let mut new_providers = ProviderManager::new(provider_dir);
        new_providers.load_from_config(cfg)?;
        for (name, def) in &cfg.proxy_providers {
            if def.provider_type == "http" {
                let empty = new_providers
                    .providers
                    .get(name)
                    .map(|p| p.proxies.is_empty())
                    .unwrap_or(true);
                if empty {
                    let content = fetch_provider_content(def, new_providers.cache_dir(), name)
                        .await
                        .map_err(|e| format!("proxy-provider {}: {}", name, e))?;
                    let parsed = parse_provider_content(&content, def)
                        .map_err(|e| format!("proxy-provider {}: {}", name, e))?;
                    let cache = Some(new_providers.resolve_provider_path(name, def)?);
                    new_providers.apply_update(name, &content, parsed, cache)?;
                }
            }
        }
        validate_all_proxy_names(cfg, &new_providers)?;

        // Preflight 3: groups, routing rules and DNS resolver state.
        let mut new_groups: Vec<ProxyGroup> = Vec::new();
        for g in &cfg.proxy_groups {
            new_groups.push(ProxyGroup::from_def(g.clone())?);
        }
        {
            let pp = new_providers.provider_proxies();
            for g in &mut new_groups {
                g.refresh_candidates(&pp);
                if g.candidates.is_empty() {
                    return Err(format!("group {} resolves to no proxies", g.name));
                }
            }
        }
        let mut new_routing = RoutingEngine::new();
        new_routing.rules = RoutingEngine::validate_rules(&cfg.rules)?;
        new_routing.set_providers(rule_providers);
        let new_dns = DnsResolver::new(cfg.dns.clone().unwrap_or_default());
        let new_tun = TunManager::new(cfg.tun.clone().unwrap_or_default());

        // Old services must be stopped before binding the same ports again;
        // rollback of the previous active profile is handled by the callers.
        self.stop_services().await;

        // Bind local DNS before spawning so port conflicts fail the apply.
        let dns_bound = if let Some(dcfg) = &cfg.dns {
            if dcfg.enable {
                let listen_str = dcfg
                    .listen
                    .as_deref()
                    .ok_or_else(|| "dns: enable requires listen".to_string())?;
                let listen = listen_str
                    .parse::<std::net::SocketAddr>()
                    .map_err(|e| format!("dns listen: {}", e))?;
                Some(crate::dns::bind(listen).await?)
            } else {
                None
            }
        } else {
            None
        };

        // Bind local proxy listeners before mutating engine state.
        let inbound_bound = crate::inbound::bind_listeners(cfg).await?;

        // Create the TUN device through the privileged helper (engine keeps no
        // CAP_NET_ADMIN). Failure returns before installing new state.
        let mut created_tun: Option<TunDevice> = None;
        let mut tun_name_created: Option<String> = None;
        if let Some(tcfg) = &cfg.tun {
            if tcfg.enable {
                let mtu = tcfg.mtu.unwrap_or(TUN_DEFAULT_MTU);
                let name = TUN_NAME.to_string();
                let create_name = name.clone();
                let auto_route = tcfg.auto_route;
                let fd_res = tokio::task::spawn_blocking(move || {
                    crate::helper_client::create_tun(&create_name, mtu, auto_route)
                })
                .await
                .map_err(|e| format!("tun setup task: {}", e))?;
                let fd = fd_res.map_err(|e| format!("tun setup failed: {}", e))?;
                match TunDevice::from_raw_fd(fd, mtu) {
                    Ok(dev) => {
                        created_tun = Some(dev);
                        tun_name_created = Some(name);
                    }
                    Err(e) => {
                        let n = name.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            crate::helper_client::destroy_tun(&n)
                        })
                        .await;
                        return Err(format!("tun setup failed: {}", e));
                    }
                }
            }
        }

        // Install runtime state atomically under the mutation lock.
        *self.groups.lock().unwrap() = new_groups;
        *self.routing.lock().unwrap() = new_routing;
        *self.dns.lock().unwrap() = new_dns;
        *self.tun.lock().unwrap() = new_tun;
        *self.providers.lock().unwrap() = new_providers;
        self.proxy_health.lock().unwrap().clear();
        if let Err(e) = crate::logging::set_level(&cfg.log_level) {
            tracing::warn!("could not apply profile log-level: {}", e);
        }

        let Some(arc) = self.arc() else {
            // No Arc was registered (unit-test construction): still keep the
            // state above but no background services can be spawned.
            if let Some(name) = tun_name_created {
                let _ =
                    tokio::task::spawn_blocking(move || crate::helper_client::destroy_tun(&name))
                        .await;
            }
            let mut rt = self.runtime.lock().unwrap();
            rt.tun_active = false;
            rt.tun_name = None;
            return Ok(());
        };
        let mut tasks: Vec<JoinHandle<()>> = Vec::new();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        // DNS local server.
        if let Some(bound) = dns_bound {
            let resolver = self.dns.clone();
            let queries = self.dns_queries.clone();
            let mut sd = shutdown_rx.clone();
            let h = tokio::spawn(async move {
                tokio::select! {
                    _ = sd.changed() => {}
                    r = bound.run(resolver, queries) => {
                        if let Err(e) = r {
                            tracing::error!("dns server stopped: {}", e);
                        }
                    }
                }
            });
            tasks.push(h);
        }

        // Local proxy listeners.
        let inbound_handles = crate::inbound::spawn_listeners(arc.clone(), inbound_bound);
        tasks.extend(inbound_handles);

        // TUN datapath.
        let mut tun_task: Option<JoinHandle<()>> = None;
        if let Some(dev) = created_tun {
            let name = tun_name_created.unwrap_or_else(|| TUN_NAME.to_string());
            {
                let mut t = self.tun.lock().unwrap();
                t.interface_name = Some(name.clone());
                t.running = true;
            }
            {
                let mut rt = self.runtime.lock().unwrap();
                rt.tun_active = true;
                rt.tun_name = Some(name.clone());
            }
            let tcfg = cfg.tun.clone().unwrap_or_default();
            let dns_hijack = crate::netstack::DnsHijackConfig {
                intercept_port_53: tcfg.dns_hijack.iter().any(|s| s == "any:53"),
                extra_targets: tcfg
                    .dns_hijack
                    .iter()
                    .filter_map(|s| s.parse::<IpAddr>().ok())
                    .collect(),
            };
            let engine_arc = arc.clone();
            let rx = shutdown_rx.clone();
            let h = tokio::spawn(async move {
                if let Err(e) = crate::netstack::run_tun(dev, engine_arc, dns_hijack, rx).await {
                    tracing::error!("tun datapath stopped: {}", e);
                }
            });
            tun_task = Some(h);
        }

        // Periodic group health/latency checks, provider health checks and
        // provider/rule-provider refresh honoring configured intervals.
        {
            let engine_arc = arc.clone();
            let rx = shutdown_rx.clone();
            let h = tokio::spawn(async move {
                run_health_scheduler(engine_arc, rx).await;
            });
            tasks.push(h);
        }

        {
            let mut rt = self.runtime.lock().unwrap();
            rt.tasks = tasks;
            rt.tun_task = tun_task;
            rt.shutdown_tx = Some(shutdown_tx);
        }
        Ok(())
    }

    pub async fn stop_services(&self) {
        let (tasks, tun_task, shutdown_tx, tun_name) = {
            let mut rt = self.runtime.lock().unwrap();
            let tasks = std::mem::take(&mut rt.tasks);
            let tun_task = rt.tun_task.take();
            let tx = rt.shutdown_tx.take();
            let tun = if rt.tun_active || rt.tun_name.is_some() {
                rt.tun_active = false;
                rt.tun_name.take()
            } else {
                None
            };
            (tasks, tun_task, tx, tun)
        };
        if let Some(tx) = shutdown_tx {
            let _ = tx.send(true);
        }
        for t in tasks {
            t.abort();
        }
        if let Some(mut tun_task) = tun_task {
            // Wait for the datapath to drain and drop all TUN fd clones before
            // the daemon destroys the interface.
            if tokio::time::timeout(Duration::from_secs(3), &mut tun_task)
                .await
                .is_err()
            {
                tun_task.abort();
                let _ = tun_task.await;
            }
        }
        if let Some(name) = tun_name {
            let _ =
                tokio::task::spawn_blocking(move || crate::helper_client::destroy_tun(&name)).await;
        }
        {
            let mut t = self.tun.lock().unwrap();
            t.running = false;
            t.interface_name = None;
        }
    }

    fn clear_runtime_state(&self) {
        *self.groups.lock().unwrap() = Vec::new();
        *self.routing.lock().unwrap() = RoutingEngine::new();
        *self.dns.lock().unwrap() = DnsResolver::new(crate::config::DnsConfig::default());
        *self.tun.lock().unwrap() = TunManager::new(crate::config::TunConfig::default());
        self.providers.lock().unwrap().clear();
        self.proxy_health.lock().unwrap().clear();
    }

    pub fn record_error(&self, msg: String) {
        self.errors.fetch_add(1, Ordering::Relaxed);
        *self.last_error.lock().unwrap() = Some(msg);
    }

    pub fn add_bytes_up(&self, n: u64) {
        self.bytes_up.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_bytes_down(&self, n: u64) {
        self.bytes_down.fetch_add(n, Ordering::Relaxed);
    }

    /// Normalize a host (possibly a fake-IP) into (target_host, domain, ip).
    fn normalize_target(&self, host: &str) -> (String, Option<String>, Option<IpAddr>) {
        if let Ok(ip) = host.parse::<IpAddr>() {
            if let Some(domain) = self.dns.lock().unwrap().reverse_fake_ip(ip) {
                return (domain.clone(), Some(domain), None);
            }
            return (host.to_string(), None, Some(ip));
        }
        let domain = host.trim_end_matches('.').to_ascii_lowercase();
        (domain.clone(), Some(domain), None)
    }

    fn current_route_target(
        &self,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        src_port: Option<u16>,
        dst_port: Option<u16>,
        process_name: Option<&str>,
    ) -> Result<String, String> {
        let mode = self
            .active_profile()
            .map(|p| p.config.mode.clone())
            .unwrap_or_else(|| "rule".to_string());
        match mode.as_str() {
            "direct" => Ok("DIRECT".to_string()),
            "global" => {
                let groups = self.groups.lock().unwrap();
                if groups.iter().any(|g| g.name == "GLOBAL") {
                    Ok("GLOBAL".to_string())
                } else if let Some(g) = groups.first() {
                    Ok(g.name.clone())
                } else {
                    Ok("DIRECT".to_string())
                }
            }
            _ => {
                let routing = self.routing.lock().unwrap();
                let q = RouteQuery {
                    domain,
                    ip,
                    src_port,
                    dst_port,
                    process_name,
                };
                let mut resolve = |name: &str| -> Vec<IpAddr> {
                    let mut d = self.dns.lock().unwrap();
                    if !(d.config.enable || !d.config.nameserver.is_empty()) {
                        return Vec::new();
                    }
                    d.resolve_real(name).unwrap_or_default()
                };
                Ok(routing.evaluate_query_with_multi(&q, &mut resolve))
            }
        }
    }

    fn resolve_target(&self, target: &str, udp: bool, depth: usize) -> Result<Resolved, String> {
        if depth > 8 {
            return Err("proxy group recursion too deep".into());
        }
        if target == "REJECT" {
            return Ok(Resolved::Reject);
        }
        if target == "DIRECT" {
            return Ok(Resolved::Direct);
        }
        // Group?
        let picked: Option<String> = {
            let mut groups = self.groups.lock().unwrap();
            if let Some(g) = groups.iter_mut().find(|g| g.name == target) {
                if udp && g.disable_udp {
                    return Err(format!("group {} disables UDP", g.name));
                }
                Some(
                    g.pick()
                        .ok_or_else(|| format!("group {} has no healthy proxy", g.name))?,
                )
            } else {
                None
            }
        };
        if let Some(next) = picked {
            return self.resolve_target(&next, udp, depth + 1);
        }
        // Profile proxy?
        let direct_proxy = {
            let pm = self.profile_manager.lock().unwrap();
            pm.active()
                .and_then(|p| p.config.proxies.iter().find(|p| p.name == target).cloned())
        };
        let def = if let Some(d) = direct_proxy {
            Some(d)
        } else {
            self.providers.lock().unwrap().find_proxy(target)
        };
        match def {
            Some(def) => {
                if udp && !def.udp {
                    return Err(format!("proxy {} disables UDP", def.name));
                }
                Ok(Resolved::Proxy(def))
            }
            None => Err(format!("unknown route target {}", target)),
        }
    }

    fn select_outbound(
        &self,
        host: &str,
        port: u16,
        udp: bool,
        src_port: Option<u16>,
        process: Option<&ProcessInfo>,
    ) -> Result<(String, Resolved), String> {
        let (target_host, domain, ip) = self.normalize_target(host);
        let pname = process.map(|p| p.comm.as_str());
        let target =
            self.current_route_target(domain.as_deref(), ip, src_port, Some(port), pname)?;
        let resolved = self.resolve_target(&target, udp, 0)?;
        Ok((target_host, resolved))
    }

    async fn authorize_local(
        &self,
        src: &ProcessInfo,
        host: &str,
        port: u16,
        protocol: Protocol,
    ) -> Result<(), String> {
        let (_, _, ip_opt) = self.normalize_target(host);
        let ip = match ip_opt {
            Some(ip) => Some(ip),
            None => {
                // In fake-IP mode, authorize against the real destination IP
                // for Core policy matching rather than the synthetic range.
                let mut d = self.dns.lock().unwrap();
                if d.config.enable || !d.config.nameserver.is_empty() {
                    d.resolve_real(host).ok().and_then(|v| v.into_iter().next())
                } else {
                    None
                }
            }
        };
        let family = match ip {
            Some(IpAddr::V6(_)) => AddressFamily::V6,
            _ => AddressFamily::V4,
        };
        let addr = match ip {
            Some(ip) => ip.to_string(),
            None => host.trim_end_matches('.').to_string(),
        };
        let dst = Destination { addr, port, family };
        let pid = src.pid;
        let uid = src.uid;
        let comm = src.comm.clone();
        let source = match (src.peer, src.local) {
            (Some(peer), Some(local)) => Some(AuthorizeSource {
                peer_ip: peer.ip().to_string(),
                peer_port: peer.port(),
                local_ip: local.ip().to_string(),
                local_port: local.port(),
            }),
            _ => None,
        };
        let res = tokio::task::spawn_blocking(move || {
            crate::helper_client::authorize(pid, uid, &comm, protocol, family, dst, source)
        })
        .await
        .map_err(|e| e.to_string())?;
        match res {
            Ok((true, _)) => Ok(()),
            Ok((false, reason)) => Err(format!("denied by Core policy: {}", reason)),
            Err(e) => Err(format!("authorization unavailable (fail closed): {}", e)),
        }
    }

    /// Ask Core whether a TUN-forwarded destination has an explicit allow
    /// rule. The TUN path has no per-app identity; nftables already enforces
    /// per-app policy before packets reach the interface. Fails closed.
    pub async fn authorize_tun(
        &self,
        protocol: Protocol,
        dst_ip: IpAddr,
        port: u16,
    ) -> Result<(), String> {
        let mut effective_ip = dst_ip;
        if let Some(domain) = self.dns.lock().unwrap().reverse_fake_ip(dst_ip) {
            let resolved = {
                let mut d = self.dns.lock().unwrap();
                d.resolve_real(&domain)
            };
            let Some(ip) = resolved.ok().and_then(|ips| {
                ips.iter()
                    .find(|ip| ip.is_ipv4())
                    .or_else(|| ips.first())
                    .copied()
            }) else {
                return Err(format!(
                    "tun destination fake-ip {} could not be resolved for authorization",
                    domain
                ));
            };
            effective_ip = ip;
        }
        let family = match effective_ip {
            IpAddr::V6(_) => AddressFamily::V6,
            IpAddr::V4(_) => AddressFamily::V4,
        };
        let dst = Destination {
            addr: effective_ip.to_string(),
            port,
            family,
        };
        let res = tokio::task::spawn_blocking(move || {
            crate::helper_client::authorize_tun(protocol, family, dst)
        })
        .await
        .map_err(|e| e.to_string())?;
        match res {
            Ok((true, _)) => Ok(()),
            Ok((false, reason)) => Err(format!("denied by Core TUN policy: {}", reason)),
            Err(e) => Err(format!(
                "TUN authorization unavailable (fail closed): {}",
                e
            )),
        }
    }

    async fn open_tcp_after_auth(
        &self,
        host: &str,
        port: u16,
        src_port: Option<u16>,
        src: Option<&ProcessInfo>,
    ) -> Result<Box<dyn AsyncReadWrite>, String> {
        let (target_host, resolved) = self.select_outbound(host, port, false, src_port, src)?;
        let connector: Box<dyn ProxyConnector> = match resolved {
            Resolved::Reject => return Err("blocked by routing rule (REJECT)".into()),
            Resolved::Direct => Box::new(crate::proxy::direct::DirectConnector),
            Resolved::Proxy(def) => build_connector(&def)?,
        };
        let stream = connector.connect_tcp(&target_host, port).await?;
        self.total_connections.fetch_add(1, Ordering::Relaxed);
        Ok(stream)
    }

    pub async fn open_tcp(
        &self,
        host: &str,
        port: u16,
        src: Option<&ProcessInfo>,
    ) -> Result<Box<dyn AsyncReadWrite>, String> {
        if let Some(p) = src {
            self.authorize_local(p, host, port, Protocol::Tcp).await?;
        }
        let src_port = src.and_then(|p| p.peer.map(|a| a.port()));
        self.open_tcp_after_auth(host, port, src_port, src).await
    }

    /// TUN TCP open; authorization is performed separately by `authorize_tun`.
    pub async fn open_tcp_ip(
        &self,
        ip: IpAddr,
        port: u16,
    ) -> Result<Box<dyn AsyncReadWrite>, String> {
        self.open_tcp_after_auth(&ip.to_string(), port, None, None)
            .await
    }

    async fn open_udp_after_auth(
        &self,
        host: &str,
        port: u16,
        src_port: Option<u16>,
        src: Option<&ProcessInfo>,
    ) -> Result<Box<dyn UdpTunnel>, String> {
        let (target_host, resolved) = self.select_outbound(host, port, true, src_port, src)?;
        let connector: Box<dyn ProxyConnector> = match resolved {
            Resolved::Reject => return Err("blocked by routing rule (REJECT)".into()),
            Resolved::Direct => Box::new(crate::proxy::direct::DirectConnector),
            Resolved::Proxy(def) => build_connector(&def)?,
        };
        let tunnel = connector.connect_udp(&target_host, port).await?;
        self.total_connections.fetch_add(1, Ordering::Relaxed);
        Ok(tunnel)
    }

    pub async fn open_udp(
        &self,
        host: &str,
        port: u16,
        src: Option<&ProcessInfo>,
        authorize: bool,
    ) -> Result<Box<dyn UdpTunnel>, String> {
        if authorize {
            if let Some(p) = src {
                self.authorize_local(p, host, port, Protocol::Udp).await?;
            }
        }
        let src_port = src.and_then(|p| p.peer.map(|a| a.port()));
        self.open_udp_after_auth(host, port, src_port, src).await
    }

    /// TUN UDP open; authorization is performed separately by `authorize_tun`.
    pub async fn open_udp_ip(&self, ip: IpAddr, port: u16) -> Result<Box<dyn UdpTunnel>, String> {
        self.open_udp_after_auth(&ip.to_string(), port, None, None)
            .await
    }

    pub fn dns_handle_raw(&self, req: &[u8]) -> Option<Vec<u8>> {
        self.dns_queries.fetch_add(1, Ordering::Relaxed);
        let mut guard = self.dns.lock().unwrap();
        guard.handle_raw_query(req)
    }

    pub fn dns_config(&self) -> crate::config::DnsConfig {
        self.dns.lock().unwrap().config.clone()
    }

    fn refresh_groups_from_providers(&self) {
        let pp = self.providers.lock().unwrap().provider_proxies();
        let mut groups = self.groups.lock().unwrap();
        for g in groups.iter_mut() {
            g.refresh_candidates(&pp);
            g.auto_select();
        }
    }

    fn validate_provider_update_names(
        &self,
        provider_name: &str,
        parsed: &[ProxyDef],
    ) -> Result<(), String> {
        let active = self.active_profile();
        let cfg = active.as_ref().map(|p| &p.config);
        let mut seen: HashSet<String> = HashSet::new();
        let mut group_names: HashSet<String> = HashSet::new();
        if let Some(cfg) = cfg {
            for g in &cfg.proxy_groups {
                group_names.insert(g.name.clone());
            }
            for d in &cfg.proxies {
                if !seen.insert(d.name.clone()) {
                    return Err(format!("duplicate proxy name: {}", d.name));
                }
            }
        }
        {
            let provs = self.providers.lock().unwrap();
            for (name, p) in &provs.providers {
                if name == provider_name {
                    continue;
                }
                for d in &p.proxies {
                    if !seen.insert(d.name.clone()) {
                        return Err(format!("duplicate proxy name: {}", d.name));
                    }
                }
            }
        }
        for d in parsed {
            if group_names.contains(&d.name) {
                return Err(format!("proxy name conflicts with group name: {}", d.name));
            }
            if !seen.insert(d.name.clone()) {
                return Err(format!("duplicate proxy name: {}", d.name));
            }
        }
        Ok(())
    }

    pub fn provider_health_targets(&self) -> Vec<(String, String, Vec<String>, u64)> {
        let provs = self.providers.lock().unwrap();
        let mut out = Vec::new();
        for (name, p) in &provs.providers {
            if let Some(hc) = &p.def.health_check {
                if hc.enable {
                    if let Some(url) = &hc.url {
                        let interval = hc.interval.unwrap_or(300).max(5);
                        out.push((name.clone(), url.clone(), p.proxy_names(), interval));
                    }
                }
            }
        }
        out
    }

    pub fn provider_refresh_targets(&self) -> Vec<(String, u64)> {
        let active = self.active_profile();
        let Some(p) = active else { return Vec::new() };
        p.config
            .proxy_providers
            .iter()
            .filter(|(_, d)| d.provider_type == "http")
            .map(|(n, d)| (n.clone(), d.interval.unwrap_or(3600).max(30)))
            .collect()
    }

    pub fn rule_provider_refresh_targets(&self) -> Vec<(String, u64)> {
        let active = self.active_profile();
        let Some(p) = active else { return Vec::new() };
        p.config
            .rule_providers
            .iter()
            .map(|(n, d)| (n.clone(), d.interval.unwrap_or(86400).max(30)))
            .collect()
    }

    /// Refresh one HTTP proxy provider. On failure the previous valid proxies
    /// remain installed and the error is recorded on the provider.
    pub async fn refresh_provider(&self, name: &str) -> Result<(), String> {
        let (def, cache, cache_dir) = {
            let prov = self.providers.lock().unwrap();
            let (def, cache) = prov
                .prepare_update(name)
                .map_err(|e| format!("provider {}: {}", name, e))?;
            (def, cache, prov.cache_dir().to_path_buf())
        };
        let content = fetch_provider_content(&def, &cache_dir, name).await?;
        let parsed = parse_provider_content(&content, &def)?;
        self.validate_provider_update_names(name, &parsed)?;
        {
            let mut prov = self.providers.lock().unwrap();
            prov.apply_update(name, &content, parsed, cache)?;
        }
        self.refresh_groups_from_providers();
        Ok(())
    }

    /// Refresh one rule provider and swap it into the live routing engine only
    /// after the new content parses successfully.
    pub async fn refresh_rule_provider(&self, name: &str) -> Result<(), String> {
        let def = {
            let active = self.active_profile();
            active
                .and_then(|p| p.config.rule_providers.get(name).cloned())
                .ok_or_else(|| format!("rule-provider {} not found", name))?
        };
        let data = self.load_one_rule_provider(name, &def).await?;
        self.routing
            .lock()
            .unwrap()
            .providers
            .insert(name.to_string(), data);
        Ok(())
    }

    pub async fn handle(&self, req: EngineRequest) -> EngineResponse {
        if let Some(err) = self.profile_store_error() {
            let touches_profiles = matches!(
                &req,
                EngineRequest::ProfileList
                    | EngineRequest::ProfileImport { .. }
                    | EngineRequest::ProfileImportUrl { .. }
                    | EngineRequest::ProfileExport { .. }
                    | EngineRequest::ProfileShow { .. }
                    | EngineRequest::ProfileUse { .. }
                    | EngineRequest::ProfileUpdate { .. }
                    | EngineRequest::ProfileDelete { .. }
            );
            if touches_profiles {
                return EngineResponse::Error {
                    code: "PROFILE_STORE".into(),
                    message: format!("stored profiles failed validation (fail closed): {}", err),
                };
            }
        }
        match req {
            EngineRequest::Hello => EngineResponse::Ok,
            EngineRequest::Shutdown => EngineResponse::Ok,
            EngineRequest::Status => {
                let pm = self.profile_manager.lock().unwrap();
                let active = pm.active_id();
                let groups = self.groups.lock().unwrap();
                let proxies_count = if let Some(p) = pm.active() {
                    p.config.proxies.len()
                } else {
                    0
                };
                EngineResponse::Status(NetworkStatusInfo {
                    running: true,
                    engine_pid: Some(std::process::id()),
                    restarts: self.restarts,
                    last_error: self.last_error.lock().unwrap().clone(),
                    active_profile: active,
                    proxies_count,
                    groups_count: groups.len(),
                })
            }
            EngineRequest::Diagnostics => {
                let memory_bytes = read_rss_bytes();
                let open_files = std::fs::read_dir("/proc/self/fd")
                    .map(|d| d.count())
                    .unwrap_or(0);
                let goroutines = {
                    let rt = self.runtime.lock().unwrap();
                    rt.tasks.len() + usize::from(rt.tun_task.is_some())
                };
                EngineResponse::Diagnostics(EngineDiagnosticsInfo {
                    version: crate::ENGINE_VERSION.to_string(),
                    uptime_secs: self.started_at.elapsed().as_secs(),
                    goroutines,
                    memory_bytes,
                    cpu_percent: 0.0,
                    open_files,
                })
            }
            EngineRequest::Compatibility => {
                EngineResponse::Compatibility(crate::compatibility_matrix())
            }
            EngineRequest::ProfileList => {
                let pm = self.profile_manager.lock().unwrap();
                EngineResponse::ProfileList(pm.list())
            }
            EngineRequest::ProfileImport { name, content } => {
                let mut pm = self.profile_manager.lock().unwrap();
                match pm.import(&name, &content, "local") {
                    Ok(p) => EngineResponse::Profile(p.to_info()),
                    Err(e) => EngineResponse::Error {
                        code: "IMPORT".into(),
                        message: e,
                    },
                }
            }
            EngineRequest::ProfileImportUrl { name, url } => {
                let content = match crate::subscription::fetch_subscription(&url).await {
                    Ok(c) => c,
                    Err(e) => {
                        return EngineResponse::Error {
                            code: "SUBSCRIPTION".into(),
                            message: e,
                        }
                    }
                };
                let mut pm = self.profile_manager.lock().unwrap();
                match pm.import_with_url(&name, &content, &url) {
                    Ok(p) => EngineResponse::Profile(p.to_info()),
                    Err(e) => EngineResponse::Error {
                        code: "IMPORT".into(),
                        message: e,
                    },
                }
            }
            EngineRequest::ProfileExport { id } => {
                let pm = self.profile_manager.lock().unwrap();
                match pm.get(&id) {
                    Some(p) => EngineResponse::ProfileContent(p.export_yaml()),
                    None => EngineResponse::Error {
                        code: "NOT_FOUND".into(),
                        message: id,
                    },
                }
            }
            EngineRequest::ProfileShow { id } => {
                let pm = self.profile_manager.lock().unwrap();
                match pm.get(&id) {
                    Some(p) => EngineResponse::Profile(p.to_info()),
                    None => EngineResponse::Error {
                        code: "NOT_FOUND".into(),
                        message: id,
                    },
                }
            }
            EngineRequest::ProfileUse { id } => self.handle_profile_use(&id).await,
            EngineRequest::ProfileUpdate { id } => {
                let url = {
                    let pm = self.profile_manager.lock().unwrap();
                    match pm.get(&id) {
                        Some(p) => match p.subscription_url.clone() {
                            Some(u) => u,
                            None => {
                                return EngineResponse::Error {
                                    code: "NO_SOURCE".into(),
                                    message: "profile has no subscription url".into(),
                                }
                            }
                        },
                        None => {
                            return EngineResponse::Error {
                                code: "NOT_FOUND".into(),
                                message: id,
                            }
                        }
                    }
                };
                let yaml = match crate::subscription::fetch_subscription(&url).await {
                    Ok(y) => y,
                    Err(e) => {
                        return EngineResponse::Error {
                            code: "SUBSCRIPTION".into(),
                            message: e,
                        }
                    }
                };
                let _guard = self.mutation.lock().await;
                let old_profile = {
                    let pm = self.profile_manager.lock().unwrap();
                    pm.get(&id).cloned()
                };
                let is_active = {
                    let mut pm = self.profile_manager.lock().unwrap();
                    if let Err(e) = pm.update_from_yaml(&id, &yaml) {
                        return EngineResponse::Error {
                            code: "UPDATE".into(),
                            message: e,
                        };
                    }
                    pm.active_id().as_deref() == Some(id.as_str())
                };
                if is_active {
                    if let Some(p) = self.active_profile() {
                        if let Err(e) = self.apply_profile_locked(&p).await {
                            if let Some(old) = old_profile {
                                {
                                    let mut pm = self.profile_manager.lock().unwrap();
                                    let _ = pm.restore_profile(old.clone());
                                }
                                if let Err(re) = self.apply_profile_locked(&old).await {
                                    tracing::error!("failed to restore previous profile after update failure: {}", re);
                                }
                            }
                            self.record_error(e.clone());
                            return EngineResponse::Error {
                                code: "APPLY".into(),
                                message: e,
                            };
                        }
                    }
                }
                EngineResponse::Ok
            }
            EngineRequest::ProfileDelete { id } => {
                let _guard = self.mutation.lock().await;
                let was_active = {
                    let pm = self.profile_manager.lock().unwrap();
                    match pm.get(&id) {
                        Some(p) => p.active || pm.active_id().as_deref() == Some(id.as_str()),
                        None => false,
                    }
                };
                {
                    let mut pm = self.profile_manager.lock().unwrap();
                    if let Err(e) = pm.delete(&id) {
                        return EngineResponse::Error {
                            code: "DELETE".into(),
                            message: e,
                        };
                    }
                }
                if was_active {
                    self.stop_services().await;
                    self.clear_runtime_state();
                }
                EngineResponse::Ok
            }
            EngineRequest::ProxyList => {
                let latency_map = self.latency_snapshot();
                let mut out = Vec::new();
                let mut seen: HashSet<String> = HashSet::new();
                {
                    let pm = self.profile_manager.lock().unwrap();
                    if let Some(p) = pm.active() {
                        for d in &p.config.proxies {
                            if seen.insert(d.name.clone()) {
                                let mut info =
                                    crate::proxy::ProxyNode::from_def(d.clone()).to_info();
                                if let Some((ms, healthy)) = latency_map.get(&d.name) {
                                    info.latency_ms = *ms;
                                    info.healthy = *healthy;
                                }
                                out.push(info);
                            }
                        }
                    }
                }
                {
                    let prov = self.providers.lock().unwrap();
                    for d in prov.all_proxy_defs() {
                        if seen.insert(d.name.clone()) {
                            let mut info = crate::proxy::ProxyNode::from_def(d.clone()).to_info();
                            if let Some((ms, healthy)) = latency_map.get(&d.name) {
                                info.latency_ms = *ms;
                                info.healthy = *healthy;
                            }
                            out.push(info);
                        }
                    }
                }
                EngineResponse::ProxyList(out)
            }
            EngineRequest::ProxySelect { proxy } => {
                let mut groups = self.groups.lock().unwrap();
                let mut selected = false;
                for g in groups.iter_mut() {
                    if g.group_type == crate::group::GroupType::Select
                        && g.candidates.contains(&proxy)
                    {
                        let _ = g.select(&proxy);
                        selected = true;
                    }
                }
                if selected {
                    EngineResponse::Ok
                } else {
                    EngineResponse::Error {
                        code: "NOT_FOUND".into(),
                        message: format!("proxy {} not found in any select group", proxy),
                    }
                }
            }
            EngineRequest::GroupList => {
                let groups = self.groups.lock().unwrap();
                EngineResponse::GroupList(groups.iter().map(|g| g.to_info()).collect())
            }
            EngineRequest::GroupSelect { group, proxy } => {
                let mut groups = self.groups.lock().unwrap();
                if let Some(g) = groups.iter_mut().find(|g| g.name == group) {
                    match g.select(&proxy) {
                        Ok(()) => EngineResponse::Ok,
                        Err(e) => EngineResponse::Error {
                            code: "SELECT".into(),
                            message: e,
                        },
                    }
                } else {
                    EngineResponse::Error {
                        code: "NOT_FOUND".into(),
                        message: group,
                    }
                }
            }
            EngineRequest::RoutingRulesList => {
                let routing = self.routing.lock().unwrap();
                EngineResponse::RoutingRules(routing.list())
            }
            EngineRequest::ProviderList => {
                let prov = self.providers.lock().unwrap();
                EngineResponse::ProviderList(prov.list())
            }
            EngineRequest::ProviderUpdate { name } => {
                // The mutation lock serializes provider swaps with profile
                // apply/delete so route targets never observe a partial state.
                let _guard = self.mutation.lock().await;
                match self.refresh_provider(&name).await {
                    Ok(()) => EngineResponse::Ok,
                    Err(e) => {
                        self.providers
                            .lock()
                            .unwrap()
                            .record_error(&name, e.clone());
                        self.record_error(e.clone());
                        EngineResponse::Error {
                            code: "PROVIDER".into(),
                            message: e,
                        }
                    }
                }
            }
            EngineRequest::DnsStatus => {
                let dns = self.dns.lock().unwrap();
                EngineResponse::Dns(dns.to_info())
            }
            EngineRequest::TunStatus => {
                let tun = self.tun.lock().unwrap();
                EngineResponse::Tun(tun.to_info())
            }
            EngineRequest::ProfileValidate { content } => {
                let mut cfg = match crate::config::parse_yaml(&content) {
                    Ok(c) => c,
                    Err(e) => {
                        return EngineResponse::Validation {
                            valid: false,
                            message: e,
                        }
                    }
                };
                match crate::config::normalize(&mut cfg) {
                    Ok(()) => EngineResponse::Validation {
                        valid: true,
                        message: "profile is valid".into(),
                    },
                    Err(e) => EngineResponse::Validation {
                        valid: false,
                        message: e,
                    },
                }
            }
            EngineRequest::ProxyTest { proxy, url } => {
                let url = url.unwrap_or_else(|| "http://www.gstatic.com/generate_204".to_string());
                let proxies = self.proxy_def_by_name(&proxy);
                if let Some(def) = proxies {
                    match crate::selection::test_proxy_latency(&def, &url).await {
                        Ok(ms) => EngineResponse::ProxyTest {
                            proxy,
                            latency_ms: Some(ms),
                            healthy: true,
                            message: "ok".into(),
                        },
                        Err(e) => EngineResponse::ProxyTest {
                            proxy,
                            latency_ms: None,
                            healthy: false,
                            message: e,
                        },
                    }
                } else {
                    EngineResponse::Error {
                        code: "NOT_FOUND".into(),
                        message: proxy,
                    }
                }
            }
            EngineRequest::ProxyGroupShow { group } => {
                let groups = self.groups.lock().unwrap();
                match groups.iter().find(|g| g.name == group) {
                    Some(g) => EngineResponse::ProxyGroup(g.to_info()),
                    None => EngineResponse::Error {
                        code: "NOT_FOUND".into(),
                        message: group,
                    },
                }
            }
            EngineRequest::ProxyGroupTest { group, url } => {
                let url = url.unwrap_or_else(|| "http://www.gstatic.com/generate_204".to_string());
                let candidates: Vec<String> = {
                    let groups = self.groups.lock().unwrap();
                    groups
                        .iter()
                        .find(|g| g.name == group)
                        .map(|g| g.candidates.clone())
                        .unwrap_or_default()
                };
                if candidates.is_empty() {
                    return EngineResponse::Error {
                        code: "NOT_FOUND".into(),
                        message: group,
                    };
                }
                let mut best: Option<u64> = None;
                let mut healthy = false;
                let mut message = String::new();
                for name in &candidates {
                    if let Some(def) = self.proxy_def_by_name(name) {
                        match crate::selection::test_proxy_latency(&def, &url).await {
                            Ok(ms) => {
                                healthy = true;
                                best = Some(best.map(|b| b.min(ms)).unwrap_or(ms));
                            }
                            Err(e) => {
                                if message.is_empty() {
                                    message = e;
                                }
                            }
                        }
                    }
                }
                EngineResponse::ProxyTest {
                    proxy: group,
                    latency_ms: best,
                    healthy,
                    message,
                }
            }
            EngineRequest::RoutingTest { destination } => {
                let routing = self.routing.lock().unwrap();
                let decision = if let Ok(ip) = destination.parse::<std::net::IpAddr>() {
                    routing.evaluate(None, Some(ip), None)
                } else {
                    routing.evaluate(Some(&destination), None, None)
                };
                EngineResponse::RoutingDecision(format!("{} -> {}", destination, decision))
            }
            EngineRequest::RoutingValidate => {
                let pm = self.profile_manager.lock().unwrap();
                let Some(profile) = pm.active() else {
                    return EngineResponse::Validation {
                        valid: false,
                        message: "no active profile".into(),
                    };
                };
                let cfg = &profile.config;
                match RoutingEngine::validate_rules(&cfg.rules) {
                    Err(e) => EngineResponse::Validation {
                        valid: false,
                        message: e,
                    },
                    Ok(rules) => {
                        let mut errors: Vec<String> = Vec::new();
                        let mut seen_targets: HashSet<String> = HashSet::new();
                        for g in &cfg.proxy_groups {
                            seen_targets.insert(g.name.clone());
                        }
                        for d in &cfg.proxies {
                            seen_targets.insert(d.name.clone());
                        }
                        let providers = self.providers.lock().unwrap();
                        for p in providers.providers.values() {
                            for d in &p.proxies {
                                seen_targets.insert(d.name.clone());
                            }
                        }
                        let mut seen_rules: HashSet<String> = HashSet::new();
                        for (i, r) in rules.iter().enumerate() {
                            let target = r.target.as_str();
                            if !matches!(target, "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS")
                                && !seen_targets.contains(target)
                            {
                                errors.push(format!("rule #{}: unknown target '{}'", i, target));
                            }
                            if r.rule_type == crate::routing::RuleType::RuleSet
                                && !cfg.rule_providers.contains_key(&r.payload)
                            {
                                errors.push(format!(
                                    "rule #{}: unknown rule-provider '{}'",
                                    i, r.payload
                                ));
                            }
                            let key = format!("{}|{}|{}", r.rule_type.label(), r.payload, r.target);
                            if !seen_rules.insert(key) {
                                errors.push(format!(
                                    "rule #{}: duplicate rule {}",
                                    i,
                                    r.rule_type.label()
                                ));
                            }
                        }
                        if errors.is_empty() {
                            EngineResponse::Validation {
                                valid: true,
                                message: format!("validated {} routing rules", rules.len()),
                            }
                        } else {
                            EngineResponse::Validation {
                                valid: false,
                                message: errors.join("; "),
                            }
                        }
                    }
                }
            }
            EngineRequest::DnsCache => {
                let dns = self.dns.lock().unwrap();
                EngineResponse::DnsCache(dns.cache_entries())
            }
            EngineRequest::DnsCacheClear => {
                let mut dns = self.dns.lock().unwrap();
                dns.clear_cache();
                EngineResponse::Ok
            }
            EngineRequest::DnsTest { domain } => {
                let dns = self.dns.clone();
                let queried = domain.clone();
                let result = tokio::task::spawn_blocking(move || {
                    let mut guard = dns.lock().unwrap();
                    guard.resolve(&queried)
                })
                .await;
                match result {
                    Ok(Ok(ips)) => EngineResponse::DnsTest(format!(
                        "{} -> {}",
                        domain,
                        ips.iter()
                            .map(|i| i.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )),
                    Ok(Err(e)) => EngineResponse::Error {
                        code: "DNS".into(),
                        message: e,
                    },
                    Err(e) => EngineResponse::Error {
                        code: "DNS".into(),
                        message: format!("dns task failed: {}", e),
                    },
                }
            }
            EngineRequest::ConnectionDiagnostics => {
                EngineResponse::ConnectionDiagnostics(ConnectionDiagnosticsInfo {
                    total_connections: self.total_connections.load(Ordering::Relaxed),
                    active_connections: self.active_connections.load(Ordering::Relaxed),
                    bytes_up: self.bytes_up.load(Ordering::Relaxed),
                    bytes_down: self.bytes_down.load(Ordering::Relaxed),
                    dns_queries: self.dns_queries.load(Ordering::Relaxed),
                    errors: self.errors.load(Ordering::Relaxed),
                })
            }
        }
    }

    async fn handle_profile_use(&self, id: &str) -> EngineResponse {
        let _guard = self.mutation.lock().await;
        let prev_active = {
            let pm = self.profile_manager.lock().unwrap();
            pm.active_id()
        };
        let profile = {
            let mut pm = self.profile_manager.lock().unwrap();
            if let Err(e) = pm.activate(id) {
                return EngineResponse::Error {
                    code: "ACTIVATE".into(),
                    message: e,
                };
            }
            pm.get(id).cloned()
        };
        let Some(profile) = profile else {
            return EngineResponse::Error {
                code: "NOT_FOUND".into(),
                message: id.to_string(),
            };
        };
        if let Err(e) = self.apply_profile_locked(&profile).await {
            // Roll back activation so the previous working profile stays active.
            {
                let mut pm = self.profile_manager.lock().unwrap();
                match &prev_active {
                    Some(prev) => {
                        let _ = pm.activate(prev);
                    }
                    None => pm.deactivate(),
                }
            }
            if let Some(prev) = prev_active {
                let prev_profile = {
                    let pm = self.profile_manager.lock().unwrap();
                    pm.get(&prev).cloned()
                };
                if let Some(p) = prev_profile {
                    if let Err(re) = self.apply_profile_locked(&p).await {
                        tracing::error!(
                            "failed to restore previous profile after activation failure: {}",
                            re
                        );
                    }
                }
            } else {
                self.stop_services().await;
                self.clear_runtime_state();
            }
            self.record_error(e.clone());
            return EngineResponse::Error {
                code: "APPLY".into(),
                message: e,
            };
        }
        EngineResponse::Ok
    }

    fn latency_snapshot(&self) -> HashMap<String, (Option<u64>, bool)> {
        let mut out = self.proxy_health.lock().unwrap().clone();
        let groups = self.groups.lock().unwrap();
        for g in groups.iter() {
            for p in &g.candidates {
                let ms = g.latency.get(p).copied();
                let healthy = g.is_healthy(p);
                out.insert(p.clone(), (ms, healthy));
            }
        }
        out
    }

    pub fn proxy_def_by_name(&self, name: &str) -> Option<ProxyDef> {
        let pm = self.profile_manager.lock().unwrap();
        if let Some(p) = pm.active() {
            if let Some(d) = p.config.proxies.iter().find(|x| x.name == name) {
                return Some(d.clone());
            }
        }
        drop(pm);
        self.providers.lock().unwrap().find_proxy(name)
    }

    pub fn group_health_targets(&self) -> Vec<(String, String, Vec<String>, u64)> {
        let groups = self.groups.lock().unwrap();
        groups
            .iter()
            .map(|g| {
                let interval = if g.interval == 0 {
                    60
                } else {
                    g.interval.max(5)
                };
                (
                    g.name.clone(),
                    g.url.clone(),
                    g.candidates.clone(),
                    interval,
                )
            })
            .collect()
    }

    fn health_probe_for(&self, name: &str) -> Option<HealthProbe> {
        if name == "DIRECT" {
            return Some(HealthProbe::Direct);
        }
        if name == "REJECT" {
            return None;
        }
        match self.resolve_target(name, false, 0) {
            Ok(Resolved::Direct) => Some(HealthProbe::Direct),
            Ok(Resolved::Proxy(def)) => Some(HealthProbe::Proxy(def)),
            _ => None,
        }
    }

    pub fn update_group_health(
        &self,
        group_name: &str,
        proxy: &str,
        ms: Option<u64>,
        healthy: bool,
    ) {
        self.proxy_health
            .lock()
            .unwrap()
            .insert(proxy.to_string(), (ms, healthy));
        let mut groups = self.groups.lock().unwrap();
        if let Some(g) = groups.iter_mut().find(|g| g.name == group_name) {
            g.update_latency(proxy, ms, healthy);
        }
    }

    pub fn update_proxy_health(&self, proxy: &str, ms: Option<u64>, healthy: bool) {
        self.proxy_health
            .lock()
            .unwrap()
            .insert(proxy.to_string(), (ms, healthy));
        let mut groups = self.groups.lock().unwrap();
        for g in groups.iter_mut() {
            if g.candidates.iter().any(|c| c == proxy) {
                g.update_latency(proxy, ms, healthy);
            }
        }
    }
}

fn validate_all_proxy_names(
    cfg: &ProfileConfig,
    providers: &ProviderManager,
) -> Result<(), String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut group_names: HashSet<String> = HashSet::new();
    for g in &cfg.proxy_groups {
        if !group_names.insert(g.name.clone()) {
            return Err(format!("duplicate group name: {}", g.name));
        }
    }
    for d in &cfg.proxies {
        if group_names.contains(&d.name) {
            return Err(format!("proxy name conflicts with group name: {}", d.name));
        }
        if !seen.insert(d.name.clone()) {
            return Err(format!("duplicate proxy name: {}", d.name));
        }
    }
    for p in providers.providers.values() {
        for d in &p.proxies {
            if group_names.contains(&d.name) {
                return Err(format!("proxy name conflicts with group name: {}", d.name));
            }
            if !seen.insert(d.name.clone()) {
                return Err(format!("duplicate proxy name: {}", d.name));
            }
        }
    }
    Ok(())
}

async fn run_health_scheduler(engine: Arc<Engine>, mut shutdown: watch::Receiver<bool>) {
    let mut last_groups: HashMap<String, Instant> = HashMap::new();
    let mut last_provider_hc: HashMap<String, Instant> = HashMap::new();
    let mut last_provider_refresh: HashMap<String, Instant> = HashMap::new();
    let mut last_rule_refresh: HashMap<String, Instant> = HashMap::new();
    let mut ticker = tokio::time::interval(Duration::from_secs(2));
    ticker.tick().await;
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {}
        }
        let now = Instant::now();
        for (group, url, candidates, interval) in engine.group_health_targets() {
            let due = last_groups
                .get(&group)
                .map(|t| now.duration_since(*t).as_secs() >= interval)
                .unwrap_or(true);
            if !due {
                continue;
            }
            last_groups.insert(group.clone(), now);
            run_group_health_checks(&engine, &group, &url, candidates).await;
        }
        for (provider, url, candidates, interval) in engine.provider_health_targets() {
            let due = last_provider_hc
                .get(&provider)
                .map(|t| now.duration_since(*t).as_secs() >= interval)
                .unwrap_or(true);
            if !due {
                continue;
            }
            last_provider_hc.insert(provider.clone(), now);
            run_provider_health_checks(&engine, &url, candidates).await;
        }
        for (name, interval) in engine.provider_refresh_targets() {
            let due = last_provider_refresh
                .get(&name)
                .map(|t| now.duration_since(*t).as_secs() >= interval)
                .unwrap_or(false);
            if !due {
                continue;
            }
            last_provider_refresh.insert(name.clone(), now);
            // Serialize provider swaps with profile apply/delete.
            let _guard = engine.mutation.lock().await;
            if let Err(e) = engine.refresh_provider(&name).await {
                tracing::warn!("proxy provider {} refresh failed: {}", name, e);
                engine.providers.lock().unwrap().record_error(&name, e);
            }
        }
        for (name, interval) in engine.rule_provider_refresh_targets() {
            let due = last_rule_refresh
                .get(&name)
                .map(|t| now.duration_since(*t).as_secs() >= interval)
                .unwrap_or(false);
            if !due {
                continue;
            }
            last_rule_refresh.insert(name.clone(), now);
            let _guard = engine.mutation.lock().await;
            if let Err(e) = engine.refresh_rule_provider(&name).await {
                tracing::warn!("rule provider {} refresh failed: {}", name, e);
            }
        }
    }
}

async fn run_group_health_checks(
    engine: &Arc<Engine>,
    group: &str,
    url: &str,
    candidates: Vec<String>,
) {
    let mut futs = Vec::new();
    for name in candidates {
        if name == "REJECT" {
            continue;
        }
        let probe = match engine.health_probe_for(&name) {
            Some(p) => p,
            None => {
                engine.update_group_health(group, &name, None, false);
                continue;
            }
        };
        let url = url.to_string();
        futs.push(async move {
            let res = match probe {
                HealthProbe::Direct => crate::selection::test_direct_latency(&url).await,
                HealthProbe::Proxy(def) => crate::selection::test_proxy_latency(&def, &url).await,
            };
            (name, res)
        });
    }
    // Bound concurrency to 8 proxies at a time.
    let mut iter = futs.into_iter();
    loop {
        let mut batch = Vec::new();
        for _ in 0..8 {
            match iter.next() {
                Some(f) => batch.push(f),
                None => break,
            }
        }
        if batch.is_empty() {
            break;
        }
        let results = futures::future::join_all(batch).await;
        for (name, res) in results {
            match res {
                Ok(ms) => engine.update_group_health(group, &name, Some(ms), true),
                Err(_) => engine.update_group_health(group, &name, None, false),
            }
        }
    }
}

async fn run_provider_health_checks(engine: &Arc<Engine>, url: &str, candidates: Vec<String>) {
    let mut futs = Vec::new();
    for name in candidates {
        let Some(def) = engine.proxy_def_by_name(&name) else {
            continue;
        };
        let url = url.to_string();
        futs.push(async move {
            let res = crate::selection::test_proxy_latency(&def, &url).await;
            (name, res)
        });
    }
    let mut iter = futs.into_iter();
    loop {
        let mut batch = Vec::new();
        for _ in 0..8 {
            match iter.next() {
                Some(f) => batch.push(f),
                None => break,
            }
        }
        if batch.is_empty() {
            break;
        }
        let results = futures::future::join_all(batch).await;
        for (name, res) in results {
            match res {
                Ok(ms) => engine.update_proxy_health(&name, Some(ms), true),
                Err(_) => engine.update_proxy_health(&name, None, false),
            }
        }
    }
}

fn read_rss_bytes() -> u64 {
    if let Ok(s) = std::fs::read_to_string("/proc/self/statm") {
        if let Some(pages) = s
            .split_whitespace()
            .nth(1)
            .and_then(|x| x.parse::<u64>().ok())
        {
            let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
            return pages.saturating_mul(page);
        }
    }
    0
}
