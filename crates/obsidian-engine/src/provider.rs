use crate::config::{normalize, ProfileConfig, ProviderDef, ProxyDef};
use crate::profile::atomic_write;
use obsidian_common::ProviderInfo;
use regex::Regex;
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct ProxyProvider {
    pub name: String,
    pub def: ProviderDef,
    pub proxies: Vec<ProxyDef>,
    pub last_update: Option<chrono::DateTime<chrono::Utc>>,
    pub last_error: Option<String>,
}

impl ProxyProvider {
    pub fn from_def(name: String, def: ProviderDef) -> Self {
        Self {
            name,
            def,
            proxies: vec![],
            last_update: None,
            last_error: None,
        }
    }

    pub fn to_info(&self) -> ProviderInfo {
        ProviderInfo {
            name: self.name.clone(),
            provider_type: self.def.provider_type.clone(),
            vehicle_type: if self.def.provider_type == "http" {
                "HTTP".into()
            } else {
                "File".into()
            },
            updated_at: self.last_update.map(|t| t.to_rfc3339()),
        }
    }

    pub fn proxy_names(&self) -> Vec<String> {
        self.proxies.iter().map(|p| p.name.clone()).collect()
    }
}

pub struct ProviderManager {
    pub providers: BTreeMap<String, ProxyProvider>,
    cache_dir: PathBuf,
}

#[allow(clippy::needless_borrow)]
fn parse_provider_yaml(content: &str, filter: Option<&str>) -> Result<Vec<ProxyDef>, String> {
    let value: serde_yaml::Value =
        serde_yaml::from_str(content).map_err(|e| format!("invalid provider yaml: {}", e))?;
    let proxies_val = if let Some(map) = value.as_mapping() {
        for key in map.keys() {
            let k = key
                .as_str()
                .ok_or_else(|| "provider yaml keys must be strings".to_string())?;
            if k != "proxies" {
                return Err(format!("unsupported provider yaml key: {}", k));
            }
        }
        map.get(&serde_yaml::Value::String("proxies".into()))
            .cloned()
            .ok_or_else(|| "provider yaml missing proxies list".to_string())?
    } else if value.is_sequence() {
        value
    } else {
        return Err("provider yaml must be a mapping with proxies or a list".into());
    };
    let proxies: Vec<ProxyDef> = serde_yaml::from_value(proxies_val)
        .map_err(|e| format!("invalid provider proxies: {}", e))?;
    let mut cfg = ProfileConfig {
        proxies,
        ..ProfileConfig::default()
    };
    normalize(&mut cfg)?;
    // normalize appends MATCH,DIRECT to cfg.rules only; proxies are validated.
    let mut list = cfg.proxies;
    // Also drop the synthetic rule side effects (none on proxies).
    let re = match filter {
        Some(f) => Some(Regex::new(f).map_err(|e| format!("invalid filter regex: {}", e))?),
        None => None,
    };
    if let Some(re) = re {
        list.retain(|p| re.is_match(&p.name));
    }
    Ok(list)
}

impl ProviderManager {
    pub fn new(cache_dir: PathBuf) -> Self {
        Self {
            providers: BTreeMap::new(),
            cache_dir,
        }
    }

    pub fn cache_dir(&self) -> &std::path::Path {
        &self.cache_dir
    }

    pub fn clear(&mut self) {
        self.providers.clear();
    }

    /// Resolve a provider's input/cache path strictly inside the engine cache
    /// directory. Config validation already rejects absolute/`..` paths; this
    /// repeats the check so untrusted provider definitions cannot escape it.
    pub fn resolve_provider_path(&self, name: &str, def: &ProviderDef) -> Result<PathBuf, String> {
        let rel = if let Some(p) = &def.path {
            crate::config::validate_relative_path(p)?;
            self.cache_dir.join(p)
        } else if def.provider_type == "http" {
            self.cache_path(name)
        } else {
            return Err(format!("provider {}: path is required", name));
        };
        Ok(rel)
    }

    /// Load providers from configured files or cached HTTP content. Missing or
    /// invalid local content is an error: an active profile must not silently
    /// run with an empty provider.
    pub fn load_from_config(&mut self, cfg: &ProfileConfig) -> Result<(), String> {
        std::fs::create_dir_all(&self.cache_dir)
            .map_err(|e| format!("provider cache dir: {}", e))?;
        let mut loaded = BTreeMap::new();
        for (name, def) in &cfg.proxy_providers {
            let mut p = ProxyProvider::from_def(name.clone(), def.clone());
            if def.provider_type == "file" {
                let path = self.resolve_provider_path(name, def)?;
                let content = std::fs::read_to_string(&path).map_err(|e| {
                    format!("proxy-provider {}: read {}: {}", name, path.display(), e)
                })?;
                let proxies = parse_provider_yaml(&content, def.filter.as_deref())
                    .map_err(|e| format!("proxy-provider {}: {}", name, e))?;
                p.proxies = proxies;
                p.last_update = Some(chrono::Utc::now());
            } else {
                // HTTP providers may start from a cached copy. The engine
                // refreshes them before activation when no cache exists.
                let path = self.resolve_provider_path(name, def)?;
                if path.exists() {
                    let content = std::fs::read_to_string(&path)
                        .map_err(|e| format!("proxy-provider {}: read cache: {}", name, e))?;
                    let proxies = parse_provider_yaml(&content, def.filter.as_deref())
                        .map_err(|e| format!("proxy-provider {}: {}", name, e))?;
                    p.proxies = proxies;
                    p.last_update = Some(chrono::Utc::now());
                }
            }
            loaded.insert(name.clone(), p);
        }
        self.providers = loaded;
        Ok(())
    }

    fn cache_path(&self, name: &str) -> PathBuf {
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
        self.cache_dir.join(format!("{}.yaml", safe))
    }

    pub fn list(&self) -> Vec<ProviderInfo> {
        self.providers.values().map(|p| p.to_info()).collect()
    }

    pub fn provider_proxies(&self) -> BTreeMap<String, Vec<String>> {
        self.providers
            .iter()
            .map(|(k, v)| (k.clone(), v.proxy_names()))
            .collect()
    }

    pub fn find_proxy(&self, name: &str) -> Option<ProxyDef> {
        for p in self.providers.values() {
            if let Some(d) = p.proxies.iter().find(|x| x.name == name) {
                return Some(d.clone());
            }
        }
        None
    }

    pub fn all_proxy_defs(&self) -> Vec<ProxyDef> {
        let mut out = Vec::new();
        for p in self.providers.values() {
            out.extend(p.proxies.iter().cloned());
        }
        out
    }

    /// Snapshot the provider definition and destination cache path before an
    /// asynchronous update (no lock held across await).
    pub fn prepare_update(&self, name: &str) -> Result<(ProviderDef, Option<PathBuf>), String> {
        let prov = self.providers.get(name).ok_or("provider not found")?;
        let cache = if prov.def.provider_type == "http" {
            Some(self.resolve_provider_path(name, &prov.def)?)
        } else {
            None
        };
        Ok((prov.def.clone(), cache))
    }

    pub fn record_error(&mut self, name: &str, err: String) {
        if let Some(p) = self.providers.get_mut(name) {
            p.last_error = Some(err);
        }
    }

    /// Transactionally apply already-parsed provider proxies and cache content.
    pub fn apply_update(
        &mut self,
        name: &str,
        content: &str,
        parsed: Vec<ProxyDef>,
        cache: Option<PathBuf>,
    ) -> Result<(), String> {
        if !self.providers.contains_key(name) {
            return Err("provider not found".into());
        }
        if let Some(cache) = cache {
            if let Some(parent) = cache.parent() {
                if let Err(e) = std::fs::create_dir_all(parent) {
                    self.record_error(name, e.to_string());
                    return Err(format!("provider cache dir: {}", e));
                }
            }
            if let Err(e) = atomic_write(&cache, content.as_bytes()) {
                self.record_error(name, e.clone());
                return Err(e);
            }
        }
        if let Some(p) = self.providers.get_mut(name) {
            p.proxies = parsed;
            p.last_update = Some(chrono::Utc::now());
            p.last_error = None;
            Ok(())
        } else {
            Err("provider not found".into())
        }
    }
}

pub async fn fetch_provider_content(
    def: &ProviderDef,
    cache_dir: &std::path::Path,
    name: &str,
) -> Result<String, String> {
    if def.provider_type == "http" {
        let url = def.url.clone().ok_or("provider url missing")?;
        crate::subscription::fetch_subscription(&url).await
    } else {
        let rel = def.path.clone().ok_or("provider path missing")?;
        crate::config::validate_relative_path(&rel)?;
        let path = cache_dir.join(&rel);
        let name = name.to_string();
        tokio::task::spawn_blocking(move || {
            std::fs::read_to_string(&path)
                .map_err(|e| format!("provider {}: read {}: {}", name, path.display(), e))
        })
        .await
        .map_err(|e| format!("provider read task: {}", e))?
    }
}

pub fn parse_provider_content(content: &str, def: &ProviderDef) -> Result<Vec<ProxyDef>, String> {
    parse_provider_yaml(content, def.filter.as_deref())
}
