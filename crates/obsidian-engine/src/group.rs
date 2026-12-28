use crate::config::ProxyGroupDef;
use obsidian_common::ProxyGroupInfo;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupType {
    Select,
    UrlTest,
    Fallback,
    LoadBalance,
}

impl GroupType {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "select" => Ok(GroupType::Select),
            "url-test" => Ok(GroupType::UrlTest),
            "fallback" => Ok(GroupType::Fallback),
            "load-balance" => Ok(GroupType::LoadBalance),
            other => Err(format!("unsupported group type {}", other)),
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            GroupType::Select => "select",
            GroupType::UrlTest => "url-test",
            GroupType::Fallback => "fallback",
            GroupType::LoadBalance => "load-balance",
        }
    }
}

pub struct ProxyGroup {
    pub name: String,
    pub group_type: GroupType,
    /// Proxy/group names declared in the group.
    pub proxies: Vec<String>,
    /// Resolved candidate list, including provider proxies (sorted).
    pub candidates: Vec<String>,
    pub use_providers: Vec<String>,
    pub url: String,
    pub interval: u64,
    pub tolerance: u64,
    pub lazy: bool,
    pub disable_udp: bool,
    pub now: Option<String>,
    pub latency: BTreeMap<String, u64>,
    pub health: BTreeMap<String, bool>,
    rr_cursor: usize,
}

impl ProxyGroup {
    pub fn from_def(def: ProxyGroupDef) -> Result<Self, String> {
        let group_type = GroupType::parse(&def.group_type)?;
        let mut candidates = def.proxies.clone();
        Ok(Self {
            name: def.name,
            group_type,
            proxies: def.proxies,
            candidates: std::mem::take(&mut candidates),
            use_providers: def.use_providers,
            url: def
                .url
                .unwrap_or_else(|| "http://www.gstatic.com/generate_204".to_string()),
            interval: def.interval.unwrap_or(300),
            tolerance: def.tolerance.unwrap_or(50),
            lazy: def.lazy,
            disable_udp: def.disable_udp,
            now: None,
            latency: BTreeMap::new(),
            health: BTreeMap::new(),
            rr_cursor: 0,
        })
    }

    pub fn to_info(&self) -> ProxyGroupInfo {
        ProxyGroupInfo {
            name: self.name.clone(),
            group_type: self.group_type.label().to_string(),
            now: self.now.clone(),
            proxies: self.candidates.clone(),
        }
    }

    /// Refresh candidate list from provider proxies.
    pub fn refresh_candidates(&mut self, provider_proxies: &BTreeMap<String, Vec<String>>) {
        let mut list = self.proxies.clone();
        for p in &self.use_providers {
            if let Some(names) = provider_proxies.get(p) {
                for n in names {
                    if !list.contains(n) {
                        list.push(n.clone());
                    }
                }
            }
        }
        self.candidates = list;
        if let Some(cur) = &self.now {
            if !self.candidates.contains(cur) {
                self.now = None;
            }
        }
    }

    /// Manual selection. Only valid for select groups.
    pub fn select(&mut self, proxy: &str) -> Result<(), String> {
        if self.group_type != GroupType::Select {
            return Err(format!("group {} is not a select group", self.name));
        }
        if !self.candidates.iter().any(|p| p == proxy) {
            return Err(format!("proxy {} not in group {}", proxy, self.name));
        }
        self.now = Some(proxy.to_string());
        Ok(())
    }

    pub fn is_healthy(&self, proxy: &str) -> bool {
        *self.health.get(proxy).unwrap_or(&true)
    }

    /// Recompute automatic selection according to group type.
    pub fn auto_select(&mut self) {
        match self.group_type {
            GroupType::Select => {}
            GroupType::UrlTest => {
                // Lowest latency healthy proxy; switch only if improvement > tolerance.
                let best = self
                    .candidates
                    .iter()
                    .filter(|p| self.is_healthy(p))
                    .filter_map(|p| self.latency.get(p).map(|l| (p.clone(), *l)))
                    .min_by_key(|x| x.1);
                if let Some((best_name, best_lat)) = best {
                    match &self.now {
                        Some(cur) if self.candidates.contains(cur) && self.is_healthy(cur) => {
                            let cur_lat = self.latency.get(cur).copied();
                            if let Some(cl) = cur_lat {
                                if best_name != *cur && best_lat.saturating_add(self.tolerance) < cl
                                {
                                    self.now = Some(best_name);
                                }
                            }
                        }
                        _ => self.now = Some(best_name),
                    }
                } else if self
                    .now
                    .as_ref()
                    .map(|c| !self.candidates.contains(c) || !self.is_healthy(c))
                    .unwrap_or(true)
                {
                    self.now = self.candidates.iter().find(|p| self.is_healthy(p)).cloned();
                }
            }
            GroupType::Fallback => {
                // First healthy in declared order.
                if let Some(first) = self.candidates.iter().find(|p| self.is_healthy(p)) {
                    self.now = Some(first.clone());
                }
            }
            GroupType::LoadBalance => {
                // Selection for load-balance happens per connection in pick().
                if self
                    .now
                    .as_ref()
                    .map(|c| !self.candidates.contains(c) || !self.is_healthy(c))
                    .unwrap_or(true)
                {
                    self.now = self.candidates.iter().find(|p| self.is_healthy(p)).cloned();
                }
            }
        }
    }

    /// Pick a proxy for one connection. Manual groups keep the selected proxy.
    pub fn pick(&mut self) -> Option<String> {
        match self.group_type {
            GroupType::Select => {
                if self.now.is_none() {
                    if let Some(first) = self.candidates.first() {
                        self.now = Some(first.clone());
                    }
                }
                self.now.clone()
            }
            GroupType::Fallback => {
                if let Some(cur) = &self.now {
                    if self.candidates.contains(cur) && self.is_healthy(cur) {
                        return Some(cur.clone());
                    }
                }
                self.auto_select();
                self.now.clone()
            }
            GroupType::UrlTest => {
                if let Some(cur) = &self.now {
                    if self.candidates.contains(cur) && self.is_healthy(cur) {
                        return Some(cur.clone());
                    }
                }
                self.auto_select();
                if self.now.is_none() {
                    self.now = self.candidates.iter().find(|p| self.is_healthy(p)).cloned();
                }
                self.now.clone()
            }
            GroupType::LoadBalance => {
                // Round-robin across currently healthy candidates on each new
                // connection.
                let healthy: Vec<&String> = self
                    .candidates
                    .iter()
                    .filter(|p| self.is_healthy(p))
                    .collect();
                if healthy.is_empty() {
                    self.now = None;
                    return None;
                }
                let idx = self.rr_cursor % healthy.len();
                self.rr_cursor = self.rr_cursor.wrapping_add(1);
                let picked = healthy[idx].clone();
                self.now = Some(picked.clone());
                Some(picked)
            }
        }
    }

    pub fn update_latency(&mut self, proxy: &str, ms: Option<u64>, healthy: bool) {
        // Never keep a stale latency for a failed or unmeasured proxy: the
        // group and diagnostics must show truthful health.
        if healthy {
            if let Some(ms) = ms {
                self.latency.insert(proxy.to_string(), ms);
            } else {
                self.latency.remove(proxy);
            }
        } else {
            self.latency.remove(proxy);
        }
        self.health.insert(proxy.to_string(), healthy);
        self.auto_select();
    }
}
