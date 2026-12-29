use crate::config::{normalize, parse_yaml, to_yaml, ProfileConfig};
use obsidian_common::ProfileInfo;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub source: String, // "local" or "subscription"
    #[serde(default)]
    pub subscription_url: Option<String>,
    pub original_yaml: String,
    pub config: ProfileConfig,
    pub active: bool,
    pub last_updated: Option<chrono::DateTime<chrono::Utc>>,
    pub update_history: Vec<UpdateRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateRecord {
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub success: bool,
    pub message: String,
}

impl Profile {
    pub fn from_yaml(name: &str, yaml: &str, source: &str) -> Result<Self, String> {
        if name.trim().is_empty() {
            return Err("profile name must not be empty".into());
        }
        let mut cfg = parse_yaml(yaml)?;
        normalize(&mut cfg)?;
        Ok(Self {
            id: Uuid::new_v4().to_string(),
            name: name.to_string(),
            source: source.to_string(),
            subscription_url: None,
            original_yaml: yaml.to_string(),
            config: cfg,
            active: false,
            last_updated: Some(chrono::Utc::now()),
            update_history: vec![],
        })
    }

    pub fn to_info(&self) -> ProfileInfo {
        ProfileInfo {
            id: self.id.clone(),
            name: self.name.clone(),
            source: self.source.clone(),
            active: self.active,
            proxies_count: self.config.proxies.len(),
            groups_count: self.config.proxy_groups.len(),
            rules_count: self.config.rules.len(),
            last_updated: self.last_updated.map(|t| t.to_rfc3339()),
            // Never expose full subscription URLs (they commonly embed access
            // tokens) through IPC/diagnostics. Keep only the scheme and host.
            subscription_url: self.subscription_url.as_deref().map(redact_url),
        }
    }

    /// Export preserves the original source YAML exactly.
    pub fn export_yaml(&self) -> String {
        if !self.original_yaml.is_empty() {
            self.original_yaml.clone()
        } else {
            to_yaml(&self.config).unwrap_or_default()
        }
    }
}

/// Redact credentials and path/query tokens from a subscription URL.
fn redact_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return "<redacted>".to_string();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or("");
    if host.is_empty() {
        return format!("{}://<redacted>", scheme);
    }
    format!("{}://{}/<redacted>", scheme, host)
}

pub struct ProfileManager {
    base_dir: PathBuf,
    profiles: BTreeMap<String, Profile>,
    active_id: Option<String>,
    /// Non-empty when persisted profiles failed to load or validate. Profile
    /// operations fail closed while this is set instead of silently ignoring
    /// corrupt or unsupported stored state.
    pub load_error: Option<String>,
}

/// Atomic write: write to a temporary file in the same directory, fsync, rename.
pub fn atomic_write(path: &Path, content: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or_else(|| "invalid path".to_string())?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let tmp = parent.join(format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("file"),
        Uuid::new_v4()
    ));
    let write_res = (|| -> Result<(), String> {
        let mut f = fs::File::create(&tmp).map_err(|e| e.to_string())?;
        f.write_all(content).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.to_string());
    }
    Ok(())
}

impl ProfileManager {
    pub fn new(base_dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&base_dir);
        let mut pm = Self {
            base_dir,
            profiles: BTreeMap::new(),
            active_id: None,
            load_error: None,
        };
        if let Err(e) = pm.load_from_disk() {
            pm.load_error = Some(e);
        }
        pm
    }

    fn profile_path(&self, id: &str) -> PathBuf {
        self.base_dir.join(format!("{}.json", id))
    }

    fn ensure_usable(&self) -> Result<(), String> {
        if let Some(err) = &self.load_error {
            return Err(format!("profile store failed to load: {}", err));
        }
        Ok(())
    }

    pub fn load_from_disk(&mut self) -> Result<(), String> {
        let entries = fs::read_dir(&self.base_dir)
            .map_err(|err| format!("profiles directory {}: {}", self.base_dir.display(), err))?;
        for e in entries {
            let e = e.map_err(|err| format!("profiles directory: {}", err))?;
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) == Some("json") {
                let s = fs::read_to_string(&p)
                    .map_err(|err| format!("profile {}: {}", p.display(), err))?;
                let prof: Profile = serde_json::from_str(&s).map_err(|err| {
                    format!("profile {}: invalid stored profile: {}", p.display(), err)
                })?;
                // Re-validate the restored config in case validation rules changed.
                let mut cfg = prof.config.clone();
                normalize(&mut cfg).map_err(|err| format!("profile {}: {}", p.display(), err))?;
                if prof.active {
                    if self.active_id.is_some() {
                        return Err("multiple active profiles stored on disk".into());
                    }
                    self.active_id = Some(prof.id.clone());
                }
                self.profiles.insert(prof.id.clone(), prof);
            }
        }
        Ok(())
    }

    pub fn save_profile(&self, p: &Profile) -> Result<(), String> {
        let json = serde_json::to_string_pretty(p).map_err(|e| e.to_string())?;
        atomic_write(&self.profile_path(&p.id), json.as_bytes())
    }

    pub fn list(&self) -> Vec<ProfileInfo> {
        self.profiles.values().map(|p| p.to_info()).collect()
    }

    pub fn import(&mut self, name: &str, yaml: &str, source: &str) -> Result<Profile, String> {
        self.ensure_usable()?;
        let prof = Profile::from_yaml(name, yaml, source)?;
        self.save_profile(&prof)?;
        self.profiles.insert(prof.id.clone(), prof.clone());
        Ok(prof)
    }

    pub fn import_with_url(
        &mut self,
        name: &str,
        yaml: &str,
        url: &str,
    ) -> Result<Profile, String> {
        self.ensure_usable()?;
        let mut prof = Profile::from_yaml(name, yaml, "subscription")?;
        prof.subscription_url = Some(url.to_string());
        self.save_profile(&prof)?;
        self.profiles.insert(prof.id.clone(), prof.clone());
        Ok(prof)
    }

    pub fn get(&self, id: &str) -> Option<&Profile> {
        self.profiles.get(id)
    }

    /// Register a profile in the in-memory store without persisting it. Used by
    /// `Engine::apply_profile` so runtime resolution can find the applied
    /// profile's direct proxies. Persistence is handled by `activate`.
    pub fn register_profile(&mut self, p: Profile) {
        self.profiles.insert(p.id.clone(), p);
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut Profile> {
        self.profiles.get_mut(id)
    }

    pub fn delete(&mut self, id: &str) -> Result<(), String> {
        self.ensure_usable()?;
        if !self.profiles.contains_key(id) {
            return Err(format!("profile {} not found", id));
        }
        if self.active_id.as_deref() == Some(id) {
            self.active_id = None;
        }
        self.profiles.remove(id);
        let path = self.profile_path(id);
        if path.exists() {
            fs::remove_file(&path).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    pub fn activate(&mut self, id: &str) -> Result<(), String> {
        self.ensure_usable()?;
        if !self.profiles.contains_key(id) {
            return Err(format!("profile {} not found", id));
        }
        let snapshot: Vec<Profile> = self.profiles.values().cloned().collect();
        let prev_active = self.active_id.clone();
        let ids: Vec<String> = self.profiles.keys().cloned().collect();
        let apply = |pm: &mut ProfileManager, _old: &[Profile]| -> Result<(), String> {
            for pid in &ids {
                let prof = pm.profiles.get_mut(pid).unwrap();
                let target_active = pid == id;
                if prof.active != target_active {
                    prof.active = target_active;
                    let cloned = prof.clone();
                    pm.save_profile(&cloned)?;
                }
            }
            Ok(())
        };
        if let Err(e) = apply(self, &snapshot) {
            // Restore the in-memory state and best-effort restore the files.
            for old in snapshot {
                self.profiles.insert(old.id.clone(), old.clone());
                let _ = self.save_profile(&old);
            }
            self.active_id = prev_active;
            return Err(e);
        }
        self.active_id = Some(id.to_string());
        Ok(())
    }

    pub fn deactivate(&mut self) {
        let ids: Vec<String> = self.profiles.keys().cloned().collect();
        for pid in ids {
            if let Some(p) = self.profiles.get_mut(&pid) {
                if p.active {
                    p.active = false;
                    let cloned = p.clone();
                    let _ = self.save_profile(&cloned);
                }
            }
        }
        self.active_id = None;
    }

    pub fn active(&self) -> Option<&Profile> {
        self.active_id.as_ref().and_then(|id| self.profiles.get(id))
    }

    pub fn active_id(&self) -> Option<String> {
        self.active_id.clone()
    }

    pub fn duplicate(&mut self, id: &str, new_name: &str) -> Result<Profile, String> {
        self.ensure_usable()?;
        let src = self.profiles.get(id).ok_or("not found")?.clone();
        let mut prof = src;
        prof.id = Uuid::new_v4().to_string();
        prof.name = new_name.to_string();
        prof.active = false;
        self.save_profile(&prof)?;
        self.profiles.insert(prof.id.clone(), prof.clone());
        Ok(prof)
    }

    pub fn rename(&mut self, id: &str, new_name: &str) -> Result<(), String> {
        self.ensure_usable()?;
        let p = self.profiles.get_mut(id).ok_or("not found")?;
        p.name = new_name.to_string();
        let cloned = p.clone();
        self.save_profile(&cloned)?;
        Ok(())
    }

    /// Restore a previously saved profile snapshot (used to roll back a
    /// failed active-profile apply).
    pub fn restore_profile(&mut self, prof: Profile) -> Result<(), String> {
        self.save_profile(&prof)?;
        let was_active = prof.active;
        self.profiles.insert(prof.id.clone(), prof.clone());
        if was_active {
            self.active_id = Some(prof.id.clone());
        }
        Ok(())
    }

    /// Transactional update: parse/validate/normalize first. The working
    /// profile is only replaced after a successful atomic write; on any error
    /// the previous profile and previous YAML remain unchanged.
    pub fn update_from_yaml(&mut self, id: &str, yaml: &str) -> Result<(), String> {
        self.ensure_usable()?;
        let mut cfg = parse_yaml(yaml)?;
        normalize(&mut cfg)?;
        let p = self.profiles.get(id).ok_or("not found")?;
        let mut updated = p.clone();
        updated.original_yaml = yaml.to_string();
        updated.config = cfg;
        updated.last_updated = Some(chrono::Utc::now());
        updated.update_history.push(UpdateRecord {
            timestamp: chrono::Utc::now(),
            success: true,
            message: "updated".to_string(),
        });
        // Keep the history bounded.
        if updated.update_history.len() > 50 {
            let excess = updated.update_history.len() - 50;
            updated.update_history.drain(..excess);
        }
        self.save_profile(&updated)?;
        self.profiles.insert(id.to_string(), updated);
        Ok(())
    }
}
