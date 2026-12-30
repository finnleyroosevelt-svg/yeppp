use crate::config::MihomoConfig;
use crate::redact::redact;
use crate::runtime;
use obsidian_common::ProfileInfo;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub source: String,
    #[serde(default)]
    pub subscription_url: Option<String>,
    /// Exact imported bytes/lines. Exported and activated as the canonical
    /// configuration; runtime security values are generated separately.
    pub original_yaml: String,
    pub active: bool,
    pub last_updated: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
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
        // Structural validation first; the manager also runs `mihomo -t`.
        let _ = runtime::prepare_profile(yaml, "/run/obsidian/mihomo/mihomo.sock", runtime::TUN_FD)?;
        Ok(Self {
            id: Uuid::new_v4().to_string(),
            name: name.to_string(),
            source: source.to_string(),
            subscription_url: None,
            original_yaml: yaml.to_string(),
            active: false,
            last_updated: Some(chrono::Utc::now()),
            update_history: vec![],
        })
    }

    pub fn to_info(&self) -> ProfileInfo {
        let summary = runtime::profile_summary(&self.original_yaml).unwrap_or_default();
        ProfileInfo {
            id: self.id.clone(),
            name: self.name.clone(),
            source: self.source.clone(),
            active: self.active,
            proxies_count: summary.proxies_count,
            groups_count: summary.groups_count,
            rules_count: summary.rules_count,
            last_updated: self.last_updated.map(|t| t.to_rfc3339()),
            subscription_url: self.subscription_url.as_deref().map(redact_url),
        }
    }

    /// Export preserves the original source YAML exactly.
    pub fn export_yaml(&self) -> String {
        self.original_yaml.clone()
    }
}

/// Redact credentials and path/query tokens from a subscription URL.
pub fn redact_url(url: &str) -> String {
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

/// Atomic write: temporary file in the same directory, fsync, rename, mode 0600.
pub fn atomic_write(path: &Path, content: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or_else(|| "invalid path".to_string())?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let tmp = parent.join(format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("file"),
        Uuid::new_v4()
    ));
    let write_res = (|| -> Result<(), String> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| e.to_string())?;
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

pub struct ProfileManager {
    base_dir: PathBuf,
    mihomo_bin: String,
    profiles: BTreeMap<String, Profile>,
    active_id: Option<String>,
    pub load_error: Option<String>,
}

impl ProfileManager {
    pub fn new(base_dir: PathBuf, mihomo_bin: String) -> Self {
        let _ = fs::create_dir_all(&base_dir);
        let _ = fs::set_permissions(&base_dir, fs::Permissions::from_mode(0o700));
        let mut pm = Self {
            base_dir,
            mihomo_bin,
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

    /// Structural validation plus authoritative `mihomo -t` validation of the
    /// generated runtime configuration. No stored state is changed.
    pub fn validate_yaml(&self, yaml: &str) -> Result<(), String> {
        let prepared = runtime::prepare_profile(
            yaml,
            "/run/obsidian/mihomo/mihomo.sock",
            runtime::TUN_FD,
        )?;
        let dir = tempfile::Builder::new()
            .prefix("obsidian-adapter-validate-")
            .tempdir()
            .map_err(|e| format!("validation temp dir: {}", e))?;
        let path = dir.path().join("config.yaml");
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .map_err(|e| format!("validation config: {}", e))?;
            f.write_all(prepared.runtime_yaml.as_bytes())
                .map_err(|e| format!("validation config: {}", e))?;
        }
        let (ok, out) =
            MihomoConfig::validate_in_home(&self.mihomo_bin, &path, Some(dir.path()));
        if !ok {
            return Err(format!("Mihomo rejected profile: {}", redact(&out)));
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
                // Re-validate the restored canonical YAML in case policy rules changed.
                runtime::prepare_profile(
                    &prof.original_yaml,
                    "/run/obsidian/mihomo/mihomo.sock",
                    runtime::TUN_FD,
                )
                .map_err(|err| format!("profile {}: {}", p.display(), err))?;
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
        self.validate_yaml(yaml)?;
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
        self.validate_yaml(yaml)?;
        self.save_profile(&prof)?;
        self.profiles.insert(prof.id.clone(), prof.clone());
        Ok(prof)
    }

    pub fn get(&self, id: &str) -> Option<&Profile> {
        self.profiles.get(id)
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
        let result = (|| -> Result<(), String> {
            for pid in &ids {
                let prof = self.profiles.get_mut(pid).unwrap();
                let target_active = pid == id;
                if prof.active != target_active {
                    prof.active = target_active;
                    let cloned = prof.clone();
                    self.save_profile(&cloned)?;
                }
            }
            Ok(())
        })();
        if let Err(e) = result {
            for old in snapshot {
                let _ = self.save_profile(&old);
                self.profiles.insert(old.id.clone(), old);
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

    /// Restore a previously saved profile snapshot.
    pub fn restore_profile(&mut self, prof: Profile) -> Result<(), String> {
        self.save_profile(&prof)?;
        let was_active = prof.active;
        self.profiles.insert(prof.id.clone(), prof.clone());
        if was_active {
            self.active_id = Some(prof.id.clone());
        }
        Ok(())
    }

    /// Transactional update: validate first, then replace only after a
    /// successful atomic write; on any error the previous profile and YAML
    /// remain unchanged.
    pub fn update_from_yaml(&mut self, id: &str, yaml: &str) -> Result<(), String> {
        self.ensure_usable()?;
        let p = self.profiles.get(id).ok_or("not found")?.clone();
        self.validate_yaml(yaml)?;
        let mut updated = p;
        updated.original_yaml = yaml.to_string();
        updated.last_updated = Some(chrono::Utc::now());
        updated.update_history.push(UpdateRecord {
            timestamp: chrono::Utc::now(),
            success: true,
            message: "updated".to_string(),
        });
        if updated.update_history.len() > 50 {
            let excess = updated.update_history.len() - 50;
            updated.update_history.drain(..excess);
        }
        self.save_profile(&updated)?;
        self.profiles.insert(id.to_string(), updated);
        Ok(())
    }
}
