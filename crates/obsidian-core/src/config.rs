use anyhow::{Context, Result as AnyhowResult};
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct FirewallConfig {
    #[serde(default)]
    pub default_deny: Option<bool>,
    #[serde(default)]
    pub ipv6: Option<bool>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    #[serde(default)]
    pub resolve_sha256: Option<bool>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    #[serde(default)]
    pub socket: Option<String>,
    #[serde(default)]
    pub data: Option<PathBuf>,
    #[serde(default)]
    pub log_level: Option<String>,
    #[serde(default)]
    pub firewall: FirewallConfig,
    #[serde(default)]
    pub identity: IdentityConfig,
    #[serde(default)]
    pub adapter_bin: Option<String>,
    #[serde(default)]
    pub adapter_socket: Option<String>,
    #[serde(default)]
    pub adapter_data: Option<PathBuf>,
    #[serde(default)]
    pub mihomo_bin: Option<String>,
    #[serde(default)]
    pub bpf_object: Option<String>,
    #[serde(default)]
    pub enforcement_mode: Option<String>,
}

pub fn load_config(path: &Path) -> AnyhowResult<FileConfig> {
    match std::fs::read_to_string(path) {
        Ok(content) => {
            let cfg: FileConfig = toml::from_str(&content)
                .with_context(|| format!("invalid daemon configuration {}", path.display()))?;
            Ok(cfg)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(FileConfig::default()),
        Err(e) => Err(anyhow::anyhow!(
            "cannot read daemon configuration {}: {}",
            path.display(),
            e
        )),
    }
}

pub fn validate_log_level(level: &str) -> AnyhowResult<String> {
    let normalized = level.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "trace" | "debug" | "info" | "warn" | "error" => Ok(normalized),
        _ => Err(anyhow::anyhow!(
            "unsupported log_level '{}' (use trace|debug|info|warn|error)",
            level
        )),
    }
}

/// Validate a parsed daemon configuration without modifying it.
/// Returns Ok(()) if valid, or an error describing all problems found.
pub fn validate_file_config(cfg: &FileConfig) -> Result<(), String> {
    let mut errors: Vec<String> = Vec::new();

    if let Some(level) = &cfg.log_level {
        if validate_log_level(level).is_err() {
            errors.push(format!("invalid log_level '{}'", level));
        }
    }

    if let Some(deny) = cfg.firewall.default_deny {
        if !deny {
            errors.push(
                "firewall.default_deny=false is unsupported: Obsidian is fail-closed only".into(),
            );
        }
    }
    if let Some(ipv6) = cfg.firewall.ipv6 {
        if !ipv6 {
            errors.push(
                "firewall.ipv6=false is unsupported: IPv4 and IPv6 are enforced together".into(),
            );
        }
    }

    if let Some(mode) = &cfg.enforcement_mode {
        match mode.as_str() {
            "per-app" | "uid-only" => {}
            _ => errors.push(format!(
                "unsupported enforcement_mode '{}' (use per-app or uid-only)",
                mode
            )),
        }
    }

    // Non-empty string fields.
    for (name, val) in [
        ("socket", cfg.socket.as_deref()),
        ("adapter_socket", cfg.adapter_socket.as_deref()),
        ("adapter_bin", cfg.adapter_bin.as_deref()),
        ("mihomo_bin", cfg.mihomo_bin.as_deref()),
        ("bpf_object", cfg.bpf_object.as_deref()),
    ] {
        if let Some(v) = val {
            if v.trim().is_empty() {
                errors.push(format!("{} must not be empty", name));
            }
        }
    }

    // Path existence for executable/config inputs.
    for (name, val) in [
        ("adapter_bin", cfg.adapter_bin.as_deref()),
        ("mihomo_bin", cfg.mihomo_bin.as_deref()),
        ("bpf_object", cfg.bpf_object.as_deref()),
    ] {
        if let Some(v) = val {
            if !v.trim().is_empty() && !Path::new(v).exists() {
                errors.push(format!("{} does not exist: {}", name, v));
            }
        }
    }

    // Data directory parents.
    for (name, p) in [
        ("data", cfg.data.as_ref()),
        ("adapter_data", cfg.adapter_data.as_ref()),
    ] {
        if let Some(path) = p {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() && !parent.exists() {
                    errors.push(format!(
                        "{} parent directory does not exist: {}",
                        name,
                        parent.display()
                    ));
                }
            }
        }
    }

    // socket path should be absolute if provided
    for (name, val) in [
        ("socket", cfg.socket.as_deref()),
        ("adapter_socket", cfg.adapter_socket.as_deref()),
    ] {
        if let Some(v) = val {
            if !v.trim().is_empty() && !Path::new(v).is_absolute() {
                errors.push(format!("{} must be an absolute path", name));
            }
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

pub fn validate_config_file(path: &str) -> Result<(), String> {
    let p = Path::new(path);
    let cfg = load_config(p).map_err(|e| e.to_string())?;
    validate_file_config(&cfg)
}
