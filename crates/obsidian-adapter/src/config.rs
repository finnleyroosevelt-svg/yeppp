use serde::Serialize;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct MihomoConfig {
    pub external_controller_unix: String,
    pub mixed_port: u16,
    pub allow_lan: bool,
    pub log_level: String,
    pub mode: String,
}

impl Default for MihomoConfig {
    fn default() -> Self {
        Self {
            external_controller_unix: "/run/obsidian/mihomo.sock".to_string(),
            mixed_port: 0,
            allow_lan: false,
            log_level: "warning".to_string(),
            mode: "rule".to_string(),
        }
    }
}

#[derive(Serialize)]
struct YamlCfg<'a> {
    #[serde(rename = "external-controller", skip_serializing_if = "str::is_empty")]
    external_controller: &'a str,
    #[serde(rename = "external-controller-unix")]
    external_controller_unix: &'a str,
    #[serde(rename = "mixed-port")]
    mixed_port: u16,
    #[serde(rename = "allow-lan")]
    allow_lan: bool,
    #[serde(rename = "log-level")]
    log_level: &'a str,
    mode: &'a str,
}

impl MihomoConfig {
    pub fn to_yaml(&self) -> String {
        let c = YamlCfg {
            external_controller: "",
            external_controller_unix: &self.external_controller_unix,
            mixed_port: self.mixed_port,
            allow_lan: self.allow_lan,
            log_level: &self.log_level,
            mode: &self.mode,
        };
        serde_yaml::to_string(&c).unwrap_or_default()
    }

    pub fn write_to(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, self.to_yaml())
    }

    /// Run `mihomo -t -f <config>` and return (ok, output).
    pub fn validate(mihomo_bin: &str, config_path: &Path) -> (bool, String) {
        let out = std::process::Command::new(mihomo_bin)
            .arg("-t")
            .arg("-f")
            .arg(config_path)
            .output();
        match out {
            Ok(o) => {
                let mut s = String::new();
                s.push_str(&String::from_utf8_lossy(&o.stdout));
                s.push_str(&String::from_utf8_lossy(&o.stderr));
                (o.status.success(), s)
            }
            Err(e) => (false, e.to_string()),
        }
    }
}
