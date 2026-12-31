use serde_yaml::{Mapping, Value};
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
            external_controller_unix: "/run/obsidian/mihomo/mihomo.sock".to_string(),
            mixed_port: 0,
            allow_lan: false,
            log_level: "warning".to_string(),
            mode: "rule".to_string(),
        }
    }
}

fn s(v: &str) -> Value {
    Value::String(v.to_string())
}

fn m(entries: Vec<(&str, Value)>) -> Value {
    let mut map = Mapping::new();
    for (k, v) in entries {
        map.insert(s(k), v);
    }
    Value::Mapping(map)
}

fn b(v: bool) -> Value {
    Value::Bool(v)
}

fn n(v: u64) -> Value {
    Value::Number(v.into())
}

fn seq(items: Vec<Value>) -> Value {
    Value::Sequence(items)
}

impl MihomoConfig {
    /// Safe, minimal standalone configuration used by supervisor unit tests.
    /// Profile-based runtime config generation lives in `runtime.rs`.
    pub fn to_yaml(&self) -> String {
        let dns = m(vec![
            ("enable", b(false)),
            ("ipv6", b(false)),
            ("listen", s("127.0.0.1:0")),
            ("default-nameserver", seq(vec![s("127.0.0.1")])),
            ("nameserver", seq(vec![])),
            ("fallback", seq(vec![])),
            ("proxy-server-nameserver", seq(vec![])),
            ("direct-nameserver", seq(vec![])),
            ("fake-ip-filter", seq(vec![])),
            (
                "fallback-filter",
                m(vec![("geoip", b(false)), ("ipcidr", seq(vec![]))]),
            ),
        ]);
        let tun = m(vec![
            ("enable", b(false)),
            ("device", s("obsitun0")),
            ("stack", s("system")),
            ("auto-route", b(false)),
            ("auto-redirect", b(false)),
            ("auto-detect-interface", b(false)),
            ("gso", b(false)),
            ("file-descriptor", n(0)),
            ("dns-mode", s("disabled")),
            ("dns-hijack", seq(vec![])),
            ("mtu", n(1500)),
        ]);
        let root = m(vec![
            ("port", n(0)),
            ("socks-port", n(0)),
            ("redir-port", n(0)),
            ("tproxy-port", n(0)),
            ("mixed-port", n(self.mixed_port as u64)),
            ("ss-config", s("")),
            ("vmess-config", s("")),
            ("allow-lan", b(self.allow_lan)),
            ("bind-address", s("127.0.0.1")),
            ("external-controller", s("")),
            ("external-controller-tls", s("")),
            ("external-controller-pipe", s("")),
            (
                "external-controller-unix",
                s(&self.external_controller_unix),
            ),
            ("external-ui", s("")),
            ("external-ui-url", s("")),
            ("external-doh-server", s("")),
            ("secret", s("")),
            ("log-level", s(&self.log_level)),
            ("mode", s(&self.mode)),
            ("ipv6", b(true)),
            ("geo-auto-update", b(false)),
            ("iptables", m(vec![("enable", b(false))])),
            ("tuic-server", m(vec![("enable", b(false))])),
            ("listeners", seq(vec![])),
            ("dns", dns),
            ("tun", tun),
            ("profile", m(vec![("store-selected", b(true))])),
        ]);
        serde_yaml::to_string(&root).unwrap_or_default()
    }

    pub fn write_to(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, self.to_yaml())
    }

    /// Run `mihomo -t -f <config>` and return (ok, output).
    pub fn validate(mihomo_bin: &str, config_path: &Path) -> (bool, String) {
        Self::validate_in_home(mihomo_bin, config_path, None)
    }

    pub fn validate_in_home(
        mihomo_bin: &str,
        config_path: &Path,
        home: Option<&Path>,
    ) -> (bool, String) {
        let mut cmd = std::process::Command::new(mihomo_bin);
        cmd.arg("-t").arg("-f").arg(config_path);
        if let Some(h) = home {
            cmd.arg("-d").arg(h);
        }
        match cmd.output() {
            Ok(o) => {
                let mut out = String::new();
                out.push_str(&String::from_utf8_lossy(&o.stdout));
                out.push_str(&String::from_utf8_lossy(&o.stderr));
                (o.status.success(), out)
            }
            Err(e) => (false, e.to_string()),
        }
    }
}
