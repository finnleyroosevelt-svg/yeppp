use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct ExecutableIdentity {
    pub path: PathBuf,
    pub real_path: PathBuf,
    pub device: u64,
    pub inode: u64,
    pub size: u64,
    pub mtime_secs: i64,
    pub sha256: Option<String>,
}

impl ExecutableIdentity {
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(self.real_path.to_string_lossy().as_bytes());
        h.update(self.device.to_le_bytes());
        h.update(self.inode.to_le_bytes());
        h.update(self.size.to_le_bytes());
        h.update(self.mtime_secs.to_le_bytes());
        if let Some(s) = &self.sha256 {
            h.update(s.as_bytes());
        }
        hex::encode(h.finalize())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub tgid: u32,
    pub uid: u32,
    pub gid: u32,
    pub exe: Option<ExecutableIdentity>,
    pub cgroup_id: u64,
    pub start_time_ticks: u64,
    pub comm: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum AppIdentity {
    Executable(ExecutableIdentity),
    Service {
        unit: String,
        user: String,
    },
    Container {
        container_id: String,
        image: Option<String>,
    },
    Flatpak {
        app_id: String,
    },
    Unknown {
        comm: String,
        uid: u32,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum RuleScope {
    User(u32),
    System,
    Service(String),
    Container(String),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Other(u8),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum AddressFamily {
    V4,
    V6,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Destination {
    pub addr: String,
    pub port: u16,
    pub family: AddressFamily,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionEvent {
    pub id: uuid::Uuid,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub pid: u32,
    pub tgid: u32,
    #[serde(default)]
    pub start_time_ticks: u64,
    #[serde(default)]
    pub start_boottime_ns: u64,
    pub uid: u32,
    pub gid: u32,
    pub cgroup_id: u64,
    pub comm: String,
    pub identity: Option<AppIdentity>,
    pub protocol: Protocol,
    pub family: AddressFamily,
    pub dst: Destination,
    pub socket_cookie: u64,
    pub identity_verified: bool,
    pub verdict: Verdict,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Deny,
    Pending,
}
