use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Proto {
    Tcp,
    Tcp6,
    Udp,
    Udp6,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Tcp6 => "tcp6",
            Proto::Udp => "udp",
            Proto::Udp6 => "udp6",
        }
    }

    pub fn is_tcp(self) -> bool {
        matches!(self, Proto::Tcp | Proto::Tcp6)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BindScope {
    Loopback,
    Interface,
    ExposedAll,
}

impl BindScope {
    pub fn from_ip(ip: IpAddr) -> Self {
        if ip.is_loopback() {
            BindScope::Loopback
        } else if ip.is_unspecified() {
            BindScope::ExposedAll
        } else {
            BindScope::Interface
        }
    }

    pub fn badge(self) -> &'static str {
        match self {
            BindScope::Loopback => "[LOCAL]",
            BindScope::Interface => "[LAN]",
            BindScope::ExposedAll => "[EXPOSED]",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ServiceKind {
    GitProject,
    Docker,
    SshTunnel,
    System,
    App,
}

impl ServiceKind {
    pub fn badge(self) -> &'static str {
        match self {
            ServiceKind::GitProject => "[GIT]",
            ServiceKind::Docker => "[DOCKER]",
            ServiceKind::SshTunnel => "[SSH-TUN]",
            ServiceKind::System => "[SYS]",
            ServiceKind::App => "[APP]",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitInfo {
    pub repo: String,
    pub branch: String,
    pub root: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeStatus {
    pub ok: bool,
    pub latency_ms: f64,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocketEntry {
    pub proto: Proto,
    pub local_ip: String,
    pub port: u16,
    pub scope: BindScope,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub cmdline: Option<String>,
    pub cwd: Option<String>,
    pub rss_kb: Option<u64>,
    pub kind: ServiceKind,
    pub git: Option<GitInfo>,
    pub docker_id: Option<String>,
    pub ssh_tunnels: Vec<String>,
    pub context_label: String,
    pub probe: Option<ProbeStatus>,
}
