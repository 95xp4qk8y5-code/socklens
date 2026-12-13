use crate::attrib::classify_service;
#[cfg(target_os = "linux")]
use crate::attrib::{
    extract_docker_id_from_cgroup, extract_ssh_tunnels, find_git_info, redact_cmdline,
};
use crate::model::{BindScope, Proto, SocketEntry};
use anyhow::Result;
#[cfg(target_os = "linux")]
use std::collections::{BTreeMap, HashMap};
#[cfg(target_os = "linux")]
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(target_os = "linux")]
use std::path::Path;

#[derive(Debug, Clone)]
pub struct RawSocket {
    pub proto: Proto,
    pub ip: IpAddr,
    pub port: u16,
    pub inode: u64,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
struct ProcInfo {
    pid: u32,
    name: String,
    args: Vec<String>,
    cmdline: String,
    cwd: Option<String>,
    rss_kb: Option<u64>,
    docker_id: Option<String>,
}

/// Parse Linux `/proc/net/tcp` or `/proc/net/udp` hex IPv4:PORT format (`0100007F:0EBD`).
pub fn parse_proc_ipv4_hex(hex_addr: &str) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = hex_addr.split_once(':')?;
    if ip_hex.len() != 8 {
        return None;
    }
    let raw = u32::from_str_radix(ip_hex, 16).ok()?;
    let bytes = raw.to_ne_bytes();
    // On little-endian systems (x86_64/arm64), `/proc/net/tcp` stores IPv4 in host byte order.
    let ip = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    Some((IpAddr::V4(ip), port))
}

/// Parse Linux `/proc/net/tcp6` or `/proc/net/udp6` hex IPv6:PORT format (four 32-bit host-order words).
pub fn parse_proc_ipv6_hex(hex_addr: &str) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = hex_addr.split_once(':')?;
    if ip_hex.len() != 32 {
        return None;
    }
    let mut octets = [0u8; 16];
    for w in 0..4 {
        let word = u32::from_str_radix(&ip_hex[w * 8..(w + 1) * 8], 16).ok()?;
        let bytes = word.to_ne_bytes();
        octets[w * 4..w * 4 + 4].copy_from_slice(&bytes);
    }
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    Some((IpAddr::V6(Ipv6Addr::from(octets)), port))
}

/// Parse lines from `/proc/net/{tcp,tcp6,udp,udp6}` returning listening/bound sockets.
pub fn parse_proc_net_table(content: &str, proto: Proto) -> Vec<RawSocket> {
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let local_hex = fields[1];
        let state = fields[3];
        let inode = fields[9].parse::<u64>().unwrap_or(0);

        // TCP state 0A = TCP_LISTEN; UDP state 07 = TCP_CLOSE (unconnected bound socket)
        let keep = if proto.is_tcp() {
            state == "0A"
        } else {
            state == "07"
        };
        if !keep {
            continue;
        }

        let parsed = match proto {
            Proto::Tcp | Proto::Udp => parse_proc_ipv4_hex(local_hex),
            Proto::Tcp6 | Proto::Udp6 => parse_proc_ipv6_hex(local_hex),
        };
        if let Some((ip, port)) = parsed {
            if port == 0 {
                continue;
            }
            out.push(RawSocket {
                proto,
                ip,
                port,
                inode,
            });
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn collect_proc_inode_map() -> HashMap<u64, ProcInfo> {
    let mut map = HashMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return map;
    };

    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(pid) = fname.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let proc_dir = entry.path();
        let fd_dir = proc_dir.join("fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            continue;
        };

        let mut inodes = Vec::new();
        for fd in fds.flatten() {
            if let Ok(target) = fs::read_link(fd.path()) {
                if let Some(s) = target.to_str() {
                    if let Some(rest) = s.strip_prefix("socket:[").and_then(|x| x.strip_suffix(']'))
                    {
                        if let Ok(ino) = rest.parse::<u64>() {
                            inodes.push(ino);
                        }
                    }
                }
            }
        }
        if inodes.is_empty() {
            continue;
        }

        let name = fs::read_to_string(proc_dir.join("comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| format!("pid-{pid}"));
        let args: Vec<String> = fs::read(proc_dir.join("cmdline"))
            .map(|bytes| {
                bytes
                    .split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).to_string())
                    .collect()
            })
            .unwrap_or_default();
        let cmdline = if args.is_empty() {
            name.clone()
        } else {
            redact_cmdline(&args)
        };
        let cwd = fs::read_link(proc_dir.join("cwd"))
            .ok()
            .map(|p| p.display().to_string());
        let rss_kb = fs::read_to_string(proc_dir.join("status"))
            .ok()
            .and_then(|text| {
                text.lines().find_map(|l| {
                    l.strip_prefix("VmRSS:")
                        .and_then(|rest| rest.split_whitespace().next())
                        .and_then(|n| n.parse::<u64>().ok())
                })
            });
        let docker_id = fs::read_to_string(proc_dir.join("cgroup"))
            .ok()
            .and_then(|c| extract_docker_id_from_cgroup(&c));

        let info = ProcInfo {
            pid,
            name,
            args,
            cmdline,
            cwd,
            rss_kb,
            docker_id,
        };
        for ino in inodes {
            map.entry(ino).or_insert_with(|| info.clone());
        }
    }

    map
}

#[cfg(target_os = "linux")]
pub fn scan_sockets(include_udp: bool) -> Result<Vec<SocketEntry>> {
    let mut raw = Vec::new();
    for (path, proto) in [
        ("/proc/net/tcp", Proto::Tcp),
        ("/proc/net/tcp6", Proto::Tcp6),
    ] {
        if let Ok(content) = fs::read_to_string(path) {
            raw.extend(parse_proc_net_table(&content, proto));
        }
    }
    if include_udp {
        for (path, proto) in [
            ("/proc/net/udp", Proto::Udp),
            ("/proc/net/udp6", Proto::Udp6),
        ] {
            if let Ok(content) = fs::read_to_string(path) {
                raw.extend(parse_proc_net_table(&content, proto));
            }
        }
    }

    let inode_map = collect_proc_inode_map();
    let mut git_cache: BTreeMap<String, Option<crate::model::GitInfo>> = BTreeMap::new();
    let mut entries = Vec::with_capacity(raw.len());

    for sock in raw {
        let proc_info = inode_map.get(&sock.inode);
        let pid = proc_info.map(|p| p.pid);
        let process_name = proc_info.map(|p| p.name.clone());
        let cmdline = proc_info.map(|p| p.cmdline.clone());
        let cwd = proc_info.and_then(|p| p.cwd.clone());
        let rss_kb = proc_info.and_then(|p| p.rss_kb);
        let docker_id = proc_info.and_then(|p| p.docker_id.clone());
        let ssh_tunnels = proc_info
            .map(|p| {
                if p.name == "ssh" || p.name == "autossh" {
                    extract_ssh_tunnels(&p.args)
                } else {
                    Vec::new()
                }
            })
            .unwrap_or_default();

        let git = cwd.as_ref().and_then(|dir| {
            git_cache
                .entry(dir.clone())
                .or_insert_with(|| find_git_info(Path::new(dir)))
                .clone()
        });

        let (kind, context_label) = classify_service(
            process_name.as_deref(),
            git.as_ref(),
            docker_id.as_deref(),
            &ssh_tunnels,
            pid,
        );

        entries.push(SocketEntry {
            proto: sock.proto,
            local_ip: sock.ip.to_string(),
            port: sock.port,
            scope: BindScope::from_ip(sock.ip),
            pid,
            process_name,
            cmdline,
            cwd,
            rss_kb,
            kind,
            git,
            docker_id,
            ssh_tunnels,
            context_label,
            probe: None,
        });
    }

    entries.sort_by(|a, b| a.port.cmp(&b.port).then_with(|| a.proto.cmp(&b.proto)));
    Ok(entries)
}

#[cfg(not(target_os = "linux"))]
pub fn scan_sockets(include_udp: bool) -> Result<Vec<SocketEntry>> {
    use std::process::Command;

    let mut entries = Vec::new();
    #[cfg(target_os = "macos")]
    {
        let mut args = vec!["-nP", "-iTCP", "-sTCP:LISTEN"];
        if include_udp {
            args.push("-iUDP");
        }
        if let Ok(output) = Command::new("lsof").args(&args).output() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 9 {
                    continue;
                }
                let pname = cols[0].to_string();
                let pid = cols[1].parse::<u32>().ok();
                let node = cols[7];
                let name_col = cols[8];
                let Some((host_part, port_part)) = name_col.rsplit_once(':') else {
                    continue;
                };
                let Ok(port) = port_part.parse::<u16>() else {
                    continue;
                };
                let clean_host = host_part.trim_matches(['[', ']']);
                let ip: IpAddr = if clean_host == "*" {
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                } else {
                    clean_host
                        .parse()
                        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
                };
                let proto = match (node, ip.is_ipv6()) {
                    ("UDP", true) => Proto::Udp6,
                    ("UDP", false) => Proto::Udp,
                    (_, true) => Proto::Tcp6,
                    (_, false) => Proto::Tcp,
                };
                let (kind, context_label) = classify_service(Some(&pname), None, None, &[], pid);
                entries.push(SocketEntry {
                    proto,
                    local_ip: ip.to_string(),
                    port,
                    scope: BindScope::from_ip(ip),
                    pid,
                    process_name: Some(pname),
                    cmdline: None,
                    cwd: None,
                    rss_kb: None,
                    kind,
                    git: None,
                    docker_id: None,
                    ssh_tunnels: vec![],
                    context_label,
                    probe: None,
                });
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        let _ = include_udp;
        if let Ok(output) = Command::new("netstat").args(["-ano"]).output() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 5 || cols[0] != "TCP" || cols[3] != "LISTENING" {
                    continue;
                }
                let Some((host_part, port_part)) = cols[1].rsplit_once(':') else {
                    continue;
                };
                let Ok(port) = port_part.parse::<u16>() else {
                    continue;
                };
                let clean_host = host_part.trim_matches(['[', ']']);
                let ip: IpAddr = clean_host
                    .parse()
                    .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                let pid = cols[4].parse::<u32>().ok();
                let proto = if ip.is_ipv6() {
                    Proto::Tcp6
                } else {
                    Proto::Tcp
                };
                let (kind, context_label) = classify_service(None, None, None, &[], pid);
                entries.push(SocketEntry {
                    proto,
                    local_ip: ip.to_string(),
                    port,
                    scope: BindScope::from_ip(ip),
                    pid,
                    process_name: None,
                    cmdline: None,
                    cwd: None,
                    rss_kb: None,
                    kind,
                    git: None,
                    docker_id: None,
                    ssh_tunnels: vec![],
                    context_label,
                    probe: None,
                });
            }
        }
    }
    entries.sort_by(|a, b| a.port.cmp(&b.port).then_with(|| a.proto.cmp(&b.proto)));
    Ok(entries)
}
