use crate::model::{GitInfo, ServiceKind};
use std::fs;
use std::path::{Path, PathBuf};

/// Redact sensitive flag values (tokens, passwords, keys) from process command lines.
pub fn redact_cmdline(args: &[String]) -> String {
    let mut out = Vec::with_capacity(args.len());
    let mut mask_next = false;

    for arg in args {
        if mask_next {
            out.push("[REDACTED]".to_string());
            mask_next = false;
            continue;
        }
        let lower = arg.to_ascii_lowercase();
        if let Some((k, _v)) = arg.split_once('=') {
            let lk = k.to_ascii_lowercase();
            if is_secret_key(&lk) {
                out.push(format!("{k}=[REDACTED]"));
                continue;
            }
        }
        if lower.starts_with('-') && is_secret_key(&lower) {
            out.push(arg.clone());
            mask_next = true;
            continue;
        }
        out.push(arg.clone());
    }

    out.join(" ")
}

fn is_secret_key(k: &str) -> bool {
    let trimmed = k.trim_start_matches('-');
    matches!(
        trimmed,
        "token"
            | "password"
            | "passwd"
            | "secret"
            | "api-key"
            | "api_key"
            | "apikey"
            | "auth"
            | "authorization"
            | "bearer"
            | "client-secret"
            | "client_secret"
            | "access-token"
            | "access_token"
    ) || trimmed.ends_with("_token")
        || trimmed.ends_with("_secret")
        || trimmed.ends_with("_password")
        || trimmed.ends_with("_key")
}

/// Extract SSH tunnel specs (-L, -R, -D) from an ssh/autossh argument list.
pub fn extract_ssh_tunnels(args: &[String]) -> Vec<String> {
    let mut tunnels = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if (a == "-L" || a == "-R" || a == "-D") && i + 1 < args.len() {
            tunnels.push(format!("{a} {}", args[i + 1]));
            i += 2;
            continue;
        }
        if (a.starts_with("-L") || a.starts_with("-R") || a.starts_with("-D")) && a.len() > 2 {
            tunnels.push(format!("{} {}", &a[..2], &a[2..]));
        }
        i += 1;
    }
    tunnels
}

/// Detect Docker/containerd/Podman short container ID from /proc/<pid>/cgroup text.
pub fn extract_docker_id_from_cgroup(cgroup_text: &str) -> Option<String> {
    for line in cgroup_text.lines() {
        let lower = line.to_ascii_lowercase();
        let is_container = lower.contains("docker")
            || lower.contains("containerd")
            || lower.contains("libpod")
            || lower.contains("podman")
            || lower.contains("crio");
        if !is_container {
            continue;
        }
        for seg in line.split(['/', '-', '.', ':']) {
            let trimmed = seg.trim();
            if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
                return Some(trimmed[..12].to_string());
            }
        }
    }
    None
}

/// Walk up from `cwd` to locate a Git repository (supporting standard `.git/` and worktree `.git` files).
pub fn find_git_info(cwd: &Path) -> Option<GitInfo> {
    let mut cur: Option<&Path> = Some(cwd);
    while let Some(dir) = cur {
        let dot_git = dir.join(".git");
        if dot_git.is_dir() {
            let branch = read_git_branch(&dot_git.join("HEAD")).unwrap_or_else(|| "HEAD".into());
            let repo = dir
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| dir.display().to_string());
            return Some(GitInfo {
                repo,
                branch,
                root: dir.display().to_string(),
            });
        }
        if dot_git.is_file() {
            if let Ok(content) = fs::read_to_string(&dot_git) {
                if let Some(rest) = content.trim().strip_prefix("gitdir:") {
                    let raw = rest.trim();
                    let gitdir = if Path::new(raw).is_absolute() {
                        PathBuf::from(raw)
                    } else {
                        dir.join(raw)
                    };
                    let branch =
                        read_git_branch(&gitdir.join("HEAD")).unwrap_or_else(|| "HEAD".into());
                    let repo = dir
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| dir.display().to_string());
                    return Some(GitInfo {
                        repo,
                        branch,
                        root: dir.display().to_string(),
                    });
                }
            }
        }
        cur = dir.parent();
    }
    None
}

fn read_git_branch(head_path: &Path) -> Option<String> {
    let raw = fs::read_to_string(head_path).ok()?;
    let trimmed = raw.trim();
    if let Some(ref_path) = trimmed.strip_prefix("ref: refs/heads/") {
        return Some(ref_path.to_string());
    }
    if let Some(ref_path) = trimmed.strip_prefix("ref: ") {
        return Some(ref_path.to_string());
    }
    if trimmed.len() >= 7 {
        return Some(trimmed[..7].to_string());
    }
    Some(trimmed.to_string())
}

pub fn classify_service(
    process_name: Option<&str>,
    git: Option<&GitInfo>,
    docker_id: Option<&str>,
    ssh_tunnels: &[String],
    pid: Option<u32>,
) -> (ServiceKind, String) {
    let pname = process_name.unwrap_or("(other user / root)");
    if !ssh_tunnels.is_empty() {
        return (
            ServiceKind::SshTunnel,
            format!("ssh {}", ssh_tunnels.join(" ")),
        );
    }
    if let Some(cid) = docker_id {
        return (ServiceKind::Docker, format!("container:{cid} ({pname})"));
    }
    if pname == "docker-proxy" || pname.starts_with("containerd") || pname == "podman" {
        return (ServiceKind::Docker, pname.to_string());
    }
    if let Some(g) = git {
        return (
            ServiceKind::GitProject,
            format!("{} ({})", g.repo, g.branch),
        );
    }
    if pid.is_none()
        || matches!(
            pname,
            "systemd" | "sshd" | "avahi-daemon" | "dnsmasq" | "rpcbind"
        )
    {
        return (ServiceKind::System, pname.to_string());
    }
    (ServiceKind::App, pname.to_string())
}
