use crate::model::{BindScope, ServiceKind, SocketEntry};
use std::io::IsTerminal;

fn use_ansi(no_color: bool) -> bool {
    if no_color || std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    std::io::stdout().is_terminal()
}

fn paint(s: &str, code: &str, ansi: bool) -> String {
    if ansi {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

pub fn format_mem(rss_kb: Option<u64>) -> String {
    match rss_kb {
        None => "-".to_string(),
        Some(kb) if kb >= 1024 * 1024 => format!("{:.1}G", kb as f64 / (1024.0 * 1024.0)),
        Some(kb) if kb >= 1024 => format!("{:.1}M", kb as f64 / 1024.0),
        Some(kb) => format!("{kb}K"),
    }
}

pub fn render_table(entries: &[SocketEntry], no_color: bool) -> String {
    let ansi = use_ansi(no_color);
    let mut lines = Vec::new();

    let exposed_count = entries
        .iter()
        .filter(|e| e.scope == BindScope::ExposedAll)
        .count();
    let git_count = entries
        .iter()
        .filter(|e| e.kind == ServiceKind::GitProject)
        .count();

    lines.push(format!(
        "{} v{}  Sockets: {}  Exposed(0.0.0.0/::): {}  Git Projects: {}",
        paint("socklens", "1", ansi),
        env!("CARGO_PKG_VERSION"),
        entries.len(),
        exposed_count,
        git_count
    ));
    lines.push(String::new());

    if entries.is_empty() {
        lines.push("[INFO] No matching listening sockets found.".to_string());
        return lines.join("\n");
    }

    lines.push(format!(
        "{:<5} {:<7} {:<10} {:<10} {:<8} {:<8} {:<28} {}",
        "PROTO", "PORT", "SCOPE", "KIND", "PID", "RSS", "CONTEXT", "HEALTH / BIND"
    ));
    lines.push("-".repeat(98));

    for e in entries {
        let scope_txt = match e.scope {
            BindScope::ExposedAll => paint(e.scope.badge(), "1;33", ansi),
            BindScope::Interface => paint(e.scope.badge(), "36", ansi),
            BindScope::Loopback => paint(e.scope.badge(), "32", ansi),
        };
        let kind_txt = match e.kind {
            ServiceKind::GitProject => paint(e.kind.badge(), "1;36", ansi),
            ServiceKind::Docker => paint(e.kind.badge(), "1;34", ansi),
            ServiceKind::SshTunnel => paint(e.kind.badge(), "1;35", ansi),
            ServiceKind::System => paint(e.kind.badge(), "2", ansi),
            ServiceKind::App => e.kind.badge().to_string(),
        };
        let pid_str = e
            .pid
            .map(|p| p.to_string())
            .unwrap_or_else(|| "-".to_string());
        let rss_str = format_mem(e.rss_kb);
        let ctx = truncate(&e.context_label, 27);
        let right = match &e.probe {
            Some(p) => {
                let tag = if p.ok { "[UP]" } else { "[DOWN]" };
                format!(
                    "{tag} {} ({:.1}ms) @ {}",
                    p.summary, p.latency_ms, e.local_ip
                )
            }
            None => e.local_ip.clone(),
        };

        // Pad visually accounting for ANSI codes using raw badge widths
        let scope_pad = 10usize.saturating_sub(e.scope.badge().len());
        let kind_pad = 10usize.saturating_sub(e.kind.badge().len());

        lines.push(format!(
            "{:<5} {:<7} {}{} {}{} {:<8} {:<8} {:<28} {}",
            e.proto.as_str(),
            e.port,
            scope_txt,
            " ".repeat(scope_pad),
            kind_txt,
            " ".repeat(kind_pad),
            pid_str,
            rss_str,
            ctx,
            right
        ));
    }

    lines.join("\n")
}

fn truncate(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = chars[..max_chars.saturating_sub(3)].iter().collect();
        out.push_str("...");
        out
    }
}
