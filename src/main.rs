use clap::{Parser, Subcommand, ValueEnum};
use socklens::model::{BindScope, ServiceKind, SocketEntry};
use socklens::probe::probe_socket;
use socklens::render::render_table;
use socklens::scan::scan_sockets;
use socklens::tui::run_tui;
use std::process::ExitCode;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum KindFilter {
    Git,
    Docker,
    Ssh,
    Sys,
    App,
}

impl KindFilter {
    fn matches(self, kind: ServiceKind) -> bool {
        matches!(
            (self, kind),
            (KindFilter::Git, ServiceKind::GitProject)
                | (KindFilter::Docker, ServiceKind::Docker)
                | (KindFilter::Ssh, ServiceKind::SshTunnel)
                | (KindFilter::Sys, ServiceKind::System)
                | (KindFilter::App, ServiceKind::App)
        )
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Launch interactive full-screen TUI dashboard
    Tui {
        /// Include UDP bound sockets
        #[arg(long)]
        udp: bool,
    },
}

#[derive(Debug, Parser)]
#[command(
    name = "socklens",
    version,
    about = "Panoramic local port, process, Git repo, Docker container, and SSH tunnel inspector"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Launch interactive TUI mode (shorthand for `socklens tui`)
    #[arg(short = 'i', long)]
    tui: bool,

    /// Filter to a specific listening port
    #[arg(short = 'p', long)]
    port: Option<u16>,

    /// Filter by service category
    #[arg(short = 'k', long, value_enum)]
    kind: Option<KindFilter>,

    /// Only show sockets exposed on all interfaces (0.0.0.0 / ::)
    #[arg(short = 'e', long)]
    exposed: bool,

    /// Include UDP bound sockets
    #[arg(short = 'u', long)]
    udp: bool,

    /// Actively run TCP/HTTP health probes on matching sockets
    #[arg(long)]
    probe: bool,

    /// Probe timeout in milliseconds
    #[arg(long, default_value_t = 600)]
    timeout_ms: u64,

    /// Output machine-readable JSON
    #[arg(long)]
    json: bool,

    /// Disable ANSI terminal colors
    #[arg(long)]
    no_color: bool,
}

fn filter_entries(entries: Vec<SocketEntry>, cli: &Cli) -> Vec<SocketEntry> {
    entries
        .into_iter()
        .filter(|e| {
            if let Some(p) = cli.port {
                if e.port != p {
                    return false;
                }
            }
            if let Some(kf) = cli.kind {
                if !kf.matches(e.kind) {
                    return false;
                }
            }
            !(cli.exposed && e.scope != BindScope::ExposedAll)
        })
        .collect()
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    if let Some(Commands::Tui { udp }) = cli.command {
        return match run_tui(udp) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("[ERROR] TUI failed: {err}");
                ExitCode::from(1)
            }
        };
    }

    if cli.tui {
        return match run_tui(cli.udp) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("[ERROR] TUI failed: {err}");
                ExitCode::from(1)
            }
        };
    }

    let entries = match scan_sockets(cli.udp) {
        Ok(e) => e,
        Err(err) => {
            eprintln!("[ERROR] Failed scanning sockets: {err}");
            return ExitCode::from(1);
        }
    };

    let mut filtered = filter_entries(entries, &cli);
    if cli.probe {
        for e in &mut filtered {
            e.probe = Some(probe_socket(e, cli.timeout_ms));
        }
    }

    if cli.json {
        println!("{}", serde_json::to_string_pretty(&filtered).unwrap());
    } else {
        println!("{}", render_table(&filtered, cli.no_color));
    }

    ExitCode::SUCCESS
}
