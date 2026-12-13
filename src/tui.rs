use crate::model::{BindScope, ServiceKind, SocketEntry};
use crate::probe::probe_socket;
use crate::render::format_mem;
use crate::scan::scan_sockets;
use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use crossterm::ExecutableCommand;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Wrap};
use ratatui::Terminal;
use std::io::stdout;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SortBy {
    Port,
    RssDesc,
    Pid,
    Kind,
}

impl SortBy {
    fn next(self) -> Self {
        match self {
            SortBy::Port => SortBy::RssDesc,
            SortBy::RssDesc => SortBy::Pid,
            SortBy::Pid => SortBy::Kind,
            SortBy::Kind => SortBy::Port,
        }
    }

    fn label(self) -> &'static str {
        match self {
            SortBy::Port => "Port",
            SortBy::RssDesc => "RSS (desc)",
            SortBy::Pid => "PID",
            SortBy::Kind => "Kind",
        }
    }
}

struct AppState {
    entries: Vec<SocketEntry>,
    include_udp: bool,
    filter: String,
    searching: bool,
    exposed_only: bool,
    sort_by: SortBy,
    table_state: TableState,
    status_msg: String,
    confirm_stop_pid: Option<u32>,
    last_refresh: Instant,
}

impl AppState {
    fn new(include_udp: bool) -> Result<Self> {
        let mut s = Self {
            entries: Vec::new(),
            include_udp,
            filter: String::new(),
            searching: false,
            exposed_only: false,
            sort_by: SortBy::Port,
            table_state: TableState::default(),
            status_msg: "Ready. Keys: [/] filter  [s] sort  [e] exposed-only  [p] probe  [r] refresh  [x] stop  [q] quit".to_string(),
            confirm_stop_pid: None,
            last_refresh: Instant::now(),
        };
        s.refresh()?;
        Ok(s)
    }

    fn refresh(&mut self) -> Result<()> {
        self.entries = scan_sockets(self.include_udp)?;
        self.apply_sort();
        self.last_refresh = Instant::now();
        let len = self.filtered_indices().len();
        if len == 0 {
            self.table_state.select(None);
        } else {
            let cur = self.table_state.selected().unwrap_or(0).min(len - 1);
            self.table_state.select(Some(cur));
        }
        Ok(())
    }

    fn apply_sort(&mut self) {
        match self.sort_by {
            SortBy::Port => self
                .entries
                .sort_by(|a, b| a.port.cmp(&b.port).then_with(|| a.proto.cmp(&b.proto))),
            SortBy::RssDesc => self.entries.sort_by(|a, b| {
                b.rss_kb
                    .unwrap_or(0)
                    .cmp(&a.rss_kb.unwrap_or(0))
                    .then_with(|| a.port.cmp(&b.port))
            }),
            SortBy::Pid => self.entries.sort_by(|a, b| {
                a.pid
                    .unwrap_or(u32::MAX)
                    .cmp(&b.pid.unwrap_or(u32::MAX))
                    .then_with(|| a.port.cmp(&b.port))
            }),
            SortBy::Kind => self
                .entries
                .sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.port.cmp(&b.port))),
        }
    }

    fn filtered_indices(&self) -> Vec<usize> {
        let q = self.filter.to_ascii_lowercase();
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                if self.exposed_only && e.scope != BindScope::ExposedAll {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                e.port.to_string().contains(&q)
                    || e.context_label.to_ascii_lowercase().contains(&q)
                    || e.local_ip.to_ascii_lowercase().contains(&q)
                    || e.cmdline
                        .as_deref()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .contains(&q)
                    || e.kind.badge().to_ascii_lowercase().contains(&q)
            })
            .map(|(i, _)| i)
            .collect()
    }

    fn selected_entry_idx(&self) -> Option<usize> {
        let indices = self.filtered_indices();
        self.table_state
            .selected()
            .and_then(|pos| indices.get(pos).copied())
    }

    fn move_selection(&mut self, delta: isize) {
        let len = self.filtered_indices().len();
        if len == 0 {
            self.table_state.select(None);
            return;
        }
        let cur = self.table_state.selected().unwrap_or(0) as isize;
        let next = (cur + delta).clamp(0, (len - 1) as isize) as usize;
        self.table_state.select(Some(next));
    }
}

#[cfg(unix)]
fn send_sigterm(pid: u32) -> Result<()> {
    let status = std::process::Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(anyhow::anyhow!("kill -TERM {pid} exited with {status}"))
    }
}

#[cfg(not(unix))]
fn send_sigterm(pid: u32) -> Result<()> {
    let status = std::process::Command::new("taskkill")
        .args(["/PID", &pid.to_string()])
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(anyhow::anyhow!("taskkill /PID {pid} exited with {status}"))
    }
}

pub fn run_tui(include_udp: bool) -> Result<()> {
    let mut app = AppState::new(include_udp)?;
    enable_raw_mode()?;
    stdout().execute(EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout());
    let mut terminal = Terminal::new(backend)?;

    let res = tui_loop(&mut terminal, &mut app);

    disable_raw_mode()?;
    stdout().execute(LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    res
}

fn tui_loop(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    app: &mut AppState,
) -> Result<()> {
    loop {
        if app.last_refresh.elapsed() >= Duration::from_secs(3) && app.confirm_stop_pid.is_none() {
            let _ = app.refresh();
        }

        terminal.draw(|frame| {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),
                    Constraint::Min(8),
                    Constraint::Length(7),
                    Constraint::Length(2),
                ])
                .split(frame.area());

            let indices = app.filtered_indices();
            let exposed_count = app
                .entries
                .iter()
                .filter(|e| e.scope == BindScope::ExposedAll)
                .count();
            let header_text = format!(
                "socklens v{}  |  Showing {}/{} sockets  |  Exposed: {}  |  Sort: {}  |  Exposed-Only: {}  |  Filter: {}",
                env!("CARGO_PKG_VERSION"),
                indices.len(),
                app.entries.len(),
                exposed_count,
                app.sort_by.label(),
                if app.exposed_only { "ON" } else { "OFF" },
                if app.searching {
                    format!("{}_", app.filter)
                } else if app.filter.is_empty() {
                    "(none)".to_string()
                } else {
                    app.filter.clone()
                }
            );
            let header = Paragraph::new(header_text)
                .block(Block::default().borders(Borders::ALL).title("Overview"));
            frame.render_widget(header, chunks[0]);

            let rows: Vec<Row> = indices
                .iter()
                .map(|&idx| {
                    let e = &app.entries[idx];
                    let health = match &e.probe {
                        Some(p) => {
                            let tag = if p.ok { "[UP]" } else { "[DOWN]" };
                            format!("{tag} {} ({:.1}ms)", p.summary, p.latency_ms)
                        }
                        None => e.local_ip.clone(),
                    };
                    let row_style = match e.kind {
                        ServiceKind::GitProject => Style::default().fg(Color::Cyan),
                        ServiceKind::Docker => Style::default().fg(Color::Blue),
                        ServiceKind::SshTunnel => Style::default().fg(Color::Magenta),
                        ServiceKind::System => Style::default().fg(Color::DarkGray),
                        ServiceKind::App => Style::default(),
                    };
                    Row::new(vec![
                        Cell::from(e.proto.as_str()),
                        Cell::from(e.port.to_string()),
                        Cell::from(e.scope.badge()),
                        Cell::from(e.kind.badge()),
                        Cell::from(e.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into())),
                        Cell::from(format_mem(e.rss_kb)),
                        Cell::from(e.context_label.clone()),
                        Cell::from(health),
                    ])
                    .style(row_style)
                })
                .collect();

            let table = Table::new(
                rows,
                [
                    Constraint::Length(6),
                    Constraint::Length(7),
                    Constraint::Length(10),
                    Constraint::Length(10),
                    Constraint::Length(8),
                    Constraint::Length(8),
                    Constraint::Percentage(30),
                    Constraint::Percentage(25),
                ],
            )
            .header(
                Row::new(["PROTO", "PORT", "SCOPE", "KIND", "PID", "RSS", "CONTEXT", "HEALTH / BIND"])
                    .style(Style::default().add_modifier(Modifier::BOLD)),
            )
            .block(Block::default().borders(Borders::ALL).title("Listening Sockets"))
            .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED));

            frame.render_stateful_widget(table, chunks[1], &mut app.table_state);

            let detail_text = match app.selected_entry_idx() {
                Some(idx) => {
                    let e = &app.entries[idx];
                    let mut lines = vec![
                        format!(
                            "Bind: {}:{} {}  |  Kind: {}  |  PID: {}  |  RSS: {}",
                            e.local_ip,
                            e.port,
                            e.scope.badge(),
                            e.kind.badge(),
                            e.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
                            format_mem(e.rss_kb)
                        ),
                        format!("Command: {}", e.cmdline.as_deref().unwrap_or("(unavailable — run as owner/root)")),
                    ];
                    if let Some(cwd) = &e.cwd {
                        lines.push(format!("CWD:     {cwd}"));
                    }
                    if let Some(git) = &e.git {
                        lines.push(format!("Git:     {} @ {} ({})", git.repo, git.branch, git.root));
                    }
                    if !e.ssh_tunnels.is_empty() {
                        lines.push(format!("Tunnels: {}", e.ssh_tunnels.join(", ")));
                    }
                    if let Some(cid) = &e.docker_id {
                        lines.push(format!("Docker:  container {cid}"));
                    }
                    lines.join("\n")
                }
                None => "No socket selected.".to_string(),
            };
            let detail = Paragraph::new(detail_text)
                .wrap(Wrap { trim: true })
                .block(Block::default().borders(Borders::ALL).title("Inspector"));
            frame.render_widget(detail, chunks[2]);

            let footer_text = if let Some(pid) = app.confirm_stop_pid {
                format!("[CONFIRM] Send SIGTERM to PID {pid}? Press [y] to confirm or any other key to cancel.")
            } else {
                app.status_msg.clone()
            };
            let footer = Paragraph::new(footer_text);
            frame.render_widget(footer, chunks[3]);
        })?;

        if event::poll(Duration::from_millis(200))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                if let Some(pid) = app.confirm_stop_pid.take() {
                    if matches!(key.code, KeyCode::Char('y') | KeyCode::Char('Y')) {
                        match send_sigterm(pid) {
                            Ok(()) => {
                                app.status_msg = format!("[OK] Sent SIGTERM to PID {pid}.");
                                let _ = app.refresh();
                            }
                            Err(err) => {
                                app.status_msg = format!("[FAIL] Could not stop PID {pid}: {err}");
                            }
                        }
                    } else {
                        app.status_msg = format!("[INFO] Cancelled stopping PID {pid}.");
                    }
                    continue;
                }

                if app.searching {
                    match key.code {
                        KeyCode::Esc | KeyCode::Enter => {
                            app.searching = false;
                        }
                        KeyCode::Backspace => {
                            app.filter.pop();
                            app.table_state.select(Some(0));
                        }
                        KeyCode::Char(c) => {
                            app.filter.push(c);
                            app.table_state.select(Some(0));
                        }
                        _ => {}
                    }
                    continue;
                }

                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => return Ok(()),
                    KeyCode::Down | KeyCode::Char('j') => app.move_selection(1),
                    KeyCode::Up | KeyCode::Char('k') => app.move_selection(-1),
                    KeyCode::Char('/') => app.searching = true,
                    KeyCode::Char('e') => {
                        app.exposed_only = !app.exposed_only;
                        app.table_state.select(Some(0));
                    }
                    KeyCode::Char('s') => {
                        app.sort_by = app.sort_by.next();
                        app.apply_sort();
                    }
                    KeyCode::Char('r') => {
                        let _ = app.refresh();
                        app.status_msg = "[OK] Refreshed socket table.".to_string();
                    }
                    KeyCode::Char('p') => {
                        if let Some(idx) = app.selected_entry_idx() {
                            let st = probe_socket(&app.entries[idx], 800);
                            let port = app.entries[idx].port;
                            app.status_msg = format!(
                                "[{}] Port {} probe: {} ({:.1}ms)",
                                if st.ok { "UP" } else { "DOWN" },
                                port,
                                st.summary,
                                st.latency_ms
                            );
                            app.entries[idx].probe = Some(st);
                        }
                    }
                    KeyCode::Char('x') => {
                        if let Some(idx) = app.selected_entry_idx() {
                            if let Some(pid) = app.entries[idx].pid {
                                app.confirm_stop_pid = Some(pid);
                            } else {
                                app.status_msg =
                                    "[WARN] PID unavailable (process owned by another user)."
                                        .to_string();
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}
