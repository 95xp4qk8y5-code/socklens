# socklens

[![CI](https://github.com/95xp4qk8y5-code/socklens/actions/workflows/ci.yml/badge.svg)](https://github.com/95xp4qk8y5-code/socklens/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/95xp4qk8y5-code/socklens)](https://github.com/95xp4qk8y5-code/socklens/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

**Panoramic local port, process, Git repository, Docker container, and SSH tunnel inspector — single Rust binary with instant CLI table + interactive TUI.**

![socklens terminal demo](./docs/demo.svg)

Stop squinting at raw `lsof` / `ss` / `netstat` walls of text to figure out what is occupying port `3000`, which Git branch spawned that forgotten dev server, or which ports are accidentally exposed on `0.0.0.0`.

## Key Features

- **Native Linux `/proc` Scanner (<5ms, zero external binaries)**: directly reads `/proc/net/{tcp,tcp6,udp,udp6}` and `/proc/<pid>` without shelling out to `ss` or `lsof` (with automatic `lsof` / `netstat` support on macOS and Windows).
- **Rich Developer Attribution**:
  - `[GIT]` Walks up from process `cwd` (supporting standard repos and Git worktrees) to display **`repo (branch)`**.
  - `[DOCKER]` Extracts Docker / containerd / Podman container IDs directly from cgroups.
  - `[SSH-TUN]` Parses `ssh` / `autossh` `-L`, `-R`, `-D` tunnel forwarding specs.
  - Automatic secret redaction for `--token`, `--password`, `API_KEY=...` in command lines.
- **Exposure Security Quick-Check**: tags every socket `[LOCAL]`, `[LAN]`, or `[EXPOSED]` (`0.0.0.0` / `::`), with `--exposed` filtering.
- **Active TCP / HTTP Health Probe**: `--probe` (or press `p` in TUI) checks live TCP RTT and HTTP status (`[UP] HTTP 200 (1.2ms)`).
- **Interactive `ratatui` TUI (`socklens tui` / `socklens -i`)**: live auto-refresh, fuzzy search (`/`), sort by Port/RSS/PID/Kind (`s`), exposed-only toggle (`e`), active health probe (`p`), and safe two-step confirmed SIGTERM (`x` then `y`).
- **Accessible & Scriptable**: explicit text badges everywhere (never color-only), respects `NO_COLOR`, and supports `--json`.

## Usage

```bash
# Instant panoramic table of listening TCP ports
socklens

# Launch interactive full-screen TUI
socklens tui

# Show only ports exposed on 0.0.0.0 / :: with live TCP/HTTP health probes
socklens --exposed --probe

# Inspect a specific port as JSON
socklens --port 3000 --probe --json

# Filter by category (git, docker, ssh, sys, app) and include UDP
socklens --kind git --udp
```

## Example Output

```text
socklens v0.1.0  Sockets: 6  Exposed(0.0.0.0/::): 2  Git Projects: 2

PROTO PORT    SCOPE      KIND       PID      RSS      CONTEXT                      HEALTH / BIND
--------------------------------------------------------------------------------------------------
tcp   3000    [LOCAL]    [GIT]      18421    142.3M   webapp (feat/auth)           [UP] HTTP 200 (1.1ms) @ 127.0.0.1
tcp   3773    [LOCAL]    [APP]      4102     218.5M   node                         [UP] HTTP 200 (0.8ms) @ 127.0.0.1
tcp   5432    [EXPOSED]  [DOCKER]   2910     64.2M    container:a1b2c3d4e5f6 (pg)  [UP] TCP OK (0.4ms) @ 0.0.0.0
tcp   8080    [LOCAL]    [SSH-TUN]  9344     7.8M     ssh -L 127.0.0.1:8080:...    [UP] HTTP 200 (14.2ms) @ 127.0.0.1
```

## Installation

```bash
# macOS (Apple Silicon) & Linux (x86_64) via Homebrew
brew install 95xp4qk8y5-code/tap/socklens

# Or install directly from GitHub with Cargo
cargo install --git https://github.com/95xp4qk8y5-code/socklens
```

Or download prebuilt single binaries (Linux x86_64, macOS Apple Silicon, Windows x86_64 + `SHA256SUMS.txt`) from [GitHub Releases](https://github.com/95xp4qk8y5-code/socklens/releases/latest):

```bash
# Linux (x86_64)
curl -fsSL https://github.com/95xp4qk8y5-code/socklens/releases/latest/download/socklens-v0.1.1-x86_64-unknown-linux-gnu.tar.gz | tar -xz
./socklens

# macOS (Apple Silicon)
curl -fsSL https://github.com/95xp4qk8y5-code/socklens/releases/latest/download/socklens-v0.1.1-aarch64-apple-darwin.tar.gz | tar -xz
./socklens
```

## Building from Source

```bash
cargo build --release
cargo test
```

## License

MIT — see [LICENSE](./LICENSE).
