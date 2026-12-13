# Contributing to socklens

Thank you for your interest in contributing to `socklens`!

## Development Setup

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Pull Request Guidelines

- Preserve zero-external-binary native `/proc` scanning on Linux while keeping macOS and Windows builds clean (`#[cfg(target_os = ...)]`).
- Never print unredacted secrets from process command lines.
- Keep all status badges accessible via explicit text labels (`[LOCAL]`, `[LAN]`, `[EXPOSED]`, `[GIT]`, `[DOCKER]`, `[SSH-TUN]`).
