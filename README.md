<p align="center">
  <img src="banner.svg" alt="anchor" width="100%">
</p>

<p align="center">
  <b>File integrity monitor</b> — baseline · live watch · webhooks · JSON<br>
  SHA-256 in-tree · parallel scan · zero dependencies
</p>

<p align="center">
  <img src="https://img.shields.io/badge/rust-stable-orange?style=flat-square" alt="rust">
  <img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="license">
  <img src="https://img.shields.io/badge/deps-zero-brightgreen?style=flat-square" alt="deps">
</p>

---

## Why

Servers, containers, release trees, compliance packs — someone always asks *did this change?*  
**anchor** freezes a SHA-256 baseline and can sit as a daemon that prints (or webhooks) the moment anything moves.

## Install

```sh
cargo install --path .
# or
cargo build --release && ./target/release/anchor --help
```

## Commands

```sh
# Freeze a tree
anchor init /etc

# One-shot audit
anchor check /etc --diff

# Compact summary (CI-friendly)
anchor status /etc

# Machine-readable
anchor check /etc --json

# Live daemon
anchor watch /etc --diff --interval 500

# Discord / generic webhook
anchor watch /etc --webhook http://127.0.0.1:9000/hook

# Extra ignores (also reads `.anchorignore`)
anchor check /var/www --ignore '*.log' --ignore 'cache/'
```

### Flags

| Flag | Effect |
|------|--------|
| `--diff` | Hash / mode / content hints |
| `--json` | Structured report on stdout |
| `--quiet` / `-q` | Less stderr |
| `--ignore <pat>` | Extra ignore (repeatable) |
| `--webhook <url>` | POST JSON alert on drift over plain HTTP |
| `--interval <ms>` | Watch poll interval (default 1000) |

Exit codes: `0` clean · `1` drift · `2` error.

## Ignore rules

Defaults: `.git`, `.anchor`, `target`, `node_modules`, `.DS_Store`, `Cargo.lock`, `*.anchor`.

Put a `.anchorignore` in the monitored root (see `.anchorignore.example`).

Supported patterns are deliberately small and deterministic:

| Pattern | Meaning |
|---------|---------|
| `cache` | Any complete path component named `cache` |
| `nested/cache` | That relative directory path and everything below it |
| `cache/` or `cache/**` | A directory named `cache` and its descendants |
| `*.log` | File or directory names ending in `.log` |
| `*suffix` | Names ending in `suffix` |

Plain names match whole components, not arbitrary substrings. This is not a
full `.gitignore` parser: negation, character classes, and single-character
wildcards are not supported.

## What it tracks

- **SHA-256** of every regular file (FIPS 180-4, no OpenSSL)
- **Size**, **mtime**, **Unix mode** bits
- Symlinks are **not** followed
- Hashing is **parallel** across available CPUs

Webhook transport currently supports plain HTTP only. HTTPS URLs are rejected rather than sent without TLS; use a local trusted relay if encrypted delivery is required.

## Baseline format

Versioned text format `ANCHOR3`; paths are hex-encoded so spaces and newlines round-trip safely. `ANCHOR1` and `ANCHOR2` remain readable.

## CI

`.github/workflows/ci.yml` — fmt, clippy, test on Ubuntu / Windows / macOS, release binaries as artifacts.

## License

MIT · Copyright 2026 vantacorehq


Watch mode never updates the trusted baseline automatically. Review detected changes and explicitly run `anchor init` only when you intend to accept a new baseline.
