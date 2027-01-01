# ANCHOR

[![CI](https://github.com/vantacorehq/anchor/actions/workflows/ci.yml/badge.svg)](https://github.com/vantacorehq/anchor/actions/workflows/ci.yml) ![Rust](https://img.shields.io/badge/Rust-2021-DEA584?logo=rust&logoColor=white) ![License: MIT](https://img.shields.io/badge/License-MIT-8A7BDA)

<p align="center">
  <img src="docs/architecture.svg" alt="Filesystem integrity workflow" width="100%">
</p>
File-integrity monitoring with versioned SHA-256 baselines and drift detection.

ANCHOR records a trusted filesystem state and compares later scans against it. It supports human-readable and JSON reports, polling watch mode, and webhook notifications. JSON change records include the optional content diff, hashes, and mode metadata.

## Workflow

```text
anchor init <root>   create trusted baseline
       |
anchor check <root>  compare current files
       |
       +-- clean  -> exit 0
       +-- drift  -> exit 1
       +-- error  -> exit 2
```

## Install

```bash
cargo install --path .
# or build from source
cargo build --release
./target/release/anchor --help
```

## Commands

```bash
anchor init /etc
anchor check /etc --diff
anchor status /etc
anchor check /etc --json
anchor watch /etc --diff --interval 500
anchor watch /etc --webhook http://127.0.0.1:9000/hook
anchor check /var/www --ignore '*.log' --ignore 'cache/'
```

Exit codes: `0` means clean, `1` means drift detected, and `2` means an operational error.

## Recorded metadata

For each regular file, ANCHOR records:

- SHA-256 content digest.
- File size and modification time.
- Unix mode bits where available.

Scanning is parallel across available CPUs. Symlinks are not followed. The versioned text baseline format is `ANCHOR3`; paths are hex-encoded so spaces and newlines round-trip safely. `ANCHOR1` and `ANCHOR2` remain readable.

## Ignore rules

Built-in exclusions include `.git`, `.anchor`, `target`, `node_modules`, `.DS_Store`, `Cargo.lock`, and `*.anchor`. The selected baseline file is also excluded when it is inside the monitored root, including custom baseline paths.

A monitored root can provide a `.anchorignore` file; see [`.anchorignore.example`](.anchorignore.example).

| Pattern | Behavior |
|---|---|
| `cache` | Any complete path component named `cache` |
| `nested/cache` | That relative directory and its descendants |
| `cache/` or `cache/**` | Directory named `cache` and descendants |
| `*.log` | Names ending in `.log` |
| `*suffix` | Names ending in the given suffix |

The matcher is intentionally deterministic; it is not a full `.gitignore` implementation. Negation, character classes, and single-character wildcards are not supported.

## Watch and notifications

Watch mode does not update the trusted baseline automatically. Review detected drift, then run `anchor init` explicitly only when the new state is intended to become trusted.

Webhook delivery supports plain HTTP only. HTTPS URLs are rejected; use a trusted local relay when encrypted delivery is required. File paths and root labels are sanitized before formatting so unusual filenames cannot inject additional alert lines or alter the notification's code formatting.

## Verification

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo bench --bench scan
```

CI checks formatting, Clippy, tests, and optimized tests on Ubuntu, Windows, and macOS. The Ubuntu job also runs a 1,000-file parallel scan/diff benchmark over 31 rounds and archives p50/p99 measurements. The benchmark uses deterministic local fixtures, not a production filesystem or network workload. The p99 is the maximum of 31 rounds and should be treated as a local tail estimate, not a production SLO percentile.

## License

MIT. Copyright 2026 vantacorehq.
