<p align="center">
  <img src="banner.svg" alt="ANCHOR — file integrity monitoring" width="100%">
</p>

# ANCHOR

**A file-integrity monitor with a versioned SHA-256 baseline, parallel scanning, and live drift detection.**

ANCHOR records a trusted filesystem state and compares later scans against it. It can produce human-readable or JSON reports, run as a polling watcher, and send change notifications to a webhook.

## Workflow

```text
anchor init <root>       create trusted baseline
        │
        ▼
anchor check <root>      scan and compare
        │
        ├── clean ───────► exit 0
        ├── drift ───────► exit 1
        └── error ───────► exit 2

anchor watch <root>      repeat scan and report changes
```

## Install

```sh
cargo install --path .
# or
cargo build --release
./target/release/anchor --help
```

## Commands

```sh
anchor init /etc
anchor check /etc --diff
anchor status /etc
anchor check /etc --json
anchor watch /etc --diff --interval 500
anchor watch /etc --webhook http://127.0.0.1:9000/hook
anchor check /var/www --ignore '*.log' --ignore 'cache/'
```

Exit codes: 0 = clean, 1 = drift detected, 2 = operational error.

## What is measured

For each regular file, ANCHOR records:

- SHA-256 content digest (FIPS 180-4 implementation in-tree).
- File size and modification time.
- Unix mode bits where available.

Scanning is parallel across available CPUs. Symlinks are not followed. The versioned text baseline format is `ANCHOR3`; paths are hex-encoded so spaces and newlines round-trip safely. `ANCHOR1` and `ANCHOR2` remain readable.

## Ignore rules

Built-in exclusions include `.git`, `.anchor`, `target`, `node_modules`, `.DS_Store`, `Cargo.lock`, and `*.anchor`. The selected baseline file is also excluded when it is inside the monitored root, including custom baseline paths. A monitored root can provide a `.anchorignore` file; see [`.anchorignore.example`](.anchorignore.example).

Supported patterns are intentionally deterministic:

| Pattern | Behavior |
|---|---|
| `cache` | Any complete path component named cache |
| `nested/cache` | That relative directory and its descendants |
| `cache/` or `cache/**` | Directory named cache and descendants |
| `*.log` | Names ending in .log |
| `*suffix` | Names ending in suffix |

This is not a full `.gitignore` parser. Negation, character classes, and single-character wildcards are not supported.

## Watch and notifications

Watch mode never changes the trusted baseline automatically. Review detected drift, then explicitly run `anchor init` only when the new state is intended to become trusted.

Webhook delivery currently supports plain HTTP only. HTTPS URLs are rejected rather than sent without TLS; use a trusted local relay when encrypted delivery is required.

## Verification

`.github/workflows/ci.yml` runs formatting, Clippy, and tests on Ubuntu, Windows, and macOS, and publishes release binaries as workflow artifacts.

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

MIT. Copyright 2026 vantacorehq.
