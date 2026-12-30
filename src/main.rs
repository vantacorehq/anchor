//! anchor — file integrity monitor CLI.

use anchor::{
    diff, hash_path, load_baseline, post_webhook, save_baseline, scan, webhook_payload, IgnoreList,
    Report,
};
use std::env;
use std::path::{Path, PathBuf};
use std::process;
use std::thread;
use std::time::Duration;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        process::exit(1);
    }
    match args[0].as_str() {
        "init" | "baseline" => cmd_init(&args[1..]),
        "check" => cmd_check(&args[1..]),
        "watch" => cmd_watch(&args[1..]),
        "status" => cmd_status(&args[1..]),
        "hash" => cmd_hash(&args[1..]),
        "-h" | "--help" | "help" => usage(),
        other => {
            eprintln!("unknown command: {}", other);
            usage();
            process::exit(1);
        }
    }
}

struct Flags {
    root: PathBuf,
    baseline: PathBuf,
    webhook: Option<String>,
    show_diff: bool,
    json: bool,
    quiet: bool,
    interval_ms: u64,
    extra_ignores: Vec<String>,
}

fn parse_flags(args: &[String], defaults_root: &str, defaults_base: &str) -> Result<Flags, String> {
    let mut root = PathBuf::from(defaults_root);
    let mut baseline = PathBuf::from(defaults_base);
    let mut webhook = None;
    let mut show_diff = false;
    let mut json = false;
    let mut quiet = false;
    let mut interval_ms = 1000u64;
    let mut extra_ignores = Vec::new();
    let mut positional = Vec::new();
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--webhook" => {
                let value = args.get(i + 1).ok_or("--webhook requires a URL")?;
                if value.trim().is_empty() {
                    return Err("--webhook URL must not be empty".into());
                }
                webhook = Some(value.clone());
                i += 1;
            }
            "--ignore" => {
                let value = args.get(i + 1).ok_or("--ignore requires a pattern")?;
                if value.trim().is_empty() {
                    return Err("--ignore pattern must not be empty".into());
                }
                extra_ignores.push(value.clone());
                i += 1;
            }
            "--diff" => show_diff = true,
            "--json" => json = true,
            "--quiet" | "-q" => quiet = true,
            "--interval" => {
                let value = args.get(i + 1).ok_or("--interval requires milliseconds")?;
                interval_ms = value
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --interval value: {value}"))?;
                if interval_ms == 0 {
                    return Err("--interval must be greater than zero".into());
                }
                i += 1;
            }
            "-h" | "--help" => {
                usage();
                process::exit(0);
            }
            value if value.starts_with('-') => {
                return Err(format!("unknown flag: {value}"));
            }
            value => positional.push(value.to_string()),
        }
        i += 1;
    }

    if positional.len() > 2 {
        return Err("expected at most two positional arguments: [dir] [baseline]".into());
    }
    if let Some(value) = positional.first() {
        root = PathBuf::from(value);
    }
    if let Some(value) = positional.get(1) {
        baseline = PathBuf::from(value);
    }

    Ok(Flags {
        root,
        baseline,
        webhook,
        show_diff,
        json,
        quiet,
        interval_ms,
        extra_ignores,
    })
}

fn build_ignores(f: &Flags) -> std::io::Result<IgnoreList> {
    let mut ig = IgnoreList::try_for_root(&f.root)?;

    // A custom baseline inside the monitored tree is tool state, not drift.
    // Resolve its parent so relative CLI paths and symlinked parent paths are
    // compared against the same canonical scan root.
    let root = std::fs::canonicalize(&f.root)?;
    let baseline = if f.baseline.is_absolute() {
        f.baseline.clone()
    } else {
        std::env::current_dir()?.join(&f.baseline)
    };
    if let Some(name) = baseline.file_name() {
        let parent = baseline.parent().unwrap_or_else(|| Path::new("."));
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(parent) = std::fs::canonicalize(parent) {
            let target = parent.join(name);
            if let Ok(relative) = target.strip_prefix(&root) {
                let relative = relative.to_str().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "baseline path is not valid UTF-8",
                    )
                })?;
                ig.add(&relative.replace('\\', "/"));
            }
        }
    }

    for p in &f.extra_ignores {
        ig.add(p);
    }
    Ok(ig)
}

fn ensure_baseline_parent(path: &Path) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|directory| !directory.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
}

fn load_ignores(f: &Flags) -> IgnoreList {
    build_ignores(f).unwrap_or_else(|error| {
        eprintln!("ignore configuration failed: {error}");
        process::exit(2);
    })
}

fn cmd_init(args: &[String]) {
    let f = parse_flags(args, ".", ".anchor/baseline").unwrap_or_else(|error| {
        eprintln!("{error}");
        usage();
        process::exit(1);
    });
    let ignores = load_ignores(&f);
    if !f.quiet {
        eprintln!("scanning {} …", f.root.display());
    }
    match scan(&f.root, &ignores) {
        Ok(base) => {
            if let Err(error) = ensure_baseline_parent(&f.baseline) {
                eprintln!("create baseline directory failed: {error}");
                process::exit(2);
            }
            if let Err(e) = save_baseline(&base, &f.baseline) {
                eprintln!("write failed: {}", e);
                process::exit(2);
            }
            println!(
                "baseline: {} files → {}",
                base.entries.len(),
                f.baseline.display()
            );
        }
        Err(e) => {
            eprintln!("scan failed: {}", e);
            process::exit(2);
        }
    }
}

fn cmd_check(args: &[String]) {
    let f = parse_flags(args, ".", ".anchor/baseline").unwrap_or_else(|error| {
        eprintln!("{error}");
        usage();
        process::exit(1);
    });
    let ignores = load_ignores(&f);
    let baseline = match load_baseline(&f.baseline) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("load baseline: {}", e);
            process::exit(2);
        }
    };
    if !f.quiet {
        eprintln!(
            "checking {} against {} …",
            f.root.display(),
            f.baseline.display()
        );
    }
    let live = match scan(&f.root, &ignores) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("scan failed: {}", e);
            process::exit(2);
        }
    };
    let report = diff(&baseline, &live, &f.root, f.show_diff);
    emit_report(&report, &f);
    maybe_webhook(&report, &f);
    process::exit(if report.is_clean() { 0 } else { 1 });
}

fn cmd_status(args: &[String]) {
    let f = parse_flags(args, ".", ".anchor/baseline").unwrap_or_else(|error| {
        eprintln!("{error}");
        usage();
        process::exit(1);
    });
    let ignores = load_ignores(&f);
    let baseline = match load_baseline(&f.baseline) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("load baseline: {}", e);
            process::exit(2);
        }
    };
    let live = match scan(&f.root, &ignores) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("scan failed: {}", e);
            process::exit(2);
        }
    };
    let report = diff(&baseline, &live, &f.root, false);
    if f.json {
        print!("{}", report.to_json(&f.root.display().to_string()));
    } else {
        let added = report
            .changes
            .iter()
            .filter(|c| c.kind == anchor::ChangeKind::Added)
            .count();
        let removed = report
            .changes
            .iter()
            .filter(|c| c.kind == anchor::ChangeKind::Removed)
            .count();
        let modified = report
            .changes
            .iter()
            .filter(|c| {
                matches!(
                    c.kind,
                    anchor::ChangeKind::Modified | anchor::ChangeKind::ModeChanged
                )
            })
            .count();
        println!(
            "root={} baseline={} files={} unchanged={} +{} ~{} -{} {}",
            f.root.display(),
            f.baseline.display(),
            baseline.entries.len(),
            report.unchanged,
            added,
            modified,
            removed,
            if report.is_clean() { "OK" } else { "DRIFT" }
        );
    }
    process::exit(if report.is_clean() { 0 } else { 1 });
}

fn cmd_watch(args: &[String]) {
    let f = parse_flags(args, ".", ".anchor/baseline").unwrap_or_else(|error| {
        eprintln!("{error}");
        usage();
        process::exit(1);
    });
    let ignores = load_ignores(&f);
    let baseline = match load_baseline(&f.baseline) {
        Ok(b) => b,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if !f.quiet {
                eprintln!("no baseline — creating {}", f.baseline.display());
            }
            let b = scan(&f.root, &ignores).unwrap_or_else(|error| {
                eprintln!("scan failed: {error}");
                process::exit(2);
            });
            if let Some(parent) = f.baseline.parent() {
                if let Err(error) = std::fs::create_dir_all(parent) {
                    eprintln!("create baseline directory failed: {error}");
                    process::exit(2);
                }
            }
            if let Err(error) = save_baseline(&b, &f.baseline) {
                eprintln!("write baseline failed: {error}");
                process::exit(2);
            }
            b
        }
        Err(error) => {
            eprintln!("load baseline failed: {error}");
            process::exit(2);
        }
    };

    if !f.quiet {
        eprintln!(
            "watching {} every {}ms ({} files)",
            f.root.display(),
            f.interval_ms,
            baseline.entries.len()
        );
        if let Some(ref url) = f.webhook {
            eprintln!("webhook: {}", url);
        }
        eprintln!("press Ctrl+C to stop\n");
    }

    // Keep incident presentation and webhook delivery state separately:
    // a failed delivery must be retried without repeating the console alert.
    let mut last_alert_signature: Option<String> = None;
    let mut last_webhook_signature: Option<String> = None;
    loop {
        thread::sleep(Duration::from_millis(f.interval_ms));
        let live = match scan(&f.root, &ignores) {
            Ok(b) => b,
            Err(error) => {
                eprintln!("scan error: {error}");
                continue;
            }
        };
        let report = diff(&baseline, &live, &f.root, f.show_diff);
        if report.is_clean() {
            let recovered = last_alert_signature.take().is_some();
            last_webhook_signature = None;
            if recovered && !f.quiet && !f.json {
                println!("[{}] RECOVERED — integrity matches baseline", stamp());
            }
            continue;
        }

        let signature = report_signature(&report);
        let is_new_incident = last_alert_signature.as_deref() != Some(signature.as_str());
        if is_new_incident {
            last_alert_signature = Some(signature.clone());
            if f.json {
                println!("{}", report.to_json(&f.root.display().to_string()));
            } else {
                for change in &report.changes {
                    print!("[{}] {} {}", stamp(), change.kind.marker(), change.path);
                    if f.show_diff {
                        if let (Some(old), Some(new)) = (&change.old_hash, &change.new_hash) {
                            print!(
                                "  {}→{}",
                                &old[..12.min(old.len())],
                                &new[..12.min(new.len())]
                            );
                        }
                        if let (Some(old_mode), Some(new_mode)) = (change.old_mode, change.new_mode)
                        {
                            if old_mode != new_mode {
                                print!("  mode {:o}→{:o}", old_mode, new_mode);
                            }
                        }
                    }
                    println!();
                }
            }
        }

        // Retry failed deliveries on subsequent scans, but never resend an
        // incident after the webhook has acknowledged it successfully.
        if f.webhook.is_some()
            && last_webhook_signature.as_deref() != Some(signature.as_str())
            && maybe_webhook(&report, &f)
        {
            last_webhook_signature = Some(signature);
        }
        // The baseline is a trust anchor: watch mode never silently accepts drift.
    }
}

fn emit_report(report: &Report, f: &Flags) {
    if f.json {
        print!("{}", report.to_json(&f.root.display().to_string()));
        return;
    }
    print_report(report, f.show_diff);
    if report.is_clean() {
        println!("ok — {} files unchanged", report.unchanged);
    } else {
        println!(
            "FAIL — {} issue(s), {} unchanged",
            report.total_issues(),
            report.unchanged
        );
    }
}

fn maybe_webhook(report: &Report, f: &Flags) -> bool {
    if report.is_clean() {
        return false;
    }
    if let Some(ref url) = f.webhook {
        let body = webhook_payload(report, &f.root.display().to_string());
        if let Err(e) = post_webhook(url, &body) {
            eprintln!("webhook failed: {}", e);
            false
        } else {
            if !f.quiet {
                eprintln!("webhook sent → {}", url);
            }
            true
        }
    } else {
        false
    }
}

// Stable incident identity: repeated scans of the same drift do not
// generate duplicate webhook deliveries. Any changed path, kind, hash, or
// permission mode creates a new incident state.
fn report_signature(report: &Report) -> String {
    let mut signature = String::new();
    for change in &report.changes {
        use std::fmt::Write as _;
        let _ = writeln!(
            signature,
            "{:?}\0{}\0{}\0{}\0{:?}\0{:?}",
            change.kind,
            change.path,
            change.old_hash.as_deref().unwrap_or(""),
            change.new_hash.as_deref().unwrap_or(""),
            change.old_mode,
            change.new_mode
        );
    }
    signature
}

fn stamp() -> String {
    use std::time::SystemTime;
    let secs = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let s = secs % 86400;
    format!("{:02}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60)
}

fn cmd_hash(args: &[String]) {
    let path = match args.first() {
        Some(p) => p.as_str(),
        None => {
            eprintln!("usage: anchor hash <file>");
            process::exit(1);
        }
    };
    match hash_path(Path::new(path)) {
        Ok(e) => println!("{}", e.hex_hash()),
        Err(e) => {
            eprintln!("{}", e);
            process::exit(2);
        }
    }
}

fn print_report(r: &Report, show_diff: bool) {
    for c in &r.changes {
        println!("  {} {}", c.kind.marker(), c.path);
        if show_diff {
            if let (Some(o), Some(n)) = (&c.old_hash, &c.new_hash) {
                println!(
                    "      hash {} → {}",
                    &o[..12.min(o.len())],
                    &n[..12.min(n.len())]
                );
            }
            if let (Some(om), Some(nm)) = (c.old_mode, c.new_mode) {
                if om != nm {
                    println!("      mode {:o} → {:o}", om, nm);
                }
            }
            if let Some(ref d) = c.content_diff {
                for line in d.lines() {
                    println!("      {}", line);
                }
            }
        }
    }
}

fn usage() {
    eprintln!(
        "\x1b[1manchor\x1b[0m — file integrity monitor\n\n\
         \x1b[1mUsage:\x1b[0m\n\
           anchor init   [dir] [baseline]   create baseline\n\
           anchor check  [dir] [baseline]   compare tree to baseline\n\
           anchor status [dir] [baseline]   one-line summary\n\
           anchor watch  [dir] [baseline]   live poll daemon\n\
           anchor hash   <file>             print SHA-256\n\n\
         \x1b[1mFlags:\x1b[0m\n\
           --diff              hash / mode / content hints\n\
           --json              machine-readable report\n\
           --quiet / -q        less stderr chatter\n\
           --ignore <pat>      extra ignore (also reads .anchorignore)\n\
           --webhook <url>     POST JSON alert on drift\n\
           --interval <ms>     watch poll interval (default 1000)\n\n\
         Exit: 0 clean · 1 drift · 2 error\n\
         Zero dependencies. Pure Rust."
    );
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_string()).collect()
    }

    #[test]
    fn watch_incident_signature_changes_only_when_drift_changes() {
        use anchor::{Change, ChangeKind};

        let make_report = |new_hash: &str| Report {
            changes: vec![Change {
                path: "config.toml".into(),
                kind: ChangeKind::Modified,
                content_diff: None,
                old_hash: Some("old".into()),
                new_hash: Some(new_hash.into()),
                old_mode: Some(0o644),
                new_mode: Some(0o644),
            }],
            unchanged: 3,
        };

        let first = report_signature(&make_report("new-a"));
        let repeated = report_signature(&make_report("new-a"));
        let changed = report_signature(&make_report("new-b"));

        assert_eq!(
            first, repeated,
            "persistent drift must keep one incident identity"
        );
        assert_ne!(
            first, changed,
            "a new file state must create a new incident"
        );
        assert_ne!(first, report_signature(&Report::default()));
    }

    #[test]
    fn parser_rejects_missing_option_values() {
        assert!(parse_flags(&args(&["--webhook"]), ".", "base").is_err());
        assert!(parse_flags(&args(&["--ignore"]), ".", "base").is_err());
        assert!(parse_flags(&args(&["--interval"]), ".", "base").is_err());
    }

    #[test]
    fn parser_rejects_invalid_or_zero_intervals() {
        assert!(parse_flags(&args(&["--interval", "abc"]), ".", "base").is_err());
        assert!(parse_flags(&args(&["--interval", "0"]), ".", "base").is_err());
        assert_eq!(
            parse_flags(&args(&["--interval", "25"]), ".", "base")
                .unwrap()
                .interval_ms,
            25
        );
    }

    #[test]
    fn parser_rejects_extra_positional_arguments() {
        assert!(parse_flags(&args(&["one", "two", "three"]), ".", "base").is_err());
    }

    #[test]
    fn baseline_in_current_directory_has_a_valid_parent() {
        assert!(ensure_baseline_parent(Path::new("anchor-test-baseline")).is_ok());
    }

    #[test]
    fn custom_baseline_inside_root_is_excluded_from_drift_scans() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "anchor-baseline-ignore-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(root.join("state")).unwrap();
        std::fs::write(root.join("config.toml"), "trusted").unwrap();
        let flags = Flags {
            root: root.clone(),
            baseline: root.join("state/custom.baseline"),
            webhook: None,
            show_diff: false,
            json: false,
            quiet: true,
            interval_ms: 1000,
            extra_ignores: Vec::new(),
        };

        ensure_baseline_parent(&flags.baseline).unwrap();
        let ignores = build_ignores(&flags).unwrap();
        assert!(ignores.matches("state/custom.baseline"));
        assert!(!ignores.matches("state/custom.baseline.old"));

        let baseline = scan(&root, &ignores).unwrap();
        save_baseline(&baseline, &flags.baseline).unwrap();
        let live = scan(&root, &ignores).unwrap();
        assert!(diff(&baseline, &live, &root, false).is_clean());

        std::fs::remove_dir_all(root).unwrap();
    }
}
