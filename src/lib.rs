//! Anchor — file integrity monitor.
//!
//! Parallel SHA-256 scan, `.anchorignore`, JSON reports, webhooks.
//! Zero external crates. See README.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::SystemTime;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    pub size: u64,
    pub mtime_secs: u64,
    pub mode: u32,
    pub sha256: [u8; 32],
}

impl Entry {
    pub fn hex_hash(&self) -> String {
        hex(&self.sha256)
    }
}

#[derive(Debug, Default, Clone)]
pub struct Baseline {
    pub entries: BTreeMap<String, Entry>,
    pub created_at: u64,
}

#[derive(Debug, Clone)]
pub struct Change {
    pub path: String,
    pub kind: ChangeKind,
    pub content_diff: Option<String>,
    pub old_hash: Option<String>,
    pub new_hash: Option<String>,
    pub old_mode: Option<u32>,
    pub new_mode: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    Added,
    Removed,
    Modified,
    ModeChanged,
}

impl ChangeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ChangeKind::Added => "added",
            ChangeKind::Removed => "removed",
            ChangeKind::Modified => "modified",
            ChangeKind::ModeChanged => "mode_changed",
        }
    }
    pub fn marker(self) -> char {
        match self {
            ChangeKind::Added => '+',
            ChangeKind::Removed => '-',
            ChangeKind::Modified => '~',
            ChangeKind::ModeChanged => 'm',
        }
    }
}

#[derive(Debug, Default)]
pub struct Report {
    pub changes: Vec<Change>,
    pub unchanged: usize,
}

impl Report {
    pub fn is_clean(&self) -> bool {
        self.changes.is_empty()
    }
    pub fn total_issues(&self) -> usize {
        self.changes.len()
    }
    pub fn to_json(&self, root: &str) -> String {
        let mut out = String::from("{\n");
        out.push_str(&format!("  \"root\": {},\n", json_str(root)));
        out.push_str(&format!(
            "  \"clean\": {},\n",
            if self.is_clean() { "true" } else { "false" }
        ));
        out.push_str(&format!("  \"unchanged\": {},\n", self.unchanged));
        out.push_str(&format!("  \"issues\": {},\n", self.total_issues()));
        out.push_str("  \"changes\": [\n");
        for (i, c) in self.changes.iter().enumerate() {
            if i > 0 {
                out.push_str(",\n");
            }
            out.push_str("    {\n");
            out.push_str(&format!("      \"path\": {},\n", json_str(&c.path)));
            out.push_str(&format!("      \"kind\": {},\n", json_str(c.kind.as_str())));
            out.push_str(&format!(
                "      \"old_hash\": {},\n",
                opt_json_str(c.old_hash.as_deref())
            ));
            out.push_str(&format!(
                "      \"new_hash\": {},\n",
                opt_json_str(c.new_hash.as_deref())
            ));
            out.push_str(&format!(
                "      \"content_diff\": {},\n",
                opt_json_str(c.content_diff.as_deref())
            ));
            out.push_str(&format!(
                "      \"old_mode\": {},\n",
                opt_json_u32(c.old_mode)
            ));
            out.push_str(&format!(
                "      \"new_mode\": {}\n",
                opt_json_u32(c.new_mode)
            ));
            out.push_str("    }");
        }
        if !self.changes.is_empty() {
            out.push('\n');
        }
        out.push_str("  ]\n}\n");
        out
    }
}

fn json_str(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}
fn opt_json_str(s: Option<&str>) -> String {
    match s {
        Some(s) => json_str(s),
        None => "null".into(),
    }
}
fn opt_json_u32(v: Option<u32>) -> String {
    match v {
        Some(n) => n.to_string(),
        None => "null".into(),
    }
}

#[derive(Debug, Clone, Default)]
pub struct IgnoreList {
    patterns: Vec<String>,
}

impl IgnoreList {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn from_defaults() -> Self {
        let mut i = Self::new();
        for p in [
            ".git",
            ".anchor",
            "target",
            "node_modules",
            ".DS_Store",
            "Cargo.lock",
            "*.anchor",
        ] {
            i.add(p);
        }
        i
    }
    pub fn add(&mut self, pat: &str) {
        let p = pat.trim();
        if !p.is_empty() && !p.starts_with('#') {
            self.patterns.push(p.to_string());
        }
    }
    pub fn extend_from_file(&mut self, path: &Path) -> io::Result<()> {
        if !path.is_file() {
            return Ok(());
        }
        for line in fs::read_to_string(path)?.lines() {
            self.add(line);
        }
        Ok(())
    }
    /// Load defaults and the root's ignore file, preserving I/O errors.
    pub fn try_for_root(root: &Path) -> io::Result<Self> {
        let mut ignores = Self::from_defaults();
        ignores.extend_from_file(&root.join(".anchorignore"))?;
        Ok(ignores)
    }

    /// Compatibility helper. Prefer try_for_root when scan failures must be
    /// reported rather than silently falling back to default ignores.
    pub fn for_root(root: &Path) -> Self {
        Self::try_for_root(root).unwrap_or_else(|_| Self::from_defaults())
    }
    pub fn matches(&self, rel: &str) -> bool {
        let name = Path::new(rel)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        self.patterns
            .iter()
            .any(|pat| pattern_match(pat, rel, &name))
    }
}

fn pattern_match(pat: &str, rel: &str, name: &str) -> bool {
    if let Some(suf) = pat.strip_prefix("*.") {
        return name.ends_with(&format!(".{}", suf));
    }
    if let Some(suf) = pat.strip_prefix('*') {
        return rel.ends_with(suf) || name.ends_with(suf);
    }
    if let Some(pre) = pat.strip_suffix('/') {
        return rel == pre || rel.starts_with(&format!("{}/", pre)) || name == pre;
    }
    if let Some(pre) = pat.strip_suffix("/**") {
        return rel == pre || rel.starts_with(&format!("{}/", pre));
    }
    // A plain name matches a complete path component, never an arbitrary
    // substring. Broad substring matching can silently exclude unrelated
    // files (for example, "cache" also hiding "mycache-backup").
    if pat.contains('/') {
        rel == pat || rel.starts_with(&format!("{}/", pat))
    } else {
        rel == pat || name == pat || rel.split('/').any(|component| component == pat)
    }
}

pub fn scan<P: AsRef<Path>>(root: P, ignores: &IgnoreList) -> io::Result<Baseline> {
    let root = root.as_ref();
    let root_meta = fs::symlink_metadata(root)?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "scan root must be a real directory",
        ));
    }
    let mut paths: Vec<PathBuf> = Vec::new();
    collect_files(root, root, ignores, &mut paths)?;
    let n_threads = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(paths.len().max(1))
        .max(1);
    let results: Arc<Mutex<BTreeMap<String, Entry>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let errors: Arc<Mutex<Vec<(PathBuf, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let chunk = paths.len().div_ceil(n_threads);
    thread::scope(|scope| {
        for piece in paths.chunks(chunk.max(1)) {
            let results = Arc::clone(&results);
            let errors = Arc::clone(&errors);
            let root = root.to_path_buf();
            scope.spawn(move || {
                for path in piece {
                    match hash_file_entry(&root, path) {
                        Ok(entry) => {
                            if let Ok(mut g) = results.lock() {
                                g.insert(entry.path.clone(), entry);
                            }
                        }
                        Err(error) => {
                            if let Ok(mut failures) = errors.lock() {
                                failures.push((path.clone(), error.to_string()));
                            }
                        }
                    }
                }
            });
        }
    });
    let failures = match Arc::try_unwrap(errors) {
        Ok(mutex) => mutex.into_inner().unwrap_or_default(),
        Err(arc) => arc.lock().map(|items| items.clone()).unwrap_or_default(),
    };
    if let Some((path, error)) = failures.first() {
        return Err(io::Error::other(format!(
            "scan aborted: {} file(s) could not be read; first failure at {}: {}",
            failures.len(),
            path.display(),
            error
        )));
    }
    let entries = match Arc::try_unwrap(results) {
        Ok(mutex) => mutex.into_inner().unwrap_or_default(),
        Err(arc) => arc.lock().map(|g| g.clone()).unwrap_or_default(),
    };
    Ok(Baseline {
        entries,
        created_at: now_secs(),
    })
}

fn relative_path_string(root: &Path, current: &Path) -> io::Result<String> {
    current
        .strip_prefix(root)
        .unwrap_or(current)
        .to_str()
        .map(|path| path.replace('\\', "/"))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "file path is not valid UTF-8; refusing an ambiguous integrity baseline",
            )
        })
}

fn collect_files(
    root: &Path,
    current: &Path,
    ignores: &IgnoreList,
    out: &mut Vec<PathBuf>,
) -> io::Result<()> {
    let meta = match fs::symlink_metadata(current) {
        Ok(m) => m,
        // A path observed during directory enumeration must not disappear silently.
        // Omitting it would produce an incomplete integrity baseline that looks valid.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(e),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_file() {
        let rel = relative_path_string(root, current)?;
        if ignores.matches(&rel) {
            return Ok(());
        }
        out.push(current.to_path_buf());
        return Ok(());
    }
    if meta.is_dir() {
        let rel = relative_path_string(root, current)?;
        if ignores.matches(&rel) {
            return Ok(());
        }
        let mut entries = Vec::new();
        for entry in fs::read_dir(current)? {
            entries.push(entry?);
        }
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            collect_files(root, &entry.path(), ignores, out)?;
        }
    }
    Ok(())
}

fn hash_file_entry(root: &Path, path: &Path) -> io::Result<Entry> {
    // Read metadata and contents through the same no-follow file handle so a
    // path replacement cannot pair one file's size/mode with another's hash.
    let relative = path.strip_prefix(root).unwrap_or(path);
    let file = open_relative_file_nofollow(root, relative)?;
    let meta = file.metadata()?;
    let hash = hash_open_file(file)?;
    let mtime_secs = meta
        .modified()
        .unwrap_or(SystemTime::UNIX_EPOCH)
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let rel = relative_path_string(root, path)?;
    Ok(Entry {
        path: rel,
        size: meta.len(),
        mtime_secs,
        mode: file_mode(&meta),
        sha256: hash,
    })
}

pub fn hash_path(path: &Path) -> io::Result<Entry> {
    let file = open_regular_file_nofollow(path)?;
    let meta = file.metadata()?;
    let hash = hash_open_file(file)?;
    let mtime_secs = meta
        .modified()
        .unwrap_or(SystemTime::UNIX_EPOCH)
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Ok(Entry {
        path: path.to_string_lossy().replace('\\', "/"),
        size: meta.len(),
        mtime_secs,
        mode: file_mode(&meta),
        sha256: hash,
    })
}

pub fn diff(baseline: &Baseline, live: &Baseline, root: &Path, with_content_diff: bool) -> Report {
    let mut report = Report::default();
    for (path, base) in &baseline.entries {
        match live.entries.get(path) {
            None => report.changes.push(Change {
                path: path.clone(),
                kind: ChangeKind::Removed,
                content_diff: None,
                old_hash: Some(base.hex_hash()),
                new_hash: None,
                old_mode: Some(base.mode),
                new_mode: None,
            }),
            Some(cur) => {
                let hash_changed = cur.sha256 != base.sha256 || cur.size != base.size;
                let mode_changed = cur.mode != base.mode;
                if hash_changed || mode_changed {
                    let kind = if hash_changed {
                        ChangeKind::Modified
                    } else {
                        ChangeKind::ModeChanged
                    };
                    let content_diff = if with_content_diff && hash_changed {
                        content_diff_for(root, path)
                    } else {
                        None
                    };
                    report.changes.push(Change {
                        path: path.clone(),
                        kind,
                        content_diff,
                        old_hash: Some(base.hex_hash()),
                        new_hash: Some(cur.hex_hash()),
                        old_mode: Some(base.mode),
                        new_mode: Some(cur.mode),
                    });
                } else {
                    report.unchanged += 1;
                }
            }
        }
    }
    for (path, cur) in &live.entries {
        if !baseline.entries.contains_key(path) {
            report.changes.push(Change {
                path: path.clone(),
                kind: ChangeKind::Added,
                content_diff: None,
                old_hash: None,
                new_hash: Some(cur.hex_hash()),
                old_mode: None,
                new_mode: Some(cur.mode),
            });
        }
    }
    report
}

fn safe_relative_path(path: &Path) -> bool {
    !path.as_os_str().is_empty()
        && !path.is_absolute()
        && path
            .components()
            .all(|component| matches!(component, std::path::Component::Normal(_)))
}

fn content_diff_for(root: &Path, rel: &str) -> Option<String> {
    let relative = Path::new(rel);
    if !safe_relative_path(relative) {
        return None;
    }
    const MAX_CONTENT_DIFF: u64 = 256 * 1024;
    let file = open_relative_file_nofollow(root, relative).ok()?;
    if file.metadata().ok()?.len() > MAX_CONTENT_DIFF {
        return Some("(file too large for content diff)".into());
    }
    // Bound the read as well as the metadata check: a file can grow between
    // stat and read, and content diffs must never allocate an unbounded buffer.
    let mut data = Vec::new();
    file.take(MAX_CONTENT_DIFF + 1)
        .read_to_end(&mut data)
        .ok()?;
    if data.len() as u64 > MAX_CONTENT_DIFF {
        return Some("(file too large for content diff)".into());
    }
    let new_text = String::from_utf8(data).ok()?;
    Some(format!(
        "--- previous (hash changed)\n+++ {}\n{}",
        rel,
        new_text
            .lines()
            .map(|l| format!("+ {}", l))
            .collect::<Vec<_>>()
            .join("\n")
    ))
}

#[cfg(unix)]
fn sync_parent_directory(target: &Path) -> io::Result<()> {
    let parent = target
        .parent()
        .filter(|directory| !directory.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    File::open(parent)?.sync_all()
}

#[cfg(not(unix))]
fn sync_parent_directory(_target: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(windows)]
fn replace_file(temporary: &Path, target: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    use std::ffi::OsStr;
    use std::os::raw::c_int;

    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;

    #[link(name = "Kernel32")]
    unsafe extern "system" {
        fn MoveFileExW(existing: *const u16, replacement: *const u16, flags: u32) -> c_int;
    }

    let existing: Vec<u16> = OsStr::new(temporary).encode_wide().chain(Some(0)).collect();
    let replacement: Vec<u16> = OsStr::new(target).encode_wide().chain(Some(0)).collect();
    // MoveFileExW replaces the destination as one filesystem operation. Unlike
    // remove-then-rename, a failed replacement leaves the previous baseline intact.
    let ok = unsafe {
        MoveFileExW(
            existing.as_ptr(),
            replacement.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn replace_file(temporary: &Path, target: &Path) -> io::Result<()> {
    fs::rename(temporary, target)
}

pub fn save_baseline<P: AsRef<Path>>(baseline: &Baseline, path: P) -> io::Result<()> {
    if baseline
        .entries
        .keys()
        .any(|path| !safe_relative_path(Path::new(path)))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "baseline contains an unsafe relative path",
        ));
    }
    let target = path.as_ref();
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|error| io::Error::other(error.to_string()))?
        .as_nanos();
    let temporary = target.with_extension(format!("anchor-tmp-{}-{nonce}", std::process::id()));

    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // The baseline is the trust anchor for integrity decisions.
            // Keep newly created copies private regardless of the process umask.
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        writeln!(file, "ANCHOR3")?;
        writeln!(file, "{}", baseline.created_at)?;
        writeln!(file, "{}", baseline.entries.len())?;
        for (path, entry) in &baseline.entries {
            writeln!(
                file,
                "{} {} {} {} {}",
                hex(&entry.sha256),
                entry.size,
                entry.mtime_secs,
                entry.mode,
                hex(path.as_bytes())
            )?;
        }
        file.sync_all()?;
        drop(file);
        replace_file(&temporary, target)?;
        sync_parent_directory(target)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

pub fn load_baseline<P: AsRef<Path>>(path: P) -> io::Result<Baseline> {
    let text = fs::read_to_string(path)?;
    let mut lines = text.lines();
    let magic = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty baseline"))?;
    let version = match magic {
        "ANCHOR1" => 1,
        "ANCHOR2" => 2,
        "ANCHOR3" => 3,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "not an anchor baseline",
            ))
        }
    };
    let created_at: u64 = lines
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad created_at"))?;
    let expected_count: usize = lines
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad count"))?;
    let mut entries = BTreeMap::new();
    for line in lines {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(if version == 1 { 4 } else { 5 }, ' ');
        let hash_hex = parts.next().ok_or_invalid("hash")?;
        let size: u64 = parts
            .next()
            .and_then(|value| value.parse().ok())
            .ok_or_invalid("size")?;
        let mtime_secs: u64 = parts
            .next()
            .and_then(|value| value.parse().ok())
            .ok_or_invalid("mtime")?;
        let mode = if version == 1 {
            0
        } else {
            parts
                .next()
                .and_then(|value| value.parse().ok())
                .ok_or_invalid("mode")?
        };
        let encoded_path = parts.next().ok_or_invalid("path")?;
        let path = if version == 3 {
            String::from_utf8(parse_hex_bytes(encoded_path)?).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "baseline path is not UTF-8")
            })?
        } else {
            encoded_path.to_string()
        };
        if !safe_relative_path(Path::new(&path)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsafe path in baseline",
            ));
        }
        let sha256 = parse_hex32(hash_hex)?;
        let entry = Entry {
            path: path.clone(),
            size,
            mtime_secs,
            mode,
            sha256,
        };
        if entries.insert(path, entry).is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "duplicate path in baseline",
            ));
        }
    }
    if entries.len() != expected_count {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "baseline entry count mismatch or duplicate path",
        ));
    }
    Ok(Baseline {
        entries,
        created_at,
    })
}

trait OkOrInvalid<T> {
    fn ok_or_invalid(self, what: &str) -> io::Result<T>;
}
impl<T> OkOrInvalid<T> for Option<T> {
    fn ok_or_invalid(self, what: &str) -> io::Result<T> {
        self.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, format!("missing/bad {}", what))
        })
    }
}

fn connect_with_timeout(host: &str, port: u16) -> io::Result<TcpStream> {
    use std::net::ToSocketAddrs;

    const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    let addresses: Vec<_> = (unbracketed, port).to_socket_addrs()?.collect();
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "webhook host resolved to no addresses",
        ));
    }

    let mut last_error = None;
    for address in addresses {
        match TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::AddrNotAvailable, "webhook connection failed")
    }))
}

pub fn post_webhook(url: &str, json_body: &str) -> io::Result<()> {
    let (host, port, path, is_https) = parse_url(url)?;
    if is_https {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "HTTPS webhooks are not supported by the zero-dependency transport",
        ));
    }
    let mut stream = connect_with_timeout(&host, port)?;
    stream.set_write_timeout(Some(std::time::Duration::from_secs(10)))?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
    let host_header = if (is_https && port != 443) || (!is_https && port != 80) {
        format!("{host}:{port}")
    } else {
        host.clone()
    };
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: anchor/0.3\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        path, host_header, json_body.len(), json_body
    );
    stream.write_all(req.as_bytes())?;
    const MAX_RESPONSE_BYTES: u64 = 64 * 1024;
    let mut response = Vec::new();
    let read = stream
        .take(MAX_RESPONSE_BYTES + 1)
        .read_to_end(&mut response)?;
    if read as u64 > MAX_RESPONSE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "webhook response exceeds 64 KiB",
        ));
    }
    let status_line = response
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    let status_line = std::str::from_utf8(status_line.strip_suffix(b"\r").unwrap_or(status_line))
        .map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP response status")
    })?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP response status")
        })?;
    if !(200..300).contains(&status) {
        return Err(io::Error::other(format!("webhook returned HTTP {status}")));
    }
    Ok(())
}

fn webhook_label(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '`' => output.push('ˋ'),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            character if character.is_control() => {
                output.push_str(&format!("\\u{{{:x}}}", character as u32));
            }
            character => output.push(character),
        }
    }
    output
}

pub fn webhook_payload(report: &Report, root: &str) -> String {
    let mut lines = vec![format!(
        "**anchor** integrity alert on `{}`",
        webhook_label(root)
    )];
    for change in &report.changes {
        lines.push(format!(
            "`{}` **{}** `{}`",
            change.kind.marker(),
            change.kind.as_str(),
            webhook_label(&change.path)
        ));
    }
    let content = lines.join("\n");
    let escaped = json_str(&content);
    format!(r#"{{"content":{}}}"#, escaped)
}

fn parse_url(url: &str) -> io::Result<(String, u16, String, bool)> {
    let url = url.trim();
    let (scheme, rest) = if let Some(r) = url.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = url.strip_prefix("http://") {
        ("http", r)
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "url must start with http:// or https://",
        ));
    };
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if hostport.is_empty()
        || hostport.contains('@')
        || hostport.contains('?')
        || hostport.contains('#')
        || path.contains('#')
        || hostport.bytes().any(|byte| byte.is_ascii_whitespace())
        || path.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid webhook URL",
        ));
    }
    let default_port = if scheme == "https" { 443 } else { 80 };
    let (host, port) = if hostport.starts_with('[') {
        let close = hostport.find(']').ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid bracketed IPv6 host")
        })?;
        let host = &hostport[..=close];
        let suffix = &hostport[close + 1..];
        let port = if suffix.is_empty() {
            default_port
        } else if let Some(raw_port) = suffix.strip_prefix(':') {
            raw_port
                .parse::<u16>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad port"))?
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid host suffix",
            ));
        };
        (host.to_string(), port)
    } else {
        if hostport.matches(':').count() > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IPv6 webhook hosts must be enclosed in brackets",
            ));
        }
        if let Some((host, raw_port)) = hostport.rsplit_once(':') {
            let port = raw_port
                .parse::<u16>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad port"))?;
            (host.to_string(), port)
        } else {
            (hostport.to_string(), default_port)
        }
    };
    if host.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "webhook host is empty",
        ));
    }
    if port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "port must be non-zero",
        ));
    }
    Ok((host, port, path.to_string(), scheme == "https"))
}

fn file_mode(meta: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode()
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
unsafe extern "C" {
    fn openat(
        dirfd: std::os::raw::c_int,
        pathname: *const std::os::raw::c_char,
        flags: std::os::raw::c_int,
        ...
    ) -> std::os::raw::c_int;
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_relative_file_nofollow(root: &Path, relative: &Path) -> io::Result<File> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;

    #[cfg(target_os = "linux")]
    const O_DIRECTORY: i32 = 0x10000;
    #[cfg(target_os = "macos")]
    const O_DIRECTORY: i32 = 0x100000;
    #[cfg(target_os = "linux")]
    const O_NOFOLLOW: i32 = 0x20000;
    #[cfg(target_os = "macos")]
    const O_NOFOLLOW: i32 = 0x100;
    #[cfg(target_os = "linux")]
    const O_CLOEXEC: i32 = 0x80000;
    #[cfg(target_os = "macos")]
    const O_CLOEXEC: i32 = 0x1000000;
    #[cfg(target_os = "linux")]
    const O_NONBLOCK: i32 = 0x800;
    #[cfg(target_os = "macos")]
    const O_NONBLOCK: i32 = 0x4;

    fn at(parent: &File, name: &std::ffi::OsStr, flags: i32) -> io::Result<File> {
        let name = CString::new(name.as_bytes()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "path component contains NUL")
        })?;
        let fd = unsafe { openat(parent.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    if !safe_relative_path(relative) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsafe relative path",
        ));
    }
    let canonical_root = fs::canonicalize(root)?;
    let mut directory = File::open("/")?;
    for component in canonical_root.components().skip(1) {
        let std::path::Component::Normal(name) = component else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid root path",
            ));
        };
        directory = at(&directory, name, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)?;
    }

    let mut components = relative.components().peekable();
    while let Some(component) = components.next() {
        let std::path::Component::Normal(name) = component else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsafe relative path",
            ));
        };
        if components.peek().is_some() {
            directory = at(&directory, name, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)?;
        } else {
            let file = at(&directory, name, O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)?;
            if !file.metadata()?.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "not a regular file",
                ));
            }
            return Ok(file);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "empty relative path",
    ))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn open_relative_file_nofollow(root: &Path, relative: &Path) -> io::Result<File> {
    if !safe_relative_path(relative) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsafe relative path",
        ));
    }
    let root = fs::canonicalize(root)?;
    let parent = relative.parent().unwrap_or_else(|| Path::new(""));
    let parent = fs::canonicalize(root.join(parent))?;
    if !parent.starts_with(&root) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "path escapes scan root",
        ));
    }
    let path = parent.join(
        relative
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty relative path"))?,
    );
    open_regular_file_nofollow(&path)
}

fn open_regular_file_nofollow(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);

    // Refuse a final-component symlink at open time, not only during the
    // earlier metadata check. This closes the scan/hash TOCTOU window on
    // platforms that provide an equivalent no-follow open flag.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const NOFOLLOW: i32 = 0x20000;
        #[cfg(target_os = "linux")]
        const NONBLOCK: i32 = 0x800;
        #[cfg(target_os = "macos")]
        const NONBLOCK: i32 = 0x4;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        const NONBLOCK: i32 = 0;
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        const NOFOLLOW: i32 = 0x100;
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        )))]
        const NOFOLLOW: i32 = 0;
        options.custom_flags(NOFOLLOW | NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x00200000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to hash a non-regular file or symbolic link",
        ));
    }
    Ok(file)
}

fn hash_open_file(mut file: File) -> io::Result<[u8; 32]> {
    // A baseline must not bless a mixed image assembled while another
    // process is rewriting the file. Compare the open handle before and
    // after the read; never reopen by path for this check.
    let before = file.metadata()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let after = file.metadata()?;
    if !same_file_state(&before, &after) {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "file changed while it was being hashed; retry the scan",
        ));
    }
    Ok(hasher.finalize())
}

fn same_file_state(before: &fs::Metadata, after: &fs::Metadata) -> bool {
    before.len() == after.len()
        && before.modified().ok() == after.modified().ok()
        && file_mode(before) == file_mode(after)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

fn parse_hex32(s: &str) -> io::Result<[u8; 32]> {
    if s.len() != 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "hash must be 64 hex chars",
        ));
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        let hi = hex_val(s.as_bytes()[i * 2])?;
        let lo = hex_val(s.as_bytes()[i * 2 + 1])?;
        *byte = (hi << 4) | lo;
    }
    Ok(out)
}

fn parse_hex_bytes(input: &str) -> io::Result<Vec<u8>> {
    if !input.len().is_multiple_of(2) || !input.is_ascii() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid path hex",
        ));
    }
    let mut output = Vec::with_capacity(input.len() / 2);
    let (pairs, remainder) = input.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid path hex",
        ));
    }
    for pair in pairs {
        let high = hex_val(pair[0])?;
        let low = hex_val(pair[1])?;
        output.push((high << 4) | low);
    }
    Ok(output)
}

fn hex_val(c: u8) -> io::Result<u8> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(io::Error::new(io::ErrorKind::InvalidData, "bad hex")),
    }
}

struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    bit_len: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buffer: [0; 64],
            buffer_len: 0,
            bit_len: 0,
        }
    }
    fn update(&mut self, data: &[u8]) {
        for &b in data {
            self.buffer[self.buffer_len] = b;
            self.buffer_len += 1;
            if self.buffer_len == 64 {
                self.compress();
                self.bit_len += 512;
                self.buffer_len = 0;
            }
        }
    }
    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.bit_len + (self.buffer_len as u64) * 8;
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;
        if self.buffer_len > 56 {
            while self.buffer_len < 64 {
                self.buffer[self.buffer_len] = 0;
                self.buffer_len += 1;
            }
            self.compress();
            self.buffer_len = 0;
        }
        while self.buffer_len < 56 {
            self.buffer[self.buffer_len] = 0;
            self.buffer_len += 1;
        }
        self.buffer[56..64].copy_from_slice(&bit_len.to_be_bytes());
        self.compress();
        let mut out = [0u8; 32];
        for (i, &w) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }
    fn compress(&mut self) {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
            0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
            0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
            0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
            0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
            0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
            0xc67178f2,
        ];
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                self.buffer[i * 4],
                self.buffer[i * 4 + 1],
                self.buffer[i * 4 + 2],
                self.buffer[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];
        let mut e = self.state[4];
        let mut f = self.state[5];
        let mut g = self.state[6];
        let mut h = self.state[7];
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_v3_roundtrips_paths_with_spaces() {
        let dir = std::env::temp_dir().join(format!("anchor-space-path-test-{}", now_secs()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let unusual = dir.join("line break file.txt");
        fs::write(&unusual, b"content").unwrap();
        let baseline = scan(&dir, &IgnoreList::new()).unwrap();
        let path = dir.join("baseline.anchor");
        save_baseline(&baseline, &path).unwrap();
        let loaded = load_baseline(&path).unwrap();
        assert_eq!(loaded.entries, baseline.entries);
        let _ = fs::remove_dir_all(&dir);
    }

    // Linux filesystems permit arbitrary non-NUL filename bytes. macOS
    // filesystems commonly normalize/reject invalid UTF-8 at creation time,
    // so this filesystem-specific regression belongs on Linux.
    #[cfg(target_os = "linux")]
    #[test]
    fn scan_rejects_non_utf8_paths_instead_of_colliding_lossy_names() {
        use std::os::unix::ffi::OsStrExt;

        let dir = std::env::temp_dir().join(format!(
            "anchor-non-utf8-path-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let invalid_name = std::ffi::OsStr::from_bytes(b"bad-\xff-name");
        fs::write(dir.join(invalid_name), b"content").unwrap();

        let error = scan(&dir, &IgnoreList::new()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("not valid UTF-8"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn baseline_v3_roundtrips_paths_with_newlines() {
        let dir = std::env::temp_dir().join(format!("anchor-newline-path-test-{}", now_secs()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let unusual = dir.join("line\nbreak file.txt");
        fs::write(&unusual, b"content").unwrap();
        let baseline = scan(&dir, &IgnoreList::new()).unwrap();
        let path = dir.join("baseline.anchor");
        save_baseline(&baseline, &path).unwrap();
        let loaded = load_baseline(&path).unwrap();
        assert_eq!(loaded.entries, baseline.entries);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn saving_over_existing_baseline_replaces_it_without_losing_the_file() {
        let dir = std::env::temp_dir().join(format!(
            "anchor-overwrite-test-{}",
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("baseline.anchor");
        fs::write(&path, b"old baseline").unwrap();

        let baseline = Baseline {
            entries: BTreeMap::new(),
            created_at: 42,
        };
        save_baseline(&baseline, &path).unwrap();
        let loaded = load_baseline(&path).unwrap();
        assert_eq!(loaded.created_at, 42);
        assert!(loaded.entries.is_empty());

        let leftovers = fs::read_dir(&dir).unwrap().count();
        assert_eq!(leftovers, 1, "temporary baseline file was left behind");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn newly_created_baseline_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "anchor-baseline-mode-{}",
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("baseline.anchor");
        save_baseline(
            &Baseline {
                entries: BTreeMap::new(),
                created_at: 1,
            },
            &path,
        )
        .unwrap();

        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn baseline_rejects_unsafe_paths_and_count_mismatches() {
        let baseline = Baseline {
            entries: [(
                "../outside".to_string(),
                Entry {
                    path: "../outside".into(),
                    size: 0,
                    mtime_secs: 0,
                    mode: 0,
                    sha256: [0; 32],
                },
            )]
            .into_iter()
            .collect(),
            created_at: 1,
        };
        let path =
            std::env::temp_dir().join(format!("anchor-invalid-{}.baseline", std::process::id()));
        assert_eq!(
            save_baseline(&baseline, &path).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        fs::write(&path, "ANCHOR3\n1\n2\n").unwrap();
        assert_eq!(
            load_baseline(&path).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let _ = fs::remove_file(path);
    }

    #[test]
    fn json_string_escapes_all_json_control_characters() {
        assert_eq!(json_str("a\nb\r\t\"\\\0"), r#""a\nb\r\t\"\\\u0000""#);
    }

    #[test]
    fn report_json_preserves_content_diff_and_escapes_it() {
        let report = Report {
            changes: vec![Change {
                path: "src/main.rs".into(),
                kind: ChangeKind::Modified,
                content_diff: Some("line one\n\"quoted\"".into()),
                old_hash: Some("old".into()),
                new_hash: Some("new".into()),
                old_mode: Some(0o644),
                new_mode: Some(0o600),
            }],
            unchanged: 0,
        };
        let json = report.to_json("/workspace");
        assert!(json.contains("\"content_diff\": \"line one\\n\\\"quoted\\\"\""));
    }

    #[test]
    fn webhook_payload_keeps_untrusted_paths_on_one_line_and_out_of_markdown() {
        let report = Report {
            changes: vec![Change {
                path: "reports/`spoof`\n**forged alert**".into(),
                kind: ChangeKind::Added,
                content_diff: None,
                old_hash: None,
                new_hash: Some("new".into()),
                old_mode: None,
                new_mode: Some(0o600),
            }],
            unchanged: 0,
        };

        let payload = webhook_payload(&report, "workspace\n**forged root**");
        assert!(payload.contains("workspace\\\\n**forged root**"));
        assert!(payload.contains("reports/ˋspoofˋ\\\\n**forged alert**"));
        assert!(!payload.contains("reports/`spoof`"));
        assert!(!payload.contains("\\n**forged alert**\\n"));
        assert!(!payload.contains('\n'));
    }

    #[test]
    fn webhook_transport_rejects_https_instead_of_sending_plaintext() {
        assert_eq!(
            post_webhook("https://example.com/hook", "{}")
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
    }

    #[test]
    fn webhook_url_accepts_bracketed_ipv6_without_explicit_port() {
        assert_eq!(
            parse_url("http://[::1]/hook").unwrap(),
            ("[::1]".to_string(), 80, "/hook".to_string(), false)
        );
        assert_eq!(
            parse_url("https://[2001:db8::1]:8443/hook").unwrap(),
            ("[2001:db8::1]".to_string(), 8443, "/hook".to_string(), true)
        );
        assert!(parse_url("http://2001:db8::1/hook").is_err());
    }

    #[test]
    fn webhook_request_includes_non_default_port_in_host_header() {
        use std::io::{BufRead, BufReader};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(socket.try_clone().unwrap());
            let mut request = String::new();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                request.push_str(&line);
            }
            socket
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
            request
        });

        post_webhook(&format!("http://{address}/hook"), "{}").unwrap();
        let request = server.join().unwrap();
        assert!(request.contains(&format!("Host: {address}\r\n")));
    }

    #[test]
    fn webhook_url_rejects_fragments_and_query_without_a_path() {
        assert!(parse_url("http://example.com/hook#fragment").is_err());
        assert!(parse_url("http://example.com?token=secret").is_err());
    }

    #[test]
    fn webhook_accepts_valid_status_with_non_utf8_response_body() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = [0u8; 1024];
            let _ = socket.read(&mut request);
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n\xff")
                .unwrap();
        });

        post_webhook(&format!("http://{address}/hook"), "{}").unwrap();
        server.join().unwrap();
    }

    #[test]
    fn webhook_response_is_bounded() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = [0u8; 1024];
            let _ = socket.read(&mut request);
            let body = "x".repeat(70 * 1024);
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
        });

        let error = post_webhook(&format!("http://{address}/hook"), "{}").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        server.join().unwrap();
    }

    #[test]
    fn webhook_url_rejects_header_injection() {
        assert_eq!(
            parse_url("http://example.com/hook\r\nHost: attacker")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[cfg(unix)]
    #[test]
    fn content_diff_refuses_symlinks_and_bounds_large_files() {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!(
            "anchor-content-diff-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("target.txt"), b"inside").unwrap();
        symlink(dir.join("target.txt"), dir.join("link.txt")).unwrap();
        assert_eq!(content_diff_for(&dir, "link.txt"), None);

        fs::create_dir_all(dir.join("real")).unwrap();
        fs::write(dir.join("real/inside.txt"), b"inside").unwrap();
        symlink(dir.join("real"), dir.join("linked-dir")).unwrap();
        assert!(open_relative_file_nofollow(&dir, Path::new("linked-dir/inside.txt")).is_err());
        assert_eq!(content_diff_for(&dir, "linked-dir/inside.txt"), None);

        fs::write(dir.join("large.bin"), vec![b'x'; 256 * 1024 + 1]).unwrap();
        assert_eq!(
            content_diff_for(&dir, "large.bin").as_deref(),
            Some("(file too large for content diff)")
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn hash_file_refuses_symlink_even_when_target_is_regular() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!(
            "anchor-nofollow-{}-{}",
            std::process::id(),
            now_secs()
        ));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target");
        let link = dir.join("link");
        fs::write(&target, b"trusted target").unwrap();
        symlink(&target, &link).unwrap();

        assert!(
            open_regular_file_nofollow(&link).is_err(),
            "opening must reject a symlink regardless of the platform-specific error kind"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn file_state_check_detects_mutation_between_hash_metadata_reads() {
        let path = std::env::temp_dir().join(format!(
            "anchor-hash-stability-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::write(&path, b"before").unwrap();
        let before = fs::metadata(&path).unwrap();
        assert!(same_file_state(&before, &fs::metadata(&path).unwrap()));

        fs::write(&path, b"rewritten with a different length").unwrap();
        let after = fs::metadata(&path).unwrap();
        assert!(!same_file_state(&before, &after));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn sha256_empty() {
        let mut h = Sha256::new();
        h.update(b"");
        assert_eq!(
            hex(&h.finalize()),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn sha256_abc() {
        let mut h = Sha256::new();
        h.update(b"abc");
        assert_eq!(
            hex(&h.finalize()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn try_for_root_reports_invalid_ignore_file_encoding() {
        let dir =
            std::env::temp_dir().join(format!("anchor-ignore-invalid-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(".anchorignore"), [0xff, 0xfe]).unwrap();
        assert_eq!(
            IgnoreList::try_for_root(&dir).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ignore_patterns() {
        let mut ig = IgnoreList::new();
        ig.add("*.log");
        ig.add("tmp/");
        ig.add("cache");
        assert!(ig.matches("app.log"));
        assert!(ig.matches("tmp/x"));
        assert!(ig.matches("cache/file.bin"));
        assert!(!ig.matches("mycache/file.bin"));
        let mut path_scoped = IgnoreList::new();
        path_scoped.add("nested/cache");
        assert!(path_scoped.matches("nested/cache/file.bin"));
        assert!(!path_scoped.matches("other/nested/cache/file.bin"));
        assert!(!ig.matches("folder/cache.txt"));
        assert!(!ig.matches("app.txt"));
        assert!(!ig.matches("notlog"));
        assert!(!ig.matches("archive.logx"));
    }

    #[test]
    fn scan_prunes_path_scoped_ignored_directories_without_substring_collisions() {
        let dir = std::env::temp_dir().join(format!(
            "anchor-ignore-path-{}",
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("nested/cache")).unwrap();
        fs::create_dir_all(dir.join("mycache")).unwrap();
        fs::write(dir.join("nested/cache/secret.bin"), b"ignored").unwrap();
        fs::write(dir.join("mycache/keep.bin"), b"tracked").unwrap();

        let mut ignores = IgnoreList::new();
        ignores.add("nested/cache");
        let baseline = scan(&dir, &ignores).unwrap();
        assert!(!baseline.entries.contains_key("nested/cache/secret.bin"));
        assert!(baseline.entries.contains_key("mycache/keep.bin"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn scan_fails_if_an_enumerated_path_disappears() {
        let dir = std::env::temp_dir().join(format!(
            "anchor-disappeared-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let missing = dir.join("vanished.bin");
        let error = collect_files(&dir, &missing, &IgnoreList::new(), &mut Vec::new())
            .expect_err("missing path must invalidate the scan");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn scan_diff_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "anchor-test-{}",
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("a.txt"), b"hello").unwrap();
        fs::write(dir.join("sub/b.txt"), b"world").unwrap();
        fs::write(dir.join("skip.log"), b"noise").unwrap();
        let mut ig = IgnoreList::from_defaults();
        ig.add("*.log");
        let base = scan(&dir, &ig).unwrap();
        assert_eq!(base.entries.len(), 2);
        save_baseline(&base, dir.join("base.anchor")).unwrap();
        fs::write(dir.join("a.txt"), b"HELLO").unwrap();
        fs::write(dir.join("c.txt"), b"new").unwrap();
        fs::remove_file(dir.join("sub/b.txt")).unwrap();
        let live = scan(&dir, &ig).unwrap();
        let report = diff(&base, &live, &dir, false);
        assert!(!report.is_clean());
        assert!(report.to_json(".").contains("\"clean\": false"));
        let _ = fs::remove_dir_all(&dir);
    }
}
