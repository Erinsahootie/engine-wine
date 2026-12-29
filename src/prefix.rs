//! Wine prefix GC / corruption **dry-run report only**.
//!
//! Scans the prefix root (`~/.local/share/universal/wine`, or an
//! override) and classifies every entry: healthy, incomplete,
//! corrupt, empty, unknown-name, symlink, or not-a-directory, with
//! size, file count, newest-mtime age, and findings. It never
//! creates, modifies, or deletes anything, never follows symlinks,
//! and there is deliberately no delete/prune path in this module or
//! the CLI — candidacy below is advice for a future, separately
//! decided GC, not an action.
//!
//! GC candidacy is intentionally conservative, because a prefix can
//! hold saves/settings and in-use state (a running wineserver) is
//! not reliably detectable from the prefix directory alone:
//! - only a real directory (never a symlink/file) whose name is a
//!   well-formed `<app>-<16 hex>` per-hash+app name can qualify;
//! - it must be empty, or incomplete with both `drive_c/` and
//!   `system.reg` missing (Wine never finished populating it);
//! - its newest mtime must be at least `stale_days` old;
//! - traversal must have completed without errors/truncation.
//!
//! A healthy-but-stale prefix is reported `stale:true` and is
//! **never** a candidate: reclaiming user data is a product
//! decision, not something this report pre-decides. Unknown names,
//! symlinks, and plain files are likewise never candidates.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::hash::HASH_PREFIX_LEN;

/// Default age before an empty/never-populated prefix is even
/// *reported* as a GC candidate. A report threshold, not a policy:
/// nothing is deleted at any age.
pub const DEFAULT_STALE_DAYS: u64 = 90;

/// Per-prefix traversal bound. Beyond this the size is a lower
/// bound, `truncated:true` is reported, and candidacy is withheld.
pub const MAX_ENTRIES_PER_PREFIX: u64 = 100_000;

/// First line of a Wine registry file (`system.reg` / `user.reg`).
const REG_HEADER: &[u8] = b"WINE REGISTRY Version 2";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    Healthy,
    Incomplete,
    Corrupt,
    Empty,
    UnknownName,
    Symlink,
    NotDirectory,
}

impl Health {
    pub fn name(self) -> &'static str {
        match self {
            Health::Healthy => "healthy",
            Health::Incomplete => "incomplete",
            Health::Corrupt => "corrupt",
            Health::Empty => "empty",
            Health::UnknownName => "unknown-name",
            Health::Symlink => "symlink",
            Health::NotDirectory => "not-a-directory",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixEntry {
    pub name: String,
    pub path: PathBuf,
    /// Parsed `<app>` half, when the name is well-formed.
    pub app: Option<String>,
    /// Parsed 16-hex hash half (lowercased), when well-formed.
    pub hash_prefix: Option<String>,
    pub health: Health,
    /// Recursive size in bytes (symlinks counted by their own
    /// length, never followed). Lower bound when `truncated`.
    pub size_bytes: u64,
    pub file_count: u64,
    pub symlink_count: u64,
    /// Newest mtime seen (unix seconds), including the entry itself.
    pub newest_mtime_unix: Option<i64>,
    pub age_days: Option<u64>,
    pub stale: bool,
    pub gc_candidate: bool,
    /// Why it is (or is not) a candidate, in plain words.
    pub gc_reason: String,
    pub findings: Vec<String>,
    pub unreadable: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppGroup {
    pub app: String,
    pub prefixes: u64,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixReport {
    pub root: PathBuf,
    pub root_exists: bool,
    pub stale_days: u64,
    pub entries: Vec<PrefixEntry>,
    /// Apps with more than one hash prefix (old builds accumulate
    /// here). Which one is current cannot be known from the root
    /// alone, so this is reported, never acted on.
    pub multi_prefix_apps: Vec<AppGroup>,
}

impl PrefixReport {
    pub fn total_size_bytes(&self) -> u64 {
        self.entries.iter().map(|e| e.size_bytes).sum()
    }
    pub fn candidate_count(&self) -> usize {
        self.entries.iter().filter(|e| e.gc_candidate).count()
    }
    pub fn candidate_bytes(&self) -> u64 {
        self.entries
            .iter()
            .filter(|e| e.gc_candidate)
            .map(|e| e.size_bytes)
            .sum()
    }

    pub fn to_json(&self) -> String {
        let entries: Vec<String> = self.entries.iter().map(entry_json).collect();
        let groups: Vec<String> = self
            .multi_prefix_apps
            .iter()
            .map(|g| {
                format!(
                    "{{\"app\":{},\"prefixes\":{},\"size_bytes\":{}}}",
                    crate::json::string(&g.app),
                    g.prefixes,
                    g.size_bytes
                )
            })
            .collect();
        format!(
            "{{\"dry_run\":true,\"report_only\":true,\"root\":{},\"root_exists\":{},\
             \"stale_days\":{},\"prefix_count\":{},\"total_size_bytes\":{},\
             \"gc_candidate_count\":{},\"gc_candidate_bytes\":{},\
             \"multi_prefix_apps\":[{}],\"prefixes\":[{}]}}",
            crate::json::string(&self.root.to_string_lossy()),
            self.root_exists,
            self.stale_days,
            self.entries.len(),
            self.total_size_bytes(),
            self.candidate_count(),
            self.candidate_bytes(),
            groups.join(","),
            entries.join(","),
        )
    }
}

fn entry_json(e: &PrefixEntry) -> String {
    format!(
        "{{\"name\":{},\"path\":{},\"app\":{},\"hash_prefix\":{},\"health\":{},\
         \"size_bytes\":{},\"file_count\":{},\"symlink_count\":{},\
         \"newest_mtime_unix\":{},\"age_days\":{},\"stale\":{},\
         \"gc_candidate\":{},\"gc_reason\":{},\"findings\":{},\
         \"unreadable\":{},\"truncated\":{}}}",
        crate::json::string(&e.name),
        crate::json::string(&e.path.to_string_lossy()),
        crate::json::opt_string(&e.app),
        crate::json::opt_string(&e.hash_prefix),
        crate::json::string(e.health.name()),
        e.size_bytes,
        e.file_count,
        e.symlink_count,
        e.newest_mtime_unix
            .map(|v| v.to_string())
            .unwrap_or_else(|| "null".into()),
        e.age_days
            .map(|v| v.to_string())
            .unwrap_or_else(|| "null".into()),
        e.stale,
        e.gc_candidate,
        crate::json::string(&e.gc_reason),
        crate::json::string_array(&e.findings),
        e.unreadable,
        e.truncated,
    )
}

/// Default prefix root for a home dir: `~/.local/share/universal/wine`
/// (same root `plan::wine_prefix` places `<app>-<hashprefix>` under).
pub fn default_root(home: &Path) -> PathBuf {
    home.join(".local/share/universal/wine")
}

/// Parse a `<app>-<16 hex>` prefix dir name. The app half must be
/// exactly what `plan::sanitize_app_name` would emit (round-trip),
/// so a name this engine could never have created is unknown.
pub fn parse_prefix_name(name: &str) -> Option<(String, String)> {
    let (app, hash) = name.rsplit_once('-')?;
    if hash.len() != HASH_PREFIX_LEN || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    if crate::plan::sanitize_app_name(app).ok().as_deref() != Some(app) {
        return None;
    }
    Some((app.to_string(), hash.to_ascii_lowercase()))
}

fn mtime_unix(md: &std::fs::Metadata) -> Option<i64> {
    let t = md.modified().ok()?;
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).ok(),
        Err(e) => i64::try_from(e.duration().as_secs()).ok().map(|s| -s),
    }
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Debug)]
pub enum ScanError {
    /// Root exists but is a symlink: refuse rather than follow it
    /// into a tree the caller did not name.
    RootSymlink(PathBuf),
    RootNotDirectory(PathBuf),
    Io(PathBuf, std::io::Error),
}

impl std::fmt::Display for ScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScanError::RootSymlink(p) => write!(
                f,
                "prefix root {} is a symlink; refusing to follow it (report-only scan)",
                p.display()
            ),
            ScanError::RootNotDirectory(p) => {
                write!(f, "prefix root {} is not a directory", p.display())
            }
            ScanError::Io(p, e) => write!(f, "{}: {e}", p.display()),
        }
    }
}
impl std::error::Error for ScanError {}

/// Scan `root` read-only. A missing root is a normal empty report
/// (nothing is created). `now_unix` is injected for testability.
pub fn scan(root: &Path, stale_days: u64, now_unix: i64) -> Result<PrefixReport, ScanError> {
    let md = match std::fs::symlink_metadata(root) {
        Ok(md) => md,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(PrefixReport {
                root: root.to_path_buf(),
                root_exists: false,
                stale_days,
                entries: Vec::new(),
                multi_prefix_apps: Vec::new(),
            });
        }
        Err(e) => return Err(ScanError::Io(root.to_path_buf(), e)),
    };
    if md.file_type().is_symlink() {
        return Err(ScanError::RootSymlink(root.to_path_buf()));
    }
    if !md.is_dir() {
        return Err(ScanError::RootNotDirectory(root.to_path_buf()));
    }

    let mut names: Vec<String> = Vec::new();
    let rd = std::fs::read_dir(root).map_err(|e| ScanError::Io(root.to_path_buf(), e))?;
    for item in rd {
        let item = item.map_err(|e| ScanError::Io(root.to_path_buf(), e))?;
        names.push(item.file_name().to_string_lossy().into_owned());
    }
    names.sort();

    let entries: Vec<PrefixEntry> = names
        .iter()
        .map(|n| scan_entry(&root.join(n), n, stale_days, now_unix))
        .collect();

    let mut by_app: BTreeMap<String, AppGroup> = BTreeMap::new();
    for e in &entries {
        if let Some(app) = &e.app {
            let g = by_app.entry(app.clone()).or_insert(AppGroup {
                app: app.clone(),
                prefixes: 0,
                size_bytes: 0,
            });
            g.prefixes += 1;
            g.size_bytes += e.size_bytes;
        }
    }
    let multi_prefix_apps = by_app.into_values().filter(|g| g.prefixes > 1).collect();

    Ok(PrefixReport {
        root: root.to_path_buf(),
        root_exists: true,
        stale_days,
        entries,
        multi_prefix_apps,
    })
}

fn scan_entry(path: &Path, name: &str, stale_days: u64, now_unix: i64) -> PrefixEntry {
    let parsed = parse_prefix_name(name);
    let (app, hash_prefix) = match &parsed {
        Some((a, h)) => (Some(a.clone()), Some(h.clone())),
        None => (None, None),
    };
    let mut e = PrefixEntry {
        name: name.to_string(),
        path: path.to_path_buf(),
        app,
        hash_prefix,
        health: Health::UnknownName,
        size_bytes: 0,
        file_count: 0,
        symlink_count: 0,
        newest_mtime_unix: None,
        age_days: None,
        stale: false,
        gc_candidate: false,
        gc_reason: String::new(),
        findings: Vec::new(),
        unreadable: 0,
        truncated: false,
    };

    let md = match std::fs::symlink_metadata(path) {
        Ok(md) => md,
        Err(err) => {
            e.findings.push(format!("unreadable-entry: {err}"));
            e.unreadable += 1;
            e.gc_reason = "not a candidate: entry could not be inspected".into();
            return e;
        }
    };
    e.newest_mtime_unix = mtime_unix(&md);

    if md.file_type().is_symlink() {
        e.health = Health::Symlink;
        e.symlink_count = 1;
        e.size_bytes = md.len();
        e.findings
            .push("top-level-symlink: never followed by this scan".into());
        finish(&mut e, stale_days, now_unix);
        e.gc_reason = "not a candidate: symlink (target ownership unknown)".into();
        return e;
    }
    if !md.is_dir() {
        e.health = Health::NotDirectory;
        e.file_count = 1;
        e.size_bytes = md.len();
        e.findings.push("not-a-directory".into());
        finish(&mut e, stale_days, now_unix);
        e.gc_reason = "not a candidate: not a prefix directory".into();
        return e;
    }

    // Real directory: walk it without following symlinks.
    let mut seen: u64 = 0;
    let mut stack: Vec<PathBuf> = vec![path.to_path_buf()];
    let mut top_level: Vec<String> = Vec::new();
    while let Some(dir) = stack.pop() {
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => {
                e.unreadable += 1;
                continue;
            }
        };
        for item in rd {
            let item = match item {
                Ok(i) => i,
                Err(_) => {
                    e.unreadable += 1;
                    continue;
                }
            };
            seen += 1;
            if seen > MAX_ENTRIES_PER_PREFIX {
                e.truncated = true;
                stack.clear();
                break;
            }
            let child = item.path();
            if dir == path {
                top_level.push(item.file_name().to_string_lossy().into_owned());
            }
            let cmd = match std::fs::symlink_metadata(&child) {
                Ok(m) => m,
                Err(_) => {
                    e.unreadable += 1;
                    continue;
                }
            };
            if let Some(t) = mtime_unix(&cmd) {
                e.newest_mtime_unix = Some(e.newest_mtime_unix.map_or(t, |cur| cur.max(t)));
            }
            if cmd.file_type().is_symlink() {
                // Normal inside a prefix (dosdevices/c: -> ../drive_c,
                // z: -> /); counted, never followed, not a finding.
                e.symlink_count += 1;
                e.size_bytes += cmd.len();
            } else if cmd.is_dir() {
                stack.push(child);
            } else {
                e.file_count += 1;
                e.size_bytes += cmd.len();
            }
        }
    }
    if e.truncated {
        e.findings.push(format!(
            "traversal-truncated: more than {MAX_ENTRIES_PER_PREFIX} entries; size is a lower bound"
        ));
    }
    if e.unreadable > 0 {
        e.findings
            .push(format!("unreadable-entries: {}", e.unreadable));
    }

    let has = |n: &str| top_level.iter().any(|t| t == n);
    let empty = top_level.is_empty();
    let drive_c_ok = check_drive_c(path, &mut e.findings);
    let system_reg = check_reg(path, "system.reg", &mut e.findings);
    let user_reg = check_reg(path, "user.reg", &mut e.findings);
    if !empty {
        if !has("drive_c") {
            e.findings.push("missing-drive_c".into());
        }
        if !has("system.reg") {
            e.findings.push("missing-system.reg".into());
        }
        if !has("user.reg") {
            e.findings.push("missing-user.reg".into());
        }
        if !has("dosdevices") {
            e.findings.push("missing-dosdevices".into());
        }
    }

    let corrupt = e.findings.iter().any(|f| {
        f.starts_with("bad-reg-header")
            || f.starts_with("empty-reg")
            || f.starts_with("reg-symlink")
            || f.starts_with("drive_c-not-a-directory")
            || f.starts_with("drive_c-symlink")
    });
    e.health = if parsed.is_none() {
        e.findings
            .push("unknown-name: not a <app>-<16 hex> name this engine creates".into());
        Health::UnknownName
    } else if empty {
        Health::Empty
    } else if corrupt {
        Health::Corrupt
    } else if drive_c_ok && system_reg && user_reg && has("dosdevices") {
        Health::Healthy
    } else {
        Health::Incomplete
    };

    finish(&mut e, stale_days, now_unix);

    // Conservative candidacy (see module docs). Healthy/stale,
    // corrupt-but-populated, unknown, and unreadable prefixes are
    // reported, never candidates.
    let never_populated = e.health == Health::Empty
        || (e.health == Health::Incomplete && !has("drive_c") && !has("system.reg"));
    e.gc_candidate =
        parsed.is_some() && never_populated && e.stale && !e.truncated && e.unreadable == 0;
    e.gc_reason = if e.gc_candidate {
        format!(
            "candidate (dry-run only): {} and untouched for {}d (>= {stale_days}d); \
             Wine never populated it",
            e.health.name(),
            e.age_days.unwrap_or(0)
        )
    } else if parsed.is_none() {
        "not a candidate: unknown name (not created by this engine)".into()
    } else if e.health == Health::Healthy && e.stale {
        "not a candidate: healthy but stale; may hold saves/settings — \
         reclaiming it is a user decision, not this report's"
            .into()
    } else if never_populated && !e.stale {
        format!(
            "not a candidate yet: {} but only {}d old (< {stale_days}d); \
             may be a first run still in progress",
            e.health.name(),
            e.age_days.unwrap_or(0)
        )
    } else if e.truncated || e.unreadable > 0 {
        "not a candidate: scan incomplete (truncated/unreadable)".into()
    } else {
        format!(
            "not a candidate: {} prefix with content; report-only",
            e.health.name()
        )
    };
    e
}

fn finish(e: &mut PrefixEntry, stale_days: u64, now_unix: i64) {
    if let Some(t) = e.newest_mtime_unix {
        if t > now_unix {
            e.findings.push("future-mtime".into());
            e.age_days = Some(0);
        } else {
            e.age_days = Some(((now_unix - t) / 86_400) as u64);
        }
    }
    e.stale = e.age_days.is_some_and(|a| a >= stale_days);
}

/// `drive_c` must be a real directory. Returns true when it is.
fn check_drive_c(prefix: &Path, findings: &mut Vec<String>) -> bool {
    let p = prefix.join("drive_c");
    match std::fs::symlink_metadata(&p) {
        Ok(md) if md.file_type().is_symlink() => {
            findings.push("drive_c-symlink".into());
            false
        }
        Ok(md) if md.is_dir() => true,
        Ok(_) => {
            findings.push("drive_c-not-a-directory".into());
            false
        }
        Err(_) => false, // missing-* finding added by caller
    }
}

/// A registry file, when present, must be a regular file starting
/// with the Wine registry header. Reads at most the header bytes.
/// Returns true only for a present, well-formed registry.
fn check_reg(prefix: &Path, name: &str, findings: &mut Vec<String>) -> bool {
    let p = prefix.join(name);
    let md = match std::fs::symlink_metadata(&p) {
        Ok(md) => md,
        Err(_) => return false,
    };
    if md.file_type().is_symlink() {
        findings.push(format!("reg-symlink: {name}"));
        return false;
    }
    if !md.is_file() || md.len() == 0 {
        findings.push(format!("empty-reg: {name}"));
        return false;
    }
    let mut buf = vec![0u8; REG_HEADER.len()];
    let read = std::fs::File::open(&p).and_then(|mut f| f.read_exact(&mut buf));
    match read {
        Ok(()) if buf == REG_HEADER => true,
        Ok(()) => {
            findings.push(format!("bad-reg-header: {name}"));
            false
        }
        Err(_) => {
            // Shorter than the header or unreadable: either way it
            // is not a registry Wine wrote.
            findings.push(format!("bad-reg-header: {name}"));
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000; // fixed "now" for age maths
    const DAY: i64 = 86_400;

    fn root(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("engine-wine-prefix-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn healthy_prefix(root: &Path, name: &str) -> PathBuf {
        let p = root.join(name);
        std::fs::create_dir_all(p.join("drive_c/windows")).unwrap();
        std::fs::create_dir_all(p.join("dosdevices")).unwrap();
        std::fs::write(p.join("drive_c/windows/win.ini"), b"x").unwrap();
        for reg in ["system.reg", "user.reg"] {
            std::fs::write(p.join(reg), b"WINE REGISTRY Version 2\n;; x\n").unwrap();
        }
        p
    }

    #[test]
    fn name_parsing_round_trips_sanitizer() {
        assert_eq!(
            parse_prefix_name("cool-game-0123456789abcdef"),
            Some(("cool-game".into(), "0123456789abcdef".into()))
        );
        // Uppercase hash normalizes; app with dots/underscores ok.
        assert_eq!(
            parse_prefix_name("my.game_v2-0123456789ABCDEF"),
            Some(("my.game_v2".into(), "0123456789abcdef".into()))
        );
        for bad in [
            "cool-game",                    // no hash
            "cool-game-0123",               // short hash
            "cool-game-0123456789abcdeg",   // non-hex
            "cool game-0123456789abcdef",   // unsanitized app
            "-0123456789abcdef",            // empty app
            "..-0123456789abcdef",          // traversal-ish app
            "cool-game-0123456789abcdef-x", // trailing junk
        ] {
            assert_eq!(parse_prefix_name(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn missing_root_is_empty_report_and_creates_nothing() {
        let dir = root("missing");
        let missing = dir.join("nope");
        let r = scan(&missing, DEFAULT_STALE_DAYS, NOW).unwrap();
        assert!(!r.root_exists);
        assert!(r.entries.is_empty());
        assert!(!missing.exists(), "scan created the root");
        assert!(r.to_json().contains("\"dry_run\":true"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn healthy_stale_is_reported_never_candidate() {
        let dir = root("healthy");
        healthy_prefix(&dir, "game-0123456789abcdef");
        // Age everything far past the threshold via injected now.
        let r = scan(&dir, 90, NOW + 365 * DAY).unwrap();
        // Files were just written (real mtime << NOW), so stale.
        let e = &r.entries[0];
        assert_eq!(e.health, Health::Healthy, "{:?}", e.findings);
        assert!(e.stale);
        assert!(!e.gc_candidate, "healthy stale must not be a candidate");
        assert!(e.gc_reason.contains("saves/settings"), "{}", e.gc_reason);
        assert!(e.size_bytes > 0 && e.file_count == 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_old_is_candidate_empty_young_is_not() {
        let dir = root("empty");
        std::fs::create_dir_all(dir.join("game-0123456789abcdef")).unwrap();
        let old = scan(&dir, 90, NOW + 365 * DAY).unwrap();
        assert_eq!(old.entries[0].health, Health::Empty);
        assert!(old.entries[0].gc_candidate, "{}", old.entries[0].gc_reason);
        assert_eq!(old.candidate_count(), 1);
        // Same prefix, threshold beyond its age: not yet.
        let young = scan(&dir, 100_000, NOW + 365 * DAY).unwrap();
        assert!(!young.entries[0].gc_candidate);
        assert!(young.entries[0].gc_reason.contains("in progress"));
        // And nothing was deleted by either scan.
        assert!(dir.join("game-0123456789abcdef").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_and_incomplete_classification() {
        let dir = root("corrupt");
        // Bad registry header -> corrupt, populated -> not candidate.
        let p = healthy_prefix(&dir, "bad-0123456789abcdef");
        std::fs::write(p.join("system.reg"), b"not a registry at all......").unwrap();
        // Only a stray file, no drive_c/system.reg -> incomplete,
        // never-populated, candidate when old.
        let q = dir.join("half-0123456789abcdef");
        std::fs::create_dir_all(&q).unwrap();
        std::fs::write(q.join("stray.txt"), b"x").unwrap();
        // drive_c present but regs missing -> incomplete with
        // content, not a candidate.
        let s = dir.join("partial-0123456789abcdef");
        std::fs::create_dir_all(s.join("drive_c")).unwrap();

        let r = scan(&dir, 90, NOW + 365 * DAY).unwrap();
        let by = |n: &str| r.entries.iter().find(|e| e.name.starts_with(n)).unwrap();
        assert_eq!(by("bad-").health, Health::Corrupt);
        assert!(by("bad-")
            .findings
            .iter()
            .any(|f| f.starts_with("bad-reg-header")));
        assert!(!by("bad-").gc_candidate);
        assert_eq!(by("half-").health, Health::Incomplete);
        assert!(by("half-").gc_candidate, "{}", by("half-").gc_reason);
        assert_eq!(by("partial-").health, Health::Incomplete);
        assert!(!by("partial-").gc_candidate);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_symlink_and_file_are_never_candidates() {
        let dir = root("unknown");
        std::fs::create_dir_all(dir.join("random-dir")).unwrap();
        std::fs::write(dir.join("game-0123456789abcdef"), b"file not dir").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&dir, dir.join("link-0123456789abcdef")).unwrap();
        let r = scan(&dir, 0, NOW + 365 * DAY).unwrap();
        for e in &r.entries {
            assert!(!e.gc_candidate, "{} must not be a candidate", e.name);
        }
        let by = |n: &str| r.entries.iter().find(|e| e.name.starts_with(n)).unwrap();
        assert_eq!(by("random").health, Health::UnknownName);
        assert_eq!(by("game-").health, Health::NotDirectory);
        #[cfg(unix)]
        assert_eq!(by("link-").health, Health::Symlink);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_prefix_apps_grouped_and_json_shape() {
        let dir = root("multi");
        healthy_prefix(&dir, "game-0123456789abcdef");
        healthy_prefix(&dir, "game-fedcba9876543210");
        healthy_prefix(&dir, "solo-0123456789abcdef");
        let r = scan(&dir, 90, NOW).unwrap();
        assert_eq!(r.multi_prefix_apps.len(), 1);
        assert_eq!(r.multi_prefix_apps[0].app, "game");
        assert_eq!(r.multi_prefix_apps[0].prefixes, 2);
        let j = r.to_json();
        for needle in [
            "\"report_only\":true",
            "\"prefix_count\":3",
            "\"gc_candidate_count\":0",
            "\"health\":\"healthy\"",
            "\"app\":\"game\"",
        ] {
            assert!(j.contains(needle), "missing {needle} in {j}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_root_is_refused_and_inner_symlinks_not_followed() {
        let dir = root("links");
        let p = healthy_prefix(&dir, "game-0123456789abcdef");
        // dosdevices-style links are normal and must not inflate
        // size by following them (z: -> / would be catastrophic).
        std::os::unix::fs::symlink("/", p.join("dosdevices/z:")).unwrap();
        std::os::unix::fs::symlink("../drive_c", p.join("dosdevices/c:")).unwrap();
        let r = scan(&dir, 90, NOW).unwrap();
        let e = &r.entries[0];
        assert_eq!(e.health, Health::Healthy, "{:?}", e.findings);
        assert_eq!(e.symlink_count, 2);
        assert!(
            e.size_bytes < 10_000,
            "followed a symlink: {}",
            e.size_bytes
        );

        let link_root = dir.join("root-link");
        std::os::unix::fs::symlink(&dir, &link_root).unwrap();
        assert!(matches!(
            scan(&link_root, 90, NOW),
            Err(ScanError::RootSymlink(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
