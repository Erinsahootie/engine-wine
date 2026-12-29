//! CLI integration: `prefixes` dry-run GC/corruption report.
//! Report-only: no flag deletes anything, missing root is not created.
use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_engine-wine")
}

fn fixture(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("engine-wine-prefixes-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn healthy(root: &Path, name: &str) {
    let p = root.join(name);
    std::fs::create_dir_all(p.join("drive_c")).unwrap();
    std::fs::create_dir_all(p.join("dosdevices")).unwrap();
    for reg in ["system.reg", "user.reg"] {
        std::fs::write(p.join(reg), b"WINE REGISTRY Version 2\n").unwrap();
    }
}

#[test]
fn prefixes_json_report_touches_nothing() {
    let root = fixture("json");
    healthy(&root, "game-0123456789abcdef");
    std::fs::create_dir_all(root.join("empty-0123456789abcdef")).unwrap();
    let out = Command::new(bin())
        .args([
            "prefixes",
            "--prefix-root",
            root.to_str().unwrap(),
            "--stale-days",
            "0",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8(out.stdout).unwrap();
    for needle in [
        "\"dry_run\":true",
        "\"report_only\":true",
        "\"prefix_count\":2",
        "\"health\":\"healthy\"",
        "\"health\":\"empty\"",
        // stale-days 0: empty qualifies, healthy never does.
        "\"gc_candidate_count\":1",
    ] {
        assert!(s.contains(needle), "missing {needle} in {s}");
    }
    assert!(root.join("game-0123456789abcdef/system.reg").exists());
    assert!(root.join("empty-0123456789abcdef").exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn prefixes_missing_root_and_delete_flags_refused() {
    let dir = fixture("missing");
    let missing = dir.join("no-such-root");
    let out = Command::new(bin())
        .args(["prefixes", "--prefix-root", missing.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());
    let s = String::from_utf8(out.stdout).unwrap();
    assert!(s.contains("\"root_exists\":false"), "{s}");
    assert!(!missing.exists(), "report created the root");

    for flag in ["--delete", "--prune", "--gc", "--apply", "--exec"] {
        let out = Command::new(bin())
            .args(["prefixes", "--prefix-root", dir.to_str().unwrap(), flag])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{flag} must be refused");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("report-only"),
            "{flag}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    // Bad stale-days is a usage error, not a panic.
    let out = Command::new(bin())
        .args(["prefixes", "--stale-days", "-1"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn prefixes_human_output_names_candidates_and_findings() {
    let root = fixture("human");
    let bad = root.join("bad-0123456789abcdef");
    std::fs::create_dir_all(bad.join("drive_c")).unwrap();
    std::fs::write(bad.join("system.reg"), b"garbage garbage garbage").unwrap();
    let out = Command::new(bin())
        .args([
            "prefixes",
            "--prefix-root",
            root.to_str().unwrap(),
            "--human",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let s = String::from_utf8(out.stdout).unwrap();
    assert!(s.contains("report-only dry-run"), "{s}");
    assert!(s.contains("bad-0123456789abcdef  corrupt"), "{s}");
    assert!(s.contains("finding: bad-reg-header: system.reg"), "{s}");
    assert!(s.contains("0 GC candidates"), "{s}");
    let _ = std::fs::remove_dir_all(&root);
}
