//! CLI integration: synthetic PE, dry-run default, no Wine required.
use std::path::PathBuf;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_engine-wine")
}

fn fixture(tag: &str, machine: u16) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!("engine-wine-cli-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let exe = dir.join("Cool Game.exe");
    std::fs::write(&exe, engine_wine::pe::synthetic_pe(machine)).unwrap();
    (dir, exe)
}

#[test]
fn plan_dry_run_json_creates_nothing() {
    let (dir, exe) = fixture("plan", engine_wine::pe::MACHINE_AMD64);
    let prefix_root = dir.join("prefixes");
    let out = Command::new(bin())
        .args([
            "plan",
            exe.to_str().unwrap(),
            "--prefix-root",
            prefix_root.to_str().unwrap(),
            "--",
            "--fullscreen",
        ])
        // Empty-ish PATH: wine absent must still produce a plan.
        .env("PATH", "/nonexistent")
        .env("SECRET_TOKEN", "must-not-leak")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8(out.stdout).unwrap();
    assert!(s.contains("\"dry_run\":true"), "{s}");
    assert!(s.contains("\"wine_found\":false"), "{s}");
    assert!(s.contains("\"app\":\"Cool-Game\""), "{s}");
    // Per-hash+app prefix: <app>-<first 16 hex of SHA-256(exe)>.
    let hash = engine_wine::hash::sha256_hex(&engine_wine::pe::synthetic_pe(
        engine_wine::pe::MACHINE_AMD64,
    ));
    assert!(s.contains(&format!("\"binary_hash\":\"{hash}\"")), "{s}");
    assert!(
        s.contains(&format!("\"hash_prefix\":\"{}\"", &hash[..16])),
        "{s}"
    );
    assert!(
        s.contains(&format!("Cool-Game-{}", &hash[..16])),
        "prefix not per-hash+app: {s}"
    );
    assert!(s.contains("\"arch\":\"amd64\""), "{s}");
    assert!(s.contains("\"loader_required\":\"wine/wine64\""), "{s}");
    assert!(s.contains("--fullscreen"), "{s}");
    assert!(s.contains("WINEPREFIX"), "{s}");
    assert!(!s.contains("must-not-leak"), "env leaked: {s}");
    assert!(!prefix_root.exists(), "dry-run created the prefix");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn preflight_accepts_i386_rejects_arm64_and_probe_is_graceful() {
    // i386: accepted via WoW64.
    let (dir, exe) = fixture("i386", engine_wine::pe::MACHINE_I386);
    let out = Command::new(bin())
        .args(["preflight", exe.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "i386 must be accepted: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8(out.stdout).unwrap();
    assert!(s.contains("\"machine_name\":\"i386\""), "{s}");
    assert!(s.contains("\"ok\":true"), "{s}");
    assert!(s.contains("\"wow64\":true"), "{s}");
    let _ = std::fs::remove_dir_all(&dir);

    // ARM64: rejected, named for what it is.
    let (dir, exe) = fixture("arm64", engine_wine::pe::MACHINE_ARM64);
    for extra in [&["--json"][..], &[][..]] {
        let mut args = vec!["preflight", exe.to_str().unwrap()];
        args.extend_from_slice(extra);
        let out = Command::new(bin()).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "ARM64 must be rejected");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(text.contains("arm64"), "{text}");
    }
    // A plan for ARM64 is refused too, dry-run included.
    let out = Command::new(bin())
        .args(["plan", exe.to_str().unwrap()])
        .env("PATH", "/nonexistent")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("arm64"));
    let _ = std::fs::remove_dir_all(&dir);

    let out = Command::new(bin())
        .args(["probe", "--json"])
        .env("PATH", "/nonexistent")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap().trim(),
        "{\"found\":false,\"wine\":null,\"wine64\":null,\"wine32\":null,\"wow64_loader\":false}"
    );
}

#[test]
fn i386_plan_dry_run_reports_wow64_need_without_loader() {
    let (dir, exe) = fixture("i386plan", engine_wine::pe::MACHINE_I386);
    let prefix_root = dir.join("prefixes");
    let out = Command::new(bin())
        .args([
            "plan",
            exe.to_str().unwrap(),
            "--prefix-root",
            prefix_root.to_str().unwrap(),
        ])
        .env("PATH", "/nonexistent")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "dry-run i386 plan: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8(out.stdout).unwrap();
    assert!(s.contains("\"arch\":\"i386\""), "{s}");
    assert!(s.contains("\"wow64\":true"), "{s}");
    assert!(s.contains("\"loader_required\":\"wine32/WoW64\""), "{s}");
    assert!(s.contains("\"loader_found\":false"), "{s}");
    assert!(s.contains("wine32:i386"), "install hint missing: {s}");
    assert!(s.contains("\"WINEARCH\":\"win64\""), "{s}");
    let hash = engine_wine::hash::sha256_hex(&engine_wine::pe::synthetic_pe(
        engine_wine::pe::MACHINE_I386,
    ));
    assert!(s.contains(&format!("Cool-Game-{}", &hash[..16])), "{s}");
    assert!(!prefix_root.exists(), "dry-run created the prefix");
    let _ = std::fs::remove_dir_all(&dir);
}

fn fake_loader(dir: &std::path::Path, name: &str) {
    use std::os::unix::fs::PermissionsExt;
    let p = dir.join(name);
    std::fs::write(&p, "#!/bin/sh\necho wine-10.0\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn i386_exec_refuses_without_wow64_loader_even_with_wine64() {
    let (dir, exe) = fixture("i386exec", engine_wine::pe::MACHINE_I386);
    // No loader at all.
    let out = Command::new(bin())
        .args([
            "plan",
            exe.to_str().unwrap(),
            "--exec",
            "--accept-guardian-ask",
        ])
        .env("PATH", "/nonexistent")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("cannot --exec"), "{err}");
    assert!(err.contains("wine32/WoW64"), "{err}");

    // wine64 alone does not satisfy the WoW64 loader requirement.
    fake_loader(&dir, "wine64");
    let out = Command::new(bin())
        .args([
            "plan",
            exe.to_str().unwrap(),
            "--exec",
            "--accept-guardian-ask",
        ])
        .env("PATH", &dir)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "wine64-only must refuse i386 --exec"
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("wine32/WoW64"));

    // ...but a dry-run plan with wine64-only still reports, exit 0.
    let out = Command::new(bin())
        .args(["plan", exe.to_str().unwrap()])
        .env("PATH", &dir)
        .output()
        .unwrap();
    assert!(out.status.success());
    let s = String::from_utf8(out.stdout).unwrap();
    assert!(s.contains("\"loader_found\":false"), "{s}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn i386_exec_runs_with_fake_wine32_and_creates_hash_prefix() {
    let (dir, exe) = fixture("i386run", engine_wine::pe::MACHINE_I386);
    fake_loader(&dir, "wine32");
    let prefix_root = dir.join("prefixes");
    let out = Command::new(bin())
        .args([
            "plan",
            exe.to_str().unwrap(),
            "--prefix-root",
            prefix_root.to_str().unwrap(),
            "--exec",
            "--accept-guardian-ask",
        ])
        .env("PATH", &dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let hash = engine_wine::hash::sha256_hex(&engine_wine::pe::synthetic_pe(
        engine_wine::pe::MACHINE_I386,
    ));
    let prefix = prefix_root.join(format!("Cool-Game-{}", &hash[..16]));
    assert!(
        prefix.is_dir(),
        "exec must create per-hash+app prefix {}",
        prefix.display()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn same_app_different_binary_gets_different_prefix() {
    let (dir, exe) = fixture("hashprefix", engine_wine::pe::MACHINE_AMD64);
    let prefix_root = dir.join("prefixes");
    let plan_prefix = |exe: &std::path::Path| -> String {
        let out = Command::new(bin())
            .args([
                "plan",
                exe.to_str().unwrap(),
                "--prefix-root",
                prefix_root.to_str().unwrap(),
            ])
            .env("PATH", "/nonexistent")
            .output()
            .unwrap();
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        // Extract the wineprefix value (no JSON parser in std-only tests).
        let key = "\"wineprefix\":\"";
        let start = s.find(key).unwrap() + key.len();
        s[start..s[start..].find('"').unwrap() + start].to_string()
    };
    let first = plan_prefix(&exe);
    // Same name/app, different bytes (a "new build") -> new prefix.
    let mut bytes = engine_wine::pe::synthetic_pe(engine_wine::pe::MACHINE_AMD64);
    bytes.push(0x42);
    std::fs::write(&exe, &bytes).unwrap();
    let second = plan_prefix(&exe);
    assert_ne!(first, second);
    assert!(first.contains("Cool-Game-"), "{first}");
    assert!(second.contains("Cool-Game-"), "{second}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn exec_without_wine_refuses() {
    let (dir, exe) = fixture("exec", engine_wine::pe::MACHINE_AMD64);
    let out = Command::new(bin())
        .args([
            "plan",
            exe.to_str().unwrap(),
            "--exec",
            "--accept-guardian-ask",
        ])
        .env("PATH", "/nonexistent")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot --exec"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn exec_without_accept_guardian_ask_refuses_and_creates_nothing() {
    // Guardian gate (mirrors engine-dos): --exec alone must not
    // silently approve the \u{00a7}5 `ask` capabilities, even with a
    // working loader present. Nothing spawned, no prefix created.
    let (dir, exe) = fixture("guardianask", engine_wine::pe::MACHINE_AMD64);
    fake_loader(&dir, "wine64");
    let prefix_root = dir.join("prefixes");
    let out = Command::new(bin())
        .args([
            "plan",
            exe.to_str().unwrap(),
            "--prefix-root",
            prefix_root.to_str().unwrap(),
            "--exec",
        ])
        .env("PATH", &dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("guardian ask capabilities unresolved"),
        "{err}"
    );
    for cap in [
        "fs-read-home",
        "fs-write-home",
        "network",
        "clipboard",
        "devices",
    ] {
        assert!(err.contains(cap), "missing {cap}: {err}");
    }
    assert!(err.contains("--accept-guardian-ask"), "{err}");
    assert!(!prefix_root.exists(), "refusal must create no prefix root");

    // The accept flag without --exec is a usage error, not a
    // remembered approval.
    let out = Command::new(bin())
        .args(["plan", exe.to_str().unwrap(), "--accept-guardian-ask"])
        .env("PATH", &dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr)
        .contains("--accept-guardian-ask is only valid with plan --exec"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn guardian_ask_set_is_exactly_the_spec_ask_capabilities() {
    assert_eq!(
        engine_wine::plan::guardian_ask_capabilities(),
        vec![
            "fs-read-home",
            "fs-write-home",
            "network",
            "clipboard",
            "devices"
        ]
    );
}
