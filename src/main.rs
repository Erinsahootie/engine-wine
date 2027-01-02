//! engine-wine CLI.
//!
//!   engine-wine probe [--json]
//!   engine-wine graphics [--json]
//!   engine-wine prefixes [--prefix-root DIR] [--stale-days N] [--human]
//!   engine-wine preflight <file.exe> [--json]
//!   engine-wine plan <file.exe> [--app NAME] [--wine PATH]
//!                    [--prefix-root DIR] [--env KEY=VALUE]...
//!                    [--human] [--exec --accept-guardian-ask]
//!                    [-- <args for the .exe>...]
//!
//! `plan` is dry-run by default: it prints the JSON launch plan and
//! touches nothing. `--exec` is the only way anything is spawned, and
//! it refuses when the required loader is absent (wine/wine64 for
//! amd64 PE, wine32/WoW64 for i386 PE). It also refuses without
//! `--accept-guardian-ask`: the §5 foreign-engine defaults mark
//! fs-read-home/fs-write-home/network/clipboard/devices `ask`
//! (ask = prompt the user), and `--exec` alone must not silently
//! approve them — same gate as engine-dos. ARM64 PE is rejected.
//! Headless engine: probe/plan JSON is surfaced by the launcher
//! and GUI; this crate draws no UI.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use engine_wine::{graphics, hash, pe, plan, prefix, probe};

const USAGE: &str = "\
engine-wine — Windows PE (amd64 + i386/WoW64) via Wine, Universal engine (Debian Trixie)

USAGE:
  engine-wine probe [--json]
  engine-wine graphics [--json]
  engine-wine prefixes [--prefix-root DIR] [--stale-days N] [--human]
  engine-wine preflight <file.exe> [--json]
  engine-wine plan <file.exe> [--app NAME] [--wine PATH] [--prefix-root DIR]
                   [--env KEY=VALUE]... [--human]
                   [--exec --accept-guardian-ask] [-- <exe args>...]
  engine-wine --help | --version

plan is DRY-RUN by default (JSON to stdout, nothing spawned, no prefix
created). --exec runs it, and refuses if the required loader is absent
(amd64: wine/wine64; i386: wine32/WoW64). --exec also requires
--accept-guardian-ask, the explicit allow-once answer for the guardian
ask capabilities (fs-read-home, fs-write-home, network, clipboard,
devices); without it nothing is spawned and no prefix is created.
ARM64 PE is rejected.
WINEPREFIX defaults to ~/.local/share/universal/wine/<app>-<hashprefix>
(per-hash+app; hashprefix = first 16 hex of the exe's SHA-256).

prefixes is a REPORT-ONLY dry-run scan of the prefix root: health
(healthy/incomplete/corrupt/empty/unknown-name), size, age, and
conservative GC candidacy. It creates, modifies, and deletes
nothing; there is no delete/prune mode. Healthy-but-stale prefixes
are reported, never candidates.";

/// CLI entry point: parse arguments, dispatch, set the exit code. Headless; output is consumed by the launcher and GUI.
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            eprintln!("engine-wine: {msg}");
            ExitCode::from(2)
        }
    }
}

/// Dispatch the CLI subcommand and return its exit code.
fn run(args: &[String]) -> Result<u8, String> {
    match args.first().map(String::as_str) {
        None | Some("--help") | Some("-h") | Some("help") => {
            println!("{USAGE}");
            Ok(0)
        }
        Some("--version") | Some("-V") => {
            println!("engine-wine {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        Some("probe") => cmd_probe(&args[1..]),
        Some("graphics") => cmd_graphics(&args[1..]),
        Some("prefixes") => cmd_prefixes(&args[1..]),
        Some("preflight") => cmd_preflight(&args[1..]),
        Some("plan") => cmd_plan(&args[1..]),
        Some(other) => Err(format!("unknown command {other:?}\n\n{USAGE}")),
    }
}

/// Run `probe`: report engine availability as JSON/human text for the UI.
fn cmd_probe(args: &[String]) -> Result<u8, String> {
    let json = args.iter().any(|a| a == "--json");
    if args.iter().any(|a| a != "--json") {
        return Err(format!("probe takes only --json\n\n{USAGE}"));
    }
    let p = probe::probe();
    if json {
        println!("{}", p.to_json());
    } else {
        for (name, b) in [
            ("wine", &p.wine),
            ("wine64", &p.wine64),
            ("wine32", &p.wine32),
        ] {
            match b {
                Some(b) => println!(
                    "{}: {} ({})",
                    b.name,
                    b.path.display(),
                    b.version.as_deref().unwrap_or("version unknown")
                ),
                None => println!("{name}: not found on PATH"),
            }
        }
        println!(
            "wow64 loader (i386 guests): {}",
            match p.wow64_loader() {
                Some(b) => b.path.display().to_string(),
                None => "not found — i386 PE needs wine32/WoW64".to_string(),
            }
        );
        if !p.found() {
            println!("hint: Debian Trixie amd64 — apt install wine64");
            println!(
                "hint: for i386 guests — dpkg --add-architecture i386, then apt install wine32:i386"
            );
        }
    }
    // Absent wine is a reportable state, not a CLI failure.
    Ok(0)
}

/// Run `graphics`: report graphics-stack detection for the UI.
fn cmd_graphics(args: &[String]) -> Result<u8, String> {
    let json = args.iter().any(|a| a == "--json");
    if args.iter().any(|a| a != "--json") {
        return Err(format!("graphics takes only --json\n\n{USAGE}"));
    }
    let g = graphics::probe();
    if json {
        println!("{}", g.to_json());
    } else {
        println!(
            "vulkan:   {}",
            if g.vulkan_present() {
                "present"
            } else {
                "not detected"
            }
        );
        for icd in &g.vulkan_icds {
            println!("  icd: {}", icd.display());
        }
        println!(
            "dxvk:     {}",
            if g.dxvk_present() {
                "present"
            } else {
                "not detected"
            }
        );
        println!(
            "vkd3d:    {}",
            if g.vkd3d_present() {
                "present"
            } else {
                "not detected"
            }
        );
        if g.proton_installs.is_empty() {
            println!("proton:   not detected");
        }
        for inst in &g.proton_installs {
            println!(
                "proton:   {} ({}) dxvk={} vkd3d={}",
                inst.name,
                inst.version.as_deref().unwrap_or("version unknown"),
                inst.has_dxvk,
                inst.has_vkd3d
            );
        }
        println!(
            "fallback tier available: {} (detection only, never auto-switched)",
            g.fallback_tier()
        );
    }
    Ok(0)
}

/// Run `prefixes`: report prefix inventory (dry-run) for the UI.
fn cmd_prefixes(args: &[String]) -> Result<u8, String> {
    let mut root: Option<PathBuf> = None;
    let mut stale_days = prefix::DEFAULT_STALE_DAYS;
    let mut human = false;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let mut take = |flag: &str| -> Result<String, String> {
            i += 1;
            args.get(i)
                .cloned()
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        match a.as_str() {
            "--prefix-root" => root = Some(PathBuf::from(take("--prefix-root")?)),
            "--stale-days" => {
                let v = take("--stale-days")?;
                stale_days = v
                    .parse::<u64>()
                    .map_err(|_| format!("--stale-days needs a non-negative integer, got {v:?}"))?;
            }
            "--human" => human = true,
            "--json" => {} // JSON is already the default.
            // Report-only is the whole point: name the refusal
            // instead of a bare "unknown flag" so nobody scripts
            // around a deletion mode that does not exist.
            "--delete" | "--prune" | "--gc" | "--apply" | "--exec" => {
                return Err(
                    "prefixes is report-only (dry-run): no delete/prune mode exists; \
                     nothing was touched"
                        .to_string(),
                )
            }
            flag => return Err(format!("unknown flag {flag}\n\n{USAGE}")),
        }
        i += 1;
    }
    let root = match root {
        Some(r) => r,
        None => {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .ok_or_else(|| "HOME is not set; pass --prefix-root DIR".to_string())?;
            prefix::default_root(&home)
        }
    };
    let report = prefix::scan(&root, stale_days, prefix::now_unix()).map_err(|e| e.to_string())?;
    if human {
        println!(
            "prefix root: {} (exists: {})",
            report.root.display(),
            report.root_exists
        );
        println!(
            "report-only dry-run: nothing created, modified, or deleted; stale threshold {stale_days}d"
        );
        for e in &report.entries {
            println!(
                "{}  {}  {} bytes  age {}d{}  {}",
                e.name,
                e.health.name(),
                e.size_bytes,
                e.age_days
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "?".into()),
                if e.gc_candidate {
                    "  GC-CANDIDATE (dry-run)"
                } else {
                    ""
                },
                e.gc_reason
            );
            for f in &e.findings {
                println!("    finding: {f}");
            }
        }
        for g in &report.multi_prefix_apps {
            println!(
                "multi-prefix app: {} has {} prefixes, {} bytes total (current one unknown from root alone)",
                g.app, g.prefixes, g.size_bytes
            );
        }
        println!(
            "total: {} prefixes, {} bytes; {} GC candidates, {} bytes (dry-run only)",
            report.entries.len(),
            report.total_size_bytes(),
            report.candidate_count(),
            report.candidate_bytes()
        );
    } else {
        println!("{}", report.to_json());
    }
    // Corruption/staleness are reportable states, not CLI failures.
    Ok(0)
}

/// Run `preflight`: validate a binary before planning.
fn cmd_preflight(args: &[String]) -> Result<u8, String> {
    let json = args.iter().any(|a| a == "--json");
    let files: Vec<&String> = args.iter().filter(|a| *a != "--json").collect();
    if files.len() != 1 {
        return Err(format!("preflight needs exactly one file\n\n{USAGE}"));
    }
    let path = Path::new(files[0]);
    // Parse first so a rejected PE still reports what it actually is.
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    match pe::parse(&bytes) {
        Ok(info) => {
            let ok = info.accepted();
            if json {
                println!(
                    "{{\"file\":{},\"ok\":{},\"pe\":{}}}",
                    engine_wine::json::string(&path.to_string_lossy()),
                    ok,
                    info.to_json()
                );
            } else if ok {
                let need = if info.is_i386 {
                    " via WoW64 (needs wine32/WoW64 loader)"
                } else {
                    ""
                };
                println!(
                    "{}: PE {} ok{} ({} sections, subsystem {:?})",
                    path.display(),
                    info.machine_name,
                    need,
                    info.sections,
                    info.subsystem
                );
            } else {
                eprintln!(
                    "{}: PE {} (0x{:04x}) — engine-wine accepts amd64 and i386 (WoW64) PE only",
                    path.display(),
                    info.machine_name,
                    info.machine
                );
            }
            Ok(if ok { 0 } else { 1 })
        }
        Err(e) => {
            if json {
                println!(
                    "{{\"file\":{},\"ok\":false,\"error\":{}}}",
                    engine_wine::json::string(&path.to_string_lossy()),
                    engine_wine::json::string(&e.to_string())
                );
                Ok(1)
            } else {
                Err(format!("{}: {e}", path.display()))
            }
        }
    }
}

struct PlanArgs {
    exe: PathBuf,
    app: Option<String>,
    wine: Option<PathBuf>,
    prefix_root: Option<PathBuf>,
    env: Vec<(String, String)>,
    human: bool,
    exec: bool,
    accept_guardian_ask: bool,
    exe_args: Vec<String>,
}

/// Parse `plan` subcommand arguments.
fn parse_plan_args(args: &[String]) -> Result<PlanArgs, String> {
    let mut out = PlanArgs {
        exe: PathBuf::new(),
        app: None,
        wine: None,
        prefix_root: None,
        env: Vec::new(),
        human: false,
        exec: false,
        accept_guardian_ask: false,
        exe_args: Vec::new(),
    };
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let take = |i: &mut usize, flag: &str| -> Result<String, String> {
            *i += 1;
            args.get(*i)
                .cloned()
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        match a.as_str() {
            "--" => {
                out.exe_args = args[i + 1..].to_vec();
                break;
            }
            "--app" => out.app = Some(take(&mut i, "--app")?),
            "--wine" => out.wine = Some(PathBuf::from(take(&mut i, "--wine")?)),
            "--prefix-root" => {
                out.prefix_root = Some(PathBuf::from(take(&mut i, "--prefix-root")?))
            }
            "--env" => {
                let kv = take(&mut i, "--env")?;
                let (k, v) = kv
                    .split_once('=')
                    .ok_or_else(|| format!("--env needs KEY=VALUE, got {kv:?}"))?;
                out.env.push((k.to_string(), v.to_string()));
            }
            "--human" => out.human = true,
            "--json" => {} // JSON is already the default for plan.
            "--exec" => out.exec = true,
            "--accept-guardian-ask" => out.accept_guardian_ask = true,
            flag if flag.starts_with('-') => return Err(format!("unknown flag {flag}\n\n{USAGE}")),
            _ => {
                if out.exe.as_os_str().is_empty() {
                    out.exe = PathBuf::from(a);
                } else {
                    return Err(format!(
                        "unexpected extra argument {a:?} (exe args go after --)"
                    ));
                }
            }
        }
        i += 1;
    }
    if out.exe.as_os_str().is_empty() {
        return Err(format!("plan needs a .exe path\n\n{USAGE}"));
    }
    if out.accept_guardian_ask && !out.exec {
        return Err("--accept-guardian-ask is only valid with plan --exec".into());
    }
    Ok(out)
}

/// Run `plan`: build (and only on explicit flags, execute) the launch plan.
fn cmd_plan(args: &[String]) -> Result<u8, String> {
    let pa = parse_plan_args(args)?;

    // Preflight gates both dry-run and exec: a plan for an ARM64 or
    // non-PE file is a lie, so refuse to build one. amd64 and i386
    // (WoW64) both plan fine; a missing loader only blocks --exec.
    let info = pe::preflight_file(&pa.exe).map_err(|e| format!("{}: {e}", pa.exe.display()))?;
    let arch = info
        .arch()
        .ok_or_else(|| format!("{}: unsupported machine", pa.exe.display()))?;
    // Per-hash+app prefix identity: SHA-256 of the whole exe, streamed.
    let binary_hash =
        hash::sha256_file_hex(&pa.exe).map_err(|e| format!("hashing {}: {e}", pa.exe.display()))?;

    let probe = probe::probe();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let inherited: Vec<(String, String)> = std::env::vars().collect();
    let plan = plan::build_plan(&plan::PlanInput {
        exe: &pa.exe,
        arch,
        binary_hash: &binary_hash,
        app: pa.app.as_deref(),
        extra_args: &pa.exe_args,
        home: home.as_deref(),
        prefix_root: pa.prefix_root.as_deref(),
        wine_override: pa.wine.as_deref(),
        probe: &probe,
        inherited_env: &inherited,
        env_overrides: &pa.env,
        dry_run: !pa.exec,
    })
    .map_err(|e| e.to_string())?;

    if !pa.exec {
        if pa.human {
            println!("app:        {}", plan.app);
            println!(
                "arch:       {}{}",
                plan.arch.name(),
                if plan.arch.is_wow64() { " (WoW64)" } else { "" }
            );
            println!("argv:       {}", plan.argv.join(" "));
            println!("WINEPREFIX: {}", plan.wineprefix.display());
            println!(
                "hash:       {} (prefix {})",
                plan.binary_hash, plan.hash_prefix
            );
            println!(
                "loader:     {} required, found: {}",
                plan.loader_required, plan.loader_found
            );
            for w in &plan.warnings {
                println!("warning:    {w}");
            }
            println!("dry-run: nothing spawned, no prefix created (add --exec --accept-guardian-ask to run)");
        } else {
            println!("{}", plan.to_json());
        }
        return Ok(0);
    }

    // Guardian gate first (mirrors engine-dos): unresolved `ask`
    // capabilities are never silently approved, and the refusal
    // happens before any prefix creation or spawn.
    let ask = plan::guardian_ask_capabilities();
    if !ask.is_empty() && !pa.accept_guardian_ask {
        return Err(format!(
            "guardian ask capabilities unresolved: {} (spec \u{00a7}5: ask = prompt \
             the user; display/audio are allowed, fs-read-system/spawn-process \
             denied). Refusing to silently approve: re-run with \
             --exec --accept-guardian-ask to allow once for this launch \
             (not remembered)",
            ask.join(", ")
        ));
    }
    eprintln!(
        "engine-wine: guardian ask accepted once: {}",
        ask.join(", ")
    );

    // --exec: explicit only, and never without the required loader
    // (wine32/WoW64 for i386, wine/wine64 for amd64). Dry-run above
    // already reported the need; here it is a hard refusal.
    if !plan.loader_found {
        return Err(format!(
            "cannot --exec: {} loader absent: {}",
            plan.loader_required,
            plan.warnings.join("; ")
        ));
    }
    std::fs::create_dir_all(&plan.wineprefix)
        .map_err(|e| format!("creating {}: {e}", plan.wineprefix.display()))?;
    eprintln!(
        "engine-wine: exec {} (WINEPREFIX={})",
        plan.argv.join(" "),
        plan.wineprefix.display()
    );
    let status = std::process::Command::new(&plan.argv[0])
        .args(&plan.argv[1..])
        .env_clear()
        .envs(&plan.env)
        .status()
        .map_err(|e| format!("spawning {}: {e}", plan.argv[0]))?;
    Ok(status.code().unwrap_or(1) as u8)
}
