//! engine-wine CLI.
//!
//!   engine-wine probe [--json]
//!   engine-wine preflight <file.exe> [--json]
//!   engine-wine plan <file.exe> [--app NAME] [--wine PATH]
//!                    [--prefix-root DIR] [--env KEY=VALUE]...
//!                    [--human] [--exec] [-- <args for the .exe>...]
//!
//! `plan` is dry-run by default: it prints the JSON launch plan and
//! touches nothing. `--exec` is the only way anything is spawned, and
//! it refuses when the required loader is absent (wine/wine64 for
//! amd64 PE, wine32/WoW64 for i386 PE). ARM64 PE is rejected.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use engine_wine::{hash, pe, plan, probe};

const USAGE: &str = "\
engine-wine — Windows PE (amd64 + i386/WoW64) via Wine, Universal engine (Debian Trixie)

USAGE:
  engine-wine probe [--json]
  engine-wine preflight <file.exe> [--json]
  engine-wine plan <file.exe> [--app NAME] [--wine PATH] [--prefix-root DIR]
                   [--env KEY=VALUE]... [--human] [--exec] [-- <exe args>...]
  engine-wine --help | --version

plan is DRY-RUN by default (JSON to stdout, nothing spawned, no prefix
created). --exec runs it, and refuses if the required loader is absent
(amd64: wine/wine64; i386: wine32/WoW64). ARM64 PE is rejected.
WINEPREFIX defaults to ~/.local/share/universal/wine/<app>-<hashprefix>
(per-hash+app; hashprefix = first 16 hex of the exe's SHA-256).";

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
        Some("preflight") => cmd_preflight(&args[1..]),
        Some("plan") => cmd_plan(&args[1..]),
        Some(other) => Err(format!("unknown command {other:?}\n\n{USAGE}")),
    }
}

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
    exe_args: Vec<String>,
}

fn parse_plan_args(args: &[String]) -> Result<PlanArgs, String> {
    let mut out = PlanArgs {
        exe: PathBuf::new(),
        app: None,
        wine: None,
        prefix_root: None,
        env: Vec::new(),
        human: false,
        exec: false,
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
    Ok(out)
}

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
            println!("dry-run: nothing spawned, no prefix created (add --exec to run)");
        } else {
            println!("{}", plan.to_json());
        }
        return Ok(0);
    }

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
