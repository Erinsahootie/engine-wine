//! Launch-plan builder: argv + per-hash+app WINEPREFIX + sanitized env.
//! Building a plan never spawns anything and never creates directories;
//! execution is a separate, explicit step in the CLI (`--exec`).
//!
//! Prefix naming is per-hash+app (settled): `<app>-<hashprefix>`, the
//! first 16 hex chars of the exe's SHA-256. amd64 guests need the
//! wine/wine64 loader; i386 guests need wine32/WoW64 — the plan always
//! reports that need (`loader_required`, `wow64`), a dry-run plan is
//! built even when the loader is absent (with a warning), and `--exec`
//! refuses when the required loader is absent.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Inherited from the caller's environment. Everything else is dropped,
/// so secrets / loader hooks in the parent env cannot leak into Wine.
pub const ENV_ALLOWLIST: &[&str] = &[
    "HOME",
    "USER",
    "LOGNAME",
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TZ",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "XDG_RUNTIME_DIR",
    "XDG_SESSION_TYPE",
    "DBUS_SESSION_BUS_ADDRESS",
    "PULSE_SERVER",
];

/// Extra `--env` keys are accepted only under these prefixes (graphics /
/// Wine tuning knobs), on top of the allowlist above.
pub const ENV_EXTRA_PREFIXES: &[&str] = &["WINE", "DXVK_", "VKD3D_", "MESA_", "PROTON_"];

/// Never accepted, even via `--env`: dynamic-loader injection vectors and
/// the two keys the plan itself owns.
pub const ENV_DENYLIST: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "WINEPREFIX",
    "WINEARCH",
];

/// Spec \u{00a7}5 foreign-engine guardian defaults (spec vocabulary),
/// recorded in every plan (\u{00a7}6). Same table as engine-darling/dos.
pub const GUARDIAN_DEFAULTS: &[(&str, &str)] = &[
    ("display", "allow"),
    ("audio", "allow"),
    ("fs-read-home", "ask"),
    ("fs-write-home", "ask"),
    ("network", "ask"),
    ("clipboard", "ask"),
    ("devices", "ask"),
    ("fs-read-system", "deny"),
    ("spawn-process", "deny"),
];

/// Guardian capabilities whose §5 default verdict is `ask` for
/// `wine`. An unresolved `ask` must never be silently approved by
/// `--exec`: the CLI requires `--accept-guardian-ask` (the user's
/// explicit allow-once answer), mirroring engine-dos. This does
/// not decide the defaults — maintainer confirmation is still open —
/// it only refuses to pre-answer them.
pub fn guardian_ask_capabilities() -> Vec<&'static str> {
    GUARDIAN_DEFAULTS
        .iter()
        .filter(|(_, verdict)| *verdict == "ask")
        .map(|(cap, _)| *cap)
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanError {
    BadAppName(String),
    BadHash(String),
    BadEnvKey(String),
    BadEnvValue(String),
    DeniedEnvKey(String),
    NoHome,
    /// `--wine` override names a later engine (`qemu`/`wasm`): those
    /// are documented-later, never approvable as a Wine loader.
    LaterEngineLoader(String),
}

impl std::fmt::Display for PlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PlanError::BadAppName(a) => write!(f, "unusable app name: {a:?}"),
            PlanError::BadHash(h) => {
                write!(f, "binary hash must be 16+ hex chars, got {h:?}")
            }
            PlanError::BadEnvKey(k) => write!(f, "invalid env key: {k:?}"),
            PlanError::BadEnvValue(k) => {
                write!(f, "invalid env value for {k} (control characters)")
            }
            PlanError::DeniedEnvKey(k) => write!(f, "env key not allowed: {k}"),
            PlanError::NoHome => write!(f, "HOME is not set; cannot place WINEPREFIX"),
            PlanError::LaterEngineLoader(p) => write!(
                f,
                "loader {p:?} names a later engine (qemu/wasm are not approvable yet); \
                 engine-wine runs amd64/i386 PE via Wine only"
            ),
        }
    }
}
impl std::error::Error for PlanError {}

/// Filesystem-safe app id: `[A-Za-z0-9._-]`, everything else becomes `-`,
/// leading/trailing `.`/`-` trimmed. Rejects names that sanitize to empty,
/// so a prefix can never escape its root via `..` or `/`.
pub fn sanitize_app_name(raw: &str) -> Result<String, PlanError> {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(|c| c == '.' || c == '-');
    if trimmed.is_empty() || trimmed == ".." {
        return Err(PlanError::BadAppName(raw.to_string()));
    }
    Ok(trimmed.to_string())
}

pub fn app_name_from_exe(exe: &Path) -> Result<String, PlanError> {
    let stem = exe
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    sanitize_app_name(&stem)
}

/// Validate a binary hash and return its prefix component
/// (first [`crate::hash::HASH_PREFIX_LEN`] hex chars, lowercased).
pub fn hash_prefix_of(binary_hash: &str) -> Result<String, PlanError> {
    let h = binary_hash.trim();
    if h.len() < crate::hash::HASH_PREFIX_LEN || !h.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(PlanError::BadHash(binary_hash.to_string()));
    }
    Ok(crate::hash::hash_prefix(&h.to_ascii_lowercase()).to_string())
}

/// Per-hash+app prefix dir name: `<app>-<hashprefix>`.
pub fn prefix_dir_name(app: &str, binary_hash: &str) -> Result<String, PlanError> {
    Ok(format!(
        "{}-{}",
        sanitize_app_name(app)?,
        hash_prefix_of(binary_hash)?
    ))
}

/// `~/.local/share/universal/wine/<app>-<hashprefix>`
/// (or `<root>/<app>-<hashprefix>` if overridden).
pub fn wine_prefix(
    home: Option<&Path>,
    root_override: Option<&Path>,
    app: &str,
    binary_hash: &str,
) -> Result<PathBuf, PlanError> {
    let dir = prefix_dir_name(app, binary_hash)?;
    match root_override {
        Some(root) => Ok(root.join(dir)),
        None => {
            let home = home.ok_or(PlanError::NoHome)?;
            Ok(home.join(".local/share/universal/wine").join(dir))
        }
    }
}

/// Loader a guest arch needs, as reported in the plan.
pub fn loader_required(arch: crate::pe::Arch) -> &'static str {
    match arch {
        crate::pe::Arch::Amd64 => "wine/wine64",
        crate::pe::Arch::I386 => "wine32/WoW64",
    }
}

fn valid_env_key(k: &str) -> bool {
    !k.is_empty()
        && k.chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn valid_env_value(v: &str) -> bool {
    !v.chars().any(|c| c.is_control())
}

/// Build the child environment: allowlisted inheritance, then validated
/// user overrides, then the plan-owned WINEPREFIX / WINEARCH=win64.
/// win64 for both arches: i386 guests run via WoW64 inside a 64-bit
/// prefix, which is the whole point of WoW64.
pub fn build_env(
    inherited: &[(String, String)],
    overrides: &[(String, String)],
    prefix: &Path,
) -> Result<BTreeMap<String, String>, PlanError> {
    let mut env = BTreeMap::new();
    for (k, v) in inherited {
        if ENV_ALLOWLIST.contains(&k.as_str()) && valid_env_value(v) {
            env.insert(k.clone(), v.clone());
        }
    }
    for (k, v) in overrides {
        if !valid_env_key(k) {
            return Err(PlanError::BadEnvKey(k.clone()));
        }
        if ENV_DENYLIST.contains(&k.as_str()) || k.starts_with("DYLD_") {
            return Err(PlanError::DeniedEnvKey(k.clone()));
        }
        let allowed = ENV_ALLOWLIST.contains(&k.as_str())
            || ENV_EXTRA_PREFIXES.iter().any(|p| k.starts_with(p));
        if !allowed {
            return Err(PlanError::DeniedEnvKey(k.clone()));
        }
        if !valid_env_value(v) {
            return Err(PlanError::BadEnvValue(k.clone()));
        }
        env.insert(k.clone(), v.clone());
    }
    env.insert(
        "WINEPREFIX".to_string(),
        prefix.to_string_lossy().into_owned(),
    );
    env.insert("WINEARCH".to_string(), "win64".to_string());
    Ok(env)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchPlan {
    pub app: String,
    pub exe: PathBuf,
    pub arch: crate::pe::Arch,
    /// Full SHA-256 hex of the exe (as supplied by the caller).
    pub binary_hash: String,
    /// First 16 hex chars — the `<hashprefix>` in the prefix dir name.
    pub hash_prefix: String,
    /// `wine/wine64` (amd64) or `wine32/WoW64` (i386).
    pub loader_required: &'static str,
    /// Whether the required loader is present. `--exec` refuses if not.
    pub loader_found: bool,
    /// Back-compat alias of `loader_found`.
    pub wine_found: bool,
    pub wine_version: Option<String>,
    pub argv: Vec<String>,
    pub wineprefix: PathBuf,
    pub env: BTreeMap<String, String>,
    pub dry_run: bool,
    pub warnings: Vec<String>,
}

pub struct PlanInput<'a> {
    pub exe: &'a Path,
    /// Guest arch from PE preflight (amd64 or i386/WoW64).
    pub arch: crate::pe::Arch,
    /// Full SHA-256 hex of the exe; prefix uses its first 16 chars.
    pub binary_hash: &'a str,
    pub app: Option<&'a str>,
    pub extra_args: &'a [String],
    pub home: Option<&'a Path>,
    pub prefix_root: Option<&'a Path>,
    /// Explicit `--wine` path; otherwise the probe's preferred binary.
    pub wine_override: Option<&'a Path>,
    pub probe: &'a crate::probe::Probe,
    pub inherited_env: &'a [(String, String)],
    pub env_overrides: &'a [(String, String)],
    pub dry_run: bool,
}

pub fn build_plan(input: &PlanInput) -> Result<LaunchPlan, PlanError> {
    let app = match input.app {
        Some(a) => sanitize_app_name(a)?,
        None => app_name_from_exe(input.exe)?,
    };
    let hash_prefix = hash_prefix_of(input.binary_hash)?;
    let prefix = wine_prefix(input.home, input.prefix_root, &app, input.binary_hash)?;
    let env = build_env(input.inherited_env, input.env_overrides, &prefix)?;

    let mut warnings = Vec::new();
    let (wine_bin, loader_found, wine_version) = match input.wine_override {
        Some(p) => {
            // qemu/wasm are later engines (spec \u{00a7}\u{00a7}4-6): a
            // caller-asserted loader may be any Wine path, but never
            // a qemu/wasm binary smuggled in as one.
            let base = p
                .file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if base.starts_with("qemu") || base.starts_with("wasm") {
                return Err(PlanError::LaterEngineLoader(
                    p.to_string_lossy().into_owned(),
                ));
            }
            // Explicit --wine: the caller asserts this binary is the
            // right loader for the guest arch; existence is still checked.
            let exists = p.is_file();
            if !exists {
                warnings.push(format!(
                    "--wine path does not exist: {}; {} loader absent, plan is dry-run only",
                    p.display(),
                    loader_required(input.arch)
                ));
            }
            (p.to_string_lossy().into_owned(), exists, None)
        }
        None => match input.probe.loader_for(input.arch) {
            Some(b) => (
                b.path.to_string_lossy().into_owned(),
                true,
                b.version.clone(),
            ),
            None => {
                warnings.push(match input.arch {
                    crate::pe::Arch::Amd64 => {
                        "wine/wine64 loader not found on PATH (Debian Trixie: \
                         apt install wine64); plan is dry-run only"
                            .to_string()
                    }
                    crate::pe::Arch::I386 => {
                        "wine32/WoW64 loader not found on PATH: i386 PE needs \
                         32-bit Wine (Debian Trixie: dpkg --add-architecture i386, \
                         then apt install wine32:i386); wine64 alone is not \
                         counted as a WoW64 loader; plan is dry-run only"
                            .to_string()
                    }
                });
                // Placeholder argv[0] naming the loader that is needed.
                let placeholder = match input.arch {
                    crate::pe::Arch::Amd64 => "wine",
                    crate::pe::Arch::I386 => "wine32",
                };
                (placeholder.to_string(), false, None)
            }
        },
    };

    let mut argv = vec![wine_bin, input.exe.to_string_lossy().into_owned()];
    argv.extend(input.extra_args.iter().cloned());

    Ok(LaunchPlan {
        app,
        exe: input.exe.to_path_buf(),
        arch: input.arch,
        binary_hash: input.binary_hash.trim().to_ascii_lowercase(),
        hash_prefix,
        loader_required: loader_required(input.arch),
        loader_found,
        wine_found: loader_found,
        wine_version,
        argv,
        wineprefix: prefix,
        env,
        dry_run: input.dry_run,
        warnings,
    })
}

impl LaunchPlan {
    pub fn to_json(&self) -> String {
        let env: Vec<String> = self
            .env
            .iter()
            .map(|(k, v)| format!("{}:{}", crate::json::string(k), crate::json::string(v)))
            .collect();
        let guardian: Vec<String> = GUARDIAN_DEFAULTS
            .iter()
            .map(|(k, v)| format!("{}:{}", crate::json::string(k), crate::json::string(v)))
            .collect();
        // Spec \u{00a7}6 fields first (route/engine/argv/env/cwd/
        // container_dir/guardian/limits), engine extras after. cwd is
        // the prefix's drive_c (spec example); container_dir is the
        // per-hash+app prefix, identical to env.WINEPREFIX.
        format!(
            "{{\"route\":\"wine\",\"engine\":\"wine\",\"format\":\"pe\",\"guardian_format\":\"pe\",\"arch\":{},\"spec_arch\":{},\"guardian_arch\":{},\"bits\":{},\"reason\":\"windows-pe\",\"app\":{},\"exe\":{},\"wow64\":{},\"binary_hash\":{},\"hash_prefix\":{},\"loader_required\":{},\"loader_found\":{},\"wine_found\":{},\"wine_version\":{},\"argv\":{},\"env\":{{{}}},\"cwd\":{},\"container_dir\":{},\"wineprefix\":{},\"guardian\":{{{}}},\"limits\":{{\"timeout_secs\":0,\"memory_mb\":0}},\"dry_run\":{},\"warnings\":{}}}",
            crate::json::string(self.arch.name()),
            crate::json::string(self.arch.spec_name()),
            crate::json::string(self.arch.name()),
            self.arch.bits(),
            crate::json::string(&self.app),
            crate::json::string(&self.exe.to_string_lossy()),
            self.arch.is_wow64(),
            crate::json::string(&self.binary_hash),
            crate::json::string(&self.hash_prefix),
            crate::json::string(self.loader_required),
            self.loader_found,
            self.wine_found,
            crate::json::opt_string(&self.wine_version),
            crate::json::string_array(&self.argv),
            env.join(","),
            crate::json::string(&self.wineprefix.join("drive_c").to_string_lossy()),
            crate::json::string(&self.wineprefix.to_string_lossy()),
            crate::json::string(&self.wineprefix.to_string_lossy()),
            guardian.join(","),
            self.dry_run,
            crate::json::string_array(&self.warnings),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::Probe;

    const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn input<'a>(
        exe: &'a Path,
        home: &'a Path,
        probe: &'a Probe,
        inherited: &'a [(String, String)],
        overrides: &'a [(String, String)],
    ) -> PlanInput<'a> {
        PlanInput {
            exe,
            arch: crate::pe::Arch::Amd64,
            binary_hash: HASH,
            app: None,
            extra_args: &[],
            home: Some(home),
            prefix_root: None,
            wine_override: None,
            probe,
            inherited_env: inherited,
            env_overrides: overrides,
            dry_run: true,
        }
    }

    #[test]
    fn app_sanitize() {
        assert_eq!(sanitize_app_name("My Game!").unwrap(), "My-Game");
        assert_eq!(sanitize_app_name("../../etc").unwrap(), "etc");
        assert!(sanitize_app_name("..").is_err());
        assert!(sanitize_app_name("///").is_err());
        assert!(sanitize_app_name("").is_err());
        assert_eq!(
            app_name_from_exe(Path::new("/games/Cool Game.exe")).unwrap(),
            "Cool-Game"
        );
    }

    #[test]
    fn prefix_layout_is_per_hash_and_app() {
        let p = wine_prefix(Some(Path::new("/home/user")), None, "cool-game", HASH).unwrap();
        assert_eq!(
            p,
            Path::new("/home/user/.local/share/universal/wine/cool-game-0123456789abcdef")
        );
        assert_eq!(
            wine_prefix(None, Some(Path::new("/tmp/pfx")), "a", HASH).unwrap(),
            Path::new("/tmp/pfx/a-0123456789abcdef")
        );
        assert_eq!(wine_prefix(None, None, "a", HASH), Err(PlanError::NoHome));
        // Same app, different binary -> different prefix; same binary,
        // different app -> different prefix. Neither half alone decides.
        let other_hash = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        assert_ne!(
            prefix_dir_name("cool-game", HASH).unwrap(),
            prefix_dir_name("cool-game", other_hash).unwrap()
        );
        assert_ne!(
            prefix_dir_name("cool-game", HASH).unwrap(),
            prefix_dir_name("other-game", HASH).unwrap()
        );
        // Uppercase hash normalizes; short / non-hex hashes are refused.
        assert_eq!(
            prefix_dir_name("a", &HASH.to_ascii_uppercase()).unwrap(),
            "a-0123456789abcdef"
        );
        for bad in ["", "0123", "zzzzzzzzzzzzzzzz", "../../etc/passwd"] {
            assert!(
                matches!(hash_prefix_of(bad), Err(PlanError::BadHash(_))),
                "{bad:?} must be refused"
            );
        }
    }

    #[test]
    fn env_allowlist_and_denylist() {
        let inherited = vec![
            ("HOME".into(), "/home/user".into()),
            ("DISPLAY".into(), ":0".into()),
            ("XAUTHORITY".into(), "/run/user/1000/xauth".into()),
            ("XDG_RUNTIME_DIR".into(), "/run/user/1000".into()),
            ("SECRET_TOKEN".into(), "hunter2".into()),
            ("LD_PRELOAD".into(), "/evil.so".into()),
            ("LANG".into(), "en_US.UTF-8\ninjected".into()),
        ];
        let overrides = vec![("DXVK_HUD".into(), "fps".into())];
        let env = build_env(&inherited, &overrides, Path::new("/pfx/app")).unwrap();
        assert_eq!(env.get("HOME").map(String::as_str), Some("/home/user"));
        assert_eq!(
            env.get("XAUTHORITY").map(String::as_str),
            Some("/run/user/1000/xauth")
        );
        assert_eq!(
            env.get("XDG_RUNTIME_DIR").map(String::as_str),
            Some("/run/user/1000")
        );
        assert_eq!(env.get("DXVK_HUD").map(String::as_str), Some("fps"));
        assert_eq!(env.get("WINEPREFIX").map(String::as_str), Some("/pfx/app"));
        assert_eq!(env.get("WINEARCH").map(String::as_str), Some("win64"));
        assert!(!env.contains_key("SECRET_TOKEN"));
        assert!(!env.contains_key("LD_PRELOAD"));
        assert!(!env.contains_key("LANG")); // control char dropped

        for bad in [
            "LD_PRELOAD",
            "WINEPREFIX",
            "DYLD_INSERT_LIBRARIES",
            "RANDOM_KEY",
        ] {
            let o = vec![(bad.to_string(), "x".to_string())];
            assert!(
                matches!(
                    build_env(&[], &o, Path::new("/p")),
                    Err(PlanError::DeniedEnvKey(_))
                ),
                "{bad} must be denied"
            );
        }
        let o = vec![("9BAD".to_string(), "x".to_string())];
        assert!(matches!(
            build_env(&[], &o, Path::new("/p")),
            Err(PlanError::BadEnvKey(_))
        ));
        let o = vec![("WINEDEBUG".to_string(), "a\nb".to_string())];
        assert!(matches!(
            build_env(&[], &o, Path::new("/p")),
            Err(PlanError::BadEnvValue(_))
        ));
    }

    #[test]
    fn plan_without_wine_is_dry_run_with_warning() {
        let exe = Path::new("/games/Cool Game.exe");
        let home = Path::new("/home/user");
        let probe = Probe::default();
        let plan = build_plan(&input(exe, home, &probe, &[], &[])).unwrap();
        assert!(!plan.wine_found);
        assert!(plan.dry_run);
        assert_eq!(plan.argv, vec!["wine", "/games/Cool Game.exe"]);
        assert_eq!(
            plan.wineprefix,
            Path::new("/home/user/.local/share/universal/wine/Cool-Game-0123456789abcdef")
        );
        assert_eq!(plan.hash_prefix, "0123456789abcdef");
        assert_eq!(plan.loader_required, "wine/wine64");
        assert!(!plan.loader_found && !plan.arch.is_wow64());
        assert_eq!(plan.warnings.len(), 1);
        let j = plan.to_json();
        assert!(j.contains("\"dry_run\":true"));
        assert!(j.contains("\"wine_found\":false"));
        assert!(j.contains("\"loader_found\":false"));
        assert!(j.contains("\"arch\":\"amd64\""));
        assert!(j.contains("\"wow64\":false"));
        assert!(j.contains("\"WINEARCH\":\"win64\""));
    }

    #[test]
    fn plan_with_probe_and_args() {
        use crate::probe::WineBinary;
        let probe = Probe {
            wine: Some(WineBinary {
                name: "wine",
                path: PathBuf::from("/usr/bin/wine"),
                version: Some("wine-9.0".into()),
                version_error: None,
            }),
            wine64: None,
            wine32: None,
        };
        let exe = Path::new("/g/a.exe");
        let home = Path::new("/home/user");
        let args = vec!["--fullscreen".to_string()];
        let mut inp = input(exe, home, &probe, &[], &[]);
        inp.extra_args = &args;
        inp.app = Some("My App");
        let plan = build_plan(&inp).unwrap();
        assert!(plan.wine_found);
        assert_eq!(plan.app, "My-App");
        assert_eq!(plan.argv, vec!["/usr/bin/wine", "/g/a.exe", "--fullscreen"]);
        assert!(plan.warnings.is_empty());
        assert!(plan.to_json().contains("\"wine_version\":\"wine-9.0\""));
    }
    #[test]
    fn i386_plan_reports_wow64_need_and_dry_runs_without_loader() {
        let exe = Path::new("/games/Old Game.exe");
        let home = Path::new("/home/user");
        // No wine at all: dry-run plan still built, need reported.
        let probe = Probe::default();
        let mut inp = input(exe, home, &probe, &[], &[]);
        inp.arch = crate::pe::Arch::I386;
        let plan = build_plan(&inp).unwrap();
        assert!(plan.dry_run && plan.arch.is_wow64());
        assert_eq!(plan.loader_required, "wine32/WoW64");
        assert!(!plan.loader_found && !plan.wine_found);
        assert_eq!(plan.argv, vec!["wine32", "/games/Old Game.exe"]);
        assert_eq!(
            plan.wineprefix,
            Path::new("/home/user/.local/share/universal/wine/Old-Game-0123456789abcdef")
        );
        // WoW64 prefix is win64 even for a 32-bit guest.
        assert_eq!(plan.env.get("WINEARCH").map(String::as_str), Some("win64"));
        assert_eq!(plan.warnings.len(), 1);
        assert!(
            plan.warnings[0].contains("wine32/WoW64"),
            "{}",
            plan.warnings[0]
        );
        assert!(
            plan.warnings[0].contains("wine32:i386"),
            "{}",
            plan.warnings[0]
        );
        let j = plan.to_json();
        assert!(j.contains("\"arch\":\"i386\""), "{j}");
        assert!(j.contains("\"wow64\":true"), "{j}");
        assert!(j.contains("\"loader_required\":\"wine32/WoW64\""), "{j}");
        assert!(j.contains("\"loader_found\":false"), "{j}");
    }

    #[test]
    fn i386_plan_wine64_alone_does_not_satisfy_loader() {
        use crate::probe::WineBinary;
        let probe = Probe {
            wine: None,
            wine64: Some(WineBinary {
                name: "wine64",
                path: PathBuf::from("/usr/bin/wine64"),
                version: Some("wine-10.0".into()),
                version_error: None,
            }),
            wine32: None,
        };
        let exe = Path::new("/g/old.exe");
        let home = Path::new("/home/user");
        let mut inp = input(exe, home, &probe, &[], &[]);
        inp.arch = crate::pe::Arch::I386;
        let plan = build_plan(&inp).unwrap();
        assert!(!plan.loader_found, "wine64 alone must not count as WoW64");
        assert_eq!(plan.argv[0], "wine32");
        // ...but the same probe fully satisfies an amd64 guest.
        let inp64 = input(exe, home, &probe, &[], &[]);
        let plan64 = build_plan(&inp64).unwrap();
        assert!(plan64.loader_found);
        assert_eq!(plan64.argv[0], "/usr/bin/wine64");
    }

    #[test]
    fn i386_plan_with_wine32_loader() {
        use crate::probe::WineBinary;
        let probe = Probe {
            wine: None,
            wine64: None,
            wine32: Some(WineBinary {
                name: "wine32",
                path: PathBuf::from("/usr/bin/wine32"),
                version: Some("wine-10.0".into()),
                version_error: None,
            }),
        };
        let exe = Path::new("/g/old.exe");
        let home = Path::new("/home/user");
        let mut inp = input(exe, home, &probe, &[], &[]);
        inp.arch = crate::pe::Arch::I386;
        let plan = build_plan(&inp).unwrap();
        assert!(plan.loader_found && plan.wine_found);
        assert_eq!(plan.argv, vec!["/usr/bin/wine32", "/g/old.exe"]);
        assert!(plan.warnings.is_empty());
    }
}
