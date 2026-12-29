//! Probe for wine / wine64 / wine32 on PATH and capture `--version`.
//! Absence is a normal result, never a panic or hard error.
//!
//! Loader model: an amd64 PE needs `wine` or `wine64`; an i386 PE needs
//! the WoW64 32-bit loader — `wine32` where that name exists, else `wine`
//! (on Debian the `wine` command comes with wine32:i386 / unified Wine).
//! `wine64` alone is NOT counted as a WoW64 loader: whether a given
//! Trixie wine64-only install can run 32-bit guests is an on-box proof
//! question, so the plan reports the wine32/WoW64 need and `--exec`
//! refuses rather than guessing.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WineBinary {
    pub name: &'static str, // "wine" | "wine64" | "wine32"
    pub path: PathBuf,
    pub version: Option<String>,
    pub version_error: Option<String>,
}

impl WineBinary {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"name\":{},\"path\":{},\"version\":{},\"version_error\":{}}}",
            crate::json::string(self.name),
            crate::json::string(&self.path.to_string_lossy()),
            crate::json::opt_string(&self.version),
            crate::json::opt_string(&self.version_error),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Probe {
    pub wine: Option<WineBinary>,
    pub wine64: Option<WineBinary>,
    pub wine32: Option<WineBinary>,
}

impl Probe {
    /// Preferred launcher: modern Wine (>= 9, Debian Trixie) unifies the
    /// loaders under `wine`; `wine64` is the fallback for older installs.
    pub fn preferred(&self) -> Option<&WineBinary> {
        self.wine.as_ref().or(self.wine64.as_ref())
    }
    /// WoW64 loader for i386 guests: `wine32`, else `wine`.
    /// Deliberately not `wine64` alone (see module docs).
    pub fn wow64_loader(&self) -> Option<&WineBinary> {
        self.wine32.as_ref().or(self.wine.as_ref())
    }
    /// The loader a guest of `arch` needs, if present on PATH.
    pub fn loader_for(&self, arch: crate::pe::Arch) -> Option<&WineBinary> {
        match arch {
            crate::pe::Arch::Amd64 => self.preferred(),
            crate::pe::Arch::I386 => self.wow64_loader(),
        }
    }
    pub fn found(&self) -> bool {
        self.wine.is_some() || self.wine64.is_some() || self.wine32.is_some()
    }
    pub fn to_json(&self) -> String {
        let one = |b: &Option<WineBinary>| match b {
            Some(b) => b.to_json(),
            None => "null".into(),
        };
        format!(
            "{{\"found\":{},\"wine\":{},\"wine64\":{},\"wine32\":{},\"wow64_loader\":{}}}",
            self.found(),
            one(&self.wine),
            one(&self.wine64),
            one(&self.wine32),
            self.wow64_loader().is_some()
        )
    }
}

fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

/// First executable `name` in the given PATH value (None if absent).
pub fn find_in_path(name: &str, path_var: Option<&OsString>) -> Option<PathBuf> {
    let path_var = path_var?;
    for dir in std::env::split_paths(path_var) {
        // An empty PATH entry means "." — skip it: never run a wine that
        // happens to sit in the caller's working directory.
        if dir.as_os_str().is_empty() {
            continue;
        }
        let cand = dir.join(name);
        if is_executable(&cand) {
            return Some(cand);
        }
    }
    None
}

/// Run `<bin> --version`, first non-empty line of stdout (else stderr).
pub fn capture_version(bin: &Path) -> Result<String, String> {
    let out = Command::new(bin)
        .arg("--version")
        .output()
        .map_err(|e| e.to_string())?;
    let text = if !out.stdout.is_empty() {
        String::from_utf8_lossy(&out.stdout).into_owned()
    } else {
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    match text.lines().map(str::trim).find(|l| !l.is_empty()) {
        Some(line) => Ok(line.to_string()),
        None => Err(format!("no version output (exit {})", out.status)),
    }
}

fn probe_one(
    name: &'static str,
    path_var: Option<&OsString>,
    with_version: bool,
) -> Option<WineBinary> {
    let path = find_in_path(name, path_var)?;
    let (version, version_error) = if with_version {
        match capture_version(&path) {
            Ok(v) => (Some(v), None),
            Err(e) => (None, Some(e)),
        }
    } else {
        (None, None)
    };
    Some(WineBinary {
        name,
        path,
        version,
        version_error,
    })
}

/// Probe using an explicit PATH value (tests pass a fake one).
pub fn probe_in(path_var: Option<&OsString>, with_version: bool) -> Probe {
    Probe {
        wine: probe_one("wine", path_var, with_version),
        wine64: probe_one("wine64", path_var, with_version),
        wine32: probe_one("wine32", path_var, with_version),
    }
}

/// Probe the process PATH, capturing versions.
pub fn probe() -> Probe {
    probe_in(std::env::var_os("PATH").as_ref(), true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn fake_wine(dir: &Path, name: &str, body: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    fn tempdir(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("engine-wine-probe-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn absent_is_graceful() {
        let p = probe_in(Some(&OsString::from("/nonexistent")), true);
        assert!(!p.found());
        assert_eq!(
            p.to_json(),
            "{\"found\":false,\"wine\":null,\"wine64\":null,\"wine32\":null,\"wow64_loader\":false}"
        );
        assert!(!probe_in(None, true).found());
    }

    #[test]
    fn finds_and_versions_fake_wine() {
        let d = tempdir("fake");
        fake_wine(
            &d,
            "wine",
            "#!/bin/sh\necho 'wine-9.0 (Debian 9.0~repack-4)'\n",
        );
        let p = probe_in(Some(&d.clone().into_os_string()), true);
        let w = p.preferred().unwrap();
        assert_eq!(w.name, "wine");
        assert_eq!(w.version.as_deref(), Some("wine-9.0 (Debian 9.0~repack-4)"));
        assert!(p.wine64.is_none() && p.wine32.is_none());
        // `wine` doubles as the WoW64 loader for i386 guests.
        assert_eq!(p.wow64_loader().unwrap().name, "wine");
        assert_eq!(p.loader_for(crate::pe::Arch::I386).unwrap().name, "wine");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn wine64_alone_is_not_a_wow64_loader() {
        let d = tempdir("w64only");
        fake_wine(&d, "wine64", "#!/bin/sh\necho wine-10.0\n");
        let p = probe_in(Some(&d.clone().into_os_string()), true);
        assert!(p.found());
        assert!(p.loader_for(crate::pe::Arch::Amd64).is_some());
        // i386 needs wine32/WoW64; wine64 alone must not satisfy it.
        assert!(p.wow64_loader().is_none());
        assert!(p.loader_for(crate::pe::Arch::I386).is_none());
        assert!(p.to_json().contains("\"wow64_loader\":false"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn wine32_is_the_wow64_loader_not_an_amd64_one() {
        let d = tempdir("w32");
        fake_wine(&d, "wine32", "#!/bin/sh\necho wine-10.0\n");
        let p = probe_in(Some(&d.clone().into_os_string()), true);
        assert!(p.found());
        assert_eq!(p.wow64_loader().unwrap().name, "wine32");
        assert_eq!(p.loader_for(crate::pe::Arch::I386).unwrap().name, "wine32");
        assert!(p.loader_for(crate::pe::Arch::Amd64).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn wine64_fallback_and_broken_version() {
        let d = tempdir("w64");
        fake_wine(&d, "wine64", "#!/bin/sh\nexit 3\n");
        // A non-executable file named wine must be ignored.
        std::fs::write(d.join("wine"), "not a binary").unwrap();
        let p = probe_in(Some(&d.clone().into_os_string()), true);
        assert!(p.wine.is_none());
        let w = p.preferred().unwrap();
        assert_eq!(w.name, "wine64");
        assert!(w.version.is_none());
        assert!(w.version_error.is_some());
        let _ = std::fs::remove_dir_all(&d);
    }
}
