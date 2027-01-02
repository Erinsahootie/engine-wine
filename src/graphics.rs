//! Graphics-stack detection: Vulkan, DXVK, VKD3D-Proton, Proton.
//!
//! Project direction (2026-12-30): Windows games should also use the
//! Proton / DXVK / Vulkan stack; if stock Wine (WineD3D/OpenGL) is
//! not enough for a title, Universal includes that stack as the
//! fallback tier. Spec: `docs/proton-dxvk-vulkan.md`.
//!
//! This module is detection only. It never installs, downloads, or
//! switches a title's backend by itself: it reports what is present
//! so a plan can offer the fallback tier honestly. Absence of every
//! piece is a normal reported state (stock Wine still runs, on
//! WineD3D), never an error.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// DXVK DLLs (Direct3D 9/10/11 -> Vulkan).
pub const DXVK_DLLS: &[&str] = &["d3d9.dll", "d3d10core.dll", "d3d11.dll", "dxgi.dll"];
/// VKD3D-Proton DLLs (Direct3D 12 -> Vulkan).
pub const VKD3D_DLLS: &[&str] = &["d3d12.dll", "d3d12core.dll"];

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProtonInstall {
    pub name: String,
    pub path: PathBuf,
    /// `version` file contents when present (Proton ships one).
    pub version: Option<String>,
    pub has_dxvk: bool,
    pub has_vkd3d: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GraphicsProbe {
    /// `vulkaninfo` on PATH (loader/tools present; not proof a GPU
    /// device enumerates — that needs a run, see spec).
    pub vulkaninfo: Option<PathBuf>,
    /// Vulkan ICD manifests found (driver present on disk).
    pub vulkan_icds: Vec<PathBuf>,
    /// Standalone DXVK DLL sets found outside a Proton install.
    pub dxvk_dirs: Vec<PathBuf>,
    /// Standalone VKD3D-Proton DLL sets found outside Proton.
    pub vkd3d_dirs: Vec<PathBuf>,
    pub proton_installs: Vec<ProtonInstall>,
}

impl GraphicsProbe {
    pub fn vulkan_present(&self) -> bool {
        self.vulkaninfo.is_some() || !self.vulkan_icds.is_empty()
    }
    pub fn dxvk_present(&self) -> bool {
        !self.dxvk_dirs.is_empty() || self.proton_installs.iter().any(|p| p.has_dxvk)
    }
    pub fn vkd3d_present(&self) -> bool {
        !self.vkd3d_dirs.is_empty() || self.proton_installs.iter().any(|p| p.has_vkd3d)
    }
    pub fn proton_present(&self) -> bool {
        !self.proton_installs.is_empty()
    }
    /// Highest fallback tier detection can honestly offer. Stock
    /// Wine is always tier 1; this only names what is *available*
    /// when Wine is insufficient, it does not select it.
    pub fn fallback_tier(&self) -> &'static str {
        if self.proton_present() && self.vulkan_present() {
            "proton-dxvk-vulkan"
        } else if self.dxvk_present() && self.vulkan_present() {
            "wine-dxvk-vulkan"
        } else if self.vulkan_present() {
            "vulkan-only"
        } else {
            "wine-wined3d-opengl"
        }
    }
    pub fn to_json(&self) -> String {
        let paths = |v: &[PathBuf]| {
            crate::json::string_array(
                &v.iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect::<Vec<_>>(),
            )
        };
        let proton: Vec<String> = self
            .proton_installs
            .iter()
            .map(|p| {
                format!(
                    "{{\"name\":{},\"path\":{},\"version\":{},\"dxvk\":{},\"vkd3d\":{}}}",
                    crate::json::string(&p.name),
                    crate::json::string(&p.path.to_string_lossy()),
                    crate::json::opt_string(&p.version),
                    p.has_dxvk,
                    p.has_vkd3d
                )
            })
            .collect();
        format!(
            "{{\"vulkan\":{{\"present\":{},\"vulkaninfo\":{},\"icds\":{}}},\"dxvk\":{{\"present\":{},\"dirs\":{}}},\"vkd3d\":{{\"present\":{},\"dirs\":{}}},\"proton\":{{\"present\":{},\"installs\":[{}]}},\"fallback_tier\":{},\"auto_switch\":false}}",
            self.vulkan_present(),
            crate::json::opt_string(
                &self
                    .vulkaninfo
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned())
            ),
            paths(&self.vulkan_icds),
            self.dxvk_present(),
            paths(&self.dxvk_dirs),
            self.vkd3d_present(),
            paths(&self.vkd3d_dirs),
            self.proton_present(),
            proton.join(","),
            crate::json::string(self.fallback_tier()),
        )
    }
}

/// Explicit detection inputs so tests never touch the real system.
#[derive(Debug, Clone, Default)]
pub struct GraphicsInput {
    pub path_var: Option<OsString>,
    /// Directories scanned for `*.json` Vulkan ICD manifests.
    pub icd_dirs: Vec<PathBuf>,
    /// Directories that may contain DXVK / VKD3D DLL sets directly
    /// or one level down (`x64/`, `x32/` layouts both occur).
    pub dxvk_roots: Vec<PathBuf>,
    pub vkd3d_roots: Vec<PathBuf>,
    /// `compatibilitytools.d`-style dirs: each child dir holding a
    /// `proton` executable is an install. A root that itself holds
    /// `proton` counts as one install (explicit override dir).
    pub proton_roots: Vec<PathBuf>,
}

fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

fn dir_has_dlls(dir: &Path, dlls: &[&str]) -> bool {
    dlls.iter().any(|d| dir.join(d).is_file())
}

/// DLL-set dirs under `root`: the root itself plus `x64`/`x32`
/// children, whichever actually hold the DLLs.
fn dll_dirs(root: &Path, dlls: &[&str]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for cand in [root.to_path_buf(), root.join("x64"), root.join("x32")] {
        if dir_has_dlls(&cand, dlls) {
            out.push(cand);
        }
    }
    out
}

/// DXVK/VKD3D inside a Proton tree live under
/// `files/lib64/wine/{dxvk,vkd3d-proton}` (and `lib/` for 32-bit);
/// older/GE layouts vary, so check the known shapes, never walk
/// the whole tree.
fn proton_has_dlls(proton_dir: &Path, sub: &str, dlls: &[&str]) -> bool {
    [
        proton_dir.join("files/lib64/wine").join(sub),
        proton_dir.join("files/lib/wine").join(sub),
        proton_dir.join("dist/lib64/wine").join(sub),
        proton_dir.join("dist/lib/wine").join(sub),
    ]
    .iter()
    .any(|d| dir_has_dlls(d, dlls))
}

fn proton_install(dir: &Path) -> Option<ProtonInstall> {
    if !is_executable(&dir.join("proton")) {
        return None;
    }
    let version = std::fs::read_to_string(dir.join("version"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    Some(ProtonInstall {
        name: dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        path: dir.to_path_buf(),
        version,
        has_dxvk: proton_has_dlls(dir, "dxvk", DXVK_DLLS),
        has_vkd3d: proton_has_dlls(dir, "vkd3d-proton", VKD3D_DLLS),
    })
}

pub fn probe_graphics(input: &GraphicsInput) -> GraphicsProbe {
    let mut icds = Vec::new();
    for dir in &input.icd_dirs {
        if let Ok(entries) = std::fs::read_dir(dir) {
            let mut found: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "json") && p.is_file())
                .collect();
            found.sort();
            icds.extend(found);
        }
    }
    let mut proton_installs = Vec::new();
    for root in &input.proton_roots {
        if let Some(one) = proton_install(root) {
            proton_installs.push(one);
            continue;
        }
        if let Ok(entries) = std::fs::read_dir(root) {
            let mut children: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect();
            children.sort();
            for child in children {
                if let Some(inst) = proton_install(&child) {
                    proton_installs.push(inst);
                }
            }
        }
    }
    GraphicsProbe {
        vulkaninfo: crate::probe::find_in_path("vulkaninfo", input.path_var.as_ref()),
        vulkan_icds: icds,
        dxvk_dirs: input
            .dxvk_roots
            .iter()
            .flat_map(|r| dll_dirs(r, DXVK_DLLS))
            .collect(),
        vkd3d_dirs: input
            .vkd3d_roots
            .iter()
            .flat_map(|r| dll_dirs(r, VKD3D_DLLS))
            .collect(),
        proton_installs,
    }
}

/// Default search locations on Debian/Steam installs. Env overrides:
/// `UNIVERSAL_PROTON_DIR` (one install dir), `STEAM_COMPAT_TOOLS_PATHS`
/// (colon list, Steam's own variable), `UNIVERSAL_DXVK_DIR`,
/// `UNIVERSAL_VKD3D_DIR`.
pub fn default_input() -> GraphicsInput {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let mut proton_roots = Vec::new();
    if let Some(p) = std::env::var_os("UNIVERSAL_PROTON_DIR") {
        proton_roots.push(PathBuf::from(p));
    }
    if let Some(paths) = std::env::var_os("STEAM_COMPAT_TOOLS_PATHS") {
        proton_roots.extend(std::env::split_paths(&paths));
    }
    if let Some(h) = &home {
        for rel in [
            ".steam/steam/compatibilitytools.d",
            ".local/share/Steam/compatibilitytools.d",
            ".steam/root/compatibilitytools.d",
            ".var/app/com.valvesoftware.Steam/data/Steam/compatibilitytools.d",
        ] {
            proton_roots.push(h.join(rel));
        }
    }
    proton_roots.push(PathBuf::from("/usr/share/steam/compatibilitytools.d"));

    let mut dxvk_roots = Vec::new();
    let mut vkd3d_roots = Vec::new();
    if let Some(p) = std::env::var_os("UNIVERSAL_DXVK_DIR") {
        dxvk_roots.push(PathBuf::from(p));
    }
    if let Some(p) = std::env::var_os("UNIVERSAL_VKD3D_DIR") {
        vkd3d_roots.push(PathBuf::from(p));
    }
    for base in ["/usr/share/dxvk", "/usr/lib/dxvk"] {
        dxvk_roots.push(PathBuf::from(base));
    }
    for base in ["/usr/share/vkd3d-proton", "/usr/lib/vkd3d-proton"] {
        vkd3d_roots.push(PathBuf::from(base));
    }
    if let Some(h) = &home {
        dxvk_roots.push(h.join(".local/share/dxvk"));
        vkd3d_roots.push(h.join(".local/share/vkd3d-proton"));
    }

    let mut icd_dirs = vec![
        PathBuf::from("/usr/share/vulkan/icd.d"),
        PathBuf::from("/etc/vulkan/icd.d"),
    ];
    if let Some(h) = &home {
        icd_dirs.push(h.join(".local/share/vulkan/icd.d"));
    }

    GraphicsInput {
        path_var: std::env::var_os("PATH"),
        icd_dirs,
        dxvk_roots,
        vkd3d_roots,
        proton_roots,
    }
}

pub fn probe() -> GraphicsProbe {
    probe_graphics(&default_input())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn tempdir(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("engine-wine-graphics-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn touch(p: &Path) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b"x").unwrap();
    }

    fn fake_proton(dir: &Path, dxvk: bool, vkd3d: bool) {
        touch(&dir.join("proton"));
        std::fs::set_permissions(dir.join("proton"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        std::fs::write(dir.join("version"), "10.0-1\n").unwrap();
        if dxvk {
            touch(&dir.join("files/lib64/wine/dxvk/d3d11.dll"));
            touch(&dir.join("files/lib64/wine/dxvk/dxgi.dll"));
        }
        if vkd3d {
            touch(&dir.join("files/lib64/wine/vkd3d-proton/d3d12.dll"));
        }
    }

    #[test]
    fn absent_everything_is_wined3d_tier() {
        let p = probe_graphics(&GraphicsInput {
            path_var: Some(OsString::from("/nonexistent")),
            ..Default::default()
        });
        assert!(!p.vulkan_present() && !p.dxvk_present() && !p.proton_present());
        assert_eq!(p.fallback_tier(), "wine-wined3d-opengl");
        assert!(p.to_json().contains("\"auto_switch\":false"));
    }

    #[test]
    fn proton_with_dxvk_vkd3d_and_vulkan_is_top_tier() {
        let d = tempdir("proton");
        let tools = d.join("compatibilitytools.d");
        fake_proton(&tools.join("GE-Proton10-1"), true, true);
        // A child without a proton executable is not an install.
        std::fs::create_dir_all(tools.join("not-proton")).unwrap();
        let icd = d.join("icd.d");
        touch(&icd.join("radeon_icd.x86_64.json"));
        touch(&icd.join("README.txt"));
        let p = probe_graphics(&GraphicsInput {
            path_var: Some(OsString::from("/nonexistent")),
            icd_dirs: vec![icd],
            proton_roots: vec![tools],
            ..Default::default()
        });
        assert!(p.vulkan_present());
        assert_eq!(p.vulkan_icds.len(), 1);
        assert_eq!(p.proton_installs.len(), 1);
        let inst = &p.proton_installs[0];
        assert_eq!(inst.name, "GE-Proton10-1");
        assert_eq!(inst.version.as_deref(), Some("10.0-1"));
        assert!(inst.has_dxvk && inst.has_vkd3d);
        assert!(p.dxvk_present() && p.vkd3d_present());
        assert_eq!(p.fallback_tier(), "proton-dxvk-vulkan");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn standalone_dxvk_x64_layout_and_vulkaninfo() {
        let d = tempdir("dxvk");
        touch(&d.join("dxvk/x64/d3d11.dll"));
        touch(&d.join("vkd3d/x64/d3d12core.dll"));
        let bin = d.join("bin");
        touch(&bin.join("vulkaninfo"));
        std::fs::set_permissions(
            bin.join("vulkaninfo"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let p = probe_graphics(&GraphicsInput {
            path_var: Some(bin.into_os_string()),
            dxvk_roots: vec![d.join("dxvk")],
            vkd3d_roots: vec![d.join("vkd3d")],
            ..Default::default()
        });
        assert!(p.vulkan_present() && p.dxvk_present() && p.vkd3d_present());
        assert!(!p.proton_present());
        assert_eq!(p.fallback_tier(), "wine-dxvk-vulkan");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn proton_without_vulkan_does_not_claim_vulkan_tier() {
        let d = tempdir("novk");
        fake_proton(&d.join("Proton"), true, false);
        let p = probe_graphics(&GraphicsInput {
            path_var: Some(OsString::from("/nonexistent")),
            proton_roots: vec![d.join("Proton")], // root itself is the install
            ..Default::default()
        });
        assert!(p.proton_present() && p.dxvk_present());
        assert_eq!(p.fallback_tier(), "wine-wined3d-opengl");
        let _ = std::fs::remove_dir_all(&d);
    }
}
