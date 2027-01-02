//! engine-wine — Universal engine for Windows PE via Wine API
//! translation on Debian Trixie (amd64 host).
//!
//! Guests: amd64 PE (wine/wine64 loader) and i386 PE (wine32/WoW64
//! loader, win64 prefix). ARM64 PE is rejected — Wine translates APIs,
//! not CPUs. Scope: probe wine/wine64/wine32, PE preflight, and a
//! dry-run-by-default launch-plan builder with JSON output and
//! per-hash+app prefixes (`<app>-<hashprefix>`, SHA-256 of the exe).
//! Execution happens only on an explicit `--exec` in the CLI, and
//! `--exec` refuses when the required loader is absent.
//! Std-only; no Wine needed to build or test.
//! Headless engine: probe/plan JSON is surfaced by the launcher
//! and GUI; this crate draws no UI.

pub mod graphics;
pub mod hash;
pub mod json;
pub mod pe;
pub mod plan;
pub mod prefix;
pub mod probe;
