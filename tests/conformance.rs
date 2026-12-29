//! Round-4 cross-repo conformance vectors for engine-wine.
//!
//! Each vector pins the same verdict in three vocabularies, read
//! read-only from the sibling repos (no cross-crate dependency —
//! these crates stay std-only and independently buildable):
//!
//! - router (`universal-router` / AI-SPEC §4): descriptor
//!   `format`/`arch`/`bits` -> `route`/`reason`;
//! - guardian (`guardian` ENGINES table): engine `wine` approves
//!   format `pe` on arches `amd64`/`x86_64`/`i386` only — i386 via
//!   WoW64 — and denies every other arch/format;
//! - this engine: preflight accept/reject + launch-plan fields.
//!
//! `qemu`/`wasm` are documented-later engines (spec §§4-6): no
//! vector routes to them, no plan names them, and a `--wine`
//! override naming one is refused. Wrong-arch PE is `vm-later`
//! (denied now), never a qemu plan.

use engine_wine::pe::{
    parse, preflight_bytes, synthetic_pe, Arch, PeError, MACHINE_AMD64, MACHINE_ARM64, MACHINE_I386,
};
use engine_wine::plan::{build_plan, PlanError, PlanInput};
use engine_wine::probe::Probe;
use std::path::{Path, PathBuf};

/// One conformance vector: spec descriptor + router verdict +
/// guardian verdict for engine `wine` + engine acceptance.
struct Vector {
    name: &'static str,
    machine: u16,
    // AI-SPEC §4 descriptor (spec arch spelling).
    spec_format: &'static str,
    spec_arch: &'static str,
    bits: u32,
    // Router verdict.
    route: &'static str,
    reason: &'static str,
    // Guardian request spelling + verdict (no risky capabilities).
    guardian_arch: &'static str,
    guardian: &'static str, // "allow" | "deny"
    // This engine.
    accepted: Option<Arch>,
}

const VECTORS: &[Vector] = &[
    Vector {
        name: "pe32plus-x64",
        machine: MACHINE_AMD64,
        spec_format: "pe",
        spec_arch: "x86_64",
        bits: 64,
        route: "wine",
        reason: "windows-pe",
        guardian_arch: "amd64",
        guardian: "allow",
        accepted: Some(Arch::Amd64),
    },
    Vector {
        // Settled round 2: i386 PE via WoW64, not amd64-only.
        name: "pe32-i386",
        machine: MACHINE_I386,
        spec_format: "pe",
        spec_arch: "i386",
        bits: 32,
        route: "wine",
        reason: "windows-pe",
        guardian_arch: "i386",
        guardian: "allow",
        accepted: Some(Arch::I386),
    },
    Vector {
        name: "pe32plus-arm64-wrong-arch",
        machine: MACHINE_ARM64,
        spec_format: "pe",
        spec_arch: "aarch64",
        bits: 64,
        route: "vm-later",
        reason: "wrong-arch",
        guardian_arch: "arm64",
        guardian: "deny",
        accepted: None,
    },
    Vector {
        name: "pe-arm-wrong-arch",
        machine: 0x01c0,
        spec_format: "pe",
        spec_arch: "arm",
        bits: 32,
        route: "vm-later",
        reason: "wrong-arch",
        guardian_arch: "arm",
        guardian: "deny",
        accepted: None,
    },
    Vector {
        name: "pe-ia64-wrong-arch",
        machine: 0x0200,
        spec_format: "pe",
        spec_arch: "other",
        bits: 64,
        route: "vm-later",
        reason: "wrong-arch",
        guardian_arch: "ia64",
        guardian: "deny",
        accepted: None,
    },
    Vector {
        name: "pe-unknown-machine",
        machine: 0x9999,
        spec_format: "pe",
        spec_arch: "other",
        bits: 0,
        route: "vm-later",
        reason: "wrong-arch",
        guardian_arch: "unknown",
        guardian: "deny",
        accepted: None,
    },
    Vector {
        // IMAGE_FILE_MACHINE_UNKNOWN: header names no arch.
        name: "pe-no-arch",
        machine: 0,
        spec_format: "pe",
        spec_arch: "none",
        bits: 0,
        route: "deny",
        reason: "unsupported-arch",
        guardian_arch: "unknown",
        guardian: "deny",
        accepted: None,
    },
];

#[test]
fn wine_vectors_match_router_and_guardian() {
    for v in VECTORS {
        let info = parse(&synthetic_pe(v.machine)).unwrap();
        assert_eq!(info.spec_arch(), v.spec_arch, "{} spec_arch", v.name);
        assert_eq!(info.bits(), v.bits, "{} bits", v.name);
        assert_eq!(info.route(), v.route, "{} route", v.name);
        assert_eq!(info.reason(), v.reason, "{} reason", v.name);
        assert_eq!(info.arch(), v.accepted, "{} accepted arch", v.name);
        assert_eq!(info.accepted(), v.accepted.is_some(), "{}", v.name);
        // Guardian allow <=> engine accept, for every vector.
        assert_eq!(
            v.guardian == "allow",
            v.accepted.is_some(),
            "{} guardian {} vs engine accept",
            v.name,
            v.guardian
        );
        // Descriptor JSON carries both spellings, never later engines.
        let j = info.to_json();
        for needle in [
            format!("\"format\":\"{}\"", v.spec_format),
            format!("\"arch\":\"{}\"", v.spec_arch),
            format!("\"guardian_arch\":\"{}\"", v.guardian_arch),
            format!("\"route\":\"{}\"", v.route),
            format!("\"reason\":\"{}\"", v.reason),
        ] {
            assert!(j.contains(&needle), "{} missing {needle} in {j}", v.name);
        }
        assert!(!j.contains("qemu") && !j.contains("wasm"), "{} {j}", v.name);
        // Preflight is the gate: accepted plans, rejected errors.
        match v.accepted {
            Some(_) => assert!(
                preflight_bytes(&synthetic_pe(v.machine)).is_ok(),
                "{}",
                v.name
            ),
            None => assert!(
                matches!(
                    preflight_bytes(&synthetic_pe(v.machine)),
                    Err(PeError::UnsupportedMachine { machine, .. }) if machine == v.machine
                ),
                "{} must be UnsupportedMachine",
                v.name
            ),
        }
    }
}

fn plan_json(arch: Arch) -> String {
    let probe = Probe::default();
    let exe = Path::new("/games/example.exe");
    let home = Path::new("/home/u");
    let plan = build_plan(&PlanInput {
        exe,
        arch,
        binary_hash: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        app: None,
        extra_args: &[],
        home: Some(home),
        prefix_root: None,
        wine_override: None,
        probe: &probe,
        inherited_env: &[],
        env_overrides: &[],
        dry_run: true,
    })
    .unwrap();
    plan.to_json()
}

#[test]
fn wine_plans_are_spec_section6_and_never_later_engines() {
    for (arch, spec_arch, bits, wow64, loader) in [
        (Arch::Amd64, "x86_64", 64, false, "wine/wine64"),
        (Arch::I386, "i386", 32, true, "wine32/WoW64"),
    ] {
        let j = plan_json(arch);
        for needle in [
            "\"route\":\"wine\"".to_string(),
            "\"engine\":\"wine\"".to_string(),
            "\"format\":\"pe\"".to_string(),
            format!("\"spec_arch\":\"{spec_arch}\""),
            format!("\"bits\":{bits}"),
            "\"reason\":\"windows-pe\"".to_string(),
            format!("\"wow64\":{wow64}"),
            format!("\"loader_required\":\"{loader}\""),
            // Per-hash+app prefix: container_dir == WINEPREFIX, cwd
            // inside it (spec §6 example shape).
            "\"container_dir\":\"/home/u/.local/share/universal/wine/example-0123456789abcdef\""
                .to_string(),
            "\"cwd\":\"/home/u/.local/share/universal/wine/example-0123456789abcdef/drive_c\""
                .to_string(),
            "\"WINEPREFIX\":\"/home/u/.local/share/universal/wine/example-0123456789abcdef\""
                .to_string(),
            "\"WINEARCH\":\"win64\"".to_string(),
            // Guardian §5 foreign defaults recorded in the plan.
            "\"guardian\":{\"display\":\"allow\"".to_string(),
            "\"fs-read-system\":\"deny\"".to_string(),
            "\"spawn-process\":\"deny\"".to_string(),
            "\"limits\":{\"timeout_secs\":0,\"memory_mb\":0}".to_string(),
        ] {
            assert!(j.contains(&needle), "{arch:?} missing {needle} in {j}");
        }
        assert!(!j.contains("qemu") && !j.contains("wasm"), "{arch:?} {j}");
    }
}

#[test]
fn non_pe_bytes_never_route_to_wine_qemu_or_wasm() {
    // ELF, Mach-O, Wasm module magic, plain DOS MZ (no PE sig), junk:
    // unknown-format territory — this engine rejects all of them and
    // invents no later-engine fallback.
    let mut dos_mz = vec![0u8; 128];
    dos_mz[0..2].copy_from_slice(b"MZ");
    for (name, bytes) in [
        ("elf", b"\x7fELF\x02\x01\x01\0".as_slice()),
        ("macho", b"\xcf\xfa\xed\xfe".as_slice()),
        ("wasm-module", b"\0asm\x01\0\0\0".as_slice()),
        ("dos-mz", dos_mz.as_slice()),
        ("junk", b"not a binary at all".as_slice()),
    ] {
        assert!(preflight_bytes(bytes).is_err(), "{name} must not preflight");
    }
}

#[test]
fn later_engine_loader_override_is_refused() {
    // A caller-asserted --wine path may be any Wine build, but never
    // a qemu/wasm binary: those engines are not approvable anywhere.
    let probe = Probe::default();
    let exe = Path::new("/games/example.exe");
    let home = Path::new("/home/u");
    for loader in [
        "/usr/bin/qemu-x86_64",
        "/usr/bin/qemu-system-x86_64",
        "/opt/wasm/wasmtime",
        "/usr/bin/wasm32-wasi-runner",
    ] {
        let p = PathBuf::from(loader);
        let err = build_plan(&PlanInput {
            exe,
            arch: Arch::Amd64,
            binary_hash: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            app: None,
            extra_args: &[],
            home: Some(home),
            prefix_root: None,
            wine_override: Some(&p),
            probe: &probe,
            inherited_env: &[],
            env_overrides: &[],
            dry_run: true,
        })
        .unwrap_err();
        assert!(
            matches!(err, PlanError::LaterEngineLoader(_)),
            "{loader}: {err}"
        );
    }
}
