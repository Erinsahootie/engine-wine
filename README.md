# engine-wine

Universal engine: **Windows PE via Wine API translation** on
**Debian Trixie amd64** — amd64 PE natively, **i386 PE via WoW64**.
Wine is not an emulator — it translates Win32 / DirectX calls to
POSIX / OpenGL / Vulkan at the API level, so the guest code runs
natively on the host CPU. That is why ARM64 PE is rejected: it would
need a CPU translator this engine does not have. i386 needs no CPU
translator — WoW64 runs 32-bit x86 guests inside a 64-bit prefix —
but it does need the 32-bit Wine loader (wine32).

Std-only Rust crate + CLI. No Wine is required to build or test it.

## Status — Proton/DXVK/Vulkan fallback spec + detection (2026-12-30)

project direction: Windows titles also use the Proton/DXVK stack;
where stock Wine is insufficient, Universal includes
Proton/DXVK/Vulkan as the fallback. Spec and tiers (stock Wine +
WineD3D → Wine + DXVK/VKD3D-Proton on Vulkan → Proton) are in
[docs/proton-dxvk-vulkan.md](docs/proton-dxvk-vulkan.md).
Detection landed: `engine-wine graphics [--json]` reports Vulkan
(vulkaninfo/ICDs), standalone DXVK/VKD3D-Proton DLL sets, and
Proton installs in Steam `compatibilitytools.d` dirs, and names
the highest available fallback tier. It never auto-switches a
title and installs/downloads nothing; Proton launching is not
wired yet. `--env` also accepts `PROTON_*` knobs now.
maintainer sign-off pending.

## Status — guardian-ask execute gate (local, unpushed)

`plan --exec` now requires `--accept-guardian-ask`, mirroring
engine-dos: the §5 defaults mark fs-read-home / fs-write-home /
network / clipboard / devices `ask` (ask = prompt the user), and
`--exec` alone must not silently approve them. Without the flag
the refusal names the ask capabilities and happens before any
prefix creation or spawn; with it, the acceptance is allow-once
for that launch, not remembered. `--accept-guardian-ask` without
`--exec` is a usage error. This does not decide the Guardian
defaults (maintainer confirmation still open) — it only stops the
engine pre-answering them. Dry-run plans are unchanged.

## Status — prefix GC/corruption dry-run report (pushed `d1ad6d87`)

`prefixes [--prefix-root DIR] [--stale-days N] [--human]` — a
**report-only** scan of the prefix root (default
`~/.local/share/universal/wine`). It creates, modifies, and deletes
nothing, never follows symlinks (a symlinked root is refused;
`dosdevices/z: -> /` inside a prefix is counted, not followed), and
there is no delete/prune mode: `--delete`/`--prune`/`--gc`/`--apply`/
`--exec` are refused by name. JSON by default (`dry_run`/`report_only`
always true), `--human` for a readable listing. A missing root is an
empty report, not an error, and is not created.

Each entry is classified `healthy` / `incomplete` / `corrupt` /
`empty` / `unknown-name` / `symlink` / `not-a-directory` with size,
file/symlink counts, newest-mtime age, and findings (missing
`drive_c`/`system.reg`/`user.reg`/`dosdevices`, empty or bad-header
registry files — header read only, `drive_c` symlink/not-a-dir,
future mtime, unreadable/truncated traversal at 100k entries).
Apps with several hash prefixes are grouped (`multi_prefix_apps`);
which one is current cannot be known from the root alone.

GC candidacy is advice for a future, separately decided GC, and is
deliberately conservative: only a real directory with a well-formed
`<app>-<16 hex>` name that is empty or never-populated (no
`drive_c` *and* no `system.reg`), untouched for `--stale-days`
(default 90), and fully scanned can be a candidate. A
healthy-but-stale prefix is reported `stale:true` and is **never** a
candidate — it may hold saves/settings, and a running wineserver is
not reliably detectable from the prefix dir alone. Unknown names,
symlinks, plain files, and corrupt-but-populated prefixes are
likewise never candidates. Every entry carries a plain-words
`gc_reason`.

## Status — round 4 (cross-repo conformance vectors)

`tests/conformance.rs` pins each verdict against the router
(AI-SPEC §4 descriptor/route/reason) and guardian (engine `wine`
approves `pe` on `amd64`/`x86_64`/`i386` only): amd64 PE accepts,
i386 PE accepts via WoW64, arm64/arm/ia64/unknown-machine PE
rejects (`vm-later`/`wrong-arch`, guardian deny; machine 0 is
`deny`/`unsupported-arch`), and ELF/Mach-O/Wasm/DOS-MZ bytes never
route here. `qemu`/`wasm` are later engines, not approvable
anywhere in this crate: no plan names them and a `--wine` override
naming a `qemu*`/`wasm*` binary is refused. Plans now carry the
full AI-SPEC §6 fields (`route`/`engine`/`format`/`spec_arch`/
`bits`/`reason`/`cwd`/`container_dir`/`guardian`/`limits`) in
addition to the engine extras; `container_dir` is the
per-hash+app prefix, identical to `env.WINEPREFIX`.

## Status — round 2 (i386/WoW64 + per-hash+app prefix)

- `probe` — find `wine` / `wine64` / `wine32` on `PATH`, capture
  `--version`, and report whether a WoW64 loader is present
  (`wow64_loader`). Absence is a normal, reported state (exit 0),
  never a crash.
- `preflight <file.exe>` — PE header check: `MZ` DOS signature,
  `PE\0\0` signature at `e_lfanew`, COFF machine must be amd64
  (`0x8664`) or i386 (`0x014c`, accepted via WoW64); ARM64 (`0xaa64`)
  / anything else is rejected with what it actually is. Also reports
  `is_i386` / `wow64` / `accepted`, sections, DLL flag,
  optional-header magic (PE32+ `0x20b` / PE32 `0x10b`), and subsystem.
- `plan <file.exe>` — build a launch plan and print it as **JSON**.
  **Dry-run by default**: nothing is spawned and no prefix is created.
  `--exec --accept-guardian-ask` is the only way anything runs, and
  it refuses if the required loader is absent or the guardian ask
  capabilities have not been explicitly accepted (see gate above).
  - loader need is always reported (`arch`, `wow64`,
    `loader_required`, `loader_found`): amd64 needs `wine/wine64`,
    i386 needs `wine32/WoW64`. A dry-run plan is built even when the
    loader is absent, with a warning naming the need and the Debian
    install hint; `--exec` then refuses. `wine64` alone is **not**
    counted as a WoW64 loader — whether a Trixie wine64-only install
    runs 32-bit guests is an on-box proof question, not a guess.
  - argv: `[loader, exe, <args after -->...]` (amd64: `wine` preferred
    over `wine64`; i386: `wine32` preferred over `wine`;
    `--wine PATH` overrides and the caller asserts it fits the arch)
  - per-hash+app prefix: `~/.local/share/universal/wine/<app>-<hashprefix>`
    (`<app>` from the exe stem or `--app`, sanitized so it cannot escape
    the root; `<hashprefix>` = first 16 hex chars of the exe's SHA-256,
    streamed so big exes are never loaded whole; the plan also reports
    the full `binary_hash`. Same app + same binary share a prefix, a
    new build or a different app gets a fresh one. `--prefix-root DIR`
    overrides the root)
  - environment: allowlist inheritance only (`HOME`, `DISPLAY`,
    `WAYLAND_DISPLAY`, `XAUTHORITY`, `XDG_RUNTIME_DIR`,
    `XDG_SESSION_TYPE`, `LANG`, …), so parent secrets and loader hooks
    (`LD_PRELOAD`, …) never leak in. `--env KEY=VALUE` accepts the
    allowlist plus `WINE*` / `DXVK_*` / `VKD3D_*` / `MESA_*`; the plan
    owns `WINEPREFIX` and `WINEARCH=win64` and they cannot be overridden.
  - a plan for a non-PE or ARM64 file is refused, dry-run included.
    An i386 plan without a WoW64 loader is *not* refused — it reports
    the need and stays dry-run; only `--exec` refuses.

```sh
cargo build
./target/debug/engine-wine probe --json
./target/debug/engine-wine preflight ~/games/Cool\ Game.exe --json
./target/debug/engine-wine plan ~/games/Cool\ Game.exe -- --fullscreen
./target/debug/engine-wine plan ~/games/Cool\ Game.exe --exec --accept-guardian-ask   # actually run
./target/debug/engine-wine prefixes --human   # report-only GC/corruption scan
```

On Debian Trixie amd64: `apt install wine64` for amd64 guests, plus
for i386 guests `dpkg --add-architecture i386`, `apt update`, then
`apt install wine32:i386`. (Not yet proven on the reference Trixie system —
see proof owed below.)

## Roadblocks (known, not solved here)

- **Anticheat**: kernel-level anticheat (EAC / BattlEye kernel modes,
  Vanguard, etc.) generally refuses Wine or demands a real Windows
  kernel driver. No plan flag fixes that; affected titles are out of
  scope unless the vendor ships a Wine/Proton-compatible module.
- **DRM**: Denuvo and friends may work, may break per-title/per-version,
  and activation limits can burn a seat on a fresh prefix. Per-app
  prefixes (above) at least keep one title's breakage out of another's —
  and a new build's prefix is fresh, so activation may re-trigger per
  version; that is the per-hash tradeoff, accepted by spec.
  Store clients (Steam/Epic/etc.) are their own moving target.
- **GPU**: Direct3D goes through WineD3D (OpenGL) or DXVK/VKD3D-Proton
  (Vulkan), with Proton as the top fallback tier — see
  docs/proton-dxvk-vulkan.md. Detection is in (`graphics`); launch
  wiring per tier is not. `DXVK_*` / `VKD3D_*` / `PROTON_*` pass
  through `--env` when the user asks. Driver/Vulkan availability on
  the host decides real performance; detection reports presence on
  disk, not a working GPU device.
- **Prefix lifecycle**: first `--exec` creates the prefix dir; Wine then
  populates it on first run (slow, chatty, may pop dialogs). No
  winetricks / component install, no registry tweaks. Cleanup/GC of
  stale hash prefixes is report-only so far (`prefixes`, above);
  actual deletion needs its own decision (saves, in-use wineserver).
- **32-bit guests**: accepted via WoW64 (round 2). Unproven on-box:
  whether the reference Trixie system has `wine`/`wine32` at all, whether its
  wine64-only state (if that is the state) can already run i386
  guests, and a real i386 PE launch end-to-end. Until that proof,
  `wine64` alone does not satisfy the loader check.
- **Wayland/X11, audio, controllers, fonts, codecs** (incl. Media
  Foundation video in games): inherited env covers display/audio
  sockets; the rest is unprobed and will surface per-title.

## Tests

```sh
cargo test
```

Synthetic PE headers (amd64 + i386/WoW64 ok, ARM64 rejected, bad
MZ/PE/offset, truncated COFF), round-4 conformance vectors vs
router/guardian verdicts (`tests/conformance.rs`), SHA-256 known
vectors + streaming,
probe against fake `wine`/`wine64`/`wine32` scripts (wine64-alone is
not a WoW64 loader), plan/env sanitization, per-hash+app prefix
naming, CLI dry-run / `--exec`-refusal / fake-wine32 exec, and the
`prefixes` report (health classification, conservative candidacy,
symlink non-following, delete-flag refusal, nothing touched).
No Wine installation required.

## Proof owed (the reference Trixie system)

Sandbox has no Wine, so these are **not** proven yet:

```sh
command -v wine wine64 wine32; wine --version; wine64 --version
dpkg -l | grep -i wine; dpkg --print-foreign-architectures
./target/debug/engine-wine probe --json
./target/debug/engine-wine plan <real-amd64.exe>          # dry-run
./target/debug/engine-wine plan <real-i386.exe>           # dry-run, loader_found?
./target/debug/engine-wine plan <real-amd64.exe> --exec --accept-guardian-ask   # real launch
./target/debug/engine-wine plan <real-i386.exe> --exec --accept-guardian-ask    # real WoW64 launch
```

Key questions: is `wine32:i386` installed / needed, does `wine` exist
without it, and does a real 32-bit PE actually start in the
`<app>-<hashprefix>` win64 prefix?

## Licence

GPL-3.0-or-later — see [LICENSE](LICENSE).

## Documentation

- Project documentation: see the `docs/` directory.
- [Style guide](docs/STYLE.md) — design, documentation, and code style for this project family.
