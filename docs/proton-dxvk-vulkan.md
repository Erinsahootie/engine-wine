# Proton / DXVK / Vulkan — Windows graphics stack spec

Recorded 2026-12-30 from project direction: *"for windows stuff we
are also using Proton/DXVK stuff"* and *"if that doesn't work out
we need to include the proton/DXVK/Vulkan stuff"* — i.e. stock Wine
is the first try, and where Wine alone is insufficient for a title,
Universal includes the Proton/DXVK/Vulkan stack rather than leaving
the title broken. maintainer sign-off pending; detection landed
first (below), launching through Proton is **not** wired yet.

Note on scope: this was recorded while Darling GUI compatibility
was the sole-focus lane. This document + detection is the note;
whether sole-Darling focus is paused for Windows work is the maintainers'
call, not assumed here.

## Tiers

A Windows title runs on the lowest tier that works; higher tiers
are a fallback the user (or a per-title remembered choice) picks,
never an automatic switch mid-launch:

1. **Stock Wine + WineD3D (OpenGL)** — today's engine: Debian
   Wine 10, per-hash+app prefix, guardian-ask gate. Proven on
   the reference system (Notepad amd64+i386, jq). Best for desktop apps and
   older/simple games; Direct3D translation is the weak point.
2. **Wine + DXVK / VKD3D-Proton (Vulkan)** — same Wine and prefix
   shape, Direct3D 9/10/11 via DXVK and Direct3D 12 via
   VKD3D-Proton, both on the host Vulkan driver. Fixes most
   "game runs but renders wrong / too slow" cases without
   changing the rest of the stack.
3. **Proton** — Valve's Wine fork with DXVK/VKD3D-Proton bundled,
   plus its game-oriented patches (media foundation, fsync/esync,
   fullscreen/Steam-runtime handling, per-game fixes). The tier
   for titles stock Wine cannot run at all — including the game
   a reference installer exists for with "something small blocking it"
   (2026-12-30): diagnose the blocker first, patch upstream Wine
   where the fix belongs there, Proton tier where it doesn't.

Anticheat/DRM limits in the README roadblocks apply to every
tier; no tier fixes kernel anticheat.

## Detection (landed)

`engine-wine graphics [--json]` (`src/graphics.rs`, std-only,
read-only, absence is a reported state, never an error):

- **Vulkan**: `vulkaninfo` on PATH and/or ICD manifests in
  `/usr/share/vulkan/icd.d`, `/etc/vulkan/icd.d`,
  `~/.local/share/vulkan/icd.d`. Presence on disk is not proof a
  GPU device enumerates — a real `vulkaninfo`/device check on
  the reference system is still owed before claiming Vulkan works there
  (Intel HD 4600: Vulkan support is partial/old-driver territory,
  verify, don't assume).
- **DXVK / VKD3D-Proton standalone**: DLL sets (`d3d9/d3d10core/
  d3d11/dxgi`, resp. `d3d12/d3d12core`) under `/usr/share/dxvk`,
  `/usr/lib/dxvk`, `~/.local/share/dxvk` (same shape for
  vkd3d-proton), root or `x64/`/`x32/` children;
  `UNIVERSAL_DXVK_DIR` / `UNIVERSAL_VKD3D_DIR` overrides.
- **Proton installs**: children of Steam `compatibilitytools.d`
  dirs (`~/.steam/steam`, `~/.local/share/Steam`, Flatpak Steam,
  `/usr/share/steam`), `STEAM_COMPAT_TOOLS_PATHS`, and
  `UNIVERSAL_PROTON_DIR`. An install is a dir with an executable
  `proton`; its `version` file and bundled DXVK
  (`files/lib64/wine/dxvk`) / VKD3D-Proton
  (`files/lib64/wine/vkd3d-proton`) presence are reported.
- Output names the highest **available** fallback tier
  (`proton-dxvk-vulkan` > `wine-dxvk-vulkan` > `vulkan-only` >
  `wine-wined3d-opengl`) and always carries `"auto_switch":false`.

`--env` now also accepts `PROTON_*` knobs alongside the existing
`DXVK_*` / `VKD3D_*` / `MESA_*` / `WINE*` prefixes.

## Rules for the launch wiring (next, not built)

- **Separate prefixes per tier.** A prefix populated by stock Wine
  is not reused by Proton (and vice versa): prefix identity gains
  the tier, saves/settings migration is explicit, never silent.
- **Guardian unchanged.** Same §5 verdicts and ask gate on every
  tier; Proton/Steam runtime does not widen caps. Proton's
  pressure-vessel/Steam-runtime container is not assumed — a
  loose `.exe` launch must work without Steam running, or say so.
- **Detect first, bundle second.** Prefer a Proton/DXVK already on
  the box (Steam install, distro package). Bundling our own copy
  into Universal packaging is a later maintainer decision —
  licensing differs per piece (DXVK zlib, VKD3D-Proton LGPL,
  Proton's Wine fork LGPL, Vulkan loader Apache-2.0) and each
  bundled piece needs its license + source offer carried.
- **Per-title remembered tier** belongs with the launcher/GUI
  remembered-decision store, not in this engine; the engine takes
  the tier as an explicit plan input when wiring lands.
- **Failure stays verbatim.** A tier that fails reports its real
  error and offers the next tier; it never silently retries on a
  different stack (activation seats, saves).

## Proof owed (the reference system)

```sh
./target/debug/engine-wine graphics --json
command -v vulkaninfo && vulkaninfo --summary
ls ~/.steam/steam/compatibilitytools.d ~/.local/share/Steam/compatibilitytools.d 2>/dev/null
```

Then: one Direct3D title per tier (WineD3D vs DXVK vs Proton),
frame-rate/rendering verdict from the reference display, and the blocked
game installer diagnosed against tier 1 first.
