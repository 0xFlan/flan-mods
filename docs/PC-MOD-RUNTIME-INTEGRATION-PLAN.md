# PC-mod runtime integration plan

Date: 2026-12-29. Status: host and build implementation. The loader now
plans installed `.pcm` packages, links the runtime core, maps ready images
into separate game memory, checks W^X protections, binds the six-entry guest
import table and gives image descriptors to the freestanding guest. The
loader stops before `fillMemory` or `setSlots` if the memory room or pad slot
is not clean, and failed image allocations count against the memory cap.

A host end-to-end test passes a synthetic `.pcm` through planning, layout,
install, guest block init and the first tick. The release and check-only
ELFs were uploaded to Payload Manager over FTP and verified; they have not
been loaded on the console or tested in the game. Real mods are still
limited: the guest has six imports, TLS callbacks are not called, scripts
are one-shot, and the Win32/CRT/GDI+ shim is not linked into the payload.

## Goal

The Flan Mod Menu loader starts before GTA VI. It finds installed PC mods,
checks and prepares them while the game is closed, then injects the menu and
the PC-mod runtime when GTA VI reaches story mode. Valid mods start
automatically. The user does not start VIModLoader by hand and does not run
two menus in the same game session.

## Facts that shape the design

- The current loader can be sent before GTA starts. It waits up to 2 minutes
  for the game process, then waits for story mode, then maps the menu into
  the game. It runs as its own process outside the game.
- The menu loader owns three game data slots: controller, render and image.
  It requires the original routines in all three. It refuses to run when
  another menu has changed them.
- VIModLoader is a separate loader process. It owns the controller slot and
  patches the game's player and draw functions (or uses data-only hooks when
  the code is protected). It also binds loopback port 7441 while it runs.
  Flan Mod Menu and VIModLoader cannot share one game session. One of them
  will overwrite the other's controller hook. That can stop input or crash
  the game.
- The menu core has about 3.3 MiB of space in the game (`0x350000`). Real PC
  mod images are larger: Kerosene is 9.2 MiB and Homestead is 40.5 MiB.
  PC mod images need their own game memory, outside the menu core region.
- `pcm/runtime` parses and validates `rs-pcmod/1` packages and maps images
  into caller-provided memory. `map_image` writes through a local pointer, so
  it cannot map directly into another process today. PC mod code must run
  inside the GTA VI process to call game functions. The image bytes must be
  built for an address in the game, copied there, and then made executable.
- `pcm/shim` has 513 import keys covered. Host tests bind all imports for
  Kerosene (260/260) and Homestead (237/237). Most Win32, GDI+ and threading
  calls are still stubs. There is no real drawing, sound, device, VISE or
  exception support. No converted PC code has run in the game.
- The mod browser currently installs raw VIModLoader files into
  `/data/GTAVI-MODS` and writes `/data/rs/staged/<id>.installed`. Our loader
  reads `.pcm` packages; it does not read that raw layout today.
- VIModLoader converts Real Vehicles Pack on the console. Our tools do not
  have a vehicle-model converter. Vehicle packs are a separate work item.

## Target architecture

Use two halves, as VIModLoader does, but as our own code.

### 1. Loader process (outside GTA)

The loader starts before GTA and runs these steps while the game is closed:

1. **Find installed mods.** Read `.pcm` packages from `/data/rs/staged/`
   (the existing `pcm` catalog route) and a small loadout file under
   `/data/rs/` that lists which packages are on. If no loadout exists, use
   every valid installed `.pcm` package. Raw files under `/data/GTAVI-MODS`
   are detected and reported as "needs host conversion"; the loader does not
   try to convert or run them.
2. **Validate every package.** Check size, header CRC and SHA-256, strict
   manifest, image limits, `loadable`, every import against the shim table,
   and package dependencies. Reject VISE-dependent mods and vehicle packs in
   the first runtime version with a clear reason.
3. **Build one load plan.** Record package order, image memory sizes, data
   files, required callbacks, total game-memory need and per-mod failure
   reasons. Fail closed when the shim cannot supply an import. Write one
   `fsync`'d plan file so the menu can show the same result.
4. **Wait for the game.** Keep the current read-only game checks. Refuse to
   continue if VIModLoader is running or its hooks are present in the game.
   Refuse if another menu owns the controller hook. A stale session puts the
   loader in safe mode: the menu still loads, but PC mods do not start.
5. **Serve files while the game runs.** The game process cannot read
   arbitrary `/data` files through the shim. The loader process stays
   resident and answers bounded file reads, writes, directory calls and logs
   through a shared request ring. This is the same split that VIModLoader
   uses.

### 2. PC host inside GTA

The injected side is a new `pcm` host that runs in the GTA VI process next to
the menu core:

- It receives the validated load plan and opens requests to the loader
  process for package data, mod data files and saves.
- It allocates game memory for each image through the existing hardened
  script-thread `mmap` path, with separate read/write and read/execute
  mappings. It never creates a write+execute page.
- It lays out each image for its real game address: apply relocations, bind
  imports to game-side shim functions, copy pages with the existing DMAP
  write and readback checks, then set final page protections.
- It initializes the shim and calls the mod entry point, `DllMain` or TLS
  callbacks on the game thread when the menu core ticks. Input and drawing
  events come from the menu's existing controller and render hooks, but the
  hooks stay owned by one loader.
- It gives each mod a status: `loaded`, `failed: <reason>` or `skipped`.
  One bad mod must not stop the menu or other valid mods.

### 3. One hook owner

The loader must be the only owner of the controller, render and image slots.
Before any game write it must check:

- loopback port 7441 is not bound (VIModLoader lock);
- the controller slot still points to the system routine;
- render and image slots still hold the original game routines;
- the game has no VIModLoader-style patch in the player or draw entry.

If any check fails, stop before writing and show a notice. The menu must not
start VIModLoader, kill it, or share the session with it.

## Changes by area

| Area | Change |
| --- | --- |
| `tools/pcmod/` | Add an offline `plan` command (first step). Later, the mod browser worker converts `vimod` zips to `.pcm` host-side and uploads the package into `/data/rs/staged/`. |
| `pcm/runtime/` | Split image layout from local mapping. Add a pure layout call that takes a target base and resolved imports and returns image bytes plus per-page protections. Keep `map_image` for host tests. |
| `pcm/game/` (new) | Console-side PC host: package staging, game memory allocation, image copy and protection, shim callbacks, mod scheduler, file-proxy client, status reporting. Console-linked code is GPL-3.0-or-later. This is our own code. |
| `pcm/shim/` | Replace stub callbacks with real PS5 callbacks for file I/O, timing, threads, memory, input, drawing, GDI+ and ViceHook game calls. Start with the APIs Kerosene and Homestead need. |
| `loader/rs/` | Package discovery, load planner, memory budget, hook-conflict checks, file-proxy server, plan file and safe-mode handling. |
| `menu/console/` | Add a PC Mods page that shows each mod's real install result: installed, install failed with the failure reason, or not installed. Fail closed if the loader result block is missing. Auto-start valid mods; no manual launch is required. |
| `host/rs/` | Keep file and network access out of the core. PC mod status and controls cross through the existing shared block. |

## First step: host-only preflight planner

Implement this before any loader change. It has no console code path.

Add `rs-pcmod plan` (working name) in `tools/pcmod/`. Input is one local mod
folder, a local `.pcm`, or a local folder tree copied in the same shape as
`/data/GTAVI-MODS`. It must:

- work offline with Python 3.11 standard library only;
- have no console address, FTP, pldmgr, elfldr or network options;
- never execute mod code and never write outside the output directory;
- reuse the existing converter and compatibility database to list each mod,
  its images, import coverage, loadable state, file roles, dependencies and
  required changes;
- classify known blockers:
  - `vehicle_pack`: unsupported in the first runtime version;
  - Luau/script/VISE files or VISE imports: `needs_vise`, unsupported in the
    first runtime version;
  - imports missing from the shim: list each key;
- estimate image memory and count data files;
- print a short text summary and write deterministic JSON.

Acceptance for the first step:

- Host tests cover a synthetic folder, a `.pcm` package, import gaps, VISE,
  vehicle-pack files and deterministic JSON output.
- The command runs on local test inputs without network or console access.
- Existing `tools/pcmod/tests` and `tests/pcm_runtime` tests still pass.
- A host-side report can be produced for a local copy of Kerosene and
  Homestead if those folders are already on the computer. Do not copy files
  from the console for this step.

## Later steps

1. **Host-only runtime layout API.** Add image layout for a target address in
   `pcm/runtime`, with host tests for relocations, import binding, page
   protections and readback data. Still no console.
2. **Host-only install conversion.** Extend the mod browser worker so a
   `vimod` download is converted to `.pcm` on the computer and staged for
   the loader. Keep the raw `/data/GTAVI-MODS` copy only for diagnostics.
   Do not enable this on the console yet.
3. **Host-only planner in the loader.** Add discovery and load-plan code to
   `loader/rs/` behind unit tests and a check-only build. No game writes.
4. **Console gate A: check-only.** With a fresh boot and save backup, send a
   check-only ELF that reports the PC mods it finds and the plan. It must not map
   anything, load mod code or touch VIModLoader files.
5. **Console gate B: one synthetic mod.** Start the loader before GTA, map
   one small test mod built by us, and call one safe function. Confirm the
   menu and the mod load in story mode and the game stays stable. No vehicle
   pack.
6. **Console gate C: Kerosene, then Homestead.** Back up saves first. If a
   crash or kernel panic occurs, stop and analyze. Do not retry in the same
   boot. Never run alongside VIModLoader.
7. **Later:** threading, drawing, input, VISE/Luau, and vehicle packs. The
   Real Vehicles Pack converter and overlay are a separate project.

## Safety rules for every phase

- Follow `docs/SAFETY.md`: no kernel panic, no crash chain, fail closed, no
  live game `.text` writes or DMAP reads, and no write+execute pages.
- Use only the existing hardened loader primitives for game memory and data
  slots. Do not add a new kernel write path in the planning or host steps.
- Treat every package and file as untrusted. Enforce package, image, import,
  memory and request-size limits before allocation.
- Safe mode disables PC mods after an unclean exit. A failed mod is skipped;
  the menu stays usable.
- No game bytes, keys, saves or Windows binaries in the repository.
- Do not copy VIModLoader code into MIT directories. Its licence is
  GPL-3.0. The console binary is already GPL-3.0-or-later; host tools stay
  MIT. VISE is a separate third-party dependency and needs its own licence
  and compatibility check.
- Back up saves before any console test. Story mode only. Never go online
  with mods.

## Open choices before implementation

- Whether the loader wait limit before game start should grow from 2 minutes
  to a longer pre-game timeout.
- Where the loadout file lives and its exact format. Keep it small and strict.
- How to schedule PC mod threads on the game thread. The first console test
  should allow only single-threaded mods.
- Whether the host worker converts `vimod` files automatically on install or
  on a separate user action. The first step only plans; it does not convert
  installed console files.
