# RS host, menu and mod loader — integration plan (27 Dec 2026)

Status: design note for Waves 4–5. Wave 4 (RS host, RS Menu, loader session
and mods plumbing) and Wave 5 offline (strict rs-mod-decl/1 parser and block
builder, core validation/executor, dynamic Mods page, `$value`/config actions,
validator tool and host tests) are implemented. Wave 5 is not yet run on the
console. E2a closure is
recorded in `docs/E2A.md` (2026-12-28). This file describes how the vendored
MIT olbase loader + menu base (`vendor/olbase/`) becomes the RetailStack (RS)
debug/cheat menu and a working mod loader on retail GTA VI (PPSA01547
01.003.001, PS5 FW 14.42), and what the next waves build first.

Read with: `docs/DECISIONS-2026-12-27.md`, `docs/SAFETY.md`,
`docs/PRODUCT.md`, `vendor/olbase/README.md`, `sdk/include/rs_api.h`,
`docs/contracts/FORMATS.md`, `schemas/limits.json`.

## 0. Starting point

- The MIT OpenLeonidaMenu/LeonidaPro PR #8 tree is vendored in
  `vendor/olbase/` and builds offline with the pinned `sdk-nxg` commit
  `9633e3d991c6862b1ce15e39fa52d152cd5ec266` (`vendor/olbase/README.md`).
  Current (2026-12-28, Flan Mods interaction-menu redesign, sent once and loaded):
  release menu 2,895,224 B, SHA-256
  `54a00d199c2658b96deffb0f317032d3d2a05d32a446bafbddfeea645ee4ee03`;
  check-only 1,091,048 B, SHA-256
  `60abaf9a11213b21c95a1e6d0dadc00743f817a11d36c3ddc54acc08918d125d`
  (`inputs/flan-menu-redesign-2026-12-28/`). The superseded E2a-era
  release `839db3cf…` was loaded once on the console and the user
  confirmed it opens with L1+R3; clean exit pending. Build manifest,
  double-rebuild record and audit: `docs/E2A.md`.
- The loader hardening pass (Wave 3) is done: DMAP canonical/range checks,
  slot page VMA checks, lock failure, room re-zero, fail-closed room clear,
  slot restore/rollback, fsync'd stage markers. The pure guard decisions
  are in `loader/rs/rs_loader_guard.hpp` and are covered by
  `tests/loader_host/test_loader_guard.cpp` (110 checks). See `docs/E2A.md`.
- The running-title read path is being verified (Wave 3): while GTA VI runs,
  its decrypted files are expected under
  `/mnt/sandbox/pfsmnt/PPSA01547-app0`. Only small files (`sce_sys/param.json`,
  `eboot.bin`, samples) are read; the 223 GB `app.pkg` is never copied.
- The user's direction: no restrictions as long as we get it working; the
  hard rule is that kernel-writing code must not risk a kernel panic
  (`docs/DECISIONS-2026-12-27.md`). Goal: working debug/cheat menu + mod
  loader + mods running on retail GTA VI.

## 1. How the olbase payload works

### 1.1 Loader process (outside the game)

- `rs_loader`-style ELF is sent to elfldr port 9021 or loaded from pldmgr.
  It runs as its **own process**, never attaches or ptraces the game.
  Default entry: `vendor/olbase/base/loader/src/main.cpp:536-576`:
  1. `isOnlyLoader()` — `flock` on `/data/<id>/loader.lock` (single instance;
     note the current `file < 0 || flock(...) == 0` bug is a Wave 3 fix item);
  2. `waitForGame()` — finds the GTA VI process and checks title/version and
     the known routine slots; 3. `waitForStoryMode()`; 4. `settleNatives()`;
  5. `loadMenu(*game)`; 6. resident poll loop: `CoreMailbox` copies the core
     log ring out, copies saved settings to disk and writes temperatures into
     the shared block; `StallWatcher`/`TeleportWatcher` log only.
- `check-only` (`-DOL_CHECK_ONLY`, `main.cpp:470-513`) performs the same
  checks and story-mode wait but never maps/writes the game. It is the first
  console step for a new build.
- Files live under `/data/<MENU_ID>/` (`base/tools/gen_version.py:40-48`):
  `loader.log`, `settings.ini`, `loader.lock`, `music/`. With
  `MENU_ID := rs` (planned change from `leonidapro`, `menu/config.mk`) these
  become `/data/rs/…`, matching the product contract.

### 1.2 Kernel-write path (all of it, unchanged by RS)

`base/loader/src/map.cpp` + `stub.cpp` + `direct_memory.cpp`:

1. `gainDebuggerRights()` (`process.cpp`): `kernel_set_ucred_authid` /
   `kernel_set_ucred_caps` for the loader's own process.
2. `Room::find()` (map.cpp:283-340): the last mapping must end exactly at
   `game.base + program.mapsize`, be RW and have ≥ 0x100 bytes; watches
   0x100 zero bytes for 2 s (5 looks). `Room::fill()` writes the
   `memoryStub` there and calls `kernel_mprotect(room, RWX)` with VMA
   readback. Then the pad slot is temporarily swapped, the game's script
   thread runs `SYS_mmap(477)` (RW anonymous), fills the new region with its
   own address and `SYS_mprotect(74)` on the code prefix (RO). The loader
   waits for `MemoryRequest::Done` (≤ 5 s), restores the pad slot, drains
   threads (`waitUntilLeft`) and clears/zeros the room.
3. `fillMemory()` (map.cpp:446-470): checks the region VMA is R, verifies
   every qword equals the region address, writes the core image + trampolines
   + host table + shared block through `writeDirectly()` (per page:
   `kernel_proc_getpaddr` → DMAP alias `KERNEL_ADDRESS_DMAP_BASE + physical`
   → `kernel_copyin`; readback via `kernel_copyout` + user read,
   `direct_memory.cpp`), then `kernel_mprotect(region, writableStart, RX)`
   with VMA readback.
4. `setSlots()` (map.cpp:255-268): `replaceDirectly` on image, render, then
   pad slots — 8-byte aligned, old-value check, DMAP write, readback; reverse
   rollback on any failure. Game `.text` is never written or read.
5. Optional `mdbg_copyin` for temperatures (`main.cpp:155-180`).

On 14.42 the game `.text` is execute-only (XOM); only data-slot hooks are
used. The three slot routines plus the pad slot import stub are verified in
`readSlots()` (map.cpp:104-126). `settleNatives()` trusts the seed offset
table on 14.42 (known limitation; wrong native = game crash, not panic).

### 1.3 In-game core image

- `core.ld` links the core at 0: text/rodata up to `ol_writable_start`
  (`0x134000`), a 0x400 trampoline area, writable data, RELR relocations,
  `.bss`, `ol_image_end` (`0x1e7394`; `build/olbase/core.sym`). The loader
  copies the image and moves RELR addresses to the new region base
  (`coreFor()`, map.cpp:196-205).
- Entry points are `extern "C"` (`base/core/include/core/host.hpp:54-100`):
  - `ol_core_tick()` — one game frame's logic, called from
    `ol_core_controller()` on the **game script thread** under `ScriptLock`
    (`core.cpp:448-458`, `533-548`); runs natives/features.
  - `ol_core_render(void *holder)` — render hook on the **render thread**;
    draws only, no natives/I/O (`core.cpp:460-473`).
  - `ol_core_image(...)` — image hook, serves menu textures.
  - `ol_core_pad(...)` — controller hook (hides/pretends buttons).
  - `ol_boot_host` — pointer the loader fills in the region; the first hook
    that runs calls `startCore()` (`core.cpp:288-299`, `392-441`).
- The loader fills a `Host` table (`core/host.hpp:26-46`) with live addresses
  by `OffsetId` (`offsets[offsetCount]`), `imageBase`, clock, header/footer
  pictures, version/title strings, settings text and the `SharedBlock *`.
  The core never knows the game build directly.
- `SharedBlock` (`core/shared.hpp`): magic, 8×256-byte log ring, 0x28000-byte
  settings buffer with sequence/length, temperatures, MusicBox/CodeHookBox,
  tick counters. **File I/O stays in the loader process**: the core writes
  settings/logs into the shared block; the loader polls it and writes
  `/data/<id>/settings.ini`. This is the existing pattern for any mod data
  exchange.
- Region budget: `Layout::of()` (map.cpp:67-86) reserves
  `mostMemory = 0x350000` (3,472,640 B; static_assert at map.cpp:37-41).
  With `ol_image_end = 0x1e7394` (1,994,644 B) and `SharedBlock` +
  worst-case settings + artwork (~0.35 MB), **well over 1 MB remains** for
  new `Host` fields and an RS mod block.

### 1.4 Menu model (compile-time C++)

- `vendor/olbase/menu/main.cpp` defines `const MenuDefinition ol::menuDefinition`
  = `{firstPage, features}`. Items are compile-time `Page` tables of `Item`:
  `Section`, `Action(fn)`, `Toggle(bool&)`, `Number(int/float&, range)`,
  `Choice(index&, names)`, `Submenu(page)`, `Info(writer)` (`ol/menu.hpp`).
  Values are static variables; `.needs(...)` greys an item whose native row
  is unknown; `.onChange(fn)`/`.onConfirm(fn)` run on the script tick.
  Pages with changing rows (`opened`, `keepsRows`, `hasFixedRows`) are
  supported (`ol/menu.hpp:258-310`) — this is how a dynamic **Mods** page
  can be built.
- `Feature` (`ol/feature.hpp`): `settings` table (`Setting`: bool/int/float/
  choice/colour/numbers, saved in `settings.ini`), optional hooks `init`,
  `background`, `frame`, `events`, and render-thread `render`/`hudGone`.
- Existing upstream pages: player, fitness, weapons, items, clothes,
  vehicles, teleport, money, people, world, camera, chaos, quick wheel, misc,
  settings, about. Existing features include player, weapons, vehicle,
  teleport, money, people, world, chaos, quickWheel, overlay, fitness, items,
  moves, secrets, unlock, garage, radio, aimbot, recoil, snow, camera,
  playerCamera, crashCamera, shake, frameRate.
- Open combo default is D-pad Right + R3
  (`base/core/src/theme.cpp:41-44, 75-76`: index 0/0). RS contract wants
  **L1 + R3** — change `open_left` initial to index 4 (`L1`).
- Build: `base/build.mk` compiles `base/core/src/*.cpp` **and**
  `menu/**/*.cpp` (except `menu/tests/`) into `core.img`, embeds it into the
  loader ELF. `menu/` is therefore the console menu source tree; repo-root
  `menu/` holds only the host mock (`rs_menu_mock.py`).

### 1.5 Native and memory access

- Natives are `NativeId`s (`ol/native.hpp`) from the generated `ol_ids.hpp`;
  `menu::natives::…` and `natives::…` call them via `NativeCall`
  (`NativeContext`, 0x48 bytes). Missing rows return 0 / are greyed with
  `needs(...)`.
- `memory::read/write/readPointer` (`ol/memory.hpp`, `memory.cpp:23-49`)
  refuse low/wild addresses and any address overlapping the game's code
  range (`codeEnd`). Pointer chasing uses `memory::follow`.
- `rs_api`'s typed calls must map onto these existing olbase wrappers; the
  host must not add new kernel primitives.

## 2. Where the RS layer plugs in

### 2.1 RS Menu replaces the top-level menu definition

- New RS console menu sources live in `menu/console/` (ours, MIT): they
  include the `ol/…` headers, reference the existing exported pages/features
  (`extern const ol::Page playerPage; …`, `extern const ol::Feature …`), and
  define the single `ol::menuDefinition`.
- Build change: `MENU_SRC` already globs every `menu/**/*.cpp`, so only
  exclude upstream `menu/main.cpp` (documented local patch in `base/build.mk`)
  and add the `host/rs/` sources to the core build. Upstream pages stay
  compiled and are linked from the **Trainer** tab.
- Top level = frozen RS tabs: **Mods, Assets, Trainer, Settings,
  Status/Logs** (`docs/PRODUCT.md`, `menu/README.md`):
  - **Mods** — dynamic page listing validated declarative mods from the RS
    mod block; selecting one opens that mod's page (generated `Item`s in
    `opened`); shows "No mods loaded" when empty or safe mode.
  - **Assets** — Info rows: "L2/L3 unavailable in this session" (v1), patch
    packs are donor sources only.
  - **Trainer** — submenus to the upstream cheat/debug pages (Player,
    Weapons, Vehicles, World, Teleport, Money, People, Items, Clothes,
    Fitness, Camera, Chaos, Quick wheel, Misc) plus a "Turn everything off"
    action from upstream main.
  - **Settings** — upstream `settingsPage`/`layoutPage` (open combo, theme).
  - **Status/Logs** — phase (A/B), build, loader/menu version, mod count,
    safe-mode flag, last incident/log tail (static strings and counters from
    the RS host block; logs stay in `/data/rs/loader.log`).
- `menu/config.mk`: `MENU_NAME := RetailStack`, `MENU_ID := rs`,
  `menu/VERSION := 0.1.0-rs` (so paths become `/data/rs/…`; update tests and
  docs that mention `leonidapro`). Optional theme tweaks are cosmetic only.
- Keep all upstream `Feature` registrations in `menuDefinition.features`
  (they tick the existing cheats); no upstream page code is rewritten.

### 2.2 RS host (`rs_host`) inside the core image

- New `host/rs/` (ours, MIT) compiled into the core image:
  - `rs_host.h` / `rs_host.cpp` — adapted from `host/modhost/rs_sim.c`
    (1,438 lines, 741 checks; C-style code, no global stdlib state): fills
    the frozen 264-byte `rs_api` table (`sdk/include/rs_api.h`), owns opaque
    handles, capability checks, argument validation, descriptor copies,
    config values, event/timer lists, log ring and mod registry. The
    simulator's mock PAL is replaced by function pointers (`rs_pal.h`). Use
    a `.cpp` name (compiled as freestanding C++ with `extern "C"`) or add a
    small C rule to `base/build.mk`; either way it links into `core.img`.
  - `rs_pal.h` + `rs_pal_ol.cpp` — C++ PAL that maps typed calls onto
    existing olbase wrappers (e.g. `Player::current()`,
    `menu::natives::…`, `World` helpers) on the script tick. No new kernel or
    raw memory API is exposed; `memory::` guards remain the only memory path.
  - `rs_mods_block.h` — shared POD layout for the RS block (below).
- The `rs_api` table and host state are plain static objects in the core's
  `.data`/`.bss` (RELR handles function-pointer relocations; already
  supported by `core.ld`/`coreFor()`). They count toward `image::memorySize`
  and the `0x350000` budget.
- `startCore()` calls `rs_host_init(&host->rs…)` after settings load; the
  script tick calls `rs_host_tick()` (timers/events) after the ol tick
  work. `rs_host` never runs in the render hook.

### 2.3 Loader-side mod loading, files, session markers

- New `loader/rs/` (ours, GPL-3.0-or-later with the payload):
  - `rs_mod_loader.hpp/.cpp` — reads `/data/rs/mods/*.json` in the loader
    process (only place with file access), strict parse + validation, builds
    one bounded `RsModsBlock` byte image (no pointers, offsets only) to be
    copied into the mapped region.
  - `rs_session.hpp/.cpp` — `fsync`'d session markers under
    `/data/rs/state/` (`stage=prepare|ready|clean`, active flag, payload
    hash). Stale `active=1` without `clean=1` loads with
    `RS_HOST_FLAG_SAFE_MODE`: mods skipped, menu still available. Clean
    marker written when the game exits.
- Region changes (small, documented patch to `map.cpp` and `core/host.hpp`):
  - Append to `struct Host`: `const void *rsMods; size_t rsModsSize;
    uint32_t rsModCount; uint32_t rsHostFlags;` (loader and core rebuilt
    together; no ABI promise across the vendored boundary).
  - `Layout` gets `size_t mods;` after `footer`; `hostFor()` points
    `host->rsMods` at `region + at.mods`; `regionFor()` copies the block
    bytes; `loadMenu()` calls the mod loader before mapping and fills
    `rsModCount`/`rsHostFlags`.
  - Budget: cap `RsModsBlock` at **64 KiB** (≤ 8 mods).
- `main.cpp` logs `mods: loaded N (skipped M)` and writes the clean marker;
  `check-only` also runs discovery/validation and logs what it found without
  mapping anything.

### 2.4 Mods: what can run in the MVP

- **Frozen `.rsmod` v1 is Luau-only** (`docs/FORMATS.md`: `kind` is `luau`
  or `builtin`, the entry is `scripts/<name>.luac`, no other file roles).
  There is no Luau VM or `vendor/luau/` in the repo and the fit gate has not
  run. Running `.rsmod`/Luau is therefore **not** in Waves 4–5.
- **MVP mod path: declarative RS mods (`rs-mod-decl/1`)**, one JSON file per
  mod under `/data/rs/mods/<id>.json`. A mod declares a page of items and
  typed `rs_api` actions; the RS host executes them through the same typed
  surface as first-party pages. This is a real user-installable mod path
  (drop a JSON file, restart/send the payload, the mod appears in **Mods**)
  without adding a script VM. It is a **new, separate format** — `.rsmod`
  v1 and the future Luau path are untouched.
- Later (after the test): `.rsmod` + pinned Luau VM, `.rspack`/L1, P-A
  text/scalar recipes. None of those are required for the MVP.

## 3. MVP for Waves 4–5

### 3.1 Wave 4 — RS Menu + RS host + loader plumbing + first console test

Deliverables (parallel owners; distinct files):

| Owner | Files | Work |
| --- | --- | --- |
| **menu-agent** | `menu/console/**` (new), `vendor/olbase/base/build.mk` (patch: add `menu/console`, `host/rs`; exclude `menu/main.cpp`), `vendor/olbase/menu/config.mk`, `vendor/olbase/base/core/src/theme.cpp` (open combo L1+R3), `vendor/olbase/base/core/include/core/host.hpp` (append RS fields) | RS `MenuDefinition` with tabs Mods/Assets/Trainer/Settings/Status-Logs; Mods placeholder (reads `host->rsMods/rsModCount`, lists ids/names; empty state); Status page; Trainer links to upstream pages; settings page; compile fixed build. |
| **host-agent** | `host/rs/rs_host.h`, `host/rs/rs_host.cpp`, `host/rs/rs_pal.h`, `host/rs/rs_pal_ol.cpp`, `host/rs/rs_mods_block.h`, `tests/rs_host/**` (new) | `rs_api` v1.0 table in-core, validation/dispatch/config/events/timers adapted from `rs_sim.c`; PAL to olbase wrappers; host harness with mock PAL (reuse/extend the 741 rs_sim checks); block struct spec. |
| **loader-agent** | `loader/rs/rs_mod_loader.hpp/.cpp` (scan + basic validation log first), `loader/rs/rs_session.hpp/.cpp`, patches to `vendor/olbase/base/loader/src/map.cpp` (Layout/hostFor/regionFor), `vendor/olbase/base/loader/src/main.cpp` (session markers, clean marker, mod block load, log), `vendor/olbase/base/loader/Makefile` (add `loader/rs`), `docs/E2A.md` + `vendor/olbase/README.md` hashes | Load `RsModsBlock` (empty if no mods), copy into region, `<Host>` fields, safe-mode flag from markers, `fsync` markers. Keep all existing kernel-write calls unchanged (static audit). |
| **build/test** (any of the above, after merge) | — | Build release + check-only with pinned sdk-nxg; record sizes/SHA-256; `make test`; `./tests/run_all.sh`; static audit of loader kernel calls. |
| **console step** (after build + hash record) | — | With the 2 MB save backup already at `inputs/backup/save-snapshot-1798261017-0/`: confirm game state; load hardened **check-only** ELF, read `/data/rs/loader.log` (data check + story mode); then send the RS Menu release ELF; confirm log lines (`core init`, hooks in place, mods loaded 0) and that the menu opens in story mode (`L1 + R3`); no panic/crash; exit the game and confirm clean marker. One menu at a time; stop on any mismatch. |

Acceptance for Wave 4: fixed build succeeds with zero warnings; `sizeof`
budget `static_assert` holds; all host tests pass; check-only and menu ELFs
have recorded hashes; console log shows the RS menu loaded and the game
stayed alive; user can open the menu and see the RS tabs (visual check by
the user if needed).

### 3.2 Wave 5 — declarative mod loader + mods running + hardening

| Owner | Files | Work |
| --- | --- | --- |
| **declmod-parse** | `loader/rs/rs_decl_parse.hpp/.cpp` (strict JSON → `RsModsBlock`), `tests/loader_host/**` (parser tests) | Strict parser/validator for `rs-mod-decl/1` with caps, duplicate-id refusal, unknown-field refusal, named error codes; one bad mod is skipped (logged), never partially mapped. |
| **declmod-exec** | `host/rs/rs_decl.cpp`, `host/rs/rs_host.cpp` additions, `menu/console/rs_mods_page.cpp` (new), `examples/mods/demo_trainer.json`, `tools/rsmod/rs-declmodvalidate.py` + tests, `docs/contracts/RS-DECLMOD.md` | Build Mods rows from the block; per-mod dynamic page (toggle/number/choice/action/info); `$value` / `config` args; capability checks; action dispatch via `rs_api`; unsupported items greyed; local-only config values for v0. |
| **console step** | — | Write `/data/rs/mods/demo_trainer.json` over ftpsrv (our own data dir), run check-only (expect `mods: loaded 1`), load menu in story mode, confirm Mods tab lists the mod, open it, trigger one safe action (e.g. notify/heal) and verify; then remove/keep the test mod and record evidence. |
| **docs/verify** | `docs/CONSOLE-2026-12-27.md` (evidence log), `README.md`/`docs/PRODUCT.md` status lines, `vendor/olbase/README.md` hashes | Record hashes, logs, test results, remaining limits (Luau/.rsmod, assets, Phase B). Run full tests + vendor `make test`. |

Acceptance for Wave 5: an external JSON mod file on the console appears in
RS Menu → Mods and its action runs in game with no crash; a bad JSON file is
skipped with a log line and the menu still loads; safe-mode marker test
shows mods off; full suite green.

### 3.3 Verification split

- **Host-testable offline:** `rs_host.c` (api table, capability/arg checks,
  descriptor copies, config, event/timer ordering, action dispatch), block
  parser/validator, session-marker logic, UI page construction (thin C
  helpers), build hashes, budget static_assert.
- **Console-tested:** check-only pass, actual mapping/hook load, menu
  rendering/input, Mods page, action effects, safe mode, clean marker.

## 4. Declarative mod format `rs-mod-decl/1` (MVP proposal)

One JSON file per mod: `/data/rs/mods/<id>.json`, strict UTF-8 JSON (no BOM,
no duplicate keys, no unknown fields), ≤ 8 KiB per file, ≤ 8 mods.

```json
{
  "format": "rs-mod-decl/1",
  "id": "demo_trainer",
  "name": "Demo Trainer",
  "version": "1.0.0",
  "author": "RetailStack",
  "capabilities": ["player"],
  "config": [
    {"key": "god", "type": "bool", "default": false},
    {"key": "heal", "type": "int", "default": 25, "min": 0, "max": 100, "step": 5}
  ],
  "page": {
    "title": "Demo Trainer",
    "items": [
      {"type": "toggle", "id": "god", "label": "God mode", "config": "god",
       "actions": [{"call": "player.set_invincible", "args": ["$value"]}]},
      {"type": "action", "id": "heal", "label": "Heal player",
       "actions": [{"call": "player.heal", "args": [{"config": "heal"}]}]},
      {"type": "info", "id": "about", "label": "About", "text": "Example mod"}
    ]
  }
}
```

Rules (frozen in Wave 5 in `docs/contracts/RS-DECLMOD.md`):

- IDs: `^[a-z0-9][a-z0-9_.-]{1,31}$` (matches `.rsmod`); `name` ≤ 64 B,
  `version` ≤ 32 B, `author` ≤ 64 B; labels ≤ 64 B; info text ≤ 512 B.
- `capabilities`: unique subset of `player, vehicle, world, ui, config`;
  every action call must be covered by a declared capability.
- `config`: 0–16 keys (`bool|int|float|choice`, same range/step/choices
  rules as `.rsmod` `config_schema`); no persistence in v0 (values reset on
  reload; persistence via `settings.ini` is a later step).
- `page`: one page, ≤ 32 items. Item types: `toggle` (config bool),
  `number` (config int/float, uses config min/max/step), `choice` (config
  choice), `action` (no config), `info` (label + text). No submenu in v0.
- `actions`: 0–8 entries per item; each `{ "call": <name>, "args": [...] }`.
  Allowed calls (1:1 with `rs_api`, unsupported ones refused at load):
  `player.heal` (int 0..10000), `player.set_wanted` (0..5),
  `player.set_invincible` (bool), `vehicle.repair`, `vehicle.set_god`
  (bool), `vehicle.boost`, `vehicle.remove`, `world.set_weather` (id in the
  game's weather table), `world.set_time` (hour 0..23, minute 0..59),
  `world.freeze_time` (bool), `world.notify` (text ≤ 512 B).
  `vehicle.spawn_stock` and `movement.teleport_to_waypoint` stay greyed /
  refused until own-eboot data proves them. Hooks (`hooks_*`) are Phase B
  only and not available.
- Args: JSON literals, `"$value"` (the item's new value, for toggle/number
  items), or `{"config": "<key>"}` (value of that mod's config key).
- Block layout `RsModsBlock` (`host/rs/rs_mods_block.h`, POD, little-endian,
  no pointers): magic/version/count + per-mod fixed header (id/name/version/
  author/capability mask/config mask/offset+counts) + config records + item
  records + string pool; **≤ 64 KiB total**; offsets unambiguous and
  word-aligned; core validates ranges again before use.

## 5. Safety boundaries

- **Kernel writes stay only in the existing loader primitives** (list in
  §1.2). The RS layer adds no kernel call, no new DMAP/mprotect target and
  no raw memory access from mods or the menu. The hardened loader (Wave 3)
  remains the only path that touches the game.
- Mods/declarative format carry **no addresses, offsets, pointers or native
  IDs**; they only name typed `rs_api` calls. The host validates capability,
  argument type/range and config value for every call on the script tick.
- `rs_host` runs on the game script thread only (same as menu actions);
  render hook draws only. No timers/threads of its own in the MVP (event
  hooks can use the host tick).
- Descriptor data is read-only in the mapped region; the core copies what it
  keeps into its arena. File I/O stays in the loader process; the loader
  returns only validated blocks. Safe mode disables mods after a stale
  session marker.
- Save backup before any GTA launch (`inputs/backup/save-snapshot-…` exists);
  one menu at a time (`flock` + render/image slot checks); story mode only;
  never GTA Online; no stock-file edits; no autoload changes.
- First console run of any new build is **check-only**; stop on any mismatch
  or panic, reboot, collect logs, no retry in the same boot.
- Static audit: record and check hashes of the final ELFs; verify the
  kernel-call sites in `vendor/olbase/base/loader/src/*` are unchanged and
  the hardened guards are present; record the diff of every local patch.

## 6. Top risks

1. **Console crash/panic from our core changes.** Growing `Host`, adding
   core static data and pages changes the mapped image and the loader's
   `Layout`; a size or relocation mistake could corrupt game memory. Mitigate:
   keep loader kernel-write code untouched; `static_assert` on the budget;
   build/test; check-only first; small diff; one boot per test.
2. **Seed native table / XOM limits on 14.42.** Upstream tables are a seed,
   not own-eboot data; some native rows may be wrong or unavailable. A wrong
   handler crashes the game. Mitigate: restrict MVP actions to wrappers via
   known-good rows (the upstream pages already guard with `needs`/
   availability); grey out unsupported; test one action at a time and watch
   `/data/rs/loader.log`.
3. **Mod-loader scope.** Luau/`.rsmod` cannot run without the VM; the MVP
   uses a new declarative format with a new C++ parser and dynamic menu
   pages inside a tight region budget. Mitigate: tight caps, strict
   validation on both loader and core, offline tests, keep `.rsmod` v1
   untouched, document the MVP limits clearly.

Open questions: exact safe action list after the hardening/console check;
whether `rs_api.host_flags` shows safe mode/phase in the Status tab; whether
mod config persistence is needed in Wave 5 or deferred.
