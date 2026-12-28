# Flan Mod Menu host mock

Status: **offline host-only mock** (Phase 0 foundation). It is our own
original code (MIT). It does not run on the console, does not touch the
game, and does not call GFx, natives, the loader or any kernel helper.

The mock models the Flan Mod Menu shell from the design of record
(`30` §3.5) and checks layout, navigation, state text and rendering
output on a 960x540 RGB framebuffer. A preview PNG is written to
`build/menu_mock/rs_menu_mock.png` (gitignored binary output).

## Files

| Path | Purpose |
| --- | --- |
| `menu/rs_menu_mock.py` | model, input handling, renderer, font, PNG writer, CLI |
| `menu/DRAW-CALLS.md` | base menu draw-call research + planned host renderer map |
| `tests/menu/test_menu_mock.py` | 25 host unit tests (stdlib `unittest`) |
| `tests/menu/mod_catalog_sample.json` | local sample catalog for the mod browser |
| `tests/menu/run_tests.sh` | test runner + preview PNG render |

Python 3.11, standard library only (no PIL, no third-party packages).
The 5x7 bitmap font is original and uppercase-only: printable ASCII is
covered and lowercase input maps to uppercase glyphs.

## Run

```sh
# all tests and the preview PNG
./tests/menu/run_tests.sh

# one scenario to a chosen path
python3.11 menu/rs_menu_mock.py --scenario demo --png build/menu_mock/rs_menu_mock.png
```

The CLI prints a JSON summary (`scenario`, `tab`, `phase`, `commands`,
`commands_sha256`, `frame_sha256`, `width`, `height`, optional `png` path).

## Controls (as implemented and tested)

| Input | When closed | When open |
| --- | --- | --- |
| **L1 + R3** (same frame) | Opens the menu; consumes the frame; other buttons in the frame are ignored | Closes the menu; consumes the frame |
| Any other input | Passes through unchanged (`passthrough=True`, `consumed=False`, state untouched) | Consumed (`passthrough=False`) |
| **L1 / R1** | pass through | Previous / next tab (wraps); resets the submenu stack and selection |
| **UP / DOWN** | pass through | Move through items (wraps). UP from the first item of a root page moves focus to the tab bar; DOWN from the tab bar returns to items. In a submenu, UP at the first item wraps to the last item |
| **LEFT / RIGHT** on the tab bar | pass through | Previous / next tab (wraps) |
| **LEFT / RIGHT** on an item | pass through | Change a number by `step` (clamped to `min..max`) or cycle a choice (wraps). Other item kinds ignore it |
| **ACCEPT** (Cross) | pass through | Toggle flips; choice cycles forward (wraps); submenu pushes; action records its result in host state; info is inert |
| **BACK** (Circle) | pass through | Pops a submenu and restores the parent selection. At a root page it does nothing and **never closes** the menu |

Open and close happen only with the L1+R3 combo. In one frame, several
buttons are applied in a fixed order (L1, R1, then UP, DOWN, LEFT, RIGHT,
ACCEPT, BACK); normal use sends one action per frame.

## Tabs and content

Frozen tab order: **Mods, Assets, Trainer, Settings, Status/Logs**.
Every item kind is present: `submenu`, `toggle`, `number`, `choice`,
`action`, `info`. Example pages include Mod settings (nested submenu),
Active packs, Logs, Trainer features, Settings, and Status/Logs.

State fields (`MenuState`):
`phase` (`"A"`/`"B"`), `paid_applied`, `safe_mode`, `profile_build`,
`loaded_mods`, `active_packs`, `hook_state`, `last_incident`, plus a
future-only `l2_l3_enabled` flag (default `False`) and action result
fields (`last_action_result`, `last_action_item`, `action_log`).

Display rules checked by tests:

- **Header:** `Flan Mod Menu` + `PAID: YES/NO` badge + `PHASE A/B` badge.
- **Assets:** shows `L2/L3 unavailable in this session` by default; only
  an explicit `l2_l3_enabled=True` changes it (research mode outside
  v1.0). Patch packs are labeled donor sources only.
- **Status/Logs:** gives `Phase A - Lane A only; no game .text R/W` or
  `Phase B - code access proven; PAID path`, `PAID applied this boot:
  yes/no`, `Build: ...`, loaded mods, active packs, hook state and last
  incident. It also shows the last menu action, and the Logs submenu.
- **Safe mode:** draws the banner `SAFE MODE - mods and overrides off;
  menu stays available`, shows `Mods: off (safe mode)`, `Asset overrides:
  off (safe mode)`, `Loaded mods: off (safe mode)`, `Active packs: off
  (safe mode)`, and keeps the menu usable.

## Scenarios

| Name | State | Opens on |
| --- | --- | --- |
| `demo` | Phase B, PAID applied, two mods, one pack, no incident | Status/Logs |
| `safe-mode` | Phase A, safe mode on, raw mods/packs present but shown off, last incident set | Mods |
| `assets` | Phase A, one active pack, L2/L3 unavailable | Assets |
| `trainer` | Phase A, default Trainer items | Trainer |
| `browser` | Phase B, paid, demo mod loaded, full-screen Mod Browser open | Mods > Browse mods |

## Mod browser (host mock only)

The `Browse mods` action opens a full-screen 960x540 browser with a `FLAN MOD MENU`
header, filter bar (`ALL`, `INSTALLED`, `AVAILABLE`, `UPDATES`), scrollable catalog,
detail panel, install/update/remove simulation, progress/error/empty states
and footer controls. Every catalog mod is installable; there is no
unsupported state or filter. UP/DOWN moves, LEFT/RIGHT changes filter (same
as L1/R1 inside the browser), ACCEPT opens details or runs the action, BACK
returns from details then closes the browser to the Mods page. Safe mode
blocks installs. The detail panel shows `RUNTIME` and, when set, `NEEDS`.
The sample lists Kerosene and Homestead as VIModLoader mods and Real
Vehicles Pack as a vehicle pack that VIModLoader converts on PS5. The catalog
is a local JSON sample; there is no network or file I/O in the mock. The
console core now has the same full-screen browser; it reads the loader-built
catalog block and stages entries through the loader mailbox. See
`docs/MOD-BROWSER-PLAN.md` for the listing sources, remote CLI and host-side
installer (`tools/modbrowser/`).

## What this verifies

- Frozen tabs and item kinds, input gating (L1+R3 only), closed-menu
  passthrough, open-menu consumption, BACK never closing.
- Navigation in every tab, every item type's behavior, number limits,
  choice wrap, toggle flip, action result recording, info inertness,
  submenu push/pop/selection restore, tab switch resetting the stack.
- Safe-mode banner and off-state text; Assets L2/L3 default and future
  flag; Status Phase/PAID/build/mods/packs/hooks/incident text.
- Deterministic draw list, frame hash, command hash and PNG bytes; valid
  960x540 8-bit RGB PNG (stdlib zlib/struct) with exact framebuffer
  pixels; ASCII-only rendered text; own font coverage for ASCII 32..126.
- CLI scenarios and PNG output through subprocess.

## What this does NOT verify

- Anything on the console: GFx/Scaleform rendering, fonts, HUD movie
  selection, render/image hooks, data-slot hooks, input capture in GTA,
  frame timing, memory use, Luau VM fit or safe-mode persistence.
- Real gamepad capture or the actual L1+R3 combo wiring; the mock takes
  abstract input frames.
- Real mod callbacks: there is no Luau VM or mod execution here.
- Real asset, archive or mod-pack parsing beyond display strings.
- The preview PNG is a layout sanity check only; in-game visuals need
  the manual M1 console gate.

## UI callback contract (resolved)

The mock found a mismatch: `docs/contracts/API.md` described UI callbacks,
but the C descriptors had no callback fields. The contract now states:

- `rs_ui_page` and `rs_ui_item` stay callback-free. v1.0 has no C
  UI-callback registration call and no user pointer.
- The Luau binding layer keeps optional `onChange(value)` closures for
  toggle, number and choice items, and `onActivate()` closures for action
  items. It passes plain descriptors to the host and keeps the closures
  by page/item id in the mod's Luau state.
- Submenu and info items have no callbacks. C callers get no callback.

The mock has no Luau VM, so it still records action results in host state
and keeps toggle/number/choice values host-owned. It cannot model delivery
back to a mod. Real callback delivery is tested only when the Luau
bindings are built.

## Planned console renderer

The render hook draws only (no natives, allocation, locks, file I/O or
logging); the image hook resolves only RS images; the draw list is
rebuilt every frame; mods cannot draw; closed menu input is untouched.
Base-menu draw calls, citations and open questions are in
[`DRAW-CALLS.md`](DRAW-CALLS.md). Console visuals and the actual host
integration remain unverified until the approved gates.
