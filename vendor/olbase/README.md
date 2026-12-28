# vendor/olbase — vendored MIT loader + menu base (temporary)

Status: vendored, build-verified offline, extended with the RS Wave 4
plumbing (2026-12-27) and E2a PASS (2026-12-28; see `docs/E2A.md`).
**The hardened check-only ELF (`RetailStack-check.elf`, SHA-256
`81f095cc…`) was sent to the console and passed on 27 and 28 Dec 2026
(`check-done`, `inputs/loader-check-2026-12-27/`,
`inputs/loader-check-e2b-2026-12-28/`); the E2a guard-helper refactor
keeps the check-only ELF hash unchanged. The E2a-era release menu ELF
(`839db3cf…`) was sent once on 28 Dec 2026 after the check-only GO and
loaded (stage `loaded`, session `ready`, hooks in place, UI ready;
`inputs/menu-e2b-2026-12-28/`); the user confirmed on 28 Dec 2026 that
the menu opens with L1+R3; clean exit pending.**
**Redesign (2026-12-28): display name
`Flan Mods`, default `MenuStyle::Interaction` in the upper-left corner
under the GTA VI health/armor/focus bars (GTA Online interaction-menu
look, fixed top 360 px at 4K), credit `github.com/0xFlan` at the bottom
with `Based on Open Leonida` under it. Current payloads: check-only
`60abaf9a…`, release menu `54a00d19…`. The old menu exited cleanly; the
redesigned check-only passed (GO) and the redesigned menu was sent once
and loaded (stage `loaded`, session `ready`, loader pid 154, GTA VI pid
130); user visual check and clean exit pending. See
`inputs/flan-check-e2b-2026-12-28/`,
`inputs/flan-menu-redesign-2026-12-28/` and the new build-output section
below.**
The separate userland payloads in `xom/launch/`
and `xom/probe/` were also sent on 27 Dec 2026; see
`inputs/console-wave4-2026-12-27.md`. T2 (`xom/lab`) passed all six stages
(`copyin`, `mmap`, `dmap`, `mprotect`, `stub`, `flow`) on the console on
2026-12-28 with the new flow-redesign ELF (the earlier fixed build passed
`copyin`, `mmap` and `dmap`). `flow` was redesigned for 16 KiB pages and
rebuilt (new ELF 171,512 bytes, SHA-256 `3a810d65…`); the new ELF was
uploaded (`mode=replace`) and ran `copyin` (2026-12-28: PASS exit 0 steps=8,
no panic), `mmap` after a reboot (PASS exit 0 steps=5, no panic), `dmap`
after a reboot (PASS exit 0 steps=8, no panic), `mprotect` after a reboot
(PASS exit 0 steps=8, no panic), `stub` after a reboot (PASS exit 0
steps=11, no panic) and `flow` after a reboot (PASS exit 0 steps=16, no
panic). T2 gate is PASS on this ELF. T2 pass (a hard precondition for E2b
in `docs/SAFETY.md`) is met. E2a closure (manifest, wrapper diff,
invariants, host mocks, double rebuild, independent audit) is recorded in
`docs/E2A.md` (independent audit PASS); E2b preconditions are met (save
backup confirmed by user, offset-seed deferral acknowledged by user) and
the 28 Dec check-only and menu-load console results are in
`inputs/loader-check-e2b-2026-12-28/` and `inputs/menu-e2b-2026-12-28/`.

This directory holds an attributed copy of the MIT-licensed
OpenLeonidaMenu / LeonidaPro PR #8 tree. It is the base for the first
console menu test and for the future `rs_loader.elf`. The upstream `menu/`
is vendored as the pre-approved M1-fallback menu base (design §3.5) so the
user gets a working retail menu first; RS Menu, the host and the mod
loader replace the upstream menu layer over time.

## Provenance

- Source snapshot: `/tmp/leonida-pr8-read` (no `.git` metadata in it).
- Upstream: OpenLeonidaMenu by James St-Pierre; PR #8 / LeonidaPro tree.
- Versions: `base/VERSION` 0.4.0, `menu/VERSION` 1.14.0.
- Menu name / id: `LeonidaPro` / `leonidapro` (`menu/config.mk`).
- License: MIT, (c) 2026 James St-Pierre — `LICENSE` is kept verbatim.
- Tables and native ids: credited to LeonidaX by a0yark (MIT) in the
  upstream README. The offset JSON files are **seed data only**; they were
  not derived from our own 01.003.001 eboot. Re-derivation with our own
  `profilegen` is still a TODO. This is recorded in `docs/E2A.md` §8 as a
  deferral/waiver acknowledged by the user on 2026-12-28, limited to the
  E2b check-only smoke and first menu smoke.
- The top-level `Makefile` is the upstream snapshot's top-level Makefile
  (`include menu/config.mk` + `include base/build.mk`).

## Contents

453 copied files from the snapshot (456 files with this README,
`base/loader/HARDENING.diff` and `LOCAL.diff`), about 5.9 MB:

- `base/` — 327 files: `loader/` (all loader sources, headers and
  `Makefile`, including `main.cpp` as entrypoint), `core/`, `include/ol/`,
  `offsets/{01.002.001,01.003.001}.json`, `tools/`, `third_party/`
  (dr_flac, dr_mp3, stb_vorbis), `tests/`, `docs/`, `VERSION`, `build.mk`.
- `menu/` — 124 files: `main.cpp`, `theme.cpp`, `config.mk`, `VERSION`,
  `common/`, `pages/`, `offsets/{01.002.001,01.003.001}.json`, `assets/`,
  `tests/`.
- `LICENSE` — MIT (c) 2026 James St-Pierre.
- `Makefile` — upstream snapshot top-level Makefile.

Not copied from the snapshot: `.git` (absent), top-level `README.md`,
`pyproject.toml`, `compile_flags.txt`, `.clang-format`, `.clang-tidy`,
`.github/`, `.gitignore`, and all build outputs. No keys, game bytes,
credentials or build binaries are in this tree.

Offset seed hashes:

```text
base/offsets/01.003.001.json  83c18ee5ed244289e00e7a0c8475ada2316e27f29305d708753c1e2d599c4efe
menu/offsets/01.003.001.json  e256503b1b6045672d3b32708ef8e84206f288358aed28570149b8c688f967bf
```

## Build recipe (offline, host only)

Build dependency: **sdk-nxg** at commit
`9633e3d991c6862b1ce15e39fa52d152cd5ec266`, built to
`/tmp/ps5-sdk-nxg-build`. The older `ps5-payload-dev/sdk` snapshots
(`/tmp/ps5-sdk-1440`, `/tmp/sdk-src`) cannot build this tree: their
`<ps5/kernel.h>` lacks `kernel_proc_getpaddr`, `KERNEL_ADDRESS_DMAP_BASE`
and `kernel_dynlib_obj`. Preparation: sdk-nxg built/installed with
`NO_SETENV=1 DESTDIR=/tmp/ps5-sdk-nxg-build
LLVM_CONFIG=/opt/homebrew/opt/llvm/bin/llvm-config`, plus the C++ headers
and libraries (`target/include/c++`, `libc++.a`, `libc++abi.a`,
`libc++experimental.a`, `libunwind.a`) copied from `/tmp/ps5-sdk-1440`.

From the repo root:

```sh
export PATH="/opt/homebrew/opt/llvm/bin:$PATH"
export PYTHONDONTWRITEBYTECODE=1
BLD="$PWD/build/olbase"
COMMON="PS5_PAYLOAD_SDK=/tmp/ps5-sdk-nxg-build PY=python3.11 LLVM_CONFIG=/opt/homebrew/opt/llvm/bin/llvm-config -j4"

make -C vendor/olbase BUILD="$BLD" $COMMON release     # release menu
make -C vendor/olbase BUILD="$BLD" $COMMON check-only  # check-only (no game writes)
make -C vendor/olbase BUILD="$BLD" $COMMON             # debug leonidapro.elf
make -C vendor/olbase BUILD="$BLD" $COMMON test        # host tests + doc examples
```

Outputs stay in `build/olbase/` (never in `vendor/`). This repo path was
used for the recorded hashes.

## Build outputs (2026-12-28, Flan Mods interaction redesign — current)

| Output | Bytes | SHA-256 |
| --- | ---: | --- |
| `build/olbase/release/RetailStackMenu-v0.1.0-rs-unknown.elf` (release) | 2,895,224 | `54a00d199c2658b96deffb0f317032d3d2a05d32a446bafbddfeea645ee4ee03` |
| `build/olbase/release/RetailStack-check.elf` (check-only) | 1,091,048 | `60abaf9a11213b21c95a1e6d0dadc00743f817a11d36c3ddc54acc08918d125d` |
| `build/olbase/core.elf` | 1,716,832 | `88585dce1b877b8e2640a8a9fcd4fbdcc3601bf82a2b21206ca97326a0e5570b` |
| `build/olbase/core.img` | 1,551,509 | `87af72f8823da08f5cbedc4db91731ddb519463620e4b26801d4d2543fa3af6d` |

- Display name is `Flan Mods` (`menu/config.mk`: `MENU_NAME := Flan Mods`,
  `MENU_FILE := RetailStack` keeps the old ELF file names). Default menu
  style is `MenuStyle::Interaction`: compact box in the upper-left corner,
  left edge 32 px inside the safe area and top fixed at 360 px at 4K so it
  sits below the GTA VI health, armor and focus bars, black translucent
  background, black title and
  footer bars, white selected row with dark text/controls, square corners,
  uppercase title/labels/hints, hidden row icons, no header/footer art or
  blur; hints sit in the footer top line; the footer is 146 px high at
  100% scale to hold two centered credit lines at the bottom:
  `github.com/0xFlan` and under it `Based on Open Leonida` (upstream
  OpenLeonidaMenu credit). Classic style and its controls are
  still available and unchanged (`menu_style=0`); base tests run Classic
  through `-DOL_BASE_TEST`, menu tests run the new Interaction default.
- `make release`, `make check-only` and `make test` exit 0 after the
  redesign: base 309 tests passed (new upper-left Panel geometry test),
  loader 41, Python 13 OK, menu 138 tests passed (checks updated for
  `FLAN MODS`, uppercase labels, `github.com/0xFlan` credit and default
  Interaction style); `tests/run_all.sh` exit 0 (22 subsystem runners).
  Two clean rebuilds (`build/flan-r5`, `build/flan-r6`, after the HUD-bar
  clearance and Open Leonida credit) produced identical hashes for both
  ELFs, `core.elf` and `core.img`; `build/olbase` is a copy of r5.
  Evidence: `inputs/flan-menu-redesign-2026-12-28/`.
- **Sent to the console (2026-12-28).** After the old menu exited cleanly
  and GTA VI restarted into story mode (pid 130), check-only `60abaf9a…`
  was sent once and passed (GO), then menu `54a00d19…` was sent once and
  loaded (stage `loaded`, session `stage=ready active=1 clean=0
  payload=fnv1a64:41b1f8bce29cbb74`, loader pid 154, GTA VI pid 130, no
  panic). Only ELFs in this table may be sent; old builds do not include
  the redesign. Pending: user opens with L1+R3 to check position and
  credits, then clean exit.

## Build outputs (2026-12-28, E2a closure — superseded by the redesign above)

| Output | Bytes | SHA-256 |
| --- | ---: | --- |
| `build/olbase/release/RetailStackMenu-v0.1.0-rs-unknown.elf` (release) | 2,895,224 | `839db3cf893d9ef7a8a218a23bec95b0d30410b0d07205b692053e29370dcd1b` |
| `build/olbase/release/RetailStack-check.elf` (check-only) | 1,091,048 | `81f095ccc0e1138358d84d0a8fb2a244ea39869b399a0809669ac66f5291a1c3` |
| `build/olbase/core.elf` | 1,712,376 | `6374648cdf3d2999352e1c2b5c198c2522d7a44c6bb59bc47fe35e7181d2aa2e` |
| `build/olbase/core.img` | 1,551,413 | `d9a67be024aa333746e9543a73daebe972cc91382b09ea4c98ad2aab167d604c` |

- `make release`, `make check-only` and `make test` exit 0 after the E2a
  guard-helper refactor (`loader/rs/rs_loader_guard.hpp`). The check-only
  ELF hash is unchanged from the console-checked build (`81f095cc…`): the
  guard code is excluded by `-DOL_CHECK_ONLY`. The menu ELF changed from
  `9a7a6b57…` (safe-mode fix) and `18061864…` (guard helpers) to
  `839db3cf…`; do not send an old menu ELF. The debug ELF is not rebuilt in
  the E2a closure pass; E2b uses the check-only and release ELFs above.
- Clean double rebuild (2026-12-28): fresh `build/e2a-r1` and
  `build/e2a-r2` produced identical hashes for release, check-only,
  `core.elf` and `core.img` (see `docs/E2A.md` §3.6); `build/olbase` is a
  copy of r1, and `make test` was run there. Earlier history:
  `LeonidaProMenu-v1.14.0-unknown.elf` 2,841,528 bytes `009b5386…` and
  `LeonidaPro-check.elf` 1,037,528 bytes `c9f79391…` were reproduced
  bit-for-bit in `build/olbase-r1`/`-r2`. Rebuild the loader after any
  source edit and record the new hash before loading.
- `make test` exit 0: base 308 tests passed, loader 41 tests passed (40 +
  1 console ready-gate test), Python 13 tests OK, menu 138 tests passed
  (136 + 2 RS safe-mode wiring tests), doc examples compiled.
- Repo suites: `tests/rs_host/run_tests.sh` 773 checks (0 failed, ASan+UBSan),
  `tests/loader_host/run_tests.sh` 93 + 110 = 203 checks (0 failed; the 110
  are the new E2a guard tests), `tests/t2_host` passes. (Full `run_all.sh`
  result after the audit: see `docs/E2A.md` §9.)

## Local patches vs upstream (E2a hardening)

The full current unified diff against the snapshot is `LOCAL.diff` (24
files, 1,085 lines, 46,597 bytes, SHA-256
`dc2cf2ca65e2ea68580cf98053274d2acd746803991ea039bccd546f3bc2f9`). It
includes the E2a hardening pass, the Wave 4 RS integration and the guard
helper extraction. `base/loader/HARDENING.diff` (438 lines, SHA-256
`7f5d51972227719a93d87c2b06a340c1dcc6dfe497f9c51d65c101182e22d7d9`) is
the historical hardening-pass record against the snapshot; it changes
seven files (it does not include later Wave 4 edits):

1. `base/loader/Makefile` — `LINKFLAGS += -Wl,--build-id=none` (+3 lines) so
   the ELF hash is reproducible (earlier patch).
2. `base/loader/src/direct_memory.cpp` — DMAP guard: every `kernel_copyin` /
   `kernel_copyout` path (`placeOf`) now requires a canonical, aligned DMAP
   base and alias (>= `0xffff800000000000`), a non-zero physical address
   with the same small-page offset as the virtual address, `length >= rest`,
   `size` inside one 4 KiB page, and no wrapping in any sum. Modelled on
   `xom/lab/t2_plan.c` (`t2_dmap_*`).
3. `base/loader/src/map.cpp` — `isSlotPageOk()`: each slot address must be
   on a mapped, readable, non-executable page (checked in `readSlots`,
   before every `replaceDirectly` in `setSlots` and `resetSlot`); `Room::fill`
   re-checks the 0x100-byte tail is still zero right before writing the stub;
   `Room::clear` restores protection first and, if `protect` fails, returns
   false without zeroing or making further kernel calls; adds stage markers.
4. `base/loader/src/process.cpp` — `gainDebuggerRights()` rejects `getpid()
   <= 0`, checks each `kernel_set_ucred_*` return separately and reads the
   authid back before reporting success.
5. `base/loader/src/main.cpp` — `isOnlyLoader()` treats `open(lock)` failure
   as a refusal instead of "only loader"; adds fsync'd stage markers
   (`check-start`, `debugger-rights`, `identity-verified`, `story-mode`,
   `loaded`, `done`, …).
6. `base/loader/include/ol_loader/log.hpp` + `base/loader/src/log.cpp` —
   new `stage(name)` helper writes `/data/leonidapro/loader-stage` (create,
   write, `fflush`, `fsync`, close). Called only from the loader process, not
   from any hook.
7. `../loader/rs/rs_loader_guard.hpp` (repo root, outside vendor) — the
   pure guard helpers (`makeDmapPlace`, `checkSlotPage`, `fillRoom`,
   `clearRoom`, `restoreSlot`, `rollbackSlots`) moved out of
   `direct_memory.cpp`/`map.cpp` so
   `tests/loader_host/test_loader_guard.cpp` (110 checks) tests the exact
   loader code. `LOCAL.diff` reflects the delegation in
   `direct_memory.cpp` and `map.cpp`.

`base/loader/HARDENING.diff` covers the E2a hardening pass only. It is not
a full diff against the snapshot anymore: Wave 4 (below) and the guard
helper extraction changed loader, core and test sources after it; use
`LOCAL.diff` for the exact current diff. The Makefile diff for the
build-id patch is shown below. The upstream loader link had no
`--build-id=none`, so each link embedded a GNU build-id note and the ELF
SHA-256 changed between builds.

The `base/loader/Makefile` diff:

```diff
@@ -22,6 +22,9 @@
 CXXFLAGS += -g
 endif

+# RetailStack local patch: no random GNU build-id, so the ELF hash is reproducible.
+LINKFLAGS += -Wl,--build-id=none
+
 # Only looks at the game: everything that writes to it is off.
 ifeq ($(CHECK_ONLY),1)
 CXXFLAGS += -DOL_CHECK_ONLY
```

The Makefile patch makes approval hashes reproducible.

## RetailStack Wave 4 changes (2026-12-27)

- Core integration (`base/core/src/core.cpp`, `base/build.mk`): core includes
  `host/rs/rs_host.h` and `host/rs/rs_pal.h` (`-I$(RS_ROOT)/host/rs` and
  `-I$(RS_ROOT)/sdk/include`; `host/rs/rs_host.cpp` is linked into the core
  image and the base test binary). `startCore()` calls `rs_host_init(rs_pal_ol())`,
  passes the game version to `rs_host_set_build()` and calls
  `rs_host_set_mods(host->rsMods, host->rsHostFlags)` after settings load.
  `ol_core_tick` calls `rs_host_tick(clockMicroseconds() / 1000)` on every
  frame that advanced. Core stays freestanding: static arena, no heap/STL.
- Loader session and mods discovery: new RS sources `loader/rs/rs_session.{hpp,cpp}`
  and `loader/rs/rs_mod_loader.{hpp,cpp}` (repo root; built by
  `base/loader/Makefile`). Session marker `/data/rs/state/session`
  (`stage=prepare|ready|clean|load-failed`, `active`, `clean`, payload token
  `fnv1a64:<16 hex>` over `ol::image::bytes`). A stale session
  (`active` and not `clean`), a missing marker, an invalid marker or a
  failed begin makes the loader use safe mode (mods empty, safe-mode flag
  set). Mods come from `/data/rs/mods/<id>.json` (sorted, non-hidden, up to
  64, 1..8192 bytes, name regex `^[a-z0-9][a-z0-9_.-]{1,31}\.json$`); Wave 4
  parses the envelope only and skips every mod with a note.
- Loader plumbing (`base/loader/src/main.cpp`, `base/loader/src/map.cpp`,
  `base/loader/include/ol_loader/inject.hpp`): `Layout.mods`,
  `Plan.mods/modCount/modFlags`, `loadMenu(game, safeMode)` logs
  `mods: loaded N (skipped M)`, maps block flags to
  `RS_HOST_FLAG_SAFE_MODE`, and copies the 24-byte block header into the
  shared region. The release loader logs payload token and stale state,
  starts/ends the session around the run, marks `ready` on `Loaded`, marks
  `load-failed` on failure, and writes `clean` on exit paths.
  `check-only` (`-DOL_CHECK_ONLY`) logs stale state and mods discovery
  read-only and touches neither the session file nor the game.
- Menu (`menu/console/rs_menu.cpp`, outside this vendor tree): root page
  `RetailStack` with tabs Mods, Assets, Trainer, Settings, Status-Logs.
  Default open combo is **L1 + R3** (`open_left=4`, `open_right=0` in
  `base/core/src/theme.cpp`; this overrides the upstream R3 + D-pad Right
  default). Safe-mode fix (2026-12-27): `rsSafeMode()` now tests
  `RS_HOST_FLAG_SAFE_MODE` (value 4, what the loader stores in
  `Host::rsHostFlags`), not `RS_MODS_FLAG_SAFE_MODE` (value 1, the block
  flag); before the fix the menu showed "Safe mode: off" and "0 mods" in
  safe mode. The `base/core/include/core/host.hpp` comment now says
  `RS_HOST_FLAG_*`.
- Tests: new `tests/rs_host/run_tests.sh` (773 checks, ASan+UBSan) and
  `tests/loader_host/run_tests.sh` (93 checks; 203 with the E2a guard tests
  added 2026-12-28). New menu wiring test
  `menu/tests/test_rs_menu.cpp` (Mods and Status pages show safe mode from
  `Host::rsHostFlags = RS_HOST_FLAG_SAFE_MODE`, and the mod count without
  it), and a ready-gate test `knowsTheConsolePadSlotIsLoaded` in
  `base/tests/loader/test_verify.cpp` using the console pad-slot values.
  Vendor test support
  (`base/tests/support/game.{hpp,cpp}`) now closes with L1+R3, finds rows on
  the `RetailStack` tabs (Trainer, Settings) and exposes `atFirstPage()`;
  base tests `test_nav.cpp`, `test_search.cpp`, `test_quick_wheel.cpp` and
  menu tests `test_overlay.cpp`, `test_pages.cpp`, `test_camera.cpp` were
  adapted to the new combo and tab depth. All pass (`make test`).
- Not done in Wave 4: Wave 5 (declarative mod parser/records, dynamic Mods
  page, `$value` actions). The hardened check-only payload was sent and
  passed on the console on 27 Dec 2026 (`inputs/loader-check-2026-12-27/`,
  stage `check-done`); no menu payload was sent yet. The T2 lab `copyin`
  stage PASSED on 2026-12-28 with the fixed ELF (SHA-256 `f16fcb74…`):
  own-page fill rc=0, paddr rc=0, DMAP alias preflight rc=0, 16 KiB
  readback match, exit 0, no panic. The earlier 171,320-byte build
  (`536bcbd9…`) failed closed at the paddr preflight before any kernel
  write. The `mmap` stage PASSED on 2026-12-28T02:45:33Z with the same
  fixed build (own process pid 95, exit 0, steps=5, VMA observed=3, no
  panic; `inputs/t2-mmap-2026-12-28/`). The `dmap` stage PASSED on
  2026-12-28T03:48:44Z with the same fixed build (own process pid 95,
  exit 0, steps=8, paddr rc=0 first_paddr=0x17924000, DMAP alias
  preflight rc=0, DMAP fill/readback match len=0x4000, VMA observed=3, no
  panic; `inputs/t2-dmap-2026-12-28/`). The `flow` stage was redesigned
  offline for 16 KiB pages (32 KiB region: 16 KiB code page + 16 KiB data
  page) and rebuilt (171,512 bytes, SHA-256 `3a810d65…`). The new ELF was
  uploaded once (`mode=replace`) and ran `copyin` (2026-12-28: PASS exit 0
  steps=8, own pid 106, GTA VI pid 87 untouched), `mmap` after a reboot
  (PASS exit 0 steps=5, own pid 99, GTA VI pid 88 untouched) and `dmap`
  after a reboot (PASS exit 0 steps=8, own pid 112, GTA VI pid 88 untouched),
  `mprotect` after a reboot (PASS exit 0 steps=8, own pid 109, GTA VI pid 87
  untouched), `stub` after a reboot (PASS exit 0 steps=11, own pid 110,
  GTA VI pid 87 untouched) and `flow` after a reboot (PASS exit 0 steps=16,
  own pid 111, GTA VI pid 87 untouched); no panic. T2 gate is PASS on this
  ELF (all six stages). E2a is closed in `docs/E2A.md` (2026-12-28);
  E2b still needs the remaining preconditions in `docs/SAFETY.md` (fresh
  save backup and separate manual save).

## What the payload does — kernel-write notes

- It runs as its own payload process and never attaches or ptraces the
  game. Send the ELF to port 9021 (elfldr), before the game starts or while
  playing. It waits for GTA VI 01.003.001 story mode. Menu open combo:
  **L1 + R3** (RS default; configurable as `open_left`/`open_right`). Log
  and settings: `/data/leonidapro/loader.log`, `settings.ini`; RS session
  and mods: `/data/rs/state/session`, `/data/rs/mods/`. Use one menu at a
  time.
- Kernel-adjacent calls: `kernel_set_ucred_authid` /
  `kernel_set_ucred_caps` (own debugger rights), `kernel_proc_getpaddr`,
  DMAP alias (`KERNEL_ADDRESS_DMAP_BASE + phys`), `kernel_copyin` with
  `mdbg_copyout` readback, `kernel_mprotect` on own regions with VMA
  readback, and optional `mdbg_copyin` for temperature readings.
- Writes only data pages: a 0x100-byte stub in the last RW mapping's zero
  tail, a fresh own mmap region for the core image, and three data-slot
  pointers (image, render, pad). It never writes game `.text` and never
  reads XO `.text` as a readability test. On 14.42 (code unreadable/XOM)
  it checks only the three known routine slots plus the pad slot and the
  libkernel `getpid` bytes.
- Existing safety checks: title/version match, 2 s zero-tail watch,
  `base + mapsize` end check, exact VMA checks after each
  `kernel_mprotect`, aligned old-value slot replace + readback + reverse
  restore, fill-with-address pattern/readback, single-instance `flock`,
  and no retry loop. `check-only` (`-DOL_CHECK_ONLY`) only inspects and
  logs.
- E2a hardening done in this tree (2026-12-27/28): DMAP canonical/range/
  alignment/one-page guard; slot-page VMA (readable, non-executable) check
  before every slot replace; `isOnlyLoader` open-failure refusal; room
  re-zero check before the stub; fail-closed `Room::clear`; authid readback;
  fsync'd `loader-stage` markers. The pure decisions are in
  `loader/rs/rs_loader_guard.hpp` (`rs::makeDmapPlace`, `checkSlotPage`,
  `fillRoom`, `clearRoom`, `restoreSlot`, `rollbackSlots`) and are covered
  by `tests/loader_host/test_loader_guard.cpp`. See `base/loader/HARDENING.diff`,
  `LOCAL.diff` and `docs/E2A.md`.
- Remaining known limits: on 14.42 `settleNatives` trusts the upstream
  offset table without UID verification (a wrong native causes a game crash,
  not a kernel panic; the three known routine slots, the pad slot and the
  libkernel `getpid` bytes are still checked); the stage file is only a
  progress marker (no host-side dead-man watcher is built yet); no
  VMA/PTE check for the fresh game-thread mmap region beyond `isOwnEntry` and
  the fill-with-address pattern; the offset JSON files are upstream seed
  data, not derived from our own eboot (deferral/waiver pending user
  acknowledgement, limited to the E2b check-only smoke and first menu
  smoke; `docs/E2A.md` §8). Do not use the
  upstream test targets (`write-test`, `code-test`, `slot-test`,
  `hook-test`) for first console runs.
