# E2a — offline loader static audit and build record

Date: 2026-12-28. Target: retail GTA VI `PPSA01547 01.003.001`, PS5 FW
14.42. Gate definition: `docs/SAFETY.md` §2 (E2a).

Status: **PASS** (2026-12-28; independent audit clean; see §9).

E2a covers the vendored MIT olbase loader (`vendor/olbase/`) and the
RetailStack loader-side wrapper (`loader/rs/`, `host/rs/`,
`menu/console/`). It is an offline gate: no console payload is sent here.
The hard rule stays: no kernel panic and no crash chain.

## 1. Gate checklist (docs/SAFETY.md §2, E2a)

| E2a requirement | Where | Status |
| --- | --- | --- |
| Vendored MIT olbase with exact compile/link manifest | §3, `inputs/e2a-source-manifest-2026-12-28.sha256` | done |
| License matrix and notices | `LICENSE-MATRIX.md`, `THIRD_PARTY_NOTICES.md`, `vendor/olbase/LICENSE` | done (updated 2026-12-28) |
| Panic-safety hardening of kernel-write paths | §4, §5, §6, `vendor/olbase/LOCAL.diff` | done |
| Invariant list | §5 | done |
| Wrapper diff | §4, `vendor/olbase/LOCAL.diff` | done |
| Host mocks for plan/slot checks/rollback | §7, `tests/loader_host/test_loader_guard.cpp` | done |
| Payload hash recorded | §3 | done |
| Build/link clean | §3 (two clean rebuilds match) | done |
| Tests pass | §7 | done |
| Independent audit clean | §9 | done (PASS; re-check clean) |

## 2. Scope of the audited code

- Vendored MIT base: OpenLeonidaMenu / LeonidaPro PR #8 snapshot
  `/tmp/leonida-pr8-read` (`base/` 0.4.0, `menu/` 1.14.0), copied
  2026-12-27. License and provenance: `LICENSE-MATRIX.md` §3, §4 and
  `THIRD_PARTY_NOTICES.md` §1.
- RetailStack wrapper sources (original, GPL-3.0-or-later with the
  payload): `loader/rs/rs_session.{hpp,cpp}`,
  `loader/rs/rs_mod_loader.{hpp,cpp}`, `loader/rs/rs_loader_guard.hpp`,
  `host/rs/*` (core image), `menu/console/rs_menu.cpp`.
- Two output kinds:
  - `RetailStack-check.elf` (`-DOL_CHECK_ONLY`): read-only inspection. It
    excludes `map.cpp` and `direct_memory.cpp`, and `Process::write` /
    `Process::patch` return false (`process.cpp`). It never writes game
    memory or the RS session marker.
  - `RetailStackMenu-v0.1.0-rs-unknown.elf` (release): the loader with
    the write path (slots, room tail, own region) and the RS core/menu
    image. **Sent once to the console on 2026-12-28 after the check-only
    GO; stage `loaded`, hooks in place, core/UI ready
    (`inputs/menu-e2b-2026-12-28/`).**

## 3. Exact compile/link manifest

### 3.1 Toolchain and commands

- SDK: pinned `sdk-nxg` commit
  `9633e3d991c6862b1ce15e39fa52d152cd5ec266`, installed at
  `/tmp/ps5-sdk-nxg-build` (toolchain include, libraries and C++ headers
  from `/tmp/ps5-sdk-1440`, as recorded in `vendor/olbase/README.md`).
- Compiler: `/tmp/ps5-sdk-nxg-build/bin/prospero-clang++`, Homebrew clang
  23.1.7, target `x86_64-sie-ps5` (read from
  `/tmp/ps5-sdk-nxg-build/toolchain/prospero.mk`: `CXX :=
  $(PS5_PAYLOAD_SDK)/bin/prospero-clang++`).
- Host compiler for tests: `/opt/homebrew/opt/llvm/bin/clang++` 23.1.7.
- Pinned commit id is not present in `/tmp/sdk-nxg-src` (no git metadata);
  the commit value is the recorded provenance from the vendored snapshot
  build.

Build commands (identical in both clean rebuilds):

```sh
export PATH="/opt/homebrew/opt/llvm/bin:$PATH"
export PYTHONDONTWRITEBYTECODE=1
cd /path/to/retail-stack
COMMON="PS5_PAYLOAD_SDK=/tmp/ps5-sdk-nxg-build PY=python3.11 \
LLVM_CONFIG=/opt/homebrew/opt/llvm/bin/llvm-config -j4"
make -C vendor/olbase BUILD="$PWD/build/e2a-r1" $COMMON release
make -C vendor/olbase BUILD="$PWD/build/e2a-r1" $COMMON check-only
make -C vendor/olbase BUILD="$PWD/build/e2a-r2" $COMMON release
make -C vendor/olbase BUILD="$PWD/build/e2a-r2" $COMMON check-only
```

`build/olbase` was then replaced with a copy of `build/e2a-r1`, and
`make -C vendor/olbase BUILD="$PWD/build/olbase" ... test` was run there.
All generated files stay under `build/`; nothing in `vendor/` is a build
output.

### 3.2 Loader sources and flags

`vendor/olbase/base/loader/Makefile` compiles:

- `SRC := $(wildcard base/loader/src/*.cpp) base/core/src/text.cpp`
  (29 loader `.cpp` files + `text.cpp`).
  `write_test.cpp`, `code_test.cpp`, `slot_test.cpp`, `hook_test.cpp`,
  `attached.cpp` and `borrowed_thread.cpp` are fully guarded by
  `#ifdef OL_*_TEST` and compile to empty objects in release and
  check-only. `diagnose.cpp` is always compiled, with its whole body
  guarded by `#ifdef OL_CHECK_ONLY` (empty in release).
- `RS_SRC := $(wildcard $(RS_ROOT)/loader/rs/*.cpp)`:
  `loader/rs/rs_session.cpp`, `loader/rs/rs_mod_loader.cpp`.
- Generated headers: `$(GENERATED)/core_image.hpp`,
  `ui_images.hpp`, `ol_ids.hpp`, `ol_builds.hpp`, `ol_version.hpp`,
  `ol_build.hpp` (hashes below).

Release flags (release target):

```text
-std=c++20 -fno-exceptions -fno-rtti -Wall -Wextra
-Wno-missing-field-initializers -Werror -O2
-Ibase/loader/include -Ibase/core/include -Ibase/include -I$(GENERATED)
-I$(RS_ROOT)/sdk/include -I$(RS_ROOT)/host/rs -I$(RS_ROOT)/loader
-isystem base/third_party
-ffile-prefix-map=$(CURDIR)/=
LINKFLAGS := -Wl,--strip-debug -Wl,--build-id=none
```

Check-only adds `-DOL_CHECK_ONLY` and otherwise uses the same flags
(`RELEASE=1`, same `-Wl,--strip-debug -Wl,--build-id=none`).

Link step: `$(CXX) $(CXXFLAGS) $(LINKFLAGS) -o $(OUT) $(OBJ)` through
`prospero-clang++` (the SDK's `prospero.mk` sets the target and default
link inputs).

### 3.3 Core image and menu bundle

- `CORE_FLAGS` (from `vendor/olbase/base/build.mk`):

```text
--target=x86_64-unknown-none-elf -ffreestanding -nostdinc++ -fno-builtin
-fno-math-errno -fno-stack-protector -fno-jump-tables -fno-exceptions
-fno-rtti -fno-threadsafe-statics -Wglobal-constructors -fPIE
-fvisibility=hidden -ffunction-sections -fdata-sections -Os
-std=c++20 -fconstexpr-steps=8000000 -Wall -Wextra
-Wno-missing-field-initializers -Werror
-Ibase/include -I$(GENERATED) -iquote menu -iquote menu/pages
-I$(RS_ROOT)/sdk/include -I$(RS_ROOT)/host/rs -iquote $(RS_ROOT)/menu/console
-Ibase/core/include
```

- Core link (from `vendor/olbase/base/build.mk`):
  `ld.lld -pie --no-dynamic-linker -z notext --pack-dyn-relocs=relr
  --build-id=none --gc-sections -T base/core/core.ld -o core.elf $(OBJ)`;
  `core.img` is `llvm-objcopy -O binary core.elf core.img`. The source
  object list is `build/olbase/core.sources` (base/core, menu pages,
  `host/rs/rs_host.cpp`, `host/rs/rs_pal_ol.cpp`,
  `menu/console/rs_menu.cpp`).
- `core_image.hpp` is generated by `base/tools/embed_core.py` from
  `core.img` and `core.sym`; `ui_images.hpp` from `menu/assets/header.png`
  and `footer.png` with   `base/tools/embed_images.py`; `ol_ids.hpp` and `ol_builds.hpp` from
  `base/offsets/*.json` and `menu/offsets/*.json` with
  `base/tools/gen_offsets.py`; `ol_version.hpp` from `base/VERSION`,
  `menu/VERSION` (`0.1.0-rs`), `menu/config.mk` (`MENU_NAME RetailStack`,
  `MENU_ID rs`) with `base/tools/gen_version.py`; `ol_build.hpp` from
  `base/tools/gen_build.py` (no git repo: `build[] = "unknown"`).

### 3.4 Source manifest

`inputs/e2a-source-manifest-2026-12-28.sha256` lists SHA-256 for 469 files
under `vendor/olbase/` (all vendored files except `README.md`,
`HARDENING.diff`, `LOCAL.diff`), `loader/`, `host/rs/`, `menu/` and
`sdk/include/`. Manifest SHA-256:
`d4163e8c5907c6b68386b96342efa683acba7dd9770a1fb6dd2ec5fd64ee6a1b`.

Key source hashes:

| File | SHA-256 |
| --- | --- |
| `vendor/olbase/base/loader/src/direct_memory.cpp` | `4e4735f782656da19cf5edd840d2247ff93df362e18a2c9171b72b20071c49a1` |
| `vendor/olbase/base/loader/src/map.cpp` | `350b3fad8cd8f038c35302f297d8b6ef84181e5dc97dbd707da053d340915a3b` |
| `vendor/olbase/base/loader/src/process.cpp` | `e808780f1e2a6b454ed535ec2c4ec4dde4fcca8ea5633a5d0fe05e71a59b5705` |
| `vendor/olbase/base/loader/src/main.cpp` | `12bd16d61f71643b2179995bc3b61a7373c526870aef8b6ebac2dd95202f5708` |
| `vendor/olbase/base/loader/Makefile` | `e4183e875f9a8ddb1525fc03437ffe053e3b82985d8c0c0115a4e11e9ccaa10f` |
| `vendor/olbase/base/build.mk` | `68a9643aa073df3d250ad753a812d9a2bdc9369b2f6311caa021fa420a5c199c` |
| `loader/rs/rs_loader_guard.hpp` | `fc762fce14cb2f528e771c3288bb0e0b244c606b9d4bf004041e137dfafc04ff` |
| `loader/rs/rs_session.cpp` | `70c96cb989c3d088ed414430a505ff253b753df213b06943f69be7fee84af37c` |
| `loader/rs/rs_mod_loader.cpp` | `94c5b2d0eb5b4885fa7aa1df4f93af8f5e44ac50d1dbe633a9562fb12001e176` |
| `host/rs/rs_host.cpp` | `205e0a1cce331cbaa1d7f0b3da0d97680b9d3f82dd042fc062ed93c71774e4af` |
| `menu/console/rs_menu.cpp` | `763b42c1feaf2eb374a4ef26b453bfc3d850bb610b6ecfd53c23b24ad7a4205f` |

Generated header hashes (identical in r1, r2 and `build/olbase`; full
list archived in `inputs/e2a-closure-2026-12-28/generated-headers.sha256`):

| Generated file | SHA-256 |
| --- | --- |
| `core_image.hpp` | `ae5798d808b77bc29fd3a36787517d4ac09e4baa4d2d02eb8196b6f4515c7da3` |
| `ui_images.hpp` | `1c92bc055ca2283d249e3f4992e3cf8a0ff9501095d3b4672d6f75047746280f` |
| `ol_ids.hpp` | `303b2d95e7217c8f11c1bfec11620afa71898fce05d853e6070c4eff40a33468` |
| `ol_builds.hpp` | `a238aa127c6a08c837024d5b41ece4cdbe6b7252c4f5dedce026eed87dea3992` |
| `ol_version.hpp` | `e18f5b0458e5f2e56fb899e6ac29c0200554215b8520e7180679d18d41c11cd2` |
| `ol_build.hpp` | `a04f0024cee1c48584e952136e6e238c7da174bc5b36b3517674b10405b680ec` |

### 3.5 Build outputs

| Output | Bytes | SHA-256 |
| --- | ---: | --- |
| `build/olbase/release/RetailStack-check.elf` (check-only) | 1,091,048 | `81f095ccc0e1138358d84d0a8fb2a244ea39869b399a0809669ac66f5291a1c3` |
| `build/olbase/release/RetailStackMenu-v0.1.0-rs-unknown.elf` (release) | 2,895,224 | `839db3cf893d9ef7a8a218a23bec95b0d30410b0d07205b692053e29370dcd1b` |
| `build/olbase/core.elf` | 1,712,376 | `6374648cdf3d2999352e1c2b5c198c2522d7a44c6bb59bc47fe35e7181d2aa2e` |
| `build/olbase/core.img` | 1,551,413 | `d9a67be024aa333746e9543a73daebe972cc91382b09ea4c98ad2aab167d604c` |

- The check-only ELF hash is unchanged from the 27 Dec 2026 build that
  passed the console check (`inputs/loader-check-2026-12-27/`): the guard
  helper refactor only touches code excluded from `-DOL_CHECK_ONLY`.
- The release menu ELF changed from `18061864…` because the release
  loader now calls the guard helpers (`makePlace`, `isSlotPageOk`,
  `fillRoom`, `clearRoom`, `restoreSlot`, `rollbackSlots`). The old menu
  ELF must not be sent.
- The release build has one known non-fatal warning, present before this
  change: `menu/offsets: not known for 01.002.001: ...` (comparison anchor
  only; the target is 01.003.001). No compiler warnings; loader step is
  warning-free.

### 3.6 Clean double rebuild

Both rebuilds used fresh, empty build directories (`build/e2a-r1`,
`build/e2a-r2`), built `release` then `check-only`, and produced identical
hashes:

| Output | r1 SHA-256 | r2 SHA-256 |
| --- | --- | --- |
| `RetailStack-check.elf` | `81f095cc…` | `81f095cc…` |
| `RetailStackMenu-v0.1.0-rs-unknown.elf` | `839db3cf…` | `839db3cf…` |
| `core.elf` | `6374648c…` | `6374648c…` |
| `core.img` | `d9a67be0…` | `d9a67be0…` |

`build/olbase` is a copy of `build/e2a-r1`; its hashes match the table in
§3.5. The build-id patch (`-Wl,--build-id=none`) and
`-ffile-prefix-map=$(CURDIR)/=` keep the ELF hashes reproducible across
build directories.

## 4. Wrapper diff and local changes

Local changes are recorded in two files under `vendor/olbase/`:

1. `base/loader/HARDENING.diff` — the 27 Dec 2026 E2a hardening pass
   against the snapshot (438 lines, 18,770 bytes, SHA-256
   `7f5d51972227719a93d87c2b06a340c1dcc6dfe497f9c51d65c101182e22d7d9`,
   7 files: loader `Makefile`, `log.hpp`, `log.cpp`, `direct_memory.cpp`,
   `main.cpp`, `map.cpp`, `process.cpp`). It is the historical hardening
   record; it does not include the later Wave 4 RS integration or the
   guard-helper extraction.
2. `LOCAL.diff` — the full current unified diff of `vendor/olbase/base/`
   and `vendor/olbase/menu/` against `/tmp/leonida-pr8-read` (1,085
   lines, 46,597 bytes, SHA-256
   `dc2cf2ca65e2ea68580cf98053274d2acd746803991ea039bccd546f3bc2f9`, 24 files).
   It includes the hardening, Wave 4 RS plumbing, menu version/id/config,
   and the `rs_loader_guard.hpp` refactor.

The 24 files in `LOCAL.diff`:

- Loader: `base/loader/Makefile`,
  `include/ol_loader/{inject.hpp,log.hpp}`,
  `src/{direct_memory.cpp,log.cpp,main.cpp,map.cpp,process.cpp}`.
- Core/menu: `base/build.mk`,
  `base/core/include/core/host.hpp`, `base/core/src/{core.cpp,theme.cpp}`,
  `menu/VERSION`, `menu/config.mk`.
- Tests adapted to the RS menu: `base/tests/core/test_{nav,quick_wheel,search}.cpp`,
  `base/tests/loader/test_verify.cpp`,
  `base/tests/support/game.{hpp,cpp}`,
  `menu/tests/test_{camera,overlay,pages}.cpp`, new
  `menu/tests/test_rs_menu.cpp`.

Summary of the key loader changes:

- `base/loader/Makefile`: `LINKFLAGS += -Wl,--build-id=none`; add
  `RS_SRC`, `-I$(RS_ROOT)/sdk/include -I$(RS_ROOT)/host/rs
  -I$(RS_ROOT)/loader`, and a pattern rule for `loader/rs/*.cpp`.
- `base/build.mk`: compile `host/rs/*.cpp` into the core image; replace
  upstream `menu/main.cpp` with `menu/console/*.cpp`; pass
  `-I$(RS_ROOT)/sdk/include -I$(RS_ROOT)/host/rs` and
  `-iquote $(RS_ROOT)/menu/console`.
- `base/core/include/core/host.hpp` + `base/core/src/core.cpp`: append
  `rsMods`, `rsModsSize`, `rsModCount`, `rsHostFlags` to `Host`; call
  `rs_host_init` / `rs_host_tick`; safe-mode flag uses
  `RS_HOST_FLAG_SAFE_MODE`.
- `base/core/src/theme.cpp`: default open combo `L1 + R3`.
- `base/loader/src/main.cpp`: RS session markers (`/data/rs/state/session`,
  `rs::beginSession` / `markSessionReady` / `markSessionFailed` /
  `endSession`), stale-session safe mode, read-only check-only logging of
  stale state and mods, `stage()` markers, `isOnlyLoader()` open-failure
  refusal.
- `base/loader/src/map.cpp`: RS mods block in `Layout` / `hostFor` /
  `regionFor`; guard helper calls (`isSlotPageOk`, `fillRoom`,
  `clearRoom`, `restoreSlot`, `rollbackSlots`).
- `base/loader/src/direct_memory.cpp`: DMAP place validation now calls
  `rs::makeDmapPlace` (same checks as the prior hardening patch).
- `base/loader/src/process.cpp`: debugger-rights checks and authid
  readback (from the hardening patch).
- `base/loader/include/ol_loader/{inject.hpp,log.hpp}` and
  `src/log.cpp`: `Layout.mods`, `Plan.mods/modCount/modFlags`, stage
  marker writer.

Original RetailStack wrapper files outside the vendor tree:

- `loader/rs/rs_session.{hpp,cpp}` — strict session marker read/write
  (`stage`, `active`, `clean`, `payload`), atomic temp file + rename,
  `fsync`, bounded sizes and allowed characters.
- `loader/rs/rs_mod_loader.{hpp,cpp}` — sorted bounded scan of
  `/data/rs/mods/*.json`, envelope checks only in Wave 4, safe-mode flag
  in the 24-byte block header, notes bounded.
- `loader/rs/rs_loader_guard.hpp` — pure guard helpers used by the loader
  and the host tests: `makeDmapPlace`, `checkSlotPage`, `fillRoom`,
  `clearRoom`, `restoreSlot`, `rollbackSlots`.
- `host/rs/*` — RS host API, PAL and block layout compiled into the core.
- `menu/console/rs_menu.cpp` — RS Menu definition (tabs Mods, Assets,
  Trainer, Settings, Status-Logs; open combo L1 + R3).

Wrapper diff hashes:

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `vendor/olbase/base/loader/HARDENING.diff` | 18,770 | `7f5d51972227719a93d87c2b06a340c1dcc6dfe497f9c51d65c101182e22d7d9` |
| `vendor/olbase/LOCAL.diff` | 46,597 | `dc2cf2ca65e2ea68580cf98053274d2acd746803991ea039bccd546f3bc2f9` |
| `loader/rs/rs_loader_guard.hpp` | — | `fc762fce14cb2f528e771c3288bb0e0b244c606b9d4bf004041e137dfafc04ff` |

## 5. Invariant list

These are the safety invariants of the loader. Each is enforced in code
that is either excluded from check-only or only reached after the listed
checks pass.

| # | Invariant | Enforcement |
| --- | --- | --- |
| I1 | The loader runs as its own process and never attaches or ptraces the game. It only uses data pages; it never DMAP-reads or writes live XO `.text`. | `docs/SAFETY.md`; `game.cpp` `checkRoutines` on 14.42 data path; `readSlots` uses the three data slots; no code read in the write path. |
| I2 | Every DMAP alias is canonical, aligned and inside one 4 KiB page: DMAP base >= `0xffff800000000000` and page aligned; address >= `0x10000`; physical non-zero and same page offset as the address; `length >= rest`; `size <= rest`; `size != 0`; no sum wraps; alias canonical, same offset and cannot cross the page end. | `rs::makeDmapPlace` (`loader/rs/rs_loader_guard.hpp`), called by `makePlace` / `placeOf` in `direct_memory.cpp`. |
| I3 | Every kernel write goes to a page that was read first and is read back after: `looksSame` compares kernel readback with the process read (up to 4 tries); `writePart` writes only if they match, reads back through the process and requires equality; `replaceDirectly` requires 8-byte alignment and the old 8-byte value. | `direct_memory.cpp` `placeOf`, `looksSame`, `writePart`, `writeDirectly`, `replaceDirectly`. |
| I4 | A slot is replaced or restored only when its address is non-zero and lies on a mapped, readable, non-executable page. `readSlots` reads each slot's current routine pointer first (`mdbg_copyout`, read-only), then checks the slot page before accepting the slots; `setSlots` and `resetSlot` check the page again before every write/restore. | `rs::checkSlotPage` via `isSlotPageOk` in `map.cpp`; `readSlots`, `setSlots`, `resetSlot`. |
| I5 | The fresh anonymous region is validated before and after use: `isOwnEntry` is R before writing; every qword must equal the region address; the core image writes through I2/I3; the code prefix is made RX with `kernel_mprotect` and exact VMA readback. | `map.cpp` `fillMemory`, `RegionPlan`/`Layout::of`, `regionFor`. |
| I6 | The 0x100-byte tail room must end exactly at `game.base + program.mapsize`, be plain RW, be at least 0x100 bytes and stay zero over 5 looks / 2 s. `Room::fill` re-checks the size and zero state right before the stub write, writes only via I2/I3, then sets RWX with VMA readback. | `map.cpp` `Room::find`, `rs::fillRoom`, `Room::protect`. |
| I7 | `Room::clear` restores RW first and fails closed: if protection restore fails, no zero write and no further kernel call. If the tail is already zero it does not write; otherwise it zeroes via I2/I3 and re-checks zero. | `map.cpp` `Room::clear`, `rs::clearRoom`. |
| I8 | The memory request is validated: region non-zero, 16 KiB aligned, `protectResult == 0`, stage `Done`; `waitUntilLeft` requires 10 quiet looks; `takeMemory` only accepts the region when the room is clean. | `map.cpp` `waitForMemory`, `waitUntilLeft`, `takeMemory`. |
| I9 | Slot restore is bounded and fail-closed: if the slot no longer leads to the trampoline it is left alone; otherwise at most 5 reverse replaces; success only if the final read matches the original routine. Rollback visits every slot with a trampoline even after a failure and returns false if any restore failed. | `map.cpp` `resetSlot`, `rs::restoreSlot`, `rs::rollbackSlots`, `loadMenu` rollback path. |
| I10 | One loader only: `open(loader.lock)` failure refuses; `flock(LOCK_EX|LOCK_NB)` must succeed; the lock disappears with the process. | `main.cpp` `isOnlyLoader`. |
| I11 | Debugger rights are granted only to self (`getpid() > 0`): authid and caps return codes checked separately; authid is read back and must match before success. | `process.cpp` `gainDebuggerRights`. |
| I12 | Progress markers are fsync'd to `/data/rs/loader-stage` from the loader process only, never from a hook. Check-only stages: `check-start` -> `debugger-rights` -> `identity-verified` -> `check-done`/`check-failed*`. Write-path stages are `room-zero`, `stub-written`, `room-rwx`, `room-clean`, `region-rx`, `slots-installed`, `loaded`, `done`, … | `log.cpp` `stage`, `main.cpp`, `map.cpp`. |
| I13 | Check-only is read-only for the game: `map.cpp` and `direct_memory.cpp` compile out under `-DOL_CHECK_ONLY` (whole bodies guarded; empty translation units); `Process::write` and `Process::patch` return false; session state and mods are only read and logged; no state file is created. It still calls `gainDebuggerRights()` on its own process. | `loader/Makefile` (`-DOL_CHECK_ONLY`), `map.cpp`/`direct_memory.cpp` `#ifndef OL_CHECK_ONLY`, `process.cpp` `#ifdef OL_CHECK_ONLY`, `main.cpp` check-only `main`. |
| I14 | RS session marker writes are atomic (temp file + rename), fsync'd, bounded (512 bytes, strict characters), fail closed: missing/invalid/stale marker turns safe mode on (mods empty, safe-mode flag). Mods scan is sorted, bounded (64 candidates, 8192 bytes each), never throws. | `loader/rs/rs_session.cpp`, `loader/rs/rs_mod_loader.cpp`, `main.cpp`, `map.cpp`. |
| I15 | No unverified kernel function pointer is called; `nptxo` is never called or registered; no `sysctl_req` is hand-built. The only kernel calls are the audited list in §6. | Source grep + this record. |

## 6. Kernel call sites (both output kinds unless noted)

Read-only lookups (release and check-only):

- `sysctl(CTL_KERN, KERN_PROC, ...)` — process records (`process.cpp`,
  `system_memory.cpp`; `diagnose.cpp` check-only body).
- `kernel_dynlib_handle` / `kernel_dynlib_dlsym` / `kernel_dynlib_resolve`
  — library symbols (`process.cpp`).
- `kernel_dynlib_mapbase_addr` — main module base (`process.cpp`).
- `kernel_dynlib_obj` — program map record, checked against `game.base`
  (`map.cpp` `Room::find`, release; `diagnose.cpp`, check-only body).
- `kernel_dynlib_path` — library path for the log (`diagnose.cpp`, only
  check-only body).
- `kernel_get_ucred_authid` — own authid read (`process.cpp`).
- `mdbg_copyout` — process memory read (`process.cpp`; `diagnose.cpp`
  check-only body).
- `kernel_proc_getpaddr` — physical address lookup (`direct_memory.cpp`
  `placeOf`, release only).
- `kernel_copyout` — DMAP readback for `looksSame` (`direct_memory.cpp`,
  release only).

Own-process rights (release and check-only):

- `kernel_set_ucred_authid` / `kernel_set_ucred_caps` — own debugger
  rights (`process.cpp` `gainDebuggerRights`, called by both `main`
  variants). Check-only calls these on its own pid only; it has no code
  that writes game memory.

Game-memory operations (release only):

- `kernel_copyin` — DMAP write after I2/I3 checks (`direct_memory.cpp`
  `writePart`; only callers: room stub/zero, own region image, slot
  pointer replace).
- `kernel_mprotect` — `Room::protect` (0x100 room RW->RWX->RW, VMA
  readback) and `fillMemory` (own region prefix RX, VMA readback) in
  `map.cpp`.
- `mdbg_copyin` — `Process::write` (`process.cpp`), used for shared-block
  temperature values and settings copy by the resident `CoreMailbox`;
  failures are logged and non-fatal.

Not present in the loader: `nptxo`, kstuff, `mprotect` on game code,
DMAP read of XO game text, raw kernel function pointer calls.

## 7. Host mocks and test record (2026-12-28)

`tests/loader_host/run_tests.sh` builds two ASan+UBSan binaries:

- `test_loader_host.cpp` — existing session marker and mod scan tests:
  93 checks, 0 failed.
- `test_loader_guard.cpp` (new) — 110 checks, 0 failed:
  - `makeDmapPlace`: valid aligned/partial pages, lowest user address,
    null output, zero size, bad page sizes, below-user address, page-end
    crossing, short length, address wrap, zero physical, offset mismatch,
    physical wrap, bad DMAP base (below kernel space / unaligned),
    physical/base wrap, alias page-end overflow, output unchanged on
    refusal.
  - `checkSlotPage`: zero address, R/RW mapped pages, boundary at mapping
    end, gaps, empty mapping list, RX/RWX/W-only/none/X-only refusals
    with the protection value reported.
  - `fillRoom`: size fit, re-zero check, write failure, protect failure,
    safe call order (fits, empty, write, protect).
  - `clearRoom`: protect failure fails closed (no zero, no further call),
    already-zero skip, zero failure, post-zero check failure, success
    order (protect, empty, zero, empty).
  - `restoreSlot`: already restored (no replace), first/second/fifth
    replace success, five failed tries then final mismatch, unreadable
    slot.
  - `rollbackSlots`: unchanged slots not called, all slots visited in
    order, one failure still visits all and returns false, all failures,
    and an integrated fake VMA/memory rollback where an RX slot is
    refused and the other RW slots are restored.

Other suites:

- `make -C vendor/olbase BUILD="$PWD/build/olbase" ... test`: exit 0 —
  base 308 tests, loader 41 tests, Python 13 tests, menu 138 tests, doc
  examples compile.
- `sh tests/run_all.sh`: exit 0 — frozen contract checks and 22
  subsystem runners pass, including `tests/loader_host` (93 + 110
  checks), `tests/rs_host` (773 checks, 0 failed), `tests/t2_host`
  (source audit, 83 mutation tests rejected, 248 host plan checks). Log:
  `inputs/e2a-closure-2026-12-28/run-all.log`.

Residual gap: these tests call the pure guard header directly. The thin
`makePlace` wrapper and the `isSlotPageOk` logging/switch branches are not
host-tested; they need the console/olbase fakes.

## 8. Known limits and offset seed deferral

- **Offset tables are upstream seed data.** `vendor/olbase/base/offsets/01.003.001.json`
  and `menu/offsets/01.003.001.json` are the upstream MIT tables
  (credited to LeonidaX), not derived from our own `eboot.bin`.
  `profilegen` is planned and not in this repo; own-eboot re-derivation
  remains open. For panic safety this is a fail-closed functional limit:
  on 14.42 the check-only data path compares the three routine slots with
  the seed list and reports `list right` or `WRONG` (wrong seed -> check
  fails, no write); the write path checks `isSlotPageOk`, `isPlaceRight`
  and the old value before any replace, so a wrong address fails closed.
  A wrong native in `settleNatives` can cause a game crash, not a kernel
  panic. This is a recorded deferral/waiver **acknowledged by the user on
  2026-12-28** ("go ahead and do everything you need to continue and get
  this working"), limited to the E2b check-only smoke and the first menu
  smoke. Check-only must report `list right` before any menu send. It does
  not close the full product requirement (v1.0 profile from own eboot).
- The loader stage file is a progress marker only; no host-side
  dead-man watcher is built yet.
- The fresh game-thread mmap region has `isOwnEntry` + fill-with-address
  checks; there is no separate VMA/PTE audit beyond that.
- `settleNatives` trusts the 01.003.001 seed table on 14.42.
- The release menu ELF (`839db3cf…`) was sent once on 2026-12-28 after
  the check-only GO and loaded (stage `loaded`, session `ready`, hooks in
  place, core/UI ready). The user confirmed on 28 Dec 2026 that the menu
  opens with L1+R3 ("It opens"); clean exit was still pending when this
  record was updated. That ELF was the E2a-era build. The current build is
  the redesigned menu: display name `Flan Mods`, default Interaction Menu
  style in the upper-left corner below the GTA VI health/armor/focus bars
  (fixed top 360 px at 4K), credit `github.com/0xFlan` at the bottom with
  `Based on Open Leonida` under it.
  New hashes: check-only `60abaf9a…`, menu `54a00d19…`; offline tests pass
  and two clean rebuilds match (`inputs/flan-menu-redesign-2026-12-28/`).
  The old menu exited cleanly on 28 Dec 2026 (`game exited`, session
  `stage=clean active=0 clean=1`, loader pid 118 gone;
  `inputs/menu-e2b-2026-12-28/clean-exit/`); the redesigned check-only
  passed (GO, `inputs/flan-check-e2b-2026-12-28/`) and the redesigned menu
  was sent once and loaded (stage `loaded`, session `stage=ready active=1
  clean=0 payload=fnv1a64:41b1f8bce29cbb74`, loader pid 154, GTA VI pid 130;
  `inputs/flan-menu-redesign-2026-12-28/menu-send/`). Pending: user visual
  check with L1+R3 and clean exit.
- Upstream test targets (`write-test`, `code-test`, `slot-test`,
  `hook-test`) must not be used for first console runs.
- The debug ELF is not rebuilt in this pass; E2b uses the check-only and
  release ELFs above.

## 9. Independent audit record

Reviewer: independent read-only review, separate from the implementation.
Date: 2026-12-28.

**First pass.** Verdict: **PASS on code, build, tests and panic-safety
design**; sign-off required documentation corrections and a full-suite
re-run before recording PASS. Scores: spec 8/10, design 8/10, correctness
8/10, quality 7.5/10.

Verified by the auditor:
- Guard-helper refactor preserves the prior hardened behavior:
  `makeDmapPlace` = old `makePlace` checks plus a harmless zero/
  power-of-two page guard; `checkSlotPage` = first-mapping search and
  `PROT_READ`/`PROT_EXEC` rule; `fillRoom` and `clearRoom` keep the same
  call order, logging and fail-closed stop; `restoreSlot` keeps 5 tries,
  early success on a different value and final equality check;
  `rollbackSlots` visits every slot with a trampoline in the same order
  even after a failure. No new kernel-write path.
- Hashes of `build/e2a-r1`, `build/e2a-r2`, `build/olbase` (check-only
  `81f095cc…`, release menu `839db3cf…`, `core.elf`, `core.img`),
  generated headers, `LOCAL.diff` (`dc2cf2ca…`, regenerated
  byte-identically) and `inputs/e2a-source-manifest-2026-12-28.sha256`
  (469 entries, `shasum -c` clean, manifest hash `d4163e8c…`).
- `tests/loader_host/run_tests.sh` (93 + 117 checks at audit time),
  vendor test binaries (base 308, loader 41, menu 138).

Findings and disposition (all fixed; documentation/test hygiene only, no
loader source or ELF change):
1. `docs/E2A.md` §6 labelled user-cred calls "release only" (check-only
   also calls `gainDebuggerRights`), omitted `kernel_dynlib_path`, and
   omitted generated `ol_builds.hpp`; §3.2/§5 misstated `diagnose.cpp`,
   `map.cpp`/`direct_memory.cpp` guards and I4 read order. Fixed in this
   revision.
2. Offset-seed wording: changed from "accepted" to a recorded
   deferral/waiver; the user acknowledged it on 2026-12-28, limited to the
   E2b check-only smoke and first menu smoke, with `list right` required
   before any menu send.
3. `sh tests/run_all.sh` failed in `tests/rs_jb_tile` because
   `tools/rs_jb_tile.py` changed concurrently during the audit (not an
   E2a file); re-run required and recorded below.
4. Test hygiene: removed an unused include, a duplicate call and repeated
   size checks from `test_loader_guard.cpp` (checks 117 -> 110; same
   cases covered). Guard tests call the pure header directly; the thin
   `makePlace` wrapper and `isSlotPageOk` logging/switch branches remain
   a noted residual gap.

**Re-check pass (2026-12-28).** All findings were dispositioned as
documentation/test-hygiene fixes; no loader source or ELF changed
(check-only `81f095cc…`, release `839db3cf…`; source manifest
`shasum -c` clean, log in
`inputs/e2a-closure-2026-12-28/manifest-check.log`).
`tests/loader_host/run_tests.sh` passed (93 + 110 checks, 0 failed).
`sh tests/run_all.sh` passed: contract checks and 22 subsystem runners
(loader_host 93 + 110, rs_host 773, t2_host 248 + 83 mutation tests); log
archived at `inputs/e2a-closure-2026-12-28/run-all.log`. A follow-up
read-only re-check by the independent reviewer confirmed the corrections,
verified ELF/source hashes, the manifest and the archived 22-runner result,
and found no remaining code or build gap (three doc closeout edits were
applied immediately after: this status line, the §1 checklist and the
22-runner sentence). Verdict: **E2a PASS**.

## 10. E2a decision and E2b preconditions

E2a status: **PASS** (2026-12-28; independent audit record in §9).

E2b check-only preconditions (`docs/SAFETY.md` §2 E2b):

| Precondition | Status |
| --- | --- |
| T2 pass | MET (all six stages, one per boot; `inputs/t2-flow-new-2026-12-28/`) |
| E2a pass | MET (`docs/E2A.md`; audit record §9) |
| Fresh save backup + separate manual save | MET by user confirmation (2026-12-28): user states the backup is fine and multiple saves exist on the console; user directed work to continue. No new backup path/hash was supplied; console `/data/save_files/gta6_snapshots` still shows only the 26 Dec snapshot. |
| Recorded payload SHA-256 and slot | check-only ELF 1,091,048 bytes `81f095cc…`; send raw to elfldr `:9021`; pldmgr slot `local/rs_t2_lab` stays with the T2 ELF |

### E2b console result (2026-12-28)

- **Check-only: GO.** `RetailStack-check.elf` (`81f095cc…`) sent once;
  stage `check-done`; log: 3 of 3 routines where the list says, story mode
  found after 900 ms, `DONE BY DATA, list right, story mode found`; no
  state folder; loader exited; game stable 60 s after; no panic
  (`inputs/loader-check-e2b-2026-12-28/`).
- **Release menu: loaded, opened by user, clean exit PASS.**
  `RetailStackMenu-v0.1.0-rs-unknown.elf` (`839db3cf…`) sent once after
  the check-only GO; stage `loaded`; session `stage=ready active=1
  clean=0 payload=fnv1a64:a2e575595088d1e3`; log shows probe pid 87,
  routines 3/3, controller slot ok, room clean yes, core at 0x200b4c000,
  controller/render/image hooks in place, core init, UI ready; loader
  pid 118 resident; GTA VI stable; no panic. Non-fatal: loader cannot
  write temperatures, so the menu gets no temperatures. The user confirmed
  the menu opens with L1+R3 on 28 Dec 2026. After the user exited GTA VI,
  the loader log ended `2313.6 game exited`, stage `done`, session
  `stage=clean active=0 clean=1 payload=fnv1a64:a2e575595088d1e3`, loader
  pid 118 gone (`inputs/menu-e2b-2026-12-28/clean-exit/`).
- **Redesign: check-only GO, menu loaded once; visual check and clean exit
  pending.** The user asked for the name `Flan Mods`, the look of the GTA V
  Online interaction menu in the upper-left corner, credit to
  `github.com/0xFlan` at the bottom, a second credit `Based on Open
  Leonida` under it, and no cover of the GTA VI health/armor/focus bars.
  Implemented as `MenuStyle::Interaction` (new default): compact black box
  in the upper-left with its top fixed at 360 px at 4K so it sits below the
  GTA VI health, armor and focus bars and does not cover them; black
  title/footer bars, white selected row with dark text, uppercase
  labels/title/hints, square corners, and two centered credit lines at the
  bottom of the footer: `github.com/0xFlan` then `Based on Open Leonida`.
  New ELFs: check-only `60abaf9a…` (1,091,048 bytes), menu `54a00d19…`
  (2,895,224 bytes); tests base 309, loader 41, Python 13, menu 138; two
  clean rebuilds match (`inputs/flan-menu-redesign-2026-12-28/`). After
  GTA VI restarted into story mode (pid 130), check-only `60abaf9a…` was
  sent once: GO, stage `check-done`, `Flan Mods 0.1.0-rs`, 3 of 3 routines
  same, story mode found after 900 ms, `DONE BY DATA, list right, story
  mode found`, clean session unchanged, loader exited, stable 60 s
  (`inputs/flan-check-e2b-2026-12-28/`). Menu `54a00d19…` was sent once
  after the GO and loaded: stage `loaded`, session `stage=ready active=1
  clean=0 payload=fnv1a64:41b1f8bce29cbb74`, log starts `Flan Mods
  0.1.0-rs (base 0.4.0)`, probe pid 130, routines 3/3, core at
  0x201080000, hooks in place, UI/menu ready, loader pid 154 resident,
  GTA VI pid 130 alive, no panic
  (`inputs/flan-menu-redesign-2026-12-28/menu-send/`). Pending: user opens
  with L1+R3 to check the position under the bars and both credits, then
  exits GTA VI for the clean-exit check.
