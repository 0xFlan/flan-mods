# Flan Mod Menu

Open-source GTA VI story-mode trainer and mod loader for PS5.

Target: retail **PPSA01547 01.003.001** on firmware **14.42** (jailbroken
console). The offset tables also list **PPSA38500** and **PPSA29660** for
`01.003.001` and `01.002.001`, so retail and fPKG copies under those title
IDs and builds use the same path. Only `PPSA01547 01.003.001` on FW 14.42
has been tested on a console so far.

## What is included

- **Flan Mod Menu trainer** — in-game interaction menu (L1 + R3) with Player,
  Fitness and relationship, Weapons, Items, Clothes and looks, Vehicles
  (spawner, parts and paint, garage, repair, boost and jump, doors and lights),
  Teleport, Money, People (including bodyguards), World, Camera, Chaos,
  Quick wheel and Misc (60 FPS, radio, overlay) pages. **Player → Criminal
  profile** sets Jason's or Lucia's criminal profile and score, and can keep
  them from going down. **Fitness and relationship** has **Keep
  relationship**. **Weapons → Explosive shots** works with automatic guns,
  spaces blasts out, and stays away from the player. Built on a vendored MIT
  menu base with local changes.
- **Mod loader (`rs-mod-decl/1`)** — drop declarative JSON mod files in
  `/data/rs/mods/<id>.json`; the loader validates each file, builds a bounded
  block, and the menu generates one page per mod in **Mods**. Mods can toggle
  typed game actions through the frozen `rs_api` v1.0 table. See
  [`docs/contracts/RS-DECLMOD.md`](docs/contracts/RS-DECLMOD.md) and
  [`examples/mods/demo_trainer.json`](examples/mods/demo_trainer.json).
- **PC Mod Converter (`rs-pcmod`)** — host-side universal converter for PC
  mods. `tools/pcmod/` (Python 3.11, stdlib only) reads a PC mod folder with
  `.asi`/`.dll` x64 PE modules plus data, script, plugin and vehicle-pack
  files, and writes one deterministic `rs-pcmod/1` `.pcm` package. It checks
  bounds, relocations, imports, exports, TLS metadata and W^X safety, and
  never executes mod code. A C++17 runtime core in `pcm/runtime/` parses and
  validates packages, maps images with a W^X policy, applies relocations and
  binds imports through a host resolver. The runtime core is linked into the
  console loader, and a freestanding guest in `pcm/guest/` is linked into the
  core image. The loader plans installed `.pcm` packages, maps ready images
  into separate game memory, binds the guest import table and gives image
  descriptors to the guest. Only six guest imports exist today, TLS callbacks
  are not called and scripts are one-shot, so most real mods still need more
  runtime work. See [`tools/pcmod/README.md`](tools/pcmod/README.md),
  [`pcm/runtime/README.md`](pcm/runtime/README.md) and
  [`docs/contracts/RS-PCMOD.md`](docs/contracts/RS-PCMOD.md).
- **Mod browser** — **Flan Mod Menu → Mods → Browse mods** opens a
  full-screen browser with catalog list, filters, detail panel, runtime and
  dependency labels, progress and error states. Every catalog mod kind is
  listed and can be staged: `decl`, `pcm`, `rsmod`, `vimod` (PC mod zip) and
  `vehicle_pack` (Real Vehicles Pack). The loader reads local catalogs from
  `/data/rs/catalog/`, builds the bounded `RsCatalogBlock` for the core, and
  writes stage requests to `/data/rs/mailbox/<id>.stage`. The core does no
  file or network I/O, and the existing offline `/data/rs/mods/*.json` path
  is unchanged. Host tools: `rs-modbrowser` validates, downloads over
  allowlisted HTTPS, verifies size and SHA-256, installs atomically into a
  staging folder, and consumes mailbox requests (`mailbox`); `watch` runs in
  the background on the computer, watches the console mailbox over anonymous
  FTP, uploads the install files for every kind, writes
  `/data/rs/staged/<id>.installed`, and removes the marker only after
  success; `rs-modbrowser-remote` browses Nexus Mods (GTA VI hub is empty as
  of 2026-12-28), GitHub mod topics and strict catalog feeds, and writes
  merged catalogs. The core copies refreshed catalog states from the loader
  every frame, so a queued mod changes to `INSTALLED` with the menu open and
  filter changes keep the queued message. `catalog/mods.json` lists six real
  first-party mods. PC mods and vehicle packs use VIModLoader beta 0.34 as
  the PS5 runtime backend; see [`docs/ALL-MODS-SUPPORT.md`](docs/ALL-MODS-SUPPORT.md),
  [`docs/MOD-BROWSER-PLAN.md`](docs/MOD-BROWSER-PLAN.md) and
  [`docs/REMOTE-MOD-SOURCES.md`](docs/REMOTE-MOD-SOURCES.md). No mod code is
  executed.
- **Safety model** — check-only payload first, one menu at a time, safe mode
  after an unclean exit, story mode only, no Online, no stock-file edits, no
  raw memory or native IDs exposed to mods. The loader uses only the existing
  hardened data-slot/region primitives.
- **Archive/car mod research** — `tools/rs_archive/`, `xom/keyprobe` and
  `xom/keydump` prepare retail archive work (one-archive, same-size donor
  tests). This is separate from the trainer and has not yet been run on the
  console; see `docs/PRODUCT.md` and `tools/rs_archive/README.md`.

## Status

- Offline test builds and host tests pass for the declarative mod loader
  (loader parser, core validation/executor, dynamic Mods page, validator
  tool, Python/C++ host tests).
- Earlier menu builds loaded on the console and opened with L1 + R3; an
  earlier build also exited cleanly. The newest build with the Criminal
  profile, relationship lock and explosive-shot fix is uploaded to Payload
  Manager (`/data/pldmgr/payloads/local/flanmodmenu/` and
  `/data/pldmgr/payloads/local/flanmod-check/`) but has **not** been loaded
  on the console yet. No build has yet been checked on `PPSA38500`,
  `PPSA29660`, `01.002.001` or an fPKG copy.
- **PC Mod Converter** (`tools/pcmod/` + `pcm/runtime/`) passes its offline
  test suites: Python converter and planner tests, C++17 runtime support,
  package and loader tests, mutation fuzz tests, guest tests (280 checks), and
  a loader host end-to-end test (62 checks) that sends a synthetic `.pcm`
  through planning, layout, install, guest block init and the first tick.
  The loader and core payload now include the PC-mod guest and image install
  path. Failed allocations count against the memory cap, and a dirty memory
  room or pad slot stops the loader before `fillMemory` or `setSlots`. The
  release menu and check-only ELFs were uploaded to Payload Manager on
  2026-12-29 and verified over FTP; they have **not** been loaded on the
  console yet. Converted real mods cannot run end to end yet. A host-tested
  Win32, CRT, GDI+ and ViceHook shim is in `pcm/shim/` (513 keys, host
  filesystem callbacks, Kerosene/Homestead gaps covered). It is not linked
  into the console payload, and the VISE runtime shim is not built.
- **Mod browser tests** pass on the host: 25 menu mock tests, 157 console
  menu/core tests (including Criminal profile, relationship lock, explosive
  shots with automatic guns, full-screen browser list, filters, detail,
  staging request, filter changes keeping the queued status, and loader ack
  for all five kinds), 309 base tests, 41 loader tests, 13 tool tests, 54 modbrowser tests (25 installer + 14 remote + 2
  mailbox + 13 FTP worker/tree tests), and loader host tests (119 + 110 +
  3132 + 237 + 135 + 62 checks). The release ELF builds with only
  `Flan Mod Menu` branding.
  The console menu browser, catalog loader and mailbox are tested on the
  console: the menu opened in game, queued Fight Club VI and Real Vehicles
  Pack, and the background host worker installed both over FTP. Fight Club VI
  has its installed stamp and 399 files under `/data/GTAVI-MODS`; Real
  Vehicles Pack has its stamp and all three files under
  `/data/GTAVI-MODS/Real Vehicles Pack` with exact catalog sizes. Both stage
  markers were removed. The updated loader/core live-state refresh is built
  and uploaded to Payload Manager, but has not yet been observed in a
  relaunched menu on the console. `catalog/mods.json` lists Kerosene,
  Homestead, Real Vehicles Pack, Fight Club VI, SuperGTA and VI Emotes with
  first-party URLs and SHA-256 values; all six were downloaded from their
  real release URLs and passed size+hash checks on the host on 2026-12-28,
  including the 3.7 GB Real Vehicles Pack. PC mods and vehicle packs run
  through VIModLoader beta 0.34; the converted `.pcm` route still needs
  console runtime work. The console has no network code; downloads run on
  the computer through the host FTP worker.

## Requirements

- Jailbroken PS5 with GTA VI `PPSA01547 01.003.001` (FW 14.42 tested) in
  story mode. Offset tables also cover `PPSA38500` and `PPSA29660` on
  `01.003.001` and `01.002.001`; those and fPKG copies are not console-tested
  yet. The loader checks the running title, version and, when code is
  readable, the native UID addresses before any write.
- Payload delivery: `elfldr` (port 9021) or `pldmgr` (port 8084).
- For PC mods and vehicle packs: VIModLoader beta 0.34 (GPL-3.0, pinned in
  `docs/ALL-MODS-SUPPORT.md`) is the PS5 runtime backend. Luau mods also need
  VISE (`vise-luau.asi`).
- Host build: Python 3.11+, clang/clang++ (C++20 for the menu base and RS
  layer, C++17 for the runtime core), GNU make, and for console ELFs the
  pinned `ps5-payload-sdk`/`sdk-nxg` commit
  `9633e3d991c6862b1ce15e39fa52d152cd5ec266`. Built ELFs are not committed.
- PC Mod Converter: Python 3.11+ (stdlib only) and a C++17 host compiler for
  the runtime core tests. No network access or SDK is needed.

## Build and test

```sh
# Host tests for the menu base and RS layer
PY=python3.11 make -C vendor/olbase BUILD="$PWD/build/local" \
  PS5_PAYLOAD_SDK=/path/to/ps5-sdk-nxg-build \
  LLVM_CONFIG=llvm-config -j4 test

# Console payloads (release menu + check-only)
PATH="/opt/homebrew/opt/llvm/bin:$PATH" make -C vendor/olbase \
  BUILD="$PWD/build/flan" PS5_PAYLOAD_SDK=/path/to/ps5-sdk-nxg-build \
  PY=python3.11 LLVM_CONFIG=/opt/homebrew/opt/llvm/bin/llvm-config \
  -j4 release check-only

# Other host test runners (mod tools, loader host tests, contracts,
# PC mod converter and runtime core)
CXX=clang++ tests/loader_host/run_tests.sh
CXX=clang++ tests/rs_host/run_tests.sh
(cd tools/rsmod && python3.11 -m unittest discover -s tests -p 'test_*.py' -v)
./tools/pcmod/run_tests.sh
./tests/pcm_runtime/run_tests.sh
./tests/menu/run_tests.sh
./tools/modbrowser/run_tests.sh
```

Outputs:

- Release menu: `build/flan/release/FlanModMenu-v0.1.0-rs-unknown.elf`
- Check-only: `build/flan/release/FlanMod-check.elf`
- PC Mod Converter: `.pcm` packages written by `rs-pcmod` (not committed).

## Install and run

1. Back up your GTA VI story-mode saves.
2. Send the check-only ELF first with `pldmgr` or `elfldr` and confirm the
   log says the data check passed and story mode was found.
3. If the check is clean, send the release menu ELF. One menu at a time.
4. In story mode press **L1 + R3** to open **Flan Mod Menu**. Close the menu
   with the same combo; exit GTA VI normally so the loader writes the clean
   session marker.
5. If a check fails or the console restarts: stop, keep the log, reboot, and
   fix or drop the change. Do not retry in the same boot.

### Install a declarative mod

```sh
python3.11 tools/rsmod/rs-declvalidate examples/mods/demo_trainer.json
```

Copy a valid `<id>.json` to `/data/rs/mods/<id>.json` on the console
(`/data/rs/mods` is the same path the menu shows under **Mods**), then restart
GTA VI or resend the payload. Open **Flan Mod Menu → Mods → <mod name>** to
use its toggle, number, choice, action and info rows. The offline
`/data/rs/mods/<id>.json` path is unchanged.

### Browse and stage mods

```sh
# Discover mods from Nexus (discovery links only), GitHub topics and feeds
python3.11 tools/modbrowser/rs-modbrowser-remote browse
python3.11 tools/modbrowser/rs-modbrowser-remote collect --out catalog/remote.json
python3.11 tools/modbrowser/rs-modbrowser validate catalog/remote.json

# After copying catalog JSON files to /data/rs/catalog/ on the console, open
# Flan Mod Menu -> Mods -> Browse mods. Staging writes /data/rs/mailbox/<id>.stage.
# On the host, install every pending mailbox request into a local staging folder:
python3.11 tools/modbrowser/rs-modbrowser mailbox catalog/mods.json \
  --mailbox /path/to/console/data/rs/mailbox --target ./staging

# Background worker: install requests directly on the console over FTP.
# It keeps running when the menu is closed and retries failed requests.
python3.11 tools/modbrowser/rs-modbrowser watch catalog/mods.json \
  --host 192.168.4.103 --target ./staging --interval 2
```

The browser reads only the loader-built catalog block and sends a small stage
request through the shared block. The resident loader checks the id against
the catalog and writes the mailbox marker. The `watch` worker downloads and
verifies each mod on the computer, uploads the install files to the console
(`decl` to `/data/rs/mods/`, `pcm`/`rsmod` to `/data/rs/staged/`, `vimod`
and `vehicle_pack` to `/data/GTAVI-MODS/`), writes
`/data/rs/staged/<id>.installed`, and removes the marker only after success.
The loader refreshes the mapped catalog states about once per second, so
`QUEUED` changes to `INSTALLED` in the open menu. Safe mode blocks staging.
The console has no network code; see
[`docs/REMOTE-MOD-SOURCES.md`](docs/REMOTE-MOD-SOURCES.md) for source limits
(Nexus needs the site/`.nxm` flow; no scraping or rehosting).

### Convert a PC mod

```sh
python3.11 tools/pcmod/rs-pcmod convert /path/to/mod --out mod.pcm
python3.11 tools/pcmod/rs-pcmod verify mod.pcm
python3.11 tools/pcmod/rs-pcmod inspect /path/to/mod
python3.11 tools/pcmod/rs-pcmod report mod.pcm
```

`convert` exits `0` when every image is loadable, `3` when the package is
written but has compatibility gaps (for example an unknown import), and `2`
on a structural error or with `--strict`. Exit codes `1` and `4` mean usage
error and I/O error. Converted packages go through host planning and
validation. The loader can install a tiny synthetic package in the host
test, but real PC mods still need more guest imports, TLS and script support
before they can run end to end in game.

## Repository layout

```
menu/console/              Flan Mod Menu shell and dynamic Mods page
host/rs/                   rs_api host, declarative block validator/executor
loader/rs/                 loader-side session markers, catalog loader, mailbox, rs-mod-decl parser
vendor/olbase/             vendored MIT menu and loader base
sdk/include/rs_api.h       frozen typed mod ABI (MIT)
docs/contracts/            API, format and rs-mod-decl/1 contracts
examples/mods/             example declarative mod
tools/rsmod/               rs-mod-decl validator and .rsmod tools
tools/rs_archive/          archive reader/writer research tools
tools/pcmod/               rs-pcmod: universal PC mod converter (Python, MIT)
tools/modbrowser/          host catalog validator, verified installer, remote browser CLI
catalog/mods.json          real first-party mod listings for the browser
pcm/runtime/               C++17 runtime core for rs-pcmod/1 packages (MIT)
pcm/shim/                  Win32/CRT/GDI+/ViceHook shim + host filesystem (MIT)
docs/ALL-MODS-SUPPORT.md   runtime routes, Real Vehicles Pack conversion, VIModLoader pin
docs/PC-MOD-RUNTIME-INTEGRATION-PLAN.md  host-only first step for PC mods in Flan Mod Menu
tests/pcm_runtime/         runtime core host tests and fixtures
tests/pcm_shim/            shim host tests, fixture generator and key check
xom/                       GPL console payload sources and vendored trees
tests/                     host test runners (no console needed)
```

## Credits

Created and maintained by **github.com/0xFlan**.

License texts and third-party notices for components used by this project
are in [`LICENSE`](LICENSE), [`LICENSE-MATRIX.md`](LICENSE-MATRIX.md) and
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

## License

Original host-side code (host tools, SDK headers, docs, tests, examples,
`tools/pcmod/` and `pcm/runtime/`) is MIT. Console payloads and
`loader/`/`xom/` code built or linked with the GPL PS5 payload SDK are
GPL-3.0-or-later. Required license texts and notices for vendored
components are kept in the license and notice files listed above. This
project is for single-player story mode only; do not use it in GTA Online.
