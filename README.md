# Flan Mods / RetailStack

Open-source GTA VI story-mode trainer and mod loader for PS5.

Target: retail **PPSA01547 01.003.001** on firmware **14.42** (jailbroken
console). The menu also carries upstream offsets for `01.002.001`.

## What is included

- **Flan Mods trainer** — in-game interaction menu (L1 + R3) with Player,
  Fitness and relationship, Weapons, Items, Clothes and looks, Vehicles
  (spawner, parts and paint, garage, repair, boost and jump, doors and lights),
  Teleport, Money, People (including bodyguards), World, Camera, Chaos,
  Quick wheel and Misc (60 FPS, radio, overlay) pages. Built on the vendored
  MIT OpenLeonidaMenu base with our RetailStack wiring and local changes.
- **Mod loader (`rs-mod-decl/1`)** — drop declarative JSON mod files in
  `/data/rs/mods/<id>.json`; the loader validates each file, builds a bounded
  block, and the menu generates one page per mod in **Mods**. Mods can toggle
  typed game actions through the frozen `rs_api` v1.0 table. See
  [`docs/contracts/RS-DECLMOD.md`](docs/contracts/RS-DECLMOD.md) and
  [`examples/mods/demo_trainer.json`](examples/mods/demo_trainer.json).
- **Flan PC Mods (`pcmods/`)** — companion payload for PC `.asi`/`.dll` mods,
  built on the GPL-3.0 VIModLoader beta 0.33 fork by flashierpeak. It runs
  the mods VIModLoader supports (Kerosene, Homestead, Fight Club VI, VISE,
  SuperGTA, VI Emotes, Real Vehicles Pack) on 01.003.001 (FW 14.42) and
  01.002.001, with a browser mods page and Real Vehicles conversion. It is
  a separate ELF: use it instead of the Flan Mods trainer, not together. See
  [`pcmods/README.md`](pcmods/README.md).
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
  earlier build also exited cleanly. The current build with the dynamic Mods
  page and declarative loader has **not** been sent to the console yet.
- **Flan PC Mods** (`pcmods/`) is the PC `.asi`/`.dll` mod companion payload,
  built on the VIModLoader beta 0.33 fork (GPL-3.0). It builds offline from a
  clean checkout (LLVM 20+, `sdk-nxg`). Local changes: build fixes, English
  loader-side log lines, and a probable fix for the "game code is protected /
  version not supported" notice on some 01.003.001 FW 14.42 consoles. It has **not
  been sent to a console yet**; upstream beta 0.33 was tested by its author.
  PC mods such as Kerosene, Homestead, Fight Club VI, SuperGTA, VI Emotes
  and the Real Vehicles Pack run through this payload, not through the native
  trainer ELF. Use one payload at a time.

## Requirements

- Jailbroken PS5 with GTA VI `PPSA01547 01.003.001` (FW 14.42 tested) in
  story mode.
- Payload delivery: `elfldr` (port 9021) or `pldmgr` (port 8084).
- Host build: Python 3.11+, clang/clang++ with C++20, GNU make, and for
  console ELFs the pinned `ps5-payload-sdk`/`sdk-nxg` commit
  `9633e3d991c6862b1ce15e39fa52d152cd5ec266` (Flan PC Mods needs an SDK from
  18 December 2026 or later). Built ELFs are not committed.
- Flan PC Mods build host: Git, curl, unzip, shasum, Python 3, LLVM/clang with
  `llvm-config`, a matching `ld.lld`, `llvm-nm` and `llvm-readelf`.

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

# Other host test runners (mod tools, loader host tests, contracts)
CXX=clang++ tests/loader_host/run_tests.sh
CXX=clang++ tests/rs_host/run_tests.sh
(cd tools/rsmod && python3.11 -m unittest discover -s tests -p 'test_*.py' -v)

# Flan PC Mods (companion payload, PC .asi/.dll mods)
cd pcmods
./dependencies.sh
make PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk
```

Outputs:

- Release menu: `build/flan/release/RetailStackMenu-v0.1.0-rs-unknown.elf`
- Check-only: `build/flan/release/RetailStack-check.elf`
- Flan PC Mods: `pcmods/out/consola/vimodloader/VImodloader-beta-0.33.elf`
  (offline build 2026-12-28: 4,588,984 bytes, SHA-256
  `d6a5041e01642dcccd79c604afdfce64a25d92788c028c784d6be0fa02a47a2d`;
  toolchain-dependent and not console-tested)

## Install and run

1. Back up your GTA VI story-mode saves.
2. Send the check-only ELF first with `pldmgr` or `elfldr` and confirm the
   log says the data check passed and story mode was found.
3. If the check is clean, send the release menu ELF. One menu at a time.
4. In story mode press **L1 + R3** to open **Flan Mods**. Close the menu with
   the same combo; exit GTA VI normally so the loader writes the clean
   session marker.
5. If a check fails or the console restarts: stop, keep the log, reboot, and
   fix or drop the change. Do not retry in the same boot.

### Install a declarative mod

```sh
python3.11 tools/rsmod/rs-declvalidate examples/mods/demo_trainer.json
```

Copy a valid `<id>.json` to `/data/rs/mods/<id>.json` on the console
(`/data/rs/mods` is the same path the menu shows under **Mods**), then restart
GTA VI or resend the payload. Open **Flan Mods → Mods → <mod name>** to use
its toggle, number, choice, action and info rows.

## Repository layout

```
menu/console/              Flan Mods shell and dynamic Mods page
host/rs/                   rs_api host, declarative block validator/executor
loader/rs/                 loader-side session markers and rs-mod-decl parser
vendor/olbase/             vendored MIT OpenLeonidaMenu loader + menu base
sdk/include/rs_api.h       frozen typed mod ABI (MIT)
docs/contracts/            API, format and rs-mod-decl/1 contracts
examples/mods/             example declarative mod
tools/rsmod/               rs-mod-decl validator and .rsmod tools
tools/rs_archive/          archive reader/writer research tools
pcmods/                    Flan PC Mods: VIModLoader fork for PC .asi/.dll mods
xom/                       GPL console payload sources and vendored trees
tests/                     host test runners (no console needed)
```

## Credits

This project builds on the work of these open-source mod menus and projects:

- **OpenLeonidaMenu / LeonidaPro PR #8** by **James St-Pierre** (MIT) — the
  loader/core/menu base vendored under `vendor/olbase/`. Flan Mods is a
  modified RetailStack build on that base.
- **LeonidaX** by **a0yark** (MIT) — game tables and native IDs credited by
  the upstream menu base.
- **XS-GTA6-PS5** by **XyraL** — movement approach for super jump/run
  (Physics-based edge trigger and velocity edit).
- **VIModLoader** by **flashierpeak** (GPL-3.0) — the PC `.asi`/`.dll`
  runtime in `pcmods/` (beta 0.33, commit `2c2552a`), modified as listed in
  `pcmods/NOTICE.md`.
- **ViceHook** by **Ethan Aldrich** (MIT) and **VISE** by **letilav0** (MIT)
  — PC mod interfaces used by the `pcmods/` build; **GTA VI NativeDB** from
  **ScriptHook VI** (CC BY 4.0) — native tables in `pcmods/`; **stb**,
  **minimp3**, **Selawik** and **Gajraj One** — libraries and fonts for
  `pcmods/`. Exact terms are in `pcmods/THIRD-PARTY.md`.
- **ps5-payload-sdk / sdk-nxg**, **El Nino / elnino-autoloader**,
  **elfldr** and **ps5-payload-manager** — console build toolchain and
  payload-delivery components (see `THIRD_PARTY_NOTICES.md`).
- **openrage** and **VI-VehicleMods** — public research references for GTA VI
  RPF/archive formats; no code or assets copied.

Full licenses, notices and the file-level license map are in
[`LICENSE`](LICENSE), [`LICENSE-MATRIX.md`](LICENSE-MATRIX.md) and
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

## License

Original host-side code (host tools, SDK headers, docs, tests, examples) is
MIT. Console payloads and `loader/`/`xom/` code built or linked with the GPL
PS5 payload SDK are GPL-3.0-or-later. `pcmods/` (Flan PC Mods) is a
GPL-3.0 fork of VIModLoader; see `pcmods/LICENSE`, `pcmods/THIRD-PARTY.md`
and `pcmods/NOTICE.md`. This project is for single-player story mode only; do
not use it in GTA Online.
