# Flan PC Mods (`pcmods/`)

Companion payload for Flan Mods / RetailStack. It runs PC `.asi` and `.dll`
mods for GTA VI on a jailbroken PS5.

This tree is a modified fork of **VIModLoader** by **flashierpeak**
(GPL-3.0), from `https://github.com/flashierpeak/VIModLoader`, branch `main`,
commit `2c2552acb63432045348360abb58631519f2d083` (beta 0.33, 2026-12-28).

- Original upstream guide (supported mods, which files to copy, buttons):
  [`VIMODLOADER-README.md`](VIMODLOADER-README.md) and
  [`VIMODLOADER-README.es.md`](VIMODLOADER-README.es.md).
- Upstream third-party notices: [`THIRD-PARTY.md`](THIRD-PARTY.md).
- Local changes and provenance: [`NOTICE.md`](NOTICE.md).

## Status

- Builds offline from a clean checkout on macOS with `dependencies.sh` and
  `make` (tested: LLVM 23.1.7 + lld 23.1.4, `sdk-nxg` commit
  `9633e3d991c6862b1ce15e39fa52d152cd5ec266`). Output:
  `out/consola/vimodloader/VImodloader-beta-0.33.elf`, 4,588,984 bytes,
  SHA-256 `d6a5041e01642dcccd79c604afdfce64a25d92788c028c784d6be0fa02a47a2d`.
  The hash changes with the compiler and linker version.
- **Not yet sent to a console by us.** Upstream beta 0.33 was console-tested
  by its author (game 01.003.001 on FW 14.42); this fork's build and changes
  are offline-verified only.
- Use one payload at a time. Do not run the Flan Mods trainer and Flan PC
  Mods together. Close the game, and restart the console if another loader
  was running.
- Same limits as upstream beta 0.33: graphical issues, game crashes and
  kernel panic when sending the loader are possible (the upstream README
  warns about this). Back up your saves first. Single-player story mode only;
  do not go online with mods.
- Supported mods follow upstream beta 0.33: Kerosene, Homestead, Fight Club
  VI, VISE, SuperGTA, VI Emotes and the Real Vehicles Pack (534 models,
  converted once in about 70 seconds). Game versions: `01.003.001`
  (FW 14.42) and `01.002.001`. See `VIMODLOADER-README.md` for the exact mod
  versions and file layout.

## Changes from upstream `2c2552a`

Build fixes (upstream does not build from a clean checkout with current
tools):

- `dependencies.sh` generates the missing
  `ref/vise/plugins/luau/include/vise_luau_bridge.h` from the bridge
  definitions in `vise_luau.h`. The pinned VISE commit has no such file.
- `payload/build_blob.sh` adds `-nostdinc++` so LLVM 20+ does not pull host
  libc++ headers into the FreeBSD target build, and falls back to `ld.lld`
  from `PATH` when `$LLVM/ld.lld` is absent.
- `payload/blob/blob.ld` puts `.relr.auth.dyn` in its own output section and
  discards `.llvm_jump_table_sizes`, as emitted by newer LLVM/lld.
- `payload/gamemem.h` uses the SDK declarations for
  `KERNEL_ADDRESS_DMAP_BASE` and `kernel_proc_getpaddr` instead of
  conflicting local prototypes.
- `Makefile` and `payload/Makefile` find an installed `llvm-config` and
  `ld.lld` (Homebrew ships `lld` as a separate formula). Override with
  `LLVM_CONFIG=...` and `LD=...` when needed.

Version detection:

- An execute-only game code page (XOM) can fail to read instead of reading
  as zeros. `code_hidden()` in `payload/gameversion.h` and `game_hidden()`
  in `payload/loader.c` now treat both as hidden. This targets the false
  "this console protects the game code" / "this version of the game is not
  supported" notice that upstream users reported on some 01.003.001 FW 14.42
  consoles. This is a probable fix; it has not been checked on a console.

English diagnostics:

- Loader-side log lines (startup, version detection, memory reservation,
  install, mod scan), loader notices and the mods web page are in English.
  Some in-game host-layer messages and file-helper messages remain in Spanish
  as upstream. `/data/vp_mode` mode names are unchanged (`full`, `datos`,
  `mira`, ...).

No mod compatibility code, game tables or UI behaviour was changed.

## Build

From this `pcmods/` folder:

```sh
./dependencies.sh
make PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk
```

Needs: `git`, `curl`, `unzip`, `shasum`, Python 3, GNU make, LLVM/clang with
`llvm-config`, a matching `ld.lld`, `llvm-nm`, `llvm-readelf`, and
`ps5-payload-sdk` from 18 December 2026 or later. `dependencies.sh` downloads
the pinned sources into `ref/` and `mods/` (both ignored by git; not in this
repo). Output: `out/consola/vimodloader/VImodloader-beta-0.33.elf`.

## Install and run

1. Back up your GTA VI story-mode saves. Close the game. Restart the console
   if another loader or menu was running.
2. Copy the PC mod files to `/data/GTAVI-MODS` (or a `GTAVI-MODS` folder at a
   USB root) as described in `VIMODLOADER-README.md`.
3. Send `VImodloader-beta-0.33.elf` to the console ELF loader on port 9021
   (for example `python3.11 ../tools/ps5_send.py <elf> --host <ip> --port 9021`).
4. The mods page opens in the console browser. Wait for the notice, then open
   the game in story mode. Turn mods on or off on that page with the game
   closed.
5. If a check fails, the game crashes or the console restarts: stop, keep
   `/data/GTAVI-MODS/VIModLoader.log`, reboot, and fix or drop the change. Do
   not resend in the same boot.

Log: `/data/GTAVI-MODS/VIModLoader.log`. Mod saves: `/data/viceport/saves`.

## License

GPL-3.0. Upstream code (c) flashierpeak and contributors; see `LICENSE` and
`THIRD-PARTY.md`. Local modifications are recorded in `NOTICE.md`. This
project is not affiliated with Rockstar Games, Take-Two Interactive or Sony
Interactive Entertainment.
