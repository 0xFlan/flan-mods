# Third-party notices

Status: 2026-12-28. `vendor/olbase/` and
`xom/jailbreak-1442/` contain vendored code (see §1). This file records the
notices that apply to the vendored pieces and the reference-only projects.
When another component is vendored, add its exact source snapshot/commit and
keep its license file. Full license map: `LICENSE-MATRIX.md`. This is
engineering and license-hygiene information, not legal advice.

## 1. Vendored components

### OpenLeonidaMenu / LeonidaPro PR #8 tree (`vendor/olbase/`)

Vendored on 2026-12-27 from the `/tmp/leonida-pr8-read` snapshot (no git
metadata; `base/VERSION` 0.4.0, `menu/VERSION` 1.14.0): `base/` 327 files,
`menu/` 124 files, `LICENSE`, `Makefile` (453 copied files, ~5.9 MB, plus
our `vendor/olbase/README.md`, `base/loader/HARDENING.diff` and
`LOCAL.diff`). Local changes by RetailStack (2026-12-27/28, MIT code
modified, notices kept): E2a panic-safety hardening, Wave 4 RS integration
and guard-helper extraction, 24 files against the snapshot. Records:
`vendor/olbase/HARDENING.diff`, `vendor/olbase/LOCAL.diff` (SHA-256
`dc2cf2ca65e2ea68580cf98053274d2acd746803991ea039bccd546f3bc2f9`),
`vendor/olbase/README.md` and `docs/E2A.md`. `menu/` is the temporary
M1-fallback menu base for the first console menu test until RS Menu
replaces it. Tables and native ids are credited to LeonidaX by a0yark
(MIT) per the upstream README; offset JSON files are seed data only.
Manifest: `LICENSE-MATRIX.md` §3/§4. Required notice:

```
MIT License

Copyright (c) 2026 James St-Pierre

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### VIModLoader fork (`pcmods/`, Flan PC Mods)

Vendored on 2026-12-28 from `flashierpeak/VIModLoader`, branch `main`,
commit `2c2552acb63432045348360abb58631519f2d083` (beta 0.33), GPL-3.0.
`pcmods/` is a modified fork: build fixes for a clean checkout and LLVM 20+
(`dependencies.sh` VISE bridge header, `-nostdinc++`, linker script sections,
SDK header conflicts, LLVM/lld detection), English loader log and mod-scan
messages, and an XOM read-failure version-detection fix. The exact file list
is in `pcmods/NOTICE.md`. Upstream `README.md`/`README.es.md` are kept as
`VIMODLOADER-README.md`/`VIMODLOADER-README.es.md`; `pcmods/LICENSE`
(GPL-3.0) and `pcmods/THIRD-PARTY.md` are kept verbatim. Not copied:
upstream `.github/`, `ref/`, `mods/`, `out/`, the prebuilt release ELF and
`payload/host.bin`. `dependencies.sh` downloads pinned third-party sources
into the ignored `pcmods/ref/` and `pcmods/mods/` folders; their licenses
(ViceHook MIT, VISE MIT, stb, Selawik, vicehook-plugin-template) and the
upstream CC BY 4.0 NativeDB notice are recorded in `pcmods/THIRD-PARTY.md`.
The built ELF links the GPL PS5 payload SDK and is GPL-3.0 as a whole; built
ELFs are not committed. Source offer: upstream commit above plus the local
fork and notices.

### PS5 14.42 full-jailbreak trees (`xom/jailbreak-1442/`)

These GPL console trees stay separate from MIT host tools, the MIT-plus-credit
Galberik entry tree, and `chains/fontranges-1442/`. The vendored El Nino and
autoloader trees keep `LICENSE`, `NOTICE.md`, and `VENDOR.md` (plus
`VENDOR-MANIFEST.sha256` for El Nino). The original `wake-supervisor/` tree
keeps `LICENSE`, `NOTICE.md`, and `README.md`.

#### El Nino wrapper (`xom/jailbreak-1442/el_nino/`)

- Project: `BreadJS/elnino`, pinned commit
  `c8f63be06bd127b2af18460a9482a6ba1ca77199`, GPL-3.0.
- Modified wrapper files: local-only page, exact PS5 14.42 token gate, local
  `file:/data/rs/payloads/autoload.elf` handoff, HTTP probe with timeout
  fallback, one result row, AppCache-safe script URLs, no browser network
  telemetry, and a wrapper notice in `README.md`. Chain offsets and
  calibration data are unchanged. Changed files and current hashes are in
  `el_nino/VENDOR.md` and `VENDOR-MANIFEST.sha256`.
- `payloads/autoload.elf` (2,961,104 bytes, SHA-256
  `33a76cb08647876d16524e0bae8253b90e507b45f159bb41dd7e894885851529`):
  copied unchanged from `eymenhuda/elnino-autoloader` tag `elnino-v1.0.7`
  commit `fed5eaa54d8d05d6d1c15aa203e8e21173b6a219`, GPL-3.0. It contains
  unified autoloader v0.1.8 plus Payload Manager v0.6.6.
- `payloads/pldmgr_v0.6.6.elf` (2,845,144 bytes, SHA-256
  `a8034055d6f9beaf4dffa4601d6505172579ab0c5f16874966f3bae89efce39f`):
  copied from the pinned El Nino tree; upstream `itsPLK/ps5-payload-manager`,
  GPL-3.0.
- `elfldr.elf` (394,480 bytes, SHA-256
  `64f883bd4270f5d265df0761913db550dbe9e8910169e2e637033ed954bebea5`):
  from the pinned El Nino tree; upstream `ps5-payload-dev/elfldr` v0.28 commit
  `8e1af353821ab7147ac0cbe298453135b0b7d350`, GPL-3.0-or-later (GPLv3+).
- Source offer: pinned upstream repositories above plus the modified local
  tree and its notices. Keep all license/notice/provenance files with any
  redistribution.

#### Offline tile installer (`xom/jailbreak-1442/autoloader/`)

- Project: `eymenhuda/elnino-autoloader`, tag `elnino-v1.0.7`, commit
  `fed5eaa54d8d05d6d1c15aa203e8e21173b6a219`, GPL-3.0; based on
  `itsPLK/ps5-webkit-autoloader`. Modified fork: version `1.0.7-rs1`, exact
  14.42 gate on page and server routes, IPv4 loopback bind, serialized
  `/install` with 409 on duplicates, app registration marker, same-origin
  POST action routes, dual-path safe autoloader write, tile-version marker,
  fixed `SOURCE_DATE_EPOCH` and disabled build-id for reproducible builds,
  and wrapper staging from `../el_nino`.
- Vendored subset of `itsPLK/ps5-webkit-remote-loader` commit
  `1d866c4ed99a5207f5368420b5643b41a918ab30` (v0.3.2):
  `third_party/ps5-webkit-remote-loader/installer/common/` is GPL-3.0 (see
  `installer/LICENSE`); the top-level `ps5-webkit-remote-loader/LICENSE` (MIT,
  (c) 2026 itsPLK) is kept for the repository record. `inflate.c`/`inflate.h`
  carry the zlib-style puff notice in the files.
- Embedded `payloads/autoload.elf` is the pinned asset listed above, with
  source at `itsPLK/ps5-unified-autoloader` commit
  `eb06156424e55d43ee5266e9b16e43984ada46d1` and embedded Payload Manager
  commit `f4f014e8a6b7cd33cdf552e38c4e236ebde27a3d` (GPL-3.0).
- **LGPL static-link note (release blocker for binary redistribution):**
  `tools/build_microhttpd.sh` fetches libmicrohttpd 1.0.1 (GNU LGPL-2.1-or-later;
  tarball URL and SHA-256 in `autoloader/VENDOR.md`) and the installer ELF
  links `libmicrohttpd.a` statically. The library source is not copied into
  this tree. The local installer build is an offline/private test artifact.
  Before redistributing the installer ELF, provide the LGPL-2.1-or-later
  license text, the corresponding libmicrohttpd source (pinned tarball), and
  a relinking route (for example object files or build instructions that
  relink against a modified library), or replace/remove the static library.
  Confirm the exact LGPL version and relinking duty before release.
- Source offer: pinned upstream repositories above, the modified local fork,
  and the `third_party/` license files.

#### Rest Mode wake supervisor (`xom/jailbreak-1442/wake-supervisor/`)

- Original RetailStack userland code, GPL-3.0-or-later; local `LICENSE` copy.
- Built with the GPL-3.0-or-later PS5 payload SDK (`sdk-nxg`); the built ELF
  carries GPL-3.0-or-later as a whole. No third-party source is copied into
  this directory beyond the SDK-linked runtime. Source and notices are in
  `wake-supervisor/`.

### Luau (`vendor/luau/`, `host/vm/`)

Not vendored yet. Plan: pin a Luau commit under its MIT license, keep its
`LICENSE` file and add the exact copyright line and commit here at pin
time. Luau is compiled into the console host only after the fit gate; the
console host binary carries GPL-3.0-or-later as a whole, while the Luau
files stay MIT.

## 2. Build dependency, not copied

### PS5 payload SDK (`ps5-payload-sdk/sdk` snapshot
`dfcd88c5b30c6afd60a8ee771e46fef23e6a6aa0`; `sdk-nxg` commit
`9633e3d991c6862b1ce15e39fa52d152cd5ec266`)

License: GPL-3.0-or-later. The SDK is a reference/build dependency for
console payloads (`xom/`, `loader/`) and is **not copied** into this
repository. The vendored `vendor/olbase/` snapshot builds with `sdk-nxg`
`9633e3d991c6862b1ce15e39fa52d152cd5ec266`; the older
`ps5-payload-dev/sdk` snapshot cannot build it (it lacks
`kernel_proc_getpaddr`, `KERNEL_ADDRESS_DMAP_BASE` and
`kernel_dynlib_obj`). Any payload or loader binary built/linked with it is
GPL-3.0-or-later; source and notices must be offered if that binary is
distributed. Host tools, headers and simulators in this repo are original
MIT code and do not link the SDK.

### libmicrohttpd 1.0.1 (build dependency, statically linked)

GNU LGPL-2.1-or-later. It is not copied into source; `autoloader/tools/build_microhttpd.sh`
fetches the pinned tarball and builds a static library under
`retail-stack/build/`. The offline tile installer links it statically. See
the LGPL static-link note in §1 and `autoloader/VENDOR.md` for the URL and
SHA-256. Treat redistribution of the installer ELF as blocked until the LGPL
notice/source/relinking duty is met.

## 3. Reference-only projects (no code or data copied)

| Project | License | Use in RetailStack |
| --- | --- | --- |
| ScriptHook VI (PS5/PC) | GPL-3.0-or-later | ABI append-only pattern studied; no code copied. Its NativeDB-derived native tables are used only in the `pcmods/` VIModLoader fork under CC BY 4.0 (see `pcmods/THIRD-PARTY.md`). |
| ps5-gtav-menu | MIT (reported; verify before any reuse) | Architecture ideas only; no code copied. |
| awesome-gta-vi-localize, openrage, vicerpf, forge9, ViceViewerVI | MIT | Public format facts and precedent for RPF9; no code copied, no names DB used. |
| kstuff-ng forks, ViceFX, CheatRunner, ViceTuner | GPL-3.0 | External runtime or research reference only; no code copied. Stock kstuff stays unmodified. ElNino is no longer reference-only; it is vendored in the GPL tree under `xom/jailbreak-1442/el_nino/`. |
| GTM, Leonida SDK/Menu, GTAVIAR, Leonida Enhanced, Vice Mod Menu PS5, OpenVI-CE names DB | closed / custom / no license | Feature names and behaviour only; no code, offsets, data, configs, translations, assets or names DB copied. |

## 4. Original RetailStack code

Everything not listed in §1 as vendored is original RetailStack code,
MIT on the host side and GPL-3.0-or-later for console-linked trees. The new
MIT host tools `rs_jb_stage.py`, `rs_jb_bench.py`, `rs_jb_serve.py`,
`rs_jb_tile.py`, `rs_jb_wake.py`, and their tests are original RetailStack
code. See `LICENSE` and `LICENSE-MATRIX.md`.
