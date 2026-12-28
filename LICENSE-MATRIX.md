# RetailStack license matrix (Path G)

Status: 2026-12-28. Vendored MIT loader/menu base plus GPL console trees
for the PS5 14.42 full-jailbreak build under `xom/jailbreak-1442/`. This is
engineering and license-hygiene information, not legal advice. Confirm
obligations before any public release or binary distribution.

Path G was adopted in the design of record (`../docs/xom-research-2026-12-26/audit-retail-stack-2026-12-27/debate/30-rebuttal-final-design.md`
§6): console payloads and the loader are GPL-3.0-or-later because they are
built/linked with the GPL-3.0 PS5 payload SDK; host tools, headers, SDK,
docs, profiles, tests and simulators are MIT; Luau and the vendored loader
mechanism are MIT with notices; no GPL or closed code goes into MIT
directories; no game data, keys or closed-project offset tables are copied.

## 1. Artifact-level matrix

| Artifact | License | Obligations / notes |
| --- | --- | --- |
| `rs_probe.elf`, `rs_paid.elf`, `rs_loader.elf`, `xom/**` (except the vendored `xom/jailbreak-1442/` entries below), `loader/**`, `vendor/olbase` linked into a payload, and all console-side host code built/linked with a PS5 payload SDK (`sdk-nxg` `9633e3d991c6862b1ce15e39fa52d152cd5ec266` for the vendored loader snapshot; `dfcd88c5b30c6afd60a8ee771e46fef23e6a6aa0` for other console trees) | **GPL-3.0-or-later** | If any binary is distributed, publish/offer its complete corresponding source and notices. Our copyright remains ours. Private personal use triggers no distribution duty, but this matrix is kept public-release-ready. Add `xom/LICENSE` / `loader/LICENSE` (GPL-3.0 text) with the console trees. `xom/jailbreak-1442/wake-supervisor/` is original GPL-3.0-or-later code with its own `LICENSE`. |
| `xom/jailbreak-1442/el_nino/` (El Nino wrapper plus GPL payloads) | **GPL-3.0** for El Nino/the wrapper, eymenhuda autoloader asset, and Payload Manager; `elfldr.elf` **GPL-3.0-or-later** | Vendored 2026-12-28 from BreadJS/elnino commit `c8f63be06bd127b2af18460a9482a6ba1ca77199`, eymenhuda/elnino-autoloader tag `elnino-v1.0.7` commit `fed5eaa54d8d05d6d1c15aa203e8e21173b6a219`, Payload Manager v0.6.6, and ps5-payload-dev/elfldr v0.28 commit `8e1af353821ab7147ac0cbe298453135b0b7d350`. Wrapper modified (local handoff, exact 14.42 gate, AppCache-safe URLs, telemetry removed). Keep `LICENSE`, `NOTICE.md`, `VENDOR.md`, and `VENDOR-MANIFEST.sha256`; offer corresponding source on redistribution. |
| `xom/jailbreak-1442/autoloader/` (offline tile installer fork) | **GPL-3.0**; includes `ps5-webkit-remote-loader` MIT top-level LICENSE and GPL-3.0 installer-common subset; **LGPL-2.1-or-later** libmicrohttpd 1.0.1 statically linked | Vendored 2026-12-28 from eymenhuda/elnino-autoloader tag `elnino-v1.0.7` commit `fed5eaa54d8d05d6d1c15aa203e8e21173b6a219` and `ps5-webkit-remote-loader` commit `1d866c4ed99a5207f5368420b5643b41a918ab30` subset. Keep `LICENSE`, `NOTICE.md`, `VENDOR.md`, and `third_party/` license files. **Release blocker:** the installer ELF statically links libmicrohttpd (tarball URL/SHA in `autoloader/VENDOR.md`); before binary distribution, provide LGPL-2.1-or-later text, corresponding library source, and a relinking route (object files or relink instructions), or replace/remove the static library. Confirm the exact LGPL version and duty before release. |
| `tools/pcmod/**` (universal PC mod converter) | **MIT** | Original RetailStack host tool: Python 3.11 stdlib converter `rs-pcmod` and compatibility database; no source copied. Never executes mod code. Writes `rs-pcmod/1` `.pcm` packages. Contract: `docs/contracts/RS-PCMOD.md`. |
| `pcm/runtime/**` (C++17 runtime core for `.pcm` packages) | **MIT** (host-testable source); **GPL-3.0-or-later** only if later linked into a GPL payload | Original RetailStack code; no source copied; reference behavior checked only. Host-tested with ASan/UBSan. Not linked into any console payload yet. See `pcm/runtime/README.md`. |
| `tests/pcm_runtime/**`, `docs/contracts/RS-PCMOD.md` | **MIT** | Original RetailStack tests (support, runtime, fuzz; synthetic fixtures only) and format contract for the PC mod converter and runtime core. |
| Host tools: `tools/rs_archive`, `tools/rsmod`, `tools/rspack`, `rs-modpack`, `rs-modvalidate`, `rs-modsign`, simulators, `profilegen`, `tools/rs_jb_stage.py`, `tools/rs_jb_bench.py`, `tools/rs_jb_serve.py`, `tools/rs_jb_tile.py`, `tools/rs_jb_wake.py`, `tools/elnino_autostart.py`, tests, docs, schemas, profile schema JSON | **MIT** | No GPL/closed code copied in. See `THIRD_PARTY_NOTICES.md`. The `rs_jb_*` host tools are original RetailStack code and do not import or embed GPL console code. |
| Public headers / mod SDK: `sdk/include/rs_api.h`, `sdk/luau/rs.d.luau`, `sdk/`, examples authored by us | **MIT** | Mods/scripts remain separate works under their own licenses. |
| `host/modhost/`, `host/`, `menu/`, `assets/` | **MIT** | Original RetailStack code. If any of it is later compiled into a console binary linked with GPL SDK code, that binary as a whole is GPL-3.0-or-later; standalone source stays MIT. |
| Vendored Luau (`vendor/luau/`) | **MIT** | Pin commit; keep its license file and notices. Compiled into the console host (the host binary then carries GPL-3.0 as a whole; the Luau part stays MIT). Not vendored yet. |
| `vendor/olbase/base/` + `vendor/olbase/menu/` (OpenLeonidaMenu/LeonidaPro PR #8 snapshot `/tmp/leonida-pr8-read`, base 0.4.0, menu 1.14.0) | **MIT**, (c) 2026 James St-Pierre; tables/native ids from LeonidaX by a0yark (MIT) | **Copied 2026-12-27**: 453 copied files (+ our README, `HARDENING.diff`, `LOCAL.diff`), ~5.9 MB. Keep `LICENSE`, file-level notice and the diff records (`vendor/olbase/README.md`, `docs/E2A.md`). Compiled into `rs_loader.elf` (GPL-3.0 as a whole). `menu/` is the temporary M1-fallback menu base for the first console menu test; RS Menu/mod loader replace it. Offset JSON is a seed only. Manifest: §3. |
| MIT reference/tool code that may be adapted in host tools: `ps5-gtav-menu`, `awesome-gta-vi-localize`, `openrage`, `vicerpf`, `forge9`, `ViceViewerVI` (never its names DB) | **MIT** | Attribution + commit; prefer reimplementation from format facts. No GTA V offsets/RPF7 structures ported as GTA VI logic. **None copied now.** |
| Reference-only GPL projects: ScriptHook VI PS5, ViceTuner, kstuff-ng forks, ViceFX, CheatRunner, `sdk-nxg`/PS5 payload SDK | **GPL-3.0** | No code copied into MIT directories. Stock kstuff is an external runtime dependency. Algorithm ideas are re-implemented cleanly in our own code. The SDK is a build dependency for console payloads only. |
| Reference-only closed/no-license projects: GTM, Leonida SDK/Menu, GTAVIAR, VI-VehicleMods, Leonida Enhanced, Vice Mod Menu PS5, OpenVI-CE names database | **no license / custom / closed** | No code, data, translation, assets, patch lists, configs or names DB copied. Ideas/feature behaviour only. |
| Game data, keys, archives, saves, extracted strings | **not ours** | Never committed, logged or packed. Keys live in `local-keys/` mode 0600 from the user's own eboot; no game bytes in the repo, docs, packs or reports. |

## 2. File-level ownership boundary

- **Ours (original; MIT on host side, GPL-3.0-or-later on console side):**
  `loader/rs/` (wrapper, plan validation, fingerprint checks, markers,
  SharedBlock, safe mode, supervision), `host/` (core, modhost, VM bindings,
  events, config), `menu/` (RS Menu renderer/UI), `sdk/`, `assets/`
  (`rs_assets`), `tools/` (`rs_archive`, `rsmod`, `rspack`, `rs_jb_stage.py`,
  `rs_jb_bench.py`, `rs_jb_serve.py`, `rs_jb_tile.py`,
  `rs_jb_wake.py`), `tools/pcmod/` (PC mod converter), `pcm/runtime/`
  (runtime core), `xom/` (PAID, helper notes, probe primitives, T2 lab, plus
  the separate GPL vendored trees under `xom/jailbreak-1442/`), `profiles/`,
  `tests/`, `docs/`.
- **Vendored (MIT, attributed):** `vendor/olbase/` (`base/` + `menu/` from
  the PR #8 snapshot; manifest in §3). `menu/` is the recorded M1 fallback
  and temporary menu base for the first console test; RS Menu replaces it.
- **Vendored or added for the PS5 14.42 build (GPL console side):**
  `xom/jailbreak-1442/el_nino/` (GPL-3.0; elfldr GPL-3.0-or-later),
  `xom/jailbreak-1442/autoloader/` (GPL-3.0 with MIT/GPL third-party subset
  and LGPL-2.1-or-later static libmicrohttpd), and
  `xom/jailbreak-1442/wake-supervisor/` (original GPL-3.0-or-later). These
  trees stay out of MIT host directories and out of `chains/fontranges-1442/`.
- **Rules:** never relabel copied code as ours. Never paste GPL or closed
  code into MIT files. Record every copied file as a row in §4 (source
  repo, commit, license, copied vs reimplemented, destination).
- **Offset hygiene:** every RVA, slot, native, hook and signature-check
  site comes from `profilegen` on our own 01.003.001 `eboot.bin`, stored in
  `profiles/01.003.001/`. 01.002.001 values are comparison anchors only.
  Closed-project offset lists (GTM, etc.) are never copied.

## 3. Vendored olbase manifest (copied 2026-12-27)

`vendor/olbase/` holds the MIT PR #8 snapshot (base 0.4.0, menu 1.14.0)
from `/tmp/leonida-pr8-read` (no git metadata): 453 copied files plus our
`README.md`, `base/loader/HARDENING.diff` and `LOCAL.diff` (456 files),
~5.9 MB.

- `base/` — 327 files: `loader/` (all loader sources, headers and
  `Makefile`, including `main.cpp` entrypoint), `core/`, `include/ol/`,
  `offsets/{01.002.001,01.003.001}.json`, `tools/`, `third_party/`
  (dr_flac, dr_mp3, stb_vorbis), `tests/`, `docs/`, `VERSION`, `build.mk`.
- `menu/` — 124 files: `main.cpp`, `theme.cpp`, `config.mk`, `VERSION`,
  `common/`, `pages/`, `offsets/{01.002.001,01.003.001}.json`, `assets/`,
  `tests/`.
- `LICENSE` — MIT (c) 2026 James St-Pierre, kept verbatim.
- `Makefile` — upstream snapshot top-level Makefile (includes
  `menu/config.mk` and `base/build.mk`).
- Not copied: `.git` (absent), top-level README/pyproject/compile_flags/
  editor configs/CI files, build outputs.

Local changes (2026-12-27/28): 24 files differ from the snapshot. They
cover the E2a panic-safety hardening (`base/loader/HARDENING.diff`, 7
files), the Wave 4 RS integration (loader session/mods plumbing, core RS
host hooks, RS menu wiring, adapted tests) and the guard-helper
extraction (`loader/rs/rs_loader_guard.hpp`). Exact diff against the
snapshot: `vendor/olbase/LOCAL.diff` (1,085 lines, SHA-256
`dc2cf2ca65e2ea68580cf98053274d2acd746803991ea039bccd546f3bc2f9`);
build manifest and audit record: `docs/E2A.md`. `base/loader/Makefile`
keeps `LINKFLAGS += -Wl,--build-id=none` so rebuilds give identical ELF
hashes.

Build: **sdk-nxg** commit `9633e3d991c6862b1ce15e39fa52d152cd5ec266`
(`/tmp/ps5-sdk-nxg-build`). The older `ps5-payload-dev/sdk` snapshot
cannot build it (missing `kernel_proc_getpaddr`, `KERNEL_ADDRESS_DMAP_BASE`,
`kernel_dynlib_obj` in `<ps5/kernel.h>`). Build recipe, outputs, SHA-256
hashes, test results and kernel-write notes: `vendor/olbase/README.md`.

Build/test evidence (2026-12-28, E2a closure): two clean rebuilds
(`build/e2a-r1`, `build/e2a-r2`) give identical hashes: release
`RetailStackMenu-v0.1.0-rs-unknown.elf` 2,895,224 bytes SHA-256
`839db3cf893d9ef7a8a218a23bec95b0d30410b0d07205b692053e29370dcd1b`;
check-only `RetailStack-check.elf` 1,091,048 bytes SHA-256
`81f095ccc0e1138358d84d0a8fb2a244ea39869b399a0809669ac66f5291a1c3`
(unchanged from the 27 Dec console-checked build); `core.elf` 1,712,376
bytes `6374648c…`; `core.img` 1,551,413 bytes `d9a67be0…`. `make test`
exit 0 (base 308, loader 41, Python 13, menu 138 checks); `tests/run_all.sh`
exit 0 (22 subsystem runners; `tests/loader_host` 93 + 110 guard checks; log
`inputs/e2a-closure-2026-12-28/run-all.log`).
The loader step is warning-free; only the known non-fatal 01.002.001
offsets warning appears.

Later on 2026-12-28 the menu was redesigned offline (`Flan Mods` display
name, default GTA Online Interaction Menu style in the upper-left corner,
credit `github.com/0xFlan` at the bottom with `Based on Open Leonida`
under it; top fixed at 360 px at 4K so it sits below the GTA VI
health/armor/focus bars). Current build outputs from two clean rebuilds
(`build/flan-r5`, `build/flan-r6`, identical; `build/olbase` is a copy of
r5): release `RetailStackMenu-v0.1.0-rs-unknown.elf` 2,895,224 bytes
SHA-256
`54a00d199c2658b96deffb0f317032d3d2a05d32a446bafbddfeea645ee4ee03`;
check-only `RetailStack-check.elf` 1,091,048 bytes SHA-256
`60abaf9a11213b21c95a1e6d0dadc00743f817a11d36c3ddc54acc08918d125d`;
`core.elf` 1,716,832 bytes `88585dce…`; `core.img` 1,551,509 bytes
`87af72f8…`. Tests: base 309, loader 41, Python 13, menu 138,
`tests/run_all.sh` 22 runners PASS (`inputs/flan-menu-redesign-2026-12-28/`).
After the old menu exited cleanly and GTA VI restarted into story mode,
the redesigned check-only `60abaf9a…` was sent once and passed (GO), and
the redesigned menu `54a00d19…` was sent once and loaded (stage `loaded`,
session `ready`, loader pid 154, GTA VI pid 130, no panic); user visual
check and clean exit pending (`inputs/flan-check-e2b-2026-12-28/`,
`inputs/flan-menu-redesign-2026-12-28/menu-send/`). The E2a-era hashes
above are historical and must not be sent again.

The offset JSON files are seed data from upstream (credited to LeonidaX,
MIT). They are not derived from our own eboot; own-eboot `profilegen`
re-derivation remains a TODO and an open product requirement. `docs/E2A.md`
§8 records a deferral/waiver acknowledged by the user on 2026-12-28,
limited to the E2b check-only smoke and first menu smoke (the check path
fails closed on a seed mismatch; check-only reported `list right` before
the menu send).

## 4. Copied / reimplemented register

| Destination | Source (repo, snapshot/commit) | License | Status | Notes |
| --- | --- | --- | --- | --- |
| `vendor/olbase/base/**` (327 files) | OpenLeonidaMenu/LeonidaPro PR #8 snapshot `/tmp/leonida-pr8-read` (base 0.4.0; no git metadata) | MIT (c) 2026 James St-Pierre | Copied 2026-12-27; local changes 2026-12-27/28 | Loader, core, headers, offsets, tools, docs, tests, third_party decoders. Local changes: E2a hardening, Wave 4 RS integration, guard helpers; exact diff `vendor/olbase/LOCAL.diff` (24 files), hardening record `base/loader/HARDENING.diff`; see `vendor/olbase/README.md` and `docs/E2A.md`. |
| `vendor/olbase/menu/**` (124 files) | same snapshot (menu 1.14.0) | MIT (c) 2026 James St-Pierre; tables/native ids LeonidaX by a0yark (MIT) | Copied 2026-12-27 | Temporary M1-fallback menu base for the first console menu test; to be replaced by RS Menu/mod loader. Offsets are seed only. |
| `vendor/olbase/LICENSE`, `vendor/olbase/Makefile` | same snapshot | MIT | Copied 2026-12-27 | `LICENSE` verbatim; `Makefile` is the upstream snapshot top-level Makefile. |
| `xom/jailbreak-1442/el_nino/**` | BreadJS/elnino commit `c8f63be06bd127b2af18460a9482a6ba1ca77199`; eymenhuda/elnino-autoloader tag `elnino-v1.0.7` commit `fed5eaa54d8d05d6d1c15aa203e8e21173b6a219` (embedded `autoload.elf`); itsPLK/ps5-payload-manager v0.6.6; ps5-payload-dev/elfldr v0.28 commit `8e1af353821ab7147ac0cbe298453135b0b7d350` | El Nino/wrapper/autoload/pldmgr GPL-3.0; elfldr GPL-3.0-or-later | Vendored 2026-12-28; wrapper modified; excluded private key/evidence | Licenses/notices in `el_nino/`; changed-file hashes and source offer in `VENDOR.md`; manifest in `VENDOR-MANIFEST.sha256`. |
| `tools/pcmod/**` (converter, CLI, compatibility database, tests) | Original RetailStack code; reference behavior checked, no source copied | MIT | Created 2026-12-28; offline Python tests and fuzz pass | Universal PC mod converter producing `rs-pcmod/1` `.pcm` packages. Host code only; no GPL/closed code copied; no binaries committed. |
| `pcm/runtime/**`, `tests/pcm_runtime/**`, `docs/contracts/RS-PCMOD.md` | Original RetailStack code; reference behavior checked, no source copied | MIT (source); GPL-3.0-or-later if linked into a GPL payload later | Created 2026-12-28; host tests and fuzz pass; not linked into the console payload | C++17 package reader, verifier, W^X image mapper and test fixtures. No console integration yet. |
| `xom/jailbreak-1442/autoloader/**` | eymenhuda/elnino-autoloader tag `elnino-v1.0.7` commit `fed5eaa54d8d05d6d1c15aa203e8e21173b6a219`; ps5-webkit-remote-loader commit `1d866c4ed99a5207f5368420b5643b41a918ab30` subset | GPL-3.0; remote-loader top-level LICENSE MIT; installer-common GPL-3.0; libmicrohttpd 1.0.1 LGPL-2.1-or-later linked statically | Vendored/modified 2026-12-28; build output `rs-elnino-autoloader.elf` under `build/jailbreak-1442/autoloader/` | Keep `LICENSE`, `NOTICE.md`, `VENDOR.md`, `third_party/` licenses. **LGPL static-link release blocker** before binary redistribution; see §1 and `autoloader/VENDOR.md`. |

## 5. Distribution checklist

- [ ] Every GPL-3.0-or-later binary (`rs_probe.elf`, `rs_paid.elf`,
      `rs_loader.elf`, console host, `rs_wake_supervisor*.elf`) has complete
      corresponding source and notices offered when distributed.
- [ ] Vendored GPL trees under `xom/jailbreak-1442/` (`el_nino/` and
      `autoloader/`) keep `LICENSE`, `NOTICE.md`, and `VENDOR.md` (plus
      `VENDOR-MANIFEST.sha256` for `el_nino/`). The original
      `wake-supervisor/` tree keeps `LICENSE`, `NOTICE.md`, and `README.md`.
      Source offers must cover the exact GPL-3.0 and GPL-3.0-or-later
      components.
- [ ] **Installer LGPL release blocker:** before distributing
      `rs-elnino-autoloader.elf`, satisfy libmicrohttpd 1.0.1
      LGPL-2.1-or-later obligations (license text, corresponding source,
      relinking route), or remove the static dependency. The offline build is
      currently a private/test artifact.
- [ ] MIT notices for `vendor/olbase`, Luau and any adapted MIT tool are
      present in `THIRD_PARTY_NOTICES.md`.
- [ ] `tools/pcmod/` and `pcm/runtime/` stay original MIT host code, free of
      GPL/closed code, with the contract in `docs/contracts/RS-PCMOD.md` and
      their tests kept in sync. Built `.pcm` packages are not committed.
- [ ] MIT host tools `rs_jb_stage.py`, `rs_jb_bench.py`, `rs_jb_serve.py`,
      `rs_jb_tile.py`, `rs_jb_wake.py` stay free of GPL/closed code and are
      listed in §4/§1 as applicable.
- [ ] `LICENSE-MATRIX.md` §4 register is filled and matches the files.
- [ ] No keys, game bytes, archives, extracted text, saves or names DB in
      the tree, logs or packs.
- [ ] Profile values were generated from our own 01.003.001 eboot.
