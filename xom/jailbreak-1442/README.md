# PS5 14.42 full-jailbreak build

Offline build for the owned PS5 14.42 console. It uses the pinned El Nino
full chain as the engine and wraps it for one page, local payload handoff,
offline cold boot, and Rest Mode re-arm. This is the **interim El Nino Phase A
baseline**, not the custom `chains/flan-1442` hybrid.

**Status:** all offline build checks pass. No console test has been run for
this build yet. Follow `RUNBOOK.md` for the operator sessions.

## Scope and limits

- Target firmware: **PS5 14.42 only**. Reject other firmware and reject the
  lookalike token `PlayStation 5/14.420`.
- Cold-boot ceiling: **one-tap offline homescreen tile**. The page, chain,
  loader, and payload manager are local after install. There is no public
  zero-tap cold-boot route for 14.42.
- Rest Mode: userland `SIGCONT` wake supervisor only. It re-arms a pinned
  payload while RAM and elfldr survive. It does not survive cold boot,
  power-off, panic, or storage repair. It is one-shot. When pldmgr is alive,
  it checks read-only that kstuff, ShadowMountPlus, and ftpsrv are present; a
  missing service or failed scan exits 7. It does not repair them. In the
  process list it shows as `rs_wake_super.elf` (production) or
  `rs_wake_test.elf` (test).
- Stock kstuff `65bfd555…` has known Rest Mode risk with an open FPKG or
  game. Start Rest Mode tests with the harmless test target and no game/FPKG.
- The 14.42 offsets are inherited from 14.40 and marked `calibrated:false`.
  Several gadget entries are placeholders. The normal fast path does not use
  those placeholder entries.
- The pldmgr autoload list matches the operator's working manual order:
  `ftpsrv`, `kstuff`, a 10 s wait, then `ShadowMountPlus`. Wait at least 65 s
  after kstuff starts before launching a game or FPKG, and about 1 minute
  after ShadowMountPlus before opening homebrew apps.
- No claim is made for 14.42 kernel `.text` patching, retail XOM unlock,
  hypervisor control, PAID, `nptxo`, or zero-tap cold boot.
- GTA VI mods and menus stay separate from this build.

## What the page does

0. Shows the **El Nino 14.42 interim baseline** terminal: a simple dark
   baseline page with a credit header first (`El Nino 14.42 Full Jailbreak —
   interim baseline — El Nino chain by BreadJS, Ascend & GK1899 (GPL-3.0)`)
   and a component credit line (autoloader by eymenhuda; Payload Manager by
   itsPLK; elfldr by ps5-payload-dev). The terminal then shows only curated
   chain milestones; routine detail is quiet and errors stay red.
1. Loads local `src/rs_handoff.js` and `src/main.js` only. No GitHub fallback.
   Script URLs have no `?v=` query strings, because AppCache keys are exact
   URLs.
2. Checks the exact `PlayStation 5/14.42` user-agent token and firmware 14.42.
3. Rejects `?full=1`, `?debug=1`, and `?slow=1` with
   `debug_path_unsupported` before chain scripts load. Only
   `src/native/boot.fast.js` runs; `boot.original.js` stays cached for
   AppCache compatibility.
4. Validates an optional `?pmurl=` value early, before the chain runs. A bad
   value stops with `bad_pmurl`.
5. Runs the pinned El Nino chain. No browser network telemetry is sent.
6. Waits for elfldr on `127.0.0.1:9021` by bounded HTTP probe. If the probe
   times out on the cached page, it records `probe_ok=false`, waits a bounded
   fallback delay (HTTP default 500 ms, or `?plddelay=<ms>`), then makes one
   top-level navigation. HTTPS pages skip the probe (loopback fetch is
   mixed-content blocked) and wait 1000 ms by default; they honor
   `?plddelay=<ms>`. Other non-HTTP pages wait a fixed 1000 ms and ignore
   `?plddelay`. Missing `fetch` also uses the HTTP fallback delay; it does not
   spin.
7. Navigates at top level to
   `http://127.0.0.1:9021/?uri=file%3A%2Fdata%2Frs%2Fpayloads%2Fautoload.elf`.
8. Shows one compact `#rs-result` row with stage, status, URI, and timings.
   A probe-timeout fallback row has `ok=true`, `probe_ok=false`,
   `fallback=true`, and `error=null`.
9. On chain success, shows the green completion banner and logs that the
   El Nino interim baseline is opening Payload Manager (`autoload.elf`). It
   tells the user to tap the `ELNA00001` offline cold-boot tile after a restart
   to run the baseline again. The wrapper does not install the tile itself;
   the separate installer creates the `ELNA00001` tile.

Optional `?pmurl=<absolute http(s) or file URI>` overrides the payload URI for
a download test. An HTTP host must serve the ELF uncompressed with a real
`Content-Length`. The default stays the local file path.

## Tree map

| Path | Role | License |
| --- | --- | --- |
| `retail-stack/xom/jailbreak-1442/el_nino/` | Pinned El Nino chain plus wrapper page and handoff | GPL-3.0 |
| `retail-stack/xom/jailbreak-1442/autoloader/` | Fork of eymenhuda offline tile installer `1.0.7-rs1` | GPL-3.0 |
| `retail-stack/xom/jailbreak-1442/wake-supervisor/` | Userland Rest Mode wake supervisor and test target | GPL-3.0-or-later |
| `retail-stack/tools/rs_jb_stage.py` | Host baseline, FTP staging, pldmgr autoload configure, rollback | MIT |
| `retail-stack/tools/rs_jb_bench.py` | Host readiness probe, timing wait, JSONL rows, summary | MIT |
| `retail-stack/tools/rs_jb_serve.py` | Host LAN static page server with uncompressed ELF test route | MIT |
| `retail-stack/tools/rs_jb_tile.py` | Host upload, load, and verify for the offline tile installer | MIT |
| `retail-stack/tools/rs_jb_wake.py` | Host pldmgr-based staging/load and log reader for the wake supervisor | MIT |
| `retail-stack/tools/rs_jb_health.py` | Shared host stack-health policy for baseline and preflight checks | MIT |
| `retail-stack/tools/kdump_verify.py` | Offline 14.42/14.40 kernel-data dump verifier; record-only PAID/security checks, never marks layers ready | MIT |
| `retail-stack/tools/kdump_k2_verify.py` | Offline host-only K2 scalar readback verifier; no console, kernel text bytes, or writes | MIT |
| `retail-stack/tools/elnino_autostart.py` | Older upstream v1.0.7 setup tool; not used for new tile install | MIT |
| `retail-stack/build/jailbreak-1442/` | Generated build outputs and sidecars | build output |

Keep the GPL console trees separate from MIT host tools and the C0 tree in
`chains/fontranges-1442/`. Read `el_nino/NOTICE.md`, `el_nino/VENDOR.md`,
`autoloader/NOTICE.md`, `autoloader/VENDOR.md`, and
`wake-supervisor/NOTICE.md` for source offers and third-party terms. The
`elnino_autostart.py` tool still targets the old upstream installer and is
kept for reference.

The offline installer links libmicrohttpd 1.0.1 statically. Its
LGPL-2.1-or-later relinking and source-offer duty is recorded as a release
blocker for binary distribution in `retail-stack/LICENSE-MATRIX.md`.

`kdump_verify.py` checks the local data-only 14.42/14.40 kernel dumps. It
treats PAID and `security_flags` as record-only and never marks an exploit
layer ready. `kdump_k2_verify.py` checks a future host-supplied scalar K2
readback. It never contacts the console, reads kernel `.text`, writes memory,
or changes readiness. Both are offline host checks only.

## Pinned assets and outputs

| Item | Size (bytes) | SHA-256 |
| --- | ---: | --- |
| `payloads/autoload.elf` (both trees) | 2,961,104 | `33a76cb08647876d16524e0bae8253b90e507b45f159bb41dd7e894885851529` |
| `elfldr.elf` | 394,480 | `64f883bd4270f5d265df0761913db550dbe9e8910169e2e637033ed954bebea5` |
| `payloads/pldmgr_v0.6.6.elf` | 2,845,144 | `a8034055d6f9beaf4dffa4601d6505172579ab0c5f16874966f3bae89efce39f` |
| `build/.../autoloader/rs-elnino-autoloader.elf` | 2,770,176 | `5e40715d30efc5e209e3cf086262ee26c82a312a745db4dda06f57eaaaec8aa8` |
| `build/.../wake/rs_wake_supervisor.elf` | 154,664 | `ac3323823811f55bbea49fe3d54efa3c4db7551177b7ab33e4d692b8125a82f8` |
| `build/.../wake/rs_wake_supervisor_test.elf` | 137,936 | `a310c4387f9c43e1b72638d687e7b3fcc551b7784074b06006b2f924c2d80c06` |
| `build/.../wake/rs_wake_target.elf` | 112,416 | `e507a280386b8a915fee637cee3261e9eff9d21bf527130999c83b960ad85699` |

Each build output has a `.sha256` sidecar under
`retail-stack/build/jailbreak-1442/`.

The offline installer is version `1.0.7-rs1`. It caches 20 wrapper files,
including `src/poc/payload.js` for cache compatibility; the 14.42 wrapper
rejects debug/full URLs. At installer startup it
safely writes the embedded autoloader to both
`/data/elnino_autoloader/autoload.elf` and `/data/rs/payloads/autoload.elf`,
and removes any stale `/data/rs/payloads/tile-version` marker. It writes
`/data/rs/payloads/tile-version` (`1.0.7-rs1\n`) only after the `/install`
route succeeds. If the marker write or an autoloader write fails, the
installer fails closed.

The homescreen metadata keeps title `ElNino eymenhuda's Fork v1.0.7`, title
ID `ELNA00001`, deeplink `http://127.0.0.1:18183/app/index.html`, and port
18183. The installer and pointer page show build version `1.0.7-rs1`. The
cached wrapper page keeps its own title: `El Nino 14.42 Full Jailbreak —
interim baseline`.

Key wrapper file hashes:

- `index.html`: `d4c67cc94ef60ca0b76d54c21dd07872f1d466b82c670b40bce6bf27f8ce6ee9`
- `styles.css`: `3137faa75c181d06a40f016aedafc318b713d83a33aab6dc57581cdc851b9c89`
- `src/core.js`: `a0833992f4ab19fc0fb9a9f9489f592c4d6a79268a585172b5880bf2c69268f6`
- `src/main.js`: `cf613818518561e9b79289ed632890af58336ef3d0245d2061eef367c659d069`
- `src/rs_handoff.js`: `8d699169e2ae7040c2dc8c8f9fd1a4c505c35e29807fd8264863d3b42e5e428f`
- `src/webkit/arw.js`: `22430ff58024b716789b0dffc691e2be642f3ebe63ba6af93816cff81498beff`
- `src/webkit/fontranges-entry.js`: `94d9b6110c733c41496d6bff9da384062da9d94cbe8983eb06ef19cb4b56270d`
- `src/native/boot.original.js`: `fbeeded605a784fe4248df2f4bcd83d29fcc744cd4e252fadcf62e5032cdf08d`
- `src/poc/payload.js`: `a3908f32418728182c38b0a3a418790b6f3f1380cdf23390f03aaf56fa261de5`
- All 20 cached hashes:
  `retail-stack/build/jailbreak-1442/autoloader/frontend-staged-sha256.txt`

## Build and checks

Run all subsystem suites from the project root:

```sh
cd /path/to/ps5-webkit-recon
bash retail-stack/tests/run_all.sh
```

The suites cover the wrapper page, full build tree, staging tool, benchmark
tool, LAN server, tile tool, wake deployment tool, wake supervisor, offline
autoloader, C0 bundle, kernel-data dump verifiers, and capability validator.
`run_all.sh` auto-discovers each
`tests/*/run_tests.sh`; read the runner output for the current test counts.

Rebuild the offline installer after any wrapper change:

```sh
cd xom/jailbreak-1442/autoloader
PYTHON=python3.11 tools/build_installer.sh
```

Rebuild the wake supervisor, test target, and sidecars:

```sh
cd xom/jailbreak-1442/wake-supervisor
make all test-supervisor sha256
```

Generated outputs stay under `retail-stack/build/jailbreak-1442/` and are not
source files. The source tree and the GPL notices stay in
`retail-stack/xom/jailbreak-1442/`.

## Operator path

See `RUNBOOK.md`. It covers the baseline and staging session, fresh-boot
El Nino baseline, LAN page test, offline tile install and one-tap test,
Rest Mode wake supervisor test, rollback, and test commands. All console
sessions are marked **NOT YET RUN**.
