# Mod browser and universal mod menu plan

Status: **console browser, loader catalog, mailbox and background host FTP
worker built; browser/catalog/mailbox and Fight Club VI + Real Vehicles Pack
installs tested on the console**. The full-screen browser exists in both the host mock and the
console core (`host/rs/rs_browser.*`, rendered in
`vendor/olbase/base/core/src/render.cpp`). The loader reads local catalog JSON
files, builds one bounded `RsCatalogBlock`, and writes stage requests to
`/data/rs/mailbox/<id>.stage`. `tools/modbrowser/` validates a catalog,
downloads listed mods over allowlisted HTTPS with bounded redirects, checks
exact size and SHA-256, installs every kind atomically into a local staging
folder, consumes mailbox markers, runs the host FTP worker (`watch`), and
browses remote sources. `catalog/mods.json` lists six real first-party mods;
all six were downloaded from their real release URLs and passed size+hash
checks on 2026-12-28. No mod is marked unsupported.

The console menu opened in GTA VI story mode, listed the catalog, and staged
Fight Club VI and Real Vehicles Pack. The host `watch` worker installed both
over FTP: Fight Club VI has its stamp and 399 files under `/data/GTAVI-MODS`;
Real Vehicles Pack has its stamp and all three files under
`/data/GTAVI-MODS/Real Vehicles Pack` with exact catalog sizes; both markers
were removed. The updated loader/core live-state refresh was built and
uploaded to Payload Manager, but it has not yet been observed in a relaunched
menu on the console. The console has no network code by design. The existing
offline loader path (`/data/rs/mods/*.json`, `rs::loadMods`) is unchanged.

## What exists now

- `menu/console/rs_mods_page.cpp`: the Mods page adds **Browse mods**, which
  opens the full-screen console browser. `host/rs/rs_browser.*` holds browser
  state and `vendor/olbase/base/core` renders it over the game.
- `host/rs/rs_catalog_block.h`: frozen `RsCatalogBlock` contract (`RSC1`,
  header 24 B, 32 records of 64 B, 64 KiB cap).
- `loader/rs/rs_catalog_loader.*`: reads `/data/rs/catalog/*.json` (max 16
  files, 512 KiB each, 32 merged entries), detects states from
  `/data/rs/mods`, `/data/rs/staged` and `/data/rs/mailbox`, and builds the
  block.
- `loader/rs/rs_mailbox.*`: atomic `<id>.stage` marker write and validation.
- `vendor/olbase/base/loader/src/{map.cpp,main.cpp}`: maps the catalog block,
  validates stage requests from `SharedBlock`, and writes mailbox markers.
- `menu/rs_menu_mock.py`: host mock reference browser (same layout and
  controls, 960x540 preview).
- `tools/modbrowser/rs-modbrowser`: host-only CLI (`validate`, `list`,
  `install`, `mailbox`, `watch`) with strict catalog checks, HTTPS-only
  allowlisted downloads, allowlisted HTTPS redirects (max 5, no downgrade),
  bounded size/time, exact size and SHA-256, offline format validation and
  atomic install.
- `tools/modbrowser/console.py`: host FTP mailbox worker (`watch`). It polls
  `/data/rs/mailbox/*.stage`, downloads/verifies the mod, uploads the real
  install files to the console, writes and reads back
  `/data/rs/staged/<id>.installed`, and removes the marker only after
  success. It keeps running when the menu is closed and retries failures;
  a lock file stops two workers from using the same target folder.
- `tools/modbrowser/rs-modbrowser-remote`: HTTPS-only discovery across Nexus
  Mods, GitHub mod topics and strict catalog feeds; see
  `docs/REMOTE-MOD-SOURCES.md`.
- `tools/modbrowser/catalog.example.json`: sample of all five kinds.
- `catalog/mods.json`: real first-party mod listings with SHA-256 values.
- `docs/ALL-MODS-SUPPORT.md`: runtime routes, Real Vehicles Pack conversion
  path and VIModLoader pin.
- `docs/PAYLOAD-MANAGER-LISTING.md`: Payload Manager listing steps.
- Still absent: console-side network downloader (separate gate) and console
  runtimes for `pcm`/`rsmod`.

The menu is a static page tree in `menu/console/rs_menu.cpp`; dynamic Mods
pages come from `menu/console/rs_mods_page.cpp`. The loader still scans
`/data/rs/mods/*.json` (`rs-mod-decl/1`) through the unchanged
`rs::loadMods` path. In addition it reads catalog JSON files in
`/data/rs/catalog/`, builds one `RsCatalogBlock` in the mapped region, and
passes its pointer/count in `Host`. The core validates every offset and
string bound again, lists and filters entries, and sends one small stage
request through `SharedBlock`. The resident loader checks the id against the
accepted catalog, refuses staging in safe mode, and writes
`/data/rs/mailbox/<id>.stage` atomically. The core does no file or network
I/O.

State detection in the loader: a matching installed stamp
`/data/rs/staged/<id>.installed` marks `vimod` and `vehicle_pack` installed;
a different catalog version gives UPDATE. `decl` also checks the version in
`/data/rs/mods/<id>.json`; `pcm` checks `/data/rs/staged/<id>.pcm`; `rsmod`
checks `/data/rs/staged/<id>.rsmod`. A mailbox marker marks a matching entry
QUEUED. On staging, the loader sets the mapped catalog entry to QUEUED before
it acknowledges the core. About once per second the loader refreshes all
block states, so a finished host install changes the entry from QUEUED to
INSTALLED (or UPDATE). The core copies block states into the browser each
frame. Filter changes keep the queued message and do not send another stage
request.

## Runtime backends

Every catalog entry names a `runtime` and optional `requires`:

| Kind | Runtime | Install layout under `--target` | Console route |
| --- | --- | --- | --- |
| `decl` | `rs-loader` | `<id>.json` | `/data/rs/mods/<id>.json` (existing loader) |
| `pcm` | `rs-loader` | `<id>.pcm` | Converted ASI/DLL; console linker work remains |
| `rsmod` | `rs-loader` | `<id>.rsmod` | Offline validated; console Luau runtime remains |
| `vimod` | `vimodloader` | `<id>/<id>.zip` locally; selected files under `/data/GTAVI-MODS` on console | Kerosene strips `mods/`; Homestead copies `homestead.dll` + `Homestead/`; SuperGTA uses `SuperGTA/mods/` + `SuperGTA/packages/`; VI Emotes uses `VI-Emotes/plugins/` + `VI-Emotes/scripts/`; Fight Club picks the nested VODKA zip and copies `fight_club.dll` + `FightClub/`; generic fallback included |
| `vehicle_pack` | `vimodloader` | `<id>/Real Vehicles Pack/...` locally; raw files under `/data/GTAVI-MODS/<catalog name>` on console | VIModLoader converts models on the console |

VIModLoader beta 0.34 is the PC-mod backend. It is GPL-3.0, pinned at commit
`fbcca2b8a3139480bf55bd9958407a8651ca60a1` with ELF SHA-256
`e948602097457f4ec28e6c4441d1a21c15420f08d686d206eda8ceced46df7a7`.
It supplies the injected Windows/ViceHook/VISE layer and the on-console
vehicle-model converter. See `docs/ALL-MODS-SUPPORT.md` for details and the
console safety gate.

## Listing sources and policy

List first-party release pages only. Deep-link to the author's downloads; do
not mirror files when the licence forbids it. `catalog/mods.json` contains:

| Mod | First-party source | Licence | Release asset | Runtime notes |
| --- | --- | --- | --- | --- |
| Kerosene | <https://github.com/ACDevkit/Kerosene> | MIT | `v0.15.0-alpha`, victory-darner zip, 11,064,710 B | VIModLoader lists 0.14.5-alpha; 0.15.0-alpha untested |
| Homestead | <https://git.gtahub.st/seven/homestead> | link-only; no mirroring or repacking | `v0.5.3`, zip 99,134,086 B | VIModLoader lists 0.3.1; 0.5.3 untested |
| Real Vehicles Pack | <https://github.com/Politohh/gta6-real-vehicles-pack> | none declared | `v1.0.0-wip`, 3 files, 3,710,220,096 B | VIModLoader lists 1.0.0-wip; converts on console |
| Fight Club VI | <https://github.com/eyedeuh/Fight-Club-VI> | none declared | `0.6.0-beta`, zip 5,879,230 B | VIModLoader lists 0.3.13-beta |
| SuperGTA | <https://github.com/iDannyMZ/SuperGTA> | none declared | `v1.2.13`, without-VISE zip, 12,089,200 B | Needs VISE; VIModLoader lists 1.2.11 |
| VI Emotes | <https://github.com/skicarver522/VI-Emotes> | not checked | `v1.2.1`, zip 547,231,898 B | Needs VISE; VIModLoader lists 1.2.1 |

Notes:

- No official PC version of GTA VI exists. These mods target the unofficial
  Xbox `1.0.2.1` build under a PC layer. PS5 support is VIModLoader beta:
  author-tested on 01.003.001 / FW 14.42, with warnings about crashes and
  kernel panic.
- Homestead's licence forbids mirroring and repacking: link to its release
  only. Real Vehicles Pack has no licence and ships third-party GTA V vehicle
  models. Do not redistribute either.
- Nexus Mods (GTA VI hub "coming soon" and empty as of 2026-12-28) and
  GTA5-Mods (no GTA VI section) are discovery only. `rs-modbrowser-remote`
  uses the public Nexus v3 browse endpoint for discovery links; it does not
  scrape, bypass the `.nxm` flow or re-host files. Fan catalog sites and
  launcher mirrors often re-host zips; use them as discovery links only.
- Homestead's Forgejo `/releases/latest` was stale. Refresh from the release
  list or RSS feed with a host-side script, not from the console.
- GitHub release downloads redirect to `release-assets.githubusercontent.com`;
  Homestead redirects to `lucia.st`. Both are in `allowed_origins`. Catalog
  URLs stay on the first-party host.

## Universal mod model

Use one normalized catalog and index record for every kind:

`id`, `name`, `version`, `author`, `summary`, `icon`, `kind`, `runtime`,
`requires`, `size`, `sha256` (or `files[]` for `vehicle_pack`), `source_url`,
`license`, `install_state`, `compatible`, `installed_version`.

- Keep the `rs-pcmod/1` package format unchanged.
- Catalog files live under `/data/rs/catalog/`; staged files live under
  `/data/rs/staged/`; stage requests live in `/data/rs/mailbox/`. Keep
  `/data/rs/mods/<id>.json` as the legacy declarative path.
- The bounded `RsCatalogBlock` is additive to the existing `rsMods` block;
  `rsMods` stays as-is.
- The menu is universal because it renders one record type and labels actions
  by `kind` and `runtime`. Every catalog mod can be listed and staged; there
  is no unsupported state.

## Full-screen browser UI (console core and host mock)

Layout (960x540 host preview; same proportions at 3840x2160 in the console
renderer):

1. **Header:** `FLAN MOD MENU`, with a `SAFE MODE` badge when safe mode is on.
2. **Filter bar:** current filter, `LEFT/RIGHT OR L1/R1 CHANGE FILTER`,
   visible/total count.
3. **Left catalog panel:** five rows with state stripe, name, state label,
   author, version, kind, size and a scroll bar. States: `AVAILABLE`,
   `QUEUED`, `INSTALLED`, `UPDATE`.
4. **Right detail panel:** name, author, version/installed version, kind,
   size, state, runtime, optional needs, source, summary and the action
   button.
5. **Status and footer:** status or error text, then controls for move,
   filter, details/action, back and close.

Filters: `ALL`, `INSTALLED`, `AVAILABLE`, `UPDATES`. Cross opens detail in
list mode, then stages the entry in detail mode (`STAGE` or `STAGE UPDATE`).
The loader answers with a status: `QUEUED`, denied (safe mode), unknown id
or mailbox I/O error. Safe mode blocks staging. The host mock preview is
`--scenario browser --png build/menu_mock/rs_mod_browser.png`.

Controls: L1+R3 opens/closes the menu (also closes while the browser is
open); UP/DOWN moves the list; LEFT/RIGHT or L1/R1 changes the filter; Cross
opens detail or stages; Circle goes back from detail, then closes the
browser to the Mods page. L1/R1 are hidden from the game while the browser
uses them.

## Download and install flow (safe path)

Stage 1, host, works now:

1. `rs-modbrowser validate catalog/mods.json` checks schema, ids, origins,
   URLs, limits, hashes and safe file names. Remote sources are discovered
   with `rs-modbrowser-remote` and merged into a validated catalog.
2. `rs-modbrowser install catalog/mods.json <id> --target <dir>` downloads
   over HTTPS from allowlisted origins; redirects only to allowlisted HTTPS
   origins (max 5 hops, no downgrade); no proxies; caps bytes and time;
   checks exact size and SHA-256 for every file.
3. Offline checks: `rs-declvalidate` for `decl`, `rs-pcmod verify` for `pcm`,
   `rs-modvalidate --allow-unsigned` for `rsmod`, ZIP central-directory check
   for `vimod`, size+hash for `vehicle_pack`. No mod code runs.
4. Atomic local install: flat `<id>.<ext>` for single files;
   `<id>/<id>.zip` for `vimod`; `<id>/<relative>` for `vehicle_pack`.
5. Console flow: copy catalog JSON to `/data/rs/catalog/`, start the host
   worker `rs-modbrowser watch catalog/mods.json --host <console-ip>
   --target <dir>`, then open **Flan Mod Menu → Mods → Browse mods** and stage
   an entry. The loader writes `/data/rs/mailbox/<id>.stage`. The worker can
   keep running while the menu is closed; it downloads, verifies, uploads the
   install files (`decl` to `/data/rs/mods/`, `pcm`/`rsmod` to
   `/data/rs/staged/`, `vimod`/`vehicle_pack` to `/data/GTAVI-MODS/`), writes
   `/data/rs/staged/<id>.installed`, and removes the marker only after the
   stamp readback matches. Failures stay in the mailbox and are retried. The
   loader refreshes catalog states so the open menu shows `INSTALLED`.
   `rs-modbrowser mailbox` remains the offline, host-only variant.

Stage 2, console runtime gate (browser/catalog/mailbox and install path
tested on the console; live refresh payload awaits a relaunch):

- The console menu browser, loader catalog block, mailbox and background FTP
  worker are implemented and tested on the host.
- For `vimod`/`vehicle_pack`, the backend is VIModLoader beta 0.34. For
  `pcm`/`rsmod`, link our runtime core/shim and Luau VM into the loader later.
  SuperGTA and VI Emotes still need VISE installed separately.

Stage 3, console-side downloader (separate gate):

- Only after a network safety review and check-only console test: fixed
  origin, allowlisted HTTPS redirects only, strict timeouts and caps, stream
  to a temporary file, verify SHA-256, atomic rename. No arbitrary URLs, no
  mod access to the downloader, offline boot remains the default. Console
  outbound network/TLS is unproven.

## Next implementation step

Relaunch the updated `FlanModMenu` payload after closing GTA VI, confirm the
open browser changes `QUEUED` to `INSTALLED` without a filter reset, and
test one small `vimod` through VIModLoader with backups in place. Finish the
Real Vehicles Pack install check and keep VISE setup as a separate step for
SuperGTA and VI Emotes. Do not add console networking; the host `watch`
worker owns all downloads.
