# Mod browser and universal mod menu plan

Status: **host stage 1 is built and tested**. The full-screen browser exists
in the host mock. `tools/modbrowser/` validates a catalog, downloads listed
mods over allowlisted HTTPS with bounded redirects, checks exact size and
SHA-256, and installs every kind atomically into a local staging folder.
`catalog/mods.json` lists six real first-party mods; all six were downloaded
from their real release URLs and passed size+hash checks on 2026-12-28. No
mod is marked unsupported. The console menu and loader do not have the browser yet, and no
console network code exists. Nothing here changes the current offline menu
or loader behavior.

## What exists now

- `menu/rs_menu_mock.py`: `Browse mods` opens a full-screen 960x540 browser
  with header, filter bar, scrollable catalog, detail panel (including
  `RUNTIME` and `NEEDS`), actions, progress/error/empty states and footer.
- `tools/modbrowser/rs-modbrowser`: host-only CLI (`validate`, `list`,
  `install`) with strict catalog checks, HTTPS-only allowlisted downloads,
  allowlisted HTTPS redirects (max 5, no downgrade), bounded size/time, exact
  size and SHA-256, offline format validation and atomic install.
- `tools/modbrowser/catalog.example.json`: sample of all five kinds.
- `catalog/mods.json`: real first-party mod listings with SHA-256 values.
- `tests/menu/mod_catalog_sample.json`: sample catalog for the mock browser.
- `docs/ALL-MODS-SUPPORT.md`: runtime routes, Real Vehicles Pack conversion
  path and VIModLoader pin.
- `docs/PAYLOAD-MANAGER-LISTING.md`: Payload Manager listing steps.
- Still absent: console menu browser, loader catalog/index/mailbox changes,
  console-side downloader.

The menu is a static page tree in `menu/console/rs_menu.cpp`; dynamic Mods
pages come from `menu/console/rs_mods_page.cpp`. The loader scans only
`/data/rs/mods/*.json` (`rs-mod-decl/1`) today. The menu core has no file or
network access by design; all I/O belongs in the loader process.

## Runtime backends

Every catalog entry names a `runtime` and optional `requires`:

| Kind | Runtime | Install layout under `--target` | Console route |
| --- | --- | --- | --- |
| `decl` | `rs-loader` | `<id>.json` | `/data/rs/mods/<id>.json` (existing loader) |
| `pcm` | `rs-loader` | `<id>.pcm` | Converted ASI/DLL; console linker work remains |
| `rsmod` | `rs-loader` | `<id>.rsmod` | Offline validated; console Luau runtime remains |
| `vimod` | `vimodloader` | `<id>/<id>.zip` | VIModLoader mods page or `/data/GTAVI-MODS` layout |
| `vehicle_pack` | `vimodloader` | `<id>/Real Vehicles Pack/...` | Raw folder in `/data/GTAVI-MODS`; VIModLoader converts models on the console |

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
- Do not use Nexus Mods (GTA VI page is "coming soon") or GTA5-Mods (no GTA
  VI section) as sources. Fan catalog sites and launcher mirrors often
  re-host zips. Use them as discovery links only.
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
- Put the console catalog index under `/data/rs/catalog/` and installed files
  under per-kind paths. Keep `/data/rs/mods/<id>.json` as the legacy
  declarative path.
- Add one bounded, additive index block for the menu (installed mods plus
  cached catalog entries). Keep the existing `rsMods` block as-is during the
  transition.
- The menu is universal because it renders one record type and labels actions
  by `kind` and `runtime`. Every catalog mod is installable; there is no
  unsupported state.

## Full-screen browser UI (built in the mock)

Layout on the 960x540 RGB framebuffer:

1. **Header (64 px):** `RS MOD BROWSER`, safe-mode or paid badge.
2. **Filter bar (38 px):** current filter, `LEFT/RIGHT OR L1/R1 CHANGE FILTER`,
   visible/total count.
3. **Left catalog panel (520 px wide):** rows of 64 px with state stripe,
   name, state label, author, version, kind and size; five rows fit with a
   scroll bar. States: `AVAILABLE`, `INSTALLED`, `UPDATE`.
4. **Right detail panel (396 px wide):** name, author, version/installed
   version, kind, size, state, runtime, optional needs, source, summary and
   the action button.
5. **Status and footer:** progress bar or error text, then controls for move,
   filter, details/action, back and close.

Filters: `ALL`, `INSTALLED`, `AVAILABLE`, `UPDATES`. `ACCEPT` opens the
detail panel in list mode, then runs install/update/remove in detail mode.
Safe mode blocks every install action. The mock catalog is local only;
`--scenario browser --png build/menu_mock/rs_mod_browser.png` renders it.

Console follow-up: add a "Browse mods" action or tab. The base renderer only
draws fixed panels, so a full-screen browser needs a small screen mode in
`vendor/olbase/base/core` (`view.hpp`, `nav.cpp`, `render.cpp`, `panel.hpp`).
Keep existing pages unchanged. Input: L1+R3 opens/closes the menu; browser
uses UP/DOWN, LEFT/RIGHT filter, Cross action, Circle back. The core sends
install/list requests to the resident loader through the shared block; the
core does no file or network I/O.

## Download and install flow (safe path)

Stage 1, host, works now:

1. `rs-modbrowser validate catalog/mods.json` checks schema, ids, origins,
   URLs, limits, hashes and safe file names.
2. `rs-modbrowser install catalog/mods.json <id> --target <dir>` downloads
   over HTTPS from allowlisted origins; redirects only to allowlisted HTTPS
   origins (max 5 hops, no downgrade); no proxies; caps bytes and time;
   checks exact size and SHA-256 for every file.
3. Offline checks: `rs-declvalidate` for `decl`, `rs-pcmod verify` for `pcm`,
   `rs-modvalidate --allow-unsigned` for `rsmod`, ZIP central-directory check
   for `vimod`, size+hash for `vehicle_pack`. No mod code runs.
4. Atomic local install: flat `<id>.<ext>` for single files;
   `<id>/<id>.zip` for `vimod`; `<id>/<relative>` for `vehicle_pack`.
5. Transfer the staged result to the console over LAN/FTP or USB. Declarative
   JSON uses `/data/rs/mods/`. PC mods and vehicle packs use VIModLoader's
   `/data/GTAVI-MODS` layout (see `docs/ALL-MODS-SUPPORT.md`).

Stage 2, console runtime gate:

- Add the console menu browser and loader unified index/mailbox.
- For `vimod`/`vehicle_pack`, the backend is VIModLoader beta 0.34. For
  `pcm`/`rsmod`, link our runtime core/shim and Luau VM into the loader later.

Stage 3, console-side downloader (separate gate):

- Only after a network safety review and check-only console test: fixed
  origin, allowlisted HTTPS redirects only, strict timeouts and caps, stream
  to a temporary file, verify SHA-256, atomic rename. No arbitrary URLs, no
  mod access to the downloader, offline boot remains the default. Console
  outbound network/TLS is unproven.

## Next implementation step

Add the console menu full-screen browser and the loader unified index/mailbox,
then run the console safety gate for one small `vimod` and Real Vehicles Pack
as recorded in `docs/ALL-MODS-SUPPORT.md`. Do not add console networking until
that gate passes.
