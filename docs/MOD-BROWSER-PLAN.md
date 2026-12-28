# Mod browser and universal mod menu plan

Status: **host stage 1 is built and tested**. The full-screen browser exists
in the host mock, and a host-side catalog validator and atomic installer exist
in `tools/modbrowser/`. The console menu and loader do not have the browser
yet, and no console network code exists. Nothing here changes the current
offline menu or loader behavior.

## What exists now

- `menu/rs_menu_mock.py`: a `Browse mods` action on the Mods tab opens a
  full-screen 960x540 browser. It has a header, filter bar, scrollable catalog
  list, detail panel, actions, progress/error/empty states and a footer.
- `tools/modbrowser/rs-modbrowser`: host-only CLI (`validate`, `list`,
  `install`) with strict catalog checks, HTTPS-only allowlisted downloads,
  no redirects, bounded size/time, exact size and SHA-256 checks, offline
  format validation and atomic flat-file install. See
  [`tools/modbrowser/README.md`](../tools/modbrowser/README.md).
- `tests/menu/mod_catalog_sample.json`: sample catalog matching the mock.
- `docs/PAYLOAD-MANAGER-LISTING.md`: how to list the Flan Mods payload in
  Payload Manager.
- Still absent: console menu browser, loader catalog/index/mailbox changes,
  console-side downloader.

The menu is a static page tree in `menu/console/rs_menu.cpp`; dynamic Mods
pages come from `menu/console/rs_mods_page.cpp`. The loader scans only
`/data/rs/mods/*.json` (`rs-mod-decl/1`): at most 64 candidates, 8 loaded
mods, 8 KiB per file. There is no remove, enable, install, or update action.
`.rsmod` and `.pcm` files are not discovered or listed. `.rsmod` needs a Luau
VM. `.pcm` needs a console loader that links the host-tested shim in
`pcm/shim/` and provides real host filesystem and graphics callbacks. The
menu core has no file or network access by design; all I/O belongs in the
loader process.

## Listing sources and policy

List first-party release pages only. Deep-link to the author's downloads;
do not mirror files when the licence forbids it. The sample catalog uses the
current verified releases:

| Mod | First-party source | Licence | Release and asset | Browser state |
| --- | --- | --- | --- | --- |
| Kerosene | <https://github.com/ACDevkit/Kerosene> | MIT | `v0.15.0-alpha`; `Kerosene-0.15.0-alpha-larp.zip` 12,251,134 B, SHA-256 `480609eb...3f90bc` | `pcm`, available |
| Homestead | <https://git.gtahub.st/seven/homestead> | custom, link-only; no mirroring or repacking | `v0.5.3`; `Homestead-0.5.3.zip` 99,134,086 B, SHA-256 `10facecc...54ba4` | `pcm`, available |
| Real Vehicles Pack | <https://github.com/Politohh/gta6-real-vehicles-pack> | none declared | `v1.0.0-wip`; four assets, 3,710,220,096 B total | `vehicle_pack`, unsupported |
| ViceHook | <https://github.com/0x000NULL/vicehook> | MIT | `v0.36.0` | companion source |
| VI Trainer | <https://github.com/IkBrian/VI-Trainer> | MIT | `v1.0.0`; `VITrainer.dll` 2,125,824 B | candidate |
| VISE | <https://github.com/letilav0/VISE> | MIT | `v1.2.0` | runtime source, not built |

Notes:

- No official PC version of GTA VI exists. These mods target the unofficial
  Xbox `1.0.2.1` build under a PC layer. PS5 support is experimental and
  limited: VIModLoader lists Kerosene, Homestead and Real Vehicles Pack as
  tested on older versions (`0.14.5-alpha`, `0.3.1`, older pack). Do not show
  a plain "PS5 compatible" badge.
- Homestead's licence forbids mirroring and repacking without written
  permission: link to its release only.
- Real Vehicles Pack has no licence and ships third-party GTA V vehicle
  models. It stays unsupported in the browser and is not redistributed.
- Do not use Nexus Mods (GTA VI page is "coming soon") or GTA5-Mods (no GTA
  VI section) as sources. Fan catalog sites and launcher mirrors often
  re-host zips, which conflicts with author terms. Use them as discovery
  links only, never as download origins.
- Homestead's Forgejo `/releases/latest` was stale. Parse the releases RSS
  feed or release list when refreshing the catalog. Refresh by a host-side
  script, not from the console.

The sample browser size for Kerosene and Homestead is the converted `.pcm`
size. The original release archives are inputs for host conversion with
`rs-pcmod`, not files that `rs-modbrowser` installs directly. `rs-modbrowser`
only accepts validated `decl`, `pcm` or `rsmod` files up to 512 MiB. Real
Vehicles Pack is larger and needs a PS5 repack first.

## Universal mod model

Use one normalized catalog and index record for every kind:

`id`, `name`, `version`, `author`, `summary`, `icon`, `kind` (`decl`, `rsmod`,
`pcm`), `size`, `sha256`, `capabilities`, `source_url`, `license`,
`ps5_status`, `install_state`, `compatible`, `installed_version`.

- Keep the `rs-pcmod/1` package format unchanged. Publish author/version/
  summary/icon in the catalog sidecar.
- Put the catalog index under `/data/rs/catalog/` and installed files under
  per-kind paths. Keep `/data/rs/mods/<id>.json` as the legacy declarative
  path.
- Add one bounded, additive index block for the menu (installed mods plus
  cached catalog entries). Keep the existing `rsMods` block as-is during the
  transition.
- The menu is universal because it renders one record type and labels actions
  by `kind`. It must not claim a mod can run when the runtime for that kind
  is not built.

## Full-screen browser UI (built in the mock)

Layout on the 960x540 RGB framebuffer:

1. **Header (64 px):** `RS MOD BROWSER`, safe-mode or paid badge.
2. **Filter bar (38 px):** current filter, `LEFT/RIGHT OR L1/R1 CHANGE FILTER`,
   and visible/total count.
3. **Left catalog panel (520 px wide):** rows of 64 px with state stripe,
   name, state label, author, version, kind and size; five rows fit with a
   scroll bar. States: `AVAILABLE`, `INSTALLED`, `UPDATE`, `UNSUPPORTED`.
4. **Right detail panel (396 px wide):** name, author, version/installed
   version, kind, size, state, source, summary and the main action button.
5. **Status and footer:** progress bar or error text, then controls for move,
   filter, details/action, back and close.

Filters: `ALL`, `INSTALLED`, `AVAILABLE`, `UNSUPPORTED`. `ACCEPT` opens the
detail panel in list mode, then runs install/update/remove in detail mode.
Safe mode blocks every install action. The mock catalog is local only;
`--scenario browser --png build/menu_mock/rs_mod_browser.png` renders it.

Console follow-up: add a "Browse mods" action or tab. The base renderer only
draws fixed panels, so a full-screen browser needs a small screen mode in
`vendor/olbase/base/core` (`view.hpp`, `nav.cpp`, `render.cpp`, `panel.hpp`).
Keep existing pages unchanged. Input: L1+R3 still opens/closes the menu;
browser uses UP/DOWN, LEFT/RIGHT filter, Cross action, Circle back. Reuse the
existing gate that consumes input while the menu is open. The core sends
install/list requests to the resident loader through the shared block; the
core does no file or network I/O.

## Download and install flow (safe path)

Stage 1, offline, works now on the host:

1. `rs-modbrowser validate catalog.json` checks schema, ids, allowed origins,
   URL shapes, size caps, SHA-256 and limits.
2. `rs-modbrowser install catalog.json <id> --target <dir>` downloads only
   HTTPS from an allowlisted origin with no redirects, proxy use, or
   cross-origin final URL; caps bytes and time; checks exact size and
   SHA-256; runs the offline validator (`rs-declvalidate`, `rs-pcmod verify`
   or `rs-modvalidate --allow-unsigned`); then replaces the flat target file
   atomically. No mod code runs.
3. For archive mods, convert on the host first:
   `rs-pcmod convert <mod-folder> --out <id>.pcm`, verify it, compute its
   SHA-256 and publish that `.pcm` (if the licence allows) or keep it local.
4. Transfer the verified file to the console over the existing LAN/FTP path
   and install atomically. Declarative `.json` files work today under
   `/data/rs/mods/<id>.json`. `.pcm` and `.rsmod` need the loader and runtime
   work below.

Stage 2, console runtime gate:

- Link `pcm/runtime` and `pcm/shim` into the loader, add bounded file I/O and
  graphics callbacks, and add the unified index/mailbox. Install by staging
  to `<id>.part`, verifying size/hash, then renaming. Report when a rescan or
  restart is needed. Keep safe mode authoritative.

Stage 3, console-side downloader (separate gate):

- Only after a network safety review and check-only console test: fixed
  origin, no redirects, strict timeouts and caps, stream to `<id>.part`,
  verify SHA-256/signature, atomic rename. No arbitrary URLs, no mod access
  to the downloader, offline boot remains the default. Console outbound
  network/TLS is unproven; do not add it before stages 1 and 2 pass review.

## Next implementation step

Add the console menu full-screen browser and the loader unified index/mailbox
(stage 2), then link the shim and test one declarative mod on the console
when it is reachable. Do not add console networking until stages 1 and 2 work
and the offline gate is reviewed.
