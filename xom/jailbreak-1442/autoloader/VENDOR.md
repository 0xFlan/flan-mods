# Vendored source record — RS 14.42 offline tile installer

## Upstream source

- Repository: `https://github.com/eymenhuda/elnino-autoloader`
- Tag: `elnino-v1.0.7`
- Commit: `fed5eaa54d8d05d6d1c15aa203e8e21173b6a219`
- License: GPL-3.0 (`LICENSE`).
- Clone used for vendoring: `/tmp/offline-autoloader-src` (not included).

### Included from pinned autoloader tree

- `LICENSE`
- `Makefile` (adapted: SDK path, libmicrohttpd prefix, wrapper frontend path)
- `include/wkali.h` (version bumped to `1.0.7-rs1`; same title ID/port/routes)
- `include/installer_config.h` (added `INSTALLER_REGISTERED_MARKER` at `/data/rs/payloads/app-registered`)
- `src/main.c` (modified: safe dual-path write, tile marker, bounds-checked find_pid, IPv4 loopback bind, unique temp file names; see item 6)
- `src/http_server.c` (modified: exact 14.42 gate, server-side gate on actions/cache/assets, same-origin POST action routes, serialized `/install`, no wildcard CORS)
- `frontend/installer-page/index.html` (modified: exact 14.42 gate with no desktop preview bypass; POST action fetches with action header; `/install` failures do not offer browser-data repair)
- `frontend/pointer/index.html` (firmware gate tightened to exact 14.42 with no preview bypass; completion check uses the exact cached paths)
- `assets/icon0.png`, `assets/icon.ico`, `assets/icon.svg`,
  `assets/param.json.template`
- `payloads/autoload.elf` (pinned, verified below)
- `tools/build_elnino_page.py` (adapted: reads `../el_nino`, allow-list staging)
- `tools/gen_embedded_autoload.py` (modified: docstring documents both output paths and marker)
- `tools/gen_file_registry.py` (unchanged)
- `tools/gen_version.py` (modified: SOURCE_DATE_EPOCH build-time pinning)
- `third_party/ps5-webkit-remote-loader/LICENSE` (MIT)
- `third_party/ps5-webkit-remote-loader/Dockerfile.sdk`
- `third_party/ps5-webkit-remote-loader/build_deps.sh`
- `third_party/ps5-webkit-remote-loader/installer/LICENSE` (GPL-3.0)
- `third_party/ps5-webkit-remote-loader/installer/common/*` (all files)

### Excluded from pinned autoloader tree

- `.git/` and submodule git metadata
- `.github/` workflows and screenshots
- `DONATE.md`, `README.md`, `ARCHITECTURE.md`, `CHANGELOG.md`,
  `tools/release_notes.py`, `tools/test_installer.js`,
  `tools/test_elnino_build.py`, `tools/gen_icons.py`,
  `tools/build_cache_corruption_test_elfs.sh`
- `assets/icon.ai` (design source not used by the build)
- `payloads/autoload.js`, `payloads/autoloader.js`, `payloads/elfldr-check.js`
  (legacy helpers not used by the ElNino page)
- `frontend/elnino/` and `frontend/autoloader/` (upstream cached pages; this
  fork stages our wrapper page from `../el_nino` at build time instead)
- `third_party/ps5-elfldr`, `third_party/ps5-unified-autoloader`,
  `third_party/ps5-unified-autoloader/third_party/ps5-payload-manager`, and
  `third_party/ps5-webkit-remote-loader/vendor/wobkot` (not needed to build
  this installer; the embedded payload binary is pinned below and the wrapper
  tree supplies its own `elfldr.elf`)
- `third_party/ps5-webkit-remote-loader` host runtime, offsets, docs, and
  build outputs (only `installer/common/` plus build recipe files are needed)
- Any private key, certificate, cache, or build output

## Pinned submodule commits referenced by the tag

- `third_party/ps5-webkit-remote-loader`:
  `1d866c4ed99a5207f5368420b5643b41a918ab30` (v0.3.2)
- `third_party/ps5-unified-autoloader`:
  `eb06156424e55d43ee5266e9b16e43984ada46d1` (v0.1.8)
- `third_party/ps5-unified-autoloader/third_party/ps5-payload-manager`:
  `f4f014e8a6b7cd33cdf552e38c4e236ebde27a3d`
- `third_party/ps5-elfldr`:
  `8e1af353821ab7147ac0cbe298453135b0b7d350` (v0.28) — not vendored
- `third_party/ps5-webkit-remote-loader/vendor/wobkot`:
  `728f9889e9ebf65fb2f010494fab36f10f4413e6` — not vendored

## Payload asset pin

| File | Size | SHA-256 |
| --- | ---: | --- |
| `payloads/autoload.elf` | 2,961,104 | `33a76cb08647876d16524e0bae8253b90e507b45f159bb41dd7e894885851529` |

Reference installer asset on this machine:
`docs/xom-research-2026-12-26/audit-menu-paths-2026-12-26/elnino-autoloader/eymenhuda-elninoautoloader-v1.0.7.elf`
has SHA-256
`43b17b3bb177713469310ce7c7891b03273a78bf4c33eb5971d2440b1b028e81`.

## Modifications in this fork

1. `tools/build_elnino_page.py` reads `../el_nino` by default and stages an
   explicit 20-file allow-list of wrapper files. `src/rs_handoff.js`,
   `boot.fast.js`, `boot.original.js`, and `src/poc/payload.js` are required
   to keep the staged AppCache complete. The 14.42 wrapper loads only
   `boot.fast.js` and rejects `?full=1`/`?debug=1`/`?slow=1` before chain work. Docs,
   provenance files, unused payloads, and older firmware files are excluded.
   Files are copied byte-for-byte without rewriting the wrapper's `index.html`,
   so every `frontend-staged-sha256.txt` entry matches the source wrapper hash.
2. `src/http_server.c`, `frontend/installer-page/index.html`, and
   `frontend/pointer/index.html` accept only the exact PS5 14.42 token
   (`PlayStation 5/14.42`, with boundary checks rejecting `14.420`, `14.420.1`,
   and prefixed tokens). There is no desktop preview bypass and no `?fw=`
   override. The server binds only IPv4 loopback `127.0.0.1` using
   `MHD_OPTION_SOCK_ADDR_LEN` with `(socklen_t)sizeof(struct sockaddr_in)` and a
   `struct sockaddr_in` whose `sin_len`, `sin_family`, `sin_port`, and `sin_addr`
   are set. It exports no wildcard CORS. The server-side gate
   rejects unsupported user agents on `/install`, `/clear-webkit-data`,
   `/cache.appcache`, and cached app assets with HTTP 403. `/exit` is allowed
   for unsupported firmware after the POST/header/origin checks so the
   installer can stop instead of staying resident. The entry page stays
   reachable so the browser can show its unsupported message, but its manifest
   attribute is stripped when firmware is not supported. State-changing routes
   `/install`, `/exit`, and `/clear-webkit-data` require POST plus the
   `X-WKAL-Action: 1` header and reject foreign `Origin`/`Referer` values; the
   installer page sends POST with that header. Read-only routes accept GET/HEAD
   only. `/install` is serialized with an atomic guard; a concurrent request
   returns HTTP 409 without touching files or markers.
3. `include/wkali.h` bumps `WKAL_VERSION` to `1.0.7-rs1` so the browser
   AppCache refreshes and does not reuse the upstream v1.0.7 cached page. The
   homescreen app metadata keeps the title `ElNino eymenhuda's Fork v1.0.7`
   so the existing `ELNA00001` tile and host checks stay compatible; the
   installer and pointer page show build version `1.0.7-rs1`; the cached
   wrapper page keeps its own title unchanged.
4. `Makefile` uses `SDK ?= /tmp/ps5-sdk-nxg-build`, `MHD_PREFIX`, and
   `FRONTEND_DIR ?= ../el_nino`, and builds with the wrapper logo as icon.
5. Added `tools/build_microhttpd.sh` and `tools/build_installer.sh` for
   reproducible out-of-tree builds under
   `retail-stack/build/jailbreak-1442/`.
6. `src/main.c` `write_embedded_autoload()` writes the embedded unified
   autoloader to both `/data/elnino_autoloader/autoload.elf` (upstream
   compatibility) and `/data/rs/payloads/autoload.elf` (our wrapper default).
   Each path is written to a same-directory unique temp file
   (`O_NOFOLLOW|O_EXCL`), `fsync`ed, byte-verified, atomically renamed, and
   verified again. Temp names include a per-call counter, so concurrent callers
   cannot delete each other's temp file. Existing `/data`,
   `/data/elnino_autoloader`, `/data/rs`, and `/data/rs/payloads` entries must
   be real directories. Startup removes any stale `/data/rs/payloads/tile-version`
   marker but does not write a new one; any payload failure aborts installer
   startup before caching or `/install`.
   `app_installer.c` requires the registration marker
   `/data/rs/payloads/app-registered` (`ELNA00001\n`) before it skips an
   install. It writes that marker with a unique per-call temp name, verifies it
   before and after rename, and writes it only after `install_app()` returns 0.
   Before writing changed app files for an update, it invalidates any existing
   registration marker; if the update's `install_app()` fails, the next
   `/install` sees no marker and calls `install_app()` again. Existing app
   files alone, such as leftovers from a failed earlier install, do not count
   as installed. `src/http_server.c` writes `tile-version` (`1.0.7-rs1\n`) only
   after `installer_install_app_if_needed()` succeeds in the `/install` route,
   using the same atomic verify/rename helper. If the marker write fails,
   `/install` returns HTTP 500 `Install failed`, keeps the server running, and
   does not set `install_completed` or stop the server. `find_pid()` bounds-checks
   `ki_structsize`, buffer bounds, and `ki_comm[20]` at offset 447 with minimum
   record size 467. No kernel helpers are added; this stays userland-only.
7. `tools/gen_version.py`, `tools/build_installer.sh`, and `Makefile` pin a
   fixed default `SOURCE_DATE_EPOCH=1798443798` (recorded in `build-info.txt`)
   and link with `-Wl,--build-id=none`. Two clean builds produce byte-identical
   installer ELFs. One timestamp is used for the version header, registry, and
   AppCache manifest.

## Build dependency pin

- libmicrohttpd 1.0.1 tarball:
  `https://ftp.gnu.org/gnu/libmicrohttpd/libmicrohttpd-1.0.1.tar.gz`
- Tarball SHA-256:
  `a89e09fc9b4de34dde19f4fcb4faaa1ce10299b9908db1132bbfa1de47882b94`
- Built static library used for the local test build:
  `retail-stack/build/jailbreak-1442/deps/microhttpd/lib/libmicrohttpd.a`
  SHA-256 `88591cfe714b12f602eaf08144a91177fe9992c4cb27f9ab98a693a98618ee4e`.
- **Release blocker for binary redistribution:** the installer ELF statically
  links libmicrohttpd 1.0.1 (GNU LGPL-2.1-or-later). The library source is not
  copied into this tree. Before distributing the installer ELF, provide the
  LGPL-2.1-or-later license text, the corresponding libmicrohttpd source
  (pinned tarball above), and a relinking route (object files or relink
  instructions), or replace/remove the static library. Confirm the exact LGPL
  version and duty before release. The offline build is a private/test
  artifact.

## Build output status

Built offline for the El Nino 14.42 interim baseline wrapper against the patched
`../el_nino` tree (20 staged files, including `src/rs_handoff.js`,
`boot.fast.js`, `boot.original.js`, and `src/poc/payload.js`):

- Output: `retail-stack/build/jailbreak-1442/autoloader/rs-elnino-autoloader.elf`
- Size: 2,770,176 bytes
- SHA-256:
  `5e40715d30efc5e209e3cf086262ee26c82a312a745db4dda06f57eaaaec8aa8`
- Build pinning: `SOURCE_DATE_EPOCH=1798443798`; linker build-id disabled; two
  clean builds match byte-for-byte.
- Version directory: `app/1.0.7-rs1/`; homescreen metadata title:
  `ElNino eymenhuda's Fork v1.0.7` (title ID `ELNA00001`).
- Embedded autoloader outputs: writes the pinned 2,961,104-byte
  `autoload.elf` to both `/data/elnino_autoloader/autoload.elf` and
  `/data/rs/payloads/autoload.elf` at installer startup (removing any stale
  marker); writes `/data/rs/payloads/tile-version` (`1.0.7-rs1\n`) only after
  the `/install` route installs the app successfully. A marker write failure
  returns HTTP 500 and leaves the server running.
- Staged page hashes: `frontend-staged-sha256.txt` beside the ELF. All 20
  entries in this build were checked byte-for-byte against the current
  `../el_nino` source, including `index.html` (`d4c67cc9…6ee9`), `styles.css`
  (`3137faa7…b9c89`), `src/core.js` (`a0833992…268f6`), `src/main.js`
  (`cf613818…9d069`), `src/rs_handoff.js` (`8d699169…428f`),
  `src/webkit/fontranges-entry.js` (`94d9b611…270d`),
  `src/native/boot.original.js` (`fbeeded6…f08d`), `src/poc/payload.js`
  (`a3908f32…1de5`), and `src/webkit/arw.js` (`22430ff5…beff`).
- Plaintext scan of the built ELF found no `breadjs.github.io`,
  `raw.githubusercontent.com`, `/beacon/`, or `sendBeacon` strings. Embedded
  page assets are compressed, so this is a plaintext check only; the staged
  wrapper source files were also scanned for those strings and are clean.
- Build verification: `tests/rs_jb_autoloader/run_tests.sh` passes and checks
  the live build's staged hashes and ELF sidecar hash (26 tests pass).

Rebuild after any wrapper change (the build reads `../el_nino` at build time):

```sh
cd xom/jailbreak-1442/autoloader
# once, if the SDK has no libmicrohttpd.a:
PYTHON=python3.11 tools/build_microhttpd.sh
# every build (reads ../el_nino and writes under retail-stack/build/):
PYTHON=python3.11 tools/build_installer.sh
```

Output directory also contains `.sha256`, `frontend-staged-sha256.txt`, `build.log`,
`build-info.txt`, and the staged worktree under `src/`.
No console installation, AppCache verification, or offline tile test is claimed
here.
