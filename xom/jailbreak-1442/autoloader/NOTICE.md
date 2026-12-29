# Notice — offline one-tap tile installer (RS 14.42 fork)

This directory contains GPL-3.0 code and assets from external projects. It
stays separate from the MIT host tools and the MIT-plus-credit Galberik tree.

## ElNino offline autoloader

- Project: `eymenhuda/elnino-autoloader`
- Repository: https://github.com/eymenhuda/elnino-autoloader
- Pinned tag: `elnino-v1.0.7`
- Pinned commit: `fed5eaa54d8d05d6d1c15aa203e8e21173b6a219`
- Author: eymenhuda; based on `itsPLK/ps5-webkit-autoloader`.
- License: GNU General Public License, version 3.0 (`LICENSE` in this tree).
- Modifications: this fork builds the cached El Nino 14.42 interim baseline
  frontend (generic dark terminal, El Nino credit-header lines, major
  milestone logs) from our wrapper tree (`../el_nino`) instead of the upstream
  cached ElNino copy, tightens the
  installer/pointer/HTTP gates to exact PS5 14.42 and enforces the gate
  server-side on action, cache, and app routes, binds the HTTP server to IPv4
  loopback `127.0.0.1`, serializes `/install` with HTTP 409 on concurrent
  requests, adds an app registration marker written only after `install_app()`
  succeeds, bumps the content version to `1.0.7-rs1` for AppCache refresh,
  writes the embedded autoloader safely to both
  `/data/elnino_autoloader/autoload.elf` and `/data/rs/payloads/autoload.elf`,
  writes the `/data/rs/payloads/tile-version` marker only after a successful
  `/install` app install (startup removes any stale marker), requires POST
  plus same-origin action headers for state-changing HTTP routes, removes
  wildcard CORS, pins `SOURCE_DATE_EPOCH` and disables the linker build-id for
  reproducible builds, and adds out-of-tree build scripts. See `VENDOR.md` for
  the exact file record.

## Embedded payload

- `payloads/autoload.elf` is copied unchanged from the pinned autoloader tag.
- Size: 2,961,104 bytes
- SHA-256: `33a76cb08647876d16524e0bae8253b90e507b45f159bb41dd7e894885851529`
- It is `ps5-unified-autoloader` v0.1.8 (commit
  `eb06156424e55d43ee5266e9b16e43984ada46d1`) with embedded original Payload
  Manager v0.6.6 (commit `f4f014e8a6b7cd33cdf552e38c4e236ebde27a3d`), built by
  the pinned autoloader release. Source for those binaries is at
  https://github.com/itsPLK/ps5-unified-autoloader and
  https://github.com/itsPLK/ps5-payload-manager at the pinned commits.
- The embedded autoloader/bundled elfldr assets are GPL-3.0; source is offered
  at the pinned repositories above.

## Shared installer helpers

- Project: `itsPLK/ps5-webkit-remote-loader`
- Repository: https://github.com/itsPLK/ps5-webkit-remote-loader
- Pinned commit: `1d866c4ed99a5207f5368420b5643b41a918ab30` (v0.3.2)
- Subset vendored: `installer/common/` plus build recipe files under
  `third_party/ps5-webkit-remote-loader/`.
- The `installer/common/` helper subset is GPL-3.0; see
  `third_party/ps5-webkit-remote-loader/installer/LICENSE`. The top-level
  `third_party/ps5-webkit-remote-loader/LICENSE` (MIT) is also included for
  the repository record. `inflate.c` / `inflate.h` are Mark Adler's puff
  (zlib-style license notice retained in the files).

## Build dependency (not vendored)

- libmicrohttpd 1.0.1, GNU LGPL-2.1-or-later. It is not copied into this
  source tree. `tools/build_microhttpd.sh` fetches the pinned upstream tarball
  used by `third_party/ps5-webkit-remote-loader/build_deps.sh`, verifies its
  SHA-256, and builds a static library outside the source tree under
  `retail-stack/build/`. **Release blocker for binary redistribution:** the
  installer ELF links this library statically. Before distributing it, provide
  the LGPL-2.1-or-later license text, corresponding library source, and a
  relinking route, or replace/remove the static library. See `VENDOR.md`.

## Source offer

Source for this tree is available from the pinned repositories and commits
above. Keep `LICENSE`, this `NOTICE.md`, `VENDOR.md`, and the license files
under `third_party/` with any redistribution. Do not copy this GPL tree into
the MIT host tools or `chains/fontranges-1442/`.
