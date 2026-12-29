# Notice — vendored El Nino 14.42 engine

This directory contains GPL-3.0 code and payload assets from third-party
projects. It is kept separate from MIT-licensed host tools and the MIT-plus-
credit Galberik tree.

## El Nino

- Project: BreadJS/elnino
- Repository: https://github.com/BreadJS/elnino
- Pinned commit: `c8f63be06bd127b2af18460a9482a6ba1ca77199`
- Authors: BreadJS, Ascend, GK1899
- License: GNU General Public License, version 3.0 (`LICENSE` in this
  directory)
- Modifications: this build modifies the upstream wrapper. It removes the
  remote script fallback and remote default pldmgr URL, removes `?v=` script
  query strings so the cached page matches AppCache keys, adds the local
  `file:/data/rs/payloads/autoload.elf` handoff, exact 14.42 gate, early
  `?pmurl=` validation, and HTTP probe fallback navigation, adds one result
  row, and removes browser network telemetry. The wrapper UI identifies this
  build as the El Nino 14.42 Full Jailbreak interim baseline (simple dark
  baseline terminal, El Nino credit header and component credit line first,
  major milestone logs, and Payload Manager/offline-tile completion copy). It
  also adds a wrapper notice to the vendored upstream `README.md`. See
  `VENDOR.md` for the exact changed files and hashes. These changes are not
  endorsed by the upstream authors.

## Offline autoloader asset

- Project: eymenhuda/elnino-autoloader
- Repository: https://github.com/eymenhuda/elnino-autoloader
- Pinned tag: `elnino-v1.0.7`
- Pinned commit: `fed5eaa54d8d05d6d1c15aa203e8e21173b6a219`
- License: GPL-3.0
- Asset: `payloads/autoload.elf` from that pinned tree. It is the unified
  autoloader v0.1.8 plus the embedded Payload Manager v0.6.6 used by the
  proven one-tap chain. Its SHA-256 matches the asset embedded in the
  eymenhuda-elninoautoloader v1.0.7 installer on this machine.
- The asset is staged unchanged as `payloads/autoload.elf`.

## Payload Manager

- `payloads/pldmgr_v0.6.6.elf` is copied from the pinned El Nino tree.
- Upstream Payload Manager project: https://github.com/itsPLK/ps5-payload-manager
- License: GPL-3.0.

## elfldr

- Upstream project: `ps5-payload-dev/elfldr`
- Repository: https://github.com/ps5-payload-dev/elfldr
- Upstream v0.28 commit: `8e1af353821ab7147ac0cbe298453135b0b7d350`
- License: GNU General Public License, version 3.0 or later (GPL-3.0-or-later)
- Shipped binary: `elfldr.elf` is the El Nino-pinned binary from commit
  `c8f63be06bd127b2af18460a9482a6ba1ca77199` (394,480 bytes, SHA-256
  `64f883bd4270f5d265df0761913db550dbe9e8910169e2e637033ed954bebea5`).
  The upstream source is the `ps5-payload-dev/elfldr` repository above; the
  pinned El Nino tree carries the integrated copy/patches.

## Source offer

Source for the upstream code is available from the pinned repositories
above. Modified wrapper source is in this directory, with changes recorded
in `VENDOR.md`. The full GPL-3.0 license text is in `LICENSE`. `elfldr`
source is offered under GPL-3.0-or-later at its upstream repository above and
in the pinned El Nino tree. If this tree is redistributed, keep `LICENSE`,
this `NOTICE.md`, `VENDOR.md`, and the source offer with it. These
obligations cover the modified wrapper, `elfldr`, and all GPL payloads in
this tree.
