# Vendored source record

## Upstream source

- Repository: `https://github.com/BreadJS/elnino`
- Commit: `c8f63be06bd127b2af18460a9482a6ba1ca77199`
- License: GNU General Public License, version 3.0 (`LICENSE`).
- Copy policy: files were copied from the pinned commit. The wrapper patch
  then changed the files listed below. All other files stay byte-identical to
  the pinned commit. Current hashes are in `VENDOR-MANIFEST.sha256`. The
  shipped `elfldr.elf` comes from this pinned El Nino tree; its upstream
  project is `ps5-payload-dev/elfldr` (GPL-3.0-or-later, v0.28 commit
  `8e1af353821ab7147ac0cbe298453135b0b7d350`).

### Included from pinned El Nino tree

- `LICENSE`
- `README.md` (modified: wrapper notice added at the top; upstream text kept)
- `styles.css`
- `index.html`
- `project-logo.png`
- `elfldr.elf`
- `src/core.js`
- `src/main.js`
- `src/userland.js`
- `src/rs_handoff.js` (new wrapper file, not upstream)
- `src/firmware/impl.js`
- `src/firmware/supported.js`
- `src/firmware/offsets/14.00.js`
- `src/firmware/offsets/14.10.js`
- `src/firmware/offsets/14.20.js`
- `src/firmware/offsets/14.22.js`
- `src/firmware/offsets/14.23.js`
- `src/firmware/offsets/14.40.js`
- `src/firmware/offsets/14.42.js`
- `src/firmware/calibration/14.00.js`
- `src/firmware/calibration/14.10.js`
- `src/firmware/calibration/14.20.js`
- `src/firmware/calibration/14.22.js`
- `src/firmware/calibration/14.23.js`
- `src/firmware/calibration/14.40.js`
- `src/firmware/calibration/14.42.js`
- `src/native/arena.js`
- `src/native/boot.fast.js`
- `src/native/boot.original.js`
- `src/native/call.js`
- `src/native/rop.js`
- `src/poc/payload.js`
- `src/webkit/arw.js`
- `src/webkit/fontranges-entry.js`
- `payloads/pldmgr_v0.6.6.elf`

### Excluded from pinned El Nino tree

- `.git/`
- `certs/localhost.pem` (contains a private key)
- `docs/evidence/` (screenshots and evidence, not runtime)
- `start.sh` (developer host helper)
- `tools/host.js` (developer host helper)
- `src/native/boot.js` (duplicate of `boot.original.js`; the page loads
  `boot.fast.js` by default and `boot.original.js` for `?full=1`/`?debug=1`)
- Clone metadata and any temporary files

## Extracted / additional payload assets

| File | Source | Size | SHA-256 |
| --- | --- | ---: | --- |
| `elfldr.elf` | El Nino pinned commit `c8f63be…`; upstream `ps5-payload-dev/elfldr` v0.28 commit `8e1af353821ab7147ac0cbe298453135b0b7d350` (GPL-3.0-or-later) | 394,480 | `64f883bd4270f5d265df0761913db550dbe9e8910169e2e637033ed954bebea5` |
| `payloads/pldmgr_v0.6.6.elf` | El Nino pinned commit `c8f63be…` | 2,845,144 | `a8034055d6f9beaf4dffa4601d6505172579ab0c5f16874966f3bae89efce39f` |
| `payloads/autoload.elf` | eymenhuda/elnino-autoloader tag `elnino-v1.0.7`, commit `fed5eaa54d8d05d6d1c15aa203e8e21173b6a219`, path `payloads/autoload.elf` | 2,961,104 | `33a76cb08647876d16524e0bae8253b90e507b45f159bb41dd7e894885851529` |

`payloads/autoload.elf` was fetched from the pinned eymenhuda tag at
`payloads/autoload.elf`, then copied unchanged. Its size and SHA-256 match the
local notes for the asset embedded in `eymenhuda-elninoautoloader-v1.0.7.elf`
(`43b17b3bb177713469310ce7c7891b03273a78bf4c33eb5971d2440b1b028e81`).
No private key or certificate is included in this vendored tree.

## Wrapper modifications (GPL-3.0)

These changes adapt the upstream page for the owned PS5 14.42 build. They do
not change exploit offsets, calibration data, kernel stages, or retry logic.

| File | Change | Current SHA-256 |
| --- | --- | --- |
| `index.html` | Remove the GitHub Pages script fallback. Load only local `src/rs_handoff.js` then `src/main.js`. Remove `?v=` query strings so script URLs match AppCache keys. Update title and credits line. Add one `#rs-result` row. | `2bd6e9bdf7e95e0eaab3f49b9e537f7aaae13bc3c3affe0d73c8477e2e3c9d82` |
| `styles.css` | Add compact `.rs-result` styling, including the `[hidden]` rule. | `44da73436182e76d17b51d0cb677eca6bd97171cf28f335d2827672b0beedc97` |
| `src/main.js` | Gate on exact PS5 14.42 token. Validate `?pmurl=` before chain work. Remove `?v=` script cache-busting for AppCache. Replace the fixed 3 s remote pldmgr block with `RSHandoff`. Record timings. Render one failure row on gate/chain/handoff errors and uncaught errors. Set `Failed` status and hide the success banner on failures. Use non-restart `logger.info` for firmware-gate and bad-`pmurl` failures. Stop after chain failure. | `643423a8e44174de9f2589854d9eb80d41b1ad8df994ca5c13f5eca60f692a9d` |
| `src/rs_handoff.js` | New file. Default local URI `file:/data/rs/payloads/autoload.elf`. Optional validated `?pmurl=` and `?plddelay=`. Reject malformed file URIs such as `file:////` and empty or extra-slash forms. HTTP probe of elfldr `:9021` with bounded timeout; bind native `Window.fetch` to its window receiver. On probe timeout, fall back to one top-level navigation after a short bounded delay (500 ms default; HTTPS uses 1000 ms default and honors `?plddelay=`; other non-HTTP pages use a fixed 1000 ms). Preserve literal `+` in `pmurl`. Top-level navigation only. One compact result row; do not overwrite it from uncaught handlers. | `8d699169e2ae7040c2dc8c8f9fd1a4c505c35e29807fd8264863d3b42e5e428f` |
| `src/webkit/arw.js` | Remove network telemetry: `PROBE_SEND`, beacon ring arrays, URL build, `navigator.sendBeacon`, and flush send loop. Keep `screen_step` UI mirror, checkpoint storage, verdict flow, and a no-op `flush_beacons()`. | `22430ff58024b716789b0dffc691e2be642f3ebe63ba6af93816cff81498beff` |
| `src/core.js` | Step mirror text update. Make `version.init()` return `false` for unknown user agents instead of throwing, so the gate handles unsupported user agents without a restart notice. Exact PS5 14.42 parsing is unchanged. | `db4e5ef6ed537aed39f6ec32b49233271770a58f6ba3b97b92d9d25ece12b274` |
| `src/native/boot.fast.js` | Comment-only update that removed stale telemetry wording. No chain logic change. | `6f23b53caf22e071de7c568ed672fdaaea3412a98c7297454946ef1bbd2087e0` |
| `src/native/boot.original.js` | Remove the `?v=` query from the `src/poc/payload.js` script URL so the optional debug path matches AppCache keys. No chain logic change. | `fbeeded605a784fe4248df2f4bcd83d29fcc744cd4e252fadcf62e5032cdf08d` |
| `README.md` | Add a short wrapper notice at the top. Keep the upstream instructions and firmware table below as upstream text. | `da9e5a927286a14395539e1e7a2f8699f90e503d9a19402d601d9e8cb23031c3` |
| `src/webkit/fontranges-entry.js` | Remove the dead absolute-root `new Worker('/hb.js')` request. No chain logic change. | `22fc10a0e83dc0ae3903c0c178d449b7affb7917f8e13d26e8a42c8737dc3f8f` |

Unchanged chain files include
`src/poc/payload.js`, `src/native/call.js`, `src/native/rop.js`,
`src/native/arena.js`, `src/userland.js`, all firmware offsets and
calibrations, and `src/firmware/impl.js` / `supported.js`.

## Source offer

Source for this tree is available from the pinned upstream repositories
above and this local tree. The full GPL-3.0 license text is in `LICENSE`.
`elfldr` source is offered at `https://github.com/ps5-payload-dev/elfldr`
(pinned v0.28 commit `8e1af353821ab7147ac0cbe298453135b0b7d350`, GPL-3.0-or-later)
and the pinned El Nino tree. Keep `LICENSE`, `NOTICE.md`, `VENDOR.md`, and this
source offer with any redistribution. Do not copy this GPL tree into MIT host
tools or `chains/fontranges-1442/`.
