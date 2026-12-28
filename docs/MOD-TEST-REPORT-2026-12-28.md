# Mod test report

Date: 2026-12-28. Host-only, offline. No mod code was executed, no console
was contacted, and nothing was uploaded or installed on the PS5.

## Inputs

| Mod | Local input | SHA-256 | Release match |
| --- | --- | --- | --- |
| Kerosene | `/tmp/pcmod-realms/kerosene-larp.zip` (12,251,134 B) | `480609eb6048bfa68319c38ed4b0310e8ff0346d68ae27d82520bc67fb3f90bc` | `v0.15.0-alpha` larp asset |
| Homestead | `/tmp/pcmod-realms/homestead.zip` (99,134,086 B) | `10facecc05df94f16dda8bce310265208e295589c8031746fdf85bb034e54ba4` | `v0.5.3` Windows asset |
| Real Vehicles Pack | not present locally | — | `v1.0.0-wip` release is 3,710,220,096 B in four assets |

Both local archives match the upstream `SHA256SUMS.txt` files.

## Kerosene

- Convert: exit 0, `loadable: true`, 1 image, 260/260 imports covered,
  52 files, 0 unknown imports.
- Package SHA-256:
  `f162a5e2586c85014bd84e2f1519b261b877afc3f808e71773e114516d39b50f`.
- `rs-pcmod verify`: ok.
- Host shim mapping (ASan/UBSan, mock PAL, no entry point or TLS callback
  called): 1 image mapped and unmapped, 260 imports bound, no sanitizer
  finding.
- Warnings: `SKIP_INSTALLER: ViceHook.dll`,
  `SKIP_INSTALLER: Kerosene/updater/install.bat`.

## Homestead

- Convert: exit 0, `loadable: true`, 1 image, 237/237 imports covered,
  3464 files, 0 unknown imports.
- Package SHA-256:
  `e4ace7df149d17d6e9b60115e831c9cd6657b1e010224307ada8f1351628f1fb`.
- `rs-pcmod verify`: ok.
- Host shim mapping (ASan/UBSan, mock PAL, no entry point or TLS callback
  called): 1 image mapped and unmapped, 237 imports bound, no sanitizer
  finding.

## Real Vehicles Pack

Not tested: no pack files exist on this machine. The pack is a 3.7 GB Xbox
archive overlay with no licence file; it is not a `.asi`/`.dll` folder for
`rs-pcmod`. The PS5 route needs a retail `01.003.001` archive profile and a
same-size RPF9 repack, as recorded in
`inputs/vehicles-pack-feasibility-2026-12-28.md`. It stays `unsupported` in
the browser catalog.

## Limit

Both converted packages need a console loader that links `pcm/runtime` and
`pcm/shim` with real host filesystem and graphics callbacks. That link does
not exist yet, so neither mod can run in-game. Console testing is blocked
because the console is unreachable.
