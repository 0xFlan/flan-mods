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

Real Vehicles Pack is not a `.asi`/`.dll` folder for `rs-pcmod` and is not
marked unsupported. It is a `vehicle_pack` catalog entry with runtime
`vimodloader`.

- Host listing: `catalog/mods.json` has all three release files with exact
  sizes and SHA-256 values.
- Host staging: on 2026-12-28 `rs-modbrowser install catalog/mods.json
  real-vehicles-pack` downloaded all three files through GitHub's allowlisted
  redirect (3,710,220,096 B total) and verified each size and SHA-256. The
  staged folder had `levels.o6tail.part1`, `levels.o6tail.part2` and
  `pack-extras.zip` raw. The temporary copy was deleted after the check.
- PS5 route: VIModLoader beta 0.34 reads the raw files from
  `/data/GTAVI-MODS/Real Vehicles Pack/` and converts the vehicle models for
  PS5 on the console (no RPF9 rebuild, no game keys). See
  `docs/ALL-MODS-SUPPORT.md`.
- Not tested on this console: it is unreachable. No mod code was executed.

All six entries in `catalog/mods.json` (Kerosene, Homestead, Real Vehicles
Pack, Fight Club VI, SuperGTA and VI Emotes) were also downloaded from their
real release URLs and passed size+hash checks on the host on 2026-12-28.

## Limit

PC mods and vehicle packs use VIModLoader beta 0.34 as the PS5 runtime
backend. Its README lists Kerosene, Homestead, Real Vehicles Pack, Fight Club,
SuperGTA and VI Emotes as tested, but this console has not run it. Our own
`.pcm` route still needs a console loader that links `pcm/runtime` and
`pcm/shim` with real host filesystem and graphics callbacks. Console testing
is blocked because the console is unreachable.
