# All-mod support on retail PS5

Date: 2026-12-28. Status: browser, catalog, mailbox and background host FTP
worker built; Fight Club VI and Real Vehicles Pack installed on the console by
the worker. VIModLoader runtime testing with the game still has its own
safety gate.

## Decision

No mod in the browser is marked unsupported. Every mod gets a runtime route:

| Mod kind | Runtime route | How it runs on PS5 01.003.001 / FW 14.42 |
| --- | --- | --- |
| `decl` (JSON) | `rs-loader` (ours) | Loader reads `/data/rs/mods/<id>.json`. Works in the current loader path. |
| `pcm` (converted ASI/DLL) | `rs-loader` (ours) | Host `rs-pcmod` conversion and shim tests pass; console linker work is still needed. |
| `rsmod` (our Luau package) | `rs-loader` (ours) | Offline validator; console Luau/VISE runtime is still needed. |
| `vimod` (PC mod zip: `.asi`/`.dll`, Luau/VISE, trainers, Fight Club, SuperGTA, VI Emotes) | `vimodloader` (VIModLoader beta 0.34) | VIModLoader supplies the injected Windows/ViceHook/VISE layer and runs the original `.asi`/`.dll` files. Luau mods also need VISE (`vise-luau.asi`). |
| `vehicle_pack` (Real Vehicles Pack and OpenSix-style packs) | `vimodloader` (VIModLoader beta 0.34) | VIModLoader reads the raw pack files and converts the vehicle models for PS5 on the console. No RPF9 rebuild and no game keys are needed. |

VIModLoader is third-party GPL-3.0 software, not our code. It is the only
public loader that documents working PS5 01.003.001 / FW 14.42 support for
Kerosene, Homestead, Fight Club VI, SuperGTA, VI Emotes and Real Vehicles
Pack. Our project pins it as the PC-mod backend and keeps our own loader for
declarative/RS mods.

## Real Vehicles Pack: how it works

The pack is a 3.7 GB Xbox OpenSix overlay (`levels.o6tail.part1`,
`levels.o6tail.part2`, `pack-extras.zip`). VIModLoader does not mount it as an
Xbox archive. With the game closed it:

1. Reads the `opensix-lite.txt` manifest inside `pack-extras.zip` and finds
   model entries (`type 3`).
2. Rebuilds each model body from the `.o6tail` parts (stored or zlib chunks),
   rescans chunk marks to handle the different base archive, and rebuilds the
   PS5 meshlet and cage layouts.
3. Writes each converted model as `<name>.pft` (RSC8) under
   `/data/viceport/convertidos/<fingerprint>/` and lists it in
   `/data/viceport/sueltos.txt`.
4. At runtime the injected layer swaps the stock resource stream for the
   loose `.pft` file by resource name. It refuses PC resources that still
   carry unconverted meshes or textures.

The loader's README reports 534 models converted in about 70 seconds, with
the game closed. It needs about 1 GiB free beyond the conversion data. Do not
join the `.part` files and do not extract `pack-extras.zip`: put them in a
folder raw. VIModLoader converts once and caches by content fingerprint.

This route does not decrypt game archives or need keys. It also does not give
generic RPF9 archive support: it is the tested conversion path for this pack
format.

## Catalog and host installer

`catalog/mods.json` is the real listing, schema `rs-modbrowser-catalog/2`,
with first-party release URLs and SHA-256 values:

| Entry | Kind | Version | Asset | Tested version note |
| --- | --- | --- | --- | --- |
| Kerosene | `vimod` | 0.15.0-alpha | `Kerosene-0.15.0-alpha-victory-darner.zip`, 11,064,710 B | VIModLoader lists 0.14.5-alpha; 0.15.0-alpha is untested by its author. MIT. |
| Homestead | `vimod` | 0.5.3 | `Homestead-0.5.3.zip`, 99,134,086 B | VIModLoader lists 0.3.1; 0.5.3 is untested by its author. Link-only licence: first-party release only. |
| Real Vehicles Pack | `vehicle_pack` | 1.0.0-wip | 3 files, 3,710,220,096 B | VIModLoader lists 1.0.0-wip. No licence file and third-party models. |
| Fight Club VI | `vimod` | 0.6.0-beta | `FightClub-VI-0.6.0-beta.zip`, 5,879,230 B | VIModLoader lists 0.3.13-beta. No licence file found. |
| SuperGTA | `vimod`, needs `vise` | 1.2.13 | `SuperGTA-v1.2.13-by-DannyMZ-without-VISE.zip`, 12,089,200 B | VIModLoader lists 1.2.11. No licence file found. |
| VI Emotes | `vimod`, needs `vise` | 1.2.1 | `VI-Emotes-v1.2.1.zip`, 547,231,898 B | VIModLoader lists 1.2.1. |

Allowed origins include the two download redirect hosts
(`release-assets.githubusercontent.com` and `lucia.st`). The installer
follows redirects only to allowlisted HTTPS origins, with a hop limit, then
checks exact size and SHA-256 for every file.

Host verification on 2026-12-28: `rs-modbrowser install` downloaded all six
catalog entries from their real release URLs into a temporary staging folder,
including the full 3,710,220,096-byte Real Vehicles Pack. Every file matched
its catalog size and SHA-256; the five `vimod` zips passed the ZIP
central-directory check, and Real Vehicles Pack landed as three raw files
under `real-vehicles-pack/Real Vehicles Pack/`. The temporary files were
then deleted. No mod code was executed.

Use the host tool:

```sh
python3.11 tools/modbrowser/rs-modbrowser validate catalog/mods.json
python3.11 tools/modbrowser/rs-modbrowser install catalog/mods.json real-vehicles-pack --target ./staging
python3.11 tools/modbrowser/rs-modbrowser list catalog/mods.json --target ./staging

# Background worker for the console browser: installs mailbox requests over FTP
python3.11 tools/modbrowser/rs-modbrowser watch catalog/mods.json \
  --host 192.168.4.103 --target ./staging --interval 2
```

The worker installs confirmed files directly on the console:

- `decl`: `/data/rs/mods/<id>.json`
- `pcm` / `rsmod`: `/data/rs/staged/<id>.pcm` or `.rsmod`
- `vimod`: selected VIModLoader files under `/data/GTAVI-MODS` (Kerosene
  strips `mods/`; Homestead copies `homestead.dll` and `Homestead/`; SuperGTA
  copies `mods/` and `packages/` under `SuperGTA/`; VI Emotes copies
  `plugins/` and `scripts/` under `VI-Emotes/`; Fight Club picks the nested
  VODKA zip and copies `fight_club.dll` and `FightClub/`; generic zips keep
  their top-level payload or `MODS/` files)
- `vehicle_pack`: raw files under `/data/GTAVI-MODS/<catalog file name>`
  (for example `Real Vehicles Pack/levels.o6tail.part1`)

After all uploads succeed, the worker writes
`/data/rs/staged/<id>.installed` and reads it back, then removes
`/data/rs/mailbox/<id>.stage`. A failure keeps the marker for retry. The
loader sees the stamp as `INSTALLED` (or `UPDATE` for a version mismatch) and
refreshes the open browser about once per second.

Install layout under `--target`:

- `vimod`: `<id>/<id>.zip`, checked as a valid ZIP central directory. Upload
  it through VIModLoader's mods page, or extract it on the host and copy the
  mod files to `/data/GTAVI-MODS` as its README describes.
- `vehicle_pack`: `<id>/Real Vehicles Pack/levels.o6tail.part1`, `.part2`,
  `pack-extras.zip`; copy the folder to `/data/GTAVI-MODS/` raw.
- `decl`, `pcm`, `rsmod`: `<id>.<ext>` flat files for the `rs-loader` path.

VISE for SuperGTA and VI Emotes: download VISE Runner Bundle 1.2.0 from
<https://github.com/letilav0/VISE/releases/tag/v1.2.0> and copy only
`plugins/vise-luau.asi` to `/data/GTAVI-MODS/VISE/plugins/vise-luau.asi`
(VIModLoader's README lists VISE 1.1.0 as tested).

## VIModLoader pin

- Source: <https://github.com/flashierpeak/VIModLoader>
- Tag: `beta-0.34`, commit `fbcca2b8a3139480bf55bd9958407a8651ca60a1`
- Asset: `VImodloader-beta-0.34.elf`, 4,572,416 bytes,
  SHA-256 `e948602097457f4ec28e6c4441d1a21c15420f08d686d206eda8ceced46df7a7`
- Licence: GPL-3.0. The release also ships `LICENSE`, `THIRD-PARTY.md` and
  `OFL.txt`. Keep them with the ELF.
- Delivery: ELF loader on port 9021. Do not commit the ELF to this repo.
- The loader README says: with the game closed, copy mods to
  `/data/GTAVI-MODS` (or `GTAVI-MODS/` on a USB root), send the ELF, wait
  for "Mods ready. You can open the game now." if a vehicle pack is present,
  then open the game. Do not go online with mods.

## Console safety gate

VIModLoader's own README warns of crashes and kernel panic, mostly when the
loader is sent, and says to back up saves first. Our hard rule is no kernel
panic. Therefore:

1. The background FTP worker installs mod files only. It does not send the
   VIModLoader ELF or start the game.
2. Catalog, mailbox and Fight Club VI + Real Vehicles Pack file install are
   tested on the console. VIModLoader runtime behavior with a mod still needs
   the safety gate below.
3. Before any VIModLoader runtime test: back up story saves, close GTA VI, use
   a fresh boot, test one small `vimod` (Kerosene) first, and keep Real
   Vehicles Pack for a separate step with at least 1 GiB free. Any crash or
   panic is NO-GO.

## Remaining gaps

- Arbitrary archive/RPF9 replacement mods (not Real Vehicles Pack) still
  have no public PS5 loader. They need our own archive overlay work and the
  retail key snapshot from `rs_keyprobe`/`rs_keydump`. The browser has no
  catalog kind for them yet because no working runtime exists.
- The `pcm` and `rsmod` routes need console runtime work. PC mods listed as
  `vimod` and `vehicle_pack` use VIModLoader today.
- The console full-screen browser, loader catalog block, mailbox and
  background FTP worker are implemented. The browser, catalog, mailbox and
  Fight Club VI + Real Vehicles Pack file installs work on the console; the
  live `QUEUED` -> `INSTALLED` refresh needs the updated payload to be
  relaunched. The host
  mock and console renderer both list all five kinds; staging writes
  `/data/rs/mailbox/<id>.stage` for the host worker to consume.
- The console has no network downloader; downloads and remote browsing are
  host-side via `rs-modbrowser watch` and `rs-modbrowser-remote`
  (`docs/REMOTE-MOD-SOURCES.md`).
