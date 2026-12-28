# rs-modbrowser

Host-side mod catalog validator and installer for the mod browser. It runs on
the computer only, uses the Python 3.11 standard library, and never executes
downloaded mod code.

It reads one strict JSON catalog, downloads each listed file over HTTPS from
an allowlisted origin, follows redirects only to allowlisted HTTPS origins,
checks the exact size and SHA-256, runs the offline format check, and installs
atomically into a local staging folder. Every catalog entry has a route; no
mod kind is unsupported.

## Files

| Path | Purpose |
| --- | --- |
| `rs-modbrowser` | CLI entry point: `validate`, `list`, `install`, `mailbox`. |
| `modbrowser.py` | Catalog parser, HTTPS downloader, verifier, installer, mailbox consumer. |
| `rs-modbrowser-remote` | CLI entry point for remote source browse/collect/import. |
| `remote.py` | HTTPS-only Nexus, GitHub topic and catalog feed browser. |
| `sources.example.json` | Example remote source config (`rs-modbrowser-sources/1`). |
| `catalog.example.json` | Valid example catalog with all five kinds. |
| `run_tests.sh` | Runs the unittest suite. |
| `tests/test_modbrowser.py` | Unit tests with a local HTTPS test server. |
| `tests/fixtures/` | Test-only self-signed certificate and key. |

## Catalog format (`rs-modbrowser-catalog/2`)

```json
{
  "schema": "rs-modbrowser-catalog/2",
  "allowed_origins": ["https://example.com"],
  "limits": {
    "max_download_bytes": 536870912,
    "max_package_bytes": 4294967296,
    "timeout_seconds": 60,
    "max_entries": 64
  },
  "mods": [
    {
      "id": "demo_vimod",
      "name": "Demo PC Mod",
      "version": "1.0.0",
      "author": "Example Author",
      "summary": "Example PC mod archive.",
      "kind": "vimod",
      "runtime": "vimodloader",
      "url": "https://example.com/mods/demo_vimod.zip",
      "size": 2048,
      "sha256": "0000000000000000000000000000000000000000000000000000000000000000"
    },
    {
      "id": "demo_vehicle_pack",
      "name": "Demo Vehicle Pack",
      "version": "1.0.0-wip",
      "author": "Example Author",
      "summary": "Example multi-file vehicle pack.",
      "kind": "vehicle_pack",
      "runtime": "vimodloader",
      "files": [
        {
          "name": "Real Vehicles Pack/levels.o6tail.part1",
          "url": "https://example.com/mods/levels.o6tail.part1",
          "size": 268435456,
          "sha256": "1111111111111111111111111111111111111111111111111111111111111111"
        }
      ]
    }
  ]
}
```

### Kinds and install layout

| `kind` | Input | Validation | Install path |
| --- | --- | --- | --- |
| `decl` | one JSON file | `rs-declvalidate` | `<target>/<id>.json` |
| `pcm` | one `.pcm` file | `rs-pcmod verify` | `<target>/<id>.pcm` |
| `rsmod` | one `.rsmod` file | `rs-modvalidate --allow-unsigned` | `<target>/<id>.rsmod` |
| `vimod` | one `.zip` archive | ZIP end record and central directory (`zipfile`, no extraction) | `<target>/<id>/<id>.zip` |
| `vehicle_pack` | one or more files in `files[]` | exact size and SHA-256 for every file | `<target>/<id>/<relative name>` |

- `decl`, `pcm`, `rsmod` and `vimod` entries need `url`, `size` and `sha256`.
- `vehicle_pack` entries need `files`, an array of 1..64 objects with only
  `name`, `url`, `size` and `sha256`. `name` must be a safe relative path:
  no leading or trailing `/`, no `\`, no `:`, no empty/`.`/`..` component, no
  trailing space or dot, no reserved Windows device name, no duplicate name
  (compared case-insensitively), and no file name that conflicts with a
  directory prefix of another file. Relative names are preserved exactly
  (for example `Real Vehicles Pack/levels.o6tail.part1`).
- `vehicle_pack` files are not extracted and no file in any kind is run.
  VIModLoader reads the raw vehicle pack files and converts the models on the
  console.
- `vimod` archives are staged as-is for the VIModLoader backend. Upload the
  verified zip through the VIModLoader mods page, or extract it on the host
  and copy the mod's files to `/data/GTAVI-MODS` as its README describes.

### Entry fields

All entries need `id`, `name`, `version`, `author`, `summary` and `kind`.
Optional fields are `runtime` (for example `vimodloader` or `rs-loader`),
`requires` (up to 8 short requirement tokens such as `vise`), `source_page`
and `signature`.

Rules enforced by `validate`:

- UTF-8 JSON object, at most 512 KiB, duplicate keys and `NaN`/`Infinity`
  rejected, unknown fields rejected everywhere.
- `allowed_origins`: 1..16 HTTPS origins with no path, query, userinfo or
  duplicate. A trailing `/` and port `443` normalize away. Include download
  redirect hosts here too (for example `https://release-assets.githubusercontent.com`
  and `https://lucia.st` for the releases in `catalog/mods.json`).
- `limits`: `max_download_bytes` (1..4 GiB = 4294967296), optional
  `max_package_bytes` (1..4 GiB, default 4294967296), `timeout_seconds`
  (1..300), and optional `max_entries` (1..256, default 64). Each individual
  file can be up to `max_download_bytes`. One entry's total size (the single
  file, or the sum of `files[]`) must be at most `max_package_bytes`.
- `id` is 2..32 lowercase letters, digits, `.`, `_` or `-`, starts with a
  letter or digit, is not a reserved device name, and is unique.
- `runtime` and `requires` tokens are 1..32 lowercase letters, digits, `.`,
  `_` or `-`, starting with a letter or digit. Requirement tokens are unique.
- Every `url` must be HTTPS, have no userinfo or fragment, and its origin must
  be in `allowed_origins`. `size` is a positive integer within the limits.
  `sha256` is 64 lowercase hex digits. `source_page` is HTTPS and
  informational only.
- `signature`, when present, is 128 lowercase hex digits. This version checks
  the catalog field format only; it does not verify a detached signature
  because the catalog has no pinned public-key field. Trust comes from the
  catalog itself and its pinned SHA-256 values.

## Commands

```sh
# Check one catalog
./tools/modbrowser/rs-modbrowser validate catalog.json

# List entries, optionally with installed state for a local staging folder
./tools/modbrowser/rs-modbrowser list catalog.json
./tools/modbrowser/rs-modbrowser list catalog.json --target ./staging

# Download, verify, validate and install one mod
./tools/modbrowser/rs-modbrowser install catalog.json demo_trainer --target ./staging
./tools/modbrowser/rs-modbrowser install catalog.json demo_vehicle_pack --target ./staging

# Install every pending loader mailbox request (<id>.stage) and remove markers
./tools/modbrowser/rs-modbrowser mailbox catalog.json \
  --mailbox /path/to/console/data/rs/mailbox --target ./staging
```

Add `--json` to `validate`, `list`, `install` or `mailbox` for one JSON
object. Errors use `error CODE: message` on stderr, or
`{"ok":false,"error":{"code":...,"message":...}}` on stdout with `--json`.

Exit codes: `0` success, `1` usage error, `2` catalog, download or validation
failure, `4` local file I/O failure. `mailbox` accepts only regular
`<id>.stage` files containing `action=stage\nid=<id>\n`, ignores other files,
and removes a marker only after its install succeeds. Remote browsing is in
[`docs/REMOTE-MOD-SOURCES.md`](../../docs/REMOTE-MOD-SOURCES.md).

`list` includes `id`, `name`, `version`, `author`, `summary`, `kind`, total
`size`, `runtime`, `requires`, `signature`, `source_page`, `filename`,
`url`/`sha256` for single-file kinds or `files[]` for `vehicle_pack`, and
`installed` when `--target` is given. `install --json` reports `ok`, `id`,
`kind`, `path`, total `size`, `sha256` (single-file kinds), `runtime`,
`files` count and `validated_with`.

## Install behavior

1. Re-validate the catalog and find the requested id.
2. Create a hidden temporary folder inside the target folder.
3. Single-file kinds download into the temporary folder using the real base
   name (for example `<id>.json`), so validators that inspect the base name
   work correctly. `vimod` downloads into `<temp>/<id>.zip`.
4. `vehicle_pack` creates the safe relative folders inside the temporary
   folder and downloads each file into its final relative name.
5. Download with `urllib` using a fresh TLS context, environment proxies
   disabled, and an opener that rejects HTTP 300/301/302/303/307/308
   redirects: only HTTPS redirects to an origin in `allowed_origins`, at most
   5 hops with a repeat limit of 2. Non-HTTPS or non-allowlisted targets fail
   before a connection is made. Read at most the file size; reject a missing
   or mismatched `Content-Length`, an over-size body, timeout, or wrong final
   origin.
6. Check exact byte size and SHA-256 for every file.
7. Run the offline check:
   - `decl`: `tools/rsmod/rs-declvalidate <temp>/<id>.json`
   - `pcm`: `tools/pcmod/rs-pcmod verify <temp>/<id>.pcm`
   - `rsmod`: `tools/rsmod/rs-modvalidate --allow-unsigned <temp>/<id>.rsmod`
     (structure check; signature policy is not enforced here)
   - `vimod`: open the zip with `zipfile` and read its central directory
     (no extraction); `validated_with` is `zip-central-directory`.
   - `vehicle_pack`: each file was already checked by size and SHA-256;
     `validated_with` is `size+sha256`.
8. Publish:
   - Single-file kinds use `os.replace` after `chmod 0644` and remove the
     temporary folder. The installed path is `<target>/<id>.<ext>`.
   - Directory kinds (`vimod` and `vehicle_pack`) set file modes to `0644`
     and rename the temporary folder into `<target>/<id>`. If that path
     already exists, it is first moved to a hidden backup; the new folder is
     then renamed into place, and the old folder is removed. If publishing
     fails, the old folder is restored. The target is untouched when any
     download or check fails, and temporary folders are removed.

Installed-state checks used by `list --target` verify the exact file, size
and SHA-256 for single-file kinds, `<target>/<id>/<id>.zip` for `vimod`, and
every relative file under `<target>/<id>/` for `vehicle_pack`. Symlinked
installed paths are not accepted.

## Tests

```sh
./tools/modbrowser/run_tests.sh
```

The tests start a local HTTPS server with the test-only self-signed
certificate, generate a valid `rs-pcmod/1` fixture and zip/multi-file
fixtures, and cover strict catalog validation (all kinds, limits, tokens,
path traversal, duplicates and file-name conflicts), origin rules, allowed
same-origin redirects and rejected non-allowlisted/non-HTTPS redirects,
size/hash checks, oversize and timeout handling,
validator and zip rejection, atomic file and directory replacement, keeping
the previous install on failure, installed-state, mailbox markers and CLI
output. The suite has 41 tests: 25 installer, 14 remote and 2 mailbox. No mod
code is executed.

## Console catalog and mailbox workflow

This tool only stages verified files on the computer. It does not touch the
console, the FTP server, Payload Manager or the menu.

The console loader reads local catalog files in `/data/rs/catalog/` (up to 16
files, 512 KiB each, 32 merged entries), builds one bounded `RsCatalogBlock`,
and lists every kind in **Flan Mod Menu → Mods → Browse mods**. The core has
no file or network I/O. Staging an entry sends a small request through
`SharedBlock`; the resident loader checks the id against the catalog, refuses
safe mode, and writes `/data/rs/mailbox/<id>.stage` atomically. The loader
detects `INSTALLED`/`UPDATE` state from `/data/rs/staged/` and keeps the
offline `/data/rs/mods/*.json` path unchanged.

Host workflow:

1. `rs-modbrowser-remote collect --out catalog/remote.json` browses HTTPS
   sources (Nexus discovery links, GitHub topics with release asset digests,
   strict catalog feeds). Validate with `rs-modbrowser validate`.
2. Copy catalog JSON to `/data/rs/catalog/` on the console with the existing
   LAN/FTP tools.
3. Stage mods in the console browser, then run `rs-modbrowser mailbox` against
   the console mailbox folder to download, verify and stage the requests.
4. Transfer the staged files to the console: `decl` to `/data/rs/mods/`,
   `pcm`/`rsmod` to `/data/rs/staged/`, and `vimod`/`vehicle_pack` to the
   VIModLoader `/data/GTAVI-MODS` layout (see `docs/ALL-MODS-SUPPORT.md`).

No console network code exists. The console browser, catalog loader and
mailbox are host-tested, not yet tested on a console.
