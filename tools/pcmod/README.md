# rs-pcmod — PC mod converter for GTA VI on PS5

`rs-pcmod` is the host-side converter of RetailStack. It reads a PC mod folder
for GTA VI (Windows x64 `.asi` / `.dll` modules and their data files) and
writes one deterministic package in our own `rs-pcmod/1` format (`.pcm`).

The converter never runs mod code. It parses, checks, flattens and packs
files on the computer. The runtime side of the format is a separate C++17
core in [`pcm/runtime/`](../../pcm/runtime/README.md); it is host-tested only
in this phase and is not linked into the console loader yet.

**Status:** host converter implemented and tested offline. No part of the
converter or runtime has been run on a console or in the game.

## Requirements

- Python 3.11 or newer. Standard library only.
- No build step and no network access.

## Quick start

Run the tool from the project root (or use the path to the launcher):

```sh
# Show what is in a mod folder, a PE file, or an existing package
python3.11 tools/pcmod/rs-pcmod inspect ./MyMod

# Convert a mod folder to one package
python3.11 tools/pcmod/rs-pcmod convert ./MyMod --out ./out/mymod.pcm \
    --id mymod --name "My Mod"

# Fail without writing a package if any image has compatibility gaps
python3.11 tools/pcmod/rs-pcmod convert ./MyMod --out ./out/mymod.pcm --strict

# Machine-readable output
python3.11 tools/pcmod/rs-pcmod convert ./MyMod --out ./out/mymod.pcm --json

# Check a package (header, manifest, blob hashes)
python3.11 tools/pcmod/rs-pcmod verify ./out/mymod.pcm

# Show the compatibility report for a package
python3.11 tools/pcmod/rs-pcmod report ./out/mymod.pcm

# Host-only preflight plan for a mod folder, a local copy of the VIModLoader
# layout, or a .pcm package (no console, network or mod code)
python3.11 tools/pcmod/rs-pcmod plan ./MyMod --json
python3.11 tools/pcmod/rs-pcmod plan ./GTAVI-MODS --layout library --out plan.json
```

Commands:

```
rs-pcmod inspect PATH [--json]
rs-pcmod convert MOD_DIR --out FILE.pcm [--id ID] [--name NAME] [--strict] [--force] [--json]
rs-pcmod verify FILE.pcm [--json]
rs-pcmod report FILE.pcm [--json]
rs-pcmod plan PATH [--json] [--out FILE] [--force] [--layout auto|mod|library]
```

- `--id` must match `^[a-z0-9][a-z0-9_.-]{1,31}$`. The default comes from the
  output file name.
- `--name` is the display name, 1..64 UTF-8 bytes. The default is the id.
  Invalid ids or names (including invalid UTF-8) fail with `USAGE`.
- `--strict` refuses the conversion (`NOT_LOADABLE`, exit code 2) and writes
  no package when any image is not loadable.
- `--force` allows overwriting an existing output file. Without it,
  `convert` refuses with `OUTPUT_EXISTS`.
- `--json` prints one JSON object to stdout and no human text.
- On error the tool prints `error <CODE>: <message>` to stderr. With `--json`
  the error is a JSON object `{"ok": false, "error": {"code": ..., "message": ...}}`.

Exit codes (from [`docs/contracts/RS-PCMOD.md`](../../docs/contracts/RS-PCMOD.md)):

| Code | Meaning |
| --- | --- |
| `0` | Success. For `convert`: package written and every image is loadable. |
| `1` | Usage error (bad command line). |
| `2` | Invalid input or package, structural conversion failure, or a strict gap. No package is written. |
| `3` | Package written with gaps (non-strict `convert`), or a plan was built but at least one mod is blocked. |
| `4` | I/O error (cannot read input or cannot write output). |

`convert` writes to a temporary file in the output folder and renames it on
success. A failed conversion leaves no partial package.

### Preflight plan (`plan`)

`rs-pcmod plan` is a host-only check. It has no console, FTP, host or port
options. It accepts one mod folder, one `.pcm` package, or a local folder tree
in the `/data/GTAVI-MODS` layout, and writes a deterministic `rs-pcmod-plan/1`
JSON plan. It never runs mod code and writes only the optional `--out` file.

- Top-level symlink inputs are refused (`INPUT_PATH`). Symlinks inside a mod
  folder are skipped with a warning.
- `.pcm` inputs are read in streaming mode: only the 80-byte header and the
  bounded manifest are loaded. The header and manifest CRC-32/SHA-256, strict
  manifest schema and canonical blob layout are checked; the whole-file
  `package_sha256` and every image/file blob SHA-256 are computed in 1 MiB
  chunks without loading blob bytes into memory. A corrupt blob hash produces
  a blocked plan with blocker `BAD_BLOB_HASH` and exit 3. A package larger than
  8 GiB is refused with `BAD_LIMIT` before reading.
- `--layout auto` treats a directory as one mod unless it has clear
  VIModLoader root markers (`Real Vehicles Pack`, `SuperGTA`, `VI-Emotes` or
  `VISE`). A normal folder with several DLLs is not split automatically.
- `--layout mod` forces one mod. `--layout library` splits a library into
  module+companion-folder mods and standalone folders; root loose files are
  listed as `unowned`. A companion folder whose normalized name matches more
  than one module is not attached; it stays a standalone entry and warns
  `AMBIGUOUS_COMPANION`. A library with no candidate mods (empty folder or
  VISE-only folder) has top-level blocker `NO_MODS` and exit 3.
- Blockers: `VEHICLE_PACK`, `NEEDS_VISE`, `UNKNOWN_IMPORT`, `NOT_LOADABLE`,
  `NO_IMAGE`, `INVALID_INPUT`, plus `BAD_BLOB_HASH` for a `.pcm` package with
  corrupt image or file bytes. Vehicle-pack and VISE paths are blocked by
  path even when the manifest role says `data`: `Real Vehicles Pack/...`,
  `levels.o6tail.partN`, `pack-extras.zip`, `VISE/...`, `plugins/...`,
  `scripts/...`, `.lua`/`.luau` and `vise.mod.json`.
- Memory estimates use the console's 16 KiB game page for
  `image_mapped_bytes`, alongside `image_bytes` and `file_bytes`.
- `--out` writes a temporary file in the output folder and renames it into
  place. Without `--force`, an existing output is refused atomically. With
  `--force`, only an existing regular file can be replaced. The output may
  never be the input file (even with `--force`), a symlink, a directory or
  another special file.

## What gets converted

Input is one mod folder. The scanner walks regular files and never follows
symlinks. Every entry visited counts against the input limit.

- **Images:** regular `.asi` and `.dll` files at the top level of the mod
  folder (up to 16) are treated as x64 PE modules. Each must be PE32+ x86-64
  (`machine 0x8664`, optional header magic `0x20b`). The converter:
  - checks headers, sections, data directories and bounds;
  - rejects overlapping section virtual spans (`PE_SECTION_OVERLAP`) and
    sections that start before `SizeOfHeaders` (`PE_SECTION_BOUNDS`), so the
    zeroed PE header area cannot be overwritten;
  - copies the sections into a zero-filled flat image of `SizeOfImage` bytes
    with the PE headers zeroed;
  - reads import and export names in bounded chunks, with checked bounds;
  - accepts only `IMAGE_REL_BASED_DIR64` relocations (type 0 padding is
    ignored) and records their target RVAs; other relocation types reject
    the image;
  - resolves imports to keys such as `kernel32!VirtualAlloc` or
    `kernel32!#12` and records each IAT slot RVA;
  - records named and ordinal-only exports (forwarded exports are skipped
    with a warning);
  - records TLS callback RVAs as metadata and never calls them;
  - records exception-directory presence;
  - refuses W+X sections or pages that become W+X when section protections
    are combined (`WX_SECTION`).
- **Files:** all other packed files keep their exact bytes and relative path
  and get one role:
  - `vehicle_pack`: `Real Vehicles Pack/...`, `levels.o6tail.part<N>`,
    `pack-extras.zip`;
  - `script`: `.luau`, `.lua`, `vise.mod.json`;
  - `plugin`: path has a `plugins` or `scripts` directory, or starts with
    `VISE/`;
  - `data`: everything else.
- **Skipped with a warning:** symlinks (`SKIP_SYMLINK`), special files that
  are not regular files or directories (`SKIP_SPECIAL`), and installer files
  (`install.bat`, `install.cmd`, `ViceHook.dll`, `xinput1_4.dll`, `*.exe`,
  `*.ps1`) with warning `SKIP_INSTALLER`. Installer files are never packed.

### Compatibility report

Every import is looked up in `pcmod/compat_db.json`, a name-only table of
Windows, ViceHook and VISE API names grouped by shim area (for example
`win32.memory`, `vise.core`). The database records names, not code.

- `covered: true` means the key exists in the database and is a real shim
  group. Stub-only entries whose group ends in `.absent` are treated as
  **not covered**.
- `covered: false` means the key is unknown (`group: ""`); the key is listed
  in the report under `unknown_imports`.
- Import keys use `dll!func` or `dll!#N`. The DLL part is lowercase ASCII
  with one trailing `.dll` removed and must match
  `^[a-z0-9_][a-z0-9_.+-]*$`; a PE import from a DLL name with other
  characters fails early with `PE_IMPORT_BAD`. Function names keep the case
  they have in the PE.
- An image is `loadable` only when every import is covered, no W+X conflict
  exists, and no delay-import parsing failure occurred. Delay imports are
  appended to the import list when they parse; a malformed delay-import
  directory adds the `DELAY_IMPORT_UNPARSED` warning and makes the image not
  loadable.
- Ordinal imports (`dll!#N`) are normally not covered, because the database
  is name-based.
- `report` shows per-image loadable state, import coverage counts, unknown
  keys, relocation counts, sections and file totals.

`convert` without `--strict` still writes a package when an image is not
loadable, and exits with code 3. The package keeps `loadable: false` for that
image, and the runtime refuses to map it.

Both the Python reader and the C++ runtime enforce the flag rules on read:
`has_entry` must equal `entry_rva != 0`, and an image with `loadable: true`
must have every import covered, no section with both W and X set, and no
4 KiB page that becomes W+X from section spans. A package that breaks these
rules is rejected with `MANIFEST_SCHEMA`.

### Package format

The package is a single file with an 80-byte header, a canonical JSON
manifest, and 16-byte aligned blobs. The manifest records image metadata,
sections, relocation RVAs, import bindings, exports, TLS callbacks and file
entries with SHA-256 hashes. The header holds the manifest CRC-32 and SHA-256,
the exact file size, and the format version. The format is defined in
[`docs/contracts/RS-PCMOD.md`](../../docs/contracts/RS-PCMOD.md).

Conversion is deterministic: the same input and options produce byte-for-byte
the same package (no timestamps or host paths).

Readers accept normal JSON whitespace. Malformed JSON, invalid UTF-8 or
duplicate object keys give `MANIFEST_JSON`. Nesting deeper than 6, integers
outside `0..2^64-1` and negative integers give `MANIFEST_SCHEMA` (`-0` is
accepted as 0). A manifest with more than `MAX_JSON_VALUES` JSON values gives
`BAD_LIMIT`. The reader also checks every blob hash and the canonical blob
layout (alignment, order, bounds and exact end of file).

`inspect`, `verify` and `report` hold the whole package in memory, so a large
package needs enough free RAM. `plan` does not: it holds only the header and
manifest and streams the whole-file and per-blob SHA-256 hashes in 1 MiB
chunks. `convert` streams data blobs into the output file. PE modules and
packages are read with bounded reads (at most the limit plus one byte), so an
oversized or growing file is rejected without reading it without limit.

## Limits

All inputs and packages are treated as hostile and checked against fixed
limits:

| Limit | Value |
| --- | --- |
| Package size | 8 GiB |
| Manifest size | 8 MiB |
| Image size | 64 MiB |
| Images per package | 16 |
| Sections per image | 96 |
| Relocations per image | 1,000,000 |
| Imports per image | 16,384 |
| Exports per image | 8,192 |
| TLS callbacks per image | 256 |
| Files per package | 32,768 |
| Path / key / name length | 240 / 255 / 255 bytes |
| Entries visited while scanning | 100,000 |
| PE input file size | 512 MiB |
| JSON values in manifest | 1,500,000 |
| JSON nesting depth in manifest | 6 |

## What it does not do yet

- No console loader integration and no execution of converted images.
- The Win32, CRT, GDI+ and ViceHook shim layer in
  [`pcm/shim/`](../../pcm/shim/README.md) covers 513 keys, including the host
  filesystem callbacks and the Kerosene/Homestead gap keys. It is host-tested
  only and is not linked into the console loader. Both real mods convert with
  exit 0 and map with every import bound on the host, but no converted code
  has run in-game or on a console.
- Nested `.asi` / `.dll` files (for example under `VISE/plugins/`) are not
  converted as images; they are packed as `plugin` files.
- Zip archives are not unpacked; `.zip` files are packed as assets.
- Real Vehicles Pack model conversion is not included. Its files are packed
  as `vehicle_pack` assets.
- Delay-import directories that are not RVA-based are rejected as unparsed
  and mark the image not loadable.
- No code signing or encryption of packages.

## Testing

```sh
# Converter tests (unittest, synthetic PE images built in memory)
./tools/pcmod/run_tests.sh

# C++ runtime core tests (host only, ASan + UBSan)
./tests/pcm_runtime/run_tests.sh
```

Tests generate their own minimal PE32+ images with
`tests/pe_builder.py`; no Windows binaries are stored in the repository.
Tests cover valid and malformed PE files, relocation and import handling,
TLS, W^X refusal, package writer/reader validation, corruption, determinism,
CLI exit codes and mutation safety.

## Files

```
tools/pcmod/
  rs-pcmod                 launcher (inspect, convert, verify, report)
  run_tests.sh             test runner
  README.md                this file
  pcmod/
    __init__.py            package version
    limits.py              shared limits
    errors.py              PcmodError and error codes
    reader.py              bounds-checked byte reader
    pe.py                  PE32+ headers, sections, RVA map
    pe_tables.py           imports, delay imports, exports, relocations, TLS
    imports.py             import key normalization and compat lookup
    compat_db.json         name-only API compatibility table
    image.py               PE to flat relocatable image
    assets.py              mod folder scan and role classification
    container.py           rs-pcmod/1 writer and strict reader
    convert.py             conversion pipeline
    report.py              compatibility report and text rendering
    plan.py                host-only preflight planner (rs-pcmod-plan/1)
    cli.py                 command line interface
  tests/
    pe_builder.py          synthetic PE32+ builder
    test_*.py              unit, CLI and safety tests
```

Related documents:

- [`docs/contracts/RS-PCMOD.md`](../../docs/contracts/RS-PCMOD.md) — package,
  CLI and runtime contract (single source of truth).
- [`pcm/runtime/README.md`](../../pcm/runtime/README.md) — C++17 runtime
  core (package reader, verifier, relocator, import resolver, W^X mapping
  plan).
- [`tests/pcm_runtime/run_tests.sh`](../../tests/pcm_runtime/run_tests.sh) —
  host tests for the runtime core.

## Credits

Part of RetailStack, created and maintained by **github.com/0xFlan**.
License and third-party notice files are in the repository root.
