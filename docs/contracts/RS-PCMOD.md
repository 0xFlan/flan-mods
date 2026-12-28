# `rs-pcmod/1` — universal PC mod package contract

Status: design frozen for the first implementation wave. No console code uses
this format yet.

`rs-pcmod/1` is our own single-file package format for converted PC mods for
GTA VI on PS5. The host tool `rs-pcmod` reads a PC mod folder (`.asi`/`.dll`
modules plus data files), validates the Windows x64 images, flattens them into
relocatable PS5-ready images, and writes one deterministic `.pcm` package. A
small C++ runtime core reads the package, checks it, maps the images with a
W^X policy, applies relocations and binds imports through a host resolver.

Related files:

- Python tool: `tools/pcmod/` (`pcmod/limits.py`, `pcmod/errors.py`,
  `pcmod/pe.py`, `pcmod/convert.py`, `pcmod/container.py`, `rs-pcmod`).
- Runtime core: `pcm/runtime/` (limits mirrored in `pcm_limits.hpp`).
- Tests: `tools/pcmod/tests/` and `tests/pcm_runtime/`.

## 1. Conventions

- All integers in the binary header are little-endian.
- Sizes and offsets in the package are bytes unless marked otherwise.
- Hashes are lowercase hex SHA-256 (64 characters) in JSON. In the binary
  header the SHA-256 field is 32 raw bytes.
- CRC-32 is CRC-32/IEEE (zlib `crc32`, polynomial `0xEDB88320`, initial and
  final XOR `0xFFFFFFFF`).
- RVAs and virtual sizes are 32-bit unless noted. All RVA ranges must stay
  inside the image size.
- A reader must validate every value before use. No check may depend on
  trusting an earlier value. Overflow-safe arithmetic is required.
- Any future layout or rule change needs a new format version string and a
  new header version. Version 1 readers reject other versions.

## 2. Package file layout

```
+------------------------------+ offset 0
| Header (80 bytes)            |
+------------------------------+ offset 80
| Manifest JSON (manifest_size)|
+------------------------------+ manifest_offset + manifest_size
| zero padding to 16-byte align|
+------------------------------+
| image blobs, sorted by name  |  16-byte aligned each
+------------------------------+
| file blobs, sorted by path   |  16-byte aligned each
+------------------------------+ offset file_size (exact end)
```

Header (80 bytes):

| Offset | Size | Field | Rule |
| --- | --- | --- | --- |
| 0 | 8 | magic | ASCII `RSPCMOD1` |
| 8 | 4 | version | `1` |
| 12 | 4 | header_size | `80` |
| 16 | 8 | file_size | exact total file size in bytes |
| 24 | 8 | manifest_offset | `80` |
| 32 | 8 | manifest_size | length of manifest JSON in bytes |
| 40 | 4 | manifest_crc32 | CRC-32/IEEE of the raw manifest bytes |
| 44 | 4 | flags | must be `0` in version 1 |
| 48 | 32 | manifest_sha256 | SHA-256 of the raw manifest bytes |

Rules:

- `file_size` must equal the real file length (no trailing or missing bytes).
- `manifest_size` must be at least 2, at most `MAX_MANIFEST_BYTES`, and
  `80 + manifest_size` must fit in `file_size`.
- The manifest starts at offset 80. It is UTF-8 JSON without BOM.
- The header itself is not included in either manifest hash.
- Padding bytes between the manifest and each blob, and between blobs, are
  zero. A reader must not require zero padding, but must skip it by offset.
- Every blob offset is absolute in the package, 16-byte aligned, inside
  `[80 + manifest_size, file_size]`, with `offset + size <= file_size`.
- Blobs must not overlap and must not overlap the header or manifest.
- Blob order in the file is: all image blobs sorted by image `name`
  (byte-wise), then all file blobs sorted by `path` (byte-wise). A blob with
  size 0 occupies no bytes; its offset is still 16-byte aligned and within
  the file.
- Writers are deterministic: the same inputs and options produce the same
  bytes (same manifest, same blob order, same padding, no timestamps).

## 3. Manifest JSON

The writer emits compact canonical JSON: sorted object keys, separators
`(`,`)` and `:`, `ensure_ascii`, no trailing newline. Readers accept normal
JSON whitespace, but must reject invalid UTF-8, duplicate object keys,
non-integer numbers, unknown fields, and wrong types. Both readers agree on
these edge rules: malformed JSON or UTF-8 or duplicate keys is
`MANIFEST_JSON`; container nesting deeper than 6, integers outside
`0..2^64-1`, and negative integers are `MANIFEST_SCHEMA` (the token `-0` is
accepted as 0); a total JSON value count above `MAX_JSON_VALUES` is
`BAD_LIMIT`.

Top-level object (exact keys):

| Key | Type | Rule |
| --- | --- | --- |
| `format` | string | exactly `rs-pcmod/1` |
| `id` | string | `^[a-z0-9][a-z0-9_.-]{1,31}$` |
| `name` | string | 1..64 UTF-8 bytes |
| `generator` | string | optional; `rs-pcmod 0.1.0` for this tool |
| `images` | array | 0..`MAX_IMAGES` image objects |
| `files` | array | 0..`MAX_FILES` file objects |

### 3.1 Image object

Exact keys:

| Key | Type | Rule |
| --- | --- | --- |
| `name` | string | 1..255 UTF-8 bytes; original file name; no `/`, `\` or NUL |
| `image_size` | integer | 1..`MAX_IMAGE_SIZE`; equals the flattened image blob size |
| `preferred_base` | integer | 0..2^64-1; PE OptionalHeader.ImageBase |
| `entry_rva` | integer | 0..`image_size`-1; 0 allowed |
| `flags` | object | exact keys `has_entry`, `has_tls`, `has_exceptions`, `loadable` (booleans) |
| `blob` | object | exact keys `offset`, `size`, `sha256`; `size == image_size`; `sha256` is the hash of the image blob |
| `sections` | array | 0..`MAX_SECTIONS_PER_IMAGE` section objects |
| `relocs` | array | 0..`MAX_RELOCS_PER_IMAGE` integers (DIR64 target RVAs), sorted strictly ascending |
| `tls_callbacks` | array | optional; 0..`MAX_TLS_CALLBACKS` integers (callback RVAs); empty when absent |
| `imports` | array | 0..`MAX_IMPORTS_PER_IMAGE` import objects |
| `exports` | array | 0..`MAX_EXPORTS_PER_IMAGE` export objects |

Semantics of `flags`:

- `has_entry`: the PE image has a non-zero entry point (`entry_rva != 0`).
- `has_tls`: the PE has a TLS directory.
- `has_exceptions`: the PE has an exception (`.pdata`) directory.
- `loadable`: true only when every import is `covered`, no section has both
  W and X set, no page has conflicting W/X sections, and no conversion
  warning marks the image as unsafe (for example an unparsable delay-import
  directory). The runtime refuses `loadable == false`.

Readers enforce the flag rules: a package is rejected with
`MANIFEST_SCHEMA` when `has_entry != (entry_rva != 0)`, when an image has
`loadable == true` while any import is uncovered, any section has both W and
X set, or any 4 KiB page collects both W and X from section spans.

Section object (exact keys `rva`, `vsize`, `flags`):

- `rva`, `vsize`: integers; `rva + max(vsize, 1) <= image_size`; the span
  must not wrap; `vsize` is the virtual size (rounded up to include raw data
  size if the PE raw size is larger).
- `flags` integer bitmask: `1` = R, `2` = W, `4` = X, `8` = code,
  `16` = initialized. Bits 32 and above are invalid. Unknown low bits are
  invalid.

Relocations (`relocs`): each value is an RVA of an 8-byte slot. Values are
strictly ascending (no duplicates), each `rva + 8 <= image_size`.

Import object (exact keys `iat_rva`, `key`, `group`, `covered`):

- `iat_rva`: integer; `iat_rva + 8 <= image_size`. Runtime writes the
  8-byte resolved address into this slot.
- `key`: ASCII `dll!func` or `dll!#ordinal`; `dll` is lowercase with a
  trailing `.dll` removed (ASCII lowercase only, no path, no spaces); `func`
  is the exact ASCII import name from the PE (case preserved, for example
  `kernel32!VirtualAlloc`); `ordinal` is decimal without leading zeros.
  Total length 3..255 bytes. No NUL. Compatibility lookups compare
  `key.lower()` against `compat_db.json` (whose keys are lowercase).
- `group`: compatibility group string from `compat_db.json`, or `""` when
  unknown. Max 64 bytes.
- `covered`: boolean; true only when `key.lower()` exists in the
  compatibility database.

Export object (exact keys `rva`, `name`, `ordinal`):

- `rva`: integer inside the image.
- `name`: string, may be `""` for ordinal-only exports; max 255 bytes.
- `ordinal`: integer 0..65535.

TLS callbacks (`tls_callbacks`): callback RVAs, each inside the image.
Runtime does not call them in `map_image`; the host may choose to call them
after mapping. `has_tls` records that a TLS directory exists.

### 3.2 File object

Exact keys:

| Key | Type | Rule |
| --- | --- | --- |
| `path` | string | safe relative path, see §5.3; max `MAX_PATH_BYTES` bytes |
| `role` | string | `data`, `script`, `plugin` or `vehicle_pack` |
| `offset` | integer | absolute package offset, 16-byte aligned, `offset + size <= file_size` |
| `size` | integer | 0..`MAX_PACKAGE_BYTES` |
| `sha256` | string | hash of the file blob |

For size 0 the hash is the SHA-256 of empty input
(`e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`).

## 4. Limits

These names are shared by Python `pcmod/limits.py`, the C++ runtime
`pcm_limits.hpp` and the tests. The manifest may not exceed them; the runtime
and tools reject any package or input that does.

| Name | Value |
| --- | --- |
| `MAX_PACKAGE_BYTES` | 8 GiB (`8 * 1024^3`) |
| `MAX_MANIFEST_BYTES` | 8 MiB (`8 * 1024^2`) |
| `MAX_IMAGE_SIZE` | 64 MiB (`64 * 1024^2`) |
| `MAX_IMAGES` | 16 |
| `MAX_SECTIONS_PER_IMAGE` | 96 |
| `MAX_RELOCS_PER_IMAGE` | 1,000,000 |
| `MAX_IMPORTS_PER_IMAGE` | 16,384 |
| `MAX_EXPORTS_PER_IMAGE` | 8,192 |
| `MAX_TLS_CALLBACKS` | 256 |
| `MAX_FILES` | 32,768 |
| `MAX_PATH_BYTES` | 240 |
| `MAX_KEY_BYTES` | 255 |
| `MAX_NAME_BYTES` | 255 |
| `MAX_INPUT_FILES` | 100,000 |
| `MAX_PE_FILE_BYTES` | 512 MiB (`512 * 1024^2`) |
| `MAX_JSON_VALUES` | 1,500,000 JSON values (objects, arrays, scalars) |

Additional fixed JSON limits: top-level `name` and image/file `name` are
limited by the table; `group` 64 bytes; export names 255 bytes; nesting depth
of the manifest is at most 6; total manifest string bytes are limited by
`MAX_MANIFEST_BYTES`. Both readers count every JSON value (each object,
array and scalar) and reject a manifest with more than `MAX_JSON_VALUES`
values: the runtime returns `BAD_LIMIT`; the Python reader raises
`BAD_LIMIT`. This bounds parser memory (about 170 MiB worst case in the
C++ DOM) independently of the manifest byte size.

## 5. Conversion rules

### 5.1 Input and classification

`rs-pcmod convert` accepts a mod directory. It walks regular files without
following symlinks (symlinks and special files are skipped with a warning).

Skipped installer files (case-insensitive base name, skipped with warning
`SKIP_INSTALLER`, never packed): `install.bat`, `install.cmd`,
`vicehook.dll`, `xinput1_4.dll`, and every file with extension `.exe` or
`.ps1`.

Classification, in priority order:

1. A top-level regular file whose extension is `.asi` or `.dll`
   (case-insensitive) is an **image**, except skipped installer names. More
   than `MAX_IMAGES` images is an error. Image names must be unique under
   ASCII case folding.
2. `vehicle_pack`: path starts with `Real Vehicles Pack/` (any case), or the
   base name matches `levels.o6tail.part[0-9]+`, or the base name is
   `pack-extras.zip` (case-insensitive).
3. `script`: extension `.luau` or `.lua`, or base name `vise.mod.json`
   (case-insensitive).
4. `plugin`: the relative path has a directory component `plugins` or
   `scripts` (case-insensitive), or the top-level directory is `VISE`
   (case-insensitive).
5. Everything else is `data`.

Non-PE files are data assets, not errors. An empty mod (no images and no
files) is valid structurally but `convert` reports a warning.

### 5.2 PE validation and flattening

An image input must be a PE32+ x86-64 file:

- File size at most `MAX_PE_FILE_BYTES`; DOS header (`MZ`) and `e_lfanew`
  in bounds; `PE\0\0` signature; COFF machine `0x8664`; optional header
  magic `0x20b`; PE32, ARM64, big-endian or truncated images are rejected
  with a named error.
- `NumberOfSections` 1..`MAX_SECTIONS_PER_IMAGE`; every section header in
  bounds; raw data ranges inside the file (or zero raw size); section
  virtual spans inside `SizeOfImage` without wrap; `SizeOfImage` 1..
  `MAX_IMAGE_SIZE`; overlapping raw sections with non-zero data are
  rejected as malformed. Sections with zero raw size are zero-filled.
- Section virtual spans `[VirtualAddress, VirtualAddress + max(VirtualSize,
  SizeOfRawData, 1))` must not overlap each other (`PE_SECTION_OVERLAP`).
  A section must start at or after `SizeOfHeaders` so it cannot overwrite
  the zeroed header area (`PE_SECTION_BOUNDS`).
- The converter creates a flat image blob of exactly `image_size` bytes
  (`SizeOfImage`), zero-filled. The PE headers at RVA 0 are zero. Each
  section's raw data is copied to its VirtualAddress; the remaining bytes
  to `max(VirtualSize, SizeOfRawData)` are zero. Bytes beyond the last
  section are zero.
- Sections are recorded with flags from PE characteristics:
  `READ` → 1, `WRITE` → 2, `EXECUTE` → 4, `CNT_CODE` → 8,
  `CNT_INITIALIZED_DATA` → 16. Sections with neither read nor write nor
  execute get flags 0.
- Base relocations: the base relocation directory is parsed. Type 0
  (padding) is ignored. Only `IMAGE_REL_BASED_DIR64` (10) is accepted; any
  other type rejects the image (`PE_RELOC_UNSUPPORTED`). Each DIR64 target
  becomes an RVA in `relocs` (sorted, deduplicated). Relocation block
  bounds, page RVAs and entry counts must be validated; malformed blocks
  reject the image. More than `MAX_RELOCS_PER_IMAGE` is an error.
  `IMAGE_FILE_RELOCS_STRIPPED` with no relocation directory is accepted
  only if `preferred_base != 0` and the image has no loadable code that
  depends on base relocation; the converter still records no relocs and
  adds warning `PE_NO_RELOCS`.
- Imports: the import directory is parsed strictly. Each descriptor has a
  DLL name and original/first thunk arrays (prefer OriginalFirstThunk when
  non-zero and valid, else FirstThunk). Thunks are 8 bytes; high bit set
  means ordinal import; otherwise an RVA to a hint/name record (2-byte
  hint plus a NUL-terminated name inside the image). The IAT slot RVA is
  the corresponding FirstThunk entry. Each import gets `iat_rva`, `key`,
  `group`, `covered`. Duplicate keys are allowed (different slots), but
  the key list must stay within `MAX_IMPORTS_PER_IMAGE`; more or malformed
  data rejects the image (`PE_IMPORT_LIMIT`, `PE_IMPORT_BAD`). Ordinal
  imports use `dll!#<ordinal>`. Bound imports are ignored; the runtime
  always patches the IAT from the resolver.
- Delay imports: if a delay-import directory exists, descriptors are
  parsed with the same bounds rules and their thunks are appended to
  `imports` (slots point at the delay IAT at `iat_rva`). A malformed
  delay-import directory adds warning `DELAY_IMPORT_UNPARSED` and sets
  `loadable = false`; it is never silently dropped. Empty delay-import
  descriptors are ignored.
- Exports: if an export directory exists, named and ordinal-only exports
  are recorded as `{rva, name, ordinal}` (name `""` for ordinal-only).
  Forwarded exports (an export RVA inside the export directory range) are
  skipped with warning `PE_FORWARDED_EXPORT` and are not added to
  `exports`. More than `MAX_EXPORTS_PER_IMAGE` or malformed data rejects
  the image.
- TLS: if a TLS directory exists, `has_tls = true`; `AddressOfCallbacks`
  is read as an array of 8-byte VAs up to `MAX_TLS_CALLBACKS` (stop at
  NULL). Each callback VA is converted to an RVA relative to `image_base`
  when it lies inside `[image_base, image_base + image_size)`; otherwise
  the image is rejected (`PE_TLS_BAD`). More than `MAX_TLS_CALLBACKS`
  rejects the image; malformed TLS data rejects the image.
- Exceptions: an exception directory sets `has_exceptions = true`; its
  contents are kept inside the flat image. It is informational; no parse
  failure is raised for valid-looking entries in version 1.
- `entry_rva = OptionalHeader.AddressOfEntryPoint`. It must be 0 or inside
  `[0, image_size)`; otherwise `PE_ENTRY`. `has_entry = entry_rva != 0`.
- `preferred_base = OptionalHeader.ImageBase`.
- Sections whose flags contain both W (2) and X (4) mark `loadable = false`
  and add warning `WX_SECTION`. The runtime policy also refuses any page
  that would be W and X after combining all section protections.

### 5.3 Path and file rules

- Packed file paths are relative to the input mod directory, use `/` as
  separator, are valid UTF-8, have no leading `/`, no drive letter or `:`,
  no `\`, no NUL, no empty component, no `.` or `..` component, and are at
  most `MAX_PATH_BYTES` bytes. Violations reject the input with
  `INPUT_PATH`.
- Paths must be unique under ASCII case folding; a duplicate rejects the
  input with `INPUT_DUPLICATE_PATH`.
- The scanner counts every directory entry visited; more than
  `MAX_INPUT_FILES` rejects the input with `INPUT_TOO_MANY`. Packed files
  are capped at `MAX_FILES` (`INPUT_LIMIT`).
- Each file blob is the exact bytes of the source file. The converter
  streams large files (hash + copy), never reads a whole large data asset
  into memory just to copy it.
- Output file: `convert` writes to the given `--out` path via a temporary
  file in the same directory and renames it on success. It refuses to
  overwrite an existing file unless `--force` is given.

### 5.4 Compatibility report and exit status

Import classification uses `tools/pcmod/pcmod/compat_db.json` (format
`rs-pcmod-compat/1`): normalized import key → group. Unknown keys are
`covered = false`, `group = ""`.

- `convert` exits `0` when a package is written and every image has
  `loadable == true`.
- `convert --strict` exits `2` (invalid/unsupported) if any image has
  `loadable == false`, and writes no package.
- `convert` without `--strict` writes the package with gaps, prints or
  emits the report (unknown imports, warnings, `loadable`), and exits `3`.
- Structural errors exit `2` and write no package.
- `verify` exits `0` only for a structurally valid package with matching
  hashes and manifest; otherwise `2`.
- `report` exits `0` and prints the compatibility summary.
- `inspect` exits `0` for a readable input (PE file, mod directory or
  package) and `2` for an invalid input.

## 6. Runtime contract (`pcm/runtime`)

C++17 library, no global state, no exceptions required on the console side,
bounded allocation. Public API:

- `PcmStatus parse_package(const uint8_t *data, size_t size, PcmPackage &out, std::string *err)`
  validates header fields, CRC-32 and SHA-256 of the manifest, manifest JSON
  and schema, limits, blob alignment/bounds/overlap, sorted image/file
  names, and fills `PcmPackage` (images, sections, relocs, imports, exports,
  TLS callbacks, files, blob offsets/sizes/hashes). It never executes or
  writes outside `out`; allocation failure returns `OutOfMemory`.
- `parse_package` also verifies every image and file blob's SHA-256 after
  schema validation.
- `PcmStatus verify_package(const uint8_t *data, size_t size, const PcmPackage &pkg, std::string *err)`
  rechecks canonical blob layout (alignment, order, bounds, trailing bytes)
  and every blob's SHA-256 against the manifest; it is safe to call on a
  package whose manifest fields were changed in memory.
- `PcmStatus map_image(const PcmPackage &pkg, size_t index, const PcmMemoryOps &mem, void *mem_ctx, ImportResolver resolve, void *resolve_ctx, PcmLoadedImage &out, std::string *err)`
  maps one image:
  1. Refuse unless `flags.loadable` is true (`NotLoadable`), and refuse a
     hand-built package that claims `loadable` while any import has
     `covered == false` (`NotLoadable`).
  2. Validate `image_size`, `entry_rva`, `has_entry`
     (`has_entry == (entry_rva != 0)`, else `ManifestSchema`), sections,
     relocs and imports against the loaded blob size and hash.
  3. Ask the PAL to map `image_size` zeroed bytes (`map`); copy the image
     blob; only the mapped range is touched.
  4. Apply DIR64 relocations: for each `rva`, check `rva + 8 <= image_size`;
     let `delta = base - preferred_base` (unsigned wrap); add `delta` to the
     8-byte value at `base + rva`.
  5. Resolve imports in manifest order: call `resolve(ctx, key, &addr)`.
     Any non-Ok result, null result, or zero address fails closed
     (`UnknownImport` / `ResolverFailed`); write the 8-byte address at
     `base + iat_rva` only after the resolver returns success.
  6. Build a page protection plan from sections (page size supplied by PAL
     as `page_size`, must be a power of two ≥ 4096): each page gets the
     OR of the protections of all sections touching it; pages with no
     section get R. If any page has both W and X, fail with `WxSection`.
     Apply protections with `protect`; a failure fails closed
     (`ProtectFailed`).
  7. Return `PcmLoadedImage { base, size, page_size, entry_rva, ... }`.
     TLS callbacks are reported in the loaded image; the runtime does not
     invoke them.
  On any failure, the function unmaps/frees anything it created, does not
  return partial `out`, and leaves the PAL with no mapping from this call.
- `PcmStatus unmap_image(const PcmLoadedImage &img, const PcmMemoryOps &mem, void *mem_ctx)`.
- `const char *pcm_status_name(PcmStatus)` returns stable uppercase names
  (`OK`, `BAD_MAGIC`, `BAD_VERSION`, `BAD_HEADER`, `BAD_SIZE`, `BAD_CRC`,
  `BAD_SHA256`, `MANIFEST_TOO_LARGE`, `MANIFEST_JSON`, `MANIFEST_SCHEMA`,
  `BAD_LIMIT`, `BAD_BLOB_BOUNDS`, `BAD_BLOB_ALIGN`, `BAD_BLOB_HASH`,
  `BAD_RELOC`, `WX_SECTION`, `NOT_LOADABLE`, `UNKNOWN_IMPORT`,
  `RESOLVER_FAILED`, `PROTECT_FAILED`, `NULL_ARGUMENT`, `IO_ERROR`,
  `OUT_OF_MEMORY`, `INTERNAL`). `PcmStatus::Ok == 0`; all other values are
  non-zero. Python `PcmodError.code` and CLI error output use the same
  uppercase names exactly as listed in §8.

Memory and execution rules:

- The parser reads only within `[data, data + size)`; every offset/size
  addition is overflow-checked.
- No dynamic code execution, no JIT, no shell, no file I/O inside the
  package parser or `map_image`.
- W^X is mandatory: never call `protect` with W and X on the same page;
  never map RWX. A write section and an execute section on the same page is
  `WxSection`.
- No partial state on failure. No callbacks run before full validation.
- Allocation counts are bounded by the manifest limits and the package
  file size before allocating.

## 7. Python tool contract

Package: `tools/pcmod/pcmod/` (stdlib only, Python 3.11+). Executable:
`tools/pcmod/rs-pcmod` (launcher) or `python3.11 -m pcmod` with `PYTHONPATH`.

Error type: `PcmodError(code, message, *, detail=None)` with `code` from
§8 (uppercase string). CLI catches it and writes `error <CODE>: <message>` to
stderr; with `--json`, writes `{"ok":false,"error":{"code":...,"message":...}}`.

Commands:

```
rs-pcmod inspect PATH [--json]
rs-pcmod convert MOD_DIR --out FILE.pcm [--id ID] [--name NAME] [--strict] [--force] [--json]
rs-pcmod verify FILE.pcm [--json]
rs-pcmod report FILE.pcm [--json]
```

- `inspect`: if PATH is a `.pcm` package, verify structure and print the
  package summary; if a directory, scan/parse its images and print the
  planned conversion summary (no output written); if a PE file, print its
  parsed PE fields. Text output is stable and readable; `--json` output is
  a JSON object with `ok`, `kind`, and the summary.
- `convert`: default `id` = output file stem lowercased with characters
  outside `[a-z0-9_.-]` replaced by `_` (must then match the id regex);
  default `name` = `id`. With `--json`, stdout is the report object and no
  human text is mixed in.
- `verify`: opens the package, runs `parse_package` + blob hash checks;
  prints `ok` or the error.
- `report`: prints per-image loadable state, import coverage counts,
  unknown import keys, sections with W+X, warnings, and image/file sizes.
- Exit codes: `0` success, `1` usage error, `2` invalid input/package or
  strict gap, `3` package written with compatibility gaps, `4` I/O error.
- Output is deterministic for the same tool version, inputs and options.

## 8. Stable error/status names

Package and manifest: `BAD_MAGIC`, `BAD_VERSION`, `BAD_HEADER`, `BAD_SIZE`,
`BAD_CRC`, `BAD_SHA256`, `MANIFEST_TOO_LARGE`, `MANIFEST_JSON`,
`MANIFEST_SCHEMA`, `BAD_LIMIT`, `BAD_BLOB_BOUNDS`, `BAD_BLOB_ALIGN`,
`BAD_BLOB_HASH`, `WX_SECTION`, `NOT_LOADABLE`, `UNKNOWN_IMPORT`,
`RESOLVER_FAILED`, `PROTECT_FAILED`, `NULL_ARGUMENT`, `OUT_OF_MEMORY`.

PE conversion (Python, uppercase): `PE_TOO_LARGE`, `PE_TRUNCATED`,
`PE_DOS`, `PE_NT`, `PE_MACHINE`, `PE_OPTIONAL`, `PE_SECTION_LIMIT`,
`PE_SECTION_BOUNDS`, `PE_SECTION_OVERLAP`, `PE_IMAGE_TOO_LARGE`,
`PE_ENTRY`, `PE_RELOC_UNSUPPORTED`, `PE_RELOC_BOUNDS`, `PE_RELOC_LIMIT`,
`PE_IMPORT_LIMIT`, `PE_IMPORT_BAD`, `PE_EXPORT_LIMIT`, `PE_EXPORT_BAD`,
`PE_TLS_LIMIT`, `PE_TLS_BAD`, `PE_DELAY_IMPORT_BAD`.

Input scanning (Python, uppercase): `INPUT_NOT_FOUND`, `INPUT_NOT_DIR`,
`INPUT_TOO_MANY`, `INPUT_PATH`, `INPUT_DUPLICATE_PATH`,
`INPUT_DUPLICATE_IMAGE`, `INPUT_LIMIT`, `INPUT_IMAGE_LIMIT`.

CLI/tooling: `USAGE`, `IO_ERROR`, `OUTPUT_EXISTS`.

Warnings (strings in the report, never fatal unless noted): `SKIP_INSTALLER`,
`SKIP_SYMLINK`, `SKIP_SPECIAL`, `EMPTY_MOD`, `PE_NO_RELOCS`, `WX_SECTION`,
`PE_FORWARDED_EXPORT`, `DELAY_IMPORT_UNPARSED` (sets `loadable=false`),
`UNKNOWN_IMPORT` (sets `loadable=false`).

## 9. Security and test requirements

- Treat every input as hostile. Bounded readers, checked arithmetic, and
  explicit limits on every loop, entry count, string and allocation.
- Unit tests must cover: minimal valid PE32+ image with one import and one
  export; named and ordinal imports; DIR64 relocations; TLS callbacks;
  W+X section rejection/flag; unsupported relocation type; PE32/ARM64/
  truncated/bad-section-table rejection; path traversal, absolute path,
  backslash, case-insensitive duplicate path, symlink skip, installer
  skip; all limits at boundary and +1; package determinism (same inputs ⇒
  identical bytes); header/manifest CRC and SHA corruption; blob bounds,
  overlap, misalignment, hash mismatch; manifest duplicate keys, unknown
  fields, bad types; CLI exit codes 0/1/2/3/4.
- C++ runtime tests (ASan+UBSan): parse valid package produced by the
  Python tool, corrupt header/manifest/hash/bounds, manifest schema errors,
  relocation application with preferred-base mismatch, import resolver
  success/unknown/zero/failure, W^X refusal and page-merge conflict,
  no-partial-state on failure, `verify_package` hash failure. No test may
  execute converted Windows code.
- Fuzz targets: `parse_package` and PE parser must terminate with a named
  error or valid result on random/truncated input; no crash, hang, or
  out-of-bounds access under sanitizers.
- No game files, keys, saves or Windows binaries are committed. Test PE
  images are generated by our own code at test time.
- Nothing in `rs-pcmod/1` changes the console loader's kernel-write path.
  Console payload integration is out of scope for this contract wave.
