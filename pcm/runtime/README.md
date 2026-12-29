# PCM runtime core (`pcm/runtime`)

C++17 library that reads, checks and maps packages in our own `rs-pcmod/1`
format. The package format and all rules are defined in
[`docs/contracts/RS-PCMOD.md`](../../docs/contracts/RS-PCMOD.md).

**Status:** host-tested only. The library is not linked into the console
loader yet, has no console test, and never executes converted Windows code.
Tests run on the computer with AddressSanitizer and UndefinedBehaviorSanitizer.
The import resolver and Win32/CRT/GDI+/ViceHook shim table that plugs into
`map_image` are in [`pcm/shim/`](../shim/README.md) (also host-tested only).

## What it does

- `parse_package` validates an in-memory `.pcm` package: header, manifest
  CRC-32 and SHA-256, strict JSON and schema, limits, canonical 16-byte blob
  layout, and the SHA-256 of every image and file blob.
- `verify_package` rechecks the canonical blob layout and every blob hash. It
  is safe to call on a package whose manifest fields were changed in memory.
- `map_image` validates one image, asks a host PAL to map zeroed memory,
  copies the flat image, applies DIR64 relocations, binds imports through a
  host resolver callback, builds and applies a W^X page-protection plan, and
  returns a `PcmLoadedImage`. It never calls the entry point or TLS callbacks.
- `layout_image` runs the same validation and binding without a PAL. It
  returns the relocated and import-bound bytes for a caller-chosen target
  address, plus merged page-protection runs. A loader can copy the bytes to
  another process and apply the protections there. It never maps memory or
  calls the entry point or TLS callbacks.
- `unmap_image` releases a mapping returned by `map_image`.
- The support files provide constant-time CRC-32/IEEE and SHA-256, a strict
  bounded JSON reader, the shared limits, and stable status names.

There is no global state, no file I/O, no dynamic code execution and no
allocation beyond the package limits.

## Files

| File | Purpose |
| --- | --- |
| `pcm_limits.hpp` | Shared limits and header constants (mirrors `tools/pcmod/pcmod/limits.py`). |
| `pcm_exceptions.hpp` | `PCM_HAS_EXCEPTIONS` build-time detection for normal and `-fno-exceptions` builds. |
| `pcm_status.hpp`, `pcm_status.cpp` | `PcmStatus` enum, `pcm_status_name`, `pcm_status_ok`. |
| `pcm_crc32.hpp`, `pcm_crc32.cpp` | CRC-32/IEEE (`PcmCrc32`, `pcm_crc32`). |
| `pcm_sha256.hpp`, `pcm_sha256.cpp` | SHA-256 (`PcmSha256`, `pcm_sha256`, strict lowercase hex compare). |
| `pcm_json.hpp`, `pcm_json.cpp` | Strict bounded JSON reader (`PcmJsonValue`, `pcm_json_parse`). |
| `pcm_package.hpp`, `pcm_package.cpp` | Package structs, `parse_package`, `verify_package`. |
| `pcm_loader.hpp`, `pcm_loader.cpp` | PAL types, `map_image`, `unmap_image`. |
| `pcm_image_checks.hpp`, `pcm_image_checks.cpp` | Shared image validation and page-protection planning. |
| `pcm_layout.hpp`, `pcm_layout.cpp` | Pure `layout_image` for a target address, with merged protection runs. |

## Public API

Include `pcm_package.hpp` for parsing, `pcm_loader.hpp` for local mapping,
and `pcm_layout.hpp` for target-address layout.

```cpp
namespace pcm {

enum class PcmStatus : int { Ok = 0, BadMagic, /* ... */ Internal };

const char* pcm_status_name(PcmStatus status);
bool pcm_status_ok(PcmStatus status);

PcmStatus parse_package(const uint8_t* data, size_t size,
                        PcmPackage& out, std::string* err = nullptr);
PcmStatus verify_package(const uint8_t* data, size_t size,
                         const PcmPackage& pkg, std::string* err = nullptr);

using ImportResolver = PcmStatus (*)(void* ctx, const char* key,
                                     uint64_t* out_addr);

struct PcmMemoryOps {
  void* (*map)(void* ctx, size_t size);
  PcmStatus (*protect)(void* ctx, void* base, size_t size, uint32_t prot);
  void (*unmap)(void* ctx, void* base, size_t size);
  uint32_t page_size = 0;
};

struct PcmLoadedImage {
  uint64_t base = 0;
  size_t size = 0;
  uint32_t page_size = 0;
  uint32_t entry_rva = 0;
  bool has_entry = false;
  std::vector<uint32_t> tls_callbacks;
};

PcmStatus map_image(const PcmPackage& pkg, size_t index,
                    const PcmMemoryOps& mem, void* mem_ctx,
                    ImportResolver resolve, void* resolve_ctx,
                    PcmLoadedImage& out, std::string* err = nullptr);
PcmStatus unmap_image(const PcmLoadedImage& img, const PcmMemoryOps& mem,
                      void* mem_ctx);

struct PcmProtectionRun {
  uint32_t offset = 0;      // bytes from the target base, page aligned
  uint32_t size = 0;        // page-aligned byte length
  uint32_t protection = 0;  // 1=R, 2=W, 4=X; valid runs are 1, 3 or 5
};

struct PcmPreparedImage {
  uint64_t target_base = 0;
  size_t size = 0;
  uint32_t page_size = 0;
  uint32_t entry_rva = 0;
  bool has_entry = false;
  std::vector<uint8_t> bytes;
  std::vector<PcmProtectionRun> protections;
  std::vector<uint32_t> tls_callbacks;
};

PcmStatus layout_image(const PcmPackage& pkg, size_t index,
                       uint64_t target_base, uint32_t page_size,
                       ImportResolver resolve, void* resolve_ctx,
                       PcmPreparedImage& out, std::string* err = nullptr);

}  // namespace pcm
```

`layout_image` validates the package, image, blob hash, relocations, imports
and W^X plan before it calls the resolver or writes any output. `target_base`
must be non-zero and page aligned. On failure `out` is cleared. The image
range must not overflow the address space (`BadLimit`). Protection runs merge
consecutive pages with the same protection; pages without a section are
read-only.

`PcmPackage` holds the package id, name, generator, images (sections, relocs,
imports, exports, TLS callbacks, blob reference), files (path, role, blob
reference) and a pointer to the caller's package buffer. The pointer stays
valid only as long as the caller keeps that buffer.

`PcmLoadedImage` reports `base`, `size` (the image size passed to `map`),
`page_size`, `entry_rva`, `has_entry` and the TLS callback RVAs. The host may
act on the entry point or callbacks after mapping; `map_image` does not.

### Status names

`pcm_status_name` returns the stable uppercase names from the contract:
`OK`, `BAD_MAGIC`, `BAD_VERSION`, `BAD_HEADER`, `BAD_SIZE`, `BAD_CRC`,
`BAD_SHA256`, `MANIFEST_TOO_LARGE`, `MANIFEST_JSON`, `MANIFEST_SCHEMA`,
`BAD_LIMIT`, `BAD_BLOB_BOUNDS`, `BAD_BLOB_ALIGN`, `BAD_BLOB_HASH`,
`BAD_RELOC`, `WX_SECTION`, `NOT_LOADABLE`, `UNKNOWN_IMPORT`,
`RESOLVER_FAILED`, `PROTECT_FAILED`, `NULL_ARGUMENT`, `IO_ERROR`,
`OUT_OF_MEMORY`, `INTERNAL`. `PcmStatus::Ok` is `0`; every other value is
non-zero. An unknown enum value maps to `UNKNOWN`.

## PAL contract (`PcmMemoryOps`)

The host supplies three callbacks and the page size:

- `page_size` must be a power of two and at least 4096, else `NullArgument`.
- `map(ctx, size)` must return a pointer to zero-filled memory aligned to
  `page_size`, with at least `round_up(size, page_size)` bytes mapped. A null
  result returns `OutOfMemory`. `map_image` checks the alignment of the
  returned pointer and fails with `Internal` after unmapping if it is wrong.
- `protect(ctx, base, size, prot)` receives page-aligned ranges. `prot` uses
  bit 0 = read (`1`), bit 1 = write (`2`), bit 2 = execute (`4`). A non-`Ok`
  return fails mapping with `ProtectFailed`.
- `unmap(ctx, base, size)` receives the same `base` and `size` that were
  passed to `map`.

`map_image` never calls `protect` with write and execute on the same page and
never requests a writable and executable mapping.

## W^X and image mapping rules

`map_image` fails closed. Before it touches the PAL it checks the arguments,
the image index, `loadable`, every import's `covered` flag, the
`has_entry == (entry_rva != 0)` rule, the image blob size, bounds and SHA-256,
section spans, relocation RVAs, TLS callback RVAs and IAT slot RVAs.

Mapping steps:

1. Map `image_size` zeroed bytes and copy the image blob.
2. Apply each DIR64 relocation: `value += base - preferred_base` with unsigned
   wraparound, reading and writing an 8-byte little-endian slot.
3. Resolve imports in manifest order. A resolver result of `Ok` with a
   non-zero address is written into the IAT slot as an 8-byte little-endian
   address. `UnknownImport` is returned as-is. Any other non-`Ok` result, a
   null resolver result, or a zero address fails with `ResolverFailed`.
   Resolver callbacks run only after the package, image and relocation checks
   pass.
4. Build the protection plan for every page: each page starts with read (`1`)
   and gets the OR of the R/W/X bits of all sections whose span
   `[rva, rva + max(vsize, 1))` touches it. A page with both write and execute
   fails with `WxSection`. Pages with no section stay read-only. Equal
   protection runs are applied with `protect`.

On any failure `map_image` unmaps whatever it mapped, leaves the PAL with no
mapping from the call, returns a non-`Ok` status, and zeroes `out`
(`base == 0`, `size == 0`, empty callbacks). Success is committed to `out`
only after all steps and allocations succeed.

`unmap_image` returns `NullArgument` for a zero base or size, or a missing
`unmap` callback. Otherwise it calls `unmap(ctx, base, size)` and returns `Ok`.

## Package validation rules

- **Header (80 bytes):** magic `RSPCMOD1`, version `1`, header size `80`,
  exact file size, manifest at offset 80, manifest size 2..`MAX_MANIFEST_BYTES`,
  manifest CRC-32 and SHA-256, flags `0`. Errors: `BAD_MAGIC`, `BAD_HEADER`,
  `BAD_VERSION`, `BAD_SIZE`, `MANIFEST_TOO_LARGE`, `BAD_CRC`, `BAD_SHA256`.
- **JSON:** valid UTF-8, no BOM, no NUL, integer-only numbers, no duplicate
  keys, no trailing data. Malformed syntax, bad UTF-8, duplicate keys, floats,
  exponents, leading zeros and trailing garbage give `MANIFEST_JSON`.
  Nesting deeper than 6, integers above `UINT64_MAX` or below 0, and negative
  integers give `MANIFEST_SCHEMA`. `-0` is accepted as 0. A manifest with more
  than `MAX_JSON_VALUES` values gives `BAD_LIMIT`.
- **Schema:** exact key sets, strict types (booleans are not integers),
  sorted unique image names and file paths (also unique under ASCII case
  folding), valid ids, paths, roles, import keys, section flags, strictly
  ascending relocs, and all per-field limits. Failures give
  `MANIFEST_SCHEMA` or `BAD_LIMIT`.
- **Flag consistency:** `has_entry` must equal `entry_rva != 0`. An image may
  have `loadable == true` only when every import has `covered == true`, no
  section has both W (2) and X (4) set, and no 4 KiB page collects both W and
  X from section spans. Otherwise the package is rejected with
  `MANIFEST_SCHEMA`.
- **Blob layout:** blobs are 16-byte aligned and appear in order: images
  sorted by name, then files sorted by path. Offsets must match the canonical
  aligned layout without overlap, start after the manifest, and end exactly
  at `file_size`. Errors: `BAD_BLOB_ALIGN`, `BAD_BLOB_BOUNDS`, `BAD_SIZE`.
- **Hashes:** `parse_package` verifies every image and file SHA-256
  (`BAD_BLOB_HASH`). `verify_package` repeats the layout and hash checks.

## Limits

The constants live in `pcm_limits.hpp` and match the contract and
`tools/pcmod/pcmod/limits.py`:

| Limit | Value |
| --- | --- |
| Package size | 8 GiB |
| Manifest size | 8 MiB |
| JSON values in manifest | 1,500,000 |
| JSON nesting depth | 6 |
| Image size | 64 MiB |
| Images per package | 16 |
| Sections per image | 96 |
| Relocations per image | 1,000,000 |
| Imports per image | 16,384 |
| Exports per image | 8,192 |
| TLS callbacks per image | 256 |
| Files per package | 32,768 |
| Path / key / name bytes | 240 / 255 / 255 |
| Section flag mask | 31 (`R=1`, `W=2`, `X=4`, code `=8`, initialized `=16`) |

The JSON value budget bounds parser memory independently of the manifest byte
size: every object, array and scalar counts as one value, and the parser stops
with `BAD_LIMIT` before allocating beyond the budget.

## Error handling and resource guarantees

- With exceptions enabled, no C++ exception crosses the public API.
  Allocation failure returns `OutOfMemory`; unexpected failures return
  `Internal`. Error-string assignment is guarded and cannot throw. On failure
  `err`, when given, receives a short message when allocation allows.
- The runtime also compiles with `-fno-exceptions -fno-rtti` for loader
  builds. In that mode exception-only guards are omitted; allocation failure
  ends the process and a C++ exception cannot be caught. All validation
  statuses, relocations, import binding and output clearing on ordinary
  failures behave the same.
- The new `pcm_exceptions.hpp` defines `PCM_HAS_EXCEPTIONS` from the compiler
  flags. `tests/pcm_runtime/run_tests.sh` builds and runs no-exceptions test
  binaries in addition to the normal sanitizer builds.
- `parse_package` clears `out` on failure (including `data` and `size`). On
  success `out.data` points to the caller's buffer and `out.size` is its size.
- Validation uses overflow-safe arithmetic and reads only inside
  `[data, data + size)`.
- `map_image` and `unmap_image` are not thread-safe on the same `out` object;
  the library has no shared mutable state, so independent calls are safe.
- Package data is read in memory; a package up to the 8 GiB limit must fit in
  the caller's address space.

## Tests

```sh
./tests/pcm_runtime/run_tests.sh
```

The runner builds four host binaries with `clang++` (C++17,
`-Wall -Wextra -Werror`, AddressSanitizer and UndefinedBehaviorSanitizer) and
runs them:

- `test_support` — limits, status names, CRC-32, SHA-256 and JSON parser
  vectors and rejection cases.
- `test_pcm_runtime` — package parsing and verification, corruptions, schema
  attacks, mapping with a mock PAL and resolver, relocations, W^X refusal,
  failure cleanup and API misuse.
- `test_pcm_layout` — pure target-address layout, relocations, import
  binding, merged protection runs, argument and overflow checks, failure
  clearing and parity with `map_image`.
- `test_fuzz` — deterministic mutation fuzzing of packages, random buffers,
  structured manifest mutations and allocation accounting.

Fixture packages are generated at test time by
`tests/pcm_runtime/gen_fixture_pkg.py` with Python 3.11 and the synthetic PE
builder in `tools/pcmod/tests/pe_builder.py`. No Windows binaries are stored
in the repository. No test executes converted Windows code.

## Scope and limitations

- The runtime does not provide Win32, ViceHook or VISE shims and has no
  resolver implementation. The host supplies the PAL and the import resolver.
  `pcm` does not yet map import keys to callable addresses.
- `map_image` never calls an image's entry point, TLS callbacks or
  initializers. It reports `entry_rva`, `has_entry` and `tls_callbacks` so a
  host can act after mapping.
- Exception (`.pdata`) data is kept inside the flat image but is not processed.
- Package files (data, scripts, plugins, vehicle-pack assets) are listed in
  `PcmPackage::files` with offsets and hashes; the runtime does not unpack or
  load them.
- There is no console loader integration, no console test and no execution of
  converted Windows code in this phase.

Part of RetailStack, created and maintained by **github.com/0xFlan**.
License and third-party notice files are in the repository root.
