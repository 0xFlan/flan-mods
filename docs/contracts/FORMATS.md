# Pack formats v1 — frozen contract

Status: **FROZEN** (2026-12-27). Schemas: `schemas/rsmod-1.schema.json`,
`schemas/rspack-1.schema.json`, `schemas/limits.json`. Design of record:
`../../../docs/xom-research-2026-12-26/audit-retail-stack-2026-12-27/debate/30-rebuttal-final-design.md`
§4.3 and §5. Any change needs a new format string (`rs-mod/2`,
`rs-asset-pack/2`) and validator/version bump; v1 stays readable.

Two pack types:

- **`.rsmod`** — a Luau mod pack (`rs-mod/1`).
- **`.rspack`** — an asset pack (`rs-asset-pack/1`).

A pack is a **deterministic ZIP** for distribution, or an unpacked
directory for local development (`rs-modvalidate <dir>`). Pack contents
are data only; validators never execute code, Java script, Lua, or
binaries. Keys, game bytes, archives and extracted game text are never
part of a pack or of this repository.

## 1. Common container rules

- ZIP (or directory) entries use relative POSIX paths. Allowed characters:
  `A-Z a-z 0-9 . _ - /`. No absolute path, no leading `/`, no backslash,
  no `..` anywhere in a path, no empty or trailing `/`, no duplicate name,
  no symlink, no encrypted entry, no extra field that changes data.
- `manifest.json` sits at the pack root, UTF-8 JSON with no BOM, no
  comments and no duplicate keys. Strict schema: **unknown fields are
  rejected** (`additionalProperties: false`). No trailing data accepted.
- SHA-256 values are 64 lowercase hex characters. Sizes are decimal bytes
  measured on the **extracted** data. Validators reject an entry before
  extracting more than its cap (zip-bomb guard; total cap also applies).
- Deterministic packing: entries sorted by path, fixed DOS timestamp
  1980-01-01 00:00:00, no extra fields, deflate level 9 (or stored). The
  same inputs must give the same bytes.
- IDs: `^[a-z0-9][a-z0-9_.-]{1,31}$` (2–32 chars). Versions are
  semver-like: `^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)([-+][0-9A-Za-z.-]+)?$`
  (max 32 chars). Names and authors: 1–64 bytes.
- Quotas are loaded from `schemas/limits.json`; the values below must
  match it. A validator returns a named error on the first failed rule.
- Optional signature: raw 64-byte Ed25519 detached signature file
  `manifest.sig` at pack root. Signing input is the exact ASCII prefix
  followed by the raw `manifest.json` bytes:
  - `.rsmod`: `RSMOD1-SIG-V1\0` + `manifest.json`
  - `.rspack`: `RSPACK1-SIG-V1\0` + `manifest.json`

  The manifest must carry `"signature": {"alg": "ed25519", "file":
  "manifest.sig"}` when signed. `manifest.sig` is not listed in `files`
  (it cannot hash itself). A validator with no public key checks structure
  only; with `--pubkey` it verifies. Default loader policy refuses a
  missing signature; an explicit developer mode (`--allow-unsigned`)
  allows it for local mods. Signing proves authorship, not safety.

## 2. `.rsmod` — `rs-mod/1`

Layout (only these paths are allowed):

```
manifest.json          required (not listed in files)
manifest.sig           optional, 64 bytes, only when signature is present
scripts/<name>.luac    precompiled Luau bytecode; 1..8 files; entry must be here
config.json            optional defaults (object; <= 32768 bytes)
icon.png               optional PNG; <= 65536 bytes
README.md              optional docs; <= 65536 bytes
```

`manifest.json` fields:

| Field | Rule |
| --- | --- |
| `format` | `"rs-mod/1"` |
| `id`, `name`, `version`, `author` | common rules |
| `api_major` / `api_minor` | `1` / `0` |
| `kind` | `"luau"` for user packs; `"builtin"` only for internal fixtures with an explicit flag |
| `capabilities` | unique subset of `player,vehicle,world,movement,ui,config,events,assets,hooks`; max 9 |
| `entry` | `scripts/<name>.luac`; must be one of `files` |
| `files` | 1..64 entries `{path, sha256, size}` covering **every** file except `manifest.json` and `manifest.sig`; no missing, extra, duplicate or unreferenced file |
| `bytecode_version` | integer >= 1; the loader must match its pinned Luau VM's supported bytecode version before running; validator checks the field and hash, not execution |
| `config_schema` | optional, <= 16 keys `{key, type, default?, min?, max?, step?, choices?, max_len?}`; key regex `^[a-z0-9][a-z0-9_.-]{0,63}$`; type `bool|int|float|string|choice` |
| `icon` | optional; must be `"icon.png"`, which must be in `files` |
| `docs` | optional; must be `"README.md"`, which must be in `files` |
| `signature` | optional `{alg:"ed25519", file:"manifest.sig"}` |

Cross-field rules:

- Every `files[].path` must be one of the allowed paths, and the file set
  must equal the set of non-manifest/non-signature files in the container.
- `config.json`, if present, must be a JSON object and is listed in
  `files`; each key must be declared in `config_schema`, and its value must
  pass the same type, range, step, choice and length rules as `default`.
  Unknown keys in `config.json` are rejected.
- `config_schema` (0..16 entries; unique keys matching the key regex):
  unknown fields are rejected by the schema. The validator enforces these
  type-specific rules; the JSON schema is deliberately looser, so the
  validator is authoritative:
  - `bool`: only `key`, `type`, and optional `default` (JSON bool).
    `min`, `max`, `step`, `choices`, and `max_len` are refused.
  - `int`: optional `min`, `max`, `step`, `default`. `min` and `max` are
    finite numbers, with `min <= max` when both exist. `step` is a finite
    number `> 0` with an integer value (for example `2` or `2.0`; `0.5` is
    refused). `default` must be a JSON integer (not a bool) and must
    satisfy `min`/`max`/`step`. `choices` and `max_len` are refused.
  - `float`: the same `min`/`max`/`step` rules, except `step` may be any
    finite number `> 0`. `default` must be a finite JSON number (integer
    or float, not a bool) and must satisfy `min`/`max`/`step`. `choices`
    and `max_len` are refused.
  - `string`: optional `max_len` integer 1..256 (UTF-8 bytes; 256 when
    absent), and optional `default` string whose UTF-8 length is at most
    `max_len`. `min`, `max`, `step`, and `choices` are refused.
  - `choice`: required `choices` array of 2..16 unique strings, each
    1..64 UTF-8 bytes; optional `default` must be a string in `choices`.
    `min`, `max`, `step`, and `max_len` are refused.
  - `default` is checked with the same type, range, step, choice and
    length rules as a `config.json` value. For numeric types, step
    alignment is measured from `min` when present, otherwise from `0`:
    `(value - origin) / step` must be an integer within a small
    floating-point tolerance (`1e-9 * max(1, |q|)`).
- `scripts/` files must be in `files`, each <= 262144 bytes; at most 8.
- `.rsmod` limits: total uncompressed <= **1048576** bytes, files <= 64,
  `manifest.json` <= 65536, `config.json` <= 32768, `icon.png` <= 65536,
  `README.md` <= 65536, config keys <= 16, config string <= 256 bytes,
  paths <= 120 chars. `builtin` packs are not user-installable and are
  rejected unless the caller passes an internal flag.

Unpacked directory form: same files, no `manifest.sig` unless signed;
validators hash the files on disk. ZIP and directory forms of the same
pack must validate identically.

## 3. `.rspack` — `rs-asset-pack/1`

Layout:

```
manifest.json    required (not listed in files)
manifest.sig     optional, 64 bytes
verify.json      required, listed in files with role "verify"
overlay.bin      or other data files (role "overlay"); L1 diff bytes
pack.rpf         optional donor (role "donor_rpf"), same-size P0 copies only
```

Modes:

| `mode` | Meaning | Default validator |
| --- | --- | --- |
| `overlay` | L1 lazy-stream diffs; every override is `l1_stream`; data comes from files with role `overlay` | accepted |
| `patch` | same-size RPF9 P0 donor; requires `pack.rpf` (role `donor_rpf`) and every override `same_size` | accepted as donor (not mounted directly) |
| `rebuild` | rebuilt archive under a stock name | **refused** unless `--sig-bypass-active` (research; never v1.0 default) |
| `new` | register a new archive/pack/rows | **refused** unless `--sig-bypass-active` (research; never v1.0 default) |

`manifest.json` fields:

| Field | Rule |
| --- | --- |
| `format` | `"rs-asset-pack/1"` |
| `id`, `name`, `version`, `author` | common rules |
| `mode` | `overlay`, `patch`, `rebuild`, or `new` |
| `game_build` | `"01.003.001"` |
| `files` | 2..128 entries `{path, sha256, size, role}`; roles `overlay`, `donor_rpf`, `verify`, `extra`; every non-manifest/non-signature file in the container is covered exactly once, including `verify.json` with role `verify` |
| `verify_file` | `"verify.json"`; must be in `files` with role `verify` |
| `verify_sha256` | SHA-256 of the raw `verify.json` bytes |
| `overrides` | 1..256 entries, fields below |
| `signature` | optional `{alg:"ed25519", file:"manifest.sig"}` |

Override fields:

| Field | Rule |
| --- | --- |
| `id` | `^[a-z0-9][a-z0-9_.-]{0,31}$`, unique within the pack |
| `archive` | safe path ending in `.rpf` (the stock archive name or relative nested path) |
| `archive_sha256` | SHA-256 of the stock archive on the user's own copy |
| `entry` | safe relative path inside the archive |
| `entry_joaat` | optional uint32 joaat hash when known from the user's archive |
| `mode` | `l1_stream` for overlay packs, `same_size` for patch packs |
| `data_file` | must be in `files`; role `overlay` for `l1_stream`; for `same_size` it is an overlay data file (role `overlay`) or `pack.rpf` (role `donor_rpf`) |
| `data_offset` | integer >= 0; `data_offset + data_length` must fit inside `data_file` size |
| `data_length` | 1..8388608 bytes; must be <= `row_ceiling` |
| `old_sha256` / `new_sha256` | SHA-256 of stock bytes and replacement bytes; `new_sha256` must equal the hash of the slice `data_file[data_offset : data_offset+data_length]` |
| `row_ceiling` | replacement budget of the stock row (same-size P0: stored/decoded size ceiling) |
| `lead_zero_bytes` | must be 16 (PS5 16 zero lead bytes are preserved) |
| `alignment_preserved` | must be `true` |

Cross-field rules:

- `overlay`: every override mode is `l1_stream`; every `data_file` has role
  `overlay`; at least one overlay data file exists.
- `patch`: requires at least one `pack.rpf` with role `donor_rpf`; every
  override mode is `same_size`; `data_file` is an overlay data file (role
  `overlay`) or `pack.rpf` (role `donor_rpf`). P0 on-console rules require
  a donor archive with a valid signature (report 04 §5.5); host
  `rs-rspack` v1.0 checks donor bytes by hash, size and declaration only
  and does not parse RPF9 or verify donor signatures. P0 packs are host
  validation/donor sources for L1 diffs, not mounted directly in game.
- `rebuild` / `new`: refused by default; only a research flag allows
  structural validation, and the host still does not mount them in v1.0.
- `verify.json` (`rs-asset-verify/1`): `{format, files, overrides,
  all_checks}`. `files` repeats `{path, sha256, size}` for every container
  payload file **except `manifest.json`, `manifest.sig`, and `verify.json`
  itself** (a file cannot contain its own SHA-256; listing `verify.json`
  in `verify.files` is refused). `manifest.files` still lists every
  non-manifest/non-signature file exactly once, including `verify.json`
  with role `verify`. `overrides` repeats per-id `{id, offset, length,
  old_sha256, new_sha256, row_ceiling, lead_zero_bytes,
  alignment_preserved}`. `offset` is the archive body offset on the user's
  copy; `all_checks` must be `true`. The validator checks that
  `verify.json` hashes to `verify_sha256`, its file list matches the
  container payload files (excluding those three), its override id set
  equals `manifest.overrides` ids, and every shared field matches. It is a
  declaration by the packer, not a substitute for the on-console validator
  and fail-open stock fallback.
- Limits: total uncompressed <= **134217728** bytes, files <= 128,
  `manifest.json` and `verify.json` <= 262144 each, total overlay-role
  files <= 33554432, donor `pack.rpf` <= 100663296, overrides <= 256,
  `data_length` <= 8388608, paths <= 255 chars.
- No keys, no private TOC/RSA material, no full game archive, no extracted
  game text, no save data. A `.rspack` contains only user-authored
  replacement bytes and metadata.

## 4. Validation behavior (shared by all validators)

1. Parse container safely (reject path traversal, duplicates, symlink,
   encryption, oversize entry or total before reading full data).
2. Parse JSON strictly (UTF-8, no duplicate keys, unknown fields fail),
   then schema-check against `schemas/*.schema.json`.
3. Cross-check file list, hashes, sizes, roles, modes, overrides,
   `verify.json`, and quotas from `schemas/limits.json`.
4. Optional signature: if `signature` is present, require `manifest.sig`
   (64 bytes); verify with `--pubkey` when given. Without it, check
   structure only. Unsigned is allowed only with `--allow-unsigned`.
5. Print a JSON report (`ok`, `format`, `id`, counts, errors with named
   codes). Never print key material or game bytes. Exit 0 only if `ok`.
6. Never execute pack content, never write into `inputs/` or stock files.
   Packer tools write only to an explicit `--out` path (or `build/`).

Named refusal codes (examples): `BAD_ZIP`, `UNSAFE_PATH`, `DUPLICATE_PATH`,
`ENCRYPTED_ENTRY`, `TOO_LARGE`, `BAD_JSON`, `SCHEMA`, `HASH_MISMATCH`,
`SIZE_MISMATCH`, `FILE_SET`, `UNKNOWN_FIELD`, `MODE_MISMATCH`,
`VERIFY_MISMATCH`, `SIGNATURE_MISSING`, `SIGNATURE_BAD`, `MODE_REFUSED`,
`BUILTIN_REFUSED`.

## 5. Quota summary (must equal `schemas/limits.json`)

| Rule | `.rsmod` | `.rspack` |
| --- | ---: | ---: |
| max total uncompressed | 1,048,576 | 134,217,728 |
| max files | 64 | 128 |
| manifest / verify max | 65,536 | 262,144 each |
| scripts / overrides max | 8 scripts, 262,144 each | 256 overrides, 8,388,608 each |
| config / overlay max | 32,768 | 33,554,432 total overlay |
| icon / donor max | 65,536 | 100,663,296 |
| docs | 65,536 | — |
| config keys / string | 16 / 256 bytes | — |
| id / name / author / version | 32 / 64 / 64 / 32 | 32 / 64 / 64 / 32 |
| path max | 120 | 255 |
