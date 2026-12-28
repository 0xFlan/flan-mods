# tools/rspack — `.rspack` pack tools (MIT)

`rs-rspack` validates, packs and signs asset packs that follow the frozen
`rs-asset-pack/1` contract in `docs/contracts/FORMATS.md` §3–4,
`schemas/rspack-1.schema.json` and `schemas/limits.json`. It uses Python 3.11
and the standard library only. It never runs pack content, uses no network,
and touches no console or stock game files.

## Commands

```sh
# Validate an unpacked directory or .rspack ZIP
python3.11 tools/rspack/rs-rspack validate PACK \
    [--allow-unsigned] [--pubkey HEX] [--sig-bypass-active]

# Build a deterministic .rspack ZIP from an unpacked directory
python3.11 tools/rspack/rs-rspack pack SRC_DIR --out FILE.rspack \
    [--allow-unsigned] [--pubkey HEX] [--sig-bypass-active] [--force]

# Create a 32-byte Ed25519 seed and public key (both mode 0600)
python3.11 tools/rspack/rs-rspack keygen --seed-out SEED --pub-out PUB

# Sign an unpacked pack directory in place (updates manifest.json, writes manifest.sig)
python3.11 tools/rspack/rs-rspack sign SRC_DIR --seed SEED
```

The script is executable (`#!/usr/bin/env python3.11`) and adds its own folder
to `sys.path`, so it also works from another directory. `--pubkey` accepts 64
hex characters, with or without a `0x` prefix.

## Behavior

- Output is one JSON object on stdout. Exit codes: `0` valid/ok, `2` usage
  (bad flags, missing arguments, malformed `--pubkey`, same key output path),
  `3` pack refusal or I/O error.
- Strict JSON: UTF-8 only, no BOM, no duplicate keys, no `NaN`/`Infinity`,
  no trailing data, no unknown fields, no unpaired surrogates.
- ZIP and directory forms apply the same file-set, hash, size and quota
  checks. Safe container loading rejects directory entries, symlinks,
  encrypted entries, duplicates, absolute or traversal paths, backslashes,
  non-POSIX characters and oversized entries before extraction. Declared
  sizes are checked before reading; reads are capped again during extraction.
  Permissions-only ZIP external attributes are accepted as regular files.
- `verify.json` (`rs-asset-verify/1`) is required and listed in
  `manifest.files` with role `verify`. Its own `files` list covers **every
  payload file except `manifest.json`, `manifest.sig` and `verify.json`**
  (a file cannot hash itself). The validator checks that `verify.json` hashes
  to `verify_sha256`, that both file lists match the container, and that
  override ids and shared fields match `manifest.overrides`.
- Overlay packs (`mode: "overlay"`) need at least one overlay-role file and
  every override must be `l1_stream`. Patch packs (`mode: "patch"`) need
  `pack.rpf` with role `donor_rpf`; every override is `same_size` and reads
  from an overlay-role file or `pack.rpf`. Donor archives are validated by
  hash, size and declaration only; `rs-rspack` does not parse, sign or mount
  RPF9 archives.
- `rebuild` and `new` packs are refused with `MODE_REFUSED` unless
  `--sig-bypass-active` is given. That flag allows structural validation for
  research only; it never bypasses hashes or signatures and v1.0 never mounts
  these modes.
- Signed packs carry `signature: {alg: "ed25519", file: "manifest.sig"}` in
  `manifest.json` and a 64-byte `manifest.sig` at pack root. The signing input
  is the exact prefix `RSPACK1-SIG-V1\0` plus the raw `manifest.json` bytes.
  With `--pubkey` the signature is verified; without it, structure only is
  checked and the report shows `"signature_verified": null`. An unsigned pack
  is refused unless `--allow-unsigned` is given (explicit developer mode).
  Signing proves authorship, not safety.
- `pack` requires an unpacked directory source. Entries are sorted by path
  with DOS timestamp 1980-01-01 00:00:00, no extra fields or comments, deflate
  level 9 and fixed mode bits. The same inputs give the same ZIP bytes. The
  new ZIP is re-opened and validated before it atomically replaces `--out`.
  Existing output requires `--force`. Output inside `inputs/`, `local-keys/`
  or the source directory is refused.
- `sign` validates the pack first, writes `manifest.json` and `manifest.sig`
  atomically with rollback on failure, and re-validates with the new public
  key. It refuses packs inside `inputs/`. It does not sign `rebuild`/`new`
  research packs (those stay refused by default).
- `keygen` creates fresh random keys with mode 0600, never overwrites, and
  refuses paths inside `inputs/` (keys belong in `local-keys/`, which is
  gitignored).
- `ed25519_verify.py` contains pure-Python RFC 8032 Ed25519 verify and sign
  helpers. They are not constant-time; this is an offline host tool.

## Limits (from `schemas/limits.json`)

| Rule | Value |
| --- | ---: |
| total uncompressed pack | 134,217,728 bytes |
| files in `manifest.files` | 128 |
| `manifest.json` / `verify.json` | 262,144 bytes each |
| all overlay-role files together | 33,554,432 bytes |
| donor `pack.rpf` | 100,663,296 bytes |
| overrides | 256 |
| one override `data_length` | 8,388,608 bytes |
| paths | 255 characters |
| IDs / name / author / version | 32 / 64 / 64 / 32 bytes |

Other hard rules: `lead_zero_bytes` must be 16, `alignment_preserved` must
be `true`, `data_length <= row_ceiling`, `data_offset + data_length` must fit
the data file, and `new_sha256` must equal the hash of the declared data
slice. One `override` is required at minimum.

## Named refusal codes

`BAD_ZIP`, `UNSAFE_PATH`, `DUPLICATE_PATH`, `ENCRYPTED_ENTRY`, `TOO_LARGE`,
`BAD_JSON`, `SCHEMA`, `UNKNOWN_FIELD`, `HASH_MISMATCH`, `SIZE_MISMATCH`,
`FILE_SET`, `MODE_MISMATCH`, `MODE_REFUSED`, `VERIFY_MISMATCH`,
`SIGNATURE_MISSING`, `SIGNATURE_BAD`, `OUTPUT_EXISTS`, `BAD_KEY`, `IO_ERROR`.
The CLI also reports `USAGE` (exit 2) JSON on stdout for bad flags,
missing arguments, malformed `--pubkey` and bad key-output arguments.

## Files

- `rs-rspack` — CLI (validate, pack, keygen, sign).
- `rspacklib.py` — strict JSON, schema subset, container readers, cross-field
  checks, deterministic packer, key generation and signing.
- `ed25519_verify.py` — pure-Python RFC 8032 Ed25519 verify/sign helper.
- Tests: `tests/rspack/run_tests.sh` (57 tests; library, traps, signatures,
  limits, fuzz and CLI).

## Limits of this piece

- Host validation only. It does not parse RPF9/PRD0/ETPF data, encrypt or
  decrypt real archives, or implement the on-console validator.
- Pack content is never executed. P0 asset recipes are separate:
  `assets/README.md`.
- No real game data, keys or extracted game text belong in a `.rspack` or in
  this repository.
- Contract questions or inconsistencies must be reported to the contract
  owner; tools do not edit `docs/contracts/` or `schemas/`.
