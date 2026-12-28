# tools/rsmod — `.rsmod` pack tools (MIT)

`rs-modvalidate`, `rs-modpack`, and `rs-modsign` implement the frozen
`rs-mod/1` contract in `docs/contracts/FORMATS.md` and
`schemas/rsmod-1.schema.json`. They use Python 3.11 and the standard library
only. They never execute pack content and never touch the console or network.

## Commands

```sh
# Validate an unpacked directory or .rsmod ZIP
python3.11 tools/rsmod/rs-modvalidate PATH [--allow-unsigned] [--pubkey HEX] [--allow-builtin]

# Build a deterministic .rsmod from an unpacked directory
python3.11 tools/rsmod/rs-modpack SRC_DIR --out FILE.rsmod [--allow-unsigned] [--pubkey HEX] [--allow-builtin]

# Sign an unpacked pack directory in place (updates manifest.json + writes manifest.sig)
python3.11 tools/rsmod/rs-modsign keygen --seed-out SEED --pub-out PUB
python3.11 tools/rsmod/rs-modsign sign SRC_DIR --seed SEED
python3.11 tools/rsmod/rs-modsign verify PACK --pubkey HEX
```

The scripts are executable (`#!/usr/bin/env python3.11`) and add their own
folder to `sys.path`, so they also work from any directory.

## Behavior

- Output is one JSON report on stdout. Exit codes: `0` valid, `2` usage
  (bad flags, missing arguments, malformed `--pubkey`), `3` pack refused.
- Named refusal codes follow `FORMATS.md` section 4 (`BAD_ZIP`,
  `UNSAFE_PATH`, `DUPLICATE_PATH`, `ENCRYPTED_ENTRY`, `TOO_LARGE`,
  `BAD_JSON`, `SCHEMA`, `HASH_MISMATCH`, `SIZE_MISMATCH`, `FILE_SET`,
  `UNKNOWN_FIELD`, `SIGNATURE_MISSING`, `SIGNATURE_BAD`,
  `BUILTIN_REFUSED`, plus `BAD_PACK`, `BAD_KEY`, `OUTPUT_EXISTS`, `IO_ERROR`).
- JSON is parsed strictly: UTF-8 only, no BOM, no duplicate keys, no
  `NaN`/`Infinity`, no trailing data, no unknown fields.
- ZIP and directory forms validate with the same file-set, hash, size and
  quota rules. ZIP safety rejects directories, symlinks, encrypted entries,
  duplicate names, path traversal, absolute paths, backslashes, non-POSIX
  characters and oversized entries before extraction.
- Without `--allow-unsigned` a pack must carry `manifest.signature` and a
  64-byte `manifest.sig`; `--pubkey` verifies the Ed25519 signature over
  `RSMOD1-SIG-V1\0` + raw `manifest.json` bytes.
- `rs-modpack` sorts entries, uses DOS timestamp 1980-01-01 00:00:00, no
  extra fields, deflate level 9, and re-validates the archive before it
  atomically replaces `--out`. It refuses output inside `inputs/` or inside
  the source directory.
- `rs-modsign` signs the exact new manifest bytes and rolls the directory
  back if the signed pack does not pass verification. `keygen` writes both
  files mode 0600 and never overwrites an existing file.
- `rs-modpack`/`rs-modvalidate` only check `bytecode_version` as an integer
  and the file hash. They do not compile or run Luau bytecode; the loader
  must match the pinned VM bytecode version before running.

## Library layout

- `rsmodlib.py` — strict JSON, schema subset, safe container loading,
  semantic checks, deterministic packing, signing.
- `ed25519.py` — pure-Python RFC 8032 Ed25519 (seed/private key model).
  Not constant-time; it is an offline signing tool.
- `tests/test_rsmod.py` — unit and CLI tests; run `./run_tests.sh`.

## Limits of this piece

- No Luau compiler, VM or bytecode decoder is present.
- No live loader integration (the C simulator in `host/modhost/` covers the
  host API, not `.rsmod` execution).
- Contract questions or inconsistencies must be reported to the contract
  owner; tools do not edit `docs/contracts/` or `schemas/`.
