# assets — Phase A host recipes and M0 tooling (MIT)

`assets/rs_assets/` is the offline reference compiler and simulator for the
two Phase A (no code read/write) memory recipes from the asset-loader design
(report 03, §3-C and M1):

1. **`text_in_place`** — replace a loaded text label with a shorter or
   equal-length UTF-8 string.
2. **`scalar_patch`** — patch a verified scalar value (at most 8 bytes) in a
   simulated readable+writable mapping.

**Host-only and synthetic.** The code never opens real game files, never
reads or writes real game memory, and is not the on-console payload. The
caller supplies a synthetic `bytearray` (or writable byte `memoryview`) that
stands in for a slot the on-console loader has already found. PRD0 table
lookup, process memory access, game-thread `mmap` and DMAP copies belong to
later milestones (M1 console work) and are not in this module.

## Recipe bundle format (`rs-recipe/1`)

A bundle is strict UTF-8 JSON (no BOM, no duplicate keys, no `NaN`/`Infinity`,
no trailing data, no unknown fields, no unpaired surrogates, at most 65,536
bytes; for a Python dict input the same limit applies to its compact UTF-8
JSON encoding), with 1 to 64 recipes and unique names:

```json
{
  "format": "rs-recipe/1",
  "recipes": [
    {
      "name": "label_short",
      "kind": "text_in_place",
      "label": "EXAMPLE_LABEL",
      "old": "Stock label",
      "new": "Short"
    },
    {
      "name": "mass_patch",
      "kind": "scalar_patch",
      "pattern_hex": "deadbeef",
      "pattern_offset": 4,
      "old_hex": "0000c842",
      "new_hex": "0000a042",
      "alignment": 4,
      "permissions": "rw",
      "expected_matches": 1
    }
  ]
}
```

### `text_in_place`

| Field | Rule |
| --- | --- |
| `name` | `^[a-z0-9][a-z0-9_.-]{0,63}$`, unique in the bundle |
| `kind` | `"text_in_place"` |
| `label` | optional, 1–64 ASCII label characters `[A-Za-z0-9_.-]` |
| `label_hash` | optional uint32 joaat hash; at least one of `label`/`label_hash` is required; if both are present they must match |
| `old` | optional UTF-8 string (no NUL, at most 512 bytes); when present it is a check and the new string must fit its byte length |
| `new` | required UTF-8 string (no NUL, at most 512 bytes; may be empty) |

Apply behavior (synthetic buffer):

- The caller passes `offset` (start of the NUL-terminated old string) and an
  optional `slot_length`. The string terminator must lie inside the buffer
  and bounded slot, within `max_text_bytes + 1` bytes; otherwise the call is
  refused (`BAD_TARGET` / `OUT_OF_BOUNDS`).
- If the recipe has `old`, those bytes must equal the buffer's old string
  (`CHECK_FAILED`).
- The new string must be no longer than the old string in UTF-8 bytes
  (`TOO_LONG`). Phase A cannot grow text; longer text needs a later Phase B
  table overlay.
- The write is `new + NUL + zero padding` to the end of the old string slot
  (old string bytes + its NUL). Everything after that region is untouched.
- The write is read back. `restore(buffer, receipt)` writes the exact old
  region back, but only if the target still holds the applied bytes
  (`STATE` otherwise).

### `scalar_patch`

| Field | Rule |
| --- | --- |
| `name` | same name rule, unique in the bundle |
| `kind` | `"scalar_patch"` |
| `pattern_hex` | hex bytes, 1–64 bytes (even-length hex string) |
| `pattern_offset` | integer 0–4096: target offset from the start of the match |
| `old_hex` / `new_hex` | hex bytes, 1–8 bytes each, same length |
| `alignment` | 1, 2, 4 or 8 |
| `permissions` | must be `"rw"` (read+write only; anything else is `PERMISSION_DENIED`) |
| `expected_matches` | must be 1 |

Apply behavior (synthetic buffer):

- Apply accepts only a readable+writable buffer (`permissions="rw"`).
- It scans the whole buffer for exact pattern occurrences, including
  overlapping matches. The match count must be exactly 1, or the call is
  refused (`MATCH_COUNT`).
- `target = match_start + pattern_offset`; the target must be in bounds, and
  `base_address + target` must be aligned to `alignment` (`ALIGNMENT`).
- The bytes at the target must equal `old_hex` (`CHECK_FAILED`).
- The single write of at most 8 bytes is read back. `restore` checks that
  the target still holds `new_hex`, then writes `old_hex` back and verifies.

## Python API

```python
import sys
sys.path.insert(0, "assets")
from rs_assets import compile_bundle, apply_text, apply_scalar, restore

bundle = compile_bundle(open("recipes.json", "rb").read())
text_recipe, scalar_recipe = bundle.recipes

buf = bytearray(b"Stock label\x00tail")
receipt = apply_text(buf, text_recipe, offset=0)
restore(buf, receipt)

mem = bytearray(b"ABCD" + bytes.fromhex("deadbeef0000c842"))
receipt = apply_scalar(mem, scalar_recipe, permissions="rw", base_address=0)
restore(mem, receipt)
```

Public names: `compile_recipe`, `compile_bundle`, `apply_text`, `apply_scalar`,
`restore`, types `TextRecipe`, `ScalarRecipe`, `RecipeBundle`, `Receipt`,
`RecipeRefusal`, and `joaat`. Compiled recipes are frozen dataclasses; `joaat`
returns the 32-bit GTA label hash (case-insensitive). Apply also checks the
fields of a directly constructed recipe, so invalid fields are refused even
when the compiler is bypassed.

## Named refusal codes

`BAD_JSON`, `SCHEMA`, `UNKNOWN_FIELD`, `UNSAFE_VALUE`, `TOO_LONG`,
`TOO_LARGE`, `DUPLICATE_NAME`, `RECIPE_TYPE`, `BAD_BUFFER`, `OUT_OF_BOUNDS`,
`ALIGNMENT`, `PERMISSION_DENIED`, `CHECK_FAILED`, `MATCH_COUNT`, `BAD_TARGET`,
`READBACK`, `STATE`.

## Limits of this piece

- No PRD0 parser, no label lookup, no real process memory, no C payload or
  host ABI binding yet.
- No L1 streaming, archive diffs, texture/model/map/audio changes, or writes
  to files on disk. Scalar patches live only for the game session.
- No real game data, keys, saves or extracted text in this folder or its
  tests.
- Contract questions or inconsistencies must be reported to the contract
  owner; this folder does not edit `docs/contracts/` or `schemas/`.

## Files and tests

- `rs_assets/recipes.py` — strict JSON, compiler, synthetic apply/restore.
- `rs_assets/__init__.py` — public exports.
- `assets/tests/test_recipes.py` — unit tests; run
  `./tests/assets/run_tests.sh` (from the project root) or
  `python3.11 -m unittest discover -s assets/tests -p 'test_*.py' -v`.
