"""Phase A text/scalar recipes: compile, apply and restore (host-only).

This module is the offline reference and simulator for the P0 recipe lane
from the asset-loader design (report 03, section 3-C and M1):

* ``text_in_place``: locate a loaded label string slot (the host passes the
  synthetic buffer offset), verify optional old text, require the new UTF-8
  string to be no longer than the old one, write the new string + NUL, and
  zero-fill the rest of the old string slot.
* ``scalar_patch``: find one exact pattern match in a simulated rw mapping,
  require the expected old bytes at an aligned target, write at most 8 new
  bytes, read back, and allow an exact restore.

There is no PRD0 table parser and no real game memory access here. The
synthetic buffer stands in for a target that the on-console loader has
already located and checked. All writes are bounded and verified.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

RECIPE_FORMAT = "rs-recipe/1"
MAX_BUNDLE_BYTES = 65536
MAX_RECIPES = 64
MAX_SCALAR_BYTES = 8
MAX_PATTERN_BYTES = 64
MAX_PATTERN_OFFSET = 4096
ALLOWED_ALIGNMENTS = (1, 2, 4, 8)

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_LABEL_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_HEX_RE = re.compile(r"^(?:[0-9a-fA-F]{2})+$")
_LIMITS_PATH = Path(__file__).resolve().parents[2] / "schemas" / "limits.json"


class RecipeRefusal(Exception):
    """Named refusal for an unsafe or unsupported recipe or target."""

    def __init__(self, code: str, message: str, path: str | None = None):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.path = path

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.path is not None:
            out["path"] = self.path
        return out


@lru_cache(maxsize=1)
def _max_text_bytes() -> int:
    with _LIMITS_PATH.open("r", encoding="utf-8") as fh:
        limits = json.load(fh)
    value = limits["api"]["max_text_bytes"]
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise RuntimeError("schemas/limits.json api.max_text_bytes is invalid")
    return value


MAX_TEXT_BYTES = _max_text_bytes()


# ---------------------------------------------------------------------------
# Strict JSON
# ---------------------------------------------------------------------------

def _no_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise RecipeRefusal("BAD_JSON", f"duplicate JSON key {key!r}")
        out[key] = value
    return out


def _reject_constant(token: str) -> Any:
    raise RecipeRefusal("BAD_JSON", f"invalid JSON constant {token!r}")


def _check_json_value(value: Any, path: str = "$", active: set[int] | None = None) -> None:
    if active is None:
        active = set()
    if value is None or isinstance(value, (bool, int)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise RecipeRefusal("BAD_JSON", f"non-finite number at {path}", path)
        return
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            raise RecipeRefusal("BAD_JSON", f"unpaired surrogate in string at {path}", path)
        return
    if isinstance(value, dict):
        marker = id(value)
        if marker in active:
            raise RecipeRefusal("BAD_JSON", f"cyclic container at {path}", path)
        active.add(marker)
        try:
            for key, item in value.items():
                if not isinstance(key, str):
                    raise RecipeRefusal("SCHEMA", f"object key at {path} is not a string", path)
                try:
                    key.encode("utf-8")
                except UnicodeEncodeError:
                    raise RecipeRefusal("BAD_JSON", f"unpaired surrogate in object key at {path}", path)
                _check_json_value(item, f"{path}.{key}", active)
        finally:
            active.discard(marker)
        return
    if isinstance(value, list):
        marker = id(value)
        if marker in active:
            raise RecipeRefusal("BAD_JSON", f"cyclic container at {path}", path)
        active.add(marker)
        try:
            for idx, item in enumerate(value):
                _check_json_value(item, f"{path}[{idx}]", active)
        finally:
            active.discard(marker)
        return
    raise RecipeRefusal("SCHEMA", f"value at {path} is not a JSON type", path)


def _parse_json(raw: bytes | bytearray | str) -> Any:
    if isinstance(raw, str):
        try:
            data = raw.encode("utf-8")
        except UnicodeEncodeError:
            raise RecipeRefusal("BAD_JSON", "recipe JSON has an unpaired surrogate")
    elif isinstance(raw, (bytes, bytearray)):
        data = bytes(raw)
    else:
        raise RecipeRefusal("SCHEMA", "recipe bundle must be JSON bytes, text or an object")
    if len(data) > MAX_BUNDLE_BYTES:
        raise RecipeRefusal("TOO_LARGE", f"recipe bundle is {len(data)} bytes; limit is {MAX_BUNDLE_BYTES}")
    if data.startswith(b"\xef\xbb\xbf"):
        raise RecipeRefusal("BAD_JSON", "UTF-8 BOM is not allowed")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise RecipeRefusal("BAD_JSON", "recipe JSON is not valid UTF-8")
    try:
        value = json.loads(text, object_pairs_hook=_no_duplicate_pairs, parse_constant=_reject_constant)
    except RecipeRefusal:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise RecipeRefusal("BAD_JSON", f"invalid recipe JSON: {exc}")
    try:
        _check_json_value(value)
    except RecursionError:
        raise RecipeRefusal("BAD_JSON", "recipe JSON is too deeply nested")
    return value


# ---------------------------------------------------------------------------
# Compiled recipe types
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TextRecipe:
    name: str
    label: str | None
    label_hash: int
    old_bytes: bytes | None
    new_bytes: bytes

    @property
    def kind(self) -> str:
        return "text_in_place"


@dataclass(frozen=True)
class ScalarRecipe:
    name: str
    pattern: bytes
    pattern_offset: int
    old: bytes
    new: bytes
    alignment: int
    permissions: str = "rw"
    expected_matches: int = 1

    @property
    def kind(self) -> str:
        return "scalar_patch"


Recipe = TextRecipe | ScalarRecipe


@dataclass(frozen=True)
class RecipeBundle:
    format: str
    recipes: tuple[Recipe, ...]

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(recipe.name for recipe in self.recipes)


@dataclass(frozen=True)
class Receipt:
    """Recorded write, used by ``restore`` to undo the exact change."""

    name: str
    kind: str
    offset: int
    original: bytes
    replacement: bytes
    label_hash: int | None = None
    alignment: int | None = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def joaat(text: str) -> int:
    """GTA label joaat hash (case-insensitive, 32-bit)."""
    if not isinstance(text, str):
        raise RecipeRefusal("SCHEMA", "joaat input must be a string")
    try:
        raw = text.lower().encode("utf-8")
    except UnicodeEncodeError:
        raise RecipeRefusal("BAD_JSON", "joaat input has an unpaired surrogate")
    value = 0
    for byte in raw:
        value = (value + byte) & 0xFFFFFFFF
        value = (value + (value << 10)) & 0xFFFFFFFF
        value ^= value >> 6
    value = (value + (value << 3)) & 0xFFFFFFFF
    value ^= value >> 11
    value = (value + (value << 15)) & 0xFFFFFFFF
    return value


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_keys(obj: dict[str, Any], required: set[str], optional: set[str], path: str) -> None:
    for key in obj:
        if key not in required and key not in optional:
            raise RecipeRefusal("UNKNOWN_FIELD", f"unknown field {key!r} at {path}", f"{path}.{key}")
    for key in sorted(required):
        if key not in obj:
            raise RecipeRefusal("SCHEMA", f"missing required field {key!r} at {path}", f"{path}.{key}")


def _text_bytes(value: Any, path: str, *, allow_empty: bool) -> bytes:
    if not isinstance(value, str):
        raise RecipeRefusal("SCHEMA", f"{path} must be a string", path)
    if "\x00" in value:
        raise RecipeRefusal("UNSAFE_VALUE", f"{path} must not contain a NUL character", path)
    try:
        raw = value.encode("utf-8")
    except UnicodeEncodeError:
        raise RecipeRefusal("BAD_JSON", f"{path} has an unpaired surrogate", path)
    if not raw and not allow_empty:
        raise RecipeRefusal("SCHEMA", f"{path} must not be empty", path)
    if len(raw) > MAX_TEXT_BYTES:
        raise RecipeRefusal("TOO_LONG", f"{path} is {len(raw)} UTF-8 bytes; limit is {MAX_TEXT_BYTES}", path)
    return raw


def _hex_bytes(value: Any, path: str, max_bytes: int) -> bytes:
    if not isinstance(value, str) or not _HEX_RE.fullmatch(value):
        raise RecipeRefusal("SCHEMA", f"{path} must be even-length hexadecimal bytes", path)
    raw = bytes.fromhex(value)
    if not (1 <= len(raw) <= max_bytes):
        raise RecipeRefusal("SCHEMA", f"{path} must be 1..{max_bytes} bytes", path)
    return raw


def _name(obj: dict[str, Any], path: str) -> str:
    name = obj.get("name")
    if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
        raise RecipeRefusal("SCHEMA", f"{path}.name must match [a-z0-9][a-z0-9_.-]{{0,63}}", f"{path}.name")
    return name


def _compile_text(obj: dict[str, Any], path: str) -> TextRecipe:
    _check_keys(obj, {"name", "kind", "new"}, {"label", "label_hash", "old"}, path)
    name = _name(obj, path)
    label: str | None = None
    if "label" in obj:
        raw_label = obj["label"]
        if not isinstance(raw_label, str) or not _LABEL_RE.fullmatch(raw_label):
            raise RecipeRefusal("SCHEMA", f"{path}.label must be 1..64 ASCII label characters", f"{path}.label")
        label = raw_label
    label_hash: int | None = None
    if "label_hash" in obj:
        raw_hash = obj["label_hash"]
        if not _is_int(raw_hash) or not (0 <= raw_hash <= 0xFFFFFFFF):
            raise RecipeRefusal("SCHEMA", f"{path}.label_hash must be a uint32 integer", f"{path}.label_hash")
        label_hash = raw_hash
    if label is not None:
        computed = joaat(label)
        if label_hash is not None and label_hash != computed:
            raise RecipeRefusal("CHECK_FAILED", f"{path}.label_hash does not match joaat(label)", f"{path}.label_hash")
        label_hash = computed
    if label_hash is None:
        raise RecipeRefusal("SCHEMA", f"{path} needs label or label_hash", path)

    old_bytes: bytes | None = None
    if "old" in obj:
        old_bytes = _text_bytes(obj["old"], f"{path}.old", allow_empty=True)
    new_raw = obj["new"]
    new_bytes = _text_bytes(new_raw, f"{path}.new", allow_empty=True)
    if old_bytes is not None and len(new_bytes) > len(old_bytes):
        raise RecipeRefusal(
            "TOO_LONG",
            f"{path}.new is {len(new_bytes)} bytes but old is {len(old_bytes)} bytes; Phase A cannot grow text",
            f"{path}.new",
        )
    return TextRecipe(
        name=name,
        label=label,
        label_hash=label_hash,
        old_bytes=old_bytes,
        new_bytes=new_bytes,
    )


def _compile_scalar(obj: dict[str, Any], path: str) -> ScalarRecipe:
    required = {
        "name", "kind", "pattern_hex", "pattern_offset", "old_hex", "new_hex",
        "alignment", "permissions", "expected_matches",
    }
    _check_keys(obj, required, set(), path)
    name = _name(obj, path)
    pattern = _hex_bytes(obj["pattern_hex"], f"{path}.pattern_hex", MAX_PATTERN_BYTES)
    pattern_offset = obj["pattern_offset"]
    if not _is_int(pattern_offset) or not (0 <= pattern_offset <= MAX_PATTERN_OFFSET):
        raise RecipeRefusal(
            "SCHEMA",
            f"{path}.pattern_offset must be an integer in 0..{MAX_PATTERN_OFFSET}",
            f"{path}.pattern_offset",
        )
    old = _hex_bytes(obj["old_hex"], f"{path}.old_hex", MAX_SCALAR_BYTES)
    new = _hex_bytes(obj["new_hex"], f"{path}.new_hex", MAX_SCALAR_BYTES)
    if len(old) != len(new):
        raise RecipeRefusal("SCHEMA", f"{path}.old_hex and new_hex must have the same length", path)
    alignment = obj["alignment"]
    if not _is_int(alignment) or alignment not in ALLOWED_ALIGNMENTS:
        raise RecipeRefusal("SCHEMA", f"{path}.alignment must be one of 1, 2, 4, 8", f"{path}.alignment")
    permissions = obj["permissions"]
    if permissions != "rw":
        raise RecipeRefusal("PERMISSION_DENIED", f"{path}.permissions must be 'rw'", f"{path}.permissions")
    expected_matches = obj["expected_matches"]
    if not _is_int(expected_matches) or expected_matches != 1:
        raise RecipeRefusal("SCHEMA", f"{path}.expected_matches must be 1", f"{path}.expected_matches")
    return ScalarRecipe(
        name=name,
        pattern=pattern,
        pattern_offset=pattern_offset,
        old=old,
        new=new,
        alignment=alignment,
        permissions="rw",
        expected_matches=1,
    )


def compile_recipe(obj: Any, path: str = "recipe") -> Recipe:
    """Validate and compile one recipe JSON object into an immutable recipe."""
    if not isinstance(obj, dict):
        raise RecipeRefusal("SCHEMA", f"{path} must be an object", path)
    try:
        _check_json_value(obj, path)
    except RecursionError:
        raise RecipeRefusal("BAD_JSON", f"{path} is too deeply nested", path)
    kind = obj.get("kind")
    if kind == "text_in_place":
        return _compile_text(obj, path)
    if kind == "scalar_patch":
        return _compile_scalar(obj, path)
    raise RecipeRefusal("SCHEMA", f"{path}.kind must be 'text_in_place' or 'scalar_patch'", f"{path}.kind")


def compile_bundle(raw: bytes | bytearray | str | dict[str, Any]) -> RecipeBundle:
    """Parse strict JSON (or take an object) and compile a recipe bundle."""
    if isinstance(raw, dict):
        obj = raw
        try:
            _check_json_value(obj)
            canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"),
                                   ensure_ascii=False, allow_nan=False).encode("utf-8")
        except RecipeRefusal:
            raise
        except (TypeError, ValueError, RecursionError) as exc:
            raise RecipeRefusal("BAD_JSON", f"recipe bundle is not valid JSON: {exc}") from None
        if len(canonical) > MAX_BUNDLE_BYTES:
            raise RecipeRefusal("TOO_LARGE", f"recipe bundle is {len(canonical)} bytes; limit is {MAX_BUNDLE_BYTES}")
    else:
        obj = _parse_json(raw)
    if not isinstance(obj, dict):
        raise RecipeRefusal("SCHEMA", "recipe bundle must be a JSON object")
    _check_keys(obj, {"format", "recipes"}, set(), "$")
    if obj["format"] != RECIPE_FORMAT:
        raise RecipeRefusal("SCHEMA", f"$.format must be {RECIPE_FORMAT!r}", "$.format")
    recipes_raw = obj["recipes"]
    if not isinstance(recipes_raw, list):
        raise RecipeRefusal("SCHEMA", "$.recipes must be an array", "$.recipes")
    if not (1 <= len(recipes_raw) <= MAX_RECIPES):
        raise RecipeRefusal("SCHEMA", f"$.recipes must have 1..{MAX_RECIPES} entries", "$.recipes")
    compiled: list[Recipe] = []
    seen: set[str] = set()
    for idx, item in enumerate(recipes_raw):
        recipe = compile_recipe(item, f"$.recipes[{idx}]")
        if recipe.name in seen:
            raise RecipeRefusal("DUPLICATE_NAME", f"duplicate recipe name {recipe.name!r}", f"$.recipes[{idx}].name")
        seen.add(recipe.name)
        compiled.append(recipe)
    return RecipeBundle(format=RECIPE_FORMAT, recipes=tuple(compiled))


# ---------------------------------------------------------------------------
# Synthetic buffer operations
# ---------------------------------------------------------------------------

def _mutable_buffer(buffer: Any, path: str = "buffer") -> bytearray | memoryview:
    if isinstance(buffer, memoryview):
        try:
            valid = (not buffer.readonly and buffer.ndim == 1 and buffer.itemsize == 1
                     and buffer.format == "B")
        except ValueError:
            raise RecipeRefusal("BAD_BUFFER", "buffer is a released memoryview", path)
        if not valid:
            raise RecipeRefusal("BAD_BUFFER", "buffer must be a writable byte memoryview", path)
        return buffer
    if isinstance(buffer, bytearray):
        return buffer
    raise RecipeRefusal("BAD_BUFFER", "buffer must be a bytearray or writable byte memoryview", path)


def _check_bytes_field(value: Any, what: str, *, min_len: int, max_len: int,
                       forbid_nul: bool = False) -> bytes:
    if not isinstance(value, bytes) or not (min_len <= len(value) <= max_len):
        raise RecipeRefusal("SCHEMA", f"recipe {what} must be {min_len}..{max_len} bytes", what)
    if forbid_nul and b"\x00" in value:
        raise RecipeRefusal("UNSAFE_VALUE", f"recipe {what} must not contain a NUL byte", what)
    return value


def _validate_recipe_name(name: Any) -> None:
    if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
        raise RecipeRefusal("SCHEMA", "recipe name must match [a-z0-9][a-z0-9_.-]{0,63}", "name")


def _validate_text_recipe(recipe: TextRecipe) -> None:
    _validate_recipe_name(recipe.name)
    if recipe.label is not None:
        if not isinstance(recipe.label, str) or not _LABEL_RE.fullmatch(recipe.label):
            raise RecipeRefusal("SCHEMA", "recipe label must be 1..64 ASCII label characters", "label")
    if not _is_int(recipe.label_hash) or not (0 <= recipe.label_hash <= 0xFFFFFFFF):
        raise RecipeRefusal("SCHEMA", "recipe label_hash must be a uint32 integer", "label_hash")
    if recipe.label is not None and recipe.label_hash != joaat(recipe.label):
        raise RecipeRefusal("CHECK_FAILED", "recipe label_hash does not match joaat(label)", "label_hash")
    if recipe.old_bytes is not None:
        _check_bytes_field(recipe.old_bytes, "old_bytes", min_len=0, max_len=MAX_TEXT_BYTES,
                           forbid_nul=True)
    _check_bytes_field(recipe.new_bytes, "new_bytes", min_len=0, max_len=MAX_TEXT_BYTES,
                       forbid_nul=True)
    if recipe.old_bytes is not None and len(recipe.new_bytes) > len(recipe.old_bytes):
        raise RecipeRefusal("TOO_LONG", "recipe new_bytes is longer than old_bytes", "new_bytes")


def _validate_scalar_recipe(recipe: ScalarRecipe) -> None:
    _validate_recipe_name(recipe.name)
    _check_bytes_field(recipe.pattern, "pattern", min_len=1, max_len=MAX_PATTERN_BYTES)
    if not _is_int(recipe.pattern_offset) or not (0 <= recipe.pattern_offset <= MAX_PATTERN_OFFSET):
        raise RecipeRefusal("SCHEMA", f"recipe pattern_offset must be in 0..{MAX_PATTERN_OFFSET}", "pattern_offset")
    old = _check_bytes_field(recipe.old, "old", min_len=1, max_len=MAX_SCALAR_BYTES)
    new = _check_bytes_field(recipe.new, "new", min_len=1, max_len=MAX_SCALAR_BYTES)
    if len(old) != len(new):
        raise RecipeRefusal("SCHEMA", "recipe old and new must have the same length", "old")
    if not _is_int(recipe.alignment) or recipe.alignment not in ALLOWED_ALIGNMENTS:
        raise RecipeRefusal("SCHEMA", "recipe alignment must be one of 1, 2, 4, 8", "alignment")
    if recipe.permissions != "rw":
        raise RecipeRefusal("PERMISSION_DENIED", "recipe permissions must be 'rw'", "permissions")
    if not _is_int(recipe.expected_matches) or recipe.expected_matches != 1:
        raise RecipeRefusal("SCHEMA", "recipe expected_matches must be 1", "expected_matches")


def _write_verified(buffer: bytearray | memoryview, offset: int, old: bytes, new: bytes) -> None:
    buffer[offset:offset + len(old)] = new
    if bytes(buffer[offset:offset + len(new)]) != new:
        try:
            buffer[offset:offset + len(new)] = old
        except Exception:
            pass
        raise RecipeRefusal("READBACK", f"readback failed after write at offset {offset}")


def apply_text(
    buffer: bytearray | memoryview,
    recipe: TextRecipe,
    *,
    offset: int,
    slot_length: int | None = None,
) -> Receipt:
    """Apply a compiled text recipe to a synthetic buffer slot and return a receipt.

    ``offset`` is the start of the NUL-terminated old string. If ``slot_length``
    is given, the string terminator must lie inside that bounded slot.
    """
    buf = _mutable_buffer(buffer)
    if not isinstance(recipe, TextRecipe):
        raise RecipeRefusal("RECIPE_TYPE", "apply_text needs a TextRecipe")
    _validate_text_recipe(recipe)
    if not _is_int(offset) or offset < 0:
        raise RecipeRefusal("OUT_OF_BOUNDS", "offset must be a non-negative integer")
    if slot_length is not None:
        if not _is_int(slot_length) or slot_length < 1:
            raise RecipeRefusal("OUT_OF_BOUNDS", "slot_length must be a positive integer")
        if offset + slot_length > len(buf):
            raise RecipeRefusal("OUT_OF_BOUNDS", "text slot extends past the buffer")
    if offset >= len(buf):
        raise RecipeRefusal("OUT_OF_BOUNDS", "offset is at or past the end of the buffer")

    window_end = len(buf) if slot_length is None else offset + slot_length
    window_end = min(window_end, offset + MAX_TEXT_BYTES + 1)
    window = bytes(buf[offset:window_end])
    nul = window.find(b"\x00")
    if nul < 0:
        raise RecipeRefusal("BAD_TARGET", "no NUL terminator inside the bounded text slot")
    old_len = nul
    old_bytes = window[:old_len]
    if recipe.old_bytes is not None and old_bytes != recipe.old_bytes:
        raise RecipeRefusal("CHECK_FAILED", "old text does not match the recipe's expected old text")
    new_len = len(recipe.new_bytes)
    if new_len > old_len:
        raise RecipeRefusal(
            "TOO_LONG",
            f"new text is {new_len} bytes but the old slot holds {old_len} bytes; Phase A cannot grow text",
        )
    old_region = old_bytes + b"\x00"
    new_region = recipe.new_bytes + b"\x00" + b"\x00" * (old_len - new_len)
    _write_verified(buf, offset, old_region, new_region)
    return Receipt(
        name=recipe.name,
        kind=recipe.kind,
        offset=offset,
        original=old_region,
        replacement=new_region,
        label_hash=recipe.label_hash,
    )


def apply_scalar(
    buffer: bytearray | memoryview,
    recipe: ScalarRecipe,
    *,
    permissions: str = "rw",
    base_address: int = 0,
) -> Receipt:
    """Apply a compiled scalar recipe to a synthetic rw buffer and return a receipt.

    ``permissions`` models the mapping permission: only ``"rw"`` is accepted.
    ``base_address`` lets tests model alignment at a non-zero mapping base.
    """
    buf = _mutable_buffer(buffer)
    if not isinstance(recipe, ScalarRecipe):
        raise RecipeRefusal("RECIPE_TYPE", "apply_scalar needs a ScalarRecipe")
    _validate_scalar_recipe(recipe)
    if permissions != "rw":
        raise RecipeRefusal("PERMISSION_DENIED", "scalar patches are allowed only in readable+writable memory")
    if not _is_int(base_address) or base_address < 0:
        raise RecipeRefusal("OUT_OF_BOUNDS", "base_address must be a non-negative integer")

    data = bytes(buf)
    matches: list[int] = []
    start = 0
    while True:
        found = data.find(recipe.pattern, start)
        if found < 0:
            break
        matches.append(found)
        if len(matches) > recipe.expected_matches:
            raise RecipeRefusal(
                "MATCH_COUNT",
                f"pattern matched more than {recipe.expected_matches} times; expected {recipe.expected_matches}",
            )
        start = found + 1
    if len(matches) != recipe.expected_matches:
        raise RecipeRefusal("MATCH_COUNT", f"pattern matched {len(matches)} times; expected {recipe.expected_matches}")
    target = matches[0] + recipe.pattern_offset
    if target + len(recipe.new) > len(buf):
        raise RecipeRefusal("OUT_OF_BOUNDS", "scalar target extends past the buffer")
    if (base_address + target) % recipe.alignment != 0:
        raise RecipeRefusal("ALIGNMENT", f"scalar target is not aligned to {recipe.alignment} bytes")
    current = bytes(buf[target:target + len(recipe.old)])
    if current != recipe.old:
        raise RecipeRefusal("CHECK_FAILED", "bytes at target do not match the recipe's expected old bytes")
    _write_verified(buf, target, recipe.old, recipe.new)
    return Receipt(
        name=recipe.name,
        kind=recipe.kind,
        offset=target,
        original=recipe.old,
        replacement=recipe.new,
        alignment=recipe.alignment,
    )


def restore(buffer: bytearray | memoryview, receipt: Receipt) -> Receipt:
    """Undo a receipt if and only if the target still holds the applied bytes."""
    buf = _mutable_buffer(buffer)
    if not isinstance(receipt, Receipt):
        raise RecipeRefusal("SCHEMA", "restore needs a Receipt")
    if receipt.kind not in ("text_in_place", "scalar_patch"):
        raise RecipeRefusal("SCHEMA", f"unsupported receipt kind {receipt.kind!r}")
    if not receipt.original or len(receipt.original) != len(receipt.replacement):
        raise RecipeRefusal("SCHEMA", "receipt has invalid original/replacement bytes")
    if not _is_int(receipt.offset) or receipt.offset < 0:
        raise RecipeRefusal("OUT_OF_BOUNDS", "receipt offset is invalid")
    start = receipt.offset
    end = start + len(receipt.replacement)
    if end > len(buf):
        raise RecipeRefusal("OUT_OF_BOUNDS", "receipt target extends past the buffer")
    if bytes(buf[start:end]) != receipt.replacement:
        raise RecipeRefusal("STATE", "target bytes changed after apply; refusing to restore")
    _write_verified(buf, start, receipt.replacement, receipt.original)
    return receipt
