"""RetailStack `.rsmod` validation, deterministic packing and signing.

Frozen contract: docs/contracts/FORMATS.md, schemas/rsmod-1.schema.json,
schemas/limits.json.  Python 3.11, standard library only.

The validators never execute pack content.  Errors carry a stable named code
(see FORMATS.md section 4).  Nothing here touches the console or the network.
"""

from __future__ import annotations

import hashlib
import io
import json
import math
import os
import re
import stat
import tempfile
import zipfile
from pathlib import Path
from typing import Any

import ed25519

ROOT = Path(__file__).resolve().parents[2]
LIMITS_PATH = ROOT / "schemas" / "limits.json"
SCHEMA_PATH = ROOT / "schemas" / "rsmod-1.schema.json"
SIG_PREFIX = b"RSMOD1-SIG-V1\x00"
MAX_MANIFEST_BYTES = 65536
MAX_SCRIPT_BYTES = 262144
MAX_CONFIG_BYTES = 32768
MAX_ICON_BYTES = 65536
MAX_DOCS_BYTES = 65536
MAX_PACK_BYTES = 1048576
MAX_FILES = 64
MAX_SCRIPTS = 8
MAX_CONFIG_KEYS = 16
MAX_STRING_BYTES = 256
RE_SCRIPT_PATH = re.compile(r"^scripts/[A-Za-z0-9][A-Za-z0-9_.-]*\.luac$")


class Refusal(Exception):
    """A named validation refusal."""

    def __init__(self, code: str, message: str, path: str | None = None):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.path = path

    def as_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.path is not None:
            d["path"] = self.path
        return d


class UsageError(Exception):
    """Bad command-line argument (exit code 2)."""


def _load_json_file(path: Path) -> Any:
    with open(path, "rb") as f:
        raw = f.read()
    return _strict_json(raw, 1 << 20, "limits/schema")


def limits() -> dict[str, int]:
    try:
        data = _load_json_file(LIMITS_PATH)
        return dict(data["rsmod"])
    except Exception:
        # Frozen fallbacks, equal to schemas/limits.json.
        return {
            "max_pack_bytes": MAX_PACK_BYTES,
            "max_files": MAX_FILES,
            "max_scripts": MAX_SCRIPTS,
            "max_script_bytes": MAX_SCRIPT_BYTES,
            "max_manifest_bytes": MAX_MANIFEST_BYTES,
            "max_config_bytes": MAX_CONFIG_BYTES,
            "max_icon_bytes": MAX_ICON_BYTES,
            "max_docs_bytes": MAX_DOCS_BYTES,
            "max_config_keys": MAX_CONFIG_KEYS,
            "max_string_bytes": MAX_STRING_BYTES,
            "max_id_len": 32,
            "max_name_len": 64,
            "max_author_len": 64,
            "max_version_len": 32,
            "max_path_len": 120,
            "max_entry_bytes": 1048576,
        }


def _schema() -> dict[str, Any]:
    with open(SCHEMA_PATH, "rb") as f:
        raw = f.read()
    # The schema itself is trusted repo data; parse normally.
    return json.loads(raw.decode("utf-8"))


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key!r}")
        out[key] = value
    return out


def _reject_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON number not allowed: {token}")


def _strict_json(raw: bytes, max_bytes: int, label: str, path: str | None = None) -> Any:
    if len(raw) > max_bytes:
        raise Refusal("TOO_LARGE", f"{label} is {len(raw)} bytes; limit is {max_bytes}", path)
    if raw.startswith(b"\xef\xbb\xbf"):
        raise Refusal("BAD_JSON", f"{label} has a UTF-8 BOM", path)
    if b"\x00" in raw:
        raise Refusal("BAD_JSON", f"{label} contains a NUL byte", path)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Refusal("BAD_JSON", f"{label} is not valid UTF-8: {exc}", path) from None
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicates,
            parse_constant=_reject_constant,
        )
    except Refusal:
        raise
    except (ValueError, RecursionError) as exc:
        raise Refusal("BAD_JSON", f"{label} is not strict JSON: {exc}", path) from None


# ---------------------------------------------------------------------------
# Small JSON Schema (draft 2020-12 subset used by rsmod-1.schema.json)
# ---------------------------------------------------------------------------


def _json_type(v: Any) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "boolean"
    if isinstance(v, int):
        return "integer"
    if isinstance(v, float):
        return "number"
    if isinstance(v, str):
        return "string"
    if isinstance(v, list):
        return "array"
    if isinstance(v, dict):
        return "object"
    return type(v).__name__


def _json_equal(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if type(a) is not type(b):
        return False
    if isinstance(a, list):
        return len(a) == len(b) and all(_json_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, dict):
        return set(a) == set(b) and all(_json_equal(a[k], b[k]) for k in a)
    return a == b


def _resolve_ref(root: dict[str, Any], ref: str) -> dict[str, Any]:
    if not ref.startswith("#/"):
        raise Refusal("SCHEMA", f"unsupported schema $ref: {ref}")
    node: Any = root
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or part not in node:
            raise Refusal("SCHEMA", f"broken schema $ref: {ref}")
        node = node[part]
    if not isinstance(node, dict):
        raise Refusal("SCHEMA", f"broken schema $ref: {ref}")
    return node


def _schema_pattern_matches(pattern: str, value: str) -> bool:
    pat = pattern
    if pat.endswith("$") and not pat.endswith("\\$"):
        pat = pat[:-1] + r"\Z"
    try:
        return re.search(pat, value) is not None
    except re.error as exc:
        raise Refusal("SCHEMA", f"bad schema pattern: {exc}") from None


def _schema_validate(value: Any, schema: dict[str, Any], root: dict[str, Any], path: str) -> None:
    if "$ref" in schema:
        _schema_validate(value, _resolve_ref(root, schema["$ref"]), root, path)
        return

    if "const" in schema and not _json_equal(value, schema["const"]):
        raise Refusal("SCHEMA", f"{path}: must equal {schema['const']!r}", path)
    if "enum" in schema and not any(_json_equal(value, x) for x in schema["enum"]):
        raise Refusal("SCHEMA", f"{path}: value is not in the allowed set", path)

    if "type" in schema:
        want = schema["type"]
        got = _json_type(value)
        ok = False
        if want == "number":
            ok = got in ("integer", "number") and not isinstance(value, bool)
        elif want == "integer":
            ok = got == "integer"
        else:
            ok = got == want
        if not ok:
            raise Refusal("SCHEMA", f"{path}: expected {want}, got {got}", path)
        if want in ("number", "integer") and isinstance(value, float) and not math.isfinite(value):
            raise Refusal("SCHEMA", f"{path}: number must be finite", path)

    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            raise Refusal("SCHEMA", f"{path}: shorter than {schema['minLength']}", path)
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            raise Refusal("SCHEMA", f"{path}: longer than {schema['maxLength']}", path)
        if "pattern" in schema:
            if not _schema_pattern_matches(schema["pattern"], value):
                raise Refusal("SCHEMA", f"{path}: does not match required pattern", path)

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            raise Refusal("SCHEMA", f"{path}: below minimum {schema['minimum']}", path)
        if "maximum" in schema and value > schema["maximum"]:
            raise Refusal("SCHEMA", f"{path}: above maximum {schema['maximum']}", path)
        if "exclusiveMinimum" in schema and value <= schema["exclusiveMinimum"]:
            raise Refusal("SCHEMA", f"{path}: must be > {schema['exclusiveMinimum']}", path)

    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            raise Refusal("SCHEMA", f"{path}: fewer than {schema['minItems']} items", path)
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            raise Refusal("SCHEMA", f"{path}: more than {schema['maxItems']} items", path)
        if schema.get("uniqueItems"):
            for i in range(len(value)):
                for j in range(i + 1, len(value)):
                    if _json_equal(value[i], value[j]):
                        raise Refusal("SCHEMA", f"{path}: duplicate items", path)
        if "items" in schema:
            for i, item in enumerate(value):
                _schema_validate(item, schema["items"], root, f"{path}[{i}]")

    if isinstance(value, dict):
        props = schema.get("properties", {})
        for req in schema.get("required", []):
            if req not in value:
                raise Refusal("SCHEMA", f"{path}: missing required field {req!r}", path)
        addl = schema.get("additionalProperties", True)
        for key, sub in value.items():
            if key in props:
                _schema_validate(sub, props[key], root, f"{path}.{key}")
            elif addl is False:
                raise Refusal("UNKNOWN_FIELD", f"{path}: unknown field {key!r}", path)
            elif isinstance(addl, dict):
                _schema_validate(sub, addl, root, f"{path}.{key}")


# ---------------------------------------------------------------------------
# Container reading with strict safety limits
# ---------------------------------------------------------------------------

_PATH_CHARS = re.compile(r"^[A-Za-z0-9._/-]+$")


def _check_path(name: str, max_len: int, path: str | None = None) -> None:
    if not isinstance(name, str) or not name:
        raise Refusal("UNSAFE_PATH", "empty path", path)
    try:
        byte_len = len(name.encode("utf-8"))
    except UnicodeEncodeError:
        raise Refusal("UNSAFE_PATH", "path is not valid UTF-8", name) from None
    if byte_len > max_len:
        raise Refusal("UNSAFE_PATH", f"path longer than {max_len} bytes", name)
    if name.startswith("/") or name.endswith("/") or "\\" in name or "//" in name:
        raise Refusal("UNSAFE_PATH", "path must be a clean relative POSIX path", name)
    if any(part in ("", ".", "..") for part in name.split("/")):
        raise Refusal("UNSAFE_PATH", "path has an empty, '.' or '..' segment", name)
    if not _PATH_CHARS.fullmatch(name):
        raise Refusal("UNSAFE_PATH", "path has characters outside A-Z a-z 0-9 . _ - /", name)


def _entry_cap(name: str, lim: dict[str, int]) -> int:
    if name == "manifest.json":
        return lim["max_manifest_bytes"]
    if name == "manifest.sig":
        return 64
    if name == "config.json":
        return min(lim["max_config_bytes"], lim["max_script_bytes"])
    if name == "icon.png":
        return min(lim["max_icon_bytes"], lim["max_script_bytes"])
    if name == "README.md":
        return min(lim["max_docs_bytes"], lim["max_script_bytes"])
    if RE_SCRIPT_PATH.fullmatch(name):
        return min(lim["max_script_bytes"], lim["max_entry_bytes"])
    # Unknown file: still cap the read; file-set validation rejects it later.
    return min(lim["max_script_bytes"], lim["max_entry_bytes"])


def _read_limited(fp, limit: int, name: str) -> bytes:
    data = fp.read(limit + 1)
    if len(data) > limit:
        raise Refusal("TOO_LARGE", f"{name} exceeds its {limit}-byte cap", name)
    return data


def _load_directory(root: Path, lim: dict[str, int]) -> dict[str, bytes]:
    if root.is_symlink() or not root.is_dir():
        raise Refusal("BAD_PACK", "pack path is not a real directory")
    files: dict[str, bytes] = {}
    total = 0
    max_path = lim["max_path_len"]
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        for d in list(dirnames):
            p = Path(dirpath) / d
            if p.is_symlink():
                rel = p.relative_to(root).as_posix()
                raise Refusal("UNSAFE_PATH", "symlink directory not allowed", rel)
        for fname in filenames:
            p = Path(dirpath) / fname
            rel = p.relative_to(root).as_posix()
            _check_path(rel, max_path)
            if p.is_symlink():
                raise Refusal("UNSAFE_PATH", "symlink not allowed", rel)
            if not p.is_file():
                raise Refusal("UNSAFE_PATH", "not a regular file", rel)
            cap = min(_entry_cap(rel, lim), lim["max_pack_bytes"])
            try:
                st = p.stat()
            except OSError as exc:
                raise Refusal("BAD_PACK", f"cannot stat file: {exc}", rel) from None
            if stat.S_ISLNK(st.st_mode):
                raise Refusal("UNSAFE_PATH", "symlink not allowed", rel)
            if st.st_size > cap:
                raise Refusal("TOO_LARGE", f"{rel} is {st.st_size} bytes; cap is {cap}", rel)
            total += st.st_size
            if total > lim["max_pack_bytes"]:
                raise Refusal("TOO_LARGE", f"total size exceeds {lim['max_pack_bytes']} bytes")
            if len(files) >= lim["max_files"] + 2:
                raise Refusal("TOO_LARGE", "too many container files")
            try:
                with open(p, "rb") as f:
                    files[rel] = _read_limited(f, cap, rel)
            except OSError as exc:
                raise Refusal("BAD_PACK", f"cannot read file: {exc}", rel) from None
    return files


def _load_zip(path: Path, lim: dict[str, int]) -> dict[str, bytes]:
    try:
        zf = zipfile.ZipFile(path, "r")
    except (zipfile.BadZipFile, OSError) as exc:
        raise Refusal("BAD_ZIP", f"not a readable ZIP: {exc}") from None
    with zf:
        infos = zf.infolist()
        if len(infos) > lim["max_files"] + 2:
            raise Refusal("TOO_LARGE", "too many ZIP entries")
        seen: set[str] = set()
        files: dict[str, bytes] = {}
        declared_total = 0
        for info in infos:
            name = info.filename
            if info.is_dir() or name.endswith("/"):
                raise Refusal("UNSAFE_PATH", "directory entries are not allowed", name)
            _check_path(name, lim["max_path_len"])
            if name in seen:
                raise Refusal("DUPLICATE_PATH", "duplicate ZIP entry", name)
            seen.add(name)
            if info.flag_bits & 0x1 or info.flag_bits & 0x40:
                raise Refusal("ENCRYPTED_ENTRY", "encrypted ZIP entries are not allowed", name)
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                raise Refusal("BAD_ZIP", f"unsupported compression type {info.compress_type}", name)
            mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode):
                raise Refusal("UNSAFE_PATH", "symlink ZIP entry not allowed", name)
            if mode and stat.S_IFMT(mode) != 0 and not stat.S_ISREG(mode):
                raise Refusal("UNSAFE_PATH", "non-regular ZIP entry not allowed", name)
            cap = min(_entry_cap(name, lim), lim["max_pack_bytes"])
            if info.file_size > cap:
                raise Refusal("TOO_LARGE", f"{name} declares {info.file_size} bytes; cap is {cap}", name)
            declared_total += info.file_size
            if declared_total > lim["max_pack_bytes"]:
                raise Refusal("TOO_LARGE", f"declared total exceeds {lim['max_pack_bytes']} bytes")
            try:
                with zf.open(info, "r") as fp:
                    data = _read_limited(fp, cap, name)
            except Refusal:
                raise
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError, EOFError) as exc:
                raise Refusal("BAD_ZIP", f"cannot read ZIP entry: {exc}", name) from None
            if len(data) != info.file_size:
                raise Refusal("BAD_ZIP", "ZIP entry size does not match its header", name)
            total = sum(len(v) for v in files.values()) + len(data)
            if total > lim["max_pack_bytes"]:
                raise Refusal("TOO_LARGE", f"total size exceeds {lim['max_pack_bytes']} bytes")
            files[name] = data
    return files


def _load_container(pack: Path, lim: dict[str, int]) -> dict[str, bytes]:
    if pack.is_symlink():
        raise Refusal("UNSAFE_PATH", "pack path must not be a symlink")
    if not pack.exists():
        raise Refusal("BAD_PACK", f"pack path does not exist: {pack}")
    if pack.is_dir():
        return _load_directory(pack, lim)
    if pack.is_file():
        return _load_zip(pack, lim)
    raise Refusal("BAD_PACK", "pack path is neither a file nor a directory")


# ---------------------------------------------------------------------------
# Semantic checks for rs-mod/1
# ---------------------------------------------------------------------------


def _utf8_len(s: str) -> int:
    try:
        return len(s.encode("utf-8"))
    except UnicodeEncodeError:
        raise Refusal("SCHEMA", "string contains an unpaired surrogate") from None


def _check_text(v: Any, name: str, max_bytes: int, path: str) -> None:
    if not isinstance(v, str):
        raise Refusal("SCHEMA", f"{name} must be a string", path)
    if not v:
        raise Refusal("SCHEMA", f"{name} must not be empty", path)
    if _utf8_len(v) > max_bytes:
        raise Refusal("SCHEMA", f"{name} is longer than {max_bytes} UTF-8 bytes", path)


def _is_bool(v: Any) -> bool:
    return isinstance(v, bool)


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_num(v: Any) -> bool:
    if not isinstance(v, (int, float)) or isinstance(v, bool):
        return False
    try:
        return math.isfinite(float(v))
    except (OverflowError, ValueError):
        return False


def _in_step(value: float, has_min: bool, minv: float, step: float) -> bool:
    origin = minv if has_min else 0.0
    try:
        q = (value - origin) / step
        if not math.isfinite(q):
            return False
        return abs(q - round(q)) <= 1e-9 * max(1.0, abs(q))
    except (OverflowError, ValueError, ZeroDivisionError):
        return False


def _validate_config_value(v: Any, spec: dict[str, Any], name: str, path: str) -> None:
    typ = spec["type"]
    if typ == "bool":
        if not _is_bool(v):
            raise Refusal("SCHEMA", f"{name}: expected bool", path)
        return
    if typ == "int":
        if not _is_int(v):
            raise Refusal("SCHEMA", f"{name}: expected int", path)
        if "min" in spec and v < spec["min"]:
            raise Refusal("SCHEMA", f"{name}: below min", path)
        if "max" in spec and v > spec["max"]:
            raise Refusal("SCHEMA", f"{name}: above max", path)
        if "step" in spec:
            if not _is_num(v) or not _in_step(float(v), "min" in spec,
                                               float(spec.get("min", 0.0)), float(spec["step"])):
                raise Refusal("SCHEMA", f"{name}: does not match step", path)
        return
    if typ == "float":
        if not _is_num(v):
            raise Refusal("SCHEMA", f"{name}: expected finite number", path)
        fv = float(v)
        if "min" in spec and fv < float(spec["min"]):
            raise Refusal("SCHEMA", f"{name}: below min", path)
        if "max" in spec and fv > float(spec["max"]):
            raise Refusal("SCHEMA", f"{name}: above max", path)
        if "step" in spec:
            if not _in_step(fv, "min" in spec, float(spec.get("min", 0.0)), float(spec["step"])):
                raise Refusal("SCHEMA", f"{name}: does not match step", path)
        return
    if typ == "string":
        if not isinstance(v, str):
            raise Refusal("SCHEMA", f"{name}: expected string", path)
        max_len = int(spec.get("max_len", 256))
        if _utf8_len(v) > max_len:
            raise Refusal("SCHEMA", f"{name}: longer than max_len {max_len} bytes", path)
        return
    if typ == "choice":
        if not isinstance(v, str):
            raise Refusal("SCHEMA", f"{name}: expected choice string", path)
        if v not in spec["choices"]:
            raise Refusal("SCHEMA", f"{name}: value is not one of the choices", path)
        return
    raise Refusal("SCHEMA", f"{name}: unknown config type", path)


def _validate_config_schema(cs: Any, lim: dict[str, int]) -> dict[str, dict[str, Any]]:
    if cs is None:
        return {}
    if not isinstance(cs, list):
        raise Refusal("SCHEMA", "config_schema must be an array")
    if len(cs) > lim["max_config_keys"]:
        raise Refusal("SCHEMA", "too many config keys")
    specs: dict[str, dict[str, Any]] = {}
    for i, spec in enumerate(cs):
        path = f"config_schema[{i}]"
        key = spec["key"]
        if key in specs:
            raise Refusal("SCHEMA", f"duplicate config key {key!r}", path)
        typ = spec["type"]
        if typ in ("bool", "string", "choice"):
            for bad in ("min", "max", "step"):
                if bad in spec:
                    raise Refusal("SCHEMA", f"{bad} is not valid for {typ}", path)
        if typ in ("int", "float"):
            if "choices" in spec or "max_len" in spec:
                raise Refusal("SCHEMA", f"choices/max_len are not valid for {typ}", path)
        if typ == "choice":
            choices = spec.get("choices")
            if not isinstance(choices, list) or not (2 <= len(choices) <= 16):
                raise Refusal("SCHEMA", "choice config needs 2..16 choices", path)
            if len(set(choices)) != len(choices):
                raise Refusal("SCHEMA", "choice entries must be unique", path)
            for c in choices:
                if not isinstance(c, str) or not (1 <= _utf8_len(c) <= 64):
                    raise Refusal("SCHEMA", "choice entry must be 1..64 UTF-8 bytes", path)
        else:
            if "choices" in spec:
                raise Refusal("SCHEMA", "choices only valid for type choice", path)
        if typ == "string":
            if "max_len" in spec:
                ml = spec["max_len"]
                if not _is_int(ml) or not (1 <= ml <= lim["max_string_bytes"]):
                    raise Refusal("SCHEMA", "max_len must be 1..256", path)
        elif "max_len" in spec:
            raise Refusal("SCHEMA", "max_len only valid for type string", path)
        if "step" in spec:
            if typ not in ("int", "float"):
                raise Refusal("SCHEMA", "step only valid for numeric types", path)
            st = spec["step"]
            if not _is_num(st) or float(st) <= 0:
                raise Refusal("SCHEMA", "step must be > 0", path)
            if typ == "int" and not (_is_int(st) or (float(st).is_integer() and float(st) > 0)):
                raise Refusal("SCHEMA", "int step must be a positive integer", path)
        for b in ("min", "max"):
            if b in spec and not _is_num(spec[b]):
                raise Refusal("SCHEMA", f"{b} must be a finite number", path)
        if "min" in spec and "max" in spec and float(spec["min"]) > float(spec["max"]):
            raise Refusal("SCHEMA", "min must be <= max", path)
        if "default" in spec:
            _validate_config_value(spec["default"], spec, f"config_schema[{i}].default", path)
        specs[key] = spec
    return specs


def _validate_config_json(raw: bytes, specs: dict[str, dict[str, Any]], lim: dict[str, int]) -> None:
    if len(raw) > lim["max_config_bytes"]:
        raise Refusal("TOO_LARGE", "config.json exceeds its cap", "config.json")
    obj = _strict_json(raw, lim["max_config_bytes"], "config.json", "config.json")
    if not isinstance(obj, dict):
        raise Refusal("SCHEMA", "config.json must be a JSON object", "config.json")
    for key, value in obj.items():
        if key not in specs:
            raise Refusal("SCHEMA", f"config.json has undeclared key {key!r}", "config.json")
        _validate_config_value(value, specs[key], f"config.json.{key}", "config.json")


def validate_rsmod(
    pack: str | os.PathLike[str],
    *,
    allow_unsigned: bool = False,
    pubkey_hex: str | None = None,
    allow_builtin: bool = False,
) -> dict[str, Any]:
    """Validate a .rsmod directory or ZIP and return a JSON-ready report.

    Never raises for bad packs; usage errors (bad pubkey syntax) raise
    UsageError.  Unexpected OS errors become a named refusal report.
    """
    pubkey: bytes | None = None
    if pubkey_hex is not None:
        pubkey = parse_pubkey(pubkey_hex)
    lim = limits()
    report: dict[str, Any] = {
        "ok": False,
        "format": "rs-mod/1",
        "id": None,
        "kind": None,
        "file_count": 0,
        "script_count": 0,
        "total_bytes": 0,
        "signed": False,
        "signature_verified": None,
        "errors": [],
    }
    try:
        files = _load_container(Path(pack), lim)
        report["total_bytes"] = sum(len(v) for v in files.values())
        if "manifest.json" not in files:
            raise Refusal("FILE_SET", "manifest.json is missing")
        manifest_raw = files["manifest.json"]
        if len(manifest_raw) > lim["max_manifest_bytes"]:
            raise Refusal("TOO_LARGE", "manifest.json exceeds its cap", "manifest.json")
        manifest = _strict_json(manifest_raw, lim["max_manifest_bytes"], "manifest.json", "manifest.json")
        if not isinstance(manifest, dict):
            raise Refusal("SCHEMA", "manifest.json must be a JSON object", "manifest.json")
        _schema_validate(manifest, _schema(), _schema(), "manifest")
        report["id"] = manifest.get("id")
        report["kind"] = manifest.get("kind")

        # Byte-length checks where the contract states bytes, not code points.
        _check_text(manifest["name"], "name", lim["max_name_len"], "manifest.name")
        _check_text(manifest["author"], "author", lim["max_author_len"], "manifest.author")
        if _utf8_len(manifest["version"]) > lim["max_version_len"]:
            raise Refusal("SCHEMA", "version is too long", "manifest.version")
        if manifest["kind"] == "builtin" and not allow_builtin:
            raise Refusal("BUILTIN_REFUSED", "builtin packs are not user-installable", "manifest.kind")

        # File list.
        listed = manifest["files"]
        if len(listed) > lim["max_files"]:
            raise Refusal("TOO_LARGE", "too many files listed")
        by_path: dict[str, dict[str, Any]] = {}
        for i, entry in enumerate(listed):
            p = entry["path"]
            if p in by_path:
                raise Refusal("SCHEMA", f"duplicate files entry {p!r}", f"manifest.files[{i}]")
            if _utf8_len(p) > lim["max_path_len"]:
                raise Refusal("UNSAFE_PATH", "path too long", p)
            by_path[p] = entry
        scripts = [p for p in by_path if p.startswith("scripts/")]
        if not (1 <= len(scripts) <= lim["max_scripts"]):
            raise Refusal("SCHEMA", "a pack needs 1..8 scripts")
        if manifest["entry"] not in by_path:
            raise Refusal("SCHEMA", "entry is not listed in files", "manifest.entry")
        if not manifest["entry"].startswith("scripts/"):
            raise Refusal("SCHEMA", "entry must be a script", "manifest.entry")
        for p, entry in by_path.items():
            if p.startswith("scripts/"):
                if entry["size"] > lim["max_script_bytes"]:
                    raise Refusal("TOO_LARGE", f"{p} exceeds script cap", p)
            elif p == "config.json":
                if entry["size"] > lim["max_config_bytes"]:
                    raise Refusal("TOO_LARGE", "config.json exceeds cap", p)
            elif p == "icon.png":
                if entry["size"] > lim["max_icon_bytes"]:
                    raise Refusal("TOO_LARGE", "icon.png exceeds cap", p)
            elif p == "README.md":
                if entry["size"] > lim["max_docs_bytes"]:
                    raise Refusal("TOO_LARGE", "README.md exceeds cap", p)
        if "icon" in manifest and "icon.png" not in by_path:
            raise Refusal("FILE_SET", "manifest.icon requires icon.png in files", "manifest.icon")
        if "docs" in manifest and "README.md" not in by_path:
            raise Refusal("FILE_SET", "manifest.docs requires README.md in files", "manifest.docs")

        actual_payload = set(files) - {"manifest.json", "manifest.sig"}
        if actual_payload != set(by_path):
            missing = sorted(set(by_path) - actual_payload)
            extra = sorted(actual_payload - set(by_path))
            detail = []
            if missing:
                detail.append("missing=" + ",".join(missing))
            if extra:
                detail.append("extra=" + ",".join(extra))
            raise Refusal("FILE_SET", "file set mismatch: " + " ".join(detail))
        for p, entry in by_path.items():
            data = files[p]
            if len(data) != entry["size"]:
                raise Refusal("SIZE_MISMATCH", f"declared {entry['size']}, actual {len(data)}", p)
            if hashlib.sha256(data).hexdigest() != entry["sha256"]:
                raise Refusal("HASH_MISMATCH", "SHA-256 mismatch", p)

        specs = _validate_config_schema(manifest.get("config_schema"), lim)
        if "config.json" in files:
            _validate_config_json(files["config.json"], specs, lim)

        # Signature policy.
        sig_file = files.get("manifest.sig")
        if sig_file is not None and len(sig_file) != 64:
            raise Refusal("SIGNATURE_BAD", "manifest.sig must be exactly 64 bytes", "manifest.sig")
        if "signature" in manifest:
            if sig_file is None:
                raise Refusal("SIGNATURE_BAD", "manifest.signature is present but manifest.sig is missing", "manifest.sig")
            report["signed"] = True
            if pubkey is not None:
                if not ed25519.verify(pubkey, SIG_PREFIX + manifest_raw, sig_file):
                    raise Refusal("SIGNATURE_BAD", "Ed25519 signature does not verify", "manifest.sig")
                report["signature_verified"] = True
        else:
            if sig_file is not None:
                raise Refusal("SIGNATURE_BAD", "manifest.sig exists but manifest has no signature field", "manifest.sig")
            if not allow_unsigned:
                raise Refusal("SIGNATURE_MISSING", "unsigned pack refused (use --allow-unsigned for local dev packs)", "manifest.sig")
            report["signed"] = False

        report["file_count"] = len(by_path)
        report["script_count"] = len(scripts)
        report["ok"] = True
    except Refusal as exc:
        report["errors"] = [exc.as_dict()]
        report["id"] = report["id"]
        report["ok"] = False
    except OSError as exc:
        report["errors"] = [{"code": "BAD_PACK", "message": f"read error: {exc}"}]
        report["ok"] = False
    return report


# ---------------------------------------------------------------------------
# Deterministic packing and signing
# ---------------------------------------------------------------------------


def parse_pubkey(pubkey_hex: str) -> bytes:
    if not isinstance(pubkey_hex, str):
        raise UsageError("--pubkey must be 64 hex characters")
    s = pubkey_hex.strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    if not re.fullmatch(r"[0-9a-f]{64}", s):
        raise UsageError("--pubkey must be exactly 64 hex characters (32 bytes)")
    return bytes.fromhex(s)


def _refuse_output_inside_inputs(out_path: Path) -> None:
    try:
        out_resolved = out_path.resolve(strict=False)
        inputs = (ROOT / "inputs").resolve(strict=False)
        if out_resolved == inputs or inputs in out_resolved.parents:
            raise Refusal("UNSAFE_PATH", "packer refuses to write inside inputs/")
    except OSError:
        pass


def _out_inside_src(src: Path, out: Path) -> bool:
    try:
        s = src.resolve()
        o = out.resolve(strict=False)
        return o == s or s in o.parents
    except OSError:
        return False


def pack_rsmod(
    src_dir: str | os.PathLike[str],
    out_path: str | os.PathLike[str],
    *,
    allow_unsigned: bool = False,
    pubkey_hex: str | None = None,
    allow_builtin: bool = False,
) -> dict[str, Any]:
    """Validate src_dir and write a deterministic .rsmod ZIP to out_path."""
    src = Path(src_dir)
    out = Path(out_path)
    if out.exists() and out.is_dir():
        raise Refusal("UNSAFE_PATH", "output path is a directory")
    _refuse_output_inside_inputs(out)
    if _out_inside_src(src, out):
        raise Refusal("UNSAFE_PATH", "output path must not be inside the source pack")
    src_report = validate_rsmod(
        src, allow_unsigned=allow_unsigned, pubkey_hex=pubkey_hex, allow_builtin=allow_builtin
    )
    if not src_report["ok"]:
        err = src_report["errors"][0]
        raise Refusal(err["code"], err["message"], err.get("path"))
    files = _load_directory(src, limits())
    # Only the container files of the validated pack belong in the archive.
    arcnames = sorted(files)
    out.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".rsmod-", suffix=".tmp", dir=str(out.parent))
    os.close(fd)
    tmp = Path(tmp_name)
    try:
        with zipfile.ZipFile(tmp, "w") as zf:
            for name in arcnames:
                info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                info.extra = b""
                info.comment = b""
                zf.writestr(info, files[name], compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
        check = validate_rsmod(
            tmp, allow_unsigned=allow_unsigned, pubkey_hex=pubkey_hex, allow_builtin=allow_builtin
        )
        if not check["ok"]:
            err = check["errors"][0]
            raise Refusal(err["code"], "packed archive failed re-validation: " + err["message"], err.get("path"))
        os.replace(tmp, out)
        return check
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _atomic_write(path: Path, data: bytes, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".rsmod-", suffix=".tmp", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if mode is not None:
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def keygen(seed_out: Path, pub_out: Path) -> dict[str, Any]:
    """Create a 32-byte seed and its 32-byte public key, both mode 0600."""
    if seed_out.resolve() == pub_out.resolve():
        raise UsageError("--seed-out and --pub-out must be different files")
    for p in (seed_out, pub_out):
        if p.exists() or p.is_symlink():
            raise Refusal("OUTPUT_EXISTS", f"refusing to overwrite existing file: {p}")
    seed = os.urandom(32)
    pub = ed25519.publickey(seed)
    created: list[Path] = []

    def cleanup() -> None:
        for p in created:
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass

    try:
        seed_out.parent.mkdir(parents=True, exist_ok=True)
        pub_out.parent.mkdir(parents=True, exist_ok=True)
        # O_EXCL / mode 0600 for the secret; the public key is also 0600 per the tool contract.
        for p, data in ((seed_out, seed), (pub_out, pub)):
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            created.append(p)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
                os.fchmod(f.fileno(), 0o600)
    except FileExistsError:
        cleanup()
        raise Refusal("OUTPUT_EXISTS", "refusing to overwrite existing key file") from None
    except OSError as exc:
        cleanup()
        raise Refusal("IO_ERROR", f"cannot write key file: {exc}") from None
    except BaseException:
        cleanup()
        raise
    return {"ok": True, "pubkey": pub.hex(), "seed_out": str(seed_out), "pub_out": str(pub_out)}


def sign_rsmod_dir(
    src_dir: str | os.PathLike[str],
    seed_path: str | os.PathLike[str],
    *,
    allow_builtin: bool = False,
) -> dict[str, Any]:
    """Sign an unpacked .rsmod directory in place (manifest.sig + manifest.signature)."""
    src = Path(src_dir)
    if src.is_symlink() or not src.is_dir():
        raise Refusal("BAD_PACK", "sign needs an unpacked directory pack")
    try:
        seed = Path(seed_path).read_bytes()
    except OSError as exc:
        raise Refusal("BAD_KEY", f"cannot read seed file: {exc}") from None
    if len(seed) != 32:
        raise Refusal("BAD_KEY", "Ed25519 seed must be exactly 32 bytes")
    lim = limits()
    # Validate the unsigned form first so we never modify a broken manifest.
    pre = validate_rsmod(src, allow_unsigned=True, allow_builtin=allow_builtin)
    if not pre["ok"]:
        err = pre["errors"][0]
        raise Refusal(err["code"], err["message"], err.get("path"))
    manifest_path = src / "manifest.json"
    sig_path = src / "manifest.sig"
    if manifest_path.is_symlink() or sig_path.is_symlink():
        raise Refusal("UNSAFE_PATH", "manifest files must not be symlinks")
    old_manifest = manifest_path.read_bytes()
    old_manifest_mode = stat.S_IMODE(manifest_path.stat().st_mode)
    old_sig = sig_path.read_bytes() if sig_path.exists() else None
    old_sig_mode = stat.S_IMODE(sig_path.stat().st_mode) if old_sig is not None else 0o644
    manifest = _strict_json(old_manifest, lim["max_manifest_bytes"], "manifest.json", "manifest.json")
    if not isinstance(manifest, dict):
        raise Refusal("SCHEMA", "manifest.json must be an object")
    manifest["signature"] = {"alg": "ed25519", "file": "manifest.sig"}
    new_manifest = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    if len(new_manifest) > lim["max_manifest_bytes"]:
        raise Refusal("TOO_LARGE", "signed manifest exceeds its cap", "manifest.json")
    signature = ed25519.sign(seed, SIG_PREFIX + new_manifest)
    try:
        _atomic_write(manifest_path, new_manifest)
        _atomic_write(sig_path, signature)
        path_pack = str(src)
        report = validate_rsmod(
            path_pack, allow_unsigned=False, pubkey_hex=ed25519.publickey(seed).hex(), allow_builtin=allow_builtin
        )
        if not report["ok"]:
            err = report["errors"][0]
            raise Refusal(err["code"], "signed pack failed verification: " + err["message"], err.get("path"))
        return report
    except BaseException:
        # Roll back the directory to its exact pre-sign state.
        try:
            _atomic_write(manifest_path, old_manifest, old_manifest_mode)
            if old_sig is None:
                sig_path.unlink(missing_ok=True)
            else:
                _atomic_write(sig_path, old_sig, old_sig_mode)
        except BaseException:
            pass
        raise


def report_error(code: str, message: str) -> dict[str, Any]:
    return {"ok": False, "errors": [{"code": code, "message": message}]}
