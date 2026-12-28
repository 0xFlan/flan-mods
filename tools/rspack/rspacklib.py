"""RetailStack `.rspack` validation and deterministic packing (host only).

Implements the frozen ``rs-asset-pack/1`` contract in
``docs/contracts/FORMATS.md`` §3–4, using ``schemas/rspack-1.schema.json``
and ``schemas/limits.json``. No pack content is ever executed.

``verify.files`` lists every container payload file except
``manifest.json``, ``manifest.sig`` and ``verify.json`` itself (a file
cannot hash itself). The manifest ``files`` list still covers
``verify.json`` with role ``verify``.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
import tempfile
import zipfile
import zlib
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import ed25519_verify

TOOL_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = TOOL_DIR.parents[1]  # retail-stack/
SCHEMAS_DIR = PROJECT_ROOT / "schemas"
SIG_PREFIX = b"RSPACK1-SIG-V1\x00"
FORMAT = "rs-asset-pack/1"
VERIFY_FORMAT = "rs-asset-verify/1"
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{1,31}$")
_SAFE_PATH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class Refusal(Exception):
    """Named validation refusal. The CLI prints it as JSON and exits 3."""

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


class UsageError(Exception):
    """Bad command arguments detected outside argparse. The CLI exits 2."""


@lru_cache(maxsize=4)
def load_limits() -> dict[str, Any]:
    with (SCHEMAS_DIR / "limits.json").open("r", encoding="utf-8") as fh:
        limits = json.load(fh)
    lim = limits["rspack"]
    for key in (
        "max_pack_bytes",
        "max_files",
        "max_manifest_bytes",
        "max_verify_bytes",
        "max_overlay_bytes",
        "max_donor_bytes",
        "max_overrides",
        "max_override_bytes",
        "max_id_len",
        "max_name_len",
        "max_author_len",
        "max_version_len",
        "max_path_len",
    ):
        if not isinstance(lim.get(key), int) or isinstance(lim.get(key), bool) or lim[key] <= 0:
            raise RuntimeError(f"schemas/limits.json rspack.{key} is missing or invalid")
    return lim


@lru_cache(maxsize=4)
def load_schema() -> dict[str, Any]:
    with (SCHEMAS_DIR / "rspack-1.schema.json").open("r", encoding="utf-8") as fh:
        return json.load(fh)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def check_safe_path(name: Any, max_len: int, what: str = "path") -> None:
    """Enforce the common POSIX safe-path rules. Raises Refusal(UNSAFE_PATH)."""
    if not isinstance(name, str) or not name:
        raise Refusal("UNSAFE_PATH", f"{what} is empty or not a string")
    try:
        raw = name.encode("ascii")
    except UnicodeEncodeError:
        raise Refusal("UNSAFE_PATH", f"{what} has non-ASCII characters", str(name))
    if len(raw) > max_len:
        raise Refusal("UNSAFE_PATH", f"{what} is longer than {max_len} bytes", str(name))
    if not _SAFE_PATH_RE.fullmatch(name):
        raise Refusal("UNSAFE_PATH", f"{what} has characters outside [A-Za-z0-9._/-] or starts wrong", str(name))
    if ".." in name or "\\" in name or name.startswith("/") or name.endswith("/") or "//" in name:
        raise Refusal("UNSAFE_PATH", f"{what} is not a safe relative POSIX path", str(name))
    if any(segment in ("", ".", "..") for segment in name.split("/")):
        raise Refusal("UNSAFE_PATH", f"{what} has an empty or dot path segment", str(name))


# ---------------------------------------------------------------------------
# Strict JSON and mini JSON-Schema validator
# ---------------------------------------------------------------------------

def _no_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise Refusal("BAD_JSON", f"duplicate JSON key {key!r}")
        out[key] = value
    return out


def _reject_constant(token: str) -> Any:
    raise Refusal("BAD_JSON", f"invalid JSON constant {token!r}")


def _check_finite(value: Any, path: str = "$") -> None:
    if isinstance(value, float):
        if not math.isfinite(value):
            raise Refusal("BAD_JSON", f"non-finite number at {path}")
    elif isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            raise Refusal("BAD_JSON", f"unpaired surrogate in string at {path}")
    elif isinstance(value, dict):
        for key, item in value.items():
            try:
                key.encode("utf-8")
            except UnicodeEncodeError:
                raise Refusal("BAD_JSON", f"unpaired surrogate in object key at {path}")
            _check_finite(item, f"{path}.{key}")
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _check_finite(item, f"{path}[{idx}]")


def strict_json(raw: bytes, label: str, max_bytes: int) -> Any:
    if not isinstance(raw, (bytes, bytearray)):
        raise Refusal("BAD_JSON", f"{label}: expected bytes")
    data = bytes(raw)
    if len(data) > max_bytes:
        raise Refusal("TOO_LARGE", f"{label} is {len(data)} bytes; limit is {max_bytes}")
    if data.startswith(b"\xef\xbb\xbf"):
        raise Refusal("BAD_JSON", f"{label}: UTF-8 BOM is not allowed")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise Refusal("BAD_JSON", f"{label}: not valid UTF-8")
    try:
        value = json.loads(text, object_pairs_hook=_no_duplicate_pairs, parse_constant=_reject_constant)
    except Refusal:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise Refusal("BAD_JSON", f"{label}: invalid JSON: {exc}")
    _check_finite(value)
    return value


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


def _resolve_ref(ref: str, root: dict[str, Any]) -> Any:
    if not isinstance(ref, str) or not ref.startswith("#/"):
        raise Refusal("SCHEMA", f"unsupported schema $ref {ref!r}")
    node: Any = root
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or part not in node:
            raise Refusal("SCHEMA", f"broken schema $ref {ref!r}")
        node = node[part]
    return node


def _type_ok(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "null":
        return value is None
    raise Refusal("SCHEMA", f"unsupported schema type {expected!r}")


def _pattern_ok(pattern: str, value: str) -> bool:
    # JSON Schema patterns use re.search; make a trailing unescaped '$' match
    # the true end of string (Python's '$' also matches before a final '\n').
    pat = pattern
    if pat.endswith("$") and not pat.endswith("\\$"):
        pat = pat[:-1] + r"\Z"
    try:
        return re.search(pat, value) is not None
    except re.error:
        raise Refusal("SCHEMA", f"invalid schema pattern {pattern!r}")


def _canonical(value: Any) -> str:
    kind = type(value).__name__
    return kind + ":" + json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _validate_schema(instance: Any, schema: Any, root: dict[str, Any], path: str) -> None:
    if "$ref" in schema:
        _validate_schema(instance, _resolve_ref(schema["$ref"], root), root, path)
        return
    if "const" in schema and not _json_equal(instance, schema["const"]):
        raise Refusal("SCHEMA", f"{path}: must equal {schema['const']!r}")
    if "enum" in schema and not any(_json_equal(instance, item) for item in schema["enum"]):
        raise Refusal("SCHEMA", f"{path}: value is not in the allowed enum")
    expected = schema.get("type")
    if expected is not None:
        if isinstance(expected, list):
            if not any(_type_ok(instance, item) for item in expected):
                raise Refusal("SCHEMA", f"{path}: wrong type")
        elif not _type_ok(instance, expected):
            raise Refusal("SCHEMA", f"{path}: expected {expected}")

    if isinstance(instance, dict):
        for key in schema.get("required", []):
            if key not in instance:
                raise Refusal("SCHEMA", f"{path}: missing required field {key!r}")
        props = schema.get("properties", {})
        extra = schema.get("additionalProperties", True)
        for key, value in instance.items():
            child = f"{path}.{key}"
            if key in props:
                _validate_schema(value, props[key], root, child)
            elif extra is False:
                raise Refusal("UNKNOWN_FIELD", f"{child}: unknown field", child)
            elif isinstance(extra, dict):
                _validate_schema(value, extra, root, child)
    elif isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            raise Refusal("SCHEMA", f"{path}: fewer than {schema['minItems']} items")
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            code = "TOO_LARGE" if path.endswith(("files", "overrides")) else "SCHEMA"
            raise Refusal(code, f"{path}: more than {schema['maxItems']} items")
        if schema.get("uniqueItems"):
            seen = set()
            for item in instance:
                marker = _canonical(item)
                if marker in seen:
                    raise Refusal("SCHEMA", f"{path}: items are not unique")
                seen.add(marker)
        if "items" in schema:
            for idx, item in enumerate(instance):
                _validate_schema(item, schema["items"], root, f"{path}[{idx}]")
    elif isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            raise Refusal("SCHEMA", f"{path}: shorter than {schema['minLength']}")
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            raise Refusal("SCHEMA", f"{path}: longer than {schema['maxLength']}")
        if "pattern" in schema and not _pattern_ok(schema["pattern"], instance):
            raise Refusal("SCHEMA", f"{path}: does not match required pattern")
    elif isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            raise Refusal("SCHEMA", f"{path}: below minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            raise Refusal("SCHEMA", f"{path}: above maximum {schema['maximum']}")
        if "exclusiveMinimum" in schema and instance <= schema["exclusiveMinimum"]:
            raise Refusal("SCHEMA", f"{path}: must be > {schema['exclusiveMinimum']}")
        if "exclusiveMaximum" in schema and instance >= schema["exclusiveMaximum"]:
            raise Refusal("SCHEMA", f"{path}: must be < {schema['exclusiveMaximum']}")


def validate_schema(instance: Any, schema: Any, root: dict[str, Any], path: str = "$") -> None:
    _validate_schema(instance, schema, root, path)


# ---------------------------------------------------------------------------
# Container readers (directory or ZIP)
# ---------------------------------------------------------------------------

class _DirContainer:
    def __init__(self, root: Path, limits: dict[str, Any]):
        self.root = root
        self._sizes: dict[str, int] = {}

        def visit(directory: Path) -> None:
            try:
                entries = sorted(os.scandir(directory), key=lambda e: e.name)
            except OSError as exc:
                raise Refusal("IO_ERROR", f"cannot list {directory}: {exc}")
            for entry in entries:
                full = Path(entry.path)
                rel = full.relative_to(root).as_posix()
                if entry.is_symlink():
                    raise Refusal("UNSAFE_PATH", f"symlink not allowed: {rel}", rel)
                if entry.is_dir(follow_symlinks=False):
                    visit(full)
                    continue
                if not entry.is_file(follow_symlinks=False):
                    raise Refusal("UNSAFE_PATH", f"not a regular file: {rel}", rel)
                check_safe_path(rel, limits["max_path_len"])
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError as exc:
                    raise Refusal("IO_ERROR", f"cannot stat {rel}: {exc}", rel)
                self._sizes[rel] = st.st_size

        visit(root)
        total = sum(self._sizes.values())
        if total > limits["max_pack_bytes"]:
            raise Refusal("TOO_LARGE", f"container declares {total} bytes; limit is {limits['max_pack_bytes']}")
        self._names = sorted(self._sizes)

    def names(self) -> list[str]:
        return list(self._names)

    def size(self, name: str) -> int:
        return self._sizes[name]

    def read(self, name: str, cap: int) -> bytes:
        size = self._sizes[name]
        if size > cap:
            raise Refusal("TOO_LARGE", f"{name} is {size} bytes; limit is {cap}", name)
        try:
            with (self.root / name).open("rb") as fh:
                data = fh.read(cap + 1)
        except OSError as exc:
            raise Refusal("IO_ERROR", f"cannot read {name}: {exc}", name)
        if len(data) > cap:
            raise Refusal("TOO_LARGE", f"{name} grew past limit {cap}", name)
        if len(data) != size:
            raise Refusal("SIZE_MISMATCH", f"{name} size changed while reading", name)
        return data

    def close(self) -> None:
        return None


class _ZipContainer:
    def __init__(self, path: Path, limits: dict[str, Any]):
        try:
            self._zf = zipfile.ZipFile(path, "r")
        except (zipfile.BadZipFile, OSError, ValueError, EOFError, NotImplementedError) as exc:
            raise Refusal("BAD_ZIP", f"cannot open ZIP: {exc}")
        self._infos: dict[str, zipfile.ZipInfo] = {}
        try:
            total = 0
            for info in self._zf.infolist():
                name = info.filename
                if name.endswith("/"):
                    raise Refusal("UNSAFE_PATH", f"directory entry not allowed: {name!r}", name)
                check_safe_path(name, limits["max_path_len"])
                if info.flag_bits & 0x1 or info.flag_bits & 0x40:
                    raise Refusal("ENCRYPTED_ENTRY", f"encrypted entry not allowed: {name}", name)
                mode = (info.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(mode):
                    raise Refusal("UNSAFE_PATH", f"symlink entry not allowed: {name}", name)
                # Some ZIP writers store only permission bits, with no file-type
                # bits. Accept those as regular files; reject other types.
                if mode and stat.S_IFMT(mode) != 0 and not stat.S_ISREG(mode):
                    raise Refusal("UNSAFE_PATH", f"not a regular file entry: {name}", name)
                if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    raise Refusal("BAD_ZIP", f"unsupported ZIP compression method {info.compress_type}: {name}", name)
                if name in self._infos:
                    raise Refusal("DUPLICATE_PATH", f"duplicate ZIP entry: {name}", name)
                if info.file_size < 0:
                    raise Refusal("BAD_ZIP", f"negative size for {name}", name)
                total += info.file_size
                if total > limits["max_pack_bytes"]:
                    raise Refusal("TOO_LARGE", f"ZIP declares more than {limits['max_pack_bytes']} bytes")
                self._infos[name] = info
        except Refusal:
            self._zf.close()
            raise
        except (zipfile.BadZipFile, OSError, ValueError, EOFError, RuntimeError, NotImplementedError, KeyError) as exc:
            self._zf.close()
            raise Refusal("BAD_ZIP", f"cannot read ZIP directory: {exc}")
        self._names = sorted(self._infos)

    def names(self) -> list[str]:
        return list(self._names)

    def size(self, name: str) -> int:
        return self._infos[name].file_size

    def read(self, name: str, cap: int) -> bytes:
        info = self._infos[name]
        if info.file_size > cap:
            raise Refusal("TOO_LARGE", f"{name} is {info.file_size} bytes; limit is {cap}", name)
        try:
            with self._zf.open(info, "r") as fh:
                data = fh.read(cap + 1)
        except (RuntimeError, zipfile.BadZipFile, zlib.error, EOFError, OSError, NotImplementedError, ValueError) as exc:
            raise Refusal("BAD_ZIP", f"cannot read {name}: {exc}", name)
        if len(data) > cap:
            raise Refusal("TOO_LARGE", f"{name} expands past limit {cap}", name)
        if len(data) != info.file_size:
            raise Refusal("BAD_ZIP", f"size mismatch for ZIP entry {name}", name)
        return data

    def close(self) -> None:
        self._zf.close()


def open_container(path: Path, limits: dict[str, Any]) -> _DirContainer | _ZipContainer:
    try:
        is_link = path.is_symlink()
    except OSError as exc:
        raise Refusal("IO_ERROR", f"cannot inspect {path}: {exc}")
    if is_link:
        raise Refusal("UNSAFE_PATH", f"pack path is a symlink: {path}")
    if path.is_dir():
        return _DirContainer(path, limits)
    if path.is_file():
        return _ZipContainer(path, limits)
    raise Refusal("IO_ERROR", f"pack not found: {path}")


# ---------------------------------------------------------------------------
# Manifest and cross-field validation
# ---------------------------------------------------------------------------

def _byte_len(text: str) -> int:
    return len(text.encode("utf-8"))


def _check_common_fields(manifest: dict[str, Any], lim: dict[str, Any]) -> None:
    ident = manifest["id"]
    if not ID_RE.fullmatch(ident) or len(ident.encode("ascii")) > lim["max_id_len"]:
        raise Refusal("SCHEMA", "$.id: invalid id", ident)
    for field, limit_key in (("name", "max_name_len"), ("author", "max_author_len"), ("version", "max_version_len")):
        value = manifest[field]
        if not isinstance(value, str) or not value or _byte_len(value) > lim[limit_key]:
            raise Refusal("SCHEMA", f"$.{field}: must be 1..{lim[limit_key]} UTF-8 bytes")
    if len(manifest["version"].encode("ascii")) > lim["max_version_len"]:
        raise Refusal("SCHEMA", "$.version: too long")
    if manifest["game_build"] != "01.003.001":
        raise Refusal("SCHEMA", "$.game_build: must be 01.003.001")


def _check_manifest_files(manifest: dict[str, Any], lim: dict[str, Any]) -> dict[str, dict[str, Any]]:
    files = manifest["files"]
    if len(files) > lim["max_files"]:
        raise Refusal("TOO_LARGE", f"files list has {len(files)} entries; limit is {lim['max_files']}")
    meta: dict[str, dict[str, Any]] = {}
    for idx, entry in enumerate(files):
        path = entry["path"]
        check_safe_path(path, lim["max_path_len"], f"files[{idx}].path")
        if path in ("manifest.json", "manifest.sig"):
            raise Refusal("FILE_SET", f"files must not list {path}", path)
        if path in meta:
            raise Refusal("DUPLICATE_PATH", f"duplicate file entry: {path}", path)
        role = entry["role"]
        if path == "verify.json" and role != "verify":
            raise Refusal("FILE_SET", "verify.json must have role verify", path)
        if role == "verify" and path != "verify.json":
            raise Refusal("FILE_SET", "role verify is only allowed for verify.json", path)
        if role == "donor_rpf" and path != "pack.rpf":
            raise Refusal("FILE_SET", "role donor_rpf is only allowed for pack.rpf", path)
        if role == "overlay" and entry["size"] > lim["max_overlay_bytes"]:
            raise Refusal("TOO_LARGE", f"{path}: overlay file exceeds overlay total limit", path)
        if role == "verify" and entry["size"] > lim["max_verify_bytes"]:
            raise Refusal("TOO_LARGE", f"{path}: verify file exceeds limit", path)
        if role == "donor_rpf" and entry["size"] > lim["max_donor_bytes"]:
            raise Refusal("TOO_LARGE", f"{path}: donor file exceeds limit", path)
        meta[path] = entry
    if "verify.json" not in meta or meta["verify.json"]["role"] != "verify":
        raise Refusal("FILE_SET", "verify.json must be listed in files with role verify", "verify.json")
    verify_entries = [p for p, m in meta.items() if m["role"] == "verify"]
    if verify_entries != ["verify.json"]:
        raise Refusal("FILE_SET", "exactly one verify.json file with role verify is required", "verify.json")
    return meta


def _check_verify(manifest: dict[str, Any], verify: dict[str, Any], meta: dict[str, dict[str, Any]],
                  lim: dict[str, Any]) -> None:
    expected_files = {
        path: (entry["sha256"], entry["size"])
        for path, entry in meta.items()
        if path != "verify.json"
    }
    seen: set[str] = set()
    got_files: dict[str, tuple[str, int]] = {}
    for idx, item in enumerate(verify["files"]):
        path = item["path"]
        check_safe_path(path, lim["max_path_len"], f"verify.files[{idx}].path")
        if path in seen:
            raise Refusal("VERIFY_MISMATCH", f"duplicate path in verify.files: {path}", path)
        seen.add(path)
        if path == "verify.json":
            raise Refusal("VERIFY_MISMATCH", "verify.files must not list verify.json (a file cannot hash itself)", path)
        got_files[path] = (item["sha256"], item["size"])
    if got_files != expected_files:
        raise Refusal("VERIFY_MISMATCH",
                      "verify.files does not match container payload files (excluding manifest/signature/verify.json)")

    manifest_overrides: dict[str, dict[str, Any]] = {}
    for item in manifest["overrides"]:
        if item["id"] in manifest_overrides:
            raise Refusal("SCHEMA", f"duplicate override id: {item['id']}", item["id"])
        manifest_overrides[item["id"]] = item
    verify_overrides: dict[str, dict[str, Any]] = {}
    for item in verify["overrides"]:
        if item["id"] in verify_overrides:
            raise Refusal("VERIFY_MISMATCH", f"duplicate override id in verify.json: {item['id']}", item["id"])
        verify_overrides[item["id"]] = item
    if set(verify_overrides) != set(manifest_overrides):
        raise Refusal("VERIFY_MISMATCH", "verify.overrides id set differs from manifest.overrides")
    shared = ("old_sha256", "new_sha256", "row_ceiling", "lead_zero_bytes", "alignment_preserved")
    for override_id, mo in manifest_overrides.items():
        vo = verify_overrides[override_id]
        if vo["length"] != mo["data_length"]:
            raise Refusal("VERIFY_MISMATCH", f"verify override {override_id}: length != data_length", override_id)
        for field in shared:
            if not _json_equal(vo[field], mo[field]):
                raise Refusal("VERIFY_MISMATCH", f"verify override {override_id}: {field} differs from manifest", override_id)


def _check_overrides(manifest: dict[str, Any], contents: dict[str, bytes],
                     meta: dict[str, dict[str, Any]], lim: dict[str, Any],
                     sig_bypass_active: bool) -> None:
    overrides = manifest["overrides"]
    if len(overrides) > lim["max_overrides"]:
        raise Refusal("TOO_LARGE", f"overrides list has {len(overrides)} entries; limit is {lim['max_overrides']}")
    seen_ids: set[str] = set()
    for idx, override in enumerate(overrides):
        oid = override["id"]
        if oid in seen_ids:
            raise Refusal("SCHEMA", f"duplicate override id: {oid}", oid)
        seen_ids.add(oid)
        check_safe_path(override["archive"], lim["max_path_len"], f"overrides[{idx}].archive")
        if not override["archive"].endswith(".rpf"):
            raise Refusal("UNSAFE_PATH", f"override {oid}: archive must end with .rpf", oid)
        check_safe_path(override["entry"], lim["max_path_len"], f"overrides[{idx}].entry")
        data_file = override["data_file"]
        if data_file not in meta:
            raise Refusal("SCHEMA", f"override {oid}: data_file {data_file} is not listed in files", oid)
        role = meta[data_file]["role"]
        if data_file == "verify.json" or role == "verify":
            raise Refusal("MODE_MISMATCH", f"override {oid}: data_file cannot be verify.json", oid)
        data = contents.get(data_file)
        if data is None:
            raise Refusal("FILE_SET", f"override {oid}: data_file bytes missing", data_file)
        if override["data_length"] > override["row_ceiling"]:
            raise Refusal("SIZE_MISMATCH", f"override {oid}: data_length exceeds row_ceiling", oid)
        if override["data_length"] > lim["max_override_bytes"]:
            raise Refusal(
                "TOO_LARGE",
                f"override {oid}: data_length {override['data_length']} exceeds the "
                f"{lim['max_override_bytes']} byte limit",
                oid,
            )
        if override["data_offset"] + override["data_length"] > len(data):
            raise Refusal("SIZE_MISMATCH", f"override {oid}: slice exceeds {data_file}", oid)
        chunk = data[override["data_offset"]: override["data_offset"] + override["data_length"]]
        if sha256_hex(chunk) != override["new_sha256"]:
            raise Refusal("HASH_MISMATCH", f"override {oid}: new_sha256 does not match data slice", oid)
        lead_zero = override["lead_zero_bytes"]
        if (not isinstance(lead_zero, int) or isinstance(lead_zero, bool) or lead_zero != 16
                or override["alignment_preserved"] is not True):
            raise Refusal("SCHEMA", f"override {oid}: lead/alignment rule violated", oid)
        mode = override["mode"]
        if mode == "l1_stream" and role != "overlay":
            raise Refusal("MODE_MISMATCH", f"override {oid}: l1_stream needs an overlay-role data_file", oid)
        if mode == "same_size" and role not in ("overlay", "donor_rpf"):
            raise Refusal("MODE_MISMATCH", f"override {oid}: same_size needs overlay or donor_rpf data_file", oid)

    pack_mode = manifest["mode"]
    overlay_paths = [p for p, m in meta.items() if m["role"] == "overlay"]
    if pack_mode == "overlay":
        if not overlay_paths:
            raise Refusal("MODE_MISMATCH", "overlay pack needs at least one overlay-role file")
        if any(o["mode"] != "l1_stream" for o in overrides):
            raise Refusal("MODE_MISMATCH", "overlay pack overrides must all be l1_stream")
    elif pack_mode == "patch":
        if "pack.rpf" not in meta or meta["pack.rpf"]["role"] != "donor_rpf":
            raise Refusal("MODE_MISMATCH", "patch pack needs pack.rpf with role donor_rpf", "pack.rpf")
        if any(o["mode"] != "same_size" for o in overrides):
            raise Refusal("MODE_MISMATCH", "patch pack overrides must all be same_size")
    elif pack_mode in ("rebuild", "new"):
        if not sig_bypass_active:
            raise Refusal("MODE_REFUSED", f"mode {pack_mode} is refused without --sig-bypass-active (research only)")
    else:
        raise Refusal("SCHEMA", f"unknown pack mode: {pack_mode!r}")


@dataclass(frozen=True)
class ValidatedPack:
    path: Path
    manifest: dict[str, Any]
    verify: dict[str, Any]
    raw_manifest: bytes
    signature: bytes | None
    files: dict[str, bytes]
    meta: dict[str, dict[str, Any]]
    signed: bool
    signature_verified: bool | None
    total_bytes: int
    mode: str


def load_pack(pack_path: Path | str, *, allow_unsigned: bool = False, pubkey: bytes | None = None,
              sig_bypass_active: bool = False) -> ValidatedPack:
    """Validate a .rspack directory or ZIP; return its parsed content or raise Refusal."""
    if pubkey is not None and (not isinstance(pubkey, (bytes, bytearray)) or len(pubkey) != 32):
        raise ValueError("pubkey must be 32 bytes")
    lim = load_limits()
    schema = load_schema()
    container = open_container(Path(pack_path), lim)
    try:
        names = container.names()
        if len(names) > lim["max_files"] + 2:
            raise Refusal("TOO_LARGE", f"container has {len(names)} entries; limit is {lim['max_files'] + 2}")
        if "manifest.json" not in names:
            raise Refusal("FILE_SET", "manifest.json is missing at pack root", "manifest.json")
        raw_manifest = container.read("manifest.json", lim["max_manifest_bytes"])
        raw_sig: bytes | None = None
        if "manifest.sig" in names:
            if container.size("manifest.sig") != 64:
                raise Refusal("SIGNATURE_BAD", "manifest.sig must be exactly 64 bytes", "manifest.sig")
            raw_sig = container.read("manifest.sig", 64)

        manifest = strict_json(raw_manifest, "manifest.json", lim["max_manifest_bytes"])
        validate_schema(manifest, schema, schema, "$")
        _check_common_fields(manifest, lim)
        meta = _check_manifest_files(manifest, lim)

        container_payload = set(names) - {"manifest.json", "manifest.sig"}
        if container_payload != set(meta):
            missing = sorted(set(meta) - container_payload)
            extra = sorted(container_payload - set(meta))
            raise Refusal("FILE_SET", f"container/manifest file set mismatch: missing={missing} extra={extra}")

        signed = "signature" in manifest
        signature_verified: bool | None = None
        if signed:
            if raw_sig is None:
                raise Refusal("SIGNATURE_MISSING", "manifest declares a signature but manifest.sig is missing", "manifest.sig")
            if pubkey is not None:
                if not ed25519_verify.verify(bytes(pubkey), SIG_PREFIX + raw_manifest, raw_sig):
                    raise Refusal("SIGNATURE_BAD", "Ed25519 signature verification failed", "manifest.sig")
                signature_verified = True
        else:
            if raw_sig is not None:
                raise Refusal("SIGNATURE_BAD", "manifest.sig is present but manifest has no signature field", "manifest.sig")
            if not allow_unsigned:
                raise Refusal("SIGNATURE_MISSING", "unsigned pack refused; use --allow-unsigned for local dev packs")

        verify_meta = meta["verify.json"]
        raw_verify = container.read("verify.json", lim["max_verify_bytes"])
        if len(raw_verify) != verify_meta["size"]:
            raise Refusal("SIZE_MISMATCH", f"verify.json size is {len(raw_verify)}, manifest says {verify_meta['size']}", "verify.json")
        if sha256_hex(raw_verify) != verify_meta["sha256"]:
            raise Refusal("HASH_MISMATCH", "verify.json hash does not match files[verify.json]", "verify.json")
        if sha256_hex(raw_verify) != manifest["verify_sha256"]:
            raise Refusal("VERIFY_MISMATCH", "verify.json hash does not match verify_sha256", "verify.json")
        verify = strict_json(raw_verify, "verify.json", lim["max_verify_bytes"])
        validate_schema(verify, {"$ref": "#/$defs/verify"}, schema, "$.verify")
        _check_verify(manifest, verify, meta, lim)

        contents: dict[str, bytes] = {"verify.json": raw_verify}
        actual_total = len(raw_manifest) + len(raw_verify) + (len(raw_sig) if raw_sig is not None else 0)
        overlay_total = 0
        for name in sorted(p for p in meta if p != "verify.json"):
            entry = meta[name]
            role = entry["role"]
            if role == "overlay":
                cap = lim["max_overlay_bytes"]
            elif role in ("donor_rpf", "extra"):
                cap = lim["max_donor_bytes"]
            else:  # pragma: no cover - checked earlier
                raise Refusal("FILE_SET", f"unexpected role {role!r}", name)
            data = container.read(name, cap)
            if len(data) != entry["size"]:
                raise Refusal("SIZE_MISMATCH", f"{name} size is {len(data)}, manifest says {entry['size']}", name)
            if sha256_hex(data) != entry["sha256"]:
                raise Refusal("HASH_MISMATCH", f"{name} hash does not match manifest", name)
            contents[name] = data
            actual_total += len(data)
            if role == "overlay":
                overlay_total += len(data)
                if overlay_total > lim["max_overlay_bytes"]:
                    raise Refusal("TOO_LARGE", f"overlay-role files total {overlay_total} bytes; limit is {lim['max_overlay_bytes']}")
        if actual_total > lim["max_pack_bytes"]:
            raise Refusal("TOO_LARGE", f"pack content totals {actual_total} bytes; limit is {lim['max_pack_bytes']}")

        _check_overrides(manifest, contents, meta, lim, sig_bypass_active)
        return ValidatedPack(
            path=Path(pack_path),
            manifest=manifest,
            verify=verify,
            raw_manifest=raw_manifest,
            signature=raw_sig,
            files=contents,
            meta=meta,
            signed=signed,
            signature_verified=signature_verified,
            total_bytes=actual_total,
            mode=manifest["mode"],
        )
    finally:
        container.close()


def make_report(pack: ValidatedPack) -> dict[str, Any]:
    return {
        "ok": True,
        "format": FORMAT,
        "id": pack.manifest["id"],
        "mode": pack.mode,
        "files_count": len(pack.meta),
        "overrides_count": len(pack.manifest["overrides"]),
        "signed": pack.signed,
        "signature_verified": pack.signature_verified,
        "research_mode": pack.mode in ("rebuild", "new"),
        "bytes": pack.total_bytes,
    }


# ---------------------------------------------------------------------------
# Deterministic packer
# ---------------------------------------------------------------------------

def _is_within(path: Path, base: Path) -> bool:
    try:
        path.resolve(strict=False).relative_to(base.resolve(strict=False))
        return True
    except ValueError:
        return False


def _refuse_inputs_path(path: Path, what: str) -> None:
    if _is_within(path, PROJECT_ROOT / "inputs"):
        raise Refusal("UNSAFE_PATH", f"refusing to {what} inside inputs/: {path}", str(path))


def _check_output_path(out: Path, force: bool) -> Path:
    try:
        resolved = out.resolve(strict=False)
    except OSError as exc:
        raise Refusal("IO_ERROR", f"cannot resolve output path: {exc}", str(out))
    for forbidden in (PROJECT_ROOT / "inputs", PROJECT_ROOT / "local-keys"):
        try:
            resolved.relative_to(forbidden.resolve(strict=False))
        except ValueError:
            continue
        raise Refusal("UNSAFE_PATH", f"refusing to write inside {forbidden.name}/: {out}", str(out))
    if out.exists() or out.is_symlink():
        if out.is_dir():
            raise Refusal("IO_ERROR", f"output path is a directory: {out}", str(out))
        if not force:
            raise Refusal("OUTPUT_EXISTS", f"output exists; use --force to replace: {out}", str(out))
    return out


def _atomic_write(path: Path, data: bytes, mode: int = 0o644) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".rspack-", suffix=".tmp", dir=str(path.parent))
    except OSError as exc:
        raise Refusal("IO_ERROR", f"cannot prepare write for {path}: {exc}", str(path))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def pack_dir(src: Path | str, out: Path | str, *, allow_unsigned: bool = False, pubkey: bytes | None = None,
             sig_bypass_active: bool = False, force: bool = False) -> dict[str, Any]:
    """Validate an unpacked ``src`` directory and write a deterministic ``.rspack`` ZIP to ``out``."""
    src_path = Path(src)
    out_path = _check_output_path(Path(out), force)
    if src_path.is_symlink() or not src_path.is_dir():
        raise Refusal("IO_ERROR", "pack source must be an unpacked directory", str(src_path))
    src_resolved = src_path.resolve()
    out_resolved = out_path.resolve(strict=False)
    if out_resolved == src_resolved:
        raise Refusal("UNSAFE_PATH", "refusing to write output over the source directory", str(out_path))
    try:
        out_resolved.relative_to(src_resolved)
    except ValueError:
        pass
    else:
        raise Refusal("UNSAFE_PATH", f"refusing to write inside source directory: {out_path}", str(out_path))

    pack = load_pack(src_path, allow_unsigned=allow_unsigned, pubkey=pubkey, sig_bypass_active=sig_bypass_active)
    entries: list[tuple[str, bytes]] = [("manifest.json", pack.raw_manifest)]
    if pack.signature is not None:
        entries.append(("manifest.sig", pack.signature))
    for name in sorted(pack.files):
        entries.append((name, pack.files[name]))
    entries.sort(key=lambda item: item[0])

    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise Refusal("IO_ERROR", f"cannot create output folder: {exc}", str(out_path))
    fd, tmp_name = tempfile.mkstemp(prefix=out_path.name + ".", suffix=".part", dir=str(out_path.parent))
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        with zipfile.ZipFile(tmp_path, "w", allowZip64=True) as zf:
            for name, data in entries:
                info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.create_system = 3
                info.external_attr = (0o100644 & 0xFFFF) << 16
                info.flag_bits = 0
                info.extra = b""
                info.comment = b""
                zf.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
        os.chmod(tmp_path, 0o644)
        # Re-open and validate the exact ZIP we are about to publish.
        packed_check = load_pack(tmp_path, allow_unsigned=allow_unsigned, pubkey=pubkey,
                                 sig_bypass_active=sig_bypass_active)
        if packed_check.manifest["id"] != pack.manifest["id"] or packed_check.mode != pack.mode:
            raise Refusal("BAD_ZIP", "packed archive re-validation returned a different pack")
        blob = tmp_path.read_bytes()
        os.replace(tmp_path, out_path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return {
        "ok": True,
        "format": FORMAT,
        "id": pack.manifest["id"],
        "mode": pack.mode,
        "out": str(out_path),
        "sha256": sha256_hex(blob),
        "size": len(blob),
        "entries": len(entries),
    }


# ---------------------------------------------------------------------------
# Key generation and signing (offline host tools)
# ---------------------------------------------------------------------------

def keygen(seed_out: Path | str, pub_out: Path | str) -> dict[str, Any]:
    """Create a 32-byte seed and 32-byte public key, both mode 0600. Never overwrites."""
    seed_path = Path(seed_out)
    pub_path = Path(pub_out)
    if seed_path.resolve(strict=False) == pub_path.resolve(strict=False):
        raise UsageError("--seed-out and --pub-out must be different files")
    for path in (seed_path, pub_path):
        _refuse_inputs_path(path, "write key files")
        if path.exists() or path.is_symlink():
            raise Refusal("OUTPUT_EXISTS", f"refusing to overwrite existing file: {path}", str(path))
    seed = os.urandom(32)
    pub = ed25519_verify.public_key(seed)
    created: list[Path] = []

    def cleanup() -> None:
        for path in created:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass

    try:
        seed_path.parent.mkdir(parents=True, exist_ok=True)
        pub_path.parent.mkdir(parents=True, exist_ok=True)
        for path, data in ((seed_path, seed), (pub_path, pub)):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            created.append(path)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
                os.fchmod(fh.fileno(), 0o600)
    except FileExistsError:
        cleanup()
        raise Refusal("OUTPUT_EXISTS", "refusing to overwrite an existing key file")
    except OSError as exc:
        cleanup()
        raise Refusal("IO_ERROR", f"cannot write key file: {exc}")
    except BaseException:
        cleanup()
        raise
    return {"ok": True, "pubkey": pub.hex(), "seed_out": str(seed_path), "pub_out": str(pub_path)}


def sign_pack_dir(src_dir: Path | str, seed_path: Path | str) -> dict[str, Any]:
    """Sign an unpacked .rspack directory in place and return its validation report."""
    src = Path(src_dir)
    if src.is_symlink() or not src.is_dir():
        raise Refusal("IO_ERROR", "sign needs an unpacked directory pack", str(src))
    _refuse_inputs_path(src, "sign")
    try:
        seed = Path(seed_path).read_bytes()
    except OSError as exc:
        raise Refusal("BAD_KEY", f"cannot read seed file: {exc}")
    if len(seed) != 32:
        raise Refusal("BAD_KEY", "Ed25519 seed must be exactly 32 bytes")

    # Validate the unsigned/broken-signature-free form before changing bytes.
    load_pack(src, allow_unsigned=True)
    manifest_path = src / "manifest.json"
    sig_path = src / "manifest.sig"
    if manifest_path.is_symlink() or sig_path.is_symlink():
        raise Refusal("UNSAFE_PATH", "manifest files must not be symlinks")
    old_manifest = manifest_path.read_bytes()
    old_manifest_mode = stat.S_IMODE(manifest_path.stat().st_mode)
    old_sig = sig_path.read_bytes() if sig_path.exists() else None
    old_sig_mode = stat.S_IMODE(sig_path.stat().st_mode) if old_sig is not None else 0o644
    lim = load_limits()
    manifest = strict_json(old_manifest, "manifest.json", lim["max_manifest_bytes"])
    if not isinstance(manifest, dict):  # pragma: no cover - schema catch
        raise Refusal("SCHEMA", "manifest.json must be an object")
    manifest["signature"] = {"alg": "ed25519", "file": "manifest.sig"}
    new_manifest = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    if len(new_manifest) > lim["max_manifest_bytes"]:
        raise Refusal("TOO_LARGE", "signed manifest exceeds its cap", "manifest.json")
    pub, sig = ed25519_verify.sign(seed, SIG_PREFIX + new_manifest)
    try:
        _atomic_write(manifest_path, new_manifest)
        _atomic_write(sig_path, sig)
        pack = load_pack(src, allow_unsigned=False, pubkey=pub)
        if not pack.signature_verified:
            raise Refusal("SIGNATURE_BAD", "signed pack failed verification", "manifest.sig")
        return make_report(pack)
    except BaseException:
        # Restore the exact pre-sign state.
        try:
            _atomic_write(manifest_path, old_manifest, old_manifest_mode)
            if old_sig is None:
                sig_path.unlink(missing_ok=True)
            else:
                _atomic_write(sig_path, old_sig, old_sig_mode)
        except BaseException:
            pass
        raise
