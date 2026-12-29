"""Reader and writer for the rs-pcmod/1 package format.

Implements sections 2, 3, 4 and 8 of docs/contracts/RS-PCMOD.md:

- 80-byte binary header with magic, sizes, CRC-32 and SHA-256 of the manifest.
- Compact canonical JSON manifest with strict structural validation.
- 16-byte aligned blobs: image blobs sorted by name, then file blobs sorted
  by path.
- Streaming BlobSource for large file assets so the writer never loads a
  whole data file into memory.
- The package is never executed or interpreted. Every field is bounds-checked.
"""

from __future__ import annotations

import copy
import errno
import hashlib
import json
import os
import re
import stat
import struct
import tempfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, NoReturn

from . import limits
from .errors import PcmodError

_HEADER_STRUCT = struct.Struct("<8sIIQQQII32s")
_CHUNK_SIZE = 1024 * 1024

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_DLL_PART_RE = re.compile(r"^[a-z0-9_][a-z0-9_.+-]*$")
_FUNC_RE = re.compile(r"^[\x21-\x7e]+$")
_ORDINAL_RE = re.compile(r"^#(0|[1-9][0-9]{0,4})$")

_IMAGE_REQUIRED_KEYS = (
    "name",
    "image_size",
    "preferred_base",
    "entry_rva",
    "flags",
    "sections",
    "relocs",
    "imports",
    "exports",
)
_IMAGE_META_KEYS = _IMAGE_REQUIRED_KEYS + ("tls_callbacks",)
_FILE_ALLOWED_KEYS = ("path", "role")


# ---------------------------------------------------------------------------
# Small validation helpers


def _fail(code: str, message: str) -> NoReturn:
    raise PcmodError(code, message)


def _align16(value: int) -> int:
    align = limits.BLOB_ALIGN
    return (value + (align - 1)) & ~(align - 1)


def _ascii_fold(text: str) -> str:
    return "".join(chr(ord(ch) + 32) if "A" <= ch <= "Z" else ch for ch in text)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_bool(value: Any) -> bool:
    return isinstance(value, bool)


def _utf8_len(text: Any, what: str, code: str = "MANIFEST_SCHEMA") -> int:
    if not isinstance(text, str):
        _fail(code, f"{what} must be a string")
    try:
        return len(text.encode("utf-8"))
    except UnicodeEncodeError:
        _fail(code, f"{what} is not valid UTF-8")


def _check_exact_keys(
    obj: Any,
    required: tuple[str, ...],
    optional: tuple[str, ...],
    what: str,
) -> dict[str, Any]:
    if not isinstance(obj, dict):
        _fail("MANIFEST_SCHEMA", f"{what} must be an object")
    keys = set(obj.keys())
    req = set(required)
    allowed = req | set(optional)
    missing = req - keys
    extra = keys - allowed
    if missing:
        _fail("MANIFEST_SCHEMA", f"{what} is missing keys: {sorted(map(str, missing))}")
    if extra:
        _fail("MANIFEST_SCHEMA", f"{what} has unknown keys: {sorted(map(str, extra))}")
    return obj


def _require_int(value: Any, what: str, minimum: int, maximum: int) -> int:
    if not _is_int(value) or value < minimum or value > maximum:
        _fail("MANIFEST_SCHEMA", f"{what} must be an integer in [{minimum}, {maximum}]")
    return value


def _require_bool(value: Any, what: str) -> bool:
    if not _is_bool(value):
        _fail("MANIFEST_SCHEMA", f"{what} must be a boolean")
    return value


def _require_sha256(value: Any, what: str) -> str:
    if not isinstance(value, str) or _HEX64_RE.fullmatch(value) is None:
        _fail("MANIFEST_SCHEMA", f"{what} must be 64 lowercase hex digits")
    return value


def _validate_image_name(name: Any) -> str:
    _utf8_len(name, "image name")
    length = len(name.encode("utf-8"))
    if length < 1 or length > limits.MAX_NAME_BYTES:
        _fail("MANIFEST_SCHEMA", "image name length is out of range")
    if "/" in name or "\\" in name or "\x00" in name:
        _fail("MANIFEST_SCHEMA", "image name contains a forbidden character")
    return name


def _validate_rel_path(path: Any, code: str) -> str:
    length = _utf8_len(path, "file path", code)
    if length < 1 or length > limits.MAX_PATH_BYTES:
        _fail(code, "file path length is out of range")
    if path.startswith("/") or "\\" in path or ":" in path or "\x00" in path:
        _fail(code, f"unsafe file path: {path!r}")
    for part in path.split("/"):
        if part == "" or part == "." or part == "..":
            _fail(code, f"unsafe file path: {path!r}")
    return path


def _validate_import_key(key: Any) -> str:
    if not isinstance(key, str):
        _fail("MANIFEST_SCHEMA", "import key must be a string")
    try:
        raw = key.encode("ascii")
    except UnicodeEncodeError:
        _fail("MANIFEST_SCHEMA", "import key must be ASCII")
    if len(raw) < 3 or len(raw) > limits.MAX_KEY_BYTES:
        _fail("MANIFEST_SCHEMA", "import key length is out of range")
    if "!" not in key:
        _fail("MANIFEST_SCHEMA", "import key must contain '!'")
    dll, func = key.split("!", 1)
    if _DLL_PART_RE.fullmatch(dll) is None:
        _fail("MANIFEST_SCHEMA", f"bad DLL part in import key: {key!r}")
    if dll.endswith(".dll"):
        _fail("MANIFEST_SCHEMA", "import key DLL must not end with .dll")
    if not func:
        _fail("MANIFEST_SCHEMA", "import key function part is empty")
    if func.startswith("#"):
        if _ORDINAL_RE.fullmatch(func) is None or int(func[1:]) > 65535:
            _fail("MANIFEST_SCHEMA", f"bad ordinal in import key: {key!r}")
    else:
        if "!" in func or _FUNC_RE.fullmatch(func) is None:
            _fail("MANIFEST_SCHEMA", f"bad function part in import key: {key!r}")
    return key


# ---------------------------------------------------------------------------
# Manifest schema validation


def _validate_section(section: Any, image_size: int) -> None:
    obj = _check_exact_keys(section, ("rva", "vsize", "flags"), (), "section")
    rva = _require_int(obj["rva"], "section rva", 0, image_size - 1)
    vsize = obj["vsize"]
    if not _is_int(vsize) or vsize < 0:
        _fail("MANIFEST_SCHEMA", "section vsize must be a non-negative integer")
    flags = _require_int(obj["flags"], "section flags", 0, 31)
    del flags
    if rva + max(vsize, 1) > image_size:
        _fail("MANIFEST_SCHEMA", "section span is outside the image")


def _validate_image(image: Any) -> str:
    obj = _check_exact_keys(
        image, _IMAGE_REQUIRED_KEYS + ("blob",), ("tls_callbacks",), "image"
    )
    name = _validate_image_name(obj["name"])
    image_size = obj["image_size"]
    if not _is_int(image_size) or image_size < 1:
        _fail("MANIFEST_SCHEMA", "image_size must be a positive integer")
    if image_size > limits.MAX_IMAGE_SIZE:
        _fail("BAD_LIMIT", "image_size exceeds MAX_IMAGE_SIZE")
    _require_int(obj["preferred_base"], "preferred_base", 0, (1 << 64) - 1)
    _require_int(obj["entry_rva"], "entry_rva", 0, image_size - 1)

    flags = _check_exact_keys(
        obj["flags"],
        ("has_entry", "has_tls", "has_exceptions", "loadable"),
        (),
        "image flags",
    )
    for key in ("has_entry", "has_tls", "has_exceptions", "loadable"):
        _require_bool(flags[key], f"image flags.{key}")

    blob = _check_exact_keys(obj["blob"], ("offset", "size", "sha256"), (), "image blob")
    if not _is_int(blob["offset"]) or blob["offset"] < 0:
        _fail("MANIFEST_SCHEMA", "image blob offset must be a non-negative integer")
    if not _is_int(blob["size"]) or blob["size"] != image_size:
        _fail("MANIFEST_SCHEMA", "image blob size must equal image_size")
    _require_sha256(blob["sha256"], "image blob sha256")

    sections = obj["sections"]
    if not isinstance(sections, list):
        _fail("MANIFEST_SCHEMA", "sections must be an array")
    if len(sections) > limits.MAX_SECTIONS_PER_IMAGE:
        _fail("BAD_LIMIT", "image has too many sections")
    for section in sections:
        _validate_section(section, image_size)

    relocs = obj["relocs"]
    if not isinstance(relocs, list):
        _fail("MANIFEST_SCHEMA", "relocs must be an array")
    if len(relocs) > limits.MAX_RELOCS_PER_IMAGE:
        _fail("BAD_LIMIT", "image has too many relocations")
    previous = -1
    for rva in relocs:
        if not _is_int(rva) or rva < 0 or rva + 8 > image_size:
            _fail("MANIFEST_SCHEMA", "relocation RVA is out of range")
        if rva <= previous:
            _fail("MANIFEST_SCHEMA", "relocs must be strictly ascending")
        previous = rva

    if "tls_callbacks" in obj:
        callbacks = obj["tls_callbacks"]
        if not isinstance(callbacks, list):
            _fail("MANIFEST_SCHEMA", "tls_callbacks must be an array")
        if len(callbacks) > limits.MAX_TLS_CALLBACKS:
            _fail("BAD_LIMIT", "image has too many TLS callbacks")
        for rva in callbacks:
            _require_int(rva, "tls callback rva", 0, image_size - 1)

    imports = obj["imports"]
    if not isinstance(imports, list):
        _fail("MANIFEST_SCHEMA", "imports must be an array")
    if len(imports) > limits.MAX_IMPORTS_PER_IMAGE:
        _fail("BAD_LIMIT", "image has too many imports")
    for item in imports:
        imp = _check_exact_keys(
            item, ("iat_rva", "key", "group", "covered"), (), "import"
        )
        _require_int(imp["iat_rva"], "import iat_rva", 0, image_size - 8)
        _validate_import_key(imp["key"])
        group = imp["group"]
        if _utf8_len(group, "import group") > limits.MAX_GROUP_BYTES:
            _fail("MANIFEST_SCHEMA", "import group is too long")
        _require_bool(imp["covered"], "import covered")

    exports = obj["exports"]
    if not isinstance(exports, list):
        _fail("MANIFEST_SCHEMA", "exports must be an array")
    if len(exports) > limits.MAX_EXPORTS_PER_IMAGE:
        _fail("BAD_LIMIT", "image has too many exports")
    for item in exports:
        exp = _check_exact_keys(item, ("rva", "name", "ordinal"), (), "export")
        _require_int(exp["rva"], "export rva", 0, image_size - 1)
        if _utf8_len(exp["name"], "export name") > limits.MAX_EXPORT_NAME_BYTES:
            _fail("MANIFEST_SCHEMA", "export name is too long")
        _require_int(exp["ordinal"], "export ordinal", 0, 65535)

    # Flag rules from contract section 3.1.
    entry_rva = obj["entry_rva"]
    if flags["has_entry"] != (entry_rva != 0):
        _fail("MANIFEST_SCHEMA", "has_entry does not match entry_rva")
    if flags["loadable"]:
        if any(not imp["covered"] for imp in imports):
            _fail("MANIFEST_SCHEMA", "loadable image has uncovered imports")
        page_flags: dict[int, int] = {}
        page_size = 4096
        for section in sections:
            section_flags = section["flags"]
            if (section_flags & 2) and (section_flags & 4):
                _fail("MANIFEST_SCHEMA", "loadable image has a W+X section")
            if not (section_flags & 6):
                continue
            span = max(section["vsize"], 1)
            first_page = section["rva"] // page_size
            last_page = (section["rva"] + span - 1) // page_size
            for page in range(first_page, last_page + 1):
                page_flags[page] = page_flags.get(page, 0) | (section_flags & 6)
                if page_flags[page] == 6:
                    _fail(
                        "MANIFEST_SCHEMA",
                        "loadable image has a page with both W and X sections",
                    )

    return name


def _validate_manifest_schema(manifest: Any) -> None:
    obj = _check_exact_keys(
        manifest,
        ("format", "id", "name", "images", "files"),
        ("generator",),
        "manifest",
    )
    if obj["format"] != limits.FORMAT:
        _fail("MANIFEST_SCHEMA", "manifest format is not rs-pcmod/1")
    mod_id = obj["id"]
    if not isinstance(mod_id, str) or limits.ID_RE.fullmatch(mod_id) is None:
        _fail("MANIFEST_SCHEMA", "invalid package id")
    name_len = _utf8_len(obj["name"], "package name")
    if name_len < 1 or name_len > limits.MAX_PACKAGE_NAME_BYTES:
        _fail("MANIFEST_SCHEMA", "package name length is out of range")
    if "generator" in obj:
        _utf8_len(obj["generator"], "generator")

    images = obj["images"]
    files = obj["files"]
    if not isinstance(images, list):
        _fail("MANIFEST_SCHEMA", "images must be an array")
    if not isinstance(files, list):
        _fail("MANIFEST_SCHEMA", "files must be an array")
    if len(images) > limits.MAX_IMAGES:
        _fail("BAD_LIMIT", "package has too many images")
    if len(files) > limits.MAX_FILES:
        _fail("BAD_LIMIT", "package has too many files")

    previous_bytes: bytes | None = None
    seen_folds: set[str] = set()
    for image in images:
        image_name = _validate_image(image)
        key = image_name.encode("utf-8")
        if previous_bytes is not None and key <= previous_bytes:
            _fail("MANIFEST_SCHEMA", "images are not sorted by unique name")
        fold = _ascii_fold(image_name)
        if fold in seen_folds:
            _fail("MANIFEST_SCHEMA", "duplicate image name under ASCII case folding")
        seen_folds.add(fold)
        previous_bytes = key

    previous_bytes = None
    seen_folds = set()
    for entry in files:
        fobj = _check_exact_keys(
            entry, ("path", "role", "offset", "size", "sha256"), (), "file"
        )
        path = _validate_rel_path(fobj["path"], "MANIFEST_SCHEMA")
        if not isinstance(fobj["role"], str) or fobj["role"] not in limits.FILE_ROLES:
            _fail("MANIFEST_SCHEMA", "unknown file role")
        if not _is_int(fobj["offset"]) or fobj["offset"] < 0:
            _fail("MANIFEST_SCHEMA", "file offset must be a non-negative integer")
        if not _is_int(fobj["size"]) or fobj["size"] < 0:
            _fail("MANIFEST_SCHEMA", "file size must be a non-negative integer")
        _require_sha256(fobj["sha256"], "file sha256")

        key = path.encode("utf-8")
        if previous_bytes is not None and key <= previous_bytes:
            _fail("MANIFEST_SCHEMA", "files are not sorted by unique path")
        fold = _ascii_fold(path)
        if fold in seen_folds:
            _fail("MANIFEST_SCHEMA", "duplicate file path under ASCII case folding")
        seen_folds.add(fold)
        previous_bytes = key


def _check_value_budget(value: Any, max_values: int) -> None:
    """Count every JSON value (containers and scalars) and enforce the cap."""

    stack = [value]
    count = 0
    while stack:
        item = stack.pop()
        count += 1
        if count > max_values:
            _fail("BAD_LIMIT", "manifest has too many JSON values")
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def _check_depth(value: Any, max_depth: int) -> None:
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, dict):
            if depth > max_depth:
                _fail("MANIFEST_SCHEMA", "manifest nesting is too deep")
            for child in item.values():
                stack.append((child, depth + 1))
        elif isinstance(item, list):
            if depth > max_depth:
                _fail("MANIFEST_SCHEMA", "manifest nesting is too deep")
            for child in item:
                stack.append((child, depth + 1))


# ---------------------------------------------------------------------------
# Blob layout


def _validate_blob_layout(
    manifest: dict[str, Any],
    manifest_size: int,
    file_size: int,
    raw: bytes | None,
    *,
    verify_hashes: bool,
) -> None:
    manifest_end = limits.HEADER_SIZE + manifest_size
    cursor = manifest_end

    def check_blob(offset: int, size: int, sha256: str, what: str) -> None:
        nonlocal cursor
        if offset % limits.BLOB_ALIGN != 0:
            _fail("BAD_BLOB_ALIGN", f"{what} blob offset is not 16-byte aligned")
        expected = _align16(cursor)
        if offset < manifest_end or offset + size > file_size or offset != expected:
            _fail("BAD_BLOB_BOUNDS", f"{what} blob is outside the canonical layout")
        if verify_hashes:
            if raw is None:
                _fail("INTERNAL", "hash verification needs package bytes")
            digest = hashlib.sha256(memoryview(raw)[offset : offset + size]).hexdigest()
            if digest != sha256:
                _fail("BAD_BLOB_HASH", f"{what} blob hash does not match the manifest")
        cursor = offset + size

    for index, image in enumerate(manifest["images"]):
        blob = image["blob"]
        check_blob(
            blob["offset"],
            blob["size"],
            blob["sha256"],
            f"image {index} ({image['name']})",
        )
    for index, entry in enumerate(manifest["files"]):
        check_blob(
            entry["offset"],
            entry["size"],
            entry["sha256"],
            f"file {index} ({entry['path']})",
        )
    if cursor != file_size:
        _fail("BAD_SIZE", "package has trailing or missing bytes after the last blob")


def _layout_offsets(manifest_len: int, sizes: list[int]) -> tuple[list[int], int]:
    cursor = limits.HEADER_SIZE + manifest_len
    offsets: list[int] = []
    for size in sizes:
        aligned = _align16(cursor)
        offsets.append(aligned)
        cursor = aligned + size
    return offsets, cursor


# ---------------------------------------------------------------------------
# Canonical JSON


def canonical_json(obj: Any) -> bytes:
    """Encode obj as compact, sorted-key ASCII JSON bytes without a newline."""

    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


# ---------------------------------------------------------------------------
# Streaming blob source


class BlobSource:
    """Byte source for a file blob. Large files are streamed in 1 MiB chunks."""

    def __init__(self, *, data: bytes | None = None, path: Path | None = None) -> None:
        if (data is None) == (path is None):
            raise ValueError("BlobSource needs exactly one of data or path")
        self._data = data
        self._path = path
        self._meta: tuple[int, str] | None = None
        if data is not None:
            self._meta = (len(data), hashlib.sha256(data).hexdigest())

    @classmethod
    def from_bytes(cls, data: bytes | bytearray | memoryview) -> "BlobSource":
        if not isinstance(data, (bytes, bytearray, memoryview)):
            _fail("MANIFEST_SCHEMA", "blob data must be bytes")
        return cls(data=bytes(data))

    @classmethod
    def from_path(cls, path: str | os.PathLike[str]) -> "BlobSource":
        try:
            resolved = Path(path)
        except (TypeError, ValueError) as exc:
            raise PcmodError("IO_ERROR", "invalid blob path") from exc
        return cls(path=resolved)

    def _ensure_meta(self) -> tuple[int, str]:
        if self._meta is not None:
            return self._meta
        assert self._path is not None
        hasher = hashlib.sha256()
        total = 0
        try:
            with self._path.open("rb") as handle:
                while True:
                    chunk = handle.read(_CHUNK_SIZE)
                    if not chunk:
                        break
                    hasher.update(chunk)
                    total += len(chunk)
        except OSError as exc:
            raise PcmodError("IO_ERROR", f"cannot read {self._path}: {exc}") from exc
        self._meta = (total, hasher.hexdigest())
        return self._meta

    @property
    def size(self) -> int:
        return self._ensure_meta()[0]

    @property
    def sha256(self) -> str:
        return self._ensure_meta()[1]

    @property
    def data(self) -> bytes | None:
        return self._data

    def chunks(self) -> Iterator[bytes]:
        if self._data is not None:
            if self._data:
                yield self._data
            return
        assert self._path is not None
        try:
            with self._path.open("rb") as handle:
                while True:
                    chunk = handle.read(_CHUNK_SIZE)
                    if not chunk:
                        break
                    yield chunk
        except OSError as exc:
            raise PcmodError("IO_ERROR", f"cannot read {self._path}: {exc}") from exc


# ---------------------------------------------------------------------------
# Writer


def _normalize_image_meta(meta: dict[str, Any], data_len: int) -> dict[str, Any]:
    """Return a copy of the image metadata with only contract keys."""
    missing = [key for key in _IMAGE_REQUIRED_KEYS if key not in meta]
    if missing:
        _fail("MANIFEST_SCHEMA", f"image metadata is missing keys: {missing}")
    clean = {key: copy.deepcopy(meta[key]) for key in _IMAGE_META_KEYS if key in meta}
    if not _is_int(clean["image_size"]) or clean["image_size"] != data_len:
        _fail("MANIFEST_SCHEMA", "image_size does not match the image blob size")
    _validate_image_name(clean["name"])
    return clean


def write_package(
    out_path: str | os.PathLike[str],
    *,
    mod_id: str,
    name: str,
    images: list[tuple[dict[str, Any], bytes]],
    files: list[tuple[dict[str, Any], BlobSource]],
    generator: str = "rs-pcmod 0.1.0",
) -> dict[str, Any]:
    """Write one deterministic rs-pcmod/1 package atomically.

    images: (metadata without "blob", image blob bytes) pairs.
    files: ({"path", "role"} metadata without offset/size/sha256, BlobSource)
           pairs. Bytes-like sources are accepted and wrapped.
    Returns the final manifest dict that was serialized.
    """

    if not isinstance(mod_id, str) or limits.ID_RE.fullmatch(mod_id) is None:
        _fail("MANIFEST_SCHEMA", "invalid package id")
    name_len = _utf8_len(name, "package name")
    if name_len < 1 or name_len > limits.MAX_PACKAGE_NAME_BYTES:
        _fail("MANIFEST_SCHEMA", "package name length is out of range")
    if not isinstance(generator, str):
        _fail("MANIFEST_SCHEMA", "generator must be a string")
    _utf8_len(generator, "generator")

    try:
        images_list = list(images)
        files_list = list(files)
    except TypeError as exc:
        raise PcmodError("MANIFEST_SCHEMA", "images and files must be iterable") from exc
    if len(images_list) > limits.MAX_IMAGES:
        _fail("BAD_LIMIT", "package has too many images")
    if len(files_list) > limits.MAX_FILES:
        _fail("BAD_LIMIT", "package has too many files")

    image_entries: list[dict[str, Any]] = []
    for item in images_list:
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            _fail("MANIFEST_SCHEMA", "each image item must be (metadata, blob)")
        meta, blob = item
        if not isinstance(meta, dict):
            _fail("MANIFEST_SCHEMA", "image metadata must be an object")
        if not isinstance(blob, (bytes, bytearray, memoryview)):
            _fail("MANIFEST_SCHEMA", "image blob must be bytes")
        data = bytes(blob)
        if len(data) == 0:
            _fail("MANIFEST_SCHEMA", "image blob is empty")
        if len(data) > limits.MAX_IMAGE_SIZE:
            _fail("BAD_LIMIT", "image blob exceeds MAX_IMAGE_SIZE")
        clean = _normalize_image_meta(meta, len(data))
        image_entries.append(
            {
                "name": clean["name"],
                "meta": clean,
                "data": data,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )

    image_entries.sort(key=lambda entry: entry["name"].encode("utf-8"))
    seen_image_folds: set[str] = set()
    for entry in image_entries:
        fold = _ascii_fold(entry["name"])
        if fold in seen_image_folds:
            _fail("INPUT_DUPLICATE_IMAGE", f"duplicate image name: {entry['name']}")
        seen_image_folds.add(fold)

    file_entries: list[dict[str, Any]] = []
    for item in files_list:
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            _fail("MANIFEST_SCHEMA", "each file item must be (metadata, BlobSource)")
        meta, source = item
        if not isinstance(meta, dict):
            _fail("MANIFEST_SCHEMA", "file metadata must be an object")
        if "path" not in meta or "role" not in meta:
            _fail("MANIFEST_SCHEMA", "file metadata needs path and role")
        path = _validate_rel_path(meta["path"], "INPUT_PATH")
        role = meta["role"]
        if not isinstance(role, str) or role not in limits.FILE_ROLES:
            _fail("MANIFEST_SCHEMA", "unknown file role")
        if isinstance(source, BlobSource):
            blob_source = source
        elif isinstance(source, (bytes, bytearray, memoryview)):
            blob_source = BlobSource.from_bytes(source)
        else:
            _fail("MANIFEST_SCHEMA", "file source must be a BlobSource or bytes")
        file_entries.append(
            {"path": path, "role": role, "source": blob_source}
        )

    file_entries.sort(key=lambda entry: entry["path"].encode("utf-8"))
    seen_path_folds: set[str] = set()
    for entry in file_entries:
        fold = _ascii_fold(entry["path"])
        if fold in seen_path_folds:
            _fail("INPUT_DUPLICATE_PATH", f"duplicate file path: {entry['path']}")
        seen_path_folds.add(fold)

    for entry in file_entries:
        source = entry["source"]
        size = source.size
        if size > limits.MAX_PACKAGE_BYTES:
            _fail("BAD_LIMIT", "file blob exceeds MAX_PACKAGE_BYTES")
        entry["size"] = size
        entry["sha256"] = source.sha256

    blob_specs: list[tuple[str, dict[str, Any]]] = [
        ("image", entry) for entry in image_entries
    ] + [("file", entry) for entry in file_entries]
    sizes = [entry["size"] for _, entry in blob_specs]

    def assemble(offsets: list[int]) -> dict[str, Any]:
        out_images: list[dict[str, Any]] = []
        position = 0
        for entry in image_entries:
            item = copy.deepcopy(entry["meta"])
            item["blob"] = {
                "offset": offsets[position],
                "size": entry["size"],
                "sha256": entry["sha256"],
            }
            out_images.append(item)
            position += 1
        out_files: list[dict[str, Any]] = []
        for entry in file_entries:
            out_files.append(
                {
                    "path": entry["path"],
                    "role": entry["role"],
                    "offset": offsets[position],
                    "size": entry["size"],
                    "sha256": entry["sha256"],
                }
            )
            position += 1
        return {
            "format": limits.FORMAT,
            "id": mod_id,
            "name": name,
            "generator": generator,
            "images": out_images,
            "files": out_files,
        }

    offsets = [0] * len(blob_specs)
    manifest: dict[str, Any] | None = None
    manifest_bytes = b""
    file_size = 0
    final_offsets: list[int] = []
    for _ in range(64):
        candidate = assemble(offsets)
        try:
            candidate_bytes = canonical_json(candidate)
        except (TypeError, ValueError, OverflowError) as exc:
            raise PcmodError(
                "MANIFEST_SCHEMA", f"manifest is not valid JSON data: {exc}"
            ) from exc
        if len(candidate_bytes) > limits.MAX_MANIFEST_BYTES:
            _fail("MANIFEST_TOO_LARGE", "manifest exceeds MAX_MANIFEST_BYTES")
        new_offsets, new_size = _layout_offsets(len(candidate_bytes), sizes)
        if new_size > limits.MAX_PACKAGE_BYTES:
            _fail("BAD_LIMIT", "package exceeds MAX_PACKAGE_BYTES")
        if new_offsets == offsets:
            manifest = candidate
            manifest_bytes = candidate_bytes
            file_size = new_size
            final_offsets = new_offsets
            break
        offsets = new_offsets
    if manifest is None:
        _fail("INTERNAL", "package layout did not converge")

    _validate_manifest_schema(manifest)
    _validate_blob_layout(
        manifest, len(manifest_bytes), file_size, None, verify_hashes=False
    )

    header = _HEADER_STRUCT.pack(
        limits.MAGIC,
        limits.VERSION,
        limits.HEADER_SIZE,
        file_size,
        limits.HEADER_SIZE,
        len(manifest_bytes),
        zlib.crc32(manifest_bytes) & 0xFFFFFFFF,
        0,
        hashlib.sha256(manifest_bytes).digest(),
    )

    try:
        out = Path(out_path)
    except (TypeError, ValueError) as exc:
        raise PcmodError("IO_ERROR", "invalid output path") from exc
    parent = out.parent
    if not parent.exists() or not parent.is_dir():
        raise PcmodError("IO_ERROR", f"output directory does not exist: {parent}")
    if out.exists() and out.is_dir():
        raise PcmodError("IO_ERROR", f"output path is a directory: {out}")

    temp_name: str | None = None
    try:
        fd, temp_name = tempfile.mkstemp(
            prefix=".rs-pcmod-", suffix=".tmp", dir=str(parent)
        )
        with os.fdopen(fd, "wb") as handle:
            handle.write(header)
            handle.write(manifest_bytes)
            cursor = limits.HEADER_SIZE + len(manifest_bytes)
            for (kind, entry), offset in zip(blob_specs, final_offsets):
                pad = offset - cursor
                if pad < 0:
                    _fail("INTERNAL", "negative padding in package layout")
                if pad:
                    handle.write(b"\x00" * pad)
                written = 0
                hasher = hashlib.sha256()
                if kind == "image":
                    chunks: Any = (entry["data"],)
                else:
                    chunks = entry["source"].chunks()
                for chunk in chunks:
                    if not isinstance(chunk, (bytes, bytearray)):
                        _fail("INTERNAL", "blob source returned non-bytes data")
                    handle.write(chunk)
                    hasher.update(chunk)
                    written += len(chunk)
                if written != entry["size"]:
                    _fail(
                        "IO_ERROR",
                        "source size changed between hashing and writing",
                    )
                if hasher.hexdigest() != entry["sha256"]:
                    _fail(
                        "IO_ERROR",
                        "source content changed between hashing and writing",
                    )
                cursor = offset + written
            if cursor != file_size:
                _fail("INTERNAL", "package size does not match the computed layout")
            handle.flush()
        os.replace(temp_name, out)
        temp_name = None
    except PcmodError:
        raise
    except OSError as exc:
        raise PcmodError("IO_ERROR", f"cannot write package: {exc}") from exc
    finally:
        if temp_name is not None:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
    return manifest


# ---------------------------------------------------------------------------
# Reader


def _reject_json_number(_text: str) -> NoReturn:
    _fail("MANIFEST_JSON", "manifest numbers must be integers")


def _object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            _fail("MANIFEST_JSON", f"duplicate manifest key: {key}")
        obj[key] = value
    return obj


def _parse_manifest_json(manifest_bytes: bytes) -> dict[str, Any]:
    if manifest_bytes.startswith(b"\xef\xbb\xbf"):
        _fail("MANIFEST_JSON", "manifest must not start with a UTF-8 BOM")
    try:
        text = manifest_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PcmodError("MANIFEST_JSON", "manifest is not valid UTF-8") from exc
    try:
        value = json.loads(
            text,
            object_pairs_hook=_object_pairs,
            parse_float=_reject_json_number,
            parse_constant=_reject_json_number,
        )
    except PcmodError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError, UnicodeError) as exc:
        raise PcmodError("MANIFEST_JSON", f"manifest is not valid JSON: {exc}") from exc
    if not isinstance(value, dict):
        _fail("MANIFEST_SCHEMA", "manifest top level must be an object")
    _check_depth(value, limits.MAX_MANIFEST_DEPTH)
    _check_value_budget(value, limits.MAX_JSON_VALUES)
    return value


def _unpack_header(raw: bytes, actual_file_size: int) -> tuple[int, int, bytes]:
    if len(raw) < len(limits.MAGIC) or raw[: len(limits.MAGIC)] != limits.MAGIC:
        _fail("BAD_MAGIC", "not an rs-pcmod package")
    if len(raw) < limits.HEADER_SIZE:
        _fail("BAD_HEADER", "package header is truncated")
    (
        _magic,
        version,
        header_size,
        file_size,
        manifest_offset,
        manifest_size,
        manifest_crc32,
        flags,
        manifest_sha256,
    ) = _HEADER_STRUCT.unpack_from(raw, 0)
    if version != limits.VERSION:
        _fail("BAD_VERSION", f"unsupported package version: {version}")
    if header_size != limits.HEADER_SIZE:
        _fail("BAD_HEADER", "invalid header size")
    if manifest_offset != limits.HEADER_SIZE:
        _fail("BAD_HEADER", "invalid manifest offset")
    if flags != 0:
        _fail("BAD_HEADER", "unsupported header flags")
    if file_size != actual_file_size:
        _fail("BAD_SIZE", "header file_size does not match the package length")
    if manifest_size > limits.MAX_MANIFEST_BYTES:
        _fail("MANIFEST_TOO_LARGE", "manifest exceeds MAX_MANIFEST_BYTES")
    if manifest_size < 2:
        _fail("BAD_HEADER", "invalid manifest size")
    manifest_end = limits.HEADER_SIZE + manifest_size
    if manifest_end > file_size:
        _fail("BAD_SIZE", "manifest extends past the end of the package")
    return manifest_size, manifest_crc32, manifest_sha256


def _parse_header(raw: bytes) -> tuple[int, int, bytes]:
    file_size = len(raw)
    manifest_size, manifest_crc32, manifest_sha256 = _unpack_header(raw, file_size)
    manifest_end = limits.HEADER_SIZE + manifest_size
    manifest_bytes = raw[limits.HEADER_SIZE : manifest_end]
    if (zlib.crc32(manifest_bytes) & 0xFFFFFFFF) != manifest_crc32:
        _fail("BAD_CRC", "manifest CRC-32 does not match the header")
    if hashlib.sha256(manifest_bytes).digest() != manifest_sha256:
        _fail("BAD_SHA256", "manifest SHA-256 does not match the header")
    return file_size, manifest_size, manifest_bytes


def _read_exact_at(fd: int, offset: int, size: int) -> bytes:
    parts: list[bytes] = []
    remaining = size
    position = offset
    while remaining > 0:
        try:
            chunk = os.pread(fd, remaining, position)
        except OSError as exc:
            _fail("IO_ERROR", f"cannot read package: {exc}")
        if not chunk:
            break
        parts.append(chunk)
        remaining -= len(chunk)
        position += len(chunk)
    return b"".join(parts)


@dataclass
class PackageMetadata:
    """Validated header, manifest and streaming SHA-256 without blob bytes."""

    manifest: dict[str, Any]
    file_size: int
    sha256: str


def read_package_metadata(path: str | os.PathLike[str]) -> PackageMetadata:
    """Read and strictly validate a package header and manifest from a file.

    Only the 80-byte header and the bounded manifest are held in memory. The
    canonical blob layout is checked against the file size without loading
    blob bytes. The whole-file SHA-256 and every image/file blob SHA-256 are
    streamed in 1 MiB chunks. Symlinks are refused and the same open file
    descriptor is used for every read; a changed file is rejected.
    """

    package_path = Path(path)
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(package_path, open_flags)
    except FileNotFoundError:
        _fail("INPUT_NOT_FOUND", f"package not found: {package_path}")
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            _fail("INPUT_NOT_FOUND", f"package path must not be a symlink: {package_path}")
        _fail("IO_ERROR", f"cannot open package {package_path}: {exc}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            _fail("INPUT_NOT_FOUND", f"package is not a regular file: {package_path}")
        file_size = int(st.st_size)
        if file_size > limits.MAX_PACKAGE_BYTES:
            _fail(
                "BAD_LIMIT",
                f"package is {file_size} bytes; limit is {limits.MAX_PACKAGE_BYTES}",
            )
        header = _read_exact_at(fd, 0, min(limits.HEADER_SIZE, file_size))
        manifest_size, manifest_crc32, manifest_sha256 = _unpack_header(header, file_size)
        manifest_bytes = _read_exact_at(fd, limits.HEADER_SIZE, manifest_size)
        if len(manifest_bytes) != manifest_size:
            _fail("BAD_SIZE", "package manifest is truncated")
        if (zlib.crc32(manifest_bytes) & 0xFFFFFFFF) != manifest_crc32:
            _fail("BAD_CRC", "manifest CRC-32 does not match the header")
        if hashlib.sha256(manifest_bytes).digest() != manifest_sha256:
            _fail("BAD_SHA256", "manifest SHA-256 does not match the header")
        manifest = _parse_manifest_json(manifest_bytes)
        _validate_manifest_schema(manifest)
        _validate_blob_layout(
            manifest, manifest_size, file_size, None, verify_hashes=False
        )

        empty_digest = hashlib.sha256(b"").hexdigest()
        blob_specs: list[tuple[int, int, str, str]] = []
        for index, image in enumerate(manifest["images"]):
            blob = image["blob"]
            blob_specs.append(
                (
                    int(blob["offset"]),
                    int(blob["size"]),
                    str(blob["sha256"]),
                    f"image {index} ({image['name']})",
                )
            )
        for index, entry in enumerate(manifest["files"]):
            blob_specs.append(
                (
                    int(entry["offset"]),
                    int(entry["size"]),
                    str(entry["sha256"]),
                    f"file {index} ({entry['path']})",
                )
            )
        nonzero_specs: list[tuple[int, int, str, str]] = []
        for spec in blob_specs:
            if spec[1] == 0:
                if spec[2] != empty_digest:
                    _fail(
                        "BAD_BLOB_HASH",
                        f"{spec[3]} blob hash does not match the manifest",
                    )
            else:
                nonzero_specs.append(spec)

        hasher = hashlib.sha256()
        position = 0
        spec_index = 0
        active_digest: Any = None
        active_end = 0
        active_spec: tuple[int, int, str, str] | None = None
        while position < file_size:
            try:
                chunk = os.pread(fd, min(_CHUNK_SIZE, file_size - position), position)
            except OSError as exc:
                _fail("IO_ERROR", f"cannot read package: {exc}")
            if not chunk:
                _fail("BAD_SIZE", "package is shorter than its header says")
            hasher.update(chunk)
            offset = 0
            while offset < len(chunk):
                absolute = position + offset
                if active_digest is None:
                    if spec_index >= len(nonzero_specs):
                        offset = len(chunk)
                        continue
                    start, _size, _sha, what = nonzero_specs[spec_index]
                    if absolute < start:
                        skip = min(len(chunk) - offset, start - absolute)
                        offset += skip
                        continue
                    if absolute > start:
                        _fail(
                            "BAD_BLOB_BOUNDS",
                            f"{what} blob is outside the canonical layout",
                        )
                    active_digest = hashlib.sha256()
                    active_end = start + _size
                    active_spec = nonzero_specs[spec_index]
                take = min(len(chunk) - offset, active_end - absolute)
                if take <= 0:
                    _fail("BAD_BLOB_BOUNDS", "package blob layout is inconsistent")
                active_digest.update(chunk[offset : offset + take])
                offset += take
                if position + offset == active_end:
                    assert active_spec is not None
                    _start, _size, expected, what = active_spec
                    if active_digest.hexdigest() != expected:
                        _fail(
                            "BAD_BLOB_HASH",
                            f"{what} blob hash does not match the manifest",
                        )
                    active_digest = None
                    active_spec = None
                    spec_index += 1
            position += len(chunk)
        if active_digest is not None or spec_index != len(nonzero_specs):
            _fail("BAD_BLOB_BOUNDS", "package blob layout does not match the manifest")

        after = os.fstat(fd)
        if after.st_size != st.st_size or after.st_mtime_ns != st.st_mtime_ns:
            _fail("IO_ERROR", "package changed while it was being read")
        if _read_exact_at(fd, 0, len(header)) != header or (
            _read_exact_at(fd, limits.HEADER_SIZE, manifest_size) != manifest_bytes
        ):
            _fail("IO_ERROR", "package changed while it was being read")
        return PackageMetadata(
            manifest=manifest, file_size=file_size, sha256=hasher.hexdigest()
        )
    finally:
        os.close(fd)


def _entry_bounds(entry: dict[str, Any]) -> tuple[int, int]:
    if "blob" in entry and isinstance(entry["blob"], dict):
        blob = entry["blob"]
        return int(blob["offset"]), int(blob["size"])
    return int(entry["offset"]), int(entry["size"])


def blob_bytes(data: bytes, entry: dict[str, Any]) -> bytes:
    """Return the blob bytes for an image or file manifest entry."""

    offset, size = _entry_bounds(entry)
    return data[offset : offset + size]


@dataclass
class Package:
    """A validated rs-pcmod/1 package held in memory."""

    manifest: dict[str, Any]
    raw: bytes
    images: list[dict[str, Any]]
    files: list[dict[str, Any]]

    @property
    def file_size(self) -> int:
        return len(self.raw)

    def blob(self, entry: dict[str, Any]) -> bytes:
        return blob_bytes(self.raw, entry)

    def image_blob(self, index: int) -> bytes:
        if not _is_int(index) or index < 0 or index >= len(self.images):
            raise IndexError("image index out of range")
        return self.blob(self.images[index])

    def file_blob(self, index: int) -> bytes:
        if not _is_int(index) or index < 0 or index >= len(self.files):
            raise IndexError("file index out of range")
        return self.blob(self.files[index])

    def file_by_path(self, path: str) -> dict[str, Any] | None:
        for entry in self.files:
            if entry.get("path") == path:
                return entry
        return None

    def image_by_name(self, name: str) -> dict[str, Any] | None:
        for image in self.images:
            if image.get("name") == name:
                return image
        return None


def read_package(
    data: bytes | bytearray | memoryview,
    *,
    verify_hashes: bool = True,
) -> Package:
    """Parse and strictly validate an in-memory rs-pcmod/1 package."""

    if not isinstance(data, (bytes, bytearray, memoryview)):
        _fail("NULL_ARGUMENT", "package data must be bytes")
    raw = data if isinstance(data, bytes) else bytes(data)
    if len(raw) > limits.MAX_PACKAGE_BYTES:
        _fail("BAD_LIMIT", "package exceeds MAX_PACKAGE_BYTES")
    file_size, manifest_size, manifest_bytes = _parse_header(raw)
    manifest = _parse_manifest_json(manifest_bytes)
    _validate_manifest_schema(manifest)
    _validate_blob_layout(
        manifest, manifest_size, file_size, raw, verify_hashes=verify_hashes
    )
    return Package(
        manifest=manifest,
        raw=raw,
        images=manifest["images"],
        files=manifest["files"],
    )
