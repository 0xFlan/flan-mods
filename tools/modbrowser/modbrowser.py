# SPDX-License-Identifier: MIT
"""Host-side catalog loader, verifier and atomic installer for mod listings.

This tool runs on the computer only. It never executes downloaded mod code.
It downloads a listed payload over HTTPS, follows redirects only to other
allowlisted HTTPS origins, checks its exact size and SHA-256, runs the
offline format validator, then atomically installs into a local staging
directory.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA = "rs-modbrowser-catalog/2"
MAX_CATALOG_BYTES = 512 * 1024
MAX_ORIGINS = 16
MAX_ENTRIES = 256
MAX_DOWNLOAD_BYTES = 4 * 1024 * 1024 * 1024
MAX_PACKAGE_BYTES = MAX_DOWNLOAD_BYTES
MAX_TIMEOUT_SECONDS = 300
MAX_URL_LENGTH = 2048
MAX_NAME = 80
MAX_VERSION = 32
MAX_AUTHOR = 64
MAX_SUMMARY = 240
MAX_RUNTIME = 32
MAX_REQUIRES = 8
MAX_REQUIREMENT = 32
MAX_PACK_FILE_NAME = 255
MAX_PACK_FILES = 64
CHUNK_SIZE = 64 * 1024
VALIDATOR_TIMEOUT = 120
ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,31}$")
TOKEN_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SIGNATURE_RE = re.compile(r"^[0-9a-f]{128}$")
RESERVED_NAMES = {
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
}
VALID_KINDS = frozenset({"decl", "pcm", "rsmod", "vimod", "vehicle_pack"})
SINGLE_KINDS = frozenset({"decl", "pcm", "rsmod", "vimod"})
DIRECTORY_KINDS = frozenset({"vimod", "vehicle_pack"})
KIND_EXT = {"decl": ".json", "pcm": ".pcm", "rsmod": ".rsmod", "vimod": ".zip"}
COMMON_REQUIRED = {"id", "name", "version", "author", "summary", "kind"}
COMMON_OPTIONAL = {"signature", "source_page", "runtime", "requires"}
SINGLE_REQUIRED = COMMON_REQUIRED | {"url", "size", "sha256"}
SINGLE_OPTIONAL = COMMON_OPTIONAL
PACK_REQUIRED = COMMON_REQUIRED | {"files"}
PACK_OPTIONAL = COMMON_OPTIONAL
PACK_FILE_REQUIRED = {"name", "url", "size", "sha256"}
CATALOG_KEYS = {"schema", "allowed_origins", "limits", "mods"}
REPO_ROOT = Path(__file__).resolve().parents[2]


class ModBrowserError(Exception):
    code = "ERROR"
    exit_code = 2

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


class UsageError(ModBrowserError):
    code = "USAGE"
    exit_code = 1


class CatalogError(ModBrowserError):
    code = "CATALOG"


class DownloadError(ModBrowserError):
    code = "DOWNLOAD"


class VerificationError(ModBrowserError):
    code = "VERIFY"


class LocalIoError(ModBrowserError):
    code = "IO"
    exit_code = 4


@dataclass(frozen=True)
class PackFile:
    name: str
    url: str
    size: int
    sha256: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "url": self.url,
            "size": self.size,
            "sha256": self.sha256,
        }


@dataclass(frozen=True)
class ModEntry:
    id: str
    name: str
    version: str
    author: str
    summary: str
    kind: str
    url: str | None = None
    size: int = 0
    sha256: str | None = None
    files: tuple[PackFile, ...] = ()
    runtime: str | None = None
    requires: tuple[str, ...] = ()
    signature: str | None = None
    source_page: str | None = None

    @property
    def filename(self) -> str:
        if self.kind == "vehicle_pack":
            return self.id
        return f"{self.id}{KIND_EXT[self.kind]}"

    @property
    def total_size(self) -> int:
        if self.kind == "vehicle_pack":
            return sum(item.size for item in self.files)
        return self.size

    def listing_dict(self) -> dict[str, Any]:
        item: dict[str, Any] = {
            "id": self.id,
            "name": self.name,
            "version": self.version,
            "author": self.author,
            "summary": self.summary,
            "kind": self.kind,
            "size": self.total_size,
            "runtime": self.runtime,
            "requires": list(self.requires),
            "signature": self.signature,
            "source_page": self.source_page,
            "filename": self.filename,
        }
        if self.kind == "vehicle_pack":
            item["url"] = None
            item["sha256"] = None
            item["files"] = [f.as_dict() for f in self.files]
        else:
            item["url"] = self.url
            item["sha256"] = self.sha256
        return item


@dataclass(frozen=True)
class Catalog:
    origins: tuple[str, ...]
    max_download_bytes: int
    max_package_bytes: int
    timeout_seconds: int
    max_entries: int
    entries: tuple[ModEntry, ...]

    def find(self, mod_id: str) -> ModEntry:
        for entry in self.entries:
            if entry.id == mod_id:
                return entry
        raise CatalogError(f"unknown mod id: {mod_id}")

    def as_listing(self) -> list[dict[str, Any]]:
        return [entry.listing_dict() for entry in self.entries]


@dataclass(frozen=True)
class InstallResult:
    entry: ModEntry
    path: Path
    validated_with: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": True,
            "id": self.entry.id,
            "kind": self.entry.kind,
            "path": str(self.path),
            "size": self.entry.total_size,
            "sha256": self.entry.sha256,
            "runtime": self.entry.runtime,
            "files": len(self.entry.files),
            "validated_with": self.validated_with,
        }


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_text(value: Any, where: str, max_len: int, min_len: int = 1) -> str:
    if not isinstance(value, str):
        raise CatalogError(f"{where}: string expected")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise CatalogError(f"{where}: control character not allowed")
    try:
        encoded = value.encode("utf-8", "strict")
    except UnicodeEncodeError as exc:
        raise CatalogError(f"{where}: invalid UTF-8") from exc
    if not (min_len <= len(encoded) <= max_len):
        raise CatalogError(f"{where}: length out of range")
    return value


def _parse_https_url(value: Any, where: str) -> tuple[str, urllib.parse.SplitResult]:
    text = _check_text(value, where, MAX_URL_LENGTH)
    if any(ch.isspace() for ch in text) or "\\" in text:
        raise CatalogError(f"{where}: whitespace or backslash in URL")
    try:
        parts = urllib.parse.urlsplit(text)
        port = parts.port
    except ValueError as exc:
        raise CatalogError(f"{where}: invalid URL") from exc
    if parts.scheme.lower() != "https":
        raise CatalogError(f"{where}: only https:// URLs are allowed")
    if parts.username is not None or parts.password is not None:
        raise CatalogError(f"{where}: userinfo in URL is not allowed")
    if parts.hostname is None or not parts.hostname:
        raise CatalogError(f"{where}: host expected")
    if port is not None and not (1 <= port <= 65535):
        raise CatalogError(f"{where}: port out of range")
    if parts.fragment:
        raise CatalogError(f"{where}: URL fragment is not allowed")
    return text, parts


def _origin_parts(parts: urllib.parse.SplitResult) -> str:
    host = parts.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    port = parts.port
    if port is None or port == 443:
        return f"https://{host}"
    return f"https://{host}:{port}"


def _validate_origin(value: Any, where: str) -> str:
    text, parts = _parse_https_url(value, where)
    if parts.path not in ("", "/") or parts.query:
        raise CatalogError(f"{where}: origin must not have a path or query")
    return _origin_parts(parts)


def _validate_token(value: Any, where: str, max_len: int) -> str:
    token = _check_text(value, where, max_len)
    if not TOKEN_RE.fullmatch(token):
        raise CatalogError(f"{where}: invalid token")
    return token


def _validate_pack_name(value: Any, where: str) -> str:
    name = _check_text(value, where, MAX_PACK_FILE_NAME)
    if name.startswith("/") or name.endswith("/") or "\\" in name or ":" in name:
        raise CatalogError(f"{where}: unsafe relative path")
    for part in name.split("/"):
        if part in ("", ".", ".."):
            raise CatalogError(f"{where}: unsafe relative path")
        if part != part.rstrip(" ."):
            raise CatalogError(f"{where}: unsafe relative path")
        if part.split(".", 1)[0].lower() in RESERVED_NAMES:
            raise CatalogError(f"{where}: reserved device name")
    return name


def _validate_entry(
    raw: Any,
    where: str,
    origins: frozenset[str],
    max_size: int,
    max_package: int,
) -> ModEntry:
    if not isinstance(raw, dict):
        raise CatalogError(f"{where}: object expected")
    keys = set(raw)
    common_missing = COMMON_REQUIRED - keys
    if common_missing:
        raise CatalogError(f"{where}: missing field {sorted(common_missing)[0]}")
    kind = raw["kind"]
    if not isinstance(kind, str) or kind not in VALID_KINDS:
        raise CatalogError(
            f"{where}.kind: expected decl, pcm, rsmod, vimod or vehicle_pack"
        )
    if kind == "vehicle_pack":
        required, optional = PACK_REQUIRED, PACK_OPTIONAL
    else:
        required, optional = SINGLE_REQUIRED, SINGLE_OPTIONAL
    missing = required - keys
    extra = keys - required - optional
    if missing:
        raise CatalogError(f"{where}: missing field {sorted(missing)[0]}")
    if extra:
        raise CatalogError(f"{where}: unknown field {sorted(extra)[0]}")

    mod_id = _check_text(raw["id"], f"{where}.id", 32)
    if not ID_RE.fullmatch(mod_id) or mod_id.lower() in RESERVED_NAMES:
        raise CatalogError(f"{where}.id: invalid id")
    name = _check_text(raw["name"], f"{where}.name", MAX_NAME)
    version = _check_text(raw["version"], f"{where}.version", MAX_VERSION)
    author = _check_text(raw["author"], f"{where}.author", MAX_AUTHOR)
    summary = _check_text(raw["summary"], f"{where}.summary", MAX_SUMMARY)

    runtime = None
    if "runtime" in raw:
        runtime = _validate_token(raw["runtime"], f"{where}.runtime", MAX_RUNTIME)

    requires: list[str] = []
    if "requires" in raw:
        raw_requires = raw["requires"]
        if (
            not isinstance(raw_requires, list)
            or len(raw_requires) > MAX_REQUIRES
        ):
            raise CatalogError(
                f"{where}.requires: array of at most {MAX_REQUIRES} tokens expected"
            )
        seen_requirements: set[str] = set()
        for i, token in enumerate(raw_requires):
            requirement = _validate_token(
                token, f"{where}.requires[{i}]", MAX_REQUIREMENT
            )
            if requirement in seen_requirements:
                raise CatalogError(
                    f"{where}.requires[{i}]: duplicate requirement"
                )
            seen_requirements.add(requirement)
            requires.append(requirement)

    signature = None
    if "signature" in raw:
        signature = raw["signature"]
        if not isinstance(signature, str) or not SIGNATURE_RE.fullmatch(signature):
            raise CatalogError(
                f"{where}.signature: 128 lowercase hex digits expected"
            )

    source_page = None
    if "source_page" in raw:
        source_page, _ = _parse_https_url(
            raw["source_page"], f"{where}.source_page"
        )

    if kind == "vehicle_pack":
        raw_files = raw["files"]
        if not isinstance(raw_files, list) or not (
            1 <= len(raw_files) <= MAX_PACK_FILES
        ):
            raise CatalogError(
                f"{where}.files: array of 1..{MAX_PACK_FILES} files expected"
            )
        files: list[PackFile] = []
        folded_names: set[str] = set()
        total = 0
        for i, raw_file in enumerate(raw_files):
            file_where = f"{where}.files[{i}]"
            if not isinstance(raw_file, dict):
                raise CatalogError(f"{file_where}: object expected")
            file_keys = set(raw_file)
            file_missing = PACK_FILE_REQUIRED - file_keys
            file_extra = file_keys - PACK_FILE_REQUIRED
            if file_missing:
                raise CatalogError(
                    f"{file_where}: missing field {sorted(file_missing)[0]}"
                )
            if file_extra:
                raise CatalogError(
                    f"{file_where}: unknown field {sorted(file_extra)[0]}"
                )
            file_name = _validate_pack_name(
                raw_file["name"], f"{file_where}.name"
            )
            folded = file_name.lower()
            if folded in folded_names:
                raise CatalogError(
                    f"{file_where}.name: duplicate file name {file_name!r}"
                )
            folded_names.add(folded)
            file_url, file_parts = _parse_https_url(
                raw_file["url"], f"{file_where}.url"
            )
            file_origin = _origin_parts(file_parts)
            if file_origin not in origins:
                raise CatalogError(
                    f"{file_where}.url: origin is not allowlisted: {file_origin}"
                )
            file_size = raw_file["size"]
            if not _is_int(file_size) or not (1 <= file_size <= max_size):
                raise CatalogError(
                    f"{file_where}.size: integer in 1..{max_size} expected"
                )
            file_sha = raw_file["sha256"]
            if not isinstance(file_sha, str) or not SHA256_RE.fullmatch(file_sha):
                raise CatalogError(
                    f"{file_where}.sha256: 64 lowercase hex digits expected"
                )
            total += file_size
            files.append(
                PackFile(
                    name=file_name,
                    url=file_url,
                    size=file_size,
                    sha256=file_sha,
                )
            )
        for folded in sorted(folded_names):
            parts = folded.split("/")
            for cut in range(1, len(parts)):
                prefix = "/".join(parts[:cut])
                if prefix in folded_names:
                    raise CatalogError(
                        f"{where}.files: file name conflicts with directory {prefix!r}"
                    )
        if total > max_package:
            raise CatalogError(
                f"{where}.files: total size {total} exceeds max_package_bytes {max_package}"
            )
        return ModEntry(
            id=mod_id,
            name=name,
            version=version,
            author=author,
            summary=summary,
            kind=kind,
            files=tuple(files),
            runtime=runtime,
            requires=tuple(requires),
            signature=signature,
            source_page=source_page,
        )

    url, parts = _parse_https_url(raw["url"], f"{where}.url")
    origin = _origin_parts(parts)
    if origin not in origins:
        raise CatalogError(f"{where}.url: origin is not allowlisted: {origin}")

    size = raw["size"]
    if not _is_int(size) or not (1 <= size <= max_size):
        raise CatalogError(f"{where}.size: integer in 1..{max_size} expected")
    if size > max_package:
        raise CatalogError(
            f"{where}.size: size {size} exceeds max_package_bytes {max_package}"
        )

    sha256 = raw["sha256"]
    if not isinstance(sha256, str) or not SHA256_RE.fullmatch(sha256):
        raise CatalogError(f"{where}.sha256: 64 lowercase hex digits expected")

    return ModEntry(
        id=mod_id,
        name=name,
        version=version,
        author=author,
        summary=summary,
        kind=kind,
        url=url,
        size=size,
        sha256=sha256,
        runtime=runtime,
        requires=tuple(requires),
        signature=signature,
        source_page=source_page,
    )


def validate_catalog_document(doc: Any) -> Catalog:
    if not isinstance(doc, dict):
        raise CatalogError("catalog: object expected")
    keys = set(doc)
    if keys != CATALOG_KEYS:
        missing = CATALOG_KEYS - keys
        extra = keys - CATALOG_KEYS
        if missing:
            raise CatalogError(f"catalog: missing field {sorted(missing)[0]}")
        raise CatalogError(f"catalog: unknown field {sorted(extra)[0]}")
    if doc["schema"] != SCHEMA:
        raise CatalogError(f"catalog.schema: expected {SCHEMA}")

    raw_origins = doc["allowed_origins"]
    if (
        not isinstance(raw_origins, list)
        or not (1 <= len(raw_origins) <= MAX_ORIGINS)
    ):
        raise CatalogError(
            f"catalog.allowed_origins: array of 1..{MAX_ORIGINS} origins expected"
        )
    origins_list: list[str] = []
    for i, value in enumerate(raw_origins):
        origin = _validate_origin(value, f"catalog.allowed_origins[{i}]")
        if origin in origins_list:
            raise CatalogError(f"catalog.allowed_origins[{i}]: duplicate origin")
        origins_list.append(origin)
    origins = frozenset(origins_list)

    limits = doc["limits"]
    if not isinstance(limits, dict):
        raise CatalogError("catalog.limits: object expected")
    allowed_limit_keys = {
        "max_download_bytes", "max_package_bytes", "timeout_seconds",
        "max_entries",
    }
    if set(limits) - allowed_limit_keys:
        bad = sorted(set(limits) - allowed_limit_keys)[0]
        raise CatalogError(f"catalog.limits: unknown field {bad}")
    if "max_download_bytes" not in limits:
        raise CatalogError("catalog.limits: missing max_download_bytes")
    if "timeout_seconds" not in limits:
        raise CatalogError("catalog.limits: missing timeout_seconds")
    max_download = limits["max_download_bytes"]
    if not _is_int(max_download) or not (1 <= max_download <= MAX_DOWNLOAD_BYTES):
        raise CatalogError(
            f"catalog.limits.max_download_bytes: integer in 1..{MAX_DOWNLOAD_BYTES} expected"
        )
    max_package = limits.get("max_package_bytes", MAX_PACKAGE_BYTES)
    if not _is_int(max_package) or not (1 <= max_package <= MAX_PACKAGE_BYTES):
        raise CatalogError(
            f"catalog.limits.max_package_bytes: integer in 1..{MAX_PACKAGE_BYTES} expected"
        )
    timeout = limits["timeout_seconds"]
    if not _is_int(timeout) or not (1 <= timeout <= MAX_TIMEOUT_SECONDS):
        raise CatalogError(
            f"catalog.limits.timeout_seconds: integer in 1..{MAX_TIMEOUT_SECONDS} expected"
        )
    max_entries = limits.get("max_entries", 64)
    if not _is_int(max_entries) or not (1 <= max_entries <= MAX_ENTRIES):
        raise CatalogError(
            f"catalog.limits.max_entries: integer in 1..{MAX_ENTRIES} expected"
        )

    raw_mods = doc["mods"]
    if not isinstance(raw_mods, list) or len(raw_mods) > max_entries:
        raise CatalogError(f"catalog.mods: array of at most {max_entries} expected")
    entries: list[ModEntry] = []
    seen: set[str] = set()
    for i, raw in enumerate(raw_mods):
        entry = _validate_entry(
            raw, f"catalog.mods[{i}]", origins, max_download, max_package
        )
        if entry.id in seen:
            raise CatalogError(f"catalog.mods[{i}].id: duplicate id {entry.id}")
        seen.add(entry.id)
        entries.append(entry)

    return Catalog(
        origins=tuple(origins_list),
        max_download_bytes=max_download,
        max_package_bytes=max_package,
        timeout_seconds=timeout,
        max_entries=max_entries,
        entries=tuple(entries),
    )


def _pairs_no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise CatalogError(f"duplicate JSON key: {key}")
        out[key] = value
    return out


def _reject_constant(token: str) -> Any:
    raise CatalogError(f"invalid JSON constant: {token}")


def parse_catalog_bytes(data: bytes) -> Catalog:
    if len(data) > MAX_CATALOG_BYTES:
        raise CatalogError(
            f"catalog: file is larger than {MAX_CATALOG_BYTES} bytes"
        )
    try:
        text = data.decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        raise CatalogError("catalog: invalid UTF-8") from exc
    try:
        doc = json.loads(
            text,
            object_pairs_hook=_pairs_no_duplicates,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise CatalogError(
            f"catalog: invalid JSON at line {exc.lineno}: {exc.msg}"
        ) from exc
    except RecursionError as exc:
        raise CatalogError("catalog: JSON nesting is too deep") from exc
    return validate_catalog_document(doc)


def load_catalog(path: str | Path) -> Catalog:
    catalog_path = Path(path)
    try:
        if not catalog_path.is_file():
            raise LocalIoError(f"catalog not found: {catalog_path}")
        if catalog_path.stat().st_size > MAX_CATALOG_BYTES:
            raise CatalogError(
                f"catalog: file is larger than {MAX_CATALOG_BYTES} bytes"
            )
        data = catalog_path.read_bytes()
    except LocalIoError:
        raise
    except OSError as exc:
        raise LocalIoError(f"cannot read catalog: {exc}") from exc
    return parse_catalog_bytes(data)


class _AllowedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow HTTPS redirects only when the target origin is allowlisted."""

    max_redirections = 5
    max_repeats = 2

    def __init__(self, origins: frozenset[str]):
        self.origins = origins

    def _reject(self, fp, message: str, code: int) -> None:
        if fp is not None:
            try:
                fp.close()
            except OSError:
                pass
        raise DownloadError(f"{message} (HTTP {code})")

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            target = urllib.parse.urljoin(req.full_url, newurl)
            target_url, parts = _parse_https_url(target, "redirect")
        except (CatalogError, ValueError):
            self._reject(fp, "redirect to a non-HTTPS or invalid URL rejected", code)
        if _origin_parts(parts) not in self.origins:
            self._reject(fp, "redirect to a non-allowlisted origin rejected", code)
        try:
            return super().redirect_request(
                req, fp, code, msg, headers, target_url
            )
        except urllib.error.HTTPError as exc:
            self._reject(fp, f"redirect rejected: {exc}", code)


def _default_ssl_context() -> ssl.SSLContext:
    return ssl.create_default_context()


def _make_opener(
    context: ssl.SSLContext | None, origins: frozenset[str]
) -> urllib.request.OpenerDirector:
    ctx = context if context is not None else _default_ssl_context()
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ctx),
        _AllowedRedirectHandler(origins),
    )


def stream_download_url(
    catalog: Catalog,
    url: str | None,
    expected_size: int,
    out_file,
    ssl_context: ssl.SSLContext | None = None,
) -> int:
    """Download URL into OUT_FILE with strict origin, size and redirect checks."""
    if url is None:
        raise CatalogError("entry.url: URL is missing")
    url, parts = _parse_https_url(url, "entry.url")
    if _origin_parts(parts) not in catalog.origins:
        raise CatalogError("entry.url: origin is not allowlisted")
    request = urllib.request.Request(
        url, method="GET", headers={"User-Agent": "rs-modbrowser/2"}
    )
    try:
        response = _make_opener(ssl_context, catalog.origins).open(
            request, timeout=catalog.timeout_seconds
        )
    except urllib.error.HTTPError as exc:
        exc.close()
        raise DownloadError(f"download failed: HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, ssl.SSLError, OSError) as exc:
        raise DownloadError(f"download failed: {exc}") from exc

    total = 0
    try:
        with response:
            status = getattr(response, "status", None)
            if status != 200:
                raise DownloadError(f"download failed: HTTP {status}")
            final_url = response.geturl()
            try:
                final_parts = urllib.parse.urlsplit(final_url)
                final_ok = (
                    final_parts.scheme.lower() == "https"
                    and _origin_parts(final_parts) in catalog.origins
                )
            except ValueError:
                final_ok = False
            if not final_ok:
                raise DownloadError("redirected to a non-allowlisted origin")
            length_header = response.headers.get("Content-Length")
            if length_header is not None:
                try:
                    expected = int(length_header)
                except ValueError as exc:
                    raise DownloadError("invalid Content-Length") from exc
                if expected != expected_size:
                    raise DownloadError(
                        f"Content-Length {expected} != catalog size {expected_size}"
                    )
            while True:
                try:
                    chunk = response.read(
                        min(CHUNK_SIZE, expected_size - total + 1)
                    )
                except (TimeoutError, ssl.SSLError, OSError) as exc:
                    raise DownloadError(f"download read failed: {exc}") from exc
                if not chunk:
                    break
                total += len(chunk)
                if total > expected_size:
                    raise DownloadError(
                        f"download is larger than catalog size {expected_size}"
                    )
                try:
                    out_file.write(chunk)
                except OSError as exc:
                    raise LocalIoError(f"cannot write temporary file: {exc}") from exc
    finally:
        try:
            response.close()
        except OSError:
            pass
    if total != expected_size:
        raise DownloadError(f"downloaded {total} bytes; expected {expected_size}")
    return total


def stream_download(
    catalog: Catalog,
    entry: ModEntry,
    out_file,
    ssl_context: ssl.SSLContext | None = None,
) -> int:
    """Download single-file ENTRY into OUT_FILE."""
    return stream_download_url(
        catalog, entry.url, entry.size, out_file, ssl_context
    )


def verify_file(
    path: str | Path, expected_size: int, expected_sha256: str
) -> None:
    file_path = Path(path)
    try:
        size = file_path.stat().st_size
    except OSError as exc:
        raise LocalIoError(f"cannot stat downloaded file: {exc}") from exc
    if size != expected_size:
        raise VerificationError(f"size {size} != catalog size {expected_size}")
    digest = hashlib.sha256()
    try:
        with file_path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        raise LocalIoError(f"cannot hash downloaded file: {exc}") from exc
    actual = digest.hexdigest()
    if actual != expected_sha256:
        raise VerificationError(
            f"SHA-256 {actual} != catalog SHA-256 {expected_sha256}"
        )


def _validate_vimod_zip(path: str | Path) -> str:
    """Check the ZIP end record and central directory without extracting."""
    try:
        with zipfile.ZipFile(path, "r") as archive:
            archive.infolist()
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, EOFError, ValueError) as exc:
        raise VerificationError(
            f"zip-central-directory rejected the file: {exc}"
        ) from exc
    return "zip-central-directory"


def validate_payload(kind: str, path: str | Path) -> str:
    """Run the offline format validator for KIND on PATH."""
    target = str(path)
    if kind == "vimod":
        return _validate_vimod_zip(path)
    if kind == "decl":
        script = REPO_ROOT / "tools" / "rsmod" / "rs-declvalidate"
        command = [sys.executable, str(script), target]
        label = "rs-declvalidate"
    elif kind == "pcm":
        script = REPO_ROOT / "tools" / "pcmod" / "rs-pcmod"
        command = [sys.executable, str(script), "verify", target]
        label = "rs-pcmod verify"
    elif kind == "rsmod":
        script = REPO_ROOT / "tools" / "rsmod" / "rs-modvalidate"
        command = [sys.executable, str(script), "--allow-unsigned", target]
        label = "rs-modvalidate"
    else:
        raise VerificationError(f"unknown kind: {kind}")
    if not script.is_file():
        raise VerificationError(f"validator not found: {script}")
    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=VALIDATOR_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise VerificationError(f"{label} could not run: {exc}") from exc
    if proc.returncode != 0:
        detail = " ".join(
            part.strip() for part in (proc.stdout, proc.stderr) if part.strip()
        )
        if len(detail) > 300:
            detail = detail[:300] + "..."
        raise VerificationError(
            f"{label} rejected the file (exit {proc.returncode}): {detail}"
        )
    return label


def _check_flat_filename(filename: str) -> str:
    if (
        not filename
        or filename != Path(filename).name
        or "/" in filename
        or "\\" in filename
        or filename in (".", "..")
        or "\x00" in filename
    ):
        raise VerificationError("unsafe install filename")
    return filename


def _fsync_dir(path: Path) -> None:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _publish_directory(temp_dir: Path, final_dir: Path, target: Path) -> None:
    """Move TEMP_DIR into FINAL_DIR, replacing an existing directory."""
    backup: Path | None = None
    try:
        if final_dir.exists() or final_dir.is_symlink():
            backup = Path(
                tempfile.mkdtemp(prefix=".rs-modbrowser-old-", dir=str(target))
            )
            backup.rmdir()
            os.rename(final_dir, backup)
        try:
            os.rename(temp_dir, final_dir)
        except OSError:
            if backup is not None and not (
                final_dir.exists() or final_dir.is_symlink()
            ):
                try:
                    os.rename(backup, final_dir)
                except OSError:
                    pass
                else:
                    backup = None
            raise
        _fsync_dir(target)
        if backup is not None:
            if backup.is_dir() and not backup.is_symlink():
                shutil.rmtree(backup, ignore_errors=True)
            else:
                try:
                    backup.unlink(missing_ok=True)
                except OSError:
                    pass
            backup = None
    except OSError as exc:
        raise LocalIoError(f"cannot install {final_dir}: {exc}") from exc


def _write_download(
    catalog: Catalog,
    url: str | None,
    expected_size: int,
    temp_path: Path,
    ssl_context: ssl.SSLContext | None,
) -> None:
    try:
        fd = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError as exc:
        raise LocalIoError(f"cannot create temporary file: {exc}") from exc
    try:
        with os.fdopen(fd, "wb") as out_file:
            stream_download_url(
                catalog, url, expected_size, out_file, ssl_context
            )
            out_file.flush()
            os.fsync(out_file.fileno())
    except ModBrowserError:
        raise
    except OSError as exc:
        raise LocalIoError(f"cannot write temporary file: {exc}") from exc


def _install_single_file(
    catalog: Catalog,
    entry: ModEntry,
    target: Path,
    ssl_context: ssl.SSLContext | None,
) -> InstallResult:
    final_name = _check_flat_filename(entry.filename)
    final_path = target / final_name
    temp_dir: Path | None = None
    temp_path: Path | None = None
    try:
        try:
            temp_dir = Path(
                tempfile.mkdtemp(prefix=".rs-modbrowser-", dir=str(target))
            )
            # Keep the real base name for validators that check file names
            # (rs-declvalidate requires <id>.json).
            temp_path = temp_dir / final_name
        except OSError as exc:
            raise LocalIoError(f"cannot create temporary folder: {exc}") from exc
        _write_download(
            catalog, entry.url, entry.size, temp_path, ssl_context
        )
        verify_file(temp_path, entry.size, entry.sha256 or "")
        label = validate_payload(entry.kind, temp_path)
        try:
            os.chmod(temp_path, 0o644)
            os.replace(temp_path, final_path)
            temp_path = None
            _fsync_dir(target)
        except OSError as exc:
            raise LocalIoError(f"cannot install {final_path}: {exc}") from exc
        return InstallResult(entry=entry, path=final_path, validated_with=label)
    finally:
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass
        if temp_dir is not None:
            try:
                temp_dir.rmdir()
            except OSError:
                pass


def _install_directory(
    catalog: Catalog,
    entry: ModEntry,
    target: Path,
    ssl_context: ssl.SSLContext | None,
) -> InstallResult:
    final_dir = target / entry.id
    temp_dir: Path | None = None
    try:
        try:
            temp_dir = Path(
                tempfile.mkdtemp(prefix=".rs-modbrowser-", dir=str(target))
            )
        except OSError as exc:
            raise LocalIoError(f"cannot create temporary folder: {exc}") from exc
        if entry.kind == "vimod":
            archive_name = _check_flat_filename(f"{entry.id}.zip")
            temp_path = temp_dir / archive_name
            _write_download(
                catalog, entry.url, entry.size, temp_path, ssl_context
            )
            verify_file(temp_path, entry.size, entry.sha256 or "")
            label = validate_payload("vimod", temp_path)
            try:
                os.chmod(temp_path, 0o644)
            except OSError as exc:
                raise LocalIoError(
                    f"cannot set permissions on {temp_path}: {exc}"
                ) from exc
        elif entry.kind == "vehicle_pack":
            for item in entry.files:
                dest = temp_dir.joinpath(*item.name.split("/"))
                try:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                except OSError as exc:
                    raise LocalIoError(
                        f"cannot create package folder: {exc}"
                    ) from exc
                _write_download(
                    catalog, item.url, item.size, dest, ssl_context
                )
                verify_file(dest, item.size, item.sha256)
                try:
                    os.chmod(dest, 0o644)
                except OSError as exc:
                    raise LocalIoError(
                        f"cannot set permissions on {dest}: {exc}"
                    ) from exc
            label = "size+sha256"
        else:
            raise VerificationError(f"unknown directory kind: {entry.kind}")
        _publish_directory(temp_dir, final_dir, target)
        temp_dir = None
        return InstallResult(entry=entry, path=final_dir, validated_with=label)
    finally:
        if temp_dir is not None:
            shutil.rmtree(temp_dir, ignore_errors=True)


def install_entry(
    catalog: Catalog,
    entry: ModEntry,
    target_dir: str | Path,
    ssl_context: ssl.SSLContext | None = None,
) -> InstallResult:
    target = Path(target_dir)
    try:
        if target.exists() and not target.is_dir():
            raise LocalIoError(f"target is not a directory: {target}")
        target.mkdir(parents=True, exist_ok=True)
    except LocalIoError:
        raise
    except OSError as exc:
        raise LocalIoError(f"cannot create target directory: {exc}") from exc

    if entry.kind in DIRECTORY_KINDS:
        return _install_directory(catalog, entry, target, ssl_context)
    return _install_single_file(catalog, entry, target, ssl_context)


MAX_STAGE_BYTES = 128


def read_stage_requests(mailbox_dir: str | Path) -> list[tuple[str, Path]]:
    """Read valid `<id>.stage` markers written by the loader mailbox."""
    mailbox = Path(mailbox_dir)
    if mailbox.is_symlink() or not mailbox.is_dir():
        raise LocalIoError(f"mailbox is not a directory: {mailbox}")
    try:
        items = sorted(mailbox.iterdir(), key=lambda item: item.name)
    except OSError as exc:
        raise LocalIoError(f"cannot read mailbox: {exc}") from exc
    requests: list[tuple[str, Path]] = []
    for item in items:
        if not item.name.endswith(".stage"):
            continue
        mod_id = item.name[: -len(".stage")]
        if not ID_RE.fullmatch(mod_id):
            raise LocalIoError(f"bad stage marker name: {item.name}")
        if item.is_symlink() or not item.is_file():
            raise LocalIoError(f"stage marker is not a regular file: {item.name}")
        try:
            with item.open("rb") as handle:
                data = handle.read(MAX_STAGE_BYTES + 1)
        except OSError as exc:
            raise LocalIoError(f"cannot read stage marker: {exc}") from exc
        expected = f"action=stage\nid={mod_id}\n".encode("utf-8")
        if data != expected:
            raise LocalIoError(f"bad stage marker content: {item.name}")
        requests.append((mod_id, item))
    return requests


def consume_mailbox(
    catalog: Catalog,
    mailbox_dir: str | Path,
    target_dir: str | Path,
    ssl_context: ssl.SSLContext | None = None,
) -> list[InstallResult]:
    """Install every valid stage request and remove its marker on success."""
    requests = read_stage_requests(mailbox_dir)
    results: list[InstallResult] = []
    for mod_id, marker in requests:
        entry = catalog.find(mod_id)
        result = install_entry(catalog, entry, target_dir, ssl_context)
        try:
            marker.unlink()
        except OSError as exc:
            raise LocalIoError(f"cannot remove stage marker: {exc}") from exc
        results.append(result)
    return results


def _installed_state(entry: ModEntry, target: Path) -> bool:
    if entry.kind == "vimod":
        base = target / entry.id
        if base.is_symlink() or not base.is_dir():
            return False
        path = base / f"{entry.id}.zip"
        if path.is_symlink() or not path.is_file():
            return False
        try:
            if path.stat().st_size != entry.size:
                return False
            verify_file(path, entry.size, entry.sha256 or "")
        except (OSError, ModBrowserError):
            return False
        return True
    if entry.kind == "vehicle_pack":
        base = target / entry.id
        if base.is_symlink() or not base.is_dir():
            return False
        for item in entry.files:
            current = base
            try:
                for part in item.name.split("/"):
                    current = current / part
                    if current.is_symlink():
                        return False
                if not current.is_file():
                    return False
                if current.stat().st_size != item.size:
                    return False
                verify_file(current, item.size, item.sha256)
            except (OSError, ModBrowserError):
                return False
        return True
    path = target / entry.filename
    try:
        if path.is_symlink() or not path.is_file():
            return False
        if path.stat().st_size != entry.size:
            return False
        verify_file(path, entry.size, entry.sha256 or "")
    except (OSError, ModBrowserError):
        return False
    return True


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise UsageError(message)


def _build_parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(
        prog="rs-modbrowser",
        description=(
            "Validate a mod catalog and install listed mods into a local "
            "staging directory after HTTPS download, hash and format checks."
        ),
    )
    parser.add_argument("--version", action="version", version="rs-modbrowser 2")
    sub = parser.add_subparsers(dest="command", required=True)

    p_validate = sub.add_parser("validate", help="strictly validate a catalog")
    p_validate.add_argument("catalog", help="path to catalog JSON")
    p_validate.add_argument("--json", action="store_true", help="emit JSON")

    p_list = sub.add_parser("list", help="list catalog entries")
    p_list.add_argument("catalog", help="path to catalog JSON")
    p_list.add_argument("--json", action="store_true", help="emit JSON")
    p_list.add_argument("--target", help="show installed state for this folder")

    p_install = sub.add_parser("install", help="download, verify and install a mod")
    p_install.add_argument("catalog", help="path to catalog JSON")
    p_install.add_argument("id", help="mod id from the catalog")
    p_install.add_argument(
        "--target", required=True, help="local staging directory"
    )
    p_install.add_argument("--json", action="store_true", help="emit JSON")

    p_mailbox = sub.add_parser(
        "mailbox", help="install stage requests from a loader mailbox"
    )
    p_mailbox.add_argument("catalog", help="path to catalog JSON")
    p_mailbox.add_argument(
        "--mailbox", required=True, help="mailbox folder with <id>.stage files"
    )
    p_mailbox.add_argument(
        "--target", required=True, help="local staging directory"
    )
    p_mailbox.add_argument("--json", action="store_true", help="emit JSON")

    p_watch = sub.add_parser(
        "watch",
        help="watch the console mailbox over FTP and install mods in the background",
    )
    p_watch.add_argument("catalog", help="path to catalog JSON")
    p_watch.add_argument("--host", required=True, help="console IP address or host name")
    p_watch.add_argument(
        "--ftp-port", type=int, default=2121, help="console FTP port (default 2121)"
    )
    p_watch.add_argument(
        "--target", required=True, help="local folder for verified downloads"
    )
    p_watch.add_argument(
        "--interval",
        type=float,
        default=2.0,
        help="seconds between mailbox checks in background mode (default 2)",
    )
    p_watch.add_argument(
        "--once", action="store_true", help="process pending requests once and exit"
    )
    p_watch.add_argument("--json", action="store_true", help="emit JSON lines")
    return parser


def _fail(exc: ModBrowserError, as_json: bool) -> int:
    if as_json:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error": {"code": exc.code, "message": exc.message},
                }
            )
        )
    else:
        print(f"error {exc.code}: {exc.message}", file=sys.stderr)
    return exc.exit_code


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    parser = _build_parser()
    try:
        args = parser.parse_args(raw)
    except UsageError as exc:
        return _fail(exc, "--json" in raw)
    except SystemExit as exc:  # --help / --version
        return int(exc.code or 0)

    as_json = bool(getattr(args, "json", False))
    try:
        catalog = load_catalog(args.catalog)
        if args.command == "validate":
            result = {
                "ok": True,
                "schema": SCHEMA,
                "mods": len(catalog.entries),
                "allowed_origins": list(catalog.origins),
                "max_package_bytes": catalog.max_package_bytes,
            }
            if as_json:
                print(json.dumps(result))
            else:
                print(
                    f"OK: {len(catalog.entries)} mods, "
                    f"{len(catalog.origins)} allowed origin(s)"
                )
            return 0
        if args.command == "list":
            target = Path(args.target) if args.target else None
            rows = []
            for entry in catalog.entries:
                item = entry.listing_dict()
                if target is not None:
                    item["installed"] = _installed_state(entry, target)
                rows.append(item)
            if as_json:
                print(json.dumps({"ok": True, "mods": rows}))
            else:
                for row in rows:
                    installed = ""
                    if "installed" in row:
                        installed = "\tinstalled" if row["installed"] else "\tmissing"
                    print(
                        f"{row['id']}\t{row['version']}\t{row['kind']}\t"
                        f"{row['size']}\t{row['name']}{installed}"
                    )
            return 0
        if args.command == "install":
            entry = catalog.find(args.id)
            result = install_entry(catalog, entry, args.target)
            if as_json:
                print(json.dumps(result.as_dict()))
            else:
                print(
                    f"installed {result.entry.id} -> {result.path} "
                    f"({result.entry.total_size} bytes, {result.validated_with})"
                )
            return 0
        if args.command == "mailbox":
            results = consume_mailbox(catalog, args.mailbox, args.target)
            if as_json:
                print(
                    json.dumps(
                        {"ok": True, "mods": [result.as_dict() for result in results]}
                    )
                )
            else:
                for result in results:
                    print(
                        f"installed {result.entry.id} -> {result.path} "
                        f"({result.entry.total_size} bytes, {result.validated_with})"
                    )
                if not results:
                    print("OK: no stage requests")
            return 0
        if args.command == "watch":
            # Imported here because console.py uses this module's installer.
            import console as console_tool

            return console_tool.run_watch(
                catalog,
                args.host,
                args.target,
                port=args.ftp_port,
                interval=args.interval,
                once=args.once,
                as_json=as_json,
            )
        raise UsageError(f"unknown command: {args.command}")
    except ModBrowserError as exc:
        return _fail(exc, as_json)


if __name__ == "__main__":
    sys.exit(main())
