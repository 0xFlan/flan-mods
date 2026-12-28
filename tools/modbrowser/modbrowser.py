# SPDX-License-Identifier: MIT
"""Host-side catalog loader, verifier and atomic installer for mod listings.

This tool runs on the computer only. It never executes downloaded mod code.
It downloads a listed payload over HTTPS without redirects, checks its exact
size and SHA-256, runs the offline format validator, then atomically replaces
a flat file in a chosen local staging directory.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA = "rs-modbrowser-catalog/1"
MAX_CATALOG_BYTES = 512 * 1024
MAX_ORIGINS = 16
MAX_ENTRIES = 256
MAX_DOWNLOAD_BYTES = 4 * 1024 * 1024 * 1024
MAX_TIMEOUT_SECONDS = 300
MAX_URL_LENGTH = 2048
MAX_NAME = 80
MAX_VERSION = 32
MAX_AUTHOR = 64
MAX_SUMMARY = 240
CHUNK_SIZE = 64 * 1024
VALIDATOR_TIMEOUT = 120
ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,31}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SIGNATURE_RE = re.compile(r"^[0-9a-f]{128}$")
RESERVED_NAMES = {
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
}
KIND_EXT = {"decl": ".json", "pcm": ".pcm", "rsmod": ".rsmod"}
ENTRY_REQUIRED = {
    "id", "name", "version", "author", "summary", "kind", "url", "size",
    "sha256",
}
ENTRY_OPTIONAL = {"signature", "source_page"}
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
class ModEntry:
    id: str
    name: str
    version: str
    author: str
    summary: str
    kind: str
    url: str
    size: int
    sha256: str
    signature: str | None = None
    source_page: str | None = None

    @property
    def filename(self) -> str:
        return f"{self.id}{KIND_EXT[self.kind]}"


@dataclass(frozen=True)
class Catalog:
    origins: tuple[str, ...]
    max_download_bytes: int
    timeout_seconds: int
    max_entries: int
    entries: tuple[ModEntry, ...]

    def find(self, mod_id: str) -> ModEntry:
        for entry in self.entries:
            if entry.id == mod_id:
                return entry
        raise CatalogError(f"unknown mod id: {mod_id}")

    def as_listing(self) -> list[dict[str, Any]]:
        return [
            {
                "id": e.id,
                "name": e.name,
                "version": e.version,
                "author": e.author,
                "summary": e.summary,
                "kind": e.kind,
                "url": e.url,
                "size": e.size,
                "sha256": e.sha256,
                "signature": e.signature,
                "source_page": e.source_page,
                "filename": e.filename,
            }
            for e in self.entries
        ]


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
            "size": self.entry.size,
            "sha256": self.entry.sha256,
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


def _validate_entry(
    raw: Any, where: str, origins: frozenset[str], max_size: int
) -> ModEntry:
    if not isinstance(raw, dict):
        raise CatalogError(f"{where}: object expected")
    keys = set(raw)
    missing = ENTRY_REQUIRED - keys
    extra = keys - ENTRY_REQUIRED - ENTRY_OPTIONAL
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
    kind = raw["kind"]
    if not isinstance(kind, str) or kind not in KIND_EXT:
        raise CatalogError(f"{where}.kind: expected decl, pcm or rsmod")

    url, parts = _parse_https_url(raw["url"], f"{where}.url")
    origin = _origin_parts(parts)
    if origin not in origins:
        raise CatalogError(f"{where}.url: origin is not allowlisted: {origin}")

    size = raw["size"]
    if not _is_int(size) or not (1 <= size <= max_size):
        raise CatalogError(f"{where}.size: integer in 1..{max_size} expected")

    sha256 = raw["sha256"]
    if not isinstance(sha256, str) or not SHA256_RE.fullmatch(sha256):
        raise CatalogError(f"{where}.sha256: 64 lowercase hex digits expected")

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
    allowed_limit_keys = {"max_download_bytes", "timeout_seconds", "max_entries"}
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
        entry = _validate_entry(raw, f"catalog.mods[{i}]", origins, max_download)
        if entry.id in seen:
            raise CatalogError(f"catalog.mods[{i}].id: duplicate id {entry.id}")
        seen.add(entry.id)
        entries.append(entry)

    return Catalog(
        origins=tuple(origins_list),
        max_download_bytes=max_download,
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


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def _reject(self, req, fp, code, msg, headers):
        if fp is not None:
            try:
                fp.close()
            except OSError:
                pass
        raise DownloadError(f"redirects are not allowed (HTTP {code})")

    http_error_300 = _reject
    http_error_301 = _reject
    http_error_302 = _reject
    http_error_303 = _reject
    http_error_307 = _reject
    http_error_308 = _reject


def _default_ssl_context() -> ssl.SSLContext:
    return ssl.create_default_context()


def _make_opener(context: ssl.SSLContext | None) -> urllib.request.OpenerDirector:
    ctx = context if context is not None else _default_ssl_context()
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ctx),
        _NoRedirectHandler(),
    )


def stream_download(
    catalog: Catalog,
    entry: ModEntry,
    out_file,
    ssl_context: ssl.SSLContext | None = None,
) -> int:
    """Download ENTRY into OUT_FILE with strict origin, size and redirect checks."""
    url, parts = _parse_https_url(entry.url, "entry.url")
    if _origin_parts(parts) not in catalog.origins:
        raise CatalogError("entry.url: origin is not allowlisted")
    request = urllib.request.Request(
        url, method="GET", headers={"User-Agent": "rs-modbrowser/1"}
    )
    try:
        response = _make_opener(ssl_context).open(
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
            if final_url != url:
                try:
                    final_parts = urllib.parse.urlsplit(final_url)
                    same = _origin_parts(final_parts) == _origin_parts(parts)
                except ValueError:
                    same = False
                if not same:
                    raise DownloadError("redirected to a different origin")
            length_header = response.headers.get("Content-Length")
            if length_header is not None:
                try:
                    expected = int(length_header)
                except ValueError as exc:
                    raise DownloadError("invalid Content-Length") from exc
                if expected != entry.size:
                    raise DownloadError(
                        f"Content-Length {expected} != catalog size {entry.size}"
                    )
            while True:
                try:
                    chunk = response.read(min(CHUNK_SIZE, entry.size - total + 1))
                except (TimeoutError, ssl.SSLError, OSError) as exc:
                    raise DownloadError(f"download read failed: {exc}") from exc
                if not chunk:
                    break
                total += len(chunk)
                if total > entry.size:
                    raise DownloadError(
                        f"download is larger than catalog size {entry.size}"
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
    if total != entry.size:
        raise DownloadError(f"downloaded {total} bytes; expected {entry.size}")
    return total


def verify_file(path: str | Path, entry: ModEntry) -> None:
    file_path = Path(path)
    try:
        size = file_path.stat().st_size
    except OSError as exc:
        raise LocalIoError(f"cannot stat downloaded file: {exc}") from exc
    if size != entry.size:
        raise VerificationError(f"size {size} != catalog size {entry.size}")
    digest = hashlib.sha256()
    try:
        with file_path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        raise LocalIoError(f"cannot hash downloaded file: {exc}") from exc
    actual = digest.hexdigest()
    if actual != entry.sha256:
        raise VerificationError(
            f"SHA-256 {actual} != catalog SHA-256 {entry.sha256}"
        )


def validate_payload(kind: str, path: str | Path) -> str:
    """Run the offline format validator for KIND on PATH."""
    target = str(path)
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
            fd = os.open(
                temp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
            )
        except OSError as exc:
            raise LocalIoError(f"cannot create temporary file: {exc}") from exc
        try:
            with os.fdopen(fd, "wb") as out_file:
                stream_download(catalog, entry, out_file, ssl_context)
                out_file.flush()
                os.fsync(out_file.fileno())
        except ModBrowserError:
            raise
        except OSError as exc:
            raise LocalIoError(f"cannot write temporary file: {exc}") from exc

        verify_file(temp_path, entry)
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


def _installed_state(entry: ModEntry, target: Path) -> bool:
    path = target / entry.filename
    try:
        if not path.is_file() or path.stat().st_size != entry.size:
            return False
        verify_file(path, entry)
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
    parser.add_argument("--version", action="version", version="rs-modbrowser 1")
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
                item = {
                    "id": entry.id,
                    "name": entry.name,
                    "version": entry.version,
                    "author": entry.author,
                    "summary": entry.summary,
                    "kind": entry.kind,
                    "size": entry.size,
                    "sha256": entry.sha256,
                    "source_page": entry.source_page,
                    "filename": entry.filename,
                }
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
                    f"({result.entry.size} bytes, {result.validated_with})"
                )
            return 0
        raise UsageError(f"unknown command: {args.command}")
    except ModBrowserError as exc:
        return _fail(exc, as_json)


if __name__ == "__main__":
    sys.exit(main())
