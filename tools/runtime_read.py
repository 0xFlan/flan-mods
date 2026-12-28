#!/usr/bin/env python3.11
"""RetailStack runtime read-only console input tool (host only).

While a retail title runs, the console kernel mounts its decrypted package
under /mnt/sandbox/pfsmnt/<TITLE_ID>-app0 (and variants such as
-app0-patch0-union).  This tool reads selected files from that live mount
through the console's anonymous, passive FTP server, so the 223 GB app.pkg
does not need to be copied to this Mac.  The mount exists only while the
title runs.

Commands:
  mounts  List candidate PPSA01547 mounts under /mnt/sandbox/pfsmnt and
          /mnt/sandbox (names only).
  list    Recursively list one mount (names, sizes, types only).
  fetch   Copy selected small files (at most 4 MiB each) from one mount to new
          local files only.  eboot.bin is always refused: a 194 MB FTP RETR of
          eboot.bin from the live mount while GTA VI ran was followed by a
          console kernel panic on 27 Dec 2026 (inputs/console-panic-2026-12-27.md).

The ReadOnlyFTP class rejects every FTP verb outside a small read-only set.
No console action happens until the user runs a command.  No game bytes
are printed.  Exit codes: 0 ok, 2 usage/local I/O, 3 validation refusal,
4 FTP/network error, 5 download verification failure.
"""

from __future__ import annotations

import argparse
import datetime as dt
import ftplib
import hashlib
import json
import os
import posixpath
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

TOOL_VERSION = "1.0"

SCHEMA_MOUNTS = "rs-runtime-mounts/1"
SCHEMA_LISTING = "rs-runtime-listing/1"
SCHEMA_MANIFEST = "rs-runtime-manifest/1"

DEFAULT_HOST = "192.168.4.103"
DEFAULT_PORT = 2121
TITLE_ID = "PPSA01547"
MOUNT_BASES = ("/mnt/sandbox/pfsmnt", "/mnt/sandbox")
DEFAULT_MOUNT = "PPSA01547-app0"

DEST_DIR = "inputs/runtime"
MANIFEST_OUT = "inputs/runtime-manifest.json"

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_REFUSED = 3
EXIT_FTP = 4
EXIT_VERIFY = 5

# Conservative caps.  A console kernel panic followed a 194 MB FTP RETR of
# eboot.bin from the live mount on 27 Dec 2026, so the live-mount path never
# fetches eboot.bin and never fetches a file above MAX_FILE_CAP.
MAX_FILE_CAP = 4194304       # 4 MiB absolute per-file cap
OTHER_CAP = MAX_FILE_CAP     # default per-file cap
TOTAL_CAP = 16777216         # 16 MiB default total fetch cap
HARD_TOTAL_CAP = 67108864    # 64 MiB absolute total cap
BLOCKED_FETCH_BASENAMES = frozenset({"eboot.bin"})

MAX_LIST_ENTRIES = 20000
MAX_LIST_DEPTH = 16
MAX_JSON_BYTES = 8 * 1024 * 1024
MAX_REMOTE_PATH = 512

_SAFE_REL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")
_MOUNT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_LIST_UNIX_RE = re.compile(
    r"^([\-dlbcps])\S*\s+\d+\s+\S+\s+\S+\s+(\d+)\s+(\S+)\s+(\d+)\s+(\S+)\s+(.*)$"
)
_LIST_DOS_RE = re.compile(r"^(\d{2}-\d{2}-\d{2,4})\s+(\d{2}:\d{2}[AP]M)\s+(<DIR>|\d+)\s+(.*)$")


class Refusal(Exception):
    """A named refusal or error with a CLI exit code."""

    def __init__(self, code: str, message: str, exit_code: int = EXIT_REFUSED,
                 details: dict[str, Any] | None = None):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.exit_code = exit_code
        self.details = details


class ReadOnlyViolation(RuntimeError):
    """Raised when code tries an FTP command outside the read-only set."""


# Tiny read-only verb set.  PWD/NOOP are harmless; no write verb is listed.
ALLOWED_FTP_VERBS = frozenset({
    "USER", "PASS", "TYPE", "PASV", "EPSV", "CWD", "PWD",
    "LIST", "MLSD", "SIZE", "RETR", "QUIT", "NOOP",
})


class ReadOnlyFTP(ftplib.FTP):
    """ftplib.FTP with anonymous-only login, passive-only mode, and a verb gate."""

    def __init__(self, *args: Any, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self.command_log: list[str] = []

    def putline(self, line: str) -> None:
        if not isinstance(line, str) or "\r" in line or "\n" in line:
            raise ReadOnlyViolation("FTP command contains a line break or is not text")
        verb = line.split(" ", 1)[0].strip().upper()
        if verb not in ALLOWED_FTP_VERBS:
            raise ReadOnlyViolation(f"FTP verb {verb or '<empty>'} is blocked in read-only mode")
        self.command_log.append(verb)  # verbs only, never arguments/credentials
        return super().putline(line)

    def login(self, user: str = "anonymous", passwd: str = "anonymous@", acct: str = "") -> str:
        if user != "anonymous":
            raise ReadOnlyViolation("only anonymous FTP login is permitted")
        if acct:
            raise ReadOnlyViolation("FTP ACCT is not permitted")
        return super().login(user="anonymous", passwd="anonymous@", acct="")

    def set_pasv(self, val: Any = True) -> None:
        if not val:
            raise ReadOnlyViolation("active FTP is blocked; only passive FTP is allowed")
        return super().set_pasv(True)


NETWORK_ERRORS = tuple(ftplib.all_errors) + (ReadOnlyViolation, UnicodeDecodeError)


def _connect_readonly(host: str, port: int, timeout: float) -> ReadOnlyFTP:
    ftp = ReadOnlyFTP(timeout=timeout)
    try:
        ftp.connect(host=host, port=port, timeout=timeout)
        ftp.login()
        ftp.set_pasv(True)
    except Exception:
        try:
            ftp.close()
        except Exception:
            pass
        raise
    return ftp


def _close_ftp(ftp: Any) -> None:
    try:
        ftp.quit()
    except Exception:
        pass
    try:
        ftp.close()
    except Exception:
        pass


def emit_json(obj: dict[str, Any]) -> None:
    print(json.dumps(obj, sort_keys=True, ensure_ascii=False))


def emit_error(code: str, message: str, details: dict[str, Any] | None = None) -> None:
    out: dict[str, Any] = {"ok": False, "error": {"code": code, "message": message}}
    if details:
        out["error"]["details"] = details
    print(json.dumps(out, sort_keys=True, ensure_ascii=False), file=sys.stderr)


def refuse(code: str, message: str, exit_code: int = EXIT_REFUSED,
           details: dict[str, Any] | None = None) -> None:
    raise Refusal(code, message, exit_code, details)


# ---------------------------------------------------------------------------
# Validation, limits, timestamps, and safe local paths
# ---------------------------------------------------------------------------

def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def utc_now(fixed: str | None = None) -> str:
    if fixed is not None:
        if not isinstance(fixed, str) or not _TS_RE.fullmatch(fixed):
            refuse("BAD_TIMESTAMP", "timestamp must look like 2026-12-27T12:00:00Z")
        try:
            dt.datetime.strptime(fixed, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            refuse("BAD_TIMESTAMP", f"invalid UTC timestamp: {fixed}")
        return fixed
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_host_port(host: str, port: int) -> None:
    if not isinstance(host, str) or not host or any(ch in host for ch in "\r\n\t /\\"):
        refuse("BAD_HOST", f"invalid FTP host: {host!r}")
    if not _is_int(port) or not (1 <= port <= 65535):
        refuse("BAD_PORT", f"invalid FTP port: {port!r}")


def validate_timeout(timeout: float) -> None:
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not (0 < timeout <= 300):
        refuse("BAD_TIMEOUT", "timeout must be greater than 0 and at most 300 seconds")


def validate_limit(name: str, value: Any, lo: int, hi: int) -> None:
    if not _is_int(value) or not (lo <= value <= hi):
        refuse("BAD_LIMIT", f"{name} must be an integer from {lo} to {hi}")


def is_safe_rel_path(path: Any) -> bool:
    if not isinstance(path, str) or not path or len(path) > MAX_REMOTE_PATH:
        return False
    try:
        path.encode("ascii")
    except UnicodeEncodeError:
        return False
    if not _SAFE_REL_RE.fullmatch(path):
        return False
    if ".." in path or "\\" in path or path.startswith("/") or path.endswith("/") or "//" in path:
        return False
    if any(seg in ("", ".", "..") for seg in path.split("/")):
        return False
    return True


def resolve_mount(value: Any) -> str:
    """Turn a mount name or a safe absolute sandbox path into an absolute path."""
    if not isinstance(value, str) or not value:
        refuse("UNSAFE_MOUNT", "mount must be a name or an absolute /mnt/sandbox path")
    if value.startswith("/"):
        if any(ch in value for ch in ("\r", "\n", "\x00", "\\")):
            refuse("UNSAFE_MOUNT", f"unsafe mount path: {value!r}")
        if "//" in value or ".." in value.split("/") or value.endswith("/"):
            refuse("UNSAFE_MOUNT", f"unsafe mount path: {value!r}")
        if not value.startswith("/mnt/sandbox/") or len(value) <= len("/mnt/sandbox/"):
            refuse("UNSAFE_MOUNT", f"mount path must be below /mnt/sandbox/: {value!r}")
        rest = value[len("/mnt/sandbox/"):]
        if not is_safe_rel_path(rest):
            refuse("UNSAFE_MOUNT", f"unsafe mount path: {value!r}")
        return value
    if not _MOUNT_NAME_RE.fullmatch(value):
        refuse("UNSAFE_MOUNT", f"unsafe mount name: {value!r}")
    return f"{MOUNT_BASES[0]}/{value}"


def file_cap(rel_path: str, override: int | None) -> int:
    """Per-file cap: explicit override (<= MAX_FILE_CAP) or the 4 MiB default."""
    if override is not None:
        return override
    return OTHER_CAP


def _check_write_target(path: Path, overwrite: bool) -> None:
    if path.is_symlink():
        refuse("UNSAFE_OUTPUT", f"refusing symlink output path: {path}")
    if path.exists() and not overwrite:
        refuse("OUTPUT_EXISTS", f"refusing to overwrite {path}; pass --force to replace it")
    if path.exists() and path.is_dir():
        refuse("IO_ERROR", f"output path is a directory: {path}", EXIT_USAGE)


def json_bytes(obj: dict[str, Any]) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")


def atomic_write_json(path: Path, obj: dict[str, Any], *, overwrite: bool, label: str) -> None:
    path = Path(path)
    _check_write_target(path, overwrite)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        refuse("IO_ERROR", f"cannot create directory for {label} {path}: {exc}", EXIT_USAGE)
    payload = json_bytes(obj)
    tmp: Path | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
        tmp = Path(tmp_name)
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        if overwrite:
            os.replace(tmp, path)
            tmp = None
        else:
            try:
                os.link(tmp, path)
            except FileExistsError:
                refuse("OUTPUT_EXISTS", f"refusing to overwrite {path}")
        if tmp is not None:
            try:
                tmp.unlink()
            except OSError:
                pass
            tmp = None
    except Refusal:
        raise
    except OSError as exc:
        refuse("IO_ERROR", f"cannot write {label} {path}: {exc}", EXIT_USAGE)
    finally:
        if tmp is not None:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Read-only FTP listing helpers
# ---------------------------------------------------------------------------

def _mlsd_unsupported(exc: ftplib.error_perm) -> bool:
    text = str(exc).strip()
    code = text[:3]
    low = text.lower()
    return code in {"500", "501", "502", "504"} or "not understood" in low or "not implemented" in low or "unsupported" in low


def parse_list_lines(lines: list[str]) -> list[tuple[str, str, int | None]]:
    out: list[tuple[str, str, int | None]] = []
    for line in lines:
        if not line.strip() or line.startswith("total "):
            continue
        match = _LIST_UNIX_RE.match(line)
        if match:
            perm, size_s, rest = match.group(1), match.group(2), match.group(6)
            if perm == "l" and " -> " in rest:
                name, typ = rest.split(" -> ", 1)[0], "other"
            else:
                name = rest
                typ = {"d": "dir", "-": "file"}.get(perm, "other")
            out.append((name, typ, int(size_s) if typ == "file" else None))
            continue
        match = _LIST_DOS_RE.match(line)
        if match:
            token, rest = match.group(3), match.group(4)
            if token.upper() == "<DIR>":
                out.append((rest, "dir", None))
            else:
                out.append((rest, "file", int(token)))
            continue
        raise ftplib.error_proto(f"unrecognized LIST line: {line[:120]!r}")
    return out


def _list_dir(ftp: Any, rel_dir: str) -> tuple[list[tuple[str, str, int | None]], str]:
    target = rel_dir if rel_dir else "."
    try:
        raw_items = list(ftp.mlsd(target))
        items: list[tuple[str, str, int | None]] = []
        for name, facts in raw_items:
            ftype = str(facts.get("type", "")).lower()
            if ftype in ("cdir", "pdir"):
                continue
            size: int | None = None
            if "size" in facts:
                try:
                    size = int(facts["size"])
                except (TypeError, ValueError):
                    size = None
            if ftype == "dir" or ftype.startswith("dir"):
                typ = "dir"
            elif ftype == "file":
                typ = "file"
            else:
                typ = "other"
            items.append((name, typ, size))
        return items, "mlsd"
    except ftplib.error_perm as exc:
        if not _mlsd_unsupported(exc):
            raise
    lines: list[str] = []
    ftp.retrlines(("LIST " + rel_dir) if rel_dir else "LIST", lines.append)
    return parse_list_lines(lines), "list"


def _valid_listing_name(name: Any) -> bool:
    if not isinstance(name, str) or not name or name in (".", ".."):
        return False
    return not any(ch in name for ch in ("/", "\\x00", "\r", "\n"))


def _list_abs_dir(ftp: Any, abs_dir: str) -> tuple[list[tuple[str, str, int | None]], str]:
    ftp.cwd(abs_dir)
    return _list_dir(ftp, "")


# ---------------------------------------------------------------------------
# Commands: mounts, list, fetch
# ---------------------------------------------------------------------------

def cmd_mounts(args: argparse.Namespace, connect_fn: Callable[..., Any] | None = None) -> int:
    validate_host_port(args.host, args.port)
    validate_timeout(args.timeout)
    stamp = utc_now(args.timestamp)

    if args.dry_run:
        emit_json({
            "ok": True,
            "dry_run": True,
            "command": "mounts",
            "host": args.host,
            "port": args.port,
            "title_id": TITLE_ID,
            "bases": list(MOUNT_BASES),
            "would_connect": True,
            "note": "No connection was made. A real run lists the candidate mount bases read-only.",
        })
        return EXIT_OK

    connect = connect_fn or _connect_readonly
    ftp: Any = None
    try:
        try:
            ftp = connect(args.host, args.port, args.timeout)
        except Refusal:
            raise
        except NETWORK_ERRORS as exc:
            refuse("FTP_CONNECT_FAILED", f"cannot connect to {args.host}:{args.port}: {exc}", EXIT_FTP)

        bases: list[dict[str, Any]] = []
        mounts: list[dict[str, Any]] = []
        any_listed = False
        network_errors = 0
        for base in MOUNT_BASES:
            entry: dict[str, Any] = {"base": base, "present": False, "method": None, "error": None}
            try:
                raw_items, method = _list_abs_dir(ftp, base)
            except NETWORK_ERRORS as exc:
                entry["error"] = str(exc)
                bases.append(entry)
                if isinstance(exc, ftplib.error_perm):
                    continue
                network_errors += 1
                continue
            any_listed = True
            entry["present"] = True
            entry["method"] = method
            for name, typ, _size in sorted(raw_items, key=lambda item: item[0]):
                if typ != "dir" or not _valid_listing_name(name):
                    continue
                if not name.startswith(TITLE_ID):
                    continue
                mounts.append({
                    "path": f"{base}/{name}",
                    "base": base,
                    "name": name,
                })
            bases.append(entry)

        if network_errors and not any_listed:
            refuse("FTP_LIST_FAILED", "cannot list any candidate mount base", EXIT_FTP)

        mounts.sort(key=lambda item: item["path"])
        report: dict[str, Any] = {
            "ok": True,
            "command": "mounts",
            "schema": SCHEMA_MOUNTS,
            "tool_version": TOOL_VERSION,
            "generated_at": stamp,
            "read_only": True,
            "host": args.host,
            "port": args.port,
            "title_id": TITLE_ID,
            "bases": bases,
            "mounts": mounts,
            "found": bool(mounts),
        }
        if not mounts:
            report["note"] = (
                "No PPSA01547 mount is visible. The decrypted mount exists only while "
                "the title runs: start GTA VI and load story mode, then rerun."
            )
        emit_json(report)
        return EXIT_OK
    finally:
        if ftp is not None:
            _close_ftp(ftp)


def cmd_list(args: argparse.Namespace, connect_fn: Callable[..., Any] | None = None) -> int:
    validate_host_port(args.host, args.port)
    validate_timeout(args.timeout)
    mount_abs = resolve_mount(args.mount)
    validate_limit("--max-depth", args.max_depth, 0, MAX_LIST_DEPTH)
    validate_limit("--max-entries", args.max_entries, 1, MAX_LIST_ENTRIES)
    stamp = utc_now(args.timestamp)
    out = Path(args.out) if args.out else None
    if out is not None:
        _check_write_target(out, args.force)

    if args.dry_run:
        emit_json({
            "ok": True,
            "dry_run": True,
            "command": "list",
            "host": args.host,
            "port": args.port,
            "mount": mount_abs,
            "out": str(out) if out is not None else None,
            "would_connect": True,
            "note": "No connection was made. A real run lists one live mount read-only.",
        })
        return EXIT_OK

    connect = connect_fn or _connect_readonly
    ftp: Any = None
    try:
        try:
            ftp = connect(args.host, args.port, args.timeout)
        except Refusal:
            raise
        except NETWORK_ERRORS as exc:
            refuse("FTP_CONNECT_FAILED", f"cannot connect to {args.host}:{args.port}: {exc}", EXIT_FTP)
        try:
            ftp.cwd(mount_abs)
        except NETWORK_ERRORS as exc:
            refuse("FTP_MOUNT_UNAVAILABLE", f"cannot enter {mount_abs}: {exc}", EXIT_FTP)

        entries: list[dict[str, Any]] = []
        errors: list[dict[str, str]] = []
        methods: set[str] = set()
        queue: list[tuple[str, int]] = [("", 0)]
        index = 0
        while index < len(queue):
            rel_dir, depth = queue[index]
            index += 1
            try:
                raw_items, method = _list_dir(ftp, rel_dir)
            except NETWORK_ERRORS as exc:
                if not rel_dir:
                    refuse("FTP_LIST_FAILED", f"cannot list {mount_abs}: {exc}", EXIT_FTP)
                errors.append({"path": rel_dir, "error": str(exc)})
                continue
            methods.add(method)
            for name, typ, size in sorted(raw_items, key=lambda item: item[0]):
                if not _valid_listing_name(name):
                    errors.append({"path": rel_dir or ".", "error": "invalid entry name"})
                    continue
                rel = f"{rel_dir}/{name}" if rel_dir else name
                if len(rel) > 1024:
                    errors.append({"path": rel[:80], "error": "path too long"})
                    continue
                if typ == "dir":
                    entries.append({"path": rel, "type": "dir", "size": None})
                    if depth + 1 > args.max_depth:
                        errors.append({"path": rel, "error": "maximum listing depth reached"})
                    else:
                        queue.append((rel, depth + 1))
                elif typ == "file":
                    if size is None:
                        try:
                            size = ftp.size(rel)
                        except NETWORK_ERRORS + (ValueError,) as exc:
                            errors.append({"path": rel, "error": f"SIZE failed: {exc}"})
                            size = None
                        else:
                            if not _is_int(size):
                                errors.append({"path": rel, "error": "SIZE returned an invalid size"})
                                size = None
                    entries.append({"path": rel, "type": "file", "size": size})
                else:
                    entries.append({"path": rel, "type": "other", "size": None})
                if len(entries) > args.max_entries:
                    refuse("LISTING_TOO_LARGE", f"listing has more than {args.max_entries} entries")

        entries.sort(key=lambda entry: entry["path"])
        files = [entry for entry in entries if entry["type"] == "file"]
        dirs = [entry for entry in entries if entry["type"] == "dir"]
        total_bytes = sum(entry["size"] for entry in files if _is_int(entry["size"]))
        report = {
            "ok": True,
            "command": "list",
            "schema": SCHEMA_LISTING,
            "tool_version": TOOL_VERSION,
            "generated_at": stamp,
            "read_only": True,
            "host": args.host,
            "port": args.port,
            "mount": mount_abs,
            "complete": not errors,
            "method": "+".join(sorted(methods)),
            "errors": errors,
            "stats": {
                "entries": len(entries),
                "files": len(files),
                "dirs": len(dirs),
                "other": len(entries) - len(files) - len(dirs),
                "bytes": total_bytes,
            },
            "entries": entries,
        }
        if out is not None:
            atomic_write_json(out, report, overwrite=args.force, label="listing")
            emit_json({
                "ok": True,
                "command": "list",
                "out": str(out),
                "host": args.host,
                "port": args.port,
                "mount": mount_abs,
                "complete": report["complete"],
                "method": report["method"],
                "stats": report["stats"],
                "errors": errors,
            })
        else:
            emit_json(report)
        return EXIT_OK if not errors else EXIT_FTP
    finally:
        if ftp is not None:
            _close_ftp(ftp)


# ---------------------------------------------------------------------------
# Fetch validation, local preflight, and download
# ---------------------------------------------------------------------------

class _TransferTooLarge(Exception):
    pass


class _LocalWriteError(Exception):
    pass


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def preflight_local(dest_root: Path, manifest_path: Path,
                    items: list[dict[str, Any]]) -> dict[str, dict[str, Path]]:
    if dest_root.is_symlink():
        refuse("UNSAFE_LOCAL_PATH", f"destination root is a symlink: {dest_root}")
    if dest_root.exists() and not dest_root.is_dir():
        refuse("UNSAFE_LOCAL_PATH", f"destination root is not a directory: {dest_root}")
    if manifest_path.is_symlink():
        refuse("UNSAFE_OUTPUT", f"manifest path is a symlink: {manifest_path}")
    if manifest_path.exists():
        refuse("OUTPUT_EXISTS", f"refusing to overwrite manifest {manifest_path}")
    try:
        root_resolved = dest_root.resolve(strict=False)
        manifest_resolved = manifest_path.resolve(strict=False)
    except OSError as exc:
        refuse("IO_ERROR", f"cannot resolve local paths: {exc}", EXIT_USAGE)

    targets: dict[str, dict[str, Path]] = {}
    for item in items:
        rel_path = item["remote_path"]
        final = dest_root.joinpath(*rel_path.split("/"))
        part = final.with_name(final.name + ".part")
        try:
            final.resolve(strict=False).relative_to(root_resolved)
        except ValueError:
            refuse("UNSAFE_LOCAL_PATH", f"local path escapes the destination root: {final}")
        current = dest_root
        for segment in rel_path.split("/")[:-1]:
            current = current / segment
            if current.is_symlink():
                refuse("UNSAFE_LOCAL_PATH", f"symlink in destination path: {current}")
        for target in (final, part):
            if target.is_symlink() or target.exists():
                refuse("OUTPUT_EXISTS", f"refusing to overwrite {target}")
            resolved = target.resolve(strict=False)
            if resolved == manifest_resolved:
                refuse("OUTPUT_EXISTS", f"manifest path collides with output file {target}")
            if resolved == root_resolved:
                refuse("UNSAFE_LOCAL_PATH", f"output path resolves to the destination root: {target}")
        targets[item["remote_path"]] = {"final": final, "part": part}
    return targets


def cmd_fetch(args: argparse.Namespace, connect_fn: Callable[..., Any] | None = None) -> int:
    validate_host_port(args.host, args.port)
    validate_timeout(args.timeout)
    mount_abs = resolve_mount(args.mount)
    dest_root = Path(args.dest)
    manifest_path = Path(args.manifest)
    if not args.file:
        refuse("NO_FILES", "at least one --file REL_PATH is required")
    if args.max_file_bytes is not None:
        validate_limit("--max-file-bytes", args.max_file_bytes, 1, MAX_FILE_CAP)
    validate_limit("--total-cap", args.total_cap, 1, HARD_TOTAL_CAP)
    stamp = utc_now(args.timestamp)

    items: list[dict[str, Any]] = []
    seen: set[str] = set()
    for rel_path in args.file:
        if not is_safe_rel_path(rel_path):
            refuse("UNSAFE_PATH", f"remote path is not a safe relative path: {rel_path!r}")
        if rel_path in seen:
            refuse("DUPLICATE_FILE", f"duplicate --file path: {rel_path!r}")
        if posixpath.basename(rel_path).lower() in BLOCKED_FETCH_BASENAMES:
            refuse(
                "FETCH_BLOCKED",
                f"{rel_path} is never fetched over the live mount: a 194 MB eboot.bin RETR "
                "was followed by a console kernel panic on 27 Dec 2026",
            )
        seen.add(rel_path)
        items.append({
            "remote_path": rel_path,
            "cap_bytes": file_cap(rel_path, args.max_file_bytes),
        })

    targets = preflight_local(dest_root, manifest_path, items)

    if args.dry_run:
        emit_json({
            "ok": True,
            "dry_run": True,
            "command": "fetch",
            "host": args.host,
            "port": args.port,
            "mount": mount_abs,
            "dest": str(dest_root),
            "manifest": str(manifest_path),
            "total_cap": args.total_cap,
            "files": [
                {
                    "remote_path": item["remote_path"],
                    "local_path": str(targets[item["remote_path"]]["final"]),
                    "cap_bytes": item["cap_bytes"],
                }
                for item in items
            ],
            "would_connect": True,
            "note": "No connection was made; SIZE and RETR were not sent and no local file was created.",
        })
        return EXIT_OK

    connect = connect_fn or _connect_readonly
    ftp: Any = None
    created_parts: list[Path] = []
    published: list[Path] = []
    staged: list[dict[str, Any]] = []
    manifest: dict[str, Any] | None = None
    try:
        try:
            ftp = connect(args.host, args.port, args.timeout)
        except Refusal:
            raise
        except NETWORK_ERRORS as exc:
            refuse("FTP_CONNECT_FAILED", f"cannot connect to {args.host}:{args.port}: {exc}", EXIT_FTP)
        try:
            ftp.cwd(mount_abs)
            ftp.voidcmd("TYPE I")
        except NETWORK_ERRORS as exc:
            refuse("FTP_MOUNT_UNAVAILABLE", f"cannot enter {mount_abs} or set binary mode: {exc}", EXIT_FTP)

        # Verify every remote size before creating any local file.
        for item in items:
            rel_path = item["remote_path"]
            try:
                remote_size = ftp.size(rel_path)
            except ValueError:
                remote_size = None
            except NETWORK_ERRORS as exc:
                refuse("REMOTE_SIZE_FAILED", f"SIZE {rel_path} failed: {exc}", EXIT_FTP)
            if remote_size is None:
                refuse("REMOTE_SIZE_UNKNOWN", f"SIZE {rel_path} returned no size; refusing to download", EXIT_VERIFY)
            if not _is_int(remote_size) or remote_size < 0:
                refuse("REMOTE_SIZE_UNKNOWN", f"SIZE {rel_path} returned an invalid size", EXIT_VERIFY)
            if remote_size > item["cap_bytes"]:
                refuse(
                    "SIZE_OVER_CAP",
                    f"{rel_path}: server size {remote_size} exceeds the cap {item['cap_bytes']}",
                    EXIT_REFUSED,
                    details={"remote_path": rel_path, "remote_size": remote_size, "cap_bytes": item["cap_bytes"]},
                )
            item["expected_size"] = remote_size

        total_expected = sum(item["expected_size"] for item in items)
        if total_expected > args.total_cap:
            refuse(
                "TOTAL_OVER_CAP",
                f"total size {total_expected} exceeds the total cap {args.total_cap}",
                EXIT_REFUSED,
                details={"total_expected_bytes": total_expected, "total_cap": args.total_cap},
            )

        manifest_files: list[dict[str, Any]] = []
        for item in items:
            rel_path = item["remote_path"]
            target = targets[rel_path]
            final, part = target["final"], target["part"]
            try:
                final.parent.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                refuse("IO_ERROR", f"cannot create directory for {final}: {exc}", EXIT_USAGE)
            if final.is_symlink() or final.exists():
                refuse("OUTPUT_EXISTS", f"refusing to overwrite {final}")
            try:
                fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                refuse("OUTPUT_EXISTS", f"refusing to overwrite {part}")
            except OSError as exc:
                refuse("IO_ERROR", f"cannot create {part}: {exc}", EXIT_USAGE)
            created_parts.append(part)

            received = 0
            stream_hash = hashlib.sha256()
            limit = item["expected_size"]
            try:
                with os.fdopen(fd, "wb") as fh:
                    def on_chunk(chunk: bytes, _fh: Any = fh, _hash: Any = stream_hash) -> None:
                        nonlocal received
                        if received + len(chunk) > limit:
                            raise _TransferTooLarge()
                        try:
                            _fh.write(chunk)
                        except OSError as exc:
                            raise _LocalWriteError(str(exc)) from exc
                        _hash.update(chunk)
                        received += len(chunk)

                    try:
                        ftp.retrbinary("RETR " + rel_path, on_chunk, blocksize=65536)
                    except _TransferTooLarge:
                        refuse("SIZE_MISMATCH", f"{rel_path}: server sent more than the expected {limit} bytes; download aborted", EXIT_VERIFY)
                    except _LocalWriteError as exc:
                        refuse("IO_ERROR", f"cannot write {part}: {exc}", EXIT_USAGE)
                    except NETWORK_ERRORS as exc:
                        refuse("FTP_DOWNLOAD_FAILED", f"RETR {rel_path} failed: {exc}", EXIT_FTP)
                    fh.flush()
                    os.fsync(fh.fileno())
            except Refusal:
                raise
            except OSError as exc:
                refuse("IO_ERROR", f"cannot write {part}: {exc}", EXIT_USAGE)

            if received != limit:
                refuse("SIZE_MISMATCH", f"{rel_path}: expected {limit} bytes, received {received}; partial file removed", EXIT_VERIFY)
            try:
                disk_hash = _sha256_file(part)
            except OSError as exc:
                refuse("IO_ERROR", f"cannot read back {part}: {exc}", EXIT_USAGE)
            stream_hex = stream_hash.hexdigest()
            if disk_hash != stream_hex:
                refuse("HASH_MISMATCH", f"{rel_path}: stream SHA-256 differs from the file on disk; partial file removed", EXIT_VERIFY)
            staged.append({
                "item": item,
                "final": final,
                "part": part,
                "bytes": received,
                "sha256": disk_hash,
            })

        # Publish files only after every item passes.
        for entry in staged:
            final, part = entry["final"], entry["part"]
            try:
                os.link(part, final)
            except FileExistsError:
                refuse("OUTPUT_EXISTS", f"refusing to overwrite {final}")
            except OSError as exc:
                refuse("IO_ERROR", f"cannot publish {final}: {exc}", EXIT_USAGE)
            published.append(final)
            try:
                part.unlink()
            except OSError:
                pass
            manifest_files.append({
                "remote_path": entry["item"]["remote_path"],
                "local_path": str(final),
                "bytes": entry["bytes"],
                "sha256": entry["sha256"],
            })

        manifest = {
            "ok": True,
            "command": "fetch",
            "schema": SCHEMA_MANIFEST,
            "tool_version": TOOL_VERSION,
            "generated_at": stamp,
            "read_only": True,
            "host": args.host,
            "port": args.port,
            "mount": mount_abs,
            "local_root": str(dest_root),
            "total_bytes": sum(entry["bytes"] for entry in manifest_files),
            "files": manifest_files,
        }
        atomic_write_json(manifest_path, manifest, overwrite=False, label="manifest")
    except BaseException:
        # Remove only files this run created; never touch pre-existing files.
        for path in created_parts:
            try:
                if path.exists() or path.is_symlink():
                    path.unlink()
            except OSError:
                pass
        for path in published:
            try:
                if path.exists():
                    path.unlink()
            except OSError:
                pass
        if manifest is not None and not manifest_path.is_symlink() and manifest_path.is_file():
            try:
                if manifest_path.read_bytes() == json_bytes(manifest):
                    manifest_path.unlink()
            except OSError:
                pass
        raise
    finally:
        if ftp is not None:
            _close_ftp(ftp)

    emit_json({
        "ok": True,
        "command": "fetch",
        "manifest": str(manifest_path),
        "dest": str(dest_root),
        "host": args.host,
        "port": args.port,
        "mount": mount_abs,
        "timestamp": stamp,
        "total_bytes": manifest["total_bytes"],
        "files": manifest_files,
    })
    return EXIT_OK


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="runtime_read.py",
        description="RetailStack runtime read-only console input tool (anonymous passive FTP only).",
        epilog="Exit codes: 0 ok, 2 usage/local I/O, 3 validation refusal, 4 FTP/network error, 5 download verification failure.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {TOOL_VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    mounts = sub.add_parser("mounts", help="find candidate PPSA01547 mounts under /mnt/sandbox")
    mounts.add_argument("--host", default=DEFAULT_HOST, help=f"FTP host (default {DEFAULT_HOST})")
    mounts.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"FTP port (default {DEFAULT_PORT})")
    mounts.add_argument("--timeout", type=float, default=30.0, help="FTP socket timeout in seconds")
    mounts.add_argument("--timestamp", default=None, help="fixed UTC timestamp YYYY-MM-DDTHH:MM:SSZ (audit/tests)")
    mounts.add_argument("--dry-run", action="store_true", help="print the plan of action without connecting")

    listing = sub.add_parser("list", help="recursively list one live game mount read-only")
    listing.add_argument("--mount", default=DEFAULT_MOUNT, help=f"mount name or /mnt/sandbox path (default {DEFAULT_MOUNT})")
    listing.add_argument("--host", default=DEFAULT_HOST, help=f"FTP host (default {DEFAULT_HOST})")
    listing.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"FTP port (default {DEFAULT_PORT})")
    listing.add_argument("--timeout", type=float, default=30.0, help="FTP socket timeout in seconds")
    listing.add_argument("--out", default=None, help="listing JSON path (default: print the full report)")
    listing.add_argument("--force", action="store_true", help="replace an existing listing JSON")
    listing.add_argument("--max-depth", type=int, default=MAX_LIST_DEPTH, help=f"maximum directory depth (default {MAX_LIST_DEPTH})")
    listing.add_argument("--max-entries", type=int, default=MAX_LIST_ENTRIES, help=f"maximum entries (default {MAX_LIST_ENTRIES})")
    listing.add_argument("--timestamp", default=None, help="fixed UTC timestamp YYYY-MM-DDTHH:MM:SSZ (audit/tests)")
    listing.add_argument("--dry-run", action="store_true", help="print the plan of action without connecting")

    fetch = sub.add_parser("fetch", help="copy selected small files from one live mount to new local files only")
    fetch.add_argument("--mount", default=DEFAULT_MOUNT, help=f"mount name or /mnt/sandbox path (default {DEFAULT_MOUNT})")
    fetch.add_argument("--file", action="append", default=[], metavar="REL_PATH", help="remote file relative to the mount (repeatable)")
    fetch.add_argument("--dest", default=DEST_DIR, help=f"local destination root (default {DEST_DIR})")
    fetch.add_argument("--manifest", default=MANIFEST_OUT, help=f"manifest JSON path (default {MANIFEST_OUT})")
    fetch.add_argument("--host", default=DEFAULT_HOST, help=f"FTP host (default {DEFAULT_HOST})")
    fetch.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"FTP port (default {DEFAULT_PORT})")
    fetch.add_argument("--timeout", type=float, default=30.0, help="FTP socket timeout in seconds")
    fetch.add_argument("--max-file-bytes", type=int, default=None, help=f"per-file cap override, at most {MAX_FILE_CAP} bytes (eboot.bin is always refused)")
    fetch.add_argument("--total-cap", type=int, default=TOTAL_CAP, help=f"total fetch cap, at most {HARD_TOTAL_CAP} bytes (default {TOTAL_CAP})")
    fetch.add_argument("--timestamp", default=None, help="fixed UTC timestamp YYYY-MM-DDTHH:MM:SSZ (audit/tests)")
    fetch.add_argument("--dry-run", action="store_true", help="validate and print the fetch plan without connecting")
    return parser


def main(argv: list[str] | None = None, connect_fn: Callable[..., Any] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "mounts":
            return cmd_mounts(args, connect_fn)
        if args.command == "list":
            return cmd_list(args, connect_fn)
        if args.command == "fetch":
            return cmd_fetch(args, connect_fn)
        parser.error(f"unknown command {args.command!r}")
        return EXIT_USAGE
    except Refusal as exc:
        emit_error(exc.code, exc.message, exc.details)
        return exc.exit_code
    except ReadOnlyViolation as exc:
        emit_error("READ_ONLY_VIOLATION", str(exc))
        return EXIT_REFUSED
    except NETWORK_ERRORS as exc:
        emit_error("FTP_ERROR", str(exc))
        return EXIT_FTP
    except OSError as exc:
        emit_error("IO_ERROR", str(exc))
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
