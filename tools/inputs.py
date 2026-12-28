#!/usr/bin/env python3.11
"""RetailStack I0 read-only input intake tool (host only).

Gate I0 copies the user's own PPSA01547 01.003.001 files read-only.  This
tool only speaks anonymous, passive FTP.  It never sends STOR, DELE, RNFR,
RNTO, MKD, RMD, SITE, CHMOD, APPE, STOU or any other write command: the
``ReadOnlyFTP`` class rejects every FTP verb outside a small read-only set.

Commands:
  list   Recursively list /user/app/PPSA01547 (names, sizes, types only).
  plan   Build an exact sample plan from a saved listing.
  fetch  Download the approved plan to new local files only.

No console action happens until the user runs a command after approving it.
Exit codes: 0 ok, 2 usage/local I/O, 3 validation refusal, 4 FTP/network
error, 5 download verification failure.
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

SCHEMA_LISTING = "rs-i0-listing/1"
SCHEMA_PLAN = "rs-i0-plan/1"
SCHEMA_MANIFEST = "rs-i0-manifest/1"

DEFAULT_HOST = "192.168.4.103"
DEFAULT_PORT = 2121
REMOTE_ROOT = "/user/app/PPSA01547"
PROJECT_ROOT = Path(__file__).resolve().parent.parent
LIMITS_PATH = PROJECT_ROOT / "schemas" / "limits.json"
LISTING_OUT = "inputs/i0-listing.json"
PLAN_OUT = "inputs/i0-plan.json"
DEST_DIR = "inputs/PPSA01547"
MANIFEST_OUT = "inputs/i0-manifest.json"

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_REFUSED = 3
EXIT_FTP = 4
EXIT_VERIFY = 5

MAX_LIST_ENTRIES = 20000
MAX_LIST_DEPTH = 16
MAX_JSON_BYTES = 8 * 1024 * 1024

# Local I0 per-file caps.  Sample caps come from schemas/limits.json.
EBOOT_CAP = 268435456       # 256 MiB; expected eboot is about 195 MB
PARAM_CAP = 1048576         # 1 MiB
TOTAL_CAP = 536870912       # 512 MiB for the full approved plan

CATEGORIES = (
    "eboot",
    "param",
    "top_rpf",
    "vehicle_rpf",
    "ttp",
    "zmt",
    "text_table",
    "awc",
)
TEXT_TABLE_EXTS = (".txt", ".csv", ".tsv", ".xml", ".ini")
CONTAINER_EXTS = {".pfs", ".pkg", ".ffpkg", ".img", ".image", ".iso"}
# Small PlayGo/package sidecar files that sit next to a retail package container
# (for example /user/app/PPSA01547/app.pkg plus these metadata files).
PACKAGE_METADATA_NAMES = frozenset({
    "app.crc", "app.json", "app.pbm", "app.pbm.backup", "app.xml",
})

_SAFE_REL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_VEHICLE_RE = re.compile(r"^data/levels/americas/vehicles/vehicles_cars_[A-Za-z0-9_.-]+\.rpf$")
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


# A tiny read-only verb set.  PWD/NOOP are harmless; no write verb is listed.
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
# JSON, limits, caps, and safe local paths
# ---------------------------------------------------------------------------

def _reject_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant {token}")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key {key!r}")
        out[key] = value
    return out


def parse_json_bytes(raw: bytes, label: str) -> Any:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{label}: not valid UTF-8") from exc
    if text.startswith("\ufeff"):
        raise ValueError(f"{label}: UTF-8 BOM is not allowed")
    try:
        return json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"{label}: {exc}") from exc


def read_json_file(path: Path, label: str) -> tuple[Any, bytes]:
    try:
        st = path.stat()
    except OSError as exc:
        refuse("IO_ERROR", f"cannot read {label} {path}: {exc}", EXIT_USAGE)
    if st.st_size > MAX_JSON_BYTES:
        refuse("JSON_TOO_LARGE", f"{label} {path} is larger than {MAX_JSON_BYTES} bytes")
    try:
        raw = path.read_bytes()
    except OSError as exc:
        refuse("IO_ERROR", f"cannot read {label} {path}: {exc}", EXIT_USAGE)
    if len(raw) > MAX_JSON_BYTES:
        refuse("JSON_TOO_LARGE", f"{label} {path} is larger than {MAX_JSON_BYTES} bytes")
    try:
        return parse_json_bytes(raw, label), raw
    except ValueError as exc:
        refuse("BAD_JSON", str(exc))


def load_limits() -> tuple[dict[str, Any], str]:
    try:
        raw = LIMITS_PATH.read_bytes()
    except OSError as exc:
        refuse("LIMITS_UNAVAILABLE", f"cannot read {LIMITS_PATH}: {exc}", EXIT_USAGE)
    try:
        limits = parse_json_bytes(raw, "schemas/limits.json")
    except ValueError as exc:
        refuse("LIMITS_UNAVAILABLE", str(exc), EXIT_USAGE)
    rspack = limits.get("rspack") if isinstance(limits, dict) else None
    if not isinstance(rspack, dict):
        refuse("LIMITS_UNAVAILABLE", "schemas/limits.json has no rspack block", EXIT_USAGE)
    for key in ("max_pack_bytes", "max_donor_bytes", "max_overlay_bytes"):
        val = rspack.get(key)
        if not _is_int(val) or val <= 0:
            refuse("LIMITS_UNAVAILABLE", f"schemas/limits.json rspack.{key} is invalid", EXIT_USAGE)
    return limits, hashlib.sha256(raw).hexdigest()


def compute_caps(limits: dict[str, Any]) -> dict[str, int]:
    rspack = limits["rspack"]
    return {
        "eboot": EBOOT_CAP,
        "param": PARAM_CAP,
        "top_rpf": min(int(rspack["max_pack_bytes"]), 134217728),
        "vehicle_rpf": int(rspack["max_donor_bytes"]),
        "ttp": int(rspack["max_donor_bytes"]),
        "zmt": int(rspack["max_donor_bytes"]),
        "text_table": int(rspack["max_overlay_bytes"]),
        "awc": int(rspack["max_donor_bytes"]),
        "total": TOTAL_CAP,
    }


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def is_safe_rel_path(path: Any) -> bool:
    if not isinstance(path, str) or not path or len(path) > 512:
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


def category_allows(category: str, rel_path: str) -> bool:
    if not is_safe_rel_path(rel_path):
        return False
    if category == "eboot":
        return rel_path in ("eboot.bin", "app0/eboot.bin")
    if category == "param":
        return rel_path in ("sce_sys/param.json", "app0/sce_sys/param.json", "app.json")
    if category == "top_rpf":
        return "/" not in rel_path and rel_path.lower().endswith(".rpf") and rel_path != ".rpf"
    if category == "vehicle_rpf":
        return _VEHICLE_RE.fullmatch(rel_path) is not None
    if category == "ttp":
        return rel_path == "data/ttdb/vehicles/ttdb_vehicles.ttpf"
    if category == "zmt":
        return rel_path.lower().endswith(".zmt") and len(rel_path) > 4
    if category == "text_table":
        if rel_path.startswith("sce_sys/") or rel_path.startswith("app0/sce_sys/"):
            return False
        return posixpath.splitext(rel_path)[1].lower() in TEXT_TABLE_EXTS
    if category == "awc":
        return rel_path.lower().endswith(".awc") and len(rel_path) > 4
    return False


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
        else:
            try:
                os.link(tmp, path)
            except FileExistsError:
                refuse("OUTPUT_EXISTS", f"refusing to overwrite {path}")
            # The output is fully published; the finally block retries temp cleanup.
            try:
                tmp.unlink()
            except OSError:
                pass
    except BaseException as exc:
        if not overwrite and tmp is not None:
            try:
                # A non-overwrite output is ours only while it shares the temp inode,
                # or after we unlinked the temp name (which happens after publishing).
                if path.exists() and (os.path.samefile(tmp, path) if tmp.exists() else True):
                    path.unlink()
            except OSError:
                pass
        if isinstance(exc, Refusal):
            raise
        if isinstance(exc, OSError):
            refuse("IO_ERROR", f"cannot write {label} {path}: {exc}", EXIT_USAGE)
        raise
    finally:
        if tmp is not None:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Read-only recursive listing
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
    return not any(ch in name for ch in ("/", "\x00", "\r", "\n"))


def cmd_list(args: argparse.Namespace, connect_fn: Callable[..., Any] | None = None) -> int:
    validate_host_port(args.host, args.port)
    validate_timeout(args.timeout)
    out = Path(args.out)
    _check_write_target(out, args.force)

    if args.dry_run:
        emit_json({
            "ok": True,
            "dry_run": True,
            "command": "list",
            "host": args.host,
            "port": args.port,
            "remote_root": REMOTE_ROOT,
            "out": str(out),
            "would_connect": True,
            "note": "No connection was made. A real run sends anonymous read-only FTP commands only.",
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
            ftp.cwd(REMOTE_ROOT)
        except NETWORK_ERRORS as exc:
            refuse("FTP_ROOT_UNAVAILABLE", f"cannot enter {REMOTE_ROOT}: {exc}", EXIT_FTP)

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
                    refuse("FTP_LIST_FAILED", f"cannot list {REMOTE_ROOT}: {exc}", EXIT_FTP)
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
                    if depth + 1 > MAX_LIST_DEPTH:
                        errors.append({"path": rel, "error": "maximum listing depth exceeded"})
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
                if len(entries) > MAX_LIST_ENTRIES:
                    refuse("LISTING_TOO_LARGE", f"listing has more than {MAX_LIST_ENTRIES} entries")

        entries.sort(key=lambda entry: entry["path"])
        files = [entry for entry in entries if entry["type"] == "file"]
        dirs = [entry for entry in entries if entry["type"] == "dir"]
        total_bytes = sum(entry["size"] for entry in files if _is_int(entry["size"]))
        report = {
            "schema": SCHEMA_LISTING,
            "tool_version": TOOL_VERSION,
            "generated_at": utc_now(),
            "read_only": True,
            "host": args.host,
            "port": args.port,
            "remote_root": REMOTE_ROOT,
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
        atomic_write_json(out, report, overwrite=args.force, label="listing")
        emit_json({
            "ok": True,
            "command": "list",
            "out": str(out),
            "host": args.host,
            "port": args.port,
            "remote_root": REMOTE_ROOT,
            "complete": report["complete"],
            "method": report["method"],
            "stats": report["stats"],
            "errors": errors,
        })
        return EXIT_OK if not errors else EXIT_FTP
    finally:
        if ftp is not None:
            _close_ftp(ftp)


# ---------------------------------------------------------------------------
# Plan construction from a saved listing
# ---------------------------------------------------------------------------

def is_container_image(path: str) -> bool:
    low = path.lower()
    name = low.rsplit("/", 1)[-1]
    ext = posixpath.splitext(name)[1]
    if ext in CONTAINER_EXTS or name in ("app0.bin", "image0.bin", "pfs.dat"):
        return True
    return name == "pfs_image.dat" or name.startswith("pfs_image.")


def is_package_metadata(path: str) -> bool:
    """True for root-level package sidecar metadata (never game content)."""
    return path in PACKAGE_METADATA_NAMES


def _validate_listing(listing: Any) -> list[dict[str, Any]]:
    if not isinstance(listing, dict):
        refuse("BAD_LISTING", "listing must be a JSON object")
    if listing.get("schema") != SCHEMA_LISTING:
        refuse("BAD_LISTING", f"listing schema must be {SCHEMA_LISTING!r}")
    if listing.get("remote_root") != REMOTE_ROOT:
        refuse("BAD_LISTING", f"listing remote_root must be {REMOTE_ROOT!r}")
    if listing.get("read_only") is not True:
        refuse("BAD_LISTING", "listing read_only must be true")
    if not isinstance(listing.get("complete"), bool):
        refuse("BAD_LISTING", "listing complete must be a boolean")
    if not isinstance(listing.get("errors"), list):
        refuse("BAD_LISTING", "listing errors must be a list")
    entries = listing.get("entries")
    if not isinstance(entries, list):
        refuse("BAD_LISTING", "listing entries must be a list")
    seen: set[str] = set()
    clean: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            refuse("BAD_LISTING", "listing entry is not an object")
        path = entry.get("path")
        typ = entry.get("type")
        size = entry.get("size")
        if not isinstance(path, str) or not path:
            refuse("BAD_LISTING", "listing entry has no valid path")
        if typ not in ("file", "dir", "other"):
            refuse("BAD_LISTING", f"listing entry {path!r} has unknown type")
        if size is not None and (not _is_int(size) or size < 0):
            refuse("BAD_LISTING", f"listing entry {path!r} has invalid size")
        if path in seen:
            refuse("BAD_LISTING", f"listing has duplicate path {path!r}")
        seen.add(path)
        clean.append({"path": path, "type": typ, "size": size})
    return clean


def _smallest(files: dict[str, int], predicate: Callable[[str], bool]) -> str | None:
    candidates = [(size, path) for path, size in files.items() if predicate(path)]
    if not candidates:
        return None
    candidates.sort(key=lambda item: (item[0], item[1]))
    return candidates[0][1]


def _select_picks(files: dict[str, int], caps: dict[str, int]) -> dict[str, str]:
    picks: dict[str, str] = {}

    for candidate in ("eboot.bin", "app0/eboot.bin"):
        if candidate in files:
            picks["eboot"] = candidate
            break
    for candidate in ("sce_sys/param.json", "app0/sce_sys/param.json", "app.json"):
        if candidate in files:
            picks["param"] = candidate
            break

    top_candidates = [
        path for path in files
        if "/" not in path and path.lower().endswith(".rpf") and path.lower() != ".rpf"
    ]
    if "common.rpf" in files and files["common.rpf"] <= caps["top_rpf"]:
        picks["top_rpf"] = "common.rpf"
    else:
        fitting = [path for path in top_candidates if path != "common.rpf" and files[path] <= caps["top_rpf"]]
        if fitting:
            picks["top_rpf"] = min(fitting, key=lambda path: (files[path], path))
        elif "common.rpf" in files:
            picks["top_rpf"] = "common.rpf"
        elif top_candidates:
            picks["top_rpf"] = min(top_candidates, key=lambda path: (files[path], path))

    vehicle = _smallest(files, lambda path: _VEHICLE_RE.fullmatch(path) is not None)
    if vehicle:
        picks["vehicle_rpf"] = vehicle
    if "data/ttdb/vehicles/ttdb_vehicles.ttpf" in files:
        picks["ttp"] = "data/ttdb/vehicles/ttdb_vehicles.ttpf"
    zmt = _smallest(files, lambda path: path.lower().endswith(".zmt") and len(path) > 4)
    if zmt:
        picks["zmt"] = zmt
    text_table = _smallest(
        files,
        lambda path: not path.startswith("sce_sys/")
        and not path.startswith("app0/sce_sys/")
        and posixpath.splitext(path)[1].lower() in TEXT_TABLE_EXTS,
    )
    if text_table:
        picks["text_table"] = text_table
    awc = _smallest(files, lambda path: path.lower().endswith(".awc") and len(path) > 4)
    if awc:
        picks["awc"] = awc
    return picks


def build_plan(listing: Any, listing_raw: bytes, limits: dict[str, Any],
               limits_sha256: str) -> dict[str, Any]:
    entries = _validate_listing(listing)
    caps = compute_caps(limits)
    regular_paths = [entry["path"] for entry in entries if entry["type"] == "file"]
    complete = listing["complete"] is True and not listing["errors"]

    status = "READY"
    missing: list[str] = []
    issues: list[dict[str, Any]] = []
    picks: dict[str, str] = {}
    notes: list[str] = []

    if not regular_paths:
        status = "NO_GO_EMPTY"
        notes.append("Listing has no regular files. Gate I0 is NO-GO; do not fetch.")
    elif not complete:
        status = "NO_GO_INCOMPLETE_LISTING"
        notes.append("The listing session did not complete. Re-run the approved listing; do not fetch from a partial listing.")
    elif any(entry["type"] == "file" and not _is_int(entry["size"]) for entry in entries):
        status = "NO_GO_INCOMPLETE_LISTING"
        notes.append("Listing has regular files with unknown size. Re-run the approved listing; do not fetch.")
    elif any(is_container_image(path) for path in regular_paths) and all(
        is_container_image(path) or is_package_metadata(path) for path in regular_paths
    ):
        status = "NO_GO_PFS_ONLY"
        notes.append(
            "Listing shows a PFS/container package with metadata only. Gate I0 is NO-GO; "
            "stop and do not start archive, PAID or native work."
        )
    else:
        files: dict[str, int] = {}
        for entry in entries:
            if entry["type"] == "file" and is_safe_rel_path(entry["path"]) and _is_int(entry["size"]):
                files[entry["path"]] = entry["size"]
        picks = _select_picks(files, caps)
        missing = [category for category in CATEGORIES if category not in picks]
        for category in CATEGORIES:
            path = picks.get(category)
            if path is None:
                continue
            size = files[path]
            cap = caps[category]
            if size > cap:
                issues.append({
                    "code": "SIZE_OVER_CAP",
                    "category": category,
                    "remote_path": path,
                    "expected_size": size,
                    "max_bytes": cap,
                })
        total_expected = sum(files[picks[category]] for category in CATEGORIES if category in picks)
        if total_expected > caps["total"]:
            issues.append({"code": "TOTAL_OVER_CAP", "total_expected_bytes": total_expected, "max_bytes": caps["total"]})
        if missing or issues:
            status = "INCOMPLETE"
            notes.append("Plan is incomplete or exceeds a cap. Do not fetch; review missing and issues.")
        else:
            notes.append("Plan is ready for a second approval. No files were downloaded.")

    items: list[dict[str, Any]] = []
    total_expected = 0
    if status == "READY":
        for category in CATEGORIES:
            path = picks[category]
            size = files[path]
            items.append({
                "id": category,
                "category": category,
                "remote_path": path,
                "expected_size": size,
                "max_bytes": caps[category],
                "sha256": None,
            })
            total_expected += size

    return {
        "schema": SCHEMA_PLAN,
        "tool_version": TOOL_VERSION,
        "generated_at": utc_now(),
        "read_only": True,
        "requires_user_approval_before_fetch": True,
        "status": status,
        "remote_root": REMOTE_ROOT,
        "listing_sha256": hashlib.sha256(listing_raw).hexdigest(),
        "listing_generated_at": listing.get("generated_at") if isinstance(listing.get("generated_at"), str) else None,
        "limits_sha256": limits_sha256,
        "caps": caps,
        "total_cap": caps["total"],
        "total_expected_bytes": total_expected,
        "items": items,
        "missing": missing,
        "issues": issues,
        "notes": notes,
    }


def cmd_plan(args: argparse.Namespace) -> int:
    listing_path = Path(args.listing)
    out = Path(args.out)
    _check_write_target(out, args.force)
    listing, raw = read_json_file(listing_path, "listing")
    limits, limits_sha256 = load_limits()
    plan = build_plan(listing, raw, limits, limits_sha256)
    atomic_write_json(out, plan, overwrite=args.force, label="plan")
    emit_json({
        "ok": True,
        "command": "plan",
        "listing": str(listing_path),
        "out": str(out),
        "status": plan["status"],
        "items": plan["items"],
        "missing": plan["missing"],
        "issues": plan["issues"],
        "total_expected_bytes": plan["total_expected_bytes"],
        "notes": plan["notes"],
    })
    return EXIT_OK


# ---------------------------------------------------------------------------
# Plan validation and local preflight for fetch
# ---------------------------------------------------------------------------

def validate_plan(plan: Any, limits: dict[str, Any], limits_sha256: str) -> list[dict[str, Any]]:
    if not isinstance(plan, dict):
        refuse("BAD_PLAN", "plan must be a JSON object")
    if plan.get("schema") != SCHEMA_PLAN:
        refuse("BAD_PLAN", f"plan schema must be {SCHEMA_PLAN!r}")
    if plan.get("remote_root") != REMOTE_ROOT:
        refuse("BAD_PLAN", f"plan remote_root must be {REMOTE_ROOT!r}")
    if plan.get("limits_sha256") != limits_sha256:
        refuse("PLAN_STALE_LIMITS", "plan limits_sha256 does not match schemas/limits.json; regenerate the plan")
    status = plan.get("status")
    if status != "READY":
        refuse(
            "PLAN_NOT_READY",
            f"plan status is {status!r}; only a READY plan may be fetched",
            details={"status": status, "missing": plan.get("missing"), "issues": plan.get("issues")},
        )
    if plan.get("read_only") is not True:
        refuse("BAD_PLAN", "READY plan must state read_only: true")
    if plan.get("requires_user_approval_before_fetch") is not True:
        refuse("BAD_PLAN", "READY plan must state requires_user_approval_before_fetch: true")
    listing_sha = plan.get("listing_sha256")
    if not isinstance(listing_sha, str) or not _HEX64_RE.fullmatch(listing_sha):
        refuse("BAD_PLAN", "READY plan must carry a 64-hex listing_sha256")
    if plan.get("missing") != [] or plan.get("issues") != []:
        refuse("BAD_PLAN", "READY plan must have empty missing and issues lists")
    raw_items = plan.get("items")
    if not isinstance(raw_items, list):
        refuse("BAD_PLAN", "plan items must be a list")

    caps = compute_caps(limits)
    seen_categories: set[str] = set()
    seen_paths: set[str] = set()
    items: list[dict[str, Any]] = []
    for raw in raw_items:
        if not isinstance(raw, dict):
            refuse("BAD_PLAN", "plan item is not an object")
        category = raw.get("category")
        if category not in CATEGORIES:
            refuse("BAD_PLAN", f"plan item has unknown category {category!r}")
        rel_path = raw.get("remote_path")
        if not is_safe_rel_path(rel_path):
            refuse("UNSAFE_PATH", f"remote_path is not a safe relative path: {rel_path!r}", details={"category": category})
        if rel_path in seen_paths:
            refuse("DUPLICATE_REMOTE_PATH", f"plan has duplicate remote_path {rel_path!r}")
        seen_paths.add(rel_path)
        if category in seen_categories:
            refuse("DUPLICATE_CATEGORY", f"plan has duplicate category {category!r}")
        seen_categories.add(category)
        expected_size = raw.get("expected_size")
        max_bytes = raw.get("max_bytes")
        if not _is_int(expected_size) or expected_size < 0:
            refuse("BAD_PLAN", f"{rel_path}: expected_size must be a non-negative integer")
        if not _is_int(max_bytes) or max_bytes <= 0:
            refuse("BAD_PLAN", f"{rel_path}: max_bytes must be a positive integer")
        expected_sha = raw.get("sha256")
        if expected_sha is not None:
            if not isinstance(expected_sha, str) or not _HEX64_RE.fullmatch(expected_sha):
                refuse("BAD_PLAN", f"{rel_path}: sha256 must be 64 lowercase hex characters or null")
        items.append({
            "category": category,
            "remote_path": rel_path,
            "expected_size": expected_size,
            "max_bytes": max_bytes,
            "sha256": expected_sha,
        })

    missing = [category for category in CATEGORIES if category not in seen_categories]
    if missing:
        refuse("PLAN_INCOMPLETE", f"plan is missing categories: {', '.join(missing)}", details={"missing": missing})

    for item in items:
        category = item["category"]
        rel_path = item["remote_path"]
        if not category_allows(category, rel_path):
            refuse(
                "PATH_NOT_ALLOWED",
                f"{rel_path!r} is not allowed for category {category!r}",
                details={"category": category, "remote_path": rel_path},
            )
        if item["max_bytes"] > caps[category]:
            refuse(
                "CAP_EXCEEDS_LIMIT",
                f"{rel_path}: plan cap {item['max_bytes']} exceeds the allowed cap {caps[category]} for {category}",
            )
        if item["expected_size"] > item["max_bytes"]:
            refuse(
                "SIZE_OVER_CAP",
                f"{rel_path}: approved size {item['expected_size']} exceeds its cap {item['max_bytes']}",
            )

    total_expected = sum(item["expected_size"] for item in items)
    if total_expected > caps["total"]:
        refuse("TOTAL_OVER_CAP", f"plan total {total_expected} exceeds the total cap {caps['total']}")
    plan_total = plan.get("total_expected_bytes")
    if not _is_int(plan_total) or plan_total != total_expected:
        refuse("BAD_PLAN", f"plan total_expected_bytes {plan_total!r} does not equal item sum {total_expected}")
    return items


def _local_target(dest_root: Path, rel_path: str) -> Path:
    return dest_root.joinpath(*rel_path.split("/"))


def preflight_local(dest_root: Path, manifest_path: Path, items: list[dict[str, Any]]) -> dict[str, dict[str, Path]]:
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
        final = _local_target(dest_root, rel_path)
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
        targets[item["category"]] = {"final": final, "part": part}
    return targets


# ---------------------------------------------------------------------------
# Fetch (download only after exact plan validation)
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


def cmd_fetch(args: argparse.Namespace, connect_fn: Callable[..., Any] | None = None) -> int:
    validate_host_port(args.host, args.port)
    validate_timeout(args.timeout)
    plan_path = Path(args.plan)
    dest_root = Path(args.dest)
    manifest_path = Path(args.manifest)

    plan, plan_raw = read_json_file(plan_path, "plan")
    limits, limits_sha256 = load_limits()
    items = validate_plan(plan, limits, limits_sha256)
    targets = preflight_local(dest_root, manifest_path, items)
    fetch_ts = utc_now(args.timestamp)
    total_expected = sum(item["expected_size"] for item in items)

    if args.dry_run:
        emit_json({
            "ok": True,
            "dry_run": True,
            "command": "fetch",
            "plan": str(plan_path),
            "status": plan["status"],
            "host": args.host,
            "port": args.port,
            "remote_root": REMOTE_ROOT,
            "dest": str(dest_root),
            "manifest": str(manifest_path),
            "total_expected_bytes": total_expected,
            "items": [
                {
                    "category": item["category"],
                    "remote_path": REMOTE_ROOT + "/" + item["remote_path"],
                    "expected_size": item["expected_size"],
                    "max_bytes": item["max_bytes"],
                    "local_path": str(targets[item["category"]]["final"]),
                }
                for item in items
            ],
            "would_connect": True,
            "note": "No connection was made; remote SIZE and RETR were not sent and no local file was created.",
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
            ftp.cwd(REMOTE_ROOT)
            ftp.voidcmd("TYPE I")
        except NETWORK_ERRORS as exc:
            refuse("FTP_ROOT_UNAVAILABLE", f"cannot enter {REMOTE_ROOT} or set binary mode: {exc}", EXIT_FTP)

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
            if not _is_int(remote_size):
                refuse("REMOTE_SIZE_UNKNOWN", f"SIZE {rel_path} returned an invalid size", EXIT_VERIFY)
            if remote_size != item["expected_size"]:
                refuse(
                    "REMOTE_SIZE_MISMATCH",
                    f"{rel_path}: approved size {item['expected_size']} != server size {remote_size}; no file was downloaded",
                    EXIT_VERIFY,
                    details={"remote_path": rel_path, "expected_size": item["expected_size"], "remote_size": remote_size},
                )

        for item in items:
            rel_path = item["remote_path"]
            target = targets[item["category"]]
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
            limit = min(item["expected_size"], item["max_bytes"])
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
                        refuse("SIZE_MISMATCH", f"{rel_path}: server sent more than the approved {item['expected_size']} bytes; download aborted", EXIT_VERIFY)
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

            if received != item["expected_size"]:
                refuse("SIZE_MISMATCH", f"{rel_path}: expected {item['expected_size']} bytes, received {received}; partial file removed", EXIT_VERIFY)
            try:
                disk_hash = _sha256_file(part)
            except OSError as exc:
                refuse("IO_ERROR", f"cannot read back {part}: {exc}", EXIT_USAGE)
            stream_hex = stream_hash.hexdigest()
            if disk_hash != stream_hex:
                refuse("HASH_MISMATCH", f"{rel_path}: stream SHA-256 differs from the file on disk; partial file removed", EXIT_VERIFY)
            if item["sha256"] is not None and disk_hash != item["sha256"]:
                refuse(
                    "HASH_MISMATCH",
                    f"{rel_path}: SHA-256 {disk_hash} does not match the approved {item['sha256']}; partial file removed",
                    EXIT_VERIFY,
                )
            staged.append({
                "item": item,
                "final": final,
                "part": part,
                "bytes": received,
                "sha256": disk_hash,
            })

        # Publish only after every file passed size and hash checks.
        for entry in staged:
            final, part = entry["final"], entry["part"]
            if final.exists() or final.is_symlink():
                refuse("OUTPUT_EXISTS", f"refusing to overwrite {final}")
            try:
                os.link(part, final)
            except FileExistsError:
                refuse("OUTPUT_EXISTS", f"refusing to overwrite {final}")
            except OSError as exc:
                refuse("IO_ERROR", f"cannot publish {final}: {exc}", EXIT_USAGE)
            published.append(final)
            try:
                part.unlink()
            except OSError as exc:
                refuse("IO_ERROR", f"cannot remove {part}: {exc}", EXIT_USAGE)

        manifest_files = sorted(
            [
                {
                    "category": entry["item"]["category"],
                    "remote_path": REMOTE_ROOT + "/" + entry["item"]["remote_path"],
                    "local_path": str(entry["final"]),
                    "bytes": entry["bytes"],
                    "sha256": entry["sha256"],
                    "timestamp": fetch_ts,
                    "max_bytes": entry["item"]["max_bytes"],
                    "expected_size": entry["item"]["expected_size"],
                }
                for entry in staged
            ],
            key=lambda entry: entry["remote_path"],
        )
        manifest = {
            "schema": SCHEMA_MANIFEST,
            "tool_version": TOOL_VERSION,
            "timestamp": fetch_ts,
            "read_only": True,
            "host": args.host,
            "port": args.port,
            "remote_root": REMOTE_ROOT,
            "local_root": str(dest_root),
            "plan": str(plan_path),
            "plan_sha256": hashlib.sha256(plan_raw).hexdigest(),
            "listing_sha256": plan.get("listing_sha256"),
            "limits_sha256": plan.get("limits_sha256"),
            "files": manifest_files,
        }
        atomic_write_json(manifest_path, manifest, overwrite=False, label="manifest")
    except BaseException:
        # Remove only files this run created; never touch pre-existing files.
        for entry in staged:
            part, final = entry["part"], entry["final"]
            try:
                if part.exists() and final.exists() and os.path.samefile(part, final):
                    final.unlink()
            except OSError:
                pass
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
        "timestamp": fetch_ts,
        "total_bytes": sum(entry["bytes"] for entry in manifest_files),
        "files": [
            {
                "category": entry["category"],
                "remote_path": entry["remote_path"],
                "local_path": entry["local_path"],
                "bytes": entry["bytes"],
                "sha256": entry["sha256"],
            }
            for entry in manifest_files
        ],
    })
    return EXIT_OK


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="inputs.py",
        description="RetailStack I0 read-only input tool (anonymous passive FTP only).",
        epilog="Exit codes: 0 ok, 2 usage/local I/O, 3 validation refusal, 4 FTP/network error, 5 download verification failure.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {TOOL_VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    listing = sub.add_parser("list", help="recursively list /user/app/PPSA01547 read-only")
    listing.add_argument("--host", default=DEFAULT_HOST, help=f"FTP host (default {DEFAULT_HOST})")
    listing.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"FTP port (default {DEFAULT_PORT})")
    listing.add_argument("--timeout", type=float, default=30.0, help="FTP socket timeout in seconds")
    listing.add_argument("--out", default=LISTING_OUT, help=f"listing JSON path (default {LISTING_OUT})")
    listing.add_argument("--force", action="store_true", help="replace an existing listing JSON")
    listing.add_argument("--dry-run", action="store_true", help="print the plan of action without connecting")

    plan = sub.add_parser("plan", help="build an exact sample plan from a saved listing")
    plan.add_argument("--listing", default=LISTING_OUT, help=f"listing JSON path (default {LISTING_OUT})")
    plan.add_argument("--out", default=PLAN_OUT, help=f"plan JSON path (default {PLAN_OUT})")
    plan.add_argument("--force", action="store_true", help="replace an existing plan JSON")

    fetch = sub.add_parser("fetch", help="download an approved READY plan to new local files only")
    fetch.add_argument("--plan", default=PLAN_OUT, help=f"plan JSON path (default {PLAN_OUT})")
    fetch.add_argument("--dest", default=DEST_DIR, help=f"local destination root (default {DEST_DIR})")
    fetch.add_argument("--manifest", default=MANIFEST_OUT, help=f"manifest JSON path (default {MANIFEST_OUT})")
    fetch.add_argument("--host", default=DEFAULT_HOST, help=f"FTP host (default {DEFAULT_HOST})")
    fetch.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"FTP port (default {DEFAULT_PORT})")
    fetch.add_argument("--timeout", type=float, default=30.0, help="FTP socket timeout in seconds")
    fetch.add_argument("--dry-run", action="store_true", help="validate and print the fetch plan without connecting")
    fetch.add_argument("--timestamp", default=None, help="fixed UTC timestamp YYYY-MM-DDTHH:MM:SSZ (audit/tests)")
    return parser


def main(argv: list[str] | None = None, connect_fn: Callable[..., Any] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "list":
            return cmd_list(args, connect_fn)
        if args.command == "plan":
            return cmd_plan(args)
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

