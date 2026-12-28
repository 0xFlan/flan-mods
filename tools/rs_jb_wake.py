#!/usr/bin/env python3.11
"""Host-side deployment helper for the RS 14.42 Rest Mode wake supervisor.

This tool is host-only. It talks to Payload Manager HTTP (:8084) and the
console FTP server (:2121) when the operator runs it. It never touches kernel
memory and never launches a game.

elfldr on :9021 is console loopback. A host usually cannot reach it, so this
tool stages the wake supervisor through pldmgr:

  /manage:upload?filename=<elf>&mode=keep_both
  /loadpayload:<slot>

Commands:
  status             read-only wake state, logs, and target/autoload checks
  stage-test         FTP-stage the marker target and upload the test supervisor
  stage-supervisor   upload the production supervisor after autoload checks
  logs               print the last lines of the wake logs over FTP

Each ELF must match its adjacent `.sha256` build sidecar.
"""

from __future__ import annotations

import argparse
import ftplib
import json
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Optional

import elnino_autostart as ea

AUTOLOAD_SIZE = 2961104
AUTOLOAD_SHA256 = "33a76cb08647876d16524e0bae8253b90e507b45f159bb41dd7e894885851529"
AUTOLOAD_PATH = "/data/rs/payloads/autoload.elf"

PLDMGR_VERSION = ea.PLDMGR_VERSION
DEFAULT_FILENAME = "rs_wake_supervisor.elf"
DEFAULT_TEST_FILENAME = "rs_wake_supervisor_test.elf"
SUPERVISOR_PROCESS_NAMES = ("rs_wake_super.elf", "rs_wake_test.elf")
TARGET_FILENAME = "rs_wake_target.elf"
TARGET_REMOTE_PATH = "/data/rs_wake_target.elf"
WAKE_LOG_PATH = "/data/rs_wake.log"
WAKE_TARGET_LOG_PATH = "/data/rs_wake_target.log"
PLDMGR_PROBE_PATH = "/data/pldmgr/pldmgr_config.txt"
SLOT_PATH_PREFIX = "/data/pldmgr/payloads/"

DEFAULT_WAKE_DIR = (
    ea.PROJECT_RETAIL_STACK / "build" / "jailbreak-1442" / "wake"
)
DEFAULT_TIMEOUT = 8.0
MAX_ELF_BYTES = 16 * 1024 * 1024
MAX_LOG_BYTES = 256 * 1024
MAX_LOG_LINES = 1000


def validate_filename(filename: str) -> str:
    name = str(filename or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
        raise ea.ConsoleError(
            "BAD_FILENAME", f"wake filename must be a simple basename: {filename!r}"
        )
    return name


def validate_remote_path(path: str, prefix: Optional[str] = None) -> str:
    """Reject unsafe FTP paths before any FTP command is sent."""
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        raise ea.ConsoleError("BAD_REMOTE_PATH", f"unsafe remote path: {path!r}")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch in "\\" or ch.isspace() for ch in path):
        raise ea.ConsoleError("BAD_REMOTE_PATH", f"unsafe remote path: {path!r}")
    parts = path[1:].split("/")
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise ea.ConsoleError("BAD_REMOTE_PATH", f"unsafe remote path: {path!r}")
    if prefix is not None:
        if not prefix.endswith("/") or not path.startswith(prefix):
            raise ea.ConsoleError("BAD_REMOTE_PATH", f"unexpected remote path: {path!r}")
        if not path[len(prefix):]:
            raise ea.ConsoleError("BAD_REMOTE_PATH", f"empty remote path under {prefix!r}")
    return path


def is_supervisor_process_name(name: str) -> bool:
    base = str(name or "").strip().replace("\\", "/").rsplit("/", 1)[-1].lower()
    return base in SUPERVISOR_PROCESS_NAMES


def running_supervisor_names(processes: list[dict[str, Any]]) -> list[str]:
    return sorted(name for name in ea.process_names(processes) if is_supervisor_process_name(name))


def _sidecar_path(path: Path) -> Path:
    return path.with_name(path.name + ".sha256")


def validate_elf(
    elf_path: Path,
    sidecar_path: Optional[Path] = None,
) -> dict[str, Any]:
    """Validate a wake ELF against its build SHA-256 sidecar."""
    path = Path(elf_path)
    if not path.is_file():
        raise ea.ConsoleError("WAKE_ELF_MISSING", f"wake ELF not found: {path}")

    sidecar = Path(sidecar_path) if sidecar_path else _sidecar_path(path)
    if not sidecar.is_file():
        raise ea.ConsoleError(
            "SIDECAR_MISSING", f"wake ELF SHA-256 sidecar not found: {sidecar}"
        )
    try:
        lines = sidecar.read_text(encoding="utf-8").strip().splitlines()
    except OSError as exc:
        raise ea.ConsoleError("SIDECAR_INVALID", f"cannot read {sidecar}: {exc}") from None
    if not lines:
        raise ea.ConsoleError("SIDECAR_INVALID", f"{sidecar} is empty")
    parts = lines[0].split()
    if not parts:
        raise ea.ConsoleError("SIDECAR_INVALID", f"{sidecar} has no hash")
    expected_sha = parts[0].lower()
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha):
        raise ea.ConsoleError("SIDECAR_INVALID", f"{sidecar} has an invalid SHA-256 token")
    if len(parts) >= 2:
        recorded_name = parts[1].lstrip("*")
        if Path(recorded_name).name != path.name:
            raise ea.ConsoleError(
                "SIDECAR_INVALID",
                f"{sidecar} names {recorded_name!r}; expected {path.name!r}",
            )

    data = path.read_bytes()
    if not data:
        raise ea.ConsoleError("WAKE_SIZE_MISMATCH", f"{path} is empty")
    if len(data) > MAX_ELF_BYTES:
        raise ea.ConsoleError(
            "WAKE_SIZE_MISMATCH", f"{path} is {len(data)} bytes; cap is {MAX_ELF_BYTES}"
        )
    if data[:4] != b"\x7fELF":
        raise ea.ConsoleError("WAKE_NOT_ELF", f"{path} is not an ELF file")
    digest = ea.sha256_bytes(data)
    if digest != expected_sha:
        raise ea.ConsoleError(
            "WAKE_HASH_MISMATCH",
            f"{path} SHA-256 is {digest}; sidecar says {expected_sha}",
        )
    return {
        "path": str(path),
        "name": path.name,
        "sidecar": str(sidecar),
        "size": len(data),
        "sha256": digest,
        "data": data,
    }


def _file_hash_status(
    console: Any,
    path: str,
    expected_size: Optional[int],
    expected_sha256: Optional[str],
) -> dict[str, Any]:
    path = validate_remote_path(path)
    try:
        digest, size = console.ftp_hash(path, max_bytes=MAX_ELF_BYTES)
    except ea.ConsoleError as exc:
        if exc.code == "REMOTE_FILE_MISSING":
            return {
                "path": path,
                "present": False,
                "size": 0,
                "sha256": "",
                "matches": False,
            }
        return {
            "path": path,
            "present": False,
            "size": 0,
            "sha256": "",
            "matches": False,
            "error": exc.code,
        }
    matches = bool(
        expected_size is not None
        and expected_sha256 is not None
        and size == expected_size
        and digest == expected_sha256
    )
    return {
        "path": path,
        "present": True,
        "size": size,
        "sha256": digest,
        "matches": matches,
    }


def _read_optional(
    console: Any, path: str, max_bytes: int = MAX_LOG_BYTES
) -> tuple[Optional[bytes], Optional[str]]:
    path = validate_remote_path(path)
    try:
        return console.ftp_read(path, max_bytes=max_bytes), None
    except ea.ConsoleError as exc:
        if exc.code == "REMOTE_FILE_MISSING":
            return None, None
        return None, exc.code


def _tail_text(data: Optional[bytes], lines: int) -> list[str]:
    if data is None:
        return []
    text = data.decode("utf-8", "replace")
    return text.splitlines()[-lines:]


def _wake_result_empty(**extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": False,
        "found": False,
        "status": None,
        "action": None,
        "skip": None,
        "error": None,
        "exit": None,
        "pldmgr": None,
        "elfldr": None,
        "kstuff": None,
        "shadowmountplus": None,
        "ftpsrv": None,
        "fields": {},
        "line": None,
        "error_code": None,
        "message": None,
    }
    out.update(extra)
    return out


def parse_wake_result(log_data: Optional[bytes | str]) -> dict[str, Any]:
    """Parse the latest complete RESULT line after the latest start/resume block.

    Pure parser: no I/O.  Stale RESULT lines from older blocks are ignored.  A
    later start or resume block without a RESULT fails closed instead of
    falling back to an older PASS line.
    """
    if log_data is None:
        return _wake_result_empty(
            error_code="WAKE_RESULT_MISSING", message="wake log is unavailable"
        )
    if isinstance(log_data, bytes):
        text = log_data.decode("utf-8", "replace")
    elif isinstance(log_data, str):
        text = log_data
    else:
        return _wake_result_empty(
            error_code="WAKE_RESULT_MALFORMED", message="wake log is not text"
        )

    lines = text.splitlines()
    last_start = -1
    last_resume = -1
    for index, raw in enumerate(lines):
        line = raw.strip()
        if line.startswith("=== rs_wake_supervisor start"):
            last_start = index
        if re.match(r"^resume\s+count=1(?:\s|$)", line):
            last_resume = index

    floor = max(last_start, last_resume)
    candidate_index = -1
    for index in range(len(lines) - 1, floor, -1):
        line = lines[index].strip()
        if line == "RESULT" or line.startswith("RESULT "):
            candidate_index = index
            break

    if candidate_index < 0:
        if last_resume >= 0 and last_resume >= last_start:
            return _wake_result_empty(
                error_code="WAKE_RESULT_TRUNCATED",
                message="latest resume block has no RESULT line",
            )
        if last_start >= 0:
            return _wake_result_empty(
                error_code="WAKE_RESULT_MISSING",
                message="latest start block has no RESULT line",
            )
        return _wake_result_empty(
            error_code="WAKE_RESULT_MISSING", message="no RESULT line found"
        )

    candidate = lines[candidate_index].strip()
    tokens = candidate.split()
    if len(tokens) < 3 or tokens[0] != "RESULT" or tokens[1] not in ("PASS", "FAIL"):
        return _wake_result_empty(
            found=True,
            line=candidate,
            error_code="WAKE_RESULT_MALFORMED",
            message="RESULT line has no PASS/FAIL status",
        )

    status = tokens[1]
    fields: dict[str, str] = {}
    for token in tokens[2:]:
        if "=" not in token:
            return _wake_result_empty(
                found=True,
                line=candidate,
                error_code="WAKE_RESULT_MALFORMED",
                message=f"RESULT token has no key=value pair: {token!r}",
            )
        key, value = token.split("=", 1)
        if (
            not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key)
            or not value
            or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
        ):
            return _wake_result_empty(
                found=True,
                line=candidate,
                error_code="WAKE_RESULT_MALFORMED",
                message=f"RESULT token is malformed: {token!r}",
            )
        if key in fields:
            return _wake_result_empty(
                found=True,
                line=candidate,
                error_code="WAKE_RESULT_MALFORMED",
                message=f"RESULT key is duplicated: {key!r}",
            )
        fields[key] = value

    if "action" not in fields or not fields["action"]:
        return _wake_result_empty(
            found=True,
            line=candidate,
            error_code="WAKE_RESULT_MALFORMED",
            message="RESULT line has no action field",
        )
    if "exit" not in fields:
        return _wake_result_empty(
            found=True,
            line=candidate,
            error_code="WAKE_RESULT_MALFORMED",
            message="RESULT line has no exit field",
        )
    if not re.fullmatch(r"[0-9]{1,3}", fields["exit"]):
        return _wake_result_empty(
            found=True,
            line=candidate,
            error_code="WAKE_RESULT_MALFORMED",
            message=f"RESULT exit is not a number: {fields['exit']!r}",
        )
    exit_code = int(fields["exit"])
    if exit_code > 255:
        return _wake_result_empty(
            found=True,
            line=candidate,
            error_code="WAKE_RESULT_MALFORMED",
            message=f"RESULT exit is out of range: {exit_code}",
        )
    if (status == "PASS" and exit_code != 0) or (status == "FAIL" and exit_code == 0):
        return _wake_result_empty(
            found=True,
            line=candidate,
            error_code="WAKE_RESULT_MALFORMED",
            message=f"RESULT {status} disagrees with exit={exit_code}",
        )
    if status == "PASS":
        if "error" in fields:
            return _wake_result_empty(
                found=True,
                line=candidate,
                error_code="WAKE_RESULT_MALFORMED",
                message="RESULT PASS must not contain an error field",
            )
        missing_values = sorted(
            key for key, value in fields.items() if value == "missing"
        )
        if missing_values:
            return _wake_result_empty(
                found=True,
                line=candidate,
                error_code="WAKE_RESULT_MALFORMED",
                message=(
                    "RESULT PASS cannot report missing values: "
                    + ", ".join(missing_values)
                ),
            )
        if fields.get("action") == "skip":
            required = {
                "skip": "pldmgr_alive",
                "pldmgr": "0.6.6",
                "elfldr": "ready",
                "kstuff": "present",
                "shadowmountplus": "present",
                "ftpsrv": "present",
            }
            bad = [
                key for key, expected in required.items()
                if fields.get(key) != expected
            ]
            if bad:
                return _wake_result_empty(
                    found=True,
                    line=candidate,
                    error_code="WAKE_RESULT_MALFORMED",
                    message=(
                        "RESULT PASS action=skip is incomplete, legacy, or "
                        "inconsistent: " + ", ".join(bad)
                    ),
                )

    result: dict[str, Any] = {
        "ok": True,
        "found": True,
        "status": status,
        "action": fields.get("action"),
        "skip": fields.get("skip"),
        "error": fields.get("error"),
        "exit": exit_code,
        "pldmgr": fields.get("pldmgr"),
        "elfldr": fields.get("elfldr"),
        "kstuff": fields.get("kstuff"),
        "shadowmountplus": fields.get("shadowmountplus"),
        "ftpsrv": fields.get("ftpsrv"),
        "fields": fields,
        "line": candidate,
        "error_code": None,
        "message": None,
    }
    return result


def _require_ftp_reachable(console: Any) -> None:
    """Prove FTP is reachable before a mutation. Missing probe file is OK."""
    console.ftp_read(validate_remote_path(PLDMGR_PROBE_PATH), max_bytes=1024)


def _ftp_rename(console: Any, source: str, dest: str) -> None:
    """Rename a verified temporary upload into place; keep dest on failure."""
    source = validate_remote_path(source)
    dest = validate_remote_path(dest)
    ftp = console._ftp_open()
    try:
        try:
            ftp.rename(source, dest)
        except (ftplib.Error, OSError, EOFError) as exc:
            raise ea.ConsoleError(
                "TARGET_REPLACE", f"RNFR/RNTO {source} -> {dest} failed: {exc}"
            ) from None
    finally:
        console._ftp_close(ftp)


def _local_elf_status(path: Path) -> dict[str, Any]:
    out: dict[str, Any] = {
        "path": str(path),
        "sidecar": str(_sidecar_path(path)),
        "present": path.is_file(),
        "valid": False,
    }
    if path.is_file():
        out["size"] = path.stat().st_size
    try:
        info = validate_elf(path)
        out.update({"valid": True, "size": info["size"], "sha256": info["sha256"]})
    except ea.ConsoleError as exc:
        out["error"] = exc.code
    return out


def inspect_wake_state(
    console: Any,
    wake_dir: Path = DEFAULT_WAKE_DIR,
    lines: int = 5,
    processes: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    """Collect read-only target, autoload, process, and log state."""
    wake_dir = Path(wake_dir)
    if processes is None:
        processes = console.processes()
    names = sorted(ea.process_names(processes))
    supervisors = running_supervisor_names(processes)

    local_target_path = wake_dir / TARGET_FILENAME
    local_target = _local_elf_status(local_target_path)
    target_status = _file_hash_status(
        console,
        TARGET_REMOTE_PATH,
        local_target.get("size") if local_target.get("valid") else None,
        local_target.get("sha256") if local_target.get("valid") else None,
    )
    autoload_status = _file_hash_status(
        console, AUTOLOAD_PATH, AUTOLOAD_SIZE, AUTOLOAD_SHA256
    )

    wake_raw, wake_error = _read_optional(console, WAKE_LOG_PATH)
    target_raw, target_log_error = _read_optional(console, WAKE_TARGET_LOG_PATH)
    wake_lines = _tail_text(wake_raw, lines)
    target_log_lines = _tail_text(target_raw, lines)
    wake_result = parse_wake_result(wake_raw)
    if wake_error and not wake_result.get("ok"):
        wake_result = dict(wake_result)
        wake_result["log_error"] = wake_error

    error_codes = []
    for item in (target_status, autoload_status):
        if item.get("error"):
            error_codes.append(str(item["error"]))
    if wake_error:
        error_codes.append(wake_error)
    if target_log_error:
        error_codes.append(target_log_error)
    # FTP_TOO_LARGE means the server answered, so it proves reachability. It
    # must not turn ftp_reachable false like FTP_UNAVAILABLE or a connect error.
    ftp_reachable = not any(
        code.startswith("FTP_") and code != "FTP_TOO_LARGE"
        for code in error_codes
    )

    return {
        "process_names": names,
        "supervisor_processes": supervisors,
        "ftp_reachable": ftp_reachable,
        "target": target_status,
        "autoload": autoload_status,
        "autoload_ok": bool(autoload_status.get("matches")),
        "target_ok": bool(target_status.get("matches")),
        "wake_result": wake_result,
        "wake_result_ok": bool(wake_result.get("ok")),
        "wake_result_status": wake_result.get("status"),
        "logs": {
            "wake_log": {
                "path": WAKE_LOG_PATH,
                "tail": wake_lines,
                "error": wake_error,
            },
            "target_log": {
                "path": WAKE_TARGET_LOG_PATH,
                "tail": target_log_lines,
                "error": target_log_error,
            },
        },
        "log_errors": {
            "wake_log": wake_error,
            "target_log": target_log_error,
        },
        "local_binaries": {
            "target": local_target,
            "supervisor": _local_elf_status(wake_dir / DEFAULT_FILENAME),
            "supervisor_test": _local_elf_status(wake_dir / DEFAULT_TEST_FILENAME),
        },
    }


def gather_status(
    console: Any,
    wake_dir: Path = DEFAULT_WAKE_DIR,
    lines: int = 5,
) -> dict[str, Any]:
    if not (1 <= lines <= MAX_LOG_LINES):
        raise ea.ConsoleError(
            "BAD_LINES", f"--lines must be between 1 and {MAX_LOG_LINES}"
        )
    version = console.version()
    state = inspect_wake_state(console, wake_dir=wake_dir, lines=lines)
    return {
        "ok": True,
        "command": "status",
        "host": console.host,
        "pldmgr_version": version,
        "pldmgr_version_ok": version == PLDMGR_VERSION,
        **state,
    }


def verify_slot(
    console: Any,
    item: dict[str, Any],
    expected_sha256: str,
    expected_size: int,
) -> dict[str, Any]:
    slot = str(item.get("slot", ""))
    path = str(item.get("path", ""))
    filename = str(item.get("filename", ""))
    try:
        path = validate_remote_path(path, SLOT_PATH_PREFIX)
    except ea.ConsoleError:
        raise ea.ConsoleError(
            "BAD_SLOT_PATH", f"unexpected wake slot path: {path!r}"
        ) from None
    try:
        digest, size = console.ftp_hash(path, max_bytes=MAX_ELF_BYTES)
    except ea.ConsoleError as exc:
        if exc.code == "REMOTE_FILE_MISSING":
            raise ea.ConsoleError(
                "WAKE_SLOT_MISMATCH", f"{slot}: remote wake ELF missing"
            ) from None
        raise
    if size != expected_size:
        raise ea.ConsoleError(
            "WAKE_SLOT_SIZE_MISMATCH",
            f"remote wake ELF {slot} is {size} bytes; expected {expected_size}",
        )
    if digest != expected_sha256:
        raise ea.ConsoleError(
            "WAKE_SLOT_HASH_MISMATCH",
            f"remote wake ELF {slot} SHA-256 is {digest}; expected {expected_sha256}",
        )
    return {
        "slot": slot,
        "filename": filename,
        "path": path,
        "size": size,
        "sha256": digest,
    }


def find_verified_slot(
    console: Any,
    filename: str,
    expected_sha256: str,
    expected_size: int,
    slot_hint: Optional[str] = None,
) -> Optional[dict[str, Any]]:
    items = console.slots()
    if slot_hint:
        candidates = [
            item for item in items if str(item.get("slot", "")) == str(slot_hint)
        ]
    else:
        candidates = [
            item for item in items if str(item.get("filename", "")) == filename
        ]
    if not candidates:
        return None

    matches: list[dict[str, Any]] = []
    for item in candidates:
        try:
            matches.append(
                verify_slot(console, item, expected_sha256, expected_size)
            )
        except ea.ConsoleError as exc:
            if exc.code not in {
                "BAD_SLOT_PATH",
                "WAKE_SLOT_MISMATCH",
                "WAKE_SLOT_SIZE_MISMATCH",
                "WAKE_SLOT_HASH_MISMATCH",
            }:
                raise
    if len(matches) > 1:
        slots = ", ".join(str(match["slot"]) for match in matches)
        raise ea.ConsoleError(
            "MULTIPLE_WAKE_SLOTS",
            f"multiple verified wake slots: {slots}; pass --slot",
        )
    return matches[0] if matches else None


def upload_wake_elf(
    console: Any,
    asset: dict[str, Any],
    filename: str,
) -> dict[str, Any]:
    """Upload a verified wake ELF to pldmgr; reuse a verified existing slot."""
    filename = validate_filename(filename)
    existing = find_verified_slot(
        console, filename, asset["sha256"], asset["size"]
    )
    if existing:
        return {
            "ok": True,
            "filename": filename,
            "slot": existing["slot"],
            "path": existing["path"],
            "size": existing["size"],
            "sha256": existing["sha256"],
            "uploaded": False,
            "already_staged": True,
            "remote_verified": True,
        }

    query = urllib.parse.urlencode({"filename": filename, "mode": "keep_both"})
    reply = console.post_bytes(
        "/manage:upload?" + query, asset["data"], "application/octet-stream"
    )
    if reply.strip() != "OK":
        raise ea.ConsoleError(
            "UPLOAD_FAILED", f"/manage:upload reply: {reply[:200]!r}"
        )
    verified = find_verified_slot(
        console, filename, asset["sha256"], asset["size"]
    )
    if not verified:
        raise ea.ConsoleError(
            "UPLOAD_VERIFY",
            "upload returned OK but no slot with the verified wake ELF hash was found",
        )
    return {
        "ok": True,
        "filename": filename,
        "slot": verified["slot"],
        "path": verified["path"],
        "size": verified["size"],
        "sha256": verified["sha256"],
        "uploaded": True,
        "already_staged": False,
        "remote_verified": True,
    }


def load_slot(console: Any, slot: str) -> str:
    encoded = urllib.parse.quote(str(slot), safe="/@._-")
    reply = console.post_bytes(f"/loadpayload:{encoded}", b"")
    if reply.strip() != "OK":
        raise ea.ConsoleError(
            "LOADPAYLOAD_FAILED", f"/loadpayload reply: {reply[:200]!r}"
        )
    return reply.strip()


def stage_target(console: Any, asset: dict[str, Any]) -> dict[str, Any]:
    """Atomically stage the marker target at the fixed test path."""
    existing = _file_hash_status(
        console, TARGET_REMOTE_PATH, asset["size"], asset["sha256"]
    )
    if existing.get("matches"):
        return {
            "ok": True,
            "path": TARGET_REMOTE_PATH,
            "size": asset["size"],
            "sha256": asset["sha256"],
            "uploaded": False,
            "already_present": True,
            "verified": True,
        }

    temp = TARGET_REMOTE_PATH + ".upload.tmp"
    renamed = False
    try:
        console.ftp_store(temp, asset["data"])
        staged = _file_hash_status(console, temp, asset["size"], asset["sha256"])
        if not staged.get("present"):
            raise ea.ConsoleError(
                "TARGET_VERIFY", f"{temp} is missing after upload"
            )
        if not staged.get("matches"):
            raise ea.ConsoleError(
                "TARGET_VERIFY",
                f"{temp} read-back mismatch: size={staged.get('size')} "
                f"sha256={staged.get('sha256')}",
            )
        _ftp_rename(console, temp, TARGET_REMOTE_PATH)
        renamed = True
        after = _file_hash_status(
            console, TARGET_REMOTE_PATH, asset["size"], asset["sha256"]
        )
        if not after.get("matches"):
            raise ea.ConsoleError(
                "TARGET_VERIFY",
                f"{TARGET_REMOTE_PATH} read-back mismatch after replace: "
                f"size={after.get('size')} sha256={after.get('sha256')}",
            )
    except Exception:
        if not renamed:
            try:
                console.ftp_delete(temp)
            except Exception:
                pass
        raise
    return {
        "ok": True,
        "path": TARGET_REMOTE_PATH,
        "size": asset["size"],
        "sha256": asset["sha256"],
        "uploaded": True,
        "already_present": False,
        "verified": True,
    }


def _require_no_supervisor_running(console: Any) -> None:
    running = running_supervisor_names(console.processes())
    if running:
        raise ea.ConsoleError(
            "SUPERVISOR_RUNNING",
            "wake supervisor is already running ("
            + ", ".join(running)
            + "); wait for it to exit or power-cycle before loading another",
        )


def _preflight(console: Any, load: bool = False) -> None:
    console.require_version()
    ea.require_no_game(console)
    if load:
        _require_no_supervisor_running(console)
    _require_ftp_reachable(console)


def _select_slot(
    console: Any,
    filename: str,
    asset: dict[str, Any],
    slot_hint: Optional[str],
) -> Optional[dict[str, Any]]:
    if not slot_hint:
        return None
    verified = find_verified_slot(
        console,
        filename,
        asset["sha256"],
        asset["size"],
        slot_hint=slot_hint,
    )
    if not verified:
        raise ea.ConsoleError(
            "WAKE_SLOT_MISSING",
            f"wake slot {slot_hint!r} was not found or is not verified",
        )
    return verified


def stage_test(
    console: Any,
    wake_dir: Path = DEFAULT_WAKE_DIR,
    load: bool = False,
    slot_hint: Optional[str] = None,
) -> dict[str, Any]:
    wake_dir = Path(wake_dir)
    target_asset = validate_elf(wake_dir / TARGET_FILENAME)
    supervisor_asset = validate_elf(wake_dir / DEFAULT_TEST_FILENAME)
    _preflight(console, load=load)

    target_result = stage_target(console, target_asset)
    slot = _select_slot(
        console, DEFAULT_TEST_FILENAME, supervisor_asset, slot_hint
    )
    if slot:
        upload_result = {
            "ok": True,
            "filename": DEFAULT_TEST_FILENAME,
            "slot": slot["slot"],
            "path": slot["path"],
            "size": slot["size"],
            "sha256": slot["sha256"],
            "uploaded": False,
            "already_staged": True,
            "remote_verified": True,
        }
    else:
        upload_result = upload_wake_elf(
            console, supervisor_asset, DEFAULT_TEST_FILENAME
        )
    loaded = False
    loaded_slot = None
    if load:
        loaded_slot = upload_result["slot"]
        load_slot(console, loaded_slot)
        loaded = True
    return {
        "ok": True,
        "command": "stage-test",
        "host": console.host,
        "target": target_result,
        "supervisor": {
            "filename": upload_result["filename"],
            "slot": upload_result["slot"],
            "path": upload_result["path"],
            "size": upload_result["size"],
            "sha256": upload_result["sha256"],
            "uploaded": upload_result["uploaded"],
            "already_staged": upload_result["already_staged"],
            "remote_verified": upload_result["remote_verified"],
        },
        "loaded": loaded,
        "loaded_slot": loaded_slot,
    }


def _require_autoload_ready(console: Any) -> dict[str, Any]:
    status = _file_hash_status(console, AUTOLOAD_PATH, AUTOLOAD_SIZE, AUTOLOAD_SHA256)
    if status.get("error"):
        raise ea.ConsoleError(str(status["error"]), f"cannot check {AUTOLOAD_PATH}")
    if not status.get("present"):
        raise ea.ConsoleError(
            "AUTOLOAD_MISSING",
            f"{AUTOLOAD_PATH} is missing; install the tile or stage the autoloader first",
        )
    if not status.get("matches"):
        raise ea.ConsoleError(
            "AUTOLOAD_MISMATCH",
            f"{AUTOLOAD_PATH} has size={status.get('size')} sha256={status.get('sha256')}; "
            f"expected {AUTOLOAD_SIZE} / {AUTOLOAD_SHA256}",
        )
    return status


def stage_supervisor(
    console: Any,
    wake_dir: Path = DEFAULT_WAKE_DIR,
    load: bool = False,
    slot_hint: Optional[str] = None,
) -> dict[str, Any]:
    wake_dir = Path(wake_dir)
    asset = validate_elf(wake_dir / DEFAULT_FILENAME)
    _preflight(console, load=load)
    autoload_status = _require_autoload_ready(console)

    slot = _select_slot(console, DEFAULT_FILENAME, asset, slot_hint)
    if slot:
        upload_result = {
            "ok": True,
            "filename": DEFAULT_FILENAME,
            "slot": slot["slot"],
            "path": slot["path"],
            "size": slot["size"],
            "sha256": slot["sha256"],
            "uploaded": False,
            "already_staged": True,
            "remote_verified": True,
        }
    else:
        upload_result = upload_wake_elf(console, asset, DEFAULT_FILENAME)
    loaded = False
    loaded_slot = None
    if load:
        loaded_slot = upload_result["slot"]
        load_slot(console, loaded_slot)
        loaded = True
    return {
        "ok": True,
        "command": "stage-supervisor",
        "host": console.host,
        "autoload": autoload_status,
        "supervisor": {
            "filename": upload_result["filename"],
            "slot": upload_result["slot"],
            "path": upload_result["path"],
            "size": upload_result["size"],
            "sha256": upload_result["sha256"],
            "uploaded": upload_result["uploaded"],
            "already_staged": upload_result["already_staged"],
            "remote_verified": upload_result["remote_verified"],
        },
        "loaded": loaded,
        "loaded_slot": loaded_slot,
    }


def read_logs(console: Any, lines: int = 20) -> dict[str, Any]:
    if not (1 <= lines <= MAX_LOG_LINES):
        raise ea.ConsoleError(
            "BAD_LINES", f"--lines must be between 1 and {MAX_LOG_LINES}"
        )
    wake_raw, wake_error = _read_optional(console, WAKE_LOG_PATH)
    target_raw, target_error = _read_optional(console, WAKE_TARGET_LOG_PATH)
    if wake_error:
        raise ea.ConsoleError(wake_error, f"cannot read {WAKE_LOG_PATH}")
    if target_error:
        raise ea.ConsoleError(target_error, f"cannot read {WAKE_TARGET_LOG_PATH}")
    return {
        "ok": True,
        "command": "logs",
        "host": console.host,
        "wake_log": {
            "path": WAKE_LOG_PATH,
            "present": wake_raw is not None,
            "lines": _tail_text(wake_raw, lines),
        },
        "target_log": {
            "path": WAKE_TARGET_LOG_PATH,
            "present": target_raw is not None,
            "lines": _tail_text(target_raw, lines),
        },
    }


def _print_status_text(result: dict[str, Any]) -> None:
    print(f"Console: {result['host']}")
    print(
        f"pldmgr: {result['pldmgr_version']} "
        f"({'ok' if result['pldmgr_version_ok'] else 'unexpected; need ' + PLDMGR_VERSION})"
    )
    print("Processes: " + ", ".join(result["process_names"]))
    supervisors = result["supervisor_processes"]
    print("Wake supervisors running: " + (", ".join(supervisors) if supervisors else "none"))
    print(f"FTP reachable: {'yes' if result['ftp_reachable'] else 'no'}")
    target = result["target"]
    target_state = "OK" if target.get("matches") else (
        "WRONG" if target.get("present") else (target.get("error") or "missing")
    )
    print(f"Test target {TARGET_REMOTE_PATH}: {target_state}")
    autoload = result["autoload"]
    autoload_state = "OK" if autoload.get("matches") else (
        "WRONG" if autoload.get("present") else (autoload.get("error") or "missing")
    )
    print(f"Autoload {AUTOLOAD_PATH}: {autoload_state}")
    wake_result = result.get("wake_result") or {}
    if wake_result.get("ok"):
        print(
            f"Wake result: {wake_result['status']} action={wake_result.get('action')} "
            f"exit={wake_result.get('exit')}"
        )
    else:
        detail = wake_result.get("error_code") or "missing"
        print(f"Wake result: {detail} (not PASS)")
    for key, title in (("wake_log", "wake log"), ("target_log", "target log")):
        log = result["logs"][key]
        print(f"--- {title}: {log['path']} ---")
        if log["tail"]:
            for line in log["tail"]:
                print(line)
        else:
            print("(empty or missing)")
    for name in ("target", "supervisor", "supervisor_test"):
        local = result["local_binaries"][name]
        print(
            f"Local {name}: {local['path']} present={'yes' if local['present'] else 'no'} "
            f"valid={'yes' if local['valid'] else 'no'}"
            + (f" error={local['error']}" if local.get("error") else "")
        )


def cmd_status(console: Any, args: argparse.Namespace) -> int:
    result = gather_status(console, args.wake_dir, args.lines)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        _print_status_text(result)
    if getattr(args, "require_pass", False):
        wake_result = result.get("wake_result") or {}
        if not wake_result.get("ok") or wake_result.get("status") != "PASS":
            code = wake_result.get("error_code") or "WAKE_RESULT_NOT_PASS"
            message = wake_result.get("message") or (
                f"latest wake result is {wake_result.get('status')!r}"
            )
            print(f"ERROR: WAKE_RESULT_NOT_PASS: {code}: {message}", file=sys.stderr)
            return 1
    return 0


def cmd_stage_test(console: Any, args: argparse.Namespace) -> int:
    result = stage_test(
        console, args.wake_dir, load=args.load, slot_hint=args.slot
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def cmd_stage_supervisor(console: Any, args: argparse.Namespace) -> int:
    result = stage_supervisor(
        console, args.wake_dir, load=args.load, slot_hint=args.slot
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def cmd_logs(console: Any, args: argparse.Namespace) -> int:
    result = read_logs(console, args.lines)
    for key, title in (("wake_log", "wake log"), ("target_log", "target log")):
        log = result[key]
        print(f"== {title}: {log['path']} ==")
        if log["present"]:
            if log["lines"]:
                for line in log["lines"]:
                    print(line)
        else:
            print("(missing)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Stage and load the PS5 14.42 Rest Mode wake supervisor via pldmgr.",
    )
    parser.add_argument("--host", default=ea.DEFAULT_HOST, help=f"console IPv4 (default {ea.DEFAULT_HOST})")
    parser.add_argument(
        "--pldmgr-port", type=int, default=ea.DEFAULT_PLDMGR_PORT,
        help=f"pldmgr HTTP port (default {ea.DEFAULT_PLDMGR_PORT})",
    )
    parser.add_argument(
        "--ftp-port", type=int, default=ea.DEFAULT_FTP_PORT,
        help=f"FTP port (default {ea.DEFAULT_FTP_PORT})",
    )
    parser.add_argument(
        "--io-timeout", type=float, default=DEFAULT_TIMEOUT,
        help=f"HTTP/FTP timeout in seconds (default {DEFAULT_TIMEOUT:g})",
    )
    parser.add_argument(
        "--wake-dir", type=Path, default=DEFAULT_WAKE_DIR,
        help=f"directory with wake ELFs and .sha256 sidecars (default {DEFAULT_WAKE_DIR})",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    status = sub.add_parser("status", help="read-only wake logs, target, and autoload state")
    status.add_argument("--json", action="store_true", help="print JSON instead of text")
    status.add_argument(
        "--lines", type=int, default=5,
        help="log tail lines shown in status (default 5)",
    )
    status.add_argument(
        "--require-pass", action="store_true",
        help="exit nonzero unless the latest wake RESULT is PASS",
    )
    status.set_defaults(func=cmd_status)

    stage_test = sub.add_parser(
        "stage-test", help="stage the marker target and upload the test supervisor"
    )
    stage_test.add_argument("--load", action="store_true", help="load the verified slot after upload")
    stage_test.add_argument("--slot", default=None, help="use a specific verified supervisor slot")
    stage_test.set_defaults(func=cmd_stage_test)

    stage_sup = sub.add_parser(
        "stage-supervisor", help="upload the production supervisor after autoload checks"
    )
    stage_sup.add_argument("--load", action="store_true", help="load the verified slot after upload")
    stage_sup.add_argument("--slot", default=None, help="use a specific verified supervisor slot")
    stage_sup.set_defaults(func=cmd_stage_supervisor)

    logs = sub.add_parser("logs", help="print the last lines of the wake logs over FTP")
    logs.add_argument(
        "--lines", type=int, default=20,
        help=f"number of lines to print (1..{MAX_LOG_LINES}, default 20)",
    )
    logs.set_defaults(func=cmd_logs)
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not (1 <= args.pldmgr_port <= 65535) or not (1 <= args.ftp_port <= 65535):
        parser.error("port out of range")
    if not (0 < args.io_timeout <= 120):
        parser.error("--io-timeout must be between 0 and 120 seconds")
    console = ea.Console(args.host, args.pldmgr_port, args.ftp_port, args.io_timeout)
    try:
        return args.func(console, args)
    except ea.ConsoleError as exc:
        print(f"ERROR: {exc.code}: {exc.message}", file=sys.stderr)
        return exc.exit_code
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
