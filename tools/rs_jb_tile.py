#!/usr/bin/env python3.11
"""Host-side installer tool for the RS 14.42 offline homescreen tile.

This tool is host-only. It talks to Payload Manager HTTP (:8084) and the
console FTP server (:2121) when the operator runs it. It never touches kernel
memory and never launches a game.

It uploads the rebuilt `rs-elnino-autoloader.elf` into pldmgr, loads it,
waits for the installer to cache the wrapper page, install the ELNA00001 tile,
and write the embedded pinned autoloader to both:

  /data/elnino_autoloader/autoload.elf   (upstream-compatible path)
  /data/rs/payloads/autoload.elf         (our wrapper default path)

The local installer is checked against the pinned final build size/SHA-256
AND the SHA-256 sidecar written by the build script
(`rs-elnino-autoloader.elf.sha256`). No approval file is used. After `/install`
succeeds, the installer writes `/data/rs/payloads/tile-version` with exact
bytes `1.0.7-rs1\n`; the host tool deletes it before loading and requires it
after the installer exits.

Commands:
  status    read-only tile, autoloader, and app state report
  upload    upload and verify the installer in a pldmgr slot
  install   load an uploaded verified slot and wait for installed state
  setup     upload, then install (one-command operator path)
"""

from __future__ import annotations

import argparse
import ftplib
import json
import math
import re
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Optional

import elnino_autostart as ea

AUTOLOAD_SIZE = 2961104
AUTOLOAD_SHA256 = "33a76cb08647876d16524e0bae8253b90e507b45f159bb41dd7e894885851529"
AUTOLOAD_PATHS = (
    "/data/elnino_autoloader/autoload.elf",
    "/data/rs/payloads/autoload.elf",
)
TILE_VERSION = "1.0.7-rs1"
TILE_MARKER_BYTES = b"1.0.7-rs1\n"
TILE_MARKER_PATH = "/data/rs/payloads/tile-version"
INSTALLER_SIZE = 2770176
INSTALLER_SHA256 = "ae184e9d9928980c1aee5d2256d381ec603e46469609ead5b258cb1c9fbe21c1"

PLDMGR_VERSION = ea.PLDMGR_VERSION
APP_PARAM_PATH = ea.APP_PARAM_PATH
APP_ICON_PATH = ea.APP_ICON_PATH
EXPECTED_APP_TITLE = ea.EXPECTED_APP_TITLE
EXPECTED_APP_DEEPLINK = ea.EXPECTED_APP_DEEPLINK
INSTALLER_PROCESS = "elna.elf"

DEFAULT_FILENAME = "rs-elnino-autoloader.elf"
DEFAULT_INSTALLER = (
    ea.PROJECT_RETAIL_STACK
    / "build"
    / "jailbreak-1442"
    / "autoloader"
    / "rs-elnino-autoloader.elf"
)
DEFAULT_TIMEOUT = 8.0
DEFAULT_INSTALL_TIMEOUT = 180.0
DEFAULT_POLL_INTERVAL = 1.0
MAX_INSTALLER_BYTES = 16 * 1024 * 1024
SLOT_PATH_PREFIX = "/data/pldmgr/payloads/"


def validate_filename(filename: str) -> str:
    name = str(filename or "")
    if (
        not name
        or name.startswith(".")
        or ".." in name
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name)
    ):
        raise ea.ConsoleError(
            "BAD_FILENAME",
            "installer filename must be a safe basename without spaces: "
            f"{filename!r}",
        )
    return name


def _sidecar_path(path: Path) -> Path:
    return path.with_name(path.name + ".sha256")


def validate_installer(
    installer_path: Path,
    sidecar_path: Optional[Path] = None,
    expected_size: Optional[int] = None,
    expected_sha256: Optional[str] = None,
) -> dict[str, Any]:
    """Validate the local installer ELF against its pin and SHA-256 sidecar."""
    path = Path(installer_path)
    if not path.is_file():
        raise ea.ConsoleError("INSTALLER_MISSING", f"installer asset not found: {path}")

    want_size = INSTALLER_SIZE if expected_size is None else int(expected_size)
    want_sha = (
        INSTALLER_SHA256 if expected_sha256 is None else str(expected_sha256).lower()
    )
    if not re.fullmatch(r"[0-9a-f]{64}", want_sha):
        raise ea.ConsoleError("PINNED_SHA_INVALID", f"invalid pinned SHA-256: {want_sha!r}")

    sidecar = Path(sidecar_path) if sidecar_path else _sidecar_path(path)
    if not sidecar.is_file():
        raise ea.ConsoleError(
            "SIDECAR_MISSING",
            f"installer SHA-256 sidecar not found: {sidecar}",
        )
    try:
        lines = sidecar.read_text(encoding="utf-8").strip().splitlines()
    except OSError as exc:
        raise ea.ConsoleError("SIDECAR_INVALID", f"cannot read {sidecar}: {exc}") from None
    if not lines:
        raise ea.ConsoleError("SIDECAR_INVALID", f"{sidecar} is empty")
    parts = lines[0].split()
    if len(parts) < 1:
        raise ea.ConsoleError("SIDECAR_INVALID", f"{sidecar} has no hash")
    sidecar_sha = parts[0].lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sidecar_sha):
        raise ea.ConsoleError("SIDECAR_INVALID", f"{sidecar} has an invalid SHA-256 token")
    if len(parts) >= 2:
        recorded_name = parts[1].lstrip("*")
        if Path(recorded_name).name != path.name:
            raise ea.ConsoleError(
                "SIDECAR_INVALID",
                f"{sidecar} names {recorded_name!r}; expected {path.name!r}",
            )
    if sidecar_sha != want_sha:
        raise ea.ConsoleError(
            "SIDECAR_PIN_MISMATCH",
            f"{sidecar} SHA-256 is {sidecar_sha}; pinned value is {want_sha}",
        )

    data = path.read_bytes()
    if not data:
        raise ea.ConsoleError("INSTALLER_SIZE_MISMATCH", f"{path} is empty")
    if len(data) > MAX_INSTALLER_BYTES:
        raise ea.ConsoleError(
            "INSTALLER_SIZE_MISMATCH",
            f"{path} is {len(data)} bytes; cap is {MAX_INSTALLER_BYTES}",
        )
    if len(data) != want_size:
        raise ea.ConsoleError(
            "INSTALLER_SIZE_MISMATCH",
            f"{path} is {len(data)} bytes; pinned size is {want_size}",
        )
    if data[:4] != b"\x7fELF":
        raise ea.ConsoleError("INSTALLER_NOT_ELF", f"{path} is not an ELF file")
    digest = ea.sha256_bytes(data)
    if digest != want_sha:
        raise ea.ConsoleError(
            "INSTALLER_PIN_MISMATCH",
            f"{path} SHA-256 is {digest}; pinned value is {want_sha}",
        )
    if digest != sidecar_sha:
        raise ea.ConsoleError(
            "SIDECAR_HASH_MISMATCH",
            f"{path} SHA-256 is {digest}; sidecar says {sidecar_sha}",
        )
    return {
        "path": str(path),
        "sidecar": str(sidecar),
        "size": len(data),
        "sha256": digest,
        "data": data,
    }


def _file_hash_status(console: Any, path: str) -> dict[str, Any]:
    path = ea.validate_remote_path(path, code="BAD_REMOTE_PATH", label="autoload path")
    try:
        digest, size = console.ftp_hash(path, max_bytes=MAX_INSTALLER_BYTES)
    except ea.ConsoleError as exc:
        if exc.code == "REMOTE_FILE_MISSING":
            return {"path": path, "present": False, "size": 0, "sha256": "", "matches": False}
        return {
            "path": path,
            "present": False,
            "size": 0,
            "sha256": "",
            "matches": False,
            "error": exc.code,
        }
    return {
        "path": path,
        "present": True,
        "size": size,
        "sha256": digest,
        "matches": size == AUTOLOAD_SIZE and digest == AUTOLOAD_SHA256,
    }


def _ftp_read_optional(
    console: Any, path: str, max_bytes: int
) -> tuple[Optional[bytes], Optional[str]]:
    path = ea.validate_remote_path(path, code="BAD_REMOTE_PATH", label="tile FTP path")
    try:
        return console.ftp_read(path, max_bytes=max_bytes), None
    except ea.ConsoleError as exc:
        if exc.code == "REMOTE_FILE_MISSING":
            return None, None
        return None, exc.code


def _marker_status(console: Any) -> dict[str, Any]:
    raw, error = _ftp_read_optional(console, TILE_MARKER_PATH, 256)
    out: dict[str, Any] = {
        "path": TILE_MARKER_PATH,
        "present": raw is not None,
        "matches": raw == TILE_MARKER_BYTES,
        "size": len(raw) if raw is not None else 0,
        "text": raw.decode("utf-8", "replace") if raw is not None else "",
    }
    if error:
        out["error"] = error
    return out


def _ftp_delete_optional(console: Any, path: str) -> None:
    """Delete a file if present; ignore only a missing-file error."""
    path = ea.validate_remote_path(path, code="BAD_REMOTE_PATH", label="tile FTP path")
    if hasattr(console, "ftp_delete"):
        console.ftp_delete(path)
    else:
        ftp = console._ftp_open()
        try:
            try:
                ftp.delete(path)
            except ftplib.error_perm as exc:
                if not str(exc).startswith("550"):
                    raise ea.ConsoleError("FTP_ERROR", f"DELE {path}: {exc}") from None
        finally:
            console._ftp_close(ftp)


def _inspect_tile_poll_state(console: Any) -> dict[str, Any]:
    """Cheap install poll: process list plus the small 256-byte tile marker."""
    processes = console.processes()
    marker_info = _marker_status(console)
    names = ea.process_names(processes)
    return {
        "process_names": sorted(names),
        "installer_running": INSTALLER_PROCESS in names,
        "tile_marker": marker_info,
        "marker_ok": marker_info["matches"],
    }


def inspect_tile_state(console: Any, processes: Optional[list[dict[str, Any]]] = None) -> dict[str, Any]:
    """Read the autoloader, app metadata, and installer-process state."""
    if processes is None:
        processes = console.processes()

    autoload = {path: _file_hash_status(console, path) for path in AUTOLOAD_PATHS}
    autoload_ok = all(info["matches"] for info in autoload.values())
    autoload_present = any(info["present"] for info in autoload.values())

    param_raw, param_error = _ftp_read_optional(console, APP_PARAM_PATH, 64 * 1024)
    param = ea.parse_param(param_raw)
    param_ok = ea.param_is_v107(param)
    param_info: dict[str, Any] = {
        "present": param_raw is not None,
        "title": ea.param_title(param),
        "deeplink": param.get("deeplinkUri") if isinstance(param, dict) else None,
        "param_ok": param_ok,
    }
    if param_error:
        param_info["error"] = param_error

    icon_raw, icon_error = _ftp_read_optional(console, APP_ICON_PATH, 4 * 1024 * 1024)
    icon_present = bool(icon_raw)
    icon_info: dict[str, Any] = {
        "present": icon_present,
        "size": len(icon_raw) if icon_raw is not None else 0,
    }
    if icon_error:
        icon_info["error"] = icon_error

    marker_info = _marker_status(console)
    marker_ok = marker_info["matches"]

    names = ea.process_names(processes)
    installer_running = INSTALLER_PROCESS in names
    errors = [info.get("error") for info in autoload.values() if info.get("error")]
    if param_error:
        errors.append(param_error)
    if icon_error:
        errors.append(icon_error)
    if marker_info.get("error"):
        errors.append(marker_info["error"])
    ftp_reachable = not any(
        str(code).startswith("FTP_") and str(code) != "FTP_TOO_LARGE"
        for code in errors
    )

    files_ok = autoload_ok and param_ok and icon_present
    installed_ok = files_ok and marker_ok and not installer_running
    return {
        "process_names": sorted(names),
        "installer_running": installer_running,
        "ftp_reachable": ftp_reachable,
        "autoload": autoload,
        "autoload_present": autoload_present,
        "autoload_ok": autoload_ok,
        "tile_marker": marker_info,
        "marker_ok": marker_ok,
        "param": param_info,
        "icon": icon_info,
        "app_ok": param_ok and icon_present,
        "files_ok": files_ok,
        "installed_ok": installed_ok,
    }


def _require_ftp_reachable(console: Any) -> None:
    """Fail before a mutation if the console FTP server cannot be reached."""
    console.ftp_read("/data/pldmgr/pldmgr_config.txt", max_bytes=1024)


def verify_slot(
    console: Any,
    item: dict[str, Any],
    expected_sha256: str,
    expected_size: int,
) -> dict[str, Any]:
    slot = str(item.get("slot", ""))
    path = str(item.get("path", ""))
    filename = str(item.get("filename", ""))
    ea.validate_remote_path(
        path,
        prefix=SLOT_PATH_PREFIX,
        code="BAD_SLOT_PATH",
        label="tile installer slot path",
    )
    try:
        digest, size = console.ftp_hash(path, max_bytes=MAX_INSTALLER_BYTES)
    except ea.ConsoleError as exc:
        if exc.code == "REMOTE_FILE_MISSING":
            raise ea.ConsoleError("TILE_SLOT_MISMATCH", f"{slot}: remote installer missing") from None
        raise
    if size != expected_size:
        raise ea.ConsoleError(
            "TILE_SLOT_SIZE_MISMATCH",
            f"remote installer {slot} is {size} bytes; expected {expected_size}",
        )
    if digest != expected_sha256:
        raise ea.ConsoleError(
            "TILE_SLOT_HASH_MISMATCH",
            f"remote installer {slot} SHA-256 is {digest}; expected {expected_sha256}",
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
        candidates = [item for item in items if str(item.get("slot", "")) == str(slot_hint)]
    else:
        candidates = [item for item in items if str(item.get("filename", "")) == filename]
    if not candidates:
        return None

    matches: list[dict[str, Any]] = []
    errors: list[str] = []
    mismatch_codes = {
        "BAD_SLOT_PATH",
        "TILE_SLOT_MISMATCH",
        "TILE_SLOT_SIZE_MISMATCH",
        "TILE_SLOT_HASH_MISMATCH",
    }
    for item in candidates:
        try:
            matches.append(verify_slot(console, item, expected_sha256, expected_size))
        except ea.ConsoleError as exc:
            if exc.code not in mismatch_codes:
                raise
            errors.append(f"{item.get('slot')}: {exc.message}")
    if len(matches) > 1:
        slots = ", ".join(str(match["slot"]) for match in matches)
        raise ea.ConsoleError(
            "MULTIPLE_TILE_SLOTS",
            f"multiple verified tile installer slots: {slots}; pass --slot",
        )
    if matches:
        return matches[0]
    if errors:
        raise ea.ConsoleError("TILE_SLOT_MISMATCH", "; ".join(errors))
    return None


def _slot_status_list(
    console: Any,
    filename: str,
    local_info: Optional[dict[str, Any]],
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in console.slots():
        if str(item.get("filename", "")) != filename:
            continue
        slot = str(item.get("slot", ""))
        path = str(item.get("path", ""))
        entry: dict[str, Any] = {
            "slot": slot,
            "filename": str(item.get("filename", "")),
            "path": path,
            "under_payloads": False,
        }
        try:
            ea.validate_remote_path(
                path,
                prefix=SLOT_PATH_PREFIX,
                code="BAD_SLOT_PATH",
                label="tile installer slot path",
            )
            entry["under_payloads"] = True
            digest, size = console.ftp_hash(path, max_bytes=MAX_INSTALLER_BYTES)
            entry.update({"size": size, "sha256": digest})
            if local_info and local_info.get("valid"):
                entry["matches_local"] = bool(
                    size == local_info.get("size")
                    and digest == local_info.get("sha256")
                )
        except ea.ConsoleError as exc:
            entry["error"] = exc.code
        out.append(entry)
    return out


def local_installer_status(installer_path: Path = DEFAULT_INSTALLER) -> dict[str, Any]:
    path = Path(installer_path)
    out: dict[str, Any] = {
        "path": str(path),
        "present": path.is_file(),
        "sidecar": str(_sidecar_path(path)),
        "valid": False,
    }
    if path.is_file():
        out["size"] = path.stat().st_size
    try:
        info = validate_installer(path)
        out.update({"valid": True, "size": info["size"], "sha256": info["sha256"]})
    except ea.ConsoleError as exc:
        out["error"] = exc.code
    return out


def gather_status(
    console: Any,
    installer_path: Path = DEFAULT_INSTALLER,
    filename: str = DEFAULT_FILENAME,
) -> dict[str, Any]:
    """Collect read-only pldmgr, tile slot, autoload, and app state."""
    filename = validate_filename(filename)
    version = console.version()
    processes = console.processes()
    state = inspect_tile_state(console, processes)
    local_info = local_installer_status(installer_path)
    return {
        "ok": True,
        "command": "status",
        "host": console.host,
        "pldmgr_version": version,
        "pldmgr_version_ok": version == PLDMGR_VERSION,
        "process_names": state["process_names"],
        "installer_running": state["installer_running"],
        "ftp_reachable": state["ftp_reachable"],
        "tile_filename": filename,
        "tile_slots": _slot_status_list(console, filename, local_info),
        "autoload": state["autoload"],
        "autoload_ok": state["autoload_ok"],
        "tile_marker": state["tile_marker"],
        "marker_ok": state["marker_ok"],
        "param": state["param"],
        "icon": state["icon"],
        "app_ok": state["app_ok"],
        "installed_ok": state["installed_ok"],
        "local_installer": local_info,
    }


def upload_installer(
    console: Any,
    installer_path: Path = DEFAULT_INSTALLER,
    filename: str = DEFAULT_FILENAME,
) -> dict[str, Any]:
    """Upload the sidecar-verified installer ELF into a pldmgr slot."""
    filename = validate_filename(filename)
    asset = validate_installer(installer_path)
    console.require_version()
    ea.require_no_game(console)
    _require_ftp_reachable(console)

    existing: Optional[dict[str, Any]] = None
    try:
        existing = find_verified_slot(
            console, filename, asset["sha256"], asset["size"]
        )
    except ea.ConsoleError as exc:
        if exc.code != "TILE_SLOT_MISMATCH":
            raise
    if existing:
        return {
            "ok": True,
            "command": "upload",
            "host": console.host,
            "filename": filename,
            "slot": existing["slot"],
            "path": existing["path"],
            "installer_path": str(Path(installer_path)),
            "size": asset["size"],
            "sha256": asset["sha256"],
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

    try:
        verified = find_verified_slot(
            console, filename, asset["sha256"], asset["size"]
        )
    except ea.ConsoleError as exc:
        raise ea.ConsoleError(
            "UPLOAD_VERIFY", f"upload completed but slot verification failed: {exc.message}"
        ) from None
    if not verified:
        raise ea.ConsoleError(
            "UPLOAD_VERIFY",
            "upload returned OK but no slot with the verified installer hash was found",
        )
    return {
        "ok": True,
        "command": "upload",
        "host": console.host,
        "filename": filename,
        "slot": verified["slot"],
        "path": verified["path"],
        "installer_path": str(Path(installer_path)),
        "size": asset["size"],
        "sha256": asset["sha256"],
        "uploaded": True,
        "already_staged": False,
        "remote_verified": True,
    }


def _timeout_summary(state: dict[str, Any]) -> dict[str, Any]:
    marker = state.get("tile_marker", {})
    return {
        "installer_running": state.get("installer_running"),
        "autoload": {
            path: {
                "present": info.get("present"),
                "matches": info.get("matches"),
                "error": info.get("error"),
            }
            for path, info in state.get("autoload", {}).items()
        },
        "tile_marker": {
            "present": marker.get("present"),
            "matches": marker.get("matches"),
            "text": marker.get("text"),
            "error": marker.get("error"),
        },
        "param_ok": state.get("param", {}).get("param_ok"),
        "icon_present": state.get("icon", {}).get("present"),
    }


def _validate_timing(install_timeout: float, poll_interval: float) -> None:
    if (
        isinstance(install_timeout, bool)
        or not isinstance(install_timeout, (int, float))
        or not math.isfinite(install_timeout)
        or not (0 < install_timeout <= 3600)
    ):
        raise ea.ConsoleError(
            "BAD_TIMEOUT", "--install-timeout must be finite and in (0, 3600]"
        )
    if (
        isinstance(poll_interval, bool)
        or not isinstance(poll_interval, (int, float))
        or not math.isfinite(poll_interval)
        or not (0 < poll_interval <= 60)
    ):
        raise ea.ConsoleError(
            "BAD_POLL_INTERVAL", "--poll-interval must be finite and in (0, 60]"
        )


def _delete_tile_marker(console: Any) -> None:
    """Delete the stale success marker before loading a new installer."""
    try:
        _ftp_delete_optional(console, TILE_MARKER_PATH)
    except ea.ConsoleError as exc:
        raise ea.ConsoleError(
            "MARKER_DELETE_FAILED", f"cannot delete {TILE_MARKER_PATH}: {exc.message}"
        ) from None
    remaining, error = _ftp_read_optional(console, TILE_MARKER_PATH, 256)
    if error:
        raise ea.ConsoleError("MARKER_DELETE_FAILED", f"cannot check marker after delete: {error}")
    if remaining is not None:
        raise ea.ConsoleError(
            "MARKER_DELETE_FAILED", f"{TILE_MARKER_PATH} still exists after delete"
        )


def _existing_upload_result(
    console: Any,
    installer_path: Path,
    filename: str,
    asset: dict[str, Any],
    slot: dict[str, Any],
) -> dict[str, Any]:
    return {
        "ok": True,
        "command": "upload",
        "host": console.host,
        "filename": filename,
        "slot": slot["slot"],
        "path": slot["path"],
        "installer_path": str(Path(installer_path)),
        "size": asset["size"],
        "sha256": asset["sha256"],
        "uploaded": False,
        "already_staged": True,
        "remote_verified": True,
    }


def install_tile(
    console: Any,
    installer_path: Path = DEFAULT_INSTALLER,
    filename: str = DEFAULT_FILENAME,
    slot: Optional[str] = None,
    install_timeout: float = DEFAULT_INSTALL_TIMEOUT,
    poll_interval: float = DEFAULT_POLL_INTERVAL,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Load a verified installer slot and wait for complete installed state."""
    filename = validate_filename(filename)
    _validate_timing(install_timeout, poll_interval)

    asset = validate_installer(installer_path)
    console.require_version()
    ea.require_no_game(console)
    _require_ftp_reachable(console)

    initial_state = inspect_tile_state(console)
    if initial_state["installer_running"]:
        raise ea.ConsoleError(
            "INSTALLER_RUNNING",
            "elna.elf is already running; wait for it to exit before loading another",
        )

    if slot:
        verified = find_verified_slot(
            console,
            filename,
            asset["sha256"],
            asset["size"],
            slot_hint=slot,
        )
        if not verified:
            raise ea.ConsoleError(
                "TILE_SLOT_MISSING",
                f"tile installer slot {slot!r} was not found; upload it first",
            )
    else:
        verified = find_verified_slot(
            console, filename, asset["sha256"], asset["size"]
        )
        if not verified:
            raise ea.ConsoleError(
                "TILE_SLOT_MISSING",
                "no verified tile installer slot found; run upload or setup first",
            )

    # The marker is written by the new installer only after /install succeeds.
    # Remove any stale marker first so an old state cannot look installed.
    _delete_tile_marker(console)

    encoded_slot = urllib.parse.quote(str(verified["slot"]), safe="/@._-")
    reply = console.post_bytes(f"/loadpayload:{encoded_slot}", b"")
    if reply.strip() != "OK":
        raise ea.ConsoleError(
            "LOADPAYLOAD_FAILED", f"/loadpayload reply: {reply[:200]!r}"
        )

    loaded_at = monotonic_fn()
    deadline = loaded_at + install_timeout
    startup_grace = min(2.0, install_timeout)
    seen_installer = False
    grace_checked = False
    marker_seen = False
    marker_match_checked = False
    state: Optional[dict[str, Any]] = None
    while True:
        poll = _inspect_tile_poll_state(console)
        now = monotonic_fn()
        running = poll["installer_running"]
        marker = poll["tile_marker"]
        marker_error = marker.get("error")
        if marker_error:
            raise ea.ConsoleError(
                str(marker_error),
                f"cannot read {TILE_MARKER_PATH} while polling tile install: {marker_error}",
            )
        marker_present = bool(marker["present"])
        marker_matches = bool(marker["matches"])

        if running:
            seen_installer = True
        if not marker_present:
            marker_seen = False
            marker_match_checked = False

        need_full = False
        if marker_present:
            if not marker_seen:
                marker_seen = True
                need_full = True
            if marker_matches and not marker_match_checked:
                marker_match_checked = True
                need_full = True
        if seen_installer and not running:
            need_full = True
        if (
            not seen_installer
            and not marker_present
            and not grace_checked
            and (now - loaded_at) >= startup_grace
        ):
            grace_checked = True
            need_full = True
        if now >= deadline:
            need_full = True

        if need_full:
            state = inspect_tile_state(console)
            if state["installer_running"]:
                seen_installer = True
            else:
                for path, info in state["autoload"].items():
                    if info.get("present") and not info.get("matches"):
                        raise ea.ConsoleError(
                            "AUTOLOAD_MISMATCH",
                            f"{path} has size={info.get('size')} sha256={info.get('sha256')}; "
                            f"expected {AUTOLOAD_SIZE} / {AUTOLOAD_SHA256}",
                        )
                if seen_installer and not state["installed_ok"]:
                    summary = _timeout_summary(state)
                    raise ea.ConsoleError(
                        "INSTALLER_EXITED",
                        "installer exited without complete installed state: "
                        f"{json.dumps(summary, sort_keys=True)}",
                    )

            if state["installed_ok"]:
                break
            if now >= deadline:
                summary = _timeout_summary(state)
                raise ea.ConsoleError(
                    "INSTALL_TIMEOUT",
                    f"tile install did not finish in {install_timeout:g} s; "
                    f"last state: {json.dumps(summary, sort_keys=True)}",
                )

        sleep_for = min(poll_interval, max(0.0, deadline - now))
        if sleep_for > 0:
            sleep_fn(sleep_for)

    return {
        "ok": True,
        "command": "install",
        "host": console.host,
        "filename": filename,
        "slot": verified["slot"],
        "path": verified["path"],
        "installer_path": str(Path(installer_path)),
        "installer_size": asset["size"],
        "installer_sha256": asset["sha256"],
        "autoload": state["autoload"],
        "autoload_ok": state["autoload_ok"],
        "tile_marker": state["tile_marker"],
        "marker_ok": state["marker_ok"],
        "param": state["param"],
        "icon": state["icon"],
        "app_ok": state["app_ok"],
        "installer_running": state["installer_running"],
        "installed_ok": state["installed_ok"],
    }


def setup_tile(
    console: Any,
    installer_path: Path = DEFAULT_INSTALLER,
    filename: str = DEFAULT_FILENAME,
    slot: Optional[str] = None,
    install_timeout: float = DEFAULT_INSTALL_TIMEOUT,
    poll_interval: float = DEFAULT_POLL_INTERVAL,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Upload the verified installer, then load and wait for installed state."""
    filename = validate_filename(filename)
    _validate_timing(install_timeout, poll_interval)
    asset = validate_installer(installer_path)

    if slot:
        console.require_version()
        ea.require_no_game(console)
        _require_ftp_reachable(console)
        existing = find_verified_slot(
            console,
            filename,
            asset["sha256"],
            asset["size"],
            slot_hint=slot,
        )
        if existing:
            upload = _existing_upload_result(
                console, installer_path, filename, asset, existing
            )
        else:
            raise ea.ConsoleError(
                "TILE_SLOT_MISSING",
                f"no installer slot named {slot}; upload it or omit --slot",
            )
    else:
        upload = upload_installer(console, installer_path, filename)

    install = install_tile(
        console,
        installer_path=installer_path,
        filename=filename,
        slot=slot or upload["slot"],
        install_timeout=install_timeout,
        poll_interval=poll_interval,
        sleep_fn=sleep_fn,
        monotonic_fn=monotonic_fn,
    )
    return {
        "ok": True,
        "command": "setup",
        "host": console.host,
        "upload": upload,
        "install": install,
    }


def _print_status_text(result: dict[str, Any]) -> None:
    print(f"Console: {result['host']}")
    print(
        f"pldmgr: {result['pldmgr_version']} "
        f"({'ok' if result['pldmgr_version_ok'] else 'unexpected; need ' + PLDMGR_VERSION})"
    )
    print("Processes: " + ", ".join(result["process_names"]))
    print(f"FTP reachable: {'yes' if result['ftp_reachable'] else 'no'}")
    print(f"Tile slots ({result['tile_filename']}): {len(result['tile_slots'])}")
    for item in result["tile_slots"]:
        state = item.get("error") or (
            "matches local" if item.get("matches_local") else "present"
        )
        print(f"  {item['slot']}: {item['path']} [{state}]")
    print("Autoload paths:")
    for path, info in result["autoload"].items():
        state = "OK" if info.get("matches") else (
            "WRONG" if info.get("present") else (info.get("error") or "missing")
        )
        print(f"  {path}: {state}")
    marker = result["tile_marker"]
    marker_state = "OK" if marker["matches"] else (
        "WRONG" if marker["present"] else (marker.get("error") or "missing")
    )
    print(f"Tile marker {marker['path']}: {marker_state}")
    param = result["param"]
    icon = result["icon"]
    print(f"App param: present={param['present']} ok={param['param_ok']} title={param['title']!r}")
    print(f"App icon: present={icon['present']} size={icon['size']}")
    print(f"Installer process running: {'yes' if result['installer_running'] else 'no'}")
    local = result["local_installer"]
    print(
        f"Local installer: {local['path']} present={'yes' if local['present'] else 'no'} "
        f"valid={'yes' if local['valid'] else 'no'}"
    )
    print(f"Installed OK: {'yes' if result['installed_ok'] else 'no'}")


def cmd_status(console: Any, args: argparse.Namespace) -> int:
    result = gather_status(console, Path(args.installer), args.filename)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        _print_status_text(result)
    if getattr(args, "require_installed", False):
        if not (
            result["installed_ok"]
            and result["pldmgr_version_ok"]
            and result["ftp_reachable"]
        ):
            return 1
    return 0


def cmd_upload(console: Any, args: argparse.Namespace) -> int:
    result = upload_installer(console, Path(args.installer), args.filename)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def cmd_install(console: Any, args: argparse.Namespace) -> int:
    result = install_tile(
        console,
        installer_path=Path(args.installer),
        filename=args.filename,
        slot=args.slot,
        install_timeout=args.install_timeout,
        poll_interval=args.poll_interval,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def cmd_setup(console: Any, args: argparse.Namespace) -> int:
    result = setup_tile(
        console,
        installer_path=Path(args.installer),
        filename=args.filename,
        slot=args.slot,
        install_timeout=args.install_timeout,
        poll_interval=args.poll_interval,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Install and verify the PS5 14.42 offline homescreen tile installer.",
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
    sub = parser.add_subparsers(dest="command", required=True)

    status = sub.add_parser("status", help="read-only tile installer and app state")
    status.add_argument("--installer", type=Path, default=DEFAULT_INSTALLER,
                        help=f"local installer ELF (default {DEFAULT_INSTALLER})")
    status.add_argument("--filename", default=DEFAULT_FILENAME,
                        help=f"pldmgr filename (default {DEFAULT_FILENAME})")
    status.add_argument("--json", action="store_true", help="print JSON instead of text")
    status.add_argument(
        "--require-installed",
        action="store_true",
        help="exit 1 unless the tile is installed and pldmgr/FTP are healthy",
    )
    status.set_defaults(func=cmd_status)

    upload = sub.add_parser("upload", help="upload and verify the installer in a pldmgr slot")
    upload.add_argument("--installer", type=Path, default=DEFAULT_INSTALLER,
                        help=f"local installer ELF (default {DEFAULT_INSTALLER})")
    upload.add_argument("--filename", default=DEFAULT_FILENAME,
                        help=f"pldmgr filename (default {DEFAULT_FILENAME})")
    upload.set_defaults(func=cmd_upload)

    install = sub.add_parser("install", help="load an uploaded slot and wait for installed state")
    install.add_argument("--installer", type=Path, default=DEFAULT_INSTALLER,
                         help=f"local installer ELF used for hash verification (default {DEFAULT_INSTALLER})")
    install.add_argument("--filename", default=DEFAULT_FILENAME,
                         help=f"pldmgr filename (default {DEFAULT_FILENAME})")
    install.add_argument("--slot", default=None, help="specific pldmgr slot to load")
    install.add_argument("--install-timeout", type=float, default=DEFAULT_INSTALL_TIMEOUT,
                         help=f"installed-state timeout seconds (default {DEFAULT_INSTALL_TIMEOUT:g})")
    install.add_argument("--poll-interval", type=float, default=DEFAULT_POLL_INTERVAL,
                         help=f"state poll interval seconds (default {DEFAULT_POLL_INTERVAL:g})")
    install.set_defaults(func=cmd_install)

    setup = sub.add_parser("setup", help="upload, load, and verify the tile installer")
    setup.add_argument("--installer", type=Path, default=DEFAULT_INSTALLER,
                       help=f"local installer ELF (default {DEFAULT_INSTALLER})")
    setup.add_argument("--filename", default=DEFAULT_FILENAME,
                       help=f"pldmgr filename (default {DEFAULT_FILENAME})")
    setup.add_argument("--slot", default=None, help="specific verified pldmgr slot to load")
    setup.add_argument("--install-timeout", type=float, default=DEFAULT_INSTALL_TIMEOUT,
                       help=f"installed-state timeout seconds (default {DEFAULT_INSTALL_TIMEOUT:g})")
    setup.add_argument("--poll-interval", type=float, default=DEFAULT_POLL_INTERVAL,
                       help=f"state poll interval seconds (default {DEFAULT_POLL_INTERVAL:g})")
    setup.set_defaults(func=cmd_setup)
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
