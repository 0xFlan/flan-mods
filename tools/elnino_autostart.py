#!/usr/bin/env python3.11
"""Set up one-tap El Nino autostart for the owned PS5 14.42 payload stack.

Host-only control tool (Python 3.11 standard library).  It talks to pldmgr
(HTTP :8084) and the console FTP server (:2121).  It does not write kernel
memory and does not launch GTA VI.

Chain installed by `setup`:
  ElNino eymenhuda's Fork v1.0.7 tile (manual tap after boot)
    -> offline cached El Nino WebKit + kernel chain
    -> elfldr :9021 -> /data/elnino_autoloader/autoload.elf
    -> embedded pldmgr 0.6.6 :8084
    -> pldmgr autoload: local/ftpsrv, local/kstuff, !10000,
       repo/shadowmountplus@e8cce5d1

Run `status` first.  Read retail-stack/docs/AUTOSTART.md for the procedure,
hashes, abort rules and rollback.
"""

from __future__ import annotations

import argparse
import base64
import ftplib
import hashlib
import io
import json
import math
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

DEFAULT_HOST = "192.168.4.103"
DEFAULT_PLDMGR_PORT = 8084
DEFAULT_FTP_PORT = 2121
PLDMGR_VERSION = "0.6.6"
MAX_HTTP_BODY_BYTES = 1024 * 1024
MAX_HTTP_ERROR_BYTES = 4096

INSTALLER_FILENAME = "eymenhuda-elninoautoloader-v1.0.7.elf"
INSTALLER_SHA256 = "43b17b3bb177713469310ce7c7891b03273a78bf4c33eb5971d2440b1b028e81"
INSTALLER_SIZE = 2639104
AUTOLOAD_SHA256 = "33a76cb08647876d16524e0bae8253b90e507b45f159bb41dd7e894885851529"
AUTOLOAD_SIZE = 2961104
KSTUFF_SHA256 = "65bfd5554bbe4240145105533a29aa56199ff95270368032467a8d2491626186"
KSTUFF_SIZE = 2172040
SHADOWMOUNT_SHA256 = "ae28a25402ffa3d11edf0de835aab052d2514ac7b1a4b0a50c38ddb853b5986e"
SHADOWMOUNT_SIZE = 3643120
FTPSRV_SHA256 = "334ae6f3ba82d242b994c098a3ab8d499f16a10925a25886798b98adc50c9b1c"
FTPSRV_SIZE = 176672

AUTOLOAD_PATH = "/data/elnino_autoloader/autoload.elf"
APP_PARAM_PATH = "/user/app/ELNA00001/sce_sys/param.json"
APP_ICON_PATH = "/user/app/ELNA00001/sce_sys/icon0.png"
PLDMGR_AUTOLOAD_PATH = "/data/pldmgr/autoload.txt"
EXPECTED_APP_TITLE = "ElNino eymenhuda's Fork v1.0.7"
EXPECTED_APP_DEEPLINK = "http://127.0.0.1:18183/app/index.html"

AUTOLOAD_PARTS = (
    "local/ftpsrv",
    "local/kstuff",
    "!10000",
    "repo/shadowmountplus@e8cce5d1",
)
AUTOLOAD_PAYLOAD_COUNT = 3
AUTOLOAD_CSV = ",".join(AUTOLOAD_PARTS)
AUTOLOAD_FILE_TEXT = "\n".join(AUTOLOAD_PARTS) + "\n"
AUTOLOAD_DELAY_SECONDS = 5

# (slot, expected file path prefix, expected SHA-256, expected size, label)
REQUIRED_SLOTS = (
    ("local/kstuff", "/data/pldmgr/payloads/local/kstuff/", KSTUFF_SHA256, KSTUFF_SIZE, "stock kstuff 14.42"),
    ("repo/shadowmountplus@e8cce5d1", "/data/pldmgr/payloads/repo/shadowmountplus@e8cce5d1/",
     SHADOWMOUNT_SHA256, SHADOWMOUNT_SIZE, "ShadowMountPlus 1.17beta13b"),
    ("local/ftpsrv", "/data/pldmgr/payloads/local/ftpsrv/", FTPSRV_SHA256, FTPSRV_SIZE, "ftpsrv 14.42"),
)

CONFIG_KEYS = (
    "AUTOLOAD_ENABLED",
    "AUTO_BROWSER_OPEN",
    "AUTOLOAD_DELAY",
    "KILL_DISC_PLAYER_ON_STARTUP",
    "SCAN_USB_PAYLOADS",
    "AUTO_INSTALL_APP",
    "AUTOLOAD_RETURN_TO_DASHBOARD",
    "AUTOLOAD_RETURN_HOME",
    "SHOW_DASHBOARD_ICONS",
    "MULTI_SOURCES_ENABLED",
    "PAYLOAD_API_ENABLED",
)
BACKUP_CONFIG_KEYS = CONFIG_KEYS + ("AUTOLOAD_LIST",)
DESIRED_CONFIG_PATCH = {
    "AUTOLOAD_LIST": AUTOLOAD_CSV,
    "AUTOLOAD_ENABLED": True,
    "AUTO_BROWSER_OPEN": False,
    "AUTOLOAD_DELAY": AUTOLOAD_DELAY_SECONDS,
}

PROJECT_RETAIL_STACK = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INSTALLER = (
    REPO_ROOT
    / "docs/xom-research-2026-12-26/audit-menu-paths-2026-12-26/elnino-autoloader"
    / INSTALLER_FILENAME
)
DEFAULT_BACKUP = PROJECT_RETAIL_STACK / "console-state" / "pldmgr-before-autostart.json"


class ConsoleError(Exception):
    def __init__(self, code: str, message: str, exit_code: int = 1):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.exit_code = exit_code


class _RejectRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse every 3xx response instead of following it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, f"redirect refused: {msg}", headers, fp
        )


_HTTP_OPENER = urllib.request.build_opener(_RejectRedirectHandler())


def _open_url(req: urllib.request.Request, timeout: float):
    return _HTTP_OPENER.open(req, timeout=timeout)


def validate_remote_path(
    path: str,
    *,
    prefix: Optional[str] = None,
    code: str = "BAD_REMOTE_PATH",
    label: str = "remote path",
) -> str:
    """Require an absolute path with safe characters and clean segments."""
    if not isinstance(path, str) or not path:
        raise ConsoleError(code, f"{label} must be a non-empty string")
    if not path.startswith("/"):
        raise ConsoleError(code, f"{label} must be absolute: {path!r}")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path) or "\\" in path:
        raise ConsoleError(
            code, f"{label} contains control or unsafe characters: {path!r}"
        )
    segments = path[1:].split("/")
    if not segments or any(seg in ("", ".", "..") for seg in segments):
        raise ConsoleError(
            code, f"{label} has empty or dot path segments: {path!r}"
        )
    if prefix is not None:
        if not prefix or not prefix.startswith("/") or not prefix.endswith("/"):
            raise ConsoleError("BAD_PREFIX", f"invalid remote prefix: {prefix!r}")
        if not path.startswith(prefix):
            raise ConsoleError(code, f"{label} must be under {prefix!r}: {path!r}")
    return path


def info(message: str = "") -> None:
    print(message, flush=True)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_installer_asset(path: Path) -> bytes:
    if not path.is_file():
        raise ConsoleError("INSTALLER_MISSING", f"installer asset not found: {path}")
    data = path.read_bytes()
    if len(data) != INSTALLER_SIZE:
        raise ConsoleError(
            "INSTALLER_SIZE_MISMATCH",
            f"{path} is {len(data)} bytes; expected {INSTALLER_SIZE}",
        )
    digest = sha256_bytes(data)
    if digest != INSTALLER_SHA256:
        raise ConsoleError(
            "INSTALLER_HASH_MISMATCH",
            f"{path} SHA-256 is {digest}; expected {INSTALLER_SHA256}",
        )
    if data[:4] != b"\x7fELF":
        raise ConsoleError("INSTALLER_NOT_ELF", f"{path} does not start with ELF magic")
    return data


class Console:
    def __init__(self, host: str, pldmgr_port: int, ftp_port: int, timeout: float):
        self.host = host
        self.pldmgr_port = pldmgr_port
        self.ftp_port = ftp_port
        self.timeout = timeout

    # ----- HTTP ---------------------------------------------------------
    def _url(self, path: str) -> str:
        return f"http://{self.host}:{self.pldmgr_port}{path}"

    def request(
        self,
        method: str,
        path: str,
        data: Optional[bytes] = None,
        content_type: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> bytes:
        headers = {"X-PLDMGR-Request": "1"}
        if content_type:
            headers["Content-Type"] = content_type
        req = urllib.request.Request(
            self._url(path), data=data, headers=headers, method=method
        )
        try:
            with _open_url(req, timeout or self.timeout) as resp:
                body = resp.read(MAX_HTTP_BODY_BYTES + 1)
                if len(body) > MAX_HTTP_BODY_BYTES:
                    raise ConsoleError(
                        "HTTP_TOO_LARGE",
                        f"{method} {path}: response exceeds {MAX_HTTP_BODY_BYTES} bytes",
                    )
                return body
        except urllib.error.HTTPError as exc:
            try:
                body = (
                    exc.read(MAX_HTTP_ERROR_BYTES + 1)
                    .decode("utf-8", "replace")
                    .strip()
                )
            finally:
                try:
                    exc.close()
                except Exception:
                    pass
            raise ConsoleError(
                "HTTP_ERROR", f"{method} {path} -> HTTP {exc.code}: {body[:240]}"
            ) from None
        except (urllib.error.URLError, OSError) as exc:
            raise ConsoleError(
                "UNREACHABLE",
                f"cannot reach pldmgr at {self.host}:{self.pldmgr_port} ({exc})",
            ) from None

    def get_text(self, path: str) -> str:
        return self.request("GET", path).decode("utf-8", "replace").strip()

    def get_json(self, path: str) -> Any:
        body = self.request("GET", path).decode("utf-8", "replace")
        try:
            return json.loads(body)
        except json.JSONDecodeError as exc:
            raise ConsoleError("BAD_JSON", f"GET {path} returned invalid JSON: {exc}") from None

    def post_bytes(self, path: str, data: bytes, content_type: Optional[str] = None) -> str:
        return self.request("POST", path, data=data, content_type=content_type).decode(
            "utf-8", "replace"
        )

    def set_config(self, patch: dict[str, Any]) -> None:
        body = json.dumps(patch, separators=(",", ":")).encode("utf-8")
        reply = self.post_bytes("/set_config", body, "application/json")
        if reply.strip() != "OK":
            raise ConsoleError("CONFIG_WRITE_FAILED", f"/set_config reply: {reply[:200]!r}")

    def version(self) -> str:
        return self.get_text("/version")

    def require_version(self) -> str:
        version = self.version()
        if version != PLDMGR_VERSION:
            raise ConsoleError(
                "PLDMGR_VERSION", f"pldmgr version is {version!r}; expected {PLDMGR_VERSION!r}"
            )
        return version

    def processes(self) -> list[dict[str, Any]]:
        data = self.get_json("/processes_list")
        processes = data.get("processes") if isinstance(data, dict) else None
        if not isinstance(processes, list):
            raise ConsoleError("BAD_PROCESSES", "unexpected /processes_list shape")
        return [p for p in processes if isinstance(p, dict)]

    def slots(self) -> list[dict[str, Any]]:
        data = self.get_json("/list_payloads")
        items = data.get("items") if isinstance(data, dict) else None
        if not isinstance(items, list):
            raise ConsoleError("BAD_SLOT_LIST", "unexpected /list_payloads shape")
        return [item for item in items if isinstance(item, dict) and item.get("slot") and item.get("path")]

    # ----- FTP ----------------------------------------------------------
    def _ftp_open(self) -> ftplib.FTP:
        ftp = ftplib.FTP()
        try:
            ftp.connect(self.host, self.ftp_port, timeout=self.timeout)
            ftp.login()
            return ftp
        except (OSError, EOFError, ftplib.Error) as exc:
            try:
                ftp.close()
            except Exception:
                pass
            raise ConsoleError(
                "FTP_UNAVAILABLE",
                f"anonymous FTP {self.host}:{self.ftp_port} unavailable ({exc})",
            ) from None

    @staticmethod
    def _ftp_close(ftp: ftplib.FTP) -> None:
        try:
            ftp.quit()
        except Exception:
            try:
                ftp.close()
            except Exception:
                pass

    def ftp_read(self, path: str, max_bytes: int = 16 * 1024 * 1024) -> Optional[bytes]:
        path = validate_remote_path(path)
        ftp = self._ftp_open()
        try:
            buf = io.BytesIO()
            def collect(chunk: bytes) -> None:
                if buf.tell() + len(chunk) > max_bytes:
                    raise ConsoleError("FTP_TOO_LARGE", f"RETR {path} exceeds {max_bytes} bytes")
                buf.write(chunk)
            try:
                ftp.retrbinary("RETR " + path, collect)
            except ftplib.error_perm as exc:
                if str(exc).startswith("550"):
                    return None
                raise ConsoleError("FTP_ERROR", f"RETR {path}: {exc}") from None
            except (OSError, EOFError, ftplib.Error) as exc:
                raise ConsoleError("FTP_ERROR", f"RETR {path}: {exc}") from None
            return buf.getvalue()
        finally:
            self._ftp_close(ftp)

    def ftp_hash(self, path: str, max_bytes: int = 32 * 1024 * 1024) -> tuple[str, int]:
        path = validate_remote_path(path)
        ftp = self._ftp_open()
        try:
            digest = hashlib.sha256()
            size = 0
            def collect(chunk: bytes) -> None:
                nonlocal size
                size += len(chunk)
                if size > max_bytes:
                    raise ConsoleError("FTP_TOO_LARGE", f"RETR {path} exceeds {max_bytes} bytes")
                digest.update(chunk)
            try:
                ftp.retrbinary("RETR " + path, collect)
            except ftplib.error_perm as exc:
                if str(exc).startswith("550"):
                    raise ConsoleError("REMOTE_FILE_MISSING", f"FTP file not found: {path}") from None
                raise ConsoleError("FTP_ERROR", f"RETR {path}: {exc}") from None
            except (OSError, EOFError, ftplib.Error) as exc:
                raise ConsoleError("FTP_ERROR", f"RETR {path}: {exc}") from None
            return digest.hexdigest(), size
        finally:
            self._ftp_close(ftp)

    def ftp_store(self, path: str, data: bytes) -> None:
        path = validate_remote_path(path)
        ftp = self._ftp_open()
        try:
            try:
                ftp.storbinary("STOR " + path, io.BytesIO(data))
            except (OSError, EOFError, ftplib.Error) as exc:
                raise ConsoleError("FTP_ERROR", f"STOR {path}: {exc}") from None
        finally:
            self._ftp_close(ftp)

    def ftp_delete(self, path: str) -> None:
        path = validate_remote_path(path)
        ftp = self._ftp_open()
        try:
            try:
                ftp.delete(path)
            except ftplib.error_perm as exc:
                if str(exc).startswith("550"):
                    return
                raise ConsoleError("FTP_ERROR", f"DELE {path}: {exc}") from None
            except (OSError, EOFError, ftplib.Error) as exc:
                raise ConsoleError("FTP_ERROR", f"DELE {path}: {exc}") from None
        finally:
            self._ftp_close(ftp)


# ----- Shared checks -----------------------------------------------------
def process_names(processes: list[dict[str, Any]]) -> set[str]:
    return {str(p.get("name", "")) for p in processes}


def find_game_processes(processes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [p for p in processes if str(p.get("name", "")) == "eboot.bin"]


def require_no_game(console: Console) -> None:
    games = find_game_processes(console.processes())
    if games:
        pids = ", ".join(str(p.get("pid", "?")) for p in games)
        raise ConsoleError(
            "GAME_RUNNING",
            f"eboot.bin is running (pid {pids}); close GTA VI and return to the homescreen first",
        )


def parse_param(data: Optional[bytes]) -> Optional[dict[str, Any]]:
    if data is None:
        return None
    try:
        parsed = json.loads(data.decode("utf-8", "replace"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def param_title(param: Optional[dict[str, Any]]) -> str:
    if not param:
        return ""
    localized = param.get("localizedParameters")
    if isinstance(localized, dict):
        default = localized.get("defaultLanguage") or "en-US"
        section = localized.get(default)
        if isinstance(section, dict) and isinstance(section.get("titleName"), str):
            return section["titleName"]
    return ""


def param_is_v107(param: Optional[dict[str, Any]]) -> bool:
    if not param:
        return False
    return (
        param.get("titleId") == "ELNA00001"
        and param.get("deeplinkUri") == EXPECTED_APP_DEEPLINK
        and param_title(param) == EXPECTED_APP_TITLE
    )


def inspect_install_state(console: Console, processes: Optional[list[dict[str, Any]]] = None) -> dict[str, Any]:
    autoload = console.ftp_read(AUTOLOAD_PATH, max_bytes=8 * 1024 * 1024)
    param_raw = console.ftp_read(APP_PARAM_PATH, max_bytes=64 * 1024)
    icon = console.ftp_read(APP_ICON_PATH, max_bytes=4 * 1024 * 1024)
    param = parse_param(param_raw)
    if processes is None:
        processes = console.processes()
    state = {
        "autoload_present": autoload is not None,
        "autoload_size": len(autoload) if autoload is not None else 0,
        "autoload_sha256": sha256_bytes(autoload) if autoload is not None else "",
        "autoload_ok": autoload is not None
        and len(autoload) == AUTOLOAD_SIZE
        and sha256_bytes(autoload) == AUTOLOAD_SHA256,
        "param_present": param_raw is not None,
        "param": param,
        "param_title": param_title(param),
        "param_ok": param_is_v107(param),
        "icon_present": icon is not None and len(icon) > 0,
        "icon_size": len(icon) if icon is not None else 0,
        "installer_running": any(str(p.get("name", "")) == "elna.elf" for p in processes),
        "processes": processes,
    }
    state["files_ok"] = state["autoload_ok"] and state["param_ok"] and state["icon_present"]
    state["installed_ok"] = state["files_ok"] and not state["installer_running"]
    return state


def find_installer_items(
    console: Console,
    items: Optional[list[dict[str, Any]]] = None,
    slot_hint: Optional[str] = None,
) -> list[dict[str, Any]]:
    if items is None:
        items = console.slots()
    if slot_hint:
        return [item for item in items if item.get("slot") == slot_hint]
    return [item for item in items if item.get("filename") == INSTALLER_FILENAME]


def verify_installer_slot(console: Console, item: dict[str, Any]) -> dict[str, Any]:
    path = str(item.get("path", ""))
    validate_remote_path(
        path,
        prefix="/data/pldmgr/payloads/",
        code="BAD_SLOT_PATH",
        label="installer slot path",
    )
    digest, size = console.ftp_hash(path)
    if size != INSTALLER_SIZE:
        raise ConsoleError(
            "INSTALLER_SIZE_MISMATCH",
            f"remote installer {item.get('slot')} is {size} bytes; expected {INSTALLER_SIZE}",
        )
    if digest != INSTALLER_SHA256:
        raise ConsoleError(
            "INSTALLER_HASH_MISMATCH",
            f"remote installer {item.get('slot')} SHA-256 is {digest}; expected {INSTALLER_SHA256}",
        )
    return {
        "slot": item.get("slot"),
        "filename": item.get("filename"),
        "path": path,
        "size": size,
        "sha256": digest,
    }


def discover_verified_installer(
    console: Console, slot_hint: Optional[str] = None
) -> Optional[dict[str, Any]]:
    candidates = find_installer_items(console, slot_hint=slot_hint)
    if not candidates:
        return None
    matches: list[dict[str, Any]] = []
    errors: list[str] = []
    for item in candidates:
        try:
            matches.append(verify_installer_slot(console, item))
        except ConsoleError as exc:
            errors.append(f"{item.get('slot')}: {exc.message}")
    if matches:
        if len(matches) > 1:
            slots = ", ".join(str(m["slot"]) for m in matches)
            raise ConsoleError(
                "MULTIPLE_INSTALLERS", f"multiple verified installer slots: {slots}; pass --slot"
            )
        return matches[0]
    if errors:
        raise ConsoleError("INSTALLER_SLOT_MISMATCH", "; ".join(errors))
    return None


def shadow_config_paths() -> list[str]:
    paths = [
        "/data/ps5_autoloader/autoload.txt",
        "/data/ps5_autoloader_ELNA00001/autoload.txt",
    ]
    for index in range(8):
        base = f"/mnt/usb{index}"
        paths.append(f"{base}/ps5_autoloader/autoload.txt")
        paths.append(f"{base}/ps5_autoloader_ELNA00001/autoload.txt")
    return paths


def find_shadow_configs(console: Console) -> list[str]:
    found: list[str] = []
    for path in shadow_config_paths():
        data = console.ftp_read(path, max_bytes=64 * 1024)
        if data is not None:
            found.append(path)
    return found


def verify_required_slots(console: Console) -> list[dict[str, Any]]:
    items = console.slots()
    by_slot = {str(item.get("slot")): item for item in items}
    verified: list[dict[str, Any]] = []
    for slot, path_prefix, expected_sha, expected_size, label in REQUIRED_SLOTS:
        item = by_slot.get(slot)
        if item is None:
            raise ConsoleError("SLOT_MISSING", f"required slot {slot!r} ({label}) is not present")
        path = str(item.get("path", ""))
        try:
            validate_remote_path(
                path,
                prefix=path_prefix,
                code="SLOT_PATH_MISMATCH",
                label=f"{slot} path",
            )
        except ConsoleError:
            raise ConsoleError(
                "SLOT_PATH_MISMATCH", f"{slot} path is {path!r}; expected under {path_prefix}"
            ) from None
        digest, size = console.ftp_hash(path)
        if size != expected_size:
            raise ConsoleError(
                "SLOT_SIZE_MISMATCH",
                f"{slot} is {size} bytes; expected {expected_size} ({label})",
            )
        if digest != expected_sha:
            raise ConsoleError(
                "SLOT_HASH_MISMATCH",
                f"{slot} SHA-256 is {digest}; expected {expected_sha} ({label})",
            )
        checksum = item.get("checksum")
        if checksum and str(checksum) != expected_sha:
            raise ConsoleError(
                "SLOT_CHECKSUM_MISMATCH",
                f"{slot} metadata checksum is {checksum}; expected {expected_sha}",
            )
        verified.append(
            {
                "slot": slot,
                "filename": item.get("filename"),
                "path": path,
                "size": size,
                "sha256": digest,
                "label": label,
            }
        )
    return verified


def config_matches_desired(config: dict[str, Any]) -> bool:
    return (
        config.get("AUTOLOAD_ENABLED") is True
        and config.get("AUTO_BROWSER_OPEN") is False
        and config.get("AUTOLOAD_DELAY") == AUTOLOAD_DELAY_SECONDS
        and config.get("AUTOLOAD_LIST") == AUTOLOAD_CSV
    )


# ----- Commands ----------------------------------------------------------
def cmd_status(console: Console, args: argparse.Namespace) -> int:
    info(f"Console: {console.host}")
    version = console.version()
    info(f"pldmgr: {version} (HTTP {console.pldmgr_port})")
    processes = console.processes()
    names = process_names(processes)
    tracked = [
        "pldmgr.elf",
        "elfldr.elf",
        "kstuff.elf",
        "shadowmountplus.elf",
        "ftpsrv.elf",
        "elna.elf",
        "eboot.bin",
    ]
    info("Processes: " + ", ".join(f"{name}={'yes' if name in names else 'no'}" for name in tracked))

    config = console.get_json("/get_config")
    info("pldmgr config:")
    for key in ("AUTOLOAD_ENABLED", "AUTO_BROWSER_OPEN", "AUTOLOAD_DELAY", "AUTOLOAD_LIST"):
        info(f"  {key}={config.get(key)!r}")
    info(f"  autoload desired: {'yes' if config_matches_desired(config) else 'no'}")

    autoload_status = console.get_json("/autoload_status")
    info(
        "Autoload status: "
        f"state={autoload_status.get('state')!r} "
        f"done={autoload_status.get('done')}/{autoload_status.get('total')} "
        f"ok={autoload_status.get('successful')} "
        f"failed={autoload_status.get('failed')} "
        f"skipped={autoload_status.get('skipped')} "
        f"current={autoload_status.get('current')!r} "
        f"outcomes={autoload_status.get('outcomes')!r}"
    )

    items = console.slots()
    by_slot = {str(item.get("slot")): item for item in items}
    info(f"Slots: {len(items)}")
    for slot, _prefix, expected_sha, _size, label in REQUIRED_SLOTS:
        item = by_slot.get(slot)
        if item is None:
            info(f"  {slot}: MISSING ({label})")
            continue
        try:
            path = validate_remote_path(
                str(item.get("path")),
                prefix=_prefix,
                code="SLOT_PATH_MISMATCH",
                label=f"{slot} path",
            )
            digest, size = console.ftp_hash(path)
            state = "OK" if digest == expected_sha else f"MISMATCH sha256={digest}"
            info(f"  {slot}: {state} size={size} ({label})")
        except ConsoleError as exc:
            info(f"  {slot}: cannot verify ({exc.message})")

    try:
        installer = discover_verified_installer(console)
        if installer:
            info(f"El Nino installer slot: {installer['slot']} sha256={installer['sha256']}")
        else:
            info("El Nino installer slot: not uploaded")
    except ConsoleError as exc:
        info(f"El Nino installer slot: {exc.message}")

    try:
        state = inspect_install_state(console, processes)
        info(
            "El Nino installed: "
            f"autoload_ok={state['autoload_ok']} "
            f"param_ok={state['param_ok']} "
            f"icon_present={state['icon_present']} "
            f"installer_running={state['installer_running']}"
        )
        if state["autoload_present"]:
            info(f"  {AUTOLOAD_PATH}: size={state['autoload_size']} sha256={state['autoload_sha256']}")
        if state["param_present"]:
            info(f"  {APP_PARAM_PATH}: title={state['param_title']!r}")
        shadows = find_shadow_configs(console)
        info("Shadowing autoload.txt: " + (", ".join(shadows) if shadows else "none"))
    except ConsoleError as exc:
        info(f"El Nino install/FTP check: {exc.message}")

    info("Result: reachable")
    return 0


def cmd_upload(console: Console, args: argparse.Namespace) -> int:
    console.require_version()
    asset = validate_installer_asset(args.installer)
    console.ftp_read("/data/pldmgr/pldmgr_config.txt", max_bytes=1024)  # FTP reachability check
    existing = discover_verified_installer(console)
    if existing:
        info(f"Installer already staged: slot={existing['slot']} sha256={existing['sha256']}")
        return 0
    info(f"Uploading {args.installer.name} ({len(asset)} bytes, sha256={INSTALLER_SHA256}) ...")
    query = urllib.parse.urlencode({"filename": INSTALLER_FILENAME, "mode": "keep_both"})
    reply = console.post_bytes(
        "/manage:upload?" + query, asset, "application/octet-stream"
    )
    if reply.strip() != "OK":
        raise ConsoleError("UPLOAD_FAILED", f"/manage:upload reply: {reply[:200]!r}")
    staged = discover_verified_installer(console)
    if not staged:
        raise ConsoleError(
            "UPLOAD_VERIFY",
            "upload returned OK but no slot with the pinned installer hash was found",
        )
    info(
        f"Staged and verified: slot={staged['slot']} path={staged['path']} "
        f"size={staged['size']} sha256={staged['sha256']}"
    )
    return 0


def _validate_timeout(value: Any, flag: str, upper: float) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or not (0 < value <= upper)
    ):
        raise ConsoleError(
            "BAD_TIMEOUT", f"{flag} must be finite and in (0, {upper:g}]"
        )
    return float(value)


def cmd_install(console: Console, args: argparse.Namespace) -> int:
    args.install_timeout = _validate_timeout(
        args.install_timeout, "--install-timeout", 3600.0
    )
    console.require_version()
    require_no_game(console)
    state = inspect_install_state(console)
    if state["installed_ok"] and not args.force:
        info("El Nino autoloader v1.0.7 is already installed and verified; skipping load.")
        info(f"  {AUTOLOAD_PATH} sha256={state['autoload_sha256']}")
        info(f"  app title: {state['param_title']!r}")
        return 0
    installer = discover_verified_installer(console, slot_hint=args.slot)
    if not installer:
        raise ConsoleError(
            "INSTALLER_NOT_STAGED",
            "no verified El Nino installer slot; run `upload` or `setup` first",
        )
    info(
        f"Loading installer slot={installer['slot']} sha256={installer['sha256']} "
        f"(ELF {installer['size']} bytes)"
    )
    encoded_slot = urllib.parse.quote(str(installer["slot"]), safe="/@._-")
    reply = console.post_bytes(f"/loadpayload:{encoded_slot}", b"")
    if reply.strip() != "OK":
        raise ConsoleError("INSTALLER_LOAD_FAILED", f"/loadpayload reply: {reply[:200]!r}")

    info("Installer loaded. Wait for the PS5 browser to cache v1.0.7 and install ELNA00001 ...")
    deadline = time.monotonic() + args.install_timeout
    last_line = ""
    while time.monotonic() < deadline:
        processes = console.processes()
        state = inspect_install_state(console, processes)
        if state["autoload_present"] and not state["autoload_ok"]:
            raise ConsoleError(
                "AUTOLOADER_HASH_MISMATCH",
                f"{AUTOLOAD_PATH} is size={state['autoload_size']} sha256={state['autoload_sha256']}; "
                f"expected {AUTOLOAD_SHA256}",
            )
        if state["param_present"] and not state["param_ok"]:
            title = state["param_title"] or "<unparsed>"
            line = f"existing/partial app title is {title!r}; waiting for v1.0.7 /install"
        elif state["files_ok"] and state["installer_running"]:
            line = "v1.0.7 files are present; waiting for installer process to exit"
        elif state["files_ok"]:
            line = "installer exited; app and autoload payload verified"
        else:
            line = (
                f"waiting: autoload_ok={state['autoload_ok']} "
                f"param_v107={state['param_ok']} icon={state['icon_present']} "
                f"installer_running={state['installer_running']}"
            )
        if line != last_line:
            info("  " + line)
            last_line = line
        if state["installed_ok"]:
            info(f"Installed ELNA00001 v1.0.7 and verified {AUTOLOAD_PATH}.")
            info(f"  autoload.elf sha256={state['autoload_sha256']} size={state['autoload_size']}")
            info(f"  app param: {state['param_title']!r} ({APP_PARAM_PATH})")
            info("Reboot the PS5 once before launching the El Nino tile.")
            return 0
        time.sleep(2)

    raise ConsoleError(
        "INSTALL_TIMEOUT",
        "installer did not finish in time; check the PS5 screen (AppCache cache or app install error) and rerun install",
    )


def backup_path_for(args: argparse.Namespace) -> Path:
    return Path(args.backup).expanduser() if args.backup else DEFAULT_BACKUP


def cmd_configure(console: Console, args: argparse.Namespace) -> int:
    console.require_version()
    require_no_game(console)
    verified = verify_required_slots(console)
    for item in verified:
        info(f"Slot verified: {item['slot']} sha256={item['sha256']} size={item['size']} ({item['label']})")

    shadows = find_shadow_configs(console)
    if shadows:
        raise ConsoleError(
            "SHADOW_CONFIG",
            "unified autoloader config exists and would take precedence over pldmgr: " + ", ".join(shadows),
        )

    old_config = console.get_json("/get_config")
    if not isinstance(old_config, dict):
        raise ConsoleError("BAD_CONFIG", "unexpected /get_config shape")
    old_autoload = console.ftp_read(PLDMGR_AUTOLOAD_PATH, max_bytes=64 * 1024)
    backup_path = backup_path_for(args)
    backup = {
        "created_utc": utc_now(),
        "host": console.host,
        "pldmgr_version": console.version(),
        "config": {key: old_config.get(key) for key in BACKUP_CONFIG_KEYS},
        "autoload_txt_b64": (
            base64.b64encode(old_autoload).decode("ascii") if old_autoload is not None else None
        ),
        "autoload_txt_present": old_autoload is not None,
    }
    if backup_path.exists() and not args.overwrite_backup:
        info(f"Keeping existing rollback backup: {backup_path}")
    else:
        backup_path.parent.mkdir(parents=True, exist_ok=True)
        backup_path.write_text(json.dumps(backup, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        info(f"Saved rollback backup: {backup_path}")

    if config_matches_desired(old_config) and old_autoload == AUTOLOAD_FILE_TEXT.encode("utf-8"):
        info("pldmgr autoload config is already at the desired values; no write needed.")
    else:
        info("Writing pldmgr autoload config and /data/pldmgr/autoload.txt ...")
        console.set_config(DESIRED_CONFIG_PATCH)
        new_config = console.get_json("/get_config")
        new_autoload = console.ftp_read(PLDMGR_AUTOLOAD_PATH, max_bytes=64 * 1024)
        if not isinstance(new_config, dict) or not config_matches_desired(new_config):
            raise ConsoleError(
                "CONFIG_VERIFY",
                f"pldmgr config readback does not match desired values: {new_config!r}",
            )
        if new_autoload != AUTOLOAD_FILE_TEXT.encode("utf-8"):
            raise ConsoleError(
                "AUTOLOAD_FILE_VERIFY",
                f"{PLDMGR_AUTOLOAD_PATH} readback does not match the desired sequence",
            )

    info("Autostart sequence configured:")
    for part in AUTOLOAD_PARTS:
        if part.startswith("!"):
            info(f"  wait {int(part[1:]) // 1000} s")
        else:
            info(f"  launch {part}")
    info(f"  initial countdown: {AUTOLOAD_DELAY_SECONDS} s (PS button aborts)")
    info("Next: reboot once, launch the ElNino eymenhuda's Fork v1.0.7 tile, then run verify-boot.")
    return 0


def cmd_setup(console: Console, args: argparse.Namespace) -> int:
    args.install_timeout = _validate_timeout(
        args.install_timeout, "--install-timeout", 3600.0
    )
    # Fail before the first mutation if FTP or the local asset is not usable.
    console.require_version()
    require_no_game(console)
    validate_installer_asset(args.installer)
    if console.ftp_read("/data/pldmgr/pldmgr_config.txt", max_bytes=1024) is None:
        raise ConsoleError(
            "FTP_FILE_MISSING",
            "/data/pldmgr/pldmgr_config.txt not readable over FTP; is ftpsrv running?",
        )
    info("== 1/3 upload installer ==")
    cmd_upload(console, args)
    info("== 2/3 install El Nino autoloader ==")
    cmd_install(console, args)
    info("== 3/3 configure pldmgr autoload ==")
    cmd_configure(console, args)
    info()
    info("Setup complete. Reboot the PS5 once, then launch the ElNino eymenhuda's Fork v1.0.7 tile.")
    info("After launch, wait for the 5 s countdown and the short autoload sequence (about 15-20 s).")
    info("Do not launch a game or FPKG until at least 65 s after kstuff starts.")
    info("Then run: elnino_autostart.py verify-boot")
    return 0


def cmd_verify_boot(console: Console, args: argparse.Namespace) -> int:
    args.boot_timeout = _validate_timeout(args.boot_timeout, "--boot-timeout", 3600.0)
    console.require_version()
    config = console.get_json("/get_config")
    if not isinstance(config, dict) or not config_matches_desired(config):
        raise ConsoleError(
            "CONFIG_MISMATCH",
            "pldmgr config is not the configured autostart state; run `configure` or check rollback",
        )
    info(f"pldmgr {console.version()} config matches the autostart setup.")
    deadline = time.monotonic() + args.boot_timeout
    last_state = None
    last_print = 0.0
    while time.monotonic() < deadline:
        status = console.get_json("/autoload_status")
        state = status.get("state") if isinstance(status, dict) else None
        now = time.monotonic()
        if state != last_state or now - last_print >= 10:
            info(
                "  autoload: "
                f"state={state} remaining={status.get('remaining')} "
                f"done={status.get('done')}/{status.get('total')} "
                f"ok={status.get('successful')} failed={status.get('failed')} "
                f"skipped={status.get('skipped')} current={status.get('current')!r} "
                f"outcomes={status.get('outcomes')!r}"
            )
            last_state = state
            last_print = now
        if state == "done":
            if (
                status.get("failed") != 0
                or status.get("skipped") != 0
                or status.get("successful") != AUTOLOAD_PAYLOAD_COUNT
                or status.get("outcomes") != "s" * AUTOLOAD_PAYLOAD_COUNT
            ):
                raise ConsoleError(
                    "AUTOLOAD_OUTCOME",
                    f"autoload finished with unexpected outcome: {status!r}",
                )
            break
        if state in ("aborted", "failed"):
            raise ConsoleError("AUTOLOAD_INTERRUPTED", f"autoload state={state!r}: {status!r}")
        if state == "disabled":
            raise ConsoleError(
                "AUTOLOAD_DISABLED",
                "pldmgr reports autoload disabled; it may not be the El Nino-started instance or config was reset",
            )
        time.sleep(2)
    else:
        raise ConsoleError("VERIFY_TIMEOUT", f"autoload did not finish in {args.boot_timeout} s")

    processes = console.processes()
    names = process_names(processes)
    required_processes = ("pldmgr.elf", "elfldr.elf", "kstuff.elf", "shadowmountplus.elf", "ftpsrv.elf")
    missing = [name for name in required_processes if name not in names]
    if missing:
        raise ConsoleError(
            "PROCESS_MISSING",
            "autoload finished but required processes are missing: " + ", ".join(missing),
        )
    info("Processes present: " + ", ".join(required_processes))

    state = inspect_install_state(console, processes)
    if not state["installed_ok"]:
        raise ConsoleError(
            "INSTALL_STATE_BAD",
            "El Nino autoloader files or app metadata do not verify after boot",
        )
    info(f"Autoloader files verified: {AUTOLOAD_PATH} sha256={state['autoload_sha256']}")
    info(f"App metadata verified: {state['param_title']!r}")
    info("Result: one-tap autostart chain complete (ftpsrv, kstuff, ShadowMountPlus).")
    info("Wait about 1 minute after ShadowMountPlus before opening homebrew apps or GTA VI.")
    info("Do not launch a game or FPKG until at least 65 s after kstuff starts.")
    return 0


def cmd_rollback(console: Console, args: argparse.Namespace) -> int:
    backup_path = backup_path_for(args)
    if not backup_path.is_file():
        raise ConsoleError("BACKUP_MISSING", f"rollback backup not found: {backup_path}")
    try:
        backup = json.loads(backup_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConsoleError("BACKUP_INVALID", f"cannot read {backup_path}: {exc}") from None
    if not isinstance(backup, dict) or not isinstance(backup.get("config"), dict):
        raise ConsoleError("BACKUP_INVALID", f"{backup_path} has no config snapshot")

    old_config = backup["config"]
    patch: dict[str, Any] = {}
    for key in BACKUP_CONFIG_KEYS:
        if key in old_config and old_config[key] is not None:
            patch[key] = old_config[key]
    if not patch:
        raise ConsoleError("BACKUP_INVALID", "backup config has no known pldmgr keys")

    # Decode and validate the file snapshot before the first mutation.
    raw_b64 = backup.get("autoload_txt_b64")
    if raw_b64 is None:
        expected_file = None
    else:
        try:
            expected_file = base64.b64decode(raw_b64, validate=True)
        except (ValueError, TypeError) as exc:
            raise ConsoleError("BACKUP_INVALID", f"bad autoload_txt_b64: {exc}") from None
        if len(expected_file) > 64 * 1024:
            raise ConsoleError("BACKUP_INVALID", "autoload_txt_b64 is too large")

    console.require_version()
    # Fail before the first mutation if FTP is not reachable.
    console.ftp_read(PLDMGR_AUTOLOAD_PATH, max_bytes=64 * 1024)
    info(f"Restoring pldmgr config from {backup_path} ...")
    console.set_config(patch)
    if expected_file is None:
        console.ftp_delete(PLDMGR_AUTOLOAD_PATH)
    else:
        console.ftp_store(PLDMGR_AUTOLOAD_PATH, expected_file)

    restored = console.get_json("/get_config")
    if not isinstance(restored, dict):
        raise ConsoleError(
            "ROLLBACK_VERIFY",
            f"/get_config readback has unexpected type {type(restored).__name__}",
        )
    for key in BACKUP_CONFIG_KEYS:
        if key in old_config and restored.get(key) != old_config[key]:
            raise ConsoleError(
                "ROLLBACK_VERIFY",
                f"{key} readback {restored.get(key)!r} != backup {old_config[key]!r}",
            )
    actual_file = console.ftp_read(PLDMGR_AUTOLOAD_PATH, max_bytes=64 * 1024)
    if actual_file != expected_file:
        raise ConsoleError("ROLLBACK_VERIFY", f"{PLDMGR_AUTOLOAD_PATH} does not match the backup")
    info("pldmgr config and autoload.txt restored.")
    info("The ELNA00001 homescreen app and installer slot were not removed.")
    info("To remove the app: PS5 Settings -> Storage -> Delete 'ElNino eymenhuda's Fork'.")
    info("To remove the staged payload file: remove /data/elnino_autoloader/ over FTP (optional).")
    return 0


# ----- CLI ---------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Install and configure one-tap El Nino autostart for the PS5 14.42 stack.",
        epilog="Read retail-stack/docs/AUTOSTART.md before use. Never run while GTA VI is running.",
    )
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"console IPv4 (default {DEFAULT_HOST})")
    parser.add_argument("--pldmgr-port", type=int, default=DEFAULT_PLDMGR_PORT,
                        help=f"pldmgr HTTP port (default {DEFAULT_PLDMGR_PORT})")
    parser.add_argument("--ftp-port", type=int, default=DEFAULT_FTP_PORT,
                        help=f"FTP port (default {DEFAULT_FTP_PORT})")
    parser.add_argument("--io-timeout", type=float, default=8.0,
                        help="HTTP/FTP connect timeout in seconds (default 8)")
    subparsers = parser.add_subparsers(dest="command", required=True)

    status = subparsers.add_parser("status", help="read-only console and autostart status")
    status.set_defaults(func=cmd_status)

    upload = subparsers.add_parser("upload", help="upload and verify the v1.0.7 installer slot")
    upload.add_argument("--installer", type=Path, default=DEFAULT_INSTALLER,
                        help=f"local installer ELF (default {DEFAULT_INSTALLER})")
    upload.set_defaults(func=cmd_upload)

    install = subparsers.add_parser("install", help="load the installer once and verify ELNA00001")
    install.add_argument("--slot", default=None, help="installer slot key (default: auto-discover)")
    install.add_argument("--install-timeout", type=float, default=180.0,
                         help="seconds to wait for AppCache and app install (default 180)")
    install.add_argument("--force", action="store_true", help="load even if already installed")
    install.set_defaults(func=cmd_install)

    configure = subparsers.add_parser("configure", help="verify slots and enable pldmgr autoload")
    configure.add_argument("--backup", default=None,
                           help=f"rollback backup path (default {DEFAULT_BACKUP})")
    configure.add_argument("--overwrite-backup", action="store_true",
                           help="replace an existing rollback backup")
    configure.set_defaults(func=cmd_configure)

    setup = subparsers.add_parser("setup", help="upload, install and configure (GTA VI must be closed)")
    setup.add_argument("--installer", type=Path, default=DEFAULT_INSTALLER,
                       help=f"local installer ELF (default {DEFAULT_INSTALLER})")
    setup.add_argument("--slot", default=None, help="installer slot key (default: auto-discover)")
    setup.add_argument("--install-timeout", type=float, default=180.0,
                       help="seconds to wait for AppCache and app install (default 180)")
    setup.add_argument("--force", action="store_true", help="reload installer even if already installed")
    setup.add_argument("--backup", default=None,
                       help=f"rollback backup path (default {DEFAULT_BACKUP})")
    setup.add_argument("--overwrite-backup", action="store_true",
                       help="replace an existing rollback backup")
    setup.set_defaults(func=cmd_setup)

    verify = subparsers.add_parser("verify-boot", help="wait for and verify the automatic boot chain")
    verify.add_argument("--boot-timeout", type=float, default=300.0,
                        help="seconds to wait for autoload done (default 300)")
    verify.set_defaults(func=cmd_verify_boot)

    rollback = subparsers.add_parser("rollback", help="restore the saved pldmgr config and autoload.txt")
    rollback.add_argument("--backup", default=None,
                          help=f"rollback backup path (default {DEFAULT_BACKUP})")
    rollback.set_defaults(func=cmd_rollback)
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not (1 <= args.pldmgr_port <= 65535) or not (1 <= args.ftp_port <= 65535):
        parser.error("port out of range")
    if not (0 < args.io_timeout <= 120):
        parser.error("--io-timeout must be between 0 and 120 seconds")
    console = Console(args.host, args.pldmgr_port, args.ftp_port, args.io_timeout)
    try:
        return args.func(console, args)
    except ConsoleError as exc:
        print(f"ERROR: {exc.code}: {exc.message}", file=sys.stderr)
        return exc.exit_code
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
