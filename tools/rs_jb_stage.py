#!/usr/bin/env python3.11
"""Host-side staging and status tool for the PS5 14.42 full-jailbreak wrapper.

This tool is host-only. It talks to Payload Manager HTTP (:8084) and the
console FTP server (:2121) when the operator runs it. It never touches kernel
memory, never launches GTA VI, and never runs during tests.

Commands:
  status       read-only baseline and staged-file report
  json-status  same report as JSON
  stage        upload pinned autoload.elf to /data/rs/payloads and verify it
  configure    verify slots, save backup, write pldmgr autoload config
  rollback     restore pldmgr config and /data/pldmgr/autoload.txt backup
"""

from __future__ import annotations

import argparse
import base64
import binascii
import ftplib
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import elnino_autostart as ea
import rs_jb_health as health

AUTOLOAD_SIZE = 2961104
AUTOLOAD_SHA256 = "33a76cb08647876d16524e0bae8253b90e507b45f159bb41dd7e894885851529"
ELFLDR_SHA256 = "64f883bd4270f5d265df0761913db550dbe9e8910169e2e637033ed954bebea5"

DEFAULT_HOST = ea.DEFAULT_HOST
DEFAULT_PLDMGR_PORT = ea.DEFAULT_PLDMGR_PORT
DEFAULT_FTP_PORT = ea.DEFAULT_FTP_PORT
DEFAULT_TIMEOUT = 8.0

SAFE_DEST_PREFIX = "/data/rs/payloads/"
DEFAULT_DEST = "/data/rs/payloads/autoload.elf"
FALLBACK_AUTOLOADER = "/data/elnino_autoloader/autoload.elf"
DEFAULT_ASSET = (
    ea.REPO_ROOT
    / "retail-stack"
    / "xom"
    / "jailbreak-1442"
    / "el_nino"
    / "payloads"
    / "autoload.elf"
)
DEFAULT_BACKUP = (
    ea.PROJECT_RETAIL_STACK / "console-state" / "pldmgr-before-rs-jb.json"
)
MAX_ELF_BYTES = 16 * 1024 * 1024


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_dest(dest: str) -> str:
    """Restrict staging writes to a flat .elf filename under /data/rs/payloads/."""
    if not isinstance(dest, str) or not dest:
        raise ea.ConsoleError("BAD_DEST", "remote destination must be a non-empty string")
    ea.validate_remote_path(dest, code="BAD_DEST", label="remote destination")
    if not dest.startswith(SAFE_DEST_PREFIX):
        raise ea.ConsoleError(
            "BAD_DEST",
            f"remote destination must start with {SAFE_DEST_PREFIX!r}: {dest!r}",
        )
    filename = dest[len(SAFE_DEST_PREFIX):]
    if (
        not filename
        or "/" in filename
        or filename.startswith(".")
        or ".." in filename
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", filename)
        or not filename.endswith(".elf")
    ):
        raise ea.ConsoleError(
            "BAD_DEST",
            f"remote destination must be a flat .elf filename: {dest!r}",
        )
    return dest


def validate_asset(
    path: Path,
    expected_size: int = AUTOLOAD_SIZE,
    expected_sha256: str = AUTOLOAD_SHA256,
) -> dict[str, Any]:
    """Validate the local payload ELF before any upload."""
    path = Path(path)
    if not path.is_file():
        raise ea.ConsoleError("ASSET_MISSING", f"payload asset not found: {path}")
    data = path.read_bytes()
    if len(data) != expected_size:
        raise ea.ConsoleError(
            "ASSET_SIZE_MISMATCH",
            f"{path} is {len(data)} bytes; expected {expected_size}",
        )
    digest = sha256_bytes(data)
    if digest != expected_sha256:
        raise ea.ConsoleError(
            "ASSET_HASH_MISMATCH",
            f"{path} SHA-256 is {digest}; expected {expected_sha256}",
        )
    if len(data) < 4 or data[:4] != b"\x7fELF":
        raise ea.ConsoleError("ASSET_NOT_ELF", f"{path} is not an ELF file")
    return {
        "path": str(path),
        "size": len(data),
        "sha256": digest,
        "data": data,
    }


def ftp_makedirs(console: Any, remote_dir: str) -> None:
    """Create a remote directory tree, ignoring existing-directory errors."""
    parts = [part for part in remote_dir.split("/") if part]
    if not parts:
        return
    ftp = console._ftp_open()
    try:
        current = ""
        for part in parts:
            current += "/" + part
            try:
                ftp.mkd(current)
            except ftplib.error_perm as exc:
                text = str(exc)
                if not ("exists" in text.lower() or text.startswith("521")):
                    raise ea.ConsoleError("FTP_ERROR", f"MKD {current}: {exc}") from None
    finally:
        console._ftp_close(ftp)


def _ftp_rename(console: Any, source: str, dest: str) -> None:
    """Rename a verified temporary upload into place; keep dest on failure."""
    ea.validate_remote_path(source)
    ea.validate_remote_path(dest)
    ftp = console._ftp_open()
    try:
        try:
            ftp.rename(source, dest)
        except (ftplib.Error, OSError, EOFError) as exc:
            raise ea.ConsoleError(
                "STAGE_REPLACE",
                f"RNFR/RNTO {source} -> {dest} failed: {exc}",
            ) from None
    finally:
        console._ftp_close(ftp)


def remote_file_info(console: Any, remote_path: str) -> Optional[dict[str, Any]]:
    """Return {path,size,sha256} for a remote file, or None when absent."""
    remote_path = ea.validate_remote_path(remote_path)
    try:
        digest, size = console.ftp_hash(remote_path, max_bytes=MAX_ELF_BYTES)
    except ea.ConsoleError as exc:
        if exc.code == "REMOTE_FILE_MISSING":
            return None
        raise
    return {"path": remote_path, "size": size, "sha256": digest}


def _matches_pinned(
    info: Optional[dict[str, Any]],
    size: int = AUTOLOAD_SIZE,
    sha256: str = AUTOLOAD_SHA256,
) -> bool:
    return bool(info and info.get("size") == size and info.get("sha256") == sha256)


def stage_asset(
    console: Any,
    asset_path: Path,
    dest: str = DEFAULT_DEST,
    reuse_autoloader: bool = False,
    expected_size: int = AUTOLOAD_SIZE,
    expected_sha256: str = AUTOLOAD_SHA256,
) -> dict[str, Any]:
    """Upload the pinned payload to dest via a verified temporary file."""
    dest = validate_dest(dest)
    asset = validate_asset(asset_path, expected_size=expected_size, expected_sha256=expected_sha256)
    data = asset["data"]

    current = remote_file_info(console, dest)
    if _matches_pinned(current, expected_size, expected_sha256):
        return {
            "ok": True,
            "command": "stage",
            "host": console.host,
            "dest": dest,
            "uploaded": False,
            "reused": False,
            "already_present": True,
            "verified": True,
            "size": current["size"],
            "sha256": current["sha256"],
        }

    reused_source = False
    if reuse_autoloader:
        fallback = remote_file_info(console, FALLBACK_AUTOLOADER)
        if _matches_pinned(fallback, expected_size, expected_sha256) and fallback is not None:
            fallback_data = console.ftp_read(FALLBACK_AUTOLOADER, max_bytes=MAX_ELF_BYTES)
            if fallback_data is None:
                raise ea.ConsoleError(
                    "STAGE_VERIFY", f"cannot read verified fallback {FALLBACK_AUTOLOADER}"
                )
            if (
                len(fallback_data) != expected_size
                or sha256_bytes(fallback_data) != expected_sha256
            ):
                raise ea.ConsoleError(
                    "STAGE_VERIFY",
                    f"fallback {FALLBACK_AUTOLOADER} changed while copying",
                )
            data = fallback_data
            reused_source = True

    remote_dir = dest.rsplit("/", 1)[0]
    temp = dest + ".upload.tmp"
    ftp_makedirs(console, remote_dir)
    renamed = False
    try:
        console.ftp_store(temp, data)
        staged = remote_file_info(console, temp)
        if not staged:
            raise ea.ConsoleError("STAGE_VERIFY", f"{temp} is missing after upload")
        if staged["size"] != expected_size or staged["sha256"] != expected_sha256:
            raise ea.ConsoleError(
                "STAGE_VERIFY",
                f"{temp} read-back mismatch: size={staged['size']} sha256={staged['sha256']}",
            )
        _ftp_rename(console, temp, dest)
        renamed = True
    except Exception:
        if not renamed:
            # Keep any existing destination untouched; remove only our temp file.
            try:
                console.ftp_delete(temp)
            except Exception:
                pass
        raise

    after = remote_file_info(console, dest)
    if not after:
        raise ea.ConsoleError("STAGE_VERIFY", f"{dest} is missing after replace")
    if after["size"] != expected_size or after["sha256"] != expected_sha256:
        raise ea.ConsoleError(
            "STAGE_VERIFY",
            f"{dest} read-back mismatch: size={after['size']} sha256={after['sha256']}",
        )

    return {
        "ok": True,
        "command": "stage",
        "host": console.host,
        "dest": dest,
        "uploaded": True,
        "reused": reused_source,
        "source": "fallback" if reused_source else "asset",
        "replaced": current is not None,
        "verified": True,
        "size": after["size"],
        "sha256": after["sha256"],
    }


def _local_asset_status(path: Path) -> dict[str, Any]:
    out: dict[str, Any] = {"path": str(path), "present": path.is_file(), "valid": False}
    try:
        info = validate_asset(path)
        out.update({"valid": True, "size": info["size"], "sha256": info["sha256"]})
    except ea.ConsoleError as exc:
        out["error"] = exc.code
        if path.is_file():
            out["size"] = path.stat().st_size
    return out


def _remote_asset_status(console: Any, path: str) -> dict[str, Any]:
    try:
        info = remote_file_info(console, path)
    except ea.ConsoleError as exc:
        return {"path": path, "present": False, "matches": False, "error": exc.code}
    if info is None:
        return {"path": path, "present": False, "matches": False}
    return {
        "path": path,
        "present": True,
        "size": info["size"],
        "sha256": info["sha256"],
        "matches": info["size"] == AUTOLOAD_SIZE and info["sha256"] == AUTOLOAD_SHA256,
    }


def _selected_config(config: dict[str, Any]) -> dict[str, Any]:
    keys = ("AUTOLOAD_ENABLED", "AUTO_BROWSER_OPEN", "AUTOLOAD_DELAY", "AUTOLOAD_LIST")
    return {key: config.get(key) for key in keys}


def _ftp_status(console: Any) -> tuple[bool, Optional[str]]:
    """Read one small file to test FTP without writing anything."""
    try:
        # Reading a missing file is fine; a connection error is not.
        console.ftp_read(ea.PLDMGR_AUTOLOAD_PATH, max_bytes=64 * 1024)
        return True, None
    except ea.ConsoleError as exc:
        return False, exc.code


def _require_stack_ready(console: Any, pldmgr_version: str) -> None:
    """Refuse staging/config writes unless services and FTP are healthy."""
    blockers = health.health_blockers(
        pldmgr_version=pldmgr_version,
        processes=console.processes(),
        ftp_reachable=_ftp_status(console)[0],
        require_slots=False,
    )
    if blockers:
        raise ea.ConsoleError(
            "STACK_UNHEALTHY",
            "console preflight failed: " + health.describe_blockers(blockers),
        )


def gather_status(console: Any, asset_path: Path = DEFAULT_ASSET) -> dict[str, Any]:
    """Collect read-only pldmgr, FTP, payload-slot, and staged-asset state."""
    version = console.version()
    processes = console.processes()
    config = console.get_json("/get_config")
    autoload_status = console.get_json("/autoload_status")
    slots = console.slots()

    ftp_reachable, ftp_error = _ftp_status(console)

    staged = _remote_asset_status(console, DEFAULT_DEST)
    fallback = _remote_asset_status(console, FALLBACK_AUTOLOADER)
    slot_list = [
        {"slot": str(item.get("slot")), "path": str(item.get("path"))}
        for item in slots
    ]
    blockers = health.health_blockers(
        pldmgr_version=version,
        processes=processes,
        ftp_reachable=ftp_reachable,
        slots=slot_list,
        require_slots=True,
    )
    healthy = not blockers
    return {
        "ok": healthy,
        "healthy": healthy,
        "blockers": blockers,
        "command": "status",
        "host": console.host,
        "pldmgr_version": version,
        "processes": processes,
        "process_names": sorted(ea.process_names(processes)),
        "config": _selected_config(config if isinstance(config, dict) else {}),
        "autoload_status": autoload_status,
        "slots": slot_list,
        "slot_count": len(slot_list),
        "ftp_reachable": ftp_reachable,
        "ftp_error": ftp_error,
        "staged": staged,
        "fallback": fallback,
        "local_asset": _local_asset_status(Path(asset_path)),
    }


def _print_status_text(result: dict[str, Any]) -> None:
    print(f"Console: {result['host']}")
    print(f"pldmgr: {result['pldmgr_version']}")
    print(f"Healthy: {'yes' if result.get('healthy') else 'no'}")
    if result.get("blockers"):
        print("Blockers: " + ", ".join(result["blockers"]))
    print("Processes: " + ", ".join(result["process_names"]))
    print("Config: " + json.dumps(result["config"], sort_keys=True))
    status = result["autoload_status"] if isinstance(result["autoload_status"], dict) else {}
    print(
        "Autoload: "
        f"state={status.get('state')!r} done={status.get('done')}/{status.get('total')} "
        f"ok={status.get('successful')} failed={status.get('failed')} "
        f"outcomes={status.get('outcomes')!r}"
    )
    print(f"Slots: {result['slot_count']}")
    for item in result["slots"]:
        print(f"  {item['slot']}: {item['path']}")
    print(f"FTP reachable: {'yes' if result['ftp_reachable'] else 'no'}")
    staged = result["staged"]
    if staged.get("present"):
        print(
            f"Staged {DEFAULT_DEST}: size={staged.get('size')} "
            f"sha256={staged.get('sha256')} matches={staged.get('matches')}"
        )
    else:
        print(f"Staged {DEFAULT_DEST}: missing")
    fallback = result["fallback"]
    if fallback.get("present"):
        print(
            f"Fallback {FALLBACK_AUTOLOADER}: size={fallback.get('size')} "
            f"sha256={fallback.get('sha256')} matches={fallback.get('matches')}"
        )
    local = result["local_asset"]
    print(
        f"Local asset: {local['path']} present={'yes' if local['present'] else 'no'} "
        f"valid={'yes' if local['valid'] else 'no'}"
    )


def cmd_status(console: Any, args: argparse.Namespace) -> int:
    result = gather_status(console, getattr(args, "asset", DEFAULT_ASSET))
    _print_status_text(result)
    return 0 if result["healthy"] else 1


def cmd_json_status(console: Any, args: argparse.Namespace) -> int:
    result = gather_status(console, getattr(args, "asset", DEFAULT_ASSET))
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["healthy"] else 1


def cmd_stage(console: Any, args: argparse.Namespace) -> int:
    version = console.require_version()
    ea.require_no_game(console)
    _require_stack_ready(console, version)
    result = stage_asset(
        console,
        Path(args.asset),
        dest=args.dest,
        reuse_autoloader=args.reuse_autoloader,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def backup_path_for(args: argparse.Namespace) -> Path:
    return Path(args.backup).expanduser() if getattr(args, "backup", None) else DEFAULT_BACKUP


def cmd_configure(console: Any, args: argparse.Namespace) -> int:
    version = console.require_version()
    ea.require_no_game(console)
    _require_stack_ready(console, version)
    verified = ea.verify_required_slots(console)
    shadows = ea.find_shadow_configs(console)
    if shadows:
        raise ea.ConsoleError(
            "SHADOW_CONFIG",
            "unified autoloader config would take precedence: " + ", ".join(shadows),
        )

    old_config = console.get_json("/get_config")
    if not isinstance(old_config, dict):
        raise ea.ConsoleError("BAD_CONFIG", "unexpected /get_config shape")
    old_autoload = console.ftp_read(ea.PLDMGR_AUTOLOAD_PATH, max_bytes=64 * 1024)

    backup_path = backup_path_for(args)
    backup = {
        "created_utc": utc_now(),
        "host": console.host,
        "pldmgr_version": console.version(),
        "config": {key: old_config.get(key) for key in ea.BACKUP_CONFIG_KEYS},
        "autoload_txt_b64": (
            base64.b64encode(old_autoload).decode("ascii") if old_autoload is not None else None
        ),
        "autoload_txt_present": old_autoload is not None,
    }
    backup_written = False
    if backup_path.exists() and not getattr(args, "overwrite_backup", False):
        backup_note = "kept_existing"
    else:
        backup_path.parent.mkdir(parents=True, exist_ok=True)
        backup_path.write_text(json.dumps(backup, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        backup_written = True
        backup_note = "written"

    changed = False
    desired_bytes = ea.AUTOLOAD_FILE_TEXT.encode("utf-8")
    if not (ea.config_matches_desired(old_config) and old_autoload == desired_bytes):
        console.set_config(ea.DESIRED_CONFIG_PATCH)
        changed = True
        new_config = console.get_json("/get_config")
        new_autoload = console.ftp_read(ea.PLDMGR_AUTOLOAD_PATH, max_bytes=64 * 1024)
        if not isinstance(new_config, dict) or not ea.config_matches_desired(new_config):
            raise ea.ConsoleError(
                "CONFIG_VERIFY",
                f"pldmgr config readback mismatch: {new_config!r}",
            )
        if new_autoload != desired_bytes:
            raise ea.ConsoleError(
                "AUTOLOAD_FILE_VERIFY",
                f"{ea.PLDMGR_AUTOLOAD_PATH} readback does not match the desired sequence",
            )

    result = {
        "ok": True,
        "command": "configure",
        "host": console.host,
        "backup_path": str(backup_path),
        "backup": backup_note,
        "changed": changed,
        "slots_verified": [
            {"slot": item["slot"], "size": item["size"], "sha256": item["sha256"]}
            for item in verified
        ],
        "autoload_parts": list(ea.AUTOLOAD_PARTS),
        "config": _selected_config(ea.DESIRED_CONFIG_PATCH),
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def cmd_rollback(console: Any, args: argparse.Namespace) -> int:
    backup_path = backup_path_for(args)
    if not backup_path.is_file():
        raise ea.ConsoleError("BACKUP_MISSING", f"rollback backup not found: {backup_path}")
    try:
        backup = json.loads(backup_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ea.ConsoleError("BACKUP_INVALID", f"cannot read {backup_path}: {exc}") from None
    if not isinstance(backup, dict) or not isinstance(backup.get("config"), dict):
        raise ea.ConsoleError("BACKUP_INVALID", f"{backup_path} has no config snapshot")

    old_config = backup["config"]
    patch: dict[str, Any] = {}
    for key in ea.BACKUP_CONFIG_KEYS:
        if key in old_config and old_config[key] is not None:
            patch[key] = old_config[key]
    if not patch:
        raise ea.ConsoleError("BACKUP_INVALID", "backup config has no known pldmgr keys")

    raw_b64 = backup.get("autoload_txt_b64")
    expected_file: Optional[bytes] = None
    if raw_b64 is not None:
        if not isinstance(raw_b64, str):
            raise ea.ConsoleError("BACKUP_INVALID", "autoload_txt_b64 must be text")
        try:
            expected_file = base64.b64decode(raw_b64, validate=True)
        except (ValueError, TypeError, binascii.Error) as exc:
            raise ea.ConsoleError("BACKUP_INVALID", f"bad autoload_txt_b64: {exc}") from None

    # Validate the backup, version, game state, and FTP before mutation.
    console.require_version()
    ea.require_no_game(console)
    console.ftp_read(ea.PLDMGR_AUTOLOAD_PATH, max_bytes=64 * 1024)

    console.set_config(patch)
    if expected_file is None:
        console.ftp_delete(ea.PLDMGR_AUTOLOAD_PATH)
    else:
        console.ftp_store(ea.PLDMGR_AUTOLOAD_PATH, expected_file)

    restored = console.get_json("/get_config")
    if not isinstance(restored, dict):
        raise ea.ConsoleError(
            "ROLLBACK_VERIFY",
            f"unexpected /get_config shape after rollback: {type(restored).__name__}",
        )
    for key in ea.BACKUP_CONFIG_KEYS:
        if key in old_config and restored.get(key) != old_config[key]:
            raise ea.ConsoleError(
                "ROLLBACK_VERIFY",
                f"{key} readback {restored.get(key)!r} != backup {old_config[key]!r}",
            )
    actual_file = console.ftp_read(ea.PLDMGR_AUTOLOAD_PATH, max_bytes=64 * 1024)
    if actual_file != expected_file:
        raise ea.ConsoleError("ROLLBACK_VERIFY", f"{ea.PLDMGR_AUTOLOAD_PATH} does not match the backup")

    result = {
        "ok": True,
        "command": "rollback",
        "host": console.host,
        "backup_path": str(backup_path),
        "restored_keys": sorted(patch),
        "autoload_restored": expected_file is not None,
        "config": _selected_config(restored),
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Stage and configure the PS5 14.42 full-jailbreak payload path.",
    )
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"console IPv4 (default {DEFAULT_HOST})")
    parser.add_argument("--pldmgr-port", type=int, default=DEFAULT_PLDMGR_PORT,
                        help=f"pldmgr HTTP port (default {DEFAULT_PLDMGR_PORT})")
    parser.add_argument("--ftp-port", type=int, default=DEFAULT_FTP_PORT,
                        help=f"FTP port (default {DEFAULT_FTP_PORT})")
    parser.add_argument("--io-timeout", type=float, default=DEFAULT_TIMEOUT,
                        help=f"HTTP/FTP timeout in seconds (default {DEFAULT_TIMEOUT:g})")
    sub = parser.add_subparsers(dest="command", required=True)

    status = sub.add_parser("status", help="read-only console baseline summary")
    status.add_argument("--asset", type=Path, default=DEFAULT_ASSET,
                        help="local payload path used for the local-asset check")
    status.set_defaults(func=cmd_status)

    json_status = sub.add_parser("json-status", help="read-only baseline as JSON")
    json_status.add_argument("--asset", type=Path, default=DEFAULT_ASSET,
                             help="local payload path used for the local-asset check")
    json_status.set_defaults(func=cmd_json_status)

    stage = sub.add_parser("stage", help="upload and verify autoload.elf over FTP")
    stage.add_argument("--asset", type=Path, default=DEFAULT_ASSET,
                       help=f"local autoload.elf (default {DEFAULT_ASSET})")
    stage.add_argument("--dest", default=DEFAULT_DEST,
                       help=f"remote destination (default {DEFAULT_DEST})")
    stage.add_argument("--reuse-autoloader", action="store_true",
                       help=f"reuse {FALLBACK_AUTOLOADER} if it already matches")
    stage.set_defaults(func=cmd_stage)

    configure = sub.add_parser("configure", help="verify slots and configure pldmgr autoload")
    configure.add_argument("--backup", default=None,
                           help=f"rollback backup (default {DEFAULT_BACKUP})")
    configure.add_argument("--overwrite-backup", action="store_true",
                           help="replace an existing rollback backup")
    configure.set_defaults(func=cmd_configure)

    rollback = sub.add_parser("rollback", help="restore pldmgr config and autoload.txt")
    rollback.add_argument("--backup", default=None,
                          help=f"rollback backup (default {DEFAULT_BACKUP})")
    rollback.set_defaults(func=cmd_rollback)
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
