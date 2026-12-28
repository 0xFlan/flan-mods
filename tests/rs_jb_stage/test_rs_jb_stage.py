#!/usr/bin/env python3.11
"""Unit tests for the host-side rs_jb_stage tool.  No console or network."""

from __future__ import annotations

import base64
import contextlib
import ftplib
import hashlib
import io
import json
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import elnino_autostart as ea  # noqa: E402
import rs_jb_health as health  # noqa: E402
import rs_jb_stage as rs  # noqa: E402


class FakeFTP:
    def __init__(self, console: "FakeConsole"):
        self.console = console

    def mkd(self, path: str) -> None:
        if path in self.console.dirs:
            raise ftplib.error_perm("550 File exists")
        self.console.mkd_calls.append(path)
        self.console.dirs.add(path)

    def rename(self, source: str, dest: str) -> None:
        if source not in self.console.files:
            raise ftplib.error_perm(f"550 {source} not found")
        self.console.files[dest] = self.console.files.pop(source)
        self.console.hash_map.pop(source, None)
        self.console.rename_calls.append((source, dest))


class FakeConsole:
    def __init__(
        self,
        version: str = "0.6.6",
        processes: list[dict] | None = None,
        config: dict | None = None,
        autoload_status: dict | None = None,
        slots_data: list[dict] | None = None,
        hash_map: dict[str, tuple[str, int]] | None = None,
        files: dict[str, bytes] | None = None,
        ftp_unavailable: bool = False,
        corrupt_store: bool = False,
    ):
        self.host = "192.168.4.103"
        self.pldmgr_port = 8084
        self.ftp_port = 2121
        self.timeout = 8.0
        self.version_value = version
        self._processes = deepcopy(
            processes
            if processes is not None
            else [
                {"name": "pldmgr.elf", "pid": 10},
                {"name": "elfldr.elf", "pid": 11},
                {"name": "kstuff.elf", "pid": 12},
                {"name": "shadowmountplus.elf", "pid": 13},
                {"name": "ftpsrv.elf", "pid": 14},
            ]
        )
        self.config = deepcopy(
            config
            if config is not None
            else {
                "AUTOLOAD_ENABLED": False,
                "AUTO_BROWSER_OPEN": False,
                "AUTOLOAD_DELAY": 5,
                "AUTOLOAD_LIST": "",
            }
        )
        self.autoload_status = deepcopy(
            autoload_status
            if autoload_status is not None
            else {
                "state": "disabled",
                "done": 0,
                "total": 0,
                "successful": 0,
                "failed": 0,
                "skipped": 0,
                "outcomes": "",
            }
        )
        self.slots_data = deepcopy(slots_data or [])
        self.hash_map = dict(hash_map or {})
        self.files = dict(files or {})
        self.ftp_unavailable = ftp_unavailable
        self.corrupt_store = corrupt_store
        self.config_writes = 0
        self.set_config_calls: list[dict] = []
        self.ftp_store_calls: list[str] = []
        self.ftp_delete_calls: list[str] = []
        self.rename_calls: list[tuple[str, str]] = []
        self.mkd_calls: list[str] = []
        self.dirs: set[str] = set()

    def version(self) -> str:
        return self.version_value

    def require_version(self) -> str:
        if self.version_value != ea.PLDMGR_VERSION:
            raise ea.ConsoleError(
                "PLDMGR_VERSION",
                f"pldmgr version is {self.version_value!r}; expected {ea.PLDMGR_VERSION!r}",
            )
        return self.version_value

    def processes(self) -> list[dict]:
        return deepcopy(self._processes)

    def get_json(self, path: str):
        if path == "/get_config":
            return deepcopy(self.config)
        if path == "/autoload_status":
            return deepcopy(self.autoload_status)
        raise AssertionError(f"unexpected GET {path}")

    def slots(self) -> list[dict]:
        return deepcopy(self.slots_data)

    def set_config(self, patch: dict) -> None:
        self.config_writes += 1
        self.set_config_calls.append(deepcopy(patch))
        self.config.update(patch)
        if "AUTOLOAD_LIST" in patch:
            parts = str(patch["AUTOLOAD_LIST"]).split(",")
            self.files[ea.PLDMGR_AUTOLOAD_PATH] = ("\n".join(parts) + "\n").encode("utf-8")

    def _check_ftp(self) -> None:
        if self.ftp_unavailable:
            raise ea.ConsoleError("FTP_UNAVAILABLE", "anonymous FTP unavailable")

    def _ftp_open(self):
        self._check_ftp()
        return FakeFTP(self)

    def _ftp_close(self, ftp) -> None:
        return None

    def ftp_read(self, path: str, max_bytes: int = 16 * 1024 * 1024):
        self._check_ftp()
        data = self.files.get(path)
        if data is not None and len(data) > max_bytes:
            raise ea.ConsoleError("FTP_TOO_LARGE", f"RETR {path} exceeds {max_bytes} bytes")
        return data

    def ftp_hash(self, path: str, max_bytes: int = 32 * 1024 * 1024) -> tuple[str, int]:
        self._check_ftp()
        if path in self.hash_map:
            return self.hash_map[path]
        if path in self.files:
            data = self.files[path]
            if len(data) > max_bytes:
                raise ea.ConsoleError("FTP_TOO_LARGE", f"RETR {path} exceeds {max_bytes} bytes")
            return hashlib.sha256(data).hexdigest(), len(data)
        raise ea.ConsoleError("REMOTE_FILE_MISSING", f"FTP file not found: {path}")

    def ftp_store(self, path: str, data: bytes) -> None:
        self._check_ftp()
        self.ftp_store_calls.append(path)
        self.files[path] = b"corrupted" if self.corrupt_store else data
        self.hash_map.pop(path, None)

    def ftp_delete(self, path: str) -> None:
        self._check_ftp()
        self.ftp_delete_calls.append(path)
        self.files.pop(path, None)
        self.hash_map.pop(path, None)


def add_required_slots(console: FakeConsole) -> None:
    for slot, path_prefix, expected_sha, expected_size, _label in ea.REQUIRED_SLOTS:
        path = path_prefix + "payload.elf"
        console.slots_data.append({"slot": slot, "path": path, "filename": "payload.elf"})
        console.hash_map[path] = (expected_sha, expected_size)


class StageToolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmpdir = Path(self.tmp.name)

    def fixture_asset(self) -> tuple[Path, bytes, str]:
        data = b"\x7fELF" + b"fake-payload-for-tests"
        path = self.tmpdir / "autoload.elf"
        path.write_bytes(data)
        return path, data, hashlib.sha256(data).hexdigest()

    def assert_console_error(self, code: str, fn, *args, **kwargs) -> ea.ConsoleError:
        with self.assertRaises(ea.ConsoleError) as cm:
            fn(*args, **kwargs)
        self.assertEqual(cm.exception.code, code, cm.exception.message)
        return cm.exception

    def test_validate_asset_accepts_good_and_rejects_bad(self) -> None:
        path, data, digest = self.fixture_asset()
        info = rs.validate_asset(path, expected_size=len(data), expected_sha256=digest)
        self.assertEqual(info["size"], len(data))
        self.assertEqual(info["sha256"], digest)
        self.assertEqual(info["data"], data)

        self.assert_console_error(
            "ASSET_MISSING",
            rs.validate_asset,
            self.tmpdir / "missing.elf",
            expected_size=len(data),
            expected_sha256=digest,
        )
        self.assert_console_error(
            "ASSET_SIZE_MISMATCH",
            rs.validate_asset,
            path,
            expected_size=len(data) + 1,
            expected_sha256=digest,
        )
        self.assert_console_error(
            "ASSET_HASH_MISMATCH",
            rs.validate_asset,
            path,
            expected_size=len(data),
            expected_sha256="0" * 64,
        )
        bad_magic = self.tmpdir / "notelf.bin"
        bad_magic.write_bytes(b"AAAA" + b"x" * 10)
        self.assert_console_error(
            "ASSET_NOT_ELF",
            rs.validate_asset,
            bad_magic,
            expected_size=14,
            expected_sha256=hashlib.sha256(bad_magic.read_bytes()).hexdigest(),
        )

    def test_stage_uploads_to_dest_and_verifies_readback(self) -> None:
        path, data, digest = self.fixture_asset()
        console = FakeConsole()
        result = rs.stage_asset(
            console,
            path,
            dest="/data/rs/payloads/autoload.elf",
            expected_size=len(data),
            expected_sha256=digest,
        )
        self.assertTrue(result["ok"])
        self.assertTrue(result["uploaded"])
        self.assertTrue(result["verified"])
        self.assertFalse(result["reused"])
        self.assertEqual(result["dest"], "/data/rs/payloads/autoload.elf")
        self.assertEqual(result["size"], len(data))
        self.assertEqual(result["sha256"], digest)
        self.assertEqual(console.files["/data/rs/payloads/autoload.elf"], data)
        self.assertIn("/data/rs/payloads", console.dirs)
        temp = "/data/rs/payloads/autoload.elf.upload.tmp"
        self.assertEqual(console.ftp_store_calls, [temp])
        self.assertEqual(console.ftp_delete_calls, [])
        self.assertEqual(console.rename_calls, [(temp, "/data/rs/payloads/autoload.elf")])
        self.assertNotIn(temp, console.files)

        # A second stage sees the pinned file and does not upload again.
        again = rs.stage_asset(
            console,
            path,
            dest="/data/rs/payloads/autoload.elf",
            expected_size=len(data),
            expected_sha256=digest,
        )
        self.assertFalse(again["uploaded"])
        self.assertTrue(again.get("already_present"))
        self.assertEqual(len(console.ftp_store_calls), 1)

    def test_stage_readback_mismatch_deletes_only_temp_file(self) -> None:
        path, data, digest = self.fixture_asset()
        dest = "/data/rs/payloads/autoload.elf"
        temp = dest + ".upload.tmp"
        console = FakeConsole(corrupt_store=True)
        self.assert_console_error(
            "STAGE_VERIFY",
            rs.stage_asset,
            console,
            path,
            expected_size=len(data),
            expected_sha256=digest,
        )
        self.assertEqual(console.ftp_delete_calls, [temp])
        self.assertNotIn(temp, console.files)
        self.assertNotIn(dest, console.files)
        self.assertEqual(console.rename_calls, [])

    def test_stage_failure_preserves_preexisting_destination(self) -> None:
        path, data, digest = self.fixture_asset()
        dest = "/data/rs/payloads/autoload.elf"
        temp = dest + ".upload.tmp"
        old = b"old-file"
        console = FakeConsole(corrupt_store=True, files={dest: old})
        self.assert_console_error(
            "STAGE_VERIFY",
            rs.stage_asset,
            console,
            path,
            dest=dest,
            expected_size=len(data),
            expected_sha256=digest,
        )
        self.assertEqual(console.files.get(dest), old)
        self.assertEqual(console.ftp_delete_calls, [temp])
        self.assertEqual(console.rename_calls, [])

    def test_stage_can_reuse_matching_fallback_autoloader(self) -> None:
        path, data, digest = self.fixture_asset()
        dest = "/data/rs/payloads/autoload.elf"
        console = FakeConsole(files={rs.FALLBACK_AUTOLOADER: data})
        result = rs.stage_asset(
            console,
            path,
            dest=dest,
            reuse_autoloader=True,
            expected_size=len(data),
            expected_sha256=digest,
        )
        self.assertTrue(result["reused"])
        self.assertTrue(result["uploaded"])
        self.assertEqual(result["source"], "fallback")
        self.assertEqual(result["dest"], dest)
        self.assertEqual(console.files[dest], data)
        self.assertEqual(console.ftp_store_calls, [dest + ".upload.tmp"])

        # If the fallback is missing, stage uploads the local asset to dest.
        console2 = FakeConsole()
        result2 = rs.stage_asset(
            console2,
            path,
            dest=dest,
            reuse_autoloader=True,
            expected_size=len(data),
            expected_sha256=digest,
        )
        self.assertFalse(result2["reused"])
        self.assertTrue(result2["uploaded"])
        self.assertEqual(result2["source"], "asset")
        self.assertIn(dest, console2.files)

    def test_stage_rejects_unsafe_destination_paths(self) -> None:
        path, data, digest = self.fixture_asset()
        bad_dests = (
            "/data/elnino_autoloader/autoload.elf",
            "/data/rs/payloads/../autoload.elf",
            "/data/rs/payloads/sub/autoload.elf",
            "/data/rs/payloads/autoload.txt",
            "/data/rs/payloads/.hidden.elf",
            "/data/rs/payloads/",
            "/data/rs/payloads/autoload.elf.bak",
            "data/rs/payloads/autoload.elf",
            "/data/rs/payloads/autoload\r\nSITE CHMOD 777 x.elf",
            "/data/rs/payloads/autoload x.elf",
            "/data/rs/payloads/autoload\x7f.elf",
            "",
        )
        for dest in bad_dests:
            with self.subTest(dest=dest):
                console = FakeConsole()
                self.assert_console_error(
                    "BAD_DEST",
                    rs.stage_asset,
                    console,
                    path,
                    dest=dest,
                    expected_size=len(data),
                    expected_sha256=digest,
                )
                self.assertEqual(console.ftp_store_calls, [])
                self.assertEqual(console.ftp_delete_calls, [])

    def test_remote_path_validator_and_ftp_calls_reject_unsafe_paths(self) -> None:
        good = "/data/rs/payloads/autoload.elf"
        self.assertEqual(ea.validate_remote_path(good), good)
        # Spaces stay allowed in general slot paths; the flat --dest basename
        # rejects them separately in validate_dest.
        slot_with_space = "/data/pldmgr/payloads/local/rs tile/payload.elf"
        self.assertEqual(
            ea.validate_remote_path(
                slot_with_space, prefix="/data/pldmgr/payloads/"
            ),
            slot_with_space,
        )
        for bad in (
            "relative/path.elf",
            "/data/rs/payloads/../autoload.elf",
            "/data/rs/payloads/./autoload.elf",
            "/data/rs/payloads//autoload.elf",
            "/data/rs/payloads/autoload.elf\r\nSITE CHMOD 777 x.elf",
            "/data/rs/payloads/autoload.elf\x00",
            "/data/rs/payloads/autoload\x7f.elf",
            "/data/rs/payloads\\autoload.elf",
            "/data/rs/payloads/",
            "",
        ):
            with self.subTest(path=bad):
                self.assert_console_error("BAD_REMOTE_PATH", ea.validate_remote_path, bad)

        prefix = "/data/pldmgr/payloads/"
        for bad in (
            "/data/pldmgr/payloads/../evil.elf",
            "/data/pldmgr/payloads/./evil.elf",
            "/data/pldmgr/payloads//evil.elf",
            "/data/pldmgr/other/evil.elf",
            "/data/pldmgr/payloads/",
            "/data/pldmgr/payloads/evil.elf\r\n",
        ):
            with self.subTest(slot_path=bad):
                self.assert_console_error(
                    "BAD_SLOT_PATH",
                    lambda path=bad: ea.validate_remote_path(
                        path, prefix=prefix, code="BAD_SLOT_PATH"
                    ),
                )

        # Real Console FTP methods validate before opening a network connection.
        real_console = ea.Console("127.0.0.1", 1, 1, 0.01)
        self.assert_console_error(
            "BAD_REMOTE_PATH", real_console.ftp_read, "/data/../autoload.elf"
        )
        self.assert_console_error(
            "BAD_REMOTE_PATH", real_console.ftp_hash, "/data/rs/payloads/x\n"
        )
        self.assert_console_error(
            "BAD_REMOTE_PATH", real_console.ftp_store, "/data/rs/payloads/../x", b"x"
        )
        self.assert_console_error(
            "BAD_REMOTE_PATH", real_console.ftp_delete, "/data/rs/payloads/\x7fx"
        )

        console = FakeConsole()
        bad_item = {
            "slot": "local/bad",
            "filename": "payload.elf",
            "path": "/data/pldmgr/payloads/../evil/payload.elf",
        }
        self.assert_console_error(
            "BAD_SLOT_PATH", ea.verify_installer_slot, console, bad_item
        )

    def test_configure_rejects_bad_slot_path_before_write(self) -> None:
        console = self.configure_console()
        old_path = console.slots_data[0]["path"]
        bad_path = "/data/pldmgr/payloads/local/kstuff/../evil/payload.elf"
        console.hash_map[bad_path] = console.hash_map.pop(old_path)
        console.slots_data[0]["path"] = bad_path
        self.assert_console_error(
            "SLOT_PATH_MISMATCH",
            rs.cmd_configure,
            console,
            self.configure_args(self.tmpdir / "b-slot-path.json"),
        )
        self.assertEqual(console.config_writes, 0)

    def test_stage_rejects_bad_remote_dest_when_reuse_disabled(self) -> None:
        path, data, digest = self.fixture_asset()
        console = FakeConsole(files={rs.FALLBACK_AUTOLOADER: data})
        result = rs.stage_asset(
            console,
            path,
            dest="/data/rs/payloads/autoload.elf",
            reuse_autoloader=False,
            expected_size=len(data),
            expected_sha256=digest,
        )
        self.assertTrue(result["uploaded"])
        self.assertFalse(result["reused"])
        self.assertIn("/data/rs/payloads/autoload.elf", console.files)

    def test_cmd_stage_checks_version_and_game_before_write(self) -> None:
        path, data, digest = self.fixture_asset()
        args = type(
            "Args",
            (),
            {"asset": path, "dest": rs.DEFAULT_DEST, "reuse_autoloader": False},
        )()
        console = FakeConsole(version="0.6.5")
        self.assert_console_error("PLDMGR_VERSION", rs.cmd_stage, console, args)
        self.assertEqual(console.ftp_store_calls, [])

        console2 = FakeConsole()
        console2._processes.append({"name": "eboot.bin", "pid": 99})
        self.assert_console_error("GAME_RUNNING", rs.cmd_stage, console2, args)
        self.assertEqual(console2.ftp_store_calls, [])

    def test_gather_status_shape_and_read_only(self) -> None:
        console = FakeConsole(
            config={
                "AUTOLOAD_ENABLED": True,
                "AUTO_BROWSER_OPEN": False,
                "AUTOLOAD_DELAY": 5,
                "AUTOLOAD_LIST": ea.AUTOLOAD_CSV,
            },
            hash_map={
                rs.DEFAULT_DEST: (rs.AUTOLOAD_SHA256, rs.AUTOLOAD_SIZE),
            },
            files={ea.PLDMGR_AUTOLOAD_PATH: ea.AUTOLOAD_FILE_TEXT.encode("utf-8")},
        )
        add_required_slots(console)
        result = rs.gather_status(console, self.tmpdir / "missing-local.elf")
        self.assertTrue(result["ok"])
        self.assertTrue(result["healthy"])
        self.assertEqual(result["blockers"], [])
        self.assertEqual(result["command"], "status")
        self.assertEqual(result["pldmgr_version"], "0.6.6")
        self.assertEqual(
            result["process_names"],
            ["elfldr.elf", "ftpsrv.elf", "kstuff.elf", "pldmgr.elf", "shadowmountplus.elf"],
        )
        self.assertEqual(result["config"]["AUTOLOAD_ENABLED"], True)
        self.assertEqual(result["config"]["AUTOLOAD_LIST"], ea.AUTOLOAD_CSV)
        self.assertEqual(result["autoload_status"]["state"], "disabled")
        self.assertEqual(result["slot_count"], 3)
        self.assertTrue(result["ftp_reachable"])
        self.assertIsNone(result["ftp_error"])
        self.assertTrue(result["staged"]["present"])
        self.assertTrue(result["staged"]["matches"])
        self.assertEqual(result["staged"]["size"], rs.AUTOLOAD_SIZE)
        self.assertEqual(result["staged"]["sha256"], rs.AUTOLOAD_SHA256)
        self.assertFalse(result["fallback"]["present"])
        self.assertFalse(result["local_asset"]["present"])
        self.assertFalse(result["local_asset"]["valid"])
        # Read-only: no writes, deletes, mkdir, or config mutation.
        self.assertEqual(console.config_writes, 0)
        self.assertEqual(console.ftp_store_calls, [])
        self.assertEqual(console.ftp_delete_calls, [])
        self.assertEqual(console.mkd_calls, [])

    def test_gather_status_reports_ftp_unavailable(self) -> None:
        console = FakeConsole(ftp_unavailable=True)
        result = rs.gather_status(console, self.tmpdir / "missing-local.elf")
        self.assertFalse(result["ok"])
        self.assertFalse(result["healthy"])
        self.assertIn("ftp_unreachable", result["blockers"])
        self.assertFalse(result["ftp_reachable"])
        self.assertEqual(result["ftp_error"], "FTP_UNAVAILABLE")
        self.assertFalse(result["staged"]["present"])
        self.assertEqual(result["staged"]["error"], "FTP_UNAVAILABLE")

    def configure_console(self, old_config: dict | None = None, old_file: bytes | None = b"local/old\n"):
        console = FakeConsole(
            config=deepcopy(
                old_config
                if old_config is not None
                else {
                    "AUTOLOAD_ENABLED": False,
                    "AUTO_BROWSER_OPEN": True,
                    "AUTOLOAD_DELAY": 5,
                    "AUTOLOAD_LIST": "local/old",
                    "KILL_DISC_PLAYER_ON_STARTUP": True,
                }
            )
        )
        add_required_slots(console)
        if old_file is not None:
            console.files[ea.PLDMGR_AUTOLOAD_PATH] = old_file
        return console

    def configure_args(self, backup: Path, overwrite: bool = False):
        return type("Args", (), {"backup": str(backup), "overwrite_backup": overwrite})()

    def test_configure_writes_readback_backup_and_rollback(self) -> None:
        console = self.configure_console()
        backup = self.tmpdir / "backup.json"
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = rs.cmd_configure(console, self.configure_args(backup))
        self.assertEqual(rc, 0)
        result = json.loads(stdout.getvalue())
        self.assertTrue(result["ok"])
        self.assertTrue(result["changed"])
        self.assertEqual(result["backup"], "written")
        self.assertEqual(len(result["slots_verified"]), 3)
        self.assertEqual(console.config_writes, 1)
        expected = deepcopy(ea.DESIRED_CONFIG_PATCH)
        for key, value in expected.items():
            self.assertEqual(console.config.get(key), value)
        self.assertEqual(console.files[ea.PLDMGR_AUTOLOAD_PATH], ea.AUTOLOAD_FILE_TEXT.encode("utf-8"))

        saved = json.loads(backup.read_text(encoding="utf-8"))
        self.assertEqual(saved["config"]["AUTOLOAD_ENABLED"], False)
        self.assertEqual(base64.b64decode(saved["autoload_txt_b64"]), b"local/old\n")

        # Change state, then restore from backup.
        console.config["AUTOLOAD_ENABLED"] = True
        console.files[ea.PLDMGR_AUTOLOAD_PATH] = b"changed\n"
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = rs.cmd_rollback(console, self.configure_args(backup))
        self.assertEqual(rc, 0)
        rollback = json.loads(stdout.getvalue())
        self.assertTrue(rollback["ok"])
        self.assertEqual(console.config.get("AUTOLOAD_ENABLED"), False)
        self.assertEqual(console.config.get("AUTO_BROWSER_OPEN"), True)
        self.assertEqual(console.config.get("AUTOLOAD_LIST"), "local/old")
        self.assertEqual(console.files[ea.PLDMGR_AUTOLOAD_PATH], b"local/old\n")

    def test_configure_is_idempotent_when_desired_state_present(self) -> None:
        old_config = {
            "AUTOLOAD_ENABLED": True,
            "AUTO_BROWSER_OPEN": False,
            "AUTOLOAD_DELAY": 5,
            "AUTOLOAD_LIST": ea.AUTOLOAD_CSV,
            "KILL_DISC_PLAYER_ON_STARTUP": True,
        }
        console = self.configure_console(old_config=old_config, old_file=ea.AUTOLOAD_FILE_TEXT.encode("utf-8"))
        backup = self.tmpdir / "backup-idempotent.json"
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = rs.cmd_configure(console, self.configure_args(backup))
        self.assertEqual(rc, 0)
        result = json.loads(stdout.getvalue())
        self.assertFalse(result["changed"])
        self.assertEqual(console.config_writes, 0)
        self.assertTrue(backup.is_file())

    def test_configure_rejects_shadow_config_before_write(self) -> None:
        console = self.configure_console()
        console.files["/data/ps5_autoloader/autoload.txt"] = b"local/other\n"
        backup = self.tmpdir / "backup-shadow.json"
        self.assert_console_error(
            "SHADOW_CONFIG",
            rs.cmd_configure,
            console,
            self.configure_args(backup),
        )
        self.assertEqual(console.config_writes, 0)
        self.assertFalse(backup.exists())

    def test_configure_rejects_missing_or_bad_slots_before_write(self) -> None:
        console = self.configure_console()
        console.slots_data.pop()
        self.assert_console_error(
            "SLOT_MISSING",
            rs.cmd_configure,
            console,
            self.configure_args(self.tmpdir / "b1.json"),
        )
        self.assertEqual(console.config_writes, 0)

        console2 = self.configure_console()
        first_path = console2.slots_data[0]["path"]
        _sha, size = console2.hash_map[first_path]
        console2.hash_map[first_path] = ("0" * 64, size)
        self.assert_console_error(
            "SLOT_HASH_MISMATCH",
            rs.cmd_configure,
            console2,
            self.configure_args(self.tmpdir / "b2.json"),
        )
        self.assertEqual(console2.config_writes, 0)

    def test_configure_refuses_when_game_is_running(self) -> None:
        console = self.configure_console()
        console._processes.append({"name": "eboot.bin", "pid": 99})
        self.assert_console_error(
            "GAME_RUNNING",
            rs.cmd_configure,
            console,
            self.configure_args(self.tmpdir / "b-game.json"),
        )
        self.assertEqual(console.config_writes, 0)

    def test_rollback_missing_backup_rejected(self) -> None:
        console = self.configure_console()
        self.assert_console_error(
            "BACKUP_MISSING",
            rs.cmd_rollback,
            console,
            self.configure_args(self.tmpdir / "missing.json"),
        )

    def test_rollback_rejects_non_object_config_readback_after_restore(self) -> None:
        backup = self.tmpdir / "backup.json"
        backup.write_text(
            json.dumps(
                {
                    "config": {"AUTOLOAD_ENABLED": False, "AUTOLOAD_LIST": "local/old"},
                    "autoload_txt_b64": base64.b64encode(b"local/old\n").decode("ascii"),
                }
            ),
            encoding="utf-8",
        )

        class BadReadbackConsole(FakeConsole):
            def get_json(self, path: str):
                if path == "/get_config" and self.config_writes > 0:
                    return ["unexpected", "shape"]
                return super().get_json(path)

        console = BadReadbackConsole(files={ea.PLDMGR_AUTOLOAD_PATH: b"changed\n"})
        exc = self.assert_console_error(
            "ROLLBACK_VERIFY",
            rs.cmd_rollback,
            console,
            self.configure_args(backup),
        )
        self.assertIn("list", exc.message)
        self.assertEqual(console.config_writes, 1)
        self.assertEqual(console.ftp_store_calls, [ea.PLDMGR_AUTOLOAD_PATH])

    def test_rollback_corrupt_base64_does_not_mutate_console(self) -> None:
        console = self.configure_console()
        backup = self.tmpdir / "bad-backup.json"
        backup.write_text(
            json.dumps(
                {
                    "config": {"AUTOLOAD_ENABLED": False, "AUTOLOAD_LIST": "local/old"},
                    "autoload_txt_b64": "!!!not-base64!!!",
                }
            ),
            encoding="utf-8",
        )
        self.assert_console_error(
            "BACKUP_INVALID",
            rs.cmd_rollback,
            console,
            self.configure_args(backup),
        )
        self.assertEqual(console.config_writes, 0)
        self.assertEqual(console.set_config_calls, [])
        self.assertEqual(console.ftp_store_calls, [])
        self.assertEqual(console.ftp_delete_calls, [])

    def test_cli_parsing_and_json_status(self) -> None:
        parser = rs.build_parser()
        ns = parser.parse_args(["stage", "--asset", "/tmp/a.elf", "--reuse-autoloader"])
        self.assertEqual(ns.command, "stage")
        self.assertEqual(ns.asset, Path("/tmp/a.elf"))
        self.assertTrue(ns.reuse_autoloader)
        self.assertEqual(ns.dest, rs.DEFAULT_DEST)
        self.assertEqual(ns.host, rs.DEFAULT_HOST)
        ns = parser.parse_args(["--host", "10.0.0.5", "--ftp-port", "2122", "configure", "--backup", "/tmp/b.json"])
        self.assertEqual(ns.command, "configure")
        self.assertEqual(ns.host, "10.0.0.5")
        self.assertEqual(ns.ftp_port, 2122)
        self.assertEqual(ns.backup, "/tmp/b.json")
        ns = parser.parse_args(["rollback"])
        self.assertEqual(ns.command, "rollback")
        self.assertIsNone(ns.backup)

        console = FakeConsole(files={ea.PLDMGR_AUTOLOAD_PATH: b""})
        add_required_slots(console)
        old_console = rs.ea.Console
        rs.ea.Console = lambda host, pldmgr_port, ftp_port, timeout: console
        try:
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = rs.main(["--host", "192.168.4.103", "json-status"])
            self.assertEqual(rc, 0)
            payload = json.loads(stdout.getvalue())
            self.assertTrue(payload["ok"])
            self.assertTrue(payload["healthy"])
            self.assertEqual(payload["blockers"], [])
            self.assertEqual(payload["command"], "status")
            self.assertEqual(payload["pldmgr_version"], "0.6.6")
        finally:
            rs.ea.Console = old_console

    def test_health_policy_matches_autostart_constants(self) -> None:
        self.assertEqual(health.PLDMGR_VERSION, ea.PLDMGR_VERSION)
        self.assertEqual(
            health.REQUIRED_SLOTS,
            tuple(slot for slot, *_rest in ea.REQUIRED_SLOTS),
        )
        blockers = health.health_blockers(
            pldmgr_version="0.6.5",
            processes=[{"name": "pldmgr.elf"}, {"name": "eboot.bin"}],
            ftp_reachable=False,
            slots=[],
            require_slots=True,
        )
        self.assertEqual(blockers[0], "pldmgr_version:0.6.5")
        self.assertIn("missing_service:kstuff.elf", blockers)
        self.assertIn("unexpected_process:eboot.bin", blockers)
        self.assertIn("ftp_unreachable", blockers)
        self.assertIn("missing_slot:local/kstuff", blockers)

    def test_status_reports_unhealthy_services_game_and_slots(self) -> None:
        console = FakeConsole()
        add_required_slots(console)
        console._processes = [
            p for p in console._processes
            if p["name"] not in ("kstuff.elf", "shadowmountplus.elf")
        ]
        console._processes.append({"name": "eboot.bin", "pid": 99})
        console.slots_data = [s for s in console.slots_data if s["slot"] != "local/ftpsrv"]
        args = type("Args", (), {"asset": self.tmpdir / "missing-local.elf"})()

        result = rs.gather_status(console, self.tmpdir / "missing-local.elf")
        self.assertFalse(result["ok"])
        self.assertFalse(result["healthy"])
        self.assertIn("missing_service:kstuff.elf", result["blockers"])
        self.assertIn("missing_service:shadowmountplus.elf", result["blockers"])
        self.assertIn("unexpected_process:eboot.bin", result["blockers"])
        self.assertIn("missing_slot:local/ftpsrv", result["blockers"])

        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = rs.cmd_status(console, args)
        self.assertEqual(rc, 1)
        text = stdout.getvalue()
        self.assertIn("Healthy: no", text)
        self.assertIn("Blockers: ", text)
        self.assertIn("kstuff.elf", text)
        self.assertIn("eboot.bin", text)
        self.assertIn("Slots: 2", text)

        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = rs.cmd_json_status(console, args)
        self.assertEqual(rc, 1)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["ok"], False)
        self.assertEqual(payload["healthy"], False)
        self.assertIn("unexpected_process:eboot.bin", payload["blockers"])
        self.assertEqual(payload["command"], "status")

    def test_cmd_stage_refuses_missing_services_and_ftp_before_write(self) -> None:
        path, _data, _digest = self.fixture_asset()
        args = type(
            "Args",
            (),
            {"asset": path, "dest": rs.DEFAULT_DEST, "reuse_autoloader": False},
        )()
        console = FakeConsole()
        console._processes = [p for p in console._processes if p["name"] != "kstuff.elf"]
        exc = self.assert_console_error("STACK_UNHEALTHY", rs.cmd_stage, console, args)
        self.assertIn("missing_service:kstuff.elf", exc.message)
        self.assertEqual(console.ftp_store_calls, [])
        self.assertEqual(console.mkd_calls, [])
        self.assertEqual(console.rename_calls, [])
        self.assertEqual(console.ftp_delete_calls, [])

        console2 = FakeConsole()
        console2._processes = [
            p for p in console2._processes if p["name"] != "shadowmountplus.elf"
        ]
        exc = self.assert_console_error("STACK_UNHEALTHY", rs.cmd_stage, console2, args)
        self.assertIn("missing_service:shadowmountplus.elf", exc.message)
        self.assertEqual(console2.ftp_store_calls, [])

        console3 = FakeConsole(ftp_unavailable=True)
        exc = self.assert_console_error("STACK_UNHEALTHY", rs.cmd_stage, console3, args)
        self.assertIn("ftp_unreachable", exc.message)
        self.assertEqual(console3.ftp_store_calls, [])

    def test_cmd_configure_refuses_missing_services_before_backup_or_write(self) -> None:
        console = self.configure_console()
        console._processes = [
            p for p in console._processes if p["name"] != "shadowmountplus.elf"
        ]
        backup = self.tmpdir / "backup-missing-service.json"
        exc = self.assert_console_error(
            "STACK_UNHEALTHY",
            rs.cmd_configure,
            console,
            self.configure_args(backup),
        )
        self.assertIn("missing_service:shadowmountplus.elf", exc.message)
        self.assertEqual(console.config_writes, 0)
        self.assertEqual(console.set_config_calls, [])
        self.assertEqual(console.ftp_store_calls, [])
        self.assertFalse(backup.exists())

    def test_cmd_configure_missing_slot_status_blocker_and_refusal(self) -> None:
        console = self.configure_console()
        console.slots_data.pop()
        result = rs.gather_status(console, self.tmpdir / "missing-local.elf")
        self.assertFalse(result["healthy"])
        self.assertIn("missing_slot:local/ftpsrv", result["blockers"])
        backup = self.tmpdir / "backup-missing-slot.json"
        self.assert_console_error(
            "SLOT_MISSING",
            rs.cmd_configure,
            console,
            self.configure_args(backup),
        )
        self.assertEqual(console.config_writes, 0)
        self.assertFalse(backup.exists())

    def test_rollback_refuses_when_game_running_before_write(self) -> None:
        console = self.configure_console()
        backup = self.tmpdir / "backup-game.json"
        backup.write_text(
            json.dumps(
                {
                    "config": {"AUTOLOAD_ENABLED": False, "AUTOLOAD_LIST": "local/old"},
                    "autoload_txt_b64": base64.b64encode(b"local/old\n").decode("ascii"),
                }
            ),
            encoding="utf-8",
        )
        console._processes.append({"name": "eboot.bin", "pid": 99})
        console.files[ea.PLDMGR_AUTOLOAD_PATH] = b"changed\n"
        self.assert_console_error(
            "GAME_RUNNING",
            rs.cmd_rollback,
            console,
            self.configure_args(backup),
        )
        self.assertEqual(console.config_writes, 0)
        self.assertEqual(console.set_config_calls, [])
        self.assertEqual(console.ftp_store_calls, [])
        self.assertEqual(console.ftp_delete_calls, [])
        self.assertEqual(console.files[ea.PLDMGR_AUTOLOAD_PATH], b"changed\n")

    def test_rollback_works_without_services_or_slots(self) -> None:
        console = FakeConsole(
            processes=[{"name": "pldmgr.elf", "pid": 10}],
            config={
                "AUTOLOAD_ENABLED": True,
                "AUTO_BROWSER_OPEN": False,
                "AUTOLOAD_DELAY": 5,
                "AUTOLOAD_LIST": "local/old",
            },
        )
        console.slots_data = []
        console.files[ea.PLDMGR_AUTOLOAD_PATH] = b"changed\n"
        backup = self.tmpdir / "backup-recovery.json"
        backup.write_text(
            json.dumps(
                {
                    "config": {"AUTOLOAD_ENABLED": False, "AUTOLOAD_LIST": "local/old"},
                    "autoload_txt_b64": base64.b64encode(b"local/old\n").decode("ascii"),
                }
            ),
            encoding="utf-8",
        )
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = rs.cmd_rollback(console, self.configure_args(backup))
        self.assertEqual(rc, 0)
        self.assertEqual(console.config_writes, 1)
        self.assertEqual(console.files[ea.PLDMGR_AUTOLOAD_PATH], b"local/old\n")


if __name__ == "__main__":
    unittest.main()
