#!/usr/bin/env python3.11
"""Unit tests for the host-side rs_jb_wake tool. No console or network."""

from __future__ import annotations

import contextlib
import ftplib
import hashlib
import io
import json
import sys
import tempfile
import unittest
import urllib.parse
from copy import deepcopy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import elnino_autostart as ea  # noqa: E402
import rs_jb_wake as wake  # noqa: E402


class FakeFTP:
    def __init__(self, console: "FakeConsole"):
        self.console = console

    def rename(self, source: str, dest: str) -> None:
        if self.console.fail_rename:
            raise ftplib.error_perm("550 rename refused")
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
        ftp_unavailable: bool = False,
        fail_rename: bool = False,
        corrupt_store: bool = False,
        upload_reply: str = "OK",
        corrupt_upload_hash: bool = False,
    ):
        self.host = "192.168.4.103"
        self.pldmgr_port = 8084
        self.ftp_port = 2121
        self.timeout = 8.0
        self.version_value = version
        self._processes = deepcopy(
            processes
            if processes is not None
            else [{"name": "pldmgr.elf", "pid": 10}, {"name": "elfldr.elf", "pid": 11}]
        )
        self.ftp_unavailable = ftp_unavailable
        self.fail_rename = fail_rename
        self.corrupt_store = corrupt_store
        self.upload_reply = upload_reply
        self.corrupt_upload_hash = corrupt_upload_hash
        self.slots_data: list[dict] = []
        self.hash_map: dict[str, tuple[str, int]] = {}
        self.files: dict[str, bytes] = {}
        self.post_calls: list[dict] = []
        self.rename_calls: list[tuple[str, str]] = []
        self.ftp_store_calls: list[str] = []
        self.ftp_delete_calls: list[str] = []
        self.ftp_hash_calls: list[str] = []
        self.ftp_read_calls: list[str] = []
        self._upload_index = 0

    def version(self) -> str:
        return self.version_value

    def require_version(self) -> str:
        if self.version_value != wake.PLDMGR_VERSION:
            raise ea.ConsoleError(
                "PLDMGR_VERSION",
                f"pldmgr version is {self.version_value!r}; expected {wake.PLDMGR_VERSION!r}",
            )
        return self.version_value

    def processes(self) -> list[dict]:
        return deepcopy(self._processes)

    def slots(self) -> list[dict]:
        return deepcopy(self.slots_data)

    def post_bytes(self, path: str, data: bytes, content_type: str | None = None) -> str:
        self.post_calls.append(
            {"path": path, "data": data, "content_type": content_type}
        )
        if path.startswith("/manage:upload?"):
            if self.upload_reply != "OK":
                return self.upload_reply
            query = urllib.parse.parse_qs(path.split("?", 1)[1])
            filename = query.get("filename", [""])[0]
            self._upload_index += 1
            slot = f"local/wake-{self._upload_index}"
            remote_path = f"/data/pldmgr/payloads/{slot}/{filename}"
            self.slots_data.append(
                {"slot": slot, "filename": filename, "path": remote_path}
            )
            digest = hashlib.sha256(data).hexdigest()
            if self.corrupt_upload_hash:
                digest = "0" * 64
            self.hash_map[remote_path] = (digest, len(data))
            self.files[remote_path] = bytes(data)
            return self.upload_reply
        if path.startswith("/loadpayload:"):
            return "OK"
        raise AssertionError(f"unexpected POST {path}")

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
        self.ftp_read_calls.append(path)
        data = self.files.get(path)
        if data is not None and len(data) > max_bytes:
            raise ea.ConsoleError("FTP_TOO_LARGE", f"RETR {path} exceeds {max_bytes} bytes")
        return data

    def ftp_hash(self, path: str, max_bytes: int = 32 * 1024 * 1024) -> tuple[str, int]:
        self._check_ftp()
        self.ftp_hash_calls.append(path)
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
        stored = bytes(data)
        if self.corrupt_store:
            stored = stored + b"corrupt"
        self.files[path] = stored
        self.hash_map.pop(path, None)

    def ftp_delete(self, path: str) -> None:
        self._check_ftp()
        self.ftp_delete_calls.append(path)
        self.files.pop(path, None)
        self.hash_map.pop(path, None)


def add_console_file(console: FakeConsole, path: str, data: bytes) -> None:
    console.files[path] = bytes(data)
    console.hash_map[path] = (hashlib.sha256(data).hexdigest(), len(data))


def add_slot(
    console: FakeConsole,
    filename: str,
    data: bytes,
    slot: str = "local/wake",
    path_prefix: str = "/data/pldmgr/payloads/",
    digest_override: str | None = None,
    size_override: int | None = None,
) -> str:
    remote_path = f"{path_prefix}{slot}/{filename}"
    console.slots_data.append(
        {"slot": slot, "filename": filename, "path": remote_path}
    )
    console.hash_map[remote_path] = (
        digest_override or hashlib.sha256(data).hexdigest(),
        size_override if size_override is not None else len(data),
    )
    console.files[remote_path] = bytes(data)
    return remote_path


class WakeToolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmpdir = Path(self.tmp.name)
        self.wake_dir = self.tmpdir / "wake"
        self.wake_dir.mkdir()
        self.binaries = self.make_wake_binaries()

    def make_wake_binaries(self) -> dict[str, dict]:
        out = {}
        for name, tag in (
            (wake.TARGET_FILENAME, b"wake-target"),
            (wake.DEFAULT_FILENAME, b"wake-supervisor"),
            (wake.DEFAULT_TEST_FILENAME, b"wake-supervisor-test"),
        ):
            payload = b"\x7fELF" + tag * 16
            path = self.wake_dir / name
            path.write_bytes(payload)
            digest = hashlib.sha256(payload).hexdigest()
            path.with_name(name + ".sha256").write_text(
                f"{digest}  {name}\n", encoding="utf-8"
            )
            out[name] = {
                "path": path,
                "data": payload,
                "sha256": digest,
                "size": len(payload),
            }
        return out

    def assert_console_error(self, code: str, fn, *args, **kwargs) -> ea.ConsoleError:
        with self.assertRaises(ea.ConsoleError) as cm:
            fn(*args, **kwargs)
        self.assertEqual(cm.exception.code, code, cm.exception.message)
        return cm.exception

    def test_validate_elf_and_sidecar(self) -> None:
        path = self.binaries[wake.DEFAULT_FILENAME]["path"]
        info = wake.validate_elf(path)
        self.assertEqual(info["sha256"], self.binaries[wake.DEFAULT_FILENAME]["sha256"])
        self.assertEqual(info["data"], self.binaries[wake.DEFAULT_FILENAME]["data"])

        # Star-prefixed filename is accepted.
        sidecar = path.with_name(path.name + ".sha256")
        digest = self.binaries[wake.DEFAULT_FILENAME]["sha256"]
        sidecar.write_text(f"{digest} *{path.name}\n", encoding="utf-8")
        self.assertEqual(wake.validate_elf(path)["sha256"], digest)

        # Missing file and sidecar.
        missing = self.tmpdir / "missing.elf"
        self.assert_console_error("WAKE_ELF_MISSING", wake.validate_elf, missing)
        sidecar.unlink()
        self.assert_console_error("SIDECAR_MISSING", wake.validate_elf, path)

        # Invalid hash token, wrong filename, hash mismatch.
        sidecar.write_text("not-a-hash  rs_wake_supervisor.elf\n", encoding="utf-8")
        self.assert_console_error("SIDECAR_INVALID", wake.validate_elf, path)
        sidecar.write_text(f"{digest}  other.elf\n", encoding="utf-8")
        self.assert_console_error("SIDECAR_INVALID", wake.validate_elf, path)
        sidecar.write_text(f"{'0' * 64}  {path.name}\n", encoding="utf-8")
        self.assert_console_error("WAKE_HASH_MISMATCH", wake.validate_elf, path)

        # Non-ELF with a matching sidecar.
        bad = self.tmpdir / "bad.elf"
        bad_data = b"NOTELF" + b"x" * 10
        bad.write_bytes(bad_data)
        bad_sha = hashlib.sha256(bad_data).hexdigest()
        bad.with_name(bad.name + ".sha256").write_text(
            f"{bad_sha}  {bad.name}\n", encoding="utf-8"
        )
        self.assert_console_error("WAKE_NOT_ELF", wake.validate_elf, bad)

    def test_filename_validation(self) -> None:
        for bad in ("", "a/b.elf", "a\\b.elf", "a b.elf", "..", "-bad.elf"):
            self.assert_console_error("BAD_FILENAME", wake.validate_filename, bad)
        self.assertEqual(wake.validate_filename("rs_wake_supervisor_test.elf"),
                         "rs_wake_supervisor_test.elf")

    def test_remote_path_validation_rejects_injection(self) -> None:
        good = [
            "/data/rs_wake_target.elf",
            "/data/rs/payloads/autoload.elf",
            "/data/pldmgr/payloads/local/wake-1/rs_wake_supervisor.elf",
        ]
        for path in good:
            self.assertEqual(wake.validate_remote_path(path), path)
        for bad in (
            "", "data/rs/x", "//data/rs/x", "/data/rs/x\r\nSITE CHMOD 777 x",
            "/data/rs/x\nDELE y", "/data/rs/x\x00y", "/data/rs/x\\y",
            "/data/rs/a b", "/data/rs/../evil", "/data/rs/./x",
            "/data/rs//x", "/data/rs/",
        ):
            self.assert_console_error("BAD_REMOTE_PATH", wake.validate_remote_path, bad)
        self.assert_console_error(
            "BAD_REMOTE_PATH", wake.validate_remote_path,
            "/data/other/x", wake.SLOT_PATH_PREFIX,
        )
        self.assert_console_error(
            "BAD_REMOTE_PATH", wake.validate_remote_path,
            "/data/pldmgr/payloads/../x", wake.SLOT_PATH_PREFIX,
        )
        self.assertEqual(
            wake.validate_remote_path(
                "/data/pldmgr/payloads/local/wake-1/rs_wake_supervisor.elf",
                wake.SLOT_PATH_PREFIX,
            ),
            "/data/pldmgr/payloads/local/wake-1/rs_wake_supervisor.elf",
        )

    def test_supervisor_process_filter_matches_pinned_names(self) -> None:
        processes = [
            {"name": "pldmgr.elf", "pid": 1},
            {"name": "payload.elf", "pid": 2},
            {"name": "rs_wake_supervisor.elf", "pid": 3},
            {"name": "rs_wake_super.elf", "pid": 4},
            {"name": "/app0/rs_wake_test.elf", "pid": 5},
        ]
        self.assertEqual(
            wake.running_supervisor_names(processes),
            ["/app0/rs_wake_test.elf", "rs_wake_super.elf"],
        )

    def test_gather_status_shape_read_only_and_tails(self) -> None:
        console = FakeConsole(
            processes=[
                {"name": "pldmgr.elf", "pid": 10},
                {"name": "elfldr.elf", "pid": 11},
                {"name": "rs_wake_test.elf", "pid": 12},
            ]
        )
        add_console_file(console, wake.TARGET_REMOTE_PATH, self.binaries[wake.TARGET_FILENAME]["data"])
        add_console_file(console, wake.AUTOLOAD_PATH, b"x" * 4)
        console.hash_map[wake.AUTOLOAD_PATH] = (wake.AUTOLOAD_SHA256, wake.AUTOLOAD_SIZE)
        console.files[wake.WAKE_LOG_PATH] = b"line1\nline2\nline3\n"
        console.files[wake.WAKE_TARGET_LOG_PATH] = b"marker\n"

        result = wake.gather_status(console, self.wake_dir, lines=2)
        self.assertTrue(result["ok"])
        self.assertEqual(result["pldmgr_version"], "0.6.6")
        self.assertTrue(result["pldmgr_version_ok"])
        self.assertTrue(result["ftp_reachable"])
        self.assertTrue(result["target_ok"])
        self.assertTrue(result["autoload_ok"])
        self.assertEqual(result["supervisor_processes"], ["rs_wake_test.elf"])
        self.assertEqual(result["logs"]["wake_log"]["tail"], ["line2", "line3"])
        self.assertEqual(result["logs"]["target_log"]["tail"], ["marker"])
        for name in ("target", "supervisor", "supervisor_test"):
            self.assertTrue(result["local_binaries"][name]["valid"], name)
        self.assertEqual(console.post_calls, [])

        # FTP unavailable and version mismatch are reported, not crashed.
        offline = FakeConsole(version="0.6.5", ftp_unavailable=True)
        offline_result = wake.gather_status(offline, self.wake_dir)
        self.assertEqual(offline_result["pldmgr_version"], "0.6.5")
        self.assertFalse(offline_result["pldmgr_version_ok"])
        self.assertFalse(offline_result["ftp_reachable"])
        self.assertFalse(offline_result["target_ok"])
        self.assertFalse(offline_result["autoload_ok"])
        self.assertEqual(offline_result["logs"]["wake_log"]["tail"], [])
        self.assert_console_error("BAD_LINES", wake.gather_status, console, self.wake_dir, 0)

    def test_status_keeps_ftp_reachable_for_oversized_log(self) -> None:
        console = FakeConsole()
        add_console_file(
            console,
            wake.TARGET_REMOTE_PATH,
            self.binaries[wake.TARGET_FILENAME]["data"],
        )
        add_console_file(console, wake.AUTOLOAD_PATH, b"x" * 4)
        console.hash_map[wake.AUTOLOAD_PATH] = (
            wake.AUTOLOAD_SHA256, wake.AUTOLOAD_SIZE
        )
        console.files[wake.WAKE_LOG_PATH] = b"x" * (wake.MAX_LOG_BYTES + 1)
        result = wake.gather_status(console, self.wake_dir, lines=5)
        self.assertTrue(result["ftp_reachable"])
        self.assertEqual(result["log_errors"]["wake_log"], "FTP_TOO_LARGE")
        self.assertEqual(result["logs"]["wake_log"]["tail"], [])
        self.assertEqual(result["logs"]["wake_log"]["error"], "FTP_TOO_LARGE")
        self.assertTrue(result["autoload_ok"])

        # FTP really down must still report ftp_reachable=false.
        offline = FakeConsole(ftp_unavailable=True)
        offline_result = wake.gather_status(offline, self.wake_dir)
        self.assertFalse(offline_result["ftp_reachable"])

    def test_stage_test_stages_target_uploads_and_loads(self) -> None:
        console = FakeConsole()
        result = wake.stage_test(console, self.wake_dir, load=True)
        self.assertTrue(result["ok"])
        self.assertTrue(result["target"]["uploaded"])
        self.assertTrue(result["target"]["verified"])
        self.assertTrue(result["supervisor"]["uploaded"])
        self.assertTrue(result["loaded"])
        self.assertEqual(result["loaded_slot"], result["supervisor"]["slot"])
        self.assertIn(wake.TARGET_REMOTE_PATH, console.files)
        self.assertNotIn(wake.TARGET_REMOTE_PATH + ".upload.tmp", console.files)
        self.assertEqual(console.post_calls[0]["path"].split("?", 1)[0], "/manage:upload")
        self.assertEqual(console.post_calls[1]["path"], "/loadpayload:local/wake-1")
        self.assertEqual(result["target"]["sha256"], self.binaries[wake.TARGET_FILENAME]["sha256"])
        self.assertEqual(
            result["supervisor"]["sha256"],
            self.binaries[wake.DEFAULT_TEST_FILENAME]["sha256"],
        )

        # Second run reuses both the target and the verified slot.
        console.post_calls.clear()
        result2 = wake.stage_test(console, self.wake_dir, load=False)
        self.assertFalse(result2["target"]["uploaded"])
        self.assertTrue(result2["target"]["already_present"])
        self.assertFalse(result2["supervisor"]["uploaded"])
        self.assertTrue(result2["supervisor"]["already_staged"])
        self.assertFalse(result2["loaded"])
        self.assertEqual(console.post_calls, [])
        self.assertEqual(len(console.slots_data), 1)

    def test_stage_test_target_failure_preserves_existing(self) -> None:
        console = FakeConsole(fail_rename=True)
        old = b"old-target-content"
        add_console_file(console, wake.TARGET_REMOTE_PATH, old)
        error = self.assert_console_error(
            "TARGET_REPLACE", wake.stage_test, console, self.wake_dir, False
        )
        self.assertIn("rename refused", error.message)
        self.assertEqual(console.files[wake.TARGET_REMOTE_PATH], old)
        self.assertNotIn(wake.TARGET_REMOTE_PATH + ".upload.tmp", console.files)
        self.assertIn(wake.TARGET_REMOTE_PATH + ".upload.tmp", console.ftp_delete_calls)
        self.assertEqual(console.post_calls, [])

        # Corrupt read-back also preserves the old target and deletes temp.
        console2 = FakeConsole(corrupt_store=True)
        add_console_file(console2, wake.TARGET_REMOTE_PATH, old)
        self.assert_console_error(
            "TARGET_VERIFY", wake.stage_test, console2, self.wake_dir, False
        )
        self.assertEqual(console2.files[wake.TARGET_REMOTE_PATH], old)
        self.assertNotIn(wake.TARGET_REMOTE_PATH + ".upload.tmp", console2.files)
        self.assertEqual(console2.post_calls, [])

    def test_stage_refuses_version_game_ftp_and_bad_local(self) -> None:
        console = FakeConsole(version="0.6.5")
        self.assert_console_error(
            "PLDMGR_VERSION", wake.stage_test, console, self.wake_dir, False
        )
        self.assertEqual(console.post_calls, [])

        game = FakeConsole(
            processes=[
                {"name": "pldmgr.elf", "pid": 10},
                {"name": "eboot.bin", "pid": 99},
            ]
        )
        self.assert_console_error(
            "GAME_RUNNING", wake.stage_test, game, self.wake_dir, False
        )
        self.assertEqual(game.files, {})

        offline = FakeConsole(ftp_unavailable=True)
        self.assert_console_error(
            "FTP_UNAVAILABLE", wake.stage_test, offline, self.wake_dir, False
        )

        (self.wake_dir / wake.DEFAULT_TEST_FILENAME).with_name(
            wake.DEFAULT_TEST_FILENAME + ".sha256"
        ).unlink()
        self.assert_console_error(
            "SIDECAR_MISSING", wake.stage_test, FakeConsole(), self.wake_dir, False
        )

    def test_load_refuses_running_supervisor_but_upload_only_allows(self) -> None:
        # The test supervisor name blocks stage-test --load, while upload-only works.
        test_console = FakeConsole(
            processes=[
                {"name": "pldmgr.elf", "pid": 10},
                {"name": "rs_wake_test.elf", "pid": 20},
            ]
        )
        self.assert_console_error(
            "SUPERVISOR_RUNNING", wake.stage_test, test_console,
            self.wake_dir, True,
        )
        self.assertEqual(test_console.post_calls, [])
        self.assertEqual(test_console.ftp_store_calls, [])
        upload_only = wake.stage_test(test_console, self.wake_dir, load=False)
        self.assertTrue(upload_only["target"]["uploaded"])
        self.assertTrue(upload_only["supervisor"]["uploaded"])
        self.assertFalse(upload_only["loaded"])

        # The production supervisor name blocks stage-supervisor --load even when
        # the other supervisor name is also present.
        prod_console = FakeConsole(
            processes=[
                {"name": "pldmgr.elf", "pid": 10},
                {"name": "rs_wake_super.elf", "pid": 21},
            ]
        )
        add_console_file(prod_console, wake.AUTOLOAD_PATH, b"x" * 4)
        prod_console.hash_map[wake.AUTOLOAD_PATH] = (
            wake.AUTOLOAD_SHA256, wake.AUTOLOAD_SIZE
        )
        self.assert_console_error(
            "SUPERVISOR_RUNNING", wake.stage_supervisor, prod_console,
            self.wake_dir, True,
        )
        self.assertEqual(prod_console.post_calls, [])
        upload_only2 = wake.stage_supervisor(
            prod_console, self.wake_dir, load=False
        )
        self.assertTrue(upload_only2["supervisor"]["uploaded"])
        self.assertFalse(upload_only2["loaded"])

        # Cross-name duplicate detection: test build running blocks production load.
        cross_console = FakeConsole(
            processes=[
                {"name": "pldmgr.elf", "pid": 10},
                {"name": "rs_wake_test.elf", "pid": 22},
            ]
        )
        add_console_file(cross_console, wake.AUTOLOAD_PATH, b"x" * 4)
        cross_console.hash_map[wake.AUTOLOAD_PATH] = (
            wake.AUTOLOAD_SHA256, wake.AUTOLOAD_SIZE
        )
        self.assert_console_error(
            "SUPERVISOR_RUNNING", wake.stage_supervisor, cross_console,
            self.wake_dir, True,
        )
        self.assertEqual(cross_console.post_calls, [])

    def test_malicious_slot_path_never_reaches_ftp(self) -> None:
        console = FakeConsole()
        add_console_file(console, wake.AUTOLOAD_PATH, b"x" * 4)
        console.hash_map[wake.AUTOLOAD_PATH] = (
            wake.AUTOLOAD_SHA256, wake.AUTOLOAD_SIZE
        )
        console.slots_data.append(
            {
                "slot": "local/evil",
                "filename": wake.DEFAULT_FILENAME,
                "path": "/data/pldmgr/payloads/../evil/rs_wake_supervisor.elf",
            }
        )
        result = wake.stage_supervisor(console, self.wake_dir, load=False)
        self.assertTrue(result["supervisor"]["uploaded"])
        self.assertNotIn(
            "/data/pldmgr/payloads/../evil/rs_wake_supervisor.elf",
            console.ftp_hash_calls,
        )

        # CR/LF in /list_payloads metadata is rejected before any FTP RETR.
        crlf_console = FakeConsole()
        add_console_file(crlf_console, wake.AUTOLOAD_PATH, b"x" * 4)
        crlf_console.hash_map[wake.AUTOLOAD_PATH] = (
            wake.AUTOLOAD_SHA256, wake.AUTOLOAD_SIZE
        )
        crlf_console.slots_data.append(
            {
                "slot": "local/evil2",
                "filename": wake.DEFAULT_FILENAME,
                "path": "/data/pldmgr/payloads/x.elf\r\nSITE CHMOD 777 y",
            }
        )
        result2 = wake.stage_supervisor(crlf_console, self.wake_dir, load=False)
        self.assertTrue(result2["supervisor"]["uploaded"])
        for path in crlf_console.ftp_hash_calls:
            self.assertNotIn("\r", path)
            self.assertNotIn("\n", path)

    def test_stage_supervisor_requires_pinned_autoload(self) -> None:
        console = FakeConsole()
        error = self.assert_console_error(
            "AUTOLOAD_MISSING", wake.stage_supervisor, console, self.wake_dir, True
        )
        self.assertIn(wake.AUTOLOAD_PATH, error.message)
        self.assertEqual(console.post_calls, [])

        add_console_file(console, wake.AUTOLOAD_PATH, b"wrong")
        self.assert_console_error(
            "AUTOLOAD_MISMATCH", wake.stage_supervisor, console, self.wake_dir, True
        )
        self.assertEqual(console.post_calls, [])

        console.hash_map[wake.AUTOLOAD_PATH] = (wake.AUTOLOAD_SHA256, wake.AUTOLOAD_SIZE)
        result = wake.stage_supervisor(console, self.wake_dir, load=False)
        self.assertTrue(result["ok"])
        self.assertTrue(result["autoload"]["matches"])
        self.assertTrue(result["supervisor"]["uploaded"])
        self.assertFalse(result["loaded"])
        self.assertEqual(len(console.post_calls), 1)
        self.assertEqual(
            console.post_calls[0]["path"].split("?", 1)[0], "/manage:upload"
        )

        loaded = wake.stage_supervisor(console, self.wake_dir, load=True)
        self.assertTrue(loaded["loaded"])
        self.assertEqual(loaded["loaded_slot"], loaded["supervisor"]["slot"])
        self.assertEqual(console.post_calls[-1]["path"], "/loadpayload:local/wake-1")

    def test_slot_selection_and_multiple_slots(self) -> None:
        console = FakeConsole()
        add_console_file(console, wake.AUTOLOAD_PATH, b"x" * 4)
        console.hash_map[wake.AUTOLOAD_PATH] = (wake.AUTOLOAD_SHA256, wake.AUTOLOAD_SIZE)
        data = self.binaries[wake.DEFAULT_FILENAME]["data"]
        add_slot(console, wake.DEFAULT_FILENAME, data, slot="local/a")
        add_slot(console, wake.DEFAULT_FILENAME, data, slot="local/b")
        self.assert_console_error(
            "MULTIPLE_WAKE_SLOTS", wake.stage_supervisor, console, self.wake_dir, False
        )

        result = wake.stage_supervisor(
            console, self.wake_dir, load=True, slot_hint="local/b"
        )
        self.assertFalse(result["supervisor"]["uploaded"])
        self.assertEqual(result["supervisor"]["slot"], "local/b")
        self.assertEqual(console.post_calls[-1]["path"], "/loadpayload:local/b")

        self.assert_console_error(
            "WAKE_SLOT_MISSING",
            wake.stage_supervisor,
            console,
            self.wake_dir,
            False,
            "local/nope",
        )

    def test_upload_failures_and_load_encoding(self) -> None:
        console = FakeConsole(upload_reply="NO")
        self.assert_console_error(
            "UPLOAD_FAILED", wake.stage_test, console, self.wake_dir, False
        )

        corrupt = FakeConsole(corrupt_upload_hash=True)
        self.assert_console_error(
            "UPLOAD_VERIFY", wake.stage_test, corrupt, self.wake_dir, False
        )

        loader = FakeConsole()
        self.assertEqual(wake.load_slot(loader, "local/a+b@c_d-e"), "OK")
        self.assertEqual(
            loader.post_calls[-1]["path"], "/loadpayload:local/a%2Bb@c_d-e"
        )

    def make_status_console(self, wake_log: bytes | None) -> FakeConsole:
        console = FakeConsole()
        add_console_file(
            console,
            wake.TARGET_REMOTE_PATH,
            self.binaries[wake.TARGET_FILENAME]["data"],
        )
        add_console_file(console, wake.AUTOLOAD_PATH, b"x" * 4)
        console.hash_map[wake.AUTOLOAD_PATH] = (
            wake.AUTOLOAD_SHA256,
            wake.AUTOLOAD_SIZE,
        )
        if wake_log is not None:
            console.files[wake.WAKE_LOG_PATH] = wake_log
        return console

    def test_parse_wake_result_forms(self) -> None:
        start = (
            "=== rs_wake_supervisor start pid=2 name=rs_wake_super.elf "
            "target=/data/rs/payloads/autoload.elf expected_size=2961104 userland_only=1 ===\n"
            "ready waiting_for_sigcont sleep_ms=100\n"
            "resume count=1 target=/data/rs/payloads/autoload.elf sha256_prefix=33a76cb08647\n"
        )
        pass_line = (
            "RESULT PASS action=skip skip=pldmgr_alive pldmgr=0.6.6 elfldr=ready "
            "kstuff=present shadowmountplus=present ftpsrv=present exit=0"
        )
        parsed = wake.parse_wake_result(start + pass_line + "\n")
        self.assertTrue(parsed["ok"])
        self.assertTrue(parsed["found"])
        self.assertEqual(parsed["status"], "PASS")
        self.assertEqual(parsed["action"], "skip")
        self.assertEqual(parsed["skip"], "pldmgr_alive")
        self.assertEqual(parsed["exit"], 0)
        self.assertEqual(parsed["pldmgr"], "0.6.6")
        self.assertEqual(parsed["elfldr"], "ready")
        self.assertEqual(parsed["kstuff"], "present")
        self.assertEqual(parsed["shadowmountplus"], "present")
        self.assertEqual(parsed["ftpsrv"], "present")
        self.assertEqual(parsed["fields"]["exit"], "0")
        self.assertEqual(parsed["error_code"], None)

        fail_line = (
            "RESULT FAIL action=skip skip=pldmgr_alive pldmgr=0.6.6 elfldr=ready "
            "error=service_missing kstuff=missing shadowmountplus=present "
            "ftpsrv=present exit=7"
        )
        parsed = wake.parse_wake_result(start + fail_line + "\n")
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["status"], "FAIL")
        self.assertEqual(parsed["error"], "service_missing")
        self.assertEqual(parsed["exit"], 7)
        self.assertEqual(parsed["kstuff"], "missing")
        self.assertEqual(parsed["shadowmountplus"], "present")
        self.assertEqual(parsed["ftpsrv"], "present")

        scan_line = (
            "RESULT FAIL action=skip skip=pldmgr_alive error=service_scan_failed "
            "exit=7"
        )
        parsed = wake.parse_wake_result(start + scan_line + "\n")
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["status"], "FAIL")
        self.assertEqual(parsed["error"], "service_scan_failed")
        self.assertEqual(parsed["exit"], 7)

        send_line = (
            "RESULT PASS action=send force=test_target bytes=123 "
            "target=/data/rs_wake_target.elf exit=0"
        )
        parsed = wake.parse_wake_result(start + send_line + "\n")
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["status"], "PASS")
        self.assertEqual(parsed["action"], "send")
        self.assertEqual(parsed["fields"]["bytes"], "123")
        self.assertEqual(parsed["fields"]["target"], "/data/rs_wake_target.elf")

        # A RESULT line without block markers still parses as the latest line.
        self.assertTrue(wake.parse_wake_result(send_line + "\n")["ok"])

    def test_parse_wake_result_rejects_inconsistent_or_legacy_pass(self) -> None:
        start = "=== rs_wake_supervisor start x ===\n"
        full = (
            "RESULT PASS action=skip skip=pldmgr_alive pldmgr=0.6.6 "
            "elfldr=ready kstuff=present shadowmountplus=present "
            "ftpsrv=present exit=0"
        )
        self.assertTrue(wake.parse_wake_result(start + full + "\n")["ok"])
        invalid = (
            full.replace("kstuff=present", "kstuff=missing"),
            "RESULT PASS action=skip skip=pldmgr_alive pldmgr=0.6.6 elfldr=ready exit=0",
            full.replace("shadowmountplus=present ", ""),
            full.replace("ftpsrv=present ", ""),
            full.replace("skip=pldmgr_alive", "skip=pldmgr_process_alive"),
            full.replace("pldmgr=0.6.6", "pldmgr=0.6.5"),
            full.replace("elfldr=ready", "elfldr=not_ready"),
            full.replace("exit=0", "error=service_missing exit=0"),
            "RESULT PASS action=send bytes=missing target=/data/rs_wake_target.elf exit=0",
        )
        for line in invalid:
            parsed = wake.parse_wake_result(start + line + "\n")
            self.assertFalse(parsed["ok"], line)
            self.assertTrue(parsed["found"], line)
            self.assertIsNone(parsed["status"], line)
            self.assertEqual(parsed["error_code"], "WAKE_RESULT_MALFORMED", line)

        prod_send = (
            "RESULT PASS action=send bytes=2961104 "
            "target=/data/rs/payloads/autoload.elf exit=0"
        )
        parsed = wake.parse_wake_result(start + prod_send + "\n")
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["status"], "PASS")
        self.assertEqual(parsed["fields"]["bytes"], "2961104")

    def test_parse_wake_result_stale_and_fail_closed(self) -> None:
        old_pass = (
            "=== rs_wake_supervisor start pid=1 name=rs_wake_test.elf target=/x expected_size=1 userland_only=1 ===\n"
            "ready waiting_for_sigcont sleep_ms=100\n"
            "resume count=1 target=/x sha256_prefix=abc\n"
            "RESULT PASS action=skip skip=pldmgr_alive pldmgr=0.6.6 elfldr=ready "
            "kstuff=present shadowmountplus=present ftpsrv=present exit=0\n"
        )
        new_start = (
            "=== rs_wake_supervisor start pid=2 name=rs_wake_super.elf target=/y expected_size=1 userland_only=1 ===\n"
            "ready waiting_for_sigcont sleep_ms=100\n"
            "resume count=1 target=/y sha256_prefix=def\n"
        )

        # Old PASS must not be returned after a newer truncated resume block.
        parsed = wake.parse_wake_result(old_pass + new_start)
        self.assertFalse(parsed["ok"])
        self.assertFalse(parsed["found"])
        self.assertIsNone(parsed["status"])
        self.assertEqual(parsed["error_code"], "WAKE_RESULT_TRUNCATED")

        # A newer start block with no result also hides the old PASS.
        parsed = wake.parse_wake_result(
            old_pass
            + "=== rs_wake_supervisor start pid=3 name=rs_wake_super.elf target=/z expected_size=1 userland_only=1 ===\n"
            + "ready waiting_for_sigcont sleep_ms=100\n"
        )
        self.assertFalse(parsed["ok"])
        self.assertEqual(parsed["error_code"], "WAKE_RESULT_MISSING")

        # Malformed latest RESULT fails closed even with a stale PASS above.
        parsed = wake.parse_wake_result(
            old_pass
            + "=== rs_wake_supervisor start pid=4 name=rs_wake_super.elf target=/z expected_size=1 userland_only=1 ===\n"
            + "RESULT PASS action=skip\n"
        )
        self.assertFalse(parsed["ok"])
        self.assertTrue(parsed["found"])
        self.assertEqual(parsed["error_code"], "WAKE_RESULT_MALFORMED")

        for bad in (
            "RESULT PASS action=skip exit=1\n",
            "RESULT FAIL action=skip exit=0\n",
            "RESULT PASS exit=0\n",
            "RESULT PASS action=skip exit=0 stray\n",
            "RESULT PASS action=skip action=send exit=0\n",
            "RESULT PASS action=skip exit=999\n",
            "RESULT\n",
        ):
            parsed = wake.parse_wake_result("=== rs_wake_supervisor start x ===\n" + bad)
            self.assertFalse(parsed["ok"], bad)
            self.assertEqual(parsed["error_code"], "WAKE_RESULT_MALFORMED", bad)

        self.assertEqual(
            wake.parse_wake_result(None)["error_code"], "WAKE_RESULT_MISSING"
        )
        self.assertEqual(
            wake.parse_wake_result("")["error_code"], "WAKE_RESULT_MISSING"
        )

    def test_status_wake_result_and_require_pass(self) -> None:
        pass_log = (
            b"=== rs_wake_supervisor start pid=2 name=rs_wake_super.elf target=/x expected_size=1 userland_only=1 ===\n"
            b"ready waiting_for_sigcont sleep_ms=100\n"
            b"resume count=1 target=/x sha256_prefix=abc\n"
            b"RESULT PASS action=skip skip=pldmgr_alive pldmgr=0.6.6 elfldr=ready "
            b"kstuff=present shadowmountplus=present ftpsrv=present exit=0\n"
        )
        console = self.make_status_console(pass_log)
        result = wake.gather_status(console, self.wake_dir, lines=5)
        self.assertTrue(result["ok"])
        self.assertTrue(result["wake_result"]["ok"])
        self.assertTrue(result["wake_result_ok"])
        self.assertEqual(result["wake_result_status"], "PASS")
        self.assertEqual(result["wake_result"]["action"], "skip")
        self.assertEqual(result["wake_result"]["kstuff"], "present")
        self.assertEqual(console.post_calls, [])

        fail_console = self.make_status_console(None)
        fail_console.files[wake.WAKE_LOG_PATH] = (
            b"=== rs_wake_supervisor start pid=2 name=rs_wake_super.elf target=/x expected_size=1 userland_only=1 ===\n"
            b"ready waiting_for_sigcont sleep_ms=100\n"
            b"resume count=1 target=/x sha256_prefix=abc\n"
            b"RESULT FAIL action=skip skip=pldmgr_alive pldmgr=0.6.6 elfldr=ready "
            b"error=service_missing kstuff=missing shadowmountplus=present ftpsrv=present exit=7\n"
        )
        bad_pass_console = self.make_status_console(
            pass_log.replace(b"kstuff=present", b"kstuff=missing")
        )
        missing_console = self.make_status_console(None)

        parser = wake.build_parser()
        self.assertFalse(parser.parse_args(["status"]).require_pass)
        self.assertTrue(parser.parse_args(["status", "--require-pass"]).require_pass)

        old_console = wake.ea.Console
        try:
            wake.ea.Console = lambda host, pldmgr_port, ftp_port, timeout: console
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = wake.main(
                    ["--wake-dir", str(self.wake_dir), "status", "--json", "--require-pass"]
                )
            self.assertEqual(rc, 0)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["wake_result"]["status"], "PASS")
            self.assertEqual(payload["wake_result"]["exit"], 0)

            wake.ea.Console = lambda host, pldmgr_port, ftp_port, timeout: fail_console
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = wake.main(["--wake-dir", str(self.wake_dir), "status", "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(
                json.loads(stdout.getvalue())["wake_result_status"], "FAIL"
            )
            stderr = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
                rc = wake.main(
                    ["--wake-dir", str(self.wake_dir), "status", "--require-pass"]
                )
            self.assertNotEqual(rc, 0)
            self.assertIn("WAKE_RESULT_NOT_PASS", stderr.getvalue())

            wake.ea.Console = lambda host, pldmgr_port, ftp_port, timeout: missing_console
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = wake.main(["--wake-dir", str(self.wake_dir), "status", "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(
                json.loads(stdout.getvalue())["wake_result"]["error_code"],
                "WAKE_RESULT_MISSING",
            )
            stderr = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
                rc = wake.main(
                    ["--wake-dir", str(self.wake_dir), "status", "--require-pass"]
                )
            self.assertNotEqual(rc, 0)
            self.assertIn("WAKE_RESULT_NOT_PASS", stderr.getvalue())

            wake.ea.Console = lambda host, pldmgr_port, ftp_port, timeout: bad_pass_console
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = wake.main(["--wake-dir", str(self.wake_dir), "status", "--json"])
            self.assertEqual(rc, 0)
            bad_payload = json.loads(stdout.getvalue())
            self.assertFalse(bad_payload["wake_result"]["ok"])
            self.assertEqual(
                bad_payload["wake_result"]["error_code"],
                "WAKE_RESULT_MALFORMED",
            )
            stderr = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
                rc = wake.main(
                    ["--wake-dir", str(self.wake_dir), "status", "--require-pass"]
                )
            self.assertNotEqual(rc, 0)
            self.assertIn("WAKE_RESULT_NOT_PASS", stderr.getvalue())
        finally:
            wake.ea.Console = old_console

    def test_read_logs_tail_and_limits(self) -> None:
        console = FakeConsole()
        console.files[wake.WAKE_LOG_PATH] = b"a\nb\nc\nd\n"
        console.files[wake.WAKE_TARGET_LOG_PATH] = b"t1\nt2\n"
        result = wake.read_logs(console, lines=2)
        self.assertTrue(result["ok"])
        self.assertEqual(result["wake_log"]["lines"], ["c", "d"])
        self.assertEqual(result["target_log"]["lines"], ["t1", "t2"])
        self.assertTrue(result["wake_log"]["present"])

        missing = wake.read_logs(FakeConsole(), lines=5)
        self.assertFalse(missing["wake_log"]["present"])
        self.assertEqual(missing["wake_log"]["lines"], [])
        self.assertFalse(missing["target_log"]["present"])

        self.assert_console_error("BAD_LINES", wake.read_logs, console, 0)
        self.assert_console_error("BAD_LINES", wake.read_logs, console, wake.MAX_LOG_LINES + 1)
        self.assert_console_error("FTP_UNAVAILABLE", wake.read_logs, FakeConsole(ftp_unavailable=True))

    def test_cli_parsing_and_main_paths(self) -> None:
        parser = wake.build_parser()
        ns = parser.parse_args(["status", "--json", "--lines", "7"])
        self.assertEqual(ns.command, "status")
        self.assertTrue(ns.json)
        self.assertEqual(ns.lines, 7)
        self.assertEqual(ns.host, ea.DEFAULT_HOST)
        ns = parser.parse_args(
            [
                "--host", "10.0.0.5", "--pldmgr-port", "8085", "--ftp-port", "2122",
                "--wake-dir", str(self.wake_dir), "stage-test", "--load", "--slot", "local/x",
            ]
        )
        self.assertEqual(ns.command, "stage-test")
        self.assertTrue(ns.load)
        self.assertEqual(ns.slot, "local/x")
        self.assertEqual(ns.wake_dir, self.wake_dir)
        self.assertEqual(ns.pldmgr_port, 8085)
        logs = parser.parse_args(["logs", "--lines", "3"])
        self.assertEqual(logs.command, "logs")
        self.assertEqual(logs.lines, 3)

        console = FakeConsole()
        add_console_file(console, wake.AUTOLOAD_PATH, b"x" * 4)
        console.hash_map[wake.AUTOLOAD_PATH] = (wake.AUTOLOAD_SHA256, wake.AUTOLOAD_SIZE)
        add_console_file(console, wake.TARGET_REMOTE_PATH, self.binaries[wake.TARGET_FILENAME]["data"])
        console.files[wake.WAKE_LOG_PATH] = b"old\nnew\n"
        old_console = wake.ea.Console
        wake.ea.Console = lambda host, pldmgr_port, ftp_port, timeout: console
        try:
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = wake.main(
                    ["--wake-dir", str(self.wake_dir), "status", "--json"]
                )
            self.assertEqual(rc, 0)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["command"], "status")
            self.assertTrue(payload["target_ok"])
            self.assertTrue(payload["autoload_ok"])

            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = wake.main(["--wake-dir", str(self.wake_dir), "status"])
            self.assertEqual(rc, 0)
            self.assertIn("Test target /data/rs_wake_target.elf: OK", stdout.getvalue())
            self.assertIn("new", stdout.getvalue())

            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = wake.main(["--wake-dir", str(self.wake_dir), "logs", "--lines", "1"])
            self.assertEqual(rc, 0)
            self.assertIn("new", stdout.getvalue())
            self.assertNotIn("old", stdout.getvalue())

            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = wake.main(["--wake-dir", str(self.wake_dir), "stage-test", "--load"])
            self.assertEqual(rc, 0)
            staged = json.loads(stdout.getvalue())
            self.assertTrue(staged["loaded"])
            self.assertEqual(staged["supervisor"]["slot"], "local/wake-1")

            console.version_value = "0.6.5"
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
                rc = wake.main(["--wake-dir", str(self.wake_dir), "stage-supervisor"])
            self.assertEqual(rc, 1)
            self.assertIn("ERROR: PLDMGR_VERSION", stderr.getvalue())
        finally:
            wake.ea.Console = old_console


if __name__ == "__main__":
    unittest.main(verbosity=2)
