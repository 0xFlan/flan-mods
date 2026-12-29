#!/usr/bin/env python3.11
"""Unit tests for the host-side rs_jb_tile tool. No console or network."""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import io
import json
import sys
import tempfile
import unittest
import urllib.parse
from copy import deepcopy
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import elnino_autostart as ea  # noqa: E402
import rs_jb_tile as tile  # noqa: E402

REAL_INSTALLER_SIZE = tile.INSTALLER_SIZE
REAL_INSTALLER_SHA256 = tile.INSTALLER_SHA256
REAL_INSTALLER_PATH = (
    ROOT
    / "build"
    / "jailbreak-1442"
    / "autoloader"
    / "rs-elnino-autoloader.elf"
)

PARAM_JSON = {
    "titleId": "ELNA00001",
    "deeplinkUri": "http://127.0.0.1:18183/app/index.html",
    "localizedParameters": {
        "defaultLanguage": "en-US",
        "en-US": {"titleName": "ElNino eymenhuda's Fork v1.0.7"},
    },
}
ICON_BYTES = b"\x89PNG\r\n\x1a\n" + b"fake-icon"


class FakeClock:
    def __init__(self) -> None:
        self.t = 0.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.t += seconds


class FakeConsole:
    def __init__(
        self,
        version: str = "0.6.6",
        processes: list[dict] | None = None,
        ftp_unavailable: bool = False,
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
        self.ftp_delete_error: str | None = None
        self.slots_data: list[dict] = []
        self.hash_map: dict[str, tuple[str, int]] = {}
        self.ftp_hash_calls: list[str] = []
        self.ftp_read_calls: list[tuple[str, int]] = []
        self.files: dict[str, bytes] = {}
        self.post_calls: list[dict] = []
        self.on_loadpayload = None
        self.on_process_poll = None
        self.poll_count = 0
        self.loadpayload_reply = "OK"
        self.upload_reply = "OK"
        self.upload_corrupt_remote = False
        self._upload_index = 0

    def version(self) -> str:
        return self.version_value

    def require_version(self) -> str:
        if self.version_value != tile.PLDMGR_VERSION:
            raise ea.ConsoleError(
                "PLDMGR_VERSION",
                f"pldmgr version is {self.version_value!r}; expected {tile.PLDMGR_VERSION!r}",
            )
        return self.version_value

    def processes(self) -> list[dict]:
        self.poll_count += 1
        if self.on_process_poll is not None:
            self.on_process_poll(self, self.poll_count)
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
            slot = f"local/rs-tile-{self._upload_index}"
            remote_path = f"/data/pldmgr/payloads/{slot}/{filename}"
            self.slots_data.append(
                {"slot": slot, "filename": filename, "path": remote_path}
            )
            digest = (
                "0" * 64 if self.upload_corrupt_remote else hashlib.sha256(data).hexdigest()
            )
            self.hash_map[remote_path] = (digest, len(data))
            self.files[remote_path] = bytes(data)
            return self.upload_reply
        if path.startswith("/loadpayload:"):
            if self.on_loadpayload is not None:
                self.on_loadpayload(self, path)
            return self.loadpayload_reply
        raise AssertionError(f"unexpected POST {path}")

    def _check_ftp(self) -> None:
        if self.ftp_unavailable:
            raise ea.ConsoleError("FTP_UNAVAILABLE", "anonymous FTP unavailable")

    def ftp_read(self, path: str, max_bytes: int = 16 * 1024 * 1024):
        self._check_ftp()
        self.ftp_read_calls.append((path, max_bytes))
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

    def ftp_delete(self, path: str) -> None:
        self._check_ftp()
        if self.ftp_delete_error:
            raise ea.ConsoleError(self.ftp_delete_error, f"DELE {path} failed")
        self.files.pop(path, None)
        self.hash_map.pop(path, None)


def add_slot(
    console: FakeConsole,
    filename: str,
    data: bytes,
    slot: str = "local/rs-tile",
    path_prefix: str = "/data/pldmgr/payloads/",
    digest_override: str | None = None,
    size_override: int | None = None,
) -> str:
    remote_path = f"{path_prefix}{slot}/{filename}"
    console.slots_data.append({"slot": slot, "filename": filename, "path": remote_path})
    console.hash_map[remote_path] = (
        digest_override or hashlib.sha256(data).hexdigest(),
        size_override if size_override is not None else len(data),
    )
    console.files[remote_path] = data
    return remote_path


def set_elna(console: FakeConsole, running: bool) -> None:
    console._processes = [
        p for p in console._processes if str(p.get("name")) != tile.INSTALLER_PROCESS
    ]
    if running:
        console._processes.append({"name": tile.INSTALLER_PROCESS, "pid": 42})


def set_autoload(console: FakeConsole, data: bytes, index: int = 1) -> None:
    path = tile.AUTOLOAD_PATHS[index]
    console.files[path] = data
    console.hash_map.pop(path, None)


def set_autoload_ok(console: FakeConsole) -> None:
    for path in tile.AUTOLOAD_PATHS:
        console.hash_map[path] = (tile.AUTOLOAD_SHA256, tile.AUTOLOAD_SIZE)
        console.files.pop(path, None)


def set_marker(console: FakeConsole, value: bytes | None) -> None:
    if value is None:
        console.files.pop(tile.TILE_MARKER_PATH, None)
    else:
        console.files[tile.TILE_MARKER_PATH] = value


def set_installed(
    console: FakeConsole,
    installer_running: bool = False,
    tile_marker: bool = True,
    marker_bytes: bytes = tile.TILE_MARKER_BYTES,
) -> None:
    set_autoload_ok(console)
    console.files[tile.APP_PARAM_PATH] = json.dumps(PARAM_JSON).encode("utf-8")
    console.files[tile.APP_ICON_PATH] = ICON_BYTES
    set_elna(console, installer_running)
    set_marker(console, marker_bytes if tile_marker else None)


class TileToolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmpdir = Path(self.tmp.name)

        self.fixture_path, self.fixture_data, self.fixture_digest = self._write_fixture(
            b"\x7fELF" + b"tile-installer-for-tests" * 8
        )
        pin_patch = mock.patch.multiple(
            tile,
            INSTALLER_SIZE=len(self.fixture_data),
            INSTALLER_SHA256=self.fixture_digest,
        )
        pin_patch.start()
        self.addCleanup(pin_patch.stop)

    def _write_fixture(
        self, data: bytes, name: str = "rs-elnino-autoloader.elf"
    ) -> tuple[Path, bytes, str]:
        path = self.tmpdir / name
        path.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        path.with_name(path.name + ".sha256").write_text(
            f"{digest}  {path.name}\n", encoding="utf-8"
        )
        return path, data, digest

    def assert_console_error(self, code: str, fn, *args, **kwargs) -> ea.ConsoleError:
        with self.assertRaises(ea.ConsoleError) as cm:
            fn(*args, **kwargs)
        self.assertEqual(cm.exception.code, code, cm.exception.message)
        return cm.exception

    # ----- pin and validation ------------------------------------------------
    def test_real_pin_constants_and_build_match_when_present(self) -> None:
        self.assertEqual(REAL_INSTALLER_SIZE, 2770176)
        self.assertEqual(
            REAL_INSTALLER_SHA256,
            "5e40715d30efc5e209e3cf086262ee26c82a312a745db4dda06f57eaaaec8aa8",
        )
        if REAL_INSTALLER_PATH.is_file():
            info = tile.validate_installer(
                REAL_INSTALLER_PATH,
                expected_size=REAL_INSTALLER_SIZE,
                expected_sha256=REAL_INSTALLER_SHA256,
            )
            self.assertEqual(info["size"], REAL_INSTALLER_SIZE)
            self.assertEqual(info["sha256"], REAL_INSTALLER_SHA256)

    def test_validate_installer_sidecar_forms_and_pin(self) -> None:
        sidecar = self.fixture_path.with_name(self.fixture_path.name + ".sha256")
        info = tile.validate_installer(self.fixture_path)
        self.assertEqual(info["size"], len(self.fixture_data))
        self.assertEqual(info["sha256"], self.fixture_digest)
        self.assertEqual(info["data"], self.fixture_data)

        sidecar.write_text(f"{self.fixture_digest} *{self.fixture_path.name}\n", encoding="utf-8")
        self.assertTrue(tile.validate_installer(self.fixture_path)["sha256"])
        sidecar.write_text(f"{self.fixture_digest}\n", encoding="utf-8")
        self.assertTrue(tile.validate_installer(self.fixture_path)["sha256"])

        self.assert_console_error(
            "INSTALLER_MISSING", tile.validate_installer, self.tmpdir / "missing.elf"
        )

        # Missing or malformed sidecar.
        sidecar.unlink()
        self.assert_console_error("SIDECAR_MISSING", tile.validate_installer, self.fixture_path)
        sidecar.write_text("not-a-hash  rs-elnino-autoloader.elf\n", encoding="utf-8")
        self.assert_console_error("SIDECAR_INVALID", tile.validate_installer, self.fixture_path)

        # Wrong filename recorded in sidecar.
        sidecar.write_text(f"{self.fixture_digest}  other.elf\n", encoding="utf-8")
        self.assert_console_error("SIDECAR_INVALID", tile.validate_installer, self.fixture_path)

        # Sidecar and local ELF both swapped to another build: pinned hash rejects.
        other_data = b"\x7fELF" + b"unpinned-build" * 8
        other_digest = hashlib.sha256(other_data).hexdigest()
        other_path = self.tmpdir / "other.elf"
        other_path.write_bytes(other_data)
        other_path.with_name(other_path.name + ".sha256").write_text(
            f"{other_digest}  {other_path.name}\n", encoding="utf-8"
        )
        self.assert_console_error("SIDECAR_PIN_MISMATCH", tile.validate_installer, other_path)
        # Same-size unpinned data with the pinned sidecar is rejected by the data pin.
        other_same_size = self.fixture_data[:4] + b"Z" * (len(self.fixture_data) - 4)
        self.fixture_path.write_bytes(other_same_size)
        sidecar.write_text(
            f"{self.fixture_digest}  {self.fixture_path.name}\n", encoding="utf-8"
        )
        self.assert_console_error("INSTALLER_PIN_MISMATCH", tile.validate_installer, self.fixture_path)

        # Non-ELF with matching explicit expected size/hash.
        not_elf = b"NOTELF" + b"x" * 10
        bad_path = self.tmpdir / "bad.elf"
        bad_path.write_bytes(not_elf)
        bad_digest = hashlib.sha256(not_elf).hexdigest()
        bad_path.with_name(bad_path.name + ".sha256").write_text(
            f"{bad_digest}  {bad_path.name}\n", encoding="utf-8"
        )
        self.assert_console_error(
            "INSTALLER_NOT_ELF",
            tile.validate_installer,
            bad_path,
            expected_size=len(not_elf),
            expected_sha256=bad_digest,
        )

    def test_filename_validation_is_strict(self) -> None:
        for bad in (
            "",
            " ",
            "a/b.elf",
            "a\\b.elf",
            "..",
            "x..elf",
            ".hidden.elf",
            "my tile.elf",
            "tile&v2.elf",
            "tile\n.elf",
        ):
            self.assert_console_error("BAD_FILENAME", tile.validate_filename, bad)
        self.assertEqual(tile.validate_filename("rs-elnino-autoloader.elf"), "rs-elnino-autoloader.elf")
        self.assertEqual(tile.validate_filename("my.tile-v2.elf"), "my.tile-v2.elf")

    # ----- upload ------------------------------------------------------------
    def test_upload_route_hash_verification_and_already_staged(self) -> None:
        console = FakeConsole()
        result = tile.upload_installer(console, self.fixture_path)
        self.assertTrue(result["ok"])
        self.assertTrue(result["uploaded"])
        self.assertTrue(result["remote_verified"])
        self.assertFalse(result["already_staged"])
        self.assertEqual(result["size"], len(self.fixture_data))
        self.assertEqual(result["sha256"], self.fixture_digest)
        self.assertEqual(len(console.post_calls), 1)
        call = console.post_calls[0]
        self.assertEqual(
            call["path"],
            "/manage:upload?filename=rs-elnino-autoloader.elf&mode=keep_both",
        )
        self.assertEqual(call["content_type"], "application/octet-stream")
        self.assertEqual(call["data"], self.fixture_data)
        self.assertEqual(result["path"], console.slots_data[0]["path"])
        self.assertEqual(console.hash_map[result["path"]], (self.fixture_digest, len(self.fixture_data)))

        again = tile.upload_installer(console, self.fixture_path)
        self.assertFalse(again["uploaded"])
        self.assertTrue(again["already_staged"])
        self.assertEqual(again["slot"], result["slot"])
        self.assertEqual(len(console.post_calls), 1)

    def test_upload_custom_filename_is_safe_and_url_encoded(self) -> None:
        console = FakeConsole()
        name = "my.tile-v2.elf"
        result = tile.upload_installer(console, self.fixture_path, filename=name)
        self.assertTrue(result["uploaded"])
        expected_query = urllib.parse.urlencode({"filename": name, "mode": "keep_both"})
        self.assertEqual(console.post_calls[0]["path"], "/manage:upload?" + expected_query)
        self.assertNotIn(" ", console.post_calls[0]["path"])

    def test_upload_rejects_game_running_wrong_version_and_bad_reply(self) -> None:
        console = FakeConsole(processes=[{"name": "eboot.bin", "pid": 99}])
        self.assert_console_error("GAME_RUNNING", tile.upload_installer, console, self.fixture_path)
        self.assertEqual(console.post_calls, [])

        console2 = FakeConsole(version="0.6.5")
        self.assert_console_error("PLDMGR_VERSION", tile.upload_installer, console2, self.fixture_path)
        self.assertEqual(console2.post_calls, [])

        console3 = FakeConsole()
        console3.upload_reply = "ERR"
        self.assert_console_error("UPLOAD_FAILED", tile.upload_installer, console3, self.fixture_path)
        self.assertEqual(console3.slots_data, [])

        console4 = FakeConsole(ftp_unavailable=True)
        self.assert_console_error("FTP_UNAVAILABLE", tile.upload_installer, console4, self.fixture_path)
        self.assertEqual(console4.post_calls, [])

    def test_upload_bad_remote_slot_and_stale_slots(self) -> None:
        console = FakeConsole()
        console.upload_corrupt_remote = True
        self.assert_console_error("UPLOAD_VERIFY", tile.upload_installer, console, self.fixture_path)
        self.assertEqual(len(console.post_calls), 1)

        for bad_path in (
            "/data/pldmgr/payloads/../evil/rs-elnino-autoloader.elf",
            "/data/pldmgr/payloads/local/../evil/rs-elnino-autoloader.elf",
            "/data/pldmgr/payloads/local/bad\n/rs-elnino-autoloader.elf",
            "/data/pldmgr/payloads/local/bad\r\n/rs-elnino-autoloader.elf",
            "/data/pldmgr/other/local/rs-elnino-autoloader.elf",
        ):
            with self.subTest(path=bad_path):
                bad_console = FakeConsole()
                bad_console.slots_data.append(
                    {
                        "slot": "local/bad",
                        "filename": tile.DEFAULT_FILENAME,
                        "path": bad_path,
                    }
                )
                status = tile.gather_status(bad_console, self.fixture_path)
                self.assertEqual(len(status["tile_slots"]), 1)
                self.assertFalse(status["tile_slots"][0]["under_payloads"])
                self.assertEqual(status["tile_slots"][0]["error"], "BAD_SLOT_PATH")
                self.assertNotIn("sha256", status["tile_slots"][0])
                bad_console.ftp_hash_calls.clear()
                self.assert_console_error(
                    "TILE_SLOT_MISMATCH",
                    tile.find_verified_slot,
                    bad_console,
                    tile.DEFAULT_FILENAME,
                    self.fixture_digest,
                    len(self.fixture_data),
                )
                self.assertEqual(bad_console.ftp_hash_calls, [])
                self.assertEqual(bad_console.post_calls, [])
                self.assert_console_error(
                    "BAD_SLOT_PATH",
                    tile.verify_slot,
                    bad_console,
                    bad_console.slots_data[0],
                    self.fixture_digest,
                    len(self.fixture_data),
                )
                self.assertEqual(bad_console.ftp_hash_calls, [])

        console2 = FakeConsole()
        add_slot(
            console2,
            tile.DEFAULT_FILENAME,
            self.fixture_data,
            slot="local/old-tile",
            digest_override="0" * 64,
        )
        result = tile.upload_installer(console2, self.fixture_path)
        self.assertTrue(result["uploaded"])
        self.assertEqual(result["slot"], "local/rs-tile-1")

        console3 = FakeConsole()
        add_slot(console3, tile.DEFAULT_FILENAME, self.fixture_data, slot="local/a")
        add_slot(console3, tile.DEFAULT_FILENAME, self.fixture_data, slot="local/b")
        self.assert_console_error(
            "MULTIPLE_TILE_SLOTS", tile.upload_installer, console3, self.fixture_path
        )
        self.assertEqual(console3.post_calls, [])

    # ----- marker and status -------------------------------------------------
    def test_marker_required_for_installed_state(self) -> None:
        console = FakeConsole()
        set_installed(console, installer_running=False, tile_marker=False)
        state = tile.inspect_tile_state(console)
        self.assertTrue(state["files_ok"])
        self.assertFalse(state["marker_ok"])
        self.assertFalse(state["tile_marker"]["present"])
        self.assertFalse(state["installed_ok"])

        set_marker(console, tile.TILE_MARKER_BYTES)
        state = tile.inspect_tile_state(console)
        self.assertTrue(state["marker_ok"])
        self.assertTrue(state["installed_ok"])

        for wrong in (b"1.0.7-rs1", b"1.0.7-rs1\r\n", b"", b"wrong\n", b"1.0.7-rs1\nextra\n"):
            set_marker(console, wrong)
            state = tile.inspect_tile_state(console)
            self.assertFalse(state["marker_ok"], wrong)
            self.assertFalse(state["installed_ok"], wrong)

    def test_install_refuses_stale_running_installer_and_marker_delete_error(self) -> None:
        console = FakeConsole()
        add_slot(console, tile.DEFAULT_FILENAME, self.fixture_data, slot="local/good")
        set_installed(console, installer_running=True)
        self.assert_console_error(
            "INSTALLER_RUNNING", tile.install_tile, console, self.fixture_path
        )
        self.assertEqual(console.post_calls, [])

        console2 = FakeConsole()
        add_slot(console2, tile.DEFAULT_FILENAME, self.fixture_data, slot="local/good")
        set_installed(console2, installer_running=False)
        console2.ftp_delete_error = "FTP_ERROR"
        self.assert_console_error(
            "MARKER_DELETE_FAILED", tile.install_tile, console2, self.fixture_path
        )
        self.assertEqual(console2.post_calls, [])

    # ----- install -----------------------------------------------------------
    def test_install_deletes_marker_loads_slot_waits_and_verifies(self) -> None:
        console = FakeConsole()
        add_slot(console, tile.DEFAULT_FILENAME, self.fixture_data, slot="local/rs tile")
        # A stale marker exists before install; it must be deleted first.
        set_installed(console, installer_running=False)
        self.assertEqual(console.files.get(tile.TILE_MARKER_PATH), tile.TILE_MARKER_BYTES)

        def on_load(c: FakeConsole, load_path: str) -> None:
            # Simulate the installer writing autoloader files while running,
            # with no marker until /install succeeds.
            set_installed(c, installer_running=True, tile_marker=False)
            set_autoload(c, b"partial-autoloader-while-writing")
            c.on_process_poll = _finish_after_polls(finish_poll=4)

        console.on_loadpayload = on_load
        clock = FakeClock()
        result = tile.install_tile(
            console,
            self.fixture_path,
            slot="local/rs tile",
            install_timeout=5,
            poll_interval=1,
            sleep_fn=clock.sleep,
            monotonic_fn=clock.monotonic,
        )
        self.assertTrue(result["installed_ok"])
        self.assertTrue(result["marker_ok"])
        self.assertTrue(result["autoload_ok"])
        self.assertFalse(result["installer_running"])
        self.assertEqual(result["slot"], "local/rs tile")
        self.assertEqual(result["installer_sha256"], self.fixture_digest)
        self.assertEqual(result["installer_size"], len(self.fixture_data))
        self.assertEqual(console.post_calls[0]["path"], "/loadpayload:local/rs%20tile")
        self.assertEqual(console.post_calls[0]["data"], b"")
        self.assertEqual(clock.sleeps, [1])

    def test_install_tolerates_partial_autoload_while_running_then_fixes(self) -> None:
        console = FakeConsole()
        add_slot(console, tile.DEFAULT_FILENAME, self.fixture_data)
        set_installed(console, installer_running=False, tile_marker=False)

        def on_load(c: FakeConsole, _path: str) -> None:
            set_installed(c, installer_running=True, tile_marker=False)
            set_autoload(c, b"wrong-while-running")
            c.on_process_poll = _finish_after_polls(finish_poll=4)

        console.on_loadpayload = on_load
        clock = FakeClock()
        result = tile.install_tile(
            console,
            self.fixture_path,
            install_timeout=5,
            poll_interval=1,
            sleep_fn=clock.sleep,
            monotonic_fn=clock.monotonic,
        )
        self.assertTrue(result["installed_ok"])
        self.assertTrue(result["marker_ok"])
        self.assertEqual(clock.sleeps, [1])

    def test_install_wrong_autoload_after_exit_fails(self) -> None:
        console = FakeConsole()
        add_slot(console, tile.DEFAULT_FILENAME, self.fixture_data)
        set_installed(console, installer_running=False, tile_marker=False)

        def on_load(c: FakeConsole, _path: str) -> None:
            set_installed(c, installer_running=True, tile_marker=False)
            set_autoload(c, b"wrong-after-exit")

            def poll(cc: FakeConsole, n: int) -> None:
                if n >= 4:
                    set_elna(cc, False)

            c.on_process_poll = poll

        console.on_loadpayload = on_load
        clock = FakeClock()
        self.assert_console_error(
            "AUTOLOAD_MISMATCH",
            tile.install_tile,
            console,
            self.fixture_path,
            install_timeout=60,
            poll_interval=1,
            sleep_fn=clock.sleep,
            monotonic_fn=clock.monotonic,
        )
        self.assertEqual(clock.sleeps, [1])

    def test_install_marker_read_error_during_poll_fails_fast(self) -> None:
        console = FakeConsole()
        add_slot(console, tile.DEFAULT_FILENAME, self.fixture_data, slot="local/failfast")
        set_installed(console, installer_running=False, tile_marker=False)

        def on_load(c: FakeConsole, _path: str) -> None:
            set_installed(c, installer_running=True, tile_marker=False)

            def poll(cc: FakeConsole, n: int) -> None:
                if n >= 2:
                    cc.ftp_unavailable = True

            c.on_process_poll = poll

        console.on_loadpayload = on_load
        clock = FakeClock()
        exc = self.assert_console_error(
            "FTP_UNAVAILABLE",
            tile.install_tile,
            console,
            self.fixture_path,
            slot="local/failfast",
            install_timeout=30,
            poll_interval=1,
            sleep_fn=clock.sleep,
            monotonic_fn=clock.monotonic,
        )
        self.assertIn(tile.TILE_MARKER_PATH, exc.message)
        self.assertEqual(clock.sleeps, [])
        self.assertEqual(len(console.post_calls), 1)

    def test_install_wrong_autoload_without_process_after_grace_fails(self) -> None:
        console = FakeConsole()
        add_slot(console, tile.DEFAULT_FILENAME, self.fixture_data)
        set_installed(console, installer_running=False, tile_marker=False)

        def on_load(c: FakeConsole, _path: str) -> None:
            set_installed(c, installer_running=False, tile_marker=False)
            set_autoload(c, b"wrong-no-process")

        console.on_loadpayload = on_load
        clock = FakeClock()
        self.assert_console_error(
            "AUTOLOAD_MISMATCH",
            tile.install_tile,
            console,
            self.fixture_path,
            install_timeout=10,
            poll_interval=1,
            sleep_fn=clock.sleep,
            monotonic_fn=clock.monotonic,
        )
        # First check at t=0 is inside the 2 s startup grace; t=2 fails.
        self.assertEqual(clock.sleeps, [1, 1])

    def test_install_timeout_missing_and_wrong_marker_and_running_process(self) -> None:
        # Missing marker.
        console = FakeConsole()
        add_slot(console, tile.DEFAULT_FILENAME, self.fixture_data)
        console.on_loadpayload = lambda c, _p: set_installed(
            c, installer_running=False, tile_marker=False
        )
        clock = FakeClock()
        exc = self.assert_console_error(
            "INSTALL_TIMEOUT",
            tile.install_tile,
            console,
            self.fixture_path,
            install_timeout=3,
            poll_interval=1,
            sleep_fn=clock.sleep,
            monotonic_fn=clock.monotonic,
        )
        self.assertIn('"matches": false', exc.message)

        # Wrong marker content, no process.
        console2 = FakeConsole()
        add_slot(console2, tile.DEFAULT_FILENAME, self.fixture_data)
        console2.on_loadpayload = lambda c, _p: set_installed(
            c, installer_running=False, marker_bytes=b"wrong\n"
        )
        clock2 = FakeClock()
        exc2 = self.assert_console_error(
            "INSTALL_TIMEOUT",
            tile.install_tile,
            console2,
            self.fixture_path,
            install_timeout=2,
            poll_interval=1,
            sleep_fn=clock2.sleep,
            monotonic_fn=clock2.monotonic,
        )
        self.assertIn("wrong", exc2.message)

        # Installer process still running after timeout.
        console3 = FakeConsole()
        add_slot(console3, tile.DEFAULT_FILENAME, self.fixture_data)
        console3.on_loadpayload = lambda c, _p: set_installed(c, installer_running=True)
        clock3 = FakeClock()
        exc3 = self.assert_console_error(
            "INSTALL_TIMEOUT",
            tile.install_tile,
            console3,
            self.fixture_path,
            install_timeout=2,
            poll_interval=1,
            sleep_fn=clock3.sleep,
            monotonic_fn=clock3.monotonic,
        )
        self.assertIn('"installer_running": true', exc3.message)
        self.assertEqual(clock3.sleeps, [1, 1])
        self.assertEqual(len(console3.post_calls), 1)

    def test_install_running_polls_only_read_process_list_and_marker(self) -> None:
        console = FakeConsole()
        add_slot(console, tile.DEFAULT_FILENAME, self.fixture_data, slot="local/light")
        set_installed(console, installer_running=False)

        def on_load(c: FakeConsole, _path: str) -> None:
            set_installed(c, installer_running=True, tile_marker=False)
            set_autoload(c, b"partial-while-running")
            c.on_process_poll = _finish_after_polls(finish_poll=8)
            c.ftp_hash_calls.clear()
            c.ftp_read_calls.clear()

        console.on_loadpayload = on_load
        clock = FakeClock()
        result = tile.install_tile(
            console,
            self.fixture_path,
            slot="local/light",
            install_timeout=10,
            poll_interval=1,
            sleep_fn=clock.sleep,
            monotonic_fn=clock.monotonic,
        )
        self.assertTrue(result["installed_ok"])
        self.assertEqual(console.ftp_hash_calls, list(tile.AUTOLOAD_PATHS))
        icon_reads = [call for call in console.ftp_read_calls if call[0] == tile.APP_ICON_PATH]
        param_reads = [call for call in console.ftp_read_calls if call[0] == tile.APP_PARAM_PATH]
        marker_reads = [call for call in console.ftp_read_calls if call[0] == tile.TILE_MARKER_PATH]
        self.assertEqual(len(icon_reads), 1)
        self.assertEqual(len(param_reads), 1)
        self.assertEqual(len(marker_reads), 7)  # 6 cheap polls + final full inspection
        self.assertTrue(all(max_bytes == 256 for _, max_bytes in marker_reads))

    def test_setup_installs_quickly_without_process_seen_when_marker_proves_install(self) -> None:
        # Installer writes marker after /install, then exits before the first
        # process poll. Marker was deleted first, so this is accepted.
        console = FakeConsole()
        add_slot(console, tile.DEFAULT_FILENAME, self.fixture_data, slot="local/fast")
        console.on_loadpayload = lambda c, _p: set_installed(
            c, installer_running=False, tile_marker=True
        )
        clock = FakeClock()
        result = tile.install_tile(
            console,
            self.fixture_path,
            install_timeout=5,
            poll_interval=1,
            sleep_fn=clock.sleep,
            monotonic_fn=clock.monotonic,
        )
        self.assertTrue(result["installed_ok"])
        self.assertEqual(clock.sleeps, [])

    def test_install_rejects_missing_or_mismatched_slot_and_bad_reply(self) -> None:
        console = FakeConsole()
        self.assert_console_error("TILE_SLOT_MISSING", tile.install_tile, console, self.fixture_path)
        self.assertEqual(console.post_calls, [])

        console2 = FakeConsole()
        add_slot(console2, tile.DEFAULT_FILENAME, self.fixture_data, digest_override="0" * 64)
        self.assert_console_error("TILE_SLOT_MISMATCH", tile.install_tile, console2, self.fixture_path)
        self.assertEqual(console2.post_calls, [])

        console3 = FakeConsole()
        add_slot(console3, tile.DEFAULT_FILENAME, self.fixture_data, slot="local/good")
        console3.loadpayload_reply = "NO"
        self.assert_console_error("LOADPAYLOAD_FAILED", tile.install_tile, console3, self.fixture_path)
        self.assertEqual(len(console3.post_calls), 1)

    def test_install_rejects_bad_timing_args_and_setup_validates_before_upload(self) -> None:
        console = FakeConsole()
        add_slot(console, tile.DEFAULT_FILENAME, self.fixture_data)
        bad_timings = (
            ({"install_timeout": 0, "poll_interval": 1}, "BAD_TIMEOUT"),
            ({"install_timeout": -1, "poll_interval": 1}, "BAD_TIMEOUT"),
            ({"install_timeout": float("nan"), "poll_interval": 1}, "BAD_TIMEOUT"),
            ({"install_timeout": float("inf"), "poll_interval": 1}, "BAD_TIMEOUT"),
            ({"install_timeout": float("-inf"), "poll_interval": 1}, "BAD_TIMEOUT"),
            ({"install_timeout": 3600.1, "poll_interval": 1}, "BAD_TIMEOUT"),
            ({"install_timeout": 5, "poll_interval": 0}, "BAD_POLL_INTERVAL"),
            ({"install_timeout": 5, "poll_interval": -0.1}, "BAD_POLL_INTERVAL"),
            ({"install_timeout": 5, "poll_interval": float("nan")}, "BAD_POLL_INTERVAL"),
            ({"install_timeout": 5, "poll_interval": float("inf")}, "BAD_POLL_INTERVAL"),
            ({"install_timeout": 5, "poll_interval": float("-inf")}, "BAD_POLL_INTERVAL"),
            ({"install_timeout": 5, "poll_interval": 60.1}, "BAD_POLL_INTERVAL"),
        )
        for kwargs, code in bad_timings:
            with self.subTest(call="install", **kwargs):
                self.assert_console_error(
                    code, tile.install_tile, console, self.fixture_path, **kwargs
                )

        for kwargs, code in bad_timings:
            with self.subTest(call="setup", **kwargs):
                console2 = FakeConsole()
                self.assert_console_error(
                    code, tile.setup_tile, console2, self.fixture_path, **kwargs
                )
                self.assertEqual(console2.post_calls, [])
                self.assertEqual(console2.slots_data, [])
        self.assertEqual(console.post_calls, [])

        # CLI nan/inf values fail cleanly rather than busy-looping.
        for value in ("nan", "inf", "-inf"):
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
                rc = tile.main(
                    [
                        "install",
                        "--installer",
                        str(self.fixture_path),
                        f"--install-timeout={value}",
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertIn("BAD_TIMEOUT", stderr.getvalue())

    # ----- setup -------------------------------------------------------------
    def test_setup_uploads_then_installs(self) -> None:
        console = FakeConsole()
        console.on_loadpayload = lambda c, _p: set_installed(
            c, installer_running=False, tile_marker=True
        )
        clock = FakeClock()
        result = tile.setup_tile(
            console,
            self.fixture_path,
            install_timeout=5,
            poll_interval=0.5,
            sleep_fn=clock.sleep,
            monotonic_fn=clock.monotonic,
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["command"], "setup")
        self.assertTrue(result["upload"]["uploaded"])
        self.assertTrue(result["install"]["installed_ok"])
        self.assertEqual(result["install"]["slot"], result["upload"]["slot"])
        self.assertEqual(result["upload"]["sha256"], self.fixture_digest)
        self.assertEqual(len(console.post_calls), 2)
        self.assertTrue(console.post_calls[0]["path"].startswith("/manage:upload?"))
        self.assertTrue(console.post_calls[1]["path"].startswith("/loadpayload:"))

    def test_setup_slot_works_with_multiple_verified_slots(self) -> None:
        console = FakeConsole()
        add_slot(console, tile.DEFAULT_FILENAME, self.fixture_data, slot="local/a")
        add_slot(console, tile.DEFAULT_FILENAME, self.fixture_data, slot="local/b")
        console.on_loadpayload = lambda c, _p: set_installed(c, installer_running=False)

        self.assert_console_error(
            "MULTIPLE_TILE_SLOTS", tile.setup_tile, console, self.fixture_path
        )
        self.assertEqual(console.post_calls, [])

        clock = FakeClock()
        result = tile.setup_tile(
            console,
            self.fixture_path,
            slot="local/b",
            install_timeout=5,
            poll_interval=1,
            sleep_fn=clock.sleep,
            monotonic_fn=clock.monotonic,
        )
        self.assertTrue(result["install"]["installed_ok"])
        self.assertEqual(result["install"]["slot"], "local/b")
        self.assertFalse(result["upload"]["uploaded"])
        self.assertTrue(result["upload"]["already_staged"])
        self.assertEqual([c["path"] for c in console.post_calls], ["/loadpayload:local/b"])

    def test_setup_rejects_missing_explicit_slot_before_upload(self) -> None:
        console = FakeConsole()
        clock = FakeClock()
        self.assert_console_error(
            "TILE_SLOT_MISSING",
            tile.setup_tile,
            console,
            self.fixture_path,
            slot="local/missing",
            install_timeout=5,
            poll_interval=1,
            sleep_fn=clock.sleep,
            monotonic_fn=clock.monotonic,
        )
        self.assertEqual(console.post_calls, [])
        self.assertEqual(console.slots_data, [])

    # ----- status and CLI ----------------------------------------------------
    def test_gather_status_shape_read_only_marker_and_ftp_unavailable(self) -> None:
        console = FakeConsole()
        set_installed(console, installer_running=False)
        add_slot(console, tile.DEFAULT_FILENAME, self.fixture_data, slot="local/installed")
        result = tile.gather_status(console, self.fixture_path)
        self.assertTrue(result["ok"])
        self.assertEqual(result["pldmgr_version"], "0.6.6")
        self.assertTrue(result["pldmgr_version_ok"])
        self.assertTrue(result["ftp_reachable"])
        self.assertEqual(len(result["tile_slots"]), 1)
        self.assertTrue(result["tile_slots"][0]["matches_local"])
        self.assertEqual(set(result["autoload"]), set(tile.AUTOLOAD_PATHS))
        self.assertTrue(result["autoload_ok"])
        self.assertTrue(result["tile_marker"]["matches"])
        self.assertTrue(result["marker_ok"])
        self.assertTrue(result["param"]["param_ok"])
        self.assertEqual(result["param"]["title"], tile.EXPECTED_APP_TITLE)
        self.assertTrue(result["icon"]["present"])
        self.assertTrue(result["installed_ok"])
        self.assertTrue(result["local_installer"]["valid"])
        self.assertEqual(result["local_installer"]["sha256"], self.fixture_digest)
        self.assertEqual(console.post_calls, [])

        # Old upstream-style state without the marker is not installed_ok.
        set_marker(console, None)
        old = tile.gather_status(console, self.fixture_path)
        self.assertFalse(old["marker_ok"])
        self.assertFalse(old["installed_ok"])

        console_ftp = FakeConsole(ftp_unavailable=True)
        ftp_result = tile.gather_status(console_ftp, self.fixture_path)
        self.assertFalse(ftp_result["ftp_reachable"])
        self.assertFalse(ftp_result["installed_ok"])
        self.assertEqual(ftp_result["param"]["error"], "FTP_UNAVAILABLE")
        self.assertEqual(ftp_result["tile_slots"], [])

        console_wrong = FakeConsole(version="0.6.5")
        wrong = tile.gather_status(console_wrong, self.fixture_path)
        self.assertEqual(wrong["pldmgr_version"], "0.6.5")
        self.assertFalse(wrong["pldmgr_version_ok"])

    def test_status_require_installed_strict_exit_codes(self) -> None:
        parser = tile.build_parser()
        ns = parser.parse_args(["status", "--require-installed", "--json"])
        self.assertTrue(ns.require_installed)
        self.assertTrue(ns.json)
        self.assertFalse(parser.parse_args(["status"]).require_installed)

        console = FakeConsole()
        set_installed(console, installer_running=False)
        old_console = tile.ea.Console
        tile.ea.Console = lambda host, pldmgr_port, ftp_port, timeout: console
        try:
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = tile.main(
                    ["status", "--json", "--require-installed",
                     "--installer", str(self.fixture_path)]
                )
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(stdout.getvalue())["installed_ok"])

            set_marker(console, None)
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = tile.main(
                    ["status", "--json", "--require-installed",
                     "--installer", str(self.fixture_path)]
                )
            self.assertEqual(rc, 1)
            self.assertFalse(json.loads(stdout.getvalue())["installed_ok"])
            with contextlib.redirect_stdout(io.StringIO()):
                rc = tile.main(
                    ["status", "--json", "--installer", str(self.fixture_path)]
                )
            self.assertEqual(rc, 0)

            set_installed(console, installer_running=False)
            console.version_value = "0.6.5"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = tile.main(
                    ["status", "--json", "--require-installed",
                     "--installer", str(self.fixture_path)]
                )
            self.assertEqual(rc, 1)
            with contextlib.redirect_stdout(io.StringIO()):
                rc = tile.main(
                    ["status", "--json", "--installer", str(self.fixture_path)]
                )
            self.assertEqual(rc, 0)

            console_ftp = FakeConsole(ftp_unavailable=True)
            tile.ea.Console = lambda host, pldmgr_port, ftp_port, timeout: console_ftp
            with contextlib.redirect_stdout(io.StringIO()):
                rc = tile.main(
                    ["status", "--json", "--require-installed",
                     "--installer", str(self.fixture_path)]
                )
            self.assertEqual(rc, 1)
            with contextlib.redirect_stdout(io.StringIO()):
                rc = tile.main(
                    ["status", "--json", "--installer", str(self.fixture_path)]
                )
            self.assertEqual(rc, 0)
        finally:
            tile.ea.Console = old_console

    def test_status_keeps_ftp_reachable_for_oversized_metadata(self) -> None:
        console = FakeConsole()
        set_installed(console, installer_running=False)
        console.files[tile.APP_PARAM_PATH] = b"x" * (64 * 1024 + 1)
        result = tile.gather_status(console, self.fixture_path)
        self.assertTrue(result["ftp_reachable"])
        self.assertEqual(result["param"]["error"], "FTP_TOO_LARGE")
        self.assertFalse(result["installed_ok"])

    def test_cli_parsing_and_main_paths(self) -> None:
        parser = tile.build_parser()
        ns = parser.parse_args(["status", "--json"])
        self.assertEqual(ns.command, "status")
        self.assertTrue(ns.json)
        self.assertEqual(ns.filename, tile.DEFAULT_FILENAME)
        self.assertEqual(ns.host, ea.DEFAULT_HOST)
        ns = parser.parse_args(
            [
                "--host", "10.0.0.5", "--ftp-port", "2122",
                "install", "--slot", "local/x", "--install-timeout", "12",
                "--poll-interval", "0.25",
            ]
        )
        self.assertEqual(ns.command, "install")
        self.assertEqual(ns.slot, "local/x")
        self.assertEqual(ns.install_timeout, 12.0)
        self.assertEqual(ns.poll_interval, 0.25)
        self.assertEqual(ns.ftp_port, 2122)
        ns = parser.parse_args(["setup", "--filename", "custom.elf", "--slot", "local/y"])
        self.assertEqual(ns.command, "setup")
        self.assertEqual(ns.filename, "custom.elf")
        self.assertEqual(ns.slot, "local/y")

        console = FakeConsole()
        set_installed(console, installer_running=False)
        old_console = tile.ea.Console
        tile.ea.Console = lambda host, pldmgr_port, ftp_port, timeout: console
        try:
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = tile.main(
                    ["--host", "192.168.4.103", "status", "--json", "--installer", str(self.fixture_path)]
                )
            self.assertEqual(rc, 0)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["command"], "status")
            self.assertTrue(payload["installed_ok"])
            self.assertTrue(payload["marker_ok"])
            self.assertEqual(payload["local_installer"]["sha256"], self.fixture_digest)

            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = tile.main(["status", "--installer", str(self.fixture_path)])
            self.assertEqual(rc, 0)
            self.assertIn("Installed OK: yes", stdout.getvalue())
            self.assertIn("Tile marker", stdout.getvalue())

            # status is reachable even when version is unexpected.
            console.version_value = "0.6.5"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = tile.main(["status", "--json", "--installer", str(self.fixture_path)])
            self.assertEqual(rc, 0)
            self.assertFalse(json.loads(stdout.getvalue())["pldmgr_version_ok"])

            # upload with wrong version fails cleanly with exit code 1.
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
                rc = tile.main(["upload", "--installer", str(self.fixture_path)])
            self.assertEqual(rc, 1)
            self.assertIn("ERROR: PLDMGR_VERSION", stderr.getvalue())
        finally:
            tile.ea.Console = old_console


def _finish_after_polls(finish_poll: int):
    """Return a process-poll hook that completes the install at finish_poll."""
    def hook(c: FakeConsole, n: int) -> None:
        if n >= finish_poll:
            set_autoload_ok(c)
            set_marker(c, tile.TILE_MARKER_BYTES)
            set_elna(c, False)
            c.on_process_poll = None

    return hook


class _RollbackConsole:
    def __init__(self, readback, files=None, ftp_error=None):
        self.readback = readback
        self.files = dict(files or {})
        self.ftp_error = ftp_error
        self.require_version_calls = 0
        self.set_config_calls = []
        self.ftp_store_calls = []
        self.ftp_delete_calls = []

    def require_version(self):
        self.require_version_calls += 1
        return "0.6.6"

    def set_config(self, patch):
        self.set_config_calls.append(dict(patch))

    def ftp_delete(self, path):
        self.ftp_delete_calls.append(path)
        self.files.pop(path, None)

    def ftp_store(self, path, data):
        self.ftp_store_calls.append((path, data))
        self.files[path] = data

    def get_json(self, path):
        return self.readback

    def ftp_read(self, path, max_bytes=16 * 1024 * 1024):
        if self.ftp_error:
            raise ea.ConsoleError(self.ftp_error, f"FTP unavailable: {path}")
        data = self.files.get(path)
        if data is not None and len(data) > max_bytes:
            raise ea.ConsoleError("FTP_TOO_LARGE", f"RETR {path} exceeds {max_bytes} bytes")
        return data


class _NoCallConsole:
    def __init__(self):
        self.calls = []

    def require_version(self):
        self.calls.append("require_version")
        raise AssertionError("timeout validation must happen before console calls")


class ElninoAutostartFixesTests(unittest.TestCase):
    def test_timeout_validation_for_install_setup_and_verify_boot(self):
        bad_values = (float("nan"), float("inf"), float("-inf"), 0, -1, 3600.1)
        for value in bad_values:
            cases = (
                (
                    "install",
                    ea.cmd_install,
                    argparse.Namespace(install_timeout=value, slot=None, force=True),
                ),
                (
                    "setup",
                    ea.cmd_setup,
                    argparse.Namespace(
                        install_timeout=value,
                        installer=Path("missing.elf"),
                        slot=None,
                        force=True,
                        backup=None,
                        overwrite_backup=False,
                    ),
                ),
                (
                    "verify-boot",
                    ea.cmd_verify_boot,
                    argparse.Namespace(boot_timeout=value),
                ),
            )
            for name, func, args in cases:
                with self.subTest(command=name, value=value):
                    console = _NoCallConsole()
                    with self.assertRaises(ea.ConsoleError) as cm:
                        func(console, args)
                    self.assertEqual(cm.exception.code, "BAD_TIMEOUT")
                    self.assertEqual(console.calls, [])

        for command, flag in (
            ("install", "--install-timeout"),
            ("setup", "--install-timeout"),
            ("verify-boot", "--boot-timeout"),
        ):
            for value in ("nan", "inf", "-inf"):
                with self.subTest(cli=command, flag=flag, value=value):
                    stderr = io.StringIO()
                    with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
                        rc = ea.main([command, f"{flag}={value}"])
                    self.assertEqual(rc, 1)
                    self.assertIn("BAD_TIMEOUT", stderr.getvalue())

    def test_rollback_validates_backup_before_mutation_and_checks_readback(self):
        old_config = {
            "AUTOLOAD_LIST": "local/a,!65000,local/ftpsrv",
            "AUTOLOAD_ENABLED": True,
            "AUTO_BROWSER_OPEN": False,
            "AUTOLOAD_DELAY": 5,
        }
        raw = b"old autoload line\n"
        with tempfile.TemporaryDirectory() as tmp:
            backup_path = Path(tmp) / "backup.json"

            bad_backup = {
                "config": old_config,
                "autoload_txt_b64": "%%%",
                "autoload_txt_present": True,
            }
            backup_path.write_text(json.dumps(bad_backup), encoding="utf-8")
            console = _RollbackConsole(old_config)
            with self.assertRaises(ea.ConsoleError) as cm:
                with contextlib.redirect_stdout(io.StringIO()):
                    ea.cmd_rollback(console, argparse.Namespace(backup=str(backup_path)))
            self.assertEqual(cm.exception.code, "BACKUP_INVALID")
            self.assertEqual(console.require_version_calls, 0)
            self.assertEqual(console.set_config_calls, [])
            self.assertEqual(console.ftp_store_calls, [])
            self.assertEqual(console.ftp_delete_calls, [])

            good_backup = {
                "config": old_config,
                "autoload_txt_b64": base64.b64encode(raw).decode("ascii"),
                "autoload_txt_present": True,
            }
            backup_path.write_text(json.dumps(good_backup), encoding="utf-8")

            console = _RollbackConsole(
                old_config,
                files={ea.PLDMGR_AUTOLOAD_PATH: raw},
                ftp_error="FTP_UNAVAILABLE",
            )
            with self.assertRaises(ea.ConsoleError) as cm:
                with contextlib.redirect_stdout(io.StringIO()):
                    ea.cmd_rollback(console, argparse.Namespace(backup=str(backup_path)))
            self.assertEqual(cm.exception.code, "FTP_UNAVAILABLE")
            self.assertEqual(console.require_version_calls, 1)
            self.assertEqual(console.set_config_calls, [])
            self.assertEqual(console.ftp_store_calls, [])
            self.assertEqual(console.ftp_delete_calls, [])

            console = _RollbackConsole(
                ["not", "a", "dict"],
                files={ea.PLDMGR_AUTOLOAD_PATH: raw},
            )
            with self.assertRaises(ea.ConsoleError) as cm:
                with contextlib.redirect_stdout(io.StringIO()):
                    ea.cmd_rollback(console, argparse.Namespace(backup=str(backup_path)))
            self.assertEqual(cm.exception.code, "ROLLBACK_VERIFY")
            self.assertEqual(len(console.set_config_calls), 1)
            self.assertEqual(
                console.ftp_store_calls, [(ea.PLDMGR_AUTOLOAD_PATH, raw)]
            )

            console = _RollbackConsole(
                old_config,
                files={ea.PLDMGR_AUTOLOAD_PATH: raw},
            )
            with contextlib.redirect_stdout(io.StringIO()):
                rc = ea.cmd_rollback(console, argparse.Namespace(backup=str(backup_path)))
            self.assertEqual(rc, 0)
            self.assertEqual(
                console.set_config_calls[0],
                {key: old_config[key] for key in old_config},
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
