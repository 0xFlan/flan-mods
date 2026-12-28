"""End-to-end tests for convert_mod (mod directory -> rs-pcmod/1 package)."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from pcmod.container import read_package
from pcmod.convert import convert_mod, default_id
from pcmod.errors import PcmodError
from tests.pe_builder import (
    SCN_MEM_WRITE,
    SECTION_CODE,
    build_pe,
)


def clean_pe(**kwargs) -> bytes:
    params = dict(
        imports=[
            ("kernel32.dll", ["VirtualAlloc", "Sleep"]),
            ("msvcrt.dll", ["malloc"]),
        ],
        exports=[("ModEntry", 0x1000)],
        relocs=[0x2800],
    )
    params.update(kwargs)
    return build_pe(**params)


def gap_pe() -> bytes:
    return build_pe(imports=[("kernel32.dll", ["DefinitelyNotARealApi"])])


def wx_pe() -> bytes:
    return build_pe(
        size_of_image=0x2000,
        entry_rva=0x1000,
        sections=[
            {
                "name": ".text",
                "rva": 0x1000,
                "vsize": 0x1000,
                "data": b"\xC3",
                "chars": SECTION_CODE | SCN_MEM_WRITE,
            }
        ],
    )


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


class DefaultIdTests(unittest.TestCase):
    def test_rules(self) -> None:
        self.assertEqual(default_id("My Mod!.pcm"), "my_mod")
        self.assertEqual(default_id("/tmp/Some-Pack.v2.pcm"), "some-pack.v2")
        self.assertEqual(default_id("x.pcm"), "mod_x")
        self.assertEqual(default_id("!!!.pcm"), "mod")
        self.assertEqual(default_id(" .pcm"), "mod")
        self.assertEqual(default_id("123.pcm"), "123")
        self.assertEqual(default_id("A" * 50 + ".pcm"), "a" * 32)


class ConvertTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.mod = self.tmp / "mod"
        self.mod.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_clean_mod_end_to_end(self) -> None:
        _write(self.mod / "test.asi", clean_pe())
        files = {
            "data/hello.txt": b"hello world",
            "VISE/init.luau": b"print('hi')",
            "levels.o6tail.part1": b"part-one",
            "sub/plugins/plug.bin": b"plug",
        }
        for rel, data in files.items():
            _write(self.mod / rel, data)
        _write(self.mod / "install.bat", b"@echo off")

        out = self.tmp / "out.pcm"
        result = convert_mod(self.mod, out, mod_id="demo-mod", mod_name="Demo Mod")

        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.package_path, out)
        self.assertTrue(out.is_file())
        raw = out.read_bytes()
        pkg = read_package(raw)  # validates structure and all hashes

        manifest = result.manifest
        self.assertEqual(manifest["format"], "rs-pcmod/1")
        self.assertEqual(manifest["id"], "demo-mod")
        self.assertEqual(manifest["name"], "Demo Mod")
        self.assertEqual(manifest["generator"], "rs-pcmod 0.1.0")
        self.assertEqual([i["name"] for i in manifest["images"]], ["test.asi"])
        image = manifest["images"][0]
        self.assertTrue(image["flags"]["loadable"])
        self.assertTrue(image["flags"]["has_entry"])
        self.assertFalse(image["flags"]["has_tls"])
        keys = [i["key"] for i in image["imports"]]
        self.assertEqual(
            keys,
            ["kernel32!VirtualAlloc", "kernel32!Sleep", "msvcrt!malloc"],
        )
        self.assertTrue(all(i["covered"] for i in image["imports"]))
        self.assertEqual(image["relocs"], [0x2800])
        self.assertGreater(image["image_size"], 0)
        self.assertEqual(pkg.image_blob(0)[0x1000], 0xC3)

        by_path = {f["path"]: f for f in manifest["files"]}
        self.assertEqual(
            sorted(by_path),
            [
                "VISE/init.luau",
                "data/hello.txt",
                "levels.o6tail.part1",
                "sub/plugins/plug.bin",
            ],
        )
        self.assertEqual(by_path["VISE/init.luau"]["role"], "script")
        self.assertEqual(by_path["data/hello.txt"]["role"], "data")
        self.assertEqual(by_path["levels.o6tail.part1"]["role"], "vehicle_pack")
        self.assertEqual(by_path["sub/plugins/plug.bin"]["role"], "plugin")
        for rel, data in files.items():
            entry = by_path[rel]
            self.assertEqual(entry["size"], len(data))
            self.assertEqual(entry["sha256"], hashlib.sha256(data).hexdigest())
            self.assertEqual(pkg.file_by_path(rel)["offset"], entry["offset"])
            self.assertEqual(
                raw[entry["offset"] : entry["offset"] + entry["size"]], data
            )

        report = result.report
        self.assertTrue(report["ok"])
        self.assertEqual(report["exit_code"], 0)
        self.assertTrue(report["loadable"])
        self.assertEqual(report["package"]["path"], str(out))
        self.assertEqual(report["package"]["id"], "demo-mod")
        self.assertEqual(report["package"]["size"], len(raw))
        self.assertEqual(
            report["package"]["sha256"], hashlib.sha256(raw).hexdigest()
        )
        self.assertEqual(report["files"]["count"], 4)
        self.assertEqual(report["files"]["bytes"], sum(len(d) for d in files.values()))
        self.assertEqual(
            report["files"]["by_role"],
            {"data": 1, "script": 1, "plugin": 1, "vehicle_pack": 1},
        )
        self.assertEqual(report["unknown_imports"], [])
        self.assertIn("SKIP_INSTALLER: install.bat", report["warnings"])
        self.assertEqual(report["totals"]["images"], 1)
        self.assertEqual(report["totals"]["imports"], 3)
        self.assertEqual(report["totals"]["exports"], 1)
        self.assertEqual(report["totals"]["relocs"], 1)
        json.dumps(report)  # must be JSON-serializable

    def test_deterministic_packages(self) -> None:
        _write(self.mod / "test.asi", clean_pe())
        _write(self.mod / "data" / "a.bin", b"same bytes")
        out1 = self.tmp / "a.pcm"
        out2 = self.tmp / "b.pcm"
        r1 = convert_mod(self.mod, out1, mod_id="det", mod_name="Det")
        r2 = convert_mod(self.mod, out2, mod_id="det", mod_name="Det")
        self.assertEqual(r1.exit_code, 0)
        self.assertEqual(r2.exit_code, 0)
        self.assertEqual(out1.read_bytes(), out2.read_bytes())

    def test_default_id_used_when_not_given(self) -> None:
        _write(self.mod / "a.asi", clean_pe())
        out = self.tmp / "Cool Mod.pcm"
        result = convert_mod(self.mod, out)
        self.assertEqual(result.manifest["id"], "cool_mod")
        self.assertEqual(result.manifest["name"], "cool_mod")

    def test_multiple_images_sorted_by_name(self) -> None:
        _write(self.mod / "b.asi", clean_pe())
        _write(self.mod / "a.dll", clean_pe())
        out = self.tmp / "multi.pcm"
        result = convert_mod(self.mod, out, mod_id="multi")
        self.assertEqual(result.exit_code, 0)
        self.assertEqual([i["name"] for i in result.manifest["images"]], ["a.dll", "b.asi"])
        raw = out.read_bytes()
        pkg = read_package(raw)
        self.assertEqual(len(pkg.images), 2)

    def test_strict_gap_raises_and_writes_nothing(self) -> None:
        _write(self.mod / "gap.asi", gap_pe())
        out = self.tmp / "gap.pcm"
        with self.assertRaises(PcmodError) as ctx:
            convert_mod(self.mod, out, strict=True)
        self.assertEqual(ctx.exception.code, "NOT_LOADABLE")
        self.assertFalse(out.exists())
        self.assertEqual(list(self.tmp.glob(".pcm-*")), [])

    def test_non_strict_gap_exits_3_and_writes_package(self) -> None:
        _write(self.mod / "gap.asi", gap_pe())
        out = self.tmp / "gap.pcm"
        result = convert_mod(self.mod, out)
        self.assertEqual(result.exit_code, 3)
        self.assertTrue(out.is_file())
        self.assertFalse(result.manifest["images"][0]["flags"]["loadable"])
        report = result.report
        self.assertTrue(report["ok"])
        self.assertFalse(report["loadable"])
        self.assertEqual(report["exit_code"], 3)
        self.assertEqual(report["unknown_imports"], ["kernel32!DefinitelyNotARealApi"])
        img = report["images"][0]
        self.assertFalse(img["loadable"])
        self.assertEqual(img["imports"]["covered"], 0)
        self.assertEqual(img["imports"]["total"], 1)
        self.assertTrue(any(w.startswith("UNKNOWN_IMPORT") for w in img["warnings"]))
        read_package(out.read_bytes())

    def test_wx_image_non_strict_gap(self) -> None:
        _write(self.mod / "wx.dll", wx_pe())
        out = self.tmp / "wx.pcm"
        result = convert_mod(self.mod, out)
        self.assertEqual(result.exit_code, 3)
        image = result.manifest["images"][0]
        self.assertFalse(image["flags"]["loadable"])
        self.assertEqual(len(image["sections"]), 1)
        self.assertEqual(image["sections"][0]["flags"], 1 | 2 | 4 | 8)
        warnings = result.report["warnings"]
        self.assertTrue(any("WX_SECTION" in w for w in warnings))
        read_package(out.read_bytes())

    def test_output_exists_without_force(self) -> None:
        _write(self.mod / "a.asi", clean_pe())
        out = self.tmp / "exists.pcm"
        out.write_bytes(b"old-data")
        with self.assertRaises(PcmodError) as ctx:
            convert_mod(self.mod, out)
        self.assertEqual(ctx.exception.code, "OUTPUT_EXISTS")
        self.assertEqual(out.read_bytes(), b"old-data")

    def test_output_exists_with_force_overwrites(self) -> None:
        _write(self.mod / "a.asi", clean_pe())
        out = self.tmp / "exists.pcm"
        out.write_bytes(b"old-data")
        result = convert_mod(self.mod, out, force=True)
        self.assertEqual(result.exit_code, 0)
        self.assertNotEqual(out.read_bytes(), b"old-data")
        read_package(out.read_bytes())

    def test_invalid_id_and_name(self) -> None:
        _write(self.mod / "a.asi", clean_pe())
        out = self.tmp / "o.pcm"
        for kwargs in (
            {"mod_id": "Bad ID"},
            {"mod_id": "x"},
            {"mod_id": "UP" * 20},
            {"mod_id": "-bad"},
            {"mod_name": ""},
            {"mod_name": "A" * 65},
            {"mod_name": "bad\udcffname"},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(PcmodError) as ctx:
                    convert_mod(self.mod, out, **kwargs)
                self.assertEqual(ctx.exception.code, "USAGE")
                self.assertFalse(out.exists())

    def test_missing_mod_dir(self) -> None:
        out = self.tmp / "o.pcm"
        with self.assertRaises(PcmodError) as ctx:
            convert_mod(self.tmp / "nope", out)
        self.assertEqual(ctx.exception.code, "INPUT_NOT_FOUND")
        self.assertFalse(out.exists())

    def test_empty_mod_writes_package_with_warning(self) -> None:
        out = self.tmp / "empty.pcm"
        result = convert_mod(self.mod, out)
        self.assertEqual(result.exit_code, 0)
        self.assertTrue(out.is_file())
        self.assertEqual(result.manifest["images"], [])
        self.assertEqual(result.manifest["files"], [])
        self.assertTrue(result.report["ok"])
        self.assertTrue(result.report["loadable"])
        self.assertTrue(any(w.startswith("EMPTY_MOD") for w in result.report["warnings"]))
        read_package(out.read_bytes())

    def test_output_parent_missing_is_io_error(self) -> None:
        _write(self.mod / "a.asi", clean_pe())
        out = self.tmp / "missing" / "o.pcm"
        with self.assertRaises(PcmodError) as ctx:
            convert_mod(self.mod, out)
        self.assertEqual(ctx.exception.code, "IO_ERROR")
        self.assertFalse(out.exists())

    def test_bad_pe_raises_and_writes_nothing(self) -> None:
        _write(self.mod / "bad.asi", b"not a PE")
        out = self.tmp / "bad.pcm"
        with self.assertRaises(PcmodError) as ctx:
            convert_mod(self.mod, out)
        self.assertEqual(ctx.exception.code, "PE_DOS")
        self.assertFalse(out.exists())
        self.assertEqual(list(self.tmp.glob(".pcm-*")), [])

    def test_over_limit_module_is_rejected(self) -> None:
        from unittest import mock

        _write(self.mod / "a.asi", clean_pe())
        out = self.tmp / "big.pcm"
        with mock.patch("pcmod.limits.MAX_PE_FILE_BYTES", 16):
            with self.assertRaises(PcmodError) as ctx:
                convert_mod(self.mod, out)
        self.assertEqual(ctx.exception.code, "PE_TOO_LARGE")
        self.assertFalse(out.exists())

    def test_oversize_file_is_not_read_past_limit(self) -> None:
        from types import SimpleNamespace
        import stat as stat_module
        from unittest import mock
        from pcmod import cli, limits
        from pcmod.convert import _read_module

        path = self.tmp / "grow.bin"
        path.write_bytes(b"x" * 200)
        fake = SimpleNamespace(st_mode=stat_module.S_IFREG, st_size=10)
        with mock.patch.object(Path, "stat", return_value=fake):
            with mock.patch.object(limits, "MAX_PE_FILE_BYTES", 100):
                with self.assertRaises(PcmodError) as ctx:
                    _read_module(path, "grow.bin")
        self.assertEqual(ctx.exception.code, "PE_TOO_LARGE")
        self.assertIn("exceeds", str(ctx.exception))
        with mock.patch.object(Path, "stat", return_value=fake):
            with self.assertRaises(PcmodError) as ctx2:
                cli._read_limited(path, 100, "PE_TOO_LARGE")
        self.assertEqual(ctx2.exception.code, "PE_TOO_LARGE")
        self.assertIn("exceeds", str(ctx2.exception))

    def test_nested_asi_is_plugin_asset_not_image(self) -> None:
        _write(self.mod / "VISE" / "plugins" / "vise-luau.asi", b"nested-bytes")
        out = self.tmp / "vise.pcm"
        result = convert_mod(self.mod, out)
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.manifest["images"], [])
        [entry] = result.manifest["files"]
        self.assertEqual(entry["path"], "VISE/plugins/vise-luau.asi")
        self.assertEqual(entry["role"], "plugin")
        read_package(out.read_bytes())


if __name__ == "__main__":
    unittest.main()
