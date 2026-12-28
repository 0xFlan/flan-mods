"""Tests for the mod folder scanner (pcmod.assets)."""

from __future__ import annotations

import os
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from pcmod.assets import scan_mod_dir
from pcmod.errors import PcmodError


def _write_tree(root: Path, files: dict[str, bytes]) -> None:
    for rel, data in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


class FakeEntry:
    def __init__(self, name: str, path: str, *, is_dir: bool = False, size: int = 1) -> None:
        self.name = name
        self.path = path
        self._is_dir = is_dir
        self._size = size

    def is_symlink(self) -> bool:
        return False

    def is_dir(self, follow_symlinks: bool = True) -> bool:
        return self._is_dir

    def is_file(self, follow_symlinks: bool = True) -> bool:
        return not self._is_dir

    def stat(self, follow_symlinks: bool = True) -> types.SimpleNamespace:
        return types.SimpleNamespace(st_size=self._size)


class FakeScandir:
    def __init__(self, entries: list[FakeEntry]) -> None:
        self._entries = entries

    def __enter__(self):
        return iter(self._entries)

    def __exit__(self, *exc) -> bool:
        return False


class ScanTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "mod"
        self.root.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_classification_installers_and_sorting(self) -> None:
        files = {
            "Kerosene.asi": b"pe1",
            "Helper.DLL": b"pe22",
            "readme.txt": b"hello",
            "vise.mod.json": b"{}",
            "pack-extras.zip": b"zip",
            "levels.o6tail.part1": b"p1",
            "levels.o6tail.part2": b"p2",
            "data/model.ytd": b"model",
            "VISE/cfg.json": b"cfg",
            "VISE/plugins/vise-luau.asi": b"plugin",
            "VISE/scripts/tool.bin": b"tool",
            "sub/plugins/plug.txt": b"plug",
            "sub/scripts/sc.txt": b"sc",
            "sub/run.lua": b"lua",
            "Real Vehicles Pack/vehicles.rpf": b"rpf",
            "Real Vehicles Pack/deep/a.bin": b"deep",
            "install.bat": b"@echo off",
            "INSTALL.CMD": b"@echo off",
            "ViceHook.dll": b"vh",
            "xinput1_4.dll": b"xi",
            "setup.exe": b"exe",
            "sub/run.PS1": b"ps",
            "sub/other.dat": b"other",
        }
        _write_tree(self.root, files)
        scan = scan_mod_dir(self.root)

        self.assertEqual([m.name for m in scan.modules], ["Helper.DLL", "Kerosene.asi"])
        self.assertEqual([m.size for m in scan.modules], [4, 3])

        got = [(f.path, f.role) for f in scan.files]
        expected = [
            ("Real Vehicles Pack/deep/a.bin", "vehicle_pack"),
            ("Real Vehicles Pack/vehicles.rpf", "vehicle_pack"),
            ("VISE/cfg.json", "plugin"),
            ("VISE/plugins/vise-luau.asi", "plugin"),
            ("VISE/scripts/tool.bin", "plugin"),
            ("data/model.ytd", "data"),
            ("levels.o6tail.part1", "vehicle_pack"),
            ("levels.o6tail.part2", "vehicle_pack"),
            ("pack-extras.zip", "vehicle_pack"),
            ("readme.txt", "data"),
            ("sub/other.dat", "data"),
            ("sub/plugins/plug.txt", "plugin"),
            ("sub/run.lua", "script"),
            ("sub/scripts/sc.txt", "plugin"),
            ("vise.mod.json", "script"),
        ]
        self.assertEqual(got, expected)
        for asset in scan.files:
            self.assertEqual(asset.size, len(files[asset.path]))
            self.assertEqual(asset.source, self.root.resolve() / asset.path)

        self.assertEqual(
            set(scan.warnings),
            {
                "SKIP_INSTALLER: install.bat",
                "SKIP_INSTALLER: INSTALL.CMD",
                "SKIP_INSTALLER: ViceHook.dll",
                "SKIP_INSTALLER: xinput1_4.dll",
                "SKIP_INSTALLER: setup.exe",
                "SKIP_INSTALLER: sub/run.PS1",
            },
        )
        self.assertFalse(any(w.startswith("EMPTY_MOD") for w in scan.warnings))

    def test_vehicle_pack_prefix_and_part_patterns(self) -> None:
        _write_tree(
            self.root,
            {
                "real vehicles pack/a.bin": b"a",
                "levels.o6tail.part0": b"b",
                "levels.o6tail.part10": b"c",
                "levels.o6tail.partx": b"d",
                "PACK-EXTRAS.ZIP": b"e",
            },
        )
        scan = scan_mod_dir(self.root)
        roles = {f.path: f.role for f in scan.files}
        self.assertEqual(roles["real vehicles pack/a.bin"], "vehicle_pack")
        self.assertEqual(roles["levels.o6tail.part0"], "vehicle_pack")
        self.assertEqual(roles["levels.o6tail.part10"], "vehicle_pack")
        self.assertEqual(roles["PACK-EXTRAS.ZIP"], "vehicle_pack")
        self.assertEqual(roles["levels.o6tail.partx"], "data")

    def test_script_priority_over_plugin_and_nested_asi_is_plugin(self) -> None:
        _write_tree(
            self.root,
            {
                "VISE/init.luau": b"x",
                "VISE/plugins/nested.asi": b"y",
                "top.asi": b"z",
                "top.lua": b"w",
            },
        )
        scan = scan_mod_dir(self.root)
        self.assertEqual([m.name for m in scan.modules], ["top.asi"])
        roles = {f.path: f.role for f in scan.files}
        self.assertEqual(roles["VISE/init.luau"], "script")
        self.assertEqual(roles["VISE/plugins/nested.asi"], "plugin")
        self.assertEqual(roles["top.lua"], "script")

    def test_empty_directory_warns(self) -> None:
        scan = scan_mod_dir(self.root)
        self.assertEqual(scan.modules, [])
        self.assertEqual(scan.files, [])
        self.assertEqual(len(scan.warnings), 1)
        self.assertTrue(scan.warnings[0].startswith("EMPTY_MOD"))

    def test_only_installers_is_empty_mod(self) -> None:
        _write_tree(self.root, {"install.bat": b"x", "ViceHook.dll": b"y"})
        scan = scan_mod_dir(self.root)
        self.assertEqual(scan.modules, [])
        self.assertEqual(scan.files, [])
        self.assertEqual(len(scan.warnings), 3)
        self.assertTrue(any(w.startswith("EMPTY_MOD") for w in scan.warnings))

    def test_missing_and_non_directory_inputs(self) -> None:
        with self.assertRaises(PcmodError) as ctx:
            scan_mod_dir(self.root / "missing")
        self.assertEqual(ctx.exception.code, "INPUT_NOT_FOUND")

        file_path = Path(self._tmp.name) / "file.txt"
        file_path.write_bytes(b"x")
        with self.assertRaises(PcmodError) as ctx:
            scan_mod_dir(file_path)
        self.assertEqual(ctx.exception.code, "INPUT_NOT_DIR")

    def test_symlink_files_and_dirs_are_skipped(self) -> None:
        real_dir = self.root / "real"
        real_dir.mkdir()
        (real_dir / "real.txt").write_bytes(b"real")
        outside = Path(self._tmp.name) / "outside"
        outside.mkdir()
        (outside / "hidden.txt").write_bytes(b"hidden")
        try:
            os.symlink(real_dir / "real.txt", self.root / "link.txt")
            os.symlink(outside, self.root / "linkdir")
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlinks not available: {exc}")

        scan = scan_mod_dir(self.root)
        self.assertEqual([f.path for f in scan.files], ["real/real.txt"])
        self.assertIn("SKIP_SYMLINK: link.txt", scan.warnings)
        self.assertIn("SKIP_SYMLINK: linkdir", scan.warnings)
        self.assertFalse(any("hidden" in f.path for f in scan.files))

    def test_special_file_is_skipped(self) -> None:
        if not hasattr(os, "mkfifo"):
            self.skipTest("mkfifo not available")
        fifo = self.root / "pipe"
        try:
            os.mkfifo(fifo)
        except OSError as exc:
            self.skipTest(f"mkfifo failed: {exc}")
        (self.root / "a.txt").write_bytes(b"a")
        scan = scan_mod_dir(self.root)
        self.assertEqual([f.path for f in scan.files], ["a.txt"])
        self.assertIn("SKIP_SPECIAL: pipe", scan.warnings)

    def test_forbidden_characters_in_names(self) -> None:
        for bad_name in ("bad:name.txt", "bad\\name.txt"):
            with self.subTest(bad_name=bad_name):
                sub = self.root / ("case_" + str(abs(hash(bad_name)) % 10_000))
                sub.mkdir()
                try:
                    (sub / bad_name).write_bytes(b"x")
                except OSError as exc:
                    self.skipTest(f"filesystem rejects name: {exc}")
                with self.assertRaises(PcmodError) as ctx:
                    scan_mod_dir(sub)
                self.assertEqual(ctx.exception.code, "INPUT_PATH")

    def test_deterministic_output(self) -> None:
        _write_tree(
            self.root,
            {"b.asi": b"1", "a.asi": b"2", "z/x.txt": b"3", "a/y.txt": b"4"},
        )
        first = scan_mod_dir(self.root)
        second = scan_mod_dir(self.root)
        self.assertEqual(first, second)
        self.assertEqual([m.name for m in first.modules], ["a.asi", "b.asi"])
        self.assertEqual([f.path for f in first.files], ["a/y.txt", "z/x.txt"])

    def test_max_images_limit(self) -> None:
        _write_tree(self.root, {"a.asi": b"1", "b.asi": b"2"})
        with mock.patch("pcmod.assets.MAX_IMAGES", 1):
            with self.assertRaises(PcmodError) as ctx:
                scan_mod_dir(self.root)
        self.assertEqual(ctx.exception.code, "INPUT_IMAGE_LIMIT")

    def test_max_files_limit(self) -> None:
        _write_tree(self.root, {"a.txt": b"1", "b.txt": b"2", "c.txt": b"3"})
        with mock.patch("pcmod.assets.MAX_FILES", 2):
            with self.assertRaises(PcmodError) as ctx:
                scan_mod_dir(self.root)
        self.assertEqual(ctx.exception.code, "INPUT_LIMIT")

    def test_max_input_entries_limit(self) -> None:
        _write_tree(self.root, {"a.txt": b"1", "b.txt": b"2"})
        with mock.patch("pcmod.assets.MAX_INPUT_FILES", 1):
            with self.assertRaises(PcmodError) as ctx:
                scan_mod_dir(self.root)
        self.assertEqual(ctx.exception.code, "INPUT_TOO_MANY")

    def test_max_path_bytes_limit(self) -> None:
        _write_tree(self.root, {"longfilename.txt": b"x"})
        with mock.patch("pcmod.assets.MAX_PATH_BYTES", 8):
            with self.assertRaises(PcmodError) as ctx:
                scan_mod_dir(self.root)
        self.assertEqual(ctx.exception.code, "INPUT_PATH")

    def test_case_insensitive_duplicate_image_via_fake_scandir(self) -> None:
        entries = [
            FakeEntry("A.asi", str(self.root / "A.asi")),
            FakeEntry("a.ASI", str(self.root / "a.ASI")),
        ]
        with mock.patch(
            "pcmod.assets.os.scandir", side_effect=lambda _p: FakeScandir(entries)
        ):
            with self.assertRaises(PcmodError) as ctx:
                scan_mod_dir(self.root)
        self.assertEqual(ctx.exception.code, "INPUT_DUPLICATE_IMAGE")

    def test_case_insensitive_duplicate_path_via_fake_scandir(self) -> None:
        entries = [
            FakeEntry("Data.txt", str(self.root / "Data.txt")),
            FakeEntry("data.TXT", str(self.root / "data.TXT")),
        ]
        with mock.patch(
            "pcmod.assets.os.scandir", side_effect=lambda _p: FakeScandir(entries)
        ):
            with self.assertRaises(PcmodError) as ctx:
                scan_mod_dir(self.root)
        self.assertEqual(ctx.exception.code, "INPUT_DUPLICATE_PATH")


if __name__ == "__main__":
    unittest.main()
