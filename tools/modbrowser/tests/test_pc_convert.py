"""Tests for the host-only VIModLoader -> rs-pcmod/1 conversion adapter."""

from __future__ import annotations

import copy
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parents[1]
PCMOD_DIR = ROOT / "tools" / "pcmod"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "tests"))
sys.path.insert(0, str(PCMOD_DIR))
sys.path.insert(0, str(PCMOD_DIR / "tests"))

import modbrowser as mb  # noqa: E402
import pc_convert  # noqa: E402
import pe_builder  # noqa: E402
import test_modbrowser as tm  # noqa: E402


def valid_pe() -> bytes:
    return pe_builder.build_pe(
        imports=[("kernel32.dll", ["VirtualAlloc", "Sleep"])],
        exports=[("ModEntry", 0x1000)],
        relocs=[0x2800],
    )


def catalog_entry(origin: str, mod_id: str, data: bytes, **extra: Any) -> mb.ModEntry:
    doc = tm.base_doc(origin)
    doc["mods"] = [
        tm.make_entry(origin, mod_id, "vimod", f"/mods/{mod_id}.zip", data, **extra)
    ]
    return mb.validate_catalog_document(doc).entries[0]


class GateTests(unittest.TestCase):
    def test_vehicle_pack_is_rejected(self) -> None:
        doc = tm.base_doc()
        doc["mods"] = [
            tm.make_pack_entry(
                "https://example.com",
                "real-vehicles-pack",
                [("Real Vehicles Pack/a", "/a", b"a")],
                runtime="vimodloader",
            )
        ]
        entry = mb.validate_catalog_document(doc).entries[0]
        with self.assertRaises(pc_convert.PcConvertError) as caught:
            pc_convert.gate_entry(entry)
        self.assertEqual(caught.exception.code, "UNSUPPORTED_VEHICLE_PACK")

    def test_vise_requirement_is_rejected(self) -> None:
        for token in ("vise", "vise.luau", "vise1", "vise-runner", "vise_runner"):
            entry = catalog_entry(
                "https://example.com", "supergta", b"zip", requires=[token]
            )
            with self.assertRaises(pc_convert.PcConvertError, msg=token) as caught:
                pc_convert.gate_entry(entry)
            self.assertEqual(caught.exception.code, "NEEDS_VISE")

    def test_vise_requirement_token_matching(self) -> None:
        for token in (
            "vise", "VISE 1.1.0", "vise>=1.1", "vise.luau", "vise1",
            "vise-luau", "vise_runner",
        ):
            self.assertTrue(pc_convert._is_vise_requirement(token), token)
        for token in ("advised", "supervisor", "devise"):
            self.assertFalse(pc_convert._is_vise_requirement(token), token)

    def test_package_name_truncates_on_utf8_boundary(self) -> None:
        entry = catalog_entry(
            "https://example.com", "demo-mod", b"zip", name="a" * 63 + "é"
        )
        self.assertEqual(pc_convert._package_name(entry), "a" * 63)
        short = catalog_entry(
            "https://example.com", "demo-mod", b"zip", name="a" * 62 + "é"
        )
        self.assertEqual(pc_convert._package_name(short), "a" * 62 + "é")


class ManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest: dict[str, Any] = {
            "format": "rs-pcmod/1",
            "id": "demo-mod",
            "images": [
                {
                    "name": "demo.asi",
                    "flags": {"loadable": True},
                    "imports": [
                        {"key": "kernel32!Sleep", "group": "win32.sync"},
                    ],
                }
            ],
            "files": [
                {"path": "Demo/data.txt", "role": "data"},
            ],
        }

    def test_valid_manifest_passes(self) -> None:
        pc_convert.check_package_manifest(self.manifest, "demo-mod")

    def test_bad_format_and_id(self) -> None:
        bad = copy.deepcopy(self.manifest)
        bad["format"] = "other/1"
        with self.assertRaises(pc_convert.PcConvertError) as caught:
            pc_convert.check_package_manifest(bad, "demo-mod")
        self.assertEqual(caught.exception.code, "VERIFY")

        bad = copy.deepcopy(self.manifest)
        bad["id"] = "other"
        with self.assertRaises(pc_convert.PcConvertError) as caught:
            pc_convert.check_package_manifest(bad, "demo-mod")
        self.assertEqual(caught.exception.code, "VERIFY")

    def test_no_image_is_rejected(self) -> None:
        bad = copy.deepcopy(self.manifest)
        bad["images"] = []
        with self.assertRaises(pc_convert.PcConvertError) as caught:
            pc_convert.check_package_manifest(bad, "demo-mod")
        self.assertEqual(caught.exception.code, "NO_IMAGE")

    def test_script_and_plugin_roles_are_rejected(self) -> None:
        for role, path in (("script", "scripts/a.luau"), ("plugin", "plugins/a.asi")):
            bad = copy.deepcopy(self.manifest)
            bad["files"] = [{"path": path, "role": role}]
            with self.assertRaises(pc_convert.PcConvertError) as caught:
                pc_convert.check_package_manifest(bad, "demo-mod")
            self.assertEqual(caught.exception.code, "NEEDS_VISE")

    def test_vise_paths_are_rejected(self) -> None:
        for path in (
            "VISE/plugins/vise-luau.asi",
            "vise/init.lua",
            "vise.mod.json",
            "Demo/scripts/helper.txt",
        ):
            bad = copy.deepcopy(self.manifest)
            bad["files"] = [{"path": path, "role": "data"}]
            with self.assertRaises(pc_convert.PcConvertError) as caught:
                pc_convert.check_package_manifest(bad, "demo-mod")
            self.assertEqual(caught.exception.code, "NEEDS_VISE")

    def test_vehicle_pack_roles_and_paths_are_rejected(self) -> None:
        cases = (
            ("vehicle_pack", "Real Vehicles Pack/levels.o6tail.part1"),
            ("data", "Real Vehicles Pack/levels.o6tail.part1"),
            ("data", "levels.o6tail.part2"),
            ("data", "pack-extras.zip"),
        )
        for role, path in cases:
            bad = copy.deepcopy(self.manifest)
            bad["files"] = [{"path": path, "role": role}]
            with self.assertRaises(pc_convert.PcConvertError, msg=path) as caught:
                pc_convert.check_package_manifest(bad, "demo-mod")
            self.assertEqual(caught.exception.code, "UNSUPPORTED_VEHICLE_PACK")

    def test_vise_import_is_rejected(self) -> None:
        bad = copy.deepcopy(self.manifest)
        bad["images"][0]["imports"] = [
            {"key": "vise!scriptRegister", "group": "vise.core"}
        ]
        with self.assertRaises(pc_convert.PcConvertError) as caught:
            pc_convert.check_package_manifest(bad, "demo-mod")
        self.assertEqual(caught.exception.code, "NEEDS_VISE")

    def test_unloadable_image_is_rejected(self) -> None:
        bad = copy.deepcopy(self.manifest)
        bad["images"][0]["flags"]["loadable"] = False
        with self.assertRaises(pc_convert.PcConvertError) as caught:
            pc_convert.check_package_manifest(bad, "demo-mod")
        self.assertEqual(caught.exception.code, "NOT_LOADABLE")


class ConvertTests(unittest.TestCase):
    def test_convert_simple_vimod_archive(self) -> None:
        archive = tm.make_zip({
            "Demo.asi": valid_pe(),
            "Demo/data.txt": b"data",
            "install.bat": b"pc-only",
        })
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive_path = root / "demo.zip"
            archive_path.write_bytes(archive)
            entry = catalog_entry("https://example.com", "demo-mod", archive)
            out = root / "out.pcm"
            result = pc_convert.convert_vimod(entry, archive_path, out)
            self.assertEqual(result.package_path, out)
            self.assertTrue(out.is_file())
            self.assertEqual(result.size, out.stat().st_size)
            self.assertEqual(len(result.sha256), 64)
            self.assertEqual(result.images, 1)
            self.assertIn("Demo/data.txt", [f["path"] for f in result.manifest["files"]])
            self.assertFalse(any(p.name.startswith(".rs-vimod-tree-") for p in root.iterdir()))

    def test_convert_vise_archive_is_rejected(self) -> None:
        archive = tm.make_zip({
            "mods/a.lua": b"print('x')",
            "packages/b.pak": b"p",
        })
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive_path = root / "supergta.zip"
            archive_path.write_bytes(archive)
            entry = catalog_entry("https://example.com", "supergta", archive)
            out = root / "supergta.pcm"
            with self.assertRaises(pc_convert.PcConvertError) as caught:
                pc_convert.convert_vimod(entry, archive_path, out)
            self.assertEqual(caught.exception.code, "NEEDS_VISE")
            self.assertFalse(out.exists())

    def test_convert_vehicle_pack_archive_is_rejected(self) -> None:
        archive = tm.make_zip({
            "Demo.asi": valid_pe(),
            "Real Vehicles Pack/levels.o6tail.part1": b"part",
        })
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive_path = root / "demo.zip"
            archive_path.write_bytes(archive)
            entry = catalog_entry("https://example.com", "demo-mod", archive)
            out = root / "demo.pcm"
            with self.assertRaises(pc_convert.PcConvertError) as caught:
                pc_convert.convert_vimod(entry, archive_path, out)
            self.assertEqual(caught.exception.code, "UNSUPPORTED_VEHICLE_PACK")
            self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
