"""Tests for the compatibility report builder and text formatter."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from pcmod.convert import convert_mod
from pcmod.report import build_report, format_report_text, report_from_manifest
from tests.pe_builder import build_pe


def synthetic_manifest(*, wx: bool = False) -> dict:
    sections = [{"rva": 0x1000, "vsize": 0x1000, "flags": 5}]
    # Both variants have compatibility gaps: the default has uncovered
    # imports, the wx variant has a write+execute section.
    flags = {
        "has_entry": True,
        "has_tls": False,
        "has_exceptions": False,
        "loadable": False,
    }
    imports = []
    if wx:
        sections = [{"rva": 0x1000, "vsize": 0x1000, "flags": 2 | 4}]
    else:
        imports = [
            {"iat_rva": 0x3000, "key": "kernel32!VirtualAlloc", "group": "win32.memory", "covered": True},
            {"iat_rva": 0x3008, "key": "kernel32!FakeOne", "group": "", "covered": False},
            {"iat_rva": 0x3010, "key": "kernel32!FakeOne", "group": "", "covered": False},
            {"iat_rva": 0x3018, "key": "vicehook!FakeTwo", "group": "", "covered": False},
        ]
    return {
        "format": "rs-pcmod/1",
        "id": "m",
        "name": "M",
        "generator": "rs-pcmod 0.1.0",
        "images": [
            {
                "name": "a.dll",
                "image_size": 0x4000,
                "preferred_base": 0x180000000,
                "entry_rva": 0x1000,
                "flags": flags,
                "sections": sections,
                "relocs": [0x2800],
                "tls_callbacks": [],
                "imports": imports,
                "exports": [{"rva": 0x1000, "name": "ModEntry", "ordinal": 1}],
            }
        ],
        "files": [
            {"path": "data/a.bin", "role": "data", "offset": 0, "size": 10, "sha256": "0" * 64},
            {"path": "script.luau", "role": "script", "offset": 0, "size": 5, "sha256": "0" * 64},
        ],
    }


class ReportFromConvertTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.mod = self.tmp / "mod"
        self.mod.mkdir()
        (self.mod / "test.asi").write_bytes(
            build_pe(
                imports=[("kernel32.dll", ["VirtualAlloc", "Sleep"])],
                exports=[("ModEntry", 0x1000)],
                relocs=[0x2800],
            )
        )
        (self.mod / "data").mkdir()
        (self.mod / "data" / "a.bin").write_bytes(b"hello")
        (self.mod / "VISE").mkdir()
        (self.mod / "VISE" / "init.luau").write_bytes(b"x=1")
        (self.mod / "install.bat").write_bytes(b"rem")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_clean_report_and_text(self) -> None:
        out = self.tmp / "clean.pcm"
        result = convert_mod(self.mod, out, mod_id="clean", mod_name="Clean Mod")
        report = result.report
        self.assertEqual(report["exit_code"], 0)
        self.assertTrue(report["ok"])
        self.assertTrue(report["loadable"])
        self.assertEqual(report["package"]["path"], str(out))
        self.assertEqual(report["package"]["id"], "clean")
        self.assertEqual(report["package"]["name"], "Clean Mod")
        self.assertEqual(report["package"]["format"], "rs-pcmod/1")
        raw = out.read_bytes()
        self.assertEqual(report["package"]["size"], len(raw))
        self.assertEqual(report["package"]["sha256"], hashlib.sha256(raw).hexdigest())
        [image] = report["images"]
        self.assertEqual(image["name"], "test.asi")
        self.assertTrue(image["loadable"])
        self.assertEqual(image["imports"]["total"], 2)
        self.assertEqual(image["imports"]["covered"], 2)
        self.assertEqual(image["imports"]["unknown"], [])
        self.assertEqual(image["warnings"], [])
        self.assertEqual(report["unknown_imports"], [])
        self.assertEqual(report["files"]["count"], 2)
        self.assertEqual(report["files"]["bytes"], 8)
        self.assertEqual(
            report["files"]["by_role"],
            {"data": 1, "script": 1, "plugin": 0, "vehicle_pack": 0},
        )
        self.assertIn("SKIP_INSTALLER: install.bat", report["warnings"])
        self.assertEqual(report["totals"]["images"], 1)
        self.assertEqual(report["totals"]["files"], 2)
        self.assertEqual(report["totals"]["imports"], 2)
        self.assertEqual(report["totals"]["exports"], 1)
        self.assertEqual(report["totals"]["relocs"], 1)
        json.dumps(report)

        text = format_report_text(report)
        self.assertEqual(text, format_report_text(report))
        self.assertIn("rs-pcmod report", text)
        self.assertIn("package: ", text)
        self.assertIn("id=clean", text)
        self.assertIn("loadable: yes", text)
        self.assertIn("images (1):", text)
        self.assertIn("test.asi:", text)
        self.assertIn("imports=2/2", text)
        self.assertIn("files: count=2 bytes=8", text)
        self.assertIn("result: OK (exit 0)", text)

    def test_gap_report_from_convert(self) -> None:
        gap_mod = self.tmp / "gapmod"
        gap_mod.mkdir()
        (gap_mod / "gap.asi").write_bytes(
            build_pe(imports=[("kernel32.dll", ["DefinitelyNotARealApi"])])
        )
        result = convert_mod(gap_mod, self.tmp / "gap.pcm")
        report = result.report
        self.assertEqual(report["exit_code"], 3)
        self.assertTrue(report["ok"])
        self.assertFalse(report["loadable"])
        self.assertEqual(report["unknown_imports"], ["kernel32!DefinitelyNotARealApi"])
        text = format_report_text(report)
        self.assertIn("result: GAPS (exit 3)", text)
        self.assertIn("unknown imports: kernel32!DefinitelyNotARealApi", text)
        self.assertIn("loadable: no", text)


class SyntheticReportTests(unittest.TestCase):
    def test_report_from_manifest_gap_dedupes_unknown_imports(self) -> None:
        manifest = synthetic_manifest()
        report = report_from_manifest(manifest)
        self.assertEqual(report["exit_code"], 3)
        self.assertTrue(report["ok"])
        self.assertFalse(report["loadable"])
        self.assertEqual(
            report["unknown_imports"],
            ["kernel32!FakeOne", "vicehook!FakeTwo"],
        )
        [image] = report["images"]
        self.assertEqual(image["imports"]["total"], 4)
        self.assertEqual(image["imports"]["covered"], 1)
        self.assertEqual(image["imports"]["unknown"], ["kernel32!FakeOne", "vicehook!FakeTwo"])
        self.assertFalse(image["loadable"])
        self.assertTrue(any(w.startswith("UNKNOWN_IMPORT: kernel32!FakeOne") for w in image["warnings"]))
        self.assertTrue(any(w.startswith("UNKNOWN_IMPORT: vicehook!FakeTwo") for w in image["warnings"]))
        self.assertEqual(
            report["files"]["by_role"],
            {"data": 1, "script": 1, "plugin": 0, "vehicle_pack": 0},
        )
        text = format_report_text(report)
        self.assertIn("imports=1/4", text)
        self.assertIn("unknown imports: kernel32!FakeOne, vicehook!FakeTwo", text)
        self.assertIn("result: GAPS (exit 3)", text)

    def test_wx_section_warning_and_text(self) -> None:
        manifest = synthetic_manifest(wx=True)
        report = report_from_manifest(manifest)
        self.assertEqual(report["exit_code"], 3)
        self.assertFalse(report["loadable"])
        [image] = report["images"]
        self.assertFalse(image["loadable"])
        self.assertTrue(any("WX_SECTION" in w for w in image["warnings"]))
        self.assertTrue(any(w.startswith("WX_SECTION") for w in report["warnings"]))
        text = format_report_text(report)
        self.assertIn("WX_SECTION", text)
        self.assertIn("result: GAPS (exit 3)", text)

    def test_build_report_explicit_metadata_and_warnings(self) -> None:
        manifest = synthetic_manifest()
        report = build_report(
            manifest,
            package_path="/tmp/x.pcm",
            package_bytes=1234,
            package_sha256="ab" * 32,
            scan_warnings=["EMPTY_MOD: no modules or files found", "EMPTY_MOD: no modules or files found"],
            exit_code=0,
            image_warnings={"a.dll": ["EXTRA_WARNING: something"]},
        )
        self.assertEqual(report["exit_code"], 0)
        self.assertTrue(report["ok"])
        self.assertFalse(report["loadable"])
        self.assertEqual(report["package"]["size"], 1234)
        self.assertEqual(report["package"]["sha256"], "ab" * 32)
        self.assertEqual(report["warnings"].count("EMPTY_MOD: no modules or files found"), 1)
        self.assertIn("EXTRA_WARNING: something", report["images"][0]["warnings"])
        self.assertIn("EXTRA_WARNING: something", report["warnings"])
        json.dumps(report)

    def test_empty_manifest(self) -> None:
        report = build_report({})
        self.assertTrue(report["ok"])
        self.assertTrue(report["loadable"])
        self.assertEqual(report["exit_code"], 0)
        self.assertEqual(report["images"], [])
        self.assertEqual(report["unknown_imports"], [])
        self.assertEqual(report["files"]["count"], 0)
        self.assertEqual(report["files"]["bytes"], 0)
        self.assertEqual(
            report["files"]["by_role"],
            {"data": 0, "script": 0, "plugin": 0, "vehicle_pack": 0},
        )
        self.assertEqual(report_from_manifest({})["exit_code"], 0)
        text = format_report_text(report)
        self.assertIn("result: OK (exit 0)", text)
        self.assertIn("images (0):", text)

    def test_not_ok_text(self) -> None:
        report = build_report(synthetic_manifest(), exit_code=2)
        self.assertFalse(report["ok"])
        text = format_report_text(report)
        self.assertIn("result: NOT WRITTEN (exit 2)", text)

    def test_text_stable_across_calls(self) -> None:
        manifest = synthetic_manifest()
        report = build_report(manifest, exit_code=3)
        first = format_report_text(report)
        second = format_report_text(report)
        self.assertEqual(first, second)
        self.assertTrue(first.endswith("\n"))


if __name__ == "__main__":
    unittest.main()
