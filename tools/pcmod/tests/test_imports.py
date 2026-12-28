"""Tests for import key normalization and compatibility classification."""

from __future__ import annotations

import json
import unittest

from pcmod import imports
from pcmod.errors import PcmodError


class NormalizeDllTests(unittest.TestCase):
    def test_lowercases_and_strips_one_dll_suffix(self) -> None:
        self.assertEqual(imports.normalize_dll("KERNEL32.DLL"), "kernel32")
        self.assertEqual(imports.normalize_dll("ViceHook.dll"), "vicehook")
        self.assertEqual(imports.normalize_dll("foo"), "foo")
        self.assertEqual(imports.normalize_dll("ws2_32.Dll"), "ws2_32")

    def test_invalid_dll_names_raise(self) -> None:
        for bad in (
            "",
            ".dll",
            ".foo",
            "foo bar.dll",
            "foo/bar.dll",
            "foo\\bar.dll",
            "foo!bar",
            "foo$bar.dll",
            "foo@bar.dll",
            "dllé",
            123,
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(PcmodError) as ctx:
                    imports.normalize_dll(bad)  # type: ignore[arg-type]
                self.assertEqual(ctx.exception.code, "PE_IMPORT_BAD")

    def test_manifest_dll_grammar_matches_container_rule(self) -> None:
        # Names that pass the PE import parser must also pass manifest key
        # validation; anything else fails early as PE_IMPORT_BAD.
        self.assertEqual(imports.normalize_dll("api-ms-win-crt-runtime-l1-1-0.dll"), "api-ms-win-crt-runtime-l1-1-0")
        for bad in ("foo$bar.dll", "foo@bar.dll", "x+y$z.dll"):
            with self.subTest(bad=bad):
                with self.assertRaises(PcmodError) as ctx:
                    imports.make_key(bad, "Func", None)
                self.assertEqual(ctx.exception.code, "PE_IMPORT_BAD")


class MakeKeyTests(unittest.TestCase):
    def test_named_import_keeps_function_case(self) -> None:
        self.assertEqual(
            imports.make_key("KERNEL32.dll", "VirtualAlloc", None),
            "kernel32!VirtualAlloc",
        )
        self.assertEqual(
            imports.make_key("vicehook.dll", "AddVehiclePart", None),
            "vicehook!AddVehiclePart",
        )

    def test_ordinal_import(self) -> None:
        self.assertEqual(imports.make_key("ws2_32.dll", None, 5), "ws2_32!#5")
        self.assertEqual(imports.make_key("dll", None, 0), "dll!#0")
        self.assertEqual(imports.make_key("dll", None, 65535), "dll!#65535")

    def test_bad_arguments_raise(self) -> None:
        cases = [
            ("kernel32.dll", "VirtualAlloc", 3),
            ("kernel32.dll", None, None),
            ("kernel32.dll", "", None),
            ("kernel32.dll", "bad name", None),
            ("kernel32.dll", "bad!name", None),
            ("kernel32.dll", None, -1),
            ("kernel32.dll", None, 65536),
            ("kernel32.dll", None, True),
            ("kernel32.dll", "x" * 260, None),
            ("", "VirtualAlloc", None),
        ]
        for dll, name, ordinal in cases:
            with self.subTest(dll=dll, name=name, ordinal=ordinal):
                with self.assertRaises(PcmodError) as ctx:
                    imports.make_key(dll, name, ordinal)
                self.assertEqual(ctx.exception.code, "PE_IMPORT_BAD")
        with self.assertRaises(PcmodError) as ctx:
            imports.make_key("foo$bar.dll", "Func", None)
        self.assertEqual(ctx.exception.code, "PE_IMPORT_BAD")
        for key in ("foo$bar!Func", "foo@bar!Func"):
            with self.subTest(key=key):
                with self.assertRaises(PcmodError) as ctx2:
                    imports.classify_key(key)
                self.assertEqual(ctx2.exception.code, "PE_IMPORT_BAD")


class ClassifyTests(unittest.TestCase):
    def test_covered_windows_imports(self) -> None:
        cases = {
            "kernel32!VirtualAlloc": "win32.memory",
            "KERNEL32!virtualalloc": "win32.memory",
            "kernel32.dll!VirtualAlloc": "win32.memory",
            "kernel32!CreateFileW": "win32.file",
            "kernel32!Sleep": "win32.thread",
            "msvcrt!malloc": "crt.heap",
            "ucrtbase!memcpy": "crt.string",
            "gdiplus!GdipCreateBitmapFromScan0": "gdiplus",
        }
        for key, expected_group in cases.items():
            with self.subTest(key=key):
                group, covered = imports.classify_key(key)
                self.assertTrue(covered)
                self.assertEqual(group, expected_group)
                self.assertTrue(imports.group_supported(group))

    def test_pseudo_dlls_vicehook_and_vise(self) -> None:
        group, covered = imports.classify_key("vicehook!AddVehiclePart")
        self.assertTrue(covered)
        self.assertEqual(group, "vicehook.core")

        group, covered = imports.classify_key("vise!vise_plugin_init")
        self.assertTrue(covered)
        self.assertEqual(group, "vise.core")

    def test_dll_aliases(self) -> None:
        self.assertTrue(imports.is_known_import("kernelbase.dll", "VirtualAlloc"))
        self.assertTrue(imports.is_known_import("ucrtbase.dll", "malloc"))
        self.assertTrue(imports.is_known_import("kernel32.dll", "VirtualAlloc"))
        self.assertTrue(
            imports.is_known_import("api-ms-win-crt-runtime-l1-1-0.dll", "malloc")
        )
        group, covered = imports.classify_key(
            "api-ms-win-crt-runtime-l1-1-0!malloc"
        )
        self.assertTrue(covered)
        self.assertEqual(group, "crt.heap")

    def test_unknown_imports_are_uncovered(self) -> None:
        for key in (
            "kernel32!NoSuchApiXYZ",
            "nonexistentdll!Foo",
            "kernel32!#12",
            "ws2_32!#1",
            "vicehook!DefinitelyNotReal",
        ):
            with self.subTest(key=key):
                self.assertEqual(imports.classify_key(key), ("", False))
                self.assertEqual(imports.lookup_group(key), "")
                dll, func = key.split("!", 1)
                self.assertFalse(imports.is_known_import(dll, func))

    def test_absent_groups_are_uncovered(self) -> None:
        # compat_db marks stub-only names with a "*.absent" group.
        self.assertEqual(imports.lookup_group("kernel32!CreatePipe"), "win32.absent")
        self.assertEqual(imports.classify_key("kernel32!CreatePipe"), ("", False))
        self.assertFalse(imports.is_known_import("kernel32.dll", "CreatePipe"))

    def test_implemented_gap_names_are_covered(self) -> None:
        cases = {
            "kernel32!AreFileApisANSI": "win32.file",
            "kernel32!WriteConsoleW": "win32.console",
            "api-ms-win-crt-math-l1-1-0!exp2f": "crt.math",
            "api-ms-win-core-synch-l1-2-0!WaitOnAddress": "win32.sync",
            "bcryptprimitives!ProcessPrng": "win32.crypto",
            "combase!CoTaskMemFree": "win32.memory",
            "gdiplus!GdipSaveImageToFile": "gdiplus",
            "user32!MsgWaitForMultipleObjectsEx": "win32.ui",
            "winhttp!WinHttpOpen": "win32.net",
            "hid!HidD_GetHidGuid": "win32.device",
            "setupapi!SetupDiGetClassDevsW": "win32.device",
            "advapi32!RegCloseKey": "win32.registry",
        }
        for key, expected_group in cases.items():
            with self.subTest(key=key):
                group, covered = imports.classify_key(key)
                self.assertTrue(covered)
                self.assertEqual(group, expected_group)

    def test_group_supported(self) -> None:
        self.assertFalse(imports.group_supported(""))
        self.assertFalse(imports.group_supported("win32.absent"))
        self.assertFalse(imports.group_supported("vicehook.absent"))
        self.assertTrue(imports.group_supported("win32.memory"))
        self.assertTrue(imports.group_supported("vicehook.core"))

    def test_invalid_keys_raise(self) -> None:
        for key in ("nobang", "", "!func", "dll!", "dll!bad name", "dllé!func", "dll!" + "x" * 255):
            with self.subTest(key=key):
                with self.assertRaises(PcmodError) as ctx:
                    imports.classify_key(key)
                self.assertEqual(ctx.exception.code, "PE_IMPORT_BAD")

    def test_database_file_is_well_formed(self) -> None:
        raw = json.loads(imports.COMPAT_DB_PATH.read_text(encoding="utf-8"))
        self.assertEqual(raw["format"], "rs-pcmod-compat/1")
        self.assertGreaterEqual(len(raw["dlls"]), 10)
        self.assertIsInstance(raw["vicehook"], dict)
        self.assertIsInstance(raw["vise"], dict)
        for dll, table in raw["dlls"].items():
            self.assertTrue(dll.endswith(".dll"))
            self.assertEqual(dll, dll.lower())


if __name__ == "__main__":
    unittest.main()
