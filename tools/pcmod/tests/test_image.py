"""Tests for pcmod.image.convert_pe_image (Wave 4).

All PE inputs are built in memory by tests/pe_builder.py. The converter must
flatten a PE32+ image into a zero-based image blob and produce the manifest
metadata described in docs/contracts/RS-PCMOD.md section 5.2.
"""

from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE.parent
if str(TOOL) not in sys.path:
    sys.path.insert(0, str(TOOL))
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from pe_builder import (  # noqa: E402
    SECTION_CODE,
    SECTION_DATA,
    SECTION_RDATA,
    SCN_CNT_UNINITIALIZED_DATA,
    SCN_MEM_EXECUTE,
    build_pe,
    patch_bytes,
    truncate_pe,
)
from pcmod.errors import PcmodError  # noqa: E402
from pcmod.image import ConvertedImage, convert_pe_image  # noqa: E402
from pcmod.limits import MAX_IMAGE_SIZE  # noqa: E402

# Layout constants of the default fixture (see tests/pe_builder.py).
OPT_OFFSET = 0x98
DD_OFFSET = OPT_OFFSET + 0x70
SECTION_TABLE = OPT_OFFSET + 0xF0
SECTION_HEADER_SIZE = 40

FLAG_R = 1
FLAG_W = 2
FLAG_X = 4
FLAG_CODE = 8
FLAG_INIT = 16

MANIFEST_KEYS = {
    "name",
    "image_size",
    "preferred_base",
    "entry_rva",
    "flags",
    "sections",
    "relocs",
    "tls_callbacks",
    "imports",
    "exports",
}


def _u32(value: int) -> bytes:
    return struct.pack("<I", value)


def _u16(value: int) -> bytes:
    return struct.pack("<H", value)


class ImageTestBase(unittest.TestCase):
    def assert_code(self, code: str, fn, *args, **kwargs) -> PcmodError:
        with self.assertRaises(PcmodError) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code, str(caught.exception))
        return caught.exception


class ImageFlattenTests(ImageTestBase):
    def test_minimal_image_flattening_and_manifest(self) -> None:
        data = build_pe()
        converted = convert_pe_image("mod.asi", data)
        self.assertIsInstance(converted, ConvertedImage)
        self.assertEqual(converted.name, "mod.asi")
        self.assertEqual(converted.image_size, 0x3000)
        self.assertEqual(len(converted.blob), 0x3000)
        self.assertEqual(converted.preferred_base, 0x180000000)
        self.assertEqual(converted.entry_rva, 0x1000)
        self.assertEqual(
            converted.flags,
            {
                "has_entry": True,
                "has_tls": False,
                "has_exceptions": False,
                "loadable": True,
            },
        )

        # PE headers are zeroed in the flat image; .text is copied at its RVA.
        self.assertEqual(converted.blob[:0x200], b"\x00" * 0x200)
        self.assertEqual(converted.blob[0x1000], 0xC3)
        self.assertEqual(converted.blob[0x1001:0x2000], b"\x00" * (0x2000 - 0x1001))
        self.assertEqual(converted.blob[0x2800:0x2810], b"\x00" * 16)

        # Default sections: .text (RX|code|init), .rdata (R|init), .data (RW|init).
        self.assertEqual(len(converted.sections), 3)
        text, rdata, data_sec = converted.sections
        self.assertEqual(text, {"rva": 0x1000, "vsize": 0x1000, "flags": FLAG_R | FLAG_X | FLAG_CODE})
        self.assertEqual(rdata["rva"], 0x2000)
        self.assertEqual(rdata["flags"], FLAG_R | FLAG_INIT)
        self.assertEqual(data_sec["rva"], 0x2800)
        self.assertEqual(data_sec["flags"], FLAG_R | FLAG_W | FLAG_INIT)

        # No relocation directory in the default fixture.
        self.assertEqual(converted.relocs, [])
        self.assertEqual(converted.imports, [])
        self.assertEqual(converted.exports, [])
        self.assertEqual(converted.tls_callbacks, [])
        self.assertIn("PE_NO_RELOCS", converted.warnings)

        manifest = converted.manifest()
        self.assertEqual(set(manifest), MANIFEST_KEYS)
        self.assertNotIn("blob", manifest)
        self.assertEqual(manifest["name"], "mod.asi")
        self.assertEqual(manifest["image_size"], 0x3000)
        self.assertEqual(manifest["flags"], converted.flags)
        self.assertEqual(manifest["sections"], converted.sections)

    def test_manifest_returns_copies(self) -> None:
        converted = convert_pe_image("mod.dll", build_pe())
        manifest = converted.manifest()
        manifest["flags"]["loadable"] = False
        manifest["sections"].append({"rva": 0, "vsize": 1, "flags": 1})
        manifest["relocs"].append(0)
        self.assertTrue(converted.flags["loadable"])
        self.assertEqual(len(converted.sections), 3)
        self.assertEqual(converted.relocs, [])

    def test_section_raw_bytes_copied_at_rva_and_zero_filled(self) -> None:
        sections = [
            {"name": ".text", "rva": 0x1000, "data": b"\xC3\x90\x90", "vsize": 0x1000, "chars": SECTION_CODE},
            {"name": ".rdata", "rva": 0x2000, "data": b"RDATA", "vsize": 0x800, "chars": SECTION_RDATA},
            {"name": ".data", "rva": 0x2800, "data": b"HELLO123", "vsize": 0x800, "chars": SECTION_DATA},
        ]
        converted = convert_pe_image("data.asi", build_pe(sections=sections))
        self.assertEqual(converted.blob[0x1000:0x1003], b"\xC3\x90\x90")
        self.assertEqual(converted.blob[0x1003:0x2000], b"\x00" * (0x2000 - 0x1003))
        self.assertEqual(converted.blob[0x2000:0x2005], b"RDATA")
        self.assertEqual(converted.blob[0x2005:0x2800], b"\x00" * (0x2800 - 0x2005))
        self.assertEqual(converted.blob[0x2800:0x2808], b"HELLO123")
        self.assertEqual(converted.blob[0x2808:0x3000], b"\x00" * (0x3000 - 0x2808))

    def test_zero_raw_size_section_is_zero_filled(self) -> None:
        sections = [
            {"name": ".text", "rva": 0x1000, "data": b"\xC3", "vsize": 0x1000, "chars": SECTION_CODE},
            {"name": ".bss", "rva": 0x2000, "data": b"", "vsize": 0x800, "chars": SCN_CNT_UNINITIALIZED_DATA | 0x40000000 | 0x80000000},
        ]
        converted = convert_pe_image("bss.asi", build_pe(sections=sections, size_of_image=0x3000))
        self.assertEqual(len(converted.sections), 2)
        self.assertEqual(converted.sections[1], {"rva": 0x2000, "vsize": 0x800, "flags": FLAG_R | FLAG_W})
        self.assertEqual(converted.blob[0x2000:0x3000], b"\x00" * 0x1000)

    def test_section_vsize_uses_larger_raw_size(self) -> None:
        # .data raw data is 0x200 bytes (file alignment) while VirtualSize is 0x80.
        sections = [
            {"name": ".text", "rva": 0x1000, "data": b"\xC3", "vsize": 0x1000, "chars": SECTION_CODE},
            {"name": ".data", "rva": 0x2000, "data": b"D" * 0x100, "vsize": 0x80, "chars": SECTION_DATA},
        ]
        converted = convert_pe_image("raw.asi", build_pe(sections=sections, size_of_image=0x3000))
        self.assertEqual(converted.sections[1]["vsize"], 0x200)

    def test_entry_zero_clears_has_entry(self) -> None:
        converted = convert_pe_image("noentry.dll", build_pe(entry_rva=0))
        self.assertEqual(converted.entry_rva, 0)
        self.assertFalse(converted.flags["has_entry"])
        self.assertTrue(converted.flags["loadable"])

    def test_headers_are_zeroed(self) -> None:
        data = build_pe(imports=[("kernel32.dll", ["Sleep"])])
        converted = convert_pe_image("hdr.asi", data)
        self.assertEqual(converted.blob[:0x1000], b"\x00" * 0x1000)

    def test_relocs_dir64_are_sorted_and_deduplicated(self) -> None:
        data = build_pe(relocs=[0x2808, 0x2800, 0x2808, 0x2FF8])
        converted = convert_pe_image("reloc.asi", data)
        self.assertEqual(converted.relocs, [0x2800, 0x2808, 0x2FF8])
        self.assertNotIn("PE_NO_RELOCS", converted.warnings)
        self.assertTrue(converted.flags["loadable"])
        # The builder initializes DIR64 target slots to image_base + entry_rva.
        self.assertEqual(converted.blob[0x2800:0x2808], struct.pack("<Q", 0x180001000))
        self.assertEqual(converted.blob[0x2808:0x2810], struct.pack("<Q", 0x180001000))

    def test_unsupported_reloc_type_and_bounds(self) -> None:
        self.assert_code(
            "PE_RELOC_UNSUPPORTED",
            convert_pe_image,
            "bad.asi",
            build_pe(reloc_types=[10, 3]),
        )
        self.assert_code(
            "PE_RELOC_BOUNDS",
            convert_pe_image,
            "bad.asi",
            build_pe(relocs=[0x2FFC]),
        )

    def test_exports_named_and_ordinal_only(self) -> None:
        converted = convert_pe_image(
            "exp.asi",
            build_pe(exports=[("Alpha", 0x1000), ("", 2, 0x1020), ("Beta", 0x1010)]),
        )
        self.assertEqual(
            converted.exports,
            [
                {"rva": 0x1000, "name": "Alpha", "ordinal": 1},
                {"rva": 0x1020, "name": "", "ordinal": 2},
                {"rva": 0x1010, "name": "Beta", "ordinal": 3},
            ],
        )
        self.assertTrue(converted.flags["loadable"])

    def test_forwarded_export_is_skipped_with_warning(self) -> None:
        from pcmod.pe import parse_pe

        data = build_pe(exports=[("Alpha", 0x1000)])
        pe = parse_pe(data)
        # Point the export function RVA at the export directory itself so the
        # parser treats it as a forwarder.
        dir_off = pe.rva_to_offset(pe.dir(0).rva, 40)
        funcs_rva = struct.unpack_from("<I", data, dir_off + 28)[0]
        funcs_off = pe.rva_to_offset(funcs_rva, 4)
        forwarded = patch_bytes(data, funcs_off, _u32(pe.dir(0).rva))
        converted = convert_pe_image("fwd.asi", forwarded)
        self.assertEqual(converted.exports, [])
        self.assertIn("PE_FORWARDED_EXPORT", converted.warnings)

    def test_tls_callbacks_and_exceptions_directory(self) -> None:
        data = build_pe(tls_callbacks=[0x1000, 0x1010])
        converted = convert_pe_image("tls.asi", data)
        self.assertTrue(converted.flags["has_tls"])
        self.assertEqual(converted.tls_callbacks, [0x1000, 0x1010])
        self.assertFalse(converted.flags["has_exceptions"])

        # Write a non-empty exception data directory (index 3) into the header.
        with_exc = patch_bytes(data, DD_OFFSET + 3 * 8, _u32(0x1000) + _u32(8))
        converted_exc = convert_pe_image("tls.asi", with_exc)
        self.assertTrue(converted_exc.flags["has_exceptions"])

    def test_empty_tls_directory_sets_has_tls(self) -> None:
        converted = convert_pe_image("tls0.asi", build_pe(tls_callbacks=[]))
        self.assertTrue(converted.flags["has_tls"])
        self.assertEqual(converted.tls_callbacks, [])


class ImageImportTests(ImageTestBase):
    def test_covered_named_imports(self) -> None:
        data = build_pe(imports=[("KERNEL32.DLL", ["VirtualAlloc", "Sleep"])])
        converted = convert_pe_image("imp.asi", data)
        self.assertEqual(len(converted.imports), 2)
        first, second = converted.imports
        self.assertEqual(first["key"], "kernel32!VirtualAlloc")
        self.assertEqual(first["group"], "win32.memory")
        self.assertTrue(first["covered"])
        self.assertEqual(second["key"], "kernel32!Sleep")
        self.assertEqual(second["group"], "win32.thread")
        self.assertTrue(second["covered"])
        self.assertGreater(first["iat_rva"], 0)
        self.assertLess(first["iat_rva"] + 8, converted.image_size)
        self.assertNotEqual(first["iat_rva"], second["iat_rva"])
        self.assertTrue(converted.flags["loadable"])
        self.assertFalse(any(w.startswith("UNKNOWN_IMPORT") for w in converted.warnings))

    def test_unknown_import_marks_image_not_loadable(self) -> None:
        data = build_pe(imports=[("kernel32.dll", ["TotallyFakeApi"])])
        converted = convert_pe_image("gap.asi", data)
        self.assertEqual(len(converted.imports), 1)
        item = converted.imports[0]
        self.assertEqual(item["key"], "kernel32!TotallyFakeApi")
        self.assertEqual(item["group"], "")
        self.assertFalse(item["covered"])
        self.assertFalse(converted.flags["loadable"])
        self.assertIn("UNKNOWN_IMPORT: kernel32!TotallyFakeApi", converted.warnings)

    def test_stub_only_absent_import_is_uncovered(self) -> None:
        # CancelIoEx exists in compat_db.json only as a stub (.absent group).
        data = build_pe(imports=[("kernel32.dll", ["CancelIoEx"])])
        converted = convert_pe_image("stub.asi", data)
        item = converted.imports[0]
        self.assertEqual(item["key"], "kernel32!CancelIoEx")
        self.assertEqual(item["group"], "")
        self.assertFalse(item["covered"])
        self.assertFalse(converted.flags["loadable"])
        self.assertIn("UNKNOWN_IMPORT: kernel32!CancelIoEx", converted.warnings)

    def test_ordinal_import_is_uncovered(self) -> None:
        data = build_pe(imports=[("kernel32.dll", ["#12"])])
        converted = convert_pe_image("ord.asi", data)
        item = converted.imports[0]
        self.assertEqual(item["key"], "kernel32!#12")
        self.assertEqual(item["group"], "")
        self.assertFalse(item["covered"])
        self.assertFalse(converted.flags["loadable"])
        self.assertIn("UNKNOWN_IMPORT: kernel32!#12", converted.warnings)

    def test_vicehook_and_vise_pseudo_dlls_classify(self) -> None:
        data = build_pe(imports=[("ViceHook.dll", ["AddStoryCash"]), ("vise.dll", ["_create_ped"])])
        converted = convert_pe_image("game.asi", data)
        keys = [item["key"] for item in converted.imports]
        self.assertEqual(keys, ["vicehook!AddStoryCash", "vise!_create_ped"])
        self.assertEqual(converted.imports[0]["group"], "vicehook.items")
        self.assertEqual(converted.imports[1]["group"], "vise.own")
        self.assertTrue(all(item["covered"] for item in converted.imports))
        self.assertTrue(converted.flags["loadable"])

    def test_multiple_dlls_and_duplicate_imports(self) -> None:
        data = build_pe(
            imports=[
                ("kernel32.dll", ["Sleep", "Sleep"]),
                ("kernel32.dll", ["VirtualAlloc"]),
            ]
        )
        converted = convert_pe_image("dup.asi", data)
        self.assertEqual([i["key"] for i in converted.imports], ["kernel32!Sleep", "kernel32!Sleep", "kernel32!VirtualAlloc"])
        self.assertEqual(len({i["iat_rva"] for i in converted.imports}), 3)

    def test_valid_delay_import_is_appended(self) -> None:
        data = build_pe(delay_imports=[("kernel32.dll", ["Sleep"])])
        converted = convert_pe_image("delay.asi", data)
        self.assertEqual(len(converted.imports), 1)
        item = converted.imports[0]
        self.assertEqual(item["key"], "kernel32!Sleep")
        self.assertTrue(item["covered"])
        self.assertTrue(converted.flags["loadable"])
        self.assertNotIn("DELAY_IMPORT_UNPARSED", converted.warnings)

    def test_malformed_delay_import_marks_not_loadable(self) -> None:
        data = build_pe(delay_imports=[("kernel32.dll", ["Sleep"])])
        from pcmod.pe import parse_pe

        pe = parse_pe(data)
        desc_off = pe.rva_to_offset(pe.dir(13).rva, 32)
        legacy = patch_bytes(data, desc_off, _u32(0))  # clear grAttrs RVA bit
        converted = convert_pe_image("delaybad.asi", legacy)
        self.assertEqual(converted.imports, [])
        self.assertIn("DELAY_IMPORT_UNPARSED", converted.warnings)
        self.assertFalse(converted.flags["loadable"])

    def test_import_key_length_limit(self) -> None:
        # "kernel32!" is 9 bytes, so a 246-byte name makes a 255-byte key.
        boundary = build_pe(imports=[("kernel32.dll", ["A" * 246])])
        converted = convert_pe_image("long.asi", boundary)
        self.assertEqual(converted.imports[0]["key"], "kernel32!" + "A" * 246)
        self.assertEqual(len(converted.imports[0]["key"]), 255)
        self.assertFalse(converted.imports[0]["covered"])
        too_long = build_pe(imports=[("kernel32.dll", ["A" * 247])])
        self.assert_code("PE_IMPORT_BAD", convert_pe_image, "long.asi", too_long)


class ImageWxTests(ImageTestBase):
    def test_wx_single_section_marks_not_loadable(self) -> None:
        sections = [
            {"name": ".text", "rva": 0x1000, "data": b"\xC3", "vsize": 0x1000, "chars": SECTION_CODE},
            {"name": ".rdata", "rva": 0x2000, "data": b"", "vsize": 0x800, "chars": SECTION_RDATA},
            {
                "name": ".data",
                "rva": 0x2800,
                "data": b"\x00" * 0x10,
                "vsize": 0x800,
                "chars": SECTION_DATA | SCN_MEM_EXECUTE,
            },
        ]
        converted = convert_pe_image("wx.asi", build_pe(sections=sections))
        data_flags = converted.sections[2]["flags"]
        self.assertTrue(data_flags & FLAG_W)
        self.assertTrue(data_flags & FLAG_X)
        self.assertIn("WX_SECTION", converted.warnings)
        self.assertFalse(converted.flags["loadable"])

    def test_cross_section_page_conflict_marks_not_loadable(self) -> None:
        # .text (X) at 0x2000..0x21ff and .data (W) at 0x2800..0x29ff share
        # the 4 KiB page starting at 0x2000.
        sections = [
            {"name": ".text", "rva": 0x2000, "data": b"\xC3", "vsize": 0x200, "chars": SECTION_CODE},
            {"name": ".data", "rva": 0x2800, "data": b"\x00" * 0x10, "vsize": 0x200, "chars": SECTION_DATA},
        ]
        converted = convert_pe_image("pagewx.asi", build_pe(sections=sections, entry_rva=0x2000))
        self.assertEqual([s["flags"] for s in converted.sections], [FLAG_R | FLAG_X | FLAG_CODE, FLAG_R | FLAG_W | FLAG_INIT])
        self.assertIn("WX_SECTION", converted.warnings)
        self.assertFalse(converted.flags["loadable"])

    def test_separate_pages_do_not_conflict(self) -> None:
        converted = convert_pe_image("ok.asi", build_pe())
        self.assertNotIn("WX_SECTION", converted.warnings)
        self.assertTrue(converted.flags["loadable"])


class ImageValidationTests(ImageTestBase):
    def test_bad_image_names(self) -> None:
        data = build_pe()
        for name in ("", "a/b.asi", "a\\b.dll", "bad\x00name", "x" * 256):
            with self.subTest(name=repr(name)):
                self.assert_code("INPUT_PATH", convert_pe_image, name, data)

    def test_bad_pe_inputs_propagate_named_errors(self) -> None:
        data = build_pe()
        self.assert_code("PE_DOS", convert_pe_image, "x.asi", data[:10])
        self.assert_code("PE_TRUNCATED", convert_pe_image, "x.asi", "not bytes")
        self.assert_code("PE_SECTION_BOUNDS", convert_pe_image, "x.asi", data[:-1])
        self.assert_code("PE_DOS", convert_pe_image, "x.asi", b"XX" + data[2:])
        self.assert_code("PE_MACHINE", convert_pe_image, "x.asi", patch_bytes(data, 0x84, _u16(0x014C)))
        self.assert_code("PE_OPTIONAL", convert_pe_image, "x.asi", patch_bytes(data, OPT_OFFSET, _u16(0x010B)))
        self.assert_code("PE_OPTIONAL", convert_pe_image, "x.asi", truncate_pe(data, 0x100))
        self.assert_code(
            "PE_IMAGE_TOO_LARGE",
            convert_pe_image,
            "x.asi",
            patch_bytes(data, OPT_OFFSET + 56, _u32(MAX_IMAGE_SIZE + 1)),
        )
        self.assert_code("PE_ENTRY", convert_pe_image, "x.asi", patch_bytes(data, OPT_OFFSET + 16, _u32(0x3000)))
        self.assert_code(
            "PE_SECTION_LIMIT",
            convert_pe_image,
            "x.asi",
            patch_bytes(data, 0x86, _u16(0)),
        )

    def test_bad_section_bounds_propagate(self) -> None:
        data = build_pe()
        for offset, value, code in (
            # First section PointerToRawData past the file.
            (SECTION_TABLE + 20, len(data) - 0x10, "PE_SECTION_BOUNDS"),
            # First section VirtualAddress beyond SizeOfImage.
            (SECTION_TABLE + 12, 0x2F00, "PE_SECTION_BOUNDS"),
            # Section starts inside the PE headers.
            (SECTION_TABLE + 12, 0x100, "PE_SECTION_BOUNDS"),
        ):
            with self.subTest(offset=offset):
                patched = patch_bytes(data, offset, _u32(value))
                self.assert_code(code, convert_pe_image, "x.asi", patched)

    def test_image_size_unchanged_by_pe_header(self) -> None:
        converted = convert_pe_image("size.asi", build_pe(size_of_image=0x5000))
        self.assertEqual(converted.image_size, 0x5000)
        self.assertEqual(len(converted.blob), 0x5000)

    def test_overlapping_virtual_sections_rejected(self) -> None:
        data = build_pe(imports=[("kernel32.dll", ["Sleep"])])
        overlapping = patch_bytes(data, SECTION_TABLE + 40 + 12, _u32(0x1F00))
        self.assert_code("PE_SECTION_OVERLAP", convert_pe_image, "x.asi", overlapping)

    def test_bad_dll_grammar_rejected_early(self) -> None:
        data = build_pe(imports=[("foo$bar.dll", ["Func"])])
        self.assert_code("PE_IMPORT_BAD", convert_pe_image, "x.asi", data)


if __name__ == "__main__":
    unittest.main()
