"""Tests for the strict PE32+ header/table parsers (stdlib unittest only).

Covers pcmod.pe (headers, sections, RVA mapping) and pcmod.pe_tables
(imports, delay imports, exports, base relocations, TLS). All PE images are
built in memory by tests/pe_builder.py; no binary files are read or written.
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
    build_pe,
    patch_bytes,
    truncate_pe,
)
from pcmod.errors import PcmodError  # noqa: E402
from pcmod.limits import (  # noqa: E402
    MAX_IMAGE_SIZE,
    MAX_PE_FILE_BYTES,
    MAX_SECTIONS_PER_IMAGE,
    MAX_TLS_CALLBACKS,
)
from pcmod.pe import DataDir, PeImage, PeSection, parse_pe  # noqa: E402
from pcmod.pe_tables import (  # noqa: E402
    parse_delay_imports,
    parse_exports,
    parse_imports,
    parse_relocs,
    parse_tls,
)

# Fixed layout of the default fixture produced by pe_builder.build_pe():
# e_lfanew 0x80, NT signature 0x80, COFF 0x84, optional header 0x98,
# data directories 0x108, section table 0x188, 3 default sections.
NT_OFFSET = 0x80
COFF = NT_OFFSET + 4
OPT = COFF + 20
DD = OPT + 0x70
SECTION_TABLE = OPT + 0xF0
SECTION_HEADER_SIZE = 40


def _u16(value: int) -> bytes:
    return struct.pack("<H", value)


def _u32(value: int) -> bytes:
    return struct.pack("<I", value)


def _u64(value: int) -> bytes:
    return struct.pack("<Q", value)


def _section_header_offset(index: int) -> int:
    return SECTION_TABLE + index * SECTION_HEADER_SIZE


def _big_sections(rdata_size: int, data_rva: int, *, rdata_data: bytes = b"") -> list[dict]:
    return [
        {
            "name": ".text",
            "rva": 0x1000,
            "data": b"\xC3",
            "vsize": 0x1000,
            "chars": SECTION_CODE,
        },
        {
            "name": ".rdata",
            "rva": 0x2000,
            "data": rdata_data,
            "vsize": rdata_size,
            "chars": SECTION_RDATA,
        },
        {
            "name": ".data",
            "rva": data_rva,
            "data": b"\x00" * 0x100,
            "vsize": 0x1000,
            "chars": SECTION_DATA,
        },
    ]


class PeHeaderTests(unittest.TestCase):
    def assert_code(self, code: str, fn, *args, **kwargs) -> PcmodError:
        with self.assertRaises(PcmodError) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def test_minimal_image_parses(self) -> None:
        data = build_pe()
        pe = parse_pe(data)
        self.assertIsInstance(pe, PeImage)
        self.assertEqual(pe.machine, 0x8664)
        self.assertEqual(pe.image_base, 0x180000000)
        self.assertEqual(pe.size_of_image, 0x3000)
        self.assertEqual(pe.entry_rva, 0x1000)
        self.assertTrue(pe.is_dll)
        self.assertTrue(pe.is_executable_image)
        self.assertEqual([s.name for s in pe.sections], [".text", ".rdata", ".data"])
        self.assertTrue(all(isinstance(s, PeSection) for s in pe.sections))
        self.assertTrue(all(isinstance(d, DataDir) for d in pe.data_dirs))
        self.assertEqual(len(pe.data_dirs), 16)

    def test_section_layout_and_rva_reads(self) -> None:
        data = build_pe()
        pe = parse_pe(data)
        text, rdata, sec_data = pe.sections
        self.assertEqual(text.virtual_address, 0x1000)
        self.assertEqual(text.virtual_size, 0x1000)
        self.assertEqual(text.raw_size, 0x200)
        self.assertEqual(pe.section_for(0x1000).name, ".text")
        self.assertEqual(pe.section_for(0x2500).name, ".rdata")
        self.assertEqual(pe.section_for(0x2FF0).name, ".data")
        self.assertTrue(pe.has_rva(0x1000, 1))
        self.assertTrue(pe.has_rva(0x2800, 0x10))
        self.assertFalse(pe.has_rva(0x2FFC, 8))
        self.assertFalse(pe.has_rva(-1, 1))
        self.assertEqual(pe.read_rva(0x1000, 1), b"\xC3")
        self.assertEqual(pe.read_rva(0x1000, 2), b"\xC3\x00")
        self.assertEqual(pe.read_rva(0x11FF, 1), b"\x00")
        offset = pe.rva_to_offset(0x1000, 1)
        self.assertEqual(offset, text.raw_offset)
        self.assertEqual(pe.data[offset], 0xC3)
        # The zero-filled tail past SizeOfRawData is not file-backed.
        self.assert_code("PE_SECTION_BOUNDS", pe.read_rva, 0x1200, 1)
        self.assert_code("PE_SECTION_BOUNDS", pe.rva_to_offset, 0x1000, 0x201)

    def test_dirs_are_parsed_for_tables(self) -> None:
        data = build_pe(
            imports=[("kernel32.dll", ["VirtualAlloc"])],
            exports=[("Alpha", 0x1000)],
            relocs=[0x2800],
            tls_callbacks=[0x1000],
        )
        pe = parse_pe(data)
        for index in (0, 1, 5, 9):
            with self.subTest(dir=index):
                self.assertNotEqual(pe.dir(index).rva, 0)
                self.assertNotEqual(pe.dir(index).size, 0)
        self.assertEqual(pe.dir(15), DataDir())
        self.assertLess(0x1000, pe.dir(1).rva)

    def test_bad_dos_and_truncated_headers(self) -> None:
        data = build_pe()
        self.assert_code("PE_DOS", parse_pe, b"MZ" + b"\x00" * 10)
        self.assert_code("PE_DOS", parse_pe, b"XX" + data[2:])
        self.assert_code("PE_DOS", parse_pe, patch_bytes(data, 0x3C, _u32(0x20)))
        self.assert_code("PE_DOS", parse_pe, patch_bytes(data, 0x3C, _u32(0xFFFFFFF0)))
        self.assert_code("PE_TRUNCATED", parse_pe, "not bytes")
        self.assert_code("PE_TOO_LARGE", parse_pe, data, file_size_limit=len(data) - 1)
        self.assertLess(len(data), MAX_PE_FILE_BYTES)

    def test_bad_nt_and_machine(self) -> None:
        data = build_pe()
        self.assert_code("PE_NT", parse_pe, patch_bytes(data, NT_OFFSET, b"PX\x00\x00"))
        self.assert_code("PE_MACHINE", parse_pe, patch_bytes(data, COFF, _u16(0x014C)))
        self.assert_code("PE_MACHINE", parse_pe, patch_bytes(data, COFF, _u16(0xAA64)))

    def test_bad_optional_header(self) -> None:
        data = build_pe()
        self.assert_code("PE_OPTIONAL", parse_pe, patch_bytes(data, OPT, _u16(0x010B)))
        self.assert_code("PE_OPTIONAL", parse_pe, patch_bytes(data, COFF + 16, _u16(64)))
        self.assert_code("PE_OPTIONAL", parse_pe, patch_bytes(data, OPT + 32, _u32(0x300)))
        self.assert_code("PE_OPTIONAL", parse_pe, patch_bytes(data, OPT + 108, _u32(17)))
        self.assert_code("PE_OPTIONAL", parse_pe, patch_bytes(data, OPT + 60, _u32(0x4000)))

    def test_bad_image_size_and_entry(self) -> None:
        data = build_pe()
        self.assert_code(
            "PE_IMAGE_TOO_LARGE",
            parse_pe,
            patch_bytes(data, OPT + 56, _u32(MAX_IMAGE_SIZE + 1)),
        )
        self.assert_code("PE_IMAGE_TOO_LARGE", parse_pe, patch_bytes(data, OPT + 56, _u32(0)))
        self.assert_code("PE_ENTRY", parse_pe, patch_bytes(data, OPT + 16, _u32(0x3000)))
        self.assert_code("PE_ENTRY", parse_pe, patch_bytes(data, OPT + 16, _u32(0xFFFFFFFF)))

    def test_section_count_limits(self) -> None:
        data = build_pe()
        self.assert_code(
            "PE_SECTION_LIMIT",
            parse_pe,
            patch_bytes(data, COFF + 2, _u16(0)),
        )
        self.assert_code(
            "PE_SECTION_LIMIT",
            parse_pe,
            patch_bytes(data, COFF + 2, _u16(MAX_SECTIONS_PER_IMAGE + 1)),
        )

    def test_bad_section_bounds(self) -> None:
        data = build_pe()
        # PointerToRawData of the first (.text) section is past the file.
        bad_raw = patch_bytes(data, _section_header_offset(0) + 20, _u32(len(data) - 0x10))
        self.assert_code("PE_SECTION_BOUNDS", parse_pe, bad_raw)
        # VirtualAddress pushes the section span past SizeOfImage.
        bad_va = patch_bytes(data, _section_header_offset(0) + 12, _u32(0x2F00))
        self.assert_code("PE_SECTION_BOUNDS", parse_pe, bad_va)
        # VirtualSize larger than the remaining image.
        bad_vsize = patch_bytes(data, _section_header_offset(0) + 8, _u32(0x4000))
        self.assert_code("PE_SECTION_BOUNDS", parse_pe, bad_vsize)
        # Header truncation before SizeOfHeaders is an optional-header error;
        # cutting the raw section data is a section-bounds error.
        self.assert_code("PE_OPTIONAL", parse_pe, truncate_pe(data, 0x190))
        self.assert_code("PE_SECTION_BOUNDS", parse_pe, truncate_pe(data, 0x200))
        # Last byte of the last section raw data removed.
        self.assert_code("PE_SECTION_BOUNDS", parse_pe, data[:-1])

    def test_overlapping_raw_sections_rejected(self) -> None:
        data = build_pe(imports=[("kernel32.dll", ["Sleep"])])
        pe = parse_pe(data)
        text = pe.sections[0]
        self.assertGreater(pe.sections[1].raw_size, 0)
        overlapping = patch_bytes(
            data, _section_header_offset(1) + 20, _u32(text.raw_offset)
        )
        self.assert_code("PE_SECTION_OVERLAP", parse_pe, overlapping)

    def test_overlapping_virtual_sections_rejected(self) -> None:
        data = build_pe()
        # .text spans [0x1000, 0x2000). Move .rdata to 0x1F00 so its virtual
        # span overlaps .text even though the raw data ranges stay disjoint.
        overlapping = patch_bytes(
            data, _section_header_offset(1) + 12, _u32(0x1F00)
        )
        self.assert_code("PE_SECTION_OVERLAP", parse_pe, overlapping)

    def test_adjacent_virtual_sections_accepted(self) -> None:
        # Default .rdata [0x2000, 0x2800) and .data [0x2800, 0x3000) touch
        # without overlapping and must still parse.
        pe = parse_pe(build_pe())
        self.assertEqual(pe.sections[1].end, pe.sections[2].virtual_address)

    def test_section_inside_pe_headers_rejected(self) -> None:
        data = build_pe()
        for va in (0, 0x100, 0x1FF):
            with self.subTest(va=va):
                patched = patch_bytes(
                    data, _section_header_offset(0) + 12, _u32(va)
                )
                self.assert_code("PE_SECTION_BOUNDS", parse_pe, patched)

    def test_zero_raw_size_section_is_allowed(self) -> None:
        sections = [
            {
                "name": ".text",
                "rva": 0x1000,
                "data": b"\xC3",
                "vsize": 0x1000,
                "chars": SECTION_CODE,
            },
            {
                "name": ".bss",
                "rva": 0x2000,
                "data": b"",
                "vsize": 0x800,
                "chars": 0xC0000080,
            },
        ]
        data = build_pe(sections=sections, size_of_image=0x3000)
        pe = parse_pe(data)
        bss = pe.sections[1]
        self.assertEqual(bss.raw_size, 0)
        self.assertEqual(bss.virtual_size, 0x800)
        self.assertTrue(pe.has_rva(0x2000, 0x100))
        self.assert_code("PE_SECTION_BOUNDS", pe.read_rva, 0x2000, 1)


class PeTableTests(unittest.TestCase):
    def assert_code(self, code: str, fn, *args, **kwargs) -> PcmodError:
        with self.assertRaises(PcmodError) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def test_imports_named_and_ordinal(self) -> None:
        data = build_pe(
            imports=[("kernel32.dll", ["VirtualAlloc", "#12", "ExitProcess"])]
        )
        pe = parse_pe(data)
        imports = parse_imports(pe)
        self.assertEqual(len(imports), 3)
        self.assertEqual(imports[0].dll, "kernel32.dll")
        self.assertEqual(imports[0].name, "VirtualAlloc")
        self.assertIsNone(imports[0].ordinal)
        self.assertFalse(imports[0].delay)
        self.assertIsNone(imports[1].name)
        self.assertEqual(imports[1].ordinal, 12)
        self.assertFalse(imports[1].delay)
        self.assertEqual(imports[2].name, "ExitProcess")
        for imp in imports:
            self.assertTrue(pe.has_rva(imp.iat_rva, 8))
            self.assertEqual(imp.iat_rva % 8, 0)
        self.assertEqual(
            [imp.iat_rva for imp in imports],
            sorted({imp.iat_rva for imp in imports}),
        )
        self.assertEqual(imports[1].iat_rva - imports[0].iat_rva, 8)

    def test_long_import_names_read_in_bounded_chunks(self) -> None:
        names = [f"Function_{i:03d}_" + "A" * 180 for i in range(60)]
        sections = _big_sections(0x20000, 0x22000)
        data = build_pe(
            sections=sections,
            size_of_image=0x24000,
            entry_rva=0x1000,
            imports=[("kernel32.dll", names)],
        )
        pe = parse_pe(data)
        calls = {"count": 0}
        original = pe.read_rva

        def counting(rva: int, size: int) -> bytes:
            calls["count"] += 1
            return original(rva, size)

        pe.read_rva = counting  # type: ignore[method-assign]
        imports = parse_imports(pe)
        self.assertEqual([imp.name for imp in imports], names)
        # Chunked reads need a few calls per name, not one call per byte.
        self.assertLess(calls["count"], 1000)

    def test_read_cstring_ending_at_raw_data_boundary(self) -> None:
        # Put "Hello\\0" so its NUL is the last raw byte of .rdata. The first
        # chunk (up to 256 bytes) crosses the raw boundary and must shrink to
        # the readable part instead of failing.
        from pcmod.pe_tables import _read_cstr

        data = build_pe(imports=[("kernel32.dll", ["Sleep"])])
        pe = parse_pe(data)
        rdata = pe.sections[1]
        self.assertGreater(rdata.raw_size, 32)
        end_rva = rdata.virtual_address + rdata.raw_size
        start_off = rdata.raw_offset + rdata.raw_size - 6
        patched = patch_bytes(data, start_off, b"Hello\x00")
        pe2 = parse_pe(patched)
        self.assertEqual(_read_cstr(pe2, end_rva - 6), "Hello")
        # A suffix that still ends at the raw boundary parses; an empty
        # string (NUL as the first byte) is refused.
        self.assertEqual(_read_cstr(pe2, end_rva - 3), "lo")
        self.assertIsNone(_read_cstr(pe2, end_rva - 1))

    def test_imports_multiple_dlls_and_duplicates(self) -> None:
        data = build_pe(
            imports=[
                ("kernel32.dll", ["Sleep", "Sleep"]),
                ("user32.dll", ["MessageBoxA"]),
            ]
        )
        imports = parse_imports(parse_pe(data))
        self.assertEqual(
            [(i.dll, i.name) for i in imports],
            [
                ("kernel32.dll", "Sleep"),
                ("kernel32.dll", "Sleep"),
                ("user32.dll", "MessageBoxA"),
            ],
        )
        self.assertNotEqual(imports[0].iat_rva, imports[1].iat_rva)
        self.assertNotEqual(imports[1].iat_rva, imports[2].iat_rva)

    def test_imports_absent_and_malformed(self) -> None:
        self.assertEqual(parse_imports(parse_pe(build_pe())), [])
        data = build_pe(imports=[("kernel32.dll", ["VirtualAlloc"])])
        pe = parse_pe(data)
        desc = pe.rva_to_offset(pe.dir(1).rva, 20)
        bad_name = patch_bytes(data, desc + 12, _u32(0))
        self.assert_code("PE_IMPORT_BAD", parse_imports, parse_pe(bad_name))
        # Corrupt the first thunk name RVA so it points into the DOS stub.
        oft = struct.unpack_from("<I", data, desc)[0]
        oft_off = pe.rva_to_offset(oft, 8)
        bad_thunk = patch_bytes(data, oft_off, _u64(0x40))
        self.assert_code("PE_IMPORT_BAD", parse_imports, parse_pe(bad_thunk))

    def test_exports_named_and_ordinal_only(self) -> None:
        data = build_pe(
            exports=[("Alpha", 0x1000), ("Beta", 0x1010), ("", 2, 0x1020)]
        )
        exports, warnings = parse_exports(parse_pe(data))
        self.assertEqual(warnings, [])
        self.assertEqual(
            [(e.ordinal, e.name, e.rva, e.forwarded) for e in exports],
            [
                (1, "Alpha", 0x1000, False),
                (2, "", 0x1020, False),
                (3, "Beta", 0x1010, False),
            ],
        )
        self.assertEqual(parse_exports(parse_pe(build_pe())), ([], []))

    def test_export_forwarded_and_bad_rva(self) -> None:
        data = build_pe(exports=[("Alpha", 0x1000)])
        pe = parse_pe(data)
        export_dir = pe.dir(0)
        dir_off = pe.rva_to_offset(export_dir.rva, 40)
        funcs_rva = struct.unpack_from("<I", data, dir_off + 28)[0]
        funcs_off = pe.rva_to_offset(funcs_rva, 4)
        forwarded = patch_bytes(data, funcs_off, _u32(export_dir.rva))
        exports, warnings = parse_exports(parse_pe(forwarded))
        self.assertEqual(exports, [])
        self.assertIn("PE_FORWARDED_EXPORT", warnings)
        bad = patch_bytes(data, funcs_off, _u32(0xFFFFFFF0))
        self.assert_code("PE_EXPORT_BAD", parse_exports, parse_pe(bad))

    def test_relocs_sorted_and_deduplicated(self) -> None:
        data = build_pe(relocs=[0x2808, 0x2800, 0x2808, 0x2810])
        relocs, warnings = parse_relocs(parse_pe(data))
        self.assertEqual(relocs, [0x2800, 0x2808, 0x2810])
        self.assertEqual(warnings, [])
        self.assertEqual(parse_relocs(parse_pe(build_pe())), ([], []))

    def test_reloc_unsupported_type_rejected(self) -> None:
        data = build_pe(reloc_types=[10, 3])
        self.assert_code("PE_RELOC_UNSUPPORTED", parse_relocs, parse_pe(data))
        self.assert_code(
            "PE_RELOC_UNSUPPORTED", parse_relocs, parse_pe(build_pe(reloc_types=[1]))
        )

    def test_reloc_target_outside_image_rejected(self) -> None:
        data = build_pe(relocs=[0x2FFC])
        self.assert_code("PE_RELOC_BOUNDS", parse_relocs, parse_pe(data))

    def test_tls_callbacks(self) -> None:
        data = build_pe(tls_callbacks=[0x1000, 0x1010])
        pe = parse_pe(data)
        self.assertNotEqual(pe.dir(9).rva, 0)
        callbacks, warnings = parse_tls(pe)
        self.assertEqual(callbacks, [0x1000, 0x1010])
        self.assertEqual(warnings, [])
        empty_data = build_pe(tls_callbacks=[])
        self.assertNotEqual(parse_pe(empty_data).dir(9).rva, 0)
        self.assertEqual(parse_tls(parse_pe(empty_data)), ([], []))
        self.assertEqual(parse_tls(parse_pe(build_pe())), ([], []))

    def test_tls_bad_callback_rejected(self) -> None:
        data = build_pe(tls_callbacks=[0x1000])
        pe = parse_pe(data)
        tls_off = pe.rva_to_offset(pe.dir(9).rva, 40)
        callbacks_va = struct.unpack_from("<Q", data, tls_off + 24)[0]
        callbacks_off = pe.rva_to_offset(callbacks_va - pe.image_base, 8)
        bad = patch_bytes(data, callbacks_off, _u64(0x1234))
        self.assert_code("PE_TLS_BAD", parse_tls, parse_pe(bad))
        beyond = patch_bytes(
            data, callbacks_off, _u64((pe.image_base + pe.size_of_image) & ((1 << 64) - 1))
        )
        self.assert_code("PE_TLS_BAD", parse_tls, parse_pe(beyond))

    def test_delay_imports_valid_and_malformed(self) -> None:
        data = build_pe(delay_imports=[("user32.dll", ["MessageBoxA"])])
        pe = parse_pe(data)
        self.assertEqual(parse_imports(pe), [])
        imports, warnings = parse_delay_imports(pe)
        self.assertEqual(warnings, [])
        self.assertEqual(len(imports), 1)
        self.assertEqual(imports[0].dll, "user32.dll")
        self.assertEqual(imports[0].name, "MessageBoxA")
        self.assertTrue(imports[0].delay)
        self.assertTrue(pe.has_rva(imports[0].iat_rva, 8))

        desc_off = pe.rva_to_offset(pe.dir(13).rva, 32)
        legacy = patch_bytes(data, desc_off, _u32(0))  # grAttrs bit 0 cleared
        self.assertEqual(parse_delay_imports(parse_pe(legacy)), ([], ["DELAY_IMPORT_UNPARSED"]))
        short_dir = patch_bytes(data, DD + 13 * 8 + 4, _u32(16))
        self.assertEqual(parse_delay_imports(parse_pe(short_dir)), ([], ["DELAY_IMPORT_UNPARSED"]))


class PeLimitTests(unittest.TestCase):
    def assert_code(self, code: str, fn, *args, **kwargs) -> PcmodError:
        with self.assertRaises(PcmodError) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def test_import_limit(self) -> None:
        names = [f"F{i}" for i in range(16385)]
        sections = _big_sections(0x200000, 0x210000)
        data = build_pe(
            sections=sections,
            size_of_image=0x220000,
            imports=[("k.dll", names)],
        )
        pe = parse_pe(data)
        self.assert_code("PE_IMPORT_LIMIT", parse_imports, pe)

    def test_reloc_limit(self) -> None:
        count = 1_000_002
        raw_len = 8 + 2 * count + 8
        sections = _big_sections(0x200000, 0x210000, rdata_data=b"\x00" * raw_len)
        data = build_pe(sections=sections, size_of_image=0x220000)
        pe = parse_pe(data)
        rdata = pe.sections[1]
        self.assertEqual(rdata.name, ".rdata")
        self.assertGreater(rdata.raw_size, 2_000_008)
        block = struct.pack("<II", 0x2000, 8 + 2 * count) + b"\x00\xA0" * count
        self.assertLessEqual(len(block), rdata.raw_size)
        patched = patch_bytes(data, rdata.raw_offset, block)
        patched = patch_bytes(
            patched, DD + 5 * 8, struct.pack("<II", 0x2000, 8 + 2 * count)
        )
        self.assert_code("PE_RELOC_LIMIT", parse_relocs, parse_pe(patched))

    def test_tls_callback_limit(self) -> None:
        callbacks = [0x1000] * (MAX_TLS_CALLBACKS + 1)
        sections = _big_sections(0x4000, 0x6000)
        data = build_pe(
            sections=sections,
            size_of_image=0x8000,
            tls_callbacks=callbacks,
        )
        self.assert_code("PE_TLS_LIMIT", parse_tls, parse_pe(data))


if __name__ == "__main__":
    unittest.main()
