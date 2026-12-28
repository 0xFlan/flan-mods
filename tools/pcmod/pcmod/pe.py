"""Strict PE32+ (x86-64) header, section and data-directory parser.

Implements the ``rs-pcmod/1`` contract (docs/contracts/RS-PCMOD.md). This module
parses only headers, sections and the data-directory table. Imports, exports,
relocations and TLS live in ``pe_tables.py``. Nothing here executes input.
"""

from __future__ import annotations

import struct
from bisect import bisect_right
from dataclasses import dataclass, field

from .errors import PcmodError
from .limits import MAX_IMAGE_SIZE, MAX_PE_FILE_BYTES, MAX_SECTIONS_PER_IMAGE

# COFF / PE constants used by the header parser.
_MACHINE_AMD64 = 0x8664
_PE32_PLUS_MAGIC = 0x20B
_COFF_HEADER_SIZE = 20
_OPT_HEADER_MIN = 112
_DATA_DIR_COUNT = 16
_SECTION_HEADER_SIZE = 40
_IMAGE_FILE_DLL = 0x2000
_IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002


def _u16(data: bytes, offset: int, code: str, what: str) -> int:
    if offset < 0 or offset + 2 > len(data):
        raise PcmodError(code, f"{what} is outside the file")
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int, code: str, what: str) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise PcmodError(code, f"{what} is outside the file")
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data: bytes, offset: int, code: str, what: str) -> int:
    if offset < 0 or offset + 8 > len(data):
        raise PcmodError(code, f"{what} is outside the file")
    return struct.unpack_from("<Q", data, offset)[0]


@dataclass(frozen=True)
class DataDir:
    """One optional-header data-directory entry (RVA and size)."""

    rva: int = 0
    size: int = 0


@dataclass(frozen=True)
class PeSection:
    """One PE section header."""

    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    characteristics: int

    @property
    def span(self) -> int:
        """Bytes covered by the section's virtual span (at least one byte)."""
        return max(self.virtual_size, self.raw_size, 1)

    @property
    def end(self) -> int:
        return self.virtual_address + self.span


@dataclass
class PeImage:
    """A parsed PE32+ x86-64 image.

    ``data`` is the full original file. Offsets returned by ``rva_to_offset``
    index into it. Use ``read_rva`` for bounds-checked reads of section data.
    """

    data: bytes
    machine: int
    characteristics: int
    image_base: int
    size_of_image: int
    size_of_headers: int
    entry_rva: int
    section_alignment: int
    file_alignment: int
    subsystem: int
    dll_characteristics: int
    data_dirs: list[DataDir] = field(default_factory=list)
    sections: list[PeSection] = field(default_factory=list)
    _sorted_sections: list[PeSection] = field(init=False, repr=False, compare=False, default_factory=list)
    _section_starts: list[int] = field(init=False, repr=False, compare=False, default_factory=list)

    def __post_init__(self) -> None:
        # Sections are checked for virtual overlap by parse_pe, so a sorted
        # index gives O(log n) RVA lookups instead of a linear scan per read.
        ordered = sorted(self.sections, key=lambda section: section.virtual_address)
        self._sorted_sections = ordered
        self._section_starts = [section.virtual_address for section in ordered]

    def _containing_section(self, rva: int) -> PeSection | None:
        index = bisect_right(self._section_starts, rva) - 1
        if index < 0:
            return None
        section = self._sorted_sections[index]
        if rva < section.end:
            return section
        return None

    @property
    def is_dll(self) -> bool:
        return bool(self.characteristics & _IMAGE_FILE_DLL)

    @property
    def is_executable_image(self) -> bool:
        return bool(self.characteristics & _IMAGE_FILE_EXECUTABLE_IMAGE)

    def dir(self, index: int) -> DataDir:
        """Return data directory ``index``, or an empty entry when absent."""
        if 0 <= index < len(self.data_dirs):
            return self.data_dirs[index]
        return DataDir()

    def section_for(self, rva: int) -> PeSection | None:
        """Return the section whose virtual span contains ``rva``."""
        if not isinstance(rva, int) or rva < 0:
            return None
        return self._containing_section(rva)

    def has_rva(self, rva: int, size: int = 1) -> bool:
        """True when [rva, rva+size) is inside the image virtual space.

        The range must be inside the headers or inside one section's virtual
        span. Zero-size probes are accepted at any offset up to image size.
        """
        if not isinstance(rva, int) or not isinstance(size, int):
            return False
        if rva < 0 or size < 0:
            return False
        end = rva + size
        if end > self.size_of_image:
            return False
        if size == 0:
            return True
        if rva < self.size_of_headers and end <= self.size_of_headers:
            return True
        section = self._containing_section(rva)
        return section is not None and end <= section.end

    def rva_to_offset(self, rva: int, size: int = 1) -> int:
        """Translate an RVA range to a file offset in the original PE file.

        Headers are mapped one-to-one for ``rva < SizeOfHeaders``. Section
        data must lie inside the section's raw bytes; zero-filled tail bytes
        are not readable from the file and raise ``PE_SECTION_BOUNDS``.
        """
        if not isinstance(rva, int) or not isinstance(size, int):
            raise PcmodError("PE_SECTION_BOUNDS", "RVA translation needs integers")
        if rva < 0 or size < 0:
            raise PcmodError("PE_SECTION_BOUNDS", "negative RVA or size")
        end = rva + size
        if rva < self.size_of_headers and end <= self.size_of_headers and end <= len(self.data):
            return rva
        section = self._containing_section(rva)
        if section is not None and section.raw_size:
            delta = rva - section.virtual_address
            if delta + size <= section.raw_size:
                offset = section.raw_offset + delta
                if offset + size <= len(self.data):
                    return offset
        raise PcmodError(
            "PE_SECTION_BOUNDS",
            f"RVA range 0x{rva:x}+0x{size:x} is not backed by file data",
        )

    def read_rva(self, rva: int, size: int) -> bytes:
        """Read ``size`` bytes at ``rva`` from section or header file data."""
        offset = self.rva_to_offset(rva, size)
        return self.data[offset : offset + size]


def _align_ok(value: int, minimum: int, maximum: int) -> bool:
    return value >= minimum and value <= maximum and (value & (value - 1)) == 0


def _decode_section_name(raw: bytes) -> str:
    name = raw.split(b"\0", 1)[0]
    return name.decode("utf-8", "replace")


def parse_pe(data: bytes, *, file_size_limit: int | None = None) -> PeImage:
    """Parse and validate a PE32+ x86-64 image.

    Raises ``PcmodError`` with a stable code from the contract on any invalid
    or unsupported input. No data is executed and no output is written.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise PcmodError("PE_TRUNCATED", "input is not a byte buffer")
    raw = bytes(data)
    limit = MAX_PE_FILE_BYTES if file_size_limit is None else min(file_size_limit, MAX_PE_FILE_BYTES)
    if limit < 0:
        raise PcmodError("PE_TOO_LARGE", "negative file size limit")
    size = len(raw)
    if size > limit:
        raise PcmodError("PE_TOO_LARGE", f"file is {size} bytes, limit is {limit}")
    if size < 64:
        raise PcmodError("PE_DOS", "file is too small for a DOS header")
    if raw[0:2] != b"MZ":
        raise PcmodError("PE_DOS", "missing MZ signature")
    nt_offset = struct.unpack_from("<I", raw, 0x3C)[0]
    if nt_offset < 0x40 or nt_offset + 24 > size:
        raise PcmodError("PE_DOS", "e_lfanew is outside the file")
    if raw[nt_offset : nt_offset + 4] != b"PE\0\0":
        raise PcmodError("PE_NT", "missing PE signature")
    coff = nt_offset + 4
    if coff + _COFF_HEADER_SIZE > size:
        raise PcmodError("PE_TRUNCATED", "COFF header is truncated")

    machine = struct.unpack_from("<H", raw, coff)[0]
    if machine != _MACHINE_AMD64:
        raise PcmodError("PE_MACHINE", f"machine 0x{machine:04x} is not x86-64")
    section_count = struct.unpack_from("<H", raw, coff + 2)[0]
    size_of_optional_header = struct.unpack_from("<H", raw, coff + 16)[0]
    characteristics = struct.unpack_from("<H", raw, coff + 18)[0]
    if section_count < 1 or section_count > MAX_SECTIONS_PER_IMAGE:
        raise PcmodError(
            "PE_SECTION_LIMIT",
            f"section count {section_count} is outside 1..{MAX_SECTIONS_PER_IMAGE}",
        )

    opt = coff + _COFF_HEADER_SIZE
    if size_of_optional_header < _OPT_HEADER_MIN:
        raise PcmodError("PE_OPTIONAL", "optional header is too small")
    if opt + _OPT_HEADER_MIN > size or opt + size_of_optional_header > size:
        raise PcmodError("PE_OPTIONAL", "optional header is outside the file")
    magic = struct.unpack_from("<H", raw, opt)[0]
    if magic != _PE32_PLUS_MAGIC:
        raise PcmodError("PE_OPTIONAL", f"optional header magic 0x{magic:04x} is not PE32+")

    entry_rva = struct.unpack_from("<I", raw, opt + 16)[0]
    image_base = struct.unpack_from("<Q", raw, opt + 24)[0]
    section_alignment = struct.unpack_from("<I", raw, opt + 32)[0]
    file_alignment = struct.unpack_from("<I", raw, opt + 36)[0]
    size_of_image = struct.unpack_from("<I", raw, opt + 56)[0]
    size_of_headers = struct.unpack_from("<I", raw, opt + 60)[0]
    subsystem = struct.unpack_from("<H", raw, opt + 68)[0]
    dll_characteristics = struct.unpack_from("<H", raw, opt + 70)[0]
    number_of_rva = struct.unpack_from("<I", raw, opt + 108)[0]

    if not _align_ok(file_alignment, 0x200, 0x10000):
        raise PcmodError("PE_OPTIONAL", f"bad FileAlignment 0x{file_alignment:x}")
    if not _align_ok(section_alignment, 0x1000, 0x10000000) or section_alignment < file_alignment:
        raise PcmodError("PE_OPTIONAL", f"bad SectionAlignment 0x{section_alignment:x}")
    if number_of_rva > _DATA_DIR_COUNT:
        raise PcmodError("PE_OPTIONAL", f"NumberOfRvaAndSizes {number_of_rva} exceeds 16")
    if _OPT_HEADER_MIN + 8 * number_of_rva > size_of_optional_header:
        raise PcmodError("PE_OPTIONAL", "data directories exceed SizeOfOptionalHeader")
    if opt + _OPT_HEADER_MIN + 8 * number_of_rva > size:
        raise PcmodError("PE_OPTIONAL", "data directories are outside the file")
    if size_of_image < 1 or size_of_image > MAX_IMAGE_SIZE:
        raise PcmodError("PE_IMAGE_TOO_LARGE", f"SizeOfImage {size_of_image} is out of range")
    if entry_rva >= size_of_image:
        raise PcmodError("PE_ENTRY", f"entry RVA 0x{entry_rva:x} is outside the image")
    if size_of_headers > size_of_image:
        raise PcmodError("PE_OPTIONAL", "SizeOfHeaders exceeds SizeOfImage")
    if size_of_headers > size:
        raise PcmodError("PE_OPTIONAL", "SizeOfHeaders exceeds the file size")

    data_dirs: list[DataDir] = []
    for index in range(_DATA_DIR_COUNT):
        if index < number_of_rva:
            rva, dir_size = struct.unpack_from("<II", raw, opt + _OPT_HEADER_MIN + 8 * index)
            data_dirs.append(DataDir(rva=rva, size=dir_size))
        else:
            data_dirs.append(DataDir())

    section_table = opt + size_of_optional_header
    if section_table + section_count * _SECTION_HEADER_SIZE > size:
        raise PcmodError("PE_SECTION_BOUNDS", "section table is outside the file")

    sections: list[PeSection] = []
    raw_ranges: list[tuple[int, int, int]] = []
    for index in range(section_count):
        at = section_table + index * _SECTION_HEADER_SIZE
        name = _decode_section_name(raw[at : at + 8])
        virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from("<IIII", raw, at + 8)
        section_characteristics = struct.unpack_from("<I", raw, at + 36)[0]
        span = max(virtual_size, raw_size)
        virtual_end = virtual_address + span
        if virtual_address >= size_of_image:
            raise PcmodError(
                "PE_SECTION_BOUNDS",
                f"section {name!r} starts at 0x{virtual_address:x} outside the image",
            )
        if virtual_address < size_of_headers:
            raise PcmodError(
                "PE_SECTION_BOUNDS",
                f"section {name!r} starts at 0x{virtual_address:x} inside the PE headers",
            )
        if span == 0:
            virtual_end = virtual_address + 1
        if virtual_end > size_of_image:
            raise PcmodError(
                "PE_SECTION_BOUNDS",
                f"section {name!r} ends at 0x{virtual_end:x} past SizeOfImage 0x{size_of_image:x}",
            )
        if raw_size:
            if raw_offset + raw_size > size:
                raise PcmodError(
                    "PE_SECTION_BOUNDS",
                    f"section {name!r} raw data is outside the file",
                )
            raw_ranges.append((raw_offset, raw_offset + raw_size, index))
        sections.append(
            PeSection(
                name=name,
                virtual_address=virtual_address,
                virtual_size=virtual_size,
                raw_offset=raw_offset,
                raw_size=raw_size,
                characteristics=section_characteristics,
            )
        )

    raw_ranges.sort()
    for previous, current in zip(raw_ranges, raw_ranges[1:]):
        if current[0] < previous[1]:
            raise PcmodError("PE_SECTION_OVERLAP", "sections have overlapping raw data")

    virtual_sections = sorted(sections, key=lambda section: section.virtual_address)
    for previous, current in zip(virtual_sections, virtual_sections[1:]):
        if current.virtual_address < previous.end:
            raise PcmodError("PE_SECTION_OVERLAP", "sections have overlapping virtual ranges")

    return PeImage(
        data=raw,
        machine=machine,
        characteristics=characteristics,
        image_base=image_base,
        size_of_image=size_of_image,
        size_of_headers=size_of_headers,
        entry_rva=entry_rva,
        section_alignment=section_alignment,
        file_alignment=file_alignment,
        subsystem=subsystem,
        dll_characteristics=dll_characteristics,
        data_dirs=data_dirs,
        sections=sections,
    )
