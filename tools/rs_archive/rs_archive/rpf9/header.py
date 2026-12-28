"""RPF9 0x40-byte header parse/emit with bounds checks.

Values follow report 04 §2.1 (measured on PS5 01.002.001; 01.003.001 is
assumed the same until gate I0 measures the user's own archive).
Reserved bytes 0x30..0x3F are preserved verbatim.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from ..errors import FormatError

HEADER_SIZE = 0x40
MAGIC = b"9FPR"  # 39 46 50 52 on disk
PLATFORM_PS5 = "p"
PS5_TOC_CIPHER = 7
MAX_COLUMNS = 64
MAX_TRAILER_COLUMNS = 32

_FIXED = struct.Struct("<4sIIIQIIHHHHIBBBB16s")
assert _FIXED.size == HEADER_SIZE


@dataclass(frozen=True)
class RpfHeader:
    s0: int              # end of all TOC bytes (absolute file offset)
    s1: int              # end of primary TOC / start of Dense (absolute)
    trailing: int        # trailing block length
    archive_id: int
    generation: int      # raw 32-bit word at +0x18 (platform letter at +0x19)
    section_b: int       # section-B size; rootHint = value + 0x10
    column_count: int
    trailer_count: int
    entry_count: int
    archive_class: int
    index_width: int     # 1, 2 or 4 bytes
    flags: int
    toc_cipher: int
    pad: int
    reserved: bytes      # 0x30..0x3F, preserved byte-identical
    raw: bytes = b""     # original 0x40 header bytes

    @property
    def platform(self) -> str:
        ch = chr((self.generation >> 8) & 0xFF)
        return ch if ch.isprintable() else "?"

    @property
    def root_hint(self) -> int:
        return (self.section_b + 0x10) & 0xFFFFFFFF

    def to_dict(self) -> dict:
        return {
            "s0": self.s0,
            "s1": self.s1,
            "trailing": self.trailing,
            "archive_id": f"0x{self.archive_id:016x}",
            "generation": f"0x{self.generation:08x}",
            "platform": self.platform,
            "section_b": f"0x{self.section_b:x}",
            "root_hint": f"0x{self.root_hint:x}",
            "column_count": self.column_count,
            "trailer_count": self.trailer_count,
            "entry_count": self.entry_count,
            "archive_class": f"0x{self.archive_class:08x}",
            "index_width": self.index_width,
            "flags": f"0x{self.flags:02x}",
            "toc_cipher": self.toc_cipher,
            "reserved_hex": self.reserved.hex(),
        }


def parse_header(data: bytes, *, check_regions: bool = True) -> RpfHeader:
    if len(data) < HEADER_SIZE:
        raise FormatError("RPF9 header shorter than 0x40 bytes")
    (
        magic,
        s0,
        s1,
        trailing,
        archive_id,
        generation,
        section_b,
        column_count,
        trailer_count,
        entry_count,
        pad,
        archive_class,
        index_width,
        flags,
        toc_cipher,
        pad2,
        reserved,
    ) = _FIXED.unpack_from(data, 0)
    if magic != MAGIC:
        raise FormatError(f"bad RPF9 magic {magic!r}")
    if index_width not in (1, 2, 4):
        raise FormatError(f"unsupported RPF9 index_width {index_width}")
    if column_count > MAX_COLUMNS:
        raise FormatError(f"column_count {column_count} exceeds cap {MAX_COLUMNS}")
    if trailer_count > MAX_TRAILER_COLUMNS:
        raise FormatError(f"trailer_count {trailer_count} exceeds cap {MAX_TRAILER_COLUMNS}")
    if s1 < HEADER_SIZE or s0 < s1:
        raise FormatError(f"bad TOC bounds s0={s0:#x} s1={s1:#x}")
    if check_regions and s0 > len(data):
        raise FormatError(f"s0 {s0:#x} is past the file end {len(data):#x}")
    header = RpfHeader(
        s0=s0,
        s1=s1,
        trailing=trailing,
        archive_id=archive_id,
        generation=generation,
        section_b=section_b,
        column_count=column_count,
        trailer_count=trailer_count,
        entry_count=entry_count,
        archive_class=archive_class,
        index_width=index_width,
        flags=flags,
        toc_cipher=toc_cipher,
        pad=pad2,
        reserved=reserved,
        raw=bytes(data[:HEADER_SIZE]),
    )
    return header


def emit_header(header: RpfHeader) -> bytes:
    """Re-emit the 0x40 header verbatim when raw is available, else build it."""
    base = bytearray(_FIXED.pack(
        MAGIC,
        header.s0,
        header.s1,
        header.trailing,
        header.archive_id,
        header.generation,
        header.section_b,
        header.column_count,
        header.trailer_count,
        header.entry_count,
        0,
        header.archive_class,
        header.index_width,
        header.flags,
        header.toc_cipher,
        0,
        header.reserved,
    ))
    if len(header.raw) == HEADER_SIZE:
        # Raw header wins so untouched archives round-trip byte-identical.
        return bytes(header.raw)
    return bytes(base)


def build_header(
    *,
    s0: int,
    s1: int,
    archive_id: int,
    entry_count: int,
    column_count: int,
    section_b: int = 0x100,
    trailing: int = 0,
    archive_class: int = 0x01020304,
    index_width: int = 2,
    flags: int = 0x0F,
    toc_cipher: int = PS5_TOC_CIPHER,
    platform: str = PLATFORM_PS5,
    reserved: bytes = b"\x00" * 16,
) -> bytes:
    """Build a synthetic header. Used by the test fixture only."""
    if len(platform) != 1:
        raise ValueError("platform must be one character")
    if len(reserved) != 16:
        raise ValueError("reserved must be 16 bytes")
    # +0x18 generation word with platform letter at +0x19 (report 04 table).
    gen_bytes = bytes((0x00, ord(platform), 0x7A, 0x00))
    generation = struct.unpack("<I", gen_bytes)[0]
    raw = _FIXED.pack(
        MAGIC,
        s0,
        s1,
        trailing,
        archive_id,
        generation,
        section_b,
        column_count,
        0,
        entry_count,
        0,
        archive_class,
        index_width,
        flags,
        toc_cipher,
        0,
        reserved,
    )
    return bytes(raw)
