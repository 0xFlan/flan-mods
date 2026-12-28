"""Bounded PS5 SELF/ELF parser and plaintext SELF -> ELF skeleton.

Layout facts used here come from the local read-only references
``console-payloads/fwdump/src/self.h`` / ``self.c`` and kstuff-ng
``src/uelf/fself.c`` (PAID location and XO header rule). This module has
NOT been validated against a real GTA VI eboot: gate I0 supplies that file
later. Only plaintext, uncompressed SELFs can be unwrapped. Encrypted or
compressed entries are refused, never guessed.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Optional, Sequence

from ..errors import (
    SelfExtractRefused,
    SelfFormatError,
    SelfUnsupportedError,
)

SELF_MAGIC_PS5 = 0xEEF51454
SELF_MAGIC_PS4 = 0x1D3D154F
ELF_MAGIC = b"\x7fELF"

SELF_HEADER_SIZE = 32
SELF_ENTRY_SIZE = 32
ELF_HEADER_SIZE = 64
ELF_PHDR_SIZE = 56
MAX_SELF_ENTRIES = 512
MAX_ELF_PHDRS = 512
PT_LOAD = 1
PT_DYNAMIC = 2
PT_SCE_VERSION = 0x6FFFFF01

# Header format: magic, version, mode, endian, attrs, word8/key_type,
# header_size, meta_size, file_size, num_entries, flags, padding (4 bytes).
# The trailing 4-byte pad makes the header 32 bytes, matching the 32-byte
# step used by kstuff's FSELF header parser (header + 32 + 32*n_entries).
_SELF_HDR = struct.Struct("<IBBBB I HH Q HH I")
_SELF_ENTRY = struct.Struct("<QQQQ")
_ELF_HDR = struct.Struct("<16sHHIQQQIHHHHHH")
_ELF_PHDR = struct.Struct("<IIQQQQQQ")
assert _SELF_HDR.size == SELF_HEADER_SIZE
assert _SELF_ENTRY.size == SELF_ENTRY_SIZE
assert _ELF_HDR.size == ELF_HEADER_SIZE
assert _ELF_PHDR.size == ELF_PHDR_SIZE


def align16(value: int) -> int:
    return (value + 15) & ~15


def is_xo_eligible_word(word8: int) -> bool:
    """kstuff fself_p3_deny_xo header rule (word at SELF header +8)."""
    return ((word8 >> 8) & 0xF) + ((word8 >> 20) & 0xF00) in (0x101, 0x102)


@dataclass(frozen=True)
class SelfHeader:
    magic: int
    version: int
    mode: int
    endian: int
    attrs: int
    word8: int
    header_size: int
    meta_size: int
    file_size: int
    num_entries: int
    flags: int
    pad: int
    raw: bytes

    def to_dict(self) -> dict:
        return {
            "magic": f"0x{self.magic:08x}",
            "version": self.version,
            "mode": self.mode,
            "endian": self.endian,
            "attrs": self.attrs,
            "word8": f"0x{self.word8:08x}",
            "xo_eligible_word": is_xo_eligible_word(self.word8),
            "header_size": self.header_size,
            "meta_size": self.meta_size,
            "file_size": self.file_size,
            "num_entries": self.num_entries,
            "flags": self.flags,
        }


@dataclass(frozen=True)
class SelfEntry:
    index: int
    props: int
    offset: int
    enc_size: int
    dec_size: int
    is_ordered: bool
    is_encrypted: bool
    is_signed: bool
    is_compressed: bool
    has_blocks: bool
    segment_index: int

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "props": f"0x{self.props:016x}",
            "offset": self.offset,
            "enc_size": self.enc_size,
            "dec_size": self.dec_size,
            "is_ordered": self.is_ordered,
            "is_encrypted": self.is_encrypted,
            "is_signed": self.is_signed,
            "is_compressed": self.is_compressed,
            "has_blocks": self.has_blocks,
            "segment_index": self.segment_index,
        }


@dataclass(frozen=True)
class ElfPhdr:
    index: int
    p_type: int
    p_flags: int
    p_offset: int
    p_vaddr: int
    p_paddr: int
    p_filesz: int
    p_memsz: int
    p_align: int

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "p_type": f"0x{self.p_type:x}",
            "p_flags": self.p_flags,
            "p_offset": self.p_offset,
            "p_vaddr": f"0x{self.p_vaddr:x}",
            "p_paddr": f"0x{self.p_paddr:x}",
            "p_filesz": self.p_filesz,
            "p_memsz": self.p_memsz,
            "p_align": self.p_align,
        }


@dataclass(frozen=True)
class Elf64Info:
    e_type: int
    e_machine: int
    e_entry: int
    e_phoff: int
    e_shoff: int
    e_phnum: int
    e_phentsize: int
    e_shnum: int
    phdrs: tuple[ElfPhdr, ...]
    raw: bytes

    def vaddr_to_offset(self, vaddr: int) -> Optional[int]:
        """Map a virtual address to a file offset through PT_LOAD segments."""
        for ph in self.phdrs:
            if ph.p_type != PT_LOAD or ph.p_filesz == 0:
                continue
            if ph.p_vaddr <= vaddr < ph.p_vaddr + ph.p_filesz:
                return ph.p_offset + (vaddr - ph.p_vaddr)
        return None

    def offset_to_vaddr(self, offset: int) -> Optional[int]:
        for ph in self.phdrs:
            if ph.p_type != PT_LOAD or ph.p_filesz == 0:
                continue
            if ph.p_offset <= offset < ph.p_offset + ph.p_filesz:
                return ph.p_vaddr + (offset - ph.p_offset)
        return None

    def to_dict(self) -> dict:
        return {
            "e_type": self.e_type,
            "e_machine": self.e_machine,
            "e_entry": f"0x{self.e_entry:x}",
            "e_phoff": self.e_phoff,
            "e_phnum": self.e_phnum,
            "e_phentsize": self.e_phentsize,
            "phdrs": [p.to_dict() for p in self.phdrs],
        }


def parse_elf64(data: bytes) -> Elf64Info:
    """Parse an ELF64 little-endian header and program headers with bounds checks."""
    if len(data) < ELF_HEADER_SIZE:
        raise SelfFormatError("ELF header shorter than 64 bytes")
    ident = data[:16]
    if ident[:4] != ELF_MAGIC:
        raise SelfFormatError("not an ELF file")
    if ident[4] != 2:
        raise SelfFormatError("only ELF64 is supported")
    if ident[5] != 1:
        raise SelfFormatError("only little-endian ELF is supported")
    (
        _ident,
        e_type,
        e_machine,
        _e_version,
        e_entry,
        e_phoff,
        e_shoff,
        _e_flags,
        e_ehsize,
        e_phentsize,
        e_phnum,
        _e_shentsize,
        e_shnum,
        _e_shstrndx,
    ) = _ELF_HDR.unpack_from(data, 0)
    if e_phentsize != ELF_PHDR_SIZE:
        raise SelfFormatError(f"unexpected ELF phentsize {e_phentsize}")
    if e_phnum > MAX_ELF_PHDRS:
        raise SelfFormatError(f"ELF phnum {e_phnum} exceeds cap {MAX_ELF_PHDRS}")
    ph_end = e_phoff + e_phentsize * e_phnum
    if e_phoff < ELF_HEADER_SIZE or ph_end > len(data):
        raise SelfFormatError("ELF program header table is out of bounds")
    phdrs = []
    for i in range(e_phnum):
        (
            p_type,
            p_flags,
            p_offset,
            p_vaddr,
            p_paddr,
            p_filesz,
            p_memsz,
            p_align,
        ) = _ELF_PHDR.unpack_from(data, e_phoff + i * e_phentsize)
        if p_filesz and p_offset + p_filesz > len(data):
            raise SelfFormatError(f"ELF segment {i} file range out of bounds")
        phdrs.append(
            ElfPhdr(i, p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align)
        )
    return Elf64Info(
        e_type=e_type,
        e_machine=e_machine,
        e_entry=e_entry,
        e_phoff=e_phoff,
        e_shoff=e_shoff,
        e_phnum=e_phnum,
        e_phentsize=e_phentsize,
        e_shnum=e_shnum,
        phdrs=tuple(phdrs),
        raw=data[:ELF_HEADER_SIZE],
    )


@dataclass(frozen=True)
class SelfImage:
    header: SelfHeader
    entries: tuple[SelfEntry, ...]
    elf_offset: int
    elf: Elf64Info
    paid_offset: Optional[int]
    paid: Optional[int]
    xo_eligible: bool
    data_size: int
    _source: bytes = field(default=b"", repr=False, compare=False)

    @property
    def plaintext(self) -> bool:
        return not any(e.is_encrypted or e.is_compressed for e in self.entries)

    def to_elf(self) -> bytes:
        """Rebuild a plaintext ELF from the SELF segments (sections are not copied).

        Encrypted or compressed entries, or a PT_LOAD segment without a SELF
        entry, cause a refusal. Sections are not reconstructed; gaps are zero.
        """
        if not self.plaintext:
            raise SelfExtractRefused("SELF has encrypted/compressed entries; plaintext unwrap refused")
        data = self._source
        phdrs = self.elf.phdrs
        out_size = max(ELF_HEADER_SIZE, self.elf.e_phoff + ELF_PHDR_SIZE * len(phdrs))
        for ph in phdrs:
            if ph.p_filesz:
                out_size = max(out_size, ph.p_offset + ph.p_filesz)
        if out_size > 1 << 31:
            raise SelfExtractRefused("unwrapped ELF would exceed 2 GiB cap")
        out = bytearray(out_size)
        out[:ELF_HEADER_SIZE] = self.elf.raw
        ph_off = self.elf.e_phoff
        entries_by_index = {e.segment_index: e for e in self.entries if e.has_blocks}
        for ph in phdrs:
            _ELF_PHDR.pack_into(
                out,
                ph_off + ph.index * ELF_PHDR_SIZE,
                ph.p_type,
                ph.p_flags,
                ph.p_offset,
                ph.p_vaddr,
                ph.p_paddr,
                ph.p_filesz,
                ph.p_memsz,
                ph.p_align,
            )
            if ph.p_filesz == 0:
                continue
            if ph.p_type == PT_SCE_VERSION:
                src = self.header.file_size
                if src + ph.p_filesz > len(data):
                    raise SelfExtractRefused("SELF version segment is out of bounds")
            else:
                ent = entries_by_index.get(ph.index)
                if ent is None:
                    raise SelfExtractRefused(
                        f"no SELF entry with has_blocks for program header {ph.index}"
                    )
                if ent.is_encrypted or ent.is_compressed:
                    raise SelfExtractRefused("SELF segment entry is encrypted/compressed")
                if ent.enc_size < ph.p_filesz or ent.dec_size < ph.p_filesz:
                    raise SelfExtractRefused("SELF entry size is smaller than the ELF segment")
                src = ent.offset
                if src + ph.p_filesz > len(data):
                    raise SelfExtractRefused(f"SELF entry for segment {ph.index} is out of bounds")
            out[ph.p_offset : ph.p_offset + ph.p_filesz] = data[src : src + ph.p_filesz]
        return bytes(out)

    def to_dict(self) -> dict:
        return {
            "format": "SELF",
            "header": self.header.to_dict(),
            "entries": [e.to_dict() for e in self.entries],
            "plaintext": self.plaintext,
            "elf_offset": self.elf_offset,
            "elf_phnum": self.elf.e_phnum,
            "paid_offset": self.paid_offset,
            "paid": f"0x{self.paid:016x}" if self.paid is not None else None,
            "xo_eligible": self.xo_eligible,
        }


def _parse_self(data: bytes) -> SelfImage:
    if len(data) < SELF_HEADER_SIZE:
        raise SelfFormatError("SELF header shorter than 32 bytes")
    (
        magic,
        version,
        mode,
        endian,
        attrs,
        word8,
        header_size,
        meta_size,
        file_size,
        num_entries,
        flags,
        pad,
    ) = _SELF_HDR.unpack_from(data, 0)
    if magic == SELF_MAGIC_PS4:
        raise SelfUnsupportedError("PS4 SELF is not supported")
    if magic != SELF_MAGIC_PS5:
        raise SelfFormatError(f"bad SELF magic 0x{magic:08x}")
    if file_size < SELF_HEADER_SIZE or file_size > len(data):
        raise SelfFormatError("SELF file_size is out of bounds")
    if header_size < SELF_HEADER_SIZE or header_size > 0x1000:
        raise SelfFormatError(f"SELF header_size {header_size} is not supported")
    if num_entries > MAX_SELF_ENTRIES:
        raise SelfFormatError(f"SELF num_entries {num_entries} exceeds cap {MAX_SELF_ENTRIES}")
    entries_end = SELF_HEADER_SIZE + SELF_ENTRY_SIZE * num_entries
    if entries_end > file_size:
        raise SelfFormatError("SELF entries run past file_size")
    raw_header = data[:SELF_HEADER_SIZE]
    header = SelfHeader(
        magic, version, mode, endian, attrs, word8, header_size, meta_size,
        file_size, num_entries, flags, pad, raw_header,
    )
    entries = []
    for i in range(num_entries):
        props, offset, enc_size, dec_size = _SELF_ENTRY.unpack_from(
            data, SELF_HEADER_SIZE + i * SELF_ENTRY_SIZE
        )
        if offset + enc_size > file_size:
            raise SelfFormatError(f"SELF entry {i} is out of bounds")
        entries.append(
            SelfEntry(
                index=i,
                props=props,
                offset=offset,
                enc_size=enc_size,
                dec_size=dec_size,
                is_ordered=bool(props & (1 << 0)),
                is_encrypted=bool(props & (1 << 1)),
                is_signed=bool(props & (1 << 2)),
                is_compressed=bool(props & (1 << 3)),
                has_blocks=bool(props & (1 << 11)),
                segment_index=(props >> 24) & 0xFFFF,
            )
        )
    elf_offset = entries_end
    if elf_offset + ELF_HEADER_SIZE > file_size:
        raise SelfFormatError("embedded ELF header is out of bounds")
    if data[elf_offset : elf_offset + 4] != ELF_MAGIC:
        raise SelfFormatError("embedded ELF magic missing")
    # Embedded ELF segments are read from SELF entries; build a view over the
    # whole SELF file for header/phdr parsing while keeping segment bounds valid.
    elf = _parse_embedded_elf(data, elf_offset, file_size)
    phnum = elf.e_phnum
    paid_offset = align16(elf_offset + ELF_HEADER_SIZE + ELF_PHDR_SIZE * phnum)
    paid = None
    if paid_offset + 8 <= file_size:
        paid = struct.unpack_from("<Q", data, paid_offset)[0]
    image = SelfImage(
        header=header,
        entries=tuple(entries),
        elf_offset=elf_offset,
        elf=elf,
        paid_offset=paid_offset,
        paid=paid,
        xo_eligible=is_xo_eligible_word(word8),
        data_size=len(data),
        _source=data,
    )
    return image


def _parse_embedded_elf(data: bytes, elf_offset: int, file_size: int) -> Elf64Info:
    """Parse the embedded ELF header/phdrs; segment file ranges are checked later
    against SELF entries, not against the SELF file offset directly."""
    view = data[elf_offset:file_size]
    if len(view) < ELF_HEADER_SIZE:
        raise SelfFormatError("embedded ELF header is out of bounds")
    ident = view[:16]
    if ident[:4] != ELF_MAGIC:
        raise SelfFormatError("embedded ELF magic missing")
    if ident[4] != 2 or ident[5] != 1:
        raise SelfFormatError("embedded ELF is not ELF64 little-endian")
    (
        _ident, e_type, e_machine, _e_version, e_entry, e_phoff, e_shoff,
        _e_flags, e_ehsize, e_phentsize, e_phnum, _e_shentsize, e_shnum,
        _e_shstrndx,
    ) = _ELF_HDR.unpack_from(view, 0)
    if e_phentsize != ELF_PHDR_SIZE:
        raise SelfFormatError(f"unexpected embedded ELF phentsize {e_phentsize}")
    if e_phnum > MAX_ELF_PHDRS:
        raise SelfFormatError(f"embedded ELF phnum {e_phnum} exceeds cap {MAX_ELF_PHDRS}")
    ph_end = e_phoff + e_phentsize * e_phnum
    if e_phoff < ELF_HEADER_SIZE or ph_end > len(view):
        raise SelfFormatError("embedded ELF program headers are out of bounds")
    phdrs = []
    for i in range(e_phnum):
        vals = _ELF_PHDR.unpack_from(view, e_phoff + i * e_phentsize)
        ph = ElfPhdr(i, *vals)
        if ph.p_filesz > (1 << 31):
            raise SelfFormatError(f"embedded ELF segment {i} is too large")
        phdrs.append(ph)
    return Elf64Info(
        e_type, e_machine, e_entry, e_phoff, e_shoff, e_phnum, e_phentsize,
        e_shnum, tuple(phdrs), view[:ELF_HEADER_SIZE],
    )


def parse_self(data: bytes) -> SelfImage:
    """Parse a PS5 SELF with strict bounds. Does not decrypt anything."""
    return _parse_self(bytes(data))


@dataclass(frozen=True)
class EbootImage:
    source_kind: str
    sha256: str
    self_image: Optional[SelfImage]
    elf_info: Optional[Elf64Info]
    elf_bytes: Optional[bytes]
    plaintext: bool
    paid: Optional[int]
    xo_eligible: Optional[bool]

    def to_dict(self) -> dict:
        out = {
            "format": "SELF" if self.source_kind == "self" else "ELF",
            "source_kind": self.source_kind,
            "sha256": self.sha256,
            "plaintext": self.plaintext,
            "paid": f"0x{self.paid:016x}" if self.paid is not None else None,
            "xo_eligible": self.xo_eligible,
        }
        if self.self_image is not None:
            out.update(self.self_image.to_dict())
        elif self.elf_info is not None:
            out["elf"] = self.elf_info.to_dict()
        return out


def load_eboot(data: bytes) -> EbootImage:
    """Classify and parse a PS5 eboot (SELF or plain ELF). No decryption."""
    data = bytes(data)
    if len(data) < 4:
        raise SelfFormatError("input shorter than 4 bytes")
    sha = hashlib.sha256(data).hexdigest()
    if data[:4] == ELF_MAGIC:
        elf = parse_elf64(data)
        return EbootImage("elf", sha, None, elf, data, True, None, None)
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic == SELF_MAGIC_PS4:
        raise SelfUnsupportedError("PS4 SELF is not supported")
    if magic != SELF_MAGIC_PS5:
        raise SelfFormatError("input is neither ELF nor PS5 SELF")
    image = parse_self(data)
    plain = image.plaintext
    elf_bytes = None
    elf_info = None
    if plain:
        # Fill the Elf64Info from the unwrapped ELF so segment offsets are the
        # real output file offsets.
        try:
            elf_bytes = image.to_elf()
            elf_info = parse_elf64(elf_bytes)
        except SelfExtractRefused:
            elf_bytes = None
            elf_info = None
        except SelfFormatError:
            elf_bytes = None
            elf_info = None
    return EbootImage(
        "self",
        sha,
        image,
        elf_info,
        elf_bytes,
        plain and elf_bytes is not None,
        image.paid,
        image.xo_eligible,
    )


def require_plaintext_elf(eboot: EbootImage) -> Elf64Info:
    if not eboot.plaintext or eboot.elf_info is None:
        raise SelfExtractRefused(
            "plaintext ELF could not be extracted from the SELF; stop (no decrypt in this skeleton)"
        )
    return eboot.elf_info
