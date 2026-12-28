"""Synthetic TEST-ONLY builders for self/keyfind tests (no game data)."""

from __future__ import annotations

import hashlib
import struct

SELF_MAGIC = 0xEEF51454
SELF_MAGIC_PS4 = 0x1D3D154F
BASE_VA = 0x400000

_ELF_HDR = struct.Struct("<16sHHIQQQIHHHHHH")
_PHDR = struct.Struct("<IIQQQQQQ")
_SELF_HDR = struct.Struct("<IBBBB I HH Q HH I")
_SELF_ENTRY = struct.Struct("<QQQQ")


def build_elf(filesz: int = 0x4000) -> bytes:
    """Plain ELF64 with one PT_LOAD and one PT_DYNAMIC (no relocations)."""
    total = max(filesz, 0x100)
    buf = bytearray(total)
    dyn_off = 0x80
    # DT_NULL only
    struct.pack_into("<QQ", buf, dyn_off, 0, 0)
    phnum = 2
    e_ident = b"\x7fELF" + bytes((2, 1, 1, 0)) + b"\x00" * 8
    _ELF_HDR.pack_into(
        buf, 0, e_ident, 2, 62, 1, 0, 64, 0, 0, 64, 56, phnum, 0, 0, 0
    )
    _PHDR.pack_into(buf, 64, 1, 7, 0, BASE_VA, BASE_VA, total, total, 0x1000)
    _PHDR.pack_into(buf, 64 + 56, 2, 6, dyn_off, BASE_VA + dyn_off, BASE_VA + dyn_off, 16, 16, 8)
    return bytes(buf)


def build_self(
    segment: bytes = b"SEGMENT-DATA-1234",
    *,
    encrypted: bool = False,
    compressed: bool = False,
    magic: int = SELF_MAGIC,
    word8: int = 0x10000100,
    paid: int = 0x0123456789ABCDEF,
) -> bytes:
    """Synthetic plaintext SELF wrapping a one-segment ELF64.

    Layout: SELF header(32) + 1 entry(32) = 0x40 embedded ELF; phdr at
    +0x40..+0x78; PAID at align16(0xB8)=0xC0; segment data at 0x40+0x100.
    """
    elf_off = 0x40
    seg_off_in_elf = 0x100
    seg_off = elf_off + seg_off_in_elf
    total = seg_off + len(segment)
    buf = bytearray(total)
    e_ident = b"\x7fELF" + bytes((2, 1, 1, 0)) + b"\x00" * 8
    _ELF_HDR.pack_into(
        buf, elf_off, e_ident, 2, 62, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0
    )
    _PHDR.pack_into(
        buf, elf_off + 64, 1, 5, seg_off_in_elf, BASE_VA, BASE_VA,
        len(segment), len(segment), 0x1000,
    )
    paid_off = (elf_off + 64 + 56 + 15) & ~15
    struct.pack_into("<Q", buf, paid_off, paid)
    buf[seg_off : seg_off + len(segment)] = segment
    props = (1 << 11)  # has_blocks, segment_index=0, plaintext
    if encrypted:
        props |= 1 << 1
    if compressed:
        props |= 1 << 3
    _SELF_HDR.pack_into(
        buf, 0, magic, 0, 1, 1, 0, word8, 0x20, 0x50, total, 1, 0, 0
    )
    _SELF_ENTRY.pack_into(buf, 0x20, props, seg_off, len(segment), len(segment))
    return bytes(buf)


def build_key_shape_elf():
    """Synthetic ELF with RELATIVE relocations, key records, white-box
    permutation blocks and a root-IV instruction pattern.

    Returns (elf_bytes, meta_dict). All blob bytes are fake markers.
    """
    buf = bytearray(0x100)  # headers live in [0, 0xB0)

    def append(blob: bytes, align: int = 16) -> int:
        while len(buf) % align:
            buf.append(0)
        off = len(buf)
        buf.extend(blob)
        return off

    def va(off: int) -> int:
        return BASE_VA + off

    fake_blob_marker = b"TEST-ONLY-FAKE-BLOB-\x00" * 300
    blob = fake_blob_marker[:0x10F4]
    blob_off = append(blob, 16)

    key_ids = [0x11111111, 0x22222222, 0x33333333]
    rec_off = len(buf)
    while rec_off % 16:
        buf.append(0)
        rec_off = len(buf)
    rec_off = append(b"", 16)
    for kid in key_ids:
        rec = struct.pack("<QQQ", (kid << 32) | 0x02000000, va(blob_off), 0x10F4)
        buf.extend(rec)
        rec_off_end = len(buf)

    # Relocation target slots (8 bytes each, zero on disk).
    slots_off = append(b"\x00" * (8 * len(key_ids)), 16)
    rela_entries = []
    for i, _kid in enumerate(key_ids):
        r_offset = va(slots_off + i * 8)
        r_info = 8  # R_X86_64_RELATIVE
        r_addend = va(rec_off + i * 24)
        rela_entries.append(struct.pack("<QQq", r_offset, r_info, r_addend))
    rela_blob = b"".join(rela_entries)
    rela_off = append(rela_blob, 16)

    # Two white-box-shaped blocks 0xA000 apart.
    def bijective_block(seed: int) -> bytes:
        out = bytearray()
        for chunk in range(16):
            perm = bytes((j * 7 + chunk * 13 + seed) & 0xFF for j in range(256))
            assert len(set(perm)) == 256
            out.extend(perm)
        return bytes(out)

    block_off = append(bijective_block(0), 0x1000)
    if block_off % 256:
        raise AssertionError("fixture block must be 256-aligned")
    target_enc_off = block_off + 0xA000
    if len(buf) < target_enc_off:
        buf.extend(b"\x00" * (target_enc_off - len(buf)))
    buf.extend(bijective_block(1))
    while len(buf) % 16:
        buf.append(0)

    # Root-IV pattern: vmovups xmm0,[rip+iv] then mov dword [rip+x], 0x10000005.
    iv_off = append(b"\x11" * 16, 16)
    pat_off = len(buf)
    disp = va(iv_off) - (va(pat_off) + 8)
    buf.extend(b"\xC5\xF8\x10\x05" + struct.pack("<i", disp))
    buf.extend(b"\x90" * 8)
    buf.extend(b"\xC7\x05" + b"\x00" * 4 + struct.pack("<I", 0x10000005))
    while len(buf) % 16:
        buf.append(0)

    # Dynamic table last; PT_DYNAMIC points to it.
    dyn = struct.pack("<QQQQQQQQ", 7, va(rela_off), 8, len(rela_blob), 9, 24, 0, 0)
    dyn_off = append(dyn, 16)

    total = len(buf)
    e_ident = b"\x7fELF" + bytes((2, 1, 1, 0)) + b"\x00" * 8
    _ELF_HDR.pack_into(
        buf, 0, e_ident, 2, 62, 1, 0, 64, 0, 0, 64, 56, 2, 0, 0, 0
    )
    _PHDR.pack_into(buf, 64, 1, 7, 0, BASE_VA, BASE_VA, total, total, 0x1000)
    _PHDR.pack_into(buf, 64 + 56, 2, 6, dyn_off, va(dyn_off), va(dyn_off), len(dyn), len(dyn), 8)
    meta = {
        "key_ids": key_ids,
        "record_offsets": [rec_off + i * 24 for i in range(len(key_ids))],
        "blob_offset": blob_off,
        "relocations": len(key_ids),
        "block_offset": block_off,
        "encrypt_block_offset": target_enc_off,
        "iv_insn_offset": pat_off,
        "iv_offset": iv_off,
        "fake_marker": b"TEST-ONLY-FAKE-BLOB",
    }
    return bytes(buf), meta


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()
