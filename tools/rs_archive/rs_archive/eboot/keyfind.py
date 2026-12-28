"""Key-shape scan skeleton (no decryption, no key material in output).

Facts used (all from report 04 §3.2, verified there on other PS5 builds):
- key records: u32 low half 0x02000000, blob pointer, len 0x10F4, found via
  R_X86_64_RELATIVE relocations in DT_RELA;
- white-box block: 16 consecutive 256-byte bijective permutations;
- root IV: ``vmovups xmm0, [rip+iv]`` (C5 F8 10 05) shortly before
  ``mov dword [rip+x], 0x10000005`` (C7 05 .... 05 00 00 10).

This module only reports offsets and shapes. It never prints or returns
key/IV bytes. Results are hypotheses for gate I0, not proof: run it on the
user's own 01.003.001 eboot only after the read-only I0 copy is approved.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Optional

from ..errors import KeyScanRefused, SelfFormatError
from .self2elf import (
    ELF_MAGIC,
    PT_DYNAMIC,
    PT_LOAD,
    Elf64Info,
    parse_elf64,
)

DT_NULL = 0
DT_RELA = 7
DT_RELASZ = 8
DT_RELAENT = 9
R_X86_64_RELATIVE = 8

KEY_RECORD_LOW32 = 0x02000000
KEY_BLOB_LEN = 0x10F4
KEY_RECORD_SIZE = 24
ROOT_KEY_ID_PS5 = 0x10000005
WHITEBOX_CHUNK = 256
WHITEBOX_BLOCK = 16 * WHITEBOX_CHUNK  # 0x1000
WHITEBOX_ENCRYPT_DELTA = 0xA000


@dataclass(frozen=True)
class KeyRecordCandidate:
    record_file_offset: int
    key_id: int
    blob_file_offset: Optional[int]
    blob_len: int
    resolved_from: str  # "relocation-addend" | "relocation-slot" | "contiguous"

    def to_dict(self) -> dict:
        return {
            "record_file_offset": self.record_file_offset,
            "key_id": f"0x{self.key_id:08x}",
            "blob_file_offset": self.blob_file_offset,
            "blob_len": self.blob_len,
            "resolved_from": self.resolved_from,
        }


@dataclass(frozen=True)
class WhiteBoxCandidate:
    block_file_offset: int
    encrypt_block_file_offset: Optional[int]

    def to_dict(self) -> dict:
        return {
            "block_file_offset": self.block_file_offset,
            "encrypt_block_file_offset": self.encrypt_block_file_offset,
        }


@dataclass(frozen=True)
class RootIvCandidate:
    insn_file_offset: int
    iv_file_offset: Optional[int]
    key_id_hint: int

    def to_dict(self) -> dict:
        return {
            "insn_file_offset": self.insn_file_offset,
            "iv_file_offset": self.iv_file_offset,
            "key_id_hint": f"0x{self.key_id_hint:08x}",
        }


@dataclass(frozen=True)
class KeyScanResult:
    elf_sha256: str
    relocations_checked: int
    key_records: tuple[KeyRecordCandidate, ...]
    whitebox: tuple[WhiteBoxCandidate, ...]
    root_iv: tuple[RootIvCandidate, ...]
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "elf_sha256": self.elf_sha256,
            "relocations_checked": self.relocations_checked,
            "key_record_candidates": [c.to_dict() for c in self.key_records],
            "whitebox_candidates": [c.to_dict() for c in self.whitebox],
            "root_iv_candidates": [c.to_dict() for c in self.root_iv],
            "notes": list(self.notes),
            "key_material_printed": False,
        }


def _dynamic_info(elf: Elf64Info, data: bytes) -> tuple[int, int, int]:
    """Return (rela_vaddr, rela_size, rela_ent) from PT_DYNAMIC."""
    for ph in elf.phdrs:
        if ph.p_type != PT_DYNAMIC:
            continue
        if ph.p_offset + ph.p_filesz > len(data):
            raise KeyScanRefused("PT_DYNAMIC is out of bounds")
        pos = ph.p_offset
        end = ph.p_offset + ph.p_filesz
        rela_va = rela_sz = 0
        rela_ent = 24
        while pos + 16 <= end:
            tag, val = struct.unpack_from("<QQ", data, pos)
            pos += 16
            if tag == DT_NULL:
                break
            if tag == DT_RELA:
                rela_va = val
            elif tag == DT_RELASZ:
                rela_sz = val
            elif tag == DT_RELAENT and val:
                rela_ent = val
        if rela_va == 0 or rela_sz == 0:
            return 0, 0, rela_ent
        # DT_RELA normally points into a PT_LOAD segment.
        if elf.vaddr_to_offset(rela_va) is None:
            raise KeyScanRefused("DT_RELA address does not map through PT_LOAD")
        return rela_va, rela_sz, rela_ent
    return 0, 0, 24


def _read_record(elf: Elf64Info, data: bytes, off: int, resolved_from: str):
    if off < 0 or off + KEY_RECORD_SIZE > len(data):
        return None
    rec_id, blob_ptr, blob_len = struct.unpack_from("<QQQ", data, off)
    if (rec_id & 0xFFFFFFFF) != KEY_RECORD_LOW32:
        return None
    if blob_len != KEY_BLOB_LEN:
        return None
    key_id = (rec_id >> 32) & 0xFFFFFFFF
    blob_off = elf.vaddr_to_offset(blob_ptr) if blob_ptr else None
    if blob_off is not None and blob_off + blob_len > len(data):
        blob_off = None
    return KeyRecordCandidate(off, key_id, blob_off, blob_len, resolved_from)


def _relocations(elf: Elf64Info, data: bytes):
    """Yield (target_file_offset, addend_value) for R_X86_64_RELATIVE entries."""
    rela_va, rela_sz, rela_ent = _dynamic_info(elf, data)
    if rela_va == 0 or rela_sz == 0:
        return
    if rela_ent != 24 or rela_sz % 24 != 0:
        raise KeyScanRefused(f"unsupported DT_RELAENT {rela_ent} or DT_RELASZ {rela_sz}")
    # Cap loops to keep a corrupt file from hanging the tool.
    if rela_sz > 64 * 1024 * 1024:
        raise KeyScanRefused("DT_RELA larger than 64 MiB cap")
    rela_off = elf.vaddr_to_offset(rela_va)
    if rela_off is None or rela_off + rela_sz > len(data):
        raise KeyScanRefused("DT_RELA table is out of bounds")
    for i in range(rela_sz // 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, rela_off + i * 24)
        if (r_info & 0xFFFFFFFF) != R_X86_64_RELATIVE:
            continue
        target = elf.vaddr_to_offset(r_offset)
        if target is None:
            continue
        yield target, r_addend & 0xFFFFFFFFFFFFFFFF


def find_key_records(elf: Elf64Info, data: bytes):
    """Find key-record candidates via RELATIVE relocations; no key bytes read."""
    seen: dict[int, KeyRecordCandidate] = {}
    checked = 0

    def add(cand, source):
        nonlocal seen
        if cand is None:
            return
        # Prefer a candidate that resolved its blob pointer.
        old = seen.get(cand.record_file_offset)
        if old is None or (old.blob_file_offset is None and cand.blob_file_offset is not None):
            seen[cand.record_file_offset] = KeyRecordCandidate(
                cand.record_file_offset, cand.key_id, cand.blob_file_offset, cand.blob_len, source
            )

    for target_off, addend in _relocations(elf, data):
        checked += 1
        # 1) Relocation target slot; on-disk pointer value may be moved by another reloc.
        cand = _read_record(elf, data, target_off, "relocation-slot")
        if cand is not None:
            add(cand, "relocation-slot")
            for delta in (-KEY_RECORD_SIZE, KEY_RECORD_SIZE):
                add(_read_record(elf, data, cand.record_file_offset + delta, "contiguous"), "contiguous")
        # 2) Addend points to a key record (ViceViewerVI shape).
        if addend:
            add_off = elf.vaddr_to_offset(addend)
            if add_off is not None:
                cand = _read_record(elf, data, add_off, "relocation-addend")
                if cand is not None:
                    add(cand, "relocation-addend")
                    # Walk neighbouring consecutive records.
                    for delta in (-KEY_RECORD_SIZE, KEY_RECORD_SIZE):
                        add(
                            _read_record(elf, data, cand.record_file_offset + delta, "contiguous"),
                            "contiguous",
                        )
    return checked, _filter_consecutive(sorted(seen.values(), key=lambda c: c.record_file_offset))


def _filter_consecutive(records):
    """Keep only records that sit next to at least one other shape record."""
    offsets = {c.record_file_offset for c in records}
    return tuple(
        c for c in records
        if (c.record_file_offset - KEY_RECORD_SIZE in offsets)
        or (c.record_file_offset + KEY_RECORD_SIZE in offsets)
    )


def _is_bijection(chunk: bytes) -> bool:
    return len(chunk) == WHITEBOX_CHUNK and len(set(chunk)) == WHITEBOX_CHUNK


def _is_whitebox_block(data: bytes, off: int) -> bool:
    if off < 0 or off + WHITEBOX_BLOCK > len(data):
        return False
    for i in range(16):
        if not _is_bijection(data[off + i * WHITEBOX_CHUNK : off + (i + 1) * WHITEBOX_CHUNK]):
            return False
    return True


def find_whitebox_candidates(elf: Elf64Info, data: bytes, scan_limit: int = 64 * 1024 * 1024):
    """Heuristic shape scan for the 4096-byte white-box table block."""
    found: dict[int, WhiteBoxCandidate] = {}
    budget = scan_limit
    for ph in elf.phdrs:
        if ph.p_type != PT_LOAD or ph.p_filesz < WHITEBOX_BLOCK:
            continue
        start = ph.p_offset
        end = min(ph.p_offset + ph.p_filesz, len(data))
        # Align candidates to 256 bytes; the real table is expected aligned.
        pos = (start + 255) & ~255
        while pos + WHITEBOX_BLOCK <= end and budget > 0:
            window = data[pos : pos + WHITEBOX_BLOCK]
            if _is_bijection(window[:WHITEBOX_CHUNK]) and _is_whitebox_block(data, pos):
                enc = None
                plus = pos + WHITEBOX_ENCRYPT_DELTA
                minus = pos - WHITEBOX_ENCRYPT_DELTA
                if minus >= 0 and _is_whitebox_block(data, minus):
                    enc = minus
                elif plus + WHITEBOX_BLOCK <= len(data) and _is_whitebox_block(data, plus):
                    enc = plus
                found.setdefault(pos, WhiteBoxCandidate(pos, enc))
                # Skip the found block; the encrypt-direction block may be nearby.
                pos += WHITEBOX_BLOCK
                budget -= WHITEBOX_BLOCK
                continue
            pos += WHITEBOX_CHUNK
            budget -= WHITEBOX_CHUNK
    return tuple(sorted(found.values(), key=lambda c: c.block_file_offset))


def find_root_iv_candidates(elf: Elf64Info, data: bytes):
    """Heuristic code-pattern scan for the root IV load + root key id store."""
    pat_load = b"\xC5\xF8\x10\x05"  # vmovups xmm0, [rip+disp32]
    pat_store = b"\xC7\x05"          # mov dword [rip+disp32], imm32
    found: dict[int, RootIvCandidate] = {}
    for ph in elf.phdrs:
        if ph.p_type != PT_LOAD or ph.p_filesz == 0:
            continue
        start = ph.p_offset
        end = min(ph.p_offset + ph.p_filesz, len(data))
        pos = start
        while True:
            idx = data.find(pat_load, pos, end)
            if idx < 0:
                break
            pos = idx + 1
            limit = min(end - 10, idx + 64)
            p = idx + 8
            key_id = 0
            while p <= limit:
                s = data.find(pat_store, p, limit + 3)
                if s < 0 or s > limit:
                    break
                imm = struct.unpack_from("<I", data, s + 6)[0]
                if imm == ROOT_KEY_ID_PS5:
                    key_id = imm
                    break
                p = s + 3
            if key_id:
                iv_off = None
                if idx + 8 <= end:
                    disp = struct.unpack_from("<i", data, idx + 4)[0]
                    target_va = elf.offset_to_vaddr(idx)
                    if target_va is not None:
                        iv_va = target_va + 8 + disp
                        iv_off = elf.vaddr_to_offset(iv_va)
                        if iv_off is not None and iv_off + 16 > len(data):
                            iv_off = None
                found[idx] = RootIvCandidate(idx, iv_off, key_id)
    return tuple(sorted(found.values(), key=lambda c: c.insn_file_offset))


def scan_key_shapes(data: bytes) -> KeyScanResult:
    """Scan a parsed ELF64 for key-material *shapes* only.

    A SELF input is refused: unwrap plaintext SELF first (self2elf.load_eboot).
    No key, IV, or blob bytes are read into the result.
    """
    data = bytes(data)
    if len(data) < 4 or data[:4] != ELF_MAGIC:
        raise KeyScanRefused("key scan needs a parsed ELF64 byte stream (unwrap plaintext SELF first)")
    try:
        elf = parse_elf64(data)
    except SelfFormatError as exc:
        raise KeyScanRefused(f"ELF parse failed: {exc}") from exc
    import hashlib

    checked, records = find_key_records(elf, data)
    whitebox = find_whitebox_candidates(elf, data)
    root_iv = find_root_iv_candidates(elf, data)
    notes = []
    if checked == 0:
        notes.append("no R_X86_64_RELATIVE relocations found; key table unresolved (skeleton)")
    if not records:
        notes.append("no key-record shape found (0x02000000 / 0x10F4); needs real I0 file")
    if not whitebox:
        notes.append("no white-box table shape found in scanned segments")
    return KeyScanResult(
        elf_sha256=hashlib.sha256(data).hexdigest(),
        relocations_checked=checked,
        key_records=records,
        whitebox=whitebox,
        root_iv=root_iv,
        notes=tuple(notes),
    )
