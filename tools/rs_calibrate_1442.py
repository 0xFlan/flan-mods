#!/usr/bin/env python3.11
"""Offline PS5 14.42 calibration scanner and registry tool.

MIT licensed.  Standard library only.  The tool reads *private* 14.42 ELFs
outside the repo, emits derived facts/audit/registry JSON, and never writes
ELF bytes into its outputs.  No registry may be generated from inherited 14.40
values, placeholder values, ambiguous matches, or skydoy's 14.22 ELF hashes.

Commands:
  scan --kind webkit|libkernel --elf <private ELF> --out <facts.json>
       [--resolutions <json>]
  emit-registry --webkit-facts F --kernel-facts F --out <registry.json>
       [--audit-out <audit.json>]
  verify-registry --registry R --facts F [--facts F ...] [--elf <private> ...]
       [--audit <audit.json>]
  diff-inherited --registry R --profile chains/fontranges-1442/entry-profile.js

Facts only.  No console contact, no console claim, and consoleVerified is always
computed false here (C0.1/console evidence is a separate gate).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from collections import OrderedDict
from pathlib import Path
from typing import Any

TOOL_NAME = "rs_calibrate_1442"
VERSION = "1.3.0"
EXIT_OK, EXIT_USAGE, EXIT_REJECT = 0, 2, 3

FACTS_SCHEMA = "rs-calibration-facts/1"
AUDIT_SCHEMA = "rs-calibration-audit/1"
REGISTRY_SCHEMA = "rs-calibration-registry/1"
DIFF_SCHEMA = "rs-calibration-diff-inherited/1"
SCAN_SUMMARY_SCHEMA = "rs-calibration-scan/1"
EMIT_SUMMARY_SCHEMA = "rs-calibration-emit/1"
VERIFY_SUMMARY_SCHEMA = "rs-calibration-verify/1"

FIRMWARE = "14.42"

# Known skydoy 14.22 ELF hashes.  These are the wrong generation and must never
# be accepted as 14.42 inputs, even if a fixture happens to share bytes.
REJECTED_1422_HASHES = {
    "webkit": "f38cb2da818f9ae7c07219d83cefe892f58ff8742191af429c0419ef3fd9b87f",
    "libkernel": "1cb0e2fe96e768b5de28c4906bbb19306acee4fec9d37b5c866c549b5553ffd4",
}

# Galberik entry-profile 14.40/14.42 inherited table.  Used only for reporting
# and diff; never used to fill a registry value.
INHERITED_OFFSETS = OrderedDict([
    ("wk_ret", 0x2BC4),
    ("wk_pop_rax_ret", 0x2BC3),
    ("wk_pop_rdi_ret", 0x26D19),
    ("wk_pop_rsi_ret", 0xDAA),
    ("wk_pop_rdx_ret", 0x90362),
    ("wk_pop_rcx_ret", 0x49797),
    ("wk_store_rax_ret", 0x413DA),
    ("wk_load_rax_rdi_ret", 0x5CC66),
    ("wk_pop_r14_ret", 0xDA9),
    ("wk_leave_ret", 0xEEEC),
    ("wk_ret_true", 0x4E9E0),
    ("wk_pivot", 0x2ACC47E),
    ("wk_errno_got", 0x336A3C0),
    ("lk_errno", 0xF890),
    ("lk_notify", 0x49A0),
    ("vtable_css_font_accessor", 0x3198DE8),
    ("vtable_trivial_font_accessor", 0x3198E28),
    ("add_rax_rcx_ret", 0x56884),
    ("push_rax_ret", 0x38E43),
    ("jmp_rcx", 0x376B0),
])

WEBKIT_GADGET_PATTERNS = OrderedDict([
    ("wk_ret", "c3"),
    ("wk_pop_rax_ret", "58c3"),
    ("wk_pop_rdi_ret", "5fc3"),
    ("wk_pop_rsi_ret", "5ec3"),
    ("wk_pop_rdx_ret", "5ac3"),
    ("wk_pop_rcx_ret", "59c3"),
    ("wk_store_rax_ret", "488907c3"),
    ("wk_load_rax_rdi_ret", "488b07c3"),
    ("wk_pop_r14_ret", "415ec3"),
    ("wk_leave_ret", "c9c3"),
    ("wk_ret_true", "b801000000c3"),
    ("add_rax_rcx_ret", "4801c8c3"),
    ("push_rax_ret", "50c3"),
    ("jmp_rcx", "ffe1"),
    ("wk_pivot", "4889fc4889f84883e805c3"),
])
WEBKIT_VTABLE_KEYS = ("vtable_css_font_accessor", "vtable_trivial_font_accessor")
WEBKIT_SPECIAL_KEYS = ("wk_errno_got",) + WEBKIT_VTABLE_KEYS
WEBKIT_REQUIRED_KEYS = tuple(
    key for key in INHERITED_OFFSETS if key not in ("lk_errno", "lk_notify")
)
KERNEL_REQUIRED_KEYS = ("lk_errno", "lk_notify")
REGISTRY_OFFSET_KEYS = tuple(INHERITED_OFFSETS)

# Extra scans: recorded as presence/RVAs only.  Never placed in the registry
# offset table and never used to claim a 6-argument call.
EXTRA_PATTERNS = OrderedDict([
    ("pop_r8_ret", "4158c3"),
    ("pop_r9_ret", "4159c3"),
    ("pop_rsp_ret", "5cc3"),
    ("syscall", "0f05"),
    ("syscall_ret", "0f05c3"),
    ("rt_sigreturn_candidate", "b80f0000000f05"),
    ("xchg_rsp_rax", "4894"),
])

# Confirmed from the 14.42 dump sysent table.  Numeric-only numbers keep their
# dump arity but must never receive a guessed syscall name.
CONFIRMED_SYSCALLS = OrderedDict([
    (5, ("open", 3)),
    (20, ("getpid", 0)),
    (24, ("getuid", 0)),
    (25, ("geteuid", 0)),
    (54, ("ioctl", 3)),
    (74, ("mprotect", 3)),
    (477, ("mmap", 6)),
    (480, ("ftruncate", 2)),
    (482, ("shm_open", 3)),
    (533, ("jitshm_create", 3)),
    (534, ("jitshm_alias", 2)),
    (585, ("is_in_sandbox", 0)),
    (687, ("pipe2", 2)),
])
NUMERIC_ONLY_SYSCALLS = OrderedDict([
    (73, 2),
    (133, 6),
    (203, 2),
    (563, 1),
    (588, 3),
])
REQUIRED_SYSCALL_NUMBERS = tuple(sorted(set(CONFIRMED_SYSCALLS) | set(NUMERIC_ONLY_SYSCALLS)))

INHERITED_NOTIFY_DELTA = -0xAEF0
TEXT_SECTION_FLAGS = "R-X"
MATCH_LIST_LIMIT = 64
MAX_SCAN_STRING_LEN = 256
BUILD_STRING_KEYS = ("14.42", "r231")

# Layout constants are not derivable from ELF bytes; carry them only with the
# inherited-pending-console label until C0.1/Bridge console rows verify them.
LAYOUT_14_42 = {
    "stringLen": 828,
    "chars": 828,
    "bucketSize": 104,
    "bucketCount": 8,
    "valueCharOffset": 68,
    "bucketStride": 104,
    "dataDelta": 20,
    "unicodeRangeMax": 0x10FFFF,
    "triggerChar": 0x30,
    "glyphValue": 2,
    "objects": {
        "sf": 0x004,
        "font": 0x17C,
        "glyphPage": 0x230,
        "accessor": 0x278,
        "ranges": 0x14C,
        "table": 0x31C,
        "hashTable": 0x1AC,
        "r2": 0x13C,
        "backend": 0x164,
        "backendFn": 0x174,
    },
    "notifySize": 0xC30,
    "inlineRequestOffset": 0x2A4,
    "inlineRequest": {
        "magicOffset": 0x10,
        "magic": 0xFFFFFFFF,
        "tagOffset": 0x2C,
        "tag": 1,
        "textOffset": 0x2D,
        "text": "POC, Hi my PS5!",
    },
}
BASE_CONVENTION = (
    "elf-rva-relative (image base as min PT_LOAD vaddr); Galberik profile is "
    "anchorB-relative (true base - 0x18000); do not mix conventions"
)
LAYOUT_PROVENANCE = "inherited-pending-console"

HAND_SET_BOOLEANS = ("ownCalibration", "consoleVerified", "derived")
HAND_SET_FLAGS = ("ready", "calibrated", "verified", "gates")
AUDIT_ALLOWED_RESOLUTIONS = {
    "unique-byte-pattern",
    "analyst-verified",
    "pointer-table-pair",
    "elf-relocation",
    "export-symbol",
    "delta-0xaef0-prologue",
    "unique-syscall-stub-pattern",
}


class CalibrationError(Exception):
    def __init__(self, code: str, message: str, exit_code: int = EXIT_REJECT):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.exit_code = exit_code


def fail(code: str, message: str, exit_code: int = EXIT_REJECT) -> None:
    raise CalibrationError(code, message, exit_code)


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def pretty_json(value: Any) -> str:
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hex_int(value: int) -> str:
    return f"0x{value:x}"


def signed_hex(value: int) -> str:
    return f"-0x{-value:x}" if value < 0 else f"0x{value:x}"


def parse_hex_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        if re.fullmatch(r"0x[0-9a-fA-F]+", text):
            try:
                return int(text, 16)
            except ValueError:
                return None
        if re.fullmatch(r"[0-9]+", text):
            try:
                return int(text, 10)
            except ValueError:
                return None
    return None


def is_hex_bytes(value: Any, *, min_len: int = 1) -> bool:
    return (
        isinstance(value, str)
        and len(value) >= min_len
        and len(value) % 2 == 0
        and re.fullmatch(r"[0-9a-f]+", value) is not None
    )


def reject_known_1422_hash(sha: str, kind: str | None = None) -> None:
    if sha in REJECTED_1422_HASHES.values():
        label = next((k for k, v in REJECTED_1422_HASHES.items() if v == sha), "unknown")
        fail(
            "REJECT_1422_HASH",
            f"refusing skydoy 14.22 {label} ELF hash {sha}; only true 14.42 ELFs may be calibrated",
        )


def flags_str(flags: int) -> str:
    return ("R" if flags & 4 else "-") + ("W" if flags & 2 else "-") + ("X" if flags & 1 else "-")


def segment_flags(*, exec_required: bool = False, write_required: bool = False) -> str:
    # Small helper used by tests/validation when only the flag shape matters.
    return ("R-X" if exec_required else "R--") if not write_required else "RW-"


# ---------------------------------------------------------------------------
# Minimal ELF64 parser (no pyelftools)
# ---------------------------------------------------------------------------

class ElfImage:
    def __init__(self, data: bytes):
        self.data = data
        self.size = len(data)
        self.sha256 = sha256_hex(data)
        self.loads: list[dict[str, Any]] = []
        self.phdrs: list[dict[str, Any]] = []
        self.sections: list[dict[str, Any]] = []
        self.symbols: list[dict[str, Any]] = []
        self.relocations: list[dict[str, Any]] = []
        self._parse()

    def _parse(self) -> None:
        data = self.data
        if len(data) < 64:
            fail("ELF_TRUNCATED", "ELF file is shorter than the 64-byte header")
        if data[:4] != b"\x7fELF":
            fail("ELF_BAD_MAGIC", "ELF magic is missing")
        if data[4] != 2:
            fail("ELF_NOT_64BIT", f"ELF class {data[4]} is not ELF64")
        if data[5] != 1:
            fail("ELF_BAD_ENDIAN", "ELF must be little-endian")
        if data[6] != 1:
            fail("ELF_BAD_VERSION", "ELF ident version must be 1")
        self.osabi = data[7]
        if self.osabi not in (0, 9):
            fail("ELF_BAD_OSABI", f"unsupported ELF OSABI {self.osabi}")
        (
            e_type,
            e_machine,
            e_version,
            e_entry,
            e_phoff,
            e_shoff,
            e_flags,
            e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        ) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
        if e_machine != 62:
            fail("ELF_BAD_MACHINE", f"ELF machine {e_machine} is not x86-64 (62)")
        if e_type not in (2, 3):
            fail("ELF_BAD_TYPE", f"ELF type {e_type} is not ET_EXEC/ET_DYN")
        if e_version != 1 or e_ehsize != 64:
            fail("ELF_BAD_HEADER", "bad ELF version or header size")
        if e_phentsize != 56 or e_phnum <= 0:
            fail("ELF_BAD_HEADER", "ELF program header table is missing or malformed")
        if e_phoff + e_phnum * 56 > self.size:
            fail("ELF_PHDR_OUT_OF_FILE", "program header table extends past end of file")
        if e_shoff or e_shnum:
            if e_shentsize != 64:
                fail("ELF_BAD_SECTIONS", "section header entry size is not 64")

        all_end = 0
        for index in range(e_phnum):
            (
                p_type,
                p_flags,
                p_offset,
                p_vaddr,
                p_paddr,
                p_filesz,
                p_memsz,
                p_align,
            ) = struct.unpack_from("<IIQQQQQQ", data, e_phoff + index * 56)
            if p_filesz and p_offset + p_filesz > self.size:
                fail(
                    "ELF_SEGMENT_OUT_OF_FILE",
                    f"program header {index} file range extends past end of file",
                )
            if p_filesz:
                all_end = max(all_end, p_offset + p_filesz)
            phdr = {
                "index": index,
                "p_type": p_type,
                "p_flags": p_flags,
                "p_offset": p_offset,
                "p_vaddr": p_vaddr,
                "p_paddr": p_paddr,
                "p_filesz": p_filesz,
                "p_memsz": p_memsz,
                "p_align": p_align,
            }
            self.phdrs.append(phdr)
            if p_type == 1 and p_filesz > 0:
                if p_memsz < p_filesz:
                    fail("ELF_LOAD_INVALID", f"PT_LOAD {index} has p_memsz < p_filesz")
                self.loads.append(phdr)
        if not self.loads:
            fail("ELF_LOAD_INVALID", "ELF has no file-backed PT_LOAD segment")
        if all_end != self.size:
            fail(
                "ELF_SIZE_MISMATCH",
                f"file size {self.size} != max(p_offset+p_filesz) {all_end}",
            )
        sorted_loads = sorted(self.loads, key=lambda item: item["p_offset"])
        for prev, cur in zip(sorted_loads, sorted_loads[1:]):
            if prev["p_offset"] + prev["p_filesz"] > cur["p_offset"]:
                fail("ELF_LOAD_OVERLAP", "PT_LOAD file ranges overlap")
        self.loads = sorted_loads
        self.image_base = min(item["p_vaddr"] for item in self.loads)
        self.header_facts = {
            "class": "ELF64",
            "data": "little",
            "osabi": self.osabi,
            "type": "ET_DYN" if e_type == 3 else "ET_EXEC",
            "machine": "x86-64",
            "entry": hex_int(e_entry),
            "phoff": e_phoff,
            "phnum": e_phnum,
            "shoff": e_shoff,
            "shnum": e_shnum,
        }
        self._parse_sections(e_shoff, e_shnum, e_shstrndx)
        self._parse_symbols()
        self._parse_relocations()

    def _parse_sections(self, e_shoff: int, e_shnum: int, e_shstrndx: int) -> None:
        if not e_shoff and not e_shnum:
            return
        if not e_shoff or not e_shnum:
            fail("ELF_BAD_SECTIONS", "partial section header table")
        if e_shoff + e_shnum * 64 > self.size:
            fail("ELF_BAD_SECTIONS", "section header table extends past end of file")
        raw_sections = [
            struct.unpack_from("<IIQQQQIIQQ", self.data, e_shoff + i * 64)
            for i in range(e_shnum)
        ]
        shstr = b""
        if e_shstrndx < e_shnum:
            off, size = raw_sections[e_shstrndx][4], raw_sections[e_shstrndx][5]
            if off + size > self.size:
                fail("ELF_BAD_SECTIONS", "section name table extends past end of file")
            shstr = self.data[off : off + size]
        for index, (name_off, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_align, sh_entsize) in enumerate(raw_sections):
            if sh_type != 8 and sh_size and sh_offset + sh_size > self.size:
                fail("ELF_BAD_SECTIONS", f"section {index} extends past end of file")
            name = _cstr(shstr, name_off) if shstr else ""
            self.sections.append(
                {
                    "index": index,
                    "name": name,
                    "type": sh_type,
                    "flags": sh_flags,
                    "addr": sh_addr,
                    "offset": sh_offset,
                    "size": sh_size,
                    "link": sh_link,
                    "info": sh_info,
                    "align": sh_align,
                    "entsize": sh_entsize,
                }
            )

    def _section_bytes(self, section: dict[str, Any]) -> bytes:
        return self.data[section["offset"] : section["offset"] + section["size"]]

    def _symbols_from_section(self, symtab: dict[str, Any]) -> list[dict[str, Any]]:
        if symtab["link"] >= len(self.sections):
            return []
        strtab = self.sections[symtab["link"]]
        strings = self._section_bytes(strtab)
        entsize = symtab["entsize"] or 24
        if entsize != 24:
            return []
        count = symtab["size"] // 24
        result = []
        for index in range(count):
            st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", self.data, symtab["offset"] + index * 24
            )
            name = _cstr(strings, st_name)
            if not name:
                continue
            result.append(
                {
                    "index": index,
                    "name": name,
                    "info": st_info,
                    "other": st_other,
                    "shndx": st_shndx,
                    "value": st_value,
                    "size": st_size,
                    "rva": self.vaddr_to_rva(st_value) if st_shndx != 0 else None,
                    "table": symtab["name"],
                }
            )
        return result

    def _parse_symbols(self) -> None:
        for section in self.sections:
            if section["type"] in (2, 11):
                self.symbols.extend(self._symbols_from_section(section))

    def _section_symbols_by_index(self, section_index: int) -> list[dict[str, Any] | None]:
        if section_index >= len(self.sections):
            return []
        symtab = self.sections[section_index]
        if symtab["type"] not in (2, 11) or symtab["link"] >= len(self.sections):
            return []
        strings = self._section_bytes(self.sections[symtab["link"]])
        entsize = symtab["entsize"] or 24
        if entsize != 24:
            return []
        count = symtab["size"] // 24
        result: list[dict[str, Any] | None] = [None] * count
        for index in range(count):
            st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", self.data, symtab["offset"] + index * 24
            )
            name = _cstr(strings, st_name)
            result[index] = {
                "index": index,
                "name": name,
                "info": st_info,
                "other": st_other,
                "shndx": st_shndx,
                "value": st_value,
                "size": st_size,
                "rva": self.vaddr_to_rva(st_value) if st_shndx != 0 else None,
                "table": symtab["name"],
            } if name else None
        return result

    def _parse_relocations(self) -> None:
        for section in self.sections:
            if section["type"] not in (4, 9):
                continue
            symbols = self._section_symbols_by_index(section["link"])
            entsize = section["entsize"] or (24 if section["type"] == 4 else 16)
            if entsize not in (16, 24):
                continue
            count = section["size"] // entsize
            for index in range(count):
                base = section["offset"] + index * entsize
                if section["type"] == 4:
                    r_offset, r_info, r_addend = struct.unpack_from("<QQq", self.data, base)
                else:
                    r_offset, r_info = struct.unpack_from("<QQ", self.data, base)
                    r_addend = 0
                sym_index = r_info >> 32
                rel_type = r_info & 0xFFFFFFFF
                sym = symbols[sym_index] if sym_index < len(symbols) else None
                offset_rva = r_offset - self.image_base if r_offset >= self.image_base else r_offset
                self.relocations.append(
                    {
                        "offset_rva": offset_rva,
                        "raw_offset": r_offset,
                        "type": rel_type,
                        "symbol": sym["name"] if sym else None,
                        "addend": r_addend,
                        "section": section["name"],
                    }
                )

    # --- address mapping -------------------------------------------------
    def segment_for_rva(self, rva: int) -> dict[str, Any] | None:
        for load in self.loads:
            start = load["p_vaddr"] - self.image_base
            if start <= rva < start + load["p_filesz"]:
                return load
        return None

    def segment_for_offset(self, offset: int) -> dict[str, Any] | None:
        for load in self.loads:
            if load["p_offset"] <= offset < load["p_offset"] + load["p_filesz"]:
                return load
        return None

    def rva_for_file_offset(self, offset: int) -> int | None:
        load = self.segment_for_offset(offset)
        if load is None:
            return None
        return (load["p_vaddr"] - self.image_base) + (offset - load["p_offset"])

    def file_offset_for_rva(self, rva: int) -> int | None:
        load = self.segment_for_rva(rva)
        if load is None:
            return None
        start = load["p_vaddr"] - self.image_base
        return load["p_offset"] + (rva - start)

    def vaddr_to_rva(self, vaddr: int) -> int | None:
        if vaddr == 0:
            return None
        rva = vaddr - self.image_base
        return rva if self.segment_for_rva(rva) is not None else None

    def pointer_to_rva(self, value: int) -> int | None:
        """Normalize a link-time pointer (vaddr or RVA form) to an ELF RVA."""
        if value == 0 or value >= 0x0000800000000000:
            return None
        for load in self.loads:
            if load["p_vaddr"] <= value < load["p_vaddr"] + load["p_filesz"]:
                return (load["p_vaddr"] - self.image_base) + (value - load["p_vaddr"])
        if self.segment_for_rva(value) is not None:
            return value
        return None

    def read_rva(self, rva: int, size: int) -> bytes | None:
        load = self.segment_for_rva(rva)
        if load is None or size < 0:
            return None
        start = load["p_vaddr"] - self.image_base
        rel = rva - start
        if rel + size > load["p_filesz"]:
            return None
        offset = load["p_offset"] + rel
        return self.data[offset : offset + size]

    def exec_loads(self) -> list[dict[str, Any]]:
        return [load for load in self.loads if load["p_flags"] & 1]

    def is_exec_rva(self, rva: int) -> bool:
        load = self.segment_for_rva(rva)
        return load is not None and bool(load["p_flags"] & 1)

    def is_writable_rva(self, rva: int) -> bool:
        load = self.segment_for_rva(rva)
        return load is not None and bool(load["p_flags"] & 2)

    def segment_name(self, rva: int) -> str | None:
        load = self.segment_for_rva(rva)
        return flags_str(load["p_flags"]) if load is not None else None

    def structure_facts(self) -> dict[str, Any]:
        return {
            "elf": self.header_facts,
            "size": self.size,
            "loads": [
                {
                    "index": load["index"],
                    "flags": flags_str(load["p_flags"]),
                    "offset": load["p_offset"],
                    "vaddr": hex_int(load["p_vaddr"]),
                    "filesz": load["p_filesz"],
                    "memsz": load["p_memsz"],
                }
                for load in self.loads
            ],
        }

    def scan_strings(self) -> list[str]:
        found: list[str] = []
        for match in re.finditer(rb"[\x20-\x7e]{8,256}", self.data):
            text = match.group(0).decode("ascii", errors="ignore")
            if any(key in text for key in BUILD_STRING_KEYS) and text not in found:
                found.append(text)
                if len(found) >= 16:
                    break
        return found


def _cstr(table: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(table):
        return ""
    end = table.find(b"\x00", offset)
    if end < 0:
        end = len(table)
    return table[offset:end].decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------

def scan_pattern(elf: ElfImage, pattern: bytes) -> tuple[int, list[int]]:
    matches: list[int] = []
    count = 0
    for load in elf.exec_loads():
        start = load["p_offset"]
        end = start + load["p_filesz"]
        pos = start
        while True:
            index = elf.data.find(pattern, pos, end)
            if index < 0:
                break
            count += 1
            if len(matches) < MATCH_LIST_LIMIT:
                rva = elf.rva_for_file_offset(index)
                if rva is not None:
                    matches.append(rva)
            pos = index + 1
    return count, matches


def load_resolutions(path: str | None) -> dict[str, dict[str, Any]]:
    if not path:
        return {}
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        fail("IO_ERROR", f"cannot read resolutions file {path}: {exc}", EXIT_USAGE)
    except ValueError as exc:
        fail("BAD_RESOLUTIONS", f"invalid JSON in resolutions file {path}: {exc}")
    if not isinstance(raw, dict):
        fail("BAD_RESOLUTIONS", "resolutions file must be a JSON object")
    result: dict[str, dict[str, Any]] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not isinstance(value, dict):
            fail("BAD_RESOLUTIONS", f"resolution for {key!r} must be an object")
        rva = parse_hex_int(value.get("rva"))
        if rva is None or rva <= 0:
            fail("BAD_RESOLUTIONS", f"resolution {key} lacks a positive rva")
        disassembly = value.get("disassembly")
        if not isinstance(disassembly, str) or not disassembly.strip():
            fail("BAD_RESOLUTIONS", f"resolution {key} lacks disassembly evidence")
        note = value.get("note", "")
        if not isinstance(note, str):
            fail("BAD_RESOLUTIONS", f"resolution {key}.note must be a string")
        entry = {"rva": hex_int(rva), "disassembly": disassembly.strip(), "note": note.strip()}
        if isinstance(value.get("symbol"), str):
            entry["symbol"] = value["symbol"]
        result[key] = entry
    return result


def _resolution_for(
    resolutions: dict[str, dict[str, Any]], key: str
) -> dict[str, Any] | None:
    entry = resolutions.get(key)
    if entry is None:
        return None
    rva = parse_hex_int(entry.get("rva"))
    if rva is None or rva <= 0:
        fail("INVALID_RESOLUTION", f"resolution for {key} has invalid rva")
    disassembly = entry.get("disassembly")
    if not isinstance(disassembly, str) or not disassembly.strip():
        fail("INVALID_RESOLUTION", f"resolution for {key} needs disassembly evidence")
    return {
        "rva": rva,
        "disassembly": disassembly.strip(),
        "note": str(entry.get("note", "")).strip(),
        "symbol": entry.get("symbol"),
    }


def _pattern_record(
    key: str, pattern: bytes, elf: ElfImage, resolutions: dict[str, dict[str, Any]]
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    count, matches = scan_pattern(elf, pattern)
    resolution = _resolution_for(resolutions, key)
    resolved_by: str | None = None
    chosen: int | None = None
    state = "missing"
    if resolution is not None:
        chosen_rva = resolution["rva"]
        if not elf.is_exec_rva(chosen_rva):
            fail("INVALID_RESOLUTION", f"resolution for {key} is not in an executable segment")
        actual = elf.read_rva(chosen_rva, len(pattern))
        if actual != pattern:
            fail(
                "RESOLUTION_BYTES_MISMATCH",
                f"resolution for {key} at {hex_int(chosen_rva)} has bytes "
                f"{actual.hex() if actual is not None else 'none'}, expected {pattern.hex()}",
            )
        if count == 0:
            fail("INVALID_RESOLUTION", f"pattern for {key} not present in executable segments")
        if count == 1 and matches and chosen_rva == matches[0]:
            chosen = chosen_rva
            resolved_by = "unique-byte-pattern"
            state = "ok"
        else:
            chosen = chosen_rva
            resolved_by = "analyst-verified"
            state = "ok"
    elif count == 1:
        chosen = matches[0]
        resolved_by = "unique-byte-pattern"
        state = "ok"
    elif count > 1:
        state = "ambiguous"
    record: dict[str, Any] = {
        "state": state,
        "rva": hex_int(chosen) if chosen is not None else None,
        "pattern": pattern.hex(),
        "matchCount": count,
        "matches": [hex_int(value) for value in matches],
        "matchesTruncated": count > len(matches),
        "bytes": None,
        "segment": None,
        "resolvedBy": resolved_by,
    }
    audit = None
    if chosen is not None:
        raw = elf.read_rva(chosen, len(pattern))
        if raw is None:
            fail("INVALID_RECORD", f"cannot read bytes at {key} rva")
        segment = elf.segment_name(chosen)
        record["bytes"] = raw.hex()
        record["segment"] = segment
        audit = {
            "rva": hex_int(chosen),
            "segment": segment,
            "bytes": raw.hex(),
            "matchCount": count,
            "resolution": resolved_by,
            "elfSha256": elf.sha256,
            "scannerVersion": VERSION,
        }
        if resolved_by == "analyst-verified" and resolution is not None:
            record["disassembly"] = resolution["disassembly"]
            record["note"] = resolution["note"]
            audit["disassembly"] = resolution["disassembly"]
            if resolution["note"]:
                audit["note"] = resolution["note"]
    else:
        record["reason"] = (
            "ambiguous-matches" if state == "ambiguous" else "pattern-not-found"
        )
    return record, audit


def _valid_table_entries(
    elf: ElfImage, rva: int, *, max_entries: int = 8
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for index in range(max_entries):
        cursor = rva + index * 8
        raw = elf.read_rva(cursor, 8)
        if raw is None:
            break
        value = struct.unpack("<Q", raw)[0]
        target = elf.pointer_to_rva(value)
        if target is None or not elf.is_exec_rva(target):
            break
        entries.append({"raw": value, "rva": target})
    return entries


def _vtable_record(
    rva: int | None,
    state: str,
    elf: ElfImage,
    resolution: dict[str, Any] | None,
    *,
    pair_rvas: list[int],
    match_count: int,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    record: dict[str, Any] = {
        "state": state,
        "rva": hex_int(rva) if rva is not None else None,
        "bytes": None,
        "segment": None,
        "resolvedBy": None,
        "matchCount": match_count,
        "matches": [hex_int(value) for value in pair_rvas],
        "tableEntries": [],
    }
    audit = None
    if rva is not None:
        raw = elf.read_rva(rva, 16)
        if raw is None:
            fail("INVALID_RECORD", "cannot read vtable bytes")
        entries = _valid_table_entries(elf, rva)
        if len(entries) < 2:
            fail("VTABLE_INVALID", f"vtable at {hex_int(rva)} lacks two executable pointers")
        record["bytes"] = raw.hex()
        record["segment"] = elf.segment_name(rva)
        record["tableEntries"] = [
            {"raw": hex_int(entry["raw"]), "rva": hex_int(entry["rva"])} for entry in entries
        ]
        resolved_by = (
            "analyst-verified" if resolution is not None else "pointer-table-pair"
        )
        record["resolvedBy"] = resolved_by
        audit = {
            "rva": hex_int(rva),
            "segment": record["segment"],
            "bytes": raw.hex(),
            "matchCount": match_count,
            "resolution": resolved_by,
            "elfSha256": elf.sha256,
            "scannerVersion": VERSION,
        }
        if resolution is not None:
            record["disassembly"] = resolution["disassembly"]
            record["note"] = resolution["note"]
            audit["disassembly"] = resolution["disassembly"]
            if resolution["note"]:
                audit["note"] = resolution["note"]
    else:
        record["reason"] = "no-pointer-table-pair" if state == "missing" else "ambiguous-pointer-table-pairs"
    return record, audit


def _scan_vtables(
    elf: ElfImage, resolutions: dict[str, dict[str, Any]]
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    candidates: dict[int, dict[str, Any]] = {}
    for load in elf.loads:
        if load["p_flags"] & 1:
            continue
        start = load["p_vaddr"] - elf.image_base
        end = start + load["p_filesz"]
        aligned = start + ((-start) % 8)
        cursor = aligned
        while cursor + 16 <= end:
            entries = _valid_table_entries(elf, cursor)
            if len(entries) >= 2:
                candidates[cursor] = entries
                cursor += len(entries) * 8
                continue
            cursor += 8
    pair_starts = sorted(
        rva for rva in candidates if (rva + 0x40) in candidates
    )
    pairs = [(rva, rva + 0x40) for rva in pair_starts]
    css_res = _resolution_for(resolutions, "vtable_css_font_accessor")
    triv_res = _resolution_for(resolutions, "vtable_trivial_font_accessor")
    if (css_res is None) != (triv_res is None):
        fail(
            "INVALID_RESOLUTION",
            "vtable analyst resolution must provide both vtable_css_font_accessor and vtable_trivial_font_accessor",
        )
    keys: dict[str, dict[str, Any]] = {}
    audit: dict[str, dict[str, Any]] = {}
    if css_res is not None and triv_res is not None:
        css_rva = css_res["rva"]
        triv_rva = triv_res["rva"]
        if triv_rva - css_rva != 0x40:
            fail(
                "INVALID_RESOLUTION",
                "resolved vtables must be exactly 0x40 apart",
            )
        for key, res_rva, res in (
            ("vtable_css_font_accessor", css_rva, css_res),
            ("vtable_trivial_font_accessor", triv_rva, triv_res),
        ):
            record, entry = _vtable_record(
                res_rva,
                "ok",
                elf,
                res,
                pair_rvas=[css_rva, triv_rva],
                match_count=1,
            )
            keys[key] = record
            if entry is not None:
                audit[key] = entry
        return keys, audit
    if len(pairs) == 1:
        css_rva, triv_rva = pairs[0]
        for key, res_rva in (
            ("vtable_css_font_accessor", css_rva),
            ("vtable_trivial_font_accessor", triv_rva),
        ):
            record, entry = _vtable_record(
                res_rva,
                "ok",
                elf,
                None,
                pair_rvas=[css_rva, triv_rva],
                match_count=1,
            )
            keys[key] = record
            if entry is not None:
                audit[key] = entry
        return keys, audit
    state = "missing" if not pairs else "ambiguous"
    all_rvas = [rva for pair in pairs for rva in pair] or sorted(candidates)
    for key in WEBKIT_VTABLE_KEYS:
        record, _ = _vtable_record(
            None,
            state,
            elf,
            None,
            pair_rvas=all_rvas,
            match_count=len(pairs),
        )
        keys[key] = record
    return keys, audit


def _errno_got_record(elf: ElfImage, resolutions: dict[str, dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any] | None]:
    rel_matches: OrderedDict[int, dict[str, Any]] = OrderedDict()
    for rel in elf.relocations:
        if rel.get("symbol") != "__error":
            continue
        rva = rel.get("offset_rva")
        if rva is None or not elf.is_writable_rva(rva):
            continue
        rel_matches.setdefault(int(rva), rel)
    resolution = _resolution_for(resolutions, "wk_errno_got")
    chosen: int | None = None
    resolved_by: str | None = None
    symbol: str | None = None
    if resolution is not None:
        chosen = resolution["rva"]
        if not elf.is_writable_rva(chosen):
            fail("INVALID_RESOLUTION", "wk_errno_got resolution is not in a writable segment")
        resolved_by = "analyst-verified"
        symbol = resolution.get("symbol") or ("__error" if chosen in rel_matches else None)
    elif len(rel_matches) == 1:
        chosen = next(iter(rel_matches))
        resolved_by = "elf-relocation"
        symbol = "__error"
    state = "ok" if chosen is not None else ("missing" if not rel_matches else "ambiguous")
    record: dict[str, Any] = {
        "state": state,
        "rva": hex_int(chosen) if chosen is not None else None,
        "bytes": None,
        "slotValue": None,
        "slotValueHex": None,
        "symbol": symbol,
        "segment": None,
        "resolvedBy": resolved_by,
        "matchCount": len(rel_matches) if not resolution else 1,
        "matches": [hex_int(rva) for rva in rel_matches],
    }
    audit = None
    if chosen is not None:
        raw = elf.read_rva(chosen, 8)
        if raw is None:
            fail("INVALID_RECORD", "cannot read wk_errno_got slot")
        slot_value = struct.unpack("<Q", raw)[0]
        record["bytes"] = raw.hex()
        record["slotValue"] = hex_int(slot_value)
        record["slotValueHex"] = raw.hex()
        record["slotSegment"] = elf.segment_name(chosen)
        record["segment"] = record["slotSegment"]
        audit = {
            "rva": hex_int(chosen),
            "segment": record["segment"],
            "bytes": raw.hex(),
            "matchCount": record["matchCount"],
            "resolution": resolved_by,
            "elfSha256": elf.sha256,
            "scannerVersion": VERSION,
            "symbol": symbol,
            "slotValue": hex_int(slot_value),
        }
        if resolution is not None:
            record["disassembly"] = resolution["disassembly"]
            record["note"] = resolution["note"]
            audit["disassembly"] = resolution["disassembly"]
            if resolution["note"]:
                audit["note"] = resolution["note"]
    else:
        record["reason"] = "no-__error-relocation" if state == "missing" else "multiple-__error-relocations"
    return record, audit


def _scan_extras(elf: ElfImage) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, hex_pattern in EXTRA_PATTERNS.items():
        pattern = bytes.fromhex(hex_pattern)
        count, matches = scan_pattern(elf, pattern)
        result[key] = {
            "pattern": hex_pattern,
            "matchCount": count,
            "matches": [hex_int(value) for value in matches],
            "truncated": count > len(matches),
        }
    return result


def _facts_audit_from_keys(
    keys: dict[str, dict[str, Any]], audits: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    return {key: audits[key] for key in sorted(audits)}


def scan_facts(
    kind: str,
    data: bytes,
    label: str,
    resolutions: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if kind not in ("webkit", "libkernel"):
        fail("BAD_KIND", f"kind must be webkit or libkernel, got {kind!r}", EXIT_USAGE)
    resolutions = resolutions or {}
    if any("/" in label or "\\" in label for label in (label,)) or not label:
        label = Path(label).name
    sha = sha256_hex(data)
    reject_known_1422_hash(sha)
    elf = ElfImage(data)
    if not elf.exec_loads():
        fail("ELF_LOAD_INVALID", "ELF has no executable PT_LOAD segment")
    source = {
        "kind": kind,
        "file": Path(label).name,
        "bytes": elf.size,
        "sha256": sha,
        "elf": elf.header_facts,
        "buildStrings": elf.scan_strings(),
    }
    base = {
        "schema": FACTS_SCHEMA,
        "scanner": {"name": TOOL_NAME, "version": VERSION},
        "firmware": FIRMWARE,
        "kind": kind,
        "source": source,
        "structure": elf.structure_facts(),
    }
    if kind == "webkit":
        keys: dict[str, dict[str, Any]] = OrderedDict()
        audits: dict[str, dict[str, Any]] = {}
        for key, hex_pattern in WEBKIT_GADGET_PATTERNS.items():
            record, audit = _pattern_record(
                key, bytes.fromhex(hex_pattern), elf, resolutions
            )
            keys[key] = record
            if audit is not None:
                audits[key] = audit
        vtable_keys, vtable_audits = _scan_vtables(elf, resolutions)
        for key in WEBKIT_VTABLE_KEYS:
            keys[key] = vtable_keys[key]
        audits.update(vtable_audits)
        got_record, got_audit = _errno_got_record(elf, resolutions)
        keys["wk_errno_got"] = got_record
        if got_audit is not None:
            audits["wk_errno_got"] = got_audit
        ordered_keys = OrderedDict(
            (key, keys[key]) for key in WEBKIT_REQUIRED_KEYS if key in keys
        )
        missing = [key for key in WEBKIT_REQUIRED_KEYS if ordered_keys.get(key, {}).get("state") == "missing"]
        ambiguous = [key for key in WEBKIT_REQUIRED_KEYS if ordered_keys.get(key, {}).get("state") == "ambiguous"]
        other = [
            key
            for key in WEBKIT_REQUIRED_KEYS
            if ordered_keys.get(key, {}).get("state") not in ("ok", "missing", "ambiguous")
        ]
        failures = (
            [f"missing:{key}" for key in missing]
            + [f"ambiguous:{key}" for key in ambiguous]
            + [f"invalid:{key}" for key in other]
        )
        base.update(
            {
                "keys": ordered_keys,
                "audit": _facts_audit_from_keys(ordered_keys, audits),
                "extraScans": _scan_extras(elf),
                "readiness": {
                    "ok": not failures,
                    "requiredKeys": list(WEBKIT_REQUIRED_KEYS),
                    "missing": missing,
                    "ambiguous": ambiguous,
                    "failures": failures,
                },
            }
        )
        return base

    # libkernel
    keys = OrderedDict()
    audits = {}
    errno_record, errno_audit = _kernel_errno_record(elf, resolutions)
    keys["lk_errno"] = errno_record
    if errno_audit is not None:
        audits["lk_errno"] = errno_audit
    notify_record, notify_audit = _kernel_notify_record(
        elf, resolutions, errno_record
    )
    keys["lk_notify"] = notify_record
    if notify_audit is not None:
        audits["lk_notify"] = notify_audit
    syscall_candidates = _scan_syscall_candidates(elf)
    syscalls: dict[str, dict[str, Any]] = {}
    syscall_audit: dict[str, dict[str, Any]] = {}
    duplicates: list[str] = []
    for number in sorted(syscall_candidates):
        candidates = syscall_candidates[number]
        if len(candidates) != 1:
            duplicates.append(str(number))
            continue
        candidate = candidates[0]
        metadata = syscall_metadata(number)
        text = str(number)
        syscalls[text] = {
            "rva": hex_int(candidate["rva"]),
            "bytes": candidate["bytes"],
            "name": metadata["name"],
            "arity": metadata["arity"],
            "tag": metadata["tag"],
            "numericOnly": metadata["numericOnly"],
            "arityKnown": metadata["arityKnown"],
            "scanMethod": "syscall-stub-pattern",
        }
        syscall_audit[f"syscall.{number}"] = {
            "rva": hex_int(candidate["rva"]),
            "segment": TEXT_SECTION_FLAGS,
            "bytes": candidate["bytes"],
            "matchCount": 1,
            "resolution": "unique-syscall-stub-pattern",
            "elfSha256": sha,
            "scannerVersion": VERSION,
            "number": number,
            "tag": metadata["tag"],
            "name": metadata["name"],
            "arity": metadata["arity"],
        }
    missing_syscalls = [
        number
        for number in REQUIRED_SYSCALL_NUMBERS
        if number not in syscall_candidates
    ]
    duplicate_required = [
        number
        for number in REQUIRED_SYSCALL_NUMBERS
        if len(syscall_candidates.get(number, [])) > 1
    ]
    missing_keys = [
        key for key in KERNEL_REQUIRED_KEYS if keys[key]["state"] == "missing"
    ]
    ambiguous_keys = [
        key for key in KERNEL_REQUIRED_KEYS if keys[key]["state"] == "ambiguous"
    ]
    failures: list[str] = []
    failures.extend(f"missing:{key}" for key in missing_keys)
    failures.extend(f"ambiguous:{key}" for key in ambiguous_keys)
    failures.extend(f"missing-syscall:{number}" for number in missing_syscalls)
    failures.extend(f"ambiguous-syscall:{number}" for number in duplicate_required)
    for number in sorted(syscall_candidates):
        if len(syscall_candidates[number]) > 1:
            failures.append(f"duplicate-syscall:{number}")
    base.update(
        {
            "keys": keys,
            "audit": {**audits, **syscall_audit},
            "syscallCandidates": {
                str(number): [
                    {"rva": hex_int(c["rva"]), "bytes": c["bytes"]}
                    for c in candidates
                ]
                for number, candidates in sorted(syscall_candidates.items())
            },
            "syscalls": OrderedDict(
                (key, syscalls[key]) for key in sorted(syscalls, key=int)
            ),
            "syscallDuplicates": duplicates,
            "readiness": {
                "ok": not failures,
                "requiredKeys": list(KERNEL_REQUIRED_KEYS),
                "requiredSyscalls": list(REQUIRED_SYSCALL_NUMBERS),
                "missing": missing_keys,
                "ambiguous": ambiguous_keys,
                "missingSyscalls": missing_syscalls,
                "duplicateSyscalls": duplicates,
                "failures": failures,
            },
        }
    )
    return base


def _symbol_candidates(elf: ElfImage, name: str) -> list[dict[str, Any]]:
    return [
        symbol
        for symbol in elf.symbols
        if symbol["name"] == name and symbol["rva"] is not None
    ]


def _kernel_errno_record(
    elf: ElfImage, resolutions: dict[str, dict[str, Any]]
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    candidates = _symbol_candidates(elf, "__error")
    unique_rvas = sorted({int(symbol["rva"]) for symbol in candidates})
    resolution = _resolution_for(resolutions, "lk_errno")
    chosen: int | None = None
    resolved_by: str | None = None
    if resolution is not None:
        chosen = resolution["rva"]
        if not elf.is_exec_rva(chosen):
            fail("INVALID_RESOLUTION", "lk_errno resolution is not in an executable segment")
        if unique_rvas and chosen not in unique_rvas:
            fail(
                "INVALID_RESOLUTION",
                "lk_errno resolution does not match an exported __error symbol",
            )
        resolved_by = "analyst-verified"
    elif len(unique_rvas) == 1:
        chosen = unique_rvas[0]
        resolved_by = "export-symbol"
    state = "ok" if chosen is not None else ("missing" if not unique_rvas else "ambiguous")
    record: dict[str, Any] = {
        "state": state,
        "rva": hex_int(chosen) if chosen is not None else None,
        "bytes": None,
        "segment": None,
        "resolvedBy": resolved_by,
        "symbol": "__error",
        "matchCount": max(1, len(unique_rvas)) if chosen is not None else len(unique_rvas),
        "matches": [hex_int(rva) for rva in unique_rvas],
    }
    audit = None
    if chosen is not None:
        raw = elf.read_rva(chosen, 16)
        if raw is None:
            fail("INVALID_RECORD", "cannot read lk_errno stub bytes")
        record["bytes"] = raw.hex()
        record["segment"] = elf.segment_name(chosen)
        audit = {
            "rva": hex_int(chosen),
            "segment": record["segment"],
            "bytes": raw.hex(),
            "matchCount": record["matchCount"],
            "resolution": resolved_by,
            "elfSha256": elf.sha256,
            "scannerVersion": VERSION,
            "symbol": "__error",
        }
        if resolution is not None:
            record["disassembly"] = resolution["disassembly"]
            record["note"] = resolution["note"]
            audit["disassembly"] = resolution["disassembly"]
            if resolution["note"]:
                audit["note"] = resolution["note"]
    else:
        record["reason"] = (
            "no-exported-__error-symbol" if state == "missing" else "multiple-__error-symbols"
        )
    return record, audit


def _looks_like_prologue(raw: bytes) -> bool:
    if len(raw) < 4:
        return False
    if all(byte in (0x00, 0x90, 0xCC, 0xFF) for byte in raw):
        return False
    first = raw[0]
    if first in (0x55, 0x53, 0x56, 0x57):
        return True
    if first == 0x41 and len(raw) >= 2 and (0x50 <= raw[1] <= 0x57 or raw[1] in (0x54, 0x55, 0x56, 0x57)):
        return True
    if first in (0x48, 0x49, 0x4C, 0x4D) and len(raw) >= 2:
        return raw[1] in (0x89, 0x8B, 0x83, 0x81, 0x8D, 0x85, 0x29, 0x01, 0x03, 0x2B, 0x39, 0x3B)
    if raw[:4] == b"\xf3\x0f\x1e\xfa":  # endbr64
        return True
    if first == 0x8B and len(raw) >= 2 and raw[1] == 0xFF:  # mov edi, edi? tolerated
        return True
    return False


def _kernel_notify_record(
    elf: ElfImage,
    resolutions: dict[str, dict[str, Any]],
    errno_record: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    resolution = _resolution_for(resolutions, "lk_notify")
    errno_rva = parse_hex_int(errno_record.get("rva"))
    chosen: int | None = None
    resolved_by: str | None = None
    delta: int | None = None
    if resolution is not None:
        chosen = resolution["rva"]
        if not elf.is_exec_rva(chosen):
            fail("INVALID_RESOLUTION", "lk_notify resolution is not in an executable segment")
        raw = elf.read_rva(chosen, 16)
        if raw is None or not _looks_like_prologue(raw):
            fail("INVALID_RESOLUTION", "lk_notify resolution bytes are not a plausible function prologue")
        resolved_by = "analyst-verified"
    elif errno_rva is not None:
        target = errno_rva + INHERITED_NOTIFY_DELTA
        if target > 0 and elf.is_exec_rva(target):
            raw = elf.read_rva(target, 16)
            if raw is not None and _looks_like_prologue(raw):
                chosen = target
                resolved_by = "delta-0xaef0-prologue"
    state = "ok" if chosen is not None else "missing"
    if chosen is not None and errno_rva is not None:
        delta = chosen - errno_rva
    record: dict[str, Any] = {
        "state": state,
        "rva": hex_int(chosen) if chosen is not None else None,
        "bytes": None,
        "segment": None,
        "resolvedBy": resolved_by,
        "matchCount": 1 if chosen is not None else 0,
        "matches": [hex_int(chosen)] if chosen is not None else [],
        "delta": signed_hex(delta) if delta is not None else None,
        "inheritedDelta": signed_hex(INHERITED_NOTIFY_DELTA),
    }
    if chosen is None:
        record["reason"] = "notify-prologue-not-found-at-inherited-delta-or-export"
        return record, None
    raw = elf.read_rva(chosen, 16)
    if raw is None:
        fail("INVALID_RECORD", "cannot read lk_notify bytes")
    record["bytes"] = raw.hex()
    record["segment"] = elf.segment_name(chosen)
    audit = {
        "rva": hex_int(chosen),
        "segment": record["segment"],
        "bytes": raw.hex(),
        "matchCount": 1,
        "resolution": resolved_by,
        "elfSha256": elf.sha256,
        "scannerVersion": VERSION,
        "delta": signed_hex(delta) if delta is not None else None,
    }
    if resolution is not None:
        record["disassembly"] = resolution["disassembly"]
        record["note"] = resolution["note"]
        audit["disassembly"] = resolution["disassembly"]
        if resolution["note"]:
            audit["note"] = resolution["note"]
    return record, audit


def _syscall_stub_match_at(
    data: bytes, offset: int, limit: int
) -> tuple[int, int, int] | None:
    """Return (number, stub_length, end_offset) if a syscall stub starts at offset."""
    if offset < 0 or offset + 5 > limit:
        return None
    start = offset
    if data[offset] == 0xB8:
        number = struct.unpack_from("<I", data, offset + 1)[0]
        cursor = offset + 5
    elif data[offset : offset + 3] == b"\x48\xc7\xc0":
        if offset + 7 > limit:
            return None
        number = struct.unpack_from("<I", data, offset + 3)[0]
        cursor = offset + 7
    else:
        return None
    # mov r10, rcx (49 89 ca) within the next 24 bytes.
    window_end = min(limit, cursor + 24)
    r10_pos = data.find(b"\x49\x89\xca", cursor, window_end)
    if r10_pos < 0:
        return None
    cursor = r10_pos + 3
    syscall_pos = data.find(b"\x0f\x05", cursor, min(limit, cursor + 16))
    if syscall_pos < 0:
        return None
    after = syscall_pos + 2
    # A branch (short or near jcc, or short jmp) before the final ret.
    branch_pos = -1
    if after < limit and 0x70 <= data[after] <= 0x7F:
        branch_pos = after
        after += 2
    elif after + 1 < limit and data[after] == 0x0F and 0x80 <= data[after + 1] <= 0x8F:
        branch_pos = after
        after += 6
    elif after < limit and data[after] in (0xEB, 0xE9):
        branch_pos = after
        after += 2 if data[after] == 0xEB else 5
    if branch_pos < 0:
        return None
    ret_pos = data.find(b"\xc3", after, min(limit, after + 24))
    if ret_pos < 0:
        return None
    end = ret_pos + 1
    return number, end - start, end


def _scan_syscall_candidates(elf: ElfImage) -> dict[int, list[dict[str, Any]]]:
    candidates: dict[int, list[dict[str, Any]]] = {}
    for load in elf.exec_loads():
        start = load["p_offset"]
        limit = start + load["p_filesz"]
        pos = start
        while pos < limit:
            found = _syscall_stub_match_at(elf.data, pos, limit)
            if found is None:
                pos += 1
                continue
            number, length, end = found
            rva = elf.rva_for_file_offset(pos)
            if rva is not None:
                raw = elf.data[pos:end]
                record = {"rva": rva, "bytes": raw.hex(), "length": length}
                bucket = candidates.setdefault(number, [])
                if not any(existing["rva"] == rva for existing in bucket):
                    bucket.append(record)
            pos = end
    return candidates


def syscall_metadata(number: int) -> dict[str, Any]:
    if number in CONFIRMED_SYSCALLS:
        name, arity = CONFIRMED_SYSCALLS[number]
        return {
            "name": name,
            "arity": arity,
            "tag": name,
            "numericOnly": False,
            "arityKnown": True,
        }
    if number in NUMERIC_ONLY_SYSCALLS:
        return {
            "name": None,
            "arity": NUMERIC_ONLY_SYSCALLS[number],
            "tag": "numeric-only",
            "numericOnly": True,
            "arityKnown": True,
        }
    return {
        "name": None,
        "arity": None,
        "tag": "numeric-only",
        "numericOnly": True,
        "arityKnown": False,
    }


# ---------------------------------------------------------------------------
# Facts validation and registry assembly
# ---------------------------------------------------------------------------

def _require_key_int(rec: dict[str, Any], field: str, code: str) -> int:
    value = parse_hex_int(rec.get(field))
    if value is None or value <= 0:
        fail(code, f"key {rec.get('key', '?')}.{field} is not a positive hex value")
    return value


def _check_audit_entry(
    facts: dict[str, Any], key: str, rec: dict[str, Any], audit_name: str | None = None
) -> dict[str, Any]:
    audits = facts.get("audit")
    audit_key = audit_name or key
    if not isinstance(audits, dict) or not isinstance(audits.get(audit_key), dict):
        fail("AUDIT_MISMATCH", f"facts lack audit entry for {audit_key}")
    entry = audits[audit_key]
    for prop in ("rva", "bytes", "resolution"):
        if entry.get(prop) != rec.get(prop if prop != "resolution" else "resolvedBy"):
            fail("AUDIT_MISMATCH", f"audit entry {audit_key} differs at {prop}")
    if entry.get("segment") != rec.get("segment"):
        fail("AUDIT_MISMATCH", f"audit entry {audit_key} differs at segment")
    if entry.get("elfSha256") != facts["source"]["sha256"]:
        fail("AUDIT_MISMATCH", f"audit entry {audit_key} has wrong ELF hash")
    if entry.get("scannerVersion") != VERSION:
        fail("AUDIT_MISMATCH", f"audit entry {audit_key} has wrong scanner version")
    if entry.get("matchCount") != rec.get("matchCount", 1):
        fail("AUDIT_MISMATCH", f"audit entry {audit_key} differs at matchCount")
    return entry


def _validate_common_facts(kind: str, facts: Any) -> None:
    if not isinstance(facts, dict):
        fail("BAD_FACTS", "facts must be a JSON object")
    if facts.get("schema") != FACTS_SCHEMA:
        fail("BAD_FACTS", f"facts schema must be {FACTS_SCHEMA!r}")
    if facts.get("firmware") != FIRMWARE:
        fail("BAD_FACTS", "facts firmware must be 14.42")
    if facts.get("kind") != kind:
        fail("BAD_FACTS", f"facts kind {facts.get('kind')!r} != {kind!r}")
    for flag in HAND_SET_BOOLEANS + HAND_SET_FLAGS:
        if flag in facts:
            fail("HAND_SET_FLAG", f"facts must not hand-set {flag!r}")
    scanner = facts.get("scanner")
    if not isinstance(scanner, dict) or scanner.get("name") != TOOL_NAME or scanner.get("version") != VERSION:
        fail("BAD_FACTS", "facts scanner metadata mismatch")
    source = facts.get("source")
    if not isinstance(source, dict):
        fail("BAD_FACTS", "facts lack source object")
    if source.get("kind") != kind:
        fail("BAD_FACTS", "facts source.kind mismatch")
    sha = source.get("sha256")
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
        fail("BAD_FACTS", "facts source.sha256 is not 64 lowercase hex")
    reject_known_1422_hash(sha)
    size = source.get("bytes")
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        fail("BAD_FACTS", "facts source.bytes must be a positive integer")
    label = source.get("file")
    if not isinstance(label, str) or not label or "/" in label or "\\" in label:
        fail("PATH_LEAK", "facts source.file must be a basename, not a private path")
    keys = facts.get("keys")
    if not isinstance(keys, dict) or not keys:
        fail("BAD_FACTS", "facts keys must be a non-empty object")
    if not isinstance(facts.get("audit"), dict):
        fail("BAD_FACTS", "facts audit must be an object")


def _validate_gadget_record(facts: dict[str, Any], key: str, rec: dict[str, Any]) -> None:
    pattern_hex = WEBKIT_GADGET_PATTERNS[key]
    pattern = bytes.fromhex(pattern_hex)
    state = rec.get("state")
    if state == "missing":
        fail("MISSING_KEY", f"required gadget {key} is missing")
    if state == "ambiguous":
        fail("AMBIGUOUS_KEY", f"required gadget {key} has {rec.get('matchCount')} pattern matches")
    if state != "ok":
        fail("BAD_KEY_STATE", f"gadget {key} has invalid state {state!r}")
    rva = _require_key_int(rec, "rva", "PLACEHOLDER")
    if rec.get("pattern") != pattern_hex:
        fail("BYTE_EVIDENCE_MISMATCH", f"gadget {key} pattern mismatch")
    raw = rec.get("bytes")
    if not is_hex_bytes(raw, min_len=2):
        if key in INHERITED_OFFSETS and rva == INHERITED_OFFSETS[key]:
            fail(
                "INHERITED_COPY",
                f"gadget {key} uses the inherited 14.40 rva without own byte evidence",
            )
        fail("MISSING_BYTE_EVIDENCE", f"gadget {key} lacks byte evidence")
    if raw != pattern_hex:
        fail(
            "BYTE_EVIDENCE_MISMATCH",
            f"gadget {key} bytes {raw} do not match pattern {pattern_hex}",
        )
    if int(raw, 16) == 0:
        fail("PLACEHOLDER", f"gadget {key} byte evidence is zero")
    resolved_by = rec.get("resolvedBy")
    if resolved_by not in ("unique-byte-pattern", "analyst-verified"):
        if resolved_by and "inherited" in str(resolved_by).lower():
            fail("INHERITED_COPY", f"gadget {key} was copied from inherited offsets")
        fail("RESOLUTION_INVALID", f"gadget {key} has invalid resolution {resolved_by!r}")
    match_count = rec.get("matchCount")
    if isinstance(match_count, bool) or not isinstance(match_count, int) or match_count < 1:
        fail("BAD_FACTS", f"gadget {key} matchCount must be >= 1")
    if resolved_by == "unique-byte-pattern" and match_count != 1:
        fail("AMBIGUOUS_KEY", f"gadget {key} claims unique resolution with {match_count} matches")
    if resolved_by == "analyst-verified":
        if match_count == 1:
            fail("BAD_FACTS", f"gadget {key} analyst resolution is only valid for ambiguous matches")
        if not isinstance(rec.get("disassembly"), str) or not rec["disassembly"].strip():
            fail("DISASSEMBLY_MISSING", f"gadget {key} analyst resolution needs disassembly evidence")
    if key in INHERITED_OFFSETS and rva == INHERITED_OFFSETS[key]:
        if rec.get("resolution") == "inherited-copy" or rec.get("resolvedBy") == "inherited-copy":
            fail("INHERITED_COPY", f"gadget {key} is an inherited copy without own byte evidence")
    if rec.get("inheritedCopy") is True:
        fail("INHERITED_COPY", f"gadget {key} marks itself as an inherited copy")
    _check_audit_entry(facts, key, rec)


def _validate_vtable_record(facts: dict[str, Any], key: str, rec: dict[str, Any]) -> None:
    state = rec.get("state")
    if state == "missing":
        fail("MISSING_KEY", f"required vtable {key} is missing")
    if state == "ambiguous":
        fail("AMBIGUOUS_KEY", f"required vtable {key} has ambiguous pointer-table pairs")
    if state != "ok":
        fail("BAD_KEY_STATE", f"vtable {key} has invalid state {state!r}")
    _require_key_int(rec, "rva", "PLACEHOLDER")
    raw = rec.get("bytes")
    if not is_hex_bytes(raw, min_len=32):
        fail("MISSING_BYTE_EVIDENCE", f"vtable {key} lacks 16-byte table evidence")
    if int(raw, 16) == 0:
        fail("PLACEHOLDER", f"vtable {key} bytes are zero")
    q0, q1 = struct.unpack("<QQ", bytes.fromhex(raw[:32]))
    if q0 == 0 or q1 == 0 or q0 >= 0x0000800000000000 or q1 >= 0x0000800000000000:
        fail("VTABLE_INVALID", f"vtable {key} does not start with two code pointers")
    if not isinstance(rec.get("tableEntries"), list) or len(rec["tableEntries"]) < 2:
        fail("BAD_FACTS", f"vtable {key} lacks tableEntries evidence")
    resolved_by = rec.get("resolvedBy")
    if resolved_by not in ("pointer-table-pair", "analyst-verified"):
        fail("RESOLUTION_INVALID", f"vtable {key} has invalid resolution {resolved_by!r}")
    if resolved_by == "analyst-verified":
        if not isinstance(rec.get("disassembly"), str) or not rec["disassembly"].strip():
            fail("DISASSEMBLY_MISSING", f"vtable {key} analyst resolution needs disassembly evidence")
    _check_audit_entry(facts, key, rec)


def _validate_errno_got_record(facts: dict[str, Any], rec: dict[str, Any]) -> None:
    state = rec.get("state")
    if state == "missing":
        fail("MISSING_KEY", "required wk_errno_got is missing")
    if state == "ambiguous":
        fail("AMBIGUOUS_KEY", "wk_errno_got has multiple __error relocations")
    if state != "ok":
        fail("BAD_KEY_STATE", f"wk_errno_got has invalid state {state!r}")
    rva = _require_key_int(rec, "rva", "PLACEHOLDER")
    raw = rec.get("bytes")
    if not is_hex_bytes(raw, min_len=16) or len(raw) != 16:
        fail("MISSING_BYTE_EVIDENCE", "wk_errno_got lacks 8-byte slot evidence")
    slot_value = int.from_bytes(bytes.fromhex(raw), "little")
    if slot_value == 0 and rec.get("symbol") != "__error":
        fail("PLACEHOLDER", "wk_errno_got slot is zero without __error relocation binding")
    parsed_slot = parse_hex_int(rec.get("slotValue"))
    if parsed_slot != slot_value:
        fail("BYTE_EVIDENCE_MISMATCH", "wk_errno_got slotValue differs from slot bytes")
    if rec.get("symbol") != "__error":
        fail("ERRNO_GOT_UNBOUND", "wk_errno_got must be bound to __error")
    segment = rec.get("segment")
    if not isinstance(segment, str) or "W" not in segment:
        fail("ERRNO_GOT_NOT_WRITABLE", "wk_errno_got must live in a writable segment")
    resolved_by = rec.get("resolvedBy")
    if resolved_by == "elf-relocation":
        if int(rva) == 0:
            fail("PLACEHOLDER", "wk_errno_got rva is zero")
    elif resolved_by == "analyst-verified":
        if not isinstance(rec.get("disassembly"), str) or not rec["disassembly"].strip():
            fail("DISASSEMBLY_MISSING", "wk_errno_got analyst resolution needs disassembly evidence")
    else:
        if resolved_by and "inherited" in str(resolved_by).lower():
            fail("INHERITED_COPY", "wk_errno_got is an inherited copy")
        fail("RESOLUTION_INVALID", f"wk_errno_got has invalid resolution {resolved_by!r}")
    _check_audit_entry(facts, "wk_errno_got", rec)


def _validate_kernel_errno_record(facts: dict[str, Any], rec: dict[str, Any]) -> None:
    state = rec.get("state")
    if state == "missing":
        fail("MISSING_KEY", "required lk_errno is missing")
    if state == "ambiguous":
        fail("AMBIGUOUS_KEY", "lk_errno has multiple __error symbols")
    if state != "ok":
        fail("BAD_KEY_STATE", f"lk_errno has invalid state {state!r}")
    _require_key_int(rec, "rva", "PLACEHOLDER")
    raw = rec.get("bytes")
    if not is_hex_bytes(raw, min_len=8):
        fail("MISSING_BYTE_EVIDENCE", "lk_errno lacks stub byte evidence")
    if int(raw, 16) == 0:
        fail("PLACEHOLDER", "lk_errno stub bytes are zero")
    if rec.get("symbol") != "__error":
        fail("ERRNO_UNBOUND", "lk_errno must be the exported __error stub")
    resolved_by = rec.get("resolvedBy")
    if resolved_by not in ("export-symbol", "analyst-verified"):
        if resolved_by and "inherited" in str(resolved_by).lower():
            fail("INHERITED_COPY", "lk_errno is an inherited copy")
        fail("RESOLUTION_INVALID", f"lk_errno has invalid resolution {resolved_by!r}")
    if resolved_by == "analyst-verified":
        if not isinstance(rec.get("disassembly"), str) or not rec["disassembly"].strip():
            fail("DISASSEMBLY_MISSING", "lk_errno analyst resolution needs disassembly evidence")
    _check_audit_entry(facts, "lk_errno", rec)


def _validate_kernel_notify_record(
    facts: dict[str, Any], rec: dict[str, Any], errno_rec: dict[str, Any]
) -> None:
    state = rec.get("state")
    if state == "missing":
        fail("MISSING_KEY", "required lk_notify prologue is missing")
    if state == "ambiguous":
        fail("AMBIGUOUS_KEY", "lk_notify is ambiguous")
    if state != "ok":
        fail("BAD_KEY_STATE", f"lk_notify has invalid state {state!r}")
    rva = _require_key_int(rec, "rva", "PLACEHOLDER")
    raw = rec.get("bytes")
    if not is_hex_bytes(raw, min_len=8):
        fail("MISSING_BYTE_EVIDENCE", "lk_notify lacks prologue byte evidence")
    raw_bytes = bytes.fromhex(raw)
    if not _looks_like_prologue(raw_bytes):
        fail("NOTIFY_PROLOGUE_INVALID", "lk_notify bytes are not a plausible function prologue")
    resolved_by = rec.get("resolvedBy")
    if resolved_by not in ("delta-0xaef0-prologue", "analyst-verified"):
        if resolved_by and "inherited" in str(resolved_by).lower():
            fail("INHERITED_COPY", "lk_notify is an inherited copy")
        fail("RESOLUTION_INVALID", f"lk_notify has invalid resolution {resolved_by!r}")
    if resolved_by == "delta-0xaef0-prologue":
        if rec.get("delta") != signed_hex(INHERITED_NOTIFY_DELTA):
            fail("NOTIFY_DELTA_MISMATCH", "lk_notify delta must be -0xaef0 for delta resolution")
    if resolved_by == "analyst-verified":
        if not isinstance(rec.get("disassembly"), str) or not rec["disassembly"].strip():
            fail("DISASSEMBLY_MISSING", "lk_notify analyst resolution needs disassembly evidence")
    errno_rva = parse_hex_int(errno_rec.get("rva"))
    if errno_rva is None:
        fail("MISSING_KEY", "lk_notify requires lk_errno first")
    expected_delta = signed_hex(rva - errno_rva)
    if rec.get("delta") != expected_delta:
        fail("NOTIFY_DELTA_MISMATCH", f"lk_notify delta {rec.get('delta')} != {expected_delta}")
    _check_audit_entry(facts, "lk_notify", rec)


def _validate_kernel_syscalls(facts: dict[str, Any]) -> None:
    candidates = facts.get("syscallCandidates")
    syscalls = facts.get("syscalls")
    readiness = facts.get("readiness")
    if not isinstance(candidates, dict) or not isinstance(syscalls, dict):
        fail("BAD_FACTS", "libkernel facts lack syscall maps")
    if not isinstance(readiness, dict):
        fail("BAD_FACTS", "facts lack readiness object")
    failures = readiness.get("failures", [])
    if any(str(item).startswith("duplicate-syscall:") for item in failures if isinstance(failures, list)):
        dup = next(str(item).split(":", 1)[1] for item in failures if str(item).startswith("duplicate-syscall:"))
        fail("DUPLICATE_SYSCALL_STUB", f"syscall {dup} has duplicate stubs")
    if any(str(item).startswith("ambiguous-syscall:") for item in failures if isinstance(failures, list)):
        fail("DUPLICATE_SYSCALL_STUB", "required syscall has duplicate stubs")
    if any(str(item).startswith("missing-syscall:") for item in failures if isinstance(failures, list)):
        missing = next(str(item).split(":", 1)[1] for item in failures if str(item).startswith("missing-syscall:"))
        fail("MISSING_SYSCALL", f"required syscall {missing} stub is missing")
    for number in REQUIRED_SYSCALL_NUMBERS:
        text = str(number)
        if text not in candidates:
            fail("MISSING_SYSCALL", f"required syscall {number} stub is missing")
        cand_list = candidates[text]
        if not isinstance(cand_list, list) or len(cand_list) == 0:
            fail("MISSING_SYSCALL", f"required syscall {number} stub is missing")
        if len(cand_list) > 1:
            fail("DUPLICATE_SYSCALL_STUB", f"syscall {number} has {len(cand_list)} stubs")
        rec = syscalls.get(text)
        if not isinstance(rec, dict):
            fail("MISSING_SYSCALL", f"required syscall {number} has no resolved entry")
        _validate_syscall_record(facts, number, rec, expected=True)
    for text, rec in syscalls.items():
        if not isinstance(text, str) or not text.isdigit():
            fail("BAD_FACTS", f"invalid syscall key {text!r}")
        number = int(text)
        if number in REQUIRED_SYSCALL_NUMBERS:
            continue
        if not isinstance(rec, dict):
            fail("BAD_FACTS", f"syscall {number} entry must be an object")
        _validate_syscall_record(facts, number, rec, expected=False)


def _validate_syscall_record(
    facts: dict[str, Any], number: int, rec: dict[str, Any], *, expected: bool
) -> None:
    text = str(number)
    rva = _require_key_int(rec, "rva", "PLACEHOLDER")
    raw = rec.get("bytes")
    if not is_hex_bytes(raw, min_len=16):
        fail("MISSING_BYTE_EVIDENCE", f"syscall {number} lacks stub byte evidence")
    stub = bytes.fromhex(raw)
    if b"\x49\x89\xca" not in stub or b"\x0f\x05" not in stub:
        fail("BYTE_EVIDENCE_MISMATCH", f"syscall {number} stub bytes do not contain mov r10,rcx; syscall")
    if not (stub.startswith(b"\xb8" + struct.pack("<I", number)) or stub.startswith(b"\x48\xc7\xc0" + struct.pack("<I", number))):
        fail("BYTE_EVIDENCE_MISMATCH", f"syscall {number} stub bytes encode the wrong number")
    expected_meta = syscall_metadata(number)
    if rec.get("name") != expected_meta["name"]:
        if expected_meta["name"] is None and rec.get("name") is not None:
            fail("GUESSED_SYSCALL_LABEL", f"numeric-only syscall {number} must not carry a guessed name")
        fail("SYSCALL_METADATA_MISMATCH", f"syscall {number} name mismatch")
    if rec.get("arity") != expected_meta["arity"]:
        fail("SYSCALL_METADATA_MISMATCH", f"syscall {number} arity mismatch")
    if rec.get("tag") != expected_meta["tag"]:
        if expected_meta["name"] is None and rec.get("tag") not in ("numeric-only", None):
            fail("GUESSED_SYSCALL_LABEL", f"numeric-only syscall {number} must use numeric-only tag")
        fail("SYSCALL_METADATA_MISMATCH", f"syscall {number} tag mismatch")
    if rec.get("numericOnly") is not expected_meta["numericOnly"]:
        fail("SYSCALL_METADATA_MISMATCH", f"syscall {number} numericOnly mismatch")
    if rec.get("arityKnown") is not expected_meta["arityKnown"]:
        fail("SYSCALL_METADATA_MISMATCH", f"syscall {number} arityKnown mismatch")
    if rec.get("scanMethod") != "syscall-stub-pattern":
        fail("BAD_FACTS", f"syscall {number} scanMethod mismatch")
    audits = facts.get("audit")
    audit_key = f"syscall.{number}"
    if not isinstance(audits, dict) or not isinstance(audits.get(audit_key), dict):
        fail("AUDIT_MISMATCH", f"facts lack audit entry for {audit_key}")
    entry = audits[audit_key]
    if (
        entry.get("rva") != hex_int(rva)
        or entry.get("bytes") != raw
        or entry.get("elfSha256") != facts["source"]["sha256"]
        or entry.get("scannerVersion") != VERSION
        or entry.get("number") != number
        or entry.get("resolution") != "unique-syscall-stub-pattern"
        or entry.get("tag") != expected_meta["tag"]
        or entry.get("name") != expected_meta["name"]
        or entry.get("arity") != expected_meta["arity"]
    ):
        fail("AUDIT_MISMATCH", f"audit entry {audit_key} mismatch")
def validate_facts_document(kind: str, facts: Any) -> None:
    _validate_common_facts(kind, facts)
    readiness = facts.get("readiness")
    if not isinstance(readiness, dict):
        fail("BAD_FACTS", "facts lack readiness object")
    keys = facts["keys"]
    if kind == "webkit":
        if set(keys) != set(WEBKIT_REQUIRED_KEYS):
            fail("BAD_FACTS", "webkit facts keys do not match required key set")
        for key in WEBKIT_REQUIRED_KEYS:
            rec = keys[key]
            if not isinstance(rec, dict):
                fail("BAD_FACTS", f"key {key} must be an object")
            if key in WEBKIT_GADGET_PATTERNS:
                _validate_gadget_record(facts, key, rec)
            elif key in WEBKIT_VTABLE_KEYS:
                _validate_vtable_record(facts, key, rec)
            elif key == "wk_errno_got":
                _validate_errno_got_record(facts, rec)
        css = parse_hex_int(keys["vtable_css_font_accessor"]["rva"])
        trivial = parse_hex_int(keys["vtable_trivial_font_accessor"]["rva"])
        if css is None or trivial is None or trivial - css != 0x40:
            fail("VTABLE_PAIR_INVALID", "vtables must be exactly 0x40 apart with css first")
        got = keys["wk_errno_got"]
        if "extraScans" not in facts or not isinstance(facts["extraScans"], dict):
            fail("BAD_FACTS", "webkit facts lack extraScans")
        for key, value in facts["extraScans"].items():
            if key not in EXTRA_PATTERNS:
                fail("BAD_FACTS", f"unexpected extra scan key {key!r}")
            if not isinstance(value, dict) or value.get("pattern") != EXTRA_PATTERNS[key]:
                fail("BAD_FACTS", f"extra scan {key} metadata mismatch")
        if readiness.get("ok") is not True:
            fail("READINESS_FAILED", f"webkit facts are not ready: {readiness.get('failures')}")
    else:
        if set(keys) != set(KERNEL_REQUIRED_KEYS):
            fail("BAD_FACTS", "libkernel facts keys do not match required key set")
        for key in KERNEL_REQUIRED_KEYS:
            if not isinstance(keys[key], dict):
                fail("BAD_FACTS", f"key {key} must be an object")
        _validate_kernel_errno_record(facts, keys["lk_errno"])
        _validate_kernel_notify_record(facts, keys["lk_notify"], keys["lk_errno"])
        _validate_kernel_syscalls(facts)
        if readiness.get("ok") is not True:
            fail("READINESS_FAILED", f"libkernel facts are not ready: {readiness.get('failures')}")


def _build_audit_document(
    webkit_facts: dict[str, Any], kernel_facts: dict[str, Any]
) -> dict[str, Any]:
    entries: dict[str, Any] = {}
    for key in WEBKIT_REQUIRED_KEYS:
        entries[key] = webkit_facts["audit"][key]
    entries["lk_errno"] = kernel_facts["audit"]["lk_errno"]
    entries["lk_notify"] = kernel_facts["audit"]["lk_notify"]
    for number in REQUIRED_SYSCALL_NUMBERS:
        entries[f"syscall.{number}"] = kernel_facts["audit"][f"syscall.{number}"]
    return {
        "schema": AUDIT_SCHEMA,
        "firmware": FIRMWARE,
        "scanner": {"name": TOOL_NAME, "version": VERSION},
        "sources": {
            "webkit": {
                "kind": "webkit",
                "bytes": webkit_facts["source"]["bytes"],
                "sha256": webkit_facts["source"]["sha256"],
            },
            "libkernel": {
                "kind": "libkernel",
                "bytes": kernel_facts["source"]["bytes"],
                "sha256": kernel_facts["source"]["sha256"],
            },
        },
        "entries": {key: entries[key] for key in sorted(entries)},
    }


def _assemble_registry(
    webkit_facts: dict[str, Any],
    kernel_facts: dict[str, Any],
    raw_webkit: bytes,
    raw_kernel: bytes,
) -> tuple[dict[str, Any], dict[str, Any], bytes, bytes]:
    validate_facts_document("webkit", webkit_facts)
    validate_facts_document("libkernel", kernel_facts)
    webkit_keys = webkit_facts["keys"]
    kernel_keys = kernel_facts["keys"]
    wk_sha = webkit_facts["source"]["sha256"]
    lk_sha = kernel_facts["source"]["sha256"]
    reject_known_1422_hash(wk_sha)
    reject_known_1422_hash(lk_sha)

    # Cross-file errno GOT binding.
    got = webkit_keys["wk_errno_got"]
    lk_errno = kernel_keys["lk_errno"]
    kernel_errno_rva = parse_hex_int(lk_errno["rva"])
    slot_value = parse_hex_int(got.get("slotValue"))
    if slot_value is None:
        fail("ERRNO_GOT_UNBOUND", "wk_errno_got slot value is missing")
    if slot_value != 0:
        if slot_value != kernel_errno_rva:
            fail(
                "ERRNO_GOT_MISMATCH",
                f"wk_errno_got slot target {hex_int(slot_value)} != libkernel lk_errno {lk_errno['rva']}",
            )
        errno_binding_method = "got-qword"
    else:
        if got.get("symbol") != "__error" or got.get("resolvedBy") != "elf-relocation":
            fail("ERRNO_GOT_UNBOUND", "zero GOT slot needs an __error relocation binding")
        errno_binding_method = "relocation-symbol"

    # Vtable pair check.
    css_rva = parse_hex_int(webkit_keys["vtable_css_font_accessor"]["rva"])
    trivial_rva = parse_hex_int(webkit_keys["vtable_trivial_font_accessor"]["rva"])
    if css_rva is None or trivial_rva is None or trivial_rva - css_rva != 0x40:
        fail("VTABLE_PAIR_INVALID", "vtables must be exactly 0x40 apart")

    offsets: OrderedDict[str, str] = OrderedDict()
    for key in REGISTRY_OFFSET_KEYS:
        if key in ("lk_errno", "lk_notify"):
            record = kernel_keys[key]
        else:
            record = webkit_keys[key]
        rva = parse_hex_int(record.get("rva"))
        if rva is None or rva <= 0:
            fail("PLACEHOLDER", f"offset {key} has invalid/placeholder rva")
        offsets[key] = hex_int(rva)

    syscalls: OrderedDict[str, Any] = OrderedDict()
    for number in sorted(kernel_facts["syscalls"], key=int):
        rec = kernel_facts["syscalls"][number]
        syscalls[number] = {
            "rva": rec["rva"],
            "name": rec["name"],
            "arity": rec["arity"],
            "tag": rec["tag"],
            "numericOnly": rec["numericOnly"],
            "arityKnown": rec["arityKnown"],
        }

    audit_doc = _build_audit_document(webkit_facts, kernel_facts)
    audit_bytes = pretty_json(audit_doc).encode("utf-8")
    audit_sha = sha256_hex(audit_bytes)

    notify_delta = parse_hex_int(kernel_keys["lk_notify"]["rva"]) - parse_hex_int(
        kernel_keys["lk_errno"]["rva"]
    )
    core: dict[str, Any] = {
        "schema": REGISTRY_SCHEMA,
        "firmware": FIRMWARE,
        "scanner": {"name": TOOL_NAME, "version": VERSION},
        "registryId": f"14.42-own-{wk_sha[:12]}",
        "derived": True,
        "ownCalibration": True,
        "consoleVerified": False,
        "gadgetBytesDisassembled": False,
        "gadgetBytesVerified": True,
        "layoutProvenance": LAYOUT_PROVENANCE,
        "baseConvention": BASE_CONVENTION,
        "sources": {
            "webkit": webkit_facts["source"],
            "libkernel": kernel_facts["source"],
        },
        "factsSha256": {
            "webkit": sha256_hex(raw_webkit),
            "libkernel": sha256_hex(raw_kernel),
        },
        "auditSha256": audit_sha,
        "errnoBinding": {
            "slotSymbol": "__error",
            "method": errno_binding_method,
            "slotRva": got["rva"],
            "slotTarget": got["slotValue"],
            "lkErrnoRva": lk_errno["rva"],
        },
        "offsets": offsets,
        "vtables": {
            "cssFontAccessor": offsets["vtable_css_font_accessor"],
            "trivialFontAccessor": offsets["vtable_trivial_font_accessor"],
            "delta": "0x40",
        },
        "notifyDelta": {
            "lk_notify_minus_lk_errno": signed_hex(notify_delta),
            "inheritedDelta": signed_hex(INHERITED_NOTIFY_DELTA),
            "matchesInherited": notify_delta == INHERITED_NOTIFY_DELTA,
        },
        "syscalls": syscalls,
        "extraScans": webkit_facts["extraScans"],
        "sixArgGadgetsProven": False,
        "layout": LAYOUT_14_42,
    }
    registry_sha = sha256_hex(canonical_json(core).encode("utf-8"))
    registry = dict(core)
    registry["registrySha256"] = registry_sha
    registry_bytes = pretty_json(registry).encode("utf-8")
    return registry, audit_doc, audit_bytes, registry_bytes


def emit_registry_from_facts(
    webkit_facts: Any,
    kernel_facts: Any,
    raw_webkit: bytes,
    raw_kernel: bytes,
) -> tuple[dict[str, Any], dict[str, Any], bytes, bytes]:
    return _assemble_registry(webkit_facts, kernel_facts, raw_webkit, raw_kernel)


def verify_registry_object(
    registry: Any,
    facts_by_kind: dict[str, Any],
    *,
    facts_raw_by_kind: dict[str, bytes] | None = None,
    audit_doc: Any | None = None,
    audit_raw: bytes | None = None,
) -> dict[str, Any]:
    """Verify a parsed registry against parsed facts (and optional audit bytes).

    Used by both the CLI verifier and rs_capabilities_v2.  Raises
    CalibrationError on any mismatch.
    """
    if not isinstance(registry, dict) or registry.get("schema") != REGISTRY_SCHEMA:
        fail("BAD_SCHEMA", f"registry schema must be {REGISTRY_SCHEMA!r}")
    stored_sha = registry.get("registrySha256")
    if not isinstance(stored_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", stored_sha):
        fail("REGISTRY_TAMPERED", "registry lacks a valid registrySha256")
    core = {key: value for key, value in registry.items() if key != "registrySha256"}
    if sha256_hex(canonical_json(core).encode("utf-8")) != stored_sha:
        fail("REGISTRY_TAMPERED", "registrySha256 does not match the registry contents")
    if not isinstance(facts_by_kind, dict) or "webkit" not in facts_by_kind or "libkernel" not in facts_by_kind:
        fail("MISSING_FACTS", "verification needs both webkit and libkernel facts")
    webkit_facts = facts_by_kind["webkit"]
    kernel_facts = facts_by_kind["libkernel"]
    if facts_raw_by_kind is not None:
        raw_webkit = facts_raw_by_kind.get("webkit")
        raw_kernel = facts_raw_by_kind.get("libkernel")
        if not isinstance(raw_webkit, (bytes, bytearray)) or not isinstance(raw_kernel, (bytes, bytearray)):
            fail("MISSING_FACTS", "verification needs raw webkit and libkernel facts bytes")
        raw_webkit = bytes(raw_webkit)
        raw_kernel = bytes(raw_kernel)
    else:
        raw_webkit = pretty_json(webkit_facts).encode("utf-8")
        raw_kernel = pretty_json(kernel_facts).encode("utf-8")
    expected_facts_sha = registry.get("factsSha256")
    if not isinstance(expected_facts_sha, dict):
        fail("REGISTRY_TAMPERED", "registry lacks factsSha256 bindings")
    if expected_facts_sha.get("webkit") != sha256_hex(raw_webkit):
        fail("STALE_FACTS", "webkit facts file hash does not match registry.factsSha256")
    if expected_facts_sha.get("libkernel") != sha256_hex(raw_kernel):
        fail("STALE_FACTS", "libkernel facts file hash does not match registry.factsSha256")
    try:
        expected_registry, expected_audit_doc, expected_audit_bytes, _ = _assemble_registry(
            webkit_facts, kernel_facts, raw_webkit, raw_kernel
        )
    except CalibrationError as exc:
        if exc.code in ("MISSING_KEY", "AMBIGUOUS_KEY", "READINESS_FAILED", "DUPLICATE_SYSCALL_STUB", "MISSING_SYSCALL"):
            fail("STALE_FACTS", f"facts no longer produce a ready registry ({exc.code}: {exc.message})")
        raise
    if audit_raw is not None and sha256_hex(audit_raw) != registry.get("auditSha256"):
        fail("AUDIT_MISMATCH", "audit file hash does not match registry.auditSha256")
    if audit_doc is not None:
        if audit_doc != expected_audit_doc:
            fail("AUDIT_MISMATCH", "audit document differs from facts-derived audit")
        if audit_raw is not None and audit_raw != expected_audit_bytes:
            fail("AUDIT_MISMATCH", "audit file bytes differ from canonical facts-derived audit")
    if registry.get("auditSha256") != sha256_hex(expected_audit_bytes):
        fail("AUDIT_MISMATCH", "registry.auditSha256 differs from recomputed audit")
    for flag in ("derived", "ownCalibration", "consoleVerified", "gadgetBytesDisassembled", "gadgetBytesVerified", "layoutProvenance", "sixArgGadgetsProven"):
        if registry.get(flag) != expected_registry.get(flag):
            fail(
                "BOOLEAN_TAMPER",
                f"registry.{flag} {registry.get(flag)!r} != computed {expected_registry.get(flag)!r}",
            )
    if registry != expected_registry:
        fail("REGISTRY_MISMATCH", "registry differs from facts-derived registry")
    return registry


def _extract_resolutions_from_facts(kind: str, facts: dict[str, Any]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for key, rec in facts.get("keys", {}).items():
        if not isinstance(rec, dict):
            continue
        if rec.get("resolvedBy") == "analyst-verified":
            entry = {
                "rva": rec["rva"],
                "disassembly": rec.get("disassembly", ""),
                "note": rec.get("note", ""),
            }
            if key == "wk_errno_got" and rec.get("symbol"):
                entry["symbol"] = rec["symbol"]
            result[key] = entry
    return result


def _strip_facts_file_label(facts: dict[str, Any]) -> dict[str, Any]:
    copy = json.loads(json.dumps(facts))
    if isinstance(copy.get("source"), dict):
        copy["source"].pop("file", None)
    return copy


def verify_elf_against_facts(
    kind: str, elf_data: bytes, facts: dict[str, Any], registry: dict[str, Any]
) -> None:
    sha = sha256_hex(elf_data)
    reject_known_1422_hash(sha)
    source = registry.get("sources", {}).get(kind, {})
    if source.get("sha256") != sha:
        fail(
            "ELF_SOURCE_MISMATCH",
            f"{kind} ELF hash {sha} does not match registry source {source.get('sha256')}",
        )
    if source.get("bytes") != len(elf_data):
        fail("ELF_SOURCE_MISMATCH", f"{kind} ELF size differs from registry source")
    resolutions = _extract_resolutions_from_facts(kind, facts)
    try:
        fresh = scan_facts(kind, elf_data, facts["source"]["file"], resolutions)
    except CalibrationError as exc:
        fail("ELF_FACTS_MISMATCH", f"re-scan failed ({exc.code}: {exc.message})")
    if _strip_facts_file_label(fresh) != _strip_facts_file_label(facts):
        fail(
            "ELF_FACTS_MISMATCH",
            f"facts do not match a fresh scan of the provided {kind} ELF",
        )
    if fresh["audit"] != facts.get("audit"):
        fail("ELF_FACTS_MISMATCH", f"audit entries do not match fresh {kind} ELF scan")


# ---------------------------------------------------------------------------
# Profile parsing / inherited diff
# ---------------------------------------------------------------------------

def parse_profile_offsets(text: str) -> tuple[dict[str, int], str]:
    for name in ("OFFSETS_14_40", "OFFSETS_14_42"):
        match = re.search(
            rf"export\s+const\s+{name}\s*=\s*Object\.freeze\(\s*\{{(?P<body>.*?)\}}\s*\)\s*;",
            text,
            re.DOTALL,
        )
        if not match:
            continue
        offsets: dict[str, int] = {}
        for line in match.group("body").splitlines():
            line = line.split("//", 1)[0].strip().rstrip(",")
            if not line:
                continue
            item = re.match(
                r"^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(0x[0-9a-fA-F]+|[0-9]+)\s*$", line
            )
            if item:
                offsets[item.group(1)] = int(item.group(2), 0)
        if offsets:
            return offsets, name
    fail("BAD_PROFILE", "could not parse OFFSETS_14_40/OFFSETS_14_42 from profile JS")


def diff_inherited(registry: dict[str, Any], profile_text: str) -> dict[str, Any]:
    if not isinstance(registry, dict) or registry.get("schema") != REGISTRY_SCHEMA:
        fail("BAD_SCHEMA", f"registry schema must be {REGISTRY_SCHEMA!r}")
    offsets = registry.get("offsets")
    if not isinstance(offsets, dict):
        fail("BAD_REGISTRY", "registry lacks offsets object")
    inherited, inherited_name = parse_profile_offsets(profile_text)
    equal: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    missing: list[dict[str, Any]] = []
    extra: list[dict[str, Any]] = []
    for key in sorted(inherited):
        inherited_value = inherited[key]
        if key not in offsets:
            missing.append({"key": key, "inherited": hex_int(inherited_value)})
            continue
        registry_value = parse_hex_int(offsets[key])
        if registry_value is None:
            fail("BAD_REGISTRY", f"registry offset {key} is not a hex value")
        if registry_value == inherited_value:
            equal.append({"key": key, "rva": hex_int(registry_value)})
        else:
            changed.append(
                {
                    "key": key,
                    "inherited": hex_int(inherited_value),
                    "registry": hex_int(registry_value),
                    "delta": signed_hex(registry_value - inherited_value),
                }
            )
    for key in sorted(offsets):
        if key not in inherited:
            registry_value = parse_hex_int(offsets[key])
            if registry_value is None:
                fail("BAD_REGISTRY", f"registry offset {key} is not a hex value")
            extra.append({"key": key, "registry": hex_int(registry_value)})
    return {
        "schema": DIFF_SCHEMA,
        "firmware": FIRMWARE,
        "registryId": registry.get("registryId"),
        "inheritedSource": inherited_name,
        "inheritedCount": len(inherited),
        "registryCount": len(offsets),
        "equal": equal,
        "changed": changed,
        "missing": missing,
        "extra": extra,
        "counts": {
            "equal": len(equal),
            "changed": len(changed),
            "missing": len(missing),
            "extra": len(extra),
        },
        "allMatch": not changed and not missing and not extra,
        "consoleVerified": bool(registry.get("consoleVerified", False)),
        "note": "Inherited Galberik 14.40 values are comparison only; differences are own calibration findings, not console proof.",
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _read_file_bytes(path: str, what: str) -> bytes:
    try:
        return Path(path).read_bytes()
    except OSError as exc:
        fail("IO_ERROR", f"cannot read {what} {path}: {exc}", EXIT_USAGE)


def _read_json_file(path: str, what: str) -> tuple[Any, bytes]:
    raw = _read_file_bytes(path, what)
    try:
        return json.loads(raw.decode("utf-8")), raw
    except (UnicodeDecodeError, ValueError) as exc:
        fail("BAD_JSON", f"invalid JSON in {what} {path}: {exc}")


def _write_bytes(path: str, data: bytes, what: str) -> None:
    try:
        Path(path).write_bytes(data)
    except OSError as exc:
        fail("IO_ERROR", f"cannot write {what} {path}: {exc}", EXIT_USAGE)


def cmd_scan(args: argparse.Namespace) -> int:
    raw = _read_file_bytes(args.elf, "ELF")
    resolutions = load_resolutions(args.resolutions)
    facts = scan_facts(args.kind, raw, Path(args.elf).name, resolutions)
    payload = pretty_json(facts).encode("utf-8")
    _write_bytes(args.out, payload, "facts output")
    summary = {
        "schema": SCAN_SUMMARY_SCHEMA,
        "ok": facts["readiness"]["ok"],
        "kind": args.kind,
        "sha256": facts["source"]["sha256"],
        "bytes": facts["source"]["bytes"],
        "requiredKeys": facts["readiness"]["requiredKeys"],
        "missing": facts["readiness"].get("missing", []),
        "ambiguous": facts["readiness"].get("ambiguous", []),
        "failures": facts["readiness"].get("failures", []),
    }
    print(pretty_json(summary), end="")
    return EXIT_OK


def cmd_emit_registry(args: argparse.Namespace) -> int:
    webkit_facts, raw_webkit = _read_json_file(args.webkit_facts, "webkit facts")
    kernel_facts, raw_kernel = _read_json_file(args.kernel_facts, "kernel facts")
    registry, audit_doc, audit_bytes, registry_bytes = emit_registry_from_facts(
        webkit_facts, kernel_facts, raw_webkit, raw_kernel
    )
    _write_bytes(args.out, registry_bytes, "registry output")
    if args.audit_out:
        _write_bytes(args.audit_out, audit_bytes, "audit output")
    summary = {
        "schema": EMIT_SUMMARY_SCHEMA,
        "ok": True,
        "registryId": registry["registryId"],
        "registrySha256": registry["registrySha256"],
        "ownCalibration": registry["ownCalibration"],
        "consoleVerified": registry["consoleVerified"],
        "layoutProvenance": registry["layoutProvenance"],
        "factsSha256": registry["factsSha256"],
        "auditSha256": registry["auditSha256"],
        "offsetCount": len(registry["offsets"]),
        "syscallCount": len(registry["syscalls"]),
    }
    print(pretty_json(summary), end="")
    return EXIT_OK


def _load_facts_inputs(args: argparse.Namespace) -> tuple[dict[str, Any], dict[str, bytes]]:
    paths: list[str] = []
    for item in (args.facts or []):
        entries = item if isinstance(item, list) else [item]
        for entry in entries:
            paths.extend(part for part in entry.split(",") if part)
    if args.webkit_facts:
        paths.append(args.webkit_facts)
    if args.kernel_facts:
        paths.append(args.kernel_facts)
    if not paths:
        fail("MISSING_FACTS", "verify-registry needs --facts (pass webkit and libkernel facts files)")
    facts_by_kind: dict[str, Any] = {}
    raw_by_kind: dict[str, bytes] = {}
    for path in paths:
        doc, raw = _read_json_file(path, "facts")
        if not isinstance(doc, dict) or doc.get("schema") != FACTS_SCHEMA:
            fail("BAD_FACTS", f"facts file {path} has wrong schema")
        kind = doc.get("kind")
        if kind not in ("webkit", "libkernel"):
            fail("BAD_FACTS", f"facts file {path} has unknown kind {kind!r}")
        if kind in facts_by_kind:
            fail("DUPLICATE_FACTS", f"multiple facts files supplied for {kind}")
        facts_by_kind[kind] = doc
        raw_by_kind[kind] = raw
    if "webkit" not in facts_by_kind or "libkernel" not in facts_by_kind:
        fail("MISSING_FACTS", "verify-registry needs both webkit and libkernel facts files")
    return facts_by_kind, raw_by_kind


def cmd_verify_registry(args: argparse.Namespace) -> int:
    registry, _ = _read_json_file(args.registry, "registry")
    facts_by_kind, raw_by_kind = _load_facts_inputs(args)
    audit_doc = None
    audit_raw = None
    if args.audit:
        audit_doc, audit_raw = _read_json_file(args.audit, "audit")
    verified = verify_registry_object(
        registry,
        facts_by_kind,
        facts_raw_by_kind=raw_by_kind,
        audit_doc=audit_doc,
        audit_raw=audit_raw,
    )
    elf_checks: list[dict[str, Any]] = []
    for elf_path in args.elf or []:
        data = _read_file_bytes(elf_path, "ELF")
        sha = sha256_hex(data)
        kind = None
        for candidate in ("webkit", "libkernel"):
            if verified["sources"][candidate]["sha256"] == sha:
                if kind is not None:
                    fail("ELF_SOURCE_MISMATCH", "ELF hash matches both source kinds")
                kind = candidate
        if kind is None:
            fail(
                "ELF_SOURCE_MISMATCH",
                f"ELF {elf_path} hash {sha} matches neither registry source",
            )
        verify_elf_against_facts(kind, data, facts_by_kind[kind], verified)
        elf_checks.append({"kind": kind, "sha256": sha, "path": Path(elf_path).name, "ok": True})
    summary = {
        "schema": VERIFY_SUMMARY_SCHEMA,
        "ok": True,
        "registryId": verified["registryId"],
        "registrySha256": verified["registrySha256"],
        "ownCalibration": verified["ownCalibration"],
        "consoleVerified": verified["consoleVerified"],
        "layoutProvenance": verified["layoutProvenance"],
        "factsSha256": verified["factsSha256"],
        "auditSha256": verified["auditSha256"],
        "elfChecks": elf_checks,
    }
    print(pretty_json(summary), end="")
    return EXIT_OK


def cmd_diff_inherited(args: argparse.Namespace) -> int:
    registry, _ = _read_json_file(args.registry, "registry")
    try:
        profile_text = Path(args.profile).read_text(encoding="utf-8")
    except OSError as exc:
        fail("IO_ERROR", f"cannot read profile {args.profile}: {exc}", EXIT_USAGE)
    result = diff_inherited(registry, profile_text)
    print(pretty_json(result), end="")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="Offline PS5 14.42 calibration scanner/registry tool (facts only; no console contact).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a private 14.42 ELF into facts JSON")
    scan.add_argument("--kind", required=True, choices=["webkit", "libkernel"])
    scan.add_argument("--elf", required=True, help="private ELF path (outside repo)")
    scan.add_argument("--out", required=True, help="facts JSON output path")
    scan.add_argument(
        "--resolutions",
        default=None,
        help="optional analyst resolution JSON (rva, disassembly, note) for ambiguous patterns",
    )
    scan.set_defaults(func=cmd_scan)

    emit = sub.add_parser("emit-registry", help="emit a derived registry from facts JSON")
    emit.add_argument("--webkit-facts", required=True)
    emit.add_argument("--kernel-facts", required=True)
    emit.add_argument("--out", required=True)
    emit.add_argument("--audit-out", default=None, help="optional audit JSON output path")
    emit.set_defaults(func=cmd_emit_registry)

    verify = sub.add_parser("verify-registry", help="verify registry, facts, audit, and optional private ELFs")
    verify.add_argument("--registry", required=True)
    verify.add_argument(
        "--facts",
        action="append",
        nargs="+",
        default=[],
        help="facts JSON path(s); pass both webkit and libkernel files (repeatable)",
    )
    verify.add_argument("--webkit-facts", default=None, help="convenience webkit facts path")
    verify.add_argument("--kernel-facts", default=None, help="convenience libkernel facts path")
    verify.add_argument("--elf", action="append", default=[], help="optional private ELF to re-scan")
    verify.add_argument("--audit", default=None, help="optional audit JSON path to verify")
    verify.set_defaults(func=cmd_verify_registry)

    diff = sub.add_parser("diff-inherited", help="compare registry offsets to inherited profile")
    diff.add_argument("--registry", required=True)
    diff.add_argument("--profile", required=True)
    diff.set_defaults(func=cmd_diff_inherited)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except CalibrationError as exc:
        error = {
            "schema": "rs-calibration-error/1",
            "ok": False,
            "error": {"code": exc.code, "message": exc.message},
        }
        print(pretty_json(error), end="", file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    sys.exit(main())
