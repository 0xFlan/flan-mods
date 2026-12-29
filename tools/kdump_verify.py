#!/usr/bin/env python3.11
"""Golden 14.42/14.40 kernel-data dump verifier (offline, read-only).

This tool checks the two local data-only kernel dumps against pinned hashes
and structure.  It is a G0b oracle for the personal 14.42 jailbreak chain:
it never talks to a console, never reads kernel .text, and never marks an
exploit layer ready from data alone.

Exit codes: 0 pass, 2 usage/I/O, 3 mismatch.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path
from typing import Any

SCHEMA = "rs-kdump-verify/1"
DUMP_SIZE = 0x3184000
EXIT_OK = 0
EXIT_USAGE = 2
EXIT_MISMATCH = 3

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DUMPS = {
    "14.42": PROJECT_ROOT / "retail-stack" / "inputs" / "kstuff-dump" / "kernel_data.bin",
    "14.40": PROJECT_ROOT / "console-data" / "2026-12-25-fwdump" / "extracted" / "kernel_data.bin",
}

SYSENT_VEC_OFF = 0xDEDDB8
SYSENT_TABLE_OFF = 0x1BAA30
SYSENT_ENTRY_SIZE = 0x30
SYSENT_COUNT = 735
NPTXO_NEVER_CALL = "nptxo is out of scope for this verifier and is never called"

SYSENTVEC_STATIC_QWORDS = {
    0x60: 0x0000400000000800,
    0x70: 0x0000800000000000,
    0x78: 3,
    0xA0: 0x10209,
    0xC0: 0x4000,
    0xC8: 0x4000,
    0xD0: 0x4000,
    0xE0: 0x0000000800000000,
    0xE8: 0x4000,
    0xF0: 1,
}
SYSENTVEC_ZERO_QWORDS = (0x10, 0x18, 0x20, 0x50, 0x58, 0x68, 0x90, 0x98, 0xF8)

VMID_ARRAY_OFFSET = 0x2EFA570
VMID_RECORD_STRIDE = 0x100
VMID_RECORD_COUNT = 16
VMID_Q0_PATTERN = (
    0,
    0x20,
    2,
    3,
    4,
    5,
    0x20,
    0x20,
    0x20,
    0x20,
    0x20,
    0x20,
    0x20,
    0x20,
    0x20,
    0x20,
)
VMID_Q8_PATTERN = (
    0,
    0,
    0x33,
    0x38,
    0x39,
    0x3C,
    0x50,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
)
VMID_SHAPE = {
    "14.42": {
        "q5_base": 0x60CB0000,
        "q7_base": 0xFFFFFF8094EB0000,
        "q7_minus_q5": 0xFFFFFF8034200000,
    },
    "14.40": {
        "q5_base": 0x60CB0000,
        "q7_base": 0xFFFFFF80A02B0000,
        "q7_minus_q5": 0xFFFFFF803F600000,
    },
}

PAGERTAB_OFFSET = 0xE13E00
PAGERTAB_COUNT = 13
# data-relative pager-table pointers; identical in both pinned dumps.
PAGERTAB_RELATIVE = (
    0xE37170,
    0xDE2270,
    0x1546400,
    0x1556930,
    0x18BA740,
    0xE13DB8,
    0xE14A70,
    0x153DA50,
    0xE13DB8,
    0xE09DF0,
    0x18A2490,
    0x18B04F0,
    0x1556978,
)
PAGERTAB_SPECIAL = {2: 0x1546400, 5: 0xE13DB8, 7: 0x153DA50, 8: 0xE13DB8}
VM_PHYS_SEGS_OFFSET = 0x2A3D9A0
VM_PHYS_SEG_STRIDE = 0x28
VM_PHYS_SEG_COUNT = 9
VM_PHYS_SEG_ZERO_OFF = 0x168
VM_PHYS_SEG_GAP = (0x64000000, 0x6482C000)

KLOG_DIPSW161_LINE = "dipsw(161) == 0 NPTXO Path Enabled"
KLOG_DIPSW161_SHA256 = "6646de912b7f305b8850276f95b7a656af81cecbe1ce5e13bbe01cf033869ecb"
KLOG_DEFAULT_1442 = (
    PROJECT_ROOT / "dist-github" / "ps5-save-manager" / "kernel-dump-14.42" / "klog.txt"
)

PAID_FALLBACK_OFFSET = 0x20A4690
PAID_MAX_SLOTS = 200
PAID_EXPECTED_ENTRIES = (
    0x4400001084C21638,
    0x4500001084C21638,
    0x4400001084C20E26,
    0x4500001084C20E26,
    0x4400000E8626B09F,
    0x4500000E8626B09F,
    0x4400001084D81DC9,
    0x4500001084D81DC9,
    0x4400001084D85A49,
    0x4500001084D85A49,
)
PAID_TAIL_END = PAID_FALLBACK_OFFSET + 8 + PAID_MAX_SLOTS * 8

CALIBRATION_PATHS = {
    "14.42": PROJECT_ROOT / "console-data" / "2026-12-25-fwdump-1442" / "kernel-calibration-14.42.json",
    "14.40": PROJECT_ROOT / "console-data" / "2026-12-25-fwdump" / "kernel-calibration-14.40.json",
}
CALIBRATION_SHA256 = {
    "14.42": "426528ffa8155ba92f55727b51cf28ddb50268997386c291a39ebcf97da6fc83",
    "14.40": "6f9f6ce08702b1c018e701d543cce5cb231e47ff603840ae97f043ff9fe50b5b",
}

# The 18 calibration fields are recorded with their dump-fixed values.  Runtime
# pointer and record-only fields are still checked for shape / recorded only.
FIELDS_18 = {
    "allproc": {"offset": 0x28D9EA0, "width": 8, "kind": "runtime_pointer"},
    "security_flags": {"offset": 0xDA4064, "width": 8, "kind": "record_only"},
    "qa_flags": {"offset": 0xDA4088, "width": 8, "kind": "record_only"},
    "utoken_flags": {"offset": 0xDA40F0, "width": 4, "kind": "record_only"},
    "targetid": {"offset": 0xDA406D, "width": 4, "kind": "record_only"},
    "rootvnode": {"offset": 0x315B510, "width": 8, "kind": "runtime_pointer"},
    "bus_data_devices": {"offset": 0x20A8878, "width": 8, "kind": "runtime_pointer"},
    "prison0": {"offset": 0x1F46FE0, "width": 8, "kind": "static_address_anchor"},
    "pidhash_mask": {"offset": 0x28D9E30, "width": 8, "kind": "static"},
    "pidhashtbl": {"offset": 0x28D9E38, "width": 8, "kind": "runtime_pointer"},
    "pipe_ops": {"offset": 0x188F7D0, "width": 8, "kind": "per_build_text_pointer"},
    "shmops": {"offset": 0x188FC98, "width": 8, "kind": "per_build_text_pointer"},
    "lockcls": {"offset": 0x188D910, "width": 8, "kind": "static"},
    "vmid_table": {"offset": 0x2EFA570, "width": 8, "kind": "static_zero_first_qword"},
    "stack_guard": {"offset": 0x2C6C310, "width": 8, "kind": "boot_random_record_only"},
    "dmap1": {"offset": 0x2E99294, "width": 4, "kind": "runtime_structure"},
    "dmap2": {"offset": 0x2E99298, "width": 4, "kind": "runtime_structure"},
    "mini_syscore_hdr": {"offset": 0xF55168, "width": 8, "kind": "static"},
}

SPECS: dict[str, dict[str, Any]] = {
    "14.42": {
        "firmware": "14.42",
        "fw_hex": 0x14420001,
        "sha256": "46e735c5d3deb6a9693f451f8d2c549f1dd661aa4eb52683b93d17e6d1077c51",
        "size": DUMP_SIZE,
        "text_base": 0xFFFFFFFF9DC60000,
        "data_base": 0xFFFFFFFF9E940000,
        "static_text_base": 0xFFFFFFFF80210000,
        "static_data_base": 0xFFFFFFFF80EF0000,
        "slide": 0x1DA50000,
        "dmap": 0xFFFFFAF700000000,
        "dmap1": 0x1F5,
        "dmap2": 0x1DC,
        "sysent_digest": "1eef3a25dc92e0fc91c303146aa7aaeb61acebee640503dcb782faf00247f16d",
        "nosys_off": 0x255680,
        "selected_sysent": {
            5: {"name": "open", "narg": 3, "off": 0x255730},
            20: {"name": "getpid", "narg": 0, "off": 0x255228},
            24: {"name": "getuid", "narg": 0, "off": 0x255250},
            25: {"name": "geteuid", "narg": 0, "off": 0x255258},
            54: {"name": "ioctl", "narg": 3, "off": 0x2557D8},
            74: {"name": "mprotect", "narg": 3, "off": 0x255808},
            477: {"name": "mmap", "narg": 6, "off": 0x255BA0},
            480: {"name": "ftruncate", "narg": 2, "off": 0x255BB8},
            482: {"name": "shm_open", "narg": 3, "off": 0x255BC8},
            533: {"name": "jitshm_create", "narg": 3, "off": 0x255C10},
            534: {"name": "jitshm_alias", "narg": 2, "off": 0x255C18},
            585: {"name": "is_in_sandbox", "narg": 0, "off": 0x255D18},
            687: {"name": "pipe2", "narg": 2, "off": 0x2562E8},
        },
        "numeric_sysent": {
            # Numbers/arities/handlers only. Names are NOT assigned here.
            1: {"narg": 1, "off": 0x255710},
            2: {"narg": 0, "off": 0x255718},
            3: {"narg": 3, "off": 0x255720},
            4: {"narg": 3, "off": 0x255728},
            6: {"narg": 1, "off": 0x255738},
            7: {"narg": 4, "off": 0x255740},
            59: {"narg": 3, "off": 0x2557F0},
            73: {"narg": 2, "off": 0x255800},
            133: {"narg": 6, "off": 0x255908},
            203: {"narg": 2, "off": 0x255988},
            563: {"narg": 1, "off": 0x255CE8},
            588: {"narg": 3, "off": 0x255D28},
        },
        "ops": {
            "pipe_ops": {
                "off": 0x188F7D0,
                "static_va": 0xFFFFFFFF8277F7D0,
                "q": [0x265078, 0x265080, 0x263FD0, 0x25FFF8],
            },
            "shmops": {
                "off": 0x188FC98,
                "static_va": 0xFFFFFFFF8277FC98,
                "q": [0x265088, 0x265090, 0x263FD8, 0x260000],
            },
        },
        "sysentvec_extra": {
            0x28: 0xFFFFFFFF9DEB5600,
            0x30: 0xFFFFFFFF9DEBFC50,
            0x38: 0xFFFFFFFF9DEA4000,
            0x40: 0xFFFFFFFF9F71456E,
            0x48: 0xFFFFFFFF9EF1A6EE,
            0x80: 0xFFFFFFFF9DEC3E80,
            0x88: 0xFFFFFFFF9DEC0C18,
        },
        "vmid6": {
            "q0": 0x20,
            "q5": 0x60CC8000,
            "q6": 0x60CC8000,
            "q7": 0xFFFFFF8094EC8000,
            "q8": 0x50,
            "q9": 0xFFFFFAF73B710578,
        },
        "build_off": 0xDD4380,
        "build_string": "r231233/releases/14.42 Dec 10 2026 11:49:12",
        "static_values": {
            "pidhash_mask": 0xFF,
            "lockcls": 0xC800000190,
            "mini_syscore_hdr": 0x32010110EEF51454,
            "prison0": 0x0,
            "vmid_table_first_q": 0x0,
        },
        "pinned_values": {
            "allproc": 0xFFFFFAFB3B300CF0,
            "security_flags": 0x0100000000000017,
            "qa_flags": 0x10300,
            "utoken_flags": 0x1,
            "targetid": 0x341A0082,
            "rootvnode": 0xFFFFFAF701CE1680,
            "bus_data_devices": 0xFFFFFAF701786000,
            "prison0": 0x0,
            "pidhash_mask": 0xFF,
            "pidhashtbl": 0xFFFFFAF701764000,
            "lockcls": 0xC800000190,
            "vmid_table": 0x0,
            "stack_guard": 0x4477471D19DD3FFC,
            "dmap1": 0x1F5,
            "dmap2": 0x1DC,
            "mini_syscore_hdr": 0x32010110EEF51454,
        },
    },
    "14.40": {
        "firmware": "14.40",
        "fw_hex": 0x14400005,
        "sha256": "18d1d823863b66d86ed6303cf5b2785cdce1cafc75ca4dd13db20ab1515cd83a",
        "size": DUMP_SIZE,
        "text_base": 0xFFFFFFFF81CF0000,
        "data_base": 0xFFFFFFFF829D0000,
        "static_text_base": 0xFFFFFFFF80210000,
        "static_data_base": 0xFFFFFFFF80EF0000,
        "slide": 0x1AE0000,
        "dmap": 0xFFFFB3C500000000,
        "dmap1": 0x167,
        "dmap2": 0x114,
        "sysent_digest": "f4c99c639b999378eae2bc542758f6c3559f242fbafc2733ea3cf7db74ef89bb",
        "nosys_off": 0x2554D0,
        "selected_sysent": {
            5: {"name": "open", "narg": 3, "off": 0x255580},
            20: {"name": "getpid", "narg": 0, "off": 0x255078},
            24: {"name": "getuid", "narg": 0, "off": 0x2550A0},
            25: {"name": "geteuid", "narg": 0, "off": 0x2550A8},
            54: {"name": "ioctl", "narg": 3, "off": 0x255628},
            74: {"name": "mprotect", "narg": 3, "off": 0x255658},
            477: {"name": "mmap", "narg": 6, "off": 0x2559F0},
            480: {"name": "ftruncate", "narg": 2, "off": 0x255A08},
            482: {"name": "shm_open", "narg": 3, "off": 0x255A18},
            533: {"name": "jitshm_create", "narg": 3, "off": 0x255A60},
            534: {"name": "jitshm_alias", "narg": 2, "off": 0x255A68},
            585: {"name": "is_in_sandbox", "narg": 0, "off": 0x255B68},
            687: {"name": "pipe2", "narg": 2, "off": 0x256138},
        },
        "numeric_sysent": {
            # Numbers/arities/handlers only. Names are NOT assigned here.
            1: {"narg": 1, "off": 0x255560},
            2: {"narg": 0, "off": 0x255568},
            3: {"narg": 3, "off": 0x255570},
            4: {"narg": 3, "off": 0x255578},
            6: {"narg": 1, "off": 0x255588},
            7: {"narg": 4, "off": 0x255590},
            59: {"narg": 3, "off": 0x255640},
            73: {"narg": 2, "off": 0x255650},
            133: {"narg": 6, "off": 0x255758},
            203: {"narg": 2, "off": 0x2557D8},
            563: {"narg": 1, "off": 0x255B38},
            588: {"narg": 3, "off": 0x255B78},
        },
        "ops": {
            "pipe_ops": {
                "off": 0x188F7D0,
                "static_va": 0xFFFFFFFF8277F7D0,
                "q": [0x265BC8, 0x265BD0, 0x2661F0, 0x260408],
            },
            "shmops": {
                "off": 0x188FC98,
                "static_va": 0xFFFFFFFF8277FC98,
                "q": [0x265BD8, 0x265BE0, 0x2661F8, 0x260410],
            },
        },
        "sysentvec_extra": {
            0x28: 0xFFFFFFFF81F45450,
            0x30: 0xFFFFFFFF81F4FC80,
            0x38: 0xFFFFFFFF81F34000,
            0x40: 0xFFFFFFFF837A456E,
            0x48: 0xFFFFFFFF82FAA5B2,
            0x80: 0xFFFFFFFF81F53FB0,
            0x88: 0xFFFFFFFF81F51118,
        },
        "vmid6": {
            "q0": 0x20,
            "q5": 0x60CC8000,
            "q6": 0x60CC8000,
            "q7": 0xFFFFFF80A02C8000,
            "q8": 0x50,
            "q9": 0xFFFFB3C50C3860D0,
        },
        "build_off": 0xDD4380,
        "build_string": "r231030/releases/14.40 Nov 25 2026 02:17:23",
        "static_values": {
            "pidhash_mask": 0xFF,
            "lockcls": 0xC800000190,
            "mini_syscore_hdr": 0x32010110EEF51454,
            "prison0": 0x0,
            "vmid_table_first_q": 0x0,
        },
        "pinned_values": {
            "allproc": 0xFFFFB3C92ED80000,
            "security_flags": 0x0100000000000017,
            "qa_flags": 0x10300,
            "utoken_flags": 0x1,
            "targetid": 0x341A0082,
            "rootvnode": 0xFFFFB3C50C34C5A0,
            "bus_data_devices": 0xFFFFB3C50A786900,
            "prison0": 0x0,
            "pidhash_mask": 0xFF,
            "pidhashtbl": 0xFFFFB3C50A765000,
            "lockcls": 0xC800000190,
            "vmid_table": 0x0,
            "stack_guard": 0xBEC6CD674B50C1A2,
            "dmap1": 0x167,
            "dmap2": 0x114,
            "mini_syscore_hdr": 0x32010110EEF51454,
        },
    },
}

READY_LAYERS = {
    "entry": False,
    "arw": False,
    "r3": False,
    "gpu_abi": False,
    "kernel_r4.k1a": False,
    "kernel_r4.k2": False,
    "kernel_r4.k1b": False,
    "kernel_r5.own_page": False,
    "kernel_r5.k4": False,
    "kernel_r5.k4b": False,
    "loader": False,
    "delivery": False,
}


class VerifyError(Exception):
    """Named verification or I/O error with a CLI exit code."""

    def __init__(self, code: str, message: str, exit_code: int = EXIT_MISMATCH):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.exit_code = exit_code


def _check(condition: bool, code: str, message: str) -> None:
    if not condition:
        raise VerifyError(code, message)


def _slice(data: bytes, offset: int, length: int, label: str) -> bytes:
    if offset < 0 or length < 0 or offset + length > len(data):
        raise VerifyError(
            "BOUNDS",
            f"{label}: range 0x{offset:x}+0x{length:x} outside dump 0x{len(data):x}",
        )
    return data[offset : offset + length]


def read_u32(data: bytes, offset: int, label: str) -> int:
    return struct.unpack_from("<I", _slice(data, offset, 4, label), 0)[0]


def read_u64(data: bytes, offset: int, label: str) -> int:
    return struct.unpack_from("<Q", _slice(data, offset, 8, label), 0)[0]


def is_kernel_pointer(value: int) -> bool:
    return value >= 0xFFFF800000000000 and value <= 0xFFFFFFFFFFFFFFFF


def is_userland_pointer(value: int) -> bool:
    return 0 < value < 0x0000800000000000


def _is_page_aligned(value: int, alignment: int = 0x1000) -> bool:
    return value != 0 and (value & (alignment - 1)) == 0


def verify_info_txt(fw: str, path: Path) -> dict[str, Any]:
    """Verify adjacent info.txt when present (optional for copied test dumps)."""
    spec = SPECS[fw]
    info_path = path.parent / "info.txt"
    if not info_path.exists():
        return {"present": False, "checked": False}
    try:
        text = info_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise VerifyError("IO_ERROR", f"cannot read {info_path}: {exc}", EXIT_USAGE)
    found: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            found[key.strip()] = value.strip()
    if "fw" not in found or "kernel_text_base" not in found or "kernel_data_base" not in found:
        raise VerifyError("INFO_MISMATCH", f"{info_path} lacks fw/text/data base fields")
    try:
        fw_hex = int(found["fw"], 16)
        text_base = int(found["kernel_text_base"], 16)
        data_base = int(found["kernel_data_base"], 16)
    except ValueError as exc:
        raise VerifyError("INFO_MISMATCH", f"{info_path} has a malformed number: {exc}")
    _check(fw_hex == spec["fw_hex"], "INFO_MISMATCH", f"fw {fw_hex:#x} != {spec['fw_hex']:#x}")
    _check(text_base == spec["text_base"], "INFO_MISMATCH", f"text base {text_base:#x} mismatch")
    _check(data_base == spec["data_base"], "INFO_MISMATCH", f"data base {data_base:#x} mismatch")
    return {"present": True, "checked": True, "fw": hex(fw_hex), "text_base": hex(text_base), "data_base": hex(data_base)}


def verify_sysent(fw: str, data: bytes) -> dict[str, Any]:
    spec = SPECS[fw]
    sv_size = read_u64(data, SYSENT_VEC_OFF, "sysentvec.sv_size")
    sv_table = read_u64(data, SYSENT_VEC_OFF + 8, "sysentvec.sv_table")
    expected_table = spec["data_base"] + SYSENT_TABLE_OFF
    _check(sv_size == SYSENT_COUNT, "SYSENT_MISMATCH", f"sv_size {sv_size:#x} != 0x2df")
    _check(sv_table == expected_table, "SYSENT_MISMATCH", f"sv_table {sv_table:#x} != {expected_table:#x}")
    table_bytes = _slice(data, SYSENT_TABLE_OFF, SYSENT_COUNT * SYSENT_ENTRY_SIZE, "sysent")
    digest = hashlib.sha256(table_bytes).hexdigest()
    _check(digest == spec["sysent_digest"], "SYSENT_MISMATCH", f"sysent table digest {digest} mismatch")

    nosys = spec["text_base"] + spec["nosys_off"]
    nosys_count = 0
    max_narg = 0
    for index in range(SYSENT_COUNT):
        entry = SYSENT_TABLE_OFF + index * SYSENT_ENTRY_SIZE
        narg = read_u32(data, entry, f"sysent[{index}].narg")
        call = read_u64(data, entry + 8, f"sysent[{index}].sy_call")
        _check(narg <= 8, "SYSENT_MISMATCH", f"sysent[{index}].narg={narg} > 8")
        max_narg = max(max_narg, narg)
        _check(
            spec["text_base"] <= call < spec["data_base"],
            "SYSENT_MISMATCH",
            f"sysent[{index}].sy_call {call:#x} outside text range",
        )
        if call == nosys:
            nosys_count += 1
    _check(nosys_count == 239, "SYSENT_MISMATCH", f"nosys count {nosys_count} != 239")
    _check(max_narg == 8, "SYSENT_MISMATCH", f"max narg {max_narg} != 8")
    for number, expected in spec["selected_sysent"].items():
        entry = SYSENT_TABLE_OFF + number * SYSENT_ENTRY_SIZE
        narg = read_u32(data, entry, f"sysent[{number}].narg")
        call = read_u64(data, entry + 8, f"sysent[{number}].sy_call")
        _check(narg == expected["narg"], "SYSENT_MISMATCH", f"sysent[{number}] narg {narg} mismatch")
        _check(
            call == spec["text_base"] + expected["off"],
            "SYSENT_MISMATCH",
            f"sysent[{number}] {expected['name']} call {call:#x} mismatch",
        )
    numeric_out: dict[str, Any] = {}
    for number, expected in spec["numeric_sysent"].items():
        _check(
            number not in spec["selected_sysent"],
            "INTERNAL",
            f"sysent[{number}] is both named and numeric-only",
        )
        entry = SYSENT_TABLE_OFF + number * SYSENT_ENTRY_SIZE
        narg = read_u32(data, entry, f"sysent[{number}].narg")
        call = read_u64(data, entry + 8, f"sysent[{number}].sy_call")
        _check(narg == expected["narg"], "SYSENT_MISMATCH", f"sysent[{number}] narg {narg} mismatch")
        _check(
            call == spec["text_base"] + expected["off"],
            "SYSENT_MISMATCH",
            f"sysent[{number}] numeric handler call {call:#x} mismatch",
        )
        numeric_out[str(number)] = {
            "narg": narg,
            "handler": hex(call),
            "label": "numeric-only",
        }
    return {
        "passed": True,
        "sv_size": hex(sv_size),
        "sv_table": hex(sv_table),
        "count": SYSENT_COUNT,
        "nosys_count": nosys_count,
        "max_narg": max_narg,
        "table_sha256": digest,
        "selected": {
            str(number): {
                "name": item["name"],
                "narg": item["narg"],
                "handler": hex(spec["text_base"] + item["off"]),
            }
            for number, item in spec["selected_sysent"].items()
        },
        "numeric": numeric_out,
    }


def verify_sysentvec_extra(fw: str, data: bytes) -> dict[str, Any]:
    spec = SPECS[fw]
    observed: dict[str, str] = {}
    for rel, expected in spec["sysentvec_extra"].items():
        offset = SYSENT_VEC_OFF + rel
        value = read_u64(data, offset, f"sysentvec+0x{rel:x}")
        _check(value == expected, "SYSENTVEC_MISMATCH", f"sysentvec+0x{rel:x} {value:#x} != {expected:#x}")
        observed[f"+0x{rel:x}"] = hex(value)
    return {"passed": True, "pointers": observed, "note": "per-build values; not a uniform delta"}


def verify_sysentvec_static(fw: str, data: bytes) -> dict[str, Any]:
    """Check dump-shape static scalar/zero slots of sysentvec (not a KASLR anchor)."""
    if fw not in SPECS:  # pragma: no cover - guard against a bad caller
        raise VerifyError("USAGE", f"unknown firmware {fw!r}", EXIT_USAGE)
    spec = SPECS[fw]
    observed: dict[str, str] = {}
    for rel, expected in SYSENTVEC_STATIC_QWORDS.items():
        value = read_u64(data, SYSENT_VEC_OFF + rel, f"sysentvec+0x{rel:x}")
        _check(
            value == expected,
            "SYSENTVEC_MISMATCH",
            f"sysentvec+0x{rel:x} {value:#x} != {expected:#x}",
        )
        observed[f"+0x{rel:x}"] = hex(value)
    zero_slots: list[str] = []
    for rel in SYSENTVEC_ZERO_QWORDS:
        value = read_u64(data, SYSENT_VEC_OFF + rel, f"sysentvec+0x{rel:x}")
        _check(value == 0, "SYSENTVEC_MISMATCH", f"sysentvec+0x{rel:x} {value:#x} != 0")
        zero_slots.append(f"+0x{rel:x}")
    return {
        "passed": True,
        "shape_only": True,
        "static_slots": observed,
        "zero_slots": zero_slots,
        "note": "golden-dump shape checks only; not a KASLR anchor or pre-write gate",
    }


def verify_ops(fw: str, data: bytes) -> dict[str, Any]:
    spec = SPECS[fw]
    out: dict[str, Any] = {}
    for name, item in spec["ops"].items():
        slot = item["off"]
        static_va = item["static_va"]
        _check(
            spec["static_data_base"] + slot == static_va,
            "OPS_MISMATCH",
            f"{name}: static_data_base+offset != static_va",
        )
        _check(
            spec["data_base"] + slot == static_va + spec["slide"],
            "OPS_MISMATCH",
            f"{name}: runtime address arithmetic mismatch",
        )
        qwords = [read_u64(data, slot + 8 * i, f"{name}[{i}]") for i in range(len(item["q"]))]
        expected = [spec["text_base"] + off for off in item["q"]]
        _check(qwords == expected, "OPS_MISMATCH", f"{name} qwords {qwords} != {expected}")
        _check(qwords[0] != spec["data_base"] + slot, "OPS_MISMATCH", f"{name} q0 is a table pointer")
        _check(
            spec["text_base"] <= qwords[0] < spec["data_base"],
            "OPS_MISMATCH",
            f"{name} q0 is not a text pointer",
        )
        out[name] = {
            "passed": True,
            "slot_offset": hex(slot),
            "static_va": hex(static_va),
            "runtime_va": hex(spec["data_base"] + slot),
            "qwords": [hex(q) for q in qwords],
        }
    return out


def verify_pagertab(fw: str, data: bytes) -> dict[str, Any]:
    spec = SPECS[fw]
    values = [
        read_u64(data, PAGERTAB_OFFSET + 8 * index, f"pagertab[{index}]")
        for index in range(PAGERTAB_COUNT)
    ]
    expected = [spec["data_base"] + rel for rel in PAGERTAB_RELATIVE]
    for index, (value, want) in enumerate(zip(values, expected)):
        _check(
            value == want,
            "PAGERTAB_MISMATCH",
            f"pagertab[{index}] {value:#x} != {want:#x}",
        )
    _check(values[5] == values[8], "PAGERTAB_MISMATCH", "pagertab[5] != pagertab[8]")
    for index, rel in PAGERTAB_SPECIAL.items():
        _check(
            values[index] == spec["data_base"] + rel,
            "PAGERTAB_MISMATCH",
            f"pagertab[{index}] special anchor mismatch",
        )
    return {
        "passed": True,
        "offset": hex(PAGERTAB_OFFSET),
        "count": PAGERTAB_COUNT,
        "data_relative": [hex(value - spec["data_base"]) for value in values],
        "static_va": hex(spec["static_data_base"] + PAGERTAB_OFFSET),
        "runtime_va": hex(spec["data_base"] + PAGERTAB_OFFSET),
        "special": {
            "2": hex(values[2]),
            "5_eq_8": values[5] == values[8],
            "7": hex(values[7]),
        },
        "note": "golden-dump pointer table shape; K2 requires live readback",
    }


def verify_vm_phys_segs(fw: str, data: bytes) -> dict[str, Any]:
    spec = SPECS[fw]
    entries: list[dict[str, str]] = []
    prev_end = 0
    for index in range(VM_PHYS_SEG_COUNT):
        off = VM_PHYS_SEGS_OFFSET + index * VM_PHYS_SEG_STRIDE
        start = read_u64(data, off, f"vm_phys_segs[{index}].start")
        end = read_u64(data, off + 8, f"vm_phys_segs[{index}].end")
        dmap = read_u64(data, off + 0x10, f"vm_phys_segs[{index}].dmap")
        zero = read_u64(data, off + 0x18, f"vm_phys_segs[{index}].zero")
        data_ptr = read_u64(data, off + 0x20, f"vm_phys_segs[{index}].data")
        _check(start < end, "VM_PHYS_SEGS_MISMATCH", f"segment {index} start >= end")
        _check(
            _is_page_aligned(start) and _is_page_aligned(end),
            "VM_PHYS_SEGS_MISMATCH",
            f"segment {index} not page aligned",
        )
        if index:
            _check(prev_end <= start, "VM_PHYS_SEGS_MISMATCH", f"segment {index} overlaps previous")
        _check(is_kernel_pointer(dmap), "VM_PHYS_SEGS_MISMATCH", f"segment {index} dmap not canonical")
        _check(zero == 0, "VM_PHYS_SEGS_MISMATCH", f"segment {index} q3 {zero:#x} != 0")
        _check(is_kernel_pointer(data_ptr), "VM_PHYS_SEGS_MISMATCH", f"segment {index} data ptr not canonical")
        entries.append(
            {
                "start": hex(start),
                "end": hex(end),
                "dmap": hex(dmap),
                "data": hex(data_ptr),
            }
        )
        prev_end = end
    term_off = VM_PHYS_SEGS_OFFSET + VM_PHYS_SEG_ZERO_OFF
    _check(VM_PHYS_SEG_ZERO_OFF == VM_PHYS_SEG_COUNT * VM_PHYS_SEG_STRIDE, "INTERNAL", "segment zero offset mismatch")
    for rel in range(0, VM_PHYS_SEG_STRIDE, 8):
        value = read_u64(data, term_off + rel, f"vm_phys_segs.term+0x{rel:x}")
        _check(value == 0, "VM_PHYS_SEGS_MISMATCH", f"terminator +0x{rel:x} {value:#x} != 0")
    gap_start, gap_end = VM_PHYS_SEG_GAP
    seg4_end = read_u64(data, VM_PHYS_SEGS_OFFSET + 4 * VM_PHYS_SEG_STRIDE + 8, "seg4.end")
    seg5_start = read_u64(data, VM_PHYS_SEGS_OFFSET + 5 * VM_PHYS_SEG_STRIDE, "seg5.start")
    _check(
        seg4_end == gap_start and seg5_start == gap_end,
        "VM_PHYS_SEGS_MISMATCH",
        f"gap {seg4_end:#x}-{seg5_start:#x} != {gap_start:#x}-{gap_end:#x}",
    )
    return {
        "passed": True,
        "offset": hex(VM_PHYS_SEGS_OFFSET),
        "stride": hex(VM_PHYS_SEG_STRIDE),
        "count": VM_PHYS_SEG_COUNT,
        "zero_terminator_offset": hex(term_off),
        "gap": [hex(gap_start), hex(gap_end)],
        "entries": entries,
        "note": "boot-time physical layout; entries vary per boot, gap/count/shape are gated",
    }


def verify_klog_dipsw(path: Path, *, expected_sha256: str | None = None) -> dict[str, Any]:
    path = Path(path)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise VerifyError("KLOG_MISMATCH", f"cannot read klog {path}: {exc}")
    digest = hashlib.sha256(raw).hexdigest()
    if expected_sha256 is not None:
        _check(
            digest == expected_sha256,
            "KLOG_MISMATCH",
            f"klog sha256 {digest} != {expected_sha256}",
        )
    text = raw.decode("utf-8", errors="replace")
    matches = [
        (line_no, line.strip())
        for line_no, line in enumerate(text.splitlines(), start=1)
        if line.strip() == KLOG_DIPSW161_LINE
    ]
    _check(len(matches) == 1, "KLOG_MISMATCH", f"dipsw(161) line count {len(matches)} != 1")
    line_no, line = matches[0]
    return {
        "passed": True,
        "present": True,
        "checked": True,
        "record_only": True,
        "path": str(path),
        "sha256": digest,
        "line_no": line_no,
        "line": line,
        "nptxo_path_enabled_logged": True,
        "nptxo_call_authorized": False,
        "note": "log state only; nptxo is never called and this is never a gate",
    }


def verify_pmap_dmap(fw: str, data: bytes) -> dict[str, Any]:
    spec = SPECS[fw]
    store = 0x2E98FF8
    pm_pml4 = read_u64(data, store + 0x20, "kernel_pmap_store.pm_pml4")
    pm_cr3 = read_u64(data, store + 0x28, "kernel_pmap_store.pm_cr3")
    dmap1 = read_u32(data, 0x2E99294, "dmap1")
    dmap2 = read_u32(data, 0x2E99298, "dmap2")
    _check(is_kernel_pointer(pm_pml4), "PMAP_MISMATCH", f"pm_pml4 {pm_pml4:#x} not canonical")
    _check(_is_page_aligned(pm_pml4), "PMAP_MISMATCH", f"pm_pml4 {pm_pml4:#x} not page aligned")
    _check(pm_cr3 != 0 and _is_page_aligned(pm_cr3), "PMAP_MISMATCH", f"pm_cr3 {pm_cr3:#x} invalid")
    _check(dmap1 == spec["dmap1"] and dmap2 == spec["dmap2"], "PMAP_MISMATCH", "dmap1/dmap2 mismatch")
    diff = (pm_pml4 - pm_cr3) & 0xFFFFFFFFFFFFFFFF
    formula = 0xFFFF800000000000 | (dmap1 << 39) | (dmap2 << 30)
    _check(diff == formula, "PMAP_MISMATCH", f"pm_pml4-pm_cr3 {diff:#x} != dmap formula {formula:#x}")
    _check(diff == spec["dmap"], "PMAP_MISMATCH", f"dmap {diff:#x} != pinned {spec['dmap']:#x}")
    _check(is_kernel_pointer(diff), "PMAP_MISMATCH", "dmap is not a canonical kernel address")
    return {
        "passed": True,
        "kernel_pmap_store": hex(store),
        "pm_pml4": hex(pm_pml4),
        "pm_cr3": hex(pm_cr3),
        "dmap1": hex(dmap1),
        "dmap2": hex(dmap2),
        "dmap": hex(diff),
        "dmap_formula": hex(formula),
        "note": "boot-specific runtime structure; never reuse dump DMAP at runtime",
    }


def verify_vmid(fw: str, data: bytes) -> dict[str, Any]:
    spec = SPECS[fw]
    base = VMID_ARRAY_OFFSET
    stride = VMID_RECORD_STRIDE
    count = VMID_RECORD_COUNT
    records: list[dict[str, str]] = []
    q0_values: list[int] = []
    q5_values: list[int] = []
    q7_values: list[int] = []
    q8_values: list[int] = []
    for index in range(count):
        off = base + index * stride
        q0 = read_u64(data, off, f"vmid[{index}].q0")
        q3 = read_u64(data, off + 0x18, f"vmid[{index}].q3")
        q5 = read_u64(data, off + 0x28, f"vmid[{index}].q5")
        q6 = read_u64(data, off + 0x30, f"vmid[{index}].q6")
        q7 = read_u64(data, off + 0x38, f"vmid[{index}].q7")
        q8 = read_u64(data, off + 0x40, f"vmid[{index}].q8")
        _check(q3 == 1, "VMID_MISMATCH", f"vmid[{index}].q3 {q3:#x} != 1")
        _check(q5 != 0 and q6 != 0 and q5 == q6, "VMID_MISMATCH", f"vmid[{index}] q5/q6 invalid")
        _check(_is_page_aligned(q5), "VMID_MISMATCH", f"vmid[{index}] q5 {q5:#x} not page aligned")
        _check(is_kernel_pointer(q7), "VMID_MISMATCH", f"vmid[{index}] q7 {q7:#x} not canonical")
        q0_values.append(q0)
        q5_values.append(q5)
        q7_values.append(q7)
        q8_values.append(q8)
        records.append(
            {
                "index": str(index),
                "q0": hex(q0),
                "q3": hex(q3),
                "q5": hex(q5),
                "q6": hex(q6),
                "q7": hex(q7),
                "q8": hex(q8),
            }
        )

    shape = VMID_SHAPE[fw]
    _check(
        tuple(q0_values) == VMID_Q0_PATTERN,
        "VMID_MISMATCH",
        f"vmid q0 pattern mismatch: {[hex(v) for v in q0_values]}",
    )
    _check(
        tuple(q8_values) == VMID_Q8_PATTERN,
        "VMID_MISMATCH",
        f"vmid q8 pattern mismatch: {[hex(v) for v in q8_values]}",
    )
    for index in range(count):
        expected_q5 = shape["q5_base"] + index * 0x4000
        expected_q7 = shape["q7_base"] + index * 0x4000
        _check(
            q5_values[index] == expected_q5,
            "VMID_MISMATCH",
            f"vmid[{index}].q5 {q5_values[index]:#x} != {expected_q5:#x}",
        )
        _check(
            q7_values[index] == expected_q7,
            "VMID_MISMATCH",
            f"vmid[{index}].q7 {q7_values[index]:#x} != {expected_q7:#x}",
        )
        _check(
            (q7_values[index] - q5_values[index]) & 0xFFFFFFFFFFFFFFFF == shape["q7_minus_q5"],
            "VMID_MISMATCH",
            f"vmid[{index}] q7-q5 mismatch",
        )

    off6 = base + 6 * stride
    expected = spec["vmid6"]
    observed6 = {
        "q0": read_u64(data, off6, "vmid6.q0"),
        "q5": read_u64(data, off6 + 0x28, "vmid6.q5"),
        "q6": read_u64(data, off6 + 0x30, "vmid6.q6"),
        "q7": read_u64(data, off6 + 0x38, "vmid6.q7"),
        "q8": read_u64(data, off6 + 0x40, "vmid6.q8"),
        "q9": read_u64(data, off6 + 0x48, "vmid6.q9"),
    }
    _check(observed6["q0"] == expected["q0"], "VMID_MISMATCH", "vmid6.q0 mismatch")
    _check(observed6["q5"] == expected["q5"], "VMID_MISMATCH", "vmid6.q5 mismatch")
    _check(observed6["q6"] == expected["q6"], "VMID_MISMATCH", "vmid6.q6 mismatch")
    _check(observed6["q7"] == expected["q7"], "VMID_MISMATCH", "vmid6.q7 mismatch")
    _check(observed6["q8"] == expected["q8"], "VMID_MISMATCH", "vmid6.q8 mismatch")
    _check(observed6["q9"] == expected["q9"], "VMID_MISMATCH", "vmid6.q9 mismatch")
    return {
        "passed": True,
        "base_offset": hex(base),
        "stride": hex(stride),
        "record_count": count,
        "records": records,
        "shape": {
            "q0_pattern": len(VMID_Q0_PATTERN),
            "q8_pattern": len(VMID_Q8_PATTERN),
            "q5_base": hex(shape["q5_base"]),
            "q7_base": hex(shape["q7_base"]),
            "q7_minus_q5": hex(shape["q7_minus_q5"]),
            "note": "golden-dump shape checks only; absolute runtime addresses are not gated",
        },
        "vmid6": {key: hex(value) for key, value in observed6.items()},
        "note": "16 gvmspace records; q7/q9 are runtime in a live boot",
    }


def verify_paid_fallback_list(fw: str, data: bytes) -> dict[str, Any]:
    """Verify the XO PAID fallback list structure; record-only for A0/PAID."""
    count = read_u64(data, PAID_FALLBACK_OFFSET, "paid_fallback.count")
    _check(
        count == len(PAID_EXPECTED_ENTRIES),
        "PAID_MISMATCH",
        f"PAID fallback count {count} != {len(PAID_EXPECTED_ENTRIES)}",
    )
    entries = [
        read_u64(data, PAID_FALLBACK_OFFSET + 8 + 8 * index, f"paid_fallback[{index}]")
        for index in range(len(PAID_EXPECTED_ENTRIES))
    ]
    _check(
        tuple(entries) == PAID_EXPECTED_ENTRIES,
        "PAID_MISMATCH",
        f"PAID fallback entries {[hex(v) for v in entries]} != pinned list",
    )
    for index in range(0, len(entries), 2):
        lo = entries[index]
        hi = entries[index + 1]
        _check(
            (lo >> 56) == 0x44
            and (hi >> 56) == 0x45
            and (lo & ((1 << 56) - 1)) == (hi & ((1 << 56) - 1)),
            "PAID_MISMATCH",
            f"PAID fallback pair {index // 2} is not a matching 0x44/0x45 pair",
        )
    next_slot = read_u64(
        data,
        PAID_FALLBACK_OFFSET + 8 + 8 * len(PAID_EXPECTED_ENTRIES),
        "paid_fallback.next_slot",
    )
    _check(next_slot == 0, "PAID_MISMATCH", f"PAID fallback next slot {next_slot:#x} != 0")
    tail_start = PAID_FALLBACK_OFFSET + 8 + 8 * len(PAID_EXPECTED_ENTRIES)
    tail_slots = PAID_MAX_SLOTS - len(PAID_EXPECTED_ENTRIES)
    tail = _slice(data, tail_start, tail_slots * 8, "paid_fallback.zero_tail")
    _check(not any(tail), "PAID_MISMATCH", "PAID fallback 200-slot tail is not zero")
    _check(PAID_TAIL_END == tail_start + tail_slots * 8, "INTERNAL", "PAID bound constant mismatch")
    return {
        "passed": True,
        "record_only": True,
        "a0_open": True,
        "paid_authorized": False,
        "offset": hex(PAID_FALLBACK_OFFSET),
        "count": count,
        "entries": [hex(v) for v in entries],
        "next_slot_zero": True,
        "zero_tail_slots": tail_slots,
        "bound_end": hex(PAID_TAIL_END),
        "note": "record-only A0 item 2 evidence; A0 remains open and PAID is never authorized",
    }


def verify_security_record_only(fw: str, data: bytes) -> dict[str, Any]:
    """Record the post-jailbreak LOAD2 fields; never require security_flags == 0x17."""
    flags = read_u64(data, 0xDA4064, "security_flags")
    targetid = read_u32(data, 0xDA406D, "targetid")
    qa_flags = read_u64(data, 0xDA4088, "qa_flags")
    utoken_u32 = read_u32(data, 0xDA40F0, "utoken_flags")
    utoken_q = read_u64(data, 0xDA40EC, "utoken_qword")
    return {
        "passed": True,
        "record_only": True,
        "security_flags": hex(flags),
        "targetid": hex(targetid),
        "qa_flags": hex(qa_flags),
        "utoken_flags_u32": hex(utoken_u32),
        "utoken_qword": hex(utoken_q),
        "clean_boot_baseline_known": False,
        "used_as_prewrite_gate": False,
        "note": "post-jailbreak dump signature; record only, never gate a write on 0x17",
    }


def verify_static_fields(fw: str, data: bytes) -> dict[str, Any]:
    spec = SPECS[fw]
    expected = spec["static_values"]
    values = {
        "pidhash_mask": read_u64(data, 0x28D9E30, "pidhash_mask"),
        "lockcls": read_u64(data, 0x188D910, "lockcls"),
        "mini_syscore_hdr": read_u64(data, 0xF55168, "mini_syscore_hdr"),
        "prison0": read_u64(data, 0x1F46FE0, "prison0"),
        "vmid_table_first_q": read_u64(data, 0x2EFA570, "vmid_table[0]"),
    }
    for name, want in expected.items():
        _check(values[name] == want, "STATIC_MISMATCH", f"{name} {values[name]:#x} != {want:#x}")
    prison_static = spec["static_data_base"] + 0x1F46FE0
    _check(prison_static == 0xFFFFFFFF82E36FE0, "STATIC_MISMATCH", "prison0 static anchor mismatch")
    _check(
        spec["data_base"] + 0x1F46FE0 == prison_static + spec["slide"],
        "STATIC_MISMATCH",
        "prison0 runtime address mismatch",
    )
    return {
        "passed": True,
        "values": {key: hex(value) for key, value in values.items()},
        "prison0_static": hex(prison_static),
        "prison0_runtime": hex(spec["data_base"] + 0x1F46FE0),
        "note": "prison0 is an address anchor; its content is zero and is not a pointer",
    }


def verify_build(fw: str, data: bytes) -> dict[str, Any]:
    spec = SPECS[fw]
    raw = _slice(data, spec["build_off"], 128, "kernel build string")
    raw = raw.split(b"\x00", 1)[0]
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        raise VerifyError("BUILD_MISMATCH", "build string is not ASCII")
    _check(text == spec["build_string"], "BUILD_MISMATCH", f"build string {text!r} mismatch")
    return {"passed": True, "offset": hex(spec["build_off"]), "string": text}


def verify_fields(fw: str, data: bytes) -> dict[str, Any]:
    spec = SPECS[fw]
    pinned = spec["pinned_values"]
    out: dict[str, Any] = {}
    for name, meta in FIELDS_18.items():
        offset = meta["offset"]
        width = meta["width"]
        if width == 8:
            value = read_u64(data, offset, name)
        elif width == 4:
            value = read_u32(data, offset, name)
        else:  # pragma: no cover - guard against a bad table edit
            raise VerifyError("INTERNAL", f"bad field width for {name}")
        kind = meta["kind"]
        expected = pinned.get(name)
        status = "recorded"

        if kind == "static" or kind == "runtime_structure":
            if expected is not None:
                _check(value == expected, "FIELD_MISMATCH", f"{name} {value:#x} != {expected:#x}")
                status = "exact"
        elif kind == "static_zero_first_qword":
            _check(value == 0, "FIELD_MISMATCH", f"{name} first qword {value:#x} != 0")
            status = "exact"
        elif kind == "static_address_anchor":
            if expected is not None and name == "prison0":
                _check(value == expected, "FIELD_MISMATCH", f"{name} {value:#x} != {expected:#x}")
                status = "exact_address_anchor"
        elif kind == "runtime_pointer":
            _check(
                value != 0 and is_kernel_pointer(value) and (value & 0xF) == 0,
                "FIELD_MISMATCH",
                f"{name} {value:#x} is not a nonzero canonical 16-byte-aligned runtime pointer",
            )
            status = "shape_ok"
        elif kind == "per_build_text_pointer":
            expected = spec["text_base"] + spec["ops"][name]["q"][0]
            _check(
                spec["text_base"] <= value < spec["data_base"],
                "FIELD_MISMATCH",
                f"{name} {value:#x} not a per-build text pointer",
            )
            _check(value == expected, "FIELD_MISMATCH", f"{name} {value:#x} != {expected:#x}")
            status = "exact_per_build"
        elif kind in ("record_only", "boot_random_record_only"):
            status = "record_only"
        else:  # pragma: no cover
            raise VerifyError("INTERNAL", f"unknown field kind {kind}")

        out[name] = {
            "offset": hex(offset),
            "width": width,
            "value": hex(value),
            "pinned_value": hex(expected) if expected is not None else None,
            "kind": kind,
            "status": status,
        }
    return out


def _calibration_hex(value: Any, label: str) -> int:
    if not isinstance(value, str):
        raise VerifyError("CALIBRATION_MISMATCH", f"{label} is not a hex string")
    text = value.strip()
    if not re.fullmatch(r"0[xX][0-9a-fA-F]+", text):
        raise VerifyError("CALIBRATION_MISMATCH", f"{label} is not a valid hex value: {value!r}")
    return int(text, 16)


def verify_calibration_json(
    fw: str, data: bytes, path: Path | None = None
) -> dict[str, Any]:
    """Verify the calibration JSON against its pinned file and raw dump bytes."""
    if fw not in SPECS:
        raise VerifyError("USAGE", f"unknown firmware {fw!r}", EXIT_USAGE)
    spec = SPECS[fw]
    cal_path = Path(path) if path is not None else CALIBRATION_PATHS[fw]
    try:
        raw = cal_path.read_bytes()
    except OSError as exc:
        raise VerifyError(
            "CALIBRATION_MISMATCH", f"cannot read calibration JSON {cal_path}: {exc}"
        ) from None
    digest = hashlib.sha256(raw).hexdigest()
    expected_digest = CALIBRATION_SHA256[fw]
    _check(
        digest == expected_digest,
        "CALIBRATION_MISMATCH",
        f"calibration file sha256 {digest} != {expected_digest}",
    )
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise VerifyError(
            "CALIBRATION_MISMATCH", f"calibration JSON {cal_path} is malformed: {exc}"
        ) from None
    _check(isinstance(payload, dict), "CALIBRATION_MISMATCH", "calibration JSON root is not an object")

    def chk(condition: bool, message: str) -> None:
        _check(condition, "CALIBRATION_MISMATCH", message)

    chk(payload.get("firmware") == fw, f"calibration firmware {payload.get('firmware')!r} != {fw!r}")
    chk(
        _calibration_hex(payload.get("fw_version_hex"), "fw_version_hex") == spec["fw_hex"],
        "calibration fw_version_hex mismatch",
    )
    cal_dump_sha = payload.get("kernel_data_sha256", payload.get("sha256"))
    chk(cal_dump_sha == spec["sha256"], "calibration kernel_data sha256 mismatch")
    runtime = payload.get("runtime")
    chk(isinstance(runtime, dict), "calibration runtime is not an object")
    if isinstance(runtime, dict):
        chk(
            _calibration_hex(runtime.get("kernel_text_base"), "runtime.kernel_text_base")
            == spec["text_base"],
            "calibration runtime.kernel_text_base mismatch",
        )
        chk(
            _calibration_hex(runtime.get("kernel_data_base"), "runtime.kernel_data_base")
            == spec["data_base"],
            "calibration runtime.kernel_data_base mismatch",
        )
        chk(
            _calibration_hex(runtime.get("kaslr_slide"), "runtime.kaslr_slide") == spec["slide"],
            "calibration runtime.kaslr_slide mismatch",
        )

    checked = 0
    if fw == "14.42":
        fields = payload.get("fields")
        chk(isinstance(fields, dict), "calibration fields is not an object")
        if isinstance(fields, dict):
            chk(set(fields) == set(FIELDS_18), "calibration field names mismatch")
            for name, meta in FIELDS_18.items():
                entry = fields.get(name)
                chk(isinstance(entry, dict), f"calibration field {name} is not an object")
                if not isinstance(entry, dict):
                    continue
                off = meta["offset"]
                chk(
                    _calibration_hex(entry.get("offset"), f"{name}.offset") == off,
                    f"calibration {name} offset mismatch",
                )
                chk(
                    _calibration_hex(entry.get("u32"), f"{name}.u32")
                    == read_u32(data, off, f"{name}.u32"),
                    f"calibration {name} u32 mismatch",
                )
                chk(
                    _calibration_hex(entry.get("q"), f"{name}.q")
                    == read_u64(data, off, f"{name}.q"),
                    f"calibration {name} q mismatch",
                )
                checked += 1
    else:
        chk(
            _calibration_hex(payload.get("static_data_base"), "static_data_base")
            == spec["static_data_base"],
            "calibration static_data_base mismatch",
        )
        verified = payload.get("verified_data_fields")
        chk(isinstance(verified, dict), "calibration verified_data_fields is not an object")
        if isinstance(verified, dict):
            offset_specs = {
                "allproc": ("offset_from_data_base", 0x28D9EA0),
                "security_flags": ("offset_from_data_base", 0xDA4064),
                "qa_flags": ("offset", 0xDA4088),
                "utoken_flags": ("offset", 0xDA40F0),
                "targetid": ("offset", 0xDA406D),
                "rootvnode": ("offset", 0x315B510),
                "bus_data_devices": ("offset", 0x20A8878),
                "prison0": ("offset", 0x1F46FE0),
                "pidhash_mask": ("offset", 0x28D9E30),
                "pidhashtbl": ("offset", 0x28D9E38),
                "pipe_ops_static_anchor": ("offset", 0x188F7D0),
                "shmops": ("offset", 0x188FC98),
                "vmid_table": ("offset", 0x2EFA570),
                "stack_guard": ("offset", 0x2C6C310),
                "dmap1": ("offset", 0x2E99294),
                "dmap2": ("offset", 0x2E99298),
            }
            chk(set(offset_specs) <= set(verified), "calibration 14.40 fields are missing")
            for name, (key, expected_off) in offset_specs.items():
                entry = verified.get(name)
                chk(isinstance(entry, dict), f"calibration field {name} is not an object")
                if not isinstance(entry, dict):
                    continue
                chk(
                    _calibration_hex(entry.get(key), f"{name}.{key}") == expected_off,
                    f"calibration {name} offset mismatch",
                )
                checked += 1

            def field_entry(name: str) -> dict[str, Any] | None:
                entry = verified.get(name)
                if not isinstance(entry, dict):
                    return None
                return entry

            for name, off in (
                ("allproc", 0x28D9EA0),
                ("security_flags", 0xDA4064),
                ("prison0", 0x1F46FE0),
                ("pipe_ops_static_anchor", 0x188F7D0),
            ):
                entry = field_entry(name)
                if entry is not None:
                    chk(
                        _calibration_hex(entry.get("runtime_va"), f"{name}.runtime_va")
                        == spec["data_base"] + off,
                        f"calibration {name} runtime_va mismatch",
                    )
            for name, off in (
                ("allproc", 0x28D9EA0),
                ("rootvnode", 0x315B510),
                ("bus_data_devices", 0x20A8878),
                ("pidhash_mask", 0x28D9E30),
                ("pidhashtbl", 0x28D9E38),
                ("stack_guard", 0x2C6C310),
            ):
                entry = field_entry(name)
                if entry is not None:
                    chk(
                        _calibration_hex(entry.get("value_q"), f"{name}.value_q")
                        == read_u64(data, off, f"{name}.value_q"),
                        f"calibration {name} value_q mismatch",
                    )
            sec = field_entry("security_flags")
            if sec is not None:
                chk(
                    _calibration_hex(sec.get("secflags_u32"), "security_flags.secflags_u32")
                    == read_u32(data, 0xDA4064, "security_flags.secflags_u32"),
                    "calibration security_flags secflags_u32 mismatch",
                )
            prison = field_entry("prison0")
            if prison is not None:
                chk(
                    _calibration_hex(prison.get("static_va"), "prison0.static_va")
                    == spec["static_data_base"] + 0x1F46FE0,
                    "calibration prison0 static_va mismatch",
                )
            pipe = field_entry("pipe_ops_static_anchor")
            if pipe is not None:
                chk(
                    _calibration_hex(pipe.get("static_va"), "pipe_ops_static_anchor.static_va")
                    == spec["static_data_base"] + 0x188F7D0,
                    "calibration pipe_ops static_va mismatch",
                )
                chk(
                    _calibration_hex(pipe.get("value_q0"), "pipe_ops_static_anchor.value_q0")
                    == read_u64(data, 0x188F7D0, "pipe_ops.q0"),
                    "calibration pipe_ops value_q0 mismatch",
                )
                chk(
                    _calibration_hex(pipe.get("value_q1"), "pipe_ops_static_anchor.value_q1")
                    == read_u64(data, 0x188F7D8, "pipe_ops.q1"),
                    "calibration pipe_ops value_q1 mismatch",
                )
            shm = field_entry("shmops")
            if shm is not None:
                chk(
                    _calibration_hex(shm.get("value_q0"), "shmops.value_q0")
                    == read_u64(data, 0x188FC98, "shmops.q0"),
                    "calibration shmops value_q0 mismatch",
                )
                chk(
                    _calibration_hex(shm.get("value_q1"), "shmops.value_q1")
                    == read_u64(data, 0x188FCA0, "shmops.q1"),
                    "calibration shmops value_q1 mismatch",
                )
            vmid_table = field_entry("vmid_table")
            if vmid_table is not None:
                chk(
                    _calibration_hex(vmid_table.get("first_q"), "vmid_table.first_q")
                    == read_u64(data, 0x2EFA570, "vmid_table.first_q"),
                    "calibration vmid_table first_q mismatch",
                )
            dmap1 = field_entry("dmap1")
            if dmap1 is not None:
                chk(
                    _calibration_hex(dmap1.get("u32"), "dmap1.u32")
                    == read_u32(data, 0x2E99294, "dmap1.u32"),
                    "calibration dmap1 mismatch",
                )
            dmap2 = field_entry("dmap2")
            if dmap2 is not None:
                chk(
                    _calibration_hex(dmap2.get("u32"), "dmap2.u32")
                    == read_u32(data, 0x2E99298, "dmap2.u32"),
                    "calibration dmap2 mismatch",
                )

    return {
        "passed": True,
        "firmware": fw,
        "path": str(cal_path),
        "file_sha256": digest,
        "kernel_data_sha256": spec["sha256"],
        "fields_checked": checked,
        "note": "offline calibration JSON consistency only; never marks layers ready",
    }


def verify_firmware(fw: str, data: bytes, *, check_hash: bool = True) -> dict[str, Any]:
    if fw not in SPECS:
        raise VerifyError("USAGE", f"unknown firmware {fw!r}", EXIT_USAGE)
    spec = SPECS[fw]
    _check(len(data) == spec["size"], "SIZE_MISMATCH", f"size {len(data):#x} != {spec['size']:#x}")
    actual_sha = hashlib.sha256(data).hexdigest()
    if check_hash:
        _check(actual_sha == spec["sha256"], "HASH_MISMATCH", f"sha256 {actual_sha} != {spec['sha256']}")
    _check(
        spec["data_base"] == spec["text_base"] + 0xCE0000,
        "INTERNAL",
        "text/data gap in pinned spec is not 0xce0000",
    )
    _check(
        spec["text_base"] == spec["static_text_base"] + spec["slide"],
        "INTERNAL",
        "text base/slide spec mismatch",
    )
    _check(
        spec["data_base"] == spec["static_data_base"] + spec["slide"],
        "INTERNAL",
        "data base/slide spec mismatch",
    )

    checks = {
        "sysent": verify_sysent(fw, data),
        "sysentvec_extra": verify_sysentvec_extra(fw, data),
        "sysentvec_static": verify_sysentvec_static(fw, data),
        "ops": verify_ops(fw, data),
        "pagertab": verify_pagertab(fw, data),
        "vm_phys_segs": verify_vm_phys_segs(fw, data),
        "pmap_dmap": verify_pmap_dmap(fw, data),
        "vmid": verify_vmid(fw, data),
        "paid_fallback": verify_paid_fallback_list(fw, data),
        "security": verify_security_record_only(fw, data),
        "static_fields": verify_static_fields(fw, data),
        "build": verify_build(fw, data),
    }
    fields = verify_fields(fw, data)
    return {
        "firmware": fw,
        "size": len(data),
        "sha256": actual_sha,
        "hash_checked": check_hash,
        "bases": {
            "text": hex(spec["text_base"]),
            "data": hex(spec["data_base"]),
            "static_text": hex(spec["static_text_base"]),
            "static_data": hex(spec["static_data_base"]),
            "slide": hex(spec["slide"]),
        },
        "fields": fields,
        "checks": checks,
        "all_checks_passed": True,
    }


def load_dump(fw: str, path: Path) -> tuple[bytes, dict[str, Any]]:
    if fw not in SPECS:
        raise VerifyError("USAGE", f"unknown firmware {fw!r}", EXIT_USAGE)
    path = Path(path)
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise VerifyError("IO_ERROR", f"cannot read {path}: {exc}", EXIT_USAGE)
    info = verify_info_txt(fw, path)
    result = verify_firmware(fw, data, check_hash=True)
    result["path"] = str(path)
    result["info_txt"] = info
    result["calibration"] = verify_calibration_json(fw, data)
    klog_path = Path(path).parent / "klog.txt"
    if not klog_path.is_file() and fw == "14.42" and KLOG_DEFAULT_1442.is_file():
        klog_path = KLOG_DEFAULT_1442
    if klog_path.is_file():
        result["klog"] = verify_klog_dipsw(klog_path, expected_sha256=KLOG_DIPSW161_SHA256)
    else:
        result["klog"] = {
            "passed": True,
            "present": False,
            "checked": False,
            "record_only": True,
            "note": "no klog.txt next to this dump; dipsw(161) log state not checked",
        }
    return data, result


def verify_cross_build(data42: bytes, data40: bytes, *, check_hash: bool = True) -> dict[str, Any]:
    spec42 = SPECS["14.42"]
    spec40 = SPECS["14.40"]
    for fw, data in (("14.42", data42), ("14.40", data40)):
        verify_firmware(fw, data, check_hash=check_hash)
    calibration = {
        "14.42": verify_calibration_json("14.42", data42),
        "14.40": verify_calibration_json("14.40", data40),
    }

    # The 18 data offsets are one shared table applied to both dumps.  The
    # 14.40 calibration JSON is also checked here so a table edit cannot drift
    # away from the recorded 14.40 offsets.
    cal40_path = PROJECT_ROOT / "console-data" / "2026-12-25-fwdump" / "kernel-calibration-14.40.json"
    if cal40_path.exists():
        try:
            cal40 = json.loads(cal40_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise VerifyError("CROSS_BUILD_MISMATCH", f"cannot read {cal40_path}: {exc}")
        verified = cal40.get("verified_data_fields", {})
        cal_offsets = {
            "allproc": verified.get("allproc", {}).get("offset_from_data_base"),
            "security_flags": verified.get("security_flags", {}).get("offset_from_data_base"),
            "qa_flags": verified.get("qa_flags", {}).get("offset"),
            "utoken_flags": verified.get("utoken_flags", {}).get("offset"),
            "targetid": verified.get("targetid", {}).get("offset"),
            "rootvnode": verified.get("rootvnode", {}).get("offset"),
            "bus_data_devices": verified.get("bus_data_devices", {}).get("offset"),
            "prison0": verified.get("prison0", {}).get("offset"),
            "pidhash_mask": verified.get("pidhash_mask", {}).get("offset"),
            "pidhashtbl": verified.get("pidhashtbl", {}).get("offset"),
            "pipe_ops": verified.get("pipe_ops_static_anchor", {}).get("offset"),
            "shmops": verified.get("shmops", {}).get("offset"),
            "vmid_table": verified.get("vmid_table", {}).get("offset"),
            "stack_guard": verified.get("stack_guard", {}).get("offset"),
            "dmap1": verified.get("dmap1", {}).get("offset"),
            "dmap2": verified.get("dmap2", {}).get("offset"),
        }
        for name, raw_offset in cal_offsets.items():
            _check(raw_offset is not None, "CROSS_BUILD_MISMATCH", f"14.40 calibration lacks {name} offset")
            _check(
                int(raw_offset, 16) == FIELDS_18[name]["offset"],
                "CROSS_BUILD_MISMATCH",
                f"14.40 calibration offset for {name} {raw_offset} != {FIELDS_18[name]['offset']:#x}",
            )

    # All 735 sysent handlers move by +0x1b0 from 14.40 to 14.42.
    deltas: set[int] = set()
    for index in range(SYSENT_COUNT):
        entry = SYSENT_TABLE_OFF + index * SYSENT_ENTRY_SIZE
        handler42 = read_u64(data42, entry + 8, f"sysent42[{index}]")
        handler40 = read_u64(data40, entry + 8, f"sysent40[{index}]")
        off42 = handler42 - spec42["text_base"]
        off40 = handler40 - spec40["text_base"]
        deltas.add(off42 - off40)
    _check(deltas == {0x1B0}, "CROSS_BUILD_MISMATCH", f"sysent handler deltas {sorted(deltas)} != [0x1b0]")

    # pipe_ops/shmops q0 and q1 move by -0xb50, but q2/q3 move by different
    # amounts.  Pin the full per-qword delta tuple from the two dumps.
    expected_ops_deltas = [-0xB50, -0xB50, -0x2220, -0x410]
    for name in ("pipe_ops", "shmops"):
        q42 = SPECS["14.42"]["ops"][name]["q"]
        q40 = SPECS["14.40"]["ops"][name]["q"]
        deltas = [a - b for a, b in zip(q42, q40)]
        _check(
            deltas == expected_ops_deltas,
            "CROSS_BUILD_MISMATCH",
            f"{name} qword deltas {[hex(x) for x in deltas]} != {[hex(x) for x in expected_ops_deltas]}",
        )

    static_match = {
        "security_flags": read_u64(data42, 0xDA4064, "42.security_flags")
        == read_u64(data40, 0xDA4064, "40.security_flags"),
        "qa_flags": read_u64(data42, 0xDA4088, "42.qa_flags") == read_u64(data40, 0xDA4088, "40.qa_flags"),
        "targetid": read_u32(data42, 0xDA406D, "42.targetid") == read_u32(data40, 0xDA406D, "40.targetid"),
        "utoken_flags": read_u32(data42, 0xDA40F0, "42.utoken") == read_u32(data40, 0xDA40F0, "40.utoken"),
        "pidhash_mask": read_u64(data42, 0x28D9E30, "42.pidmask")
        == read_u64(data40, 0x28D9E30, "40.pidmask"),
        "lockcls": read_u64(data42, 0x188D910, "42.lockcls") == read_u64(data40, 0x188D910, "40.lockcls"),
        "mini_syscore_hdr": read_u64(data42, 0xF55168, "42.mini")
        == read_u64(data40, 0xF55168, "40.mini"),
        "prison0": read_u64(data42, 0x1F46FE0, "42.prison0") == read_u64(data40, 0x1F46FE0, "40.prison0"),
    }
    _check(all(static_match.values()), "CROSS_BUILD_MISMATCH", f"static values differ: {static_match}")

    dmap42 = read_u64(data42, 0x2E99018, "42.pm_pml4") - read_u64(data42, 0x2E99020, "42.pm_cr3")
    dmap40 = read_u64(data40, 0x2E99018, "40.pm_pml4") - read_u64(data40, 0x2E99020, "40.pm_cr3")
    stack42 = read_u64(data42, 0x2C6C310, "42.stack_guard")
    stack40 = read_u64(data40, 0x2C6C310, "40.stack_guard")
    _check(dmap42 != dmap40, "CROSS_BUILD_MISMATCH", "DMAP must be boot-specific and differ in dumps")
    _check(stack42 != stack40, "CROSS_BUILD_MISMATCH", "stack_guard must be boot-random and differ")

    return {
        "passed": True,
        "shared_data_offsets": True,
        "calibration": calibration,
        "static_values_match": static_match,
        "sysent_handler_delta": "+0x1b0 (all 735 entries)",
        "ops_qword_deltas": [hex(x) for x in expected_ops_deltas],
        "ops_qword_delta_note": "pipe_ops/shmops q0/q1 -0xb50, q2 -0x2220, q3 -0x410 (not uniform)",
        "text_pointer_deltas_nonuniform": True,
        "dmap_differs": True,
        "dmap_42": hex(dmap42),
        "dmap_40": hex(dmap40),
        "stack_guard_differs": True,
        "note": "shared kernel data map only; never reuse 14.40 kernel text offsets on 14.42",
    }


def parse_dump_args(items: list[str]) -> dict[str, Path]:
    out: dict[str, Path] = {}
    for item in items:
        if "=" not in item:
            raise VerifyError("USAGE", f"--dump expects FW=PATH, got {item!r}", EXIT_USAGE)
        fw, raw_path = item.split("=", 1)
        fw = fw.strip()
        if fw not in SPECS:
            raise VerifyError("USAGE", f"unknown firmware {fw!r}; expected one of {sorted(SPECS)}", EXIT_USAGE)
        if fw in out:
            raise VerifyError("USAGE", f"duplicate --dump for firmware {fw}", EXIT_USAGE)
        if not raw_path:
            raise VerifyError("USAGE", f"empty path for firmware {fw}", EXIT_USAGE)
        out[fw] = Path(raw_path)
    return out


def build_result(dumps: dict[str, Path], want_cross: bool) -> dict[str, Any]:
    loaded: dict[str, tuple[bytes, dict[str, Any]]] = {}
    for fw in sorted(dumps):
        loaded[fw] = load_dump(fw, dumps[fw])
    if want_cross:
        missing = [fw for fw in ("14.42", "14.40") if fw not in loaded]
        if missing:
            raise VerifyError("USAGE", f"--cross needs both dumps; missing {missing}", EXIT_USAGE)
        cross = verify_cross_build(loaded["14.42"][0], loaded["14.40"][0])
    else:
        cross = None
    result_dumps: dict[str, Any] = {}
    for fw, (_data, result) in loaded.items():
        result_dumps[fw] = result
    return {
        "schema": SCHEMA,
        "tool": "kdump_verify.py",
        "ok": True,
        "dumps": result_dumps,
        "cross": cross,
        "computed": {
            "all_dump_checks_passed": True,
            "ready_layers": dict(READY_LAYERS),
            "note": "A data-only dump verifier never marks an exploit layer ready.",
            "never_call": NPTXO_NEVER_CALL,
        },
    }


def print_human(result: dict[str, Any]) -> None:
    for fw, item in sorted(result["dumps"].items()):
        print(f"{fw}: PASS {item['size']} bytes sha256={item['sha256']}")
        print(f"  sysent: {item['checks']['sysent']['sv_size']} entries={item['checks']['sysent']['count']}")
        print(f"  ops: pipe_ops q0={item['checks']['ops']['pipe_ops']['qwords'][0]}")
        print(f"  dmap: {item['checks']['pmap_dmap']['dmap']} (runtime only)")
        print(f"  build: {item['checks']['build']['string']}")
        print(
            f"  pager: [{item['checks']['pagertab']['count']}] entries, [5]==[8], "
            f"[7]={item['checks']['pagertab']['special']['7']}"
        )
        print(f"  phys_segs: {item['checks']['vm_phys_segs']['count']} entries, gap {item['checks']['vm_phys_segs']['gap']}")
        klog = item.get("klog", {})
        if klog.get("checked"):
            print(f"  klog: line {klog['line_no']} {klog['line']!r} (record only)")
        print(f"  security: {item['checks']['security']['security_flags']} (record only)")
    if result["cross"]:
        print(
            "cross-check: PASS (shared data offsets; sysent +0x1b0; "
            "ops q0/q1 -0xb50, q2 -0x2220, q3 -0x410; DMAP differs)"
        )
    print("all dump checks passed; exploit layers remain NOT READY from dump alone")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify pinned 14.42/14.40 kernel-data dumps (offline).")
    parser.add_argument("--dump", action="append", default=[], metavar="FW=PATH", help="dump to verify; repeatable")
    parser.add_argument("--cross", action="store_true", help="also verify cross-build invariants")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = parser.parse_args(argv)

    try:
        if args.dump:
            dumps = parse_dump_args(args.dump)
            want_cross = args.cross
        else:
            dumps = dict(DEFAULT_DUMPS)
            want_cross = True
        result = build_result(dumps, want_cross)
        if args.json:
            print(json.dumps(result, sort_keys=True, ensure_ascii=False))
        else:
            print_human(result)
        return EXIT_OK
    except VerifyError as exc:
        if args.json:
            print(
                json.dumps(
                    {
                        "schema": SCHEMA,
                        "tool": "kdump_verify.py",
                        "ok": False,
                        "error": {"code": exc.code, "message": exc.message},
                    },
                    sort_keys=True,
                )
            )
        else:
            print(f"FAIL {exc.code}: {exc.message}", file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    sys.exit(main())
