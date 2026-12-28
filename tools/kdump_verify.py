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
            20: {"name": "getpid", "narg": 0, "off": 0x255228},
            24: {"name": "getuid", "narg": 0, "off": 0x255250},
            25: {"name": "geteuid", "narg": 0, "off": 0x255258},
            74: {"name": "mprotect", "narg": 3, "off": 0x255808},
            477: {"name": "mmap", "narg": 6, "off": 0x255BA0},
            533: {"name": "jitshm_create", "narg": 3, "off": 0x255C10},
            534: {"name": "jitshm_alias", "narg": 2, "off": 0x255C18},
            585: {"name": "is_in_sandbox", "narg": 0, "off": 0x255D18},
            687: {"name": "pipe2", "narg": 2, "off": 0x2562E8},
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
            20: {"name": "getpid", "narg": 0, "off": 0x255078},
            24: {"name": "getuid", "narg": 0, "off": 0x2550A0},
            25: {"name": "geteuid", "narg": 0, "off": 0x2550A8},
            74: {"name": "mprotect", "narg": 3, "off": 0x255658},
            477: {"name": "mmap", "narg": 6, "off": 0x2559F0},
            533: {"name": "jitshm_create", "narg": 3, "off": 0x255A60},
            534: {"name": "jitshm_alias", "narg": 2, "off": 0x255A68},
            585: {"name": "is_in_sandbox", "narg": 0, "off": 0x255B68},
            687: {"name": "pipe2", "narg": 2, "off": 0x256138},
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
    base = 0x2EFA570
    stride = 0x100
    count = 16
    records: list[dict[str, str]] = []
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
        "vmid6": {key: hex(value) for key, value in observed6.items()},
        "note": "16 gvmspace records; q7/q9 are runtime in a live boot",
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
            _check(is_kernel_pointer(value), "FIELD_MISMATCH", f"{name} {value:#x} not a kernel pointer")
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
        "ops": verify_ops(fw, data),
        "pmap_dmap": verify_pmap_dmap(fw, data),
        "vmid": verify_vmid(fw, data),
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
    return data, result


def verify_cross_build(data42: bytes, data40: bytes, *, check_hash: bool = True) -> dict[str, Any]:
    spec42 = SPECS["14.42"]
    spec40 = SPECS["14.40"]
    for fw, data in (("14.42", data42), ("14.40", data40)):
        verify_firmware(fw, data, check_hash=check_hash)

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
