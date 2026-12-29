#!/usr/bin/env python3.11
"""Write a structurally complete rs-t3-gc-abi/1 record for offline generator and
compile tests only.  This is not console evidence and must never be used to
justify a hardware build; no real 14.42 gc_abi record exists in the repo."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: make_test_record.py OUT.json", file=sys.stderr)
        return 2
    record = {
        "schema": "rs-t3-gc-abi/1",
        "gc_abi_id": "t3-lab-1",
        "vmid": 7,
        "pm4_opcode": 4660,
        "pm4_max_dwords": 16,
        "open_flags": 2,
        "mmap_prot": 3,
        "mmap_flags": 4098,
        "mmap_fd": -1,
        "mmap_offset": 0,
        "ioctl_map": 1,
        "ioctl_submit": 2,
        "ioctl_wait": 3,
        "ioctl_get_vmid": 4,
        "ioctl_get_dma_vmid": 5,
        "ioctl_read_leaf": 6,
        "ioctl_restore_leaf": 7,
        "ioctl_invalidate_tlb": 8,
        "ioctl_health": 9,
        "ioctl_read_tlb": 10,
        "evidence_open_flags": 1089,
        "verified": True,
        "verified_14_42": True,
        "fixtureOnly": False,
        "provenance": "true-14.42 ELF byte-verified gc_abi record",
        "verification": {
            "method": "true-14.42-elf-byte-verified",
            "verified_by": "RetailStack lab operator",
            "evidence_id": "rs-gc-abi-evidence-1",
            "console_run_id": "console-run-1",
            "evidence_sha256": "11" * 32,
            "verified_utc": "2026-12-29T00:00:00Z",
            "true_14_42_elf_sha256": "22" * 32,
            "health_observation": "gc health ioctl roundtrip observes health_ok and panic",
            "tlb_observation": "gc read tlb ioctl observes count after invalidate",
        },
    }
    Path(argv[1]).write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
