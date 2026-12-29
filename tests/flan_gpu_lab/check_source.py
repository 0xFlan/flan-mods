#!/usr/bin/env python3.11
"""Offline source audit for the T3 GPU/DMA lab payload (no console contact)."""

from __future__ import annotations

import copy
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

RETAIL = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
ROOT = RETAIL.parent
LAB = RETAIL / "xom" / "jailbreak-1442" / "flan-gpu-lab"
ERRORS: list[str] = []


def fail(message: str) -> None:
    ERRORS.append(message)


def read(path: Path) -> str:
    if not path.is_file():
        fail(f"missing file: {path.relative_to(ROOT)}")
        return ""
    return path.read_text(encoding="utf-8")


def require_contains(label: str, text: str, needles: list[str]) -> None:
    for needle in needles:
        if needle not in text:
            fail(f"{label} lacks {needle!r}")


def valid_record() -> dict:
    return {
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


def run_generator(gen: Path, record: dict, td: Path, tag: str) -> tuple[int, str, Path]:
    record_path = td / f"{tag}.json"
    out = td / f"{tag}.h"
    record_path.write_text(json.dumps(record) + "\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(gen), "--record", str(record_path), "--out", str(out)],
        capture_output=True, text=True, check=False,
    )
    return proc.returncode, proc.stderr, out


def main() -> int:
    required = [
        "LICENSE", "NOTICE.md", "README.md", "Makefile",
        "include/rs_t3_abi.h", "include/rs_t3_mock.h",
        "include/rs_t3_fixture.h", "include/rs_t3_hw.h",
        "src/rs_t3_core.c", "src/rs_t3_mock.c", "src/rs_t3_fixture.c",
        "src/rs_t3_lab.c", "src/rs_t3_hw.c",
        "tools/gen_gc_abi_header.py", "tools/build_gpu_lab.sh",
        "fixtures/gc_abi_fixture.json",
    ]
    for rel in required:
        if not (LAB / rel).is_file():
            fail(f"missing flan-gpu-lab file: {rel}")
    if list((LAB / "src").glob("*.elf")) or list((LAB / "fixtures").glob("*.elf")):
        fail("compiled ELF must not be stored in the source tree")

    license_text = read(LAB / "LICENSE")
    require_contains("LICENSE", license_text, ["GNU GENERAL PUBLIC LICENSE", "Version 3"])
    notice = read(LAB / "NOTICE.md")
    require_contains("NOTICE.md", notice, [
        "GPL-3.0-or-later", "GPL", "Flan's Jailbreak v1", "T3", "T2",
        "hybrid build", "separate", "verified", "fixture", "No console contact",
        "health", "TLB",
    ])
    readme = read(LAB / "README.md")
    require_contains("README.md", readme, [
        "OPEN -> MAP -> PRE -> SUBMIT -> WAIT -> VERIFY -> RESTORE -> REPORT",
        "preflight/dry-run only", "ABI_INVALID", "T2", "hybrid build",
        "verification", "health observation", "TLB",
    ])

    c_files = sorted((LAB / "src").glob("*.c")) + sorted((LAB / "include").glob("*.h"))
    for path in c_files:
        text = read(path)
        head = "\n".join(text.splitlines()[:3])
        if "SPDX-License-Identifier: GPL-3.0-or-later" not in head:
            fail(f"{path.relative_to(ROOT)} lacks SPDX GPL-3.0-or-later header")
        for banned in ("nptxo", "jitshm", "kernel_getlong", "kernel_copyin",
                       "el_nino", "eymenhuda", "microhttpd", "ELNA00001"):
            if re.search(rf"\b{re.escape(banned)}\b", text, re.I):
                fail(f"{path.relative_to(ROOT)} contains forbidden string {banned!r}")

    abi = read(LAB / "include" / "rs_t3_abi.h")
    require_contains("rs_t3_abi.h", abi, [
        "RS_T3_MAGIC 0x31523354u", "RS_T3_REPORT_BYTES 128u",
        "RS_T3_PACKET_COUNT 1u", "RS_T3_TLB_INVALIDATIONS 1u",
        "RS_T3_PM4_DWORDS 14u", "RS_T3_OWN_REGION_BYTES 0x8000u",
        "RS_T3_GUARD_PAGE_BYTES 0x1000u", "RS_T3_DATA_PAGE_OFFSET 0x4000u",
        "RS_T3_USERLAND_LIMIT 0x0000800000000000ull",
        "RS_T3_SYS_OPEN 5u", "RS_T3_SYS_IOCTL 54u", "RS_T3_SYS_MMAP 477u",
        "RS_T3_SYS_EXIT_NUMERIC_ONLY 1u", "RS_T3_SYS_WRITE_NUMERIC_ONLY 4u",
        "RS_T3_SYS_CLOSE_NUMERIC_ONLY 6u", "RS_T3_SYS_MUNMAP_NUMERIC_ONLY 73u",
    ])
    core = read(LAB / "src" / "rs_t3_core.c")
    require_contains("rs_t3_core.c", core, [
        "RS_T3_PHASE_OPEN", "RS_T3_PHASE_MAP", "RS_T3_PHASE_PRE",
        "RS_T3_PHASE_SUBMIT", "RS_T3_PHASE_WAIT", "RS_T3_PHASE_VERIFY",
        "RS_T3_PHASE_RESTORE", "RS_T3_PHASE_REPORT",
        "RS_T3_PASS_PHASE_MASK", "RS_T3_PASS_FLAGS",
        "rs_t3_validate_gc_abi", "rs_t3_validate_inputs",
        "rs_t3_validate_report",
    ])
    hw = read(LAB / "src" / "rs_t3_hw.c")
    require_contains("rs_t3_hw.c", hw, [
        "#if !defined(RS_T3_HAVE_GC_ABI)", "#else /* RS_T3_HAVE_GC_ABI */",
        '#include "rs_t3_gc_abi_generated.h"', "rs_t3_syscall6",
        "RS_T3_SYS_OPEN", "RS_T3_SYS_IOCTL", "RS_T3_SYS_MMAP",
        "RS_T3_SYS_MUNMAP_NUMERIC_ONLY", "RS_T3_SYS_CLOSE_NUMERIC_ONLY",
        "RS_T3_SYS_WRITE_NUMERIC_ONLY",
        "RS_T3_GC_IOCTL_HEALTH", "RS_T3_GC_IOCTL_READ_TLB",
        "RS_T3_HAVE_HEALTH_OBSERVATION", "RS_T3_HAVE_TLB_READBACK",
        "hw_tlb_readback", "state.health_observed = 0",
    ])
    if "#if !defined(RS_T3_HAVE_GC_ABI)" not in hw or "return 0;" not in hw.split("#else", 1)[0]:
        fail("rs_t3_hw.c default branch must fail closed and return hardware unavailable")
    if "syscall(" in hw.split("#else", 1)[0]:
        fail("rs_t3_hw.c default branch must not call syscall")
    if re.search(r"state\.health_ok\s*=\s*1", hw) or "s->tlb_count" in hw:
        fail("rs_t3_hw.c must observe health and TLB state instead of hardcoding/counting")

    lab_main = read(LAB / "src" / "rs_t3_lab.c")
    require_contains("rs_t3_lab.c", lab_main, [
        "--preflight", "--dry-run", "--run", "hardware_mode: DISABLED",
        "ops.emit_report = NULL",
    ])
    fixture_text = read(LAB / "fixtures" / "gc_abi_fixture.json")
    try:
        fixture = json.loads(fixture_text)
    except ValueError as exc:
        fail(f"fixture JSON invalid: {exc}")
        fixture = {}
    if fixture.get("fixtureOnly") is not True:
        fail("gc_abi_fixture.json must be fixtureOnly true")
    if fixture.get("verified_14_42") is not True:
        fail("gc_abi_fixture.json should exercise the schema shape with verified_14_42 true")
    if "FIXTURE" not in str(fixture.get("provenance", "")):
        fail("gc_abi_fixture.json provenance must say FIXTURE")

    gen = LAB / "tools" / "gen_gc_abi_header.py"
    with tempfile.TemporaryDirectory(prefix="flan-gpu-lab-audit-") as td_raw:
        td = Path(td_raw)
        # Fixture-only record is refused.
        out = td / "refused.h"
        proc = subprocess.run(
            [sys.executable, str(gen), "--record", str(LAB / "fixtures" / "gc_abi_fixture.json"),
             "--out", str(out)],
            capture_output=True, text=True, check=False,
        )
        if proc.returncode == 0 or out.exists():
            fail("gen_gc_abi_header.py must refuse fixtureOnly records")
        if "fixtureOnly" not in proc.stderr and "fixture" not in proc.stderr.lower():
            fail("gen_gc_abi_header.py refusal did not explain fixture refusal")

        # Positive structurally complete record: generate header for compile check.
        base = valid_record()
        rc, err, good = run_generator(gen, base, td, "good")
        if rc != 0 or not good.is_file():
            fail(f"gen_gc_abi_header.py failed on structurally complete record: {err}")
        else:
            header = good.read_text(encoding="utf-8")
            require_contains("generated header", header, [
                "RS_T3_HAVE_GC_ABI 1", "RS_T3_HAVE_HEALTH_OBSERVATION 1",
                "RS_T3_HAVE_TLB_READBACK 1", "RS_T3_GC_IOCTL_HEALTH 9",
                "RS_T3_GC_IOCTL_READ_TLB 10", "RS_T3_GC_ABI_ID \"t3-lab-1\"",
            ])
            if "fixture" in header.lower():
                fail("generated header contains forbidden fixture wording")

        # Negative records: all must fail and leave no output file.
        negatives: list[tuple[str, dict]] = []

        def add(name: str, mutator) -> None:
            rec = copy.deepcopy(base)
            mutator(rec)
            negatives.append((name, rec))

        add("weak_provenance_synthetic", lambda r: r.__setitem__("provenance", "synthetic record not from console"))
        add("weak_provenance_mock", lambda r: r.__setitem__("provenance", "mock gc_abi values"))
        add("weak_provenance_test", lambda r: r.__setitem__("provenance", "test record for host"))
        add("provenance_no_1442", lambda r: r.__setitem__("provenance", "byte-verified ELF record"))
        add("inject_quote_id", lambda r: r.__setitem__("gc_abi_id", 'x";int z;//'))
        add("inject_backslash_id", lambda r: r.__setitem__("gc_abi_id", "x\\y"))
        add("inject_newline_id", lambda r: r.__setitem__("gc_abi_id", "x\ny"))
        add("inject_semicolon_id", lambda r: r.__setitem__("gc_abi_id", "x;y"))
        add("inject_quote_provenance", lambda r: r.__setitem__("provenance", 'true-14.42 ELF "quoted"'))
        add("inject_backslash_provenance", lambda r: r.__setitem__("provenance", "true-14.42 ELF \\record"))
        add("inject_newline_provenance", lambda r: r.__setitem__("provenance", "true-14.42 ELF\nrecord"))
        add("inject_semicolon_provenance", lambda r: r.__setitem__("provenance", "true-14.42 ELF;record"))
        add("verified_false", lambda r: r.__setitem__("verified", False))
        add("verified_1442_false", lambda r: r.__setitem__("verified_14_42", False))
        add("fixture_only", lambda r: r.__setitem__("fixtureOnly", True))
        add("missing_verification", lambda r: r.pop("verification", None))
        for key in [k for k in base["verification"].keys()]:
            add(f"missing_verification_{key}", lambda r, k=key: r["verification"].pop(k, None))
        add("bad_evidence_sha", lambda r: r["verification"].__setitem__("evidence_sha256", "zz"))
        add("short_elf_sha", lambda r: r["verification"].__setitem__("true_14_42_elf_sha256", "00"))
        add("bad_utc", lambda r: r["verification"].__setitem__("verified_utc", "yesterday"))
        add("inject_quote_evidence_id", lambda r: r["verification"].__setitem__("evidence_id", 'e"; int z;//'))
        add("inject_newline_verified_by", lambda r: r["verification"].__setitem__("verified_by", "lab\noperator"))
        add("weak_health_observation", lambda r: r["verification"].__setitem__("health_observation", "host test skipped"))
        add("zero_ioctl_health", lambda r: r.__setitem__("ioctl_health", 0))
        add("zero_ioctl_read_tlb", lambda r: r.__setitem__("ioctl_read_tlb", 0))
        for name, rec in negatives:
            rc, err, out = run_generator(gen, rec, td, f"neg_{name}")
            if rc == 0 or out.exists():
                fail(f"gen_gc_abi_header.py accepted invalid record: {name}")

    if ERRORS:
        for err in ERRORS:
            print(f"FAIL: {err}")
        return 1
    print(f"OK: {len(c_files)} GPL source/header files, fixture, generator negatives and ABI checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
