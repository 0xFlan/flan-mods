#!/usr/bin/env python3.11
"""Generate the compile-time gc_abi header for a T3 hardware build.

The default payload build never calls this tool and never includes a
generated header.  A hardware build requires a separate verified true-14.42
gc_abi record with real provenance and ioctl/ABI values; fixture-only,
placeholder, inherited, unverified, synthetic, or structurally incomplete
records are refused.

This generator is a structural fail-closed gate, not proof that a console
run happened.  A real operator fills the verification block from evidence
that exists outside the repository (true-14.42 ELF byte checks and/or a
console lab record) and keeps Sony files private.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

# Keep every emitted string within a C-string-safe charset as well as
# rejecting C injection characters (quotes, backslashes, newlines, semicolons).
ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,16}$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
SAFE_TEXT_RE = re.compile(r"^[A-Za-z0-9 .,:/_+\-()]{1,95}$")
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9 .,:/_+\-()]{1,64}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
UTC_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
PLACEHOLDERS = re.compile(
    r"\b(TODO|TBD|PLACEHOLDER|UNVERIFIED|INHERITED|FIXTURE|FIXTUREONLY|"
    r"MOCK|SYNTHETIC|FAKE|TEST|HOST|DRY[- ]?RUN|NOT FROM CONSOLE|UNKNOWN|"
    r"NONE|EXAMPLE)\b",
    re.I,
)
METHODS = frozenset({"console-lab-verified", "true-14.42-elf-byte-verified"})

REQUIRED_INT_KEYS = [
    "vmid",
    "pm4_opcode",
    "pm4_max_dwords",
    "open_flags",
    "mmap_prot",
    "mmap_flags",
    "mmap_fd",
    "mmap_offset",
    "ioctl_map",
    "ioctl_submit",
    "ioctl_wait",
    "ioctl_get_vmid",
    "ioctl_get_dma_vmid",
    "ioctl_read_leaf",
    "ioctl_restore_leaf",
    "ioctl_invalidate_tlb",
    "ioctl_health",
    "ioctl_read_tlb",
    "evidence_open_flags",
]

REQUIRED_VERIFICATION_KEYS = [
    "method",
    "verified_by",
    "evidence_id",
    "console_run_id",
    "evidence_sha256",
    "verified_utc",
    "true_14_42_elf_sha256",
    "health_observation",
    "tlb_observation",
]


def fail(message: str) -> "NoReturn":
    print(f"ERROR: {message}", file=sys.stderr)
    raise SystemExit(2)


def require_no_banned(label: str, value: str) -> None:
    if PLACEHOLDERS.search(value):
        fail(f"{label} contains placeholder/fixture/weak provenance text")


def require_safe_text(label: str, value: object, pattern: re.Pattern[str], limit: int) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value) or len(value) > limit:
        fail(f"{label} must be C-string-safe printable ASCII ({limit} chars max; no quotes/backslashes/controls/semicolons)")
    require_no_banned(label, value)
    return value


def parse_int(record: dict, key: str, allow_negative_one: bool = False) -> int:
    value = record.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        fail(f"{key} must be an integer")
    if value < 0 and not (allow_negative_one and value == -1):
        fail(f"{key} must be non-negative")
    if value > 0xFFFFFFFF:
        fail(f"{key} is outside u32")
    return value


def validate_verification(record: dict) -> dict:
    verification = record.get("verification")
    if not isinstance(verification, dict):
        fail("verification evidence object is required for a hardware build")
    for key in REQUIRED_VERIFICATION_KEYS:
        if key not in verification:
            fail(f"verification.{key} is required for a hardware build")
    method = verification.get("method")
    if method not in METHODS:
        fail("verification.method must be console-lab-verified or true-14.42-elf-byte-verified")
    require_safe_text("verification.verified_by", verification.get("verified_by"), SAFE_NAME_RE, 64)
    require_safe_text("verification.evidence_id", verification.get("evidence_id"), TOKEN_RE, 64)
    require_safe_text("verification.console_run_id", verification.get("console_run_id"), TOKEN_RE, 64)
    evidence_sha = verification.get("evidence_sha256")
    if not isinstance(evidence_sha, str) or not HEX64_RE.fullmatch(evidence_sha):
        fail("verification.evidence_sha256 must be 64 lowercase hex characters")
    verified_utc = verification.get("verified_utc")
    if not isinstance(verified_utc, str) or not UTC_RE.fullmatch(verified_utc):
        fail("verification.verified_utc must be YYYY-MM-DDTHH:MM:SSZ UTC")
    elf_sha = verification.get("true_14_42_elf_sha256")
    if not isinstance(elf_sha, str) or not HEX64_RE.fullmatch(elf_sha):
        fail("verification.true_14_42_elf_sha256 must be 64 lowercase hex characters")
    require_safe_text("verification.health_observation", verification.get("health_observation"), SAFE_TEXT_RE, 95)
    require_safe_text("verification.tlb_observation", verification.get("tlb_observation"), SAFE_TEXT_RE, 95)
    return verification


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--record", required=True, help="verified rs-t3-gc-abi/1 JSON record")
    ap.add_argument("--out", required=True, help="output header path")
    args = ap.parse_args(argv)

    try:
        record = json.loads(Path(args.record).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        fail(f"cannot read record: {exc}")
    if not isinstance(record, dict):
        fail("record must be a JSON object")
    if record.get("schema") != "rs-t3-gc-abi/1":
        fail("schema must be rs-t3-gc-abi/1")
    if record.get("fixtureOnly") is not False:
        fail("fixtureOnly records are refused for a hardware build")
    if record.get("verified") is not True or record.get("verified_14_42") is not True:
        fail("verified and verified_14_42 must both be true")
    gc_abi_id = require_safe_text("gc_abi_id", record.get("gc_abi_id"), ID_RE, 16)
    provenance = require_safe_text("provenance", record.get("provenance"), SAFE_TEXT_RE, 95)
    if "14.42" not in provenance:
        fail("provenance must identify the true 14.42 source")
    if not any(word in provenance.lower() for word in ("console", "elf", "byte-verified")):
        fail("provenance must identify console/ELF evidence")
    verification = validate_verification(record)

    values = {
        key: parse_int(record, key, allow_negative_one=(key == "mmap_fd"))
        for key in REQUIRED_INT_KEYS
    }
    if values["pm4_max_dwords"] < 14 or values["pm4_max_dwords"] > 64:
        fail("pm4_max_dwords must be 14..64")
    if values["pm4_opcode"] > 0xFFFF:
        fail("pm4_opcode must fit u16")
    if values["vmid"] == 0:
        fail("vmid must be non-zero")
    if values["ioctl_health"] == 0:
        fail("ioctl_health must be non-zero (health observation is required for PASS)")
    if values["ioctl_read_tlb"] == 0:
        fail("ioctl_read_tlb must be non-zero (device TLB readback is required for PASS)")

    lines = [
        "/* SPDX-License-Identifier: GPL-3.0-or-later */",
        "/* Generated from a verified rs-t3-gc-abi/1 record; do not edit by hand. */",
        "#ifndef RS_T3_GC_ABI_GENERATED_H",
        "#define RS_T3_GC_ABI_GENERATED_H",
        "#define RS_T3_HAVE_GC_ABI 1",
        "#define RS_T3_HAVE_HEALTH_OBSERVATION 1",
        "#define RS_T3_HAVE_TLB_READBACK 1",
        f'#define RS_T3_GC_ABI_ID "{gc_abi_id}"',
        f'#define RS_T3_GC_ABI_PROVENANCE "{provenance}"',
        f'#define RS_T3_GC_ABI_EVIDENCE_ID "{verification["evidence_id"]}"',
        f'#define RS_T3_GC_ABI_ELF_SHA256 "{verification["true_14_42_elf_sha256"]}"',
        f"#define RS_T3_GC_ABI_VMID {values['vmid']}u",
        f"#define RS_T3_GC_ABI_PM4_OPCODE {values['pm4_opcode']}u",
        f"#define RS_T3_GC_ABI_PM4_MAX_DWORDS {values['pm4_max_dwords']}u",
        f"#define RS_T3_GC_OPEN_FLAGS {values['open_flags']}",
        f"#define RS_T3_GC_MMAP_PROT {values['mmap_prot']}",
        f"#define RS_T3_GC_MMAP_FLAGS {values['mmap_flags']}",
        f"#define RS_T3_GC_MMAP_FD {values['mmap_fd']}",
        f"#define RS_T3_GC_MMAP_OFFSET {values['mmap_offset']}",
        f"#define RS_T3_GC_IOCTL_MAP {values['ioctl_map']}",
        f"#define RS_T3_GC_IOCTL_SUBMIT {values['ioctl_submit']}",
        f"#define RS_T3_GC_IOCTL_WAIT {values['ioctl_wait']}",
        f"#define RS_T3_GC_IOCTL_GET_VMID {values['ioctl_get_vmid']}",
        f"#define RS_T3_GC_IOCTL_GET_DMA_VMID {values['ioctl_get_dma_vmid']}",
        f"#define RS_T3_GC_IOCTL_READ_LEAF {values['ioctl_read_leaf']}",
        f"#define RS_T3_GC_IOCTL_RESTORE_LEAF {values['ioctl_restore_leaf']}",
        f"#define RS_T3_GC_IOCTL_INVALIDATE_TLB {values['ioctl_invalidate_tlb']}",
        f"#define RS_T3_GC_IOCTL_HEALTH {values['ioctl_health']}",
        f"#define RS_T3_GC_IOCTL_READ_TLB {values['ioctl_read_tlb']}",
        f"#define RS_T3_EVIDENCE_OPEN_FLAGS {values['evidence_open_flags']}",
        '#define RS_T3_EVIDENCE_LOG_PATH "/data/rs/evidence.log"',
        "#endif /* RS_T3_GC_ABI_GENERATED_H */",
        "",
    ]
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"wrote {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
