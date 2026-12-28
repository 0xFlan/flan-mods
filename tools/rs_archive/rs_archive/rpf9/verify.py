"""Independent invariant checks for fixture archives and P0 outputs."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Callable, Optional, TYPE_CHECKING

from ..errors import FormatError, RefusalError, RsArchiveError
from . import chunks, layout
from .cipher import FixtureCipher
from .header import parse_header
from .toc import CODEC_STORED, decode_content

if TYPE_CHECKING:
    from .archive import Archive
    from .patch import PatchPlan

SignatureVerifier = Callable[[bytes, bytes, bytes, bytes], bool]


@dataclass
class VerifyReport:
    ok: bool = True
    checks: list[dict] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    def add(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append({"check": name, "ok": bool(ok), "detail": detail})
        if not ok:
            self.ok = False
            self.problems.append(f"{name}: {detail}" if detail else name)
        return bool(ok)

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "checks": self.checks,
            "problems": self.problems,
        }


def verify_archive(archive: "Archive", *, signature_verifier: Optional[SignatureVerifier] = None) -> VerifyReport:
    report = VerifyReport()
    data = archive.data
    h = archive.header

    try:
        fresh_h = parse_header(data)
        report.add("header_roundtrip", fresh_h.raw == h.raw, "header bytes must be stable")
    except RsArchiveError as exc:
        report.add("header_parse", False, str(exc))

    report.add("toc_regions", 0x40 <= h.s1 <= h.s0 <= len(data),
               f"primary=[0x40,{h.s1:#x}) dense=[{h.s1:#x},{h.s0:#x}) file={len(data):#x}")
    report.add("signature_bounds",
               archive.root.content_offset == 0x140
               and archive.root.content_offset + archive.root.content_len == h.s1,
               "fixture primary TOC is root + content")
    if signature_verifier is not None:
        sig_ok = bool(signature_verifier(h.raw, archive.content_cipher, archive.dense_cipher, archive.root.fixture_sig))
    else:
        sig_ok = FixtureCipher.verify_signature(
            h.raw, archive.content_cipher, archive.dense_cipher, archive.root.fixture_sig
        )
    report.add("signature", sig_ok, "fixture signature over header+content+dense")

    decoded = None
    try:
        decoded = decode_content(archive.content_plain, expected_count=h.entry_count)
        report.add("content_columns", True, f"{len(decoded)} entries, no unknown/misaligned columns")
    except RsArchiveError as exc:
        report.add("content_columns", False, str(exc))
    report.add(
        "entry_count",
        decoded is not None and len(decoded) == len(archive.entries) == h.entry_count,
        f"header={h.entry_count} entries={len(archive.entries)} decoded="
        f"{len(decoded) if decoded is not None else 'error'}",
    )

    report.add("dense_matches_rows",
               all(e.content_hash == int.from_bytes(archive.dense_plain[i * 8:(i + 1) * 8], "little")
                   for i, e in enumerate(archive.entries)),
               "Dense table equal to row hashes (fixture)")

    try:
        layout.check_order(archive.entries)
        report.add("entry_order", True, "joaat / no-joaat name-hash order, unique names")
    except FormatError as exc:
        report.add("entry_order", False, str(exc))

    # Entry bodies: bounds, no overlaps, 16-zero lead, decode, sizes, layout.
    spans = []
    all_bodies_ok = True
    all_layout_ok = True
    encrypted = False
    for e in archive.entries:
        ok = True
        detail = ""
        if e.encrypted:
            encrypted = True
            ok = False
            detail = "encrypted row: entry CTR reader not implemented"
        elif e.data_offset < h.s0 or e.data_offset + e.stored_size > len(data):
            ok = False
            detail = "body range out of bounds"
        else:
            spans.append((e.data_offset, e.data_offset + e.stored_size, e.name))
            try:
                body = data[e.data_offset : e.data_offset + e.stored_size]
                chunks.check_lead(body)
                payload = chunks.decode_body(body, e.codec, e.decoded_size)
                if e.kind == "resource":
                    if e.virt_size + e.phys_size != e.decoded_size or len(payload) != e.decoded_size:
                        ok = False
                        detail = "resource virt/phys size mismatch"
                if e.decoded_size == 0:
                    ok = False
                    detail = "zero decoded size"
            except RsArchiveError as exc:
                ok = False
                detail = str(exc)
        if not ok:
            all_bodies_ok = False
            report.add(f"body[{e.name}]", False, detail)
        if not layout.alignment_ok(e.data_offset, e.stored_size):
            all_layout_ok = False
            report.add(f"align[{e.name}]", False, "4 KiB placement rule violated")
        if archive.resource_archive and e.kind == "resource" and not layout.resource_block_ok(e.data_offset, e.stored_size):
            all_layout_ok = False
            report.add(f"block256k[{e.name}]", False, "256 KiB resource block rule violated")
    report.add("entry_bodies", all_bodies_ok and not encrypted,
               "all rows have 16-zero lead and decode; no encrypted rows" if not encrypted else "encrypted rows present")
    report.add("entry_layout", all_layout_ok, "4 KiB alignment + 256 KiB resource block rules")
    spans.sort()
    overlap = any(spans[i][0] < spans[i - 1][1] for i in range(1, len(spans)))
    report.add("body_no_overlap", not overlap, "entry body ranges must not overlap each other")
    return report


def verify_p0_result(original: "Archive", output: bytes, plan: "PatchPlan") -> VerifyReport:
    """Verify the P0 invariants between source and patched bytes."""
    from .archive import open_archive  # local import avoids a cycle

    report = VerifyReport()
    src = original.data
    h = original.header
    if len(output) != len(src):
        report.add("same_file_size", False, f"{len(src)} -> {len(output)}")
        return report
    report.add("same_file_size", True, f"{len(src)} bytes")
    report.add("header_toc_dense_identical", output[: h.s0] == src[: h.s0],
               f"bytes [0,{h.s0:#x}) must be byte-identical")
    # Find changed byte offsets; all must be within the patched row.
    limit_lo = plan.entry.data_offset
    limit_hi = plan.entry.data_offset + plan.entry.stored_size
    outside = 0
    changed = 0
    if limit_hi > len(src):
        report.add("diff_scope", False, "plan row is out of bounds")
        return report
    for i in range(0, len(src), 4096):
        a = src[i : i + 4096]
        b = output[i : i + 4096]
        if a == b:
            continue
        for j, (x, y) in enumerate(zip(a, b)):
            if x != y:
                changed += 1
                pos = i + j
                if not (limit_lo <= pos < limit_hi):
                    outside += 1
    report.add("diff_scope", outside == 0,
               f"{changed} bytes changed, {outside} outside row [{limit_lo:#x},{limit_hi:#x})")
    if changed == 0:
        report.add("patch_changed_body", False, "patch produced no changed bytes")
    else:
        report.add("patch_changed_body", True, f"{changed} changed bytes")

    try:
        reopened = open_archive(
            output,
            cipher=original.cipher,
            name=original.name + ".patched",
            resource_archive=original.resource_archive,
        )
    except RsArchiveError as exc:
        report.add("reopen", False, str(exc))
        return report
    report.add("reopen", True, "patched archive opens and its signature verifies")
    inner = verify_archive(reopened)
    report.checks.extend({"check": "patched." + c["check"], "ok": c["ok"], "detail": c["detail"]} for c in inner.checks)
    report.ok = report.ok and inner.ok
    report.problems.extend("patched." + p for p in inner.problems)

    try:
        patched_entry = reopened.get_entry(plan.entry.name)
        got = reopened.entry_payload(patched_entry)
        report.add("patched_payload", got == plan.new_payload,
                   f"{len(got)} bytes decoded")
        for e, e2 in zip(original.entries, reopened.entries):
            if e.name == plan.entry.name:
                continue
            same_body = src[e.data_offset : e.data_offset + e.stored_size] == \
                        output[e2.data_offset : e2.data_offset + e2.stored_size]
            if not same_body:
                report.add(f"untouched[{e.name}]", False, "stored body changed")
        report.add("untouched_rows", True, "all other stored bodies byte-identical")
    except RsArchiveError as exc:
        report.add("patched_payload", False, str(exc))
    return report
