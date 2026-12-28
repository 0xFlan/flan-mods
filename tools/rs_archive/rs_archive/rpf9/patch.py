"""P0 same-size patched copy: planner and verifier.

P0 rules (report 04 §4.2, 30 §5.2):
- header, primary TOC (root + content), Dense region, names, columns and
  signature stay byte-identical;
- only stored body bytes of one existing row change;
- stored size and decoded size stay the same; 16-zero lead stays;
- resource section sizes (virt/phys) stay the same;
- encrypted rows are refused (no CTR writer);
- 4 KiB placement and 256 KiB resource block rules must already hold;
- every refusal names a reason and writes no output.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Optional, TYPE_CHECKING

from ..errors import FormatError, RefusalError
from . import chunks, layout
from .toc import CODEC_RAW_DEFLATE, CODEC_STORED, KNOWN_CODECS

if TYPE_CHECKING:
    from .archive import Archive
    from .toc import Entry


@dataclass
class PatchPlan:
    entry: "Entry"
    new_payload: bytes = field(repr=False)
    new_body: bytes = field(repr=False)
    old_body_sha256: str
    new_body_sha256: str
    old_payload_sha256: str
    new_payload_sha256: str
    source_sha256: str
    resource_archive: bool = True

    def to_dict(self) -> dict:
        e = self.entry
        return {
            "mode": "P0_same_size",
            "entry": e.name,
            "entry_index": e.index,
            "kind": e.kind,
            "codec": "stored" if e.codec == CODEC_STORED else "raw_deflate",
            "data_offset": e.data_offset,
            "stored_size": e.stored_size,
            "decoded_size": e.decoded_size,
            "virt_size": e.virt_size,
            "phys_size": e.phys_size,
            "old_body_sha256": self.old_body_sha256,
            "new_body_sha256": self.new_body_sha256,
            "old_payload_sha256": self.old_payload_sha256,
            "new_payload_sha256": self.new_payload_sha256,
            "source_sha256": self.source_sha256,
            "toc_unchanged": True,
            "signature_unchanged": True,
            "dense_unchanged": True,
            "leads_zero_bytes": chunks.LEAD_ZERO_BYTES,
            "write_range": [e.data_offset, e.data_offset + e.stored_size],
        }


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def plan_same_size_patch(
    archive: "Archive",
    entry_name: str,
    new_payload: bytes,
) -> PatchPlan:
    """Plan a P0 patch for one row; raises RefusalError before any output."""
    archive.get_entry(entry_name)  # ENTRY_NOT_FOUND
    entry = archive.get_entry(entry_name)
    try:
        new_payload = bytes(new_payload)
    except Exception as exc:  # noqa: BLE001 - clean refusal
        raise RefusalError("BAD_INPUT", "new payload must be bytes") from exc

    if entry.encrypted:
        raise RefusalError("ENCRYPTED_ROW", f"row {entry.name!r} is encrypted; CTR writer is not implemented")
    if entry.codec not in KNOWN_CODECS:
        raise RefusalError("UNSUPPORTED_CODEC", f"row {entry.name!r} uses unsupported codec {entry.codec}")
    if entry.stored_size <= 0:
        raise RefusalError("SIZE_CEILING", "row has zero stored size")
    if entry.data_offset < archive.header.s0:
        raise RefusalError("BODY_BOUNDS", f"row {entry.name!r} overlaps the TOC region")
    if entry.data_offset + entry.stored_size > len(archive.data):
        raise RefusalError("BODY_BOUNDS", f"row {entry.name!r} body runs past the file end")
    if archive.resource_archive and entry.kind == "resource":
        if entry.virt_size + entry.phys_size != entry.decoded_size:
            raise RefusalError(
                "RESOURCE_SIZE",
                f"resource row sizes {entry.virt_size}+{entry.phys_size} != decoded {entry.decoded_size}",
            )

    layout.check_row_layout(entry, resource_archive=archive.resource_archive)

    old_body = archive.data[entry.data_offset : entry.data_offset + entry.stored_size]
    try:
        chunks.check_lead(old_body)
        old_payload = chunks.decode_body(old_body, entry.codec, entry.decoded_size)
    except FormatError as exc:
        raise RefusalError("BAD_BODY", f"source row does not decode cleanly: {exc}") from exc

    # Same decoded size (and same resource section sizes, which are immutable here).
    if len(new_payload) != entry.decoded_size:
        raise RefusalError(
            "DECODED_SIZE_CHANGED",
            f"new payload is {len(new_payload)} bytes; row decoded size is {entry.decoded_size}",
        )
    if entry.kind == "resource" and len(new_payload) != entry.virt_size + entry.phys_size:
        raise RefusalError("RESOURCE_SIZE", "new resource payload does not match virt+phys sizes")

    new_body = chunks.build_row_body(new_payload, entry.codec, entry.decoded_size, entry.stored_size)
    if len(new_body) != entry.stored_size or any(new_body[: chunks.LEAD_ZERO_BYTES]):
        raise RefusalError("SIZE_CEILING", "replacement body violates the fixed row ceiling or lead")
    try:
        check = chunks.decode_body(new_body, entry.codec, entry.decoded_size)
    except FormatError as exc:
        raise RefusalError("BAD_BODY", f"replacement body fails round-trip: {exc}") from exc
    if check != new_payload:
        raise RefusalError("BAD_BODY", "replacement body round-trip differs from requested payload")

    return PatchPlan(
        entry=entry,
        new_payload=new_payload,
        new_body=new_body,
        old_body_sha256=_sha(old_body),
        new_body_sha256=_sha(new_body),
        old_payload_sha256=_sha(old_payload),
        new_payload_sha256=_sha(new_payload),
        source_sha256=archive.sha256,
        resource_archive=archive.resource_archive,
    )


def apply_same_size_patch(archive: "Archive", plan: PatchPlan) -> bytes:
    """Return patched bytes; verifies all invariants before returning them."""
    from .verify import verify_p0_result

    entry = archive.get_entry(plan.entry.name)
    if (
        plan.source_sha256 != archive.sha256
        or entry.data_offset != plan.entry.data_offset
        or entry.stored_size != plan.entry.stored_size
    ):
        raise RefusalError("PLAN_STALE", "archive changed after planning; re-plan")
    if len(plan.new_body) != entry.stored_size:
        raise RefusalError("SIZE_CEILING", "plan body size does not match the row")
    if any(plan.new_body[: chunks.LEAD_ZERO_BYTES]):
        raise RefusalError("BAD_BODY", "plan body does not preserve the 16-zero lead")
    try:
        old_payload = archive.entry_payload(entry)
    except FormatError as exc:
        raise RefusalError("BAD_BODY", f"source row does not decode cleanly: {exc}") from exc
    if _sha(old_payload) != plan.old_payload_sha256:
        raise RefusalError("PLAN_STALE", "source row payload differs from the plan; re-plan")
    out = bytearray(archive.data)
    lo = entry.data_offset
    hi = lo + entry.stored_size
    out[lo:hi] = plan.new_body
    result = bytes(out)
    report = verify_p0_result(archive, result, plan)
    if not report.ok:
        raise RefusalError("VERIFY_FAILED", "; ".join(report.problems))
    return result
