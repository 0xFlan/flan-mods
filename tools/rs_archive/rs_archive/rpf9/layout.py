"""RPF9 layout rules: ordering, 4 KiB placement, 256 KiB resource blocks."""

from __future__ import annotations

from typing import Sequence

from ..errors import FormatError, RefusalError
from .toc import Entry

PAGE_SIZE = 0x1000
BLOCK_256K = 0x40000
ALIGN_CAP = 0x40000


def align_up(value: int, alignment: int) -> int:
    if alignment <= 0 or alignment & (alignment - 1):
        raise ValueError("alignment must be a power of two")
    return (value + alignment - 1) & ~(alignment - 1)


def preserved_alignment(offset: int, cap: int = ALIGN_CAP) -> int:
    """Report 04 rule: keep min(offset & -offset, 0x40000) when moving a row."""
    if offset <= 0:
        return 0
    lowbit = offset & -offset
    return min(lowbit, cap)


def alignment_ok(offset: int, stored_size: int) -> bool:
    """Entry is 4 KiB-aligned or wholly inside one 4 KiB page; >4 KiB rows align."""
    if offset < 0 or stored_size <= 0:
        return False
    if offset % PAGE_SIZE == 0:
        return True
    if stored_size > PAGE_SIZE:
        return False
    return offset // PAGE_SIZE == (offset + stored_size - 1) // PAGE_SIZE


def resource_block_ok(offset: int, stored_size: int) -> bool:
    """256 KiB block rule for PS5 resource archives (report 04 §2.1)."""
    if offset < 0 or stored_size <= 0:
        return False
    if stored_size <= BLOCK_256K:
        return offset // BLOCK_256K == (offset + stored_size - 1) // BLOCK_256K
    return offset % BLOCK_256K == 0


def check_order(entries: Sequence[Entry]) -> None:
    keys = [e.sort_key for e in entries]
    for i in range(1, len(keys)):
        if keys[i] < keys[i - 1]:
            raise FormatError(
                f"entries are not in joaat/name-hash order at row {i} "
                f"({entries[i].name!r} after {entries[i - 1].name!r})"
            )
    names = [e.name for e in entries]
    if len(set(names)) != len(names):
        raise FormatError("duplicate entry names in archive")


def check_row_layout(entry: Entry, *, resource_archive: bool) -> None:
    """P0 layout preconditions for one row; raises RefusalError with a code."""
    if not alignment_ok(entry.data_offset, entry.stored_size):
        raise RefusalError(
            "ALIGN_4K",
            f"row {entry.name!r} at {entry.data_offset:#x} size {entry.stored_size:#x} "
            "violates the 4 KiB placement rule",
        )
    if resource_archive and entry.kind == "resource":
        if not resource_block_ok(entry.data_offset, entry.stored_size):
            raise RefusalError(
                "LAYOUT_256K",
                f"resource row {entry.name!r} at {entry.data_offset:#x} size "
                f"{entry.stored_size:#x} violates the 256 KiB block rule",
            )
