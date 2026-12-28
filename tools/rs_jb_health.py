#!/usr/bin/env python3.11
"""Shared host-side stack health policy for the PS5 14.42 jailbreak tools.

This module is pure Python: it performs no I/O and touches no console state.
Callers collect pldmgr, process, FTP, and slot data and pass it here so the
baseline, staging, and configuration tools agree on one health contract.
"""

from __future__ import annotations

from typing import Any, Iterable, Optional

PLDMGR_VERSION = "0.6.6"
REQUIRED_SERVICES = (
    "pldmgr.elf",
    "elfldr.elf",
    "kstuff.elf",
    "shadowmountplus.elf",
    "ftpsrv.elf",
)
UNEXPECTED_PROCESSES = ("eboot.bin",)
REQUIRED_SLOTS = (
    "local/kstuff",
    "repo/shadowmountplus@e8cce5d1",
    "local/ftpsrv",
)


def process_names(processes: Optional[Iterable[Any]]) -> set[str]:
    """Return the set of process names from pldmgr process records."""
    names: set[str] = set()
    if not processes:
        return names
    for item in processes:
        if isinstance(item, dict):
            name = item.get("name")
            if name:
                names.add(str(name))
    return names


def missing_services(processes: Optional[Iterable[Any]]) -> list[str]:
    names = process_names(processes)
    return [name for name in REQUIRED_SERVICES if name not in names]


def unexpected_processes(processes: Optional[Iterable[Any]]) -> list[str]:
    names = process_names(processes)
    return [name for name in UNEXPECTED_PROCESSES if name in names]


def slot_names(slots: Optional[Iterable[Any]]) -> set[str]:
    """Return slot names from strings or pldmgr slot records."""
    names: set[str] = set()
    if not slots:
        return names
    for item in slots:
        if isinstance(item, dict):
            slot = item.get("slot")
        else:
            slot = item
        if slot:
            names.add(str(slot))
    return names


def missing_slots(slots: Optional[Iterable[Any]]) -> list[str]:
    names = slot_names(slots)
    return [slot for slot in REQUIRED_SLOTS if slot not in names]


def health_blockers(
    *,
    pldmgr_version: Any,
    processes: Optional[Iterable[Any]],
    ftp_reachable: bool,
    slots: Optional[Iterable[Any]] = None,
    require_slots: bool = False,
) -> list[str]:
    """Return stable blocker tokens for an unhealthy console stack."""
    blockers: list[str] = []
    version = "" if pldmgr_version is None else str(pldmgr_version)
    if version != PLDMGR_VERSION:
        blockers.append(f"pldmgr_version:{version or 'unknown'}")
    for name in missing_services(processes):
        blockers.append(f"missing_service:{name}")
    for name in unexpected_processes(processes):
        blockers.append(f"unexpected_process:{name}")
    if not ftp_reachable:
        blockers.append("ftp_unreachable")
    if require_slots:
        for slot in missing_slots(slots):
            blockers.append(f"missing_slot:{slot}")
    return blockers


def is_healthy(
    *,
    pldmgr_version: Any,
    processes: Optional[Iterable[Any]],
    ftp_reachable: bool,
    slots: Optional[Iterable[Any]] = None,
    require_slots: bool = False,
) -> bool:
    return not health_blockers(
        pldmgr_version=pldmgr_version,
        processes=processes,
        ftp_reachable=ftp_reachable,
        slots=slots,
        require_slots=require_slots,
    )


def describe_blockers(blockers: Iterable[str]) -> str:
    items = list(blockers)
    return ", ".join(items) if items else "none"
