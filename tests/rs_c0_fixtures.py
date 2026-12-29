#!/usr/bin/env python3.11
"""Shared synthetic C0.1 fixtures for offline tests.

The builder uses the shared ``rs_c0_contract`` schema constants and the full
``C01_PINNED`` table so both the bundle-checker tests and the stage-evidence
tests exercise the same approval shape as the real template.  It writes only
synthetic fixture bytes and never contacts a console.
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

_REPO = Path(__file__).resolve().parents[1]
_TOOLS = _REPO / "tools"
if str(_TOOLS) not in sys.path:
    sys.path.insert(0, str(_TOOLS))

import rs_c0_contract as contract  # noqa: E402

BUNDLE_HASH_METHOD = (
    "SHA-256 of UTF-8 lines '<sha256>  <path>\\n' concatenated in ascending path order; "
    "files excludes bundle-manifest.json and C0-APPROVAL.json."
)
C01_FIXTURE_FILES = {
    "LICENSE": b"MIT fixture license\n",
    "entry.js": b"// fixture entry\n",
    "index.html": b"<html>fixture</html>\n",
}


def make_c01_approval(
    bundle_sha: str,
    manifest_sha: str,
    complete: bool = False,
) -> dict[str, Any]:
    """Return a full-table C0.1 approval template or completed approval."""
    if complete:
        approval_block = {
            "operator": "Test Operator",
            "approved_utc": "2026-12-28T12:00:00Z",
            "boot_counter": 1,
            "console_state": {
                "fresh_full_power_off_on": True,
                "no_game_or_package_open": True,
                "not_rest_mode": True,
                "firmware_observed": "14.42",
                "ua_observed": "Mozilla/5.0 (PlayStation 5/14.42) AppleWebKit/605.1.15",
                "existing_loader_versions": "none installed",
            },
        }
        status = "APPROVED"
    else:
        approval_block = {
            "operator": None,
            "approved_utc": None,
            "boot_counter": None,
            "console_state": {
                "fresh_full_power_off_on": None,
                "no_game_or_package_open": None,
                "not_rest_mode": None,
                "firmware_observed": None,
                "ua_observed": None,
                "existing_loader_versions": None,
            },
        }
        status = "TEMPLATE_NOT_APPROVED"
    return {
        "schema": contract.C0_APPROVAL_SCHEMA,
        "registry_id": contract.C01_REGISTRY_ID,
        "firmware": contract.C0_FIRMWARE,
        "ua_exact": contract.C0_UA_EXACT,
        "fw_hex": contract.C0_FW_HEX,
        "kernel_build": contract.C0_KERNEL_BUILD,
        "kernel_build_offset": contract.C0_KERNEL_BUILD_OFFSET,
        "row_schema": contract.C0_ROW_SCHEMA,
        "bundle_sha256": bundle_sha,
        "bundle_manifest_sha256": manifest_sha,
        "status": status,
        "approval_complete": complete,
        "run_authorized": complete,
        "scope": copy.deepcopy(contract.C0_SCOPE),
        "pinned": copy.deepcopy(contract.C01_PINNED),
        "preregistered": {
            "post_return_delay_ms": contract.C0_POST_RETURN_DELAY_MS,
            "alloc_probe_bytes": contract.C0_POST_RETURN_ALLOC_BYTES,
            "u_r2_readback_only": True,
            "u_r2_expectation": "0x0000000000000000" if complete else None,
        },
        "approval": approval_block,
        "template_note": (
            "Synthetic test fixture. Fill approval.operator, approved_utc, "
            "boot_counter, console_state and preregistered.u_r2_expectation."
        ),
    }


def complete_c01_approval(approval: dict[str, Any]) -> dict[str, Any]:
    """Return a completed copy of a C0.1 approval template."""
    out = copy.deepcopy(approval)
    out["status"] = "APPROVED"
    out["approval_complete"] = True
    out["run_authorized"] = True
    out["approval"]["operator"] = "Test Operator"
    out["approval"]["approved_utc"] = "2026-12-28T12:00:00Z"
    out["approval"]["boot_counter"] = 1
    out["approval"]["console_state"] = {
        "fresh_full_power_off_on": True,
        "no_game_or_package_open": True,
        "not_rest_mode": True,
        "firmware_observed": "14.42",
        "ua_observed": "Mozilla/5.0 (PlayStation 5/14.42) AppleWebKit/605.1.15",
        "existing_loader_versions": "none installed",
    }
    out.setdefault("preregistered", {})["u_r2_expectation"] = "0x0000000000000000"
    return out


def make_c01_bundle(directory: Path, *, complete: bool = False) -> tuple[dict[str, Any], dict[str, Any]]:
    """Create a synthetic full-pin C0.1 bundle and return (manifest, approval).

    Writes LICENSE, entry.js, index.html, and bundle-manifest.json.  The
    caller writes C0-APPROVAL.json when a test needs it on disk.
    """
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    manifest_files: dict[str, dict[str, Any]] = {}
    for name, data in C01_FIXTURE_FILES.items():
        (directory / name).write_bytes(data)
        manifest_files[name] = {
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
    bundle_lines = "".join(
        f"{manifest_files[name]['sha256']}  {name}\n" for name in sorted(manifest_files)
    ).encode("utf-8")
    bundle_sha = hashlib.sha256(bundle_lines).hexdigest()
    manifest = {
        "schema": contract.C0_BUNDLE_SCHEMA,
        "registry_id": contract.C01_REGISTRY_ID,
        "row_schema": contract.C0_ROW_SCHEMA,
        "firmware": contract.C0_FIRMWARE,
        "ua_exact": contract.C0_UA_EXACT,
        "galberik_commit": contract.C01_PINNED["galberik_commit"],
        "bundle_hash_method": BUNDLE_HASH_METHOD,
        "files": manifest_files,
        "bundle_sha256": bundle_sha,
    }
    manifest_path = directory / "bundle-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    manifest_sha = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    approval = make_c01_approval(bundle_sha, manifest_sha, complete=complete)
    return manifest, approval


def make_c0_row(terminal: str = "RS-C0-OK", success: bool = True) -> dict[str, Any]:
    """Return a synthetic ``rs-c0-row/2`` row."""
    flag = 1 if success else 0
    return {
        "schema": contract.C0_ROW_SCHEMA,
        "registry_id": contract.C01_REGISTRY_ID,
        "firmware": contract.C0_FIRMWARE,
        "ua": "Mozilla/5.0 (PlayStation 5/14.42) AppleWebKit/605.1.15",
        "ua_exact": 1,
        "row_utc": "2026-12-28T12:30:00Z",
        "gate_ok": 1,
        "leak_ok": flag,
        "oob_ok": flag,
        "module_base_16k_aligned": flag,
        "vtable_low12_ok": flag,
        "final_ok": flag,
        "winner_retained": flag,
        "post_return_task": flag,
        "clean_return": flag,
        "health_ok": flag,
        "u_r2_readback_only": True,
        "u_r2_read_ok": flag,
        "entry_ok": flag,
        "notification_sent": flag,
        "notification_counts_as_success": False,
        "u_r2_hex": "0x0000000000000000" if success else None,
        "timings": {
            "gate_ms": 1,
            "leak_ms": 2,
            "oob_ms": 3,
            "module_ms": 4,
            "final_ms": 5,
            "post_return_ms": 60,
            "total_ms": 75,
            "timer_resolution_ms": 0.1,
            "post_return_delay_ms": 50,
            "alloc_probe_bytes": 4096,
        },
        "terminal_code": terminal,
        "fail_reason": None if success else "final_return",
        "error": None,
        "stage_count": 8,
        "stage_ring": [1, 2, 3, 4, 5, 6, 7, 8],
    }
