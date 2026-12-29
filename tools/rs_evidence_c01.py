#!/usr/bin/env python3.11
"""C0.1 bundle verification and conversion to stage-approval/run evidence.

All C0.1 approval/row/bundle schema rules live in ``rs_c0_contract.py``; this
module only maps verified C0.1 evidence into ``rs-stage-approval/1`` and
``rs-stage-run/1`` for gate C0.1.  For gates that predate calibration
(``requires_offsets=false``), ``pinned_anchors`` carry bundle/manifest hashes
and the run's preresult offsets fields carry the C0.1 registry id and bundle
hash.  Missing observed ``boot_id``/``nonce`` values use the explicit
non-applicable tokens from the shared contract, never synthetic ids.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from rs_c0_contract import (
    C0_APPROVAL_SCHEMA,
    C0_BUNDLE_FILES,
    C0_BUNDLE_SCHEMA,
    C0_CHECK_SCHEMA,
    C0_POST_RETURN_ALLOC_BYTES,
    C0_POST_RETURN_DELAY_MS,
    C0_ROW_SCHEMA,
    C0_SCOPE,
    C01_CRITERIA,
    C01_NA_BOOT_ID,
    C01_NA_NONCE,
    C01_REGISTRY_ID,
    C0ContractError,
    c0_flag as _contract_c0_flag,
    validate_c0_row,
    validate_c0_row_semantics,
    validate_c01_approval_binding,
    validate_c01_approval_structure,
    verify_c01_bundle as _contract_verify_c01_bundle,
    verify_c01_bundle_files,
)
from rs_evidence_records import validate_approval, validate_run_schema
from rs_evidence_registry import (
    DUMP_14_42_SHA256,
    FIRMWARE,
    GATES,
    KERNEL_BUILD,
    KERNEL_BUILD_OFFSET,
    SCHEMA_APPROVAL,
    SCHEMA_RUN,
    SCOPE_KEYS,
    UA_EXACT,
    fail,
    is_placeholder,
    read_json,
    sha256_bytes,
    sha256_file,
)

DEFAULT_C01_BUNDLE_DIR = Path(__file__).resolve().parents[2] / "chains" / "flan-1442" / "entry" / "c0.1"


def _c01_bundle_hashes(bundle_dir: Path) -> tuple[str, str, dict[str, Any]]:
    """Verify C0.1 bundle files and return (manifest_sha256, bundle_sha256, manifest)."""
    try:
        return verify_c01_bundle_files(bundle_dir)
    except C0ContractError as exc:
        fail(exc.code, exc.message)
    raise AssertionError("unreachable")


def verify_c01_bundle(approval: dict[str, Any], bundle_dir: Path) -> dict[str, str]:
    try:
        return _contract_verify_c01_bundle(approval, bundle_dir)
    except C0ContractError as exc:
        fail(exc.code, exc.message)
    raise AssertionError("unreachable")


def _c0_flag(row: dict[str, Any], key: str) -> bool:
    try:
        return _contract_c0_flag(row.get(key), f"row.{key}")
    except C0ContractError as exc:
        fail(exc.code, exc.message)
    raise AssertionError("unreachable")


def _c0_validate_approval(src: Any) -> dict[str, Any]:
    errors = validate_c01_approval_structure(src)
    if errors:
        code, message = errors[0]
        fail(code, message)
    return src


def _c0_validate_row(row: Any) -> dict[str, Any]:
    errors = validate_c0_row(row)
    if isinstance(row, dict):
        errors = errors + validate_c0_row_semantics(row)
    if errors:
        code, message = errors[0]
        fail(code, message)
    return row


def _optional_bool(row: dict[str, Any], key: str) -> bool:
    if key not in row:
        return False
    value = row[key]
    if not isinstance(value, bool):
        fail("BAD_C0_ROW", f"row.{key} must be a boolean when present")
    return value


def _observed_or_na(row: dict[str, Any], key: str, na_value: str) -> str:
    value = row.get(key)
    if value is None:
        return na_value
    if not isinstance(value, str):
        fail("BAD_C0_ROW", f"row.{key} must be a string when present")
    if is_placeholder(value):
        return na_value
    return value


def convert_c01(
    approval_path: Path,
    row_path: Path,
    out_approval: Path,
    out_run: Path,
    *,
    bundle_dir: Path | None = None,
    run_id: str | None = None,
) -> dict[str, Any]:
    """Convert C0.1 C0-APPROVAL.json + rs-c0-row/2 into stage evidence."""
    src = _c0_validate_approval(read_json(approval_path))
    row = _c0_validate_row(read_json(row_path))
    row_sha = sha256_file(row_path)
    if bundle_dir is None:
        if DEFAULT_C01_BUNDLE_DIR.is_dir():
            bundle_dir = DEFAULT_C01_BUNDLE_DIR
    if bundle_dir is not None:
        hashes = verify_c01_bundle(src, bundle_dir)
    else:
        hashes = {
            "bundle_sha256": src["bundle_sha256"],
            "bundle_manifest_sha256": src["bundle_manifest_sha256"],
        }
    binding_errors = validate_c01_approval_binding(
        src, hashes["bundle_sha256"], hashes["bundle_manifest_sha256"]
    )
    if binding_errors:
        code, message = binding_errors[0]
        fail(code, message)

    flags = {key: _c0_flag(row, key) for key in (
        "gate_ok", "leak_ok", "oob_ok", "module_base_16k_aligned", "vtable_low12_ok",
        "final_ok", "winner_retained", "post_return_task", "clean_return", "health_ok",
        "u_r2_read_ok", "entry_ok",
    )}
    terminal = row["terminal_code"]
    fail_reason = row.get("fail_reason")
    success = (
        terminal == "RS-C0-OK"
        and all(flags.values())
        and not is_placeholder(row.get("u_r2_hex"))
    )
    if success:
        result = "PASS"
    elif terminal == "RS-E11" or fail_reason == "duplicate_tap":
        result = "STOP"
    else:
        result = "FAIL"

    checks = {
        "gate_ok": flags["gate_ok"],
        "leak_ok": flags["leak_ok"],
        "oob_ok": flags["oob_ok"],
        "module_base_16k_aligned": flags["module_base_16k_aligned"],
        "vtable_low12_ok": flags["vtable_low12_ok"],
        "final_ok": flags["final_ok"],
        "winner_retained": flags["winner_retained"],
        "post_return_task": flags["post_return_task"],
        "clean_return": flags["clean_return"],
        "health_ok": flags["health_ok"],
        "u_r2_read_ok": flags["u_r2_read_ok"],
        "entry_ok": flags["entry_ok"],
        "u_r2_readback_only": True,
        "notification_not_success": True,
    }
    timings = dict(row["timings"])
    timings.setdefault("total_ms", None)
    health = {
        "post_ok": flags["health_ok"],
        "panic": _optional_bool(row, "panic"),
        "reboot": _optional_bool(row, "reboot"),
        "storage_repair": _optional_bool(row, "storage_repair"),
        "black_screen": _optional_bool(row, "black_screen"),
        "hang": _optional_bool(row, "hang"),
    }

    src_block = src["approval"]
    src_state = src_block["console_state"]
    console_state = {
        "fresh_full_power_off_on": src_state.get("fresh_full_power_off_on"),
        "no_game_or_fpkg_open": src_state.get("no_game_or_package_open"),
        "not_rest_mode": src_state.get("not_rest_mode"),
        "firmware_observed": src_state.get("firmware_observed"),
        "ua_observed": src_state.get("ua_observed"),
        "loader_versions": src_state.get("existing_loader_versions"),
    }
    stage_extras: dict[str, Any] = {
        "c0_row_schema": C0_ROW_SCHEMA,
        "c0_registry_id": C01_REGISTRY_ID,
        "c0_terminal_code": terminal,
        "post_return_delay_ms": C0_POST_RETURN_DELAY_MS,
        "alloc_probe_bytes": C0_POST_RETURN_ALLOC_BYTES,
        "u_r2_readback_only": True,
        "c0_checks": checks,
    }
    if not is_placeholder(row.get("u_r2_hex")):
        stage_extras["u_r2_hex"] = row["u_r2_hex"]
    if fail_reason is not None and not is_placeholder(fail_reason):
        stage_extras["c0_fail_reason"] = fail_reason
    expectation = src["preregistered"].get("u_r2_expectation")
    if expectation is not None and not is_placeholder(expectation):
        stage_extras["u_r2_expectation"] = expectation

    out = {
        "schema": SCHEMA_APPROVAL,
        "registry_id": C01_REGISTRY_ID,
        "firmware": FIRMWARE,
        "ua_exact": UA_EXACT,
        "kernel_build": KERNEL_BUILD,
        "kernel_build_offset": KERNEL_BUILD_OFFSET,
        "dump_sha256": DUMP_14_42_SHA256,
        "gate": "C0.1",
        "stage": "C0.1",
        "lane": GATES["C0.1"]["lane"],
        "scope": {key: False for key in SCOPE_KEYS},
        "hashes": {"bundle": hashes["bundle_sha256"], "manifest": hashes["bundle_manifest_sha256"]},
        "pinned_anchors": {
            "bundle_sha256": hashes["bundle_sha256"],
            "manifest_sha256": hashes["bundle_manifest_sha256"],
            "galberik_commit": src["pinned"]["galberik_commit"],
        },
        "status": src["status"],
        "approval_complete": src["approval_complete"],
        "run_authorized": src["run_authorized"],
        "operator": src_block.get("operator"),
        "approved_utc": src_block.get("approved_utc"),
        "boot_counter": src_block.get("boot_counter"),
        "console_state": console_state,
        "criteria": {
            "pass": list(C01_CRITERIA["pass"]),
            "stop": list(C01_CRITERIA["stop"]),
            "repeat": list(C01_CRITERIA["repeat"]),
        },
        "stage_extras": stage_extras,
        "template_note": (
            "Converted from C0.1 C0-APPROVAL.json + rs-c0-row/2. Operator fields are "
            "copied only from observed console data; a template stays unapproved."
        ),
    }
    validate_approval(out)
    approval_bytes = (json.dumps(out, indent=2, sort_keys=True) + "\n").encode("utf-8")
    approval_sha = sha256_bytes(approval_bytes)
    out_approval.parent.mkdir(parents=True, exist_ok=True)
    out_approval.write_bytes(approval_bytes)
    info = validate_approval(out)
    if src["approval_complete"] is not True:
        # A template conversion is not run evidence: write only the converted
        # approval and never emit an appendable-looking run row.
        return {
            "schema": "rs-c01-convert/1",
            "ok": True,
            "approval": str(out_approval),
            "approval_sha256": approval_sha,
            "bundle_sha256": hashes["bundle_sha256"],
            "bundle_manifest_sha256": hashes["bundle_manifest_sha256"],
            "gate": "C0.1",
            "result": None,
            "approval_complete": info["complete"],
            "template_only": True,
            "run": None,
            "run_written": False,
            "run_validated": False,
        }

    boot_counter = src_block.get("boot_counter")
    if boot_counter is None:
        boot_counter = row.get("boot_counter")
    operator = src_block.get("operator")
    if operator is None:
        operator = row.get("operator")
    row_id = run_id or row.get("run_id") or f"c0.1-run-{row_sha[:16]}"
    if not isinstance(row_id, str) or is_placeholder(row_id):
        fail("BAD_C0_ROW", "run_id must be a non-empty string")
    boot_id = _observed_or_na(row, "boot_id", C01_NA_BOOT_ID)
    nonce = _observed_or_na(row, "nonce", C01_NA_NONCE)
    notes = f"Converted from rs-c0-row/2; terminal_code={terminal}"
    if fail_reason is not None and not is_placeholder(fail_reason):
        notes += f"; fail_reason={fail_reason}"
    run = {
        "schema": SCHEMA_RUN,
        "run_id": row_id,
        "label": f"C0.1 entry-only {row['row_utc']}",
        "mode": "c0.1-entry-only",
        "result": result,
        "start_utc": row["row_utc"],
        "recorded_utc": row["row_utc"],
        "notes": notes,
        "lane": GATES["C0.1"]["lane"],
        "gate": "C0.1",
        "stage": "C0.1",
        "boot_counter": boot_counter,
        "approval_sha256": approval_sha,
        "preresult_record_id": {
            "boot_id": boot_id,
            "run_sha256": row_sha,
            "nonce": nonce,
            "offsets_id": C01_REGISTRY_ID,
            "offsets_sha256": hashes["bundle_sha256"],
        },
        "hashes": {"bundle": hashes["bundle_sha256"], "manifest": hashes["bundle_manifest_sha256"]},
        "scope": {key: False for key in SCOPE_KEYS},
        "checks": checks,
        "restore": {"objects": {}, "readback_ok": True, "errors": []},
        "health": health,
        "timings_ms": timings,
        "raw_log_path": str(row_path),
        "raw_log_sha256": row_sha,
        "operator": operator,
    }
    validate_run_schema(run)
    out_run.parent.mkdir(parents=True, exist_ok=True)
    out_run.write_text(json.dumps(run, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {
        "schema": "rs-c01-convert/1",
        "ok": True,
        "approval": str(out_approval),
        "approval_sha256": approval_sha,
        "bundle_sha256": hashes["bundle_sha256"],
        "bundle_manifest_sha256": hashes["bundle_manifest_sha256"],
        "gate": "C0.1",
        "result": result,
        "approval_complete": info["complete"],
        "template_only": False,
        "run": str(out_run),
        "run_written": True,
        "run_validated": True,
        "boot_id": boot_id,
        "nonce": nonce,
    }
