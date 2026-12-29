#!/usr/bin/env python3.11
"""Approval/run schema validation, append, log loading, and lane summaries."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from rs_evidence_registry import (
    ALLOWED_REGISTRY_IDS,
    DUMP_14_42_SHA256,
    EXIT_USAGE,
    FIRMWARE,
    GATES,
    HAND_SET_KEYS,
    KERNEL_BUILD,
    KERNEL_BUILD_OFFSET,
    LANES,
    SCHEMA_APPEND,
    SCHEMA_APPROVAL,
    SCHEMA_RUN,
    SCHEMA_SUMMARY,
    UA_EXACT,
    UA_RE,
    StageEvidenceError,
    canonical_json,
    fail,
    is_placeholder,
    normalize_scope,
    parse_utc,
    read_json,
    require_nonempty_text,
    require_sha,
    sha256_bytes,
    sha256_file,
    validate_anchors,
    validate_hashes,
    validate_stage_extras,
    verify_artifact_hashes,
)

RELIABILITY_THRESHOLDS = {"boots": 20, "final_min": 18, "first_attempt_min": 16}

APPROVAL_ALLOWED_KEYS = {
    "schema",
    "registry_id",
    "firmware",
    "ua_exact",
    "kernel_build",
    "kernel_build_offset",
    "dump_sha256",
    "gate",
    "stage",
    "lane",
    "scope",
    "hashes",
    "pinned_anchors",
    "status",
    "approval_complete",
    "run_authorized",
    "operator",
    "approved_utc",
    "boot_counter",
    "console_state",
    "criteria",
    "stage_extras",
    "template_note",
}
CONSOLE_STATE_KEYS = (
    "fresh_full_power_off_on",
    "no_game_or_fpkg_open",
    "not_rest_mode",
    "firmware_observed",
    "ua_observed",
    "loader_versions",
)
CRITERIA_KEYS = ("pass", "stop", "repeat")

RUN_KEYS = {
    "schema",
    "run_id",
    "label",
    "mode",
    "result",
    "start_utc",
    "recorded_utc",
    "notes",
    "lane",
    "gate",
    "stage",
    "boot_counter",
    "approval_sha256",
    "preresult_record_id",
    "hashes",
    "scope",
    "checks",
    "restore",
    "health",
    "timings_ms",
    "raw_log_path",
    "raw_log_sha256",
    "operator",
}
PRERESULT_KEYS = ("boot_id", "run_sha256", "nonce", "offsets_id", "offsets_sha256")
HEALTH_KEYS = ("post_ok", "panic", "reboot", "storage_repair", "black_screen", "hang")
BAD_HEALTH_KEYS = ("panic", "reboot", "storage_repair", "black_screen", "hang")


def validate_approval(approval: Any) -> dict[str, Any]:
    if not isinstance(approval, dict):
        fail("BAD_APPROVAL", "approval must be a JSON object")
    if approval.get("schema") == "rs-c0.1-approval/1":
        fail(
            "C0_APPROVAL_NEEDS_CONVERT",
            "C0-APPROVAL.json uses rs-c0.1-approval/1; convert it with "
            "`rs_stage_evidence.py convert-c01` before validate-approval",
        )
    unknown = sorted(set(approval) - APPROVAL_ALLOWED_KEYS)
    if unknown:
        if any(key in HAND_SET_KEYS for key in unknown):
            fail("HAND_SET_FLAG", f"approval has hand-set flag fields {unknown}")
        fail("UNKNOWN_FIELD", f"approval has unknown fields {unknown}")
    for key in APPROVAL_ALLOWED_KEYS - {"template_note"}:
        if key not in approval:
            fail("BAD_APPROVAL", f"approval.{key} is missing")
    if approval.get("schema") != SCHEMA_APPROVAL:
        fail("BAD_APPROVAL", f"approval.schema must be {SCHEMA_APPROVAL!r}")
    gate = approval.get("gate")
    if gate not in GATES:
        fail("UNKNOWN_GATE", f"unknown gate {gate!r}")
    if approval.get("registry_id") not in ALLOWED_REGISTRY_IDS[gate]:
        fail(
            "PIN_MISMATCH",
            f"approval.registry_id must be one of {sorted(ALLOWED_REGISTRY_IDS[gate])} for gate {gate}",
        )
    if approval.get("firmware") != FIRMWARE:
        fail("PIN_MISMATCH", "approval.firmware must be 14.42")
    if approval.get("ua_exact") != UA_EXACT:
        fail("PIN_MISMATCH", "approval.ua_exact must be the exact 14.42 token")
    if approval.get("kernel_build") != KERNEL_BUILD:
        fail("PIN_MISMATCH", "approval.kernel_build does not match 14.42")
    if approval.get("kernel_build_offset") != KERNEL_BUILD_OFFSET:
        fail("PIN_MISMATCH", "approval.kernel_build_offset must be 0xdd4380")
    if approval.get("dump_sha256") != DUMP_14_42_SHA256:
        fail("PIN_MISMATCH", "approval.dump_sha256 does not match the pinned 14.42 dump")

    if approval.get("stage") != gate:
        fail("STAGE_MISMATCH", "approval.stage must equal approval.gate")
    if approval.get("lane") != GATES[gate]["lane"]:
        fail("LANE_MISMATCH", f"approval.lane must be {GATES[gate]['lane']!r} for {gate}")
    scope = normalize_scope(approval.get("scope"), gate, "approval.scope")
    hashes = validate_hashes(approval.get("hashes"), gate, "approval.hashes")
    anchors = validate_anchors(approval.get("pinned_anchors"), gate, "approval.pinned_anchors")

    status = approval.get("status")
    if status not in {"TEMPLATE_NOT_APPROVED", "APPROVED"}:
        fail("BAD_APPROVAL", "approval.status must be TEMPLATE_NOT_APPROVED or APPROVED")
    complete_flag = approval.get("approval_complete")
    run_flag = approval.get("run_authorized")
    if not isinstance(complete_flag, bool) or not isinstance(run_flag, bool):
        fail("BAD_APPROVAL", "approval_complete and run_authorized must be booleans")
    if complete_flag != run_flag:
        fail("APPROVAL_INCONSISTENT", "approval_complete and run_authorized must agree")

    missing: list[str] = []
    operator = approval.get("operator")
    if operator is None or (isinstance(operator, str) and is_placeholder(operator)):
        missing.append("operator")
    elif not isinstance(operator, str):
        fail("BAD_APPROVAL", "approval.operator must be a string or null")
    approved_utc = approval.get("approved_utc")
    if approved_utc is None:
        missing.append("approved_utc")
    else:
        parse_utc(approved_utc, "approval.approved_utc")
    boot_counter = approval.get("boot_counter")
    if boot_counter is None:
        missing.append("boot_counter")
    elif isinstance(boot_counter, bool) or not isinstance(boot_counter, int) or boot_counter < 1:
        fail("BAD_APPROVAL", "approval.boot_counter must be a positive integer")

    console_state = approval.get("console_state")
    if not isinstance(console_state, dict):
        fail("BAD_APPROVAL", "approval.console_state must be an object")
    unknown_state = sorted(set(console_state) - set(CONSOLE_STATE_KEYS))
    if unknown_state:
        fail("UNKNOWN_FIELD", f"approval.console_state has unknown fields {unknown_state}")
    for key in CONSOLE_STATE_KEYS:
        if key not in console_state:
            fail("BAD_APPROVAL", f"approval.console_state.{key} is missing")
        value = console_state[key]
        if value is None:
            missing.append(f"console_state.{key}")
            continue
        if key in ("fresh_full_power_off_on", "no_game_or_fpkg_open", "not_rest_mode"):
            if value is not True:
                fail("APPROVAL_INCOMPLETE", f"console_state.{key} must be true")
        elif key == "firmware_observed":
            if value != FIRMWARE:
                fail("APPROVAL_PIN_MISMATCH", "console_state.firmware_observed must be 14.42")
        elif key == "ua_observed":
            if not isinstance(value, str) or UA_RE.search(value) is None:
                fail("APPROVAL_PIN_MISMATCH", "console_state.ua_observed lacks the exact 14.42 UA token")
        elif key == "loader_versions":
            if not isinstance(value, str):
                fail("BAD_APPROVAL", "console_state.loader_versions must be a string")
            if is_placeholder(value):
                missing.append("console_state.loader_versions")

    criteria = approval.get("criteria")
    if not isinstance(criteria, dict):
        fail("BAD_APPROVAL", "approval.criteria must be an object")
    unknown_criteria = sorted(set(criteria) - set(CRITERIA_KEYS))
    if unknown_criteria:
        fail("UNKNOWN_FIELD", f"approval.criteria has unknown fields {unknown_criteria}")
    for key in CRITERIA_KEYS:
        if key not in criteria:
            fail("BAD_APPROVAL", f"approval.criteria.{key} is missing")
        value = criteria[key]
        if value is None or value == []:
            missing.append(f"criteria.{key}")
            continue
        if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
            fail("BAD_APPROVAL", f"approval.criteria.{key} must be a string list")
        if not value:
            missing.append(f"criteria.{key}")
        for index, item in enumerate(value):
            if is_placeholder(item):
                fail("PLACEHOLDER", f"approval.criteria.{key}[{index}] is a placeholder")

    stage_extras = validate_stage_extras(approval.get("stage_extras"), gate, "approval.stage_extras")
    if "template_note" in approval and approval["template_note"] is not None:
        require_nonempty_text(approval["template_note"], "approval.template_note", code="BAD_APPROVAL")

    if status == "TEMPLATE_NOT_APPROVED":
        if complete_flag or run_flag:
            fail("APPROVAL_INCONSISTENT", "template approval cannot claim complete/run_authorized")
    else:
        if not (complete_flag and run_flag):
            fail("APPROVAL_INCONSISTENT", "APPROVED status requires approval_complete and run_authorized true")
        if missing:
            fail("APPROVAL_INCOMPLETE", "approval claims APPROVED but is missing: " + ", ".join(missing))

    complete = bool(
        status == "APPROVED" and complete_flag and run_flag and not missing
    )
    return {
        "gate": gate,
        "stage": gate,
        "registry_id": approval.get("registry_id"),
        "lane": GATES[gate]["lane"],
        "scope": scope,
        "hashes": hashes,
        "pinned_anchors": anchors,
        "status": status,
        "approval_complete": complete_flag,
        "run_authorized": run_flag,
        "missing_fields": missing,
        "complete": complete,
        "boot_counter": boot_counter,
        "approval_complete_claim": complete_flag and run_flag,
        "stage_extras": stage_extras,
    }


def validate_preresult(preresult: Any, path: str = "preresult_record_id") -> dict[str, Any]:
    if not isinstance(preresult, dict):
        fail("BAD_RUN", f"{path} must be an object")
    for key in PRERESULT_KEYS:
        if key not in preresult:
            fail("BAD_RUN", f"{path}.{key} is missing")
    unknown = sorted(set(preresult) - set(PRERESULT_KEYS))
    if unknown:
        fail("UNKNOWN_FIELD", f"{path} has unknown fields {unknown}")
    require_nonempty_text(preresult["boot_id"], f"{path}.boot_id", code="BAD_RUN")
    require_sha(preresult["run_sha256"], f"{path}.run_sha256")
    require_nonempty_text(preresult["nonce"], f"{path}.nonce", code="BAD_RUN")
    require_nonempty_text(preresult["offsets_id"], f"{path}.offsets_id", code="BAD_RUN")
    require_sha(preresult["offsets_sha256"], f"{path}.offsets_sha256")
    return preresult


def validate_run_schema(row: Any) -> dict[str, Any]:
    if not isinstance(row, dict):
        fail("BAD_RUN", "run row must be a JSON object")
    unknown = sorted(set(row) - RUN_KEYS)
    if unknown:
        if any(key in HAND_SET_KEYS for key in unknown):
            fail("HAND_SET_FLAG", f"run row has hand-set flag fields {unknown}")
        fail("UNKNOWN_FIELD", f"run row has unknown fields {unknown}")
    missing = sorted(RUN_KEYS - set(row))
    if missing:
        fail("BAD_RUN", f"run row is missing fields {missing}")
    if row.get("schema") != SCHEMA_RUN:
        fail("BAD_RUN", f"run.schema must be {SCHEMA_RUN!r}")
    require_nonempty_text(row["run_id"], "run_id", code="BAD_RUN")
    require_nonempty_text(row["label"], "label", code="BAD_RUN")
    require_nonempty_text(row["mode"], "mode", code="BAD_RUN")
    if row["result"] not in {"PASS", "FAIL", "STOP"}:
        fail("BAD_RUN", "run.result must be PASS, FAIL, or STOP")
    gate = row["gate"]
    if gate not in GATES:
        fail("UNKNOWN_GATE", f"unknown gate {gate!r}")
    if row["stage"] != gate:
        fail("STAGE_MISMATCH", "run.stage must equal run.gate")
    if row["lane"] != GATES[gate]["lane"]:
        fail("LANE_MISMATCH", f"run.lane must be {GATES[gate]['lane']!r} for {gate}")
    started = parse_utc(row["start_utc"], "run.start_utc")
    recorded = parse_utc(row["recorded_utc"], "run.recorded_utc")
    if recorded < started:
        fail("BAD_TIMESTAMP", "run.recorded_utc precedes run.start_utc")
    if not isinstance(row["notes"], str):
        fail("BAD_RUN", "run.notes must be a string")
    boot_counter = row["boot_counter"]
    if isinstance(boot_counter, bool) or not isinstance(boot_counter, int) or boot_counter < 1:
        fail("BAD_RUN", "run.boot_counter must be a positive integer")
    require_sha(row["approval_sha256"], "run.approval_sha256")
    preresult = validate_preresult(row["preresult_record_id"], "run.preresult_record_id")
    hashes = validate_hashes(row["hashes"], gate, "run.hashes")
    scope = normalize_scope(row["scope"], gate, "run.scope")

    checks = row["checks"]
    if not isinstance(checks, dict) or not checks:
        fail("BAD_RUN", "run.checks must be a non-empty object")
    for key, value in checks.items():
        if not isinstance(key, str) or not key:
            fail("BAD_RUN", "run.checks keys must be non-empty strings")
        if not isinstance(value, bool):
            fail("BAD_RUN", f"run.checks.{key} must be a boolean")

    restore = row["restore"]
    if not isinstance(restore, dict):
        fail("BAD_RUN", "run.restore must be an object")
    if sorted(restore) != ["errors", "objects", "readback_ok"]:
        fail("BAD_RUN", "run.restore must have exactly objects, readback_ok, errors")
    if not isinstance(restore["objects"], (dict, list)):
        fail("BAD_RUN", "run.restore.objects must be an object or list")
    if not isinstance(restore["readback_ok"], bool):
        fail("BAD_RUN", "run.restore.readback_ok must be a boolean")
    if not isinstance(restore["errors"], list) or any(
        not isinstance(item, str) for item in restore["errors"]
    ):
        fail("BAD_RUN", "run.restore.errors must be a string list")

    health = row["health"]
    if not isinstance(health, dict):
        fail("BAD_RUN", "run.health must be an object")
    if sorted(health) != sorted(HEALTH_KEYS):
        fail("BAD_RUN", "run.health must have exactly " + ", ".join(HEALTH_KEYS))
    for key in HEALTH_KEYS:
        if not isinstance(health[key], bool):
            fail("BAD_RUN", f"run.health.{key} must be a boolean")

    timings = row["timings_ms"]
    if not isinstance(timings, dict) or "total_ms" not in timings:
        fail("BAD_RUN", "run.timings_ms must be an object containing total_ms")
    for key, value in timings.items():
        if not isinstance(key, str) or not key:
            fail("BAD_RUN", "run.timings_ms keys must be non-empty strings")
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
            fail("BAD_RUN", f"run.timings_ms.{key} must be a non-negative number or null")

    require_nonempty_text(row["raw_log_path"], "run.raw_log_path", code="BAD_RUN")
    require_sha(row["raw_log_sha256"], "run.raw_log_sha256")
    require_nonempty_text(row["operator"], "run.operator", code="BAD_RUN")
    return {
        "gate": gate,
        "lane": GATES[gate]["lane"],
        "stage": gate,
        "scope": scope,
        "hashes": hashes,
        "preresult": preresult,
        "result": row["result"],
        "boot_counter": boot_counter,
    }


def load_log_rows(log_path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    boot_lines: dict[int, int] = {}
    if not log_path.exists():
        return rows
    try:
        text = log_path.read_text(encoding="utf-8")
    except OSError as exc:
        fail("IO_ERROR", f"cannot read {log_path}: {exc}", EXIT_USAGE)
    for line_no, raw in enumerate(text.splitlines(), start=1):
        if not raw.strip():
            continue
        try:
            row = json.loads(raw)
        except ValueError as exc:
            fail("CORRUPT_LOG", f"{log_path}:{line_no} is not valid JSON: {exc}")
        if not isinstance(row, dict):
            fail("CORRUPT_LOG", f"{log_path}:{line_no} is not a JSON object")
        try:
            validate_run_schema(row)
        except StageEvidenceError as exc:
            fail("CORRUPT_LOG", f"{log_path}:{line_no} invalid run row: {exc.code}: {exc.message}")
        boot = row["boot_counter"]
        if boot in boot_lines:
            fail(
                "DUPLICATE_BOOT_COUNTER",
                f"{log_path}:{line_no} boot_counter {boot} already used on line {boot_lines[boot]}",
            )
        boot_lines[boot] = line_no
        rows.append(row)
    return rows


def result_conditions(row: dict[str, Any]) -> tuple[dict[str, bool], list[str]]:
    restore = row["restore"]
    health = row["health"]
    checks = row["checks"]
    restore_ok = restore["readback_ok"] is True and not restore["errors"]
    health_ok = health["post_ok"] is True and not any(health[key] for key in BAD_HEALTH_KEYS)
    checks_ok = bool(checks) and all(checks.values())
    return (
        {"restore_ok": restore_ok, "health_ok": health_ok, "checks_ok": checks_ok},
        [],
    )


def append_run(
    approval_path: Path,
    log_path: Path,
    row: Any,
    *,
    verify_files: bool = False,
    artifact_map: dict[str, Any] | None = None,
) -> dict[str, Any]:
    approval = read_json(approval_path)
    info = validate_approval(approval)
    if not info["complete"]:
        fail(
            "APPROVAL_NOT_APPROVED",
            "approval is not complete/APPROVED: "
            + (", ".join(info["missing_fields"]) or info["status"]),
        )
    approval_sha = sha256_file(approval_path)
    run = validate_run_schema(row)
    if verify_files:
        raw_path = Path(row["raw_log_path"])
        if not raw_path.is_absolute():
            raw_path = (Path.cwd() / raw_path).resolve()
        if not raw_path.is_file():
            fail("RAW_LOG_MISSING", f"raw_log_path does not exist: {raw_path}")
        actual_sha = sha256_file(raw_path)
        if actual_sha != row["raw_log_sha256"]:
            fail(
                "RAW_LOG_HASH_MISMATCH",
                f"raw_log_sha256 {row['raw_log_sha256']} != sha256 of {raw_path} ({actual_sha})",
            )
    if row["approval_sha256"] != approval_sha:
        fail("APPROVAL_HASH_MISMATCH", "run.approval_sha256 does not match the approval file")
    if run["gate"] != info["gate"] or run["stage"] != info["stage"]:
        fail("GATE_MISMATCH", "run gate/stage does not match approval")
    if run["lane"] != info["lane"]:
        fail("LANE_MISMATCH", "run lane does not match approval")
    if run["scope"] != info["scope"]:
        fail("SCOPE_MISMATCH", "run scope does not match approval scope")
    if run["boot_counter"] != info["boot_counter"]:
        fail("BOOT_COUNTER_MISMATCH", "run.boot_counter does not match approval.boot_counter")
    for key in GATES[run["gate"]]["hash_keys"]:
        if run["hashes"][key] != info["hashes"][key]:
            fail("HASH_MISMATCH", f"run.hashes.{key} does not match approval.hashes.{key}")
    if artifact_map is not None:
        verify_artifact_hashes(info["hashes"], run["gate"], artifact_map)

    anchors = info["pinned_anchors"]
    preresult = run["preresult"]
    gate = run["gate"]
    if GATES[gate].get("requires_offsets", True):
        if (
            preresult["offsets_id"] != anchors.get("offsets_id")
            or preresult["offsets_sha256"] != anchors.get("offsets_sha256")
        ):
            fail("OFFSETS_MISMATCH", "preresult offsets id/hash do not match approval pinned anchors")
    elif "offsets_id" in anchors or "offsets_sha256" in anchors:
        if (
            preresult["offsets_id"] != anchors.get("offsets_id")
            or preresult["offsets_sha256"] != anchors.get("offsets_sha256")
        ):
            fail("OFFSETS_MISMATCH", "preresult offsets id/hash do not match approval pinned anchors")
    else:
        expected_id = info["registry_id"]
        expected_sha = run["hashes"]["bundle"]
        if preresult["offsets_id"] != expected_id or preresult["offsets_sha256"] != expected_sha:
            fail(
                "OFFSETS_MISMATCH",
                "non-offset gate preresult offsets must carry approval registry id and bundle hash",
            )

    existing = load_log_rows(log_path)
    seen_ids: set[str] = set()
    for old in existing:
        if old["run_id"] in seen_ids:
            fail("DUPLICATE_RUN", f"existing log already has duplicate run_id {old['run_id']!r}")
        seen_ids.add(old["run_id"])
    if row["run_id"] in seen_ids:
        fail("DUPLICATE_RUN", f"run_id {row['run_id']!r} already exists")
    if any(old["boot_counter"] == run["boot_counter"] for old in existing):
        fail("BOOT_ALREADY_USED", "one gate per fresh boot: boot_counter already has a run row")

    for prereq in GATES[run["gate"]]["prerequisites"]:
        passes = [old for old in existing if old["gate"] == prereq and old["result"] == "PASS"]
        if not passes:
            fail("PREREQUISITE_MISSING", f"gate {run['gate']} needs a PASS row for {prereq}")
        # Offset id/hash matching applies only when both gates are calibrated.
        if GATES[prereq].get("requires_offsets", False) and GATES[run["gate"]].get("requires_offsets", False):
            candidates = [
                old
                for old in passes
                if old["preresult_record_id"]["offsets_id"] == preresult["offsets_id"]
                and old["preresult_record_id"]["offsets_sha256"] == preresult["offsets_sha256"]
            ]
            if not candidates:
                fail(
                    "PREREQUISITE_MISMATCH",
                    f"gate {run['gate']} needs a {prereq} PASS row with the same offsets id/hash",
                )
        else:
            candidates = passes
        if not any(old["boot_counter"] < run["boot_counter"] for old in candidates):
            fail(
                "PREREQUISITE_ORDER",
                f"prerequisite {prereq} PASS row must be from an earlier boot_counter",
            )

    if row["result"] == "PASS":
        cond, _ = result_conditions(row)
        if not cond["restore_ok"]:
            fail("RESTORE_FAILED", "PASS row refused: restore readback failed or errors present")
        if not cond["health_ok"]:
            fail("HEALTH_FAILED", "PASS row refused: post health failed or bad health flag set")
        if not cond["checks_ok"]:
            fail("CHECK_FAILED", "PASS row refused: every check must be true")

    line = canonical_json(row) + "\n"
    try:
        with log_path.open("a", encoding="utf-8") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as exc:
        fail("IO_ERROR", f"cannot append {log_path}: {exc}", EXIT_USAGE)
    return {
        "schema": SCHEMA_APPEND,
        "ok": True,
        "appended": True,
        "run_id": row["run_id"],
        "gate": row["gate"],
        "lane": row["lane"],
        "result": row["result"],
        "approval_sha256": approval_sha,
        "log_path": str(log_path),
        "row_sha256": sha256_bytes(line.encode("utf-8")),
        "artifacts_checked": artifact_map is not None,
        "raw_log_checked": bool(verify_files),
    }


def summarize_rows(rows: list[dict[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    seen_boots: set[int] = set()
    validated: list[dict[str, Any]] = []
    for row in rows:
        validate_run_schema(row)
        run_id = row["run_id"]
        if run_id in seen:
            fail("DUPLICATE_RUN", f"duplicate run_id {run_id!r} in log")
        seen.add(run_id)
        boot = row["boot_counter"]
        if boot in seen_boots:
            fail("DUPLICATE_BOOT_COUNTER", f"duplicate boot_counter {boot} in log")
        seen_boots.add(boot)
        validated.append(row)

    by_gate: dict[str, dict[str, int]] = {
        gate: {"pass": 0, "fail": 0, "stop": 0, "total": 0} for gate in GATES
    }
    by_lane: dict[str, dict[str, int]] = {
        lane: {"pass": 0, "fail": 0, "stop": 0, "total": 0} for lane in LANES
    }
    for row in validated:
        bucket = "PASS" if row["result"] == "PASS" else ("FAIL" if row["result"] == "FAIL" else "STOP")
        key = bucket.lower()
        by_gate[row["gate"]][key] += 1
        by_gate[row["gate"]]["total"] += 1
        by_lane[row["lane"]][key] += 1
        by_lane[row["lane"]]["total"] += 1

    reliability: dict[str, dict[str, Any]] = {}
    for lane in LANES:
        lane_rows = [row for row in validated if row["lane"] == lane]
        passed = sum(1 for row in lane_rows if row["result"] == "PASS")
        failed = sum(1 for row in lane_rows if row["result"] == "FAIL")
        stopped = sum(1 for row in lane_rows if row["result"] == "STOP")
        restore_failures = 0
        health_failures = 0
        panics = 0
        reboots = 0
        black_screens = 0
        hangs = 0
        storage_repairs = 0
        for row in lane_rows:
            cond, _ = result_conditions(row)
            if not cond["restore_ok"]:
                restore_failures += 1
            if not cond["health_ok"]:
                health_failures += 1
            health = row["health"]
            panics += 1 if health["panic"] else 0
            reboots += 1 if health["reboot"] else 0
            black_screens += 1 if health["black_screen"] else 0
            hangs += 1 if health["hang"] else 0
            storage_repairs += 1 if health["storage_repair"] else 0
        boots = len(lane_rows)
        crash_count = panics + reboots + black_screens + hangs + storage_repairs
        clean_sheet = (
            failed == 0
            and stopped == 0
            and restore_failures == 0
            and health_failures == 0
            and crash_count == 0
        )
        reliability[lane] = {
            "boots_recorded": boots,
            "passed": passed,
            "failed": failed,
            "stopped": stopped,
            "restore_failures": restore_failures,
            "health_failures": health_failures,
            "panics": panics,
            "reboots": reboots,
            "black_screens": black_screens,
            "hangs": hangs,
            "storage_repairs": storage_repairs,
            "clean_sheet": clean_sheet,
            "restart_required": not clean_sheet,
            "thresholds": dict(RELIABILITY_THRESHOLDS),
            "final_threshold_met": bool(
                boots >= RELIABILITY_THRESHOLDS["boots"]
                and passed >= RELIABILITY_THRESHOLDS["final_min"]
                and restore_failures == 0
                and crash_count == 0
            ),
            "first_attempt_threshold_met": bool(
                boots >= RELIABILITY_THRESHOLDS["boots"]
                and passed >= RELIABILITY_THRESHOLDS["first_attempt_min"]
                and restore_failures == 0
                and crash_count == 0
            ),
        }
    return {
        "schema": SCHEMA_SUMMARY,
        "total_rows": len(validated),
        "by_gate": by_gate,
        "by_lane": by_lane,
        "reliability": reliability,
    }
