#!/usr/bin/env python3.11
"""Bundle hashing, approval validation and manifest writers for C0/C0.1.

The C0.1 profile delegates approval structure, row validation and bundle
verification to the shared ``rs_c0_contract`` module.  The old C0 profile
keeps its frozen behavior.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import rs_c0_contract as c0_contract
from rs_c0_common import (
    APPROVAL_SCOPE,
    BUNDLE_FILES,
    BUNDLE_HASH_METHOD,
    C01_POST_RETURN_ALLOC_BYTES,
    C01_POST_RETURN_DELAY_MS,
    C01_ROW_SCHEMA,
    C0CheckError,
    EXPECTED_BUNDLE_ENTRIES,
    EXIT_USAGE,
    FIRMWARE,
    FW_HEX,
    KERNEL_BUILD,
    KERNEL_BUILD_OFFSET,
    PINNED,
    PROFILE_SPECS,
    PROJECT_ROOT,
    REGISTRY_ID,
    SCHEMA_APPROVAL,
    C01_REGISTRY_ID,
    UA_EXACT,
    UA_TOKEN_RE,
    compute_bundle_hash,
    fail,
    has_exact_ua,
    read_json,
    sha256_bytes,
    sha256_file,
)
from rs_c0_static import static_audit_entry

__all__ = [
    "validate_approval",
    "validate_c0_row_contract",
    "detect_profile",
    "detect_profile_for_write",
    "audit_bundle",
    "write_manifest",
    "write_approval_template",
]


def _c01_missing_fields(approval: dict[str, Any]) -> list[str]:
    """Report unfilled C0.1 approval fields (structure itself is contract-checked)."""
    return c0_contract.c01_approval_missing_fields(approval)


def validate_approval(
    approval: Any,
    bundle_sha: str,
    manifest_sha: str,
    profile: str = "c0",
) -> dict[str, Any]:
    if profile not in PROFILE_SPECS:
        fail("BAD_PROFILE", f"unknown bundle profile {profile!r}")
    if profile == "c0.1":
        return _validate_c01_approval(approval, bundle_sha, manifest_sha)

    # Frozen old-C0 validation (unchanged behavior).
    schema_approval = SCHEMA_APPROVAL
    registry_id = REGISTRY_ID
    if not isinstance(approval, dict):
        fail("BAD_APPROVAL", "C0-APPROVAL.json must be an object")
    if approval.get("schema") != schema_approval:
        fail("BAD_APPROVAL", f"approval schema must be {schema_approval!r}")
    for key, expected in (
        ("registry_id", registry_id),
        ("firmware", FIRMWARE),
        ("ua_exact", UA_EXACT),
        ("fw_hex", FW_HEX),
        ("kernel_build", KERNEL_BUILD),
        ("kernel_build_offset", KERNEL_BUILD_OFFSET),
        ("bundle_sha256", bundle_sha),
        ("bundle_manifest_sha256", manifest_sha),
    ):
        if approval.get(key) != expected:
            code = "APPROVAL_BUNDLE_MISMATCH" if key in ("bundle_sha256", "bundle_manifest_sha256") else "APPROVAL_PIN_MISMATCH"
            fail(code, f"approval.{key} is {approval.get(key)!r}, expected {expected!r}")

    pinned = approval.get("pinned")
    if not isinstance(pinned, dict):
        fail("APPROVAL_PIN_MISMATCH", "approval.pinned must be an object")
    for key, expected in PINNED.items():
        if pinned.get(key) != expected:
            fail("APPROVAL_PIN_MISMATCH", f"approval.pinned.{key} is {pinned.get(key)!r}, expected {expected!r}")

    scope = approval.get("scope")
    if scope != APPROVAL_SCOPE:
        fail("APPROVAL_SCOPE_MISMATCH", f"approval.scope must equal {APPROVAL_SCOPE!r}")

    complete_flag = approval.get("approval_complete")
    run_flag = approval.get("run_authorized")
    if not isinstance(complete_flag, bool) or not isinstance(run_flag, bool):
        fail("BAD_APPROVAL", "approval_complete and run_authorized must be booleans")
    status = approval.get("status")
    if complete_flag != run_flag:
        fail("APPROVAL_INCONSISTENT", "approval_complete and run_authorized must agree")
    if complete_flag:
        if status != "APPROVED":
            fail("APPROVAL_INCONSISTENT", "a complete approval must have status APPROVED")
    elif status != "TEMPLATE_NOT_APPROVED":
        fail("APPROVAL_INCONSISTENT", "an incomplete approval must have status TEMPLATE_NOT_APPROVED")

    approval_block = approval.get("approval")
    if not isinstance(approval_block, dict):
        fail("APPROVAL_INCOMPLETE", "approval block is missing")
    missing: list[str] = []

    def placeholder(value: Any) -> bool:
        if value is None:
            return True
        if isinstance(value, str):
            text = value.strip()
            if not text or text.lower() in {"tbd", "todo", "pending", "placeholder", "null", "none", "n/a"}:
                return True
            if re.search(r"<[^>]*>", text):
                return True
        return False

    operator = approval_block.get("operator")
    if placeholder(operator):
        missing.append("approval.operator")
    elif not isinstance(operator, str):
        fail("BAD_APPROVAL", "approval.operator must be a string")

    approved_utc = approval_block.get("approved_utc")
    if placeholder(approved_utc):
        missing.append("approval.approved_utc")
    elif not isinstance(approved_utc, str) or not approved_utc.endswith("Z"):
        fail("BAD_APPROVAL", "approval.approved_utc must be an ISO-8601 UTC string ending in Z")
    else:
        try:
            parsed = datetime.fromisoformat(approved_utc.replace("Z", "+00:00"))
        except ValueError:
            fail("BAD_APPROVAL", "approval.approved_utc is not a valid UTC time")
        if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
            fail("BAD_APPROVAL", "approval.approved_utc must be UTC")

    boot_counter = approval_block.get("boot_counter")
    if boot_counter is None:
        missing.append("approval.boot_counter")
    elif isinstance(boot_counter, bool) or not isinstance(boot_counter, int) or boot_counter < 1:
        fail("BAD_APPROVAL", "approval.boot_counter must be an integer >= 1")

    console_state = approval_block.get("console_state")
    if not isinstance(console_state, dict):
        fail("APPROVAL_INCOMPLETE", "approval.console_state is missing")
    for key in ("fresh_full_power_off_on", "no_game_or_package_open", "not_rest_mode"):
        if console_state.get(key) is True:
            continue
        if console_state.get(key) is None or console_state.get(key) is False:
            missing.append(f"approval.console_state.{key}")
        else:
            fail("BAD_APPROVAL", f"approval.console_state.{key} must be boolean")
    if console_state.get("firmware_observed") == FIRMWARE:
        pass
    elif placeholder(console_state.get("firmware_observed")):
        missing.append("approval.console_state.firmware_observed")
    else:
        fail("APPROVAL_PIN_MISMATCH", "approval.console_state.firmware_observed must be 14.42")
    ua_observed = console_state.get("ua_observed")
    ua_ok = isinstance(ua_observed, str) and UA_TOKEN_RE.search(ua_observed) is not None
    if placeholder(ua_observed):
        missing.append("approval.console_state.ua_observed")
    elif not ua_ok:
        fail("APPROVAL_PIN_MISMATCH", "approval.console_state.ua_observed must contain exact UA token")
    loader_versions = console_state.get("existing_loader_versions")
    if loader_versions is None:
        missing.append("approval.console_state.existing_loader_versions")
    elif not isinstance(loader_versions, str) or not loader_versions.strip():
        fail("BAD_APPROVAL", "existing_loader_versions must be a non-empty string")
    elif re.search(r"<[^>]*>", loader_versions) or loader_versions.strip().lower() in {
        "tbd", "todo", "pending", "placeholder", "null", "n/a",
    }:
        missing.append("approval.console_state.existing_loader_versions")

    if not complete_flag:
        missing.append("approval_complete")
        missing.append("run_authorized")
    elif missing:
        fail("APPROVAL_INCOMPLETE", f"approval claims complete but is missing: {', '.join(missing)}")

    return {
        "approval_template_ok": True,
        "approval_complete": bool(complete_flag and not missing),
        "missing_approval_fields": missing,
    }


def _validate_c01_approval(
    approval: Any,
    bundle_sha: str,
    manifest_sha: str,
) -> dict[str, Any]:
    """Validate C0.1 approval via the single shared contract module."""
    errors = c0_contract.validate_c01_approval_binding(approval, bundle_sha, manifest_sha)
    if errors:
        code, message = errors[0]
        fail(code, message)

    assert isinstance(approval, dict)
    missing = _c01_missing_fields(approval)
    complete = bool(approval.get("approval_complete") and not missing)
    return {
        "approval_template_ok": True,
        "approval_complete": complete,
        "missing_approval_fields": missing,
    }


def validate_c0_row_contract(row: Any) -> bool:
    """Validate an ``rs-c0-row/2`` row through the shared C0.1 contract."""
    errors = c0_contract.validate_c0_row(row)
    errors.extend(c0_contract.validate_c0_row_semantics(row))
    if errors:
        code, message = errors[0]
        fail(code, message)
    return True


def detect_profile(bundle_dir: Path) -> str:
    index_path = bundle_dir / "index.html"
    if not index_path.is_file():
        fail("MISSING_FILE", "bundle lacks index.html")
    text = index_path.read_text(encoding="utf-8")
    match = re.search(r'<meta\s+name="rs-c0-registry"\s+content="([^"]+)"', text)
    if not match:
        fail("REGISTRY_META", "index.html lacks the rs-c0-registry meta tag")
    value = match.group(1)
    if value == REGISTRY_ID:
        return "c0"
    if value == C01_REGISTRY_ID:
        return "c0.1"
    fail("REGISTRY_META", f"unknown bundle registry id {value!r}")
    return "c0"


def detect_profile_for_write(bundle_dir: Path) -> str:
    """Lenient profile choice for manifest writing (audit stays strict)."""
    index_path = bundle_dir / "index.html"
    if index_path.is_file():
        text = index_path.read_text(encoding="utf-8")
        match = re.search(r'<meta\s+name="rs-c0-registry"\s+content="([^"]+)"', text)
        if match:
            if match.group(1) == C01_REGISTRY_ID:
                return "c0.1"
            if match.group(1) == REGISTRY_ID:
                return "c0"
    entry_path = bundle_dir / "entry.js"
    if entry_path.is_file() and "rs-c0-row/2" in entry_path.read_text(encoding="utf-8"):
        return "c0.1"
    return "c0"


def audit_bundle(
    bundle_dir: Path,
    project_root: Path = PROJECT_ROOT,
    profile: str | None = None,
) -> dict[str, Any]:
    if not bundle_dir.is_dir():
        fail("BUNDLE_MISSING", f"bundle directory not found: {bundle_dir}", EXIT_USAGE)
    entries = {path.name for path in bundle_dir.iterdir()}
    if any(path.is_dir() for path in bundle_dir.iterdir()):
        fail("UNEXPECTED_ENTRY", "bundle directory must not contain subdirectories")
    missing = sorted(EXPECTED_BUNDLE_ENTRIES - entries)
    extra = sorted(entries - EXPECTED_BUNDLE_ENTRIES)
    if missing:
        fail("MISSING_FILE", f"bundle lacks files: {missing}")
    if extra:
        fail("UNEXPECTED_FILE", f"bundle has unlisted files: {extra}")
    if profile is None:
        profile = detect_profile(bundle_dir)
    if profile not in PROFILE_SPECS:
        fail("BAD_PROFILE", f"unknown bundle profile {profile!r}")
    is_c01 = profile == "c0.1"
    spec = PROFILE_SPECS[profile]
    schema_bundle = spec["schema_bundle"]
    schema_check = spec["schema_check"]
    registry_id = spec["registry_id"]

    manifest_path = bundle_dir / "bundle-manifest.json"
    manifest = read_json(manifest_path)
    if not isinstance(manifest, dict):
        fail("BUNDLE_MANIFEST", "bundle-manifest.json must be an object")
    if manifest.get("schema") != schema_bundle:
        fail("BUNDLE_MANIFEST", f"manifest schema must be {schema_bundle!r}")
    for key, expected in (
        ("registry_id", registry_id),
        ("firmware", FIRMWARE),
        ("ua_exact", UA_EXACT),
        ("galberik_commit", PINNED["galberik_commit"]),
        ("bundle_hash_method", BUNDLE_HASH_METHOD),
    ):
        if manifest.get(key) != expected:
            fail("BUNDLE_MANIFEST", f"manifest.{key} must be {expected!r}")
    if is_c01 and manifest.get("row_schema") != C01_ROW_SCHEMA:
        fail("BUNDLE_MANIFEST", f"manifest.row_schema must be {C01_ROW_SCHEMA!r}")
    files = manifest.get("files")
    if not isinstance(files, dict) or sorted(files) != BUNDLE_FILES:
        fail("BUNDLE_MANIFEST", f"manifest.files must contain exactly {BUNDLE_FILES}")

    actual_meta: dict[str, dict[str, Any]] = {}
    for rel in BUNDLE_FILES:
        path = bundle_dir / rel
        data = path.read_bytes()
        meta = {"path": rel, "bytes": len(data), "sha256": sha256_bytes(data)}
        actual_meta[rel] = meta
        listed = files.get(rel)
        if not isinstance(listed, dict):
            fail("BUNDLE_MANIFEST", f"manifest entry {rel} must be an object")
        if listed.get("bytes") != meta["bytes"] or listed.get("sha256") != meta["sha256"]:
            fail("FILE_HASH_MISMATCH", f"{rel} does not match bundle-manifest.json")
    computed_bundle_sha = compute_bundle_hash(actual_meta)
    if manifest.get("bundle_sha256") != computed_bundle_sha:
        fail("BUNDLE_HASH_MISMATCH", "manifest.bundle_sha256 does not match the file list")
    if actual_meta["LICENSE"]["sha256"] != PINNED["galberik_license_sha256"]:
        fail("LICENSE_MISMATCH", "LICENSE is not the pinned Galberik MIT-plus-credit text")
    manifest_sha = sha256_file(manifest_path)

    entry_source = (bundle_dir / "entry.js").read_text(encoding="utf-8")
    index_source = (bundle_dir / "index.html").read_text(encoding="utf-8")
    static_errors = static_audit_entry(entry_source, index_source, profile)
    if static_errors:
        detail = "; ".join(f"{code}: {msg}" for code, msg in static_errors[:8])
        fail(static_errors[0][0], detail, details=static_errors)

    approval = read_json(bundle_dir / "C0-APPROVAL.json")
    if is_c01 and isinstance(approval, dict):
        try:
            c0_contract.verify_c01_bundle(approval, bundle_dir)
        except c0_contract.C0ContractError as exc:
            fail(exc.code, exc.message)
    approval_info = validate_approval(approval, computed_bundle_sha, manifest_sha, profile)

    # Verify the dump and calibration files when the pins are used here.
    pinned_dump = project_root / "retail-stack" / "inputs" / "kstuff-dump" / "kernel_data.bin"
    if pinned_dump.is_file() and sha256_file(pinned_dump) != PINNED["dump14.42_sha256"]:
        fail("PIN_MISMATCH", "local 14.42 dump file does not match the pinned hash")
    cal = project_root / "console-data" / "2026-12-25-fwdump-1442" / "kernel-calibration-14.42.json"
    if cal.is_file() and sha256_file(cal) != PINNED["calibration14.42_sha256"]:
        fail("PIN_MISMATCH", "local 14.42 calibration file does not match the pinned hash")

    checks = {name: True for name in spec["checks"]}
    out = {
        "schema": schema_check,
        "ok": True,
        "registry_id": registry_id,
        "firmware": FIRMWARE,
        "bundle_dir": str(bundle_dir),
        "bundle_sha256": computed_bundle_sha,
        "bundle_manifest_sha256": manifest_sha,
        "files": actual_meta,
        "static_checks": checks,
        "approval_template_ok": approval_info["approval_template_ok"],
        "approval_complete": approval_info["approval_complete"],
        "missing_approval_fields": approval_info["missing_approval_fields"],
        "run_ready": bool(approval_info["approval_complete"]),
        "console_run_authorized": bool(approval_info["approval_complete"]),
    }
    if is_c01:
        out["row_schema"] = C01_ROW_SCHEMA
    return out


def write_manifest(bundle_dir: Path) -> dict[str, Any]:
    if not bundle_dir.is_dir():
        fail("BUNDLE_MISSING", f"bundle directory not found: {bundle_dir}", EXIT_USAGE)
    profile = detect_profile_for_write(bundle_dir)
    spec = PROFILE_SPECS[profile]
    is_c01 = profile == "c0.1"
    files_meta: dict[str, dict[str, Any]] = {}
    for rel in BUNDLE_FILES:
        path = bundle_dir / rel
        if not path.is_file():
            fail("MISSING_FILE", f"bundle file not found: {rel}")
        data = path.read_bytes()
        files_meta[rel] = {"bytes": len(data), "sha256": sha256_bytes(data)}
    bundle_sha = compute_bundle_hash(files_meta)
    manifest = {
        "schema": spec["schema_bundle"],
        "registry_id": spec["registry_id"],
        "firmware": FIRMWARE,
        "ua_exact": UA_EXACT,
        "galberik_commit": PINNED["galberik_commit"],
        "bundle_hash_method": BUNDLE_HASH_METHOD,
        "files": files_meta,
        "bundle_sha256": bundle_sha,
    }
    if is_c01:
        manifest["row_schema"] = spec["row_schema"]
    manifest_path = bundle_dir / "bundle-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {
        "schema": spec["schema_check"],
        "ok": True,
        "written": str(manifest_path),
        "bundle_sha256": bundle_sha,
        "bundle_manifest_sha256": sha256_file(manifest_path),
        "files": files_meta,
    }


def write_approval_template(bundle_dir: Path) -> dict[str, Any]:
    """Write an unfilled approval template bound to the current manifest."""
    if not bundle_dir.is_dir():
        fail("BUNDLE_MISSING", f"bundle directory not found: {bundle_dir}", EXIT_USAGE)
    profile = detect_profile(bundle_dir)
    spec = PROFILE_SPECS[profile]
    is_c01 = profile == "c0.1"
    manifest_path = bundle_dir / "bundle-manifest.json"
    manifest = read_json(manifest_path)
    if not isinstance(manifest, dict):
        fail("BUNDLE_MANIFEST", "bundle-manifest.json must be an object")
    approval = {
        "schema": spec["schema_approval"],
        "registry_id": spec["registry_id"],
        "firmware": FIRMWARE,
        "ua_exact": UA_EXACT,
        "fw_hex": FW_HEX,
        "kernel_build": KERNEL_BUILD,
        "kernel_build_offset": KERNEL_BUILD_OFFSET,
        "bundle_sha256": manifest.get("bundle_sha256"),
        "bundle_manifest_sha256": sha256_file(manifest_path),
        "status": "TEMPLATE_NOT_APPROVED",
        "approval_complete": False,
        "run_authorized": False,
        "scope": dict(APPROVAL_SCOPE),
        "pinned": dict(PINNED),
        "approval": {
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
        },
    }
    if is_c01:
        approval["row_schema"] = spec["row_schema"]
        approval["preregistered"] = {
            "post_return_delay_ms": C01_POST_RETURN_DELAY_MS,
            "alloc_probe_bytes": C01_POST_RETURN_ALLOC_BYTES,
            "u_r2_readback_only": True,
            "u_r2_expectation": None,
        }
        approval["template_note"] = (
            "Do not run on a console. Fill approval.operator, approved_utc, "
            "boot_counter, console_state and preregistered.u_r2_expectation from "
            "the observed 14.42 console, then set status to APPROVED and both "
            "approval_complete and run_authorized to true. Regenerate "
            "bundle-manifest.json and this file if any bundle file changes."
        )
    else:
        approval["template_note"] = (
            "Do not run on a console. Fill approval.operator, approved_utc, "
            "boot_counter, and console_state from the observed 14.42 console, "
            "then set status to APPROVED and both approval_complete and "
            "run_authorized to true. Regenerate bundle-manifest.json and this "
            "file if any bundle file changes."
        )
    approval_path = bundle_dir / "C0-APPROVAL.json"
    approval_path.write_text(json.dumps(approval, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {
        "schema": spec["schema_check"],
        "ok": True,
        "written": str(approval_path),
        "approval_sha256": sha256_file(approval_path),
        "status": "TEMPLATE_NOT_APPROVED",
        "approval_complete": False,
        "run_authorized": False,
    }
