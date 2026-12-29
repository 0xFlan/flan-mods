#!/usr/bin/env python3.11
"""Shared C0.1 contract for the bundle checker and the stage-evidence converter.

This module is the single definition of the C0.1 approval/row/bundle schema
rules.  It never touches a console and uses only local files.  Both
``c0_bundle_check.py`` (bundle/approval checking) and
``rs_evidence_c01.py`` (conversion to ``rs-stage-approval/1`` and
``rs-stage-run/1``) import these constants and validators so the two tools
cannot drift apart.

Public API
----------
Constants
    ``C01_REGISTRY_ID``, ``C0_APPROVAL_SCHEMA``, ``C0_BUNDLE_SCHEMA``,
    ``C0_CHECK_SCHEMA``, ``C0_ROW_SCHEMA``, ``C0_BUNDLE_FILES``, ``C0_SCOPE``,
    ``C0_POST_RETURN_DELAY_MS``, ``C0_POST_RETURN_ALLOC_BYTES``,
    ``C0_FIRMWARE``, ``C0_UA_EXACT``, ``C0_FW_HEX``, ``C0_KERNEL_BUILD``,
    ``C0_KERNEL_BUILD_OFFSET``, ``C01_APPROVAL_BLOCK_KEYS``,
    ``C01_CONSOLE_STATE_KEYS``, ``C01_ROW_FLAG_KEYS``, ``C01_ROW_HEALTH_KEYS``,
    ``C01_CRITERIA``, ``C01_NA_BOOT_ID``, ``C01_NA_NONCE``, ``C01_PINNED``.
Exception
    ``C0ContractError(code, message)``.
Pure validators (return a list of ``(code, message)``; empty means valid)
    ``validate_c01_approval_structure(data) -> list[tuple[str, str]]``
        All C0-APPROVAL structure, pin, flag, status, console-state and
        preregistered checks, except the full pinned table and comparing
        bundle hashes to files.
    ``validate_c01_approval_binding(approval, bundle_sha, manifest_sha)``
        Structure checks plus the full pinned table and recorded
        bundle/manifest hashes, matching the values computed from the bundle.
    ``validate_c0_row(row, has_exact_ua=None) -> list[tuple[str, str]]``
        Row schema, registry, firmware, UA gate, UTC time, terminal code and
        timings checks.
    ``validate_c0_row_semantics(row) -> list[tuple[str, str]]``
        Required row flags, ``u_r2_readback_only``, notification rule and
        optional health booleans.
Helpers
    ``is_c0_placeholder(value) -> bool``
    ``c0_flag(value, path) -> bool`` (raises ``C0ContractError`` on bad input)
    ``verify_c01_bundle_files(bundle_dir) -> tuple[str, str, dict]``
        Returns ``(manifest_sha256, bundle_sha256, manifest)`` and raises
        ``C0ContractError`` for missing files, bad schema or hash mismatch.
    ``verify_c01_bundle(approval, bundle_dir) -> dict[str, str]``
        Verifies the bundle files and that the approval's bundle/manifest
        hashes match; raises ``C0ContractError`` on mismatch.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

_TOOLS_DIR = Path(__file__).resolve().parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

from rs_ua import UA_EXACT as C0_UA_EXACT  # noqa: E402
from rs_ua import has_exact_ua as _shared_has_exact_ua  # noqa: E402

C01_REGISTRY_ID = "14.42-c0.1-entry-only-r231233"
C0_APPROVAL_SCHEMA = "rs-c0.1-approval/1"
C0_BUNDLE_SCHEMA = "rs-c0.1-bundle/1"
C0_CHECK_SCHEMA = "rs-c0.1-check/1"
C0_ROW_SCHEMA = "rs-c0-row/2"
C0_BUNDLE_FILES = ("LICENSE", "entry.js", "index.html")
C0_SCOPE = {"arw": False, "entry_only": True, "kernel": False, "loader": False, "r3": False}
C0_POST_RETURN_DELAY_MS = 50
C0_POST_RETURN_ALLOC_BYTES = 4096
C0_FIRMWARE = "14.42"
C0_FW_HEX = "0x14420001"
C0_KERNEL_BUILD = "r231233/releases/14.42 Dec 10 2026 11:49:12"
C0_KERNEL_BUILD_OFFSET = "0xdd4380"

# Explicit non-applicable identifiers for gate C0.1 (entry-only, no chain nonce
# and no chain boot id).  Never synthesize observed-looking values.
C01_NA_BOOT_ID = "n/a-c0.1-boot-id-not-applicable"
C01_NA_NONCE = "n/a-c0.1-nonce-not-applicable"

C01_APPROVAL_BLOCK_KEYS = ("operator", "approved_utc", "boot_counter", "console_state")
C01_CONSOLE_STATE_KEYS = (
    "existing_loader_versions",
    "firmware_observed",
    "fresh_full_power_off_on",
    "no_game_or_package_open",
    "not_rest_mode",
    "ua_observed",
)
C01_ROW_FLAG_KEYS = (
    "gate_ok",
    "leak_ok",
    "oob_ok",
    "module_base_16k_aligned",
    "vtable_low12_ok",
    "final_ok",
    "winner_retained",
    "post_return_task",
    "clean_return",
    "health_ok",
    "u_r2_read_ok",
    "entry_ok",
)
C01_ROW_HEALTH_KEYS = ("panic", "reboot", "storage_repair", "black_screen", "hang")
C01_CRITERIA = {
    "pass": [
        "static bundle check passes and the approval template is operator-filled",
        "exact PlayStation 5/14.42 UA token and registry meta observed",
        "terminal_code is RS-C0-OK with entry_ok=1",
        "post_return_task=1 after timed task, clean_return=1, health_ok=1",
        "u_r2_readback_only=true with u_r2_hex read from the retained winner in the later task",
    ],
    "stop": [
        "stop on any UA or registry mismatch, extra write, native call, crash, reboot, hang, or health change",
        "stop on silent return, premature clean_return, dropped winner, missing later task, missing readback, or missing timings",
    ],
    "repeat": [
        "one tap only; no same-boot retry; any retry or code change needs a fresh boot, manifest, and approval",
    ],
}
# Full C0.1 tool pin table.  This is the single source for both the bundle
# checker and the evidence converter; old C0 imports the same table as PINNED.
C01_PINNED: dict[str, Any] = {
    "galberik_commit": "094e2620b6a391f2913b04ed925384de585657e6",
    "galberik_repo": "https://github.com/Andrew-dll/galberik-userland-2.0",
    "galberik_license_sha256": "97376fa2870b8f831eeda767f10cd1e2461ffcc96dd48c6332e5f53253dc2d82",
    "galberik_profiles_sha256": "97a8244d757220ebe89a63503a79ada4beea17199fb03a27c9d891a7633b60d4",
    "galberik_heap_sha256": "6bfb0320b82650bb1987db7ad5022c41e4ea436baa43b3c588de27c5a9552198",
    "galberik_rop_sha256": "a31f7a03d6c51c1beaded4d059f2dcd8101fe2518eb3f1268fec1950da123883",
    "galberik_fake_sha256": "8ba53921a0da2df00e5da249c481296c45586443150a187f31c183adc0fbb9f2",
    "galberik_exploit_sha256": "094bf3c7dd6dec53857ec6f253e2d233389b5c27085ec031aacd84f28145e1db",
    "galberik_calibrate_sha256": "1e5121d0e73150261e38020deaaeaf01021be99d4e7b98fd606da51d56b0f32a",
    "galberik_misc_sha256": "fc9fce782d81b53fcfab528b46e0bc1a642a2daf5ef7decae57ec1a9bf5485dc",
    "galberik_notify_sha256": "e22b6e59494146195be75c66694973795346db075c2c61ef0df653103ca135cd",
    "galberik_main_sha256": "04734cb6c144b0db15304328d858e37f37e23f43d0848e3cc009c67b237e0a60",
    "dump14.42_sha256": "46e735c5d3deb6a9693f451f8d2c549f1dd661aa4eb52683b93d17e6d1077c51",
    "dump14.42_bytes": 51920896,
    "dump14.40_stale_sha256": "18d1d823863b66d86ed6303cf5b2785cdce1cafc75ca4dd13db20ab1515cd83a",
    "calibration14.42_sha256": "426528ffa8155ba92f55727b51cf28ddb50268997386c291a39ebcf97da6fc83",
    "t2_reference_elf_sha256": "3a810d65aafe95d4a569a87009909ba46b016f9759673da0d7efc1c08ec3e0bb",
}

C01_APPROVAL_TOP_KEYS = frozenset(
    {
        "approval",
        "approval_complete",
        "bundle_manifest_sha256",
        "bundle_sha256",
        "firmware",
        "fw_hex",
        "kernel_build",
        "kernel_build_offset",
        "pinned",
        "preregistered",
        "registry_id",
        "row_schema",
        "run_authorized",
        "schema",
        "scope",
        "status",
        "template_note",
        "ua_exact",
    }
)

PLACEHOLDER_WORDS = {"tbd", "todo", "pending", "placeholder", "null", "none", "n/a", "expected:null"}
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")


class C0ContractError(Exception):
    """Raised by the shared C0.1 contract helpers on invalid evidence."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_c0_placeholder(value: Any) -> bool:
    """True for null, empty, placeholder words or angle-bracket templates."""
    if value is None:
        return True
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text:
        return True
    lowered = text.lower()
    if lowered in PLACEHOLDER_WORDS:
        return True
    if re.search(r"<[^>]*>", text):
        return True
    if re.search(r"expected\s*:\s*null", lowered):
        return True
    return False


def _require_sha_text(value: Any, path: str, errors: list[tuple[str, str]], code: str = "BAD_APPROVAL") -> None:
    if not isinstance(value, str) or SHA_RE.fullmatch(value) is None:
        errors.append((code, f"{path} must be 64 lowercase hex"))


def _parse_utc_text(value: Any) -> bool:
    if not isinstance(value, str) or UTC_RE.fullmatch(value) is None:
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def validate_c01_approval_structure(data: Any) -> list[tuple[str, str]]:
    """Validate C0.1 C0-APPROVAL.json structure and pins (not bundle hashes).

    Returns a list of ``(code, message)`` errors; an empty list means valid.
    Bundle-file hash comparison is separate (``verify_c01_bundle``); the
    approval's recorded bundle hashes themselves must be 64 lowercase hex.
    """
    errors: list[tuple[str, str]] = []

    def add(code: str, message: str) -> None:
        errors.append((code, message))

    if not isinstance(data, dict):
        add("BAD_APPROVAL", "C0-APPROVAL.json must be an object")
        return errors
    if data.get("schema") != C0_APPROVAL_SCHEMA:
        add("BAD_APPROVAL", f"approval schema must be {C0_APPROVAL_SCHEMA!r}")
    for key, expected in (
        ("registry_id", C01_REGISTRY_ID),
        ("row_schema", C0_ROW_SCHEMA),
        ("firmware", C0_FIRMWARE),
        ("ua_exact", C0_UA_EXACT),
        ("fw_hex", C0_FW_HEX),
        ("kernel_build", C0_KERNEL_BUILD),
        ("kernel_build_offset", C0_KERNEL_BUILD_OFFSET),
    ):
        if data.get(key) != expected:
            add("APPROVAL_PIN_MISMATCH", f"approval.{key} is {data.get(key)!r}, expected {expected!r}")
    _require_sha_text(data.get("bundle_sha256"), "approval.bundle_sha256", errors)
    _require_sha_text(data.get("bundle_manifest_sha256"), "approval.bundle_manifest_sha256", errors)

    if data.get("scope") != C0_SCOPE:
        add("APPROVAL_SCOPE_MISMATCH", f"approval.scope must equal {C0_SCOPE!r}")

    pinned = data.get("pinned")
    if not isinstance(pinned, dict) or not pinned:
        add("BAD_APPROVAL", "C0 approval.pinned must be a non-empty object")
    else:
        _check_no_placeholders(pinned, "approval.pinned", errors)
        commit = pinned.get("galberik_commit")
        if not isinstance(commit, str) or is_c0_placeholder(commit):
            add("BAD_APPROVAL", "approval.pinned.galberik_commit must be a non-empty, non-placeholder string")

    complete_flag = data.get("approval_complete")
    run_flag = data.get("run_authorized")
    if not isinstance(complete_flag, bool) or not isinstance(run_flag, bool):
        add("BAD_APPROVAL", "C0 approval flags must be booleans")
        complete_flag = bool(complete_flag)
        run_flag = bool(run_flag)
    elif complete_flag != run_flag:
        add("APPROVAL_INCONSISTENT", "approval_complete and run_authorized must agree")
    status = data.get("status")
    if status not in {"TEMPLATE_NOT_APPROVED", "APPROVED"}:
        add("BAD_APPROVAL", "C0 approval.status must be TEMPLATE_NOT_APPROVED or APPROVED")
    elif complete_flag and status != "APPROVED":
        add("APPROVAL_INCONSISTENT", "complete C0 approval must have status APPROVED")
    elif not complete_flag and status != "TEMPLATE_NOT_APPROVED":
        add("APPROVAL_INCONSISTENT", "incomplete C0 approval must have status TEMPLATE_NOT_APPROVED")

    block = data.get("approval")
    if not isinstance(block, dict):
        add("APPROVAL_INCOMPLETE", "approval block is missing")
        block = {}
    console_state = block.get("console_state")
    if not isinstance(console_state, dict):
        add("APPROVAL_INCOMPLETE", "approval.console_state is missing")
        console_state = {}
    prereg = data.get("preregistered")
    if not isinstance(prereg, dict):
        add("APPROVAL_INCOMPLETE", "approval.preregistered is missing")
        prereg = {}

    if prereg:
        if prereg.get("post_return_delay_ms") != C0_POST_RETURN_DELAY_MS:
            add(
                "APPROVAL_PIN_MISMATCH",
                f"approval.preregistered.post_return_delay_ms must be {C0_POST_RETURN_DELAY_MS}",
            )
        if prereg.get("alloc_probe_bytes") != C0_POST_RETURN_ALLOC_BYTES:
            add(
                "APPROVAL_PIN_MISMATCH",
                f"approval.preregistered.alloc_probe_bytes must be {C0_POST_RETURN_ALLOC_BYTES}",
            )
        if prereg.get("u_r2_readback_only") is not True:
            add("APPROVAL_PIN_MISMATCH", "approval.preregistered.u_r2_readback_only must be true")

    missing: list[str] = []
    operator = block.get("operator")
    if is_c0_placeholder(operator):
        missing.append("approval.operator")
    elif not isinstance(operator, str):
        add("BAD_APPROVAL", "approval.operator must be a string")

    approved_utc = block.get("approved_utc")
    if is_c0_placeholder(approved_utc):
        missing.append("approval.approved_utc")
    elif not _parse_utc_text(approved_utc):
        add("BAD_APPROVAL", "approval.approved_utc must be an ISO-8601 UTC string ending in Z")

    boot_counter = block.get("boot_counter")
    if boot_counter is None:
        missing.append("approval.boot_counter")
    elif isinstance(boot_counter, bool) or not isinstance(boot_counter, int) or boot_counter < 1:
        add("BAD_APPROVAL", "approval.boot_counter must be an integer >= 1")

    for key in C01_CONSOLE_STATE_KEYS:
        value = console_state.get(key)
        if key in ("fresh_full_power_off_on", "no_game_or_package_open", "not_rest_mode"):
            if value is True:
                continue
            if value is None or value is False:
                missing.append(f"approval.console_state.{key}")
            else:
                add("BAD_APPROVAL", f"approval.console_state.{key} must be boolean")
        elif key == "firmware_observed":
            if value == C0_FIRMWARE:
                continue
            if is_c0_placeholder(value):
                missing.append("approval.console_state.firmware_observed")
            else:
                add("APPROVAL_PIN_MISMATCH", "approval.console_state.firmware_observed must be 14.42")
        elif key == "ua_observed":
            if is_c0_placeholder(value):
                missing.append("approval.console_state.ua_observed")
            elif not _shared_has_exact_ua(value):
                add("APPROVAL_PIN_MISMATCH", "approval.console_state.ua_observed must contain exact UA token")
        elif key == "existing_loader_versions":
            if is_c0_placeholder(value):
                missing.append("approval.console_state.existing_loader_versions")
            elif not isinstance(value, str):
                add("BAD_APPROVAL", "existing_loader_versions must be a non-empty string")

    if prereg:
        u_r2_expectation = prereg.get("u_r2_expectation")
        if is_c0_placeholder(u_r2_expectation):
            missing.append("preregistered.u_r2_expectation")
        elif not isinstance(u_r2_expectation, str):
            add("BAD_APPROVAL", "approval.preregistered.u_r2_expectation must be a string")

    if complete_flag and missing:
        add("APPROVAL_INCOMPLETE", "approval claims complete but is missing: " + ", ".join(missing))
    return errors


def validate_c01_approval_binding(
    approval: Any,
    bundle_sha: str,
    manifest_sha: str,
) -> list[tuple[str, str]]:
    """Validate C0.1 approval structure, full pinned table, and bundle hashes.

    Returns a list of ``(code, message)`` errors; an empty list means valid.
    Bundle files are verified separately by ``verify_c01_bundle``.
    """
    errors = validate_c01_approval_structure(approval)
    if errors:
        return errors
    assert isinstance(approval, dict)
    pinned = approval.get("pinned")
    if not isinstance(pinned, dict):
        errors.append(("APPROVAL_PIN_MISMATCH", "approval.pinned must be an object"))
    else:
        for key, expected in C01_PINNED.items():
            if pinned.get(key) != expected:
                errors.append(
                    (
                        "APPROVAL_PIN_MISMATCH",
                        f"approval.pinned.{key} is {pinned.get(key)!r}, expected {expected!r}",
                    )
                )
    if approval.get("bundle_sha256") != bundle_sha:
        errors.append(
            (
                "APPROVAL_BUNDLE_MISMATCH",
                f"approval.bundle_sha256 is {approval.get('bundle_sha256')!r}, expected {bundle_sha!r}",
            )
        )
    if approval.get("bundle_manifest_sha256") != manifest_sha:
        errors.append(
            (
                "APPROVAL_BUNDLE_MISMATCH",
                "approval.bundle_manifest_sha256 is "
                f"{approval.get('bundle_manifest_sha256')!r}, expected {manifest_sha!r}",
            )
        )
    return errors


def c01_approval_missing_fields(data: Any) -> list[str]:
    """Return the operator fields still missing from a C0.1 approval.

    This is the single owner of missing-field extraction for both the bundle
    checker and the evidence converter.  It mirrors the completeness rules in
    ``validate_c01_approval_structure`` and returns dot-qualified field names.
    """
    if not isinstance(data, dict):
        return ["approval"]
    missing: list[str] = []
    block = data.get("approval")
    block = block if isinstance(block, dict) else {}
    console_state = block.get("console_state")
    console_state = console_state if isinstance(console_state, dict) else {}
    prereg = data.get("preregistered")
    prereg = prereg if isinstance(prereg, dict) else {}

    for key, path in (
        ("operator", "approval.operator"),
        ("approved_utc", "approval.approved_utc"),
        ("boot_counter", "approval.boot_counter"),
    ):
        value = block.get(key)
        if (key == "boot_counter" and value is None) or (
            key != "boot_counter" and is_c0_placeholder(value)
        ):
            missing.append(path)
    for key in ("fresh_full_power_off_on", "no_game_or_package_open", "not_rest_mode"):
        value = console_state.get(key)
        if value is not True and (value is None or value is False):
            missing.append(f"approval.console_state.{key}")
    for key in ("firmware_observed", "ua_observed", "existing_loader_versions"):
        if is_c0_placeholder(console_state.get(key)):
            missing.append(f"approval.console_state.{key}")
    if is_c0_placeholder(prereg.get("u_r2_expectation")):
        missing.append("preregistered.u_r2_expectation")
    if not data.get("approval_complete"):
        missing.extend(["approval_complete", "run_authorized"])
    return missing


def _check_no_placeholders(value: Any, path: str, errors: list[tuple[str, str]]) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if key in {"ready", "calibrated", "verified", "gates", "ready_layers"}:
                errors.append(("BAD_APPROVAL", f"{path}.{key} is a hand-set flag"))
            _check_no_placeholders(item, f"{path}.{key}", errors)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _check_no_placeholders(item, f"{path}[{index}]", errors)
    elif is_c0_placeholder(value):
        errors.append(("BAD_APPROVAL", f"{path} is a placeholder: {value!r}"))


def validate_c0_row(
    row: Any,
    has_exact_ua: Callable[[Any], bool] | None = None,
) -> list[tuple[str, str]]:
    """Validate an ``rs-c0-row/2`` row's schema, UA gate and timings."""
    ua_check = has_exact_ua or _shared_has_exact_ua
    errors: list[tuple[str, str]] = []

    def add(message: str, code: str = "BAD_C0_ROW") -> None:
        errors.append((code, message))

    if not isinstance(row, dict):
        add("C0 row must be a JSON object")
        return errors
    if row.get("schema") != C0_ROW_SCHEMA:
        add(f"row.schema must be {C0_ROW_SCHEMA!r}")
    if row.get("registry_id") != C01_REGISTRY_ID:
        add(f"row.registry_id must be {C01_REGISTRY_ID!r}")
    if row.get("firmware") != C0_FIRMWARE:
        add("row.firmware must be 14.42")
    ua_exact = row.get("ua_exact")
    if ua_exact not in (0, 1) or isinstance(ua_exact, bool):
        add("row.ua_exact must be 0 or 1")
    if ua_exact == 1 and not ua_check(row.get("ua")):
        add("row.ua_exact is 1 but row.ua lacks the exact 14.42 token")
    if not _parse_utc_text(row.get("row_utc")):
        add("row.row_utc must be an ISO-8601 UTC timestamp ending in Z")
    terminal = row.get("terminal_code")
    if not isinstance(terminal, str) or is_c0_placeholder(terminal):
        add("row.terminal_code must be a non-empty string")
    timings = row.get("timings")
    if not isinstance(timings, dict):
        add("row.timings must be an object")
    else:
        for key, value in timings.items():
            if not isinstance(key, str) or not key:
                add("row.timings keys must be non-empty strings")
                continue
            if value is None:
                continue
            if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
                add(f"row.timings.{key} must be a non-negative number or null")
    return errors


def validate_c0_row_semantics(row: dict[str, Any]) -> list[tuple[str, str]]:
    """Validate required row flags, notification rule and optional health."""
    errors: list[tuple[str, str]] = []

    def add(message: str) -> None:
        errors.append(("BAD_C0_ROW", message))

    if not isinstance(row, dict):
        add("C0 row must be a JSON object")
        return errors
    for key in C01_ROW_FLAG_KEYS:
        value = row.get(key)
        if isinstance(value, bool):
            continue
        if isinstance(value, int) and value in (0, 1):
            continue
        add(f"row.{key} must be a boolean or 0/1")
    if row.get("u_r2_readback_only") is not True:
        add("row.u_r2_readback_only must be true")
    if row.get("notification_counts_as_success") is not False:
        add("row.notification_counts_as_success must be false")
    for key in C01_ROW_HEALTH_KEYS:
        if key in row and not isinstance(row[key], bool):
            add(f"row.{key} must be a boolean when present")
    return errors


def c0_flag(value: Any, path: str) -> bool:
    """Return a 0/1 or boolean row flag; raise ``C0ContractError`` if bad."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    raise C0ContractError("BAD_C0_ROW", f"{path} must be a boolean or 0/1")


def verify_c01_bundle_files(bundle_dir: Path) -> tuple[str, str, dict[str, Any]]:
    """Verify the C0.1 bundle files and return (manifest_sha, bundle_sha, manifest)."""
    bundle_dir = Path(bundle_dir)
    manifest_path = bundle_dir / "bundle-manifest.json"
    if not manifest_path.is_file():
        raise C0ContractError("BUNDLE_MISSING", f"C0.1 bundle manifest not found: {manifest_path}")
    try:
        manifest_bytes = manifest_path.read_bytes()
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except OSError as exc:
        raise C0ContractError("BUNDLE_MISSING", f"cannot read {manifest_path}: {exc}") from exc
    except (UnicodeDecodeError, ValueError) as exc:
        raise C0ContractError("BAD_BUNDLE", f"invalid bundle manifest JSON in {manifest_path}: {exc}") from exc
    if not isinstance(manifest, dict) or manifest.get("schema") != C0_BUNDLE_SCHEMA:
        raise C0ContractError("BAD_BUNDLE", f"bundle manifest schema must be {C0_BUNDLE_SCHEMA!r}")
    if manifest.get("registry_id") != C01_REGISTRY_ID:
        raise C0ContractError("BAD_BUNDLE", f"bundle manifest registry_id must be {C01_REGISTRY_ID!r}")
    if manifest.get("row_schema") != C0_ROW_SCHEMA:
        raise C0ContractError("BAD_BUNDLE", f"bundle manifest row_schema must be {C0_ROW_SCHEMA!r}")
    files = manifest.get("files")
    if not isinstance(files, dict) or sorted(files) != sorted(C0_BUNDLE_FILES):
        raise C0ContractError("BAD_BUNDLE", f"bundle manifest files must be exactly {sorted(C0_BUNDLE_FILES)}")
    lines: list[str] = []
    for rel in sorted(files):
        entry = files[rel]
        if not isinstance(entry, dict):
            raise C0ContractError("BAD_BUNDLE", f"bundle manifest entry {rel} must be an object")
        expected_sha = entry.get("sha256")
        if not isinstance(expected_sha, str) or SHA_RE.fullmatch(expected_sha) is None:
            raise C0ContractError("BAD_BUNDLE", f"manifest.files.{rel}.sha256 must be 64 lowercase hex")
        expected_bytes = entry.get("bytes")
        if isinstance(expected_bytes, bool) or not isinstance(expected_bytes, int) or expected_bytes < 0:
            raise C0ContractError("BAD_BUNDLE", f"manifest.files.{rel}.bytes must be a non-negative integer")
        file_path = bundle_dir / rel
        if not file_path.is_file():
            raise C0ContractError("BUNDLE_MISSING", f"C0.1 bundle file not found: {file_path}")
        data = file_path.read_bytes()
        if len(data) != expected_bytes:
            raise C0ContractError("FILE_HASH_MISMATCH", f"{rel} is {len(data)} bytes, manifest says {expected_bytes}")
        if _sha256_bytes(data) != expected_sha:
            raise C0ContractError("FILE_HASH_MISMATCH", f"{rel} SHA-256 does not match the manifest")
        lines.append(f"{expected_sha}  {rel}\n")
    bundle_sha = _sha256_bytes("".join(lines).encode("utf-8"))
    if manifest.get("bundle_sha256") != bundle_sha:
        raise C0ContractError("BAD_BUNDLE", "bundle manifest bundle_sha256 does not match the bundle files")
    return _sha256_bytes(manifest_bytes), bundle_sha, manifest


def verify_c01_bundle(approval: dict[str, Any], bundle_dir: Path) -> dict[str, str]:
    """Verify C0.1 bundle files and that *approval* records their hashes."""
    manifest_sha, bundle_sha, _ = verify_c01_bundle_files(bundle_dir)
    hashes = approval.get("hashes") if isinstance(approval, dict) else None
    if isinstance(hashes, dict):
        claimed_bundle = hashes.get("bundle")
        claimed_manifest = hashes.get("manifest")
    else:
        claimed_bundle = approval.get("bundle_sha256") if isinstance(approval, dict) else None
        claimed_manifest = approval.get("bundle_manifest_sha256") if isinstance(approval, dict) else None
    if claimed_bundle != bundle_sha:
        raise C0ContractError("APPROVAL_BUNDLE_MISMATCH", "approval bundle hash does not match the C0.1 bundle files")
    if claimed_manifest != manifest_sha:
        raise C0ContractError(
            "APPROVAL_BUNDLE_MISMATCH",
            "approval manifest hash does not match bundle-manifest.json",
        )
    return {"bundle_sha256": bundle_sha, "bundle_manifest_sha256": manifest_sha}
