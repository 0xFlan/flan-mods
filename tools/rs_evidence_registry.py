#!/usr/bin/env python3.11
"""Shared constants, registry loading, and primitive checks for stage evidence.

The machine-readable gate registry in ``retail-stack/schemas/rs-gate-registry.json``
is the single source of gate ids, lanes, prerequisites, scopes, hash keys,
``requires_offsets`` and required ``stage_extras``.  This module loads it and
provides the common validation helpers used by the records, K5 and C0.1
modules plus the shared exact-UA rule from ``rs_ua.py``.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

EXIT_OK, EXIT_USAGE, EXIT_REJECT = 0, 2, 3

SCHEMA_APPROVAL = "rs-stage-approval/1"
SCHEMA_RUN = "rs-stage-run/1"
SCHEMA_SUMMARY = "rs-stage-summary/1"
SCHEMA_APPROVAL_CHECK = "rs-stage-approval-check/1"
SCHEMA_APPEND = "rs-stage-append/1"
SCHEMA_K5_VERIFY = "rs-k5-verify/1"
SCHEMA_K5_LOG = "rs-k5-log/1"
SCHEMA_K5_RESULT = "rs-k5-result/1"

REGISTRY_ID = "14.42-r231233"
FIRMWARE = "14.42"

_TOOLS_DIR = Path(__file__).resolve().parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

from rs_c0_contract import (  # noqa: E402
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
)
from rs_ua import UA_EXACT, UA_RE, has_exact_ua  # noqa: E402

KERNEL_BUILD = "r231233/releases/14.42 Dec 10 2026 11:49:12"
KERNEL_BUILD_OFFSET = "0xdd4380"
DUMP_14_42_SHA256 = "46e735c5d3deb6a9693f451f8d2c549f1dd661aa4eb52683b93d17e6d1077c51"

LANES = ("entry-bridge", "kernel-loader", "delivery", "restmode")
SCOPE_KEYS = ("arw", "r3", "gpu", "kernel", "loader", "restmode")
HAND_SET_KEYS = {"ready", "calibrated", "verified", "gates", "ready_layers"}
PLACEHOLDER_WORDS = {"tbd", "todo", "pending", "placeholder", "null", "none", "n/a", "expected:null"}
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
HEX_RE = re.compile(r"^0x[0-9a-fA-F]+$")
HEX_BODY_RE = re.compile(r"^(?:0[xX])?[0-9a-fA-F]+$")
UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
TOKEN_RE = re.compile(r"^[0-9a-f]{32}$")

REGISTRY_PATH = Path(__file__).resolve().parents[1] / "schemas" / "rs-gate-registry.json"
SCHEMA_GATE_REGISTRY = "rs-gate-registry/1"


class StageEvidenceError(Exception):
    def __init__(self, code: str, message: str, exit_code: int = EXIT_REJECT):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.exit_code = exit_code


def fail(code: str, message: str, exit_code: int = EXIT_REJECT):
    raise StageEvidenceError(code, message, exit_code)


def _load_gate_registry(path: Path = REGISTRY_PATH) -> dict[str, dict[str, Any]]:
    """Load the single machine-readable gate registry; fail closed on damage."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise RuntimeError(f"cannot read gate registry {path}: {exc}") from exc
    except ValueError as exc:
        raise RuntimeError(f"invalid gate registry JSON in {path}: {exc}") from exc
    if not isinstance(raw, dict) or raw.get("schema") != SCHEMA_GATE_REGISTRY:
        raise RuntimeError(f"gate registry schema must be {SCHEMA_GATE_REGISTRY!r}")
    if raw.get("registry_id") != REGISTRY_ID:
        raise RuntimeError(f"gate registry registry_id must be {REGISTRY_ID!r}")
    entries = raw.get("gates")
    if not isinstance(entries, dict) or not entries:
        raise RuntimeError("gate registry gates must be a non-empty object")
    out: dict[str, dict[str, Any]] = {}
    for gate, entry in entries.items():
        if not isinstance(gate, str) or not gate or not isinstance(entry, dict):
            raise RuntimeError(f"invalid gate registry entry {gate!r}")
        lane = entry.get("lane")
        if lane not in LANES:
            raise RuntimeError(f"gate {gate}: invalid lane {lane!r}")
        prereqs = entry.get("prerequisites")
        scope = entry.get("scope")
        hashes = entry.get("hash_keys")
        if not isinstance(prereqs, list) or any(not isinstance(p, str) for p in prereqs):
            raise RuntimeError(f"gate {gate}: prerequisites must be a string list")
        if not isinstance(scope, dict) or any(k not in SCOPE_KEYS or v is not True for k, v in scope.items()):
            raise RuntimeError(f"gate {gate}: invalid scope")
        if not isinstance(hashes, list) or not hashes or any(h not in {"bundle", "manifest", "elf", "page"} for h in hashes):
            raise RuntimeError(f"gate {gate}: invalid hash_keys")
        extras = entry.get("stage_extras_required", [])
        if not isinstance(extras, list) or any(not isinstance(x, str) or not x for x in extras):
            raise RuntimeError(f"gate {gate}: stage_extras_required must be a string list")
        requires_offsets = entry.get("requires_offsets")
        if not isinstance(requires_offsets, bool):
            raise RuntimeError(f"gate {gate}: requires_offsets must be a boolean")
        out[gate] = {
            "lane": lane,
            "prerequisites": list(prereqs),
            "scope": dict(scope),
            "hash_keys": list(hashes),
            "requires_offsets": requires_offsets,
            "stage_extras_required": list(extras),
        }
    for gate, entry in out.items():
        for prereq in entry["prerequisites"]:
            if prereq not in out:
                raise RuntimeError(f"gate {gate}: unknown prerequisite {prereq!r}")
    if "C0.1" not in out:
        raise RuntimeError("gate registry is missing gate C0.1")
    return out


# Single source of truth: retail-stack/schemas/rs-gate-registry.json (mirrored
# from the master-spec gate table).  Do not hand-edit a second copy.
GATES: dict[str, dict[str, Any]] = _load_gate_registry()

# Derived from the registry: every gate pins the calibration registry id; the
# C0.1 entry-only gate also accepts its own bundle registry id.
ALLOWED_REGISTRY_IDS: dict[str, set[str]] = {gate: {REGISTRY_ID} for gate in GATES}
ALLOWED_REGISTRY_IDS["C0.1"].add(C01_REGISTRY_ID)


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        fail("IO_ERROR", f"cannot read {path}: {exc}", EXIT_USAGE)
    except ValueError as exc:
        fail("BAD_JSON", f"invalid JSON in {path}: {exc}")


def read_artifact_map(path: Path) -> dict[str, Any]:
    """Load an artifact-map JSON object (required hash key -> file path)."""
    data = read_json(path)
    if not isinstance(data, dict):
        fail("BAD_ARTIFACT_MAP", f"artifact map {path} must be a JSON object")
    return data


def is_placeholder(value: Any) -> bool:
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


def check_no_placeholders(value: Any, path: str) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if key in HAND_SET_KEYS:
                fail("HAND_SET_FLAG", f"{path}.{key} is a hand-set flag")
            check_no_placeholders(item, f"{path}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            check_no_placeholders(item, f"{path}[{index}]")
    elif is_placeholder(value):
        fail("PLACEHOLDER", f"{path} is a placeholder: {value!r}")


def parse_utc(value: Any, path: str) -> datetime:
    if not isinstance(value, str) or not UTC_RE.fullmatch(value):
        fail("BAD_TIMESTAMP", f"{path} must be an ISO UTC timestamp ending in Z")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        fail("BAD_TIMESTAMP", f"{path} is not a valid UTC timestamp: {exc}")
    raise AssertionError("unreachable")


def require_sha(value: Any, path: str, *, code: str = "BAD_HASH") -> str:
    if not isinstance(value, str) or not SHA_RE.fullmatch(value):
        fail(code, f"{path} must be 64 lowercase hex")
    return value


def require_token(value: Any, path: str) -> str:
    if not isinstance(value, str) or not TOKEN_RE.fullmatch(value):
        fail("K5_TOKEN_FORMAT", f"{path} must be 32 lowercase hex")
    return value


def require_nonempty_text(value: Any, path: str, *, code: str = "BAD_FIELD") -> str:
    if not isinstance(value, str) or is_placeholder(value):
        fail(code, f"{path} must be a non-empty, non-placeholder string")
    return value


def normalize_scope(scope: Any, gate: str, path: str = "scope") -> dict[str, bool]:
    if not isinstance(scope, dict):
        fail("BAD_SCOPE", f"{path} must be an object")
    unknown = sorted(set(scope) - set(SCOPE_KEYS))
    if unknown:
        fail("BAD_SCOPE", f"{path} has unknown scope keys {unknown}")
    normalized: dict[str, bool] = {}
    for key in SCOPE_KEYS:
        value = scope.get(key, False)
        if not isinstance(value, bool):
            fail("BAD_SCOPE", f"{path}.{key} must be a boolean")
        normalized[key] = value
    required = GATES[gate]["scope"]
    if {key for key, value in normalized.items() if value} != set(required):
        fail(
            "SCOPE_MISMATCH",
            f"{path} true keys {sorted(k for k, v in normalized.items() if v)} "
            f"!= registry {sorted(required)} for gate {gate}",
        )
    return normalized


def validate_hashes(
    hashes: Any,
    gate: str,
    path: str = "hashes",
) -> dict[str, str]:
    if not isinstance(hashes, dict):
        fail("BAD_HASH", f"{path} must be an object")
    required = GATES[gate]["hash_keys"]
    for key in required:
        if key not in hashes:
            fail("MISSING_HASH", f"{path}.{key} is required for gate {gate}")
    out: dict[str, str] = {}
    for key, value in hashes.items():
        if not isinstance(key, str) or not key:
            fail("BAD_HASH", f"{path} key must be a non-empty string")
        out[key] = require_sha(value, f"{path}.{key}")
    return out


def verify_artifact_hashes(
    hashes: Any,
    gate: str,
    artifact_map: Any,
) -> dict[str, str]:
    """Bind every required approval/run hash key to a local file and verify it.

    ``artifact_map`` maps each key in ``GATES[gate]["hash_keys"]`` to a file
    path.  Every required key must be present and no unknown key is allowed.
    Relative paths are resolved from the current working directory.  Returns
    the resolved path per key; raises ``StageEvidenceError`` on any mismatch.
    """
    if gate not in GATES:
        fail("UNKNOWN_GATE", f"unknown gate {gate!r}")
    if not isinstance(hashes, dict):
        fail("BAD_HASH", "hashes must be an object")
    if not isinstance(artifact_map, dict):
        fail("BAD_ARTIFACT_MAP", "artifact map must be a JSON object")
    required = GATES[gate]["hash_keys"]
    missing = sorted(key for key in required if key not in artifact_map)
    if missing:
        fail("ARTIFACT_MAP_MISSING", f"artifact map is missing required keys {missing} for gate {gate}")
    unknown = sorted(set(artifact_map) - set(required))
    if unknown:
        fail("ARTIFACT_MAP_UNKNOWN", f"artifact map has unknown keys {unknown} for gate {gate}")
    resolved: dict[str, str] = {}
    for key in required:
        if key not in hashes:
            fail("MISSING_HASH", f"hashes.{key} is required for gate {gate}")
        raw_path = artifact_map[key]
        if not isinstance(raw_path, str) or is_placeholder(raw_path):
            fail("BAD_ARTIFACT_MAP", f"artifact map entry {key} must be a non-empty path string")
        path = Path(raw_path)
        if not path.is_absolute():
            path = Path.cwd() / path
        path = path.resolve()
        if not path.is_file():
            fail("ARTIFACT_MISSING", f"artifact file for {key} not found: {path}")
        actual = sha256_file(path)
        recorded = hashes[key]
        if actual != recorded:
            fail(
                "ARTIFACT_HASH_MISMATCH",
                f"artifact {key} SHA-256 {actual} != recorded {recorded} ({path})",
            )
        resolved[key] = str(path)
    return resolved


def validate_anchors(anchors: Any, gate: str, path: str = "pinned_anchors") -> dict[str, Any]:
    """Validate pinned anchors; offset anchors are required only for calibrated gates."""
    if not isinstance(anchors, dict) or not anchors:
        fail("BAD_APPROVAL", f"{path} must be a non-empty object")
    check_no_placeholders(anchors, path)
    if GATES[gate].get("requires_offsets", True):
        for key in ("offsets_id", "offsets_sha256", "anchorB_base"):
            if key not in anchors:
                fail("BAD_APPROVAL", f"{path}.{key} is missing")
        require_nonempty_text(anchors["offsets_id"], f"{path}.offsets_id", code="BAD_APPROVAL")
        require_sha(anchors["offsets_sha256"], f"{path}.offsets_sha256")
        base = anchors["anchorB_base"]
        if isinstance(base, int) and not isinstance(base, bool):
            if base <= 0:
                fail("BAD_APPROVAL", f"{path}.anchorB_base must be positive")
        elif not isinstance(base, str) or not HEX_RE.fullmatch(base):
            fail("BAD_APPROVAL", f"{path}.anchorB_base must be a hex string")
    else:
        def meaningful(value: Any) -> bool:
            if isinstance(value, (dict, list)):
                return bool(value)
            if isinstance(value, str):
                return not is_placeholder(value)
            return value is not None

        if not any(meaningful(value) for value in anchors.values()):
            fail("BAD_APPROVAL", f"{path} must contain at least one non-placeholder anchor")
    return anchors


def validate_stage_extras(stage_extras: Any, gate: str, path: str = "stage_extras") -> dict[str, Any]:
    """Enforce the registry's required stage_extras for the gate."""
    if not isinstance(stage_extras, dict):
        fail("BAD_APPROVAL", f"{path} must be an object")
    check_no_placeholders(stage_extras, path)
    for key in GATES[gate].get("stage_extras_required", []):
        if key not in stage_extras:
            fail("MISSING_STAGE_EXTRA", f"{path}.{key} is required for gate {gate}")
        validate_stage_extra_value(key, stage_extras[key], f"{path}.{key}")
    return stage_extras


def _require_hex_value(value: Any, path: str, *, digits: int | None = None) -> None:
    if not isinstance(value, str) or not HEX_BODY_RE.fullmatch(value):
        fail("BAD_STAGE_EXTRA", f"{path} must be a hex string")
    body = value[2:] if value.lower().startswith("0x") else value
    if not body or len(body) % 2 != 0:
        fail("BAD_STAGE_EXTRA", f"{path} must contain an even number of hex digits")
    if digits is not None and len(body) != digits:
        fail("BAD_STAGE_EXTRA", f"{path} must contain exactly {digits} hex digits")


def validate_stage_extra_value(key: str, value: Any, path: str) -> None:
    if key.endswith("_sha256"):
        require_sha(value, path, code="BAD_STAGE_EXTRA")
    elif key.endswith("_hex"):
        if key == "nonce_hex":
            _require_hex_value(value, path, digits=16)
        elif key in ("marker_a_hex", "marker_b_hex", "guard_hex"):
            _require_hex_value(value, path, digits=32)
        else:
            _require_hex_value(value, path)
    elif key == "packet_count":
        if isinstance(value, bool) or not isinstance(value, int) or value != 1:
            fail("BAD_STAGE_EXTRA", f"{path} must be the integer 1")
    elif key == "leaf_snapshot":
        if isinstance(value, (dict, list)) and not value:
            fail("BAD_STAGE_EXTRA", f"{path} must be a non-empty object/list/string")
        elif not isinstance(value, (dict, list, str)):
            fail("BAD_STAGE_EXTRA", f"{path} must be a non-empty object/list/string")
        elif isinstance(value, str) and is_placeholder(value):
            fail("BAD_STAGE_EXTRA", f"{path} must not be a placeholder")
    else:
        require_nonempty_text(value, path, code="BAD_STAGE_EXTRA")
