#!/usr/bin/env python3.11
"""Host-side rs-capabilities-v2 validator (offline).

Reads a manifest, recomputes the golden dump check through kdump_verify.py,
validates artifact hashes and fields, and writes readiness only in the
`computed` object.  It never accepts a hand-set ready flag, never treats
security_flags == 0x17 as a gate, never requires T2, and never touches a
console or game.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import sys
from copy import deepcopy
from pathlib import Path
from typing import Any

SCHEMA = "rs-capabilities-v2"
VALIDATOR = "rs-capabilities-v2-host"
EXIT_OK, EXIT_USAGE, EXIT_REJECT = 0, 2, 3

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DUMP_VERIFY_SCHEMA = "rs-kdump-verify/1"

LAYERS = [
    "entry",
    "arw",
    "r3",
    "gpu_abi",
    "kernel_r4.k1a",
    "kernel_r4.k2",
    "kernel_r4.k1b",
    "kernel_r5.own_page",
    "kernel_r5.k4",
    "kernel_r5.k4b",
    "loader",
    "delivery",
]
LAYER_DEPS: dict[str, list[str]] = {
    "entry": [],
    "arw": ["entry"],
    "r3": ["entry"],
    "gpu_abi": ["r3"],
    "kernel_r4.k1a": ["gpu_abi", "r3"],
    "kernel_r4.k2": ["kernel_r4.k1a"],
    "kernel_r4.k1b": ["kernel_r4.k2"],
    "kernel_r5.own_page": ["kernel_r4.k1b"],
    "kernel_r5.k4": ["kernel_r5.own_page"],
    "kernel_r5.k4b": ["kernel_r5.k4"],
    "loader": ["kernel_r5.k4b"],
    "delivery": ["r3", "loader"],
}

# Canonical own-evidence fields.  A layer is ready only when every field below
# is present, tagged in required_by, own-provenanced, hashed, and at level.
REQUIRED_FIELDS: dict[str, dict[str, dict[str, Any]]] = {
    "entry": {
        "entry.own_14_42_webkit_profile": {"kinds": {"webkit_rva_set"}, "min_level": 2},
        "entry.own_entry_run": {"kinds": {"entry_run", "console_log"}, "min_level": 2},
    },
    "arw": {
        "arw.marked_object_target": {"kinds": {"arw_layout"}, "min_level": 2},
        "arw.read_write_retarget_restore": {"kinds": {"arw_run", "console_log"}, "min_level": 2},
    },
    "r3": {
        "r3.native_call_6arg_proof": {"kinds": {"native_call_proof"}, "min_level": 2},
        "r3.sysent_arity_check": {"kinds": {"sysent_arity", "console_log"}, "min_level": 1},
        "r3.own_run": {"kinds": {"r3_run", "console_log"}, "min_level": 2},
    },
    "gpu_abi": {
        "gpu_abi.t3_lab": {"kinds": {"gpu_lab", "console_log"}, "min_level": 3},
        "gpu_abi.dma_marker": {"kinds": {"gpu_lab", "dma_marker"}, "min_level": 3},
    },
    "kernel_r4.k1a": {
        "kernel_r4.k1a.fd_reclaim_leak": {"kinds": {"kernel_leak", "console_log"}, "min_level": 3},
    },
    "kernel_r4.k2": {
        "kernel_r4.k2.readonly_baseline": {"kinds": {"readonly_baseline", "console_log"}, "min_level": 1},
    },
    "kernel_r4.k1b": {
        "kernel_r4.k1b.fake_pipe_rw": {"kinds": {"kernel_rw", "console_log"}, "min_level": 3},
    },
    "kernel_r5.own_page": {
        "kernel_r5.own_page.proof": {"kinds": {"own_page_proof"}, "min_level": 3},
    },
    "kernel_r5.k4": {
        "kernel_r5.k4.ucred": {"kinds": {"ucred_proof", "console_log"}, "min_level": 3},
    },
    "kernel_r5.k4b": {
        "kernel_r5.k4b.sandbox": {"kinds": {"sandbox_proof", "console_log"}, "min_level": 3},
    },
    "loader": {
        "loader.start": {"kinds": {"loader_proof", "console_log"}, "min_level": 4},
        "loader.nonce_hash_proof": {"kinds": {"nonce_proof", "loader_proof"}, "min_level": 4},
    },
    "delivery": {
        "delivery.m2_tile": {"kinds": {"delivery_tile", "console_log"}, "min_level": 2},
        "delivery.m3_handoff": {"kinds": {"delivery_handoff", "console_log"}, "min_level": 4},
    },
}

T2_STAGES = ["copyin", "mmap", "dmap", "mprotect", "stub", "flow"]
T2_REFERENCE_PROOF = "t2_all_six"
OWN_PAGE_PROOF = "own_flow_16k"
OWN_PROVENANCE = {"own_dump", "own_console_log", "own_source"}
FIELD_PROVENANCE = OWN_PROVENANCE | {"reference_only"}
ARTIFACT_PROVENANCE = OWN_PROVENANCE | {"reference_only", "upstream_pin"}
HAND_SET_KEYS = {"calibrated", "ready", "verified", "gates"}

PLACEHOLDER_WORDS = {"tbd", "todo", "pending", "placeholder", "null", "none", "n/a", "expected:null"}
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
HEX_RE = re.compile(r"^0x[0-9a-fA-F]+$")
TEXT_OFF_RE = re.compile(r"^text\+0x([0-9a-fA-F]+)$")
DATA_OFF_RE = re.compile(r"^data\+0x([0-9a-fA-F]+)$")

STALE_1440_DUMP_SHA = "18d1d823863b66d86ed6303cf5b2785cdce1cafc75ca4dd13db20ab1515cd83a"
DUMP_1442_SHA = "46e735c5d3deb6a9693f451f8d2c549f1dd661aa4eb52683b93d17e6d1077c51"
TEXT_RANGES = {
    "14.42": (0xFFFFFFFF9DC60000, 0xFFFFFFFF9E940000),
    "14.40": (0xFFFFFFFF81CF0000, 0xFFFFFFFF829D0000),
}
STALE_TEXT_OFFSETS = {
    "14.42": {
        # 14.40 selected sysent handlers, nosys, and pipe/shmops qwords.
        0x255078,
        0x2550A0,
        0x2550A8,
        0x2554D0,
        0x255658,
        0x2559F0,
        0x255A60,
        0x255A68,
        0x255B68,
        0x256138,
        0x265BC8,
        0x265BD0,
        0x265BD8,
        0x265BE0,
        0x265BE8,
        0x2661F0,
        0x2661F8,
        0x260408,
        0x260410,
    },
    "14.40": {
        # 14.42 selected sysent handlers, nosys, and pipe/shmops qwords.
        0x255228,
        0x255250,
        0x255258,
        0x255680,
        0x255808,
        0x255BA0,
        0x255C10,
        0x255C18,
        0x255D18,
        0x2562E8,
        0x265078,
        0x265080,
        0x265088,
        0x265090,
        0x263FD0,
        0x263FD8,
        0x25FFF8,
        0x260000,
    },
}

# Manifest fields whose values are recomputed from the dump.
DUMP_FIELD_EXPECTATIONS: dict[str, dict[str, dict[str, Any]]] = {
    "14.42": {
        "dump.sysentvec.sv_size": {"kind": "static_u64", "offset": 0xDEDDB8, "value": "0x2df"},
        "dump.sysentvec.sv_table": {"kind": "static_u64", "offset": 0xDEDDC0, "value": "data+0x1baa30"},
        "dump.pipe_ops.q0": {"kind": "static_u64", "offset": 0x188F7D0, "value": "text+0x265078"},
        "dump.shmops.q0": {"kind": "static_u64", "offset": 0x188FC98, "value": "text+0x265088"},
        "kernel.security_flags": {"kind": "runtime_record_only", "offset": 0xDA4064},
    },
    "14.40": {
        "dump.sysentvec.sv_size": {"kind": "static_u64", "offset": 0xDEDDB8, "value": "0x2df"},
        "dump.sysentvec.sv_table": {"kind": "static_u64", "offset": 0xDEDDC0, "value": "data+0x1baa30"},
        "dump.pipe_ops.q0": {"kind": "static_u64", "offset": 0x188F7D0, "value": "text+0x265bc8"},
        "dump.shmops.q0": {"kind": "static_u64", "offset": 0x188FC98, "value": "text+0x265bd8"},
        "kernel.security_flags": {"kind": "runtime_record_only", "offset": 0xDA4064},
    },
}


class CapabilityError(Exception):
    def __init__(self, code: str, message: str, exit_code: int = EXIT_REJECT):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.exit_code = exit_code


def _load_kdump_verify():
    tool = Path(__file__).resolve().parent / "kdump_verify.py"
    spec = importlib.util.spec_from_file_location("rs_kdump_verify", tool)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {tool}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


KDUMP = _load_kdump_verify()


def fail(code: str, message: str, exit_code: int = EXIT_REJECT):
    raise CapabilityError(code, message, exit_code)


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_hex(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        if HEX_RE.fullmatch(text):
            try:
                return int(text, 16)
            except ValueError:
                return None
    return None


def parse_level(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and 0 <= value <= 4:
        return value
    if isinstance(value, str) and re.fullmatch(r"L[0-4]", value.strip().upper()):
        return int(value.strip().upper()[1])
    return None


def is_placeholder_text(value: Any) -> bool:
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


def collect_scalars(value: Any):
    if isinstance(value, dict):
        for item in value.values():
            yield from collect_scalars(item)
    elif isinstance(value, list):
        for item in value:
            yield from collect_scalars(item)
    else:
        yield value


def collect_strings(value: Any):
    for item in collect_scalars(value):
        if isinstance(item, str):
            yield item


def check_gadget_placeholders(value: Any, path: str, kind: str = "") -> None:
    if isinstance(value, dict):
        wk_ret = parse_hex(value.get("wk_ret"))
        for key in ("wk_capture", "wk_pop_r8_ret", "wk_pop_r9_ret", "wk_pop_rsp_ret"):
            if key in value:
                parsed = parse_hex(value[key])
                if parsed == 0:
                    fail("PLACEHOLDER", f"{path}.{key} is zero")
                if wk_ret is not None and parsed is not None and parsed == wk_ret:
                    fail("PLACEHOLDER_GADGET", f"{path}.{key} reuses wk_ret")
        if kind and any(word in kind.lower() for word in ("rva", "gadget", "pointer")):
            for key, raw in value.items():
                if key.startswith("wk_"):
                    parsed = parse_hex(raw)
                    if parsed == 0:
                        fail("PLACEHOLDER", f"{path}.{key} is zero for a required gadget field")
        for key, item in value.items():
            check_gadget_placeholders(item, f"{path}.{key}", kind)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            check_gadget_placeholders(item, f"{path}[{index}]", kind)


def check_placeholder_value(value: Any, path: str, kind: str = "") -> None:
    if value is None:
        fail("PLACEHOLDER", f"{path} is null")
    if isinstance(value, bool):
        return
    if isinstance(value, (int, float)):
        if isinstance(value, int) and value == 0 and any(
            word in kind.lower() for word in ("pointer", "gadget", "rva")
        ):
            fail("PLACEHOLDER", f"{path} is zero for a required gadget/pointer field")
        return
    if isinstance(value, str):
        if is_placeholder_text(value):
            fail("PLACEHOLDER", f"{path} is a placeholder: {value!r}")
        if any(word in kind.lower() for word in ("pointer", "gadget", "rva")):
            parsed = parse_hex(value)
            if parsed == 0:
                fail("PLACEHOLDER", f"{path} is zero for a required gadget/pointer field")
        return
    if isinstance(value, dict):
        check_gadget_placeholders(value, path, kind)
        for key, item in value.items():
            check_placeholder_value(item, f"{path}.{key}", kind)
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            check_placeholder_value(item, f"{path}[{index}]", kind)
        return
    fail("PLACEHOLDER", f"{path} has unsupported placeholder type {type(value).__name__}")


def check_field_placeholders(key: str, field: dict[str, Any]) -> None:
    kind = str(field.get("kind", ""))
    if "expected" in field:
        check_placeholder_value(field["expected"], f"{key}.expected", kind)
    if "value" in field:
        check_placeholder_value(field["value"], f"{key}.value", kind)
    if "offset" in field:
        raw = field["offset"]
        if raw is None or (isinstance(raw, str) and is_placeholder_text(raw)):
            fail("PLACEHOLDER", f"{key}.offset is a placeholder")
        if parse_hex(raw) is None:
            fail("PLACEHOLDER", f"{key}.offset is not a hex/integer offset")
        if raw == 0 and any(word in kind.lower() for word in ("gadget", "pointer")):
            fail("PLACEHOLDER", f"{key}.offset is zero")
    check_gadget_placeholders(field.get("value"), f"{key}.value", kind)
    check_gadget_placeholders(field.get("expected"), f"{key}.expected", kind)


def check_cross_build(key: str, field: dict[str, Any], firmware: str) -> None:
    other = "14.40" if firmware == "14.42" else "14.42"
    other_text_lo, other_text_hi = TEXT_RANGES[other]
    stale_offsets = STALE_TEXT_OFFSETS[firmware]
    stale_hash = STALE_1440_DUMP_SHA if firmware == "14.42" else DUMP_1442_SHA

    for prop in ("build_sha256", "build_hash", "source_build_sha256"):
        if prop in field:
            value = str(field[prop]).strip().lower()
            if value != KDUMP.SPECS[firmware]["sha256"]:
                fail("CROSS_BUILD", f"{key}.{prop} is not the {firmware} build hash")
    for prop in ("build", "source_build"):
        if prop in field and str(field[prop]).strip() != firmware:
            fail("CROSS_BUILD", f"{key}.{prop} is not {firmware}")

    texts = list(collect_strings(field.get("value"))) + list(collect_strings(field.get("expected")))
    for text in texts:
        s = text.strip()
        low = s.lower()
        if low == stale_hash or (stale_hash in low):
            fail("CROSS_BUILD", f"{key} contains the other build's hash")
        if HEX_RE.fullmatch(s):
            parsed = int(s, 16)
            if other_text_lo <= parsed < other_text_hi:
                fail("CROSS_BUILD", f"{key} uses a {other} kernel text pointer {s}")
        match = TEXT_OFF_RE.fullmatch(s)
        if match and int(match.group(1), 16) in stale_offsets:
            fail("CROSS_BUILD", f"{key} uses a {other} text offset {s}")


def reject_hand_set_flags(manifest: dict[str, Any]) -> None:
    for key in HAND_SET_KEYS:
        if key in manifest:
            fail("HAND_SET_FLAG", f"top-level hand-set flag {key!r} is forbidden")
    if "layers" in manifest:
        layers = manifest["layers"]
        queue = [layers]
        while queue:
            item = queue.pop()
            if isinstance(item, dict):
                for key, value in item.items():
                    if key in HAND_SET_KEYS:
                        fail("HAND_SET_FLAG", f"layer-level hand-set flag {key!r} is forbidden")
                    queue.append(value)
            elif isinstance(item, list):
                queue.extend(item)
    if "computed" in manifest:
        computed = manifest["computed"]
        if not isinstance(computed, dict):
            fail("HAND_SET_FLAG", "computed must be an object placeholder")
        for key in HAND_SET_KEYS:
            if key in computed:
                fail("HAND_SET_FLAG", f"computed hand-set flag {key!r} is forbidden")
        if "ready_layers" in computed:
            ready_layers = computed["ready_layers"]
            if not isinstance(ready_layers, dict):
                fail("HAND_SET_FLAG", "computed.ready_layers must be an object")
            for layer, value in ready_layers.items():
                if value is not False:
                    fail("HAND_SET_FLAG", f"computed.ready_layers.{layer} is hand-set; host computes readiness")
    fields = manifest.get("fields")
    if isinstance(fields, dict):
        for key, field in fields.items():
            if isinstance(field, dict):
                for banned in HAND_SET_KEYS:
                    if banned in field:
                        fail("HAND_SET_FLAG", f"field {key} has hand-set flag {banned!r}")


def validate_match(manifest: dict[str, Any]) -> tuple[dict[str, Any], str, dict[str, Any]]:
    if manifest.get("schema") != SCHEMA:
        fail("BAD_SCHEMA", f"schema must be {SCHEMA!r}")
    match = manifest.get("match")
    if not isinstance(match, dict):
        fail("BAD_MANIFEST", "match must be an object")
    firmware = match.get("firmware")
    if firmware not in KDUMP.SPECS:
        fail("UNKNOWN_FIRMWARE", f"unknown firmware slot {firmware!r}")
    spec = KDUMP.SPECS[firmware]
    required = [
        "fw_hex",
        "ua_exact",
        "kernel_build",
        "kernel_build_offset",
        "browser_can_read_build",
        "build_check_stage",
    ]
    for key in required:
        if key not in match:
            fail("BAD_MANIFEST", f"match.{key} is missing")
    if parse_hex(match["fw_hex"]) != spec["fw_hex"]:
        fail("MATCH_MISMATCH", f"match.fw_hex {match['fw_hex']!r} != {spec['fw_hex']:#x}")
    if match["ua_exact"] != f"PlayStation 5/{firmware}":
        fail("MATCH_MISMATCH", f"match.ua_exact {match['ua_exact']!r} is not exact for {firmware}")
    if match["kernel_build"] != spec["build_string"]:
        fail("MATCH_MISMATCH", f"match.kernel_build {match['kernel_build']!r} mismatch")
    if parse_hex(match["kernel_build_offset"]) != 0xDD4380:
        fail("MATCH_MISMATCH", "match.kernel_build_offset must be 0xdd4380")
    if match["browser_can_read_build"] is not False:
        fail("BUILD_GATE", "browser_can_read_build must be false; build is checked at K2")
    if match["build_check_stage"] != "kernel_r4.k2":
        fail("BUILD_GATE", "build_check_stage must be kernel_r4.k2")
    build_tag = spec["build_string"].split("/", 1)[0]
    expected_id = f"{firmware}-{build_tag}"
    if manifest.get("id") != expected_id:
        fail("MATCH_MISMATCH", f"id {manifest.get('id')!r} != {expected_id!r}")
    return match, firmware, spec


def validate_t2(manifest: dict[str, Any]) -> dict[str, Any] | None:
    if "t2_reference" not in manifest:
        return None
    t2 = manifest["t2_reference"]
    if not isinstance(t2, dict):
        fail("T2_INCONSISTENT", "t2_reference must be an object")
    if t2.get("required_by", None) not in ([], None):
        fail("T2_REQUIRED", "t2_reference cannot be required by a layer")
    if "required_by" not in t2 or t2.get("required_by") != []:
        fail("T2_REQUIRED", "t2_reference.required_by must be []")
    if t2.get("role") != "optional_reference_only":
        fail("T2_REQUIRED", "t2_reference.role must be optional_reference_only")
    passed = t2.get("passed")
    unrun = t2.get("unrun")
    for name, value in (("passed", passed), ("unrun", unrun)):
        if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
            fail("T2_INCONSISTENT", f"t2_reference.{name} must be a string list")
        if len(set(value)) != len(value):
            fail("T2_INCONSISTENT", f"t2_reference.{name} has duplicates")
    passed_set = set(passed)
    unrun_set = set(unrun)
    stages = set(T2_STAGES)
    if not (passed_set <= stages and unrun_set <= stages):
        fail("T2_INCONSISTENT", "t2_reference has unknown stages")
    if passed_set & unrun_set:
        fail("T2_INCONSISTENT", "t2_reference passed/unrun overlap")
    if passed_set | unrun_set != stages:
        fail("T2_INCONSISTENT", "t2_reference passed+unrun must cover all six stages")
    expected_gate = "GO" if len(passed_set) == len(T2_STAGES) else "NO-GO"
    if t2.get("gate") != expected_gate:
        fail("T2_INCONSISTENT", f"t2_reference.gate must be {expected_gate}")
    return t2


def validate_artifacts(manifest: dict[str, Any], root: Path) -> tuple[dict[str, Any], dict[str, Path]]:
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, dict) or not artifacts:
        fail("BAD_ARTIFACT", "artifacts must be a non-empty object")
    root_resolved = root.resolve()
    resolved: dict[str, Path] = {}
    for key, meta in artifacts.items():
        if not isinstance(key, str) or not key:
            fail("BAD_ARTIFACT", "artifact key must be a non-empty string")
        if not isinstance(meta, dict):
            fail("BAD_ARTIFACT", f"artifact {key} must be an object")
        for field in ("path", "bytes", "sha256", "provenance"):
            if field not in meta:
                fail("BAD_ARTIFACT", f"artifact {key} lacks {field}")
        rel = meta["path"]
        if not isinstance(rel, str) or not rel.strip():
            fail("BAD_ARTIFACT", f"artifact {key}.path is empty")
        rel_path = Path(rel)
        if rel_path.is_absolute():
            fail("PATH_TRAVERSAL", f"artifact {key}.path must be relative")
        candidate = (root_resolved / rel_path).resolve()
        try:
            candidate.relative_to(root_resolved)
        except ValueError:
            fail("PATH_TRAVERSAL", f"artifact {key}.path escapes project root")
        if meta["provenance"] not in ARTIFACT_PROVENANCE:
            fail("BAD_ARTIFACT", f"artifact {key} has bad provenance {meta['provenance']!r}")
        sha = meta["sha256"]
        if not isinstance(sha, str) or not SHA_RE.fullmatch(sha):
            fail("BAD_ARTIFACT", f"artifact {key}.sha256 is not 64 lowercase hex")
        size = meta["bytes"]
        if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
            fail("BAD_ARTIFACT", f"artifact {key}.bytes must be a positive integer")
        if not candidate.is_file():
            fail("MISSING_ARTIFACT", f"artifact {key} file not found: {rel}")
        actual_size = candidate.stat().st_size
        if actual_size != size:
            fail("ARTIFACT_SIZE_MISMATCH", f"artifact {key} size {actual_size} != {size}")
        actual_sha = sha256_file(candidate)
        if actual_sha != sha:
            fail("STALE_ARTIFACT_HASH", f"artifact {key} sha256 {actual_sha} != manifest {sha}")
        resolved[key] = candidate
    return deepcopy(artifacts), resolved


def check_security_values(key: str, field: dict[str, Any]) -> None:
    for raw in list(collect_scalars(field.get("value"))) + list(collect_scalars(field.get("expected"))):
        if isinstance(raw, bool):
            continue
        if isinstance(raw, int) and raw in (0x17, 0x0100000000000017):
            fail("SECURITY_GATE", f"{key} uses security_flags 0x17 as a value/expected gate")
        if isinstance(raw, str):
            s = raw.strip().lower()
            if s in {"0x17", "0x0000000000000017", "0x0100000000000017", "17"}:
                fail("SECURITY_GATE", f"{key} uses security_flags 0x17 as a value/expected gate")


def extract_own_page_proof(field: dict[str, Any]) -> str | None:
    if "proof" in field and isinstance(field["proof"], str):
        return field["proof"].strip()
    value = field.get("value")
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, dict):
        for prop in ("proof", "method"):
            if isinstance(value.get(prop), str):
                return value[prop].strip()
    return None


def validate_fields(
    manifest: dict[str, Any],
    artifacts: dict[str, Any],
    firmware: str,
    t2: dict[str, Any] | None,
) -> dict[str, Any]:
    fields = manifest.get("fields")
    if not isinstance(fields, dict) or not fields:
        fail("BAD_MANIFEST", "fields must be a non-empty object")

    # Canonical required field kinds are enforced when the field is present and
    # tagged for its layer.
    required_kind_map: dict[str, dict[str, Any]] = {}
    for layer, reqs in REQUIRED_FIELDS.items():
        for name, spec in reqs.items():
            required_kind_map[name] = {"layer": layer, **spec}

    for key, field in fields.items():
        if not isinstance(key, str) or not key:
            fail("BAD_MANIFEST", "field key must be a non-empty string")
        if not isinstance(field, dict):
            fail("BAD_MANIFEST", f"field {key} must be an object")
        kind = field.get("kind")
        if not isinstance(kind, str) or not kind.strip():
            fail("BAD_FIELD", f"field {key}.kind is missing")
        prov = field.get("provenance")
        if prov not in FIELD_PROVENANCE:
            fail("MISSING_PROVENANCE", f"field {key} has bad provenance {prov!r}")

        required_by = field.get("required_by", [])
        record_by = field.get("record_by", [])
        for prop, values in (("required_by", required_by), ("record_by", record_by)):
            if not isinstance(values, list) or any(not isinstance(item, str) for item in values):
                fail("BAD_FIELD", f"field {key}.{prop} must be a string list")
            if len(set(values)) != len(values):
                fail("BAD_FIELD", f"field {key}.{prop} has duplicates")
            for layer in values:
                if layer == "t2" or layer.startswith("t2_"):
                    fail("T2_REQUIRED", f"field {key}.{prop} references T2")
                if layer not in LAYERS:
                    fail("UNKNOWN_LAYER", f"field {key}.{prop} has unknown layer {layer!r}")

        evidence = field.get("evidence")
        if not isinstance(evidence, dict):
            fail("MISSING_EVIDENCE", f"field {key} lacks evidence object")
        artifact_key = evidence.get("artifact")
        if not isinstance(artifact_key, str) or not artifact_key:
            fail("MISSING_EVIDENCE", f"field {key} lacks evidence.artifact")
        if artifact_key not in artifacts:
            fail("MISSING_ARTIFACT", f"field {key} references missing artifact {artifact_key!r}")
        artifact_prov = artifacts[artifact_key].get("provenance")
        if prov in OWN_PROVENANCE and artifact_prov not in OWN_PROVENANCE:
            fail("PROVENANCE_MISMATCH", f"field {key} is own but artifact {artifact_key} is {artifact_prov!r}")

        if prov == "reference_only" and required_by:
            pending = (
                field.get("status") == "evidence_required"
                and "value" not in field
                and "expected" not in field
            )
            if not pending:
                fail("REFERENCE_ONLY_REQUIRED", f"field {key} is reference_only and cannot satisfy {required_by}")

        level = field.get("level", evidence.get("level"))
        if level is not None and parse_level(level) is None:
            fail("BAD_LEVEL", f"field {key} has invalid evidence level {level!r}")

        if "security_flags" in key or kind in {"security_gate", "security_flags_gate", "security_flags_value"}:
            if kind in {"security_gate", "security_flags_gate", "security_flags_value"}:
                fail("SECURITY_GATE", f"field {key} is a security_flags gate")
            if kind != "runtime_record_only":
                fail("SECURITY_GATE", f"field {key} must be runtime_record_only")
            if required_by:
                fail("SECURITY_GATE", f"field {key} cannot be in required_by")
            if "kernel_r4.k2" not in record_by:
                fail("SECURITY_GATE", f"field {key} must be recorded by kernel_r4.k2")
            check_security_values(key, field)
            if key == "kernel.security_flags" and parse_hex(field.get("offset")) != 0xDA4064:
                fail("DUMP_FIELD_MISMATCH", "kernel.security_flags offset must be 0xda4064")

        check_field_placeholders(key, field)
        check_cross_build(key, field, firmware)

        if key in required_kind_map and required_kind_map[key]["layer"] in required_by:
            allowed = required_kind_map[key]["kinds"]
            if kind not in allowed:
                fail("KIND_NOT_ALLOWED", f"field {key} kind {kind!r} not in {sorted(allowed)}")

        if key == "kernel_r5.own_page.proof":
            if prov == "reference_only" and field.get("status") == "evidence_required":
                pass  # allowed pending reference; layer will be blocked
            else:
                proof = extract_own_page_proof(field)
                if proof is None:
                    fail("PLACEHOLDER", "kernel_r5.own_page.proof has no proof method/value")
                if proof == T2_REFERENCE_PROOF:
                    fail(
                        "T2_NOT_OWN_PAGE_PROOF",
                        "T2 all-six evidence is reference-only and cannot satisfy "
                        "kernel_r5.own_page; own_flow_16k is required",
                    )
                if proof != OWN_PAGE_PROOF:
                    fail("BAD_OWN_PAGE_PROOF", f"unknown own-page proof {proof!r}")

    if "kernel.security_flags" not in fields:
        fail("MISSING_SECURITY_FIELD", "manifest must include kernel.security_flags as runtime_record_only")
    return deepcopy(fields)


def field_value_matches(actual: Any, expected: str) -> bool:
    if isinstance(actual, str):
        a = actual.strip()
        e = expected.strip()
        if e.startswith(("text+", "data+")):
            return a.lower() == e.lower()
        if HEX_RE.fullmatch(e) and HEX_RE.fullmatch(a):
            return int(a, 16) == int(e, 16)
        return a == e
    if isinstance(actual, int) and not isinstance(actual, bool):
        return actual == int(expected, 16) if expected.startswith("0x") else actual == int(expected)
    return False


def check_dump_fields(fields: dict[str, Any], firmware: str) -> None:
    expected_map = DUMP_FIELD_EXPECTATIONS[firmware]
    for key, expected in expected_map.items():
        if key not in fields:
            continue
        field = fields[key]
        if field.get("kind") != expected["kind"]:
            fail("DUMP_FIELD_MISMATCH", f"{key}.kind must be {expected['kind']!r}")
        if parse_hex(field.get("offset")) != expected["offset"]:
            fail("DUMP_FIELD_MISMATCH", f"{key}.offset must be {expected['offset']:#x}")
        if "value" in expected and not field_value_matches(field.get("value"), expected["value"]):
            fail("DUMP_FIELD_MISMATCH", f"{key}.value must be {expected['value']!r}")


def verify_dump_json_payload(payload: Any, firmware: str, spec: dict[str, Any]) -> None:
    if not isinstance(payload, dict):
        fail("STALE_DUMP_VERIFY_JSON", "dump verifier JSON must be an object")
    if payload.get("schema") != DUMP_VERIFY_SCHEMA or payload.get("ok") is not True:
        fail("STALE_DUMP_VERIFY_JSON", "dump verifier JSON is not a passing rs-kdump-verify/1 result")
    dumps = payload.get("dumps")
    if not isinstance(dumps, dict):
        fail("STALE_DUMP_VERIFY_JSON", "dump verifier JSON lacks dumps")
    entry = dumps.get(firmware)
    if not isinstance(entry, dict):
        fail("STALE_DUMP_VERIFY_JSON", f"dump verifier JSON lacks {firmware}")
    if entry.get("sha256") != spec["sha256"] or entry.get("size") != spec["size"]:
        fail("STALE_DUMP_VERIFY_JSON", f"dump verifier JSON hash/size mismatch for {firmware}")
    cross = payload.get("cross")
    if cross is not None and (not isinstance(cross, dict) or cross.get("passed") is not True):
        fail("STALE_DUMP_VERIFY_JSON", "dump verifier JSON cross-check did not pass")


def validate_dump(
    fields: dict[str, Any],
    artifacts: dict[str, Any],
    resolved: dict[str, Path],
    firmware: str,
    spec: dict[str, Any],
    dump_verify_payload: Any | None,
) -> dict[str, Any]:
    key = f"dump{firmware}"
    if key not in artifacts:
        fail("MISSING_DUMP_ARTIFACT", f"manifest must include artifact {key}")
    meta = artifacts[key]
    other_fw = "14.40" if firmware == "14.42" else "14.42"
    other_sha = KDUMP.SPECS[other_fw]["sha256"]
    if meta["sha256"] == other_sha:
        fail("STALE_DUMP_SLOT", f"{key} carries the {other_fw} dump hash {other_sha}")
    if meta["sha256"] != spec["sha256"]:
        fail("STALE_ARTIFACT_HASH", f"{key} sha256 {meta['sha256']} != pinned {spec['sha256']}")
    if meta["bytes"] != spec["size"]:
        fail("ARTIFACT_SIZE_MISMATCH", f"{key} bytes {meta['bytes']} != pinned {spec['size']}")
    data = resolved[key].read_bytes()
    try:
        result = KDUMP.verify_firmware(firmware, data, check_hash=True)
    except KDUMP.VerifyError as exc:
        fail("DUMP_MISMATCH", f"{key} failed golden verification: {exc}")
    if dump_verify_payload is not None:
        verify_dump_json_payload(dump_verify_payload, firmware, spec)

    check_dump_fields(fields, firmware)
    sysent = result["checks"]["sysent"]
    ops = result["checks"]["ops"]
    pmap = result["checks"]["pmap_dmap"]
    vmid = result["checks"]["vmid"]
    build = result["checks"]["build"]
    security = result["checks"]["security"]
    static = result["checks"]["static_fields"]
    return {
        "firmware": firmware,
        "sha256": result["sha256"],
        "size": result["size"],
        "sysent_digest": sysent["table_sha256"],
        "sysent": {
            "sv_size": sysent["sv_size"],
            "sv_table": sysent["sv_table"],
            "count": sysent["count"],
            "nosys_count": sysent["nosys_count"],
            "max_narg": sysent["max_narg"],
            "selected": sysent["selected"],
        },
        "ops": {
            "pipe_ops_slot": ops["pipe_ops"]["slot_offset"],
            "pipe_ops_q0": ops["pipe_ops"]["qwords"][0],
            "shmops_slot": ops["shmops"]["slot_offset"],
            "shmops_q0": ops["shmops"]["qwords"][0],
        },
        "prison0_static": static["prison0_static"],
        "prison0_runtime": static["prison0_runtime"],
        "dmap_formula": pmap["dmap_formula"],
        "dmap_dump_runtime_only": pmap["dmap"],
        "vmid6": vmid["vmid6"],
        "build_string": build["string"],
        "build_offset": build["offset"],
        "security_flags_dump_record_only": security["security_flags"],
        "security_used_as_prewrite_gate": False,
        "t2_used_as_requirement": False,
    }


def compute_readiness(
    fields: dict[str, Any],
    t2: dict[str, Any] | None,
) -> tuple[dict[str, bool], dict[str, list[str]]]:
    ready: dict[str, bool] = {}
    blocked: dict[str, list[str]] = {}
    for layer in LAYERS:
        reasons: list[str] = []
        for name, req in REQUIRED_FIELDS[layer].items():
            field = fields.get(name)
            if not isinstance(field, dict) or layer not in field.get("required_by", []):
                reasons.append(f"missing:{name}")
                continue
            if field.get("kind") not in req["kinds"]:
                reasons.append(f"kind_not_allowed:{name}")
                continue
            if field.get("provenance") == "reference_only":
                reasons.append(f"reference_only_pending:{name}")
                continue
            if field.get("provenance") not in OWN_PROVENANCE:
                reasons.append(f"provenance_not_own:{name}")
                continue
            if field.get("status") == "evidence_required":
                reasons.append(f"evidence_required:{name}")
                continue
            level = parse_level(field.get("level", field.get("evidence", {}).get("level")))
            if level is None:
                reasons.append(f"level_missing:{name}")
                continue
            if level < req["min_level"]:
                reasons.append(f"level_too_low:{name}")
                continue
            if layer == "kernel_r5.own_page" and name == "kernel_r5.own_page.proof":
                proof = extract_own_page_proof(field)
                if proof == T2_REFERENCE_PROOF:
                    reasons.append("t2_reference_only_not_own_page_proof")
                elif proof != OWN_PAGE_PROOF:
                    reasons.append(f"bad_own_page_proof:{name}")
        for dep in LAYER_DEPS[layer]:
            if not ready.get(dep, False):
                reasons.append(f"dependency_not_ready:{dep}")
        ready[layer] = len(reasons) == 0
        blocked[layer] = reasons
    return ready, blocked


def validate_manifest(
    manifest: dict[str, Any],
    *,
    project_root: str | Path | None = None,
    dump_verify_payload: Any | None = None,
) -> dict[str, Any]:
    if not isinstance(manifest, dict):
        fail("BAD_MANIFEST", "manifest must be a JSON object")
    root = Path(project_root) if project_root is not None else PROJECT_ROOT
    reject_hand_set_flags(manifest)
    match, firmware, spec = validate_match(manifest)
    t2 = validate_t2(manifest)
    artifacts, resolved = validate_artifacts(manifest, root)
    fields = validate_fields(manifest, artifacts, firmware, t2)
    dump_summary = validate_dump(fields, artifacts, resolved, firmware, spec, dump_verify_payload)
    ready_layers, blocked_by = compute_readiness(fields, t2)

    digest_payload = {
        "artifacts": artifacts,
        "fields": fields,
        "ready_layers": ready_layers,
        "blocked_by": blocked_by,
    }
    evidence_digest = hashlib.sha256(canonical_json(digest_payload).encode("utf-8")).hexdigest()

    out = deepcopy(manifest)
    out.pop("computed", None)
    out["computed"] = {
        "ready_layers": ready_layers,
        "blocked_by": blocked_by,
        "validator": VALIDATOR,
        "evidence_digest": evidence_digest,
        "dump_verification": dump_summary,
    }
    return out


def read_json_file(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        fail("IO_ERROR", f"cannot read {path}: {exc}", EXIT_USAGE)
    except ValueError as exc:
        fail("BAD_MANIFEST", f"invalid JSON in {path}: {exc}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate an rs-capabilities-v2 manifest and compute readiness.")
    parser.add_argument("--manifest", required=True, help="path to the input manifest JSON")
    parser.add_argument("--project-root", default=str(PROJECT_ROOT), help="root for relative artifact paths")
    parser.add_argument("--dump-verify-json", default=None, help="optional kdump_verify.py --json result to merge")
    parser.add_argument("--out", default=None, help="optional path to write the validated manifest JSON")
    args = parser.parse_args(argv)
    try:
        manifest = read_json_file(Path(args.manifest))
        if not isinstance(manifest, dict):
            fail("BAD_MANIFEST", "manifest must be a JSON object")
        dump_verify_payload = None
        if args.dump_verify_json:
            dump_verify_payload = read_json_file(Path(args.dump_verify_json))
        result = validate_manifest(manifest, project_root=args.project_root, dump_verify_payload=dump_verify_payload)
        text = json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        if args.out:
            try:
                Path(args.out).write_text(text, encoding="utf-8")
            except OSError as exc:
                fail("IO_ERROR", f"cannot write {args.out}: {exc}", EXIT_USAGE)
        print(text, end="")
        return EXIT_OK
    except CapabilityError as exc:
        error = {
            "schema": "rs-capabilities-v2-validation/1",
            "ok": False,
            "error": {"code": exc.code, "message": exc.message},
        }
        print(json.dumps(error, sort_keys=True), file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    sys.exit(main())
