#!/usr/bin/env python3.11
"""Pure host-side K2 runtime-readback verifier for PS5 14.42.

The verifier consumes scalar observations only.  It never talks to a console,
never writes files or kernel memory, and never reads kernel .text bytes.  It
checks that independent data and text anchors agree on one page-aligned slide,
then validates dump-backed identity fields against the pinned 14.42 facts.

`security_flags` and `stack_guard` are record-only.  A successful check never
changes readiness and never authorizes PAID or XOM work.

Exit codes: 0 pass, 2 input/usage, 3 mismatch or policy refusal.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA = "rs-k2-readback/1"
TOOL = "kdump_k2_verify.py"
MAX_INPUT_BYTES = 64 * 1024
EXIT_OK = 0
EXIT_INPUT = 2
EXIT_MISMATCH = 3
U64_MAX = 0xFFFFFFFFFFFFFFFF
U64_MASK = U64_MAX
DMAP_BASE = 0xFFFF800000000000
HEX_VALUE_RE = re.compile(r"^0[xX][0-9a-fA-F]+$")
FORBIDDEN_KEYS = {
    "kernel_text",
    "text_bytes",
    "write",
    "ready",
    "ready_layers",
    "authorize_paid",
    "nptxo",
}


def _load_kdump_verify():
    tool = Path(__file__).resolve().parent / "kdump_verify.py"
    spec = importlib.util.spec_from_file_location("rs_kdump_verify_k2_dep", tool)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {tool}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


KD = _load_kdump_verify()
SPECS = KD.SPECS
SYSENT_VEC_OFF = KD.SYSENT_VEC_OFF
SYSENT_TABLE_OFF = KD.SYSENT_TABLE_OFF
SYSENT_ENTRY_SIZE = KD.SYSENT_ENTRY_SIZE
SYSENT_COUNT = KD.SYSENT_COUNT
VerifyError = KD.VerifyError
READY_LAYERS = KD.READY_LAYERS
NPTXO_NEVER_CALL = KD.NPTXO_NEVER_CALL
is_kernel_pointer = KD.is_kernel_pointer
is_page_aligned = KD._is_page_aligned


def fail(code: str, message: str, exit_code: int = EXIT_MISMATCH) -> None:
    raise VerifyError(code, message, exit_code)


def _check(condition: bool, code: str, message: str) -> None:
    if not condition:
        fail(code, message, EXIT_MISMATCH)


class _DuplicateKeyError(Exception):
    pass


def _pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise _DuplicateKeyError(key)
        out[key] = value
    return out


def _reject_constant(value: str) -> Any:
    raise ValueError(f"invalid JSON constant: {value}")


def _require_dict(
    value: Any,
    label: str,
    required: set[str],
    optional: set[str] | None = None,
) -> dict[str, Any]:
    if not isinstance(value, dict):
        fail("K2_INPUT", f"{label} must be a JSON object", EXIT_INPUT)
    allowed = required | (optional or set())
    keys = set(value)
    missing = sorted(required - keys)
    if missing:
        fail("K2_INPUT", f"{label} is missing keys: {missing}", EXIT_INPUT)
    extra = sorted(keys - allowed)
    if extra:
        fail("K2_INPUT", f"{label} has unknown keys: {extra}", EXIT_INPUT)
    return value


def _parse_u64(value: Any, label: str) -> int:
    if isinstance(value, bool):
        fail("K2_INPUT", f"{label} must be an unsigned integer, not bool", EXIT_INPUT)
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and HEX_VALUE_RE.fullmatch(value.strip()):
        try:
            number = int(value.strip(), 16)
        except ValueError:
            fail("K2_INPUT", f"{label} is not valid hexadecimal", EXIT_INPUT)
    else:
        fail(
            "K2_INPUT",
            f"{label} must be a JSON integer or 0x-prefixed hex string",
            EXIT_INPUT,
        )
    if number < 0 or number > U64_MAX:
        fail("K2_INPUT", f"{label} is outside the u64 range", EXIT_INPUT)
    return number


def _check_forbidden(value: Any) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str) and key.lower() in FORBIDDEN_KEYS:
                fail(
                    "K2_FORBIDDEN",
                    f"forbidden field {key!r}; K2 verifier accepts scalar observations only",
                    EXIT_MISMATCH,
                )
            _check_forbidden(item)
    elif isinstance(value, list):
        for item in value:
            _check_forbidden(item)


def normalize_observation(obj: Any) -> dict[str, Any]:
    """Validate the strict input schema and return normalized scalar values."""
    if not isinstance(obj, dict):
        fail("K2_INPUT", "top-level JSON value must be an object", EXIT_INPUT)
    _check_forbidden(obj)
    _require_dict(
        obj,
        "input",
        {"schema", "firmware", "sysentvec", "sysent", "ops", "pmap", "vmid6"},
        {"bases", "build_string", "record_only"},
    )

    schema = obj["schema"]
    if schema != SCHEMA:
        fail("K2_INPUT", f"schema {schema!r} != {SCHEMA!r}", EXIT_INPUT)
    firmware = obj["firmware"]
    if firmware != "14.42":
        fail("K2_INPUT", f"unsupported firmware {firmware!r}; only 14.42 is accepted", EXIT_INPUT)
    spec = SPECS["14.42"]

    sysentvec = _require_dict(obj["sysentvec"], "sysentvec", {"sv_size", "sv_table"})
    normalized: dict[str, Any] = {
        "sysentvec": {
            "sv_size": _parse_u64(sysentvec["sv_size"], "sysentvec.sv_size"),
            "sv_table": _parse_u64(sysentvec["sv_table"], "sysentvec.sv_table"),
        }
    }

    sysent_raw = _require_dict(
        obj["sysent"],
        "sysent",
        {str(number) for number in spec["selected_sysent"]},
    )
    sysent: dict[str, dict[str, int]] = {}
    for number in sorted(spec["selected_sysent"]):
        key = str(number)
        item = _require_dict(
            sysent_raw[key], f"sysent.{key}", {"narg", "handler"}
        )
        sysent[key] = {
            "narg": _parse_u64(item["narg"], f"sysent.{key}.narg"),
            "handler": _parse_u64(item["handler"], f"sysent.{key}.handler"),
        }
    normalized["sysent"] = sysent

    ops_raw = _require_dict(obj["ops"], "ops", {"pipe_ops", "shmops"})
    ops: dict[str, list[int]] = {}
    for name in ("pipe_ops", "shmops"):
        values = ops_raw[name]
        if not isinstance(values, list):
            fail("K2_INPUT", f"ops.{name} must be an array", EXIT_INPUT)
        ops[name] = [_parse_u64(value, f"ops.{name}[{index}]") for index, value in enumerate(values)]
    normalized["ops"] = ops

    pmap = _require_dict(obj["pmap"], "pmap", {"pm_pml4", "pm_cr3", "dmap1", "dmap2"})
    normalized["pmap"] = {
        "pm_pml4": _parse_u64(pmap["pm_pml4"], "pmap.pm_pml4"),
        "pm_cr3": _parse_u64(pmap["pm_cr3"], "pmap.pm_cr3"),
        "dmap1": _parse_u64(pmap["dmap1"], "pmap.dmap1"),
        "dmap2": _parse_u64(pmap["dmap2"], "pmap.dmap2"),
    }

    vmid6 = _require_dict(obj["vmid6"], "vmid6", {"q0", "q5", "q6", "q7", "q8", "q9"})
    normalized["vmid6"] = {
        key: _parse_u64(vmid6[key], f"vmid6.{key}")
        for key in ("q0", "q5", "q6", "q7", "q8", "q9")
    }

    if "bases" in obj:
        bases = _require_dict(obj["bases"], "bases", {"text", "data"})
        normalized["bases"] = {
            "text": _parse_u64(bases["text"], "bases.text"),
            "data": _parse_u64(bases["data"], "bases.data"),
        }
    else:
        normalized["bases"] = None

    if "build_string" in obj:
        value = obj["build_string"]
        if not isinstance(value, str):
            fail("K2_INPUT", "build_string must be a string", EXIT_INPUT)
        normalized["build_string"] = value
    else:
        normalized["build_string"] = None

    record_only: dict[str, int | None] = {
        "security_flags": None,
        "stack_guard": None,
    }
    if "record_only" in obj:
        ro_raw = _require_dict(
            obj["record_only"], "record_only", set(), {"security_flags", "stack_guard"}
        )
        for key in ("security_flags", "stack_guard"):
            if key in ro_raw:
                record_only[key] = _parse_u64(ro_raw[key], f"record_only.{key}")
    normalized["record_only"] = record_only
    return normalized


def _anchor_slide(va: int, static_va: int, label: str) -> int:
    if not is_kernel_pointer(va):
        fail("K2_RANGE", f"{label} {va:#x} is not a canonical kernel pointer", EXIT_MISMATCH)
    slide = va - static_va
    if slide < 0:
        fail("K2_ANCHOR_MISMATCH", f"{label} gives a negative slide", EXIT_MISMATCH)
    if slide > U64_MAX:
        fail("K2_ANCHOR_MISMATCH", f"{label} slide overflows u64", EXIT_MISMATCH)
    if slide & 0xFFF:
        fail("K2_ANCHOR_MISMATCH", f"{label} slide {slide:#x} is not page aligned", EXIT_MISMATCH)
    return slide


def verify_observation(obj: Any) -> dict[str, Any]:
    """Verify a K2 scalar observation and return a JSON-safe result."""
    obs = normalize_observation(obj)
    spec = SPECS["14.42"]
    static_text_base = spec["static_text_base"]
    static_data_base = spec["static_data_base"]
    selected_sysent = spec["selected_sysent"]

    for name in ("pipe_ops", "shmops"):
        expected_len = len(spec["ops"][name]["q"])
        if len(obs["ops"][name]) != expected_len:
            fail(
                "OPS_MISMATCH",
                f"{name} length {len(obs['ops'][name])} != {expected_len}",
                EXIT_MISMATCH,
            )

    anchors: dict[str, Any] = {}
    slides: list[tuple[str, int]] = []

    sv_slide = _anchor_slide(
        obs["sysentvec"]["sv_table"],
        static_data_base + SYSENT_TABLE_OFF,
        "sysentvec.sv_table",
    )
    anchors["sysentvec_sv_table"] = {
        "class": "data_pointer",
        "slide": hex(sv_slide),
        "passed": True,
    }
    slides.append(("sysentvec.sv_table", sv_slide))

    pipe_q0_off = spec["ops"]["pipe_ops"]["q"][0]
    pipe_slide = _anchor_slide(
        obs["ops"]["pipe_ops"][0],
        static_text_base + pipe_q0_off,
        "ops.pipe_ops[0]",
    )
    anchors["pipe_ops_q0"] = {
        "class": "text_pointer",
        "slide": hex(pipe_slide),
        "passed": True,
    }
    slides.append(("ops.pipe_ops[0]", pipe_slide))

    shm_q0_off = spec["ops"]["shmops"]["q"][0]
    shm_slide = _anchor_slide(
        obs["ops"]["shmops"][0],
        static_text_base + shm_q0_off,
        "ops.shmops[0]",
    )
    anchors["shmops_q0"] = {
        "class": "text_pointer",
        "slide": hex(shm_slide),
        "passed": True,
    }
    slides.append(("ops.shmops[0]", shm_slide))

    sysent_anchors: dict[str, Any] = {}
    for number in sorted(selected_sysent):
        key = str(number)
        item = selected_sysent[number]
        handler = obs["sysent"][key]["handler"]
        slide = _anchor_slide(
            handler,
            static_text_base + item["off"],
            f"sysent[{key}].handler",
        )
        sysent_anchors[key] = {
            "class": "text_pointer",
            "slide": hex(slide),
            "passed": True,
        }
        slides.append((f"sysent[{key}].handler", slide))
    anchors["sysent"] = sysent_anchors

    first_name, first_slide = slides[0]
    disagree = [(name, slide) for name, slide in slides if slide != first_slide]
    if disagree:
        fail(
            "K2_ANCHOR_MISMATCH",
            f"anchor slides disagree: {first_name}={first_slide:#x}, "
            + ", ".join(f"{name}={slide:#x}" for name, slide in disagree),
            EXIT_MISMATCH,
        )
    anchors["agree"] = True
    slide = first_slide

    text_base = static_text_base + slide
    data_base = static_data_base + slide
    if (
        text_base > U64_MAX
        or data_base > U64_MAX
        or text_base < 0
        or data_base < 0
        or (text_base & 0xFFF)
        or (data_base & 0xFFF)
        or not is_kernel_pointer(text_base)
        or not is_kernel_pointer(data_base)
    ):
        fail("K2_BASE_MISMATCH", f"derived bases {text_base:#x}/{data_base:#x} are invalid", EXIT_MISMATCH)
    if data_base - text_base != 0xCE0000:
        fail(
            "K2_BASE_MISMATCH",
            f"derived data/text gap {data_base - text_base:#x} != 0xce0000",
            EXIT_MISMATCH,
        )

    bases_supplied = obs["bases"] is not None
    bases_check: dict[str, Any] = {
        "passed": True,
        "supplied": bases_supplied,
        "derived_text": hex(text_base),
        "derived_data": hex(data_base),
    }
    if bases_supplied:
        if (
            obs["bases"]["text"] != text_base
            or obs["bases"]["data"] != data_base
        ):
            fail(
                "K2_BASE_MISMATCH",
                f"supplied bases {obs['bases']['text']:#x}/{obs['bases']['data']:#x} "
                f"!= derived {text_base:#x}/{data_base:#x}",
                EXIT_MISMATCH,
            )
        bases_check["observed_text"] = hex(obs["bases"]["text"])
        bases_check["observed_data"] = hex(obs["bases"]["data"])

    # sysentvec
    if obs["sysentvec"]["sv_size"] != SYSENT_COUNT:
        fail(
            "SYSENT_MISMATCH",
            f"sysentvec.sv_size {obs['sysentvec']['sv_size']} != {SYSENT_COUNT}",
            EXIT_MISMATCH,
        )
    expected_sv_table = data_base + SYSENT_TABLE_OFF
    if obs["sysentvec"]["sv_table"] != expected_sv_table:
        fail(
            "SYSENT_MISMATCH",
            f"sysentvec.sv_table {obs['sysentvec']['sv_table']:#x} != {expected_sv_table:#x}",
            EXIT_MISMATCH,
        )
    sysentvec_check = {
        "passed": True,
        "sv_size": obs["sysentvec"]["sv_size"],
        "sv_table": hex(obs["sysentvec"]["sv_table"]),
        "expected_sv_table": hex(expected_sv_table),
    }

    # selected sysent entries
    sysent_selected: dict[str, Any] = {}
    for number in sorted(selected_sysent):
        key = str(number)
        item = selected_sysent[number]
        got = obs["sysent"][key]
        expected_handler = text_base + item["off"]
        if not (text_base <= got["handler"] < data_base):
            fail(
                "K2_RANGE",
                f"sysent[{key}].handler {got['handler']:#x} is outside the derived text range",
                EXIT_MISMATCH,
            )
        if got["narg"] != item["narg"]:
            fail(
                "SYSENT_MISMATCH",
                f"sysent[{key}].narg {got['narg']} != {item['narg']}",
                EXIT_MISMATCH,
            )
        if got["handler"] != expected_handler:
            fail(
                "SYSENT_MISMATCH",
                f"sysent[{key}].handler {got['handler']:#x} != {expected_handler:#x}",
                EXIT_MISMATCH,
            )
        sysent_selected[key] = {
            "name": item["name"],
            "narg": got["narg"],
            "handler": hex(got["handler"]),
            "expected_handler": hex(expected_handler),
        }
    sysent_check = {"passed": True, "selected": sysent_selected}

    # pipe_ops and shmops
    ops_check: dict[str, Any] = {"passed": True}
    for name in ("pipe_ops", "shmops"):
        expected_offsets = spec["ops"][name]["q"]
        qwords = obs["ops"][name]
        expected = [text_base + off for off in expected_offsets]
        for value, want in zip(qwords, expected):
            if not (text_base <= value < data_base):
                fail(
                    "K2_RANGE",
                    f"{name} qword {value:#x} is outside the derived text range",
                    EXIT_MISMATCH,
                )
            if value != want:
                fail("OPS_MISMATCH", f"{name} qword {value:#x} != {want:#x}", EXIT_MISMATCH)
        ops_check[name] = {
            "qwords": [hex(value) for value in qwords],
            "expected": [hex(value) for value in expected],
        }

    # pmap / DMAP formula
    pm_pml4 = obs["pmap"]["pm_pml4"]
    pm_cr3 = obs["pmap"]["pm_cr3"]
    dmap1 = obs["pmap"]["dmap1"]
    dmap2 = obs["pmap"]["dmap2"]
    if not is_kernel_pointer(pm_pml4) or not is_page_aligned(pm_pml4):
        fail("K2_RANGE", f"pm_pml4 {pm_pml4:#x} is not canonical/page aligned", EXIT_MISMATCH)
    if pm_cr3 == 0 or not is_page_aligned(pm_cr3):
        fail("PMAP_MISMATCH", f"pm_cr3 {pm_cr3:#x} is not a nonzero page-aligned value", EXIT_MISMATCH)
    if dmap1 > 0x1FF or dmap2 > 0x1FF:
        fail("PMAP_MISMATCH", f"dmap1/dmap2 out of range: {dmap1:#x}/{dmap2:#x}", EXIT_MISMATCH)
    diff = (pm_pml4 - pm_cr3) & U64_MASK
    formula = DMAP_BASE | (dmap1 << 39) | (dmap2 << 30)
    if diff != formula:
        fail(
            "PMAP_MISMATCH",
            f"pm_pml4-pm_cr3 {diff:#x} != dmap formula {formula:#x}",
            EXIT_MISMATCH,
        )
    if not is_kernel_pointer(diff):
        fail("K2_RANGE", f"dmap {diff:#x} is not a canonical kernel pointer", EXIT_MISMATCH)
    pmap_check = {
        "passed": True,
        "pm_pml4": hex(pm_pml4),
        "pm_cr3": hex(pm_cr3),
        "dmap1": dmap1,
        "dmap2": dmap2,
        "dmap": hex(diff),
        "formula": hex(formula),
    }

    # vmid6 shape
    vmid = obs["vmid6"]
    if vmid["q5"] != vmid["q6"] or vmid["q5"] == 0 or not is_page_aligned(vmid["q5"]):
        fail("VMID_MISMATCH", "vmid6 q5/q6 must be equal, nonzero, and page aligned", EXIT_MISMATCH)
    for field in ("q7", "q9"):
        if not is_kernel_pointer(vmid[field]):
            fail("K2_RANGE", f"vmid6.{field} {vmid[field]:#x} is not canonical", EXIT_MISMATCH)
    vmid_check = {
        "passed": True,
        **{key: hex(vmid[key]) for key in ("q0", "q5", "q6", "q7", "q8", "q9")},
    }

    # optional build string
    build_supplied = obs["build_string"] is not None
    build_check: dict[str, Any] = {"passed": True, "supplied": build_supplied}
    if build_supplied:
        value = obs["build_string"]
        try:
            encoded = value.encode("ascii")
        except UnicodeEncodeError:
            fail("BUILD_MISMATCH", "build string is not ASCII", EXIT_MISMATCH)
        if not encoded or len(encoded) > 128 or b"\x00" in encoded:
            fail("BUILD_MISMATCH", "build string length/content is invalid", EXIT_MISMATCH)
        if value != spec["build_string"]:
            fail("BUILD_MISMATCH", f"build string {value!r} mismatch", EXIT_MISMATCH)
        build_check["string"] = value

    record = obs["record_only"]
    result = {
        "schema": SCHEMA,
        "tool": TOOL,
        "ok": True,
        "firmware": "14.42",
        "derived": {
            "slide": hex(slide),
            "text_base": hex(text_base),
            "data_base": hex(data_base),
            "data_text_gap": hex(data_base - text_base),
            "sysentvec_va": hex(data_base + SYSENT_VEC_OFF),
            "sysent_table_va": hex(data_base + SYSENT_TABLE_OFF),
            "dmap": hex(diff),
        },
        "anchors": anchors,
        "checks": {
            "bases": bases_check,
            "sysentvec": sysentvec_check,
            "sysent": sysent_check,
            "ops": ops_check,
            "pmap_dmap": pmap_check,
            "vmid6": vmid_check,
            "build": build_check,
            "ranges": {"passed": True},
        },
        "record_only": {
            "security_flags": hex(record["security_flags"]) if record["security_flags"] is not None else None,
            "stack_guard": hex(record["stack_guard"]) if record["stack_guard"] is not None else None,
            "clean_boot_baseline_known": False,
            "used_as_prewrite_gate": False,
            "note": "record only; never gate a pre-write step on security_flags == 0x17",
        },
        "computed": {
            "all_checks_passed": True,
            "readiness_changed": False,
            "ready_layers": dict(READY_LAYERS),
            "never_call": NPTXO_NEVER_CALL,
            "note": "offline scalar verification only; no console, kernel text bytes, or write",
        },
    }
    return result


def load_observation(source: str) -> dict[str, Any]:
    if source == "-":
        raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
    else:
        try:
            with Path(source).open("rb") as handle:
                raw = handle.read(MAX_INPUT_BYTES + 1)
        except OSError as exc:
            fail("K2_INPUT", f"cannot read {source}: {exc}", EXIT_INPUT)
    if len(raw) > MAX_INPUT_BYTES:
        fail(
            "K2_INPUT",
            f"input exceeds {MAX_INPUT_BYTES} bytes",
            EXIT_INPUT,
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        fail("K2_INPUT", f"input is not UTF-8: {exc}", EXIT_INPUT)
    try:
        obj = json.loads(
            text,
            object_pairs_hook=_pairs_hook,
            parse_constant=_reject_constant,
        )
    except _DuplicateKeyError as exc:
        fail("K2_INPUT", f"duplicate JSON key: {exc}", EXIT_INPUT)
    except (json.JSONDecodeError, ValueError) as exc:
        fail("K2_INPUT", f"invalid JSON: {exc}", EXIT_INPUT)
    if not isinstance(obj, dict):
        fail("K2_INPUT", "top-level JSON value must be an object", EXIT_INPUT)
    return obj


def print_human(result: dict[str, Any]) -> None:
    derived = result["derived"]
    print(
        f"PASS K2 readback 14.42 slide={derived['slide']} "
        f"text={derived['text_base']} data={derived['data_base']}"
    )
    print("  anchors: agree (data + text independent anchors)")
    print("  checks: sysentvec/sysent/ops/pmap_dmap/vmid6/build/ranges PASS")
    security = result["record_only"]["security_flags"]
    print(f"  security_flags={security} (record only; never a pre-write gate)")
    print("  readiness unchanged; exploit layers remain NOT READY")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify scalar K2 readback observations for PS5 14.42 (offline)."
    )
    parser.add_argument(
        "--input",
        required=True,
        metavar="PATH",
        help="observation JSON path, or - for stdin",
    )
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = parser.parse_args(argv)

    try:
        result = verify_observation(load_observation(args.input))
        if args.json:
            print(json.dumps(result, sort_keys=True, ensure_ascii=False))
        else:
            print_human(result)
        return EXIT_OK
    except VerifyError as exc:
        if args.json:
            print(
                json.dumps(
                    {
                        "schema": SCHEMA,
                        "tool": TOOL,
                        "ok": False,
                        "error": {"code": exc.code, "message": exc.message},
                    },
                    sort_keys=True,
                )
            )
        else:
            print(f"FAIL {exc.code}: {exc.message}", file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    sys.exit(main())
