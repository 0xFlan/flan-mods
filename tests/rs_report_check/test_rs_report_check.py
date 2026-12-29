#!/usr/bin/env python3.11
"""Unit tests for rs_report_check and schema/master synchronization."""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RETAIL = Path(__file__).resolve().parents[2]
REPO = RETAIL.parent
TOOL = RETAIL / "tools" / "rs_report_check.py"
SCHEMAS = RETAIL / "schemas"
MASTER = REPO / "docs" / "flan-swarm-2026-12-28" / "wave9" / "01-flans-jailbreak-v1-master-spec.md"

T3_SCHEMA = SCHEMAS / "rs-t3-report.schema.json"
PREK3_SCHEMA = SCHEMAS / "rs-prek3-report.schema.json"
APPROVAL_SCHEMA = SCHEMAS / "rs-stage-approval.schema.json"
RUN_SCHEMA = SCHEMAS / "rs-stage-run.schema.json"
REGISTRY = SCHEMAS / "rs-gate-registry.json"


def load_tool():
    spec = importlib.util.spec_from_file_location("rs_report_check", TOOL)
    module = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(module)
    return module


rc = load_tool()


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def default_values(schema: dict) -> dict:
    layout_names = [entry["name"] for entry in schema["x-layout"]]
    props = schema["properties"]
    req = schema.get("x-pass-requirements", {})
    values: dict = {}
    for name in layout_names:
        prop = props[name]
        if "const" in prop:
            values[name] = prop["const"]
        elif prop.get("type") == "string":
            pattern = prop.get("pattern", "")
            match = re.fullmatch(r"\^\[0-9a-f\]\{(\d+)\}\$", pattern)
            zero_match = re.fullmatch(r"\^0\{(\d+)\}\$", pattern)
            if zero_match:
                values[name] = "0" * int(zero_match.group(1))
            elif match:
                values[name] = "1" * int(match.group(1))
            else:
                values[name] = "fixture"
        else:
            values[name] = prop.get("minimum", 0)
    fmt = schema["format"]
    values["status_code"] = 0
    values["phase_mask"] = req["phase_mask"]
    values["flags"] = req["flags_mask"]
    values["exit_code"] = 0
    if fmt == "rs-t3-report/1":
        values["gc_abi_id"] = "gc-abi-fixture"
        values["marker_a"] = "11" * 16
        values["marker_b"] = "22" * 16
        values["guard"] = "33" * 16
        values["marker_b_readback"] = values["marker_b"]
        values["vmid"] = 1
    elif fmt == "rs-prek3-report/1":
        values["leaf_shape"] = 1
        values["leaf_count"] = 8
        values["tlb_invalidation_count"] = 2
        values["stub_sha256"] = "ab" * 32
        values["nonce"] = "0123456789abcdef"
        values["nonce_returned"] = values["nonce"]
        values["code_paddr"] = 0x10000000
        values["data_paddr"] = 0x10004000
        values["code_dmap"] = 0x20000000
        values["data_dmap"] = 0x20004000
        values["dmap1"] = 0x11111111
        values["dmap2"] = 0x22222222
        values["vma_prot_alloc"] = 3
        values["vma_prot_final"] = 3
    return values


def build_record(schema: dict, overrides: dict | None = None) -> bytes:
    overrides = dict(overrides or {})
    values = default_values(schema)
    fmt = schema["format"]
    if fmt == "rs-t3-report/1":
        if "marker_b" in overrides and "marker_b_readback" not in overrides:
            values["marker_b_readback"] = overrides["marker_b"]
        if "status_code" in overrides and overrides["status_code"] != 0:
            values["marker_b_readback"] = "00" * 16
    elif fmt == "rs-prek3-report/1":
        if "nonce" in overrides and "nonce_returned" not in overrides:
            values["nonce_returned"] = overrides["nonce"]
        if "code_paddr" in overrides and "data_paddr" not in overrides:
            data = overrides["code_paddr"]
            values["data_paddr"] = (int(data, 16) if isinstance(data, str) else data) + 0x4000
        if "status_code" in overrides and overrides["status_code"] != 0:
            values["nonce_returned"] = "0000000000000000"
    values.update(overrides)
    out = bytearray()
    for entry in schema["x-layout"]:
        name, size, kind = entry["name"], entry["size"], entry["type"]
        value = values[name]
        if kind == "bytes":
            if isinstance(value, str):
                if entry.get("encoding") == "ascii-nul-padded":
                    raw = value.encode("ascii")
                elif entry.get("encoding") == "zero":
                    raw = bytes.fromhex(value) if value else b"\x00" * size
                else:
                    raw = bytes.fromhex(value)
            else:
                raw = bytes(value)
            if len(raw) > size:
                raise ValueError(f"{name}: {len(raw)} bytes > {size}")
            if entry.get("encoding") == "ascii-nul-padded":
                raw = raw.ljust(size, b"\x00")
            if len(raw) != size:
                raise ValueError(f"{name}: raw field must be exactly {size} bytes")
        else:
            if isinstance(value, str):
                value = int(value, 16)
            raw = int(value).to_bytes(size, "little")
        out += raw
    return bytes(out)


def codes(errors: list[dict]) -> set[str]:
    return {error["code"] for error in errors}


def parse_master_report_tables() -> dict[str, list[dict]]:
    tables: dict[str, list[dict]] = {"rs-t3-report/1": [], "rs-prek3-report/1": []}
    current = None
    for line in MASTER.read_text(encoding="utf-8").splitlines():
        if line.startswith("`rs-t3-report/1`"):
            current = "rs-t3-report/1"
            continue
        if line.startswith("`rs-prek3-report/1`"):
            current = "rs-prek3-report/1"
            continue
        if line.startswith("**Gate registry"):
            break
        if current is None:
            continue
        match = re.match(
            r"^\| `0x([0-9A-Fa-f]{2})` \| (\d+) \| (u\d+|bytes) \| `([A-Za-z0-9_]+)` \| (.*) \|$",
            line,
        )
        if match:
            tables[current].append(
                {
                    "offset": int(match.group(1), 16),
                    "size": int(match.group(2)),
                    "type": match.group(3),
                    "name": match.group(4),
                    "contract": match.group(5),
                }
            )
    return tables


def parse_status_codes(contract: str) -> dict[str, str]:
    result = {}
    for part in contract.split(", "):
        number, name = part.split(" ", 1)
        result[str(int(number))] = name.strip()
    return result


def parse_bits(contract: str) -> tuple[dict[str, str], int]:
    match = re.search(r"bits 0\.\.(\d+) = (.+?); pass `0x([0-9a-f]+)`", contract)
    assert match is not None, contract
    names = [name.strip().strip("`") for name in match.group(2).split(", ")]
    bits = {str(index): name for index, name in enumerate(names)}
    return bits, int(match.group(3), 16)


def parse_gate_table_ids() -> set[str]:
    text = MASTER.read_text(encoding="utf-8")
    start = text.index("**Gate registry (single source of truth")
    end = text.index("Any approval or run row for a gate not in this table")
    ids: set[str] = set()
    for line in text[start:end].splitlines():
        if line.startswith("| `"):
            first_cell = line.split("|")[1]
            ids.update(re.findall(r"`([^`]+)`", first_cell))
    return ids


def parse_master_stage_extras() -> dict[str, list[str]]:
    text = MASTER.read_text(encoding="utf-8")
    start = text.index("**Required `stage_extras`")
    end = text.index("Other `approval extras`")
    mapping: dict[str, list[str]] = {}
    for line in text[start:end].splitlines():
        if not line.startswith("| `"):
            continue
        cells = line.split("|")
        gates = re.findall(r"`([^`]+)`", cells[1])
        keys = re.findall(r"`([^`]+)`", cells[2])
        for gate in gates:
            mapping[gate] = keys
    return mapping


class ReportCheckTests(unittest.TestCase):
    def setUp(self) -> None:
        self.t3 = load_json(T3_SCHEMA)
        self.prek3 = load_json(PREK3_SCHEMA)

    def test_valid_t3_and_prek3_records_pass(self) -> None:
        for schema in (self.t3, self.prek3):
            self.assertEqual(rc.validate_schema(schema), [])
            record = build_record(schema)
            self.assertEqual(len(record), 128)
            self.assertEqual(rc.validate_report_record(schema, record), [])

    def test_prek3_both_leaf_shapes_pass(self) -> None:
        shape1 = build_record(self.prek3, {"leaf_shape": 1, "leaf_count": 8})
        shape2 = build_record(self.prek3, {"leaf_shape": 2, "leaf_count": 2})
        self.assertEqual(rc.validate_report_record(self.prek3, shape1), [])
        self.assertEqual(rc.validate_report_record(self.prek3, shape2), [])

    def test_wrong_size_rejected(self) -> None:
        record = build_record(self.t3)
        for data in (record[:-1], record + b"\x00", b""):
            self.assertEqual(codes(rc.validate_report_record(self.t3, data)), {"RECORD_SIZE"})

    def test_bad_magic_and_version_rejected(self) -> None:
        bad_magic = build_record(self.t3, {"magic": 0x12345678})
        errors = rc.validate_report_record(self.t3, bad_magic)
        self.assertIn(("FIELD_CONST", "magic"), {(e["code"], e["field"]) for e in errors})
        bad_version = build_record(self.t3, {"version": 2})
        errors = rc.validate_report_record(self.t3, bad_version)
        self.assertIn(("FIELD_CONST", "version"), {(e["code"], e["field"]) for e in errors})

    def test_unknown_status_and_out_of_range(self) -> None:
        bad_status = build_record(self.t3, {"status_code": 99})
        self.assertIn("FIELD_STATUS", codes(rc.validate_report_record(self.t3, bad_status)))
        bad_flags = build_record(self.t3, {"flags": 70000})
        self.assertIn("FIELD_RANGE", codes(rc.validate_report_record(self.t3, bad_flags)))
        bad_tlb = build_record(self.prek3, {"status_code": 1, "tlb_invalidation_count": 1})
        self.assertIn("FIELD_RANGE", codes(rc.validate_report_record(self.prek3, bad_tlb)))

    def test_prek3_leaf_shape_count_mismatch_rejected(self) -> None:
        mismatch = build_record(self.prek3, {"leaf_shape": 1, "leaf_count": 2})
        errors = rc.validate_report_record(self.prek3, mismatch)
        self.assertIn(("FIELD_RELATION", "leaf_count"), {(e["code"], e["field"]) for e in errors})
        reverse = build_record(self.prek3, {"leaf_shape": 2, "leaf_count": 8})
        self.assertIn("FIELD_RELATION", codes(rc.validate_report_record(self.prek3, reverse)))

    def test_pass_requirements_enforced(self) -> None:
        t3_bad_phase = build_record(self.t3, {"phase_mask": 0x00F0})
        self.assertIn("FIELD_PASS_REQUIREMENT", codes(rc.validate_report_record(self.t3, t3_bad_phase)))
        t3_bad_flags = build_record(self.t3, {"flags": 0x0FFE})
        self.assertIn("FIELD_PASS_REQUIREMENT", codes(rc.validate_report_record(self.t3, t3_bad_flags)))
        t3_marker = build_record(self.t3, {"marker_b_readback": "44" * 16})
        self.assertIn("FIELD_RELATION", codes(rc.validate_report_record(self.t3, t3_marker)))
        prek3_nonce = build_record(self.prek3, {"nonce_returned": "fedcba9876543210"})
        self.assertIn("FIELD_RELATION", codes(rc.validate_report_record(self.prek3, prek3_nonce)))

    def test_prek3_pass_paddr_alignment_and_contiguity(self) -> None:
        shape2_unaligned = build_record(
            self.prek3,
            {"leaf_shape": 2, "leaf_count": 2, "code_paddr": 0x10001000, "data_paddr": 0x10005000},
        )
        self.assertIn("FIELD_ALIGNMENT", codes(rc.validate_report_record(self.prek3, shape2_unaligned)))
        noncontiguous = build_record(self.prek3, {"code_paddr": 0x10000000, "data_paddr": 0x10008000})
        self.assertIn("FIELD_RELATION", codes(rc.validate_report_record(self.prek3, noncontiguous)))

    def test_failing_records_skip_pass_requirements(self) -> None:
        t3_fail = build_record(
            self.t3,
            {"status_code": 4, "phase_mask": 0x000F, "flags": 0, "exit_code": 7},
        )
        self.assertEqual(rc.validate_report_record(self.t3, t3_fail), [])
        prek3_fail = build_record(
            self.prek3,
            {
                "status_code": 3,
                "phase_mask": 0x07,
                "flags": 0x0001,
                "exit_code": 5,
                "code_paddr": 0x10001000,
                "data_paddr": 0x10008000,
            },
        )
        self.assertEqual(rc.validate_report_record(self.prek3, prek3_fail), [])

    def test_gc_abi_id_ascii_and_nul_padding(self) -> None:
        bad_tail = build_record(self.t3, {"gc_abi_id": "gc"}).replace(
            b"gc" + b"\x00" * 14, b"gc" + b"\x00" * 13 + b"x", 1
        )
        self.assertIn("FIELD_TEXT", codes(rc.validate_report_record(self.t3, bad_tail)))

    def test_invalid_schema_layouts_rejected(self) -> None:
        gap = copy.deepcopy(self.t3)
        gap["x-layout"][1]["offset"] = 5
        self.assertIn("SCHEMA_LAYOUT_GAP", codes(rc.validate_schema(gap)))

        overlap = copy.deepcopy(self.t3)
        overlap["x-layout"][1]["offset"] = 0
        self.assertIn("SCHEMA_LAYOUT_OVERLAP", codes(rc.validate_schema(overlap)))

        truncated = copy.deepcopy(self.t3)
        dropped = truncated["x-layout"].pop()
        truncated["properties"].pop(dropped["name"])
        truncated["required"].remove(dropped["name"])
        self.assertEqual(codes(rc.validate_schema(truncated)), {"SCHEMA_LAYOUT_TRUNCATED"})

        bad_type = copy.deepcopy(self.t3)
        bad_type["x-layout"][1]["type"] = "i128"
        self.assertIn("SCHEMA_TYPE", codes(rc.validate_schema(bad_type)))

        bad_fixed = copy.deepcopy(self.t3)
        bad_fixed["fixedBytes"] = 120
        self.assertIn("SCHEMA_FIXED_BYTES", codes(rc.validate_schema(bad_fixed)))

    def test_cli_bin_hex_and_error_exit_codes(self) -> None:
        record = build_record(self.t3)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_path = root / "record.bin"
            hex_path = root / "record.hex"
            bad_path = root / "bad.bin"
            bin_path.write_bytes(record)
            hex_path.write_text(record.hex() + "\n", encoding="ascii")
            bad_path.write_bytes(build_record(self.t3, {"magic": 0}))
            ok = subprocess.run(
                [sys.executable, str(TOOL), "--schema", str(T3_SCHEMA), "--record", str(bin_path), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertTrue(json.loads(ok.stdout)["ok"])
            hex_result = subprocess.run(
                [
                    sys.executable,
                    str(TOOL),
                    "--schema",
                    str(T3_SCHEMA),
                    "--record",
                    str(hex_path),
                    "--format",
                    "hex",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(hex_result.returncode, 0, hex_result.stderr)
            invalid = subprocess.run(
                [sys.executable, str(TOOL), "--schema", str(T3_SCHEMA), "--record", str(bad_path), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(invalid.returncode, 3)
            self.assertFalse(json.loads(invalid.stdout)["ok"])
            missing = subprocess.run(
                [sys.executable, str(TOOL), "--schema", str(root / "missing.json"), "--record", str(bin_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(missing.returncode, 2)


class SchemaSyncTests(unittest.TestCase):
    def setUp(self) -> None:
        self.t3 = load_json(T3_SCHEMA)
        self.prek3 = load_json(PREK3_SCHEMA)
        self.registry = load_json(REGISTRY)
        self.master_tables = parse_master_report_tables()

    def test_report_schema_layouts_match_master_tables(self) -> None:
        for fmt, schema in (("rs-t3-report/1", self.t3), ("rs-prek3-report/1", self.prek3)):
            rows = self.master_tables[fmt]
            self.assertTrue(rows, fmt)
            layout = schema["x-layout"]
            self.assertEqual(len(rows), len(layout), fmt)
            self.assertEqual(schema["fixedBytes"], 128)
            cursor = 0
            for row, entry in zip(rows, layout):
                self.assertEqual(
                    (row["offset"], row["size"], row["type"], row["name"]),
                    (entry["offset"], entry["size"], entry["type"], entry["name"]),
                    fmt,
                )
                self.assertEqual(entry["offset"], cursor, fmt)
                cursor += entry["size"]
                self.assertIn(entry["name"], schema["properties"])
                self.assertIn(entry["name"], schema["required"])
            self.assertEqual(cursor, 128, fmt)
            self.assertEqual(set(schema["properties"]), {row["name"] for row in rows})
            self.assertEqual(set(schema["required"]), {row["name"] for row in rows})

    def test_report_status_codes_and_bits_match_master_tables(self) -> None:
        for fmt, schema in (("rs-t3-report/1", self.t3), ("rs-prek3-report/1", self.prek3)):
            rows = {row["name"]: row for row in self.master_tables[fmt]}
            self.assertEqual(parse_status_codes(rows["status_code"]["contract"]), schema["x-status-codes"])
            phase_bits, phase_pass = parse_bits(rows["phase_mask"]["contract"])
            self.assertEqual(phase_bits, schema["x-phase-bits"])
            self.assertEqual(phase_pass, schema["x-pass-requirements"]["phase_mask"])
            flag_bits, flags_mask = parse_bits(rows["flags"]["contract"])
            self.assertEqual(flag_bits, schema["x-flag-bits"])
            self.assertEqual(flags_mask, schema["x-pass-requirements"]["flags_mask"])
            self.assertEqual(schema["properties"]["phase_mask"]["maximum"], phase_pass)
            self.assertEqual(schema["properties"]["flags"]["maximum"], flags_mask)
            self.assertEqual(schema["properties"]["status_code"]["minimum"], 0)
            self.assertEqual(
                schema["properties"]["status_code"]["maximum"],
                len(schema["x-status-codes"]) - 1,
            )
            self.assertNotIn("const", schema["properties"]["exit_code"])
            self.assertEqual(schema["properties"]["exit_code"]["minimum"], 0)
            self.assertEqual(schema["x-pass-requirements"]["exit_code"], 0)

    def test_prek3_leaf_shape_schema_matches(self) -> None:
        self.assertEqual(self.prek3["properties"]["leaf_shape"]["enum"], [1, 2])
        self.assertEqual(set(self.prek3["properties"]["leaf_count"]["enum"]), {2, 8})
        shapes = self.prek3["x-leaf-shapes"]
        self.assertEqual(shapes["1"]["leaf_count"], 8)
        self.assertEqual(shapes["2"]["leaf_count"], 2)
        self.assertEqual(shapes["2"]["promoted_bytes"], 16384)

    def test_gate_enums_match_registry(self) -> None:
        gates = list(self.registry["gates"].keys())
        self.assertEqual(len(gates), 44)
        for path in (APPROVAL_SCHEMA, RUN_SCHEMA):
            schema = load_json(path)
            self.assertEqual(schema["properties"]["gate"]["enum"], gates, path.name)
        lanes = sorted({entry["lane"] for entry in self.registry["gates"].values()})
        for path in (APPROVAL_SCHEMA, RUN_SCHEMA):
            schema = load_json(path)
            self.assertEqual(sorted(schema["properties"]["lane"]["enum"]), lanes, path.name)

    def test_master_gate_table_and_stage_extras_match_registry(self) -> None:
        self.assertEqual(parse_gate_table_ids(), set(self.registry["gates"]))
        master_extras = parse_master_stage_extras()
        for gate, entry in self.registry["gates"].items():
            expected = entry["stage_extras_required"]
            self.assertEqual(master_extras.get(gate, []), expected, gate)

    def test_docs_mention_wave12_contract_and_na_rule(self) -> None:
        master = MASTER.read_text(encoding="utf-8")
        readme = (REPO / "docs" / "flan-swarm-2026-12-28" / "README.md").read_text(encoding="utf-8")
        for text in (master, readme):
            self.assertIn("rs_report_check.py", text)
            self.assertIn("rs_c0_contract.py", text)
            self.assertIn("n/a-c0.1-boot-id-not-applicable", text)
            self.assertIn("n/a-c0.1-nonce-not-applicable", text)
            self.assertIn("--artifact-map", text)
            self.assertIn("SPEC 8/10", text)
            self.assertIn("DESIGN 7/10", text)
            self.assertIn("CORRECTNESS 8/10", text)
            self.assertIn("QUALITY 7/10", text)
            self.assertIn("HONESTY 9/10", text)
        self.assertIn("hybrid build", master)
        self.assertNotIn("completely original", master.split("## 7.")[1].split("## 8.")[0])


if __name__ == "__main__":
    unittest.main()
