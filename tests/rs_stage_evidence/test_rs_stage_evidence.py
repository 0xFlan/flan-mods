#!/usr/bin/env python3.11
"""Unit tests for the offline rs_stage_evidence tool."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
TOOL = REPO / "tools" / "rs_stage_evidence.py"
_TESTS_DIR = Path(__file__).resolve().parents[1]
if str(_TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(_TESTS_DIR))
import rs_c0_fixtures  # noqa: E402

make_c01_bundle = rs_c0_fixtures.make_c01_bundle
make_c0_row = rs_c0_fixtures.make_c0_row
SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64
SHA_D = "d" * 64
OFFSETS_ID = "offsets-1442-fixture"
OFFSETS_SHA = "e" * 64


def load_tool():
    spec = importlib.util.spec_from_file_location("rs_stage_evidence", TOOL)
    module = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(module)
    return module


se = load_tool()


def gate_hashes(gate: str) -> dict[str, str]:
    mapping = {"bundle": SHA_A, "manifest": SHA_B, "elf": SHA_C, "page": SHA_D}
    return {key: mapping[key] for key in se.GATES[gate]["hash_keys"]}


def gate_registry_id(gate: str) -> str:
    return se.C01_REGISTRY_ID if gate == "C0.1" else se.REGISTRY_ID


def make_stage_extras(gate: str) -> dict:
    extras: dict = {}
    for key in se.GATES[gate].get("stage_extras_required", []):
        if key.endswith("_sha256"):
            extras[key] = SHA_C
        elif key == "nonce_hex":
            extras[key] = "0x0123456789abcdef"
        elif key in ("marker_a_hex", "marker_b_hex", "guard_hex"):
            extras[key] = "0x" + ("11" if key == "marker_a_hex" else "22" if key == "marker_b_hex" else "33") * 16
        elif key == "packet_count":
            extras[key] = 1
        elif key == "leaf_snapshot":
            extras[key] = {"leaf_shape": "4x4KiB", "leaf_count": 8}
        elif key == "gc_abi_id":
            extras[key] = "gc-abi-1442-fixture"
        elif key == "manifest_id":
            extras[key] = "goodpayload"
        else:
            extras[key] = "fixture-value"
    return extras


def make_anchors(gate: str) -> dict:
    hashes = gate_hashes(gate)
    if se.GATES[gate].get("requires_offsets", True):
        return {
            "offsets_id": OFFSETS_ID,
            "offsets_sha256": OFFSETS_SHA,
            "anchorB_base": "0x2acc47e",
        }
    anchors = {
        "bundle_sha256": hashes["bundle"],
        "galberik_commit": "094e2620b6a391f2913b04ed925384de585657e6",
    }
    if "manifest" in hashes:
        anchors["manifest_sha256"] = hashes["manifest"]
    return anchors


def make_approval(gate: str = "C0.1", complete: bool = False) -> dict:
    approval = {
        "schema": se.SCHEMA_APPROVAL,
        "registry_id": gate_registry_id(gate),
        "firmware": se.FIRMWARE,
        "ua_exact": se.UA_EXACT,
        "kernel_build": se.KERNEL_BUILD,
        "kernel_build_offset": se.KERNEL_BUILD_OFFSET,
        "dump_sha256": se.DUMP_14_42_SHA256,
        "gate": gate,
        "stage": gate,
        "lane": se.GATES[gate]["lane"],
        "scope": dict(se.GATES[gate]["scope"]),
        "hashes": gate_hashes(gate),
        "pinned_anchors": make_anchors(gate),
        "status": "APPROVED" if complete else "TEMPLATE_NOT_APPROVED",
        "approval_complete": complete,
        "run_authorized": complete,
        "operator": "Test Operator" if complete else None,
        "approved_utc": "2026-12-28T12:00:00Z" if complete else None,
        "boot_counter": 1 if complete else None,
        "console_state": {
            "fresh_full_power_off_on": True if complete else None,
            "no_game_or_fpkg_open": True if complete else None,
            "not_rest_mode": True if complete else None,
            "firmware_observed": "14.42" if complete else None,
            "ua_observed": (
                "Mozilla/5.0 (PlayStation 5/14.42) AppleWebKit/605.1.15" if complete else None
            ),
            "loader_versions": "none installed" if complete else None,
        },
        "criteria": {
            "pass": ["every expected check is true"] if complete else [],
            "stop": ["any mismatch or bad health stops"] if complete else [],
            "repeat": ["20 fresh boots per lane with a new hash after failure"] if complete else [],
        },
        "stage_extras": make_stage_extras(gate),
    }
    return approval


def make_row(gate: str, approval_sha: str, boot_counter: int = 1, run_id: str | None = None) -> dict:
    token = (run_id or f"run-{gate.lower()}-{boot_counter}").replace("_", "-")
    if se.GATES[gate].get("requires_offsets", True):
        offsets_id, offsets_sha = OFFSETS_ID, OFFSETS_SHA
    else:
        offsets_id, offsets_sha = gate_registry_id(gate), gate_hashes(gate)["bundle"]
    return {
        "schema": se.SCHEMA_RUN,
        "run_id": token,
        "label": f"{gate} test row",
        "mode": "console",
        "result": "PASS",
        "start_utc": "2026-12-28T12:01:00Z",
        "recorded_utc": "2026-12-28T12:01:10Z",
        "notes": "offline fixture",
        "lane": se.GATES[gate]["lane"],
        "gate": gate,
        "stage": gate,
        "boot_counter": boot_counter,
        "approval_sha256": approval_sha,
        "preresult_record_id": {
            "boot_id": f"boot-{boot_counter}",
            "run_sha256": SHA_A,
            "nonce": "nonce-1234",
            "offsets_id": offsets_id,
            "offsets_sha256": offsets_sha,
        },
        "hashes": gate_hashes(gate),
        "scope": dict(se.GATES[gate]["scope"]),
        "checks": {"stage_ok": True},
        "restore": {"objects": {"slot0": "restored"}, "readback_ok": True, "errors": []},
        "health": {
            "post_ok": True,
            "panic": False,
            "reboot": False,
            "storage_repair": False,
            "black_screen": False,
            "hang": False,
        },
        "timings_ms": {"total_ms": 1234, "entry_ms": None},
        "raw_log_path": "/data/rs/evidence.log",
        "raw_log_sha256": SHA_B,
        "operator": "Test Operator",
    }


def k5_rows() -> list[dict]:
    token = "0123456789abcdef0123456789abcdef"
    marker = "fedcba9876543210fedcba9876543210"
    base = {
        "schema": se.SCHEMA_K5_LOG,
        "utc": "2026-12-28T12:00:00Z",
        "token": token,
        "target": "goodpayload",
        "sha256": "ab" * 32,
        "size": 4096,
        "pid": 4321,
        "start_marker": marker,
        "path": "/data/rs/payloads/good.elf",
    }
    return [
        {
            "schema": se.SCHEMA_K5_LOG,
            "event": "loader_refusal",
            "utc": "2026-12-28T12:00:00Z",
            "code": "FL-K5-HASH",
            "target": "badpayload",
            "path": "/data/rs/payloads/bad.elf",
            "launched": False,
            "token_issued": False,
        },
        {"event": "loader_launch", **base},
        {"event": "payload_start", **base},
        {
            "schema": se.SCHEMA_K5_LOG,
            "event": "loader_replay_refusal",
            "utc": "2026-12-28T12:00:01Z",
            "token": token,
            "code": "FL-K5-REPLAY",
            "launched": False,
            "replay_refused": True,
        },
    ]


def k5_result() -> dict:
    launch = k5_rows()[1]
    return {
        "schema": se.SCHEMA_K5_RESULT,
        "status": "RS LOADER OK",
        "token": launch["token"],
        "target": launch["target"],
        "sha256": launch["sha256"],
        "size": launch["size"],
        "pid": launch["pid"],
        "start_marker": launch["start_marker"],
        "replay_refused": True,
    }


def k5_html(payload: dict) -> str:
    body = json.dumps(payload).replace("<", "&lt;").replace(">", "&gt;")
    return (
        "<html><body><h1>RS LOADER OK</h1><pre id=\"k5-result\">"
        + body
        + "</pre></body></html>\n"
    )


class StageEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def write_json(self, name: str, payload: dict) -> Path:
        path = self.dir / name
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return path

    def write_jsonl(self, name: str, rows: list[dict]) -> Path:
        path = self.dir / name
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        return path

    def assert_reject(self, code: str, fn, *args, **kwargs) -> None:
        with self.assertRaises(se.StageEvidenceError) as cm:
            fn(*args, **kwargs)
        self.assertEqual(cm.exception.code, code, f"{cm.exception.code}: {cm.exception.message}")

    def append_gate(
        self,
        log_path: Path,
        gate: str,
        boot_counter: int,
        *,
        result: str = "PASS",
        approval_mutate=None,
        row_mutate=None,
    ) -> dict:
        approval = make_approval(gate, complete=True)
        approval["boot_counter"] = boot_counter
        if approval_mutate:
            approval_mutate(approval)
        approval_path = self.write_json(f"approval-{gate}-{boot_counter}.json", approval)
        approval_sha = hashlib.sha256(approval_path.read_bytes()).hexdigest()
        row = make_row(gate, approval_sha, boot_counter, run_id=f"run-{gate}-{boot_counter}")
        row["result"] = result
        if row_mutate:
            row_mutate(row)
        return se.append_run(approval_path, log_path, row)

    # ------------------------------------------------------------- registry

    def test_gate_registry_mirrors_master_spec(self) -> None:
        expected = {
            "C0.1",
            "G1",
            "B2a",
            "B2b",
            "B2c",
            "B2d",
            "B2e",
            "G2b",
            "G2",
            "T3",
            "K1a",
            "K2",
            "K1b",
            "PK3",
            "K3",
            "K4",
            "K4b",
            "K5",
            "C-K1a",
            "C-K2",
            "C-K1b",
            "C-PK3",
            "C-K3",
            "C-K4",
            "C-K4b",
            "K5-lab",
            "F0",
            "F1",
            "F2",
            "F3",
            "F4",
            "F5",
            "F6",
            "F7",
            "RM-0",
            "RM-1",
            "RM-2",
            "D1",
            "D2",
            "D3",
            "D4",
            "D5",
            "D6",
            "D7",
        }
        self.assertEqual(set(se.GATES), expected)
        self.assertNotIn("T2", se.GATES)
        self.assertNotIn("C-K5", se.GATES)
        for gate, spec in se.GATES.items():
            self.assertIn(spec["lane"], se.LANES, gate)
            for prereq in spec["prerequisites"]:
                self.assertIn(prereq, se.GATES, f"{gate} prereq {prereq}")
            for key, value in spec["scope"].items():
                self.assertIn(key, se.SCOPE_KEYS)
                self.assertIs(value, True)
            self.assertTrue(spec["hash_keys"])
            for key in spec["hash_keys"]:
                self.assertIn(key, {"bundle", "manifest", "elf", "page"})
        self.assertEqual(se.GATES["K5"]["prerequisites"], ["K4b", "G2b"])
        self.assertEqual(se.GATES["K5"]["scope"], {"kernel": True, "loader": True})
        self.assertEqual(se.GATES["K5"]["hash_keys"], ["bundle", "page", "elf"])
        self.assertEqual(se.GATES["K5-lab"]["prerequisites"], ["C-K4b"])
        self.assertEqual(se.GATES["K5-lab"]["lane"], "kernel-loader")
        self.assertEqual(se.GATES["C-K1a"]["prerequisites"], ["T3"])
        self.assertEqual(se.GATES["RM-0"]["prerequisites"], ["D1"])
        self.assertEqual(se.GATES["D5"]["prerequisites"], ["K5"])
        self.assertEqual(se.GATES["D3"]["scope"], {"restmode": True})
        self.assertEqual(se.GATES["G2b"]["prerequisites"], ["B2e"])
        self.assertEqual(se.GATES["G2"]["prerequisites"], ["B2e"])
        self.assertEqual(se.GATES["G2"]["lane"], "entry-bridge")
        for gate in ("B2c", "B2d", "B2e"):
            self.assertIn("B2a", se.GATES[gate]["prerequisites"])
        self.assertEqual(se.GATES["F6"]["prerequisites"], ["F5"])
        self.assertEqual(se.GATES["F7"]["prerequisites"], ["F5"])
        self.assertEqual(se.GATES["G1"]["prerequisites"], ["C0.1"])
        self.assertEqual(se.GATES["G1"]["scope"], {"kernel": True})

    # ------------------------------------------------------------- approval

    def test_templates_are_unapproved_for_every_gate(self) -> None:
        for gate in se.GATES:
            with self.subTest(gate=gate):
                info = se.validate_approval(make_approval(gate, complete=False))
                self.assertEqual(info["gate"], gate)
                self.assertEqual(info["status"], "TEMPLATE_NOT_APPROVED")
                self.assertFalse(info["approval_complete"])
                self.assertFalse(info["run_authorized"])
                self.assertFalse(info["complete"])
                self.assertIn("operator", info["missing_fields"])
                self.assertIn("criteria.pass", info["missing_fields"])
                complete = se.validate_approval(make_approval(gate, complete=True))
                self.assertTrue(complete["complete"])
                self.assertEqual(complete["scope"], {key: key in se.GATES[gate]["scope"] for key in se.SCOPE_KEYS})

    def test_approval_pin_scope_hash_placeholder_and_claim_rejections(self) -> None:
        base = make_approval("C0.1", complete=False)
        safe = make_approval("C0.1", complete=True)

        def mutate(template: dict, old: str, new) -> dict:
            copy_ = copy.deepcopy(template)
            cursor = copy_
            parts = old.split(".")
            for part in parts[:-1]:
                cursor = cursor[part]
            cursor[parts[-1]] = new
            return copy_

        for key, bad in (
            ("registry_id", "14.40-r231030"),
            ("firmware", "14.40"),
            ("ua_exact", "PlayStation 5/14.420"),
            ("kernel_build", "r231030/releases/14.40 Nov 25 2026 02:17:23"),
            ("kernel_build_offset", "0xdd4384"),
            ("dump_sha256", "0" * 64),
        ):
            with self.subTest(pin=key):
                self.assert_reject("PIN_MISMATCH", se.validate_approval, mutate(base, key, bad))

        bad = make_approval("C0.1", complete=True)
        bad["gate"] = "G1"
        bad["registry_id"] = se.REGISTRY_ID
        self.assert_reject("STAGE_MISMATCH", se.validate_approval, bad)

        bad = make_approval("C0.1", complete=True)
        bad["lane"] = "kernel-loader"
        self.assert_reject("LANE_MISMATCH", se.validate_approval, bad)

        bad = make_approval("C0.1", complete=False)
        bad["gate"] = "T2"
        bad["stage"] = "T2"
        self.assert_reject("UNKNOWN_GATE", se.validate_approval, bad)

        bad = make_approval("C0.1", complete=False)
        bad["scope"] = {"arw": True}
        self.assert_reject("SCOPE_MISMATCH", se.validate_approval, bad)

        bad = make_approval("G1", complete=False)
        bad["scope"] = {"kernel": False}
        self.assert_reject("SCOPE_MISMATCH", se.validate_approval, bad)

        bad = make_approval("C0.1", complete=False)
        bad["scope"] = {"bogus": False}
        self.assert_reject("BAD_SCOPE", se.validate_approval, bad)

        bad = make_approval("C0.1", complete=False)
        bad["scope"] = {"arw": "yes"}
        self.assert_reject("BAD_SCOPE", se.validate_approval, bad)

        bad = make_approval("C0.1", complete=False)
        del bad["hashes"]["bundle"]
        self.assert_reject("MISSING_HASH", se.validate_approval, bad)

        bad = make_approval("C0.1", complete=False)
        bad["hashes"]["bundle"] = "XYZ"
        self.assert_reject("BAD_HASH", se.validate_approval, bad)

        bad = make_approval("K5", complete=False)
        del bad["hashes"]["page"]
        self.assert_reject("MISSING_HASH", se.validate_approval, bad)

        bad = make_approval("C0.1", complete=False)
        bad["pinned_anchors"]["anchorB_base"] = "TBD"
        self.assert_reject("PLACEHOLDER", se.validate_approval, bad)

        bad = make_approval("B2a", complete=False)
        del bad["pinned_anchors"]["offsets_sha256"]
        self.assert_reject("BAD_APPROVAL", se.validate_approval, bad)

        # Template cannot claim completion.
        bad = make_approval("C0.1", complete=False)
        bad["approval_complete"] = True
        bad["run_authorized"] = True
        self.assert_reject("APPROVAL_INCONSISTENT", se.validate_approval, bad)

        # APPROVED requires every field.
        bad = make_approval("C0.1", complete=True)
        bad["operator"] = None
        self.assert_reject("APPROVAL_INCOMPLETE", se.validate_approval, bad)

        bad = make_approval("C0.1", complete=True)
        bad["criteria"]["pass"] = []
        self.assert_reject("APPROVAL_INCOMPLETE", se.validate_approval, bad)

        bad = make_approval("C0.1", complete=True)
        bad["criteria"]["stop"] = ["TBD"]
        self.assert_reject("PLACEHOLDER", se.validate_approval, bad)

        bad = make_approval("C0.1", complete=True)
        bad["stage_extras"] = {"gc_abi_id": "TBD"}
        self.assert_reject("PLACEHOLDER", se.validate_approval, bad)

        bad = make_approval("C0.1", complete=True)
        bad["approval_complete"] = True
        bad["run_authorized"] = False
        # Status consistency is evaluated before flag agreement only in ordering;
        # either way this is rejected.
        with self.assertRaises(se.StageEvidenceError):
            se.validate_approval(bad)

        bad = make_approval("C0.1", complete=False)
        bad["ready"] = True
        self.assert_reject("HAND_SET_FLAG", se.validate_approval, bad)

        bad = make_approval("C0.1", complete=True)
        bad["console_state"]["ua_observed"] = "PlayStation 5/14.420"
        self.assert_reject("APPROVAL_PIN_MISMATCH", se.validate_approval, bad)

        for ua in (
            "PlayStation 5/14.42.1",
            "PlayStation 5/14.42beta",
            "PlayStation 5/14.42_extra",
            "PlayStation 5/14.42.",
            "PlayStation 5/14.40",
            "XPlayStation 5/14.42",
        ):
            with self.subTest(ua=ua):
                bad = make_approval("C0.1", complete=True)
                bad["console_state"]["ua_observed"] = ua
                self.assert_reject("APPROVAL_PIN_MISMATCH", se.validate_approval, bad)
        good_ua = make_approval("C0.1", complete=True)
        good_ua["console_state"]["ua_observed"] = "Mozilla/5.0 (PlayStation 5/14.42) AppleWebKit/605.1.15"
        self.assertTrue(se.validate_approval(good_ua)["complete"])

        bad = make_approval("C0.1", complete=True)
        bad["console_state"]["firmware_observed"] = "14.420"
        self.assert_reject("APPROVAL_PIN_MISMATCH", se.validate_approval, bad)

        bad = make_approval("C0.1", complete=True)
        bad["console_state"]["not_rest_mode"] = False
        self.assert_reject("APPROVAL_INCOMPLETE", se.validate_approval, bad)

        bad = make_approval("C0.1", complete=True)
        bad["approved_utc"] = "yesterday"
        self.assert_reject("BAD_TIMESTAMP", se.validate_approval, bad)

        bad = make_approval("C0.1", complete=True)
        bad["boot_counter"] = 0
        self.assert_reject("BAD_APPROVAL", se.validate_approval, bad)

        bad = make_approval("C0.1", complete=False)
        bad["console_state"]["firmware_observed"] = "14.40"
        self.assert_reject("APPROVAL_PIN_MISMATCH", se.validate_approval, bad)

        bad = make_approval("C0.1", complete=True)
        bad["console_state"]["loader_versions"] = "pending"
        self.assert_reject("APPROVAL_INCOMPLETE", se.validate_approval, bad)

        self.assertTrue(se.validate_approval(safe)["complete"])

    # ------------------------------------------------------------- run rows

    def test_append_requires_complete_approval_and_helper_validates(self) -> None:
        log = self.dir / "runs.jsonl"
        template = self.write_json("template.json", make_approval("C0.1", complete=False))
        tsha = hashlib.sha256(template.read_bytes()).hexdigest()
        self.assert_reject(
            "APPROVAL_NOT_APPROVED",
            se.append_run,
            template,
            log,
            make_row("C0.1", tsha, 1),
        )
        self.assertFalse(log.exists())

        complete = make_approval("C0.1", complete=True)
        complete["operator"] = None
        complete_path = self.write_json("badcomplete.json", complete)
        self.assert_reject(
            "APPROVAL_INCOMPLETE",
            se.append_run,
            complete_path,
            log,
            make_row("C0.1", hashlib.sha256(complete_path.read_bytes()).hexdigest(), 1),
        )

        approval_path = self.write_json("ok.json", make_approval("C0.1", complete=True))
        approval_sha = hashlib.sha256(approval_path.read_bytes()).hexdigest()
        out = se.append_run(approval_path, log, make_row("C0.1", approval_sha, 1))
        self.assertTrue(out["ok"])
        self.assertTrue(out["appended"])
        lines = log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0])["run_id"], "run-c0.1-1")
        self.assertEqual(se.sha256_bytes((lines[0] + "\n").encode("utf-8")), out["row_sha256"])
        self.assert_reject(
            "DUPLICATE_RUN",
            se.append_run,
            approval_path,
            log,
            make_row("C0.1", approval_sha, 1),
        )

        other_boot = make_approval("C0.1", complete=True)
        other_boot["boot_counter"] = 2
        other_path = self.write_json("boot2.json", other_boot)
        other_sha = hashlib.sha256(other_path.read_bytes()).hexdigest()
        row = make_row("C0.1", other_sha, 2, run_id="run-c0.1-2")
        row["boot_counter"] = 1
        self.assert_reject("BOOT_COUNTER_MISMATCH", se.append_run, other_path, log, row)

        row = make_row("C0.1", approval_sha, 1, run_id="run-c0.1-2")
        # boot_counter matches approval (1) but boot 1 already has a row
        self.assert_reject("BOOT_ALREADY_USED", se.append_run, approval_path, log, row)

    def test_append_rejects_schema_hash_scope_offsets_and_hand_flags(self) -> None:
        log = self.dir / "runs.jsonl"
        approval_path = self.write_json("ok.json", make_approval("C0.1", complete=True))
        approval_sha = hashlib.sha256(approval_path.read_bytes()).hexdigest()

        row = make_row("C0.1", approval_sha, 1)
        row["approval_sha256"] = SHA_D
        self.assert_reject("APPROVAL_HASH_MISMATCH", se.append_run, approval_path, log, row)

        row = make_row("C0.1", approval_sha, 1)
        row["gate"] = "G1"
        row["stage"] = "G1"
        row["lane"] = "entry-bridge"
        row["scope"] = {"kernel": True}
        row["hashes"] = gate_hashes("G1")
        self.assert_reject("GATE_MISMATCH", se.append_run, approval_path, log, row)

        row = make_row("C0.1", approval_sha, 1)
        row["lane"] = "kernel-loader"
        # lane mismatch fails run schema before approval cross-check
        self.assert_reject("LANE_MISMATCH", se.append_run, approval_path, log, row)

        row = make_row("C0.1", approval_sha, 1)
        row["hashes"]["bundle"] = SHA_D
        self.assert_reject("HASH_MISMATCH", se.append_run, approval_path, log, row)

        row = make_row("C0.1", approval_sha, 1)
        del row["hashes"]["manifest"]
        self.assert_reject("MISSING_HASH", se.append_run, approval_path, log, row)

        row = make_row("C0.1", approval_sha, 1)
        row["scope"] = {"arw": True}
        self.assert_reject("SCOPE_MISMATCH", se.append_run, approval_path, log, row)

        row = make_row("C0.1", approval_sha, 1)
        row["preresult_record_id"]["offsets_id"] = "other-offsets"
        self.assert_reject("OFFSETS_MISMATCH", se.append_run, approval_path, log, row)

        row = make_row("C0.1", approval_sha, 1)
        row["preresult_record_id"]["offsets_sha256"] = SHA_D
        self.assert_reject("OFFSETS_MISMATCH", se.append_run, approval_path, log, row)

        row = make_row("C0.1", approval_sha, 1)
        row["ready"] = True
        self.assert_reject("HAND_SET_FLAG", se.append_run, approval_path, log, row)

        row = make_row("C0.1", approval_sha, 1)
        row["extra"] = "x"
        self.assert_reject("UNKNOWN_FIELD", se.append_run, approval_path, log, row)

        row = make_row("C0.1", approval_sha, 1)
        row["gate"] = "Z9"
        row["stage"] = "Z9"
        self.assert_reject("UNKNOWN_GATE", se.append_run, approval_path, log, row)

        row = make_row("C0.1", approval_sha, 1)
        row["stage"] = "C0"
        self.assert_reject("STAGE_MISMATCH", se.append_run, approval_path, log, row)

        row = make_row("C0.1", approval_sha, 1)
        row["result"] = "MAYBE"
        self.assert_reject("BAD_RUN", se.append_run, approval_path, log, row)

        row = make_row("C0.1", approval_sha, 1)
        row["recorded_utc"] = "2026-12-28T11:00:00Z"
        self.assert_reject("BAD_TIMESTAMP", se.append_run, approval_path, log, row)

        row = make_row("C0.1", approval_sha, 1)
        row["timings_ms"]["entry_ms"] = -1
        self.assert_reject("BAD_RUN", se.append_run, approval_path, log, row)

        row = make_row("C0.1", approval_sha, 1)
        del row["timings_ms"]["total_ms"]
        self.assert_reject("BAD_RUN", se.append_run, approval_path, log, row)

        row = make_row("C0.1", approval_sha, 1)
        row["health"]["extra"] = False
        self.assert_reject("BAD_RUN", se.append_run, approval_path, log, row)

        row = make_row("C0.1", approval_sha, 1)
        row["restore"]["extra"] = True
        self.assert_reject("BAD_RUN", se.append_run, approval_path, log, row)

        row = make_row("C0.1", approval_sha, 1)
        row["checks"] = {}
        self.assert_reject("BAD_RUN", se.append_run, approval_path, log, row)

        row = make_row("C0.1", approval_sha, 1)
        row["operator"] = "TBD"
        self.assert_reject("BAD_RUN", se.append_run, approval_path, log, row)

        self.assertFalse(log.exists())

    def test_pass_row_refused_on_failed_restore_health_or_checks(self) -> None:
        log = self.dir / "runs.jsonl"
        approval_path = self.write_json("ok.json", make_approval("C0.1", complete=True))
        approval_sha = hashlib.sha256(approval_path.read_bytes()).hexdigest()

        cases = [
            (lambda r: r["restore"].update({"readback_ok": False}), "RESTORE_FAILED"),
            (lambda r: r["restore"].update({"errors": ["readback mismatch"]}), "RESTORE_FAILED"),
            (lambda r: r["health"].update({"post_ok": False}), "HEALTH_FAILED"),
            (lambda r: r["health"].update({"panic": True}), "HEALTH_FAILED"),
            (lambda r: r["health"].update({"reboot": True}), "HEALTH_FAILED"),
            (lambda r: r["health"].update({"storage_repair": True}), "HEALTH_FAILED"),
            (lambda r: r["health"].update({"black_screen": True}), "HEALTH_FAILED"),
            (lambda r: r["health"].update({"hang": True}), "HEALTH_FAILED"),
            (lambda r: r["checks"].update({"stage_ok": False}), "CHECK_FAILED"),
        ]
        for index, (mutator, code) in enumerate(cases):
            with self.subTest(index=index, code=code):
                row = make_row("C0.1", approval_sha, 1)
                mutator(row)
                self.assert_reject(code, se.append_run, approval_path, log, row)
        self.assertFalse(log.exists())

    def test_fail_and_stop_rows_are_recorded_with_failed_restore_or_health(self) -> None:
        log = self.dir / "runs.jsonl"
        approval_path = self.write_json("ok-fail.json", make_approval("C0.1", complete=True))
        approval_sha = hashlib.sha256(approval_path.read_bytes()).hexdigest()
        fail = make_row("C0.1", approval_sha, 1, run_id="run-fail")
        fail["result"] = "FAIL"
        fail["restore"] = {"objects": {}, "readback_ok": False, "errors": ["restore failed"]}
        fail["health"]["panic"] = True
        out = se.append_run(approval_path, log, fail)
        self.assertEqual(out["result"], "FAIL")

        approval2 = make_approval("C0.1", complete=True)
        approval2["boot_counter"] = 2
        p2 = self.write_json("ok-stop.json", approval2)
        sha2 = hashlib.sha256(p2.read_bytes()).hexdigest()
        stop = make_row("C0.1", sha2, 2, run_id="run-stop")
        stop["result"] = "STOP"
        stop["checks"]["stage_ok"] = False
        stop["health"]["hang"] = True
        out = se.append_run(p2, log, stop)
        self.assertEqual(out["result"], "STOP")
        self.assertEqual(len(log.read_text(encoding="utf-8").splitlines()), 2)
        summary = se.summarize_rows(se.load_log_rows(log))
        self.assertEqual(summary["by_gate"]["C0.1"], {"pass": 0, "fail": 1, "stop": 1, "total": 2})
        self.assertEqual(summary["reliability"]["entry-bridge"]["restore_failures"], 1)
        self.assertEqual(summary["reliability"]["entry-bridge"]["panics"], 1)
        self.assertEqual(summary["reliability"]["entry-bridge"]["hangs"], 1)
        self.assertFalse(summary["reliability"]["entry-bridge"]["clean_sheet"])
        self.assertTrue(summary["reliability"]["entry-bridge"]["restart_required"])

    def test_prerequisites_order_offsets_and_fail_not_pass(self) -> None:
        log = self.dir / "runs.jsonl"
        # A failed C0.1 row does not satisfy G1.
        self.append_gate(log, "C0.1", 1, result="FAIL")
        self.assert_reject("PREREQUISITE_MISSING", self.append_gate, log, "G1", 2)
        self.assertEqual(len(se.load_log_rows(log)), 1)

        # Fresh log: C0.1 PASS then G1 PASS works; G2 works after B2e.
        log2 = self.dir / "runs2.jsonl"
        self.append_gate(log2, "C0.1", 1)
        self.append_gate(log2, "G1", 2)
        self.assert_reject("PREREQUISITE_MISSING", self.append_gate, log2, "B2e", 3)
        self.append_gate(log2, "B2a", 3)
        self.append_gate(log2, "B2e", 4)
        self.append_gate(log2, "G2", 5)
        self.append_gate(log2, "G2b", 6)
        self.append_gate(log2, "T3", 7)
        self.append_gate(log2, "K1a", 8)
        self.append_gate(log2, "K2", 9)
        self.append_gate(log2, "K1b", 10)
        self.append_gate(log2, "PK3", 11)
        self.append_gate(log2, "K3", 12)
        self.append_gate(log2, "K4", 13)
        self.append_gate(log2, "K4b", 14)
        # K5 requires both K4b and G2b (both passed on earlier boots).
        self.append_gate(log2, "K5", 15)
        self.assert_reject("PREREQUISITE_MISSING", self.append_gate, log2, "D1", 16)

        # Same offsets id/hash required for prerequisites.
        log3 = self.dir / "runs3.jsonl"
        self.assert_reject(
            "OFFSETS_MISMATCH",
            self.append_gate,
            log3,
            "C0.1",
            1,
            row_mutate=lambda r: r["preresult_record_id"].update({"offsets_sha256": SHA_D}),
        )
        # Approval anchors still expect OFFSETS_SHA, so this failed before append.
        self.assertEqual(len(se.load_log_rows(log3)), 0)

        # Offset matching applies only between two calibrated gates; a C0.1
        # PASS (bundle convention) satisfies B2a even with different offsets.
        log4 = self.dir / "runs4.jsonl"
        self.append_gate(log4, "C0.1", 1)
        self.append_gate(
            log4,
            "B2a",
            2,
            approval_mutate=lambda a: a["pinned_anchors"].update({"offsets_sha256": SHA_D}),
            row_mutate=lambda r: r["preresult_record_id"].update({"offsets_sha256": SHA_D}),
        )
        self.assert_reject("PREREQUISITE_MISMATCH", self.append_gate, log4, "B2e", 3)
        # But C0.1 -> B2a itself succeeded without offsets equality.
        self.assertEqual([r["gate"] for r in se.load_log_rows(log4)], ["C0.1", "B2a"])

        # Prerequisite must be from an earlier boot_counter.
        log5 = self.dir / "runs5.jsonl"
        c0 = make_approval("C0.1", complete=True)
        c0["boot_counter"] = 3
        c0p = self.write_json("c0-5.json", c0)
        se.append_run(c0p, log5, make_row("C0.1", hashlib.sha256(c0p.read_bytes()).hexdigest(), 3, "run-c0-3"))
        self.assert_reject("PREREQUISITE_ORDER", self.append_gate, log5, "G1", 2)

        # K5 without G2b fails even when K4b passed.
        log6 = self.dir / "runs6.jsonl"
        self.append_gate(log6, "C0.1", 1)
        self.append_gate(log6, "B2a", 2)
        self.append_gate(log6, "B2e", 3)
        self.append_gate(log6, "G2", 4)
        self.append_gate(log6, "T3", 5)
        self.append_gate(log6, "K1a", 6)
        self.append_gate(log6, "K2", 7)
        self.append_gate(log6, "K1b", 8)
        self.append_gate(log6, "PK3", 9)
        self.append_gate(log6, "K3", 10)
        self.append_gate(log6, "K4", 11)
        self.append_gate(log6, "K4b", 12)
        self.assert_reject("PREREQUISITE_MISSING", self.append_gate, log6, "K5", 13)

    def test_c_fallback_chain_and_k5_lab(self) -> None:
        log = self.dir / "runs-c.jsonl"
        # C path still needs T3, which needs G2 (JS lane prerequisites).
        self.append_gate(log, "C0.1", 1)
        self.append_gate(log, "B2a", 2)
        self.append_gate(log, "B2e", 3)
        self.append_gate(log, "G2", 4)
        self.append_gate(log, "T3", 5)
        for gate, boot in (
            ("C-K1a", 6),
            ("C-K2", 7),
            ("C-K1b", 8),
            ("C-PK3", 9),
            ("C-K3", 10),
            ("C-K4", 11),
            ("C-K4b", 12),
            ("K5-lab", 13),
        ):
            self.append_gate(log, gate, boot)
        rows = se.load_log_rows(log)
        self.assertEqual([r["gate"] for r in rows][-2:], ["C-K4b", "K5-lab"])
        # K5-lab cannot satisfy K5 or D5.
        self.assertFalse(any(r["gate"] == "K5" for r in rows))
        summary = se.summarize_rows(rows)
        self.assertEqual(summary["by_gate"]["K5-lab"]["pass"], 1)
        self.assertEqual(summary["by_gate"]["K5"]["pass"], 0)

    def test_corrupt_log_is_rejected(self) -> None:
        bad = self.dir / "bad.jsonl"
        bad.write_text("{not json}\n", encoding="utf-8")
        self.assert_reject("CORRUPT_LOG", se.load_log_rows, bad)
        bad.write_text(json.dumps({"schema": se.SCHEMA_RUN, "ready": True}) + "\n", encoding="utf-8")
        self.assert_reject("CORRUPT_LOG", se.load_log_rows, bad)

    # -------------------------------------------------------------- summary

    def test_summary_computes_counts_and_reliability_only(self) -> None:
        log = self.dir / "summary.jsonl"
        empty = se.summarize_rows([])
        self.assertEqual(empty["schema"], se.SCHEMA_SUMMARY)
        self.assertEqual(empty["total_rows"], 0)
        self.assertFalse(empty["reliability"]["entry-bridge"]["final_threshold_met"])
        self.assertNotIn("ready", json.dumps(empty))
        self.assertNotIn("calibrated", json.dumps(empty))

        rows = []
        sha = hashlib.sha256(self.write_json("sum-approval.json", make_approval("G2b", complete=True)).read_bytes()).hexdigest()
        for index in range(1, 21):
            row = make_row("G2b", sha, index, run_id=f"run-g2b-{index}")
            rows.append(row)
        rows[5]["result"] = "FAIL"
        rows[5]["checks"]["stage_ok"] = False
        rows[10]["result"] = "STOP"
        rows[10]["restore"]["readback_ok"] = False
        summary = se.summarize_rows(rows)
        self.assertEqual(summary["total_rows"], 20)
        self.assertEqual(summary["by_lane"]["entry-bridge"], {"pass": 18, "fail": 1, "stop": 1, "total": 20})
        self.assertEqual(summary["by_gate"]["G2b"], {"pass": 18, "fail": 1, "stop": 1, "total": 20})
        rel = summary["reliability"]["entry-bridge"]
        self.assertEqual(rel["boots_recorded"], 20)
        self.assertEqual(rel["passed"], 18)
        self.assertEqual(rel["failed"], 1)
        self.assertEqual(rel["stopped"], 1)
        self.assertEqual(rel["restore_failures"], 1)
        self.assertFalse(rel["clean_sheet"])
        self.assertTrue(rel["restart_required"])
        self.assertEqual(rel["thresholds"], {"boots": 20, "final_min": 18, "first_attempt_min": 16})
        self.assertFalse(rel["final_threshold_met"])  # restore failure blocks the threshold
        self.assertFalse(rel["first_attempt_threshold_met"])

        clean_rows = []
        for index in range(1, 21):
            clean_rows.append(make_row("G2b", sha, index, run_id=f"clean-g2b-{index}"))
        clean = se.summarize_rows(clean_rows)["reliability"]["entry-bridge"]
        self.assertTrue(clean["clean_sheet"])
        self.assertFalse(clean["restart_required"])
        self.assertTrue(clean["final_threshold_met"])
        self.assertTrue(clean["first_attempt_threshold_met"])
        with self.assertRaises(se.StageEvidenceError):
            se.summarize_rows(clean_rows + [clean_rows[0]])
        # Hand-set flags inside a row are rejected by schema validation.
        flagged = copy.deepcopy(clean_rows[0])
        flagged["ready"] = True
        self.assert_reject("HAND_SET_FLAG", se.summarize_rows, [flagged])

    # ------------------------------------------------------------ verify-k5

    def k5_page(self, payload: dict | None = None, name: str = "k5-result.html") -> Path:
        path = self.dir / name
        path.write_text(k5_html(payload if payload is not None else k5_result()), encoding="utf-8")
        return path

    def test_verify_k5_requires_html_and_accepts_extra_refusals(self) -> None:
        log = self.write_jsonl("k5.jsonl", k5_rows())
        raw_json = self.write_json("k5-result.json", k5_result())
        self.assert_reject("K5_RESULT_MISSING", se.verify_k5, log, raw_json)
        html_path = self.k5_page()
        out = se.verify_k5(log, html_path)
        self.assertTrue(out["ok"])
        self.assertEqual(out["schema"], se.SCHEMA_K5_VERIFY)
        self.assertEqual(out["token"], k5_rows()[1]["token"])
        self.assertEqual(out["refusal_code"], "FL-K5-HASH")
        self.assertTrue(out["replay_refused"])
        self.assertEqual(out["pid"], 4321)
        self.assertEqual(out["start_marker"], k5_rows()[1]["start_marker"])

        # Extra refusal rows for other methods/paths/actions/origins are valid.
        for code in (
            "FL-K5-PATH", "FL-K5-SIZE", "FL-K5-RNG", "FL-K5-CAP", "FL-K5-ORIGIN", "FL-K5-REQUEST",
        ):
            with self.subTest(code=code):
                rows = k5_rows()
                rows.insert(
                    1,
                    {
                        "schema": se.SCHEMA_K5_LOG,
                        "event": "loader_refusal",
                        "utc": "2026-12-28T12:00:00Z",
                        "code": code,
                        "target": "otherrefusal",
                        "launched": False,
                        "token_issued": False,
                    },
                )
                log2 = self.write_jsonl(f"k5-extra-{code}.jsonl", rows)
                out2 = se.verify_k5(log2, html_path)
                self.assertTrue(out2["ok"])
                self.assertEqual(out2["refusal_code"], "FL-K5-HASH")

        rows = k5_rows()
        rows.insert(
            3,
            {
                "schema": se.SCHEMA_K5_LOG,
                "event": "loader_refusal",
                "utc": "2026-12-28T12:00:01Z",
                "code": "FL-K5-CAP",
                "target": "goodpayload",
                "path": "/data/rs/payloads/good.elf",
                "launched": False,
                "token_issued": False,
            },
        )
        self.assertTrue(se.verify_k5(self.write_jsonl("k5-cap.jsonl", rows), html_path)["ok"])

    def test_verify_k5_rejects_bad_log_order_rows_and_replay(self) -> None:
        page = self.k5_page()

        def check(log_rows, expected_code):
            lp = self.write_jsonl("mut.jsonl", log_rows)
            with self.subTest(expected_code=expected_code):
                self.assert_reject(expected_code, se.verify_k5, lp, page)

        check([], "K5_LOG_EMPTY")
        check(k5_rows()[1:] + [k5_rows()[0]], "K5_REFUSAL_NOT_FIRST")
        check([k5_rows()[0], k5_rows()[1], k5_rows()[2]], "K5_REPLAY_COUNT")
        check([k5_rows()[0], k5_rows()[1], k5_rows()[3]], "K5_PAYLOAD_COUNT")
        check([k5_rows()[0], k5_rows()[3], k5_rows()[1], k5_rows()[2]], "K5_ORDER")
        check([k5_rows()[0], k5_rows()[1], k5_rows()[2], k5_rows()[3], k5_rows()[3]], "K5_REPLAY_COUNT")

        # First refusal must be the wrong-hash FL-K5-HASH row.
        rows = k5_rows()
        rows[0]["code"] = "FL-K5-RNG"
        check(rows, "K5_REFUSAL_INVALID")
        rows = k5_rows()
        rows[0]["token_issued"] = True
        check(rows, "K5_REFUSAL_INVALID")
        rows = k5_rows()
        rows[0]["launched"] = True
        check(rows, "K5_REFUSAL_INVALID")
        rows = k5_rows()
        rows[0]["launched"] = "no"
        check(rows, "K5_REFUSAL_INVALID")

        # Refusal target must differ from the launched target.
        rows = k5_rows()
        rows[0]["target"] = rows[1]["target"]
        check(rows, "K5_REFUSAL_INVALID")

        # Launch/payload require a path under /data/rs/, and paths must match.
        rows = k5_rows()
        del rows[1]["path"]
        check(rows, "K5_PATH")
        rows = k5_rows()
        del rows[2]["path"]
        check(rows, "K5_PATH")
        rows = k5_rows()
        rows[2]["path"] = "/data/rs/payloads/other.elf"
        check(rows, "K5_ROW_MISMATCH")

        # Timestamps must be non-decreasing across all rows.
        rows = k5_rows()
        rows[1]["utc"] = "2026-12-28T11:59:59Z"
        check(rows, "K5_ORDER")
        rows = k5_rows()
        rows[0]["utc"] = "2026-12-28T12:00:02Z"
        check(rows, "K5_ORDER")

        for field, bad in (
            ("token", "f" * 32),
            ("target", "otherpayload"),
            ("sha256", "cd" * 32),
            ("size", 8192),
            ("pid", 9999),
            ("start_marker", "1" * 32),
        ):
            with self.subTest(field=field):
                rows = k5_rows()
                rows[2][field] = bad
                check(rows, "K5_ROW_MISMATCH")

        rows = k5_rows()
        rows[2]["token"] = "not-hex"
        check(rows, "K5_TOKEN_FORMAT")
        rows = k5_rows()
        rows[1]["size"] = 0
        check(rows, "K5_LOG_SCHEMA")
        rows = k5_rows()
        rows[1]["path"] = "/data/flan/boot/x.elf"
        check(rows, "K5_PATH")
        rows = k5_rows()
        rows[1]["client_nonce"] = "abc"
        check(rows, "K5_CLIENT_NONCE")
        rows = k5_rows()
        rows[1]["event"] = "unknown"
        check(rows, "K5_LOG_SCHEMA")
        rows = k5_rows()
        rows[1]["schema"] = "other"
        check(rows, "K5_LOG_SCHEMA")
        rows = k5_rows()
        rows[3]["code"] = "FL-K5-REPLAY"
        rows[3]["launched"] = True
        check(rows, "K5_REPLAY_INVALID")
        rows = k5_rows()
        rows[3]["replay_refused"] = False
        check(rows, "K5_REPLAY_INVALID")
        rows = k5_rows()
        rows[3]["token"] = "f" * 32
        check(rows, "K5_REPLAY_MISMATCH")

    def test_verify_k5_rejects_bad_result_page(self) -> None:
        log = self.write_jsonl("base-k5.jsonl", k5_rows())

        def check(payload, expected_code):
            pp = self.dir / "mut-result.html"
            pp.write_text(k5_html(payload), encoding="utf-8")
            self.assert_reject(expected_code, se.verify_k5, log, pp)

        for field, bad in (
            ("schema", "rs-k5-result/2"),
            ("status", "OK"),
            ("replay_refused", False),
            ("token", "f" * 32),
            ("target", "other"),
            ("sha256", "cd" * 32),
            ("size", 1),
            ("pid", 1),
            ("start_marker", "1" * 32),
        ):
            with self.subTest(field=field):
                payload = k5_result()
                payload[field] = bad
                expected = "K5_RESULT_MISMATCH" if field not in ("schema", "status") else "K5_RESULT_SCHEMA"
                check(payload, expected)

        payload = k5_result()
        payload["token"] = "f" * 32
        check(payload, "K5_RESULT_MISMATCH")
        payload = k5_result()
        payload["client_nonce"] = "abc"
        check(payload, "K5_CLIENT_NONCE")

        missing = self.dir / "no-result.html"
        missing.write_text("<html><body>no result</body></html>", encoding="utf-8")
        self.assert_reject("K5_RESULT_MISSING", se.verify_k5, log, missing)
        raw_json = self.write_json("raw-result.json", k5_result())
        self.assert_reject("K5_RESULT_MISSING", se.verify_k5, log, raw_json)
        bad_json = self.dir / "bad-result.html"
        bad_json.write_text("<pre id=\"k5-result\">{oops}</pre>", encoding="utf-8")
        self.assert_reject("K5_RESULT_JSON", se.verify_k5, log, bad_json)

    # --------------------------------------------------- registry, extras, boot

    def test_gate_registry_json_matches_master_spec_table(self) -> None:
        registry = json.loads((REPO / "schemas" / "rs-gate-registry.json").read_text(encoding="utf-8"))
        self.assertEqual(registry["schema"], "rs-gate-registry/1")
        self.assertEqual(registry["registry_id"], se.REGISTRY_ID)
        self.assertEqual(set(registry["gates"]), set(se.GATES))
        for gate, spec in registry["gates"].items():
            self.assertEqual(spec["lane"], se.GATES[gate]["lane"])
            self.assertEqual(spec["prerequisites"], se.GATES[gate]["prerequisites"])
            self.assertEqual(spec["scope"], se.GATES[gate]["scope"])
            self.assertEqual(spec["hash_keys"], se.GATES[gate]["hash_keys"])
            self.assertIsInstance(spec["requires_offsets"], bool)
            self.assertIsInstance(spec["stage_extras_required"], list)

        master = REPO.parent / "docs" / "flan-swarm-2026-12-28" / "wave9" / "01-flans-jailbreak-v1-master-spec.md"
        text = master.read_text(encoding="utf-8")
        gate_col = lane_col = req_col = scope_col = hash_col = -1
        data_rows: list[list[str]] = []
        in_table = False
        for line in text.splitlines():
            if not line.lstrip().startswith("|"):
                if in_table:
                    break
                continue
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            if not in_table:
                if cells and cells[0] == "Gate" and "Lane" in cells:
                    in_table = True
                    gate_col = cells.index("Gate")
                    lane_col = cells.index("Lane")
                    req_col = next(i for i, c in enumerate(cells) if c.startswith("Prerequisites"))
                    scope_col = next(i for i, c in enumerate(cells) if c.startswith("Scope"))
                    hash_col = next(i for i, c in enumerate(cells) if c.startswith("Required hash"))
                continue
            if all(set(c) <= {"-", ":"} for c in cells):
                continue
            data_rows.append(cells)
        self.assertTrue(data_rows, "master gate table not found")
        seen: set[str] = set()
        for cells in data_rows:
            tokens = re.findall(r"`([^`]+)`", cells[gate_col])
            gates = [token for token in tokens if token in se.GATES]
            self.assertTrue(gates, f"no known gate IDs in row {cells[gate_col]!r}")
            lane = cells[lane_col]
            hashes = set(re.findall(r"\b(bundle|manifest|elf|page)\b", cells[hash_col].lower()))
            scope_tokens = set(re.findall(r"\b(arw|r3|gpu|kernel|loader|restmode)\b", cells[scope_col].lower()))
            self.assertTrue(cells[req_col])
            for gate in gates:
                self.assertNotIn(gate, seen, f"gate {gate} listed twice in master table")
                seen.add(gate)
                self.assertEqual(lane, se.GATES[gate]["lane"], f"lane mismatch for {gate}")
                self.assertEqual(hashes, set(se.GATES[gate]["hash_keys"]), f"hash keys mismatch for {gate}")
                self.assertLessEqual(
                    set(se.GATES[gate]["scope"]), scope_tokens, f"scope keys mismatch for {gate}"
                )
        self.assertEqual(seen, set(se.GATES))
        self.assertEqual(len(seen), 44)

        # C0.1 accepts its bundle registry id; other gates require the master id.
        c0 = make_approval("C0.1", complete=False)
        self.assertEqual(c0["registry_id"], se.C01_REGISTRY_ID)
        self.assertEqual(se.validate_approval(c0)["gate"], "C0.1")
        other = make_approval("G1", complete=False)
        other["registry_id"] = se.C01_REGISTRY_ID
        self.assert_reject("PIN_MISMATCH", se.validate_approval, other)

    def test_stage_extras_required_and_typed(self) -> None:
        for gate in ("T3", "PK3", "C-PK3", "K5", "K5-lab"):
            required = se.GATES[gate]["stage_extras_required"]
            self.assertTrue(required, gate)
            for key in required:
                with self.subTest(gate=gate, missing=key):
                    bad = make_approval(gate, complete=False)
                    del bad["stage_extras"][key]
                    self.assert_reject("MISSING_STAGE_EXTRA", se.validate_approval, bad)
        cases = [
            ("T3", "packet_count", 2, "BAD_STAGE_EXTRA"),
            ("T3", "marker_a_hex", "xyz", "BAD_STAGE_EXTRA"),
            ("T3", "guard_hex", "0x1234", "BAD_STAGE_EXTRA"),
            ("T3", "leaf_snapshot", {}, "BAD_STAGE_EXTRA"),
            ("PK3", "stub_sha256", "abc", "BAD_STAGE_EXTRA"),
            ("PK3", "nonce_hex", "0x1234", "BAD_STAGE_EXTRA"),
            ("K5", "loader_sha256", "z" * 64, "BAD_STAGE_EXTRA"),
            ("K5", "manifest_id", "TBD", "PLACEHOLDER"),
        ]
        for gate, key, value, code in cases:
            with self.subTest(gate=gate, key=key):
                bad = make_approval(gate, complete=False)
                bad["stage_extras"][key] = value
                self.assert_reject(code, se.validate_approval, bad)

        # Non-offset gates need a non-empty bundle-related anchors object.
        bad = make_approval("C0.1", complete=False)
        bad["pinned_anchors"] = {}
        self.assert_reject("BAD_APPROVAL", se.validate_approval, bad)
        bad = make_approval("G1", complete=False)
        del bad["pinned_anchors"]["bundle_sha256"]
        bad["pinned_anchors"]["note"] = "TBD"
        self.assert_reject("PLACEHOLDER", se.validate_approval, bad)

    def test_duplicate_boot_counter_rejected_in_load_and_summary(self) -> None:
        approval_sha = SHA_A
        rows = [
            make_row("G2b", approval_sha, 1, run_id="dup-boot-a"),
            make_row("G2b", approval_sha, 1, run_id="dup-boot-b"),
        ]
        log = self.write_jsonl("dup-boot.jsonl", rows)
        self.assert_reject("DUPLICATE_BOOT_COUNTER", se.load_log_rows, log)
        self.assert_reject("DUPLICATE_BOOT_COUNTER", se.summarize_rows, rows)

    def test_ua_helper_boundaries(self) -> None:
        sys.path.insert(0, str(REPO / "tools"))
        import rs_ua

        for good in (
            "PlayStation 5/14.42",
            "Mozilla/5.0 (PlayStation 5/14.42) AppleWebKit/605.1.15",
            "PlayStation 5/14.42;",
            ",PlayStation 5/14.42,",
        ):
            self.assertTrue(rs_ua.has_exact_ua(good), good)
        for bad in (
            "PlayStation 5/14.420",
            "PlayStation 5/14.42.1",
            "PlayStation 5/14.42beta",
            "PlayStation 5/14.42_extra",
            "PlayStation 5/14.42.",
            "XPlayStation 5/14.42",
            "PlayStation 5/14.40",
        ):
            self.assertFalse(rs_ua.has_exact_ua(bad), bad)

    # ------------------------------------------------------- verify-files, C0.1

    def test_append_verify_files_checks_raw_log_hash(self) -> None:
        approval_path = self.write_json("vf-approval.json", make_approval("C0.1", complete=True))
        approval_sha = hashlib.sha256(approval_path.read_bytes()).hexdigest()
        raw = self.dir / "raw-c0.log"
        raw.write_text("observed raw row\n", encoding="utf-8")
        raw_sha = hashlib.sha256(raw.read_bytes()).hexdigest()
        row = make_row("C0.1", approval_sha, 1, run_id="vf-ok")
        row["raw_log_path"] = str(raw)
        row["raw_log_sha256"] = raw_sha
        log = self.dir / "vf-runs.jsonl"
        out = se.append_run(approval_path, log, row, verify_files=True)
        self.assertTrue(out["ok"])

        bad = copy.deepcopy(row)
        bad["run_id"] = "vf-bad"
        bad["raw_log_sha256"] = SHA_D
        self.assert_reject("RAW_LOG_HASH_MISMATCH", se.append_run, approval_path, self.dir / "vf2.jsonl", bad, verify_files=True)

        missing = copy.deepcopy(row)
        missing["run_id"] = "vf-missing"
        missing["raw_log_path"] = str(self.dir / "absent.log")
        self.assert_reject("RAW_LOG_MISSING", se.append_run, approval_path, self.dir / "vf3.jsonl", missing, verify_files=True)

        # CLI wiring for --verify-files.
        cli_row = self.dir / "vf-cli-row.json"
        cli_row.write_text(json.dumps(row) + "\n", encoding="utf-8")
        proc = subprocess.run(
            [
                sys.executable, str(TOOL), "append-run",
                "--approval", str(approval_path),
                "--log", str(self.dir / "vf-cli.jsonl"),
                "--row", str(cli_row),
                "--verify-files",
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["appended"])
        bad_cli = copy.deepcopy(row)
        bad_cli["run_id"] = "vf-cli-bad"
        bad_cli["raw_log_sha256"] = SHA_D
        cli_bad = self.dir / "vf-cli-bad.json"
        cli_bad.write_text(json.dumps(bad_cli) + "\n", encoding="utf-8")
        proc = subprocess.run(
            [
                sys.executable, str(TOOL), "append-run",
                "--approval", str(approval_path),
                "--log", str(self.dir / "vf-cli.jsonl"),
                "--row", str(cli_bad),
                "--verify-files",
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(json.loads(proc.stderr)["error"]["code"], "RAW_LOG_HASH_MISMATCH")

    def test_convert_c01_template_complete_and_stale_hash(self) -> None:
        bundle_dir = self.dir / "c01-bundle"
        _manifest, approval = make_c01_bundle(bundle_dir)
        approval_path = self.write_json("c0-approval.json", approval)
        row = make_c0_row()
        row_path = self.write_json("c0-row.json", row)
        out_approval = self.dir / "stage-approval.json"
        out_run = self.dir / "stage-run.json"
        result = se.convert_c01(
            approval_path,
            row_path,
            out_approval,
            out_run,
            bundle_dir=bundle_dir,
        )
        self.assertTrue(result["ok"])
        self.assertFalse(result["approval_complete"])
        self.assertTrue(result["template_only"])
        self.assertFalse(result["run_written"])
        self.assertIsNone(result["run"])
        self.assertIsNone(result["result"])
        self.assertFalse(out_run.exists())
        emitted = json.loads(out_approval.read_text(encoding="utf-8"))
        info = se.validate_approval(emitted)
        self.assertEqual(info["gate"], "C0.1")
        self.assertEqual(info["status"], "TEMPLATE_NOT_APPROVED")
        self.assertFalse(info["complete"])
        self.assertIn("operator", info["missing_fields"])

        # Complete the source approval and row: conversion yields a valid row.
        _manifest2, complete = make_c01_bundle(self.dir / "c01-complete")
        complete = rs_c0_fixtures.complete_c01_approval(complete)
        complete_path = self.write_json("c0-complete.json", complete)
        ok_result = se.convert_c01(
            complete_path,
            row_path,
            self.dir / "ok-approval.json",
            self.dir / "ok-run.json",
            bundle_dir=self.dir / "c01-complete",
        )
        self.assertTrue(ok_result["approval_complete"])
        ok_approval_path = self.dir / "ok-approval.json"
        ok_run_path = self.dir / "ok-run.json"
        ok_approval = json.loads(ok_approval_path.read_text(encoding="utf-8"))
        self.assertTrue(se.validate_approval(ok_approval)["complete"])
        ok_run = json.loads(ok_run_path.read_text(encoding="utf-8"))
        se.validate_run_schema(ok_run)
        log = self.dir / "c01-runs.jsonl"
        appended = se.append_run(ok_approval_path, log, ok_run, verify_files=True)
        self.assertEqual(appended["result"], "PASS")
        summary = se.summarize_rows(se.load_log_rows(log))
        self.assertEqual(summary["by_gate"]["C0.1"]["pass"], 1)

        # CLI conversion works and checks the bundle.
        cli_out_a = self.dir / "cli-c01-approval.json"
        cli_out_r = self.dir / "cli-c01-run.json"
        proc = subprocess.run(
            [
                sys.executable, str(TOOL), "convert-c01",
                "--approval", str(approval_path),
                "--row", str(row_path),
                "--bundle-dir", str(bundle_dir),
                "--out-approval", str(cli_out_a),
                "--out-run", str(cli_out_r),
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        cli_payload = json.loads(proc.stdout)
        self.assertTrue(cli_payload["ok"])
        self.assertTrue(cli_payload["template_only"])
        self.assertFalse(cli_payload["run_written"])
        self.assertFalse(cli_out_r.exists())

        # Stale or mismatched bundle hash is refused.
        stale = copy.deepcopy(complete)
        stale["bundle_sha256"] = "1" * 64
        stale_path = self.write_json("c0-stale.json", stale)
        self.assert_reject(
            "APPROVAL_BUNDLE_MISMATCH",
            se.convert_c01,
            stale_path,
            row_path,
            self.dir / "stale-approval.json",
            self.dir / "stale-run.json",
            bundle_dir=self.dir / "c01-complete",
        )
        manifest_path = self.dir / "c01-complete" / "bundle-manifest.json"
        stale_manifest = copy.deepcopy(complete)
        stale_manifest["bundle_manifest_sha256"] = "2" * 64
        stale_manifest_path = self.write_json("c0-stale-manifest.json", stale_manifest)
        self.assert_reject(
            "APPROVAL_BUNDLE_MISMATCH",
            se.convert_c01,
            stale_manifest_path,
            row_path,
            self.dir / "stale2-approval.json",
            self.dir / "stale2-run.json",
            bundle_dir=self.dir / "c01-complete",
        )
        self.assertTrue(manifest_path.is_file())

        # validate-approval --bundle-dir checks the C0.1 bundle hashes.
        proc = subprocess.run(
            [
                sys.executable, str(TOOL), "validate-approval",
                "--approval", str(ok_approval_path),
                "--bundle-dir", str(self.dir / "c01-complete"),
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["bundle_checked"])
        stale_stage = copy.deepcopy(ok_approval)
        stale_stage["hashes"]["bundle"] = "1" * 64
        stale_stage_path = self.write_json("stale-stage-approval.json", stale_stage)
        proc = subprocess.run(
            [
                sys.executable, str(TOOL), "validate-approval",
                "--approval", str(stale_stage_path),
                "--bundle-dir", str(self.dir / "c01-complete"),
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(json.loads(proc.stderr)["error"]["code"], "APPROVAL_BUNDLE_MISMATCH")

    # ------------------------------------------------------------------ CLI

    def test_cli_validate_append_summary_and_verify_k5(self) -> None:
        template = self.write_json("cli-template.json", make_approval("C0.1", complete=False))
        proc = subprocess.run(
            [sys.executable, str(TOOL), "validate-approval", "--approval", str(template)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertFalse(payload["complete"])
        self.assertFalse(payload["run_ready"])
        self.assertIn("operator", payload["missing_fields"])
        gated = subprocess.run(
            [sys.executable, str(TOOL), "validate-approval", "--approval", str(template), "--require-complete"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(gated.returncode, 3)
        self.assertEqual(json.loads(gated.stderr)["error"]["code"], "APPROVAL_NOT_APPROVED")

        approval = self.write_json("cli-approval.json", make_approval("C0.1", complete=True))
        ok = subprocess.run(
            [sys.executable, str(TOOL), "validate-approval", "--approval", str(approval), "--require-complete"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertTrue(json.loads(ok.stdout)["run_ready"])

        sha = hashlib.sha256(approval.read_bytes()).hexdigest()
        row_path = self.write_json("cli-row.json", make_row("C0.1", sha, 1))
        log = self.dir / "cli-runs.jsonl"
        proc = subprocess.run(
            [sys.executable, str(TOOL), "append-run", "--approval", str(approval), "--log", str(log), "--row", str(row_path)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["appended"])
        proc = subprocess.run(
            [sys.executable, str(TOOL), "summary", "--log", str(log)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        summary = json.loads(proc.stdout)
        self.assertEqual(summary["total_rows"], 1)
        self.assertEqual(summary["by_gate"]["C0.1"]["pass"], 1)

        k5_log = self.write_jsonl("cli-k5.jsonl", k5_rows())
        k5_page = self.dir / "cli-k5-result.html"
        k5_page.write_text(k5_html(k5_result()), encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(TOOL), "verify-k5", "--log", str(k5_log), "--result-page", str(k5_page)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["ok"])

        bad_rows = k5_rows()[1:] + [k5_rows()[0]]
        bad_log = self.write_jsonl("cli-k5-bad.jsonl", bad_rows)
        proc = subprocess.run(
            [sys.executable, str(TOOL), "verify-k5", "--log", str(bad_log), "--result-page", str(k5_page)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(json.loads(proc.stderr)["error"]["code"], "K5_REFUSAL_NOT_FIRST")


if __name__ == "__main__":
    unittest.main()
