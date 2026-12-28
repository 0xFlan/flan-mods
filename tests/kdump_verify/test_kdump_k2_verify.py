#!/usr/bin/env python3.11
"""Unit tests for the pure host-side K2 readback verifier."""

from __future__ import annotations

import copy
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools" / "kdump_k2_verify.py"


def load_tool():
    spec = importlib.util.spec_from_file_location("kdump_k2_verify_test", TOOL)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


k2 = load_tool()


def hex_add(value: str, delta: int) -> str:
    return hex(int(value, 16) + delta)


class K2VerifyTests(unittest.TestCase):
    def base_obs(self, slide_delta: int = 0) -> dict:
        spec = k2.SPECS["14.42"]
        slide = spec["slide"] + slide_delta
        text = spec["static_text_base"] + slide
        data = spec["static_data_base"] + slide
        return {
            "schema": k2.SCHEMA,
            "firmware": "14.42",
            "sysentvec": {
                "sv_size": k2.SYSENT_COUNT,
                "sv_table": hex(data + k2.SYSENT_TABLE_OFF),
            },
            "sysent": {
                str(number): {
                    "narg": item["narg"],
                    "handler": hex(text + item["off"]),
                }
                for number, item in spec["selected_sysent"].items()
            },
            "ops": {
                name: [hex(text + off) for off in spec["ops"][name]["q"]]
                for name in ("pipe_ops", "shmops")
            },
            "pmap": {
                "pm_pml4": "0xfffffaf723af4000",
                "pm_cr3": "0x23af4000",
                "dmap1": 0x1F5,
                "dmap2": 0x1DC,
            },
            "vmid6": {
                key: hex(spec["vmid6"][key])
                for key in ("q0", "q5", "q6", "q7", "q8", "q9")
            },
            "bases": {"text": hex(text), "data": hex(data)},
            "build_string": spec["build_string"],
            "record_only": {
                "security_flags": "0x0100000000000017",
                "stack_guard": "0x4477471d19dd3ffc",
            },
        }

    def assert_code(self, obs: dict, code: str, exit_code: int = k2.EXIT_MISMATCH) -> None:
        with self.assertRaises(k2.VerifyError) as cm:
            k2.verify_observation(obs)
        self.assertEqual(cm.exception.code, code)
        self.assertEqual(cm.exception.exit_code, exit_code)

    def test_golden_observation_passes_and_readiness_stays_false(self) -> None:
        result = k2.verify_observation(self.base_obs())
        spec = k2.SPECS["14.42"]
        self.assertTrue(result["ok"])
        self.assertEqual(result["schema"], k2.SCHEMA)
        self.assertEqual(result["tool"], "kdump_k2_verify.py")
        self.assertEqual(result["firmware"], "14.42")
        self.assertEqual(result["derived"]["slide"], hex(spec["slide"]))
        self.assertEqual(result["derived"]["text_base"], hex(spec["text_base"]))
        self.assertEqual(result["derived"]["data_base"], hex(spec["data_base"]))
        self.assertEqual(result["derived"]["data_text_gap"], "0xce0000")
        self.assertEqual(result["derived"]["sysent_table_va"], hex(spec["data_base"] + k2.SYSENT_TABLE_OFF))
        self.assertTrue(result["anchors"]["agree"])
        self.assertTrue(result["checks"]["sysentvec"]["passed"])
        self.assertTrue(result["checks"]["sysent"]["passed"])
        self.assertTrue(result["checks"]["ops"]["passed"])
        self.assertTrue(result["checks"]["pmap_dmap"]["passed"])
        self.assertTrue(result["checks"]["vmid6"]["passed"])
        self.assertTrue(result["checks"]["build"]["passed"])
        self.assertEqual(result["record_only"]["security_flags"], "0x100000000000017")
        self.assertEqual(result["record_only"]["stack_guard"], "0x4477471d19dd3ffc")
        self.assertFalse(result["record_only"]["clean_boot_baseline_known"])
        self.assertFalse(result["record_only"]["used_as_prewrite_gate"])
        self.assertFalse(result["computed"]["readiness_changed"])
        self.assertTrue(result["computed"]["all_checks_passed"])
        self.assertTrue(all(value is False for value in result["computed"]["ready_layers"].values()))
        self.assertEqual(result["computed"]["never_call"], k2.NPTXO_NEVER_CALL)

    def test_alternate_slide_passes_and_bases_never_derive_slide(self) -> None:
        delta = 0x100000
        obs = self.base_obs(delta)
        result = k2.verify_observation(obs)
        spec = k2.SPECS["14.42"]
        self.assertEqual(result["derived"]["slide"], hex(spec["slide"] + delta))
        self.assertEqual(result["derived"]["text_base"], hex(spec["text_base"] + delta))
        self.assertEqual(result["checks"]["bases"]["supplied"], True)

        bad = copy.deepcopy(obs)
        bad["bases"]["text"] = hex(spec["text_base"])
        bad["bases"]["data"] = hex(spec["data_base"])
        self.assert_code(bad, "K2_BASE_MISMATCH")

        no_bases = copy.deepcopy(obs)
        del no_bases["bases"]
        result2 = k2.verify_observation(no_bases)
        self.assertFalse(result2["checks"]["bases"]["supplied"])

    def test_anchor_disagreement_and_range_failures(self) -> None:
        cases = [
            ("sysentvec", "sv_table"),
            ("ops", "pipe_ops"),
            ("ops", "shmops"),
            ("sysent", "20"),
        ]
        for section, key in cases:
            with self.subTest(section=section, key=key):
                bad = self.base_obs()
                if section == "sysent":
                    bad["sysent"][key]["handler"] = hex_add(bad["sysent"][key]["handler"], 0x1000)
                elif section == "ops":
                    bad["ops"][key][0] = hex_add(bad["ops"][key][0], 0x1000)
                else:
                    bad["sysentvec"][key] = hex_add(bad["sysentvec"][key], 0x1000)
                self.assert_code(bad, "K2_ANCHOR_MISMATCH")

        for mutator in (
            lambda o: o["sysentvec"].__setitem__("sv_table", "0x12345000"),
            lambda o: o["ops"]["pipe_ops"].__setitem__(0, "0x12345000"),
            lambda o: o["sysent"]["20"].__setitem__("handler", "0x0000800000000000"),
        ):
            bad = self.base_obs()
            mutator(bad)
            self.assert_code(bad, "K2_RANGE")

    def test_bad_bases_and_sysent_ops_mismatch(self) -> None:
        bad = self.base_obs()
        bad["bases"]["data"] = hex_add(bad["bases"]["data"], 0x1000)
        self.assert_code(bad, "K2_BASE_MISMATCH")

        bad = self.base_obs()
        bad["sysentvec"]["sv_size"] = k2.SYSENT_COUNT - 1
        self.assert_code(bad, "SYSENT_MISMATCH")

        bad = self.base_obs()
        bad["sysent"]["74"]["narg"] = 2
        self.assert_code(bad, "SYSENT_MISMATCH")

        bad = self.base_obs()
        bad["ops"]["pipe_ops"][1] = hex_add(bad["ops"]["pipe_ops"][1], 0x10)
        self.assert_code(bad, "OPS_MISMATCH")

        bad = self.base_obs()
        bad["ops"]["pipe_ops"][1] = "0x12345000"
        self.assert_code(bad, "K2_RANGE")

        for mutated in (
            ["0x1", "0x2", "0x3"],
            [],
        ):
            bad = self.base_obs()
            bad["ops"]["pipe_ops"] = mutated
            self.assert_code(bad, "OPS_MISMATCH")

        bad = self.base_obs()
        bad["ops"]["shmops"] = "not-a-list"
        self.assert_code(bad, "K2_INPUT", k2.EXIT_INPUT)

    def test_pmap_formula_and_shape(self) -> None:
        for key, value in (
            ("pm_cr3", "0x23af5000"),
            ("pm_cr3", "0x0"),
            ("pm_cr3", "0x123"),
            ("dmap1", 0x200),
            ("dmap2", 0x200),
        ):
            bad = self.base_obs()
            bad["pmap"][key] = value
            self.assert_code(bad, "PMAP_MISMATCH")

        bad = self.base_obs()
        bad["pmap"]["pm_pml4"] = "0x12345000"
        self.assert_code(bad, "K2_RANGE")

        changed = self.base_obs()
        d1, d2 = 0x1F4, 0x1DB
        formula = 0xFFFF800000000000 | (d1 << 39) | (d2 << 30)
        changed["pmap"].update(
            {
                "dmap1": d1,
                "dmap2": d2,
                "pm_cr3": "0x23af4000",
                "pm_pml4": hex(formula + 0x23AF4000),
            }
        )
        result = k2.verify_observation(changed)
        self.assertEqual(result["derived"]["dmap"], hex(formula))

    def test_vmid6_shape(self) -> None:
        for key, value in (
            ("q5", "0x60cc9000"),
            ("q5", "0x0"),
            ("q6", "0x0"),
            ("q5", "0x60cc8123"),
            ("q6", "0x60cc8123"),
        ):
            bad = self.base_obs()
            bad["vmid6"][key] = value
            self.assert_code(bad, "VMID_MISMATCH")

        for key, value in (("q7", "0x12345000"), ("q9", "0x0")):
            bad = self.base_obs()
            bad["vmid6"][key] = value
            self.assert_code(bad, "K2_RANGE")

        changed = self.base_obs()
        changed["vmid6"].update(
            {"q0": "0x99", "q5": "0x60cc8000", "q6": "0x60cc8000",
             "q7": "0xffffff8094ec9000", "q8": "0x1234",
             "q9": "0xfffffaf73b710600"}
        )
        result = k2.verify_observation(changed)
        self.assertTrue(result["checks"]["vmid6"]["passed"])

    def test_build_string_optional_and_fail_closed(self) -> None:
        for value in ("wrong-build", "abc\x00def", "caf\u00e9", "x" * 129, ""):
            bad = self.base_obs()
            bad["build_string"] = value
            self.assert_code(bad, "BUILD_MISMATCH")

        bad = self.base_obs()
        bad["build_string"] = 123
        self.assert_code(bad, "K2_INPUT", k2.EXIT_INPUT)

        omitted = self.base_obs()
        del omitted["build_string"]
        result = k2.verify_observation(omitted)
        self.assertFalse(result["checks"]["build"]["supplied"])

    def test_security_fields_are_record_only(self) -> None:
        for value in ("0x0", "0x17", "0x123456789abcdef0"):
            obs = self.base_obs()
            obs["record_only"] = {"security_flags": value, "stack_guard": "0x1"}
            result = k2.verify_observation(obs)
            self.assertTrue(result["ok"])
            self.assertEqual(result["record_only"]["security_flags"], hex(int(value, 16)))
            self.assertFalse(result["record_only"]["used_as_prewrite_gate"])
            self.assertFalse(result["computed"]["readiness_changed"])
            self.assertTrue(all(v is False for v in result["computed"]["ready_layers"].values()))

        omitted = self.base_obs()
        del omitted["record_only"]
        result = k2.verify_observation(omitted)
        self.assertIsNone(result["record_only"]["security_flags"])
        self.assertIsNone(result["record_only"]["stack_guard"])

    def test_forbidden_unknown_and_type_errors(self) -> None:
        for key in ("kernel_text", "text_bytes", "write", "ready", "ready_layers", "authorize_paid", "nptxo"):
            with self.subTest(key=key):
                bad = self.base_obs()
                bad[key] = "no"
                self.assert_code(bad, "K2_FORBIDDEN")

        bad = self.base_obs()
        bad["record_only"]["kernel_text"] = "no"
        self.assert_code(bad, "K2_FORBIDDEN")

        bad = self.base_obs()
        bad["extra"] = 1
        self.assert_code(bad, "K2_INPUT", k2.EXIT_INPUT)

        bad = self.base_obs()
        bad["pmap"]["extra"] = 1
        self.assert_code(bad, "K2_INPUT", k2.EXIT_INPUT)

        for mutator in (
            lambda o: o.__setitem__("firmware", "14.40"),
            lambda o: o.__setitem__("schema", "wrong"),
            lambda o: o["sysentvec"].__setitem__("sv_size", True),
            lambda o: o["sysentvec"].__setitem__("sv_size", 735.0),
            lambda o: o["sysentvec"].__setitem__("sv_size", [735]),
            lambda o: o["sysentvec"].__setitem__("sv_size", "735"),
            lambda o: o["sysent"].pop("20"),
            lambda o: o["sysent"].__setitem__("999", {"narg": 0, "handler": "0x1"}),
            lambda o: o["sysent"]["20"].__setitem__("extra", 1),
        ):
            bad = self.base_obs()
            mutator(bad)
            self.assert_code(bad, "K2_INPUT", k2.EXIT_INPUT)

    def test_load_observation_duplicate_keys_and_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmpdir = Path(tmp)
            dup = tmpdir / "dup.json"
            dup.write_text('{"schema":"rs-k2-readback/1","schema":"rs-k2-readback/1"}', encoding="utf-8")
            with self.assertRaises(k2.VerifyError) as cm:
                k2.load_observation(str(dup))
            self.assertEqual(cm.exception.code, "K2_INPUT")
            self.assertEqual(cm.exception.exit_code, k2.EXIT_INPUT)

            huge = tmpdir / "huge.json"
            huge.write_text("{" + " " * k2.MAX_INPUT_BYTES + "}", encoding="utf-8")
            with self.assertRaises(k2.VerifyError) as cm:
                k2.load_observation(str(huge))
            self.assertEqual(cm.exception.code, "K2_INPUT")

            malformed = tmpdir / "bad.json"
            malformed.write_text("{", encoding="utf-8")
            with self.assertRaises(k2.VerifyError) as cm:
                k2.load_observation(str(malformed))
            self.assertEqual(cm.exception.code, "K2_INPUT")

            nonobject = tmpdir / "list.json"
            nonobject.write_text("[]", encoding="utf-8")
            with self.assertRaises(k2.VerifyError) as cm:
                k2.load_observation(str(nonobject))
            self.assertEqual(cm.exception.code, "K2_INPUT")

            missing = tmpdir / "missing.json"
            with self.assertRaises(k2.VerifyError) as cm:
                k2.load_observation(str(missing))
            self.assertEqual(cm.exception.code, "K2_INPUT")

    def test_cli_exit_codes_json_and_stdin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmpdir = Path(tmp)
            good = tmpdir / "good.json"
            good.write_text(json.dumps(self.base_obs()), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(TOOL), "--input", str(good), "--json"],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(proc.returncode, k2.EXIT_OK, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["ok"])
            self.assertTrue(all(v is False for v in payload["computed"]["ready_layers"].values()))

            stdin_proc = subprocess.run(
                [sys.executable, str(TOOL), "--input", "-", "--json"],
                cwd=str(ROOT),
                input=json.dumps(self.base_obs()),
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(stdin_proc.returncode, k2.EXIT_OK, stdin_proc.stderr)
            self.assertTrue(json.loads(stdin_proc.stdout)["ok"])

            bad = tmpdir / "bad.json"
            bad.write_text("{", encoding="utf-8")
            proc_bad = subprocess.run(
                [sys.executable, str(TOOL), "--input", str(bad), "--json"],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(proc_bad.returncode, k2.EXIT_INPUT)
            payload_bad = json.loads(proc_bad.stdout)
            self.assertFalse(payload_bad["ok"])
            self.assertEqual(payload_bad["error"]["code"], "K2_INPUT")

            mismatch = self.base_obs()
            mismatch["ops"]["pipe_ops"][0] = hex_add(mismatch["ops"]["pipe_ops"][0], 0x1000)
            bad_file = tmpdir / "mismatch.json"
            bad_file.write_text(json.dumps(mismatch), encoding="utf-8")
            proc_mismatch = subprocess.run(
                [sys.executable, str(TOOL), "--input", str(bad_file), "--json"],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(proc_mismatch.returncode, k2.EXIT_MISMATCH)
            payload_mismatch = json.loads(proc_mismatch.stdout)
            self.assertFalse(payload_mismatch["ok"])
            self.assertEqual(payload_mismatch["error"]["code"], "K2_ANCHOR_MISMATCH")
            self.assertNotIn('"ready_layers"', proc_mismatch.stdout)


if __name__ == "__main__":
    unittest.main()
