#!/usr/bin/env python3.11
"""Tests for the split evidence modules, C0.1 contract, and artifact binding."""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import test_rs_stage_evidence as base  # noqa: E402

se = base.se
TOOL = base.TOOL

_TESTS_DIR = Path(__file__).resolve().parents[1]
if str(_TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(_TESTS_DIR))
import rs_c0_fixtures  # noqa: E402

complete_c0_approval = rs_c0_fixtures.complete_c01_approval

import rs_c0_contract as contract  # noqa: E402
import rs_evidence_c01 as c01_mod  # noqa: E402
import rs_evidence_k5 as k5_mod  # noqa: E402
import rs_evidence_records as records_mod  # noqa: E402
import rs_evidence_registry as registry_mod  # noqa: E402


class EvidenceSplitIntegrityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def write_json(self, name: str, payload: object) -> Path:
        path = self.dir / name
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return path

    def sha_file(self, path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def test_module_split_and_reexports(self) -> None:
        self.assertIs(se.GATES, registry_mod.GATES)
        self.assertIs(se.StageEvidenceError, registry_mod.StageEvidenceError)
        self.assertEqual(se.validate_approval.__module__, "rs_evidence_records")
        self.assertEqual(se.append_run.__module__, "rs_evidence_records")
        self.assertEqual(se.summarize_rows.__module__, "rs_evidence_records")
        self.assertEqual(se.verify_k5.__module__, "rs_evidence_k5")
        self.assertEqual(se.parse_k5_result_page.__module__, "rs_evidence_k5")
        self.assertEqual(se.convert_c01.__module__, "rs_evidence_c01")
        self.assertEqual(se.verify_c01_bundle.__module__, "rs_evidence_c01")
        self.assertEqual(se.verify_artifact_hashes.__module__, "rs_evidence_registry")
        self.assertIs(se.validate_approval, records_mod.validate_approval)
        self.assertIs(se.verify_k5, k5_mod.verify_k5)
        self.assertIs(se.convert_c01, c01_mod.convert_c01)
        self.assertEqual(contract.C01_NA_BOOT_ID, "n/a-c0.1-boot-id-not-applicable")
        self.assertEqual(contract.C01_NA_NONCE, "n/a-c0.1-nonce-not-applicable")
        self.assertLessEqual(len(TOOL.read_text(encoding="utf-8").splitlines()), 350)

    def test_allowed_registry_ids_derived_from_registry(self) -> None:
        self.assertEqual(set(se.ALLOWED_REGISTRY_IDS), set(se.GATES))
        for gate in se.GATES:
            if gate == "C0.1":
                self.assertEqual(se.ALLOWED_REGISTRY_IDS[gate], {se.REGISTRY_ID, se.C01_REGISTRY_ID})
            else:
                self.assertEqual(se.ALLOWED_REGISTRY_IDS[gate], {se.REGISTRY_ID}, gate)

    def test_shared_c0_contract_validators_and_bundle(self) -> None:
        bundle_dir = self.dir / "contract-bundle"
        _manifest, approval = base.make_c01_bundle(bundle_dir)
        self.assertEqual(contract.validate_c01_approval_structure(approval), [])
        self.assertEqual(contract.validate_c01_approval_structure(complete_c0_approval(approval)), [])
        missing = contract.c01_approval_missing_fields(approval)
        self.assertIn("approval.operator", missing)
        self.assertIn("approval_complete", missing)
        self.assertEqual(contract.c01_approval_missing_fields(complete_c0_approval(approval)), [])
        with self.assertRaises(se.StageEvidenceError) as cm:
            se.validate_approval(approval)
        self.assertEqual(cm.exception.code, "C0_APPROVAL_NEEDS_CONVERT")

        bad = copy.deepcopy(approval)
        bad["registry_id"] = "wrong"
        self.assertEqual(contract.validate_c01_approval_structure(bad)[0][0], "APPROVAL_PIN_MISMATCH")
        bad = copy.deepcopy(approval)
        bad["scope"] = {**approval["scope"], "arw": True}
        self.assertEqual(contract.validate_c01_approval_structure(bad)[0][0], "APPROVAL_SCOPE_MISMATCH")
        bad = copy.deepcopy(approval)
        bad["status"] = "APPROVED"
        self.assertEqual(contract.validate_c01_approval_structure(bad)[0][0], "APPROVAL_INCONSISTENT")
        bad = copy.deepcopy(complete_c0_approval(approval))
        bad["approval"]["operator"] = None
        codes = [code for code, _msg in contract.validate_c01_approval_structure(bad)]
        self.assertIn("APPROVAL_INCOMPLETE", codes)
        bad = copy.deepcopy(approval)
        bad["preregistered"]["post_return_delay_ms"] = 1
        codes = [code for code, _msg in contract.validate_c01_approval_structure(bad)]
        self.assertIn("APPROVAL_PIN_MISMATCH", codes)
        bad = copy.deepcopy(approval)
        bad["pinned"]["galberik_commit"] = "TBD"
        codes = [code for code, _msg in contract.validate_c01_approval_structure(bad)]
        self.assertIn("BAD_APPROVAL", codes)

        row = base.make_c0_row()
        self.assertEqual(contract.validate_c0_row(row, se.has_exact_ua), [])
        self.assertEqual(contract.validate_c0_row_semantics(row), [])
        bad_row = copy.deepcopy(row)
        bad_row["schema"] = "rs-c0-row/1"
        self.assertEqual(contract.validate_c0_row(bad_row, se.has_exact_ua)[0][0], "BAD_C0_ROW")
        bad_row = copy.deepcopy(row)
        bad_row["ua_exact"] = 1
        bad_row["ua"] = "PlayStation 5/14.42beta"
        self.assertEqual(contract.validate_c0_row(bad_row, se.has_exact_ua)[0][0], "BAD_C0_ROW")
        bad_row = copy.deepcopy(row)
        bad_row["timings"]["total_ms"] = -1
        self.assertEqual(contract.validate_c0_row(bad_row, se.has_exact_ua)[0][0], "BAD_C0_ROW")
        bad_row = copy.deepcopy(row)
        bad_row["notification_counts_as_success"] = True
        self.assertEqual(contract.validate_c0_row_semantics(bad_row)[0][0], "BAD_C0_ROW")
        bad_row = copy.deepcopy(row)
        bad_row["u_r2_readback_only"] = False
        self.assertEqual(contract.validate_c0_row_semantics(bad_row)[0][0], "BAD_C0_ROW")
        bad_row = copy.deepcopy(row)
        del bad_row["final_ok"]
        self.assertEqual(contract.validate_c0_row_semantics(bad_row)[0][0], "BAD_C0_ROW")
        self.assertTrue(contract.c0_flag(1, "row.x"))
        self.assertTrue(contract.c0_flag(True, "row.x"))
        with self.assertRaises(contract.C0ContractError):
            contract.c0_flag(2, "row.x")

        manifest_sha, bundle_sha, manifest = contract.verify_c01_bundle_files(bundle_dir)
        self.assertEqual(manifest_sha, approval["bundle_manifest_sha256"])
        self.assertEqual(bundle_sha, approval["bundle_sha256"])
        self.assertEqual(manifest["schema"], contract.C0_BUNDLE_SCHEMA)
        self.assertEqual(
            contract.validate_c01_approval_binding(approval, bundle_sha, manifest_sha), []
        )
        self.assertEqual(
            contract.validate_c01_approval_binding(
                complete_c0_approval(approval), bundle_sha, manifest_sha
            ),
            [],
        )
        self.assertEqual(approval["pinned"], contract.C01_PINNED)
        bad_pin = copy.deepcopy(approval)
        bad_pin["pinned"]["calibration14.42_sha256"] = "0" * 64
        self.assertEqual(
            contract.validate_c01_approval_binding(bad_pin, bundle_sha, manifest_sha)[0][0],
            "APPROVAL_PIN_MISMATCH",
        )
        bad_hash = copy.deepcopy(approval)
        bad_hash["bundle_manifest_sha256"] = "2" * 64
        self.assertEqual(
            contract.validate_c01_approval_binding(bad_hash, bundle_sha, manifest_sha)[0][0],
            "APPROVAL_BUNDLE_MISMATCH",
        )
        verified = contract.verify_c01_bundle(approval, bundle_dir)
        self.assertEqual(verified["bundle_sha256"], bundle_sha)
        self.assertEqual(verified["bundle_manifest_sha256"], manifest_sha)

        stale = copy.deepcopy(approval)
        stale["bundle_sha256"] = "1" * 64
        with self.assertRaises(contract.C0ContractError) as cm:
            contract.verify_c01_bundle(stale, bundle_dir)
        self.assertEqual(cm.exception.code, "APPROVAL_BUNDLE_MISMATCH")
        tampered = self.dir / "tampered"
        tampered.mkdir()
        for name in ("LICENSE", "entry.js", "index.html", "bundle-manifest.json"):
            (tampered / name).write_bytes((bundle_dir / name).read_bytes())
        (tampered / "entry.js").write_text("// tampered\n", encoding="utf-8")
        with self.assertRaises(contract.C0ContractError) as cm:
            contract.verify_c01_bundle_files(tampered)
        self.assertEqual(cm.exception.code, "FILE_HASH_MISMATCH")
        missing = self.dir / "missing-bundle"
        missing.mkdir()
        with self.assertRaises(contract.C0ContractError) as cm:
            contract.verify_c01_bundle_files(missing)
        self.assertEqual(cm.exception.code, "BUNDLE_MISSING")

    def test_convert_c01_non_applicable_and_observed_ids(self) -> None:
        bundle_dir = self.dir / "na-bundle"
        _manifest, template = base.make_c01_bundle(bundle_dir)
        approval_path = self.write_json("na-approval.json", complete_c0_approval(template))
        row = base.make_c0_row()
        self.assertNotIn("boot_id", row)
        self.assertNotIn("nonce", row)
        row_path = self.write_json("na-row.json", row)
        out_approval = self.dir / "na-out-approval.json"
        out_run = self.dir / "na-out-run.json"
        result = se.convert_c01(
            approval_path, row_path, out_approval, out_run, bundle_dir=bundle_dir,
        )
        run = json.loads(out_run.read_text(encoding="utf-8"))
        pre = run["preresult_record_id"]
        self.assertEqual(pre["boot_id"], contract.C01_NA_BOOT_ID)
        self.assertEqual(pre["nonce"], contract.C01_NA_NONCE)
        self.assertFalse(pre["boot_id"].startswith("c0.1-"))
        self.assertFalse(pre["nonce"].startswith("c0.1-"))
        self.assertEqual(result["boot_id"], contract.C01_NA_BOOT_ID)
        self.assertEqual(result["nonce"], contract.C01_NA_NONCE)
        self.assertNotEqual(run["run_id"], f"c0.1-{row['row_utc']}")
        self.assertEqual(run["run_id"], f"c0.1-run-{self.sha_file(row_path)[:16]}")

        observed = copy.deepcopy(row)
        observed["boot_id"] = "boot-observed-0001"
        observed["nonce"] = "nonce-observed-0001"
        observed["run_id"] = "observed-row-1"
        observed_path = self.write_json("obs-row.json", observed)
        se.convert_c01(
            approval_path,
            observed_path,
            self.dir / "obs-out-approval.json",
            self.dir / "obs-out-run.json",
            bundle_dir=bundle_dir,
        )
        obs_run = json.loads((self.dir / "obs-out-run.json").read_text(encoding="utf-8"))
        self.assertEqual(obs_run["preresult_record_id"]["boot_id"], "boot-observed-0001")
        self.assertEqual(obs_run["preresult_record_id"]["nonce"], "nonce-observed-0001")
        self.assertEqual(obs_run["run_id"], "observed-row-1")

        # Template conversion writes only the approval, never a run row.
        _manifest_t, template = base.make_c01_bundle(self.dir / "template-bundle")
        template_path = self.write_json("template-approval.json", template)
        t_approval = self.dir / "template-out-approval.json"
        t_run = self.dir / "template-out-run.json"
        t_result = se.convert_c01(
            template_path, row_path, t_approval, t_run,
            bundle_dir=self.dir / "template-bundle",
        )
        self.assertTrue(t_result["template_only"])
        self.assertFalse(t_result["run_written"])
        self.assertIsNone(t_result["result"])
        self.assertTrue(t_approval.is_file())
        self.assertFalse(t_run.exists())

        wrong_pin = complete_c0_approval(template)
        wrong_pin["pinned"]["calibration14.42_sha256"] = "0" * 64
        wrong_pin_path = self.write_json("wrong-pin-approval.json", wrong_pin)
        with self.assertRaises(se.StageEvidenceError) as cm:
            se.convert_c01(
                wrong_pin_path,
                row_path,
                self.dir / "wrong-pin-out-approval.json",
                self.dir / "wrong-pin-out-run.json",
                bundle_dir=self.dir / "template-bundle",
            )
        self.assertEqual(cm.exception.code, "APPROVAL_PIN_MISMATCH")

        placeholder = copy.deepcopy(row)
        placeholder["boot_id"] = "TBD"
        placeholder["nonce"] = "placeholder"
        placeholder_path = self.write_json("ph-row.json", placeholder)
        se.convert_c01(
            approval_path,
            placeholder_path,
            self.dir / "ph-out-approval.json",
            self.dir / "ph-out-run.json",
            bundle_dir=bundle_dir,
        )
        ph_run = json.loads((self.dir / "ph-out-run.json").read_text(encoding="utf-8"))
        self.assertEqual(ph_run["preresult_record_id"]["boot_id"], contract.C01_NA_BOOT_ID)
        self.assertEqual(ph_run["preresult_record_id"]["nonce"], contract.C01_NA_NONCE)

        bad = copy.deepcopy(row)
        bad["boot_id"] = 123
        bad_path = self.write_json("bad-id-row.json", bad)
        with self.assertRaises(se.StageEvidenceError) as cm:
            se.convert_c01(
                approval_path,
                bad_path,
                self.dir / "bad-out-approval.json",
                self.dir / "bad-out-run.json",
                bundle_dir=bundle_dir,
            )
        self.assertEqual(cm.exception.code, "BAD_C0_ROW")

    def _artifact_fixture(self):
        approval = base.make_approval("C0.1", complete=True)
        f1 = self.dir / "artifact-bundle.bin"
        f2 = self.dir / "artifact-manifest.bin"
        f1.write_bytes(b"bundle artifact bytes\n")
        f2.write_bytes(b"manifest artifact bytes\n")
        sha1 = self.sha_file(f1)
        sha2 = self.sha_file(f2)
        approval["hashes"] = {"bundle": sha1, "manifest": sha2}
        approval["pinned_anchors"]["bundle_sha256"] = sha1
        approval["pinned_anchors"]["manifest_sha256"] = sha2
        approval_path = self.write_json("artifact-approval.json", approval)
        approval_sha = self.sha_file(approval_path)
        raw = self.dir / "artifact-raw.log"
        raw.write_text("observed raw row\n", encoding="utf-8")
        row = base.make_row("C0.1", approval_sha, 1, run_id="artifact-ok")
        row["hashes"] = {"bundle": sha1, "manifest": sha2}
        row["preresult_record_id"]["offsets_sha256"] = sha1
        row["raw_log_path"] = str(raw)
        row["raw_log_sha256"] = self.sha_file(raw)
        return approval_path, row, f1, f2

    def test_artifact_map_binding_validate_and_append(self) -> None:
        approval_path, row, f1, f2 = self._artifact_fixture()
        good_map = {"bundle": str(f1), "manifest": str(f2)}
        map_path = self.write_json("artifact-map.json", good_map)

        proc = subprocess.run(
            [
                sys.executable, str(TOOL), "validate-approval",
                "--approval", str(approval_path),
                "--artifact-map", str(map_path),
            ],
            capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["artifacts_checked"])

        log = self.dir / "artifact-runs.jsonl"
        out = se.append_run(
            approval_path, log, row, verify_files=True, artifact_map=good_map,
        )
        self.assertTrue(out["ok"])
        self.assertTrue(out["artifacts_checked"])
        self.assertTrue(out["raw_log_checked"])

        resolved = se.verify_artifact_hashes(
            {"bundle": self.sha_file(f1), "manifest": self.sha_file(f2)}, "C0.1", good_map
        )
        self.assertEqual(resolved, {"bundle": str(f1.resolve()), "manifest": str(f2.resolve())})
        with self.assertRaises(se.StageEvidenceError) as cm:
            se.verify_artifact_hashes(
                {"bundle": self.sha_file(f1), "manifest": self.sha_file(f2)},
                "C0.1",
                {"bundle": str(f1)},
            )
        self.assertEqual(cm.exception.code, "ARTIFACT_MAP_MISSING")
        with self.assertRaises(se.StageEvidenceError) as cm:
            se.verify_artifact_hashes(
                {"bundle": self.sha_file(f1), "manifest": self.sha_file(f2)},
                "C0.1",
                {"bundle": str(f1), "manifest": str(f2), "extra": str(f1)},
            )
        self.assertEqual(cm.exception.code, "ARTIFACT_MAP_UNKNOWN")
        with self.assertRaises(se.StageEvidenceError) as cm:
            se.verify_artifact_hashes(
                {"bundle": self.sha_file(f1), "manifest": self.sha_file(f2)},
                "C0.1",
                {"bundle": str(self.dir / "absent.bin"), "manifest": str(f2)},
            )
        self.assertEqual(cm.exception.code, "ARTIFACT_MISSING")
        f3 = self.dir / "artifact-wrong.bin"
        f3.write_bytes(b"wrong artifact\n")
        with self.assertRaises(se.StageEvidenceError) as cm:
            se.verify_artifact_hashes(
                {"bundle": self.sha_file(f1), "manifest": self.sha_file(f2)},
                "C0.1",
                {"bundle": str(f3), "manifest": str(f2)},
            )
        self.assertEqual(cm.exception.code, "ARTIFACT_HASH_MISMATCH")

        cases = [
            ({"bundle": str(f1)}, "ARTIFACT_MAP_MISSING"),
            ({"bundle": str(f1), "manifest": str(f2), "extra": str(f1)}, "ARTIFACT_MAP_UNKNOWN"),
            ({"bundle": str(self.dir / "absent.bin"), "manifest": str(f2)}, "ARTIFACT_MISSING"),
            ({"bundle": str(f3), "manifest": str(f2)}, "ARTIFACT_HASH_MISMATCH"),
        ]
        for index, (artifact_map, expected_code) in enumerate(cases):
            bad_row = copy.deepcopy(row)
            bad_row["run_id"] = f"artifact-bad-{index}"
            with self.subTest(expected=expected_code):
                with self.assertRaises(se.StageEvidenceError) as cm:
                    se.append_run(
                        approval_path,
                        self.dir / f"artifact-bad-{index}.jsonl",
                        bad_row,
                        artifact_map=artifact_map,
                    )
                self.assertEqual(cm.exception.code, expected_code)

        bad_map_path = self.write_json("artifact-map-list.json", [str(f1)])
        proc = subprocess.run(
            [
                sys.executable, str(TOOL), "validate-approval",
                "--approval", str(approval_path),
                "--artifact-map", str(bad_map_path),
            ],
            capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(json.loads(proc.stderr)["error"]["code"], "BAD_ARTIFACT_MAP")

        mismatch_path = self.write_json("artifact-map-bad.json", {"bundle": str(f3), "manifest": str(f2)})
        cli_row = self.write_json("artifact-cli-row.json", row)
        proc = subprocess.run(
            [
                sys.executable, str(TOOL), "append-run",
                "--approval", str(approval_path),
                "--log", str(self.dir / "artifact-cli.jsonl"),
                "--row", str(cli_row),
                "--artifact-map", str(mismatch_path),
            ],
            capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(json.loads(proc.stderr)["error"]["code"], "ARTIFACT_HASH_MISMATCH")
        self.assertFalse((self.dir / "artifact-cli.jsonl").exists())

        # Artifact binding also works for a calibrated gate with one hash key.
        g2 = base.make_approval("G2", complete=True)
        g2_file = self.dir / "g2-bundle.bin"
        g2_file.write_bytes(b"g2 artifact bytes\n")
        g2_sha = self.sha_file(g2_file)
        g2["hashes"]["bundle"] = g2_sha
        g2_path = self.write_json("g2-approval.json", g2)
        g2_map = self.write_json("g2-map.json", {"bundle": str(g2_file)})
        proc = subprocess.run(
            [
                sys.executable, str(TOOL), "validate-approval",
                "--approval", str(g2_path),
                "--artifact-map", str(g2_map),
            ],
            capture_output=True, text=True, timeout=60, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["artifacts_checked"])
        resolved = se.verify_artifact_hashes({"bundle": g2_sha}, "G2", {"bundle": str(g2_file)})
        self.assertEqual(resolved, {"bundle": str(g2_file.resolve())})


if __name__ == "__main__":
    unittest.main()
