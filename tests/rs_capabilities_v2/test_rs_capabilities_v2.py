#!/usr/bin/env python3.11
"""Unit tests for the host-side rs-capabilities-v2 validator."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
ROOT = REPO.parent
TOOL = REPO / "tools" / "rs_capabilities_v2.py"
CALIBRATE_TOOL = REPO / "tools" / "rs_calibrate_1442.py"
SCHEMA_PATH = REPO / "schemas" / "rs-capabilities-v2.schema.json"
DUMP42 = REPO / "inputs" / "kstuff-dump" / "kernel_data.bin"
DUMP40 = ROOT / "console-data" / "2026-12-25-fwdump" / "extracted" / "kernel_data.bin"
LICENSE_FILE = ROOT / "chains" / "fontranges-1442" / "LICENSE"
NOTICE_FILE = ROOT / "chains" / "fontranges-1442" / "NOTICE.md"
ENTRY_FILE = ROOT / "chains" / "fontranges-1442" / "entry-profile.js"
LOCAL_DATA = all(
    path.is_file() for path in (DUMP42, DUMP40, LICENSE_FILE, NOTICE_FILE, ENTRY_FILE)
)

DUMP42_SHA = "46e735c5d3deb6a9693f451f8d2c549f1dd661aa4eb52683b93d17e6d1077c51"
DUMP40_SHA = "18d1d823863b66d86ed6303cf5b2785cdce1cafc75ca4dd13db20ab1515cd83a"
LICENSE_SHA = "97376fa2870b8f831eeda767f10cd1e2461ffcc96dd48c6332e5f53253dc2d82"


def load_validator():
    spec = importlib.util.spec_from_file_location("rs_capabilities_v2", TOOL)
    module = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(module)
    return module


rs = load_validator()


def load_calibration_tool():
    spec = importlib.util.spec_from_file_location("rs_calibrate_1442_test", CALIBRATE_TOOL)
    module = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(module)
    return module


cal = load_calibration_tool()
sys.path.insert(0, str(REPO / "tests"))
import rs_calibrate_1442.synthetic_elf as cal_fixture  # noqa: E402


def file_meta(path: Path, rel: str, provenance: str) -> dict:
    return {
        "path": rel,
        "bytes": path.stat().st_size,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "provenance": provenance,
    }


def make_manifest() -> dict:
    t2_layers = [layer for layer in rs.LAYERS]
    return {
        "schema": "rs-capabilities-v2",
        "id": "14.42-r231233",
        "match": {
            "firmware": "14.42",
            "fw_hex": "0x14420001",
            "ua_exact": "PlayStation 5/14.42",
            "kernel_build": "r231233/releases/14.42 Dec 10 2026 11:49:12",
            "kernel_build_offset": "0xdd4380",
            "browser_can_read_build": False,
            "build_check_stage": "kernel_r4.k2",
        },
        "artifacts": {
            "dump14.42": {
                "path": "retail-stack/inputs/kstuff-dump/kernel_data.bin",
                "bytes": 51920896,
                "sha256": DUMP42_SHA,
                "provenance": "own_dump",
            },
            "galberik-pin": {
                "path": "chains/fontranges-1442/LICENSE",
                "bytes": LICENSE_FILE.stat().st_size,
                "sha256": LICENSE_SHA,
                "provenance": "reference_only",
            },
        },
        "fields": {
            "dump.sysentvec.sv_size": {
                "kind": "static_u64",
                "offset": "0xdeddb8",
                "value": "0x2df",
                "required_by": ["r3", "kernel_r4.k2"],
                "provenance": "own_dump",
                "evidence": {"artifact": "dump14.42"},
            },
            "dump.sysentvec.sv_table": {
                "kind": "static_u64",
                "offset": "0xdeddc0",
                "value": "data+0x1baa30",
                "required_by": ["r3", "kernel_r4.k2"],
                "provenance": "own_dump",
                "evidence": {"artifact": "dump14.42"},
            },
            "kernel.security_flags": {
                "kind": "runtime_record_only",
                "offset": "0xda4064",
                "required_by": [],
                "record_by": ["kernel_r4.k2"],
                "provenance": "own_dump",
                "evidence": {"artifact": "dump14.42"},
            },
            "entry.own_14_42_webkit_profile": {
                "kind": "webkit_rva_set",
                "required_by": ["entry"],
                "provenance": "reference_only",
                "status": "evidence_required",
                "evidence": {"artifact": "galberik-pin"},
            },
        },
        "t2_reference": {
            "role": "optional_reference_only",
            "required_by": [],
            "gate": "NO-GO",
            "passed": ["copyin", "mmap", "dmap"],
            "unrun": ["mprotect", "stub", "flow"],
        },
        "computed": {
            "ready_layers": {layer: False for layer in t2_layers},
            "blocked_by": {"entry": ["evidence_required"]},
            "validator": "placeholder",
            "evidence_digest": "computed-by-host-validator",
        },
    }


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


@unittest.skipUnless(LOCAL_DATA, "local kernel dumps and chains files are not present")
class RsCapabilitiesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        tmp = tempfile.TemporaryDirectory(dir=REPO / "tests" / "rs_capabilities_v2")
        cls.addClassCleanup(tmp.cleanup)
        cls.cal_dir = Path(tmp.name)
        wk_elf = cal_fixture.build_webkit_elf()
        k_elf = cal_fixture.build_kernel_elf()
        wk_facts = cal.scan_facts(
            "webkit",
            wk_elf,
            "synthetic-webkit.elf",
            cal_fixture.default_webkit_resolutions(),
        )
        k_facts = cal.scan_facts("libkernel", k_elf, "synthetic-kernel.elf")
        wk_raw = cal.pretty_json(wk_facts).encode("utf-8")
        k_raw = cal.pretty_json(k_facts).encode("utf-8")
        registry, audit, audit_raw, registry_raw = cal.emit_registry_from_facts(
            wk_facts, k_facts, wk_raw, k_raw
        )
        cls.cal_registry = registry
        cls.cal_offsets = deepcopy(registry["offsets"])
        cls.cal_docs = {
            "calibration-registry": registry,
            "calibration-facts-webkit": wk_facts,
            "calibration-facts-libkernel": k_facts,
            "calibration-audit": audit,
        }
        cls.cal_raw = {
            "calibration-registry": registry_raw,
            "calibration-facts-webkit": wk_raw,
            "calibration-facts-libkernel": k_raw,
            "calibration-audit": audit_raw,
        }

    def setUp(self) -> None:
        self.base = make_manifest()

    def assert_reject(self, manifest: dict, code: str) -> None:
        with self.assertRaises(rs.CapabilityError) as cm:
            rs.validate_manifest(manifest, project_root=ROOT)
        self.assertEqual(cm.exception.code, code, f"{cm.exception.code}: {cm.exception.message}")

    def calibration_manifest(
        self,
        raw_overrides: dict[str, bytes] | None = None,
        provenance_overrides: dict[str, str] | None = None,
        value_override: object = "__default__",
        skip_artifact: str | None = None,
    ) -> dict:
        tmp = tempfile.TemporaryDirectory(dir=REPO / "tests" / "rs_capabilities_v2")
        self.addCleanup(tmp.cleanup)
        directory = Path(tmp.name)
        raws = deepcopy(self.__class__.cal_raw)
        if raw_overrides:
            raws.update(raw_overrides)
        manifest = deepcopy(self.base)
        for key, raw in raws.items():
            if key == skip_artifact:
                continue
            path = directory / f"{key}.json"
            path.write_bytes(raw)
            rel = path.relative_to(ROOT).as_posix()
            provenance = "own_source"
            if provenance_overrides and key in provenance_overrides:
                provenance = provenance_overrides[key]
            manifest["artifacts"][key] = {
                "path": rel,
                "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "provenance": provenance,
            }
        field = manifest["fields"]["entry.own_14_42_webkit_profile"]
        field["provenance"] = "own_source"
        field.pop("status", None)
        field["level"] = "L2"
        field["evidence"] = {
            "artifact": "calibration-registry",
            "facts": {
                "webkit": "calibration-facts-webkit",
                "libkernel": "calibration-facts-libkernel",
            },
            "audit": "calibration-audit",
        }
        field["value"] = deepcopy(
            self.__class__.cal_offsets if value_override == "__default__" else value_override
        )
        return manifest

    def calibration_raw(self, artifact_key: str, doc: dict) -> bytes:
        return cal.pretty_json(doc).encode("utf-8")

    def test_schema_json_document(self) -> None:
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        self.assertIn("2020-12", schema["$schema"])
        self.assertEqual(schema["title"], "rs-capabilities-v2 manifest")
        for key in ("schema", "id", "match", "artifacts", "fields"):
            self.assertIn(key, schema["required"])
        self.assertEqual(schema["properties"]["match"]["properties"]["browser_can_read_build"]["const"], False)
        self.assertEqual(schema["properties"]["match"]["properties"]["build_check_stage"]["const"], "kernel_r4.k2")
        self.assertEqual(schema["properties"]["match"]["properties"]["kernel_build_offset"]["const"], "0xdd4380")
        self.assertNotIn("t2", schema["$defs"]["required_by"]["items"]["enum"])
        self.assertNotIn("t2_reference", schema["$defs"]["required_by"]["items"]["enum"])
        self.assertEqual(set(schema["$defs"]["t2_stage_list"]["items"]["enum"]), set(rs.T2_STAGES))
        self.assertEqual(schema["properties"]["t2_reference"]["properties"]["required_by"]["maxItems"], 0)
        self.assertNotIn("ready", schema["properties"])
        for def_name in ("required_by", "record_by"):
            self.assertIn("kernel_r5.prek3", schema["$defs"][def_name]["items"]["enum"])
            self.assertIn("kernel_r4.k1b", schema["$defs"][def_name]["items"]["enum"])
        self.assertEqual(set(schema["$defs"]["calibration_facts_evidence"]["required"]), {"webkit", "libkernel"})
        self.assertEqual(
            schema["$defs"]["calibration_registry_ref"]["const"],
            {
                "schema": "rs-calibration-registry/1",
                "derived": True,
                "ownCalibration": True,
                "consoleVerified": False,
                "layoutProvenance": "inherited-pending-console",
            },
        )
        evidence_props = schema["$defs"]["field"]["properties"]["evidence"]["properties"]
        self.assertIn("facts", evidence_props)
        self.assertIn("audit", evidence_props)

    def test_reconciled_layers_stale_fields_and_prek3(self) -> None:
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        self.assertNotIn("arw.marked_object_target", rs.REQUIRED_FIELDS["arw"])
        self.assertNotIn("r3.native_call_6arg_proof", rs.REQUIRED_FIELDS["r3"])
        self.assertIn("arw.read_write_retarget_restore", rs.REQUIRED_FIELDS["arw"])
        self.assertIn("r3.sysent_arity_check", rs.REQUIRED_FIELDS["r3"])
        self.assertIn("kernel_r5.prek3", rs.LAYERS)
        self.assertEqual(rs.LAYERS.index("kernel_r5.prek3"), rs.LAYERS.index("kernel_r4.k1b") + 1)
        self.assertEqual(rs.LAYER_DEPS["kernel_r5.prek3"], ["kernel_r4.k1b"])
        self.assertIn("kernel_r5.prek3", rs.LAYER_DEPS["kernel_r5.own_page"])
        self.assertIn("kernel_r5.prek3", schema["$defs"]["required_by"]["items"]["enum"])
        self.assertIn("kernel_r5.prek3", schema["$defs"]["record_by"]["items"]["enum"])
        self.assertEqual(
            set(rs.REQUIRED_FIELDS["kernel_r5.prek3"]),
            {
                "kernel_r5.prek3.walk_check",
                "kernel_r5.prek3.exec_report",
                "kernel_r5.prek3.restore_report",
            },
        )
        out = rs.validate_manifest(deepcopy(self.base), project_root=ROOT)
        blocked = out["computed"]["blocked_by"]
        self.assertFalse(any("arw.marked_object_target" in r for r in blocked["arw"]))
        self.assertFalse(any("r3.native_call_6arg_proof" in r for r in blocked["r3"]))
        self.assertIn("missing:kernel_r5.prek3.walk_check", blocked["kernel_r5.prek3"])
        self.assertIn("dependency_not_ready:kernel_r4.k1b", blocked["kernel_r5.prek3"])
        self.assertIn("dependency_not_ready:kernel_r5.prek3", blocked["kernel_r5.own_page"])
        self.assertFalse(out["computed"]["ready_layers"]["kernel_r5.prek3"])

    def test_blocked_manifest_validates_with_all_layers_false_and_digest(self) -> None:
        out = rs.validate_manifest(deepcopy(self.base), project_root=ROOT)
        computed = out["computed"]
        self.assertEqual(computed["validator"], rs.VALIDATOR)
        self.assertEqual(set(computed["ready_layers"]), set(rs.LAYERS))
        self.assertTrue(all(value is False for value in computed["ready_layers"].values()))
        self.assertEqual(set(computed["blocked_by"]), set(rs.LAYERS))
        self.assertTrue(all(len(reasons) > 0 for reasons in computed["blocked_by"].values()))
        self.assertTrue(any("reference_only_pending" in reason for reason in computed["blocked_by"]["entry"]))
        self.assertTrue(any("missing:entry.own_entry_run" in reason for reason in computed["blocked_by"]["entry"]))
        self.assertIn("dependency_not_ready:entry", computed["blocked_by"]["arw"])
        self.assertIn("dependency_not_ready:entry", computed["blocked_by"]["r3"])
        self.assertRegex(computed["evidence_digest"], r"^[0-9a-f]{64}$")
        self.assertEqual(len(computed["evidence_digest"]), 64)
        expected_digest = hashlib.sha256(
            canonical(
                {
                    "artifacts": out["artifacts"],
                    "fields": out["fields"],
                    "ready_layers": computed["ready_layers"],
                    "blocked_by": computed["blocked_by"],
                }
            ).encode("utf-8")
        ).hexdigest()
        self.assertEqual(computed["evidence_digest"], expected_digest)
        self.assertNotIn("ready", out)
        self.assertNotIn("calibrated", out)
        self.assertNotIn("layers", out)

        dump = computed["dump_verification"]
        self.assertEqual(dump["sha256"], DUMP42_SHA)
        self.assertEqual(dump["size"], 51920896)
        self.assertEqual(dump["sysent"]["sv_size"], "0x2df")
        self.assertEqual(dump["sysent"]["sv_table"], "0xffffffff9eafaa30")
        self.assertEqual(dump["sysent"]["count"], 735)
        self.assertEqual(dump["sysent"]["selected"]["20"]["name"], "getpid")
        self.assertEqual(dump["sysent"]["selected"]["20"]["handler"], "0xffffffff9deb5228")
        self.assertEqual(dump["ops"]["pipe_ops_slot"], "0x188f7d0")
        self.assertEqual(dump["ops"]["pipe_ops_q0"], "0xffffffff9dec5078")
        self.assertEqual(dump["ops"]["shmops_q0"], "0xffffffff9dec5088")
        self.assertEqual(dump["prison0_static"], "0xffffffff82e36fe0")
        self.assertEqual(dump["dmap_formula"], "0xfffffaf700000000")
        self.assertEqual(dump["vmid6"]["q8"], "0x50")
        self.assertEqual(dump["build_string"], "r231233/releases/14.42 Dec 10 2026 11:49:12")
        self.assertEqual(dump["build_offset"], "0xdd4380")
        self.assertEqual(dump["security_flags_dump_record_only"], "0x100000000000017")
        self.assertFalse(dump["security_used_as_prewrite_gate"])
        self.assertFalse(dump["t2_used_as_requirement"])

        # Re-validation is deterministic and replaces any input computed object.
        out2 = rs.validate_manifest(deepcopy(self.base), project_root=ROOT)
        self.assertEqual(out["computed"], out2["computed"])

    def test_digest_changes_when_artifacts_or_fields_change(self) -> None:
        out1 = rs.validate_manifest(deepcopy(self.base), project_root=ROOT)

        m2 = deepcopy(self.base)
        notice = file_meta(NOTICE_FILE, "chains/fontranges-1442/NOTICE.md", "own_source")
        m2["artifacts"]["notice"] = notice
        m2["fields"]["notes.notice"] = {
            "kind": "note",
            "value": "a",
            "required_by": [],
            "provenance": "own_source",
            "evidence": {"artifact": "notice"},
        }
        out2 = rs.validate_manifest(m2, project_root=ROOT)
        self.assertNotEqual(out1["computed"]["evidence_digest"], out2["computed"]["evidence_digest"])

        m3 = deepcopy(m2)
        m3["fields"]["notes.notice"]["value"] = "b"
        out3 = rs.validate_manifest(m3, project_root=ROOT)
        self.assertNotEqual(out2["computed"]["evidence_digest"], out3["computed"]["evidence_digest"])

        m4 = deepcopy(m2)
        m4["computed"]["evidence_digest"] = "different-placeholder"
        out4 = rs.validate_manifest(m4, project_root=ROOT)
        self.assertEqual(out2["computed"]["evidence_digest"], out4["computed"]["evidence_digest"])

    def test_stale_hash_missing_artifact_size_path_and_stale_slot_rejected(self) -> None:
        m = deepcopy(self.base)
        m["artifacts"]["dump14.42"]["sha256"] = "0" * 64
        self.assert_reject(m, "STALE_ARTIFACT_HASH")

        m = deepcopy(self.base)
        m["artifacts"]["dump14.42"] = {
            "path": "console-data/2026-12-25-fwdump/extracted/kernel_data.bin",
            "bytes": 51920896,
            "sha256": DUMP40_SHA,
            "provenance": "own_dump",
        }
        self.assert_reject(m, "STALE_DUMP_SLOT")

        m = deepcopy(self.base)
        m["artifacts"]["galberik-pin"]["bytes"] += 1
        self.assert_reject(m, "ARTIFACT_SIZE_MISMATCH")

        m = deepcopy(self.base)
        del m["artifacts"]["galberik-pin"]
        self.assert_reject(m, "MISSING_ARTIFACT")

        m = deepcopy(self.base)
        m["artifacts"]["ghost"] = {
            "path": "does/not/exist.bin",
            "bytes": 1,
            "sha256": "a" * 64,
            "provenance": "own_source",
        }
        self.assert_reject(m, "MISSING_ARTIFACT")

        m = deepcopy(self.base)
        m["artifacts"]["galberik-pin"]["path"] = "../outside-license.txt"
        self.assert_reject(m, "PATH_TRAVERSAL")

        m = deepcopy(self.base)
        m["artifacts"]["galberik-pin"]["path"] = str(LICENSE_FILE)
        self.assert_reject(m, "PATH_TRAVERSAL")

    def test_reference_only_required_rejected_unless_explicitly_pending(self) -> None:
        m = deepcopy(self.base)
        del m["fields"]["entry.own_14_42_webkit_profile"]["status"]
        self.assert_reject(m, "REFERENCE_ONLY_REQUIRED")

        m = deepcopy(self.base)
        m["fields"]["entry.own_14_42_webkit_profile"]["status"] = "present"
        self.assert_reject(m, "REFERENCE_ONLY_REQUIRED")

        m = deepcopy(self.base)
        m["fields"]["entry.own_14_42_webkit_profile"]["expected"] = None
        self.assert_reject(m, "REFERENCE_ONLY_REQUIRED")

        # The unchanged pending reference field is valid and blocks the layer.
        out = rs.validate_manifest(deepcopy(self.base), project_root=ROOT)
        self.assertFalse(out["computed"]["ready_layers"]["entry"])

    def test_placeholder_and_wk_ret_gadget_placeholders_rejected(self) -> None:
        for bad_value in ["TBD", "", "<hex>", None, "expected:null", "pending"]:
            with self.subTest(value=bad_value):
                m = deepcopy(self.base)
                m["fields"]["dump.sysentvec.sv_size"]["value"] = bad_value
                self.assert_reject(m, "PLACEHOLDER")

        m = deepcopy(self.base)
        m["fields"]["dump.sysentvec.sv_size"]["expected"] = None
        self.assert_reject(m, "PLACEHOLDER")

        m = deepcopy(self.base)
        m["fields"]["dump.sysentvec.sv_size"]["value"] = "0x0"
        # A static numeric value is not a gadget/pointer; this fails dump check,
        # not the placeholder rule, only if a pointer/gadget kind is used.
        with self.assertRaises(rs.CapabilityError) as cm:
            rs.validate_manifest(m, project_root=ROOT)
        self.assertEqual(cm.exception.code, "DUMP_FIELD_MISMATCH")

        def own_entry_manifest(value):
            return self.calibration_manifest(value_override=value)

        self.assert_reject(
            own_entry_manifest({"wk_ret": "0x2bc4", "wk_capture": "0x2bc4"}),
            "PLACEHOLDER_GADGET",
        )
        self.assert_reject(
            own_entry_manifest({"wk_ret": "0x2bc4", "wk_pop_r8_ret": "0x2bc4"}),
            "PLACEHOLDER_GADGET",
        )
        self.assert_reject(
            own_entry_manifest({"wk_ret": "0x2bc4", "wk_pop_rdi_ret": 0}),
            "PLACEHOLDER",
        )
        # Without placeholders the calibration-bound manifest is valid (still
        # blocked because the own entry run field is missing and dependencies
        # are false).
        out = rs.validate_manifest(self.calibration_manifest(), project_root=ROOT)
        self.assertFalse(out["computed"]["ready_layers"]["entry"])
        self.assertTrue(any("missing:entry.own_entry_run" in r for r in out["computed"]["blocked_by"]["entry"]))
        self.assertFalse(any("reference_only_pending" in r for r in out["computed"]["blocked_by"]["entry"]))

        # A placeholder-free value that differs from the bound registry offsets
        # cannot satisfy the calibration field.
        self.assert_reject(
            own_entry_manifest({"wk_ret": "0x2bc4", "wk_pop_rdi_ret": "0x26d19"}),
            "CALIBRATION_MISMATCH",
        )

    def test_own_webkit_profile_requires_bound_calibration_artifacts(self) -> None:
        # Missing binding keys/artifacts/provenance are rejected.
        m = self.calibration_manifest()
        del m["fields"]["entry.own_14_42_webkit_profile"]["evidence"]["facts"]
        self.assert_reject(m, "CALIBRATION_BINDING_MISSING")

        m = self.calibration_manifest()
        del m["fields"]["entry.own_14_42_webkit_profile"]["evidence"]["audit"]
        self.assert_reject(m, "CALIBRATION_BINDING_MISSING")

        m = self.calibration_manifest()
        del m["fields"]["entry.own_14_42_webkit_profile"]["evidence"]["facts"]["libkernel"]
        self.assert_reject(m, "CALIBRATION_BINDING_MISSING")

        m = self.calibration_manifest()
        del m["artifacts"]["calibration-audit"]
        self.assert_reject(m, "MISSING_ARTIFACT")

        m = self.calibration_manifest()
        del m["artifacts"]["calibration-facts-webkit"]
        self.assert_reject(m, "MISSING_ARTIFACT")

        m = self.calibration_manifest(provenance_overrides={"calibration-audit": "reference_only"})
        self.assert_reject(m, "PROVENANCE_MISMATCH")

        # The registry artifact alone cannot stand in for facts + audit bindings.
        m = self.calibration_manifest()
        m["fields"]["entry.own_14_42_webkit_profile"]["evidence"] = {"artifact": "calibration-registry"}
        self.assert_reject(m, "CALIBRATION_BINDING_MISSING")

        # Bound offsets must equal registry offsets numerically.
        m = self.calibration_manifest()
        m["fields"]["entry.own_14_42_webkit_profile"]["value"]["wk_pop_rdi_ret"] = "0x26d19"
        self.assert_reject(m, "CALIBRATION_MISMATCH")

        m = self.calibration_manifest()
        m["fields"]["entry.own_14_42_webkit_profile"]["value"]["extra_key"] = "0x1234"
        self.assert_reject(m, "CALIBRATION_MISMATCH")

        # The valid bound manifest validates; entry stays blocked by own_entry_run.
        out = rs.validate_manifest(self.calibration_manifest(), project_root=ROOT)
        self.assertFalse(out["computed"]["ready_layers"]["entry"])
        self.assertEqual(out["computed"]["blocked_by"]["entry"], ["missing:entry.own_entry_run"])

    def test_calibration_stale_and_tampered_artifacts_rejected(self) -> None:
        # Tampered registry boolean without a resealed self-hash.
        bad_registry = deepcopy(self.cal_docs["calibration-registry"])
        bad_registry["consoleVerified"] = True
        m = self.calibration_manifest(
            raw_overrides={
                "calibration-registry": self.calibration_raw("calibration-registry", bad_registry)
            }
        )
        self.assert_reject(m, "CALIBRATION_TAMPERED")

        # Resealed registry with a tampered boolean (computed value must stay false).
        bad_registry = deepcopy(self.cal_docs["calibration-registry"])
        bad_registry["ownCalibration"] = False
        core = {k: v for k, v in bad_registry.items() if k != "registrySha256"}
        bad_registry["registrySha256"] = hashlib.sha256(
            cal.canonical_json(core).encode("utf-8")
        ).hexdigest()
        m = self.calibration_manifest(
            raw_overrides={
                "calibration-registry": self.calibration_raw("calibration-registry", bad_registry)
            }
        )
        self.assert_reject(m, "CALIBRATION_TAMPERED")

        # Resealed registry with a changed offset.
        bad_registry = deepcopy(self.cal_docs["calibration-registry"])
        bad_registry["offsets"]["wk_pop_rdi_ret"] = "0x999999"
        core = {k: v for k, v in bad_registry.items() if k != "registrySha256"}
        bad_registry["registrySha256"] = hashlib.sha256(
            cal.canonical_json(core).encode("utf-8")
        ).hexdigest()
        m = self.calibration_manifest(
            raw_overrides={
                "calibration-registry": self.calibration_raw("calibration-registry", bad_registry)
            }
        )
        self.assert_reject(m, "CALIBRATION_TAMPERED")

        # Stale facts file: artifact hash matches the new file, registry factsSha256 does not.
        bad_facts = deepcopy(self.cal_docs["calibration-facts-webkit"])
        bad_facts["source"]["bytes"] += 1
        m = self.calibration_manifest(
            raw_overrides={
                "calibration-facts-webkit": cal.pretty_json(bad_facts).encode("utf-8")
            }
        )
        self.assert_reject(m, "CALIBRATION_STALE")

        # Tampered audit file.
        bad_audit = deepcopy(self.cal_docs["calibration-audit"])
        bad_audit["entries"]["wk_ret"]["bytes"] = "90"
        m = self.calibration_manifest(
            raw_overrides={"calibration-audit": cal.pretty_json(bad_audit).encode("utf-8")}
        )
        self.assert_reject(m, "CALIBRATION_STALE")

        # 14.22 source hash inside facts is rejected as stale/foreign before binding.
        bad_facts = deepcopy(self.cal_docs["calibration-facts-webkit"])
        bad_facts["source"]["sha256"] = cal.REJECTED_1422_HASHES["webkit"]
        m = self.calibration_manifest(
            raw_overrides={
                "calibration-facts-webkit": cal.pretty_json(bad_facts).encode("utf-8")
            }
        )
        self.assert_reject(m, "CALIBRATION_STALE")

        # Missing console verification cannot be flipped in the manifest either.
        m = self.calibration_manifest()
        m["computed"]["ready_layers"]["entry"] = True
        self.assert_reject(m, "HAND_SET_FLAG")

    def test_security_flags_0x17_gate_rejected_but_record_only_accepted(self) -> None:
        m = deepcopy(self.base)
        m["fields"]["kernel.security_flags"]["expected"] = "0x17"
        self.assert_reject(m, "SECURITY_GATE")

        m = deepcopy(self.base)
        m["fields"]["kernel.security_flags"]["value"] = "0x0100000000000017"
        self.assert_reject(m, "SECURITY_GATE")

        m = deepcopy(self.base)
        m["fields"]["kernel.security_flags"]["required_by"] = ["kernel_r4.k2"]
        self.assert_reject(m, "SECURITY_GATE")

        m = deepcopy(self.base)
        m["fields"]["kernel.security_flags"]["kind"] = "security_gate"
        self.assert_reject(m, "SECURITY_GATE")

        m = deepcopy(self.base)
        m["fields"]["kernel.security_flags"]["record_by"] = []
        self.assert_reject(m, "SECURITY_GATE")

        m = deepcopy(self.base)
        del m["fields"]["kernel.security_flags"]
        self.assert_reject(m, "MISSING_SECURITY_FIELD")

        m = deepcopy(self.base)
        m["fields"]["kernel.security_flags"]["offset"] = "0xda4068"
        self.assert_reject(m, "DUMP_FIELD_MISMATCH")

        out = rs.validate_manifest(deepcopy(self.base), project_root=ROOT)
        self.assertEqual(out["fields"]["kernel.security_flags"]["kind"], "runtime_record_only")
        self.assertEqual(out["fields"]["kernel.security_flags"]["required_by"], [])
        self.assertEqual(out["fields"]["kernel.security_flags"]["record_by"], ["kernel_r4.k2"])

    def test_t2_required_and_inconsistent_rejected(self) -> None:
        m = deepcopy(self.base)
        m["fields"]["dump.sysentvec.sv_size"]["required_by"].append("t2")
        self.assert_reject(m, "T2_REQUIRED")

        m = deepcopy(self.base)
        m["t2_reference"]["required_by"] = ["kernel_r5.own_page"]
        self.assert_reject(m, "T2_REQUIRED")

        m = deepcopy(self.base)
        m["t2_reference"]["role"] = "required"
        self.assert_reject(m, "T2_REQUIRED")

        m = deepcopy(self.base)
        m["t2_reference"]["gate"] = "GO"
        self.assert_reject(m, "T2_INCONSISTENT")

        m = deepcopy(self.base)
        m["t2_reference"]["passed"] = list(rs.T2_STAGES)
        m["t2_reference"]["unrun"] = []
        m["t2_reference"]["gate"] = "NO-GO"
        self.assert_reject(m, "T2_INCONSISTENT")

        m = deepcopy(self.base)
        m["t2_reference"]["passed"] = ["copyin", "mmap", "dmap", "mprotect"]
        m["t2_reference"]["unrun"] = ["stub"]
        self.assert_reject(m, "T2_INCONSISTENT")

        m = deepcopy(self.base)
        m["t2_reference"]["passed"] = ["copyin", "bogus"]
        self.assert_reject(m, "T2_INCONSISTENT")

        own_artifact = file_meta(NOTICE_FILE, "chains/fontranges-1442/NOTICE.md", "own_console_log")

        def with_own_page_proof(proof: str):
            m = deepcopy(self.base)
            m["artifacts"]["own-evidence"] = own_artifact
            m["fields"]["kernel_r5.own_page.proof"] = {
                "kind": "own_page_proof",
                "value": proof,
                "level": "L3",
                "required_by": ["kernel_r5.own_page"],
                "provenance": "own_console_log",
                "evidence": {"artifact": "own-evidence"},
            }
            return m

        # T2 all-six is reference-only and can never satisfy own_page, even when
        # the T2 reference itself is GO with all six stages.
        t2_go = deepcopy(self.base)
        t2_go["t2_reference"]["gate"] = "GO"
        t2_go["t2_reference"]["passed"] = list(rs.T2_STAGES)
        t2_go["t2_reference"]["unrun"] = []
        out = rs.validate_manifest(t2_go, project_root=ROOT)
        self.assertTrue(all(value is False for value in out["computed"]["ready_layers"].values()))
        self.assertIn("missing:kernel_r5.own_page.proof", out["computed"]["blocked_by"]["kernel_r5.own_page"])

        self.assert_reject(with_own_page_proof("t2_all_six"), "T2_NOT_OWN_PAGE_PROOF")
        t2_go_with_proof = with_own_page_proof("t2_all_six")
        t2_go_with_proof["t2_reference"].update(
            {"gate": "GO", "passed": list(rs.T2_STAGES), "unrun": []}
        )
        self.assert_reject(t2_go_with_proof, "T2_NOT_OWN_PAGE_PROOF")

        # Defense in depth: even if readiness is computed directly with a
        # t2_all_six proof field, own_page must stay false.
        t2_all_six_field = {
            "kind": "own_page_proof",
            "value": "t2_all_six",
            "level": "L3",
            "required_by": ["kernel_r5.own_page"],
            "provenance": "own_console_log",
        }
        ready, blocked = rs.compute_readiness(
            {"kernel_r5.own_page.proof": t2_all_six_field},
            {"gate": "GO", "passed": list(rs.T2_STAGES)},
        )
        self.assertFalse(ready["kernel_r5.own_page"])
        self.assertIn("t2_reference_only_not_own_page_proof", blocked["kernel_r5.own_page"])

        out = rs.validate_manifest(with_own_page_proof("own_flow_16k"), project_root=ROOT)
        self.assertEqual(out["fields"]["kernel_r5.own_page.proof"]["value"], "own_flow_16k")
        self.assertFalse(out["computed"]["ready_layers"]["kernel_r5.own_page"])
        self.assertIn("dependency_not_ready:kernel_r4.k1b", out["computed"]["blocked_by"]["kernel_r5.own_page"])

    def test_cross_build_text_pointer_and_build_hash_rejected(self) -> None:
        m = deepcopy(self.base)
        m["fields"]["dump.sysentvec.sv_size"]["value"] = "0xffffffff81f55bc8"
        self.assert_reject(m, "CROSS_BUILD")

        m = deepcopy(self.base)
        m["fields"]["dump.sysentvec.sv_size"]["value"] = "text+0x265bc8"
        self.assert_reject(m, "CROSS_BUILD")

        m = deepcopy(self.base)
        m["fields"]["dump.sysentvec.sv_size"]["build_sha256"] = DUMP40_SHA
        self.assert_reject(m, "CROSS_BUILD")

        m = deepcopy(self.base)
        m["fields"]["dump.pipe_ops.q0"] = {
            "kind": "static_u64",
            "offset": "0x188f7d0",
            "value": "text+0x265bc8",
            "required_by": ["r3", "kernel_r4.k2"],
            "provenance": "own_dump",
            "evidence": {"artifact": "dump14.42"},
        }
        self.assert_reject(m, "CROSS_BUILD")

        # The correct 14.42 pipe_ops q0 field is accepted.
        m = deepcopy(self.base)
        m["fields"]["dump.pipe_ops.q0"] = {
            "kind": "static_u64",
            "offset": "0x188f7d0",
            "value": "text+0x265078",
            "required_by": ["r3", "kernel_r4.k2"],
            "provenance": "own_dump",
            "evidence": {"artifact": "dump14.42"},
        }
        out = rs.validate_manifest(m, project_root=ROOT)
        self.assertTrue(all(value is False for value in out["computed"]["ready_layers"].values()))

    def test_hand_set_flags_rejected(self) -> None:
        cases = []
        m = deepcopy(self.base)
        m["ready"] = True
        cases.append(m)
        m = deepcopy(self.base)
        m["calibrated"] = "yes"
        cases.append(m)
        m = deepcopy(self.base)
        m["verified"] = "all"
        cases.append(m)
        m = deepcopy(self.base)
        m["gates"] = {"entry": True}
        cases.append(m)
        m = deepcopy(self.base)
        m["layers"] = {"entry": {"ready": True}}
        cases.append(m)
        m = deepcopy(self.base)
        m["fields"]["entry.own_14_42_webkit_profile"]["ready"] = True
        cases.append(m)
        m = deepcopy(self.base)
        m["computed"]["ready_layers"]["entry"] = True
        cases.append(m)
        m = deepcopy(self.base)
        m["computed"]["verified"] = True
        cases.append(m)
        for index, manifest in enumerate(cases):
            with self.subTest(index=index):
                self.assert_reject(manifest, "HAND_SET_FLAG")

    def test_match_dump_fields_and_build_gate_rejected(self) -> None:
        cases = [
            ("browser_can_read_build", True, "BUILD_GATE"),
            ("build_check_stage", "entry", "BUILD_GATE"),
            ("kernel_build", "r231030/releases/14.40 Nov 25 2026 02:17:23", "MATCH_MISMATCH"),
            ("kernel_build_offset", "0xdd4384", "MATCH_MISMATCH"),
            ("ua_exact", "PlayStation 5/14.40", "MATCH_MISMATCH"),
            ("fw_hex", "0x14400005", "MATCH_MISMATCH"),
            ("firmware", "14.50", "UNKNOWN_FIRMWARE"),
        ]
        for key, value, code in cases:
            with self.subTest(key=key):
                m = deepcopy(self.base)
                m["match"][key] = value
                self.assert_reject(m, code)

        m = deepcopy(self.base)
        m["id"] = "14.40-r231030"
        self.assert_reject(m, "MATCH_MISMATCH")

        m = deepcopy(self.base)
        m["schema"] = "rs-capabilities-v1"
        self.assert_reject(m, "BAD_SCHEMA")

        m = deepcopy(self.base)
        m["fields"]["dump.sysentvec.sv_size"]["value"] = "0x2de"
        self.assert_reject(m, "DUMP_FIELD_MISMATCH")

        m = deepcopy(self.base)
        m["fields"]["dump.sysentvec.sv_table"]["value"] = "data+0x1baa38"
        self.assert_reject(m, "DUMP_FIELD_MISMATCH")

        m = deepcopy(self.base)
        m["fields"]["dump.sysentvec.sv_size"]["offset"] = "0xdeddc0"
        self.assert_reject(m, "DUMP_FIELD_MISMATCH")

    def test_dump_verify_json_merge_is_checked(self) -> None:
        payload = {
            "schema": rs.DUMP_VERIFY_SCHEMA,
            "ok": True,
            "dumps": {"14.42": {"sha256": DUMP42_SHA, "size": 51920896}},
            "cross": {"passed": True},
        }
        out = rs.validate_manifest(
            deepcopy(self.base), project_root=ROOT, dump_verify_payload=payload
        )
        self.assertFalse(out["computed"]["ready_layers"]["entry"])

        bad = deepcopy(payload)
        bad["dumps"]["14.42"]["sha256"] = DUMP40_SHA
        with self.assertRaises(rs.CapabilityError) as cm:
            rs.validate_manifest(deepcopy(self.base), project_root=ROOT, dump_verify_payload=bad)
        self.assertEqual(cm.exception.code, "STALE_DUMP_VERIFY_JSON")

        bad = deepcopy(payload)
        bad["ok"] = False
        with self.assertRaises(rs.CapabilityError) as cm:
            rs.validate_manifest(deepcopy(self.base), project_root=ROOT, dump_verify_payload=bad)
        self.assertEqual(cm.exception.code, "STALE_DUMP_VERIFY_JSON")

        bad = deepcopy(payload)
        bad["schema"] = "other"
        with self.assertRaises(rs.CapabilityError) as cm:
            rs.validate_manifest(deepcopy(self.base), project_root=ROOT, dump_verify_payload=bad)
        self.assertEqual(cm.exception.code, "STALE_DUMP_VERIFY_JSON")

        bad = deepcopy(payload)
        bad["cross"] = {"passed": False}
        with self.assertRaises(rs.CapabilityError) as cm:
            rs.validate_manifest(deepcopy(self.base), project_root=ROOT, dump_verify_payload=bad)
        self.assertEqual(cm.exception.code, "STALE_DUMP_VERIFY_JSON")

    def test_cli_valid_invalid_and_dump_verify_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmpdir = Path(tmp)
            manifest_path = tmpdir / "manifest.json"
            manifest_path.write_text(json.dumps(self.base), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(TOOL), "--manifest", str(manifest_path), "--project-root", str(ROOT)],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertTrue(all(value is False for value in payload["computed"]["ready_layers"].values()))
            self.assertEqual(payload["computed"]["validator"], rs.VALIDATOR)

            missing = subprocess.run(
                [sys.executable, str(TOOL), "--manifest", str(tmpdir / "missing.json"), "--project-root", str(ROOT)],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(missing.returncode, 2)
            self.assertEqual(json.loads(missing.stderr)["error"]["code"], "IO_ERROR")

            bad = deepcopy(self.base)
            bad["ready"] = True
            bad_path = tmpdir / "bad.json"
            bad_path.write_text(json.dumps(bad), encoding="utf-8")
            rejected = subprocess.run(
                [sys.executable, str(TOOL), "--manifest", str(bad_path), "--project-root", str(ROOT)],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(rejected.returncode, 3)
            self.assertEqual(json.loads(rejected.stderr)["error"]["code"], "HAND_SET_FLAG")

            # Produce a real Step 1 JSON and merge it through the CLI.
            verify_proc = subprocess.run(
                [sys.executable, str(REPO / "tools" / "kdump_verify.py"), "--json"],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            self.assertEqual(verify_proc.returncode, 0, verify_proc.stderr)
            verify_path = tmpdir / "verify.json"
            verify_path.write_text(verify_proc.stdout, encoding="utf-8")
            merged = subprocess.run(
                [
                    sys.executable,
                    str(TOOL),
                    "--manifest",
                    str(manifest_path),
                    "--project-root",
                    str(ROOT),
                    "--dump-verify-json",
                    str(verify_path),
                ],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            self.assertEqual(merged.returncode, 0, merged.stderr)
            merged_json = json.loads(merged.stdout)
            self.assertEqual(merged_json["computed"]["evidence_digest"], payload["computed"]["evidence_digest"])

            stale_verify = json.loads(verify_proc.stdout)
            stale_verify["dumps"]["14.42"]["sha256"] = DUMP40_SHA
            stale_path = tmpdir / "stale-verify.json"
            stale_path.write_text(json.dumps(stale_verify), encoding="utf-8")
            stale = subprocess.run(
                [
                    sys.executable,
                    str(TOOL),
                    "--manifest",
                    str(manifest_path),
                    "--project-root",
                    str(ROOT),
                    "--dump-verify-json",
                    str(stale_path),
                ],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            self.assertEqual(stale.returncode, 3)
            self.assertEqual(json.loads(stale.stderr)["error"]["code"], "STALE_DUMP_VERIFY_JSON")

    def test_layer_gate_mapping_matches_shared_registry_and_fails_closed(self) -> None:
        registry = rs.GATE_REGISTRY
        self.assertEqual(registry["schema"], "rs-gate-registry/1")
        self.assertEqual(len(registry["gates"]), 44)
        self.assertEqual(set(rs.LAYER_GATES), set(rs.LAYERS))
        self.assertEqual(set(rs.LAYER_GATE_SCOPE), set(rs.LAYERS))
        self.assertEqual(set(rs.LAYER_GATE_REQUIRES_OFFSETS), set(rs.LAYERS))
        for layer, gate in rs.LAYER_GATES.items():
            self.assertIn(gate, registry["gates"])
            entry = registry["gates"][gate]
            self.assertEqual(entry["scope"], rs.LAYER_GATE_SCOPE[layer])
            self.assertEqual(entry["requires_offsets"], rs.LAYER_GATE_REQUIRES_OFFSETS[layer])
            for prereq in entry["prerequisites"]:
                self.assertIn(prereq, registry["gates"])
        self.assertEqual(rs.LAYER_GATE_MAP, {layer: rs.LAYER_GATES[layer] for layer in rs.LAYERS})
        out = rs.validate_manifest(deepcopy(self.base), project_root=ROOT)
        self.assertEqual(out["computed"]["layer_gates"], rs.LAYER_GATE_MAP)
        self.assertEqual(
            out["computed"]["gate_registry"],
            {"schema": "rs-gate-registry/1", "registry_id": "14.42-r231233"},
        )
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        self.assertEqual(schema["$defs"]["layer_gate_map"]["const"], rs.LAYER_GATE_MAP)
        self.assertEqual(schema["$defs"]["gate_registry_ref"]["const"]["schema"], "rs-gate-registry/1")

        cases = []
        bad = deepcopy(registry)
        del bad["gates"]["T3"]
        cases.append((bad, "GATE_REGISTRY_MISSING"))
        bad = deepcopy(registry)
        bad["gates"]["T3"]["scope"] = {}
        cases.append((bad, "GATE_REGISTRY_MISMATCH"))
        bad = deepcopy(registry)
        bad["gates"]["K5"]["requires_offsets"] = False
        cases.append((bad, "GATE_REGISTRY_MISMATCH"))
        bad = deepcopy(registry)
        bad["gates"]["K5"]["prerequisites"] = ["K4b", "GHOST"]
        cases.append((bad, "GATE_REGISTRY_MISSING"))
        for index, (candidate, code) in enumerate(cases):
            with self.subTest(index=index):
                with self.assertRaises(rs.CapabilityError) as cm:
                    rs.validate_layer_gates(candidate)
                self.assertEqual(cm.exception.code, code)

    def test_loader_handshake_fields_ready_layer_and_schema_rejections(self) -> None:
        loader_fields = {
            "loader.start": ("loader_proof", "L4"),
            "loader.wrong_hash_refusal_first": ("loader_refusal", "L4"),
            "loader.begin_commit_server_token": ("loader_proof", "L4"),
            "loader.result_page_start_marker": ("k5_result", "L4"),
            "loader.replay_refusal": ("loader_replay", "L4"),
        }
        self.assertEqual(set(rs.REQUIRED_FIELDS["loader"]), set(loader_fields))
        removed_field = "loader." + "nonce" + "_hash_proof"
        removed_kind = "nonce" + "_proof"
        self.assertNotIn(removed_field, rs.REQUIRED_FIELDS["loader"])
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        schema_text = SCHEMA_PATH.read_text(encoding="utf-8")
        self.assertNotIn(removed_field, schema_text)
        self.assertNotIn(removed_kind, schema_text)
        self.assertEqual(
            set(schema["$defs"]["canonical_loader_fields"]["properties"]), set(loader_fields)
        )
        pattern = schema["properties"]["fields"]["propertyNames"]["not"]["pattern"]
        for name in loader_fields:
            self.assertEqual(re.search(pattern, name), None, name)
            pattern_key = "^" + re.escape(name) + "$"
            self.assertIn(pattern_key, schema["properties"]["fields"]["patternProperties"])
            allowed = schema["properties"]["fields"]["patternProperties"][pattern_key]["allOf"][1]["properties"]["kind"]["enum"]
            self.assertEqual(set(allowed), rs.REQUIRED_FIELDS["loader"][name]["kinds"])
        self.assertIsNotNone(re.search(pattern, removed_field))
        self.assertIsNotNone(re.search(pattern, "loader.unknown"))
        self.assertIsNone(re.search(pattern, "entry.own_entry_run"))

        own_artifact = file_meta(NOTICE_FILE, "chains/fontranges-1442/NOTICE.md", "own_console_log")
        m = self.calibration_manifest()
        m["artifacts"]["own-evidence"] = own_artifact

        def own_field(kind: str, layers: list[str], level: str = "L3", **extra) -> dict:
            field = {
                "kind": kind,
                "required_by": layers,
                "provenance": "own_console_log",
                "level": level,
                "evidence": {"artifact": "own-evidence"},
            }
            field.update(extra)
            return field

        m["fields"]["entry.own_entry_run"] = own_field("entry_run", ["entry"])
        m["fields"]["arw.read_write_retarget_restore"] = own_field("arw_run", ["arw"])
        m["fields"]["r3.sysent_arity_check"] = own_field("sysent_arity", ["r3"], level="L1")
        m["fields"]["r3.own_run"] = own_field("r3_run", ["r3"])
        m["fields"]["gpu_abi.t3_lab"] = own_field("gpu_lab", ["gpu_abi"])
        m["fields"]["gpu_abi.dma_marker"] = own_field("dma_marker", ["gpu_abi"])
        out = rs.validate_manifest(m, project_root=ROOT)
        for layer in ("entry", "arw", "r3", "gpu_abi"):
            self.assertTrue(out["computed"]["ready_layers"][layer], layer)
            self.assertEqual(out["computed"]["blocked_by"][layer], [])
        self.assertFalse(out["computed"]["ready_layers"]["kernel_r4.k1a"])

        m_loader = deepcopy(m)
        for name, (kind, level) in loader_fields.items():
            m_loader["fields"][name] = own_field(kind, ["loader"], level=level, value="ok")
        out_loader = rs.validate_manifest(m_loader, project_root=ROOT)
        self.assertFalse(out_loader["computed"]["ready_layers"]["loader"])
        self.assertIn("dependency_not_ready:kernel_r5.k4b", out_loader["computed"]["blocked_by"]["loader"])

        def reject(mutated: dict, code: str) -> None:
            with self.assertRaises(rs.CapabilityError) as cm:
                rs.validate_manifest(mutated, project_root=ROOT)
            self.assertEqual(cm.exception.code, code, f"{cm.exception.code}: {cm.exception.message}")

        stale = deepcopy(m_loader)
        stale["fields"][removed_field] = own_field(removed_kind, ["loader"], level="L4")
        reject(stale, "STALE_FIELD")
        stale_kind = deepcopy(m_loader)
        stale_kind["fields"]["loader.wrong_hash_refusal_first"]["kind"] = removed_kind
        reject(stale_kind, "STALE_FIELD")
        bad_kind = deepcopy(m_loader)
        bad_kind["fields"]["loader.wrong_hash_refusal_first"]["kind"] = "gpu_lab"
        reject(bad_kind, "KIND_NOT_ALLOWED")
        unknown = deepcopy(m_loader)
        unknown["fields"]["loader.unknown_handshake"] = own_field("console_log", ["loader"], level="L4")
        reject(unknown, "UNKNOWN_LOADER_FIELD")
        bad_gpu = deepcopy(m)
        bad_gpu["fields"]["gpu_abi.t3_lab"]["kind"] = "arw_run"
        reject(bad_gpu, "KIND_NOT_ALLOWED")
        with tempfile.TemporaryDirectory() as tmp:
            bad_registry = Path(tmp) / "bad.json"
            bad_registry.write_text("{}", encoding="utf-8")
            with self.assertRaises(rs.CapabilityError) as cm:
                rs.load_gate_registry(bad_registry)
            self.assertEqual(cm.exception.code, "GATE_REGISTRY_INVALID")


if __name__ == "__main__":
    unittest.main()
