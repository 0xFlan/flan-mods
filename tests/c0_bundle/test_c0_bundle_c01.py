#!/usr/bin/env python3.11
"""Unit tests for the offline C0.1 entry-only bundle checker and async gate."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from c0_test_helpers import copy_bundle_files, find_bun, load_checker as load_helper

_TESTS_DIR = Path(__file__).resolve().parents[1]
if str(_TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(_TESTS_DIR))
import rs_c0_fixtures  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
ROOT = REPO.parent
TOOL = REPO / "tools" / "c0_bundle_check.py"
BUNDLE = ROOT / "chains" / "flan-1442" / "entry" / "c0.1"
LOCAL_BUNDLE = (BUNDLE / "bundle-manifest.json").is_file()


def load_checker():
    return load_helper("c0_bundle_check_c01")


c0 = load_checker()


@unittest.skipUnless(LOCAL_BUNDLE, f"local C0.1 bundle not present: {BUNDLE}")
class C01BundleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def make_approval(self, bundle_sha: str, manifest_sha: str, complete: bool = False) -> dict:
        return rs_c0_fixtures.make_c01_approval(bundle_sha, manifest_sha, complete=complete)

    def copy_bundle(self) -> Path:
        return copy_bundle_files(BUNDLE, Path(self.tmp.name) / "bundle", c0.BUNDLE_FILES)

    def seal(self, bundle_dir: Path, approval: dict | None = None) -> dict:
        result = c0.write_manifest(bundle_dir)
        manifest = json.loads((bundle_dir / "bundle-manifest.json").read_text(encoding="utf-8"))
        if approval is None:
            approval = self.make_approval(result["bundle_sha256"], result["bundle_manifest_sha256"])
        (bundle_dir / "C0-APPROVAL.json").write_text(
            json.dumps(approval, indent=2) + "\n", encoding="utf-8"
        )
        return result

    def assert_reject(self, bundle_dir: Path, code: str) -> None:
        with self.assertRaises(c0.C0CheckError) as cm:
            c0.audit_bundle(bundle_dir, project_root=ROOT)
        self.assertEqual(cm.exception.code, code, f"{cm.exception.code}: {cm.exception.message}")

    def audit_mutation(self, rel: str, old: str, new: str, expected_codes: set[str]) -> None:
        bundle_dir = self.copy_bundle()
        path = bundle_dir / rel
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text, f"mutation source text missing in {rel}")
        path.write_text(text.replace(old, new, 1), encoding="utf-8")
        self.seal(bundle_dir)
        with self.assertRaises(c0.C0CheckError) as cm:
            c0.audit_bundle(bundle_dir, project_root=ROOT)
        self.assertIn(
            cm.exception.code,
            expected_codes,
            f"{rel}: got {cm.exception.code}: {cm.exception.message}",
        )

    def test_real_bundle_bundle_only_passes_and_template_blocks_run(self) -> None:
        result = c0.audit_bundle(BUNDLE, project_root=ROOT)
        self.assertTrue(result["ok"])
        self.assertEqual(result["schema"], c0.C01_SCHEMA_CHECK)
        self.assertEqual(result["registry_id"], c0.C01_REGISTRY_ID)
        self.assertEqual(result["row_schema"], "rs-c0-row/2")
        self.assertTrue(result["approval_template_ok"])
        self.assertFalse(result["approval_complete"])
        self.assertFalse(result["run_ready"])
        self.assertFalse(result["console_run_authorized"])
        self.assertIn("approval.operator", result["missing_approval_fields"])
        self.assertIn("preregistered.u_r2_expectation", result["missing_approval_fields"])
        approval = json.loads((BUNDLE / "C0-APPROVAL.json").read_text(encoding="utf-8"))
        self.assertEqual(approval["status"], "TEMPLATE_NOT_APPROVED")
        self.assertFalse(approval["approval_complete"])
        self.assertFalse(approval["run_authorized"])
        self.assertIsNone(approval["approval"]["operator"])
        self.assertIsNone(approval["preregistered"]["u_r2_expectation"])

        bundle_only = subprocess.run(
            [
                sys.executable,
                str(TOOL),
                "--bundle-only",
                "--bundle-dir",
                str(BUNDLE),
                "--project-root",
                str(ROOT),
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(bundle_only.returncode, 0, bundle_only.stderr)
        payload = json.loads(bundle_only.stdout)
        self.assertTrue(payload["ok"])
        self.assertFalse(payload["run_ready"])

        gated = subprocess.run(
            [sys.executable, str(TOOL), "--bundle-dir", str(BUNDLE), "--project-root", str(ROOT)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(gated.returncode, 3)
        self.assertEqual(json.loads(gated.stderr)["error"]["code"], "APPROVAL_INCOMPLETE")

    def test_manifest_binding_and_complete_approval(self) -> None:
        bundle_dir = self.copy_bundle()
        result = self.seal(bundle_dir)
        manifest = json.loads((bundle_dir / "bundle-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema"], c0.C01_SCHEMA_BUNDLE)
        self.assertEqual(manifest["registry_id"], c0.C01_REGISTRY_ID)
        self.assertEqual(manifest["row_schema"], "rs-c0-row/2")
        self.assertEqual(sorted(manifest["files"]), c0.BUNDLE_FILES)
        for excluded in ("bundle-manifest.json", "C0-APPROVAL.json"):
            self.assertNotIn(excluded, manifest["files"])
        expected = hashlib.sha256(
            "".join(
                f"{manifest['files'][path]['sha256']}  {path}\n"
                for path in sorted(manifest["files"])
            ).encode("utf-8")
        ).hexdigest()
        self.assertEqual(manifest["bundle_sha256"], expected)
        out = c0.audit_bundle(bundle_dir, project_root=ROOT)
        self.assertTrue(out["ok"])
        self.assertFalse(out["run_ready"])

        complete = self.make_approval(result["bundle_sha256"], result["bundle_manifest_sha256"], complete=True)
        (bundle_dir / "C0-APPROVAL.json").write_text(json.dumps(complete, indent=2) + "\n", encoding="utf-8")
        out2 = c0.audit_bundle(bundle_dir, project_root=ROOT)
        self.assertTrue(out2["approval_complete"])
        self.assertTrue(out2["run_ready"])

        # Any bundle edit invalidates the manifest and approval.
        index = bundle_dir / "index.html"
        index.write_text(index.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        self.assert_reject(bundle_dir, "FILE_HASH_MISMATCH")
        second = c0.write_manifest(bundle_dir)
        self.assertNotEqual(second["bundle_sha256"], result["bundle_sha256"])
        self.assert_reject(bundle_dir, "APPROVAL_BUNDLE_MISMATCH")

    def test_approval_and_preregistered_claims_rejected(self) -> None:
        bundle_dir = self.copy_bundle()
        written = c0.write_manifest(bundle_dir)
        bsha = written["bundle_sha256"]
        man = written["bundle_manifest_sha256"]

        def write(approval: dict) -> None:
            (bundle_dir / "C0-APPROVAL.json").write_text(
                json.dumps(approval, indent=2) + "\n", encoding="utf-8"
            )

        template = self.make_approval(bsha, man, complete=False)
        template["run_authorized"] = True
        write(template)
        self.assert_reject(bundle_dir, "APPROVAL_INCONSISTENT")

        forged = self.make_approval(bsha, man, complete=False)
        forged["approval_complete"] = True
        forged["run_authorized"] = True
        forged["status"] = "APPROVED"
        write(forged)
        self.assert_reject(bundle_dir, "APPROVAL_INCOMPLETE")

        missing_expect = self.make_approval(bsha, man, complete=True)
        missing_expect["preregistered"]["u_r2_expectation"] = None
        write(missing_expect)
        self.assert_reject(bundle_dir, "APPROVAL_INCOMPLETE")

        missing_pre = self.make_approval(bsha, man, complete=False)
        del missing_pre["preregistered"]
        write(missing_pre)
        self.assert_reject(bundle_dir, "APPROVAL_INCOMPLETE")

        for key, bad_value in (
            ("post_return_delay_ms", 10),
            ("alloc_probe_bytes", 1024),
            ("u_r2_readback_only", False),
        ):
            with self.subTest(key=key):
                bad = self.make_approval(bsha, man, complete=False)
                bad["preregistered"][key] = bad_value
                write(bad)
                self.assert_reject(bundle_dir, "APPROVAL_PIN_MISMATCH")

        bad_row = self.make_approval(bsha, man, complete=False)
        bad_row["row_schema"] = "rs-c0-row/1"
        write(bad_row)
        self.assert_reject(bundle_dir, "APPROVAL_PIN_MISMATCH")

        wrong_scope = self.make_approval(bsha, man, complete=False)
        wrong_scope["scope"]["arw"] = True
        write(wrong_scope)
        self.assert_reject(bundle_dir, "APPROVAL_SCOPE_MISMATCH")

        wrong_bundle = self.make_approval(bsha, man, complete=False)
        wrong_bundle["bundle_sha256"] = "1" * 64
        write(wrong_bundle)
        self.assert_reject(bundle_dir, "APPROVAL_BUNDLE_MISMATCH")

        wrong_manifest = self.make_approval(bsha, "2" * 64, complete=False)
        write(wrong_manifest)
        self.assert_reject(bundle_dir, "APPROVAL_BUNDLE_MISMATCH")

        for lookalike in (
            "PlayStation 5/14.40",
            "PlayStation 5/14.420",
            "PlayStation 5/14.42.1",
            "PlayStation 5/14.42beta",
            "PlayStation 5/14.42_extra",
            "PlayStation 5/14.42.",
            "XPlayStation 5/14.42",
        ):
            with self.subTest(lookalike=lookalike):
                bad_ua = self.make_approval(bsha, man, complete=True)
                bad_ua["approval"]["console_state"]["ua_observed"] = lookalike
                write(bad_ua)
                self.assert_reject(bundle_dir, "APPROVAL_PIN_MISMATCH")

    def test_c01_specific_static_mutations(self) -> None:
        cases = [
            (
                "entry.js",
                "state.winner = winner.str;",
                "state.winner = null;",
                {"FINAL_SPRAY_RETAINED"},
            ),
            (
                "entry.js",
                "return { str: spray[i], index: i, spray };",
                "return { str: null, index: i, spray };",
                {"FINAL_SPRAY_RETAINED"},
            ),
            (
                "entry.js",
                "const C0_POST_RETURN_DELAY_MS = 50;",
                "const C0_POST_RETURN_DELAY_MS = 10;",
                {"POST_RETURN_TASK"},
            ),
            (
                "entry.js",
                "if (!C0_UA_TOKEN_RE.test(ua)) return { ok: false };",
                "if (!ua.includes(C0_UA_EXACT)) return { ok: false };",
                {"UA_GATE"},
            ),
            (
                "entry.js",
                "      }, C0_POST_RETURN_DELAY_MS);\n    }, 0);",
                "      }, 10);\n    }, 0);",
                {"POST_RETURN_TASK"},
            ),
            (
                "entry.js",
                "function schedulePostReturn(runtime, flags, post, resolve) {\n    c0Mark(STAGE.POST_START);",
                "function schedulePostReturn(runtime, flags, post, resolve) {\n    c0Mark(STAGE.POST_START);\n    setTimeout(function () {}, 1);",
                {"POST_RETURN_TASK"},
            ),
            (
                "entry.js",
                "const code = winner.charCodeAt(C0_R2_OFFSET + i);",
                "const code = winner.charCodeAt(i);",
                {"U_R2_READBACK"},
            ),
            (
                "entry.js",
                "u_r2_hex: post ? post.uR2Hex : null,",
                "u_r2_hex: null,",
                {"U_R2_READBACK"},
            ),
            (
                "entry.js",
                "u_r2_readback_only: true,",
                "u_r2_readback_only: false,",
                {"U_R2_READBACK"},
            ),
            (
                "entry.js",
                "timer_resolution_ms: t ? t.timerResolutionMs : null,",
                "timer_resolution_ms: null,",
                {"STAGE_TIMINGS"},
            ),
            (
                "entry.js",
                "      gate_ms: t ? elapsedMs(t.start, t.gate) : null,",
                "      gate: t ? elapsedMs(t.start, t.gate) : null,",
                {"STAGE_TIMINGS"},
            ),
            (
                "entry.js",
                "    flags.final_ok = 1;\n  }\n\n  function postReturnTask",
                "    flags.final_ok = 1;\n    flags.clean_return = 1;\n  }\n\n  function postReturnTask",
                {"PREMATURE_CLEAN_RETURN"},
            ),
            (
                "entry.js",
                "flags.health_ok = allocOk && clockOk ? 1 : 0;",
                "flags.health_ok = 1;",
                {"PREMATURE_CLEAN_RETURN"},
            ),
            (
                "entry.js",
                "clean_return: flags.clean_return,",
                "clean_return: 1,",
                {"PREMATURE_CLEAN_RETURN", "ASYNC_ROW"},
            ),
            (
                "entry.js",
                "        flags.clean_return &&\n        flags.post_return_task &&\n        flags.health_ok &&\n        flags.u_r2_read_ok,",
                "        flags.clean_return &&\n        flags.post_return_task &&\n        flags.health_ok,",
                {"PREMATURE_CLEAN_RETURN"},
            ),
            (
                "entry.js",
                "schema: C0_ROW_SCHEMA,",
                "schema: 'rs-c0-row/1',",
                {"ASYNC_ROW"},
            ),
            (
                "entry.js",
                "return new Promise(function (resolve) {",
                "return new Object(function (resolve) {",
                {"ASYNC_ROW"},
            ),
            (
                "index.html",
                "window.C0Entry.runOnce().then(function (row) {\n            result.textContent = JSON.stringify(row);\n            renderRow(row);\n          });",
                "var pending = window.C0Entry.runOnce();\n          result.textContent = JSON.stringify(pending);",
                {"ASYNC_ROW", "TERMINAL_ROW"},
            ),
            (
                "entry.js",
                "wk_pivot: 0x2acc47e,",
                "wk_pivot: 0x2acc47f,",
                {"OFFSET_MISMATCH"},
            ),
            (
                "entry.js",
                "    runWriteRound(state.leak.chunk, 2, active.unicodeRangeMax, config);",
                "    runWriteRound(state.leak.chunk, 2, active.unicodeRangeMax, config);\n    runWriteRound(chars, 2, 3, config);",
                {"RUNWRITE_CALL_COUNT"},
            ),
            (
                "entry.js",
                "  const c0Public = {",
                "  console.log('leak');\n  window.C0Entry = Object.freeze({",
                {"DOM_USE", "BANNED_TOKEN"},
            ),
            (
                "entry.js",
                "  const c0Public = {",
                "  eval('bad');\n  window.C0Entry = Object.freeze({",
                {"BANNED_TOKEN"},
            ),
            (
                "entry.js",
                "  const c0Public = {",
                "  const TODO = 1;\n  window.C0Entry = Object.freeze({",
                {"PLACEHOLDER"},
            ),
            (
                "index.html",
                "see LICENSE",
                "see the licence file",
                {"CREDIT_MISSING"},
            ),
        ]
        for index, (rel, old, new, expected) in enumerate(cases):
            with self.subTest(index=index, rel=rel, expected=expected):
                self.audit_mutation(rel, old, new, expected)

    def test_cli_write_manifest_and_approval_template_never_authorizes(self) -> None:
        bundle_dir = self.copy_bundle()
        proc = subprocess.run(
            [
                sys.executable,
                str(TOOL),
                "--bundle-dir",
                str(bundle_dir),
                "--project-root",
                str(ROOT),
                "--write-manifest",
                "--write-approval",
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertFalse(payload["approval"]["approval_complete"])
        self.assertFalse(payload["approval"]["run_authorized"])
        approval = json.loads((bundle_dir / "C0-APPROVAL.json").read_text(encoding="utf-8"))
        self.assertEqual(approval["status"], "TEMPLATE_NOT_APPROVED")
        self.assertIsNone(approval["approval"]["operator"])
        self.assertFalse(c0.audit_bundle(bundle_dir, project_root=ROOT)["run_ready"])

    def run_async_with_bun(self, uas: list[str]) -> list[dict]:
        bun = find_bun()
        if not bun:
            self.skipTest("Bun is not available for the async gate behavior test")
        script = (
            "const fs = require('fs');"
            "const source = fs.readFileSync(process.env.C01_ENTRY, 'utf8');"
            "const uas = JSON.parse(process.env.C01_UAS);"
            "(async function () {"
            "  const rows = [];"
            "  for (const ua of uas) {"
            "    const win = {};"
            "    const nav = { userAgent: ua };"
            "    const doc = {"
            "      querySelector: function () {"
            "        return { getAttribute: function () { return '14.42-c0.1-entry-only-r231233'; } };"
            "      }"
            "    };"
            "    new Function('window', 'navigator', 'document', source)(win, nav, doc);"
            "    const first = win.C0Entry.runOnce();"
            "    const second = win.C0Entry.runOnce();"
            "    const pair = await Promise.all([first, second]);"
            "    rows.push({ first: pair[0], second: pair[1] });"
            "  }"
            "  process.stdout.write(JSON.stringify(rows));"
            "})().catch(function (err) { process.stderr.write(String(err && err.stack || err)); process.exit(1); });"
        )
        env = dict(os.environ)
        env["C01_ENTRY"] = str(BUNDLE / "entry.js")
        env["C01_UAS"] = json.dumps(uas)
        proc = subprocess.run(
            [bun, "-e", script],
            capture_output=True,
            text=True,
            env=env,
            timeout=90,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rows = json.loads(proc.stdout)
        self.assertEqual(len(rows), len(uas))
        return rows

    def test_async_gate_and_duplicate_behavior_with_bun(self) -> None:
        valid_uas = [
            "PlayStation 5/14.42",
            "Mozilla/5.0 (PlayStation 5/14.42) AppleWebKit/605.1.15",
            "(PlayStation 5/14.42)",
        ]
        invalid_uas = [
            "PlayStation 5/14.420",
            "PlayStation 5/14.42.1",
            "PlayStation 5/14.42beta",
            "PlayStation 5/14.40",
            "XPlayStation 5/14.42",
            "PlayStation 5/14.42_extra",
            "PlayStation 5/14.42.",
        ]
        pairs = self.run_async_with_bun(valid_uas + invalid_uas)
        for ua, pair in zip(valid_uas + invalid_uas, pairs):
            first, second = pair["first"], pair["second"]
            with self.subTest(ua=ua, first=first.get("terminal_code")):
                self.assertEqual(first["schema"], "rs-c0-row/2")
                self.assertEqual(second["schema"], "rs-c0-row/2")
                self.assertEqual(second["terminal_code"], "RS-E11")
                self.assertEqual(second["fail_reason"], "duplicate_tap")
                self.assertEqual(second["clean_return"], 0)
                self.assertEqual(first["clean_return"], 0)
                self.assertEqual(first["post_return_task"], 0)
                self.assertEqual(first["notification_sent"], 0)
                self.assertEqual(first["notification_counts_as_success"], False)
                self.assertEqual(first["u_r2_read_ok"], 0)
                self.assertIsNone(first["u_r2_hex"])
                timings = first["timings"]
                for key in (
                    "gate_ms",
                    "leak_ms",
                    "oob_ms",
                    "module_ms",
                    "final_ms",
                    "post_return_ms",
                    "total_ms",
                    "timer_resolution_ms",
                ):
                    self.assertIn(key, timings)
                self.assertEqual(timings["post_return_delay_ms"], 50)
                self.assertEqual(timings["alloc_probe_bytes"], 4096)
            if ua in valid_uas:
                self.assertEqual(first["gate_ok"], 1)
                self.assertEqual(first["ua_exact"], 1)
                self.assertEqual(first["terminal_code"], "RS-E10")
                self.assertEqual(first["fail_reason"], "leak")
                self.assertEqual(first["leak_ok"], 0)
            else:
                self.assertEqual(first["gate_ok"], 0)
                self.assertEqual(first["ua_exact"], 0)
                self.assertEqual(first["terminal_code"], "RS-E01")
                self.assertEqual(first["fail_reason"], "gate")

    def test_c01_shared_ua_rule_matches_rs_ua(self) -> None:
        self.assertTrue(c0.has_exact_ua("PlayStation 5/14.42"))
        self.assertTrue(c0.has_exact_ua("Mozilla/5.0 (PlayStation 5/14.42) AppleWebKit/605.1.15"))
        self.assertTrue(c0.has_exact_ua("(PlayStation 5/14.42)"))
        for lookalike in (
            "PlayStation 5/14.420",
            "PlayStation 5/14.42.1",
            "PlayStation 5/14.42beta",
            "PlayStation 5/14.42_extra",
            "PlayStation 5/14.42.",
            "XPlayStation 5/14.42",
            "PlayStation 5/14.40",
        ):
            with self.subTest(lookalike=lookalike):
                self.assertFalse(c0.has_exact_ua(lookalike))
                self.assertIsNone(c0.SHARED_UA_RE.search(lookalike))
        self.assertFalse(c0.has_exact_ua(None))

    def test_c01_validation_uses_shared_contract(self) -> None:
        bundle_dir = self.copy_bundle()
        self.seal(bundle_dir)
        with mock.patch.object(
            c0.c0_contract,
            "validate_c01_approval_structure",
            return_value=[("APPROVAL_PIN_MISMATCH", "sentinel contract")],
        ) as patched:
            with self.assertRaises(c0.C0CheckError) as cm:
                c0.audit_bundle(bundle_dir, project_root=ROOT)
            self.assertEqual(cm.exception.code, "APPROVAL_PIN_MISMATCH")
            self.assertIn("sentinel contract", cm.exception.message)
            self.assertEqual(patched.call_count, 1)

        def raise_verify(approval, bundle_dir_arg):
            raise c0.c0_contract.C0ContractError("APPROVAL_BUNDLE_MISMATCH", "sentinel bundle")

        with mock.patch.object(c0.c0_contract, "verify_c01_bundle", side_effect=raise_verify) as vpatched:
            with self.assertRaises(c0.C0CheckError) as cm:
                c0.audit_bundle(bundle_dir, project_root=ROOT)
            self.assertEqual(cm.exception.code, "APPROVAL_BUNDLE_MISMATCH")
            self.assertIn("sentinel bundle", cm.exception.message)
            self.assertEqual(vpatched.call_count, 1)

        approval = json.loads((bundle_dir / "C0-APPROVAL.json").read_text(encoding="utf-8"))
        bad_fw = deepcopy(approval)
        bad_fw["fw_hex"] = "0x14400001"
        (bundle_dir / "C0-APPROVAL.json").write_text(json.dumps(bad_fw), encoding="utf-8")
        self.assert_reject(bundle_dir, "APPROVAL_PIN_MISMATCH")
        bad_pin = deepcopy(approval)
        bad_pin["pinned"]["calibration14.42_sha256"] = "0" * 64
        (bundle_dir / "C0-APPROVAL.json").write_text(json.dumps(bad_pin), encoding="utf-8")
        self.assert_reject(bundle_dir, "APPROVAL_PIN_MISMATCH")

        row = {
            "schema": c0.C01_ROW_SCHEMA,
            "registry_id": c0.C01_REGISTRY_ID,
            "firmware": "14.42",
            "ua": "PlayStation 5/14.42",
            "ua_exact": 1,
            "row_utc": "2026-12-28T12:30:00Z",
            "terminal_code": "RS-C0-OK",
            "timings": {"total_ms": 1},
            "gate_ok": 1,
            "leak_ok": 1,
            "oob_ok": 1,
            "module_base_16k_aligned": 1,
            "vtable_low12_ok": 1,
            "final_ok": 1,
            "winner_retained": 1,
            "post_return_task": 1,
            "clean_return": 1,
            "health_ok": 1,
            "u_r2_read_ok": 1,
            "entry_ok": 1,
            "u_r2_readback_only": True,
            "notification_counts_as_success": False,
        }
        self.assertTrue(c0.validate_c0_row_contract(row))
        bad_row = deepcopy(row)
        bad_row["clean_return"] = 2
        with self.assertRaises(c0.C0CheckError) as cm:
            c0.validate_c0_row_contract(bad_row)
        self.assertEqual(cm.exception.code, "BAD_C0_ROW")

    def test_post_return_success_path_with_test_hook_bun(self) -> None:
        bun = find_bun()
        if not bun:
            self.skipTest("Bun is not available for the post-return behavior test")
        script = r'''
(async function () {
  const fs = require('fs');
  const source = fs.readFileSync(process.env.C01_ENTRY, 'utf8');
  function load(flag) {
    globalThis.__RS_C0_TEST__ = flag;
    const win = {};
    const nav = { userAgent: 'PlayStation 5/14.42' };
    const doc = {
      querySelector: function () {
        return { getAttribute: function () { return '14.42-c0.1-entry-only-r231233'; } };
      }
    };
    new Function('window', 'navigator', 'document', source)(win, nav, doc);
    return win;
  }
  const production = load(false);
  const productionKeys = Object.keys(production.C0Entry).sort();
  const win = load(true);
  const api = win.C0Entry;
  if (!api.__test) throw new Error('test hook missing');
  const test = api.__test;
  const offset = 0x13c;
  const prefix = 'x'.repeat(offset);
  const bytes = String.fromCharCode(0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88);
  const winner = prefix + bytes + 'tail';
  test.state.winner = winner;
  test.state.finalSpray = [winner];
  const now = performance.now();
  const runtime = {
    ua: 'PlayStation 5/14.42',
    moduleBase: 0x100000000n,
    winnerStr: winner,
    timings: {
      start: now,
      gate: now,
      leak: now,
      oob: now,
      module: now,
      final: now,
      returned: now,
      postReturn: null,
      timerResolutionMs: 0.1,
    },
  };
  const flags = {
    gate_ok: 1,
    leak_ok: 1,
    oob_ok: 1,
    vtable_ok: 1,
    align16k_ok: 1,
    final_ok: 1,
    notification_sent: 0,
    winner_retained: 0,
    post_return_task: 0,
    clean_return: 0,
    health_ok: 0,
    u_r2_read_ok: 0,
  };
  const post = {
    scheduled: true,
    ran: false,
    timerFired: false,
    allocOk: false,
    clockOk: false,
    readOk: false,
    uR2Hex: null,
    winnerRetained: false,
  };
  const row = await new Promise(function (resolve) {
    test.schedulePostReturn(runtime, flags, post, resolve);
  });
  process.stdout.write(JSON.stringify({ productionKeys, row, flags, post }));
})().catch(function (err) {
  process.stderr.write(String(err && err.stack || err));
  process.exit(1);
});
'''
        env = dict(os.environ)
        env["C01_ENTRY"] = str(BUNDLE / "entry.js")
        proc = subprocess.run(
            [bun, "-e", script],
            capture_output=True,
            text=True,
            env=env,
            timeout=90,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout)
        self.assertEqual(result["productionKeys"], ["registryId", "rowSchema", "runOnce"])
        row = result["row"]
        self.assertEqual(row["schema"], "rs-c0-row/2")
        self.assertEqual(row["terminal_code"], "RS-C0-OK")
        self.assertEqual(row["fail_reason"], None)
        self.assertEqual(row["entry_ok"], 1)
        self.assertEqual(row["gate_ok"], 1)
        self.assertEqual(row["clean_return"], 1)
        self.assertEqual(row["post_return_task"], 1)
        self.assertEqual(row["health_ok"], 1)
        self.assertEqual(row["u_r2_read_ok"], 1)
        self.assertEqual(row["winner_retained"], 1)
        self.assertEqual(row["notification_sent"], 1)
        self.assertEqual(row["notification_counts_as_success"], False)
        self.assertEqual(row["u_r2_readback_only"], True)
        self.assertEqual(row["u_r2_hex"], "0x8877665544332211")
        self.assertEqual(row["ua_exact"], 1)
        timings = row["timings"]
        self.assertEqual(timings["timer_resolution_ms"], 0.1)
        self.assertEqual(timings["post_return_delay_ms"], 50)
        self.assertEqual(timings["alloc_probe_bytes"], 4096)
        self.assertIsInstance(timings["post_return_ms"], (int, float))
        self.assertIsInstance(timings["total_ms"], (int, float))
        self.assertTrue(result["post"]["timerFired"])
        self.assertTrue(result["post"]["ran"])
        self.assertTrue(result["post"]["readOk"])
        self.assertEqual(result["flags"]["clean_return"], 1)

    def test_js_syntax_with_bun_if_available(self) -> None:
        bun = find_bun()
        if not bun:
            self.skipTest("Bun is not available for the JS syntax check")
        script = (
            r"const fs = require('fs');"
            r"new Function(fs.readFileSync(process.env.C01_ENTRY, 'utf8'));"
            r"const html = fs.readFileSync(process.env.C01_INDEX, 'utf8');"
            r"const m = html.match(/<script>([\s\S]*?)<\/script>/);"
            r"if (!m) throw new Error('inline script missing');"
            r"new Function(m[1]);"
            r"console.log('syntax ok');"
        )
        env = dict(os.environ)
        env["C01_ENTRY"] = str(BUNDLE / "entry.js")
        env["C01_INDEX"] = str(BUNDLE / "index.html")
        proc = subprocess.run(
            [bun, "-e", script],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("syntax ok", proc.stdout)



class C01SharedFixtureTests(unittest.TestCase):
    """Verify the shared C0.1 fixture builder against the shared contract."""

    def test_shared_fixture_builds_full_pin_bundle(self) -> None:
        import rs_c0_contract as contract

        with tempfile.TemporaryDirectory() as tmp:
            bundle_dir = Path(tmp) / "bundle"
            manifest, template = rs_c0_fixtures.make_c01_bundle(bundle_dir)
            manifest_sha, bundle_sha, loaded = contract.verify_c01_bundle_files(bundle_dir)
            self.assertEqual(loaded["files"], manifest["files"])
            self.assertEqual(bundle_sha, manifest["bundle_sha256"])
            self.assertEqual(manifest_sha, template["bundle_manifest_sha256"])
            self.assertEqual(template["pinned"], contract.C01_PINNED)
            self.assertEqual(
                contract.validate_c01_approval_binding(template, bundle_sha, manifest_sha), []
            )
            complete = rs_c0_fixtures.complete_c01_approval(template)
            self.assertEqual(
                contract.validate_c01_approval_binding(complete, bundle_sha, manifest_sha), []
            )
            self.assertEqual(contract.c01_approval_missing_fields(complete), [])
            row = rs_c0_fixtures.make_c0_row()
            self.assertEqual(contract.validate_c0_row(row), [])
            self.assertEqual(contract.validate_c0_row_semantics(row), [])

if __name__ == "__main__":
    unittest.main()
