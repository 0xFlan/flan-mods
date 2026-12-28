#!/usr/bin/env python3.11
"""Unit tests for the offline C0 bundle hasher and static checker."""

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

REPO = Path(__file__).resolve().parents[2]
ROOT = REPO.parent
TOOL = REPO / "tools" / "c0_bundle_check.py"
BUNDLE = ROOT / "chains" / "fontranges-1442" / "c0"
LOCAL_BUNDLE = (BUNDLE / "bundle-manifest.json").is_file()


def load_checker():
    spec = importlib.util.spec_from_file_location("c0_bundle_check", TOOL)
    module = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(module)
    return module


c0 = load_checker()


def find_bun() -> str | None:
    for candidate in (
        os.environ.get("BUN"),
        "/opt/homebrew/bin/bun",
        shutil.which("bun"),
    ):
        if candidate and Path(candidate).is_file():
            return candidate
    return None


@unittest.skipUnless(LOCAL_BUNDLE, f"local-only C0 bundle not present: {BUNDLE}")
class C0BundleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def make_approval(self, bundle_sha: str, manifest_sha: str, complete: bool = False) -> dict:
        if complete:
            approval_block = {
                "operator": "Test Operator",
                "approved_utc": "2026-12-28T12:00:00Z",
                "boot_counter": 1,
                "console_state": {
                    "fresh_full_power_off_on": True,
                    "no_game_or_package_open": True,
                    "not_rest_mode": True,
                    "firmware_observed": "14.42",
                    "ua_observed": "Mozilla/5.0 (PlayStation 5/14.42) AppleWebKit/605.1.15",
                    "existing_loader_versions": "none installed",
                },
            }
            status = "APPROVED"
        else:
            approval_block = {
                "operator": None,
                "approved_utc": None,
                "boot_counter": None,
                "console_state": {
                    "fresh_full_power_off_on": None,
                    "no_game_or_package_open": None,
                    "not_rest_mode": None,
                    "firmware_observed": None,
                    "ua_observed": None,
                    "existing_loader_versions": None,
                },
            }
            status = "TEMPLATE_NOT_APPROVED"
        return {
            "schema": c0.SCHEMA_APPROVAL,
            "registry_id": c0.REGISTRY_ID,
            "firmware": c0.FIRMWARE,
            "ua_exact": c0.UA_EXACT,
            "fw_hex": c0.FW_HEX,
            "kernel_build": c0.KERNEL_BUILD,
            "kernel_build_offset": c0.KERNEL_BUILD_OFFSET,
            "bundle_sha256": bundle_sha,
            "bundle_manifest_sha256": manifest_sha,
            "status": status,
            "approval_complete": complete,
            "run_authorized": complete,
            "pinned": deepcopy(c0.PINNED),
            "scope": deepcopy(c0.APPROVAL_SCOPE),
            "approval": approval_block,
        }

    def copy_bundle(self) -> Path:
        bundle_dir = Path(self.tmp.name) / "bundle"
        if bundle_dir.exists():
            shutil.rmtree(bundle_dir)
        bundle_dir.mkdir(parents=True)
        for rel in c0.BUNDLE_FILES:
            shutil.copyfile(BUNDLE / rel, bundle_dir / rel)
        return bundle_dir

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

    def audit_mutation(
        self,
        rel: str,
        old: str,
        new: str,
        expected_codes: set[str],
    ) -> None:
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
        self.assertTrue(result["approval_template_ok"])
        self.assertFalse(result["approval_complete"])
        self.assertFalse(result["run_ready"])
        self.assertFalse(result["console_run_authorized"])
        self.assertIn("approval.operator", result["missing_approval_fields"])
        self.assertRegex(result["bundle_sha256"], r"^[0-9a-f]{64}$")
        self.assertRegex(result["bundle_manifest_sha256"], r"^[0-9a-f]{64}$")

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
        self.assertFalse(payload["console_run_authorized"])

        gated = subprocess.run(
            [sys.executable, str(TOOL), "--bundle-dir", str(BUNDLE), "--project-root", str(ROOT)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(gated.returncode, 3)
        error = json.loads(gated.stderr)
        self.assertEqual(error["error"]["code"], "APPROVAL_INCOMPLETE")

    def test_bundle_hash_formula_excludes_manifest_and_approval(self) -> None:
        bundle_dir = self.copy_bundle()
        result = self.seal(bundle_dir)
        manifest = json.loads((bundle_dir / "bundle-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema"], c0.SCHEMA_BUNDLE)
        self.assertEqual(manifest["registry_id"], c0.REGISTRY_ID)
        self.assertEqual(manifest["firmware"], c0.FIRMWARE)
        self.assertEqual(manifest["ua_exact"], c0.UA_EXACT)
        self.assertEqual(manifest["galberik_commit"], c0.PINNED["galberik_commit"])
        self.assertEqual(manifest["bundle_hash_method"], c0.BUNDLE_HASH_METHOD)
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
        self.assertEqual(result["bundle_sha256"], expected)
        self.assertEqual(result["bundle_manifest_sha256"], hashlib.sha256((bundle_dir / "bundle-manifest.json").read_bytes()).hexdigest())
        out = c0.audit_bundle(bundle_dir, project_root=ROOT)
        self.assertTrue(out["ok"])
        self.assertEqual(out["bundle_sha256"], expected)
        self.assertFalse(out["run_ready"])

    def test_complete_approval_is_run_ready_offline_only(self) -> None:
        bundle_dir = self.copy_bundle()
        result = c0.write_manifest(bundle_dir)
        approval = self.make_approval(result["bundle_sha256"], result["bundle_manifest_sha256"], complete=True)
        (bundle_dir / "C0-APPROVAL.json").write_text(json.dumps(approval, indent=2) + "\n", encoding="utf-8")
        out = c0.audit_bundle(bundle_dir, project_root=ROOT)
        self.assertTrue(out["approval_complete"])
        self.assertTrue(out["run_ready"])
        self.assertTrue(out["console_run_authorized"])
        proc = subprocess.run(
            [sys.executable, str(TOOL), "--bundle-dir", str(bundle_dir), "--project-root", str(ROOT)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["run_ready"])

    def test_approval_claims_rejected(self) -> None:
        bundle_dir = self.copy_bundle()
        written = c0.write_manifest(bundle_dir)
        man = written["bundle_manifest_sha256"]
        bsha = written["bundle_sha256"]

        # A template cannot authorize a run.
        template = self.make_approval(bsha, man, complete=False)
        template["run_authorized"] = True
        (bundle_dir / "C0-APPROVAL.json").write_text(json.dumps(template), encoding="utf-8")
        self.assert_reject(bundle_dir, "APPROVAL_INCONSISTENT")

        # Setting both flags true without data is rejected.
        forged = self.make_approval(bsha, man, complete=False)
        forged["approval_complete"] = True
        forged["run_authorized"] = True
        forged["status"] = "APPROVED"
        (bundle_dir / "C0-APPROVAL.json").write_text(json.dumps(forged), encoding="utf-8")
        self.assert_reject(bundle_dir, "APPROVAL_INCOMPLETE")

        # A wrong pin is rejected even in a template.
        wrong_pin = self.make_approval(bsha, man, complete=False)
        wrong_pin["pinned"]["dump14.42_sha256"] = "0" * 64
        (bundle_dir / "C0-APPROVAL.json").write_text(json.dumps(wrong_pin), encoding="utf-8")
        self.assert_reject(bundle_dir, "APPROVAL_PIN_MISMATCH")

        # Scope cannot be widened by editing the approval.
        widened = self.make_approval(bsha, man, complete=False)
        widened["scope"]["arw"] = True
        (bundle_dir / "C0-APPROVAL.json").write_text(json.dumps(widened), encoding="utf-8")
        self.assert_reject(bundle_dir, "APPROVAL_SCOPE_MISMATCH")

        # The manifest hash and bundle hash are both bound.
        wrong_bundle = self.make_approval(bsha, man, complete=False)
        wrong_bundle["bundle_sha256"] = "1" * 64
        (bundle_dir / "C0-APPROVAL.json").write_text(json.dumps(wrong_bundle), encoding="utf-8")
        self.assert_reject(bundle_dir, "APPROVAL_BUNDLE_MISMATCH")

        wrong_manifest = self.make_approval(bsha, "2" * 64, complete=False)
        (bundle_dir / "C0-APPROVAL.json").write_text(json.dumps(wrong_manifest), encoding="utf-8")
        self.assert_reject(bundle_dir, "APPROVAL_BUNDLE_MISMATCH")

        # Bad UTC and bad UA values fail closed once fields are filled.
        bad_time = self.make_approval(bsha, man, complete=True)
        bad_time["approval"]["approved_utc"] = "2026-12-28 12:00:00"
        (bundle_dir / "C0-APPROVAL.json").write_text(json.dumps(bad_time), encoding="utf-8")
        self.assert_reject(bundle_dir, "BAD_APPROVAL")
        bad_ua = self.make_approval(bsha, man, complete=True)
        bad_ua["approval"]["console_state"]["ua_observed"] = "Mozilla/5.0 (PlayStation 5/14.40)"
        (bundle_dir / "C0-APPROVAL.json").write_text(json.dumps(bad_ua), encoding="utf-8")
        self.assert_reject(bundle_dir, "APPROVAL_PIN_MISMATCH")
        for lookalike in (
            "PlayStation 5/14.420",
            "PlayStation 5/14.42.1",
            "PlayStation 5/14.42beta",
            "XPlayStation 5/14.42",
            "_PlayStation 5/14.42",
        ):
            with self.subTest(lookalike=lookalike):
                bad_ua = self.make_approval(bsha, man, complete=True)
                bad_ua["approval"]["console_state"]["ua_observed"] = lookalike
                (bundle_dir / "C0-APPROVAL.json").write_text(
                    json.dumps(bad_ua), encoding="utf-8"
                )
                self.assert_reject(bundle_dir, "APPROVAL_PIN_MISMATCH")

    def test_manifest_binds_changed_bundle_and_approval(self) -> None:
        bundle_dir = self.copy_bundle()
        first = self.seal(bundle_dir)
        self.assertEqual(c0.audit_bundle(bundle_dir, project_root=ROOT)["bundle_sha256"], first["bundle_sha256"])

        index = bundle_dir / "index.html"
        index.write_text(index.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        self.assert_reject(bundle_dir, "FILE_HASH_MISMATCH")

        second = c0.write_manifest(bundle_dir)
        self.assertNotEqual(second["bundle_sha256"], first["bundle_sha256"])
        self.assert_reject(bundle_dir, "APPROVAL_BUNDLE_MISMATCH")

        approval = self.make_approval(second["bundle_sha256"], second["bundle_manifest_sha256"])
        (bundle_dir / "C0-APPROVAL.json").write_text(json.dumps(approval), encoding="utf-8")
        self.assertTrue(c0.audit_bundle(bundle_dir, project_root=ROOT)["ok"])

        manifest_path = bundle_dir / "bundle-manifest.json"
        manifest_path.write_text(manifest_path.read_text(encoding="utf-8") + " ", encoding="utf-8")
        self.assert_reject(bundle_dir, "APPROVAL_BUNDLE_MISMATCH")

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["bundle_sha256"] = "3" * 64
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        self.assert_reject(bundle_dir, "BUNDLE_HASH_MISMATCH")

        manifest = json.loads((BUNDLE / "bundle-manifest.json").read_text(encoding="utf-8"))
        manifest["files"]["entry.js"]["sha256"] = "4" * 64
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        self.assert_reject(bundle_dir, "FILE_HASH_MISMATCH")

    def test_bundle_directory_guards_and_license(self) -> None:
        bundle_dir = self.copy_bundle()
        self.seal(bundle_dir)
        (bundle_dir / "extra.txt").write_text("x", encoding="utf-8")
        self.assert_reject(bundle_dir, "UNEXPECTED_FILE")
        (bundle_dir / "extra.txt").unlink()
        (bundle_dir / "subdir").mkdir()
        self.assert_reject(bundle_dir, "UNEXPECTED_ENTRY")
        (bundle_dir / "subdir").rmdir()
        (bundle_dir / "LICENSE").write_text("not the license\n", encoding="utf-8")
        self.assert_reject(bundle_dir, "FILE_HASH_MISMATCH")
        self.seal(bundle_dir)
        self.assert_reject(bundle_dir, "LICENSE_MISMATCH")
        (bundle_dir / "LICENSE").unlink()
        self.assert_reject(bundle_dir, "MISSING_FILE")
        (bundle_dir / "C0-APPROVAL.json").unlink()
        self.assert_reject(bundle_dir, "MISSING_FILE")

    def test_static_checks_reject_mutations(self) -> None:
        cases = [
            (
                "entry.js",
                "const C0_UA_EXACT = 'PlayStation 5/14.42';",
                "const C0_UA_EXACT = 'PlayStation 5/14.40';",
                {"UA_GATE"},
            ),
            (
                "entry.js",
                "if (!C0_UA_TOKEN_RE.test(ua)) return { ok: false };",
                "if (!ua.includes(C0_UA_EXACT)) return { ok: false };",
                {"UA_GATE"},
            ),
            (
                "entry.js",
                "(?![0-9A-Za-z_]|\\.\\d)/;",
                "(?![0-9A-Za-z_])/;",
                {"UA_GATE"},
            ),
            (
                "entry.js",
                "  const C0_UA_EXACT = 'PlayStation 5/14.42';",
                "  const C0_UA_EXACT = 'PlayStation 5/14.42';\n"
                "  const hiddenUrl = 'https://example.invalid/x'; eval('bad');",
                {"BANNED_TOKEN"},
            ),
            (
                "entry.js",
                "  const C0_UA_EXACT = 'PlayStation 5/14.42';",
                "  const C0_UA_EXACT = 'PlayStation 5/14.42';\n"
                "  const hiddenTpl = `https://example.invalid/${1}`; eval('bad');",
                {"BANNED_TOKEN"},
            ),
            (
                "entry.js",
                "  const C0_UA_EXACT = 'PlayStation 5/14.42';",
                "  const C0_UA_EXACT = 'PlayStation 5/14.42';\n"
                "  const hiddenRe = /https?:\\/\\/[^/]+/; eval('bad');",
                {"BANNED_TOKEN"},
            ),
            (
                "entry.js",
                "  const C0_UA_EXACT = 'PlayStation 5/14.42';",
                "  const C0_UA_EXACT = 'PlayStation 5/14.42';\n"
                "  if (true) /a\\//.test(x); eval('bad');",
                {"BANNED_TOKEN"},
            ),
            (
                "index.html",
                'content="14.42-c0-entry-only-r231233"',
                'content="14.42-c0-entry-only-other"',
                {"REGISTRY_META"},
            ),
            (
                "entry.js",
                "  window.C0Entry = Object.freeze({",
                "  console.log('leak');\n  window.C0Entry = Object.freeze({",
                {"DOM_USE", "BANNED_TOKEN"},
            ),
            (
                "entry.js",
                "  window.C0Entry = Object.freeze({",
                "  fetch('https://example.invalid/');\n  window.C0Entry = Object.freeze({",
                {"BANNED_TOKEN"},
            ),
            (
                "entry.js",
                "  window.C0Entry = Object.freeze({",
                "  const loader = 1;\n  window.C0Entry = Object.freeze({",
                {"BANNED_TOKEN"},
            ),
            (
                "entry.js",
                "  window.C0Entry = Object.freeze({",
                "  setTimeout(function () {}, 1);\n  window.C0Entry = Object.freeze({",
                {"BANNED_TOKEN"},
            ),
            (
                "entry.js",
                "    runWriteRound(state.leak.chunk, 2, active.unicodeRangeMax, config);",
                "    runWriteRound(state.leak.chunk, 2, active.unicodeRangeMax, config);\n    runWriteRound(chars, 2, 3, config);",
                {"RUNWRITE_CALL_COUNT"},
            ),
            (
                "entry.js",
                "    P(G(offsets.jmp_rcx));\n\n    return { q, chainBytes: q.length * 8 };",
                "    P(G(offsets.jmp_rcx));\n    P(1n);\n\n    return { q, chainBytes: q.length * 8 };",
                {"ROP_LAYOUT"},
            ),
            (
                "entry.js",
                "(BigInt(runtime.moduleBase) & 0x3fffn) !== 0n",
                "(BigInt(runtime.moduleBase) & 0xfffn) !== 0n",
                {"ALIGN_CHECK"},
            ),
            (
                "entry.js",
                "const NOTIFY_TEXT = 'POC, Hi my PS5!';",
                "const NOTIFY_TEXT = 'POC';",
                {"NOTIFY_CONST"},
            ),
            (
                "entry.js",
                "wk_pivot: 0x2acc47e,",
                "wk_pivot: 0x2acc47f,",
                {"OFFSET_MISMATCH"},
            ),
            (
                "entry.js",
                "notifySize: 0xc30,",
                "notifySize: 0xc31,",
                {"LAYOUT_MISMATCH"},
            ),
            (
                "entry.js",
                "flags.clean_return,\n    );",
                "flags.notification_sent,\n    );",
                {"ENTRY_OK_LOGIC"},
            ),
            (
                "entry.js",
                "flags.clean_return = 1;",
                "flags.clean_return = 0;",
                {"ENTRY_OK_LOGIC"},
            ),
            (
                "entry.js",
                "  window.C0Entry = Object.freeze({",
                "  const TBD = 1;\n  window.C0Entry = Object.freeze({",
                {"PLACEHOLDER"},
            ),
            (
                "index.html",
                "var used = false;",
                "var used = false;\n        tap.addEventListener('click', function () {});",
                {"ONE_TAP_PATH"},
            ),
            (
                "index.html",
                "result.textContent = JSON.stringify(row);",
                "result.textContent = JSON.stringify(row);\n          result.textContent = 'again';",
                {"TERMINAL_ROW"},
            ),
            (
                "index.html",
                "Entry chain adapted from Galberik Userland 2.0 by Andriushka.exe",
                "Entry chain adapted from Galberik Userland 2.0 by",
                {"CREDIT_MISSING"},
            ),
        ]
        for index, (rel, old, new, expected) in enumerate(cases):
            with self.subTest(index=index, rel=rel, expected=expected):
                self.audit_mutation(rel, old, new, expected)

    def test_trailing_dot_ua_matches_shared_token_boundary(self) -> None:
        # entry.js and its Bun gate test explicitly treat a trailing period as
        # punctuation after the exact token.  Keep the offline checker in
        # parity instead of rejecting a UA that the runtime accepts.
        self.assertIsNotNone(c0.UA_TOKEN_RE.search("PlayStation 5/14.42."))
        self.assertIsNotNone(c0.UA_TOKEN_RE.search("(PlayStation 5/14.42)"))
        for lookalike in (
            "PlayStation 5/14.420",
            "PlayStation 5/14.42.1",
            "PlayStation 5/14.42beta",
            "XPlayStation 5/14.42",
        ):
            with self.subTest(lookalike=lookalike):
                self.assertIsNone(c0.UA_TOKEN_RE.search(lookalike))

    def run_gate_with_bun(self, uas: list[str]) -> list[dict]:
        bun = find_bun()
        if not bun:
            self.skipTest("Bun is not available for the gate behavior test")
        script = (
            "const fs = require('fs');"
            "const source = fs.readFileSync(process.env.C0_ENTRY, 'utf8');"
            "const uas = JSON.parse(process.env.C0_UAS);"
            "const rows = [];"
            "for (const ua of uas) {"
            "  const win = {};"
            "  const nav = { userAgent: ua };"
            "  const doc = {"
            "    querySelector: function () {"
            "      return { getAttribute: function () { return '14.42-c0-entry-only-r231233'; } };"
            "    }"
            "  };"
            "  new Function('window', 'navigator', 'document', source)(win, nav, doc);"
            "  rows.push(win.C0Entry.runOnce());"
            "}"
            "process.stdout.write(JSON.stringify(rows));"
        )
        env = dict(os.environ)
        env["C0_ENTRY"] = str(BUNDLE / "entry.js")
        env["C0_UAS"] = json.dumps(uas)
        proc = subprocess.run(
            [bun, "-e", script],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rows = json.loads(proc.stdout)
        self.assertEqual(len(rows), len(uas))
        return rows

    def test_ua_token_gate_direct_behavior_with_bun(self) -> None:
        valid_uas = [
            "PlayStation 5/14.42",
            "Mozilla/5.0 (PlayStation 5/14.42) AppleWebKit/605.1.15",
            "PlayStation 5/14.42 ",
            "(PlayStation 5/14.42)",
            "PlayStation 5/14.42,",
            "PlayStation 5/14.42;",
            "PlayStation 5/14.42.",
        ]
        rows = self.run_gate_with_bun(valid_uas)
        for ua, row in zip(valid_uas, rows):
            with self.subTest(ua=ua):
                self.assertEqual(row["gate_ok"], 1, row)
                self.assertEqual(row["ua_exact"], 1, row)
                self.assertEqual(row["terminal_code"], "RS-E10", row)
                self.assertEqual(row["fail_reason"], "leak", row)
                self.assertEqual(row["leak_ok"], 0, row)

        invalid_uas = [
            "PlayStation 5/14.420",
            "PlayStation 5/14.42.1",
            "XPlayStation 5/14.42",
            "_PlayStation 5/14.42",
            "PlayStation 5/14.42beta",
            "PlayStation 5/14.42_1",
            "PlayStation 5/14.40",
        ]
        rows = self.run_gate_with_bun(invalid_uas)
        for ua, row in zip(invalid_uas, rows):
            with self.subTest(ua=ua):
                self.assertEqual(row["gate_ok"], 0, row)
                self.assertEqual(row["ua_exact"], 0, row)
                self.assertEqual(row["terminal_code"], "RS-E01", row)
                self.assertEqual(row["fail_reason"], "gate", row)
                self.assertEqual(row["leak_ok"], 0, row)

    def test_js_comment_stripper_literals_and_fail_closed(self) -> None:
        source = (
            "var url='https://x'; eval('bad'); // tail1\n"
            "var quote=\"a /* not comment */ // still string\"; // tail2\n"
            "const tpl = `http://example/${1 + 2}`; // tail3\n"
            "const re = /https?:\\/\\/[^/]+/gi; // tail4\n"
            "const div = a / b; // tail5\n"
        )
        out = c0.strip_js_comments(source)
        self.assertIn("https://x", out)
        self.assertIn("eval('bad')", out)
        self.assertIn('"a /* not comment */ // still string"', out)
        self.assertIn("`http://example/${1 + 2}`", out)
        self.assertIn(r"/https?:\/\/[^/]+/gi", out)
        self.assertIn("a / b", out)
        for marker in ("tail1", "tail2", "tail3", "tail4", "tail5"):
            self.assertNotIn(marker, out)

        expr = c0.strip_js_comments("const t = `x${ /* hidden */ eval('bad') }`;")
        self.assertNotIn("hidden", expr)
        self.assertIn("eval('bad')", expr)

        after_control = c0.strip_js_comments(
            "if (true) /a\\//.test(x); // tail1\n"
            "while (arr[0]) /b\\//.test(x); // tail2\n"
            "if ((ok)) /c\\//.test(x); eval('bad'); // tail3\n"
        )
        self.assertIn(r"/a\//.test(x)", after_control)
        self.assertIn(r"/b\//.test(x)", after_control)
        self.assertIn(r"/c\//.test(x)", after_control)
        self.assertIn("eval('bad')", after_control)
        for marker in ("tail1", "tail2", "tail3"):
            self.assertNotIn(marker, after_control)

        ordinary_division = c0.strip_js_comments(
            "(a) / b; arr[0] / c; foo() / d; // tail4"
        )
        self.assertIn("(a) / b", ordinary_division)
        self.assertIn("arr[0] / c", ordinary_division)
        self.assertIn("foo() / d", ordinary_division)
        self.assertNotIn("tail4", ordinary_division)

        for bad in (
            "const s = 'unterminated",
            'const s = "unterminated',
            "const t = `unterminated",
            "const t = `x${1",
            "const r = /unterminated",
            "const x = 1; /* unterminated comment",
        ):
            with self.subTest(source=bad):
                with self.assertRaises(c0.C0CheckError) as cm:
                    c0.strip_js_comments(bad)
                self.assertEqual(cm.exception.code, "JS_LEX_ERROR")

        errors = c0.static_audit_entry("const s = 'unterminated;", "")
        self.assertIn("JS_LEX_ERROR", {code for code, _ in errors})

    def test_no_placeholder_or_banned_words_in_real_bundle_code(self) -> None:
        entry = (BUNDLE / "entry.js").read_text(encoding="utf-8")
        index = (BUNDLE / "index.html").read_text(encoding="utf-8")
        self.assertEqual(c0.static_audit_entry(entry, index), [])
        # Comments are not executable code and may explain scope.  Strip only
        # the inline JS, not the surrounding HTML markup.
        self.assertNotRegex(c0.strip_js_comments(entry), r"\b(console|fetch|mprotect|mmap|nptxo)\b")
        html_code_only = c0.strip_js_comments("\n".join(c0.inline_scripts(index)))
        self.assertNotIn("XMLHttpRequest", html_code_only)
        self.assertNotIn("sendBeacon", html_code_only)

    def test_js_syntax_with_bun_if_available(self) -> None:
        bun = find_bun()
        if not bun:
            self.skipTest("Bun is not available for the JS syntax check")
        script = (
            "const fs = require('fs');"
            "new Function(fs.readFileSync(process.env.C0_ENTRY, 'utf8'));"
            "const html = fs.readFileSync(process.env.C0_INDEX, 'utf8');"
            "const m = html.match(/<script>([\\s\\S]*?)<\\/script>/);"
            "if (!m) throw new Error('inline script missing');"
            "new Function(m[1]);"
            "console.log('syntax ok');"
        )
        env = dict(os.environ)
        env["C0_ENTRY"] = str(BUNDLE / "entry.js")
        env["C0_INDEX"] = str(BUNDLE / "index.html")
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


if __name__ == "__main__":
    unittest.main()
