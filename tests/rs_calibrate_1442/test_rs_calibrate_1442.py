#!/usr/bin/env python3.11
"""Tests for the offline rs_calibrate_1442 scanner and registry tool."""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
REPO = TESTS_DIR.parents[1]
ROOT = REPO.parent
TOOL = REPO / "tools" / "rs_calibrate_1442.py"
PROFILE = ROOT / "chains" / "fontranges-1442" / "entry-profile.js"

sys.path.insert(0, str(REPO / "tools"))
sys.path.insert(0, str(TESTS_DIR))
import rs_calibrate_1442 as rc  # noqa: E402
import synthetic_elf as se  # noqa: E402


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(TOOL), *args],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def write_json(path: Path, value: object) -> bytes:
    raw = rc.pretty_json(value).encode("utf-8")
    path.write_bytes(raw)
    return raw


class CalibrationTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.wk_elf = self.tmp / "synthetic-webkit.elf"
        self.k_elf = self.tmp / "synthetic-kernel.elf"
        self.wk_elf.write_bytes(se.build_webkit_elf())
        self.k_elf.write_bytes(se.build_kernel_elf())
        self.res_path = self.tmp / "webkit-resolutions.json"
        write_json(self.res_path, se.default_webkit_resolutions())

    def ok_webkit_facts(self) -> dict:
        return rc.scan_facts(
            "webkit",
            self.wk_elf.read_bytes(),
            self.wk_elf.name,
            se.default_webkit_resolutions(),
        )

    def ok_kernel_facts(self) -> dict:
        return rc.scan_facts(
            "libkernel", self.k_elf.read_bytes(), self.k_elf.name
        )

    def make_artifacts(
        self,
        *,
        wk_data: bytes | None = None,
        k_data: bytes | None = None,
        wk_resolutions: dict | None = None,
        k_resolutions: dict | None = None,
        wk_facts: dict | None = None,
        k_facts: dict | None = None,
        prefix: str = "",
    ) -> dict[str, Path]:
        wk_data = se.build_webkit_elf() if wk_data is None else wk_data
        k_data = se.build_kernel_elf() if k_data is None else k_data
        wk_path = self.tmp / f"{prefix}wk.elf"
        k_path = self.tmp / f"{prefix}k.elf"
        wk_path.write_bytes(wk_data)
        k_path.write_bytes(k_data)
        wk_facts_doc = (
            wk_facts
            if wk_facts is not None
            else rc.scan_facts(
                "webkit",
                wk_data,
                wk_path.name,
                se.default_webkit_resolutions() if wk_resolutions is None else wk_resolutions,
            )
        )
        k_facts_doc = (
            k_facts
            if k_facts is not None
            else rc.scan_facts("libkernel", k_data, k_path.name, k_resolutions or {})
        )
        wf_path = self.tmp / f"{prefix}webkit-facts.json"
        kf_path = self.tmp / f"{prefix}kernel-facts.json"
        wf_raw = write_json(wf_path, wk_facts_doc)
        kf_raw = write_json(kf_path, k_facts_doc)
        registry, audit_doc, audit_raw, registry_raw = rc.emit_registry_from_facts(
            wk_facts_doc, k_facts_doc, wf_raw, kf_raw
        )
        reg_path = self.tmp / f"{prefix}registry.json"
        audit_path = self.tmp / f"{prefix}audit.json"
        reg_path.write_bytes(registry_raw)
        audit_path.write_bytes(audit_raw)
        return {
            "wk_elf": wk_path,
            "k_elf": k_path,
            "wk_facts": wf_path,
            "k_facts": kf_path,
            "registry": reg_path,
            "audit": audit_path,
            "registry_doc": registry,
            "audit_doc": audit_doc,
            "wk_doc": wk_facts_doc,
            "k_doc": k_facts_doc,
        }

    # --- scan -----------------------------------------------------------
    def test_webkit_scan_requires_resolution_and_is_deterministic(self) -> None:
        out1 = self.tmp / "facts1.json"
        out2 = self.tmp / "facts2.json"
        # Without analyst resolution, wk_ret and pop_rsi are ambiguous by pattern.
        proc = run_cli("scan", "--kind", "webkit", "--elf", str(self.wk_elf), "--out", str(out1))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        facts = json.loads(out1.read_text(encoding="utf-8"))
        self.assertEqual(facts["schema"], rc.FACTS_SCHEMA)
        self.assertFalse(facts["readiness"]["ok"])
        self.assertIn("wk_ret", facts["readiness"]["ambiguous"])
        self.assertIn("wk_pop_rsi_ret", facts["readiness"]["ambiguous"])
        self.assertNotIn(str(self.tmp), out1.read_text(encoding="utf-8"))
        self.assertEqual(facts["source"]["file"], self.wk_elf.name)
        self.assertEqual(facts["source"]["sha256"], sha256_bytes(self.wk_elf.read_bytes()))

        proc = run_cli(
            "scan",
            "--kind",
            "webkit",
            "--elf",
            str(self.wk_elf),
            "--out",
            str(out2),
            "--resolutions",
            str(self.res_path),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        summary = json.loads(proc.stdout)
        self.assertTrue(summary["ok"])
        resolved = json.loads(out2.read_text(encoding="utf-8"))
        self.assertTrue(resolved["readiness"]["ok"])
        self.assertEqual(resolved["keys"]["wk_ret"]["rva"], hex(se.WK_RET_RESOLUTION_RVA))
        self.assertEqual(resolved["keys"]["wk_ret"]["resolvedBy"], "analyst-verified")
        self.assertEqual(resolved["keys"]["wk_ret"]["bytes"], "c3")
        self.assertEqual(resolved["keys"]["wk_pop_rsi_ret"]["rva"], hex(se.WK_POP_RSI_RESOLUTION_RVA))
        self.assertEqual(resolved["keys"]["wk_pop_rdi_ret"]["rva"], "0x240")
        self.assertEqual(resolved["keys"]["wk_pop_rdi_ret"]["bytes"], "5fc3")
        self.assertEqual(resolved["keys"]["wk_pop_rdi_ret"]["resolvedBy"], "unique-byte-pattern")
        self.assertEqual(resolved["keys"]["vtable_css_font_accessor"]["rva"], "0x2200")
        self.assertEqual(resolved["keys"]["vtable_trivial_font_accessor"]["rva"], "0x2240")
        self.assertEqual(resolved["keys"]["wk_errno_got"]["rva"], "0x2100")
        self.assertEqual(resolved["keys"]["wk_errno_got"]["slotValue"], "0xaff0")
        self.assertEqual(resolved["keys"]["wk_errno_got"]["resolvedBy"], "elf-relocation")
        self.assertIn("r231233/releases/14.42", resolved["source"]["buildStrings"][0])
        self.assertEqual(resolved["extraScans"]["pop_rsp_ret"]["matchCount"], 1)
        self.assertGreaterEqual(resolved["extraScans"]["syscall"]["matchCount"], 1)
        self.assertEqual(resolved["extraScans"]["pop_r8_ret"]["matchCount"], 0)
        self.assertEqual(resolved["extraScans"]["pop_r9_ret"]["matchCount"], 0)
        for key in ("wk_ret", "wk_pop_rdi_ret", "wk_errno_got", "vtable_css_font_accessor"):
            audit = resolved["audit"][key]
            self.assertEqual(audit["elfSha256"], resolved["source"]["sha256"])
            self.assertEqual(audit["scannerVersion"], rc.VERSION)
            for field in ("rva", "segment", "bytes", "matchCount", "resolution"):
                self.assertIn(field, audit)

        # Deterministic re-scan.
        out3 = self.tmp / "facts3.json"
        proc = run_cli(
            "scan",
            "--kind",
            "webkit",
            "--elf",
            str(self.wk_elf),
            "--out",
            str(out3),
            "--resolutions",
            str(self.res_path),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(out2.read_bytes(), out3.read_bytes())

    def test_webkit_extra_scans_record_r8_r9_presence(self) -> None:
        data = se.build_webkit_elf(
            extra_scan_bytes={
                "pop_r8_ret": b"\x41\x58\xc3",
                "pop_r9_ret": b"\x41\x59\xc3",
            }
        )
        facts = rc.scan_facts("webkit", data, "extra.elf", se.default_webkit_resolutions())
        self.assertEqual(facts["extraScans"]["pop_r8_ret"]["matchCount"], 1)
        self.assertEqual(facts["extraScans"]["pop_r9_ret"]["matchCount"], 1)
        self.assertEqual(facts["extraScans"]["pop_r8_ret"]["matches"][0], hex(se.WK_EXTRA_RVA + 0x40))
        # r8/r9 pop bytes contain 58 c3 / 59 c3, so those main gadgets are ambiguous.
        self.assertIn("wk_pop_rax_ret", facts["readiness"]["ambiguous"])
        self.assertIn("wk_pop_rcx_ret", facts["readiness"]["ambiguous"])
        # Extra gadgets never enter the main registry offsets or six-arg proof.
        self.assertFalse("wk_pop_r8_ret" in facts["keys"])
        self._facts = facts

    def test_unknown_analyst_resolution_and_placeholder_resolution_rejected(self) -> None:
        bad = {
            "wk_ret": {"rva": "0x1e00", "disassembly": "ret"},
            "wk_pop_rdi_ret": {"rva": "0x2200", "disassembly": "pop rdi; ret"},
        }
        with self.assertRaises(rc.CalibrationError) as cm:
            rc.scan_facts("webkit", self.wk_elf.read_bytes(), "wk.elf", bad)
        self.assertEqual(cm.exception.code, "INVALID_RESOLUTION")

        bad_bytes = {"wk_ret": {"rva": "0x1e01", "disassembly": "ret"}}
        with self.assertRaises(rc.CalibrationError) as cm:
            rc.scan_facts("webkit", self.wk_elf.read_bytes(), "wk.elf", bad_bytes)
        self.assertEqual(cm.exception.code, "RESOLUTION_BYTES_MISMATCH")

        no_disasm = {"wk_ret": {"rva": "0x1e00", "disassembly": ""}}
        with self.assertRaises(rc.CalibrationError) as cm:
            rc.scan_facts("webkit", self.wk_elf.read_bytes(), "wk.elf", no_disasm)
        self.assertEqual(cm.exception.code, "INVALID_RESOLUTION")

    def test_kernel_scan_resolves_stubs_errno_notify_and_numeric_only_syscalls(self) -> None:
        out = self.tmp / "kernel-facts.json"
        proc = run_cli("scan", "--kind", "libkernel", "--elf", str(self.k_elf), "--out", str(out))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["ok"])
        facts = json.loads(out.read_text(encoding="utf-8"))
        self.assertTrue(facts["readiness"]["ok"])
        errno = facts["keys"]["lk_errno"]
        self.assertEqual(errno["rva"], "0xaff0")
        self.assertEqual(errno["resolvedBy"], "export-symbol")
        self.assertEqual(errno["symbol"], "__error")
        notify = facts["keys"]["lk_notify"]
        self.assertEqual(notify["rva"], "0x100")
        self.assertEqual(notify["resolvedBy"], "delta-0xaef0-prologue")
        self.assertEqual(notify["delta"], "-0xaef0")
        syscalls = facts["syscalls"]
        self.assertEqual(len([n for n in syscalls if int(n) in se.REQUIRED_SYSCALL_NUMBERS]), 18)
        self.assertEqual(syscalls["5"]["name"], "open")
        self.assertEqual(syscalls["5"]["arity"], 3)
        self.assertEqual(syscalls["20"]["name"], "getpid")
        self.assertEqual(syscalls["20"]["arity"], 0)
        self.assertEqual(syscalls["477"]["name"], "mmap")
        self.assertEqual(syscalls["477"]["arity"], 6)
        self.assertEqual(syscalls["687"]["name"], "pipe2")
        for number in ("73", "133", "203", "563", "588"):
            rec = syscalls[number]
            self.assertTrue(rec["numericOnly"], number)
            self.assertIsNone(rec["name"], number)
            self.assertEqual(rec["tag"], "numeric-only")
            self.assertIsNone(syscalls[number].get("guessed"))
        self.assertEqual(syscalls["73"]["arity"], 2)
        self.assertEqual(syscalls["133"]["arity"], 6)
        self.assertEqual(syscalls["203"]["arity"], 2)
        self.assertEqual(syscalls["563"]["arity"], 1)
        self.assertEqual(syscalls["588"]["arity"], 3)
        raw = out.read_text(encoding="utf-8")
        self.assertNotIn("mlock", raw.lower())
        self.assertNotIn("getrandom", raw.lower())
        for key in ("lk_errno", "lk_notify", "syscall.5", "syscall.203"):
            self.assertIn(key, facts["audit"])
            self.assertEqual(facts["audit"][key]["elfSha256"], facts["source"]["sha256"])

    def test_kernel_duplicate_missing_stub_and_wrong_notify_delta_refusals(self) -> None:
        # Duplicate syscall stub.
        dup_data = se.build_kernel_elf(duplicate_syscall=20)
        dup_path = self.tmp / "dup-kernel.elf"
        dup_path.write_bytes(dup_data)
        dup_out = self.tmp / "dup-kernel-facts.json"
        proc = run_cli("scan", "--kind", "libkernel", "--elf", str(dup_path), "--out", str(dup_out))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        dup_facts = json.loads(dup_out.read_text(encoding="utf-8"))
        self.assertFalse(dup_facts["readiness"]["ok"])
        self.assertIn("duplicate-syscall:20", dup_facts["readiness"]["failures"])
        wk_out = self.tmp / "good-wk-facts.json"
        write_json(wk_out, self.ok_webkit_facts())
        emit = run_cli(
            "emit-registry",
            "--webkit-facts",
            str(wk_out),
            "--kernel-facts",
            str(dup_out),
            "--out",
            str(self.tmp / "dup-reg.json"),
        )
        self.assertEqual(emit.returncode, 3)
        self.assertEqual(json.loads(emit.stderr)["error"]["code"], "DUPLICATE_SYSCALL_STUB")

        # Missing required syscall stub.
        miss_data = se.build_kernel_elf(missing_syscall=687)
        miss_path = self.tmp / "miss-kernel.elf"
        miss_path.write_bytes(miss_data)
        miss_facts = rc.scan_facts("libkernel", miss_data, miss_path.name)
        self.assertIn(687, miss_facts["readiness"]["missingSyscalls"])
        miss_out = self.tmp / "miss-kernel-facts.json"
        write_json(miss_out, miss_facts)
        emit = run_cli(
            "emit-registry",
            "--webkit-facts",
            str(wk_out),
            "--kernel-facts",
            str(miss_out),
            "--out",
            str(self.tmp / "miss-reg.json"),
        )
        self.assertEqual(emit.returncode, 3)
        self.assertEqual(json.loads(emit.stderr)["error"]["code"], "MISSING_SYSCALL")

        # Wrong notify delta: inherited -0xaef0 lands on zeros.
        wrong_data = se.build_kernel_elf(notify_rva=0x180)
        wrong_facts = rc.scan_facts("libkernel", wrong_data, "wrong-kernel.elf")
        self.assertFalse(wrong_facts["readiness"]["ok"])
        self.assertIn("lk_notify", wrong_facts["readiness"]["missing"])
        wrong_out = self.tmp / "wrong-kernel-facts.json"
        write_json(wrong_out, wrong_facts)
        emit = run_cli(
            "emit-registry",
            "--webkit-facts",
            str(wk_out),
            "--kernel-facts",
            str(wrong_out),
            "--out",
            str(self.tmp / "wrong-reg.json"),
        )
        self.assertEqual(emit.returncode, 3)
        self.assertEqual(json.loads(emit.stderr)["error"]["code"], "MISSING_KEY")

        # Analyst resolution records a new delta and verifies.
        k_res = {
            "lk_notify": {
                "rva": "0x180",
                "disassembly": "push rbp; mov rbp, rsp",
                "note": "new 14.42 notify prologue",
            }
        }
        k_res_path = self.tmp / "kernel-resolutions.json"
        write_json(k_res_path, k_res)
        rescan = rc.scan_facts("libkernel", wrong_data, "wrong-kernel.elf", k_res)
        self.assertTrue(rescan["readiness"]["ok"])
        self.assertEqual(rescan["keys"]["lk_notify"]["resolvedBy"], "analyst-verified")
        self.assertEqual(rescan["keys"]["lk_notify"]["delta"], "-0xae70")
        reg, _, _, _ = rc.emit_registry_from_facts(
            self.ok_webkit_facts(),
            rescan,
            rc.pretty_json(self.ok_webkit_facts()).encode(),
            rc.pretty_json(rescan).encode(),
        )
        self.assertEqual(reg["notifyDelta"]["lk_notify_minus_lk_errno"], "-0xae70")
        self.assertFalse(reg["notifyDelta"]["matchesInherited"])

    def test_webkit_duplicate_missing_vtable_and_got_fail_closed(self) -> None:
        # Duplicate gadget pattern.
        dup_data = se.build_webkit_elf(duplicate_gadget=("wk_pop_rdi_ret", 0x1C00))
        dup_facts = rc.scan_facts(
            "webkit", dup_data, "dup-wk.elf", se.default_webkit_resolutions()
        )
        self.assertFalse(dup_facts["readiness"]["ok"])
        self.assertIn("wk_pop_rdi_ret", dup_facts["readiness"]["ambiguous"])
        with self.assertRaises(rc.CalibrationError) as cm:
            rc.emit_registry_from_facts(
                dup_facts,
                self.ok_kernel_facts(),
                rc.pretty_json(dup_facts).encode(),
                rc.pretty_json(self.ok_kernel_facts()).encode(),
            )
        self.assertEqual(cm.exception.code, "AMBIGUOUS_KEY")

        # Missing gadget pattern.
        miss_data = se.build_webkit_elf(gadget_overrides={"wk_leave_ret": None})
        miss_facts = rc.scan_facts(
            "webkit", miss_data, "miss-wk.elf", se.default_webkit_resolutions()
        )
        self.assertIn("wk_leave_ret", miss_facts["readiness"]["missing"])
        with self.assertRaises(rc.CalibrationError) as cm:
            rc.emit_registry_from_facts(
                miss_facts,
                self.ok_kernel_facts(),
                rc.pretty_json(miss_facts).encode(),
                rc.pretty_json(self.ok_kernel_facts()).encode(),
            )
        self.assertEqual(cm.exception.code, "MISSING_KEY")

        # Vtable pair not 0x40 apart.
        bad_vt = rc.scan_facts(
            "webkit",
            se.build_webkit_elf(vtable_trivial_rva=0x2230),
            "bad-vtable.elf",
            se.default_webkit_resolutions(),
        )
        self.assertFalse(bad_vt["readiness"]["ok"])
        self.assertIn("vtable_css_font_accessor", bad_vt["readiness"]["missing"])
        self.assertIn("vtable_trivial_font_accessor", bad_vt["readiness"]["missing"])

        # Missing second vtable entirely.
        no_vt = rc.scan_facts(
            "webkit",
            se.build_webkit_elf(include_vtables=False),
            "no-vtable.elf",
            se.default_webkit_resolutions(),
        )
        self.assertIn("vtable_css_font_accessor", no_vt["readiness"]["missing"])

        # GOT slot mismatching libkernel lk_errno.
        bad_got = rc.scan_facts(
            "webkit",
            se.build_webkit_elf(errno_got_value=0x1234),
            "bad-got.elf",
            se.default_webkit_resolutions(),
        )
        with self.assertRaises(rc.CalibrationError) as cm:
            rc.emit_registry_from_facts(
                bad_got,
                self.ok_kernel_facts(),
                rc.pretty_json(bad_got).encode(),
                rc.pretty_json(self.ok_kernel_facts()).encode(),
            )
        self.assertEqual(cm.exception.code, "ERRNO_GOT_MISMATCH")

        # Zero GOT slot with a relocation symbol is accepted via relocation binding.
        zero_got = rc.scan_facts(
            "webkit",
            se.build_webkit_elf(errno_got_value=0),
            "zero-got.elf",
            se.default_webkit_resolutions(),
        )
        reg, _, _, _ = rc.emit_registry_from_facts(
            zero_got,
            self.ok_kernel_facts(),
            rc.pretty_json(zero_got).encode(),
            rc.pretty_json(self.ok_kernel_facts()).encode(),
        )
        self.assertEqual(reg["errnoBinding"]["method"], "relocation-symbol")

        # Missing __error relocation and zero slot.
        no_rel = rc.scan_facts(
            "webkit",
            se.build_webkit_elf(include_error_reloc=False, errno_got_value=0),
            "no-rel.elf",
            se.default_webkit_resolutions(),
        )
        self.assertIn("wk_errno_got", no_rel["readiness"]["missing"])

    def test_elf_structure_and_1422_hash_rejection(self) -> None:
        bad_magic = bytearray(self.wk_elf.read_bytes())
        bad_magic[:4] = b"NOPE"
        p = self.tmp / "bad-magic.elf"
        p.write_bytes(bad_magic)
        proc = run_cli("scan", "--kind", "webkit", "--elf", str(p), "--out", str(self.tmp / "x.json"))
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(json.loads(proc.stderr)["error"]["code"], "ELF_BAD_MAGIC")

        appended = self.wk_elf.read_bytes() + b"\x00"
        p = self.tmp / "appended.elf"
        p.write_bytes(appended)
        proc = run_cli("scan", "--kind", "webkit", "--elf", str(p), "--out", str(self.tmp / "x.json"))
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(json.loads(proc.stderr)["error"]["code"], "ELF_SIZE_MISMATCH")

        overlapping = bytearray(self.wk_elf.read_bytes())
        # Second PT_LOAD starts at file offset 0x78; move its p_offset to 0x1000.
        struct_offset = 0x78 + 8
        overlapping[struct_offset : struct_offset + 8] = (0x1000).to_bytes(8, "little")
        p = self.tmp / "overlap.elf"
        p.write_bytes(overlapping)
        proc = run_cli("scan", "--kind", "webkit", "--elf", str(p), "--out", str(self.tmp / "x.json"))
        self.assertEqual(proc.returncode, 3)
        codes = {json.loads(proc.stderr)["error"]["code"]}
        # Truncated file size / out-of-file/or overlap is rejected.
        self.assertTrue(codes & {"ELF_LOAD_OVERLAP", "ELF_SEGMENT_OUT_OF_FILE", "ELF_SIZE_MISMATCH"})

        bad_machine = bytearray(self.wk_elf.read_bytes())
        bad_machine[18:20] = (40).to_bytes(2, "little")
        p = self.tmp / "bad-machine.elf"
        p.write_bytes(bad_machine)
        proc = run_cli("scan", "--kind", "webkit", "--elf", str(p), "--out", str(self.tmp / "x.json"))
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(json.loads(proc.stderr)["error"]["code"], "ELF_BAD_MACHINE")

        for kind, digest in rc.REJECTED_1422_HASHES.items():
            with self.assertRaises(rc.CalibrationError) as cm:
                rc.reject_known_1422_hash(digest, kind)
            self.assertEqual(cm.exception.code, "REJECT_1422_HASH")
        with mock.patch.object(rc, "sha256_hex", return_value=rc.REJECTED_1422_HASHES["webkit"]):
            with self.assertRaises(rc.CalibrationError) as cm:
                rc.scan_facts("webkit", self.wk_elf.read_bytes(), "wk.elf")
            self.assertEqual(cm.exception.code, "REJECT_1422_HASH")

    # --- emit / verify ---------------------------------------------------
    def test_emit_registry_binds_hashes_booleans_and_audit(self) -> None:
        wf_out = self.tmp / "wk-facts.json"
        kf_out = self.tmp / "k-facts.json"
        reg_out = self.tmp / "registry.json"
        audit_out = self.tmp / "audit.json"
        scan_wk = run_cli(
            "scan",
            "--kind",
            "webkit",
            "--elf",
            str(self.wk_elf),
            "--out",
            str(wf_out),
            "--resolutions",
            str(self.res_path),
        )
        self.assertEqual(scan_wk.returncode, 0, scan_wk.stderr)
        scan_k = run_cli("scan", "--kind", "libkernel", "--elf", str(self.k_elf), "--out", str(kf_out))
        self.assertEqual(scan_k.returncode, 0, scan_k.stderr)
        emit = run_cli(
            "emit-registry",
            "--webkit-facts",
            str(wf_out),
            "--kernel-facts",
            str(kf_out),
            "--out",
            str(reg_out),
            "--audit-out",
            str(audit_out),
        )
        self.assertEqual(emit.returncode, 0, emit.stderr)
        summary = json.loads(emit.stdout)
        self.assertEqual(summary["schema"], rc.EMIT_SUMMARY_SCHEMA)
        reg = json.loads(reg_out.read_text(encoding="utf-8"))
        audit = json.loads(audit_out.read_text(encoding="utf-8"))
        self.assertEqual(reg["schema"], rc.REGISTRY_SCHEMA)
        self.assertTrue(reg["derived"])
        self.assertTrue(reg["ownCalibration"])
        self.assertFalse(reg["consoleVerified"])
        self.assertEqual(reg["layoutProvenance"], "inherited-pending-console")
        self.assertEqual(reg["registryId"], f"14.42-own-{sha256_bytes(self.wk_elf.read_bytes())[:12]}")
        self.assertEqual(reg["factsSha256"]["webkit"], sha256_bytes(wf_out.read_bytes()))
        self.assertEqual(reg["factsSha256"]["libkernel"], sha256_bytes(kf_out.read_bytes()))
        self.assertEqual(reg["auditSha256"], sha256_bytes(audit_out.read_bytes()))
        core = {k: v for k, v in reg.items() if k != "registrySha256"}
        self.assertEqual(
            reg["registrySha256"],
            hashlib.sha256(rc.canonical_json(core).encode("utf-8")).hexdigest(),
        )
        self.assertEqual(len(reg["offsets"]), 20)
        self.assertEqual(reg["offsets"]["wk_pop_rdi_ret"], "0x240")
        self.assertEqual(reg["offsets"]["lk_errno"], "0xaff0")
        self.assertEqual(reg["offsets"]["lk_notify"], "0x100")
        self.assertFalse(reg["sixArgGadgetsProven"])
        self.assertNotIn("wk_pop_r8_ret", reg["offsets"])
        self.assertEqual(reg["errnoBinding"]["method"], "got-qword")
        self.assertEqual(reg["notifyDelta"]["matchesInherited"], True)
        self.assertTrue(reg["notifyDelta"]["matchesInherited"])
        self.assertEqual(reg["syscalls"]["5"]["name"], "open")
        self.assertIsNone(reg["syscalls"]["203"]["name"])
        self.assertEqual(reg["syscalls"]["203"]["tag"], "numeric-only")
        self.assertEqual(audit["schema"], rc.AUDIT_SCHEMA)
        self.assertEqual(set(audit["entries"]), set(reg["offsets"]) | {f"syscall.{n}" for n in se.REQUIRED_SYSCALL_NUMBERS})
        for entry in audit["entries"].values():
            for field in ("rva", "segment", "bytes", "matchCount", "resolution", "elfSha256", "scannerVersion"):
                self.assertIn(field, entry)
        self.assertEqual(reg["layoutProvenance"], "inherited-pending-console")
        self.assertEqual(reg["layout"]["stringLen"], 828)
        self.assertEqual(reg["layout"]["dataDelta"], 20)

    def test_emit_registry_refuses_tampered_facts_placeholders_inherited_copies(self) -> None:
        wf = self.ok_webkit_facts()
        kf = self.ok_kernel_facts()

        def try_emit(wk_mut, k_mut=None):
            k_doc = copy.deepcopy(kf if k_mut is None else k_mut)
            w_raw = rc.pretty_json(wk_mut).encode("utf-8")
            k_raw = rc.pretty_json(k_doc).encode("utf-8")
            return rc.emit_registry_from_facts(wk_mut, k_doc, w_raw, k_raw)

        # Placeholder RVA/bytes.
        bad = copy.deepcopy(wf)
        bad["keys"]["wk_ret"]["rva"] = "0x0"
        with self.assertRaises(rc.CalibrationError) as cm:
            try_emit(bad)
        self.assertEqual(cm.exception.code, "PLACEHOLDER")

        # Inherited-copy marker without own bytes evidence.
        bad = copy.deepcopy(wf)
        bad["keys"]["wk_pop_rdi_ret"]["rva"] = hex(rc.INHERITED_OFFSETS["wk_pop_rdi_ret"])
        bad["keys"]["wk_pop_rdi_ret"]["resolvedBy"] = "analyst-verified"
        bad["keys"]["wk_pop_rdi_ret"]["resolution"] = "inherited-copy"
        bad["keys"]["wk_pop_rdi_ret"]["disassembly"] = "pop rdi; ret"
        bad["keys"]["wk_pop_rdi_ret"]["matchCount"] = 2
        with self.assertRaises(rc.CalibrationError) as cm:
            try_emit(bad)
        self.assertEqual(cm.exception.code, "INHERITED_COPY")

        bad = copy.deepcopy(wf)
        bad["keys"]["wk_pop_rdi_ret"]["bytes"] = ""
        with self.assertRaises(rc.CalibrationError) as cm:
            try_emit(bad)
        self.assertEqual(cm.exception.code, "MISSING_BYTE_EVIDENCE")

        # Inherited 14.40 rva with no byte evidence is an inherited copy.
        bad = copy.deepcopy(wf)
        bad["keys"]["wk_pop_rdi_ret"]["rva"] = hex(rc.INHERITED_OFFSETS["wk_pop_rdi_ret"])
        bad["keys"]["wk_pop_rdi_ret"]["bytes"] = ""
        bad["audit"]["wk_pop_rdi_ret"]["rva"] = hex(rc.INHERITED_OFFSETS["wk_pop_rdi_ret"])
        bad["audit"]["wk_pop_rdi_ret"]["bytes"] = ""
        with self.assertRaises(rc.CalibrationError) as cm:
            try_emit(bad)
        self.assertEqual(cm.exception.code, "INHERITED_COPY")

        # Wrong bytes vs pattern.
        bad = copy.deepcopy(wf)
        bad["keys"]["wk_pop_rdi_ret"]["bytes"] = "5ec3"
        with self.assertRaises(rc.CalibrationError) as cm:
            try_emit(bad)
        self.assertEqual(cm.exception.code, "BYTE_EVIDENCE_MISMATCH")

        # Missing / ambiguous key state.
        bad = copy.deepcopy(wf)
        bad["keys"]["wk_leave_ret"]["state"] = "ambiguous"
        with self.assertRaises(rc.CalibrationError) as cm:
            try_emit(bad)
        self.assertEqual(cm.exception.code, "AMBIGUOUS_KEY")

        bad = copy.deepcopy(wf)
        bad["keys"]["wk_leave_ret"]["state"] = "missing"
        with self.assertRaises(rc.CalibrationError) as cm:
            try_emit(bad)
        self.assertEqual(cm.exception.code, "MISSING_KEY")

        # Hand-set booleans in facts.
        bad = copy.deepcopy(wf)
        bad["consoleVerified"] = True
        with self.assertRaises(rc.CalibrationError) as cm:
            try_emit(bad)
        self.assertEqual(cm.exception.code, "HAND_SET_FLAG")
        bad = copy.deepcopy(wf)
        bad["ownCalibration"] = True
        with self.assertRaises(rc.CalibrationError) as cm:
            try_emit(bad)
        self.assertEqual(cm.exception.code, "HAND_SET_FLAG")

        # 14.22 source hash and mismatched audit binding.
        bad = copy.deepcopy(wf)
        bad["source"]["sha256"] = rc.REJECTED_1422_HASHES["webkit"]
        with self.assertRaises(rc.CalibrationError) as cm:
            try_emit(bad)
        self.assertEqual(cm.exception.code, "REJECT_1422_HASH")
        bad = copy.deepcopy(wf)
        bad["source"]["sha256"] = "a" * 64
        with self.assertRaises(rc.CalibrationError) as cm:
            try_emit(bad)
        self.assertEqual(cm.exception.code, "AUDIT_MISMATCH")

        # Guessed label on a numeric-only syscall.
        badk = copy.deepcopy(kf)
        badk["syscalls"]["203"]["name"] = "mlock"
        badk["syscalls"]["203"]["tag"] = "mlock"
        badk["syscalls"]["203"]["numericOnly"] = False
        badk["audit"]["syscall.203"]["name"] = "mlock"
        badk["audit"]["syscall.203"]["tag"] = "mlock"
        with self.assertRaises(rc.CalibrationError) as cm:
            try_emit(wf, badk)
        self.assertEqual(cm.exception.code, "GUESSED_SYSCALL_LABEL")

        # Wrong delta claim in facts.
        badk = copy.deepcopy(kf)
        badk["keys"]["lk_notify"]["delta"] = "-0x1111"
        with self.assertRaises(rc.CalibrationError) as cm:
            try_emit(wf, badk)
        self.assertEqual(cm.exception.code, "NOTIFY_DELTA_MISMATCH")

    def test_verify_registry_cli_rechecks_facts_audit_and_elfs(self) -> None:
        arts = self.make_artifacts()
        verify = run_cli(
            "verify-registry",
            "--registry",
            str(arts["registry"]),
            "--facts",
            str(arts["wk_facts"]),
            "--facts",
            str(arts["k_facts"]),
            "--audit",
            str(arts["audit"]),
            "--elf",
            str(arts["wk_elf"]),
            "--elf",
            str(arts["k_elf"]),
        )
        self.assertEqual(verify.returncode, 0, verify.stderr)
        summary = json.loads(verify.stdout)
        self.assertTrue(summary["ok"])
        self.assertEqual(len(summary["elfChecks"]), 2)
        self.assertEqual({c["kind"] for c in summary["elfChecks"]}, {"webkit", "libkernel"})

        # Missing facts.
        proc = run_cli("verify-registry", "--registry", str(arts["registry"]))
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(json.loads(proc.stderr)["error"]["code"], "MISSING_FACTS")

        # Stale facts (raw hash mismatch).
        stale_facts = self.tmp / "stale-facts.json"
        stale_doc = copy.deepcopy(arts["wk_doc"])
        stale_doc["source"]["bytes"] += 1
        write_json(stale_facts, stale_doc)
        proc = run_cli(
            "verify-registry",
            "--registry",
            str(arts["registry"]),
            "--facts",
            str(stale_facts),
            "--facts",
            str(arts["k_facts"]),
        )
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(json.loads(proc.stderr)["error"]["code"], "STALE_FACTS")

        # Tampered audit file.
        bad_audit = copy.deepcopy(arts["audit_doc"])
        bad_audit["entries"]["wk_ret"]["bytes"] = "90"
        audit_path = self.tmp / "bad-audit.json"
        write_json(audit_path, bad_audit)
        proc = run_cli(
            "verify-registry",
            "--registry",
            str(arts["registry"]),
            "--facts",
            str(arts["wk_facts"]),
            "--facts",
            str(arts["k_facts"]),
            "--audit",
            str(audit_path),
        )
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(json.loads(proc.stderr)["error"]["code"], "AUDIT_MISMATCH")

        # Wrong ELF source.
        wrong_elf = self.tmp / "wrong.elf"
        wrong_elf.write_bytes(se.build_kernel_elf(missing_syscall=5))
        proc = run_cli(
            "verify-registry",
            "--registry",
            str(arts["registry"]),
            "--facts",
            str(arts["wk_facts"]),
            "--facts",
            str(arts["k_facts"]),
            "--elf",
            str(wrong_elf),
        )
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(json.loads(proc.stderr)["error"]["code"], "ELF_SOURCE_MISMATCH")

        # Direct re-scan mismatch: source hash matches a modified ELF but facts are stale.
        modified_wk = se.build_webkit_elf(gadget_overrides={"wk_pop_rdi_ret": None})
        modified_elf = self.tmp / "modified-wk.elf"
        modified_elf.write_bytes(modified_wk)
        fake_registry = copy.deepcopy(arts["registry_doc"])
        fake_registry["sources"]["webkit"]["sha256"] = sha256_bytes(modified_wk)
        fake_registry["sources"]["webkit"]["bytes"] = len(modified_wk)
        with self.assertRaises(rc.CalibrationError) as cm:
            rc.verify_elf_against_facts("webkit", modified_wk, arts["wk_doc"], fake_registry)
        self.assertEqual(cm.exception.code, "ELF_FACTS_MISMATCH")

    def test_verify_registry_rejects_registry_boolean_and_offset_tampering(self) -> None:
        arts = self.make_artifacts()
        reg = arts["registry_doc"]

        def verify_doc(doc: dict) -> subprocess.CompletedProcess[str]:
            path = self.tmp / "tampered-reg.json"
            write_json(path, doc)
            return run_cli(
                "verify-registry",
                "--registry",
                str(path),
                "--facts",
                str(arts["wk_facts"]),
                "--facts",
                str(arts["k_facts"]),
            )

        # Unrecomputed registrySha256.
        tampered = copy.deepcopy(reg)
        tampered["consoleVerified"] = True
        proc = verify_doc(tampered)
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(json.loads(proc.stderr)["error"]["code"], "REGISTRY_TAMPERED")

        def reseal(doc: dict) -> dict:
            copy_doc = copy.deepcopy(doc)
            core = {k: v for k, v in copy_doc.items() if k != "registrySha256"}
            copy_doc["registrySha256"] = hashlib.sha256(
                rc.canonical_json(core).encode("utf-8")
            ).hexdigest()
            return copy_doc

        tampered = copy.deepcopy(reg)
        tampered["ownCalibration"] = False
        proc = verify_doc(reseal(tampered))
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(json.loads(proc.stderr)["error"]["code"], "BOOLEAN_TAMPER")

        tampered = copy.deepcopy(reg)
        tampered["offsets"]["wk_pop_rdi_ret"] = "0x999999"
        proc = verify_doc(reseal(tampered))
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(json.loads(proc.stderr)["error"]["code"], "REGISTRY_MISMATCH")

        tampered = copy.deepcopy(reg)
        tampered["layoutProvenance"] = "console-verified"
        proc = verify_doc(reseal(tampered))
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(json.loads(proc.stderr)["error"]["code"], "BOOLEAN_TAMPER")

    # --- diff-inherited --------------------------------------------------
    def test_diff_inherited_matches_changes_missing_and_extra(self) -> None:
        arts = self.make_artifacts()
        proc = run_cli(
            "diff-inherited",
            "--registry",
            str(arts["registry"]),
            "--profile",
            str(PROFILE),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        diff = json.loads(proc.stdout)
        self.assertEqual(diff["schema"], rc.DIFF_SCHEMA)
        self.assertEqual(diff["inheritedSource"], "OFFSETS_14_40")
        self.assertEqual(diff["inheritedCount"], 20)
        self.assertEqual(diff["registryCount"], 20)
        self.assertEqual(diff["counts"]["missing"], 0)
        self.assertEqual(diff["counts"]["extra"], 0)
        self.assertEqual(
            diff["counts"]["equal"] + diff["counts"]["changed"], 20
        )
        self.assertFalse(diff["allMatch"])
        changed_keys = {item["key"] for item in diff["changed"]}
        self.assertIn("wk_pop_rdi_ret", changed_keys)
        self.assertIn("lk_errno", changed_keys)
        self.assertIn("lk_notify", changed_keys)

        offsets = arts["registry_doc"]["offsets"]

        def profile_text(pairs: dict[str, str]) -> str:
            body = "\n".join(f"  {key}: {value}," for key, value in pairs.items())
            return (
                "export const OFFSETS_14_40 = Object.freeze({\n"
                + body
                + "\n});\n"
            )

        equal_pairs = {key: value for key, value in offsets.items()}
        equal_path = self.tmp / "equal-profile.js"
        equal_path.write_text(profile_text(equal_pairs), encoding="utf-8")
        proc = run_cli(
            "diff-inherited",
            "--registry",
            str(arts["registry"]),
            "--profile",
            str(equal_path),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        d2 = json.loads(proc.stdout)
        self.assertTrue(d2["allMatch"])
        self.assertEqual(d2["counts"], {"equal": 20, "changed": 0, "missing": 0, "extra": 0})

        mixed_pairs = dict(offsets)
        mixed_pairs["wk_ret"] = "0x1"
        mixed_pairs.pop("jmp_rcx")
        mixed_pairs["not_in_registry"] = "0x123"
        mixed_path = self.tmp / "mixed-profile.js"
        mixed_path.write_text(profile_text(mixed_pairs), encoding="utf-8")
        proc = run_cli(
            "diff-inherited",
            "--registry",
            str(arts["registry"]),
            "--profile",
            str(mixed_path),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        d3 = json.loads(proc.stdout)
        self.assertEqual(d3["counts"], {"equal": 18, "changed": 1, "missing": 1, "extra": 1})
        self.assertFalse(d3["allMatch"])
        self.assertEqual(d3["changed"][0]["key"], "wk_ret")
        self.assertEqual(d3["missing"][0]["key"], "not_in_registry")
        self.assertEqual(d3["extra"][0]["key"], "jmp_rcx")

    def test_cli_usage_and_io_errors(self) -> None:
        proc = run_cli("scan", "--kind", "webkit", "--elf", str(self.tmp / "missing.elf"), "--out", str(self.tmp / "x.json"))
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(json.loads(proc.stderr)["error"]["code"], "IO_ERROR")

        proc = run_cli("scan", "--kind", "bogus", "--elf", str(self.wk_elf), "--out", str(self.tmp / "x.json"))
        self.assertEqual(proc.returncode, 2)

        bad_reg = self.tmp / "bad-reg.json"
        write_json(bad_reg, {"schema": "wrong"})
        wk_facts_path = self.tmp / "usage-wk-facts.json"
        k_facts_path = self.tmp / "usage-k-facts.json"
        write_json(wk_facts_path, self.ok_webkit_facts())
        write_json(k_facts_path, self.ok_kernel_facts())
        proc = run_cli(
            "verify-registry",
            "--registry",
            str(bad_reg),
            "--facts",
            str(wk_facts_path),
            "--facts",
            str(k_facts_path),
        )
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(json.loads(proc.stderr)["error"]["code"], "BAD_SCHEMA")

        proc = run_cli(
            "verify-registry",
            "--registry",
            str(bad_reg),
            "--facts",
            str(self.wk_elf),
            "--facts",
            str(k_facts_path),
        )
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(json.loads(proc.stderr)["error"]["code"], "BAD_JSON")

        proc = run_cli(
            "emit-registry",
            "--webkit-facts",
            str(self.tmp / "missing-facts.json"),
            "--kernel-facts",
            str(self.tmp / "missing-facts2.json"),
            "--out",
            str(self.tmp / "out.json"),
        )
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(json.loads(proc.stderr)["error"]["code"], "IO_ERROR")


if __name__ == "__main__":
    unittest.main()
