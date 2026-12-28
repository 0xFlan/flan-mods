#!/usr/bin/env python3.11
"""Unit tests for the offline golden kernel-data dump verifier."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
TOOL = ROOT / "retail-stack" / "tools" / "kdump_verify.py"
DUMP42 = ROOT / "retail-stack" / "inputs" / "kstuff-dump" / "kernel_data.bin"
DUMP40 = ROOT / "console-data" / "2026-12-25-fwdump" / "extracted" / "kernel_data.bin"


def load_verifier():
    spec = importlib.util.spec_from_file_location("kdump_verify", TOOL)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


kv = load_verifier()


def patch_bytes(data: bytes, patches: list[tuple[int, bytes]]) -> bytes:
    out = bytearray(data)
    for offset, raw in patches:
        out[offset : offset + len(raw)] = raw
    return bytes(out)


def qword(value: int) -> bytes:
    return struct.pack("<Q", value)


def u32(value: int) -> bytes:
    return struct.pack("<I", value)


class KdumpVerifyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.d42 = DUMP42.read_bytes()
        cls.d40 = DUMP40.read_bytes()

    def test_both_golden_dumps_pass(self) -> None:
        r42 = kv.verify_firmware("14.42", self.d42)
        r40 = kv.verify_firmware("14.40", self.d40)
        for result, fw in ((r42, "14.42"), (r40, "14.40")):
            self.assertEqual(result["firmware"], fw)
            self.assertTrue(result["all_checks_passed"])
            self.assertTrue(result["hash_checked"])
            self.assertEqual(result["size"], kv.DUMP_SIZE)
            self.assertEqual(result["checks"]["sysent"]["sv_size"], "0x2df")
            self.assertEqual(result["checks"]["sysent"]["count"], 735)
            self.assertEqual(result["checks"]["sysent"]["nosys_count"], 239)
            self.assertEqual(result["checks"]["sysent"]["max_narg"], 8)
            self.assertEqual(result["fields"]["security_flags"]["status"], "record_only")
            self.assertEqual(result["fields"]["stack_guard"]["status"], "record_only")
            self.assertEqual(result["fields"]["pipe_ops"]["status"], "exact_per_build")
            self.assertEqual(result["fields"]["prison0"]["status"], "exact_address_anchor")
            self.assertFalse(result["checks"]["security"]["used_as_prewrite_gate"])
            self.assertFalse(result["checks"]["security"]["clean_boot_baseline_known"])
        self.assertEqual(r42["sha256"], kv.SPECS["14.42"]["sha256"])
        self.assertEqual(r40["sha256"], kv.SPECS["14.40"]["sha256"])
        self.assertEqual(r42["checks"]["build"]["string"], "r231233/releases/14.42 Dec 10 2026 11:49:12")
        self.assertEqual(r40["checks"]["build"]["string"], "r231030/releases/14.40 Nov 25 2026 02:17:23")
        self.assertEqual(r42["checks"]["pmap_dmap"]["dmap"], "0xfffffaf700000000")
        self.assertEqual(r40["checks"]["pmap_dmap"]["dmap"], "0xffffb3c500000000")
        self.assertEqual(len(r42["checks"]["vmid"]["records"]), 16)
        self.assertEqual(r42["checks"]["vmid"]["vmid6"]["q7"], "0xffffff8094ec8000")
        self.assertEqual(r40["checks"]["vmid"]["vmid6"]["q7"], "0xffffff80a02c8000")

    def test_hash_and_size_reject_stale_or_truncated_dump(self) -> None:
        with self.assertRaises(kv.VerifyError) as cm:
            kv.verify_firmware("14.42", self.d40)
        self.assertEqual(cm.exception.code, "HASH_MISMATCH")
        self.assertEqual(cm.exception.exit_code, kv.EXIT_MISMATCH)

        with self.assertRaises(kv.VerifyError) as cm:
            kv.verify_firmware("14.42", self.d42[:-1])
        self.assertEqual(cm.exception.code, "SIZE_MISMATCH")

        # With hash checking disabled, the wrong-build data still fails
        # structure checks (different sysent digest, build string, etc.).
        with self.assertRaises(kv.VerifyError):
            kv.verify_firmware("14.42", self.d40, check_hash=False)

    def test_missing_dump_is_io_error(self) -> None:
        with self.assertRaises(kv.VerifyError) as cm:
            kv.load_dump("14.42", ROOT / "retail-stack" / "does-not-exist.bin")
        self.assertEqual(cm.exception.code, "IO_ERROR")
        self.assertEqual(cm.exception.exit_code, kv.EXIT_USAGE)

    def test_sysent_structure_mutations_fail(self) -> None:
        bad_size = patch_bytes(self.d42, [(kv.SYSENT_VEC_OFF, qword(0x2DE))])
        with self.assertRaises(kv.VerifyError) as cm:
            kv.verify_firmware("14.42", bad_size, check_hash=False)
        self.assertEqual(cm.exception.code, "SYSENT_MISMATCH")

        bad_table = patch_bytes(self.d42, [(kv.SYSENT_VEC_OFF + 8, qword(0xFFFFFFFF9E940000 + 0x1BAA38))])
        with self.assertRaises(kv.VerifyError) as cm:
            kv.verify_firmware("14.42", bad_table, check_hash=False)
        self.assertEqual(cm.exception.code, "SYSENT_MISMATCH")

        entry = kv.SYSENT_TABLE_OFF + 20 * kv.SYSENT_ENTRY_SIZE
        bad_handler = patch_bytes(self.d42, [(entry + 8, qword(0xFFFFFFFF9DC60000 + 0x255238))])
        with self.assertRaises(kv.VerifyError) as cm:
            kv.verify_firmware("14.42", bad_handler, check_hash=False)
        self.assertEqual(cm.exception.code, "SYSENT_MISMATCH")

    def test_ops_pmap_vmid_build_and_field_mutations_fail(self) -> None:
        cases = [
            (0x188F7D0, qword(0xFFFFFFFF9DC60000 + 0x265078 + 0x10), "OPS_MISMATCH"),
            (0x2E99294, u32(0x1F6), "PMAP_MISMATCH"),
            (0x2E99020, qword(0xFFFFFAF723AEF000), "PMAP_MISMATCH"),
            (0x2EFA570 + 6 * 0x100 + 0x40, qword(0x51), "VMID_MISMATCH"),
            (0x2EFA570 + 0x18, qword(0x2), "VMID_MISMATCH"),
            (0xDD4380, b"X", "BUILD_MISMATCH"),
            (0x28D9E30, qword(0xFE), "STATIC_MISMATCH"),
            (0x28D9EA0, qword(0x1234), "FIELD_MISMATCH"),
            (0x1F46FE0, qword(1), "STATIC_MISMATCH"),
        ]
        for offset, raw, expected_code in cases:
            with self.subTest(offset=hex(offset), code=expected_code):
                bad = patch_bytes(self.d42, [(offset, raw)])
                with self.assertRaises(kv.VerifyError) as cm:
                    kv.verify_firmware("14.42", bad, check_hash=False)
                self.assertEqual(cm.exception.code, expected_code)

    def test_security_flags_are_record_only_not_gated_on_0x17(self) -> None:
        clean_boot_style = patch_bytes(self.d42, [(0xDA4064, qword(0x0100000000000002))])
        result = kv.verify_firmware("14.42", clean_boot_style, check_hash=False)
        self.assertTrue(result["all_checks_passed"])
        self.assertEqual(result["checks"]["security"]["security_flags"], "0x100000000000002")
        self.assertFalse(result["checks"]["security"]["used_as_prewrite_gate"])
        self.assertEqual(result["fields"]["security_flags"]["status"], "record_only")

        # The golden hash still rejects ANY byte change to the pinned dump.
        with self.assertRaises(kv.VerifyError) as cm:
            kv.verify_firmware("14.42", clean_boot_style, check_hash=True)
        self.assertEqual(cm.exception.code, "HASH_MISMATCH")

        # Other post-jailbreak signature fields and boot-random stack guard are
        # recorded, not used as pre-write gates.
        for offset, raw in (
            (0xDA4088, qword(0x10301)),
            (0xDA40F0, u32(0x0)),
            (0xDA406D, u32(0x0)),
            (0x2C6C310, qword(0x1111111111111111)),
        ):
            with self.subTest(offset=hex(offset)):
                changed = patch_bytes(self.d42, [(offset, raw)])
                res = kv.verify_firmware("14.42", changed, check_hash=False)
                self.assertTrue(res["all_checks_passed"])

    def test_info_txt_checks_when_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmpdir = Path(tmp)
            info = tmpdir / "info.txt"
            info.write_text(
                "fw=0x14420001\nkernel_text_base=0xffffffff9dc60000\nkernel_data_base=0xffffffff9e940000\n",
                encoding="utf-8",
            )
            result = kv.verify_info_txt("14.42", tmpdir / "kernel_data.bin")
            self.assertTrue(result["present"])
            self.assertTrue(result["checked"])
            info.write_text(
                "fw=0x14400005\nkernel_text_base=0xffffffff81cf0000\nkernel_data_base=0xffffffff829d0000\n",
                encoding="utf-8",
            )
            with self.assertRaises(kv.VerifyError) as cm:
                kv.verify_info_txt("14.42", tmpdir / "kernel_data.bin")
            self.assertEqual(cm.exception.code, "INFO_MISMATCH")
            info.unlink()
            self.assertFalse(kv.verify_info_txt("14.42", tmpdir / "kernel_data.bin")["present"])

    def test_cross_build_invariants_pass_and_fail_when_delta_breaks(self) -> None:
        cross = kv.verify_cross_build(self.d42, self.d40)
        self.assertTrue(cross["passed"])
        self.assertTrue(cross["shared_data_offsets"])
        self.assertIn("+0x1b0", cross["sysent_handler_delta"])
        self.assertEqual(cross["ops_qword_deltas"], ["-0xb50", "-0xb50", "-0x2220", "-0x410"])
        self.assertTrue(cross["dmap_differs"])
        self.assertTrue(cross["stack_guard_differs"])

        nosys42 = 0xFFFFFFFF9DC60000 + kv.SPECS["14.42"]["nosys_off"]
        selected = set(kv.SPECS["14.42"]["selected_sysent"])
        target_index = None
        for index in range(kv.SYSENT_COUNT):
            entry = kv.SYSENT_TABLE_OFF + index * kv.SYSENT_ENTRY_SIZE
            if index in selected:
                continue
            if struct.unpack_from("<Q", self.d42, entry + 8)[0] != nosys42:
                target_index = index
                break
        self.assertIsNotNone(target_index)
        assert target_index is not None
        entry = kv.SYSENT_TABLE_OFF + target_index * kv.SYSENT_ENTRY_SIZE
        old_handler = struct.unpack_from("<Q", self.d42, entry + 8)[0]
        bad42 = patch_bytes(self.d42, [(entry + 8, qword(old_handler + 0x10))])
        new_digest = hashlib.sha256(
            bad42[kv.SYSENT_TABLE_OFF : kv.SYSENT_TABLE_OFF + kv.SYSENT_COUNT * kv.SYSENT_ENTRY_SIZE]
        ).hexdigest()
        with mock.patch.dict(kv.SPECS["14.42"], {"sysent_digest": new_digest}):
            with self.assertRaises(kv.VerifyError) as cm:
                kv.verify_cross_build(bad42, self.d40, check_hash=False)
            self.assertEqual(cm.exception.code, "CROSS_BUILD_MISMATCH")

    def test_cli_default_json_and_exit_codes(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(TOOL), "--json"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(set(payload["dumps"]), {"14.42", "14.40"})
        self.assertTrue(payload["cross"]["passed"])
        self.assertTrue(payload["computed"]["all_dump_checks_passed"])
        self.assertTrue(all(value is False for value in payload["computed"]["ready_layers"].values()))
        self.assertEqual(payload["dumps"]["14.42"]["sha256"], kv.SPECS["14.42"]["sha256"])
        self.assertEqual(payload["dumps"]["14.40"]["sha256"], kv.SPECS["14.40"]["sha256"])

        with tempfile.TemporaryDirectory() as tmp:
            tmpdir = Path(tmp)
            missing = subprocess.run(
                [sys.executable, str(TOOL), "--json", "--dump", f"14.42={tmpdir / 'missing.bin'}"],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(missing.returncode, kv.EXIT_USAGE)
            self.assertEqual(json.loads(missing.stdout)["error"]["code"], "IO_ERROR")

            stale_path = tmpdir / "kernel_data.bin"
            stale_path.symlink_to(DUMP40)
            stale = subprocess.run(
                [sys.executable, str(TOOL), "--json", "--dump", f"14.42={stale_path}"],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            self.assertEqual(stale.returncode, kv.EXIT_MISMATCH)
            self.assertEqual(json.loads(stale.stdout)["error"]["code"], "HASH_MISMATCH")


if __name__ == "__main__":
    unittest.main()
