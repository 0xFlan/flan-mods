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

REPO = Path(__file__).resolve().parents[2]
ROOT = REPO.parent
TOOL = REPO / "tools" / "kdump_verify.py"
DUMP42 = REPO / "inputs" / "kstuff-dump" / "kernel_data.bin"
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
        if not DUMP42.is_file() or not DUMP40.is_file():
            raise unittest.SkipTest("local kernel dumps are not present")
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
            self.assertTrue(result["checks"]["sysentvec_static"]["shape_only"])
            self.assertTrue(result["checks"]["paid_fallback"]["record_only"])
            self.assertTrue(result["checks"]["paid_fallback"]["a0_open"])
            self.assertFalse(result["checks"]["paid_fallback"]["paid_authorized"])
            self.assertEqual(result["checks"]["paid_fallback"]["count"], 10)
            self.assertEqual(result["checks"]["vmid"]["shape"]["q0_pattern"], 16)
            self.assertEqual(result["checks"]["vmid"]["shape"]["q8_pattern"], 16)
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
            kv.load_dump("14.42", REPO / "does-not-exist.bin")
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
        selected = set(kv.SPECS["14.42"]["selected_sysent"]) | set(
            kv.SPECS["14.42"]["numeric_sysent"]
        )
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

    def test_pagertab_vm_phys_segs_and_klog_record_only(self) -> None:
        for fw, data in (("14.42", self.d42), ("14.40", self.d40)):
            result = kv.verify_firmware(fw, data)
            pager = result["checks"]["pagertab"]
            self.assertEqual(pager["offset"], hex(kv.PAGERTAB_OFFSET))
            self.assertEqual(pager["count"], 13)
            self.assertTrue(pager["special"]["5_eq_8"])
            self.assertEqual(pager["data_relative"][2], "0x1546400")
            self.assertEqual(pager["data_relative"][7], "0x153da50")
            self.assertEqual(pager["data_relative"][5], "0xe13db8")
            segs = result["checks"]["vm_phys_segs"]
            self.assertEqual(segs["count"], 9)
            self.assertEqual(segs["zero_terminator_offset"], "0x2a3db08")
            self.assertEqual(segs["gap"], ["0x64000000", "0x6482c000"])
            self.assertEqual(len(segs["entries"]), 9)

        cases = [
            ([(kv.PAGERTAB_OFFSET + 8 * 2, qword(0xFFFFFFFF9E940000 + 0x1546408))], "PAGERTAB_MISMATCH"),
            ([(kv.PAGERTAB_OFFSET + 8 * 8, qword(0xFFFFFFFF9E940000 + 0x1546400))], "PAGERTAB_MISMATCH"),
            ([(kv.PAGERTAB_OFFSET + 8 * 7, qword(0xFFFFFFFF9E940000 + 0x153da58))], "PAGERTAB_MISMATCH"),
            ([(kv.VM_PHYS_SEGS_OFFSET, qword(0))], "VM_PHYS_SEGS_MISMATCH"),
            ([(kv.VM_PHYS_SEGS_OFFSET + 4 * kv.VM_PHYS_SEG_STRIDE + 8, qword(0x64100000))], "VM_PHYS_SEGS_MISMATCH"),
            ([(kv.VM_PHYS_SEGS_OFFSET + 2 * kv.VM_PHYS_SEG_STRIDE + 0x18, qword(1))], "VM_PHYS_SEGS_MISMATCH"),
            ([(kv.VM_PHYS_SEGS_OFFSET + kv.VM_PHYS_SEG_ZERO_OFF, qword(1))], "VM_PHYS_SEGS_MISMATCH"),
        ]
        for patches, expected_code in cases:
            with self.subTest(patches=[hex(p[0]) for p in patches], code=expected_code):
                bad = patch_bytes(self.d42, patches)
                with self.assertRaises(kv.VerifyError) as cm:
                    kv.verify_firmware("14.42", bad, check_hash=False)
                self.assertEqual(cm.exception.code, expected_code)

        klog = kv.KLOG_DEFAULT_1442
        self.assertTrue(klog.is_file())
        record = kv.verify_klog_dipsw(klog, expected_sha256=kv.KLOG_DIPSW161_SHA256)
        self.assertTrue(record["record_only"])
        self.assertFalse(record["nptxo_call_authorized"])
        self.assertEqual(record["line_no"], 1235)
        self.assertEqual(record["line"], "dipsw(161) == 0 NPTXO Path Enabled")

        with tempfile.TemporaryDirectory() as tmp:
            tmpdir = Path(tmp)
            good = tmpdir / "klog.txt"
            good.write_text("boot line\n" + kv.KLOG_DIPSW161_LINE + "\n", encoding="utf-8")
            ok = kv.verify_klog_dipsw(good)
            self.assertEqual(ok["line_no"], 2)
            with self.assertRaises(kv.VerifyError) as cm:
                kv.verify_klog_dipsw(good, expected_sha256="0" * 64)
            self.assertEqual(cm.exception.code, "KLOG_MISMATCH")
            dup = tmpdir / "dup.txt"
            dup.write_text(kv.KLOG_DIPSW161_LINE + "\n" + kv.KLOG_DIPSW161_LINE + "\n", encoding="utf-8")
            with self.assertRaises(kv.VerifyError) as cm:
                kv.verify_klog_dipsw(dup)
            self.assertEqual(cm.exception.code, "KLOG_MISMATCH")
            missing = tmpdir / "missing.txt"
            missing.write_text("no dipsw line\n", encoding="utf-8")
            with self.assertRaises(kv.VerifyError) as cm:
                kv.verify_klog_dipsw(missing)
            self.assertEqual(cm.exception.code, "KLOG_MISMATCH")
            with self.assertRaises(kv.VerifyError) as cm:
                kv.verify_klog_dipsw(tmpdir / "absent.txt")
            self.assertEqual(cm.exception.code, "KLOG_MISMATCH")

        loaded = kv.load_dump("14.42", DUMP42)[1]
        self.assertTrue(loaded["klog"]["checked"])
        self.assertTrue(loaded["klog"]["record_only"])

    def test_sysent_expanded_arities_and_numeric_only_entries(self) -> None:
        r42 = kv.verify_firmware("14.42", self.d42)
        selected = r42["checks"]["sysent"]["selected"]
        for number, name, narg in (
            ("5", "open", 3),
            ("54", "ioctl", 3),
            ("480", "ftruncate", 2),
            ("482", "shm_open", 3),
        ):
            self.assertEqual(selected[number]["name"], name)
            self.assertEqual(selected[number]["narg"], narg)
        numeric = r42["checks"]["sysent"]["numeric"]
        self.assertNotIn("203", selected)
        self.assertEqual(numeric["203"]["narg"], 2)
        self.assertEqual(numeric["203"]["label"], "numeric-only")
        self.assertEqual(numeric["203"]["handler"], hex(0xFFFFFFFF9DC60000 + 0x255988))
        for number, narg in (("1", 1), ("2", 0), ("7", 4), ("59", 3), ("73", 2), ("133", 6), ("563", 1), ("588", 3)):
            self.assertEqual(numeric[number]["narg"], narg, number)
            self.assertEqual(numeric[number]["label"], "numeric-only")

        def with_narg(number: int, narg: int) -> bytes:
            off = kv.SYSENT_TABLE_OFF + number * kv.SYSENT_ENTRY_SIZE
            return patch_bytes(self.d42, [(off, u32(narg))])

        cases = [
            with_narg(5, 4),
            with_narg(54, 2),
            with_narg(203, 3),
            with_narg(59, 2),
            patch_bytes(self.d42, [(kv.SYSENT_TABLE_OFF + 59 * kv.SYSENT_ENTRY_SIZE + 8, qword(0xFFFFFFFF9DC60000 + 0x2557F8))]),
            patch_bytes(self.d42, [(kv.SYSENT_TABLE_OFF + 203 * kv.SYSENT_ENTRY_SIZE + 8, qword(0xFFFFFFFF9DC60000 + 0x255990))]),
        ]
        for bad in cases:
            with self.subTest():
                with self.assertRaises(kv.VerifyError) as cm:
                    kv.verify_firmware("14.42", bad, check_hash=False)
                self.assertEqual(cm.exception.code, "SYSENT_MISMATCH")

    def test_paid_fallback_record_only_and_mutations(self) -> None:
        for fw, data in (("14.42", self.d42), ("14.40", self.d40)):
            result = kv.verify_firmware(fw, data)
            paid = result["checks"]["paid_fallback"]
            self.assertEqual(paid["offset"], hex(kv.PAID_FALLBACK_OFFSET))
            self.assertEqual(paid["count"], 10)
            self.assertEqual(paid["entries"], [hex(v) for v in kv.PAID_EXPECTED_ENTRIES])
            self.assertTrue(paid["next_slot_zero"])
            self.assertEqual(paid["zero_tail_slots"], 190)
            self.assertEqual(paid["bound_end"], hex(kv.PAID_TAIL_END))
            self.assertTrue(paid["record_only"])
            self.assertTrue(paid["a0_open"])
            self.assertFalse(paid["paid_authorized"])
        self.assertTrue(all(value is False for value in kv.READY_LAYERS.values()))

        cases = [
            (kv.PAID_FALLBACK_OFFSET, qword(9), "count too small"),
            (kv.PAID_FALLBACK_OFFSET, qword(11), "count too large"),
            (kv.PAID_FALLBACK_OFFSET, qword(201), "count above 200 slots"),
            (kv.PAID_FALLBACK_OFFSET + 8, qword(0x4600001084C21638), "wrong top byte"),
            (kv.PAID_FALLBACK_OFFSET + 16, qword(0x4500001084C21639), "low 56 bits differ"),
            (kv.PAID_FALLBACK_OFFSET + 8 + 8 * 10, qword(1), "next slot nonzero"),
            (kv.PAID_FALLBACK_OFFSET + 8 + 8 * 11, qword(1), "tail slot 11 nonzero"),
            (kv.PAID_FALLBACK_OFFSET + 8 + 8 * 199, qword(1), "tail slot 199 nonzero"),
        ]
        for offset, raw, label in cases:
            with self.subTest(label=label, offset=hex(offset)):
                bad = patch_bytes(self.d42, [(offset, raw)])
                with self.assertRaises(kv.VerifyError) as cm:
                    kv.verify_firmware("14.42", bad, check_hash=False)
                self.assertEqual(cm.exception.code, "PAID_MISMATCH")

        swapped = patch_bytes(
            self.d42,
            [
                (kv.PAID_FALLBACK_OFFSET + 8, qword(kv.PAID_EXPECTED_ENTRIES[2])),
                (kv.PAID_FALLBACK_OFFSET + 24, qword(kv.PAID_EXPECTED_ENTRIES[0])),
            ],
        )
        with self.assertRaises(kv.VerifyError) as cm:
            kv.verify_firmware("14.42", swapped, check_hash=False)
        self.assertEqual(cm.exception.code, "PAID_MISMATCH")

    def test_vmid_full_shape_mutations(self) -> None:
        base = kv.VMID_ARRAY_OFFSET
        stride = kv.VMID_RECORD_STRIDE
        r42 = kv.verify_firmware("14.42", self.d42)
        r40 = kv.verify_firmware("14.40", self.d40)
        self.assertEqual(r42["checks"]["vmid"]["shape"]["q7_minus_q5"], "0xffffff8034200000")
        self.assertEqual(r40["checks"]["vmid"]["shape"]["q7_minus_q5"], "0xffffff803f600000")
        self.assertEqual(r42["checks"]["vmid"]["shape"]["q7_base"], "0xffffff8094eb0000")
        self.assertEqual(r40["checks"]["vmid"]["shape"]["q7_base"], "0xffffff80a02b0000")

        idx = 1
        cases = [
            (
                [(base + idx * stride + 0x28, qword(0x60CD0000)), (base + idx * stride + 0x30, qword(0x60CD0000))],
                "q5 stride/base",
            ),
            ([(base + 2 * stride + 0x38, qword(0xFFFFFF8094EB4000 + 0x1000))], "q7 stride/base"),
            ([(base + 3 * stride, qword(0x99))], "q0 pattern"),
            ([(base + 3 * stride + 0x40, qword(0x99))], "q8 pattern"),
            ([(base + 4 * stride + 0x28, qword(0x60CD0000))], "q5 != q6"),
            ([(base + 4 * stride + 0x18, qword(2))], "q3 != 1"),
            ([(base + 4 * stride + 0x38, qword(0x1234))], "q7 noncanonical"),
        ]
        for patches, label in cases:
            with self.subTest(label=label):
                bad = patch_bytes(self.d42, patches)
                with self.assertRaises(kv.VerifyError) as cm:
                    kv.verify_firmware("14.42", bad, check_hash=False)
                self.assertEqual(cm.exception.code, "VMID_MISMATCH")

    def test_sysentvec_static_shape_mutations(self) -> None:
        result = kv.verify_firmware("14.42", self.d42)
        static = result["checks"]["sysentvec_static"]
        self.assertTrue(static["passed"])
        self.assertTrue(static["shape_only"])
        self.assertEqual(len(static["static_slots"]), len(kv.SYSENTVEC_STATIC_QWORDS))
        self.assertEqual(len(static["zero_slots"]), len(kv.SYSENTVEC_ZERO_QWORDS))

        for rel, expected in kv.SYSENTVEC_STATIC_QWORDS.items():
            with self.subTest(slot=hex(rel)):
                bad = patch_bytes(self.d42, [(kv.SYSENT_VEC_OFF + rel, qword(expected ^ 1))])
                with self.assertRaises(kv.VerifyError) as cm:
                    kv.verify_firmware("14.42", bad, check_hash=False)
                self.assertEqual(cm.exception.code, "SYSENTVEC_MISMATCH")
        for rel in kv.SYSENTVEC_ZERO_QWORDS:
            with self.subTest(zero_slot=hex(rel)):
                bad = patch_bytes(self.d42, [(kv.SYSENT_VEC_OFF + rel, qword(1))])
                with self.assertRaises(kv.VerifyError) as cm:
                    kv.verify_firmware("14.42", bad, check_hash=False)
                self.assertEqual(cm.exception.code, "SYSENTVEC_MISMATCH")

        bad_extra = patch_bytes(
            self.d42,
            [(kv.SYSENT_VEC_OFF + 0x28, qword(kv.SPECS["14.42"]["sysentvec_extra"][0x28] ^ 0x10))],
        )
        with self.assertRaises(kv.VerifyError) as cm:
            kv.verify_firmware("14.42", bad_extra, check_hash=False)
        self.assertEqual(cm.exception.code, "SYSENTVEC_MISMATCH")

    def test_calibration_json_consistency_and_mutations(self) -> None:
        cal42 = kv.verify_calibration_json("14.42", self.d42)
        cal40 = kv.verify_calibration_json("14.40", self.d40)
        self.assertTrue(cal42["passed"])
        self.assertTrue(cal40["passed"])
        self.assertEqual(cal42["fields_checked"], 18)
        self.assertEqual(cal40["fields_checked"], 16)
        self.assertEqual(cal42["file_sha256"], kv.CALIBRATION_SHA256["14.42"])
        self.assertEqual(cal40["file_sha256"], kv.CALIBRATION_SHA256["14.40"])

        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing-cal.json"
            with self.assertRaises(kv.VerifyError) as cm:
                kv.verify_calibration_json("14.42", self.d42, missing)
            self.assertEqual(cm.exception.code, "CALIBRATION_MISMATCH")

        def run_case(fw: str, data: bytes, mutate=None, raw_text: bytes | None = None,
                     repin_hash: bool = True) -> str | None:
            payload = json.loads(kv.CALIBRATION_PATHS[fw].read_text(encoding="utf-8"))
            if mutate is not None:
                mutate(payload)
            raw = raw_text if raw_text is not None else json.dumps(payload).encode("utf-8")
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "kernel-calibration.json"
                path.write_bytes(raw)
                saved = kv.CALIBRATION_SHA256[fw]
                try:
                    if repin_hash:
                        kv.CALIBRATION_SHA256[fw] = hashlib.sha256(raw).hexdigest()
                    try:
                        kv.verify_calibration_json(fw, data, path)
                        return None
                    except kv.VerifyError as exc:
                        return exc.code
                finally:
                    kv.CALIBRATION_SHA256[fw] = saved

        self.assertEqual(
            run_case("14.42", self.d42, raw_text=b"{", repin_hash=True),
            "CALIBRATION_MISMATCH",
        )
        self.assertEqual(
            run_case("14.42", self.d42, raw_text=kv.CALIBRATION_PATHS["14.42"].read_bytes() + b"\n", repin_hash=False),
            "CALIBRATION_MISMATCH",
        )

        def del_field(p):
            del p["fields"]["allproc"]

        def bad_offset(p):
            p["fields"]["allproc"]["offset"] = "0x28d9ea8"

        def bad_u32(p):
            p["fields"]["allproc"]["u32"] = "0x0"

        def bad_q(p):
            p["fields"]["allproc"]["q"] = "0x0"

        for mutate in (del_field, bad_offset, bad_u32, bad_q):
            with self.subTest(mutate=mutate.__name__):
                self.assertEqual(
                    run_case("14.42", self.d42, mutate=mutate),
                    "CALIBRATION_MISMATCH",
                )

        def bad_fw(p):
            p["firmware"] = "14.40"

        def bad_base(p):
            p["runtime"]["kernel_data_base"] = "0xffffffff9e950000"

        def bad_dump_sha(p):
            p["kernel_data_sha256"] = "0" * 64

        for mutate in (bad_fw, bad_base, bad_dump_sha):
            with self.subTest(top_mutate=mutate.__name__):
                self.assertEqual(
                    run_case("14.42", self.d42, mutate=mutate),
                    "CALIBRATION_MISMATCH",
                )

        def bad40_value(p):
            p["verified_data_fields"]["allproc"]["value_q"] = "0x0"

        def bad40_offset(p):
            p["verified_data_fields"]["pipe_ops_static_anchor"]["offset"] = "0x188f7d8"

        def bad40_sha(p):
            p["sha256"] = "0" * 64

        for mutate in (bad40_value, bad40_offset, bad40_sha):
            with self.subTest(mutate40=mutate.__name__):
                self.assertEqual(
                    run_case("14.40", self.d40, mutate=mutate),
                    "CALIBRATION_MISMATCH",
                )

    def test_runtime_pointer_shape_checks(self) -> None:
        # The four runtime_pointer fields must be nonzero, canonical and
        # 16-byte aligned; page alignment is not required.
        good_non_page = kv.verify_firmware(
            "14.42",
            patch_bytes(self.d42, [(0x28D9EA0, qword(0xFFFFFAFB3B300CE0))]),
            check_hash=False,
        )
        self.assertTrue(good_non_page["all_checks_passed"])
        self.assertEqual(good_non_page["fields"]["allproc"]["status"], "shape_ok")

        for name, offset in (
            ("allproc", 0x28D9EA0),
            ("rootvnode", 0x315B510),
            ("bus_data_devices", 0x20A8878),
            ("pidhashtbl", 0x28D9E38),
        ):
            for label, value in (
                ("zero", 0),
                ("noncanonical", 0x1234),
                ("8-byte aligned only", 0xFFFFFAF701CE1688),
            ):
                with self.subTest(name=name, label=label):
                    bad = patch_bytes(self.d42, [(offset, qword(value))])
                    with self.assertRaises(kv.VerifyError) as cm:
                        kv.verify_firmware("14.42", bad, check_hash=False)
                    self.assertEqual(cm.exception.code, "FIELD_MISMATCH")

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
        self.assertTrue(payload["dumps"]["14.42"]["calibration"]["passed"])
        self.assertTrue(payload["dumps"]["14.40"]["calibration"]["passed"])
        self.assertTrue(payload["dumps"]["14.42"]["checks"]["paid_fallback"]["record_only"])
        self.assertFalse(payload["dumps"]["14.42"]["checks"]["paid_fallback"]["paid_authorized"])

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
