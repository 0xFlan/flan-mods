import json
import struct
import unittest

from rs_archive.eboot.keyfind import scan_key_shapes
from rs_archive.errors import KeyScanRefused
from tests.helpers import build_elf, build_key_shape_elf, build_self


class KeyShapeScanTests(unittest.TestCase):
    def test_scan_synthetic_elf(self):
        elf, meta = build_key_shape_elf()
        res = scan_key_shapes(elf)
        self.assertGreaterEqual(res.relocations_checked, meta["relocations"])
        off_to_kid = {
            off: kid for off, kid in zip(meta["record_offsets"], meta["key_ids"])
        }
        got = {c.record_file_offset: c for c in res.key_records}
        for off, kid in off_to_kid.items():
            self.assertIn(off, got)
            cand = got[off]
            self.assertEqual(cand.key_id, kid)
            self.assertEqual(cand.blob_file_offset, meta["blob_offset"])
            self.assertEqual(cand.blob_len, 0x10F4)
            self.assertIsNotNone(cand.resolved_from)

        wb = res.whitebox
        self.assertTrue(
            any(
                c.block_file_offset == meta["block_offset"]
                and c.encrypt_block_file_offset == meta["encrypt_block_offset"]
                for c in wb
            ),
            f"missing white-box candidate: {wb}",
        )
        ri = res.root_iv
        self.assertTrue(
            any(
                c.insn_file_offset == meta["iv_insn_offset"]
                and c.iv_file_offset == meta["iv_offset"]
                and c.key_id_hint == 0x10000005
                for c in ri
            ),
            f"missing root-IV candidate: {ri}",
        )

    def test_no_key_material_in_output(self):
        elf, meta = build_key_shape_elf()
        res = scan_key_shapes(elf)
        payload = json.dumps(res.to_dict())
        self.assertNotIn("TEST-ONLY-FAKE-BLOB", payload)
        self.assertNotIn(meta["fake_marker"].decode("ascii"), payload)
        self.assertFalse(res.to_dict()["key_material_printed"])

    def test_scan_refuses_self_and_non_elf(self):
        self_data = build_self()
        with self.assertRaises(KeyScanRefused):
            scan_key_shapes(self_data)
        for junk in (b"", b"\x7fELF", b"not an elf" * 20):
            with self.assertRaises(KeyScanRefused):
                scan_key_shapes(junk)

    def test_elf_without_relocations_reports_notes(self):
        res = scan_key_shapes(build_elf())
        self.assertEqual(res.relocations_checked, 0)
        self.assertEqual(res.key_records, ())
        self.assertTrue(any("no R_X86_64_RELATIVE" in n for n in res.notes))

    def test_corrupt_dynamic_table_refused(self):
        elf = bytearray(build_elf())
        # Point PT_DYNAMIC at an out-of-bounds offset.
        struct.pack_into("<Q", elf, 64 + 56 + 8, 0x7FFFFFFF)  # p_offset of phdr 1
        with self.assertRaises(KeyScanRefused):
            scan_key_shapes(bytes(elf))


if __name__ == "__main__":
    unittest.main()
