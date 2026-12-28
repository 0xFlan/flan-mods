import dataclasses
import hashlib
import unittest

from rs_archive.errors import RefusalError
from rs_archive.rpf9.archive import Archive, open_fixture
from rs_archive.rpf9.patch import apply_same_size_patch, plan_same_size_patch
from rs_archive.rpf9.toc import CODEC_RAW_DEFLATE, CODEC_STORED
from rs_archive.rpf9.verify import verify_archive, verify_p0_result
from rs_archive.testing import FixtureEntry, incompressible, make_fixture_archive


def archive_with_entries(arc, entries):
    return Archive(
        data=arc.data, name=arc.name, header=arc.header, cipher=arc.cipher,
        root=arc.root, entries=tuple(entries), content_plain=arc.content_plain,
        content_cipher=arc.content_cipher, dense_plain=arc.dense_plain,
        dense_cipher=arc.dense_cipher, root_cipher=arc.root_cipher,
        signature_verified=arc.signature_verified, resource_archive=arc.resource_archive,
    )


def archive_with_data(arc, data):
    return Archive(
        data=data, name=arc.name, header=arc.header, cipher=arc.cipher,
        root=arc.root, entries=arc.entries, content_plain=arc.content_plain,
        content_cipher=arc.content_cipher, dense_plain=arc.dense_plain,
        dense_cipher=arc.dense_cipher, root_cipher=arc.root_cipher,
        signature_verified=arc.signature_verified, resource_archive=arc.resource_archive,
    )


class P0PatchTests(unittest.TestCase):
    def setUp(self):
        self.raw = make_fixture_archive()
        self.arc = open_fixture(self.raw, name="fixture.rpf")

    def test_stored_patch_roundtrip(self):
        old = b"Hello, retail world!\n"
        new = b"Jello, retail world!\n"
        self.assertEqual(len(old), len(new))
        plan = plan_same_size_patch(self.arc, "data/text/hello.txt", new)
        d = plan.to_dict()
        self.assertEqual(d["mode"], "P0_same_size")
        self.assertTrue(d["toc_unchanged"] and d["signature_unchanged"] and d["dense_unchanged"])
        out = apply_same_size_patch(self.arc, plan)
        self.assertEqual(len(out), len(self.raw))
        s0 = self.arc.header.s0
        self.assertEqual(out[:s0], self.raw[:s0])
        e = self.arc.get_entry("data/text/hello.txt")
        self.assertEqual(out[: e.data_offset], self.raw[: e.data_offset])
        self.assertEqual(out[e.data_offset + e.stored_size :], self.raw[e.data_offset + e.stored_size :])
        rep = verify_p0_result(self.arc, out, plan)
        self.assertTrue(rep.ok, rep.problems)
        reopened = open_fixture(out)
        self.assertEqual(reopened.entry_payload(reopened.get_entry("data/text/hello.txt")), new)
        for o, n in zip(self.arc.entries, reopened.entries):
            if o.name == "data/text/hello.txt":
                continue
            self.assertEqual(
                self.raw[o.data_offset : o.data_offset + o.stored_size],
                out[n.data_offset : n.data_offset + n.stored_size],
            )

    def test_resource_patch_incompressible_and_compressible(self):
        for new in (
            incompressible(384, b"test-res-new"),
            b"B" * 384,
        ):
            plan = plan_same_size_patch(self.arc, "data/levels/test.res", new)
            out = apply_same_size_patch(self.arc, plan)
            rep = verify_p0_result(self.arc, out, plan)
            self.assertTrue(rep.ok, rep.problems)
            reopened = open_fixture(out)
            e2 = reopened.get_entry("data/levels/test.res")
            self.assertEqual(reopened.entry_payload(e2), new)
            self.assertEqual(e2.stored_size, self.arc.get_entry("data/levels/test.res").stored_size)
            self.assertEqual(e2.stored_size, plan.entry.stored_size)
            self.assertEqual(e2.virt_size, 256)
            self.assertEqual(e2.phys_size, 128)
            body = out[e2.data_offset : e2.data_offset + e2.stored_size]
            self.assertEqual(body[:16], b"\x00" * 16)

    def test_apply_refuses_wrong_old_payload_hash(self):
        plan = plan_same_size_patch(self.arc, "data/text/hello.txt", b"Jello, retail world!\n")
        bad = dataclasses.replace(plan, old_payload_sha256="0" * 64)
        with self.assertRaises(RefusalError) as cm:
            apply_same_size_patch(self.arc, bad)
        self.assertEqual(cm.exception.code, "PLAN_STALE")
        # The real plan hash passes.
        out = apply_same_size_patch(self.arc, plan)
        self.assertEqual(len(out), len(self.raw))

    def test_refusal_wrong_payload_size(self):
        with self.assertRaises(RefusalError) as cm:
            plan_same_size_patch(self.arc, "data/text/hello.txt", b"short")
        self.assertEqual(cm.exception.code, "DECODED_SIZE_CHANGED")

    def test_refusal_entry_not_found(self):
        with self.assertRaises(RefusalError) as cm:
            plan_same_size_patch(self.arc, "no/such/entry", b"x" * 21)
        self.assertEqual(cm.exception.code, "ENTRY_NOT_FOUND")

    def test_refusal_size_ceiling(self):
        spec = [
            FixtureEntry(
                "data/levels/tiny.res", b"A" * 384, kind="resource",
                codec=CODEC_RAW_DEFLATE, virt_size=256, phys_size=128,
            )
        ]
        arc = open_fixture(make_fixture_archive(spec))
        entry = arc.get_entry("data/levels/tiny.res")
        self.assertLess(entry.stored_size, 384)
        with self.assertRaises(RefusalError) as cm:
            plan_same_size_patch(arc, entry.name, incompressible(384, b"nope"))
        self.assertEqual(cm.exception.code, "SIZE_CEILING")

    def test_refusal_alignment_4k(self):
        spec = [FixtureEntry("data/tiny.bin", b"x" * 32, explicit_offset=0x1FF0)]
        arc = open_fixture(make_fixture_archive(spec))
        self.assertFalse(verify_archive(arc).ok)
        with self.assertRaises(RefusalError) as cm:
            plan_same_size_patch(arc, "data/tiny.bin", b"y" * 32)
        self.assertEqual(cm.exception.code, "ALIGN_4K")

    def test_refusal_256k_block(self):
        spec = [
            FixtureEntry(
                "data/levels/big.res", incompressible(0x2000, b"big"), kind="resource",
                codec=CODEC_RAW_DEFLATE, virt_size=0x1000, phys_size=0x1000,
                explicit_offset=0x3F000,
            )
        ]
        arc = open_fixture(make_fixture_archive(spec))
        with self.assertRaises(RefusalError) as cm:
            plan_same_size_patch(arc, "data/levels/big.res", incompressible(0x2000, b"big2"))
        self.assertEqual(cm.exception.code, "LAYOUT_256K")

    def test_refusal_encrypted_row(self):
        spec = [FixtureEntry("data/enc.bin", b"z" * 16, encrypted=True)]
        arc = open_fixture(make_fixture_archive(spec))
        self.assertFalse(verify_archive(arc).ok)
        with self.assertRaises(RefusalError) as cm:
            plan_same_size_patch(arc, "data/enc.bin", b"q" * 16)
        self.assertEqual(cm.exception.code, "ENCRYPTED_ROW")

    def test_refusal_body_bounds(self):
        hello = self.arc.get_entry("data/text/hello.txt")
        for bad_offset in (0x10, len(self.arc.data) - 2):
            entries = list(self.arc.entries)
            idx = hello.index
            entries[idx] = dataclasses.replace(hello, data_offset=bad_offset)
            arc = archive_with_entries(self.arc, entries)
            with self.assertRaises(RefusalError) as cm:
                plan_same_size_patch(arc, hello.name, b"J" + b"x" * 20)
            self.assertEqual(cm.exception.code, "BODY_BOUNDS")

    def test_refusal_bad_body(self):
        hello = self.arc.get_entry("data/text/hello.txt")
        # Flipping the lead byte still opens (signature covers TOC only), then P0 refuses.
        broken = bytearray(self.raw)
        broken[hello.data_offset] ^= 0x80
        arc = open_fixture(bytes(broken))
        with self.assertRaises(RefusalError) as cm:
            plan_same_size_patch(arc, hello.name, b"Jello, retail world!\n")
        self.assertEqual(cm.exception.code, "BAD_BODY")
        # Flipping a byte inside the raw-DEFLATE stream breaks decode.
        res = self.arc.get_entry("data/levels/test.res")
        broken2 = bytearray(self.raw)
        broken2[res.data_offset + 16] ^= 0x01
        arc2 = open_fixture(bytes(broken2))
        with self.assertRaises(RefusalError) as cm:
            plan_same_size_patch(arc2, res.name, incompressible(384, b"x"))
        self.assertEqual(cm.exception.code, "BAD_BODY")

    def test_refusal_resource_size_mismatch(self):
        res = self.arc.get_entry("data/levels/test.res")
        entries = list(self.arc.entries)
        entries[res.index] = dataclasses.replace(res, virt_size=res.virt_size + 1)
        arc = archive_with_entries(self.arc, entries)
        with self.assertRaises(RefusalError) as cm:
            plan_same_size_patch(arc, res.name, incompressible(384, b"mismatch"))
        self.assertEqual(cm.exception.code, "RESOURCE_SIZE")

    def test_plan_stale_and_verify_detects_outside_change(self):
        plan = plan_same_size_patch(self.arc, "data/text/hello.txt", b"Jello, retail world!\n")
        stale = archive_with_data(self.arc, self.raw + b"\x00")
        with self.assertRaises(RefusalError) as cm:
            apply_same_size_patch(stale, plan)
        self.assertEqual(cm.exception.code, "PLAN_STALE")

        fake = bytearray(self.raw)
        e = plan.entry
        fake[e.data_offset : e.data_offset + e.stored_size] = plan.new_body
        fake[0x10] ^= 0x01  # change header outside the patched row
        rep = verify_p0_result(self.arc, bytes(fake), plan)
        self.assertFalse(rep.ok)
        self.assertTrue(any("header_toc_dense_identical" in p or "diff_scope" in p for p in rep.problems))

    def test_resource_row_unsupported_codec_and_bad_archive_len(self):
        res = self.arc.get_entry("data/levels/test.res")
        entries = list(self.arc.entries)
        entries[res.index] = dataclasses.replace(res, codec=7)
        arc = archive_with_entries(self.arc, entries)
        with self.assertRaises(RefusalError) as cm:
            plan_same_size_patch(arc, res.name, incompressible(384, b"x"))
        self.assertEqual(cm.exception.code, "UNSUPPORTED_CODEC")


if __name__ == "__main__":
    unittest.main()
