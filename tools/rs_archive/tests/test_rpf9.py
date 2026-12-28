import json
import struct
import unittest

from rs_archive.errors import (
    CipherUnsupported,
    FormatError,
    RefusalError,
    RsArchiveError,
    SignatureError,
)
from rs_archive.rpf9 import chunks, layout
from rs_archive.rpf9.archive import open_archive, open_fixture
from rs_archive.rpf9.cipher import FixtureCipher, UnsupportedTocCipher
from rs_archive.rpf9.header import (
    HEADER_SIZE,
    RpfHeader,
    build_header,
    emit_header,
    parse_header,
)
from rs_archive.rpf9.toc import (
    CODEC_RAW_DEFLATE,
    CODEC_STORED,
    Entry,
    decode_content,
    decode_dense,
    encode_content,
    encode_dense,
    joaat32,
    name_hash64,
)
from rs_archive.rpf9.verify import verify_archive
from rs_archive.testing import (
    FixtureEntry,
    default_fixture_entries,
    incompressible,
    make_fixture_archive,
)


def make_header(s0=0x600, s1=0x500, **kw):
    return build_header(
        s0=s0, s1=s1, archive_id=kw.pop("archive_id", 0x123456789ABCDEF0),
        entry_count=kw.pop("entry_count", 3), column_count=kw.pop("column_count", 7),
        **kw,
    )


class HeaderTests(unittest.TestCase):
    def test_parse_emit_roundtrip(self):
        raw = make_header()
        data = raw + b"\x00" * 0x1000
        h = parse_header(data)
        self.assertEqual(h.s0, 0x600)
        self.assertEqual(h.s1, 0x500)
        self.assertEqual(h.platform, "p")
        self.assertEqual(h.index_width, 2)
        self.assertEqual(h.toc_cipher, 7)
        self.assertEqual(h.root_hint, 0x110)
        self.assertEqual(h.raw, raw)
        self.assertEqual(emit_header(h), raw)
        self.assertEqual(parse_header(emit_header(h) + b"\x00" * 0x1000).to_dict(), h.to_dict())

    def test_bad_headers_refused(self):
        good = bytearray(make_header() + b"\x00" * 0x1000)
        with self.assertRaises(FormatError):
            parse_header(b"")
        with self.assertRaises(FormatError):
            parse_header(good[:0x3F])
        for off, fmt, val in [
            (0, "<4s", b"NOPE"),
            (0x2C, "<B", 3),
            (0x2C, "<B", 0),
            (0x04, "<I", 0x100),  # s0 < s1
            (0x08, "<I", 0x20),   # s1 below header
            (0x04, "<I", 0x100000),  # s0 past file end
            (0x20, "<H", 1000),   # column count cap
            (0x22, "<H", 1000),   # trailer count cap
        ]:
            d = bytearray(good)
            struct.pack_into(fmt, d, off, val)
            with self.assertRaises(FormatError, msg=f"offset {off:#x} value {val!r}"):
                parse_header(bytes(d))


class FixtureArchiveTests(unittest.TestCase):
    def test_fixture_parse_and_verify(self):
        raw = make_fixture_archive()
        arc = open_fixture(raw, name="fixture.rpf")
        self.assertEqual(arc.header.entry_count, 5)
        self.assertEqual(len(arc.entries), 5)
        self.assertEqual(arc.entries[0].name, "data/first.dat")
        self.assertEqual(arc.root.content_offset, 0x140)
        self.assertEqual(arc.header.raw, raw[:0x40])
        self.assertTrue(arc.signature_verified)
        self.assertEqual(arc.header.s0 - arc.header.s1, 5 * 8)
        rep = verify_archive(arc)
        self.assertTrue(rep.ok, rep.problems)
        names = {e.name for e in arc.entries}
        self.assertIn("data/text/hello.txt", names)
        self.assertEqual(
            arc.entry_payload(arc.get_entry("data/text/hello.txt")),
            b"Hello, retail world!\n",
        )
        res = arc.get_entry("data/levels/test.res")
        self.assertEqual(res.kind, "resource")
        self.assertEqual(res.virt_size + res.phys_size, res.decoded_size)
        self.assertEqual(len(arc.entry_payload(res)), 384)
        big = arc.get_entry("data/levels/vehicle.res")
        self.assertEqual(len(arc.entry_payload(big)), 8192)
        d = arc.to_dict()
        self.assertEqual(d["cipher"], FixtureCipher.name)
        json.dumps(d)

    def test_open_requires_explicit_fixture_cipher(self):
        raw = make_fixture_archive()
        with self.assertRaises(CipherUnsupported):
            open_archive(raw)
        with self.assertRaises(CipherUnsupported):
            open_archive(raw, cipher=UnsupportedTocCipher())

    def test_wrong_cipher_descriptor_refused(self):
        raw = bytearray(make_fixture_archive())
        raw[0x2E] = 9  # Xbox cipher descriptor; target is PS5 only
        with self.assertRaises(CipherUnsupported):
            open_fixture(bytes(raw))

    def test_signature_tamper_refused(self):
        raw = make_fixture_archive()
        for off in (0x40 + 5, 0x140 + 10, 0x10):
            d = bytearray(raw)
            d[off] ^= 0x01
            with self.assertRaises(RsArchiveError, msg=f"offset {off:#x}"):
                open_fixture(bytes(d))

    def test_body_lead_tamper_caught_by_verify(self):
        raw = bytearray(make_fixture_archive())
        arc = open_fixture(bytes(raw))
        hello = arc.get_entry("data/text/hello.txt")
        raw[hello.data_offset] = 1  # break the 16-zero lead
        bad = open_fixture(bytes(raw))  # open checks TOC/signature; verify checks bodies
        rep = verify_archive(bad)
        self.assertFalse(rep.ok)
        self.assertTrue(any("lead" in p or "body" in p for p in rep.problems))

    def test_truncated_fixture_refused(self):
        raw = make_fixture_archive()
        for cut in (0x30, 0x100, len(raw) - 25):
            with self.assertRaises(RsArchiveError):
                open_fixture(raw[:cut])


class TocTests(unittest.TestCase):
    def test_content_roundtrip(self):
        arc = open_fixture(make_fixture_archive())
        entries = decode_content(arc.content_plain, expected_count=5)
        self.assertEqual([e.name for e in entries], [e.name for e in arc.entries])
        blob = encode_content(entries)
        self.assertEqual(blob, arc.content_plain)
        self.assertEqual(decode_dense(arc.dense_plain, 5), [e.content_hash for e in arc.entries])
        self.assertEqual(len(encode_dense([1, 2, 3])), 24)
        with self.assertRaises(FormatError):
            decode_dense(b"\x00" * 7, 1)

    def test_unknown_and_bad_columns_refused(self):
        arc = open_fixture(make_fixture_archive())
        base = bytearray(arc.content_plain)
        ncols = struct.unpack_from("<H", base, 12)[0]
        desc0 = 16
        cases = []
        d = bytearray(base); struct.pack_into("<I", d, desc0, 99); cases.append(("unknown", d))
        d = bytearray(base); struct.pack_into("<I", d, desc0 + 16, struct.unpack_from("<I", d, desc0)[0]); cases.append(("duplicate", d))
        d = bytearray(base); struct.pack_into("<I", d, desc0 + 4, 65); cases.append(("stride", d))
        d = bytearray(base); struct.pack_into("<I", d, desc0 + 8, 4); cases.append(("count", d))
        d = bytearray(base); struct.pack_into("<I", d, desc0 + 12, 0); cases.append(("offset_zero", d))
        d = bytearray(base); struct.pack_into("<I", d, desc0 + 12, len(base) + 4); cases.append(("offset_oob", d))
        # Make column 1 overlap column 0's data.
        d = bytearray(base)
        off0 = struct.unpack_from("<I", d, desc0 + 12)[0]
        struct.pack_into("<I", d, desc0 + 16 + 12, off0)
        cases.append(("overlap", d))
        d = bytearray(base); d.append(0x01); cases.append(("trailing", d))
        for name, blob in cases:
            with self.assertRaises(FormatError, msg=name):
                decode_content(bytes(blob), expected_count=5)
        self.assertGreaterEqual(ncols, 5)
        with self.assertRaises(FormatError):
            decode_content(arc.content_plain[:10], expected_count=5)
        with self.assertRaises(FormatError):
            decode_content(arc.content_plain, expected_count=4)


class ChunkTests(unittest.TestCase):
    def test_raw_deflate_roundtrip_and_errors(self):
        payload = b"hello raw deflate " * 100
        comp = chunks.raw_deflate(payload)
        self.assertEqual(chunks.raw_inflate(comp, len(payload)), payload)
        with self.assertRaises(FormatError):
            chunks.raw_inflate(comp, len(payload) + 1)
        with self.assertRaises(FormatError):
            chunks.raw_inflate(comp[:-3], len(payload))
        with self.assertRaises(FormatError):
            chunks.raw_inflate(comp + b"\x01", len(payload))
        self.assertEqual(chunks.raw_inflate(comp + b"\x00\x00", len(payload)), payload)

    def test_body_encode_decode_and_lead(self):
        payload = b"abc" * 20
        for codec in (CODEC_STORED, CODEC_RAW_DEFLATE):
            body = chunks.encode_body(payload, codec, len(payload))
            self.assertEqual(chunks.decode_body(body, codec, len(payload)), payload)
            bad = b"\x01" + body[1:]
            with self.assertRaises(FormatError):
                chunks.decode_body(bad, codec, len(payload))
        with self.assertRaises(FormatError):
            chunks.decode_body(chunks.encode_body(payload, CODEC_STORED, len(payload)), CODEC_STORED, 5)
        with self.assertRaises(FormatError):
            chunks.encode_body(payload, 9, len(payload))

    def test_build_row_body_ceiling(self):
        payload = b"A" * 384
        body = chunks.build_row_body(payload, CODEC_RAW_DEFLATE, 384, 48)
        self.assertEqual(len(body), 48)
        self.assertEqual(chunks.decode_body(body, CODEC_RAW_DEFLATE, 384), payload)
        with self.assertRaises(RefusalError) as cm:
            chunks.build_row_body(incompressible(384), CODEC_RAW_DEFLATE, 384, 48)
        self.assertEqual(cm.exception.code, "SIZE_CEILING")
        with self.assertRaises(RefusalError) as cm:
            chunks.build_row_body(payload, CODEC_STORED, 384, 384)
        self.assertEqual(cm.exception.code, "SIZE_CEILING")


class LayoutTests(unittest.TestCase):
    def test_alignment_and_block_rules(self):
        self.assertTrue(layout.alignment_ok(0x1000, 8210))
        self.assertTrue(layout.alignment_ok(0x1F00, 48))
        self.assertFalse(layout.alignment_ok(0x1FF0, 48))
        self.assertFalse(layout.alignment_ok(0x1500, 8210))
        self.assertTrue(layout.resource_block_ok(0x30000, 0x1000))
        self.assertTrue(layout.resource_block_ok(0x3F000, 0x1000))
        self.assertFalse(layout.resource_block_ok(0x3F000, 0x2020))
        self.assertTrue(layout.resource_block_ok(0x40000, 0x50000))
        self.assertFalse(layout.resource_block_ok(0x41000, 0x50000))
        self.assertEqual(layout.preserved_alignment(0x123400), 0x400)
        self.assertEqual(layout.preserved_alignment(0x80000), 0x40000)
        self.assertEqual(layout.preserved_alignment(0), 0)

    def test_order_and_duplicate_names(self):
        def ent(name, joaat):
            return Entry(index=0, name=name, joaat=joaat, kind="file", data_offset=0x1000,
                         stored_size=32, decoded_size=16, codec=CODEC_STORED)

        a = ent("data/a", 10)
        b = ent("data/b", 20)
        layout.check_order([a, b])
        with self.assertRaises(FormatError):
            layout.check_order([b, a])
        with self.assertRaises(FormatError):
            layout.check_order([a, ent("data/a", 30)])

    def test_fixture_with_bad_layout_fails_verify(self):
        spec = [
            FixtureEntry(
                "data/levels/big.res", incompressible(0x2000, b"big"),
                kind="resource", codec=CODEC_RAW_DEFLATE,
                virt_size=0x1000, phys_size=0x1000, explicit_offset=0x3F000,
            )
        ]
        arc = open_fixture(make_fixture_archive(spec))
        rep = verify_archive(arc)
        self.assertFalse(rep.ok)
        self.assertTrue(any("256" in p or "block256k" in p for p in rep.problems), rep.problems)


if __name__ == "__main__":
    unittest.main()
