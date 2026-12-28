"""Deterministic mutation fuzz loops: parsers must refuse cleanly, never traceback."""

import random
import struct
import unittest

from rs_archive.errors import FormatError, RsArchiveError
from rs_archive.rpf9.archive import open_fixture
from rs_archive.rpf9.header import build_header, parse_header
from rs_archive.rpf9.toc import decode_content
from rs_archive.testing import make_fixture_archive


class FuzzTests(unittest.TestCase):
    def test_header_fuzz_100(self):
        rng = random.Random(0xF00D)
        base_header = build_header(s0=0x500, s1=0x400, archive_id=1, entry_count=5, column_count=7)
        buf = bytearray(base_header) + bytearray(0x1000)
        parsed = 0
        for _ in range(120):
            d = bytearray(buf)
            for _ in range(rng.randint(1, 4)):
                pos = rng.randrange(0, 0x40)
                d[pos] ^= 1 << rng.randrange(0, 8)
            try:
                parse_header(bytes(d))
                parsed += 1
            except FormatError:
                pass
        self.assertLessEqual(parsed, 120)

    def test_content_fuzz_200(self):
        rng = random.Random(0xC0FFEE)
        arc = open_fixture(make_fixture_archive())
        base = arc.content_plain
        parsed = 0
        for i in range(220):
            d = bytearray(base)
            if i % 5 == 0:
                d = d[: rng.randrange(0, len(d))]
            else:
                for _ in range(rng.randint(1, 5)):
                    pos = rng.randrange(0, len(d))
                    d[pos] ^= 1 << rng.randrange(0, 8)
            try:
                decode_content(bytes(d), expected_count=5)
                parsed += 1
            except FormatError:
                pass
        # Pure random blobs with the right magic.
        for _ in range(60):
            n = rng.randrange(0, 400)
            blob = b"RSCOLS1\x00" + bytes(rng.randrange(0, 256) for _ in range(n))
            try:
                decode_content(blob, expected_count=5)
            except FormatError:
                pass
        self.assertLessEqual(parsed, 220)

    def test_fixture_open_fuzz_200(self):
        rng = random.Random(0x5A17)
        base = make_fixture_archive()
        s0 = struct.unpack_from("<I", base, 0x04)[0]
        opened = 0
        for i in range(220):
            d = bytearray(base)
            if i % 4 == 0:
                d = d[: rng.randrange(0, len(d))]
            elif i % 4 == 1:
                # mutate inside header/root/content/Dense
                for _ in range(rng.randint(1, 3)):
                    pos = rng.randrange(0, s0)
                    d[pos] ^= 1 << rng.randrange(0, 8)
            else:
                # mutate header or body bytes (body may still open)
                for _ in range(rng.randint(1, 3)):
                    pos = rng.randrange(0, len(d))
                    d[pos] ^= 1 << rng.randrange(0, 8)
            try:
                open_fixture(bytes(d))
                opened += 1
            except RsArchiveError:
                pass
        self.assertLessEqual(opened, 220)


if __name__ == "__main__":
    unittest.main()
