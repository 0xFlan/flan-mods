import random
import struct
import unittest

from rs_archive.eboot.self2elf import (
    is_xo_eligible_word,
    load_eboot,
    parse_elf64,
    parse_self,
)
from rs_archive.errors import (
    RsArchiveError,
    SelfExtractRefused,
    SelfFormatError,
    SelfUnsupportedError,
)
from tests.helpers import SELF_MAGIC_PS4, build_elf, build_self

SEG = b"SEGMENT-DATA-1234"


class SelfParseTests(unittest.TestCase):
    def test_parse_plaintext_self_and_unwrap(self):
        data = build_self(SEG)
        img = parse_self(data)
        self.assertEqual(img.header.magic, 0xEEF51454)
        self.assertEqual(img.header.word8, 0x10000100)
        self.assertTrue(img.xo_eligible)
        self.assertTrue(is_xo_eligible_word(img.header.word8))
        self.assertEqual(img.elf_offset, 0x40)
        self.assertEqual(img.paid_offset, 0xC0)
        self.assertEqual(img.paid, 0x0123456789ABCDEF)
        self.assertEqual(len(img.entries), 1)
        self.assertFalse(img.entries[0].is_encrypted)
        self.assertFalse(img.entries[0].is_compressed)
        self.assertTrue(img.plaintext)
        out = img.to_elf()
        info = parse_elf64(out)
        self.assertEqual(info.e_phnum, 1)
        self.assertEqual(info.phdrs[0].p_vaddr, 0x400000)
        self.assertEqual(out[0x100 : 0x100 + len(SEG)], SEG)

    def test_xo_word_rule(self):
        self.assertTrue(is_xo_eligible_word(0x10000100))
        self.assertFalse(is_xo_eligible_word(0x20000100))
        self.assertTrue(is_xo_eligible_word(0x10000200))
        self.assertFalse(is_xo_eligible_word(0))
        self.assertFalse(is_xo_eligible_word(0x00000100))

    def test_load_eboot_self_and_elf(self):
        data = build_self(SEG)
        eb = load_eboot(data)
        self.assertEqual(eb.source_kind, "self")
        self.assertTrue(eb.plaintext)
        self.assertEqual(eb.paid, 0x0123456789ABCDEF)
        self.assertTrue(eb.xo_eligible)
        self.assertIsNotNone(eb.elf_bytes)
        self.assertEqual(eb.to_dict()["format"], "SELF")
        elf = build_elf()
        eb2 = load_eboot(elf)
        self.assertEqual(eb2.source_kind, "elf")
        self.assertTrue(eb2.plaintext)
        self.assertIsNone(eb2.paid)
        self.assertIsNone(eb2.xo_eligible)
        self.assertEqual(eb2.to_dict()["format"], "ELF")

    def test_encrypted_and_compressed_refused(self):
        for kwargs in ({"encrypted": True}, {"compressed": True}):
            data = build_self(SEG, **kwargs)
            img = parse_self(data)
            self.assertFalse(img.plaintext)
            with self.assertRaises(SelfExtractRefused):
                img.to_elf()
            eb = load_eboot(data)
            self.assertFalse(eb.plaintext)
            self.assertIsNone(eb.elf_bytes)
            self.assertIsNone(eb.elf_info)

    def test_ps4_self_refused(self):
        data = build_self(SEG, magic=SELF_MAGIC_PS4)
        with self.assertRaises(SelfUnsupportedError):
            parse_self(data)
        with self.assertRaises(SelfUnsupportedError):
            load_eboot(data)

    def test_missing_entry_refuses_unwrap(self):
        data = bytearray(build_self(SEG))
        struct.pack_into("<Q", data, 0x20, 0)  # clear has_blocks / segment_index
        img = parse_self(bytes(data))
        self.assertTrue(img.plaintext)
        with self.assertRaises(SelfExtractRefused):
            img.to_elf()
        eb = load_eboot(bytes(data))
        self.assertFalse(eb.plaintext)
        self.assertIsNone(eb.elf_bytes)

    def test_bad_inputs_clean_errors(self):
        good = build_self(SEG)
        bads = [b"", b"\x00" * 10, b"X" * 32, b"not a self at all" * 4]
        for b in bads:
            with self.assertRaises(SelfFormatError):
                load_eboot(b)
        for cut in (0, 16, 31, 32, 40, 63):
            with self.assertRaises(SelfFormatError):
                parse_self(good[:cut])

    def test_mutated_headers_clean_errors(self):
        def mutated(off, fmt, value):
            d = bytearray(build_self(SEG))
            struct.pack_into(fmt, d, off, value)
            return bytes(d)

        cases = [
            mutated(16, "<Q", 1 << 40),      # file_size past EOF
            mutated(24, "<H", 1000),          # num_entries over cap
            mutated(16, "<Q", 40),            # file_size too small
            mutated(0x40, "<4s", b"NOPE"),    # embedded ELF magic
            mutated(0x40 + 56, "<H", 600),    # embedded phnum over cap
            mutated(0x40 + 32, "<Q", 1 << 30),  # e_phoff out of bounds
            mutated(0x20 + 8, "<Q", 1 << 40),   # entry offset out of bounds
        ]
        for d in cases:
            with self.assertRaises(RsArchiveError):
                parse_self(d)

    def test_fuzz_self_and_load_clean(self):
        rng = random.Random(0x5E1F)
        base = build_self(SEG * 4)
        for i in range(150):
            d = bytearray(base)
            if i % 3 == 0:
                d = d[: rng.randrange(0, len(d))]
            else:
                for _ in range(rng.randint(1, 4)):
                    pos = rng.randrange(0, min(len(d), 0x140))
                    d[pos] ^= 1 << rng.randrange(0, 8)
            try:
                parse_self(bytes(d))
            except RsArchiveError:
                pass
            try:
                load_eboot(bytes(d))
            except RsArchiveError:
                pass


if __name__ == "__main__":
    unittest.main()
