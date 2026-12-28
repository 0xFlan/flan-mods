"""Synthetic TEST-ONLY fixture generator for rs-archive.

Nothing in this file is the real GTA VI / PS5 format proof. The fixture uses
the test-only FixtureCipher and a simplified column store so the reader,
planner, verifier and refusal paths can be tested with zero game data.
DO NOT use fixture output as a real archive.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import Optional, Sequence

from .errors import FormatError
from .rpf9 import chunks, layout
from .rpf9.cipher import FixtureCipher, _fixture_bytes
from .rpf9.header import PS5_TOC_CIPHER, build_header
from .rpf9.toc import (
    CODEC_RAW_DEFLATE,
    CODEC_STORED,
    COLUMN_NAMES,
    ROOT_OFFSET,
    ROOT_SIZE,
    Entry,
    encode_content,
    encode_dense,
    encode_root,
    joaat32,
    name_hash64,
)

FIXTURE_TAG = b"RS-FIXTURE-TEST-ONLY-NOT-A-REAL-ARCHIVE"
FIXTURE_CONTENT_KEY = _fixture_bytes(b"rs-fixture-content-key-v1", 32)
FIXTURE_CONTENT_IV = _fixture_bytes(b"rs-fixture-content-iv-v1", 16)
FIXTURE_CONTENT_KEY_ID = 0x10000006
FIXTURE_ARCHIVE_ID = 0x5253464958545552  # "RSFIXTUR" style marker


def incompressible(size: int, seed: bytes = b"fixture") -> bytes:
    """Deterministic high-entropy bytes for resource fixtures."""
    out = bytearray()
    counter = 0
    while len(out) < size:
        out += hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return bytes(out[:size])


@dataclass
class FixtureEntry:
    name: str
    payload: bytes
    kind: str = "file"             # "file" | "resource"
    codec: Optional[int] = None    # None -> stored for file, raw deflate for resource
    joaat: Optional[int] = None    # None -> joaat32(name); 0 -> no joaat
    sig: int = 1
    encrypted: bool = False
    resource_type: int = 0x0B
    virt_size: Optional[int] = None
    phys_size: Optional[int] = None
    align: int = 0x1000
    explicit_offset: Optional[int] = None


def default_fixture_entries() -> list[FixtureEntry]:
    return [
        FixtureEntry("data/first.dat", b"NOJOAAT-" + bytes(range(24)), joaat=0),
        FixtureEntry("data/text/hello.txt", b"Hello, retail world!\n"),
        FixtureEntry("data/script.meta", bytes((i * 7 + 3) & 0xFF for i in range(64))),
        FixtureEntry(
            "data/levels/test.res",
            incompressible(384, b"test-res"),
            kind="resource",
            codec=CODEC_RAW_DEFLATE,
            virt_size=256,
            phys_size=128,
        ),
        FixtureEntry(
            "data/levels/vehicle.res",
            incompressible(8192, b"vehicle-res"),
            kind="resource",
            codec=CODEC_RAW_DEFLATE,
            virt_size=4096,
            phys_size=4096,
        ),
    ]


def _content_hash(body: bytes) -> int:
    return int.from_bytes(hashlib.sha256(b"RSFIX-CONTENT\0" + body).digest()[:8], "little")


def make_fixture_archive(
    entries: Optional[Sequence[FixtureEntry]] = None,
    *,
    resource_archive: bool = True,
    body_start: Optional[int] = None,
    cipher: Optional[FixtureCipher] = None,
    content_key: bytes = FIXTURE_CONTENT_KEY,
    content_iv: bytes = FIXTURE_CONTENT_IV,
    align_rows: bool = True,
) -> bytes:
    """Build a synthetic fixture archive. Not a real game archive."""
    specs = list(entries) if entries is not None else default_fixture_entries()
    if not specs:
        raise ValueError("fixture needs at least one entry")
    if len(specs) > 65535:
        raise ValueError("too many fixture entries")
    cipher = cipher or FixtureCipher()

    def spec_sort_key(s: FixtureEntry):
        joaat = joaat32(s.name) if s.joaat is None else int(s.joaat)
        nh = name_hash64(s.name)
        if joaat == 0:
            return (0, nh, nh, s.name)
        return (1, joaat, nh, s.name)

    ordered = sorted(specs, key=spec_sort_key)
    if len({s.name for s in ordered}) != len(ordered):
        raise ValueError("duplicate fixture entry names")

    prepared = []
    for s in ordered:
        if s.kind not in ("file", "resource"):
            raise ValueError(f"bad kind {s.kind!r}")
        payload = bytes(s.payload)
        codec = s.codec
        if codec is None:
            codec = CODEC_STORED if s.kind == "file" else CODEC_RAW_DEFLATE
        if s.kind == "resource":
            if s.virt_size is None or s.phys_size is None:
                raise ValueError("resource fixture entry needs virt_size and phys_size")
            if s.virt_size + s.phys_size != len(payload):
                raise ValueError("resource fixture payload length must equal virt_size + phys_size")
        else:
            if s.virt_size is not None or s.phys_size is not None:
                raise ValueError("file fixture entry cannot have resource sizes")
        body = chunks.encode_body(payload, codec, len(payload))
        joaat = joaat32(s.name) if s.joaat is None else int(s.joaat)
        prepared.append((s, payload, codec, body, joaat))

    # Pass 1: offsets placeholder = 1 (fixed-size columns, so content length is stable).
    placeholders = []
    for i, (s, payload, codec, body, joaat) in enumerate(prepared):
        placeholders.append(
            Entry(
                index=i, name=s.name, joaat=joaat, kind=s.kind,
                data_offset=1, stored_size=len(body), decoded_size=len(payload),
                codec=codec, sig=s.sig,
                virt_size=(s.virt_size or 0), phys_size=(s.phys_size or 0),
                resource_type=(s.resource_type if s.kind == "resource" else 0),
                content_hash=_content_hash(body),
                enc_bytes=(b"\xAA" * 64 if s.encrypted else b""),
            )
        )
    content_len_probe = len(encode_content(placeholders))
    content_offset = ROOT_OFFSET + ROOT_SIZE
    s1 = content_offset + content_len_probe
    dense_len = 8 * len(placeholders)
    s0 = s1 + dense_len
    if body_start is None:
        cursor = layout.align_up(s0, 0x1000)
    else:
        cursor = int(body_start)
        if cursor < 0:
            raise ValueError("body_start must be non-negative")

    offsets: list[int] = []
    for (s, _payload, _codec, body, _joaat) in prepared:
        if s.explicit_offset is not None:
            off = int(s.explicit_offset)
        else:
            off = cursor
            if align_rows and s.align > 1:
                off = layout.align_up(off, s.align)
        if off < 0:
            raise ValueError("negative fixture offset")
        offsets.append(off)
        if s.explicit_offset is None:
            cursor = off + len(body)

    entries = []
    for i, (s, payload, codec, body, joaat) in enumerate(prepared):
        entries.append(
            Entry(
                index=i, name=s.name, joaat=joaat, kind=s.kind,
                data_offset=offsets[i], stored_size=len(body), decoded_size=len(payload),
                codec=codec, sig=s.sig,
                virt_size=(s.virt_size or 0), phys_size=(s.phys_size or 0),
                resource_type=(s.resource_type if s.kind == "resource" else 0),
                content_hash=_content_hash(body),
                enc_bytes=(b"\xAA" * 64 if s.encrypted else b""),
            )
        )

    content_plain = encode_content(entries)
    if len(content_plain) != content_len_probe:
        raise AssertionError("fixture content length changed between passes")
    content_ct = cipher.encrypt(content_plain, key=content_key, iv=content_iv, tag=b"content")
    if len(content_ct) != s1 - content_offset:
        raise AssertionError("fixture content ciphertext length mismatch")
    dense_plain = encode_dense(e.content_hash for e in entries)
    dense_ct = cipher.encrypt(dense_plain, key=content_key, iv=content_iv, tag=b"dense")
    if len(dense_ct) != dense_len:
        raise AssertionError("fixture dense ciphertext length mismatch")

    header_raw = build_header(
        s0=s0, s1=s1, archive_id=FIXTURE_ARCHIVE_ID, entry_count=len(entries),
        column_count=len(COLUMN_NAMES), section_b=0x100, trailing=0,
        archive_class=0x52534658, index_width=2, flags=0x0F,
        toc_cipher=PS5_TOC_CIPHER, platform="p",
    )
    sig = FixtureCipher.compute_signature(header_raw, content_ct, dense_ct)
    root_plain = encode_root(
        content_offset=content_offset,
        content_len=len(content_ct),
        content_key_id=FIXTURE_CONTENT_KEY_ID,
        content_key=content_key,
        content_iv=content_iv,
        fixture_sig=sig,
    )
    root_ct = cipher.encrypt(root_plain, key=cipher.root_key, iv=cipher.root_iv, tag=b"root")
    if len(root_ct) != ROOT_SIZE:
        raise AssertionError("fixture root ciphertext length mismatch")

    max_body_end = max((e.data_offset + e.stored_size for e in entries), default=s0)
    total = max(s0, max_body_end)
    out = bytearray(total)
    out[0:0x40] = header_raw
    out[ROOT_OFFSET : ROOT_OFFSET + ROOT_SIZE] = root_ct
    out[content_offset : content_offset + len(content_ct)] = content_ct
    out[s1:s0] = dense_ct
    bodies = [chunks.encode_body(p, c, len(p)) for (_s, p, c, _b, _j) in prepared]
    for e, body in zip(entries, bodies):
        out[e.data_offset : e.data_offset + e.stored_size] = body
    return bytes(out)


def fixture_facts() -> dict:
    """Non-secret summary for docs/tests: fixture-only markers."""
    return {
        "not_a_real_archive": True,
        "fixture_tag": FIXTURE_TAG.decode("ascii"),
        "cipher": "FixtureCipher (test-only XOR stream, NOT the PS5 white-box cipher)",
        "root_offset": ROOT_OFFSET,
        "root_size": ROOT_SIZE,
    }
