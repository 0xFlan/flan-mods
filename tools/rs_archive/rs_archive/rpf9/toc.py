"""Fixture root node, content-node column store, Dense table and Entry model.

The fixture column-store format is a bounded, self-describing test format
that mirrors the real component table (File, Res, Name, Joaat, Sig, Dense,
Enc). The real PS5 root/content node parser and sparse/dense index rows are
NOT implemented yet; the real layout is described in report 04 §2.1 and must
be verified on the user's own 01.003.001 archive after gate I0.

Unknown column kinds, duplicate columns, wrong strides, wrong counts,
overlapping or out-of-bounds data all cause a clean FormatError.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Iterable, Optional, Sequence

from ..errors import FormatError

ROOT_OFFSET = 0x40
ROOT_SIZE = 0x100
ROOT_MAGIC = b"RSROOT1\x00"
ROOT_VERSION = 1
CONTENT_MAGIC = b"RSCOLS1\x00"
CONTENT_HEADER_SIZE = 16
COLUMN_DESC_SIZE = 16
MAX_ENTRY_COUNT = 65535
MAX_CONTENT_BYTES = 16 * 1024 * 1024
MAX_NAME_BYTES = 64
MAX_DENSE_BYTES = 8 * MAX_ENTRY_COUNT
MAX_ENC_RECORD = 64

# Column kinds (report 04 component names).
COL_FILE = 1
COL_RES = 2
COL_NAME = 3
COL_JOAAT = 4
COL_SIG = 5
COL_DENSE = 6
COL_ENC = 7
COLUMN_NAMES = {
    COL_FILE: "File",
    COL_RES: "Res",
    COL_NAME: "Name",
    COL_JOAAT: "Joaat",
    COL_SIG: "Sig",
    COL_DENSE: "Dense",
    COL_ENC: "Enc",
}
COLUMN_STRIDES = {
    COL_FILE: 24,   # <QIIII offset, stored, decoded, codec, flags
    COL_RES: 32,    # <IIQIIII virt, phys, offset, stored, decoded, type, codec
    COL_NAME: 64,   # NUL-padded UTF-8 path
    COL_JOAAT: 4,   # <I
    COL_SIG: 4,     # <I
    COL_DENSE: 8,   # <Q content hash
    COL_ENC: 64,    # per-entry cipher record; non-zero => encrypted row
}
CODEC_STORED = 0
CODEC_RAW_DEFLATE = 1
KNOWN_CODECS = (CODEC_STORED, CODEC_RAW_DEFLATE)

_FILE_STRUCT = struct.Struct("<QIIII")
_RES_STRUCT = struct.Struct("<IIQIIII")
assert _FILE_STRUCT.size == COLUMN_STRIDES[COL_FILE]
assert _RES_STRUCT.size == COLUMN_STRIDES[COL_RES]

# Root node fixed layout (0x100 bytes): magic(8), version u32, content_offset
# u32, content_len u32, reserved u32, content_key_id u64, content_key 32,
# content_iv 16, fixture signature 32, zero padding to 0x100.
_ROOT_STRUCT = struct.Struct("<8sIIIIQ32s16s32s144s")
assert _ROOT_STRUCT.size == ROOT_SIZE

_MAX_CONTENT_LEN = MAX_CONTENT_BYTES


def fnv1a64(data: bytes) -> int:
    h = 0xCBF29CE484222325
    for b in data:
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def joaat32(text: str) -> int:
    """Standard Jenkins one-at-a-time hash over lowercase ASCII."""
    h = 0
    for ch in text.lower().encode("utf-8", "ignore"):
        h = (h + ch) & 0xFFFFFFFF
        h = (h + (h << 10)) & 0xFFFFFFFF
        h ^= h >> 6
    h = (h + (h << 3)) & 0xFFFFFFFF
    h ^= h >> 11
    h = (h + (h << 15)) & 0xFFFFFFFF
    return h


def name_hash64(name: str) -> int:
    """Fixture stand-in for the 64-bit name hash (real hash unverified)."""
    return fnv1a64(name.encode("utf-8"))


@dataclass
class Entry:
    index: int
    name: str
    joaat: int
    kind: str                      # "file" | "resource"
    data_offset: int
    stored_size: int
    decoded_size: int
    codec: int = CODEC_STORED
    flags: int = 0
    virt_size: int = 0
    phys_size: int = 0
    resource_type: int = 0
    sig: int = 0
    content_hash: int = 0
    enc_bytes: bytes = b""         # empty or exactly 64 bytes

    @property
    def name_hash64(self) -> int:
        return name_hash64(self.name)

    @property
    def cipher_id(self) -> int:
        if not self.enc_bytes:
            return 0
        return 1 if any(self.enc_bytes) else 0

    @property
    def encrypted(self) -> bool:
        return self.cipher_id != 0

    @property
    def sort_key(self) -> tuple:
        if self.joaat == 0:
            return (0, self.name_hash64, self.name_hash64)
        return (1, self.joaat, self.name_hash64)

    def to_dict(self, *, include_enc: bool = False) -> dict:
        out = {
            "index": self.index,
            "name": self.name,
            "joaat": f"0x{self.joaat:08x}",
            "kind": self.kind,
            "data_offset": self.data_offset,
            "stored_size": self.stored_size,
            "decoded_size": self.decoded_size,
            "codec": self.codec,
            "flags": self.flags,
            "encrypted": self.encrypted,
            "cipher_id": self.cipher_id,
        }
        if self.kind == "resource":
            out.update({
                "virt_size": self.virt_size,
                "phys_size": self.phys_size,
                "resource_type": f"0x{self.resource_type:08x}",
            })
        out["sig"] = self.sig
        out["content_hash"] = f"0x{self.content_hash:016x}"
        if include_enc and self.enc_bytes:
            out["enc_bytes_len"] = len(self.enc_bytes)
        return out


@dataclass(frozen=True)
class RootNode:
    version: int
    content_offset: int
    content_len: int
    content_key_id: int
    content_key: bytes
    content_iv: bytes
    fixture_sig: bytes
    raw: bytes = field(default=b"", repr=False)


def parse_root(plain: bytes) -> RootNode:
    if len(plain) != ROOT_SIZE:
        raise FormatError(f"fixture root node must be {ROOT_SIZE:#x} bytes, got {len(plain):#x}")
    (magic, version, content_offset, content_len, reserved, key_id,
     content_key, content_iv, sig, padding) = _ROOT_STRUCT.unpack_from(plain, 0)
    if magic != ROOT_MAGIC:
        raise FormatError("bad fixture root magic")
    if version != ROOT_VERSION:
        raise FormatError(f"unsupported fixture root version {version}")
    if reserved != 0:
        raise FormatError("fixture root reserved field is non-zero")
    if any(padding):
        raise FormatError("fixture root padding is non-zero")
    if content_offset < ROOT_OFFSET + ROOT_SIZE or content_offset % 16 != 0:
        raise FormatError("fixture content_offset is misaligned or overlaps the root")
    if content_len == 0 or content_len > _MAX_CONTENT_LEN:
        raise FormatError("fixture content_len is out of range")
    if len(content_key) != 32 or len(content_iv) != 16:
        raise FormatError("fixture content key/IV length is invalid")
    return RootNode(
        version, content_offset, content_len, key_id, content_key, content_iv, sig, bytes(plain)
    )


def encode_root(
    *,
    content_offset: int,
    content_len: int,
    content_key_id: int,
    content_key: bytes,
    content_iv: bytes,
    fixture_sig: bytes,
) -> bytes:
    if len(content_key) != 32 or len(content_iv) != 16:
        raise ValueError("bad content key/IV length")
    if len(fixture_sig) != 32:
        raise ValueError("fixture signature must be 32 bytes")
    return _ROOT_STRUCT.pack(
        ROOT_MAGIC,
        ROOT_VERSION,
        content_offset,
        content_len,
        0,
        content_key_id,
        content_key,
        content_iv,
        fixture_sig,
        b"\x00" * 144,
    )


def _encode_name(name: str) -> bytes:
    raw = name.encode("utf-8")
    if not raw or len(raw) >= MAX_NAME_BYTES:
        raise FormatError(f"entry name length {len(raw)} is out of range (1..{MAX_NAME_BYTES - 1})")
    if b"\x00" in raw:
        raise FormatError("entry name contains NUL")
    return raw + b"\x00" * (MAX_NAME_BYTES - len(raw))


def _decode_name(buf: bytes) -> str:
    nul = buf.find(b"\x00")
    if nul <= 0:
        raise FormatError("empty or unterminated entry name")
    if any(buf[nul:]):
        raise FormatError("non-zero bytes after entry name terminator")
    try:
        return buf[:nul].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FormatError("entry name is not valid UTF-8") from exc


def encode_content(entries: Sequence[Entry]) -> bytes:
    """Encode entries into the fixture column store (columns 1..7)."""
    if len(entries) > MAX_ENTRY_COUNT:
        raise FormatError("too many entries")
    count = len(entries)
    has_file = any(e.kind == "file" for e in entries)
    has_res = any(e.kind == "resource" for e in entries)
    has_enc = any(bool(e.enc_bytes) for e in entries)
    kinds = [COL_NAME]
    if has_file:
        kinds.append(COL_FILE)
    if has_res:
        kinds.append(COL_RES)
    kinds += [COL_JOAAT, COL_SIG, COL_DENSE]
    if has_enc:
        kinds.append(COL_ENC)

    col_data: dict[int, bytearray] = {}
    for kind in kinds:
        stride = COLUMN_STRIDES[kind]
        col_data[kind] = bytearray(stride * count)

    for i, e in enumerate(entries):
        if e.kind not in ("file", "resource"):
            raise FormatError(f"entry {e.name!r} has unknown kind {e.kind!r}")
        if e.stored_size <= 0 or e.data_offset <= 0:
            raise FormatError(f"entry {e.name!r} has zero offset/size")
        if e.codec not in KNOWN_CODECS:
            raise FormatError(f"entry {e.name!r} has unknown codec {e.codec}")
        if e.kind == "resource":
            if e.virt_size + e.phys_size != e.decoded_size:
                raise FormatError(
                    f"resource entry {e.name!r} decoded_size != virt_size + phys_size"
                )
        elif e.decoded_size <= 0:
            raise FormatError(f"file entry {e.name!r} has zero decoded_size")
        col_data[COL_NAME][i * 64 : (i + 1) * 64] = _encode_name(e.name)
        if has_file:
            if e.kind == "file":
                struct.pack_into(
                    "<QIIII", col_data[COL_FILE], i * 24,
                    e.data_offset, e.stored_size, e.decoded_size, e.codec, e.flags,
                )
        if has_res:
            if e.kind == "resource":
                struct.pack_into(
                    "<IIQIIII", col_data[COL_RES], i * 32,
                    e.virt_size, e.phys_size, e.data_offset, e.stored_size,
                    e.decoded_size, e.resource_type, e.codec,
                )
        struct.pack_into("<I", col_data[COL_JOAAT], i * 4, e.joaat & 0xFFFFFFFF)
        struct.pack_into("<I", col_data[COL_SIG], i * 4, e.sig & 0xFFFFFFFF)
        struct.pack_into("<Q", col_data[COL_DENSE], i * 8, e.content_hash & 0xFFFFFFFFFFFFFFFF)
        if has_enc:
            rec = e.enc_bytes if e.enc_bytes else b"\x00" * MAX_ENC_RECORD
            if len(rec) != MAX_ENC_RECORD:
                raise FormatError("Enc record must be 64 bytes")
            col_data[COL_ENC][i * 64 : (i + 1) * 64] = rec

    blob = bytearray(CONTENT_HEADER_SIZE + COLUMN_DESC_SIZE * len(kinds))
    blob[0:8] = CONTENT_MAGIC
    struct.pack_into("<IHH", blob, 8, count, len(kinds), 0)
    for desc_i, kind in enumerate(kinds):
        data = col_data[kind]
        # Keep column data 4-byte aligned.
        while len(blob) % 4:
            blob.append(0)
        offset = len(blob)
        struct.pack_into(
            "<IIII", blob, CONTENT_HEADER_SIZE + desc_i * COLUMN_DESC_SIZE,
            kind, COLUMN_STRIDES[kind], count, offset,
        )
        blob += data
    if len(blob) > _MAX_CONTENT_LEN:
        raise FormatError("content node exceeds size cap")
    return bytes(blob)


def decode_content(plain: bytes, *, expected_count: Optional[int] = None) -> list[Entry]:
    """Strict parser for the fixture column store. Refuses unknown columns."""
    if len(plain) < CONTENT_HEADER_SIZE:
        raise FormatError("content node shorter than header")
    if len(plain) > _MAX_CONTENT_LEN:
        raise FormatError("content node exceeds size cap")
    if plain[:8] != CONTENT_MAGIC:
        raise FormatError("bad content node magic")
    count, ncols, reserved = struct.unpack_from("<IHH", plain, 8)
    if reserved != 0:
        raise FormatError("content header reserved field is non-zero")
    if expected_count is not None and count != expected_count:
        raise FormatError(f"content entry_count {count} != header entry_count {expected_count}")
    ncols = int(ncols)
    if ncols == 0 or ncols > len(COLUMN_NAMES):
        raise FormatError(f"bad column count {ncols}")
    table_end = CONTENT_HEADER_SIZE + COLUMN_DESC_SIZE * ncols
    if table_end > len(plain):
        raise FormatError("column descriptor table out of bounds")

    cols: dict[int, bytes] = {}
    spans: list[tuple[int, int, int]] = []
    for i in range(ncols):
        kind, stride, col_count, data_offset = struct.unpack_from(
            "<IIII", plain, CONTENT_HEADER_SIZE + i * COLUMN_DESC_SIZE
        )
        if kind not in COLUMN_NAMES:
            raise FormatError(f"unknown column kind {kind}")
        if kind in cols:
            raise FormatError(f"duplicate column kind {kind} ({COLUMN_NAMES[kind]})")
        want_stride = COLUMN_STRIDES[kind]
        if stride != want_stride:
            raise FormatError(f"column {COLUMN_NAMES[kind]} stride {stride} != {want_stride}")
        if col_count != count:
            raise FormatError(f"column {COLUMN_NAMES[kind]} count {col_count} != {count}")
        size = stride * count
        if data_offset < table_end or data_offset % 4 != 0:
            raise FormatError(f"column {COLUMN_NAMES[kind]} data offset is out of range/misaligned")
        if data_offset + size > len(plain):
            raise FormatError(f"column {COLUMN_NAMES[kind]} data runs past the blob")
        for s, e2, other_kind in spans:
            if data_offset < e2 and s < data_offset + size:
                raise FormatError(
                    f"columns {COLUMN_NAMES[kind]} and {COLUMN_NAMES[other_kind]} overlap"
                )
        spans.append((data_offset, data_offset + size, kind))
        cols[kind] = plain[data_offset : data_offset + size]
    if COL_NAME not in cols:
        raise FormatError("Name column is missing")
    max_end = max((e for _, e, _ in spans), default=table_end)
    if any(plain[max_end:]):
        raise FormatError("unaccounted non-zero trailing bytes in content node")
    first_start = min(s for s, _, _ in spans)
    if any(plain[table_end:first_start]):
        raise FormatError("unaccounted non-zero bytes before the first column")

    entries: list[Entry] = []
    for i in range(count):
        name = _decode_name(cols[COL_NAME][i * 64 : (i + 1) * 64])
        file_present = False
        res_present = False
        f_vals = (0, 0, 0, 0, 0)
        r_vals = (0, 0, 0, 0, 0, 0, 0)
        if COL_FILE in cols:
            f_vals = struct.unpack_from("<QIIII", cols[COL_FILE], i * 24)
            file_present = any(f_vals)
        if COL_RES in cols:
            r_vals = struct.unpack_from("<IIQIIII", cols[COL_RES], i * 32)
            res_present = any(r_vals)
        if file_present == res_present:
            raise FormatError(f"entry {name!r} must be exactly one of File or Res")
        joaat = struct.unpack_from("<I", cols[COL_JOAAT], i * 4)[0] if COL_JOAAT in cols else 0
        sig = struct.unpack_from("<I", cols[COL_SIG], i * 4)[0] if COL_SIG in cols else 0
        content_hash = struct.unpack_from("<Q", cols[COL_DENSE], i * 8)[0] if COL_DENSE in cols else 0
        enc = cols[COL_ENC][i * 64 : (i + 1) * 64] if COL_ENC in cols else b""
        if file_present:
            data_offset, stored, decoded, codec, flags = f_vals
            entry = Entry(
                index=i, name=name, joaat=joaat, kind="file",
                data_offset=data_offset, stored_size=stored, decoded_size=decoded,
                codec=codec, flags=flags, sig=sig, content_hash=content_hash,
                enc_bytes=enc,
            )
        else:
            virt, phys, data_offset, stored, decoded, rtype, codec = r_vals
            entry = Entry(
                index=i, name=name, joaat=joaat, kind="resource",
                data_offset=data_offset, stored_size=stored, decoded_size=decoded,
                codec=codec, virt_size=virt, phys_size=phys, resource_type=rtype,
                sig=sig, content_hash=content_hash, enc_bytes=enc,
            )
        entries.append(entry)
    return entries


def encode_dense(hashes: Iterable[int]) -> bytes:
    """Fixture Dense plaintext: one 64-bit content hash per entry, in row order."""
    return b"".join(struct.pack("<Q", int(h) & 0xFFFFFFFFFFFFFFFF) for h in hashes)


def decode_dense(plain: bytes, expected_count: int) -> list[int]:
    if len(plain) != expected_count * 8:
        raise FormatError(
            f"fixture Dense table is {len(plain)} bytes, expected {expected_count * 8}"
        )
    return [struct.unpack_from("<Q", plain, i * 8)[0] for i in range(expected_count)]
