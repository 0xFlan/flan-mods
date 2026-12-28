#!/usr/bin/env python3.11
"""Structural check for a plaintext ORGTAVIK key snapshot (host only).

Never prints key, table or IV bytes. Reports only section presence, counts,
offsets, digests and structural errors. Exits 1 on any malformed field.
"""

from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path

BLOB_LEN = 0x10F4
INPUT_LEN = 0x1000
ROUND_LEN = 0x4000
INDEX_MAGIC = bytes.fromhex("8e9b3b4e")
CONTENT_MAGIC = bytes.fromhex("5dce1827")
STRING_MAGIC = bytes.fromhex("504f865e")
STRING_ID = 0x1000000E02000000


def fail(message: str) -> None:
    print(f"snapshot_check: FAIL: {message}", file=sys.stderr)
    raise SystemExit(1)


def take(data: bytes, at: int, n: int, what: str) -> tuple[bytes, int]:
    if at + n > len(data):
        fail(f"{what} ends at {at + n}, file is {len(data)} bytes")
    return data[at : at + n], at + n


def bijection(chunk: bytes) -> bool:
    return len(chunk) == 256 and len(set(chunk)) == 256


def read_tables(data: bytes, at: int, section: str) -> int:
    raw, at = take(data, at, 4, f"{section} input length")
    (n_in,) = struct.unpack("<I", raw)
    if n_in != INPUT_LEN:
        fail(f"{section} input tables length {n_in:#x}, expected {INPUT_LEN:#x}")
    tables, at = take(data, at, INPUT_LEN, f"{section} input tables")
    for i in range(16):
        if not bijection(tables[i * 256 : (i + 1) * 256]):
            fail(f"{section} input table {i} is not a bijection")
    raw, at = take(data, at, 4, f"{section} round length")
    (n_round,) = struct.unpack("<I", raw)
    if n_round != ROUND_LEN:
        fail(f"{section} round tables length {n_round:#x}, expected {ROUND_LEN:#x}")
    _, at = take(data, at, ROUND_LEN, f"{section} round tables")
    return at


def read_blobs(data: bytes, at: int, section: str, magic: bytes | None) -> tuple[int, int]:
    raw, at = take(data, at, 4, f"{section} blob count")
    (count,) = struct.unpack("<I", raw)
    if count > 512:
        fail(f"{section} blob count {count} exceeds cap")
    for i in range(count):
        raw, at = take(data, at, 8, f"{section} blob {i} id")
        (key_id,) = struct.unpack("<Q", raw)
        raw, at = take(data, at, 4, f"{section} blob {i} length")
        (length,) = struct.unpack("<I", raw)
        if length != BLOB_LEN:
            fail(f"{section} blob {i} length {length:#x}, expected {BLOB_LEN:#x}")
        blob, at = take(data, at, BLOB_LEN, f"{section} blob {i}")
        if magic is not None and blob[:4] != magic:
            fail(f"{section} blob {i} marker {blob[:4].hex()} != {magic.hex()}")
        for j in range(16):
            if not bijection(blob[244 + j * 256 : 244 + (j + 1) * 256]):
                fail(f"{section} blob {i} output table {j} is not a bijection")
        if section == "string" and key_id != STRING_ID:
            fail(f"string key id {key_id:#018x} != {STRING_ID:#018x}")
    return count, at


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("snapshot", type=Path)
    ap.add_argument("--exe-sha256", help="expected eboot.bin SHA-256 (hex)")
    ap.add_argument("--boot-id", type=lambda s: int(s, 0), help="expected bootstrap registry id")
    args = ap.parse_args()

    data = args.snapshot.read_bytes()
    at = 0
    magic, at = take(data, at, 8, "magic")
    if magic != b"ORGTAVIK":
        fail(f"magic {magic!r} is not ORGTAVIK")
    raw, at = take(data, at, 8, "header")
    version, mode = struct.unpack("<II", raw)
    if (version, mode) != (1, 0x4342):
        fail(f"header version/mode {version}/{mode:#x}, expected 1/0x4342")
    exe_sha, at = take(data, at, 32, "exe sha256")
    hex_sha = exe_sha.hex()
    if args.exe_sha256 and args.exe_sha256.lower() != hex_sha:
        fail(f"recorded exe sha256 {hex_sha} != expected {args.exe_sha256.lower()}")
    _, at = take(data, at, 16, "bootstrap IV")

    at = read_tables(data, at, "index")
    index_count, at = read_blobs(data, at, "index", INDEX_MAGIC)

    raw, at = take(data, at, 4, "content mode")
    (tag,) = struct.unpack("<I", raw)
    if tag != 0x5243:
        fail(f"content section tag {tag:#x}, expected 0x5243")
    at = read_tables(data, at, "content")
    content_count, at = read_blobs(data, at, "content", CONTENT_MAGIC)

    raw, at = take(data, at, 4, "string mode")
    (tag,) = struct.unpack("<I", raw)
    if tag != 0x5453:
        fail(f"string section tag {tag:#x}, expected 0x5453")
    at = read_tables(data, at, "string")
    _, at = take(data, at, 16, "string IV")
    raw, at = take(data, at, 4, "string blob length")
    (length,) = struct.unpack("<I", raw)
    if length != BLOB_LEN:
        fail(f"string blob length {length:#x}, expected {BLOB_LEN:#x}")
    blob, at = take(data, at, BLOB_LEN, "string blob")
    if blob[:4] != STRING_MAGIC:
        fail(f"string blob marker {blob[:4].hex()} != {STRING_MAGIC.hex()}")
    for j in range(16):
        if not bijection(blob[244 + j * 256 : 244 + (j + 1) * 256]):
            fail(f"string blob output table {j} is not a bijection")

    raw, at = take(data, at, 4, "bootstrap mode")
    (tag,) = struct.unpack("<I", raw)
    if tag != 0x4942:
        fail(f"bootstrap section tag {tag:#x}, expected 0x4942")
    raw, at = take(data, at, 8, "bootstrap id")
    (boot_id,) = struct.unpack("<Q", raw)
    if args.boot_id is not None and boot_id != args.boot_id:
        fail(f"bootstrap id {boot_id:#018x} != expected {args.boot_id:#018x}")
    if at != len(data):
        fail(f"{len(data) - at} trailing bytes after bootstrap section")

    print(
        f"snapshot_check: PASS bytes={len(data)} index_keys={index_count} "
        f"content_keys={content_count} string_keys=1 boot_id=0x{boot_id:016x} "
        f"exe_sha256={hex_sha} snapshot_sha256={hashlib.sha256(data).hexdigest()} "
        f"sections=BC,CR,ST,BI"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
