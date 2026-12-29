#!/usr/bin/env python3
"""Generate rs-pcmod/1 fixture packages for the C++ runtime tests.

Usage: python3 gen_fixture_pkg.py OUT_DIR

The packages are built from synthetic PE images (no real binaries) and are
written to OUT_DIR. They are test inputs only; nothing is executed.
"""

from __future__ import annotations

import copy
import hashlib
import json
import struct
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL_DIR = ROOT / "tools" / "pcmod"
for entry in (str(TOOL_DIR), str(TOOL_DIR / "tests")):
    if entry not in sys.path:
        sys.path.insert(0, entry)

from pe_builder import (  # noqa: E402
    SECTION_CODE,
    SECTION_DATA,
    SECTION_RDATA,
    build_pe,
)
from pcmod.container import canonical_json  # noqa: E402
from pcmod.convert import convert_mod  # noqa: E402

MAGIC = b"RSPCMOD1"
HEADER = struct.Struct("<8sIIQQQII32s")
EMPTY_SHA = "0" * 64


def _align16(value: int) -> int:
    return (value + 15) & ~15


def _sha_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _finish_package(
    out_path: Path,
    manifest: dict,
    image_blobs: list[tuple[int, bytes]],
    override_deltas: dict[tuple[str, int], int] | None = None,
) -> None:
    """Serialize manifest + blobs into a package, optionally with bad offsets.

    ``override_deltas`` maps ("image", index) to a delta added to the offset
    stored in the manifest (the blob is still physically at the real offset).
    This builds negative-test packages.
    """

    override_deltas = override_deltas or {}
    manifest = copy.deepcopy(manifest)
    layout: list[tuple[str, int, bytes]] = [
        ("image", index, data) for index, data in image_blobs
    ]

    mbytes = b""
    final_positions: list[int] = []
    for _ in range(24):
        mbytes = canonical_json(manifest)
        cursor = 80 + len(mbytes)
        positions = []
        for kind, index, data in layout:
            off = _align16(cursor)
            positions.append(off)
            cursor = off + len(data)
            blob_offset = off + override_deltas.get((kind, index), 0)
            if kind == "image":
                blob = manifest["images"][index]["blob"]
                blob["offset"] = blob_offset
                blob["size"] = len(data)
                blob["sha256"] = _sha_hex(data)
            else:
                entry = manifest["files"][index]
                entry["offset"] = blob_offset
                entry["size"] = len(data)
                entry["sha256"] = _sha_hex(data)
        new_bytes = canonical_json(manifest)
        if len(new_bytes) == len(mbytes):
            final_positions = positions
            mbytes = new_bytes
            break
    else:
        raise RuntimeError("manifest layout did not converge")
    if final_positions:
        total = final_positions[-1] + len(layout[-1][2])
    else:
        total = 80 + len(mbytes)
    total = max(total, 80 + len(mbytes))
    out = bytearray(total)
    header = HEADER.pack(
        MAGIC,
        1,
        80,
        total,
        80,
        len(mbytes),
        zlib.crc32(mbytes) & 0xFFFFFFFF,
        0,
        hashlib.sha256(mbytes).digest(),
    )
    out[0:80] = header
    out[80 : 80 + len(mbytes)] = mbytes
    for (kind, index, data), off in zip(layout, final_positions):
        assert kind == "image" and index == 0
        out[off : off + len(data)] = data
    out_path.write_bytes(bytes(out))


def _write_raw_package(out_path: Path, manifest: bytes, blobs: list[bytes]) -> None:
    """Serialize already-encoded manifest bytes plus blobs in canonical layout."""

    cursor = 80 + len(manifest)
    positions: list[int] = []
    for data in blobs:
        off = _align16(cursor)
        positions.append(off)
        cursor = off + len(data)
    total = cursor
    out = bytearray(total)
    header = HEADER.pack(
        MAGIC,
        1,
        80,
        total,
        80,
        len(manifest),
        zlib.crc32(manifest) & 0xFFFFFFFF,
        0,
        hashlib.sha256(manifest).digest(),
    )
    out[0:80] = header
    out[80 : 80 + len(manifest)] = manifest
    for data, off in zip(blobs, positions):
        out[off : off + len(data)] = data
    out_path.write_bytes(bytes(out))


def _write_dict_package(
    out_path: Path,
    manifest: dict,
    blobs: list[bytes],
    postprocess=None,
) -> None:
    """Fill image blob fields (offset/size/sha256) and write the package.

    ``postprocess`` may rewrite the encoded JSON bytes (for example to inject
    a JSON -0 token). It must keep the encoded length stable once offsets stop
    changing.
    """

    manifest = copy.deepcopy(manifest)
    if len(manifest["images"]) != len(blobs) or manifest.get("files"):
        raise RuntimeError("unsupported fixture layout")
    post = postprocess or (lambda b: b)
    mbytes = b""
    for _ in range(24):
        mbytes = post(canonical_json(manifest))
        cursor = 80 + len(mbytes)
        positions: list[int] = []
        for data in blobs:
            off = _align16(cursor)
            positions.append(off)
            cursor = off + len(data)
        for image, data, off in zip(manifest["images"], blobs, positions):
            image["blob"] = {
                "offset": off,
                "size": len(data),
                "sha256": _sha_hex(data),
            }
        new_bytes = post(canonical_json(manifest))
        if len(new_bytes) == len(mbytes):
            mbytes = new_bytes
            break
    else:
        raise RuntimeError("raw manifest layout did not converge")
    _write_raw_package(out_path, mbytes, blobs)


def _make_edge_fixtures(out_dir: Path) -> None:
    blob = b"\xC3" + bytes(0x2000 - 1)
    sections = [{"rva": 0, "vsize": 0x2000, "flags": 5}]

    # JSON -0 is accepted as 0 (top-level entry_rva -0, has_entry false).
    negzero = _craft_manifest("negzero", "NegZero", sections=sections, loadable=True)
    img = negzero["images"][0]
    img["entry_rva"] = 0
    img["flags"]["has_entry"] = False

    def inject_negzero(raw: bytes) -> bytes:
        needle = b'"entry_rva":0'
        if raw.count(needle) != 1:
            raise RuntimeError("unexpected manifest layout for negzero fixture")
        return raw.replace(needle, b'"entry_rva":-0')

    _write_dict_package(out_dir / "negzero.pcm", negzero, [blob], inject_negzero)

    # Nesting depth 7 exceeds the JSON container limit -> MANIFEST_SCHEMA.
    depth7 = b'{"a":[[[[[[0]]]]]]}'
    _write_raw_package(out_dir / "depth7.pcm", depth7, [])

    # Integer above UINT64_MAX -> MANIFEST_SCHEMA (not MANIFEST_JSON).
    biguint = _craft_manifest("biguint", "BigUint", sections=sections, loadable=True)
    biguint["images"][0]["entry_rva"] = 1 << 64
    _write_dict_package(out_dir / "biguint.pcm", biguint, [blob])


def _craft_manifest(mod_id: str, name: str, *, sections: list[dict], loadable: bool) -> dict:
    return {
        "format": "rs-pcmod/1",
        "generator": "rs-pcmod 0.1.0",
        "id": mod_id,
        "name": name,
        "images": [
            {
                "name": "craft.asi",
                "image_size": 0x2000,
                "preferred_base": 0x180000000,
                "entry_rva": 0x1000,
                "flags": {
                    "has_entry": True,
                    "has_tls": False,
                    "has_exceptions": False,
                    "loadable": loadable,
                },
                "blob": {"offset": 0, "size": 0, "sha256": EMPTY_SHA},
                "sections": sections,
                "relocs": [],
                "tls_callbacks": [],
                "imports": [],
                "exports": [],
            }
        ],
        "files": [],
    }


def _make_good(out_dir: Path) -> None:
    mod = out_dir / "work" / "good"
    (mod / "data").mkdir(parents=True, exist_ok=True)
    (mod / "VISE").mkdir(parents=True, exist_ok=True)
    pe = build_pe(
        imports=[("kernel32.dll", ["VirtualAlloc", "GetLastError"])],
        exports=[("TestExport", 0x1000)],
        relocs=[0x2800, 0x2808],
        tls_callbacks=[0x1000],
        dll=True,
    )
    (mod / "good.asi").write_bytes(pe)
    (mod / "data" / "a.bin").write_bytes(b"hello")
    (mod / "VISE" / "test.luau").write_bytes(b'print("hi")\n')
    result = convert_mod(mod, out_dir / "good.pcm", mod_id="good", mod_name="Good Mod")
    if result.exit_code != 0:
        raise RuntimeError(f"good fixture exit {result.exit_code}: {result.report}")


def _make_tail(out_dir: Path) -> None:
    """Image size is not a page multiple: the final page holds a sparse tail."""
    manifest = _craft_manifest(
        "tail",
        "Tail Image",
        sections=[
            {"rva": 0, "vsize": 0x1000, "flags": 5},  # R | X
            {"rva": 0x1000, "vsize": 0x1801, "flags": 3},  # R | W through 0x2801
        ],
        loadable=True,
    )
    img = manifest["images"][0]
    img["image_size"] = 0x2801
    img["entry_rva"] = 0x100
    blob = b"\xC3" + bytes(0x2801 - 1)
    _finish_package(out_dir / "tail.pcm", manifest, [(0, blob)])


def _make_gap(out_dir: Path) -> None:
    mod = out_dir / "work" / "gap"
    mod.mkdir(parents=True, exist_ok=True)
    pe = build_pe(imports=[("kernel32.dll", ["TotallyFakeApi"])], dll=True)
    (mod / "gap.asi").write_bytes(pe)
    result = convert_mod(mod, out_dir / "gap.pcm", mod_id="gap", mod_name="Gap Mod")
    if result.exit_code != 3:
        raise RuntimeError(f"gap fixture exit {result.exit_code}")


def _make_wx(out_dir: Path) -> None:
    mod = out_dir / "work" / "wx"
    mod.mkdir(parents=True, exist_ok=True)
    wx_chars = 0xE0000020  # WRITE | EXECUTE | READ | CNT_CODE
    pe = build_pe(
        sections=[
            {"name": ".text", "rva": 0x1000, "vsize": 0x1000, "data": b"\xC3", "chars": wx_chars},
            {"name": ".data", "rva": 0x2000, "vsize": 0x800, "data": b"", "chars": SECTION_DATA},
        ],
        dll=True,
    )
    (mod / "wx.asi").write_bytes(pe)
    result = convert_mod(mod, out_dir / "wx.pcm", mod_id="wx", mod_name="WX Mod")
    if result.exit_code != 3:
        raise RuntimeError(f"wx fixture exit {result.exit_code}: {result.report}")


def _make_empty(out_dir: Path) -> None:
    mod = out_dir / "work" / "empty"
    (mod / "data").mkdir(parents=True, exist_ok=True)
    (mod / "data" / "readme.txt").write_bytes(b"nothing here\n")
    result = convert_mod(mod, out_dir / "empty.pcm", mod_id="empty", mod_name="Empty Mod")
    if result.exit_code != 0:
        raise RuntimeError(f"empty fixture exit {result.exit_code}")


def _make_wxload(out_dir: Path) -> None:
    manifest = _craft_manifest(
        "wxload",
        "WX Load",
        sections=[
            {"rva": 0x1000, "vsize": 0x200, "flags": 5},  # R | X
            {"rva": 0x1100, "vsize": 0x200, "flags": 3},  # R | W on the same page
        ],
        loadable=True,
    )
    blob = b"\xC3" + bytes(0x2000 - 1)
    _finish_package(out_dir / "wxload.pcm", manifest, [(0, blob)])


def _make_bad_layout(out_dir: Path, *, name: str, delta: int) -> None:
    manifest = _craft_manifest(
        name,
        f"Bad Layout {name}",
        sections=[{"rva": 0, "vsize": 0x2000, "flags": 5}],
        loadable=True,
    )
    blob = b"\xC3" + bytes(0x2000 - 1)
    # delta=1 makes the stored offset unaligned; delta=16 keeps it aligned
    # but not at the expected canonical position.
    _finish_package(
        out_dir / f"{name}.pcm",
        manifest,
        [(0, blob)],
        override_deltas={("image", 0): delta},
    )


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: gen_fixture_pkg.py OUT_DIR", file=sys.stderr)
        return 2
    out_dir = Path(argv[1])
    out_dir.mkdir(parents=True, exist_ok=True)
    _make_good(out_dir)
    _make_tail(out_dir)
    _make_gap(out_dir)
    _make_wx(out_dir)
    _make_empty(out_dir)
    _make_wxload(out_dir)
    _make_bad_layout(out_dir, name="badalign", delta=1)
    _make_bad_layout(out_dir, name="badbounds", delta=16)
    _make_edge_fixtures(out_dir)
    print("fixtures written to", out_dir)
    for name in ("good", "tail", "gap", "wx", "empty", "wxload", "badalign", "badbounds",
                 "negzero", "depth7", "biguint"):
        path = out_dir / f"{name}.pcm"
        print(f"{name}: {path} ({path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
