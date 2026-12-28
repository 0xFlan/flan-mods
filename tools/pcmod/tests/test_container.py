"""Tests for the rs-pcmod/1 container reader/writer (Wave 4).

Covers pcmod.container: header layout, canonical JSON manifest validation,
blob layout, BlobSource streaming, deterministic round trips, and rejection
of corrupted or schema-invalid packages.
"""

from __future__ import annotations

import copy
import hashlib
import struct
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE.parent
if str(TOOL) not in sys.path:
    sys.path.insert(0, str(TOOL))
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from pcmod import limits  # noqa: E402
from pcmod.container import (  # noqa: E402
    BlobSource,
    Package,
    canonical_json,
    read_package,
    write_package,
)
from pcmod.errors import PcmodError  # noqa: E402

HEADER = struct.Struct("<8sIIQQQII32s")
EMPTY_SHA = hashlib.sha256(b"").hexdigest()


def _align16(value: int) -> int:
    return (value + 15) & ~15


def _u32(value: int) -> bytes:
    return struct.pack("<I", value)


def _u64(value: int) -> bytes:
    return struct.pack("<Q", value)


def _image_meta(name: str = "a.asi", size: int = 32, **overrides) -> dict:
    meta = {
        "name": name,
        "image_size": size,
        "preferred_base": 0x180000000,
        "entry_rva": 0,
        "flags": {
            "has_entry": False,
            "has_tls": False,
            "has_exceptions": False,
            "loadable": True,
        },
        "sections": [{"rva": 0, "vsize": size, "flags": 1}],
        "relocs": [],
        "tls_callbacks": [],
        "imports": [],
        "exports": [],
    }
    meta.update(overrides)
    return meta


def _base_manifest() -> dict:
    image_bytes = b"\x11" * 32
    file_bytes = b"data"
    return {
        "format": "rs-pcmod/1",
        "id": "test.mod",
        "name": "Test Mod",
        "generator": "rs-pcmod 0.1.0",
        "images": [
            _image_meta(
                "a.asi",
                32,
                blob={
                    "offset": 0,
                    "size": 32,
                    "sha256": hashlib.sha256(image_bytes).hexdigest(),
                },
            )
        ],
        "files": [
            {
                "path": "data/a.bin",
                "role": "data",
                "offset": 0,
                "size": len(file_bytes),
                "sha256": hashlib.sha256(file_bytes).hexdigest(),
            }
        ],
    }


def _raw_pkg(manifest_bytes: bytes, tail: bytes = b"") -> bytes:
    header = HEADER.pack(
        b"RSPCMOD1",
        1,
        80,
        80 + len(manifest_bytes) + len(tail),
        80,
        len(manifest_bytes),
        zlib.crc32(manifest_bytes) & 0xFFFFFFFF,
        0,
        hashlib.sha256(manifest_bytes).digest(),
    )
    return header + manifest_bytes + tail


def _assemble(manifest: dict, blobs: list[bytes]) -> tuple[bytes, dict]:
    """Return a canonical package and its manifest for the given blobs."""
    m = copy.deepcopy(manifest)
    sizes = [len(b) for b in blobs]
    n_images = len(m["images"])
    n_files = len(m["files"])
    if n_images + n_files != len(blobs):
        raise ValueError("blob count does not match manifest entries")
    offsets = [0] * len(blobs)
    for _ in range(64):
        pos = 0
        for i in range(n_images):
            m["images"][i]["blob"]["offset"] = offsets[pos]
            pos += 1
        for i in range(n_files):
            m["files"][i]["offset"] = offsets[pos]
            pos += 1
        manifest_bytes = canonical_json(m)
        cursor = 80 + len(manifest_bytes)
        new_offsets = []
        for size in sizes:
            aligned = _align16(cursor)
            new_offsets.append(aligned)
            cursor = aligned + size
        if new_offsets == offsets:
            break
        offsets = new_offsets
    manifest_bytes = canonical_json(m)
    cursor = 80 + len(manifest_bytes)
    out = bytearray()
    for blob in blobs:
        aligned = _align16(cursor)
        out.extend(b"\x00" * (aligned - cursor))
        out.extend(blob)
        cursor = aligned + len(blob)
    return _raw_pkg(manifest_bytes, bytes(out)), m


def _layout_pkg(
    manifest: dict,
    placements: list[tuple[int, bytes]],
    *,
    tail_len: int | None = None,
    extra_tail: bytes = b"",
) -> bytes:
    """Build a package whose blobs are placed at explicit absolute offsets."""
    manifest_bytes = canonical_json(manifest)
    manifest_end = 80 + len(manifest_bytes)
    if tail_len is None:
        end = manifest_end
        for offset, blob in placements:
            end = max(end, offset + len(blob))
        tail_len = max(0, end - manifest_end)
    tail = bytearray(tail_len)
    for offset, blob in placements:
        rel = offset - manifest_end
        if rel >= 0 and rel + len(blob) <= tail_len:
            tail[rel : rel + len(blob)] = blob
    return _raw_pkg(manifest_bytes, bytes(tail) + extra_tail)


class ContainerTestBase(unittest.TestCase):
    def assert_code(self, code: str, fn, *args, **kwargs) -> PcmodError:
        with self.assertRaises(PcmodError) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code, str(caught.exception))
        return caught.exception

    def schema_error(self, code: str, manifest: dict) -> None:
        self.assert_code(code, read_package, _raw_pkg(canonical_json(manifest)))

    def json_error(self, code: str, manifest_bytes: bytes) -> None:
        self.assert_code(code, read_package, _raw_pkg(manifest_bytes))

    def make_package(self, tmpdir: str, **kwargs) -> tuple[Path, dict]:
        out = Path(tmpdir) / "mod.pcm"
        kwargs.setdefault("mod_id", "test.mod")
        kwargs.setdefault("name", "Test Mod")
        kwargs.setdefault("images", [(_image_meta("a.asi", 32), b"\x11" * 32)])
        kwargs.setdefault(
            "files",
            [({"path": "data/a.bin", "role": "data"}, BlobSource.from_bytes(b"data"))],
        )
        manifest = write_package(out, **kwargs)
        return out, manifest


class WriterReaderTests(ContainerTestBase):
    def test_roundtrip_deterministic_and_sorted(self) -> None:
        blob_a = bytes(range(32))
        blob_b = bytes(range(32, 64))
        with tempfile.TemporaryDirectory() as td:
            out1 = Path(td) / "one.pcm"
            out2 = Path(td) / "two.pcm"
            images = [
                (_image_meta("b.asi", len(blob_b)), blob_b),
                (_image_meta("a.dll", len(blob_a)), blob_a),
            ]
            files = [
                ({"path": "z.txt", "role": "data"}, BlobSource.from_bytes(b"zz")),
                ({"path": "a.bin", "role": "data"}, BlobSource.from_bytes(b"")),
                ({"path": "empty2.bin", "role": "script"}, BlobSource.from_bytes(b"")),
                ({"path": "dir/c.dat", "role": "vehicle_pack"}, BlobSource.from_bytes(b"12345")),
            ]
            manifest1 = write_package(out1, mod_id="test.mod", name="Test Mod", images=images, files=files)
            manifest2 = write_package(out2, mod_id="test.mod", name="Test Mod", images=images, files=files)
            data1 = out1.read_bytes()
            data2 = out2.read_bytes()
            self.assertEqual(data1, data2)
            self.assertEqual(manifest1, manifest2)

            self.assertEqual([img["name"] for img in manifest1["images"]], ["a.dll", "b.asi"])
            self.assertEqual(
                [entry["path"] for entry in manifest1["files"]],
                ["a.bin", "dir/c.dat", "empty2.bin", "z.txt"],
            )

            pkg = read_package(data1)
            self.assertIsInstance(pkg, Package)
            self.assertEqual(pkg.manifest, manifest1)
            self.assertEqual(pkg.image_blob(0), blob_a)
            self.assertEqual(pkg.image_blob(1), blob_b)
            self.assertEqual(pkg.file_blob(0), b"")
            self.assertEqual(pkg.file_blob(1), b"12345")
            self.assertEqual(pkg.file_blob(2), b"")
            self.assertEqual(pkg.file_blob(3), b"zz")
            self.assertEqual(pkg.file_by_path("z.txt")["role"], "data")
            self.assertEqual(pkg.file_by_path("dir/c.dat")["role"], "vehicle_pack")
            self.assertIsNone(pkg.file_by_path("missing"))
            self.assertEqual(pkg.image_by_name("b.asi")["image_size"], len(blob_b))
            self.assertIsNone(pkg.image_by_name("missing"))
            self.assertEqual(pkg.file_size, len(data1))

            files = {entry["path"]: entry for entry in manifest1["files"]}
            self.assertEqual(files["a.bin"]["sha256"], EMPTY_SHA)
            self.assertEqual(files["a.bin"]["size"], 0)
            self.assertEqual(files["empty2.bin"]["sha256"], EMPTY_SHA)
            self.assertEqual(files["a.bin"]["offset"] % 16, 0)
            self.assertEqual(files["empty2.bin"]["offset"] % 16, 0)
            ordered = [manifest1["files"][i] for i in range(len(manifest1["files"]))]
            for previous, current in zip(ordered, ordered[1:]):
                self.assertEqual(current["offset"], _align16(previous["offset"] + previous["size"]))
            # A zero-size blob does not move the cursor for the next blob.
            self.assertEqual(files["dir/c.dat"]["offset"], files["a.bin"]["offset"])
            self.assertEqual(files["z.txt"]["offset"], _align16(files["empty2.bin"]["offset"]))
            with self.assertRaises(IndexError):
                pkg.image_blob(2)
            with self.assertRaises(IndexError):
                pkg.file_blob(9)

    def test_header_fields_and_blob_layout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out, manifest = self.make_package(td)
            data = out.read_bytes()
        magic, version, header_size, file_size, manifest_offset, manifest_size, crc, flags, digest = HEADER.unpack_from(data, 0)
        self.assertEqual(magic, b"RSPCMOD1")
        self.assertEqual(version, 1)
        self.assertEqual(header_size, 80)
        self.assertEqual(file_size, len(data))
        self.assertEqual(manifest_offset, 80)
        manifest_bytes = canonical_json(manifest)
        self.assertEqual(manifest_size, len(manifest_bytes))
        self.assertEqual(data[80 : 80 + manifest_size], manifest_bytes)
        self.assertEqual(crc, zlib.crc32(manifest_bytes) & 0xFFFFFFFF)
        self.assertEqual(flags, 0)
        self.assertEqual(digest, hashlib.sha256(manifest_bytes).digest())

        # Padding between the manifest and the first blob is zero.
        manifest_end = 80 + manifest_size
        first = manifest["images"][0]["blob"]
        self.assertEqual(first["size"], 32)
        self.assertEqual(first["offset"], _align16(manifest_end))
        self.assertEqual(data[manifest_end : first["offset"]], b"\x00" * (first["offset"] - manifest_end))
        self.assertEqual(data[first["offset"] : first["offset"] + 32], b"\x11" * 32)
        entry = manifest["files"][0]
        self.assertEqual(entry["offset"], _align16(first["offset"] + 32))
        self.assertEqual(data[entry["offset"] : entry["offset"] + entry["size"]], b"data")
        self.assertEqual(entry["offset"] + entry["size"], len(data))

    def test_empty_package_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "empty.pcm"
            manifest = write_package(out, mod_id="empty.mod", name="Empty", images=[], files=[])
            self.assertEqual(manifest["images"], [])
            self.assertEqual(manifest["files"], [])
            pkg = read_package(out.read_bytes())
            self.assertEqual(pkg.manifest, manifest)
            self.assertEqual(len(pkg.images), 0)
            self.assertEqual(len(pkg.files), 0)

    def test_manifest_identity_fields(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out, manifest = self.make_package(td)
            pkg = read_package(out.read_bytes())
            self.assertEqual(pkg.manifest, manifest)
            self.assertEqual(manifest["format"], "rs-pcmod/1")
            self.assertEqual(manifest["id"], "test.mod")
            self.assertEqual(manifest["name"], "Test Mod")
            self.assertEqual(manifest["generator"], "rs-pcmod 0.1.0")

    def test_blobsource_streams_temp_file(self) -> None:
        payload = bytes((i * 37) & 0xFF for i in range(1_500_000))
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "big.bin"
            src.write_bytes(payload)
            source = BlobSource.from_path(src)
            self.assertEqual(source.size, len(payload))
            self.assertEqual(source.sha256, hashlib.sha256(payload).hexdigest())
            self.assertEqual(b"".join(source.chunks()), payload)
            # Repeated property access is cached and stable.
            self.assertEqual(source.size, len(payload))
            self.assertEqual(source.sha256, hashlib.sha256(payload).hexdigest())

            out, manifest = self.make_package(
                td,
                files=[({"path": "big.bin", "role": "data"}, source)],
            )
            pkg = read_package(out.read_bytes())
            self.assertEqual(pkg.file_by_path("big.bin")["size"], len(payload))
            self.assertEqual(pkg.file_blob(0), payload)
            self.assertEqual(manifest["files"][0]["sha256"], hashlib.sha256(payload).hexdigest())

            missing = BlobSource.from_path(Path(td) / "nope.bin")
            self.assert_code("IO_ERROR", lambda: missing.size)
            self.assert_code("IO_ERROR", lambda: list(missing.chunks()))

    def test_writer_accepts_raw_bytes_file_source(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out, manifest = self.make_package(
                td,
                files=[({"path": "raw.bin", "role": "plugin"}, b"raw-bytes")],
            )
            pkg = read_package(out.read_bytes())
            self.assertEqual(pkg.file_blob(0), b"raw-bytes")
            self.assertEqual(manifest["files"][0]["sha256"], hashlib.sha256(b"raw-bytes").hexdigest())

    def test_writer_validation_errors(self) -> None:
        blob = b"\x11" * 32
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "x.pcm"
            self.assert_code(
                "MANIFEST_SCHEMA",
                write_package,
                out,
                mod_id="Bad ID",
                name="x",
                images=[],
                files=[],
            )
            self.assert_code(
                "MANIFEST_SCHEMA",
                write_package,
                out,
                mod_id="ok.id",
                name="",
                images=[],
                files=[],
            )
            self.assert_code(
                "INPUT_DUPLICATE_IMAGE",
                write_package,
                out,
                mod_id="ok.id",
                name="x",
                images=[(_image_meta("A.asi", len(blob)), blob), (_image_meta("a.asi", len(blob)), blob)],
                files=[],
            )
            self.assert_code(
                "INPUT_DUPLICATE_PATH",
                write_package,
                out,
                mod_id="ok.id",
                name="x",
                images=[],
                files=[
                    ({"path": "Data/a.bin", "role": "data"}, b"1"),
                    ({"path": "data/a.bin", "role": "data"}, b"2"),
                ],
            )
            for bad_path in ("../x", "/abs", "a\\b", "a//b", "a/./b", "a/../b", "C:/x", "a/"):
                with self.subTest(path=bad_path):
                    self.assert_code(
                        "INPUT_PATH",
                        write_package,
                        out,
                        mod_id="ok.id",
                        name="x",
                        images=[],
                        files=[({"path": bad_path, "role": "data"}, b"1")],
                    )
            self.assert_code(
                "MANIFEST_SCHEMA",
                write_package,
                out,
                mod_id="ok.id",
                name="x",
                images=[],
                files=[({"path": "a.bin", "role": "exe"}, b"1")],
            )
            self.assert_code(
                "MANIFEST_SCHEMA",
                write_package,
                out,
                mod_id="ok.id",
                name="x",
                images=[(_image_meta("a.asi", 33), blob)],
                files=[],
            )
            self.assert_code(
                "MANIFEST_SCHEMA",
                write_package,
                out,
                mod_id="ok.id",
                name="x",
                images=[(_image_meta("a.asi", 0), b"")],
                files=[],
            )
            self.assert_code(
                "IO_ERROR",
                write_package,
                Path(td) / "missing-dir" / "x.pcm",
                mod_id="ok.id",
                name="x",
                images=[],
                files=[],
            )
            self.assert_code(
                "IO_ERROR",
                write_package,
                Path(td),
                mod_id="ok.id",
                name="x",
                images=[],
                files=[],
            )

    def test_temp_file_cleanup_after_failure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "bad.pcm"
            before = set(Path(td).iterdir())
            with self.assertRaises(PcmodError):
                write_package(
                    out,
                    mod_id="ok.id",
                    name="x",
                    images=[(_image_meta("a.asi", 32), b"\x11" * 32)],
                    files=[({"path": "../escape", "role": "data"}, b"1")],
                )
            self.assertEqual(set(Path(td).iterdir()), before)


class ReaderCorruptionTests(ContainerTestBase):
    def _valid(self) -> tuple[bytes, dict]:
        with tempfile.TemporaryDirectory() as td:
            out, manifest = self.make_package(td)
            return out.read_bytes(), manifest

    def test_accepts_bytes_bytearray_memoryview(self) -> None:
        raw, manifest = self._valid()
        for variant in (raw, bytearray(raw), memoryview(raw)):
            pkg = read_package(variant)
            self.assertEqual(pkg.manifest, manifest)
        self.assert_code("NULL_ARGUMENT", read_package, "not bytes")
        self.assert_code("NULL_ARGUMENT", read_package, None)

    def test_bad_magic_and_header(self) -> None:
        raw, _ = self._valid()
        self.assert_code("BAD_MAGIC", read_package, b"XX" + raw[2:])
        self.assert_code("BAD_MAGIC", read_package, b"RS")
        self.assert_code("BAD_HEADER", read_package, b"RSPCMOD1")
        self.assert_code("BAD_VERSION", read_package, raw[:8] + _u32(2) + raw[12:])
        self.assert_code("BAD_HEADER", read_package, raw[:12] + _u32(64) + raw[16:])
        self.assert_code("BAD_HEADER", read_package, raw[:24] + _u64(72) + raw[32:])
        self.assert_code(
            "BAD_HEADER",
            read_package,
            raw[:44] + _u32(1) + raw[48:],
        )

    def test_file_size_manifest_size_and_trailing_bytes(self) -> None:
        raw, _ = self._valid()
        self.assert_code("BAD_SIZE", read_package, raw[:-1])
        self.assert_code("BAD_SIZE", read_package, raw + b"\x00")
        # manifest_size = 1 is below the minimum of 2.
        self.assert_code("BAD_HEADER", read_package, raw[:32] + _u64(1) + raw[40:])
        # manifest_size over the limit is checked before manifest_end bounds.
        self.assert_code(
            "MANIFEST_TOO_LARGE",
            read_package,
            raw[:32] + _u64(limits.MAX_MANIFEST_BYTES + 1) + raw[40:],
        )
        # A manifest_size that runs past file_size is a size error.
        manifest_size = struct.unpack_from("<Q", raw, 32)[0]
        self.assert_code(
            "BAD_SIZE",
            read_package,
            raw[:32] + _u64(len(raw) - 79) + raw[40:],
        )
        self.assertGreater(manifest_size, 2)

    def test_manifest_crc_and_sha_corruption(self) -> None:
        raw, _ = self._valid()
        manifest_size = struct.unpack_from("<Q", raw, 32)[0]
        corrupt = bytearray(raw)
        corrupt[80 + 1] ^= 0x01  # breaks the opening JSON key quote
        self.assert_code("BAD_CRC", read_package, bytes(corrupt))

        # Fix the CRC but keep the old SHA-256 digest.
        manifest_bytes = bytes(corrupt[80 : 80 + manifest_size])
        crc = zlib.crc32(manifest_bytes) & 0xFFFFFFFF
        fixed_crc = bytes(corrupt[:40]) + _u32(crc) + bytes(corrupt[44:])
        self.assert_code("BAD_SHA256", read_package, fixed_crc)

        # Fix both CRC and SHA-256 but corrupt the JSON content.
        fixed_header = bytearray(raw[:80])
        fixed_header[40:44] = _u32(crc)
        fixed_header[48:80] = hashlib.sha256(manifest_bytes).digest()
        self.assert_code(
            "MANIFEST_JSON",
            read_package,
            bytes(fixed_header) + manifest_bytes + raw[80 + manifest_size :],
        )

    def test_blob_hash_mismatch_and_skip_verify(self) -> None:
        raw, manifest = self._valid()
        offset = manifest["files"][0]["offset"]
        size = manifest["files"][0]["size"]
        corrupt = bytearray(raw)
        corrupt[offset + size - 1] ^= 0x01
        self.assert_code("BAD_BLOB_HASH", read_package, bytes(corrupt))
        pkg = read_package(bytes(corrupt), verify_hashes=False)
        self.assertEqual(pkg.manifest, manifest)
        self.assertNotEqual(pkg.file_blob(0), b"data")

    def test_schema_invalid_manifest_cannot_hide_layout_errors(self) -> None:
        # Manifest schema errors are reported before layout checks even when
        # the blob offsets are nonsense.
        manifest = _base_manifest()
        del manifest["images"][0]["flags"]["loadable"]
        self.schema_error("MANIFEST_SCHEMA", manifest)


class ManifestJsonTests(ContainerTestBase):
    def test_json_value_budget(self) -> None:
        from unittest import mock

        manifest, blobs = _base_manifest(), [b"\x11" * 32, b"data"]
        raw, final = _assemble(manifest, blobs)

        def count_values(value: object) -> int:
            if isinstance(value, dict):
                return 1 + sum(count_values(v) for v in value.values())
            if isinstance(value, list):
                return 1 + sum(count_values(v) for v in value)
            return 1

        total = count_values(final)
        read_package(raw)
        with mock.patch.object(limits, "MAX_JSON_VALUES", total):
            read_package(raw)
        with mock.patch.object(limits, "MAX_JSON_VALUES", total - 1):
            self.assert_code("BAD_LIMIT", read_package, raw)

    def test_json_syntax_errors(self) -> None:
        self.json_error("MANIFEST_JSON", b"  ")
        self.json_error("MANIFEST_JSON", b"{ ")
        self.json_error("MANIFEST_JSON", b'{"a":1,"a":2}')
        self.json_error("MANIFEST_JSON", b'{"outer":{"x":1,"x":2}}')
        self.json_error("MANIFEST_JSON", b"\xef\xbb\xbf" + canonical_json(_base_manifest()))
        self.json_error("MANIFEST_JSON", b'{"format":"\xff"}')
        self.json_error("MANIFEST_JSON", b'{"x":1.5}')
        self.json_error("MANIFEST_JSON", b'{"x":NaN}')
        self.json_error("MANIFEST_JSON", b'{"x":Infinity}')
        self.json_error("MANIFEST_JSON", b"[" * 4)
        self.json_error("MANIFEST_SCHEMA", b"[]")
        self.json_error("MANIFEST_SCHEMA", b'"text"')
        # Depth limit: six nested arrays below the top-level object is depth 7.
        self.json_error("MANIFEST_SCHEMA", b'{"a":[[[[[[1]]]]]]}')

    def test_top_level_and_id_name_fields(self) -> None:
        bad_manifests = []
        m = _base_manifest()
        del m["format"]
        bad_manifests.append(m)
        m = _base_manifest()
        m["extra"] = 1
        bad_manifests.append(m)
        m = _base_manifest()
        m["format"] = "rs-pcmod/2"
        bad_manifests.append(m)
        m = _base_manifest()
        m["generator"] = 5
        bad_manifests.append(m)
        for bad_id in ("a", "Bad.id", "ok id", "a" * 33, "bad/id", ".hidden", "ok!"):
            m = _base_manifest()
            m["id"] = bad_id
            bad_manifests.append(m)
        for bad_name in ("", "x" * 65, None, 7):
            m = _base_manifest()
            m["name"] = bad_name
            bad_manifests.append(m)
        m = _base_manifest()
        m["images"] = {}
        bad_manifests.append(m)
        m = _base_manifest()
        m["files"] = "none"
        bad_manifests.append(m)
        for index, manifest in enumerate(bad_manifests):
            with self.subTest(index=index):
                self.schema_error("MANIFEST_SCHEMA", manifest)

    def test_image_schema_errors(self) -> None:
        cases: list[tuple[str, dict, str]] = []

        def add(code: str, mutate) -> None:
            m = _base_manifest()
            mutate(m["images"][0], m)
            cases.append((f"case{len(cases)}", m, code))

        add("MANIFEST_SCHEMA", lambda img, m: img.update(extra=1))
        add("MANIFEST_SCHEMA", lambda img, m: img.pop("name"))
        add("MANIFEST_SCHEMA", lambda img, m: img.update(name=""))
        add("MANIFEST_SCHEMA", lambda img, m: img.update(name="a/b"))
        add("MANIFEST_SCHEMA", lambda img, m: img.update(name="a" * 256))
        add("MANIFEST_SCHEMA", lambda img, m: img.update(name=3))
        add("MANIFEST_SCHEMA", lambda img, m: img.update(image_size=0))
        add("MANIFEST_SCHEMA", lambda img, m: img.update(image_size="32"))
        add("BAD_LIMIT", lambda img, m: img.update(image_size=limits.MAX_IMAGE_SIZE + 1))
        add("MANIFEST_SCHEMA", lambda img, m: img.update(preferred_base=-1))
        add("MANIFEST_SCHEMA", lambda img, m: img.update(preferred_base=1 << 64))
        add("MANIFEST_SCHEMA", lambda img, m: img.update(entry_rva=img["image_size"]))
        add("MANIFEST_SCHEMA", lambda img, m: img.update(entry_rva=-1))
        add("MANIFEST_SCHEMA", lambda img, m: img["flags"].update(loadable=1))
        add("MANIFEST_SCHEMA", lambda img, m: img["flags"].update(loadable="true"))
        add("MANIFEST_SCHEMA", lambda img, m: img["flags"].pop("has_tls"))
        add("MANIFEST_SCHEMA", lambda img, m: img["flags"].update(extra=True))
        add("MANIFEST_SCHEMA", lambda img, m: img.update(flags={}))
        add("MANIFEST_SCHEMA", lambda img, m: img["blob"].update(size=31))
        add("MANIFEST_SCHEMA", lambda img, m: img["blob"].update(offset=-1))
        add("MANIFEST_SCHEMA", lambda img, m: img["blob"].update(sha256="A" * 64))
        add("MANIFEST_SCHEMA", lambda img, m: img["blob"].update(sha256="0" * 63))
        add("MANIFEST_SCHEMA", lambda img, m: img["blob"].update(extra=1))
        add("MANIFEST_SCHEMA", lambda img, m: img.update(sections={}))
        add("MANIFEST_SCHEMA", lambda img, m: img["sections"][0].update(extra=1))
        add("MANIFEST_SCHEMA", lambda img, m: img["sections"][0].update(flags=32))
        add("MANIFEST_SCHEMA", lambda img, m: img["sections"][0].update(flags=-1))
        add("BAD_LIMIT", lambda img, m: img.update(sections=[{"rva": 0, "vsize": 1, "flags": 1}] * (limits.MAX_SECTIONS_PER_IMAGE + 1)))
        add("MANIFEST_SCHEMA", lambda img, m: img.update(relocs=[16, 8]))
        add("MANIFEST_SCHEMA", lambda img, m: img.update(relocs=[8, 8]))
        add("MANIFEST_SCHEMA", lambda img, m: img.update(relocs=[25]))
        add("MANIFEST_SCHEMA", lambda img, m: img.update(relocs=[True]))
        add("MANIFEST_SCHEMA", lambda img, m: img.update(tls_callbacks={}))
        add("MANIFEST_SCHEMA", lambda img, m: img.update(tls_callbacks=[32]))
        add("BAD_LIMIT", lambda img, m: img.update(tls_callbacks=[0] * (limits.MAX_TLS_CALLBACKS + 1)))
        add("MANIFEST_SCHEMA", lambda img, m: img.update(imports={}))
        add("MANIFEST_SCHEMA", lambda img, m: img["imports"].append({"iat_rva": 0, "key": "Kernel32!Sleep", "group": "", "covered": False}))
        add("MANIFEST_SCHEMA", lambda img, m: img["imports"].append({"iat_rva": 0, "key": "kernel32.dll!Sleep", "group": "", "covered": False}))
        add("MANIFEST_SCHEMA", lambda img, m: img["imports"].append({"iat_rva": 0, "key": "kernel32!#01", "group": "", "covered": False}))
        add("MANIFEST_SCHEMA", lambda img, m: img["imports"].append({"iat_rva": 0, "key": "kernel32!#70000", "group": "", "covered": False}))
        add("MANIFEST_SCHEMA", lambda img, m: img["imports"].append({"iat_rva": 0, "key": "kernel32!Sleep", "group": "g" * 65, "covered": False}))
        add("MANIFEST_SCHEMA", lambda img, m: img["imports"].append({"iat_rva": 0, "key": "kernel32!Sleep", "group": "", "covered": 1}))
        add("MANIFEST_SCHEMA", lambda img, m: img["imports"].append({"iat_rva": 25, "key": "kernel32!Sleep", "group": "", "covered": False}))
        add("MANIFEST_SCHEMA", lambda img, m: img["imports"].append({"iat_rva": 0, "key": "kernel32!Sleep", "group": "", "covered": False, "extra": 0}))
        add("MANIFEST_SCHEMA", lambda img, m: img.update(exports={}))
        add("MANIFEST_SCHEMA", lambda img, m: img["exports"].append({"rva": 32, "name": "x", "ordinal": 1}))
        add("MANIFEST_SCHEMA", lambda img, m: img["exports"].append({"rva": 0, "name": "x", "ordinal": 70000}))
        add("MANIFEST_SCHEMA", lambda img, m: img["exports"].append({"rva": 0, "name": "x" * 256, "ordinal": 1}))
        add("MANIFEST_SCHEMA", lambda img, m: img["exports"].append({"rva": 0, "name": "x", "ordinal": 1, "extra": 0}))
        for label, manifest, code in cases:
            with self.subTest(label=label):
                self.schema_error(code, manifest)

    def test_limit_counts_for_top_level_collections(self) -> None:
        m = _base_manifest()
        m["images"] = [
            _image_meta(
                f"m{i:02d}.asi",
                1,
                sections=[],
                blob={"offset": 0, "size": 1, "sha256": "0" * 64},
            )
            for i in range(limits.MAX_IMAGES + 1)
        ]
        self.schema_error("BAD_LIMIT", m)

        m = _base_manifest()
        m["files"] = [
            {"path": f"f{i:05d}.bin", "role": "data", "offset": 0, "size": 0, "sha256": EMPTY_SHA}
            for i in range(limits.MAX_FILES + 1)
        ]
        self.schema_error("BAD_LIMIT", m)

    def test_image_and_file_ordering_rules(self) -> None:
        meta_a = _image_meta("a.asi", 32, blob={"offset": 0, "size": 32, "sha256": "0" * 64})
        meta_b = _image_meta("b.asi", 32, blob={"offset": 0, "size": 32, "sha256": "0" * 64})
        m = _base_manifest()
        m["images"] = [meta_b, meta_a]
        m["files"] = []
        self.schema_error("MANIFEST_SCHEMA", m)

        upper = _image_meta("A.asi", 32, blob={"offset": 0, "size": 32, "sha256": "0" * 64})
        lower = _image_meta("a.asi", 32, blob={"offset": 0, "size": 32, "sha256": "0" * 64})
        m = _base_manifest()
        m["images"] = [upper, lower]
        m["files"] = []
        self.schema_error("MANIFEST_SCHEMA", m)

        f1 = {"path": "b.bin", "role": "data", "offset": 0, "size": 0, "sha256": EMPTY_SHA}
        f2 = {"path": "a.bin", "role": "data", "offset": 0, "size": 0, "sha256": EMPTY_SHA}
        m = _base_manifest()
        m["files"] = [f1, f2]
        self.schema_error("MANIFEST_SCHEMA", m)

        f_upper = {"path": "Data/a.bin", "role": "data", "offset": 0, "size": 0, "sha256": EMPTY_SHA}
        f_lower = {"path": "data/a.bin", "role": "data", "offset": 0, "size": 0, "sha256": EMPTY_SHA}
        m = _base_manifest()
        m["files"] = [f_upper, f_lower]
        self.schema_error("MANIFEST_SCHEMA", m)

        dup_path = {"path": "data/a.bin", "role": "data", "offset": 0, "size": 0, "sha256": EMPTY_SHA}
        m = _base_manifest()
        m["files"] = [dup_path, copy.deepcopy(dup_path)]
        self.schema_error("MANIFEST_SCHEMA", m)

    def test_file_schema_errors(self) -> None:
        bad_paths = (
            "../x",
            "/abs",
            "a\\b",
            "a//b",
            "a/./b",
            "a/../b",
            "C:/x",
            "a/",
            "a" * 241,
            "",
        )
        for path in bad_paths:
            m = _base_manifest()
            m["files"][0]["path"] = path
            with self.subTest(path=path):
                self.schema_error("MANIFEST_SCHEMA", m)
        mutations = (
            ("role", "exe"),
            ("role", 1),
            ("offset", -1),
            ("offset", True),
            ("size", -1),
            ("size", True),
            ("sha256", "0" * 63),
            ("sha256", "A" * 64),
        )
        for key, value in mutations:
            m = _base_manifest()
            m["files"][0][key] = value
            with self.subTest(key=key, value=value):
                self.schema_error("MANIFEST_SCHEMA", m)
        m = _base_manifest()
        m["files"][0]["extra"] = 1
        self.schema_error("MANIFEST_SCHEMA", m)
        m = _base_manifest()
        del m["files"][0]["sha256"]
        self.schema_error("MANIFEST_SCHEMA", m)


class ReaderFlagConsistencyTests(ContainerTestBase):
    def _pkg_for(self, meta_updates: dict, blob_len: int = 32) -> tuple[bytes, dict]:
        manifest = _base_manifest()
        blob = b"\x11" * blob_len
        image = manifest["images"][0]
        image["image_size"] = blob_len
        image["blob"]["size"] = blob_len
        image["blob"]["sha256"] = hashlib.sha256(blob).hexdigest()
        image.update(meta_updates)
        raw, final = _assemble(manifest, [blob, b"data"])
        return raw, final

    def test_has_entry_must_match_entry_rva(self) -> None:
        flags = dict(_image_meta()["flags"])
        raw, _ = self._pkg_for({"entry_rva": 0, "flags": {**flags, "has_entry": True}})
        self.assert_code("MANIFEST_SCHEMA", read_package, raw)
        raw, _ = self._pkg_for({"entry_rva": 0x10, "flags": {**flags, "has_entry": True}})
        self.assertTrue(read_package(raw).images[0]["flags"]["has_entry"])
        raw, _ = self._pkg_for({"entry_rva": 0x10, "flags": {**flags, "has_entry": False}})
        self.assert_code("MANIFEST_SCHEMA", read_package, raw)

    def test_loadable_requires_covered_imports(self) -> None:
        flags = dict(_image_meta()["flags"])
        uncovered = {"iat_rva": 0, "key": "kernel32!NoSuchApi", "group": "", "covered": False}
        raw, _ = self._pkg_for({"imports": [uncovered]})
        self.assert_code("MANIFEST_SCHEMA", read_package, raw)
        raw, _ = self._pkg_for({"imports": [uncovered], "flags": {**flags, "loadable": False}})
        self.assertFalse(read_package(raw).images[0]["flags"]["loadable"])
        covered = {**uncovered, "key": "kernel32!VirtualAlloc", "group": "win32.memory", "covered": True}
        raw, _ = self._pkg_for({"imports": [covered]})
        self.assertTrue(read_package(raw).images[0]["flags"]["loadable"])

    def test_loadable_rejects_wx_section_and_page_conflicts(self) -> None:
        load_on = dict(_image_meta()["flags"])
        load_off = {**load_on, "loadable": False}
        wx_section = [{"rva": 0x1000, "vsize": 0x200, "flags": 7}]
        raw, _ = self._pkg_for({"sections": wx_section}, blob_len=0x2000)
        self.assert_code("MANIFEST_SCHEMA", read_package, raw)
        raw, _ = self._pkg_for({"sections": wx_section, "flags": load_off}, blob_len=0x2000)
        self.assertFalse(read_package(raw).images[0]["flags"]["loadable"])

        page_conflict = [
            {"rva": 0x1000, "vsize": 0x200, "flags": 5},
            {"rva": 0x1100, "vsize": 0x200, "flags": 3},
        ]
        raw, _ = self._pkg_for({"sections": page_conflict}, blob_len=0x2000)
        self.assert_code("MANIFEST_SCHEMA", read_package, raw)
        raw, _ = self._pkg_for({"sections": page_conflict, "flags": load_off}, blob_len=0x2000)
        self.assertFalse(read_package(raw).images[0]["flags"]["loadable"])

        separate_pages = [
            {"rva": 0x1000, "vsize": 0x1000, "flags": 5},
            {"rva": 0x2000, "vsize": 0x1000, "flags": 3},
        ]
        raw, _ = self._pkg_for({"sections": separate_pages}, blob_len=0x3000)
        self.assertTrue(read_package(raw).images[0]["flags"]["loadable"])


class BlobLayoutTests(ContainerTestBase):
    def _manifest_and_blobs(self) -> tuple[dict, list[bytes]]:
        manifest = _base_manifest()
        return manifest, [b"\x11" * 32, b"data"]

    def test_valid_assembled_package_reads(self) -> None:
        manifest, blobs = self._manifest_and_blobs()
        raw, final_manifest = _assemble(manifest, blobs)
        pkg = read_package(raw)
        self.assertEqual(pkg.manifest, final_manifest)
        self.assertEqual(pkg.image_blob(0), blobs[0])
        self.assertEqual(pkg.file_blob(0), blobs[1])

    def test_misaligned_and_noncanonical_offsets(self) -> None:
        manifest, blobs = self._manifest_and_blobs()
        m = copy.deepcopy(manifest)
        m["images"][0]["blob"]["offset"] = 5000  # not a multiple of 16
        m["files"][0]["offset"] = 5040
        raw = _layout_pkg(m, [(5000, blobs[0]), (5040, blobs[1])])
        self.assert_code("BAD_BLOB_ALIGN", read_package, raw)

        m = copy.deepcopy(manifest)
        m["images"][0]["blob"]["offset"] = 4096  # aligned but not the expected offset
        m["files"][0]["offset"] = 4144
        raw = _layout_pkg(m, [(4096, blobs[0]), (4144, blobs[1])])
        self.assert_code("BAD_BLOB_BOUNDS", read_package, raw)

    def test_blob_out_of_bounds_and_overlap(self) -> None:
        manifest, blobs = self._manifest_and_blobs()
        m = copy.deepcopy(manifest)
        m["images"][0]["blob"]["offset"] = 4096
        m["files"][0]["offset"] = 4144
        # Tail is far too short for the first blob.
        raw = _layout_pkg(m, [], tail_len=100)
        self.assert_code("BAD_BLOB_BOUNDS", read_package, raw)

        # Second blob overlaps the first (same offset after a valid first blob).
        raw, valid = _assemble(manifest, blobs)
        m2 = copy.deepcopy(valid)
        image_offset = m2["images"][0]["blob"]["offset"]
        m2["files"][0]["offset"] = image_offset
        mb = canonical_json(m2)
        me = 80 + len(mb)
        tail = bytearray(max(0, image_offset + 32 - me))
        if image_offset >= me:
            tail[image_offset - me : image_offset - me + 32] = blobs[0]
        raw_overlap = _raw_pkg(mb, bytes(tail))
        self.assert_code("BAD_BLOB_BOUNDS", read_package, raw_overlap)

    def test_trailing_bytes_after_last_blob(self) -> None:
        manifest, blobs = self._manifest_and_blobs()
        raw, _ = _assemble(manifest, blobs)
        fields = list(HEADER.unpack_from(raw, 0))
        fields[3] += 4  # file_size grows, manifest hashes stay valid
        rebuilt = HEADER.pack(*fields) + raw[80:] + b"\x00\x00\x00\x00"
        self.assert_code("BAD_SIZE", read_package, rebuilt)

    def test_blob_hash_mismatch(self) -> None:
        manifest, blobs = self._manifest_and_blobs()
        _, valid = _assemble(manifest, blobs)
        m = copy.deepcopy(valid)
        m["images"][0]["blob"]["sha256"] = "0" * 64
        raw, _ = _assemble(m, blobs)
        self.assert_code("BAD_BLOB_HASH", read_package, raw)
        pkg = read_package(raw, verify_hashes=False)
        self.assertEqual(pkg.image_blob(0), blobs[0])
        self.assertEqual(pkg.manifest["images"][0]["blob"]["sha256"], "0" * 64)

    def test_duplicate_blob_hashes_not_checked_when_disabled(self) -> None:
        manifest, blobs = self._manifest_and_blobs()
        m = copy.deepcopy(manifest)
        m["files"][0]["sha256"] = "f" * 64
        raw, final = _assemble(m, blobs)
        self.assert_code("BAD_BLOB_HASH", read_package, raw)
        pkg = read_package(raw, verify_hashes=False)
        self.assertEqual(pkg.manifest, final)


if __name__ == "__main__":
    unittest.main()
