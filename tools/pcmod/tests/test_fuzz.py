"""Deterministic fuzz and property tests for rs-pcmod (stdlib unittest only).

Every hostile input must end in a valid result or a PcmodError. No other
exception type, crash or hang is allowed. Seeds are fixed so failures
reproduce exactly.

Covered here:
- byte/bit/truncation mutation fuzz of the PE parser, PE table parsers and
  image converter;
- mutation fuzz of a valid package (header, manifest, blobs) read with and
  without hash checks;
- structured manifest attacks with recomputed header CRC-32 and SHA-256;
- conversion determinism and round-trip properties on generated mod folders;
- CLI robustness for malformed mod folders.
"""

from __future__ import annotations

import copy
import hashlib
import json
import random
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL_DIR = HERE.parent
TOOL = TOOL_DIR / "rs-pcmod"
for _p in (str(TOOL_DIR), str(HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from pe_builder import build_pe  # noqa: E402
from pcmod import limits  # noqa: E402
from pcmod.container import read_package  # noqa: E402
from pcmod.convert import convert_mod  # noqa: E402
from pcmod.errors import PcmodError  # noqa: E402
from pcmod.image import convert_pe_image  # noqa: E402
from pcmod.pe import parse_pe  # noqa: E402
from pcmod.pe_tables import (  # noqa: E402
    parse_delay_imports,
    parse_exports,
    parse_imports,
    parse_relocs,
    parse_tls,
)

MAGIC = b"RSPCMOD1"
HEADER = struct.Struct("<8sIIQQQII32s")
assert HEADER.size == 80

NULL_IMPORT_WARNING = "UNKNOWN_IMPORT"


def _full_pe() -> bytes:
    """A valid PE32+ DLL that exercises every table parser."""

    return build_pe(
        imports=[
            ("kernel32.dll", ["VirtualAlloc", "#12"]),
            ("user32.dll", ["MessageBoxW"]),
        ],
        exports=[("TestExport", 0x1000)],
        relocs=[0x2800, 0x2808],
        tls_callbacks=[0x1000],
        delay_imports=[("kernel32.dll", ["GetLastError"])],
    )


def _mutate_bytes(rng: random.Random, data: bytes) -> bytes:
    """Apply one deterministic mutation to a byte string."""

    buf = bytearray(data)
    kind = rng.randrange(7)
    if kind == 0 and buf:
        i = rng.randrange(len(buf))
        buf[i] ^= 1 << rng.randrange(8)
        return bytes(buf)
    if kind == 1 and buf:
        i = rng.randrange(len(buf))
        buf[i] = rng.randrange(256)
        return bytes(buf)
    if kind == 2:
        return bytes(buf[: rng.randrange(len(buf) + 1)])
    if kind == 3:
        i = rng.randrange(len(buf) + 1)
        n = rng.randrange(1, 9)
        buf[i:i] = bytes(rng.randrange(256) for _ in range(n))
        return bytes(buf)
    if kind == 4 and len(buf) >= 4:
        i = rng.randrange(len(buf) - 3)
        choices = (0, 1, 2, 3, 7, 0x7FFFFFFF, 0xFFFFFFFF, len(buf), i + 4)
        struct.pack_into("<I", buf, i, rng.choice(choices))
        return bytes(buf)
    if kind == 5 and buf:
        i = rng.randrange(len(buf))
        n = min(rng.randrange(1, 9), len(buf) - i)
        buf[i : i + n] = b"\x00" * n
        return bytes(buf)
    if buf:
        i = rng.randrange(len(buf))
        n = min(rng.randrange(1, 5), len(buf) - i)
        del buf[i : i + n]
    return bytes(buf)


def _exercise_pe(data: bytes) -> None:
    """Run every PE parser and the converter. PcmodError is the only allowed error."""

    try:
        pe = parse_pe(data)
    except PcmodError:
        convert_pe_image("fuzz.asi", data)
        return
    for parser in (parse_imports, parse_exports, parse_relocs, parse_tls, parse_delay_imports):
        try:
            parser(pe)
        except PcmodError:
            pass
    convert_pe_image("fuzz.asi", data)


def _exercise_package(data: bytes) -> None:
    """Read a package with and without hash checks. PcmodError is allowed."""

    for verify in (True, False):
        try:
            read_package(data, verify_hashes=verify)
        except PcmodError:
            pass


def _build_base_mod(tmp: Path) -> Path:
    mod = tmp / "mod"
    (mod / "data").mkdir(parents=True)
    (mod / "VISE").mkdir()
    (mod / "a.asi").write_bytes(
        build_pe(
            imports=[("kernel32.dll", ["VirtualAlloc"])],
            exports=[("TestExport", 0x1000)],
            relocs=[0x2800],
            tls_callbacks=[0x1000],
        )
    )
    (mod / "b.dll").write_bytes(
        build_pe(imports=[("kernel32.dll", ["GetLastError", "HeapAlloc"])], relocs=[0x2800])
    )
    (mod / "data" / "x.bin").write_bytes(b"xyz")
    (mod / "data" / "empty.bin").write_bytes(b"")
    (mod / "VISE" / "extra.luau").write_text("return 1\n", encoding="utf-8")
    return mod


def _build_base_package(tmp: Path) -> bytes:
    mod = _build_base_mod(tmp)
    out = tmp / "base.pcm"
    result = convert_mod(mod, out, mod_id="fuzz-pkg", mod_name="Fuzz Package")
    if result.exit_code != 0:
        raise AssertionError(f"base fixture must be loadable, got exit {result.exit_code}")
    return out.read_bytes()


def _canonical(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _pack_raw_manifest(manifest_bytes: bytes, tail: bytes = b"") -> bytes:
    """Build a package with a chosen raw manifest and valid header CRC/SHA."""

    file_size = 80 + len(manifest_bytes) + len(tail)
    header = HEADER.pack(
        MAGIC,
        1,
        80,
        file_size,
        80,
        len(manifest_bytes),
        zlib.crc32(manifest_bytes) & 0xFFFFFFFF,
        0,
        hashlib.sha256(manifest_bytes).digest(),
    )
    return header + manifest_bytes + tail


def _patch(raw: bytes, offset: int, fmt: str, value: object) -> bytes:
    buf = bytearray(raw)
    struct.pack_into(fmt, buf, offset, value)
    return bytes(buf)


def _flip(raw: bytes, index: int) -> bytes:
    buf = bytearray(raw)
    buf[index] ^= 0x01
    return bytes(buf)


def _header_manifest_size(raw: bytes) -> int:
    return int(HEADER.unpack_from(raw, 0)[5])


class PeFuzzTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.base = _full_pe()

    def test_base_fixture_is_valid(self) -> None:
        converted = convert_pe_image("base.asi", self.base)
        self.assertEqual(converted.name, "base.asi")
        self.assertTrue(converted.relocs)
        self.assertTrue(converted.exports)
        self.assertTrue(converted.tls_callbacks)
        keys = [item["key"] for item in converted.imports]
        self.assertIn("kernel32!VirtualAlloc", keys)
        self.assertIn("kernel32!#12", keys)
        self.assertIn("kernel32!GetLastError", keys)
        self.assertTrue(any(w.startswith(NULL_IMPORT_WARNING) for w in converted.warnings))

    def test_pe_mutation_fuzz(self) -> None:
        for seed in range(1500):
            rng = random.Random(seed * 2654435761 + 0x9E3779B9)
            data = self.base
            rounds = 1 + rng.randrange(3)
            for _ in range(rounds):
                data = _mutate_bytes(rng, data)
            try:
                _exercise_pe(data)
            except PcmodError:
                pass
            except Exception as exc:  # noqa: BLE001 - any other error is a bug
                self.fail(
                    f"seed {seed}: unexpected {type(exc).__name__}: {exc} "
                    f"(input length {len(data)})"
                )

    def test_pe_random_bytes(self) -> None:
        rng = random.Random(0x5EED)
        prefixes = (
            b"",
            b"MZ",
            b"MZ" + b"\x00" * 58 + struct.pack("<I", 0x80),
            b"MZ" + b"\x00" * 58 + struct.pack("<I", 0x80) + b"PE\x00\x00",
            b"MZ" + b"\x00" * 58 + struct.pack("<I", 0) + b"PE\x00\x00",
        )
        for index in range(200):
            length = rng.randrange(0, 513)
            body = bytes(rng.randrange(256) for _ in range(length))
            data = prefixes[index % len(prefixes)] + body
            try:
                _exercise_pe(data)
            except PcmodError:
                pass
            except Exception as exc:  # noqa: BLE001
                self.fail(
                    f"random PE {index}: unexpected {type(exc).__name__}: {exc}"
                )


class PackageFuzzTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.tmp = Path(cls._tmp.name)
        cls.raw = _build_base_package(cls.tmp)
        cls.manifest_size = _header_manifest_size(cls.raw)
        read_package(cls.raw)  # sanity: the base package is valid

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def _run_package(self, data: bytes, label: object) -> None:
        try:
            _exercise_package(data)
        except Exception as exc:  # noqa: BLE001 - any non-PcmodError is a bug
            self.fail(
                f"{label}: unexpected {type(exc).__name__}: {exc} "
                f"(input length {len(data)})"
            )

    def test_package_mutation_fuzz(self) -> None:
        manifest_end = 80 + self.manifest_size
        for seed in range(600):
            rng = random.Random(0xC0DE + seed)
            data = self.raw
            rounds = 1 + rng.randrange(3)
            for _ in range(rounds):
                choice = rng.randrange(3)
                if choice == 0:
                    lo, hi = 0, 80
                elif choice == 1:
                    lo, hi = 80, manifest_end
                else:
                    lo, hi = 0, len(data)
                if hi <= lo:
                    lo, hi = 0, len(data)
                # Restrict the mutation to the chosen region.
                mutated = _mutate_bytes(rng, data[lo:hi])
                data = data[:lo] + mutated + data[hi:]
            self._run_package(data, f"seed {seed}")

    def test_package_random_bodies(self) -> None:
        rng = random.Random(0xBADF00D)
        for index in range(120):
            body = MAGIC + bytes(rng.randrange(256) for _ in range(rng.randrange(0, 220)))
            self._run_package(body, f"body {index}")
            if index % 3 == 0 and len(self.raw) > 200:
                cut = rng.randrange(80, len(self.raw))
                self._run_package(self.raw[:cut], f"truncated {index} at {cut}")


class ManifestFuzzTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.tmp = Path(cls._tmp.name)
        cls.raw = _build_base_package(cls.tmp)
        cls.manifest_size = _header_manifest_size(cls.raw)
        cls.manifest = json.loads(cls.raw[80 : 80 + cls.manifest_size].decode("utf-8"))
        cls.tail = cls.raw[80 + cls.manifest_size :]
        cls.base = cls.manifest

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def _assert_error(self, raw: bytes, expected: str | set[str]) -> None:
        codes = {expected} if isinstance(expected, str) else set(expected)
        with self.assertRaises(PcmodError) as ctx:
            read_package(raw)
        self.assertIn(
            ctx.exception.code,
            codes,
            msg=f"got {ctx.exception.code}: {ctx.exception}",
        )

    def _repack(self, mutate) -> bytes:
        obj = copy.deepcopy(self.base)
        result = mutate(obj)
        if result is not None:
            obj = result
        return _pack_raw_manifest(_canonical(obj), self.tail)

    def test_raw_json_attacks(self) -> None:
        cases = [
            ("empty-manifest", b"", {"BAD_HEADER"}),
            ("top-array", b"[]", {"MANIFEST_SCHEMA"}),
            ("top-number", b"123", {"MANIFEST_SCHEMA"}),
            ("syntax", b'{"format":', {"MANIFEST_JSON"}),
            ("duplicate-key", b'{"format":"rs-pcmod/1","format":"rs-pcmod/1"}', {"MANIFEST_JSON"}),
            (
                "float",
                b'{"format":"rs-pcmod/1","id":"x","name":"N","images":[],"files":[],"extra":1.5}',
                {"MANIFEST_JSON"},
            ),
            (
                "nan",
                b'{"format":"rs-pcmod/1","id":"x","name":"N","images":[],"files":[],"extra":NaN}',
                {"MANIFEST_JSON"},
            ),
            (
                "infinity",
                b'{"format":"rs-pcmod/1","id":"x","name":"N","images":[],"files":[],"extra":Infinity}',
                {"MANIFEST_JSON"},
            ),
            (
                "depth",
                (
                    '{"format":"rs-pcmod/1","id":"x","name":"N","images":[],"files":[],"x":'
                    + "[" * 7
                    + "0"
                    + "]" * 7
                    + "}"
                ).encode(),
                {"MANIFEST_SCHEMA"},
            ),
            ("bom", b"\xef\xbb\xbf{}", {"MANIFEST_JSON"}),
            ("invalid-utf8", b'{"format":"\xff"}', {"MANIFEST_JSON"}),
            ("trailing", b'{"format":"rs-pcmod/1"} x', {"MANIFEST_JSON"}),
        ]
        for label, manifest_bytes, expected in cases:
            with self.subTest(label=label):
                raw = _pack_raw_manifest(manifest_bytes, self.tail)
                self._assert_error(raw, expected)

    def test_manifest_schema_attacks(self) -> None:
        def first_image(m: dict) -> dict:
            return m["images"][0]

        def first_file(m: dict) -> dict:
            return m["files"][0]

        attacks: list[tuple[str, object, object]] = []

        def add(label: str, mutate, expected: object) -> None:
            attacks.append((label, mutate, expected))

        # Top-level object.
        add("missing-files", lambda m: m.pop("files"), "MANIFEST_SCHEMA")
        add("extra-top-key", lambda m: m.__setitem__("extra", 1), "MANIFEST_SCHEMA")
        add("bad-format", lambda m: m.__setitem__("format", "rs-pcmod/2"), "MANIFEST_SCHEMA")
        add("format-not-str", lambda m: m.__setitem__("format", 1), "MANIFEST_SCHEMA")
        add("empty-id", lambda m: m.__setitem__("id", ""), "MANIFEST_SCHEMA")
        add("one-char-id", lambda m: m.__setitem__("id", "x"), "MANIFEST_SCHEMA")
        add("uppercase-id", lambda m: m.__setitem__("id", "BadId"), "MANIFEST_SCHEMA")
        add("long-id", lambda m: m.__setitem__("id", "a" * 33), "MANIFEST_SCHEMA")
        add("empty-name", lambda m: m.__setitem__("name", ""), "MANIFEST_SCHEMA")
        add("long-name", lambda m: m.__setitem__("name", "N" * 65), "MANIFEST_SCHEMA")
        add("name-not-str", lambda m: m.__setitem__("name", 5), "MANIFEST_SCHEMA")
        add("generator-not-str", lambda m: m.__setitem__("generator", 5), "MANIFEST_SCHEMA")
        add("images-not-list", lambda m: m.__setitem__("images", {}), "MANIFEST_SCHEMA")
        add("files-not-list", lambda m: m.__setitem__("files", None), "MANIFEST_SCHEMA")

        # Image object.
        add("image-extra-key", lambda m: first_image(m).__setitem__("x", 1), "MANIFEST_SCHEMA")
        add("image-missing-exports", lambda m: first_image(m).pop("exports"), "MANIFEST_SCHEMA")
        add("image-size-zero", lambda m: first_image(m).__setitem__("image_size", 0), "MANIFEST_SCHEMA")
        add(
            "image-size-over-limit",
            lambda m: first_image(m).__setitem__("image_size", limits.MAX_IMAGE_SIZE + 1),
            "BAD_LIMIT",
        )
        add(
            "preferred-base-2^64",
            lambda m: first_image(m).__setitem__("preferred_base", 1 << 64),
            "MANIFEST_SCHEMA",
        )
        add(
            "entry-rva-at-end",
            lambda m: first_image(m).__setitem__("entry_rva", first_image(m)["image_size"]),
            "MANIFEST_SCHEMA",
        )
        add("image-size-bool", lambda m: first_image(m).__setitem__("image_size", True), "MANIFEST_SCHEMA")
        add("image-name-slash", lambda m: first_image(m).__setitem__("name", "a/b.asi"), "MANIFEST_SCHEMA")
        add("image-name-backslash", lambda m: first_image(m).__setitem__("name", "a\\b.asi"), "MANIFEST_SCHEMA")
        add("image-name-long", lambda m: first_image(m).__setitem__("name", "a" * 256), "MANIFEST_SCHEMA")
        add("flag-not-bool", lambda m: first_image(m)["flags"].__setitem__("has_entry", 1), "MANIFEST_SCHEMA")
        add("flag-missing", lambda m: first_image(m)["flags"].pop("loadable"), "MANIFEST_SCHEMA")
        add("flag-extra", lambda m: first_image(m)["flags"].__setitem__("x", True), "MANIFEST_SCHEMA")
        add("blob-missing-sha", lambda m: first_image(m)["blob"].pop("sha256"), "MANIFEST_SCHEMA")
        add(
            "blob-size-mismatch",
            lambda m: first_image(m)["blob"].__setitem__("size", first_image(m)["blob"]["size"] + 1),
            "MANIFEST_SCHEMA",
        )
        add(
            "blob-offset-negative",
            lambda m: first_image(m)["blob"].__setitem__("offset", -1),
            "MANIFEST_SCHEMA",
        )
        add(
            "blob-sha-uppercase",
            lambda m: first_image(m)["blob"].__setitem__("sha256", first_image(m)["blob"]["sha256"].upper()),
            "MANIFEST_SCHEMA",
        )
        add(
            "sections-limit",
            lambda m: first_image(m).__setitem__("sections", first_image(m)["sections"] * 97),
            "BAD_LIMIT",
        )
        add(
            "section-bad-flags",
            lambda m: first_image(m)["sections"][0].__setitem__("flags", 32),
            "MANIFEST_SCHEMA",
        )
        add(
            "section-rva-out",
            lambda m: first_image(m)["sections"][0].__setitem__("rva", first_image(m)["image_size"]),
            "MANIFEST_SCHEMA",
        )
        add(
            "section-span-out",
            lambda m: first_image(m)["sections"][0].__setitem__(
                "vsize", first_image(m)["image_size"] + 1
            ),
            "MANIFEST_SCHEMA",
        )
        add(
            "section-vsize-negative",
            lambda m: first_image(m)["sections"][0].__setitem__("vsize", -1),
            "MANIFEST_SCHEMA",
        )
        add(
            "relocs-duplicate",
            lambda m: first_image(m).__setitem__("relocs", [10240, 10240]),
            "MANIFEST_SCHEMA",
        )
        add(
            "relocs-descending",
            lambda m: first_image(m).__setitem__("relocs", [10240, 0]),
            "MANIFEST_SCHEMA",
        )
        add(
            "reloc-out-of-range",
            lambda m: first_image(m).__setitem__("relocs", [first_image(m)["image_size"] - 4]),
            "MANIFEST_SCHEMA",
        )
        add(
            "reloc-not-int",
            lambda m: first_image(m).__setitem__("relocs", ["10240"]),
            "MANIFEST_SCHEMA",
        )
        add(
            "tls-limit",
            lambda m: first_image(m).__setitem__("tls_callbacks", [0] * 257),
            "BAD_LIMIT",
        )
        add(
            "tls-out-of-range",
            lambda m: first_image(m).__setitem__("tls_callbacks", [first_image(m)["image_size"]]),
            "MANIFEST_SCHEMA",
        )
        add(
            "import-key-dot-dll",
            lambda m: first_image(m)["imports"][0].__setitem__("key", "kernel32.dll!VirtualAlloc"),
            "MANIFEST_SCHEMA",
        )
        add(
            "import-key-leading-zero-ordinal",
            lambda m: first_image(m)["imports"][0].__setitem__("key", "kernel32!#01"),
            "MANIFEST_SCHEMA",
        )
        add(
            "import-key-big-ordinal",
            lambda m: first_image(m)["imports"][0].__setitem__("key", "kernel32!#65536"),
            "MANIFEST_SCHEMA",
        )
        add(
            "import-iat-out-of-range",
            lambda m: first_image(m)["imports"][0].__setitem__(
                "iat_rva", first_image(m)["image_size"] - 4
            ),
            "MANIFEST_SCHEMA",
        )
        add(
            "import-group-too-long",
            lambda m: first_image(m)["imports"][0].__setitem__("group", "g" * 65),
            "MANIFEST_SCHEMA",
        )
        add(
            "import-covered-not-bool",
            lambda m: first_image(m)["imports"][0].__setitem__("covered", 1),
            "MANIFEST_SCHEMA",
        )
        add(
            "import-extra-key",
            lambda m: first_image(m)["imports"][0].__setitem__("x", True),
            "MANIFEST_SCHEMA",
        )
        add(
            "export-name-long",
            lambda m: first_image(m)["exports"][0].__setitem__("name", "E" * 256),
            "MANIFEST_SCHEMA",
        )
        add(
            "export-ordinal-big",
            lambda m: first_image(m)["exports"][0].__setitem__("ordinal", 65536),
            "MANIFEST_SCHEMA",
        )
        add(
            "export-rva-out",
            lambda m: first_image(m)["exports"][0].__setitem__("rva", first_image(m)["image_size"]),
            "MANIFEST_SCHEMA",
        )
        add("images-limit", lambda m: m.__setitem__("images", [
            {**copy.deepcopy(first_image(m)), "name": f"img{i:02d}.asi"} for i in range(limits.MAX_IMAGES + 1)
        ]), "BAD_LIMIT")
        add("images-unsorted", lambda m: m["images"].reverse(), "MANIFEST_SCHEMA")

        # File object.
        add("file-path-dotdot", lambda m: first_file(m).__setitem__("path", "../evil"), "MANIFEST_SCHEMA")
        add("file-path-absolute", lambda m: first_file(m).__setitem__("path", "/abs"), "MANIFEST_SCHEMA")
        add("file-path-backslash", lambda m: first_file(m).__setitem__("path", "a\\b"), "MANIFEST_SCHEMA")
        add("file-path-colon", lambda m: first_file(m).__setitem__("path", "C:foo"), "MANIFEST_SCHEMA")
        add("file-path-empty-part", lambda m: first_file(m).__setitem__("path", "a//b"), "MANIFEST_SCHEMA")
        add("file-path-long", lambda m: first_file(m).__setitem__("path", "x" * 241), "MANIFEST_SCHEMA")
        add("file-role-bad", lambda m: first_file(m).__setitem__("role", "weird"), "MANIFEST_SCHEMA")
        add("file-extra-key", lambda m: first_file(m).__setitem__("x", 1), "MANIFEST_SCHEMA")
        add(
            "files-unsorted",
            lambda m: m["files"].reverse(),
            "MANIFEST_SCHEMA",
        )
        add(
            "files-duplicate",
            lambda m: first_file(m).__setitem__("path", m["files"][1]["path"]),
            "MANIFEST_SCHEMA",
        )
        add(
            "file-size-bool",
            lambda m: first_file(m).__setitem__("size", False),
            "MANIFEST_SCHEMA",
        )

        for label, mutate, expected in attacks:
            with self.subTest(label=label):
                raw = self._repack(mutate)
                self._assert_error(raw, expected)

    def test_header_and_layout_attacks(self) -> None:
        raw = self.raw
        ms = self.manifest_size
        crc = int(HEADER.unpack_from(raw, 0)[6])
        first_offset = self.manifest["images"][0]["blob"]["offset"]

        header_cases: list[tuple[str, bytes, object]] = [
            ("empty", b"", "BAD_MAGIC"),
            ("short-magic", raw[:4], "BAD_MAGIC"),
            ("bad-magic", _flip(raw, 0), "BAD_MAGIC"),
            ("short-header", raw[:40], "BAD_HEADER"),
            ("bad-version", _patch(raw, 8, "<I", 2), "BAD_VERSION"),
            ("bad-header-size", _patch(raw, 12, "<I", 81), "BAD_HEADER"),
            ("bad-file-size", _patch(raw, 16, "<Q", len(raw) + 1), "BAD_SIZE"),
            ("bad-manifest-offset", _patch(raw, 24, "<Q", 72), "BAD_HEADER"),
            ("manifest-size-small", _patch(raw, 32, "<Q", 1), "BAD_HEADER"),
            (
                "manifest-size-big",
                _patch(raw, 32, "<Q", limits.MAX_MANIFEST_BYTES + 1),
                "MANIFEST_TOO_LARGE",
            ),
            ("bad-crc", _patch(raw, 40, "<I", crc ^ 1), "BAD_CRC"),
            ("bad-flags", _patch(raw, 44, "<I", 1), "BAD_HEADER"),
            ("bad-sha", _flip(raw, 48), "BAD_SHA256"),
            ("trailing-byte", raw + b"\x00", "BAD_SIZE"),
            ("manifest-flip", _flip(raw, 80 + 10), "BAD_CRC"),
            ("truncated-to-manifest", _patch(raw[: 80 + ms], 16, "<Q", 80 + ms), "BAD_BLOB_BOUNDS"),
        ]
        for label, data, expected in header_cases:
            with self.subTest(label=label):
                self._assert_error(data, expected)

        # Blob hash mismatch: only read_package(verify_hashes=True) rejects it.
        flipped = _flip(raw, first_offset)
        self._assert_error(flipped, "BAD_BLOB_HASH")
        pkg = read_package(flipped, verify_hashes=False)
        self.assertEqual(pkg.manifest["id"], "fuzz-pkg")

        # Padding bytes may hold any value; the reader skips them by offset.
        if first_offset > 80 + ms:
            padded = _flip(raw, 80 + ms)
            self.assertEqual(read_package(padded).manifest["id"], "fuzz-pkg")

        # Blob layout attacks with a schema-valid manifest. Each offset change
        # keeps the same decimal width, so the canonical manifest length and
        # the tail padding stay aligned and the intended layout error is hit.
        def shift_first(m: dict, delta: int) -> dict:
            m["images"][0]["blob"]["offset"] += delta
            return m

        def overlap_second(m: dict) -> dict:
            m["images"][1]["blob"]["offset"] -= 16
            return m

        layout_cases = [
            ("misaligned-offset", lambda m: shift_first(m, 8), {"BAD_BLOB_ALIGN"}),
            ("shifted-offset", lambda m: shift_first(m, 16), {"BAD_BLOB_BOUNDS"}),
            ("overlapping-blobs", overlap_second, {"BAD_BLOB_BOUNDS"}),
        ]
        for label, mutate, expected in layout_cases:
            with self.subTest(label=label):
                self._assert_error(self._repack(mutate), expected)


class DeterminismTests(unittest.TestCase):
    COVERED_IMPORTS = ("VirtualAlloc", "GetLastError", "HeapAlloc", "CloseHandle", "ExitProcess")

    def _make_random_mod(self, tmp: Path, index: int) -> tuple[Path, dict[str, bytes], dict[str, bytes]]:
        rng = random.Random(0xD37E0000 + index)
        mod = tmp / f"mod{index}"
        mod.mkdir()
        image_bytes: dict[str, bytes] = {}
        image_count = rng.randrange(0, 4)
        for j in range(image_count):
            mode = rng.randrange(3)
            imports = None
            if mode == 0:
                names = [rng.choice(self.COVERED_IMPORTS) for _ in range(rng.randrange(1, 3))]
                imports = [("kernel32.dll", names)]
            elif mode == 1:
                imports = [("kernel32.dll", ["VirtualAlloc", f"FakeApi{index}_{j}"])]
            kwargs: dict[str, object] = {"imports": imports}
            if rng.random() < 0.5:
                kwargs["exports"] = [(f"Export{j}", 0x1000)]
            if rng.random() < 0.6:
                kwargs["relocs"] = [0x2800, 0x2808]
            if rng.random() < 0.4:
                kwargs["tls_callbacks"] = [0x1000]
            ext = ".asi" if rng.random() < 0.5 else ".dll"
            name = f"mod_{index}_{j}{ext}"
            data = build_pe(**kwargs)
            (mod / name).write_bytes(data)
            image_bytes[name] = data

        file_bytes: dict[str, bytes] = {}
        blob = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 33)))
        (mod / "data").mkdir()
        targets: list[tuple[str, bytes]] = [("data/blob.bin", blob)]
        if rng.random() < 0.5:
            targets.append(("data/empty.bin", b""))
        if rng.random() < 0.5:
            targets.append(("VISE/script.luau", b"return 1\n"))
        if rng.random() < 0.5:
            targets.append(("VISE/plugins/helper.asi", b"helper-bytes"))
        if rng.random() < 0.5:
            targets.append(("Real Vehicles Pack/levels.o6tail.part1", b"pack-part"))
        for rel, content in targets:
            path = mod / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            file_bytes[rel] = content
        # Installer files are skipped and must not affect determinism.
        (mod / "install.bat").write_bytes(b"@echo off\r\n")
        (mod / "helper.exe").write_bytes(b"MZ-not-packed")
        return mod, image_bytes, file_bytes

    def test_convert_determinism_and_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            for index in range(15):
                with self.subTest(index=index):
                    mod, image_bytes, file_bytes = self._make_random_mod(tmp, index)
                    out1 = tmp / f"out{index}a.pcm"
                    out2 = tmp / f"out{index}b.pcm"
                    first = convert_mod(
                        mod, out1, mod_id=f"mod-{index:02d}", mod_name=f"Mod {index}"
                    )
                    second = convert_mod(
                        mod, out2, mod_id=f"mod-{index:02d}", mod_name=f"Mod {index}"
                    )
                    raw1 = out1.read_bytes()
                    raw2 = out2.read_bytes()
                    self.assertEqual(raw1, raw2)
                    self.assertEqual(first.exit_code, second.exit_code)

                    pkg = read_package(raw1)
                    names = [image["name"] for image in pkg.manifest["images"]]
                    self.assertEqual(names, sorted(image_bytes))
                    for idx, image in enumerate(pkg.manifest["images"]):
                        blob = pkg.image_blob(idx)
                        self.assertEqual(len(blob), image["image_size"])
                        self.assertEqual(blob[0x1000], 0xC3)
                        self.assertEqual(
                            image["flags"]["loadable"],
                            all(item["covered"] for item in image["imports"]),
                        )

                    all_loadable = all(
                        image["flags"]["loadable"] for image in pkg.manifest["images"]
                    )
                    self.assertEqual(first.exit_code, 0 if all_loadable else 3)
                    self.assertEqual(first.report["ok"], True)
                    self.assertEqual(first.report["exit_code"], first.exit_code)

                    expected_paths = sorted(file_bytes)
                    self.assertEqual([f["path"] for f in pkg.manifest["files"]], expected_paths)
                    for idx, entry in enumerate(pkg.manifest["files"]):
                        self.assertEqual(pkg.file_blob(idx), file_bytes[entry["path"]])

                    # Role checks for the known asset kinds.
                    roles = {f["path"]: f["role"] for f in pkg.manifest["files"]}
                    if "VISE/script.luau" in roles:
                        self.assertEqual(roles["VISE/script.luau"], "script")
                    if "VISE/plugins/helper.asi" in roles:
                        self.assertEqual(roles["VISE/plugins/helper.asi"], "plugin")
                    if "Real Vehicles Pack/levels.o6tail.part1" in roles:
                        self.assertEqual(
                            roles["Real Vehicles Pack/levels.o6tail.part1"], "vehicle_pack"
                        )


class CliRobustnessTests(unittest.TestCase):
    def _run_cli(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        proc = subprocess.run(
            [sys.executable, str(TOOL), *args],
            cwd=str(TOOL_DIR),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertNotIn("Traceback (most recent call last)", proc.stderr)
        return proc

    def _assert_json_error(self, proc: subprocess.CompletedProcess[str]) -> dict:
        try:
            obj = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            self.fail(f"stdout is not JSON: {exc}; stdout={proc.stdout!r} stderr={proc.stderr!r}")
        self.assertIsInstance(obj, dict)
        self.assertIs(obj.get("ok"), False)
        error = obj.get("error")
        self.assertIsInstance(error, dict)
        self.assertIsInstance(error.get("code"), str)
        self.assertIsInstance(error.get("message"), str)
        return obj

    def test_cli_malformed_mods(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)

            missing = tmp / "missing"
            out_missing = tmp / "missing.pcm"
            proc = self._run_cli(
                ["convert", str(missing), "--out", str(out_missing), "--json"]
            )
            self.assertEqual(proc.returncode, 2)
            self._assert_json_error(proc)
            self.assertFalse(out_missing.exists())

            bad_mod = tmp / "bad"
            bad_mod.mkdir()
            (bad_mod / "bad.asi").write_bytes(b"not a PE file")
            out_bad = tmp / "bad.pcm"
            proc = self._run_cli(["convert", str(bad_mod), "--out", str(out_bad), "--json"])
            self.assertEqual(proc.returncode, 2)
            self._assert_json_error(proc)
            self.assertFalse(out_bad.exists())

            trunc_mod = tmp / "trunc"
            trunc_mod.mkdir()
            (trunc_mod / "trunc.dll").write_bytes(b"MZ" + b"\x00" * 20)
            out_trunc = tmp / "trunc.pcm"
            proc = self._run_cli(
                ["convert", str(trunc_mod), "--out", str(out_trunc), "--json"]
            )
            self.assertEqual(proc.returncode, 2)
            self._assert_json_error(proc)
            self.assertFalse(out_trunc.exists())

    def test_cli_gap_mod(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            gap_mod = tmp / "gap"
            gap_mod.mkdir()
            (gap_mod / "gap.dll").write_bytes(
                build_pe(imports=[("kernel32.dll", ["TotallyFakeApi"])])
            )
            out = tmp / "gap.pcm"
            proc = self._run_cli(
                ["convert", str(gap_mod), "--out", str(out), "--json"]
            )
            self.assertEqual(proc.returncode, 3)
            self.assertNotIn("Traceback", proc.stderr)
            parsed = json.loads(proc.stdout)
            self.assertIsInstance(parsed, dict)
            self.assertEqual(parsed.get("exit_code"), 3)
            self.assertIn("kernel32!TotallyFakeApi", parsed.get("unknown_imports", []))
            self.assertTrue(out.exists())

            strict_out = tmp / "gap-strict.pcm"
            proc = self._run_cli(
                [
                    "convert",
                    str(gap_mod),
                    "--out",
                    str(strict_out),
                    "--strict",
                    "--json",
                ]
            )
            self.assertEqual(proc.returncode, 2)
            self._assert_json_error(proc)
            self.assertFalse(strict_out.exists())


if __name__ == "__main__":
    unittest.main()
