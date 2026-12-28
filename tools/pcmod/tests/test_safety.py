"""Mutation and safety tests for the PC mod converter (stdlib unittest only).

Rules checked here:
- Every hostile/corrupted PE or package input ends in a valid result or a
  PcmodError. No other exception type and no hang.
- The scanner only emits safe relative paths.
- Failed conversions never write or damage the output file.
"""

from __future__ import annotations

import random
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL_DIR = HERE.parent
TOOL = TOOL_DIR / "rs-pcmod"
if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from pe_builder import build_pe  # noqa: E402
from pcmod.assets import scan_mod_dir  # noqa: E402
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


def mutate(data: bytes, rng: random.Random) -> bytes:
    kind = rng.randrange(4)
    buf = bytearray(data)
    if not buf:
        return bytes(buf)
    if kind == 0:  # flip one byte
        i = rng.randrange(len(buf))
        buf[i] ^= 1 << rng.randrange(8)
        return bytes(buf)
    if kind == 1:  # truncate
        return bytes(buf[: rng.randrange(len(buf))])
    if kind == 2:  # insert random bytes
        i = rng.randrange(len(buf) + 1)
        n = rng.randrange(1, 9)
        blob = bytes(rng.randrange(256) for _ in range(n))
        return bytes(buf[:i]) + blob + bytes(buf[i:])
    # zero a 1..8 byte window
    i = rng.randrange(len(buf))
    n = min(rng.randrange(1, 9), len(buf) - i)
    buf[i : i + n] = b"\x00" * n
    return bytes(buf)


class PeMutationTests(unittest.TestCase):
    def _check_pe(self, data: bytes) -> None:
        try:
            pe = parse_pe(data)
        except PcmodError:
            return
        for fn in (parse_imports, parse_delay_imports, parse_exports, parse_relocs, parse_tls):
            try:
                fn(pe)
            except PcmodError:
                pass
        try:
            convert_pe_image("mut.asi", data)
        except PcmodError:
            pass

    def test_random_pe_mutations_only_named_errors(self) -> None:
        base = build_pe(
            imports=[("kernel32.dll", ["VirtualAlloc", "#12"]), ("user32.dll", ["MessageBoxA"])],
            exports=[("TestExport", 0x1000), ("OrdinalOnly", 2, 0x1000)],
            relocs=[0x2800, 0x2808],
            tls_callbacks=[0x1000],
            delay_imports=[("user32.dll", ["MessageBoxA"])],
        )
        # Base image itself must be accepted.
        self.assertTrue(convert_pe_image("mut.asi", base).blob)

        rng = random.Random(0xC0FFEE)
        started = time.monotonic()
        for i in range(900):
            data = mutate(base, rng)
            try:
                self._check_pe(data)
            except AssertionError:
                raise
            except Exception as exc:  # noqa: BLE001 - test fails on any non-PcmodError
                self.fail(f"mutation {i} raised {type(exc).__name__}: {exc}")
        self.assertLess(time.monotonic() - started, 20.0)

    def test_targeted_header_mutations(self) -> None:
        base = build_pe(imports=[("kernel32.dll", ["VirtualAlloc"])], relocs=[0x2800])
        samples = [b"", b"MZ", b"MZ" + b"\x00" * 10, b"P" * 200]
        samples.append(base[:0x3C])  # truncated before e_lfanew
        for i in range(0, min(len(base), 0x300), 7):
            buf = bytearray(base)
            buf[i] = 0xFF
            samples.append(bytes(buf))
        for i, data in enumerate(samples):
            try:
                self._check_pe(data)
            except Exception as exc:  # noqa: BLE001
                self.fail(f"sample {i} raised {type(exc).__name__}: {exc}")


class PackageMutationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        mod = self.tmp / "mod"
        (mod / "data").mkdir(parents=True)
        (mod / "test.asi").write_bytes(
            build_pe(
                imports=[("kernel32.dll", ["VirtualAlloc"])],
                exports=[("TestExport", 0x1000)],
                relocs=[0x2800],
            )
        )
        (mod / "data" / "a.bin").write_bytes(b"hello-world")
        out = self.tmp / "base.pcm"
        result = convert_mod(mod, out, mod_id="base")
        self.assertEqual(result.exit_code, 0)
        self.pkg = out.read_bytes()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_valid_package_and_mutations(self) -> None:
        pkg = read_package(self.pkg)
        self.assertEqual(pkg.manifest["id"], "base")

        rng = random.Random(0xBADC0DE)
        for i in range(350):
            data = mutate(self.pkg, rng)
            try:
                read_package(data)
            except PcmodError:
                pass
            except Exception as exc:  # noqa: BLE001
                self.fail(f"package mutation {i} raised {type(exc).__name__}: {exc}")
            # verify_hashes=False must be at least as tolerant, never crash.
            try:
                read_package(data, verify_hashes=False)
            except PcmodError:
                pass
            except Exception as exc:  # noqa: BLE001
                self.fail(f"package mutation {i} (nohash) raised {type(exc).__name__}: {exc}")

    def test_targeted_header_corruption(self) -> None:
        import struct

        corruptions = {
            "bad magic": lambda b: b[:0] + b"XXXXXXXX" + b[8:],
            "bad version": lambda b: b[:8] + struct.pack("<I", 2) + b[12:],
            "bad header size": lambda b: b[:12] + struct.pack("<I", 64) + b[16:],
            "file size too big": lambda b: b[:16] + struct.pack("<Q", len(b) + 1) + b[24:],
            "manifest offset": lambda b: b[:24] + struct.pack("<Q", 64) + b[32:],
            "manifest size zero": lambda b: b[:32] + struct.pack("<Q", 0) + b[40:],
            "flags nonzero": lambda b: b[:44] + struct.pack("<I", 1) + b[48:],
            "append trailing byte": lambda b: b + b"\x00",
            "short file": lambda b: b[:40],
        }
        for label, change in corruptions.items():
            with self.subTest(label=label):
                with self.assertRaises(PcmodError):
                    read_package(change(self.pkg))


class InputSafetyTests(unittest.TestCase):
    def test_scanner_paths_are_relative_and_safe(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "mod"
            (root / "sub" / "deeper").mkdir(parents=True)
            (root / "sub" / "deeper" / "file.bin").write_bytes(b"x")
            (root / "a b.txt").write_bytes(b"x")
            (root / "top.asi").write_bytes(b"PE")
            scan = scan_mod_dir(root)
            resolved_root = root.resolve()
            for rel in [m.name for m in scan.modules] + [f.path for f in scan.files]:
                self.assertFalse(rel.startswith("/"))
                self.assertNotIn("\\", rel)
                self.assertNotIn(":", rel)
                self.assertNotIn("\x00", rel)
                parts = rel.split("/")
                self.assertTrue(all(p not in ("", ".", "..") for p in parts), rel)
            for asset in scan.files:
                full = (root / asset.path).resolve()
                self.assertTrue(full.is_relative_to(resolved_root), asset.path)

    def test_failed_conversion_leaves_no_output_and_keeps_existing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            bad_mod = tmp / "bad"
            bad_mod.mkdir()
            (bad_mod / "broken.asi").write_bytes(b"MZ" + b"\x00" * 64)

            fresh = tmp / "fresh.pcm"
            with self.assertRaises(PcmodError):
                convert_mod(bad_mod, fresh, mod_id="fresh")
            self.assertFalse(fresh.exists())

            existing = tmp / "existing.pcm"
            existing.write_bytes(b"keep-me")
            with self.assertRaises(PcmodError):
                convert_mod(bad_mod, existing, mod_id="existing", force=True)
            self.assertEqual(existing.read_bytes(), b"keep-me")

            gap_mod = tmp / "gap"
            gap_mod.mkdir()
            (gap_mod / "gap.dll").write_bytes(
                build_pe(imports=[("kernel32.dll", ["TotallyFakeApi"])])
            )
            strict = tmp / "strict.pcm"
            with self.assertRaises(PcmodError) as ctx:
                convert_mod(gap_mod, strict, mod_id="strict", strict=True)
            self.assertEqual(ctx.exception.code, "NOT_LOADABLE")
            self.assertFalse(strict.exists())

    def test_cli_invalid_arguments_leave_no_output(self) -> None:
        if not TOOL.is_file():
            self.fail(f"CLI launcher not found: {TOOL}")
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            mod = tmp / "mod"
            mod.mkdir()
            (mod / "m.asi").write_bytes(build_pe(imports=[("kernel32.dll", ["VirtualAlloc"])]))
            out = tmp / "out.pcm"
            for args in (
                ["convert", str(mod), "--out", str(out), "--id", "BAD ID"],
                ["convert", str(mod), "--out", str(out), "--name", "x" * 500],
            ):
                proc = subprocess.run(
                    [sys.executable, str(TOOL), *args],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                self.assertIn(proc.returncode, (1, 2), (proc.stdout, proc.stderr))
                self.assertNotIn("Traceback", proc.stderr)
                self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
