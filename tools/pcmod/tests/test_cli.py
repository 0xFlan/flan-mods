"""CLI tests for tools/pcmod/rs-pcmod (stdlib unittest only).

These tests run the real CLI as a subprocess so exit codes, stdout/stderr
separation and JSON shape match docs/contracts/RS-PCMOD.md section 7.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL_DIR = HERE.parent
TOOL = TOOL_DIR / "rs-pcmod"
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from pe_builder import build_pe  # noqa: E402

MAGIC = b"RSPCMOD1"


def run_cli(args: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        [sys.executable, str(TOOL), *args],
        cwd=str(cwd) if cwd is not None else str(TOOL_DIR),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if "Traceback (most recent call last)" in proc.stderr:
        raise AssertionError(f"CLI printed a traceback for {args!r}:\n{proc.stderr}")
    return proc


def parse_error_json(proc: subprocess.CompletedProcess[str]) -> dict:
    for text in (proc.stdout, proc.stderr):
        candidate = text.strip()
        if not candidate:
            continue
        try:
            obj = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and obj.get("ok") is False:
            return obj
    raise AssertionError(
        f"no JSON error object found; stdout={proc.stdout!r} stderr={proc.stderr!r}"
    )


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        if not TOOL.is_file():
            self.fail(f"CLI launcher not found: {TOOL}")
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.mod = self.tmp / "mod"
        (self.mod / "data").mkdir(parents=True)
        pe = build_pe(
            imports=[("kernel32.dll", ["VirtualAlloc"])],
            exports=[("TestExport", 0x1000)],
            relocs=[0x2800],
            tls_callbacks=[0x1000],
        )
        (self.mod / "test.asi").write_bytes(pe)
        (self.mod / "data" / "asset.bin").write_bytes(b"asset-bytes")
        (self.mod / "readme.txt").write_text("hello", encoding="utf-8")

        self.gap_mod = self.tmp / "gap"
        self.gap_mod.mkdir()
        gap_pe = build_pe(imports=[("kernel32.dll", ["TotallyFakeApi"])])
        (self.gap_mod / "gap.dll").write_bytes(gap_pe)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # -- help / usage -----------------------------------------------------

    def test_help_lists_commands(self) -> None:
        proc = run_cli(["--help"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for word in ("inspect", "convert", "verify", "report", "plan"):
            self.assertIn(word, proc.stdout)

    def test_usage_errors_exit_1(self) -> None:
        cases = [
            [],
            ["frobnicate"],
            ["convert", str(self.mod)],  # missing --out
            ["inspect"],
            ["verify"],
            ["report"],
            ["plan"],
        ]
        for args in cases:
            with self.subTest(args=args):
                proc = run_cli(args)
                self.assertEqual(proc.returncode, 1, (proc.stdout, proc.stderr))
                self.assertNotIn("Traceback", proc.stderr)

    def test_bad_id_and_name_exit_1(self) -> None:
        out = self.tmp / "x.pcm"
        for extra in (
            ["--id", "BAD ID"],
            ["--id", "UPPER"],
            ["--id", "a"],
            ["--name", ""],
        ):
            with self.subTest(extra=extra):
                proc = run_cli(["convert", str(self.mod), "--out", str(out), *extra])
                self.assertEqual(proc.returncode, 1, (proc.stdout, proc.stderr))
                self.assertFalse(out.exists())

    # -- inspect ----------------------------------------------------------

    def test_inspect_directory(self) -> None:
        proc = run_cli(["inspect", str(self.mod)])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(proc.stdout.strip())
        proc_json = run_cli(["inspect", str(self.mod), "--json"])
        self.assertEqual(proc_json.returncode, 0, proc_json.stderr)
        obj = json.loads(proc_json.stdout)
        self.assertIs(obj.get("ok"), True)
        self.assertIn("kind", obj)

    def test_inspect_pe_file(self) -> None:
        pe_file = self.mod / "test.asi"
        proc = run_cli(["inspect", str(pe_file)])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(proc.stdout.strip())
        proc_json = run_cli(["inspect", str(pe_file), "--json"])
        self.assertEqual(proc_json.returncode, 0, proc_json.stderr)
        obj = json.loads(proc_json.stdout)
        self.assertIs(obj.get("ok"), True)
        self.assertIn("kind", obj)

    def test_inspect_invalid_pe(self) -> None:
        bad = self.tmp / "bad.asi"
        bad.write_bytes(b"MZ" + b"\x00" * 100)
        proc = run_cli(["inspect", str(bad)])
        self.assertEqual(proc.returncode, 2, (proc.stdout, proc.stderr))
        proc_json = run_cli(["inspect", str(bad), "--json"])
        self.assertEqual(proc_json.returncode, 2)
        err = parse_error_json(proc_json)
        self.assertIs(err["ok"], False)
        self.assertIn("code", err["error"])
        self.assertTrue(err["error"]["message"])

    # -- convert ----------------------------------------------------------

    def test_convert_covered_text(self) -> None:
        out = self.tmp / "covered.pcm"
        proc = run_cli(
            ["convert", str(self.mod), "--out", str(out), "--id", "covered", "--name", "Covered Mod"]
        )
        self.assertEqual(proc.returncode, 0, (proc.stdout, proc.stderr))
        self.assertTrue(out.is_file())
        self.assertEqual(out.read_bytes()[:8], MAGIC)
        self.assertTrue(proc.stdout.strip())

    def test_convert_json_and_package_inspect_verify_report(self) -> None:
        out = self.tmp / "covered.pcm"
        proc = run_cli(
            ["convert", str(self.mod), "--out", str(out), "--id", "covered", "--json"]
        )
        self.assertEqual(proc.returncode, 0, (proc.stdout, proc.stderr))
        report = json.loads(proc.stdout)
        self.assertIs(report.get("ok"), True)
        self.assertIs(report.get("loadable"), True)
        self.assertEqual(report.get("exit_code"), 0)
        self.assertEqual(report.get("unknown_imports"), [])
        self.assertEqual(report["totals"]["images"], 1)
        self.assertGreaterEqual(report["totals"]["files"], 1)

        # inspect of a package
        proc_inspect = run_cli(["inspect", str(out), "--json"])
        self.assertEqual(proc_inspect.returncode, 0, proc_inspect.stderr)
        obj = json.loads(proc_inspect.stdout)
        self.assertIs(obj.get("ok"), True)
        self.assertIn("kind", obj)

        # verify
        proc_verify = run_cli(["verify", str(out)])
        self.assertEqual(proc_verify.returncode, 0, proc_verify.stderr)
        self.assertIn("ok", proc_verify.stdout.lower())
        proc_verify_json = run_cli(["verify", str(out), "--json"])
        self.assertEqual(proc_verify_json.returncode, 0, proc_verify_json.stderr)
        verify_obj = json.loads(proc_verify_json.stdout)
        self.assertIs(verify_obj.get("ok"), True)

        # report
        proc_report = run_cli(["report", str(out)])
        self.assertEqual(proc_report.returncode, 0, proc_report.stderr)
        self.assertTrue(proc_report.stdout.strip())
        proc_report_json = run_cli(["report", str(out), "--json"])
        self.assertEqual(proc_report_json.returncode, 0, proc_report_json.stderr)
        report_obj = json.loads(proc_report_json.stdout)
        self.assertIn("images", report_obj)
        self.assertIn("unknown_imports", report_obj)
        self.assertTrue(report_obj.get("loadable"))

    def test_convert_is_deterministic(self) -> None:
        out_a = self.tmp / "a.pcm"
        out_b = self.tmp / "b.pcm"
        common = ["--id", "same", "--name", "Same"]
        proc_a = run_cli(["convert", str(self.mod), "--out", str(out_a), *common, "--json"])
        proc_b = run_cli(["convert", str(self.mod), "--out", str(out_b), *common, "--json"])
        self.assertEqual(proc_a.returncode, 0, proc_a.stderr)
        self.assertEqual(proc_b.returncode, 0, proc_b.stderr)
        self.assertEqual(out_a.read_bytes(), out_b.read_bytes())

    def test_convert_gap_exit_3_json(self) -> None:
        out = self.tmp / "gap.pcm"
        proc = run_cli(["convert", str(self.gap_mod), "--out", str(out), "--json"])
        self.assertEqual(proc.returncode, 3, (proc.stdout, proc.stderr))
        self.assertTrue(out.is_file())
        report = json.loads(proc.stdout)
        self.assertIn("kernel32!TotallyFakeApi", report["unknown_imports"])
        self.assertIs(report["loadable"], False)
        self.assertEqual(report["exit_code"], 3)

        # report command on a gap package still exits 0
        proc_report = run_cli(["report", str(out), "--json"])
        self.assertEqual(proc_report.returncode, 0, proc_report.stderr)
        gap_report = json.loads(proc_report.stdout)
        self.assertIn("kernel32!TotallyFakeApi", gap_report["unknown_imports"])
        self.assertIs(gap_report["loadable"], False)

    def test_convert_strict_gap_exit_2_no_package(self) -> None:
        out = self.tmp / "strict.pcm"
        proc = run_cli(
            ["convert", str(self.gap_mod), "--out", str(out), "--strict", "--json"]
        )
        self.assertEqual(proc.returncode, 2, (proc.stdout, proc.stderr))
        self.assertFalse(out.exists())
        err = parse_error_json(proc)
        self.assertIs(err["ok"], False)
        self.assertEqual(err["error"]["code"], "NOT_LOADABLE")
        self.assertTrue(err["error"]["message"])

    def test_convert_existing_output_requires_force(self) -> None:
        out = self.tmp / "exists.pcm"
        out.write_bytes(b"old-data")
        proc = run_cli(["convert", str(self.mod), "--out", str(out)])
        self.assertEqual(proc.returncode, 2, (proc.stdout, proc.stderr))
        self.assertEqual(out.read_bytes(), b"old-data")

        proc_json = run_cli(["convert", str(self.mod), "--out", str(out), "--json"])
        self.assertEqual(proc_json.returncode, 2)
        err = parse_error_json(proc_json)
        self.assertEqual(err["error"]["code"], "OUTPUT_EXISTS")

        proc_force = run_cli(["convert", str(self.mod), "--out", str(out), "--force"])
        self.assertEqual(proc_force.returncode, 0, (proc_force.stdout, proc_force.stderr))
        self.assertEqual(out.read_bytes()[:8], MAGIC)

    def test_convert_missing_input_exit_2(self) -> None:
        out = self.tmp / "missing.pcm"
        missing = self.tmp / "does-not-exist"
        proc = run_cli(["convert", str(missing), "--out", str(out), "--json"])
        self.assertEqual(proc.returncode, 2, (proc.stdout, proc.stderr))
        self.assertFalse(out.exists())
        err = parse_error_json(proc)
        self.assertIs(err["ok"], False)
        self.assertEqual(err["error"]["code"], "INPUT_NOT_FOUND")

    def test_convert_failure_leaves_no_output(self) -> None:
        bad_mod = self.tmp / "badmod"
        bad_mod.mkdir()
        (bad_mod / "broken.asi").write_bytes(b"MZ" + b"\x00" * 64)
        out = self.tmp / "broken.pcm"
        proc = run_cli(["convert", str(bad_mod), "--out", str(out)])
        self.assertEqual(proc.returncode, 2, (proc.stdout, proc.stderr))
        self.assertFalse(out.exists())
        # no temporary files left behind
        leftovers = [p.name for p in self.tmp.iterdir() if p.name.startswith(".pcm-")]
        self.assertEqual(leftovers, [])

    # -- verify corrupt input --------------------------------------------

    def test_verify_corrupted_package_exit_2(self) -> None:
        out = self.tmp / "covered.pcm"
        proc = run_cli(["convert", str(self.mod), "--out", str(out), "--id", "covered"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = bytearray(out.read_bytes())
        # Flip one byte in the manifest region (after the 80-byte header).
        data[90] ^= 0xFF
        bad = self.tmp / "corrupt.pcm"
        bad.write_bytes(bytes(data))

        proc_bad = run_cli(["verify", str(bad)])
        self.assertEqual(proc_bad.returncode, 2, (proc_bad.stdout, proc_bad.stderr))
        proc_bad_json = run_cli(["verify", str(bad), "--json"])
        self.assertEqual(proc_bad_json.returncode, 2)
        err = parse_error_json(proc_bad_json)
        self.assertIs(err["ok"], False)
        self.assertTrue(err["error"]["code"])

        # Truncated package.
        truncated = self.tmp / "truncated.pcm"
        truncated.write_bytes(out.read_bytes()[:-10])
        proc_trunc = run_cli(["verify", str(truncated)])
        self.assertEqual(proc_trunc.returncode, 2)

    def test_verify_missing_file_nonzero_no_traceback(self) -> None:
        proc = run_cli(["verify", str(self.tmp / "nope.pcm")])
        self.assertIn(proc.returncode, (2, 4), (proc.stdout, proc.stderr))
        self.assertNotIn("Traceback", proc.stderr)


if __name__ == "__main__":
    unittest.main()
