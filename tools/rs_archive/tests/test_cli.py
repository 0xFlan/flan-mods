import contextlib
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from rs_archive import __version__, cli
from rs_archive.rpf9.archive import open_fixture
from rs_archive.testing import make_fixture_archive
from tests.helpers import build_key_shape_elf, build_self

PKG_ROOT = Path(__file__).resolve().parents[1]


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name)
        self.fixture = self.tmp / "fixture.rpf"
        self.fixture.write_bytes(make_fixture_archive())
        self.arc = open_fixture(self.fixture.read_bytes())
        self.hello = self.arc.get_entry("data/text/hello.txt")
        self.new_hello = self.tmp / "new_hello.bin"
        self.new_hello.write_bytes(b"Jello, retail world!\n")
        self.bad_len = self.tmp / "short.bin"
        self.bad_len.write_bytes(b"short")
        self.self_plain = self.tmp / "plain.self"
        self.self_plain.write_bytes(build_self())
        self.self_enc = self.tmp / "enc.self"
        self.self_enc.write_bytes(build_self(encrypted=True))
        self.key_elf = self.tmp / "keys.elf"
        self.key_elf.write_bytes(build_key_shape_elf()[0])
        self.garbage = self.tmp / "garbage.bin"
        self.garbage.write_bytes(b"garbage-data-not-an-elf" * 4)

    def test_self_info(self):
        rc, out, err = run_cli(["self", "info", str(self.self_plain)])
        self.assertEqual(rc, 0, err)
        obj = json.loads(out)
        self.assertEqual(obj["format"], "SELF")
        self.assertTrue(obj["plaintext"])
        self.assertEqual(obj["paid"], "0x0123456789abcdef")
        self.assertTrue(obj["xo_eligible"])
        rc, out, _ = run_cli(["self", "info", str(self.self_enc)])
        self.assertEqual(rc, 0)
        self.assertFalse(json.loads(out)["plaintext"])
        rc, _, err = run_cli(["self", "info", str(self.garbage)])
        self.assertEqual(rc, 5)
        self.assertIn("format", err)

    def test_keys_scan(self):
        rc, out, err = run_cli(["keys", "scan", str(self.key_elf)])
        self.assertEqual(rc, 0, err)
        obj = json.loads(out)
        self.assertFalse(obj["key_material_printed"])
        self.assertGreaterEqual(len(obj["key_record_candidates"]), 3)
        self.assertNotIn("TEST-ONLY-FAKE-BLOB", out)
        rc, out, _ = run_cli(["keys", "scan", str(self.self_plain)])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["key_record_candidates"], [])
        rc, _, _ = run_cli(["keys", "scan", str(self.self_enc)])
        self.assertEqual(rc, 4)
        rc, _, _ = run_cli(["keys", "scan", "--elf-only", str(self.self_plain)])
        self.assertEqual(rc, 4)

    def test_rpf9_info_requires_fixture_flag(self):
        rc, out, err = run_cli(["rpf9", "info", str(self.fixture)])
        self.assertEqual(rc, 4)
        self.assertEqual(out, "")
        self.assertIn("not implemented", err.lower())
        rc, out, err = run_cli(["rpf9", "info", str(self.fixture), "--fixture"])
        self.assertEqual(rc, 0, err)
        obj = json.loads(out)
        self.assertEqual(obj["archive"]["entry_count"], 5)
        self.assertTrue(obj["verify"]["ok"])

    def test_rpf9_verify_and_tamper(self):
        rc, out, err = run_cli(["rpf9", "verify", str(self.fixture), "--fixture"])
        self.assertEqual(rc, 0, err)
        self.assertTrue(json.loads(out)["ok"])
        bad = bytearray(self.fixture.read_bytes())
        bad[self.hello.data_offset] = 3  # break zero lead
        bad_path = self.tmp / "bad_lead.rpf"
        bad_path.write_bytes(bytes(bad))
        rc, out, _ = run_cli(["rpf9", "verify", str(bad_path), "--fixture"])
        self.assertEqual(rc, 5)
        self.assertFalse(json.loads(out)["ok"])

    def test_plan_patch_and_patch(self):
        rc, out, err = run_cli([
            "rpf9", "plan-patch", "--source", str(self.fixture),
            "--entry", "data/text/hello.txt", "--with", str(self.new_hello), "--fixture",
        ])
        self.assertEqual(rc, 0, err)
        obj = json.loads(out)
        self.assertFalse(obj["applied"])
        self.assertEqual(obj["plan"]["entry"], "data/text/hello.txt")

        out_path = self.tmp / "patched.rpf"
        rc, out, err = run_cli([
            "rpf9", "patch", "--source", str(self.fixture),
            "--entry", "data/text/hello.txt", "--with", str(self.new_hello),
            "--out", str(out_path), "--fixture",
        ])
        self.assertEqual(rc, 0, err)
        obj = json.loads(out)
        self.assertTrue(obj["applied"])
        self.assertEqual(obj["output"]["sha256"], hashlib.sha256(out_path.read_bytes()).hexdigest())
        self.assertEqual(len(out_path.read_bytes()), len(self.fixture.read_bytes()))
        reopened = open_fixture(out_path.read_bytes())
        self.assertEqual(
            reopened.entry_payload(reopened.get_entry("data/text/hello.txt")),
            b"Jello, retail world!\n",
        )

        # Refuses to overwrite an existing output.
        rc, _, err = run_cli([
            "rpf9", "patch", "--source", str(self.fixture),
            "--entry", "data/text/hello.txt", "--with", str(self.new_hello),
            "--out", str(out_path), "--fixture",
        ])
        self.assertEqual(rc, 3)
        self.assertIn("OUTPUT_EXISTS", err)

        # Refusal produces no output file.
        out2 = self.tmp / "should_not_exist.rpf"
        rc, _, err = run_cli([
            "rpf9", "patch", "--source", str(self.fixture),
            "--entry", "data/text/hello.txt", "--with", str(self.bad_len),
            "--out", str(out2), "--fixture",
        ])
        self.assertEqual(rc, 3)
        self.assertIn("DECODED_SIZE_CHANGED", err)
        self.assertFalse(out2.exists())

        # Patch without --fixture is refused before any read/write.
        out3 = self.tmp / "real_mode.rpf"
        rc, _, err = run_cli([
            "rpf9", "patch", "--source", str(self.fixture),
            "--entry", "data/text/hello.txt", "--with", str(self.new_hello),
            "--out", str(out3),
        ])
        self.assertEqual(rc, 4)
        self.assertFalse(out3.exists())

    def test_module_entrypoint_subprocess(self):
        proc = subprocess.run(
            [sys.executable, "-m", "rs_archive", "--version"],
            cwd=str(PKG_ROOT), capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(__version__, proc.stdout)


if __name__ == "__main__":
    unittest.main()
