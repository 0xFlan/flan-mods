"""Tests for rs-declvalidate (stdlib only)."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TOOL = ROOT / "tools" / "rsmod" / "rs-declvalidate"
EXAMPLE = ROOT / "examples" / "mods" / "demo_trainer.json"


def minimal(mod_id="tiny"):
    return {
        "format": "rs-mod-decl/1",
        "id": mod_id,
        "name": "Tiny",
        "version": "1.0.0",
        "author": "Tester",
        "capabilities": ["player"],
        "page": {
            "title": "Tiny",
            "items": [
                {
                    "type": "action",
                    "id": "heal",
                    "label": "Heal",
                    "actions": [{"call": "player.heal", "args": [10]}],
                }
            ],
        },
    }


class DeclValidateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def run_tool(self, path):
        return subprocess.run(
            [sys.executable, str(TOOL), str(path)],
            capture_output=True,
            text=True,
        )

    def write(self, doc, name="tiny.json"):
        path = self.dir / name
        path.write_text(json.dumps(doc), encoding="utf-8")
        return path

    def test_example_valid(self):
        p = self.run_tool(EXAMPLE)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("OK:", p.stdout)

    def test_minimal_valid(self):
        p = self.run_tool(self.write(minimal()))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_rejects_common_errors(self):
        cases = []
        doc = minimal()
        doc["extra"] = 1
        cases.append(doc)
        doc = minimal()
        doc["capabilities"] = ["config"]
        cases.append(doc)  # call capability missing
        doc = minimal()
        doc["page"]["items"][0]["actions"] = [{"call": "player.heal", "args": [99999]}]
        cases.append(doc)
        doc = minimal()
        doc["page"]["items"][0]["actions"] = [{"call": "player.heal", "args": [1.5]}]
        cases.append(doc)
        doc = minimal()
        doc["id"] = "BadId"
        cases.append(doc)
        doc = minimal()
        doc["page"]["items"][0]["type"] = "toggle"
        cases.append(doc)  # toggle without config
        for i, bad in enumerate(cases):
            path = self.write(bad, "tiny.json")
            p = self.run_tool(path)
            self.assertEqual(p.returncode, 1, f"case {i}: {p.stdout}{p.stderr}")
            self.assertIn("INVALID:", p.stdout)

    def test_rejects_duplicate_key(self):
        path = self.dir / "tiny.json"
        path.write_text(
            '{"format":"rs-mod-decl/1","format":"rs-mod-decl/1"}', encoding="utf-8"
        )
        p = self.run_tool(path)
        self.assertEqual(p.returncode, 1)
        self.assertIn("duplicate", p.stdout)

    def test_rejects_filename_mismatch(self):
        p = self.run_tool(self.write(minimal("tiny"), "other.json"))
        self.assertEqual(p.returncode, 1)
        self.assertIn("file name", p.stdout)

    def test_usage(self):
        p = subprocess.run([sys.executable, str(TOOL)], capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)


if __name__ == "__main__":
    unittest.main()
