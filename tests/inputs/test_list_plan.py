"""Tests for I0 listing, planning, read-only wrapper, and refusals."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import ftp_fixture as fx
from ftp_fixture import ConnectRecorder, FakeFTP, WRITE_VERBS, inputs, run_cli


class ListingPlanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="rs-inputs-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_readonly_ftp_wrapper_blocks_write_verbs_and_non_anonymous(self) -> None:
        ftp = inputs.ReadOnlyFTP()
        for command in (
            "STOR x", "STOU x", "APPE x", "DELE x", "RNFR x", "RNTO y",
            "MKD d", "RMD d", "SITE CHMOD 777 x", "CHMOD 777 x", "ALLO 1",
            "NOOP\r\nSTOR x",
        ):
            with self.assertRaises(inputs.ReadOnlyViolation, msg=command):
                ftp.putline(command)
        self.assertEqual(ftp.command_log, [])
        with self.assertRaises(inputs.ReadOnlyViolation):
            ftp.login("a-user", "a-pass")
        with self.assertRaises(inputs.ReadOnlyViolation):
            ftp.set_pasv(False)
        self.assertTrue(WRITE_VERBS.isdisjoint(inputs.ALLOWED_FTP_VERBS))

    def test_listing_recursive_mlsd_report_and_command_log(self) -> None:
        tree = fx.make_listing_tree()
        fake = FakeFTP(tree)
        recorder = ConnectRecorder(fake)
        listing = self.tmp / "i0-listing.json"
        rc, out, err = run_cli(
            ["list", "--host", "fake.test", "--port", "2121", "--out", str(listing)],
            connect_fn=recorder,
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(err, "")
        summary = fx.parse_out(out)
        self.assertTrue(summary["ok"])
        self.assertTrue(summary["complete"])
        self.assertIn("mlsd", summary["method"])
        self.assertEqual(summary["stats"]["files"], len(tree))
        self.assertEqual(summary["stats"]["bytes"], sum(len(data) for data in tree.values()))

        report = fx.read_json(listing)
        self.assertEqual(report["schema"], inputs.SCHEMA_LISTING)
        self.assertEqual(report["remote_root"], inputs.REMOTE_ROOT)
        self.assertTrue(report["read_only"])
        self.assertTrue(report["complete"])
        self.assertEqual(report["errors"], [])
        entries = report["entries"]
        paths = [entry["path"] for entry in entries]
        self.assertEqual(paths, sorted(paths))
        self.assertNotIn(".", paths)
        self.assertNotIn("..", paths)
        by_path = {entry["path"]: entry for entry in entries}
        self.assertEqual(by_path["eboot.bin"], {"path": "eboot.bin", "type": "file", "size": 5000})
        self.assertEqual(by_path["data"], {"path": "data", "type": "dir", "size": None})
        self.assertEqual(
            by_path["data/levels/americas/vehicles/vehicles_cars_02.rpf"]["size"], 3000
        )
        self.assertEqual(report["stats"]["entries"], len(entries))
        self.assertEqual(report["stats"]["files"], len(tree))

        self.assertEqual(recorder.calls, [("fake.test", 2121, 30.0)])
        self.assertTrue(set(fake.verbs).issubset(inputs.ALLOWED_FTP_VERBS))
        self.assertIn("CWD", fake.verbs)
        self.assertIn("MLSD", fake.verbs)
        self.assertIn("QUIT", fake.verbs)
        self.assertNotIn("RETR", fake.verbs)
        self.assertTrue(WRITE_VERBS.isdisjoint(fake.verbs))
        self.assertTrue(fake.quit_called and fake.closed)

    def test_list_dry_run_never_connects_or_writes(self) -> None:
        recorder = ConnectRecorder(None)
        listing = self.tmp / "i0-listing.json"
        rc, out, err = run_cli(["list", "--dry-run", "--out", str(listing)], connect_fn=recorder)
        self.assertEqual(rc, 0, err)
        self.assertEqual(recorder.calls, [])
        self.assertFalse(listing.exists())
        summary = fx.parse_out(out)
        self.assertTrue(summary["dry_run"])
        self.assertTrue(summary["would_connect"])
        self.assertEqual(summary["remote_root"], inputs.REMOTE_ROOT)

    def test_list_refuses_overwrite_unless_force(self) -> None:
        listing = self.tmp / "i0-listing.json"
        listing.write_text("OLD", encoding="utf-8")
        recorder = ConnectRecorder(None)
        rc, out, err = run_cli(["list", "--out", str(listing)], connect_fn=recorder)
        self.assertEqual(rc, inputs.EXIT_REFUSED)
        self.assertEqual(fx.parse_err(err)["error"]["code"], "OUTPUT_EXISTS")
        self.assertEqual(recorder.calls, [])
        self.assertEqual(listing.read_text(encoding="utf-8"), "OLD")

        fake = FakeFTP(fx.make_listing_tree())
        rc, out, err = run_cli(
            ["list", "--out", str(listing), "--force"],
            connect_fn=ConnectRecorder(fake),
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(fx.read_json(listing)["schema"], inputs.SCHEMA_LISTING)

    def test_list_falls_back_to_list_when_mlsd_unsupported(self) -> None:
        tree = fx.make_listing_tree()
        fake = FakeFTP(tree, mlsd_unsupported=True)
        listing = self.tmp / "listing.json"
        rc, out, err = run_cli(
            ["list", "--out", str(listing)], connect_fn=ConnectRecorder(fake)
        )
        self.assertEqual(rc, 0, err)
        summary = fx.parse_out(out)
        self.assertEqual(summary["method"], "list")
        self.assertEqual(summary["stats"]["files"], len(tree))
        report = fx.read_json(listing)
        by_path = {entry["path"]: entry for entry in report["entries"]}
        self.assertEqual(by_path["data/effects/b.zmt"]["size"], 600)
        self.assertEqual(by_path["app0"]["type"], "dir")
        self.assertIn("LIST", fake.verbs)
        self.assertTrue(set(fake.verbs).issubset(inputs.ALLOWED_FTP_VERBS))

    def test_list_network_decode_error_is_json_error(self) -> None:
        def connect(*_args, **_kwargs):
            raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid byte")

        listing = self.tmp / "listing.json"
        rc, out, err = run_cli(["list", "--out", str(listing)], connect_fn=connect)
        self.assertEqual(rc, inputs.EXIT_FTP)
        self.assertEqual(fx.parse_err(err)["error"]["code"], "FTP_CONNECT_FAILED")
        self.assertFalse(listing.exists())

    def test_list_bad_size_reply_marks_listing_incomplete(self) -> None:
        class BadSizeFTP(FakeFTP):
            def size(self, path):
                self._log("SIZE")
                self.size_paths.append(path)
                raise ValueError("bad size reply")

        fake = BadSizeFTP(fx.make_listing_tree(), mlsd_no_size=True)
        listing = self.tmp / "listing.json"
        rc, out, err = run_cli(["list", "--out", str(listing)], connect_fn=ConnectRecorder(fake))
        self.assertEqual(rc, inputs.EXIT_FTP)
        report = fx.read_json(listing)
        self.assertFalse(report["complete"])
        files = [entry for entry in report["entries"] if entry["type"] == "file"]
        self.assertTrue(all(entry["size"] is None for entry in files))
        self.assertTrue(any("SIZE failed" in item["error"] for item in report["errors"]))
        plan = self.tmp / "bad-size-plan.json"
        rc, out, err = run_cli(["plan", "--listing", str(listing), "--out", str(plan)])
        self.assertEqual(rc, 0, err)
        self.assertEqual(fx.read_json(plan)["status"], "NO_GO_INCOMPLETE_LISTING")

    def test_list_records_partial_subdir_error_and_returns_exit_4(self) -> None:
        import ftplib

        class FailDirFTP(FakeFTP):
            def mlsd(self, path="."):
                if path == "data/audio":
                    self._log("MLSD")
                    raise ftplib.error_perm("550 permission denied")
                return super().mlsd(path)

        fake = FailDirFTP(fx.make_listing_tree())
        listing = self.tmp / "listing.json"
        rc, out, err = run_cli(["list", "--out", str(listing)], connect_fn=ConnectRecorder(fake))
        self.assertEqual(rc, inputs.EXIT_FTP, err)
        self.assertTrue(listing.exists())
        report = fx.read_json(listing)
        self.assertFalse(report["complete"])
        self.assertTrue(any(item["path"] == "data/audio" for item in report["errors"]))

    def test_list_uses_size_when_mlsd_omits_size(self) -> None:
        tree = fx.make_listing_tree()
        fake = FakeFTP(tree, mlsd_no_size=True)
        listing = self.tmp / "listing.json"
        rc, out, err = run_cli(
            ["list", "--out", str(listing)], connect_fn=ConnectRecorder(fake)
        )
        self.assertEqual(rc, 0, err)
        report = fx.read_json(listing)
        files = [entry for entry in report["entries"] if entry["type"] == "file"]
        self.assertEqual(len(files), len(tree))
        self.assertTrue(all(isinstance(entry["size"], int) for entry in files))
        self.assertIn("eboot.bin", fake.size_paths)
        self.assertIn("SIZE", fake.verbs)

    def test_plan_selects_exact_sample_set_and_caps(self) -> None:
        listing, plan_path, _fake = fx.make_listing_and_plan(self.tmp)
        plan = fx.read_json(plan_path)
        self.assertEqual(plan["schema"], inputs.SCHEMA_PLAN)
        self.assertEqual(plan["status"], "READY")
        self.assertTrue(plan["read_only"])
        self.assertTrue(plan["requires_user_approval_before_fetch"])
        self.assertEqual(plan["remote_root"], inputs.REMOTE_ROOT)
        self.assertEqual(plan["missing"], [])
        self.assertEqual(plan["issues"], [])
        self.assertEqual([item["category"] for item in plan["items"]], list(inputs.CATEGORIES))
        limits, limits_sha = inputs.load_limits()
        caps = inputs.compute_caps(limits)
        self.assertEqual(plan["caps"], caps)
        self.assertEqual(plan["limits_sha256"], limits_sha)
        self.assertEqual(plan["listing_sha256"], fx.sha256(listing.read_bytes()))
        for item in plan["items"]:
            expected_path, expected_size = fx.EXPECTED_PICKS[item["category"]]
            self.assertEqual(item["remote_path"], expected_path, item["category"])
            self.assertEqual(item["expected_size"], expected_size, item["category"])
            self.assertEqual(item["max_bytes"], caps[item["category"]])
            self.assertIsNone(item["sha256"])
        self.assertEqual(
            plan["total_expected_bytes"],
            sum(size for _path, size in fx.EXPECTED_PICKS.values()),
        )
        self.assertLessEqual(plan["total_expected_bytes"], caps["total"])
        self.assertTrue(plan["notes"])

    def test_plan_app0_layout_and_selection_fallbacks(self) -> None:
        tree = fx.make_listing_tree(app0_layout=True)
        _listing, plan_path, _fake = fx.make_listing_and_plan(self.tmp, tree)
        plan = fx.read_json(plan_path)
        self.assertEqual(plan["status"], "READY")
        picks = {item["category"]: item["remote_path"] for item in plan["items"]}
        self.assertEqual(picks["eboot"], "app0/eboot.bin")
        self.assertEqual(picks["param"], "app0/sce_sys/param.json")

        limits, _ = inputs.load_limits()
        caps = inputs.compute_caps(limits)
        picks2 = inputs._select_picks(
            {
                "a.rpf": 500,
                "b.rpf": 300,
                "common.rpf": caps["top_rpf"] + 1,
                "eboot.bin": 20,
                "app.json": 10,
            },
            caps,
        )
        self.assertEqual(picks2["top_rpf"], "b.rpf")
        self.assertEqual(picks2["eboot"], "eboot.bin")
        self.assertEqual(picks2["param"], "app.json")

    def test_pfs_only_listing_is_no_go_and_fetch_refuses(self) -> None:
        pfs_tree = {
            "app0.pfs": b"P" * 100,
            "pfs_image.dat": b"P" * 100,
            "image0.img": b"P" * 100,
        }
        _listing, plan_path, _fake = fx.make_listing_and_plan(self.tmp, pfs_tree)
        plan = fx.read_json(plan_path)
        self.assertEqual(plan["status"], "NO_GO_PFS_ONLY")
        self.assertEqual(plan["items"], [])
        self.assertIn("NO-GO", " ".join(plan["notes"]))

        recorder = ConnectRecorder(None)
        rc, out, err = run_cli(
            [
                "fetch", "--plan", str(plan_path), "--dest", str(self.tmp / "dest"),
                "--manifest", str(self.tmp / "manifest.json"),
            ],
            connect_fn=recorder,
        )
        self.assertEqual(rc, inputs.EXIT_REFUSED)
        self.assertEqual(fx.parse_err(err)["error"]["code"], "PLAN_NOT_READY")
        self.assertEqual(recorder.calls, [])
        self.assertFalse((self.tmp / "dest").exists())

    def test_container_package_with_metadata_is_no_go(self) -> None:
        # Exact shape of the real /user/app/PPSA01547 listing (27 Dec 2026):
        # one large app.pkg plus the PlayGo/package sidecar metadata files.
        report = {
            "schema": inputs.SCHEMA_LISTING,
            "tool_version": inputs.TOOL_VERSION,
            "generated_at": "2026-12-27T17:35:32Z",
            "read_only": True,
            "host": "192.168.4.103",
            "port": 2121,
            "remote_root": inputs.REMOTE_ROOT,
            "complete": True,
            "method": "mlsd",
            "errors": [],
            "stats": {"entries": 6, "files": 6, "dirs": 0, "other": 0, "bytes": 223161158942},
            "entries": [
                {"path": "app.crc", "type": "file", "size": 13619792},
                {"path": "app.json", "type": "file", "size": 13720},
                {"path": "app.pbm", "type": "file", "size": 425907},
                {"path": "app.pbm.backup", "type": "file", "size": 425907},
                {"path": "app.pkg", "type": "file", "size": 223146672128},
                {"path": "app.xml", "type": "file", "size": 1488},
            ],
        }
        listing = self.tmp / "package-listing.json"
        fx.write_json(listing, report)
        plan_path = self.tmp / "package-plan.json"
        rc, out, err = run_cli(["plan", "--listing", str(listing), "--out", str(plan_path)])
        self.assertEqual(rc, 0, err)
        plan = fx.read_json(plan_path)
        self.assertEqual(plan["status"], "NO_GO_PFS_ONLY")
        self.assertEqual(plan["items"], [])
        self.assertEqual(plan["missing"], [])
        self.assertIn("NO-GO", " ".join(plan["notes"]))

        # A container plus an unrelated file is not "container with metadata only".
        report["entries"].append({"path": "notes.txt", "type": "file", "size": 12})
        mixed = self.tmp / "mixed-listing.json"
        fx.write_json(mixed, report)
        mixed_plan = self.tmp / "mixed-plan.json"
        rc, out, err = run_cli(["plan", "--listing", str(mixed), "--out", str(mixed_plan)])
        self.assertEqual(rc, 0, err)
        self.assertEqual(fx.read_json(mixed_plan)["status"], "INCOMPLETE")

    def test_container_image_detection_is_strict(self) -> None:
        for path in (
            "app.pkg",
            "app0.pfs",
            "pfs_image.dat",
            "pfs_image.bin",
            "image0.img",
            "dir/app0.bin",
            "nested/pfs_image.dat",
        ):
            self.assertTrue(inputs.is_container_image(path), path)
        for path in (
            "notes_pfs.txt",
            "data/pfs_notes.txt",
            "mypfsfile.bin",
            "data/eboot.bin",
            "app.pkg.info",
        ):
            self.assertFalse(inputs.is_container_image(path), path)
        self.assertTrue(inputs.is_package_metadata("app.pkg") is False)
        self.assertTrue(inputs.is_package_metadata("app.json"))
        self.assertFalse(inputs.is_package_metadata("sub/app.json"))

    def test_empty_and_incomplete_listing_statuses(self) -> None:
        _listing, plan_path, _fake = fx.make_listing_and_plan(self.tmp, {})
        self.assertEqual(fx.read_json(plan_path)["status"], "NO_GO_EMPTY")

        good_listing, _plan, _fake = fx.make_listing_and_plan(self.tmp / "good", None)
        report = fx.read_json(good_listing)
        report["complete"] = False
        report["errors"] = [{"path": "data", "error": "550 permission denied"}]
        bad_listing = self.tmp / "partial.json"
        fx.write_json(bad_listing, report)
        partial_plan_dir = self.tmp / "partial"
        partial_plan_dir.mkdir()
        rc, out, err = run_cli(
            ["plan", "--listing", str(bad_listing), "--out", str(partial_plan_dir / "plan.json")]
        )
        self.assertEqual(rc, 0, err)
        plan = fx.read_json(partial_plan_dir / "plan.json")
        self.assertEqual(plan["status"], "NO_GO_INCOMPLETE_LISTING")
        self.assertEqual(plan["items"], [])

    def test_missing_sample_and_cap_issue_make_incomplete(self) -> None:
        tree = fx.make_listing_tree()
        del tree["data/ttdb/vehicles/ttdb_vehicles.ttpf"]
        del tree["data/audio/small.awc"]
        del tree["data/audio/big.awc"]
        _listing, plan_path, _fake = fx.make_listing_and_plan(self.tmp, tree)
        plan = fx.read_json(plan_path)
        self.assertEqual(plan["status"], "INCOMPLETE")
        self.assertEqual(plan["items"], [])
        self.assertEqual(set(plan["missing"]), {"ttp", "awc"})

        listing, _plan, _fake = fx.make_listing_and_plan(self.tmp / "cap", None)
        report = fx.read_json(listing)
        limits, _ = inputs.load_limits()
        caps = inputs.compute_caps(limits)
        for entry in report["entries"]:
            if entry["path"] in ("data/text/alpha.csv", "data/text/zeta.txt"):
                entry["size"] = caps["text_table"] + 1
        cap_listing = self.tmp / "cap-listing.json"
        fx.write_json(cap_listing, report)
        cap_dir = self.tmp / "cap-plan"
        cap_dir.mkdir()
        rc, out, err = run_cli(
            ["plan", "--listing", str(cap_listing), "--out", str(cap_dir / "plan.json")]
        )
        self.assertEqual(rc, 0, err)
        cap_plan = fx.read_json(cap_dir / "plan.json")
        self.assertEqual(cap_plan["status"], "INCOMPLETE")
        self.assertIn("text_table", cap_plan["missing"] + [i.get("category") for i in cap_plan["issues"]])
        self.assertEqual(cap_plan["items"], [])
        self.assertTrue(any(issue["code"] == "SIZE_OVER_CAP" for issue in cap_plan["issues"]))

    def test_plan_total_over_cap_is_incomplete(self) -> None:
        listing, _plan, _fake = fx.make_listing_and_plan(self.tmp / "total", None)
        report = fx.read_json(listing)
        limits, _ = inputs.load_limits()
        caps = inputs.compute_caps(limits)
        for entry in report["entries"]:
            for category in inputs.CATEGORIES:
                if inputs.category_allows(category, entry["path"]):
                    entry["size"] = caps[category]
        big_listing = self.tmp / "total-listing.json"
        fx.write_json(big_listing, report)
        out_dir = self.tmp / "total-plan"
        out_dir.mkdir()
        rc, out, err = run_cli(["plan", "--listing", str(big_listing), "--out", str(out_dir / "plan.json")])
        self.assertEqual(rc, 0, err)
        plan = fx.read_json(out_dir / "plan.json")
        self.assertEqual(plan["status"], "INCOMPLETE")
        self.assertTrue(any(issue["code"] == "TOTAL_OVER_CAP" for issue in plan["issues"]))
        self.assertEqual(plan["items"], [])

    def test_plan_rejects_bad_listing_metadata_and_unknown_sizes(self) -> None:
        listing, _plan, _fake = fx.make_listing_and_plan(self.tmp / "meta", None)
        base = fx.read_json(listing)
        metadata_cases = [
            ("not-read-only", lambda r: r.__setitem__("read_only", False)),
            ("complete-string", lambda r: r.__setitem__("complete", "false")),
            ("errors-not-list", lambda r: r.__setitem__("errors", "none")),
        ]
        for i, (name, mutate) in enumerate(metadata_cases):
            with self.subTest(name=name):
                report = json.loads(json.dumps(base))
                mutate(report)
                bad = self.tmp / f"meta-{i}.json"
                fx.write_json(bad, report)
                rc, out, err = run_cli(["plan", "--listing", str(bad), "--out", str(self.tmp / f"meta-plan-{i}.json")])
                self.assertEqual(rc, inputs.EXIT_REFUSED, (name, err))
                self.assertEqual(fx.parse_err(err)["error"]["code"], "BAD_LISTING", name)

        report = json.loads(json.dumps(base))
        for entry in report["entries"]:
            if entry["path"] == "data/effects/b.zmt":
                entry["size"] = None
        forge = self.tmp / "forge.json"
        fx.write_json(forge, report)
        rc, out, err = run_cli(["plan", "--listing", str(forge), "--out", str(self.tmp / "forge-plan.json")])
        self.assertEqual(rc, 0, err)
        self.assertEqual(fx.read_json(self.tmp / "forge-plan.json")["status"], "NO_GO_INCOMPLETE_LISTING")

    def test_plan_refusals_overwrite_bad_json_and_bad_listing(self) -> None:
        listing, plan_path, _fake = fx.make_listing_and_plan(self.tmp)
        rc, out, err = run_cli(["plan", "--listing", str(listing), "--out", str(plan_path)])
        self.assertEqual(rc, inputs.EXIT_REFUSED)
        self.assertEqual(fx.parse_err(err)["error"]["code"], "OUTPUT_EXISTS")

        dup = self.tmp / "dup.json"
        dup.write_text('{"schema": "rs-i0-listing/1", "schema": "x"}', encoding="utf-8")
        rc, out, err = run_cli(["plan", "--listing", str(dup), "--out", str(self.tmp / "p.json")])
        self.assertEqual(rc, inputs.EXIT_REFUSED)
        self.assertEqual(fx.parse_err(err)["error"]["code"], "BAD_JSON")

        wrong = self.tmp / "wrong.json"
        wrong.write_text(json.dumps({"schema": "nope", "remote_root": inputs.REMOTE_ROOT, "entries": []}), encoding="utf-8")
        rc, out, err = run_cli(["plan", "--listing", str(wrong), "--out", str(self.tmp / "p2.json")])
        self.assertEqual(rc, inputs.EXIT_REFUSED)
        self.assertEqual(fx.parse_err(err)["error"]["code"], "BAD_LISTING")

    def test_deeply_nested_json_is_refused_cleanly(self) -> None:
        deep = self.tmp / "deep.json"
        deep.write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
        cases = [
            (["plan", "--listing", str(deep), "--out", str(self.tmp / "deep-plan.json")], "plan"),
            (["fetch", "--plan", str(deep), "--dest", str(self.tmp / "deep-dest"),
              "--manifest", str(self.tmp / "deep-manifest.json")], "fetch"),
        ]
        for argv, name in cases:
            with self.subTest(name=name):
                rc, out, err = run_cli(argv)
                self.assertEqual(rc, inputs.EXIT_REFUSED, (name, err))
                self.assertEqual(fx.parse_err(err)["error"]["code"], "BAD_JSON", name)

    def test_script_is_executable_and_dry_run_from_another_cwd(self) -> None:
        tool = fx.TOOLS / "inputs.py"
        self.assertTrue(os.access(tool, os.X_OK))
        proc = subprocess.run(
            [sys.executable, str(tool), "list", "--dry-run"],
            cwd=str(self.tmp),
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["dry_run"])
        self.assertFalse((self.tmp / "inputs").exists())


if __name__ == "__main__":
    unittest.main()
