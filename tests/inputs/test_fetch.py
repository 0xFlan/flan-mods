"""Tests for I0 fetch validation, verification, cleanup, and manifests."""

from __future__ import annotations

import copy
import shutil
import tempfile
import unittest
from pathlib import Path

import ftp_fixture as fx
from ftp_fixture import ConnectRecorder, FakeFTP, WRITE_VERBS, inputs, run_cli


class FetchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="rs-fetch-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def _prepare(self, tree: dict[str, bytes] | None = None):
        tree = fx.make_listing_tree() if tree is None else tree
        _listing, plan_path, _fake = fx.make_listing_and_plan(self.tmp, tree)
        return tree, plan_path

    def _args(self, plan_path: Path, *, dest: Path | None = None,
              manifest: Path | None = None, timestamp: str = "2026-12-27T12:00:00Z"):
        return [
            "fetch", "--plan", str(plan_path),
            "--dest", str(dest or (self.tmp / "dest")),
            "--manifest", str(manifest or (self.tmp / "manifest.json")),
            "--host", "fake.test", "--port", "2121",
            "--timestamp", timestamp,
        ]

    def _file_list(self, root: Path) -> list[Path]:
        if not root.exists():
            return []
        return sorted(path for path in root.rglob("*") if path.is_file())

    def test_fetch_downloads_verifies_and_writes_manifest(self) -> None:
        tree, plan_path = self._prepare()
        plan = fx.read_json(plan_path)
        fake = FakeFTP(tree)
        recorder = ConnectRecorder(fake)
        rc, out, err = run_cli(self._args(plan_path), connect_fn=recorder)
        self.assertEqual(rc, 0, err)
        self.assertEqual(err, "")
        summary = fx.parse_out(out)
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["command"], "fetch")
        self.assertEqual(summary["timestamp"], "2026-12-27T12:00:00Z")
        self.assertEqual(len(summary["files"]), len(inputs.CATEGORIES))

        manifest_path = self.tmp / "manifest.json"
        manifest = fx.read_json(manifest_path)
        self.assertEqual(manifest["schema"], inputs.SCHEMA_MANIFEST)
        self.assertTrue(manifest["read_only"])
        self.assertEqual(manifest["timestamp"], "2026-12-27T12:00:00Z")
        self.assertEqual(manifest["host"], "fake.test")
        self.assertEqual(manifest["port"], 2121)
        self.assertEqual(manifest["remote_root"], inputs.REMOTE_ROOT)
        self.assertEqual(manifest["local_root"], str(self.tmp / "dest"))
        self.assertEqual(manifest["plan"], str(plan_path))
        self.assertEqual(manifest["plan_sha256"], fx.sha256(plan_path.read_bytes()))
        self.assertEqual(manifest["listing_sha256"], plan["listing_sha256"])
        self.assertEqual(manifest["limits_sha256"], plan["limits_sha256"])

        files = manifest["files"]
        self.assertEqual(len(files), len(inputs.CATEGORIES))
        remote_paths = [entry["remote_path"] for entry in files]
        self.assertEqual(remote_paths, sorted(remote_paths))
        dest = self.tmp / "dest"
        for entry in files:
            rel = entry["remote_path"][len(inputs.REMOTE_ROOT) + 1:]
            self.assertEqual(entry["local_path"], str(dest / rel))
            self.assertEqual(entry["bytes"], len(tree[rel]))
            self.assertEqual(entry["sha256"], fx.sha256(tree[rel]))
            self.assertEqual(entry["timestamp"], "2026-12-27T12:00:00Z")
            self.assertEqual((dest / rel).read_bytes(), tree[rel])
        self.assertEqual(len(self._file_list(dest)), len(inputs.CATEGORIES))
        self.assertFalse(any(p.name.endswith(".part") for p in dest.rglob("*")))

        expected_retr = {path for path, _size in fx.EXPECTED_PICKS.values()}
        self.assertEqual(set(fake.retr_paths), expected_retr)
        self.assertEqual(len(fake.size_paths), len(inputs.CATEGORIES))
        self.assertTrue(set(fake.verbs).issubset(inputs.ALLOWED_FTP_VERBS))
        self.assertIn("SIZE", fake.verbs)
        self.assertIn("RETR", fake.verbs)
        self.assertTrue(WRITE_VERBS.isdisjoint(fake.verbs))
        self.assertTrue(fake.quit_called and fake.closed)
        self.assertEqual(recorder.calls, [("fake.test", 2121, 30.0)])
        self.assertEqual(summary["total_bytes"], sum(size for _path, size in fx.EXPECTED_PICKS.values()))

    def test_fetch_dry_run_never_connects_or_writes(self) -> None:
        _tree, plan_path = self._prepare()
        recorder = ConnectRecorder(None)
        rc, out, err = run_cli(self._args(plan_path) + ["--dry-run"], connect_fn=recorder)
        self.assertEqual(rc, 0, err)
        self.assertEqual(recorder.calls, [])
        self.assertEqual(err, "")
        summary = fx.parse_out(out)
        self.assertTrue(summary["dry_run"])
        self.assertTrue(summary["would_connect"])
        self.assertEqual(len(summary["items"]), len(inputs.CATEGORIES))
        self.assertEqual(summary["total_expected_bytes"], sum(s for _p, s in fx.EXPECTED_PICKS.values()))
        self.assertFalse((self.tmp / "dest").exists())
        self.assertFalse((self.tmp / "manifest.json").exists())
        self.assertTrue(all(item["remote_path"].startswith(inputs.REMOTE_ROOT + "/") for item in summary["items"]))

    def test_fetch_refuses_bad_paths_duplicates_allowlist_and_caps(self) -> None:
        _tree, plan_path = self._prepare()
        base = fx.read_json(plan_path)
        limits, _ = inputs.load_limits()
        caps = inputs.compute_caps(limits)

        def item(plan, category):
            return next(entry for entry in plan["items"] if entry["category"] == category)

        def traversal(plan):
            item(plan, "top_rpf")["remote_path"] = "../outside.rpf"

        def absolute(plan):
            item(plan, "zmt")["remote_path"] = "/tmp/escape.zmt"

        def duplicate_path(plan):
            item(plan, "awc")["remote_path"] = item(plan, "zmt")["remote_path"]

        def wrong_category(plan):
            item(plan, "ttp")["remote_path"] = "data/text/zeta.txt"

        def cap_too_large(plan):
            item(plan, "ttp")["max_bytes"] = caps["ttp"] + 1

        def size_over_cap(plan):
            entry = item(plan, "ttp")
            entry["max_bytes"] = caps["ttp"]
            entry["expected_size"] = caps["ttp"] + 1

        def missing_category(plan):
            plan["items"] = [entry for entry in plan["items"] if entry["category"] != "awc"]

        def unknown_category(plan):
            item(plan, "ttp")["category"] = "bogus"

        def duplicate_category(plan):
            item(plan, "awc")["category"] = "zmt"

        def total_over_cap(plan):
            for entry in plan["items"]:
                if entry["category"] in ("eboot", "top_rpf", "vehicle_rpf", "zmt"):
                    entry["expected_size"] = caps[entry["category"]]
                    entry["max_bytes"] = caps[entry["category"]]

        cases = [
            ("traversal", traversal, "UNSAFE_PATH"),
            ("absolute", absolute, "UNSAFE_PATH"),
            ("duplicate", duplicate_path, "DUPLICATE_REMOTE_PATH"),
            ("wrong-category", wrong_category, "PATH_NOT_ALLOWED"),
            ("cap-too-large", cap_too_large, "CAP_EXCEEDS_LIMIT"),
            ("size-over-cap", size_over_cap, "SIZE_OVER_CAP"),
            ("missing-category", missing_category, "PLAN_INCOMPLETE"),
            ("unknown-category", unknown_category, "BAD_PLAN"),
            ("duplicate-category", duplicate_category, "DUPLICATE_CATEGORY"),
            ("total-over-cap", total_over_cap, "TOTAL_OVER_CAP"),
        ]
        for name, mutate, code in cases:
            with self.subTest(name=name):
                plan = copy.deepcopy(base)
                mutate(plan)
                bad_plan = self.tmp / f"bad-{name}.json"
                fx.write_json(bad_plan, plan)
                recorder = ConnectRecorder(None)
                dest = self.tmp / f"dest-{name}"
                rc, out, err = run_cli(
                    self._args(bad_plan, dest=dest, manifest=self.tmp / f"m-{name}.json"),
                    connect_fn=recorder,
                )
                self.assertEqual(rc, inputs.EXIT_REFUSED, (name, err))
                self.assertEqual(fx.parse_err(err)["error"]["code"], code, name)
                self.assertEqual(recorder.calls, [], name)
                self.assertFalse(dest.exists(), name)

    def test_fetch_refuses_stale_limits_unknown_schema_and_bad_timestamp(self) -> None:
        _tree, plan_path = self._prepare()
        base = fx.read_json(plan_path)
        for name, mutate, code in (
            ("stale-limits", lambda p: p.__setitem__("limits_sha256", "0" * 64), "PLAN_STALE_LIMITS"),
            ("bad-schema", lambda p: p.__setitem__("schema", "bad"), "BAD_PLAN"),
            ("bad-root", lambda p: p.__setitem__("remote_root", "/user/app/OTHER"), "BAD_PLAN"),
            ("not-read-only", lambda p: p.__setitem__("read_only", False), "BAD_PLAN"),
            ("no-approval-flag", lambda p: p.__setitem__("requires_user_approval_before_fetch", False), "BAD_PLAN"),
            ("bad-listing-sha", lambda p: p.__setitem__("listing_sha256", "abc"), "BAD_PLAN"),
            ("missing-not-empty", lambda p: p.__setitem__("missing", ["ttp"]), "BAD_PLAN"),
            ("issues-not-empty", lambda p: p.__setitem__("issues", [{"code": "X"}]), "BAD_PLAN"),
            ("total-mismatch", lambda p: p.__setitem__("total_expected_bytes", 1), "BAD_PLAN"),
        ):
            with self.subTest(name=name):
                plan = copy.deepcopy(base)
                mutate(plan)
                bad_plan = self.tmp / f"bad-{name}.json"
                fx.write_json(bad_plan, plan)
                recorder = ConnectRecorder(None)
                rc, out, err = run_cli(
                    self._args(bad_plan, dest=self.tmp / f"d-{name}", manifest=self.tmp / f"m-{name}.json"),
                    connect_fn=recorder,
                )
                self.assertEqual(rc, inputs.EXIT_REFUSED, (name, err))
                self.assertEqual(fx.parse_err(err)["error"]["code"], code, name)
                self.assertEqual(recorder.calls, [], name)

        recorder = ConnectRecorder(None)
        rc, out, err = run_cli(
            self._args(plan_path, dest=self.tmp / "d-ts", manifest=self.tmp / "m-ts.json",
                       timestamp="not-a-timestamp"),
            connect_fn=recorder,
        )
        self.assertEqual(rc, inputs.EXIT_REFUSED)
        self.assertEqual(fx.parse_err(err)["error"]["code"], "BAD_TIMESTAMP")
        self.assertEqual(recorder.calls, [])

    def test_fetch_refuses_overwrite_existing_file_part_manifest_or_bad_dest(self) -> None:
        tree, plan_path = self._prepare()
        dest = self.tmp / "dest"
        dest.mkdir()

        existing = dest / "eboot.bin"
        existing.write_bytes(b"KEEP")
        recorder = ConnectRecorder(None)
        rc, out, err = run_cli(self._args(plan_path), connect_fn=recorder)
        self.assertEqual(rc, inputs.EXIT_REFUSED)
        self.assertEqual(fx.parse_err(err)["error"]["code"], "OUTPUT_EXISTS")
        self.assertEqual(recorder.calls, [])
        self.assertEqual(existing.read_bytes(), b"KEEP")
        self.assertFalse((self.tmp / "manifest.json").exists())
        self.assertEqual(self._file_list(dest), [existing])
        existing.unlink()

        part = dest / "data/ttdb/vehicles/ttdb_vehicles.ttpf.part"
        part.parent.mkdir(parents=True, exist_ok=True)
        part.write_bytes(b"PART")
        rc, out, err = run_cli(self._args(plan_path), connect_fn=ConnectRecorder(None))
        self.assertEqual(rc, inputs.EXIT_REFUSED)
        self.assertEqual(fx.parse_err(err)["error"]["code"], "OUTPUT_EXISTS")
        self.assertEqual(part.read_bytes(), b"PART")
        part.unlink()

        manifest = self.tmp / "manifest.json"
        manifest.write_text("KEEP-MANIFEST", encoding="utf-8")
        rc, out, err = run_cli(self._args(plan_path), connect_fn=ConnectRecorder(None))
        self.assertEqual(rc, inputs.EXIT_REFUSED)
        self.assertEqual(fx.parse_err(err)["error"]["code"], "OUTPUT_EXISTS")
        self.assertEqual(manifest.read_text(encoding="utf-8"), "KEEP-MANIFEST")
        manifest.unlink()

        bad_dest = self.tmp / "not-a-dir"
        bad_dest.write_bytes(b"x")
        rc, out, err = run_cli(
            self._args(plan_path, dest=bad_dest, manifest=self.tmp / "m2.json"),
            connect_fn=ConnectRecorder(None),
        )
        self.assertEqual(rc, inputs.EXIT_REFUSED)
        self.assertEqual(fx.parse_err(err)["error"]["code"], "UNSAFE_LOCAL_PATH")
        self.assertEqual(len(self._file_list(self.tmp / "dest")), 0)

    def test_fetch_size_mismatch_and_unknown_size_do_not_download(self) -> None:
        tree, plan_path = self._prepare()
        ttp = fx.EXPECTED_PICKS["ttp"][0]
        for name, override, code in (
            ("mismatch", len(tree[ttp]) + 1, "REMOTE_SIZE_MISMATCH"),
            ("unknown", None, "REMOTE_SIZE_UNKNOWN"),
        ):
            with self.subTest(name=name):
                fake = FakeFTP(tree, size_override={ttp: override})
                dest = self.tmp / f"dest-{name}"
                manifest = self.tmp / f"manifest-{name}.json"
                rc, out, err = run_cli(
                    self._args(plan_path, dest=dest, manifest=manifest),
                    connect_fn=ConnectRecorder(fake),
                )
                self.assertEqual(rc, inputs.EXIT_VERIFY, (name, err))
                self.assertEqual(fx.parse_err(err)["error"]["code"], code, name)
                self.assertEqual(fake.retr_paths, [], name)
                self.assertEqual(self._file_list(dest), [], name)
                self.assertFalse(manifest.exists(), name)
                self.assertTrue(fake.quit_called and fake.closed)

    def test_fetch_hash_mismatch_cleans_parts_and_publishes_nothing(self) -> None:
        tree, plan_path = self._prepare()
        plan = fx.read_json(plan_path)
        ttp = fx.EXPECTED_PICKS["ttp"][0]
        for entry in plan["items"]:
            if entry["category"] == "ttp":
                entry["sha256"] = "0" * 64
        bad_plan = self.tmp / "bad-hash-plan.json"
        fx.write_json(bad_plan, plan)
        fake = FakeFTP(tree)
        dest = self.tmp / "dest-hash"
        manifest = self.tmp / "manifest-hash.json"
        rc, out, err = run_cli(
            self._args(bad_plan, dest=dest, manifest=manifest),
            connect_fn=ConnectRecorder(fake),
        )
        self.assertEqual(rc, inputs.EXIT_VERIFY, err)
        self.assertEqual(fx.parse_err(err)["error"]["code"], "HASH_MISMATCH")
        self.assertEqual(self._file_list(dest), [])
        self.assertFalse(any(p.name.endswith(".part") for p in dest.rglob("*")) if dest.exists() else False)
        self.assertFalse(manifest.exists())
        self.assertIn(ttp, fake.retr_paths)
        self.assertTrue(fake.quit_called and fake.closed)

    def test_fetch_keyboard_interrupt_cleans_parts_and_writes_no_manifest(self) -> None:
        tree, plan_path = self._prepare()

        class InterruptFTP(FakeFTP):
            def retrbinary(self, cmd, callback, blocksize=8192, rest=None):
                self._log("RETR")
                self.retr_paths.append(cmd[len("RETR "):])
                raise KeyboardInterrupt

        fake = InterruptFTP(tree)
        dest = self.tmp / "dest-int"
        manifest = self.tmp / "manifest-int.json"
        with self.assertRaises(KeyboardInterrupt):
            run_cli(self._args(plan_path, dest=dest, manifest=manifest),
                    connect_fn=ConnectRecorder(fake))
        self.assertEqual(self._file_list(dest), [])
        self.assertFalse(any(p.name.endswith(".part") for p in dest.rglob("*")) if dest.exists() else False)
        self.assertFalse(manifest.exists())
        self.assertTrue(fake.quit_called and fake.closed)

    def test_fetch_interrupt_after_publish_link_removes_final(self) -> None:
        import os
        from unittest import mock

        tree, plan_path = self._prepare()
        dest = self.tmp / "dest-link-int"
        manifest = self.tmp / "manifest-link-int.json"
        real_link = os.link
        calls = {"n": 0}

        def link_then_interrupt(src, dst, *args, **kwargs):
            real_link(src, dst, *args, **kwargs)
            calls["n"] += 1
            if calls["n"] == 1:
                raise KeyboardInterrupt

        with mock.patch.object(inputs.os, "link", side_effect=link_then_interrupt):
            with self.assertRaises(KeyboardInterrupt):
                run_cli(self._args(plan_path, dest=dest, manifest=manifest),
                        connect_fn=ConnectRecorder(FakeFTP(tree)))
        self.assertEqual(calls["n"], 1)
        self.assertEqual(self._file_list(dest), [])
        self.assertFalse(any(p.name.endswith(".part") for p in dest.rglob("*")) if dest.exists() else False)
        self.assertFalse(manifest.exists())

    def test_fetch_interrupt_after_manifest_link_removes_manifest(self) -> None:
        import os
        from unittest import mock

        tree, plan_path = self._prepare()
        dest = self.tmp / "dest-manifest-int"
        manifest = self.tmp / "manifest-file-int.json"
        real_link = os.link

        def link_manifest_then_interrupt(src, dst, *args, **kwargs):
            real_link(src, dst, *args, **kwargs)
            if Path(dst) == manifest:
                raise KeyboardInterrupt

        with mock.patch.object(inputs.os, "link", side_effect=link_manifest_then_interrupt):
            with self.assertRaises(KeyboardInterrupt):
                run_cli(self._args(plan_path, dest=dest, manifest=manifest),
                        connect_fn=ConnectRecorder(FakeFTP(tree)))
        self.assertEqual(self._file_list(dest), [])
        self.assertFalse(manifest.exists())

    def test_fetch_interrupt_after_manifest_write_removes_manifest(self) -> None:
        from unittest import mock

        tree, plan_path = self._prepare()
        dest = self.tmp / "dest-manifest-write-int"
        manifest = self.tmp / "manifest-write-int.json"
        real_write = inputs.atomic_write_json

        def write_then_interrupt(*args, **kwargs):
            real_write(*args, **kwargs)
            raise KeyboardInterrupt

        with mock.patch.object(inputs, "atomic_write_json", side_effect=write_then_interrupt):
            with self.assertRaises(KeyboardInterrupt):
                run_cli(self._args(plan_path, dest=dest, manifest=manifest),
                        connect_fn=ConnectRecorder(FakeFTP(tree)))
        self.assertEqual(self._file_list(dest), [])
        self.assertFalse(manifest.exists())

    def test_fetch_ftp_error_and_truncated_download_clean_all_parts(self) -> None:
        tree, plan_path = self._prepare()
        param = fx.EXPECTED_PICKS["param"][0]
        fake = FakeFTP(tree, fail_retr={param: 10})
        dest = self.tmp / "dest-ftp"
        manifest = self.tmp / "manifest-ftp.json"
        rc, out, err = run_cli(
            self._args(plan_path, dest=dest, manifest=manifest),
            connect_fn=ConnectRecorder(fake),
        )
        self.assertEqual(rc, inputs.EXIT_FTP, err)
        self.assertEqual(fx.parse_err(err)["error"]["code"], "FTP_DOWNLOAD_FAILED")
        self.assertEqual(self._file_list(dest), [])
        self.assertFalse(any(p.name.endswith(".part") for p in dest.rglob("*")) if dest.exists() else False)
        self.assertFalse(manifest.exists())

        zmt = fx.EXPECTED_PICKS["zmt"][0]
        fake2 = FakeFTP(tree, truncate_retr={zmt: 100})
        dest2 = self.tmp / "dest-trunc"
        manifest2 = self.tmp / "manifest-trunc.json"
        rc, out, err = run_cli(
            self._args(plan_path, dest=dest2, manifest=manifest2),
            connect_fn=ConnectRecorder(fake2),
        )
        self.assertEqual(rc, inputs.EXIT_VERIFY, err)
        self.assertEqual(fx.parse_err(err)["error"]["code"], "SIZE_MISMATCH")
        self.assertEqual(self._file_list(dest2), [])
        self.assertFalse(any(p.name.endswith(".part") for p in dest2.rglob("*")) if dest2.exists() else False)
        self.assertFalse(manifest2.exists())

    def test_fetch_verifies_optional_expected_sha256_when_present(self) -> None:
        tree, plan_path = self._prepare()
        plan = fx.read_json(plan_path)
        for entry in plan["items"]:
            entry["sha256"] = fx.sha256(tree[entry["remote_path"]])
        good_plan = self.tmp / "good-sha-plan.json"
        fx.write_json(good_plan, plan)
        fake = FakeFTP(tree)
        dest = self.tmp / "dest-sha"
        manifest = self.tmp / "manifest-sha.json"
        rc, out, err = run_cli(
            self._args(good_plan, dest=dest, manifest=manifest),
            connect_fn=ConnectRecorder(fake),
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(self._file_list(dest)), len(inputs.CATEGORIES))
        written = fx.read_json(manifest)
        self.assertEqual(len(written["files"]), len(inputs.CATEGORIES))

    def test_fetch_manifest_is_deterministic_with_fixed_timestamp(self) -> None:
        tree, plan_path = self._prepare()
        dest = self.tmp / "dest"
        manifest = self.tmp / "manifest.json"
        rc, out, err = run_cli(
            self._args(plan_path, dest=dest, manifest=manifest),
            connect_fn=ConnectRecorder(FakeFTP(tree)),
        )
        self.assertEqual(rc, 0, err)
        first_bytes = manifest.read_bytes()
        shutil.rmtree(dest)
        manifest.unlink()
        rc, out, err = run_cli(
            self._args(plan_path, dest=dest, manifest=manifest),
            connect_fn=ConnectRecorder(FakeFTP(tree)),
        )
        self.assertEqual(rc, 0, err)
        second_bytes = manifest.read_bytes()
        self.assertEqual(first_bytes, second_bytes)
        parsed = fx.read_json(manifest)
        self.assertEqual(parsed["timestamp"], "2026-12-27T12:00:00Z")
        self.assertEqual(len(parsed["files"]), len(inputs.CATEGORIES))


if __name__ == "__main__":
    unittest.main()
