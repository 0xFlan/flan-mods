"""Tests for the host-only preflight planner (rs-pcmod-plan/1)."""

from __future__ import annotations

import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

from pcmod import limits
from pcmod.assets import ModuleInput
from pcmod.container import read_package_metadata, write_package
from pcmod.convert import convert_mod
from pcmod.errors import PcmodError
from pcmod.plan import _read_module, build_plan, format_plan_text
from tests.pe_builder import build_pe

HERE = Path(__file__).resolve().parent
TOOL_DIR = HERE.parent
TOOL = TOOL_DIR / "rs-pcmod"


def run_cli(args: list[str]) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        [sys.executable, str(TOOL), *args],
        cwd=str(TOOL_DIR),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if "Traceback (most recent call last)" in proc.stderr:
        raise AssertionError(f"CLI printed a traceback for {args!r}:\n{proc.stderr}")
    return proc


def good_pe() -> bytes:
    return build_pe(
        imports=[("kernel32.dll", ["VirtualAlloc", "Sleep"])],
        exports=[("ModEntry", 0x1000)],
        relocs=[0x2800],
    )


def gap_pe() -> bytes:
    return build_pe(imports=[("kernel32.dll", ["DefinitelyNotARealApi"])])


def vise_pe() -> bytes:
    return build_pe(imports=[("vise.dll", ["_create_ped"])])


def write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def blocker_codes(mod: dict) -> list[str]:
    return [str(item["code"]) for item in mod.get("blockers", [])]


def package_with_manifest(manifest: dict) -> bytes:
    """Build a header plus manifest with valid CRC/SHA and no blobs."""

    manifest_bytes = json.dumps(
        manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")
    total = limits.HEADER_SIZE + len(manifest_bytes)
    header = struct.pack(
        "<8sIIQQQII32s",
        limits.MAGIC,
        limits.VERSION,
        limits.HEADER_SIZE,
        total,
        limits.HEADER_SIZE,
        len(manifest_bytes),
        zlib.crc32(manifest_bytes) & 0xFFFFFFFF,
        0,
        hashlib.sha256(manifest_bytes).digest(),
    )
    return header + manifest_bytes


class PlanTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # -- package inputs ---------------------------------------------------

    def test_ready_package_plan(self) -> None:
        mod_dir = self.tmp / "mod"
        write(mod_dir / "demo.asi", good_pe())
        write(mod_dir / "data" / "asset.bin", b"asset-bytes")
        pkg = self.tmp / "demo.pcm"
        converted = convert_mod(mod_dir, pkg, mod_id="demo", mod_name="Demo Mod")
        self.assertEqual(converted.exit_code, 0)

        result = build_plan(pkg)
        self.assertEqual(result.exit_code, 0)
        data = result.data
        self.assertIs(data["ok"], True)
        self.assertEqual(data["format"], "rs-pcmod-plan/1")
        self.assertEqual(data["kind"], "package")
        self.assertEqual(data["summary"]["mods"], 1)
        self.assertEqual(data["summary"]["ready"], 1)
        self.assertEqual(data["summary"]["blocked"], 0)
        mod = data["mods"][0]
        self.assertEqual(mod["id"], "demo")
        self.assertEqual(mod["name"], "Demo Mod")
        self.assertEqual(mod["source_kind"], "package")
        self.assertEqual(mod["source_path"], ".")
        self.assertEqual(len(mod["package_sha256"]), 64)
        self.assertEqual(mod["status"], "ready")
        self.assertEqual(mod["blockers"], [])
        self.assertEqual(mod["images"][0]["image_size"], 0x3000)
        self.assertEqual(mod["images"][0]["imports"]["covered"], 2)
        self.assertEqual(mod["memory"]["image_bytes"], 0x3000)
        self.assertEqual(mod["memory"]["image_mapped_bytes"], 0x4000)
        self.assertEqual(mod["memory"]["file_bytes"], 11)
        self.assertEqual(
            mod["package_sha256"], hashlib.sha256(pkg.read_bytes()).hexdigest()
        )
        self.assertEqual(mod["files"]["count"], 1)
        self.assertIn("result: READY", format_plan_text(result))

        again = build_plan(pkg)
        self.assertEqual(
            json.dumps(result.data, sort_keys=True),
            json.dumps(again.data, sort_keys=True),
        )

    def test_gap_package_plan(self) -> None:
        mod_dir = self.tmp / "gap"
        write(mod_dir / "gap.dll", gap_pe())
        pkg = self.tmp / "gap.pcm"
        converted = convert_mod(mod_dir, pkg, mod_id="gap", mod_name="Gap")
        self.assertEqual(converted.exit_code, 3)

        result = build_plan(pkg)
        self.assertEqual(result.exit_code, 3)
        mod = result.data["mods"][0]
        self.assertEqual(mod["status"], "blocked")
        codes = blocker_codes(mod)
        self.assertIn("UNKNOWN_IMPORT", codes)
        self.assertIn("NOT_LOADABLE", codes)
        details = [(b["code"], b["detail"]) for b in mod["blockers"]]
        self.assertIn(("UNKNOWN_IMPORT", "kernel32!DefinitelyNotARealApi"), details)
        self.assertIs(result.data["ok"], True)

    def test_package_vise_and_vehicle_blockers(self) -> None:
        mod_dir = self.tmp / "blocked"
        write(mod_dir / "good.asi", good_pe())
        write(mod_dir / "run.luau", b"print('x')")
        write(mod_dir / "Real Vehicles Pack" / "levels.o6tail.part1", b"pack")
        pkg = self.tmp / "blocked.pcm"
        convert_mod(mod_dir, pkg, mod_id="blocked", mod_name="Blocked")

        result = build_plan(pkg)
        self.assertEqual(result.exit_code, 3)
        mod = result.data["mods"][0]
        self.assertIn("NEEDS_VISE", blocker_codes(mod))
        self.assertIn("VEHICLE_PACK", blocker_codes(mod))
        self.assertIs(mod["dependencies"]["vise"], True)
        self.assertIs(mod["dependencies"]["vehicle_pack"], True)

    def test_package_metadata_is_strict_and_streamed(self) -> None:
        mod_dir = self.tmp / "stream"
        write(mod_dir / "stream.asi", good_pe())
        payload = (b"x" * 1_200_000) + bytes(range(256))
        write(mod_dir / "assets" / "big.bin", payload)
        pkg = self.tmp / "stream.pcm"
        convert_mod(mod_dir, pkg, mod_id="stream", mod_name="Stream")

        meta = read_package_metadata(pkg)
        self.assertEqual(meta.file_size, pkg.stat().st_size)
        self.assertEqual(meta.sha256, hashlib.sha256(pkg.read_bytes()).hexdigest())
        self.assertEqual(meta.manifest["id"], "stream")
        result = build_plan(pkg)
        self.assertEqual(result.data["mods"][0]["package_sha256"], meta.sha256)

        tail_bad = bytearray(pkg.read_bytes())
        tail_bad[-1] ^= 0x01
        corrupt_tail = self.tmp / "corrupt_tail.pcm"
        corrupt_tail.write_bytes(bytes(tail_bad))
        with self.assertRaises(PcmodError) as caught:
            read_package_metadata(corrupt_tail)
        self.assertEqual(caught.exception.code, "BAD_BLOB_HASH")
        self.assertEqual(build_plan(corrupt_tail).exit_code, 3)

        base = {"format": limits.FORMAT, "id": "x", "name": "X", "images": [], "files": []}
        bad_cases: list[tuple[str, dict]] = [
            ("missing files", {k: v for k, v in base.items() if k != "files"}),
            ("missing images", {k: v for k, v in base.items() if k != "images"}),
            ("unknown key", {**base, "bogus": 1}),
            ("oversized name", {**base, "name": "A" * 65}),
        ]
        for label, manifest in bad_cases:
            bad = self.tmp / f"bad_{label.replace(' ', '_')}.pcm"
            bad.write_bytes(package_with_manifest(manifest))
            with self.subTest(label=label):
                with self.assertRaises(PcmodError) as caught:
                    build_plan(bad)
                self.assertEqual(caught.exception.code, "MANIFEST_SCHEMA")

        raw = bytearray(pkg.read_bytes())
        raw[limits.HEADER_SIZE + 2] ^= 0x01
        corrupt = self.tmp / "corrupt_crc.pcm"
        corrupt.write_bytes(bytes(raw))
        with self.assertRaises(PcmodError) as caught:
            build_plan(corrupt)
        self.assertIn(caught.exception.code, ("BAD_CRC", "BAD_SHA256"))

        sha_only = bytearray(pkg.read_bytes())
        sha_only[8 + 4 + 4 + 8 + 8 + 8 + 4 + 4] ^= 0x01
        corrupt_sha = self.tmp / "corrupt_sha.pcm"
        corrupt_sha.write_bytes(bytes(sha_only))
        with self.assertRaises(PcmodError) as caught:
            build_plan(corrupt_sha)
        self.assertEqual(caught.exception.code, "BAD_SHA256")

    def test_corrupted_blobs_block_plan(self) -> None:
        mod_dir = self.tmp / "blobpkg"
        write(mod_dir / "blob.asi", good_pe())
        write(mod_dir / "data" / "asset.bin", b"blob-payload")
        pkg = self.tmp / "blob.pcm"
        converted = convert_mod(mod_dir, pkg, mod_id="blob", mod_name="Blob")
        self.assertEqual(converted.exit_code, 0)
        meta = read_package_metadata(pkg)
        entries = [
            ("image", meta.manifest["images"][0]["blob"]),
            ("file", meta.manifest["files"][0]),
        ]
        for label, entry in entries:
            with self.subTest(label=label):
                raw = bytearray(pkg.read_bytes())
                raw[int(entry["offset"])] ^= 0x01
                corrupt = self.tmp / f"corrupt_{label}.pcm"
                corrupt.write_bytes(bytes(raw))
                with self.assertRaises(PcmodError) as caught:
                    read_package_metadata(corrupt)
                self.assertEqual(caught.exception.code, "BAD_BLOB_HASH")
                result = build_plan(corrupt)
                self.assertEqual(result.exit_code, 3)
                mod = result.data["mods"][0]
                self.assertEqual(mod["status"], "blocked")
                self.assertEqual(blocker_codes(mod), ["BAD_BLOB_HASH"])
                self.assertIn("blob hash", mod["blockers"][0]["detail"])
                self.assertIn("BAD_BLOB_HASH", format_plan_text(result))
                proc = run_cli(["plan", str(corrupt), "--json"])
                self.assertEqual(proc.returncode, 3, (proc.stdout, proc.stderr))
                data = json.loads(proc.stdout)
                self.assertIs(data["ok"], True)
                self.assertEqual(data["summary"]["blocked"], 1)
                self.assertEqual(
                    blocker_codes(data["mods"][0]), ["BAD_BLOB_HASH"]
                )

    def test_path_blockers_independent_of_role(self) -> None:
        pkg = self.tmp / "roles.pcm"
        write_package(
            pkg,
            mod_id="roles",
            name="Roles",
            images=[],
            files=[
                ({"path": "Real Vehicles Pack/levels.o6tail.part1", "role": "data"}, b"p"),
                ({"path": "pack-extras.zip", "role": "data"}, b"z"),
                ({"path": "extra/levels.o6tail.part2", "role": "data"}, b"q"),
                ({"path": "VISE/plugins/vise-luau.asi", "role": "data"}, b"v"),
                ({"path": "SuperGTA/scripts/run.luau", "role": "data"}, b"s"),
                ({"path": "misc/readme.lua", "role": "data"}, b"l"),
                ({"path": "misc/vise.mod.json", "role": "data"}, b"j"),
                ({"path": "data/readme.txt", "role": "data"}, b"d"),
            ],
        )
        result = build_plan(pkg)
        self.assertEqual(result.exit_code, 3)
        mod = result.data["mods"][0]
        codes = blocker_codes(mod)
        self.assertIn("VEHICLE_PACK", codes)
        self.assertIn("NEEDS_VISE", codes)
        self.assertIs(mod["dependencies"]["vehicle_pack"], True)
        self.assertIs(mod["dependencies"]["vise"], True)
        proc = run_cli(["plan", str(pkg), "--json"])
        self.assertEqual(proc.returncode, 3, (proc.stdout, proc.stderr))

    def test_empty_and_vise_only_library_is_blocked(self) -> None:
        empty = self.tmp / "emptylib"
        empty.mkdir()
        result = build_plan(empty, layout="library")
        self.assertEqual(result.exit_code, 3)
        self.assertEqual(result.data["kind"], "library")
        self.assertEqual(result.data["summary"]["mods"], 0)
        self.assertEqual(
            [item["code"] for item in result.data["blockers"]], ["NO_MODS"]
        )
        self.assertIn("NO_MODS", format_plan_text(result))
        proc = run_cli(["plan", str(empty), "--layout", "library", "--json"])
        self.assertEqual(proc.returncode, 3, (proc.stdout, proc.stderr))
        data = json.loads(proc.stdout)
        self.assertIs(data["ok"], True)
        self.assertEqual(data["blockers"][0]["code"], "NO_MODS")

        vise_only = self.tmp / "viseonly"
        write(vise_only / "VISE" / "plugins" / "vise-luau.asi", b"v")
        for forced in (None, "library"):
            with self.subTest(forced=forced):
                result = build_plan(
                    vise_only, **({} if forced is None else {"layout": forced})
                )
                self.assertEqual(result.exit_code, 3)
                self.assertEqual(result.data["kind"], "library")
                self.assertEqual(result.data["mods"], [])
                self.assertEqual(
                    [item["code"] for item in result.data["blockers"]],
                    ["NO_MODS"],
                )

        loose = self.tmp / "looselib"
        write(loose / "readme.txt", b"x")
        result = build_plan(loose, layout="library")
        self.assertEqual(result.exit_code, 3)
        self.assertEqual(result.data["unowned"], ["readme.txt"])
        self.assertEqual(
            [item["code"] for item in result.data["blockers"]], ["NO_MODS"]
        )

    def test_oversized_sparse_package_is_rejected_before_reading(self) -> None:
        huge = self.tmp / "huge.pcm"
        with open(huge, "wb") as handle:
            handle.truncate(limits.MAX_PACKAGE_BYTES + 1)
        with self.assertRaises(PcmodError) as caught:
            read_package_metadata(huge)
        self.assertEqual(caught.exception.code, "BAD_LIMIT")
        proc = run_cli(["plan", str(huge), "--json"])
        self.assertEqual(proc.returncode, 2, (proc.stdout, proc.stderr))
        self.assertEqual(json.loads(proc.stdout)["error"]["code"], "BAD_LIMIT")

    # -- single mod directory inputs -------------------------------------

    def test_single_mod_folder_plan(self) -> None:
        mod_dir = self.tmp / "mymod"
        write(mod_dir / "mymod.asi", good_pe())
        write(mod_dir / "data" / "asset.bin", b"asset-bytes")
        write(mod_dir / "readme.txt", b"hello")
        write(mod_dir / "install.bat", b"echo nope")

        result = build_plan(mod_dir)
        self.assertEqual(result.exit_code, 0)
        data = result.data
        self.assertEqual(data["kind"], "mod")
        mod = data["mods"][0]
        self.assertEqual(mod["id"], "mymod")
        self.assertEqual(mod["name"], "mymod")
        self.assertEqual(mod["status"], "ready")
        self.assertEqual(mod["files"]["count"], 2)
        self.assertEqual(mod["memory"]["file_bytes"], 16)
        self.assertEqual(mod["memory"]["image_mapped_bytes"], 0x4000)
        self.assertTrue(any("SKIP_INSTALLER" in w for w in data["warnings"]))

    def test_single_gap_and_vise_imports(self) -> None:
        gap_dir = self.tmp / "gapmod"
        write(gap_dir / "gap.dll", gap_pe())
        result = build_plan(gap_dir)
        self.assertEqual(result.exit_code, 3)
        mod = result.data["mods"][0]
        self.assertIn("UNKNOWN_IMPORT", blocker_codes(mod))
        self.assertIn("NOT_LOADABLE", blocker_codes(mod))

        vise_dir = self.tmp / "visemod"
        write(vise_dir / "vise.asi", vise_pe())
        result_vise = build_plan(vise_dir)
        self.assertEqual(result_vise.exit_code, 3)
        mod_vise = result_vise.data["mods"][0]
        self.assertEqual(blocker_codes(mod_vise), ["NEEDS_VISE"])
        self.assertIs(mod_vise["dependencies"]["vise"], True)

    def test_script_plugin_and_vehicle_markers(self) -> None:
        script_dir = self.tmp / "scriptmod"
        write(script_dir / "mod.asi", good_pe())
        write(script_dir / "scripts" / "handler.lua", b"return")
        result = build_plan(script_dir)
        self.assertEqual(result.exit_code, 3)
        self.assertIn("NEEDS_VISE", blocker_codes(result.data["mods"][0]))

        pack_dir = self.tmp / "packmod"
        write(pack_dir / "mod.asi", good_pe())
        write(pack_dir / "Real Vehicles Pack" / "levels.o6tail.part1", b"p1")
        write(pack_dir / "pack-extras.zip", b"zip")
        # The Real Vehicles Pack folder is also a library marker, so force
        # single-mod mode to test the folder-as-one-mod classification.
        result_pack = build_plan(pack_dir, layout="mod")
        self.assertEqual(result_pack.exit_code, 3)
        mod_pack = result_pack.data["mods"][0]
        self.assertEqual(blocker_codes(mod_pack), ["VEHICLE_PACK"])
        self.assertIs(mod_pack["dependencies"]["vehicle_pack"], True)

    def test_empty_folder_is_blocked_by_no_image(self) -> None:
        empty = self.tmp / "empty"
        empty.mkdir()
        result = build_plan(empty)
        self.assertEqual(result.exit_code, 3)
        mod = result.data["mods"][0]
        self.assertIn("NO_IMAGE", blocker_codes(mod))

    def test_malformed_pe_single_input_raises(self) -> None:
        bad = self.tmp / "bad"
        write(bad / "broken.asi", b"MZ" + b"\0" * 64)
        with self.assertRaises(PcmodError) as caught:
            build_plan(bad)
        self.assertEqual(caught.exception.code, "PE_DOS")

    # -- library layout ---------------------------------------------------

    def _make_library(self, root: Path) -> None:
        write(root / "Kerosene.asi", good_pe())
        write(root / "Kerosene" / "ui.txt", b"ui")
        write(root / "fight_club.dll", good_pe())
        write(root / "FightClub" / "data.bin", b"fc")
        write(root / "Real Vehicles Pack" / "levels.o6tail.part1", b"p1")
        write(root / "Real Vehicles Pack" / "pack-extras.zip", b"zip")
        write(root / "VISE" / "plugins" / "vise-luau.asi", b"plugin")
        write(root / "SuperGTA" / "mods" / "x.luau", b"return")
        write(root / "loose.txt", b"loose")

    def test_library_auto_detection_and_grouping(self) -> None:
        root = self.tmp / "GTAVI-MODS"
        self._make_library(root)

        result = build_plan(root)
        self.assertEqual(result.exit_code, 3)
        data = result.data
        self.assertEqual(data["kind"], "library")
        by_id = {mod["id"]: mod for mod in data["mods"]}
        self.assertEqual(set(by_id), {"kerosene", "fight_club", "real_vehicles_pack", "supergta"})
        self.assertEqual(data["summary"]["mods"], 4)
        self.assertEqual(data["summary"]["ready"], 2)
        self.assertEqual(data["summary"]["blocked"], 2)
        self.assertEqual(data["summary"]["needs_vise"], 1)
        self.assertEqual(data["summary"]["vehicle_pack"], 1)
        self.assertEqual(data["summary"]["invalid"], 0)

        self.assertEqual(by_id["kerosene"]["status"], "ready")
        self.assertEqual(by_id["kerosene"]["files"]["by_role"]["data"], 1)
        self.assertEqual(by_id["kerosene"]["images"][0]["name"], "Kerosene.asi")
        self.assertEqual(by_id["kerosene"]["source_path"], "Kerosene.asi")

        self.assertEqual(by_id["fight_club"]["status"], "ready")
        self.assertEqual(by_id["fight_club"]["files"]["by_role"]["data"], 1)

        self.assertIn("VEHICLE_PACK", blocker_codes(by_id["real_vehicles_pack"]))
        self.assertEqual(by_id["real_vehicles_pack"]["source_path"], "Real Vehicles Pack")
        self.assertIn("NEEDS_VISE", blocker_codes(by_id["supergta"]))
        self.assertEqual(data["unowned"], ["loose.txt"])
        self.assertTrue(any(w.startswith("VISE_MARKER:") for w in data["warnings"]))
        self.assertTrue(any("UNOWNED_FILE: loose.txt" == w for w in data["warnings"]))
        self.assertTrue(any("SKIP_INSTALLER" in w for w in data["warnings"]) is False)

    def test_multi_dll_folder_does_not_auto_split(self) -> None:
        root = self.tmp / "twodll"
        write(root / "first.dll", good_pe())
        write(root / "second.dll", good_pe())
        write(root / "data.bin", b"data")

        auto = build_plan(root)
        self.assertEqual(auto.data["kind"], "mod")
        self.assertEqual(len(auto.data["mods"]), 1)
        self.assertEqual(len(auto.data["mods"][0]["images"]), 2)
        self.assertEqual(auto.data["mods"][0]["files"]["count"], 1)

        forced = build_plan(root, layout="library")
        self.assertEqual(forced.data["kind"], "library")
        self.assertEqual(len(forced.data["mods"]), 2)
        self.assertEqual(forced.data["mods"][0]["source_path"], "first.dll")
        self.assertEqual(forced.data["mods"][1]["source_path"], "second.dll")
        self.assertEqual(forced.data["unowned"], ["data.bin"])

    def test_forced_library_matches_normalized_companion_folder(self) -> None:
        root = self.tmp / "one"
        write(root / "fight_club.dll", good_pe())
        write(root / "FightClub" / "data.bin", b"x")
        auto = build_plan(root)
        self.assertEqual(auto.data["kind"], "mod")
        forced = build_plan(root, layout="library")
        self.assertEqual(forced.data["kind"], "library")
        mod = forced.data["mods"][0]
        self.assertEqual(mod["id"], "fight_club")
        self.assertEqual(mod["files"]["count"], 1)

    def test_library_invalid_candidate_is_reported_not_aborted(self) -> None:
        root = self.tmp / "badlib"
        write(root / "good.asi", good_pe())
        write(root / "broken.dll", b"MZ" + b"\0" * 64)
        write(root / "VISE" / "plugins" / "x.asi", b"x")
        result = build_plan(root)
        self.assertEqual(result.exit_code, 3)
        by_source = {mod["source_path"]: mod for mod in result.data["mods"]}
        self.assertEqual(by_source["good.asi"]["status"], "ready")
        self.assertIn("INVALID_INPUT", blocker_codes(by_source["broken.dll"]))
        self.assertEqual(result.data["summary"]["invalid"], 1)

    def test_library_order_is_deterministic(self) -> None:
        first = self.tmp / "first"
        second = self.tmp / "second"
        for root, names in ((first, ("Zeta", "Alpha")), (second, ("Alpha", "Zeta"))):
            for name in names:
                write(root / name / "data.bin", name.encode("ascii"))
            write(root / "marker.asi", good_pe())
        plan_a = build_plan(first, layout="library").data
        plan_b = build_plan(second, layout="library").data
        self.assertEqual(
            json.dumps(plan_a, sort_keys=True),
            json.dumps(plan_b, sort_keys=True),
        )

    def test_symlink_is_skipped(self) -> None:
        root = self.tmp / "sym"
        write(root / "mod.asi", good_pe())
        target = root / "data.txt"
        target.write_text("data", encoding="utf-8")
        link = root / "linked.txt"
        try:
            os.symlink(target.name, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not available")
        result = build_plan(root)
        self.assertEqual(result.exit_code, 0)
        self.assertTrue(any("SKIP_SYMLINK" in w for w in result.data["warnings"]))

    def test_top_level_symlink_inputs_are_rejected(self) -> None:
        real = self.tmp / "realdir"
        write(real / "m.asi", good_pe())
        pkg_dir = self.tmp / "pkgdir"
        write(pkg_dir / "m.asi", good_pe())
        pkg = self.tmp / "modx.pcm"
        convert_mod(pkg_dir, pkg, mod_id="modx", mod_name="ModX")
        dir_link = self.tmp / "dirlink"
        pkg_link = self.tmp / "pkg.pcm"
        try:
            os.symlink(real, dir_link)
            os.symlink(pkg, pkg_link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not available")

        for link in (dir_link, pkg_link):
            with self.subTest(link=link.name):
                with self.assertRaises(PcmodError) as caught:
                    build_plan(link)
                self.assertEqual(caught.exception.code, "INPUT_PATH")
                proc = run_cli(["plan", str(link), "--json"])
                self.assertEqual(proc.returncode, 2, (proc.stdout, proc.stderr))
                self.assertEqual(json.loads(proc.stdout)["error"]["code"], "INPUT_PATH")

        module_link = self.tmp / "module.asi"
        os.symlink(real / "m.asi", module_link)
        module = ModuleInput(name="module.asi", path=module_link, size=1)
        with self.assertRaises(PcmodError) as caught:
            _read_module(module)
        self.assertEqual(caught.exception.code, "INPUT_NOT_FOUND")

    def test_colliding_companion_folder_is_ambiguous_and_not_duplicated(self) -> None:
        root = self.tmp / "collide"
        write(root / "foo-bar.dll", good_pe())
        write(root / "foo_bar.dll", good_pe())
        write(root / "FooBar" / "data.bin", b"payload")

        result = build_plan(root, layout="library")
        self.assertEqual(result.exit_code, 3)
        self.assertIn("AMBIGUOUS_COMPANION: FooBar", result.data["warnings"])
        mods = result.data["mods"]
        modules = [m for m in mods if m["source_path"].endswith(".dll")]
        self.assertEqual(len(modules), 2)
        for mod in modules:
            self.assertEqual(mod["files"]["count"], 0)
            self.assertEqual(mod["memory"]["file_bytes"], 0)
        standalone = [m for m in mods if m["source_path"] == "FooBar"]
        self.assertEqual(len(standalone), 1)
        self.assertEqual(standalone[0]["files"]["count"], 1)
        self.assertIn("NO_IMAGE", blocker_codes(standalone[0]))
        total_payload = sum(
            m["memory"]["file_bytes"] for m in mods if m["source_path"] != "foo-bar.dll"
            and m["source_path"] != "foo_bar.dll"
        )
        self.assertEqual(total_payload, len(b"payload"))

    # -- CLI --------------------------------------------------------------

    def test_cli_ready_and_out_file(self) -> None:
        mod = self.tmp / "climod"
        write(mod / "climod.asi", good_pe())
        out = self.tmp / "plan.json"
        proc = run_cli(["plan", str(mod), "--json", "--out", str(out)])
        self.assertEqual(proc.returncode, 0, (proc.stdout, proc.stderr))
        data = json.loads(proc.stdout)
        self.assertEqual(data["format"], "rs-pcmod-plan/1")
        self.assertEqual(json.loads(out.read_text(encoding="ascii")), data)
        self.assertTrue(out.read_text(encoding="ascii").endswith("\n"))

        # Refuse overwrite without --force, then overwrite with --force.
        out.write_text("old", encoding="ascii")
        refused = run_cli(["plan", str(mod), "--out", str(out)])
        self.assertEqual(refused.returncode, 2, (refused.stdout, refused.stderr))
        self.assertEqual(out.read_text(encoding="ascii"), "old")
        forced = run_cli(["plan", str(mod), "--out", str(out), "--force"])
        self.assertEqual(forced.returncode, 0, (forced.stdout, forced.stderr))
        self.assertEqual(json.loads(out.read_text(encoding="ascii"))["kind"], "mod")
        self.assertEqual(list(self.tmp.glob("plan.json.*.tmp")), [])

    def test_cli_output_refuses_input_and_symlinks(self) -> None:
        mod = self.tmp / "outmod"
        write(mod / "outmod.asi", good_pe())
        pkg = self.tmp / "outmod.pcm"
        convert_mod(mod, pkg, mod_id="outmod", mod_name="OutMod")
        original = pkg.read_bytes()
        same = run_cli(["plan", str(pkg), "--out", str(pkg), "--force", "--json"])
        self.assertEqual(same.returncode, 2, (same.stdout, same.stderr))
        self.assertEqual(json.loads(same.stdout)["error"]["code"], "OUTPUT_EXISTS")
        self.assertEqual(pkg.read_bytes(), original)

        victim = self.tmp / "victim.txt"
        victim.write_text("keep", encoding="ascii")
        link = self.tmp / "out.link"
        dangling = self.tmp / "dangling.link"
        missing_target = self.tmp / "missing-target.txt"
        try:
            os.symlink(victim, link)
            os.symlink(missing_target, dangling)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not available")
        for target in (link, dangling):
            proc = run_cli(["plan", str(mod), "--out", str(target), "--force", "--json"])
            self.assertEqual(proc.returncode, 2, (proc.stdout, proc.stderr))
            self.assertEqual(json.loads(proc.stdout)["error"]["code"], "OUTPUT_EXISTS")
        self.assertEqual(victim.read_text(encoding="ascii"), "keep")
        self.assertFalse(missing_target.exists())
        self.assertTrue(link.is_symlink())

        out_dir = self.tmp / "outdir"
        out_dir.mkdir()
        proc_dir = run_cli(["plan", str(mod), "--out", str(out_dir), "--force", "--json"])
        self.assertEqual(proc_dir.returncode, 2, (proc_dir.stdout, proc_dir.stderr))
        self.assertEqual(json.loads(proc_dir.stdout)["error"]["code"], "OUTPUT_EXISTS")

    def test_cli_blocked_exit_3_and_errors(self) -> None:
        gap = self.tmp / "gapmod"
        write(gap / "gap.dll", gap_pe())
        proc = run_cli(["plan", str(gap), "--json"])
        self.assertEqual(proc.returncode, 3, (proc.stdout, proc.stderr))
        data = json.loads(proc.stdout)
        self.assertIs(data["ok"], True)
        self.assertEqual(data["summary"]["blocked"], 1)

        missing = run_cli(["plan", str(self.tmp / "missing"), "--json"])
        self.assertEqual(missing.returncode, 2)
        err = json.loads(missing.stdout)
        self.assertIs(err["ok"], False)
        self.assertEqual(err["error"]["code"], "INPUT_NOT_FOUND")

        bad_pkg = self.tmp / "bad.pcm"
        bad_pkg.write_bytes(b"not a package")
        proc_bad = run_cli(["plan", str(bad_pkg), "--json"])
        self.assertEqual(proc_bad.returncode, 2)
        self.assertIs(json.loads(proc_bad.stdout)["ok"], False)

        # No console/network options exist.
        no_net = run_cli(["plan", str(gap), "--host", "192.168.4.103"])
        self.assertEqual(no_net.returncode, 1, (no_net.stdout, no_net.stderr))
        self.assertNotIn("Traceback", no_net.stderr)

    def test_cli_layout_rules(self) -> None:
        mod = self.tmp / "climod"
        write(mod / "climod.asi", good_pe())
        pkg = self.tmp / "climod.pcm"
        convert_mod(mod, pkg, mod_id="climod", mod_name="CliMod")
        proc = run_cli(["plan", str(pkg), "--layout", "mod", "--json"])
        self.assertEqual(proc.returncode, 1, (proc.stdout, proc.stderr))
        self.assertEqual(json.loads(proc.stdout)["error"]["code"], "USAGE")


if __name__ == "__main__":
    unittest.main()
