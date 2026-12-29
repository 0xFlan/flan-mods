"""Tests for the host-side console mailbox worker (host-only, stdlib only)."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import posixpath
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parents[1]
PCMOD_DIR = ROOT / "tools" / "pcmod"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "tests"))
sys.path.insert(0, str(PCMOD_DIR))
sys.path.insert(0, str(PCMOD_DIR / "tests"))

import console as mod_console  # noqa: E402
import modbrowser as mb  # noqa: E402
import pe_builder  # noqa: E402
import test_modbrowser as tm  # noqa: E402
from pcmod.container import read_package as read_pcm_package  # noqa: E402


def valid_pe() -> bytes:
    return pe_builder.build_pe(
        imports=[
            ("kernel32.dll", ["VirtualAlloc", "Sleep"]),
            ("msvcrt.dll", ["malloc"]),
        ],
        exports=[("ModEntry", 0x1000)],
        relocs=[0x2800],
    )


class FakeConsole:
    def __init__(self) -> None:
        self.files: dict[str, bytes] = {}
        self.dirs: set[str] = {"/", "/data", "/data/rs"}
        self.fail_put: set[str] = set()

    def list_files(self, remote_dir: str) -> list[str]:
        prefix = remote_dir.rstrip("/") + "/"
        names = set()
        for path in self.files:
            if path.startswith(prefix):
                rest = path[len(prefix) :]
                if rest and "/" not in rest:
                    names.add(rest)
        return sorted(names)

    def read_file(self, remote_path: str, max_bytes: int) -> bytes | None:
        data = self.files.get(remote_path)
        if data is None:
            return None
        if len(data) > max_bytes:
            raise mod_console.ConsoleError("remote file too large")
        return data

    def size(self, remote_path: str) -> int | None:
        data = self.files.get(remote_path)
        return None if data is None else len(data)

    def ensure_dir(self, remote_dir: str) -> None:
        self.dirs.add(remote_dir)

    def put_file(
        self,
        remote_path: str,
        *,
        local_path: Path | None = None,
        data: bytes | None = None,
        expected_size: int | None = None,
        verify_hash: bool = False,
    ) -> None:
        if remote_path in self.fail_put:
            raise mod_console.ConsoleError(f"injected upload failure: {remote_path}")
        if (local_path is None) == (data is None):
            raise AssertionError("one source expected")
        payload = data if data is not None else local_path.read_bytes()
        if expected_size is not None and len(payload) != expected_size:
            raise mod_console.ConsoleError("size mismatch")
        self.ensure_dir(posixpath.dirname(remote_path))
        self.files[remote_path] = payload

    def remove_file(self, remote_path: str) -> bool:
        return self.files.pop(remote_path, None) is not None


def add_marker(fake: FakeConsole, mod_id: str) -> str:
    marker = f"/data/rs/mailbox/{mod_id}.stage"
    fake.files[marker] = mod_console._stage_marker_bytes(mod_id)
    return marker


def decl_doc(origin: str, mod_id: str = "browser_decl") -> tuple[dict[str, Any], bytes]:
    data = tm.decl_bytes(mod_id)
    doc = tm.base_doc(origin)
    doc["mods"] = [
        tm.make_entry(origin, mod_id, "decl", f"/mods/{mod_id}.json", data)
    ]
    return doc, data


class WatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.target = self.dir / "staging"
        self.ctx = tm.client_context()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_decl_install_uploads_and_clears_marker(self) -> None:
        fake = FakeConsole()
        marker = add_marker(fake, "browser_decl")
        with tm.HttpsFixtureServer({}) as server:
            doc, data = decl_doc(server.origin)
            server.routes["/mods/browser_decl.json"] = (200, {}, data)
            catalog = tm.load_doc(doc)
            summary = mod_console.watch_cycle(catalog, self.target, fake, self.ctx)
        self.assertTrue(summary.ok, summary.as_dict())
        self.assertEqual([row["id"] for row in summary.installed], ["browser_decl"])
        self.assertEqual(summary.installed[0]["files"], 1)
        self.assertNotIn(marker, fake.files)
        self.assertEqual(fake.files["/data/rs/mods/browser_decl.json"], data)
        stamp = fake.files["/data/rs/staged/browser_decl.installed"]
        entry = catalog.find("browser_decl")
        self.assertTrue(mod_console.stamp_matches(stamp, entry))
        self.assertEqual((self.target / "browser_decl.json").read_bytes(), data)

    def test_bad_marker_and_unknown_id_stay_pending(self) -> None:
        fake = FakeConsole()
        fake.files["/data/rs/mailbox/bad.stage"] = b"action=remove\nid=bad\n"
        fake.files["/data/rs/mailbox/unknown.stage"] = mod_console._stage_marker_bytes(
            "unknown"
        )
        catalog = tm.load_doc(tm.base_doc())
        summary = mod_console.watch_cycle(catalog, self.target, fake, self.ctx)
        self.assertFalse(summary.ok)
        self.assertEqual(len(summary.errors), 2)
        self.assertEqual(summary.errors[0]["code"], "MAILBOX")
        self.assertEqual(summary.errors[1]["code"], "CATALOG")
        self.assertIn("/data/rs/mailbox/bad.stage", fake.files)
        self.assertIn("/data/rs/mailbox/unknown.stage", fake.files)
        self.assertFalse(any(p.startswith("/data/rs/mods/") for p in fake.files))

    def test_download_failure_keeps_marker_and_retries(self) -> None:
        fake = FakeConsole()
        marker = add_marker(fake, "browser_decl")
        with tm.HttpsFixtureServer({}) as server:
            doc, data = decl_doc(server.origin)
            server.routes["/mods/browser_decl.json"] = (500, {}, b"nope")
            catalog = tm.load_doc(doc)
            first = mod_console.watch_cycle(catalog, self.target, fake, self.ctx)
            self.assertFalse(first.ok)
            self.assertEqual(first.errors[0]["code"], "DOWNLOAD")
            self.assertIn(marker, fake.files)
            self.assertNotIn("/data/rs/mods/browser_decl.json", fake.files)
            self.assertNotIn("/data/rs/staged/browser_decl.installed", fake.files)

            server.routes["/mods/browser_decl.json"] = (200, {}, data)
            second = mod_console.watch_cycle(catalog, self.target, fake, self.ctx)
            self.assertTrue(second.ok, second.as_dict())
            self.assertNotIn(marker, fake.files)
            self.assertEqual(fake.files["/data/rs/mods/browser_decl.json"], data)

    def test_upload_failure_keeps_marker_and_does_not_write_stamp(self) -> None:
        fake = FakeConsole()
        marker = add_marker(fake, "browser_decl")
        fake.fail_put.add("/data/rs/mods/browser_decl.json")
        with tm.HttpsFixtureServer({}) as server:
            doc, data = decl_doc(server.origin)
            server.routes["/mods/browser_decl.json"] = (200, {}, data)
            catalog = tm.load_doc(doc)
            summary = mod_console.watch_cycle(catalog, self.target, fake, self.ctx)
        self.assertFalse(summary.ok)
        self.assertEqual(summary.errors[0]["code"], "CONSOLE")
        self.assertIn(marker, fake.files)
        self.assertNotIn("/data/rs/staged/browser_decl.installed", fake.files)

    def test_existing_stamp_only_removes_marker(self) -> None:
        fake = FakeConsole()
        marker = add_marker(fake, "browser_decl")
        catalog = tm.load_doc(tm.base_doc())
        entry = catalog.find("browser_decl")
        fake.files[mod_console._stamp_path(entry.id)] = mod_console.installed_stamp(entry)
        summary = mod_console.watch_cycle(catalog, self.target, fake, self.ctx)
        self.assertTrue(summary.ok, summary.as_dict())
        self.assertTrue(summary.installed[0]["already"])
        self.assertNotIn(marker, fake.files)
        self.assertEqual([p for p in fake.files if p.startswith("/data/rs/mods/")], [])
        self.assertFalse((self.target / "browser_decl.json").exists())

    def test_vimod_stale_stamp_without_pcm_reconverts(self) -> None:
        archive = tm.make_zip({"mods/Kerosene.asi": valid_pe()})
        fake = FakeConsole()
        marker = add_marker(fake, "kerosene")
        with tm.HttpsFixtureServer({}) as server:
            doc = tm.base_doc(server.origin)
            doc["mods"] = [
                tm.make_entry(
                    server.origin, "kerosene", "vimod", "/mods/kerosene.zip", archive,
                    runtime="vimodloader",
                )
            ]
            server.routes["/mods/kerosene.zip"] = (200, {}, archive)
            catalog = tm.load_doc(doc)
            entry = catalog.find("kerosene")
            fake.files[mod_console._stamp_path(entry.id)] = mod_console.installed_stamp(entry)
            fake.files["/data/rs/staged/kerosene/vimod.zip"] = b"legacy"
            summary = mod_console.watch_cycle(catalog, self.target, fake, self.ctx)
        self.assertTrue(summary.ok, summary.as_dict())
        self.assertFalse(summary.installed[0]["already"])
        self.assertNotIn(marker, fake.files)
        self.assertIn("/data/rs/staged/kerosene.pcm", fake.files)
        self.assertTrue(mod_console.stamp_matches(
            fake.files["/data/rs/staged/kerosene.installed"], entry
        ))

    def test_vimod_kerosene_converts_to_pcm_and_uploads(self) -> None:
        archive = tm.make_zip({
            "mods/Kerosene.asi": valid_pe(),
            "mods/Kerosene/data.txt": b"data",
            "mods/Kerosene/updater/install.bat": b"pc-only",
            "mods/ViceHook.dll": b"pc-only",
            "install.bat": b"pc-only",
            "licenses/THIRD-PARTY.txt": b"license",
        })
        fake = FakeConsole()
        marker = add_marker(fake, "kerosene")
        with tm.HttpsFixtureServer({}) as server:
            doc = tm.base_doc(server.origin)
            doc["mods"] = [
                tm.make_entry(
                    server.origin, "kerosene", "vimod", "/mods/kerosene.zip", archive,
                    runtime="vimodloader",
                )
            ]
            server.routes["/mods/kerosene.zip"] = (200, {}, archive)
            catalog = tm.load_doc(doc)
            summary = mod_console.watch_cycle(catalog, self.target, fake, self.ctx)
        self.assertTrue(summary.ok, summary.as_dict())
        self.assertNotIn(marker, fake.files)
        self.assertFalse(any(p.startswith("/data/GTAVI-MODS/") for p in fake.files))
        self.assertIn("/data/rs/staged/kerosene.pcm", fake.files)
        package = read_pcm_package(fake.files["/data/rs/staged/kerosene.pcm"])
        self.assertEqual(package.manifest["id"], "kerosene")
        self.assertEqual([i["name"] for i in package.manifest["images"]], ["Kerosene.asi"])
        paths = [f["path"] for f in package.manifest["files"]]
        self.assertIn("Kerosene/data.txt", paths)
        self.assertFalse(any("updater" in p or "ViceHook" in p or "install.bat" in p for p in paths))
        self.assertEqual(summary.installed[0]["files"], 1)
        self.assertEqual(summary.installed[0]["bytes"], len(fake.files["/data/rs/staged/kerosene.pcm"]))
        self.assertTrue(
            mod_console.stamp_matches(
                fake.files["/data/rs/staged/kerosene.installed"],
                catalog.find("kerosene"),
            )
        )

    def test_fight_club_nested_zip_uses_vodka_variant(self) -> None:
        vodka = tm.make_zip({
            "fight_club.dll": valid_pe(),
            "FightClub/ui/fist.png": b"png",
            "VeilStudios_by_eyedeuh.txt": b"note",
        })
        larp = tm.make_zip({
            "bin/mods/fight_club.dll": b"larp",
            "mods/FightClub/ui/fist.png": b"larp-png",
        })
        outer = tm.make_zip({
            "FightClub-VI-0.6.0-beta/FightClubVI-0.6.0-beta-LARP-VI.zip": larp,
            "FightClub-VI-0.6.0-beta/FightClubVI-0.6.0-beta-VODKA.zip": vodka,
        })
        fake = FakeConsole()
        marker = add_marker(fake, "fight-club-vi")
        with tm.HttpsFixtureServer({}) as server:
            doc = tm.base_doc(server.origin)
            doc["mods"] = [
                tm.make_entry(
                    server.origin, "fight-club-vi", "vimod", "/mods/fc.zip", outer,
                    runtime="vimodloader",
                )
            ]
            server.routes["/mods/fc.zip"] = (200, {}, outer)
            catalog = tm.load_doc(doc)
            summary = mod_console.watch_cycle(catalog, self.target, fake, self.ctx)
        self.assertTrue(summary.ok, summary.as_dict())
        self.assertNotIn(marker, fake.files)
        self.assertFalse(any(p.startswith("/data/GTAVI-MODS/") for p in fake.files))
        package = read_pcm_package(fake.files["/data/rs/staged/fight-club-vi.pcm"])
        self.assertEqual(package.manifest["id"], "fight-club-vi")
        self.assertEqual([i["name"] for i in package.manifest["images"]], ["fight_club.dll"])
        paths = [f["path"] for f in package.manifest["files"]]
        self.assertIn("FightClub/ui/fist.png", paths)
        self.assertFalse(any("VeilStudios" in path for path in paths))
        self.assertTrue(
            mod_console.stamp_matches(
                fake.files["/data/rs/staged/fight-club-vi.installed"],
                catalog.find("fight-club-vi"),
            )
        )

    def test_homestead_vimod_preserves_data_folder(self) -> None:
        archive = tm.make_zip({
            "homestead.dll": valid_pe(),
            "Homestead/data/a.txt": b"a",
            "other.txt": b"o",
        })
        fake = FakeConsole()
        marker = add_marker(fake, "homestead")
        with tm.HttpsFixtureServer({}) as server:
            doc = tm.base_doc(server.origin)
            doc["mods"] = [
                tm.make_entry(
                    server.origin, "homestead", "vimod", "/mods/homestead.zip", archive,
                    runtime="vimodloader",
                )
            ]
            server.routes["/mods/homestead.zip"] = (200, {}, archive)
            catalog = tm.load_doc(doc)
            summary = mod_console.watch_cycle(catalog, self.target, fake, self.ctx)
        self.assertTrue(summary.ok, summary.as_dict())
        self.assertNotIn(marker, fake.files)
        package = read_pcm_package(fake.files["/data/rs/staged/homestead.pcm"])
        self.assertEqual([i["name"] for i in package.manifest["images"]], ["homestead.dll"])
        paths = [f["path"] for f in package.manifest["files"]]
        self.assertIn("Homestead/data/a.txt", paths)
        self.assertNotIn("other.txt", paths)
        self.assertTrue(
            mod_console.stamp_matches(
                fake.files["/data/rs/staged/homestead.installed"],
                catalog.find("homestead"),
            )
        )

    def test_vehicle_pack_is_gated_without_upload(self) -> None:
        part1 = b"part-one"
        extras = b"extras"
        fake = FakeConsole()
        marker = add_marker(fake, "real-vehicles-pack")
        with tm.HttpsFixtureServer({}) as server:
            doc = tm.base_doc(server.origin)
            doc["mods"] = [
                tm.make_pack_entry(
                    server.origin,
                    "real-vehicles-pack",
                    [
                        ("Real Vehicles Pack/levels.o6tail.part1", "/mods/part1", part1),
                        ("Real Vehicles Pack/pack-extras.zip", "/mods/extras", extras),
                    ],
                    runtime="vimodloader",
                )
            ]
            server.routes["/mods/part1"] = (200, {}, part1)
            server.routes["/mods/extras"] = (200, {}, extras)
            catalog = tm.load_doc(doc)
            summary = mod_console.watch_cycle(catalog, self.target, fake, self.ctx)
        self.assertFalse(summary.ok)
        self.assertEqual(summary.installed, [])
        self.assertEqual(len(summary.errors), 1)
        self.assertEqual(summary.errors[0]["code"], "UNSUPPORTED_VEHICLE_PACK")
        self.assertIn(marker, fake.files)
        self.assertEqual(summary.pending, ["real-vehicles-pack"])
        self.assertFalse(any(p.startswith("/data/GTAVI-MODS/") for p in fake.files))
        self.assertNotIn("/data/rs/staged/real-vehicles-pack.pcm", fake.files)
        self.assertNotIn("/data/rs/staged/real-vehicles-pack.installed", fake.files)
        self.assertFalse((self.target / "real-vehicles-pack").exists())

    def test_vimod_vise_requirement_is_gated(self) -> None:
        archive = tm.make_zip({"mods/a.lua": b"print('x')"})
        fake = FakeConsole()
        marker = add_marker(fake, "supergta")
        with tm.HttpsFixtureServer({}) as server:
            doc = tm.base_doc(server.origin)
            doc["mods"] = [
                tm.make_entry(
                    server.origin, "supergta", "vimod", "/mods/supergta.zip", archive,
                    runtime="vimodloader", requires=["vise"],
                )
            ]
            server.routes["/mods/supergta.zip"] = (200, {}, archive)
            catalog = tm.load_doc(doc)
            summary = mod_console.watch_cycle(catalog, self.target, fake, self.ctx)
        self.assertFalse(summary.ok)
        self.assertEqual(summary.errors[0]["code"], "NEEDS_VISE")
        self.assertIn(marker, fake.files)
        self.assertFalse(any(p.startswith(("/data/GTAVI-MODS/", "/data/rs/staged/")) for p in fake.files))
        self.assertFalse((self.target / "supergta").exists())

    def test_vimod_vise_package_is_rejected(self) -> None:
        archive = tm.make_zip({
            "mods/a.lua": b"print('x')",
            "packages/b.pak": b"p",
            "setup/x.exe": b"x",
        })
        fake = FakeConsole()
        marker = add_marker(fake, "supergta")
        with tm.HttpsFixtureServer({}) as server:
            doc = tm.base_doc(server.origin)
            doc["mods"] = [
                tm.make_entry(
                    server.origin, "supergta", "vimod", "/mods/supergta.zip", archive,
                    runtime="vimodloader",
                )
            ]
            server.routes["/mods/supergta.zip"] = (200, {}, archive)
            catalog = tm.load_doc(doc)
            summary = mod_console.watch_cycle(catalog, self.target, fake, self.ctx)
        self.assertFalse(summary.ok)
        self.assertEqual(summary.errors[0]["code"], "NEEDS_VISE")
        self.assertIn(marker, fake.files)
        self.assertFalse(any(p.startswith(("/data/GTAVI-MODS/", "/data/rs/staged/")) for p in fake.files))

    def test_vimod_bad_pe_keeps_marker(self) -> None:
        archive = tm.make_zip({"mods/bad.asi": b"not a PE"})
        fake = FakeConsole()
        marker = add_marker(fake, "badmod")
        with tm.HttpsFixtureServer({}) as server:
            doc = tm.base_doc(server.origin)
            doc["mods"] = [
                tm.make_entry(
                    server.origin, "badmod", "vimod", "/mods/badmod.zip", archive,
                    runtime="vimodloader",
                )
            ]
            server.routes["/mods/badmod.zip"] = (200, {}, archive)
            catalog = tm.load_doc(doc)
            summary = mod_console.watch_cycle(catalog, self.target, fake, self.ctx)
        self.assertFalse(summary.ok)
        self.assertIn(marker, fake.files)
        self.assertNotIn("/data/rs/staged/badmod.pcm", fake.files)
        self.assertNotIn("/data/rs/staged/badmod.installed", fake.files)
        self.assertFalse(any(p.startswith("/data/GTAVI-MODS/") for p in fake.files))

    def test_vimod_upload_failure_keeps_marker_and_no_stamp(self) -> None:
        archive = tm.make_zip({"mods/Kerosene.asi": valid_pe()})
        fake = FakeConsole()
        fake.fail_put.add("/data/rs/staged/kerosene.pcm")
        marker = add_marker(fake, "kerosene")
        with tm.HttpsFixtureServer({}) as server:
            doc = tm.base_doc(server.origin)
            doc["mods"] = [
                tm.make_entry(
                    server.origin, "kerosene", "vimod", "/mods/kerosene.zip", archive,
                    runtime="vimodloader",
                )
            ]
            server.routes["/mods/kerosene.zip"] = (200, {}, archive)
            catalog = tm.load_doc(doc)
            summary = mod_console.watch_cycle(catalog, self.target, fake, self.ctx)
        self.assertFalse(summary.ok)
        self.assertEqual(summary.errors[0]["code"], "CONSOLE")
        self.assertIn(marker, fake.files)
        self.assertNotIn("/data/rs/staged/kerosene.pcm", fake.files)
        self.assertNotIn("/data/rs/staged/kerosene.installed", fake.files)

    def test_vimod_stamp_records_pcm_hash_and_size(self) -> None:
        archive = tm.make_zip({"mods/Kerosene.asi": valid_pe()})
        fake = FakeConsole()
        marker = add_marker(fake, "kerosene")
        with tm.HttpsFixtureServer({}) as server:
            doc = tm.base_doc(server.origin)
            doc["mods"] = [
                tm.make_entry(
                    server.origin, "kerosene", "vimod", "/mods/kerosene.zip", archive,
                    runtime="vimodloader",
                )
            ]
            server.routes["/mods/kerosene.zip"] = (200, {}, archive)
            catalog = tm.load_doc(doc)
            summary = mod_console.watch_cycle(catalog, self.target, fake, self.ctx)
        self.assertTrue(summary.ok, summary.as_dict())
        self.assertNotIn(marker, fake.files)
        pcm = fake.files["/data/rs/staged/kerosene.pcm"]
        stamp = fake.files["/data/rs/staged/kerosene.installed"]
        self.assertTrue(mod_console.stamp_matches(stamp, catalog.find("kerosene")))
        fields = mod_console._parse_stamp(stamp)
        self.assertEqual(fields["pcm_sha256"], hashlib.sha256(pcm).hexdigest())
        self.assertEqual(int(fields["pcm_size"]), len(pcm))
        bad_sha = stamp.replace(fields["pcm_sha256"].encode(), b"BAD")
        self.assertFalse(mod_console.stamp_matches(bad_sha, catalog.find("kerosene")))
        bad_size = stamp.replace(b"pcm_size=" + fields["pcm_size"].encode(), b"pcm_size=0")
        self.assertFalse(mod_console.stamp_matches(bad_size, catalog.find("kerosene")))

    def test_vimod_same_size_corrupt_pcm_reconverts(self) -> None:
        archive = tm.make_zip({
            "mods/Kerosene.asi": valid_pe(),
            "mods/Kerosene/data.txt": b"data",
        })
        fake = FakeConsole()
        add_marker(fake, "kerosene")
        with tm.HttpsFixtureServer({}) as server:
            doc = tm.base_doc(server.origin)
            doc["mods"] = [
                tm.make_entry(
                    server.origin, "kerosene", "vimod", "/mods/kerosene.zip", archive,
                    runtime="vimodloader",
                )
            ]
            server.routes["/mods/kerosene.zip"] = (200, {}, archive)
            catalog = tm.load_doc(doc)
            first = mod_console.watch_cycle(
                catalog, self.target, fake, self.ctx, log=lambda _text: None
            )
            self.assertTrue(first.ok, first.as_dict())
            pcm_path = "/data/rs/staged/kerosene.pcm"
            original = fake.files[pcm_path]

            # A matching stamp skips conversion and just removes the marker.
            add_marker(fake, "kerosene")
            second = mod_console.watch_cycle(
                catalog, self.target, fake, self.ctx, log=lambda _text: None
            )
            self.assertTrue(second.ok, second.as_dict())
            self.assertTrue(second.installed[0]["already"])

            # Same-size corruption must not be treated as installed.
            corrupt = bytearray(original)
            corrupt[-1] ^= 1
            fake.files[pcm_path] = bytes(corrupt)
            add_marker(fake, "kerosene")
            third = mod_console.watch_cycle(
                catalog, self.target, fake, self.ctx, log=lambda _text: None
            )
        self.assertTrue(third.ok, third.as_dict())
        self.assertFalse(third.installed[0]["already"])
        self.assertEqual(fake.files[pcm_path], original)

    def test_vimod_archive_with_vehicle_pack_is_rejected(self) -> None:
        archive = tm.make_zip({
            "Demo.asi": valid_pe(),
            "Real Vehicles Pack/levels.o6tail.part1": b"part",
        })
        fake = FakeConsole()
        marker = add_marker(fake, "demo-mod")
        with tm.HttpsFixtureServer({}) as server:
            doc = tm.base_doc(server.origin)
            doc["mods"] = [
                tm.make_entry(
                    server.origin, "demo-mod", "vimod", "/mods/demo.zip", archive,
                    runtime="vimodloader",
                )
            ]
            server.routes["/mods/demo.zip"] = (200, {}, archive)
            catalog = tm.load_doc(doc)
            summary = mod_console.watch_cycle(catalog, self.target, fake, self.ctx)
        self.assertFalse(summary.ok)
        self.assertEqual(summary.errors[0]["code"], "UNSUPPORTED_VEHICLE_PACK")
        self.assertIn(marker, fake.files)
        self.assertNotIn("/data/rs/staged/demo-mod.pcm", fake.files)
        self.assertNotIn("/data/rs/staged/demo-mod.installed", fake.files)
        self.assertFalse(any(p.startswith("/data/GTAVI-MODS/") for p in fake.files))

    def test_run_watch_once_json_and_idle(self) -> None:
        fake = FakeConsole()
        marker = add_marker(fake, "browser_decl")
        with tm.HttpsFixtureServer({}) as server:
            doc, data = decl_doc(server.origin)
            server.routes["/mods/browser_decl.json"] = (200, {}, data)
            catalog = tm.load_doc(doc)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = mod_console.run_watch(
                    catalog,
                    "127.0.0.1",
                    self.target,
                    once=True,
                    as_json=True,
                    console=fake,
                    ssl_context=self.ctx,
                )
            self.assertEqual(code, 0, out.getvalue())
            report = json.loads(out.getvalue().strip().splitlines()[-1])
            self.assertTrue(report["ok"])
            self.assertEqual(report["installed"][0]["id"], "browser_decl")
            self.assertNotIn(marker, fake.files)

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = mod_console.run_watch(
                    catalog,
                    "127.0.0.1",
                    self.target,
                    once=True,
                    console=fake,
                    ssl_context=self.ctx,
                )
            self.assertEqual(code, 0)
            self.assertIn("OK: no stage requests", out.getvalue())


class VimodTreeTests(unittest.TestCase):
    def test_supergta_vi_emotes_homestead_and_generic(self) -> None:
        cases = [
            (
                "supergta",
                {"mods/a.lua": b"a", "packages/b.pak": b"b", "setup/x.exe": b"x"},
                {"SuperGTA/mods/a.lua", "SuperGTA/packages/b.pak"},
            ),
            (
                "vi-emotes",
                {"plugins/a.asi": b"a", "scripts/b.lua": b"b", "readme.txt": b"r"},
                {"VI-Emotes/plugins/a.asi", "VI-Emotes/scripts/b.lua"},
            ),
            (
                "homestead",
                {"homestead.dll": b"d", "Homestead/data/a.txt": b"a", "other.txt": b"o"},
                {"homestead.dll", "Homestead/data/a.txt"},
            ),
            (
                "other-mod",
                {"some_mod.asi": b"a", "Some_Mod/data.txt": b"d"},
                {"some_mod.asi", "Some_Mod/data.txt"},
            ),
            (
                "other-mod",
                {"ModRoot/mods/other.dll": b"d", "ModRoot/mods/other/x.txt": b"x"},
                {"other.dll", "other/x.txt"},
            ),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for index, (mod_id, files, expected) in enumerate(cases):
                archive = root / f"case{index}.zip"
                archive.write_bytes(tm.make_zip(files))
                entry = mb.validate_catalog_document(
                    {
                        "schema": mb.SCHEMA,
                        "allowed_origins": ["https://example.com"],
                        "limits": {"max_download_bytes": 1024, "timeout_seconds": 5},
                        "mods": [
                            {
                                "id": mod_id,
                                "name": "Other Mod" if mod_id == "other-mod" else mod_id.title(),
                                "version": "1.0.0",
                                "author": "T",
                                "summary": "s",
                                "kind": "vimod",
                                "url": f"https://example.com/{mod_id}.zip",
                                "size": len(archive.read_bytes()),
                                "sha256": tm.sha256_hex(archive.read_bytes()),
                            }
                        ],
                    }
                ).entries[0]
                out = root / f"out{index}"
                rels = set(mod_console.build_vimod_tree(entry, archive, out))
                self.assertEqual(rels, expected, mod_id)

    def test_zip_slip_and_symlink_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "evil.zip"
            archive.write_bytes(tm.make_zip({"../evil.asi": b"x"}))
            entry = mb.validate_catalog_document(
                {
                    "schema": mb.SCHEMA,
                    "allowed_origins": ["https://example.com"],
                    "limits": {"max_download_bytes": 1024, "timeout_seconds": 5},
                    "mods": [
                        {
                            "id": "evil-mod",
                            "name": "Evil",
                            "version": "1.0.0",
                            "author": "T",
                            "summary": "s",
                            "kind": "vimod",
                            "url": "https://example.com/evil.zip",
                            "size": 1,
                            "sha256": "0" * 64,
                        }
                    ],
                }
            ).entries[0]
            with self.assertRaises(mb.VerificationError):
                mod_console.build_vimod_tree(entry, archive, root / "out")
            self.assertFalse((root / "evil.asi").exists())


class HelperTests(unittest.TestCase):
    def test_ftp_list_parser_and_remote_path(self) -> None:
        items = mod_console._parse_list_lines([
            "drwxrwxrwx 2 0 0 65536 Dec 28 23:53 .",
            "drwxrwxrwx 2 0 0 65536 Dec 28 23:53 ..",
            "-rw-r--r-- 1 0 0 35 Dec 28 23:52 real-vehicles-pack.stage",
        ])
        self.assertEqual(
            items,
            [
                (".", "dir"),
                ("..", "dir"),
                ("real-vehicles-pack.stage", "file"),
            ],
        )
        self.assertEqual(
            mod_console._remote_path("/data/GTAVI-MODS/Real Vehicles Pack/a.txt"),
            "/data/GTAVI-MODS/Real Vehicles Pack/a.txt",
        )
        for bad in ("relative", "/data/../etc/passwd", "/data/a\\b", "/data/a\nb"):
            with self.assertRaises(mod_console.ConsoleError):
                mod_console._remote_path(bad)

    def test_stamp_text_validation(self) -> None:
        entry = mb.validate_catalog_document(tm.base_doc()).entries[0]
        stamp = mod_console.installed_stamp(entry)
        self.assertTrue(mod_console.stamp_matches(stamp, entry))
        self.assertFalse(mod_console.stamp_matches(stamp + b"extra=1\n", entry))
        self.assertFalse(mod_console.stamp_matches(stamp.replace(b"1.0.0", b"2.0.0"), entry))
        self.assertFalse(mod_console.stamp_matches(b"", entry))
        self.assertFalse(mod_console.stamp_matches(None, entry))
        with self.assertRaises(mod_console.ConsoleError):
            mod_console.installed_stamp(entry, pcm_sha256="a" * 64, pcm_size=10)

        doc = tm.base_doc("https://example.com")
        doc["mods"] = [
            tm.make_entry("https://example.com", "demo-mod", "vimod", "/demo.zip", b"zip")
        ]
        vimod = mb.validate_catalog_document(doc).entries[0]
        legacy = mod_console.installed_stamp(vimod)
        self.assertTrue(mod_console.stamp_matches(legacy, vimod))
        vimod_stamp = mod_console.installed_stamp(
            vimod, pcm_sha256="a" * 64, pcm_size=10
        )
        self.assertTrue(mod_console.stamp_matches(vimod_stamp, vimod))
        self.assertFalse(
            mod_console.stamp_matches(
                vimod_stamp.replace(b"pcm_sha256=" + b"a" * 64, b"pcm_sha256=BAD"), vimod
            )
        )


if __name__ == "__main__":
    unittest.main()
