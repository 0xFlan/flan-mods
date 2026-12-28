"""Tests for rs-modbrowser (host-only, stdlib only, no mod code executed)."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))

import modbrowser as mb  # noqa: E402

TOOL = HERE / "rs-modbrowser"
CERT = HERE / "tests" / "fixtures" / "test_cert.pem"
KEY = HERE / "tests" / "fixtures" / "test_key.pem"
EXAMPLE_CATALOG = HERE / "catalog.example.json"
GEN_PCM = ROOT / "tests" / "pcm_runtime" / "gen_fixture_pkg.py"


def decl_bytes(mod_id: str = "browser_decl") -> bytes:
    doc = {
        "format": "rs-mod-decl/1",
        "id": mod_id,
        "name": "Browser Decl",
        "version": "1.0.0",
        "author": "Tester",
        "capabilities": ["player"],
        "page": {
            "title": "Browser Decl",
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
    return json.dumps(doc).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def base_doc(origin: str = "https://example.com") -> dict[str, Any]:
    return {
        "schema": mb.SCHEMA,
        "allowed_origins": [origin],
        "limits": {
            "max_download_bytes": 1024 * 1024,
            "timeout_seconds": 5,
            "max_entries": 16,
        },
        "mods": [
            {
                "id": "browser_decl",
                "name": "Browser Decl",
                "version": "1.0.0",
                "author": "Tester",
                "summary": "Test declarative mod.",
                "kind": "decl",
                "url": f"{origin}/mods/browser_decl.json",
                "size": 1,
                "sha256": "0" * 64,
            }
        ],
    }


def make_entry(
    origin: str,
    mod_id: str,
    kind: str,
    path: str,
    data: bytes,
    **extra: Any,
) -> dict[str, Any]:
    entry = {
        "id": mod_id,
        "name": mod_id.replace("_", " ").title(),
        "version": "1.0.0",
        "author": "Tester",
        "summary": "Test entry.",
        "kind": kind,
        "url": f"{origin}{path}",
        "size": len(data),
        "sha256": sha256_hex(data),
    }
    entry.update(extra)
    return entry


def make_zip(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def make_pack_entry(
    origin: str,
    mod_id: str,
    items: list[tuple[str, str, bytes]],
    **extra: Any,
) -> dict[str, Any]:
    entry = {
        "id": mod_id,
        "name": mod_id.replace("_", " ").title(),
        "version": "1.0.0",
        "author": "Tester",
        "summary": "Test vehicle pack.",
        "kind": "vehicle_pack",
        "files": [
            {
                "name": name,
                "url": f"{origin}{path}",
                "size": len(data),
                "sha256": sha256_hex(data),
            }
            for name, path, data in items
        ],
    }
    entry.update(extra)
    return entry


def write_catalog(directory: Path, doc: dict[str, Any]) -> Path:
    path = directory / "catalog.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def load_doc(doc: dict[str, Any]) -> mb.Catalog:
    return mb.validate_catalog_document(doc)


def client_context() -> ssl.SSLContext:
    return ssl.create_default_context(cafile=str(CERT))


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        pass

    def do_GET(self) -> None:
        route = getattr(self.server, "routes", {}).get(self.path)
        if route is None:
            body = b"not found"
            self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if callable(route):
            route(self)
            return
        status, headers, body = route
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class HttpsFixtureServer:
    def __init__(self, routes: dict[str, Any]):
        self.routes = routes
        self.origin = ""
        self.httpd: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None

    def __enter__(self) -> "HttpsFixtureServer":
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.httpd.daemon_threads = True
        self.httpd.routes = self.routes  # type: ignore[attr-defined]
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(CERT), str(KEY))
        self.httpd.socket = context.wrap_socket(
            self.httpd.socket, server_side=True
        )
        self.origin = f"https://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(
            target=self.httpd.serve_forever, daemon=True
        )
        self.thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()
        if self.thread is not None:
            self.thread.join(timeout=5)


class BrowserCatalogTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def assert_bad(self, doc: dict[str, Any], needle: str | None = None) -> None:
        with self.assertRaises(mb.CatalogError) as ctx:
            load_doc(doc)
        if needle is not None:
            self.assertIn(needle, str(ctx.exception))

    def test_example_catalog_valid(self) -> None:
        catalog = mb.load_catalog(EXAMPLE_CATALOG)
        self.assertEqual(
            [entry.kind for entry in catalog.entries],
            ["decl", "pcm", "rsmod", "vimod", "vehicle_pack"],
        )
        self.assertEqual(catalog.entries[0].filename, "demo_trainer.json")
        self.assertEqual(catalog.entries[3].filename, "demo_vimod.zip")
        self.assertEqual(catalog.entries[4].filename, "demo_vehicle_pack")
        self.assertEqual(
            catalog.entries[4].total_size, 268435456 + 128973936
        )
        self.assertEqual(catalog.entries[3].runtime, "vimodloader")
        self.assertEqual(catalog.max_package_bytes, mb.MAX_PACKAGE_BYTES)

    def test_real_catalog_valid(self) -> None:
        catalog = mb.load_catalog(ROOT / "catalog" / "mods.json")
        by_id = {entry.id: entry for entry in catalog.entries}
        self.assertEqual(
            set(by_id),
            {
                "kerosene",
                "homestead",
                "real-vehicles-pack",
                "fight-club-vi",
                "supergta",
                "vi-emotes",
            },
        )
        rvp = by_id["real-vehicles-pack"]
        self.assertEqual(rvp.kind, "vehicle_pack")
        self.assertEqual(rvp.runtime, "vimodloader")
        self.assertEqual(len(rvp.files), 3)
        self.assertEqual(rvp.total_size, 3710220096)
        self.assertEqual(
            [f.name for f in rvp.files],
            [
                "Real Vehicles Pack/levels.o6tail.part1",
                "Real Vehicles Pack/levels.o6tail.part2",
                "Real Vehicles Pack/pack-extras.zip",
            ],
        )
        self.assertEqual(by_id["kerosene"].kind, "vimod")
        self.assertEqual(by_id["homestead"].kind, "vimod")
        self.assertEqual(by_id["supergta"].requires, ("vise",))
        self.assertEqual(by_id["vi-emotes"].requires, ("vise",))
        self.assertIn("https://release-assets.githubusercontent.com", catalog.origins)
        self.assertIn("https://lucia.st", catalog.origins)

    def test_origin_normalization(self) -> None:
        doc = base_doc("https://EXAMPLE.com:443/")
        doc["mods"][0]["url"] = "https://example.com:443/mods/x.json"
        catalog = load_doc(doc)
        self.assertEqual(catalog.origins, ("https://example.com",))
        doc = base_doc("https://127.0.0.1:8443")
        doc["mods"][0]["url"] = "https://127.0.0.1:8443/mods/x.json"
        self.assertEqual(load_doc(doc).origins, ("https://127.0.0.1:8443",))
        doc = base_doc("https://127.0.0.1:8443")
        doc["mods"][0]["url"] = "https://127.0.0.1:9443/mods/x.json"
        self.assert_bad(doc, "origin is not allowlisted")

    def test_strict_root_and_limits(self) -> None:
        d = base_doc(); d["extra"] = 1
        self.assert_bad(d, "unknown field")
        d = base_doc(); d["schema"] = "other"
        self.assert_bad(d, "schema")
        d = base_doc(); del d["limits"]
        self.assert_bad(d, "missing field")
        d = base_doc(); d["limits"]["extra"] = 1
        self.assert_bad(d, "unknown field")
        d = base_doc(); del d["limits"]["timeout_seconds"]
        self.assert_bad(d, "missing timeout_seconds")
        for value in (0, True, "5", mb.MAX_DOWNLOAD_BYTES + 1):
            d = base_doc(); d["limits"]["max_download_bytes"] = value
            self.assert_bad(d, "max_download_bytes")
        for value in (0, True, mb.MAX_TIMEOUT_SECONDS + 1, 1.5):
            d = base_doc(); d["limits"]["timeout_seconds"] = value
            self.assert_bad(d, "timeout_seconds")
        for value in (0, -1, True, "5", 1.5, mb.MAX_PACKAGE_BYTES + 1):
            d = base_doc(); d["limits"]["max_package_bytes"] = value
            self.assert_bad(d, "max_package_bytes")
        d = base_doc()
        self.assertEqual(
            load_doc(d).max_package_bytes, mb.MAX_PACKAGE_BYTES
        )
        d["limits"]["max_package_bytes"] = 12345
        self.assertEqual(load_doc(d).max_package_bytes, 12345)
        d = base_doc()
        d["limits"]["max_package_bytes"] = 100
        d["mods"][0]["size"] = 101
        self.assert_bad(d, "max_package_bytes")
        for value in (0, True, mb.MAX_ENTRIES + 1):
            d = base_doc(); d["limits"]["max_entries"] = value
            self.assert_bad(d, "max_entries")
        d = base_doc(); d["mods"] = "no"
        self.assert_bad(d, "mods")
        d = base_doc(); d["limits"]["max_entries"] = 1
        d["mods"].append(copy.deepcopy(d["mods"][0]))
        d["mods"][1]["id"] = "second"
        self.assert_bad(d, "at most 1")

    def test_strict_origins(self) -> None:
        cases = [
            [],
            ["http://example.com"],
            ["file:///tmp/x"],
            ["https://example.com/path"],
            ["https://example.com?x=1"],
            ["https://user@example.com"],
            ["https://example.com:0"],
            ["https://example.com:99999"],
            ["https://example.com", "https://EXAMPLE.com:443"],
            ["https://example.com"] * (mb.MAX_ORIGINS + 1),
        ]
        for origins in cases:
            d = base_doc()
            d["allowed_origins"] = origins
            self.assert_bad(d)

    def test_strict_fields(self) -> None:
        d = base_doc(); del d["mods"][0]["id"]
        self.assert_bad(d, "missing field")
        d = base_doc(); d["mods"][0]["extra"] = 1
        self.assert_bad(d, "unknown field")
        for mod_id in ("../evil", "Upper", "a", "con", "a/b", "x" * 33, "bad id"):
            d = base_doc(); d["mods"][0]["id"] = mod_id
            self.assert_bad(d, "id")
        d = base_doc(); d["mods"][0]["kind"] = "zip"
        self.assert_bad(d, "kind")
        d = base_doc(); d["mods"][0]["kind"] = 5
        self.assert_bad(d, "kind")
        for key, value in (
            ("name", ""),
            ("name", "x" * 81),
            ("version", ""),
            ("author", ""),
            ("summary", ""),
            ("summary", "x" * 241),
            ("name", "bad\nname"),
        ):
            d = base_doc(); d["mods"][0][key] = value
            self.assert_bad(d, key)
        for key in ("name", "version", "author", "summary"):
            d = base_doc(); d["mods"][0][key] = 5
            self.assert_bad(d, key)

    def test_strict_url_and_hash(self) -> None:
        bad_urls = [
            "http://example.com/mods/x",
            "file:///tmp/x",
            "https://other.example/mods/x",
            "https://user:pass@example.com/mods/x",
            "https://example.com/mods/x#frag",
            "https://example.com/mods/a b",
            "https://example.com/mods/a\\b",
            "https://example.com:99999/x",
        ]
        for url in bad_urls:
            d = base_doc(); d["mods"][0]["url"] = url
            self.assert_bad(d, "url")
        for sha in ("0" * 63, "0" * 65, "A" * 64, "g" * 64, 5):
            d = base_doc(); d["mods"][0]["sha256"] = sha
            self.assert_bad(d, "sha256")
        for size in (0, -1, True, 1.5, mb.MAX_DOWNLOAD_BYTES * 2):
            d = base_doc(); d["mods"][0]["size"] = size
            self.assert_bad(d, "size")
        d = base_doc(); d["mods"][0]["size"] = 1024 * 1024 + 1
        self.assert_bad(d, "size")
        d = base_doc(); d["mods"][0]["signature"] = "ab" * 64
        self.assertEqual(len(load_doc(d).entries[0].signature), 128)
        for sig in ("ab", "G" * 128, 5):
            d = base_doc(); d["mods"][0]["signature"] = sig
            self.assert_bad(d, "signature")
        d = base_doc(); d["mods"][0]["source_page"] = "http://example.com/mod"
        self.assert_bad(d, "source_page")
        d = base_doc(); d["mods"][0]["source_page"] = "https://example.com/mod"
        self.assertEqual(load_doc(d).entries[0].source_page, "https://example.com/mod")

    def test_strict_optional_fields(self) -> None:
        d = base_doc()
        d["mods"][0]["runtime"] = "vimodloader"
        d["mods"][0]["requires"] = ["vise"]
        entry = load_doc(d).entries[0]
        self.assertEqual(entry.runtime, "vimodloader")
        self.assertEqual(entry.requires, ("vise",))
        d = base_doc()
        d["mods"][0]["runtime"] = None
        self.assert_bad(d, "runtime")
        for value in ("", "Upper", "bad runtime", "x" * 33, 5, "a/b"):
            d = base_doc()
            d["mods"][0]["runtime"] = value
            self.assert_bad(d, "runtime")
        for value in ("vise", [5], ["vise", "vise"], ["Bad"], ["x" * 33], ["a"] * 9):
            d = base_doc()
            d["mods"][0]["requires"] = value
            self.assert_bad(d, "requires")
        d = base_doc()
        d["mods"][0]["requires"] = []
        self.assertEqual(load_doc(d).entries[0].requires, ())

    def test_strict_vehicle_pack_files(self) -> None:
        origin = "https://example.com"
        items = [
            ("Real Vehicles Pack/levels.o6tail.part1", "/mods/p1", b"abc"),
            ("Real Vehicles Pack/pack-extras.zip", "/mods/extras", b"de"),
        ]

        def pack_doc(pack_items: list[tuple[str, str, bytes]], **extra: Any) -> dict[str, Any]:
            d = base_doc(origin)
            d["mods"] = [make_pack_entry(origin, "vehicles", pack_items, **extra)]
            return d

        catalog = load_doc(pack_doc(items))
        entry = catalog.entries[0]
        self.assertEqual(entry.kind, "vehicle_pack")
        self.assertEqual(entry.filename, "vehicles")
        self.assertEqual(entry.total_size, 5)
        self.assertEqual(
            [item.name for item in entry.files],
            [name for name, _, _ in items],
        )
        self.assertIsNone(entry.url)
        self.assertEqual(entry.files[0].url, f"{origin}/mods/p1")

        d = pack_doc(items)
        del d["mods"][0]["files"]
        self.assert_bad(d, "missing field files")
        for files in ("no", [], "x", [None] * (mb.MAX_PACK_FILES + 1)):
            d = pack_doc(items)
            d["mods"][0]["files"] = files
            self.assert_bad(d, "files")
        d = pack_doc(items)
        d["mods"][0]["url"] = f"{origin}/mods/x"
        self.assert_bad(d, "unknown field url")
        d = pack_doc(items)
        d["mods"][0]["files"][0]["extra"] = 1
        self.assert_bad(d, "unknown field")
        d = pack_doc(items)
        del d["mods"][0]["files"][0]["sha256"]
        self.assert_bad(d, "missing field")

        bad_names = [
            "/abs", "../up", "a/../b", "a\\b", "a//b", "C:/x", "a/",
            ".", "..", "", "nul", "dir/con.txt", "a/./b", "a/b.", "a/b ",
        ]
        for name in bad_names:
            d = pack_doc([(name, "/mods/x", b"x")])
            with self.subTest(name=name):
                self.assert_bad(d, "name")
        d = pack_doc([
            ("Real Vehicles Pack/a", "/mods/a", b"a"),
            ("real vehicles pack/A", "/mods/b", b"b"),
        ])
        self.assert_bad(d, "duplicate file name")
        d = pack_doc([
            ("folder", "/mods/a", b"a"),
            ("folder/file", "/mods/b", b"b"),
        ])
        self.assert_bad(d, "conflicts with directory")

        d = pack_doc(items)
        d["mods"][0]["files"][0]["url"] = "http://example.com/mods/p1"
        self.assert_bad(d, "url")
        d = pack_doc(items)
        d["mods"][0]["files"][0]["url"] = "https://other.example/mods/p1"
        self.assert_bad(d, "origin is not allowlisted")
        d = pack_doc(items)
        d["mods"][0]["files"][0]["sha256"] = "A" * 64
        self.assert_bad(d, "sha256")
        for size in (0, -1, True, 1.5, mb.MAX_DOWNLOAD_BYTES * 2):
            d = pack_doc(items)
            d["mods"][0]["files"][0]["size"] = size
            self.assert_bad(d, "size")
        d = pack_doc(items)
        d["limits"]["max_download_bytes"] = 2
        self.assert_bad(d, "size")
        d = pack_doc(items)
        d["limits"]["max_package_bytes"] = 4
        self.assert_bad(d, "max_package_bytes")

        d = pack_doc(items, runtime="vimodloader", requires=["vise"])
        entry = load_doc(d).entries[0]
        self.assertEqual(entry.runtime, "vimodloader")
        self.assertEqual(entry.requires, ("vise",))
        d = pack_doc(items, signature="ab" * 64)
        self.assertEqual(len(load_doc(d).entries[0].signature), 128)

    def test_duplicate_ids_and_bytes(self) -> None:
        d = base_doc()
        d["mods"].append(copy.deepcopy(d["mods"][0]))
        self.assert_bad(d, "duplicate id")
        raw = (
            '{"schema":"rs-modbrowser-catalog/2","schema":"rs-modbrowser-catalog/2",'
            '"allowed_origins":["https://example.com"],'
            '"limits":{"max_download_bytes":10,"timeout_seconds":1},"mods":[]}'
        ).encode()
        with self.assertRaises(mb.CatalogError):
            mb.parse_catalog_bytes(raw)
        raw = (
            '{"schema":"rs-modbrowser-catalog/2","allowed_origins":["https://example.com"],'
            '"limits":{"max_download_bytes":NaN,"timeout_seconds":1},"mods":[]}'
        ).encode()
        with self.assertRaises(mb.CatalogError):
            mb.parse_catalog_bytes(raw)
        with self.assertRaises(mb.CatalogError):
            mb.parse_catalog_bytes(b"\xff\xfe")
        with self.assertRaises(mb.CatalogError):
            mb.parse_catalog_bytes(b" " * (mb.MAX_CATALOG_BYTES + 1))
        with self.assertRaises(mb.CatalogError):
            mb.parse_catalog_bytes(b"{not json")

    def test_load_catalog_errors(self) -> None:
        with self.assertRaises(mb.LocalIoError):
            mb.load_catalog(self.dir / "missing.json")
        path = self.dir / "catalog.json"
        path.write_bytes(b" " * (mb.MAX_CATALOG_BYTES + 1))
        with self.assertRaises(mb.CatalogError):
            mb.load_catalog(path)


class BrowserInstallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.fixtures_tmp = tempfile.TemporaryDirectory()
        fixture_dir = Path(cls.fixtures_tmp.name)
        subprocess.run(
            [sys.executable, str(GEN_PCM), str(fixture_dir)],
            check=True,
            capture_output=True,
            text=True,
        )
        cls.good_pcm = (fixture_dir / "good.pcm").read_bytes()
        assert cls.good_pcm

    @classmethod
    def tearDownClass(cls) -> None:
        cls.fixtures_tmp.cleanup()

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.target = self.dir / "staging"
        self.ctx = client_context()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def assert_clean_target(self) -> None:
        if self.target.exists():
            self.assertEqual(list(self.target.iterdir()), [])

    def test_install_decl_success_and_replace(self) -> None:
        data = decl_bytes()
        routes = {"/mods/browser_decl.json": (200, {}, data)}
        with HttpsFixtureServer(routes) as server:
            doc = base_doc(server.origin)
            doc["mods"] = [
                make_entry(
                    server.origin,
                    "browser_decl",
                    "decl",
                    "/mods/browser_decl.json",
                    data,
                    source_page=f"{server.origin}/mods/browser_decl",
                )
            ]
            catalog = load_doc(doc)
            result = mb.install_entry(
                catalog, catalog.find("browser_decl"), self.target, self.ctx
            )
            self.assertEqual(result.path, self.target / "browser_decl.json")
            self.assertEqual(result.validated_with, "rs-declvalidate")
            self.assertEqual(result.path.read_bytes(), data)
            self.assertEqual(
                [p.name for p in self.target.iterdir()], ["browser_decl.json"]
            )
            result.path.write_bytes(b"old")
            result2 = mb.install_entry(
                catalog, catalog.find("browser_decl"), self.target, self.ctx
            )
            self.assertEqual(result2.path.read_bytes(), data)

    def _run_mailbox(self, catalog_path: Path, mailbox: Path, target: Path) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["SSL_CERT_FILE"] = str(CERT)
        env.pop("SSL_CERT_DIR", None)
        return subprocess.run(
            [
                sys.executable, str(TOOL), "mailbox", str(catalog_path),
                "--mailbox", str(mailbox), "--target", str(target), "--json",
            ],
            capture_output=True, text=True, env=env,
        )

    def test_mailbox_installs_stage_request_and_removes_marker(self) -> None:
        data = decl_bytes()
        routes = {"/mods/browser_decl.json": (200, {}, data)}
        with HttpsFixtureServer(routes) as server:
            doc = base_doc(server.origin)
            doc["mods"] = [
                make_entry(
                    server.origin, "browser_decl", "decl",
                    "/mods/browser_decl.json", data,
                )
            ]
            catalog_path = write_catalog(self.dir, doc)
            mailbox = self.dir / "mailbox"
            mailbox.mkdir()
            marker = mailbox / "browser_decl.stage"
            marker.write_text("action=stage\nid=browser_decl\n", encoding="utf-8")
            (mailbox / "notes.txt").write_text("keep", encoding="utf-8")

            p = self._run_mailbox(catalog_path, mailbox, self.target)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            report = json.loads(p.stdout)
            self.assertTrue(report["ok"])
            self.assertEqual([row["id"] for row in report["mods"]], ["browser_decl"])
            self.assertEqual(report["mods"][0]["kind"], "decl")
            self.assertFalse(marker.exists())
            self.assertTrue((mailbox / "notes.txt").exists())
            self.assertEqual((self.target / "browser_decl.json").read_bytes(), data)

    def test_mailbox_rejects_bad_marker_and_unknown_id(self) -> None:
        data = decl_bytes()
        routes = {"/mods/browser_decl.json": (200, {}, data)}
        with HttpsFixtureServer(routes) as server:
            doc = base_doc(server.origin)
            doc["mods"] = [
                make_entry(
                    server.origin, "browser_decl", "decl",
                    "/mods/browser_decl.json", data,
                )
            ]
            catalog_path = write_catalog(self.dir, doc)
            mailbox = self.dir / "mailbox"
            mailbox.mkdir()
            bad = mailbox / "browser_decl.stage"
            bad.write_text("action=remove\nid=browser_decl\n", encoding="utf-8")
            p = self._run_mailbox(catalog_path, mailbox, self.target)
            self.assertEqual(p.returncode, 4, p.stdout + p.stderr)
            self.assertEqual(json.loads(p.stdout)["error"]["code"], "IO")
            self.assertTrue(bad.exists())
            self.assert_clean_target()

            bad.unlink()
            unknown = mailbox / "not_in_catalog.stage"
            unknown.write_text(
                "action=stage\nid=not_in_catalog\n", encoding="utf-8"
            )
            p = self._run_mailbox(catalog_path, mailbox, self.target)
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            self.assertEqual(json.loads(p.stdout)["error"]["code"], "CATALOG")
            self.assertTrue(unknown.exists())
            self.assert_clean_target()

            unknown.unlink()
            link = mailbox / "link_one.stage"
            link.symlink_to(bad)
            p = self._run_mailbox(catalog_path, mailbox, self.target)
            self.assertEqual(p.returncode, 4, p.stdout + p.stderr)
            self.assertTrue(link.is_symlink())

    def test_install_pcm_success(self) -> None:
        routes = {"/mods/good.pcm": (200, {}, self.good_pcm)}
        with HttpsFixtureServer(routes) as server:
            doc = base_doc(server.origin)
            doc["mods"] = [
                make_entry(
                    server.origin,
                    "goodpcm",
                    "pcm",
                    "/mods/good.pcm",
                    self.good_pcm,
                )
            ]
            catalog = load_doc(doc)
            result = mb.install_entry(
                catalog, catalog.find("goodpcm"), self.target, self.ctx
            )
            self.assertEqual(result.path.name, "goodpcm.pcm")
            self.assertEqual(result.validated_with, "rs-pcmod verify")
            self.assertEqual(result.path.read_bytes(), self.good_pcm)
            self.assertEqual(
                [p.name for p in self.target.iterdir()], ["goodpcm.pcm"]
            )

    def test_install_vimod_success_and_replace(self) -> None:
        archive = make_zip({
            "Kerosene.asi": b"asi-bytes",
            "Kerosene/data.txt": b"data",
        })
        routes = {"/mods/kerosene.zip": (200, {}, archive)}
        with HttpsFixtureServer(routes) as server:
            doc = base_doc(server.origin)
            doc["mods"] = [
                make_entry(
                    server.origin, "kerosene", "vimod", "/mods/kerosene.zip",
                    archive, runtime="vimodloader", requires=[],
                )
            ]
            catalog = load_doc(doc)
            entry = catalog.find("kerosene")
            result = mb.install_entry(catalog, entry, self.target, self.ctx)
            self.assertEqual(result.path, self.target / "kerosene")
            self.assertEqual(result.validated_with, "zip-central-directory")
            installed = result.path / "kerosene.zip"
            self.assertEqual(installed.read_bytes(), archive)
            self.assertEqual([p.name for p in self.target.iterdir()], ["kerosene"])
            self.assertTrue(mb._installed_state(entry, self.target))

            installed.write_bytes(b"old")
            (result.path / "extra.txt").write_text("stale", encoding="utf-8")
            self.assertFalse(mb._installed_state(entry, self.target))

            result2 = mb.install_entry(catalog, entry, self.target, self.ctx)
            self.assertEqual(result2.path, self.target / "kerosene")
            self.assertEqual(installed.read_bytes(), archive)
            self.assertFalse((result2.path / "extra.txt").exists())
            self.assertEqual([p.name for p in self.target.iterdir()], ["kerosene"])
            self.assertTrue(mb._installed_state(entry, self.target))

    def test_install_vimod_rejects_bad_zip_and_hash(self) -> None:
        good = make_zip({"plugin.asi": b"ok"})
        broken = b"PK\x03\x04broken"
        routes = {
            "/mods/good.zip": (200, {}, good),
            "/mods/bad.zip": (200, {}, broken),
        }
        with HttpsFixtureServer(routes) as server:
            bad_doc = base_doc(server.origin)
            bad_doc["mods"] = [
                make_entry(
                    server.origin, "pcmod", "vimod", "/mods/bad.zip", broken,
                    runtime="vimodloader",
                )
            ]
            bad_catalog = load_doc(bad_doc)
            with self.assertRaises(mb.VerificationError) as ctx:
                mb.install_entry(
                    bad_catalog, bad_catalog.find("pcmod"), self.target, self.ctx
                )
            self.assertIn("zip-central-directory", str(ctx.exception))
            self.assert_clean_target()

            good_doc = base_doc(server.origin)
            good_doc["mods"] = [
                make_entry(
                    server.origin, "pcmod", "vimod", "/mods/good.zip", good,
                    runtime="vimodloader",
                )
            ]
            good_catalog = load_doc(good_doc)
            result = mb.install_entry(
                good_catalog, good_catalog.find("pcmod"), self.target, self.ctx
            )
            self.assertEqual((result.path / "pcmod.zip").read_bytes(), good)

            with self.assertRaises(mb.VerificationError):
                mb.install_entry(
                    bad_catalog, bad_catalog.find("pcmod"), self.target, self.ctx
                )
            self.assertEqual((result.path / "pcmod.zip").read_bytes(), good)
            self.assertEqual([p.name for p in self.target.iterdir()], ["pcmod"])

            mismatch_doc = base_doc(server.origin)
            mismatch_doc["mods"] = [
                make_entry(
                    server.origin, "pcmod2", "vimod", "/mods/good.zip", good,
                    runtime="vimodloader", sha256="0" * 64,
                )
            ]
            mismatch_catalog = load_doc(mismatch_doc)
            fresh = self.dir / "fresh"
            with self.assertRaises(mb.VerificationError) as ctx:
                mb.install_entry(
                    mismatch_catalog, mismatch_catalog.find("pcmod2"), fresh,
                    self.ctx,
                )
            self.assertIn("SHA-256", str(ctx.exception))
            self.assertEqual(list(fresh.iterdir()), [])

    def test_install_vehicle_pack_success_and_replace(self) -> None:
        part1 = b"part-one-data" * 10
        part2 = b"part-two-data" * 12
        extras = make_zip({
            "mods/opensix-lite.txt": b"# index\n",
            "mods/levels.o6meta": b"meta",
        })
        routes = {
            "/rvp/part1": (200, {}, part1),
            "/rvp/part2": (200, {}, part2),
            "/rvp/extras.zip": (200, {}, extras),
        }
        with HttpsFixtureServer(routes) as server:
            doc = base_doc(server.origin)
            doc["mods"] = [
                make_pack_entry(
                    server.origin,
                    "real-vehicles-pack",
                    [
                        ("Real Vehicles Pack/levels.o6tail.part1", "/rvp/part1", part1),
                        ("Real Vehicles Pack/levels.o6tail.part2", "/rvp/part2", part2),
                        ("Real Vehicles Pack/pack-extras.zip", "/rvp/extras.zip", extras),
                    ],
                    runtime="vimodloader",
                )
            ]
            catalog = load_doc(doc)
            entry = catalog.find("real-vehicles-pack")
            result = mb.install_entry(catalog, entry, self.target, self.ctx)
            self.assertEqual(result.path, self.target / "real-vehicles-pack")
            self.assertEqual(result.validated_with, "size+sha256")
            base = result.path / "Real Vehicles Pack"
            self.assertEqual((base / "levels.o6tail.part1").read_bytes(), part1)
            self.assertEqual((base / "levels.o6tail.part2").read_bytes(), part2)
            self.assertEqual((base / "pack-extras.zip").read_bytes(), extras)
            self.assertEqual(
                [p.name for p in self.target.iterdir()], ["real-vehicles-pack"]
            )
            self.assertTrue(mb._installed_state(entry, self.target))

            (base / "levels.o6tail.part1").write_bytes(b"old")
            (base / "stale.txt").write_text("x", encoding="utf-8")
            self.assertFalse(mb._installed_state(entry, self.target))

            result2 = mb.install_entry(catalog, entry, self.target, self.ctx)
            self.assertEqual(result2.path, result.path)
            self.assertEqual((base / "levels.o6tail.part1").read_bytes(), part1)
            self.assertFalse((base / "stale.txt").exists())
            self.assertEqual(
                [p.name for p in self.target.iterdir()], ["real-vehicles-pack"]
            )
            self.assertTrue(mb._installed_state(entry, self.target))

    def test_install_vehicle_pack_failure_keeps_previous(self) -> None:
        part1 = b"one"
        part2 = b"two"
        calls = {"part2": 0}

        def part2_route(handler: BaseHTTPRequestHandler) -> None:
            calls["part2"] += 1
            body = part2 if calls["part2"] == 1 else b"TWO"
            handler.send_response(200)
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)

        items = [
            ("Real Vehicles Pack/levels.o6tail.part1", "/rvp/part1", part1),
            ("Real Vehicles Pack/levels.o6tail.part2", "/rvp/part2", part2),
        ]
        routes = {
            "/rvp/part1": (200, {}, part1),
            "/rvp/part2": part2_route,
        }
        with HttpsFixtureServer(routes) as server:
            doc = base_doc(server.origin)
            doc["mods"] = [
                make_pack_entry(
                    server.origin, "vehicles", items, runtime="vimodloader"
                )
            ]
            catalog = load_doc(doc)
            entry = catalog.find("vehicles")
            result = mb.install_entry(catalog, entry, self.target, self.ctx)
            (result.path / "extra").write_text("keep", encoding="utf-8")

            with self.assertRaises(mb.VerificationError) as ctx:
                mb.install_entry(catalog, entry, self.target, self.ctx)
            self.assertIn("SHA-256", str(ctx.exception))
            self.assertEqual(
                (result.path / "Real Vehicles Pack/levels.o6tail.part1").read_bytes(),
                part1,
            )
            self.assertTrue((result.path / "extra").exists())
            self.assertEqual([p.name for p in self.target.iterdir()], ["vehicles"])

            fresh = self.dir / "fresh"
            with self.assertRaises(mb.VerificationError):
                mb.install_entry(catalog, entry, fresh, self.ctx)
            self.assertEqual(list(fresh.iterdir()), [])

    def test_install_rejects_bad_payloads(self) -> None:
        cases = [
            ("bad_decl", "decl", b'{"format":"rs-mod-decl/1"}', "rs-declvalidate"),
            ("bad_pcm", "pcm", b"not a pcm package", "rs-pcmod verify"),
            ("bad_rsmod", "rsmod", b"PK\x03\x04broken", "rs-modvalidate"),
        ]
        routes = {}
        entries = []
        with HttpsFixtureServer(routes) as server:
            for mod_id, kind, data, _ in cases:
                path = f"/mods/{mod_id}.{kind}"
                routes[path] = (200, {}, data)
                entries.append(
                    make_entry(server.origin, mod_id, kind, path, data)
                )
            doc = base_doc(server.origin)
            doc["mods"] = entries
            catalog = load_doc(doc)
            for mod_id, _, _, label in cases:
                with self.subTest(mod_id=mod_id):
                    with self.assertRaises(mb.VerificationError) as ctx:
                        mb.install_entry(
                            catalog, catalog.find(mod_id), self.target, self.ctx
                        )
                    self.assertIn(label, str(ctx.exception))
                    self.assert_clean_target()

    def test_redirect_rules(self) -> None:
        data = decl_bytes()
        routes = {
            "/mods/redir": (302, {"Location": "/mods/browser_decl.json"}, b""),
            "/mods/browser_decl.json": (200, {}, data),
        }
        with HttpsFixtureServer(routes) as server:
            doc = base_doc(server.origin)
            doc["mods"] = [
                make_entry(
                    server.origin, "browser_decl", "decl", "/mods/redir", data
                )
            ]
            catalog = load_doc(doc)
            result = mb.install_entry(
                catalog, catalog.find("browser_decl"), self.target, self.ctx
            )
            self.assertEqual(result.path, self.target / "browser_decl.json")
            self.assertEqual(result.path.read_bytes(), data)
            result.path.unlink()
            self.assert_clean_target()

        cases = (
            ("https://evil.example/mods/browser_decl.json", "non-allowlisted"),
            ("http://127.0.0.1/mods/browser_decl.json", "non-HTTPS"),
        )
        for location, needle in cases:
            routes = {"/mods/redir": (302, {"Location": location}, b"")}
            with HttpsFixtureServer(routes) as server:
                doc = base_doc(server.origin)
                doc["mods"] = [
                    make_entry(
                        server.origin, "browser_decl", "decl", "/mods/redir", data
                    )
                ]
                catalog = load_doc(doc)
                with self.assertRaises(mb.DownloadError) as ctx:
                    mb.install_entry(
                        catalog, catalog.find("browser_decl"), self.target, self.ctx
                    )
                self.assertIn("redirect", str(ctx.exception))
                self.assertIn(needle, str(ctx.exception))
                self.assert_clean_target()

    def test_hash_size_and_404(self) -> None:
        data = decl_bytes()
        routes = {"/mods/decl.json": (200, {}, data)}
        with HttpsFixtureServer(routes) as server:
            base = base_doc(server.origin)
            entry = make_entry(
                server.origin, "browser_decl", "decl", "/mods/decl.json", data
            )
            bad_hash = dict(entry, sha256="0" * 64)
            base["mods"] = [bad_hash]
            with self.assertRaises(mb.VerificationError) as ctx:
                mb.install_entry(
                    load_doc(base), load_doc(base).find("browser_decl"),
                    self.target, self.ctx,
                )
            self.assertIn("SHA-256", str(ctx.exception))
            self.assert_clean_target()

            bad_size = dict(entry, size=len(data) + 1)
            base["mods"] = [bad_size]
            with self.assertRaises(mb.DownloadError):
                mb.install_entry(
                    load_doc(base), load_doc(base).find("browser_decl"),
                    self.target, self.ctx,
                )
            self.assert_clean_target()

            missing = dict(entry, url=f"{server.origin}/mods/missing.json")
            base["mods"] = [missing]
            with self.assertRaises(mb.DownloadError) as ctx:
                mb.install_entry(
                    load_doc(base), load_doc(base).find("browser_decl"),
                    self.target, self.ctx,
                )
            self.assertIn("404", str(ctx.exception))
            self.assert_clean_target()

    def test_oversize_without_content_length(self) -> None:
        data = decl_bytes()

        def route(handler: BaseHTTPRequestHandler) -> None:
            handler.send_response(200)
            handler.send_header("Connection", "close")
            handler.end_headers()
            handler.wfile.write(data + b"X")
            handler.close_connection = True

        routes = {"/mods/big": route}
        with HttpsFixtureServer(routes) as server:
            doc = base_doc(server.origin)
            doc["mods"] = [
                make_entry(
                    server.origin, "browser_decl", "decl", "/mods/big", data
                )
            ]
            catalog = load_doc(doc)
            with self.assertRaises(mb.DownloadError) as ctx:
                mb.install_entry(
                    catalog, catalog.find("browser_decl"), self.target, self.ctx
                )
            self.assertIn("larger", str(ctx.exception))
            self.assert_clean_target()

    def test_download_timeout(self) -> None:
        data = decl_bytes()

        def slow(handler: BaseHTTPRequestHandler) -> None:
            time.sleep(1.3)
            handler.send_response(200)
            handler.send_header("Content-Length", str(len(data)))
            handler.end_headers()
            try:
                handler.wfile.write(data)
            except OSError:
                pass

        routes = {"/mods/slow": slow}
        with HttpsFixtureServer(routes) as server:
            doc = base_doc(server.origin)
            doc["limits"]["timeout_seconds"] = 1
            doc["mods"] = [
                make_entry(
                    server.origin, "browser_decl", "decl", "/mods/slow", data
                )
            ]
            catalog = load_doc(doc)
            start = time.monotonic()
            with self.assertRaises(mb.DownloadError):
                mb.install_entry(
                    catalog, catalog.find("browser_decl"), self.target, self.ctx
                )
            self.assertLess(time.monotonic() - start, 3.0)
            self.assert_clean_target()

    def test_target_file_and_unknown_id(self) -> None:
        target_file = self.dir / "not-a-dir"
        target_file.write_bytes(b"x")
        catalog = load_doc(base_doc())
        with self.assertRaises(mb.CatalogError):
            catalog.find("missing")
        with self.assertRaises(mb.LocalIoError):
            mb.install_entry(
                catalog, catalog.find("browser_decl"), target_file, self.ctx
            )

    def test_cli_validate_list_install(self) -> None:
        data = decl_bytes()
        routes = {"/mods/browser_decl.json": (200, {}, data)}
        with HttpsFixtureServer(routes) as server:
            doc = base_doc(server.origin)
            doc["mods"] = [
                make_entry(
                    server.origin,
                    "browser_decl",
                    "decl",
                    "/mods/browser_decl.json",
                    data,
                )
            ]
            catalog_path = write_catalog(self.dir, doc)
            env = os.environ.copy()
            env["SSL_CERT_FILE"] = str(CERT)
            env.pop("SSL_CERT_DIR", None)
            env["HTTPS_PROXY"] = "http://127.0.0.1:1"

            p = subprocess.run(
                [sys.executable, str(TOOL), "validate", str(catalog_path), "--json"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertTrue(json.loads(p.stdout)["ok"])

            p = subprocess.run(
                [sys.executable, str(TOOL), "list", str(catalog_path), "--json"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            listing = json.loads(p.stdout)
            self.assertEqual(listing["mods"][0]["id"], "browser_decl")

            p = subprocess.run(
                [
                    sys.executable, str(TOOL), "install", str(catalog_path),
                    "browser_decl", "--target", str(self.target), "--json",
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            result = json.loads(p.stdout)
            self.assertTrue(result["ok"])
            self.assertEqual(Path(result["path"]).read_bytes(), data)

            p = subprocess.run(
                [
                    sys.executable, str(TOOL), "list", str(catalog_path),
                    "--target", str(self.target), "--json",
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertTrue(json.loads(p.stdout)["mods"][0]["installed"])

            bad = self.dir / "bad.json"
            bad.write_text("{}", encoding="utf-8")
            p = subprocess.run(
                [sys.executable, str(TOOL), "validate", str(bad), "--json"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p.returncode, 2)
            self.assertEqual(json.loads(p.stdout)["error"]["code"], "CATALOG")

            p = subprocess.run(
                [sys.executable, str(TOOL), "validate", str(self.dir / "missing.json")],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p.returncode, 4)
            p = subprocess.run(
                [sys.executable, str(TOOL)],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p.returncode, 1)

    def test_cli_list_directory_kinds_installed(self) -> None:
        archive = make_zip({"plugin.dll": b"dll-bytes"})
        part1 = b"one"
        part2 = b"two"
        routes = {
            "/v.zip": (200, {}, archive),
            "/p1": (200, {}, part1),
            "/p2": (200, {}, part2),
        }
        with HttpsFixtureServer(routes) as server:
            doc = base_doc(server.origin)
            doc["mods"] = [
                make_entry(
                    server.origin, "pcmod", "vimod", "/v.zip", archive,
                    runtime="vimodloader",
                ),
                make_pack_entry(
                    server.origin,
                    "rvp",
                    [
                        ("Real Vehicles Pack/levels.o6tail.part1", "/p1", part1),
                        ("Real Vehicles Pack/levels.o6tail.part2", "/p2", part2),
                    ],
                    runtime="vimodloader",
                    requires=["vise"],
                ),
            ]
            catalog = load_doc(doc)
            for mod_id in ("pcmod", "rvp"):
                mb.install_entry(
                    catalog, catalog.find(mod_id), self.target, self.ctx
                )
            catalog_path = write_catalog(self.dir, doc)
            env = os.environ.copy()
            env["SSL_CERT_FILE"] = str(CERT)
            env.pop("SSL_CERT_DIR", None)

            p = subprocess.run(
                [
                    sys.executable, str(TOOL), "list", str(catalog_path),
                    "--target", str(self.target), "--json",
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            listing = json.loads(p.stdout)
            self.assertTrue(all(row["installed"] for row in listing["mods"]))
            by_id = {row["id"]: row for row in listing["mods"]}
            self.assertEqual(by_id["pcmod"]["kind"], "vimod")
            self.assertEqual(by_id["pcmod"]["runtime"], "vimodloader")
            self.assertEqual(by_id["pcmod"]["filename"], "pcmod.zip")
            self.assertEqual(by_id["rvp"]["kind"], "vehicle_pack")
            self.assertEqual(by_id["rvp"]["requires"], ["vise"])
            self.assertEqual(len(by_id["rvp"]["files"]), 2)
            self.assertEqual(by_id["rvp"]["size"], len(part1) + len(part2))

            p = subprocess.run(
                [
                    sys.executable, str(TOOL), "validate", str(catalog_path),
                    "--json",
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            report = json.loads(p.stdout)
            self.assertEqual(report["schema"], "rs-modbrowser-catalog/2")
            self.assertEqual(report["max_package_bytes"], mb.MAX_PACKAGE_BYTES)


if __name__ == "__main__":
    unittest.main()
