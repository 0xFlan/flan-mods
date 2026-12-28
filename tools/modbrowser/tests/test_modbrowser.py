"""Tests for rs-modbrowser (host-only, stdlib only, no mod code executed)."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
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
        self.assertEqual(len(catalog.entries), 1)
        self.assertEqual(catalog.entries[0].kind, "decl")
        self.assertEqual(catalog.entries[0].filename, "demo_trainer.json")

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

    def test_duplicate_ids_and_bytes(self) -> None:
        d = base_doc()
        d["mods"].append(copy.deepcopy(d["mods"][0]))
        self.assert_bad(d, "duplicate id")
        raw = (
            '{"schema":"rs-modbrowser-catalog/1","schema":"rs-modbrowser-catalog/1",'
            '"allowed_origins":["https://example.com"],'
            '"limits":{"max_download_bytes":10,"timeout_seconds":1},"mods":[]}'
        ).encode()
        with self.assertRaises(mb.CatalogError):
            mb.parse_catalog_bytes(raw)
        raw = (
            '{"schema":"rs-modbrowser-catalog/1","allowed_origins":["https://example.com"],'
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

    def test_redirect_rejected(self) -> None:
        data = decl_bytes()
        routes = {"/mods/redir": (302, {"Location": "/mods/browser_decl.json"}, b"")}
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


if __name__ == "__main__":
    unittest.main()
