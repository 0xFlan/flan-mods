"""Tests for rs-modbrowser-remote (host-only, local HTTPS fixture server)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))

import modbrowser as mb  # noqa: E402
import remote  # noqa: E402

TOOL = HERE / "rs-modbrowser-remote"
CERT = HERE / "tests" / "fixtures" / "test_cert.pem"
KEY = HERE / "tests" / "fixtures" / "test_key.pem"
EXAMPLE_SOURCES = HERE / "sources.example.json"


def sha(hex_char: str) -> str:
    return hex_char * 64


def catalog_doc(origin: str, entries: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "schema": mb.SCHEMA,
        "allowed_origins": [origin],
        "limits": {
            "max_download_bytes": 4294967296,
            "max_package_bytes": 4294967296,
            "timeout_seconds": 300,
            "max_entries": 64,
        },
        "mods": entries,
    }


def vimod_entry(
    origin: str,
    mod_id: str = "feedmod",
    name: str = "Feed Mod",
    version: str = "1.0.0",
    sha_char: str = "b",
    path: str = "/mods/feedmod.zip",
    size: int = 1234,
) -> dict[str, Any]:
    return {
        "id": mod_id,
        "name": name,
        "version": version,
        "author": "Tester",
        "summary": "A catalog feed test mod.",
        "kind": "vimod",
        "runtime": "vimodloader",
        "url": f"{origin}{path}",
        "size": size,
        "sha256": sha(sha_char),
        "source_page": f"{origin}/mod/{mod_id}",
    }


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        pass

    def do_GET(self) -> None:
        headers_seen = getattr(self.server, "headers_seen", None)
        if headers_seen is not None:
            headers_seen.append(dict(self.headers.items()))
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
        self.headers_seen: list[dict[str, str]] = []

    def __enter__(self) -> "HttpsFixtureServer":
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.httpd.daemon_threads = True
        self.httpd.routes = self.routes  # type: ignore[attr-defined]
        self.httpd.headers_seen = self.headers_seen  # type: ignore[attr-defined]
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


def json_route(payload: Any, status: int = 200) -> tuple[int, dict[str, str], bytes]:
    return (status, {"Content-Type": "application/json"}, json.dumps(payload).encode("utf-8"))


def github_search_path(topic: str, per_page: int = 30) -> str:
    return f"/search/repositories?q=topic%3A{topic}&per_page={per_page}&page=1"


class RemoteTestCase(unittest.TestCase):
    _old_context: ssl.SSLContext | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls._old_context = remote._SSL_CONTEXT
        remote._SSL_CONTEXT = ssl.create_default_context(cafile=str(CERT))

    @classmethod
    def tearDownClass(cls) -> None:
        remote._SSL_CONTEXT = cls._old_context

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def write_sources(self, sources: list[dict[str, Any]]) -> Path:
        path = self.dir / "sources.json"
        path.write_text(
            json.dumps({"schema": remote.SOURCE_SCHEMA, "sources": sources}),
            encoding="utf-8",
        )
        return path

    def run_cli(
        self, args: list[str], extra_env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["SSL_CERT_FILE"] = str(CERT)
        env.pop("SSL_CERT_DIR", None)
        env.pop("NEXUS_API_KEY", None)
        env.pop("GITHUB_TOKEN", None)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, str(TOOL), *args],
            capture_output=True,
            text=True,
            env=env,
        )


class SourceConfigTests(RemoteTestCase):
    def test_default_and_example_config_valid(self) -> None:
        default = remote.default_source_config()
        sources = default["sources"]
        self.assertEqual([s["id"] for s in sources], ["nexus", "github-gtavi"])
        self.assertEqual(sources[0]["game"], "gta6")
        self.assertEqual(sources[1]["topics"], ["gtavi-mods", "viper-mods"])
        example = remote.load_source_config(EXAMPLE_SOURCES)
        self.assertEqual(
            [s["type"] for s in example["sources"]],
            ["nexus", "github_topic", "catalog_feed"],
        )
        self.assertFalse(example["sources"][2]["enabled"])

    def test_invalid_configs_rejected(self) -> None:
        good = remote.default_source_config()
        bad_docs: list[Any] = [
            [],
            {"schema": "wrong", "sources": good["sources"]},
            {"schema": remote.SOURCE_SCHEMA, "sources": []},
            {"schema": remote.SOURCE_SCHEMA, "sources": [{"id": "x", "type": "bad"}]},
            {
                "schema": remote.SOURCE_SCHEMA,
                "sources": [
                    {"id": "nexus", "type": "nexus"},
                    {"id": "nexus", "type": "nexus"},
                ],
            },
            {
                "schema": remote.SOURCE_SCHEMA,
                "sources": [{"id": "nexus", "type": "nexus", "extra": True}],
            },
            {
                "schema": remote.SOURCE_SCHEMA,
                "sources": [
                    {"id": "nexus", "type": "nexus", "api_base": "http://api.nexusmods.com"}
                ],
            },
            {
                "schema": remote.SOURCE_SCHEMA,
                "sources": [
                    {"id": "nexus", "type": "nexus", "api_base": "https://api.nexusmods.com/v1"}
                ],
            },
            {
                "schema": remote.SOURCE_SCHEMA,
                "sources": [{"id": "gh", "type": "github_topic", "topics": []}],
            },
            {
                "schema": remote.SOURCE_SCHEMA,
                "sources": [
                    {"id": "gh", "type": "github_topic", "topics": ["Bad Topic"]}
                ],
            },
            {
                "schema": remote.SOURCE_SCHEMA,
                "sources": [
                    {"id": "gh", "type": "github_topic", "topics": ["gta6"], "per_page": 31}
                ],
            },
            {
                "schema": remote.SOURCE_SCHEMA,
                "sources": [
                    {"id": "feed", "type": "catalog_feed", "url": "http://example.com/c.json"}
                ],
            },
            {
                "schema": remote.SOURCE_SCHEMA,
                "sources": [
                    {"id": "Bad ID", "type": "nexus"}
                ],
            },
            {
                "schema": remote.SOURCE_SCHEMA,
                "sources": [
                    {"id": f"s{i}", "type": "nexus"} for i in range(remote.MAX_SOURCES + 1)
                ],
            },
        ]
        for doc in bad_docs:
            with self.subTest(doc=doc):
                with self.assertRaises(remote.SourceConfigError):
                    remote.validate_source_config_doc(doc)

    def test_config_file_strict_json(self) -> None:
        path = self.dir / "dup.json"
        path.write_text(
            '{"schema":"rs-modbrowser-sources/1","schema":"rs-modbrowser-sources/1",'
            '"sources":[{"id":"nexus","type":"nexus"}]}',
            encoding="utf-8",
        )
        with self.assertRaises(remote.SourceConfigError):
            remote.load_source_config(path)
        with self.assertRaises(remote.SourceConfigError):
            remote.load_source_config(self.dir / "missing.json")

    def test_fetch_rejects_http_and_credentials(self) -> None:
        with self.assertRaises(remote.RemoteSecurityError):
            remote.fetch_bytes("http://example.com/x.json")
        with self.assertRaises(remote.RemoteSecurityError):
            remote.fetch_bytes("https://user:pass@example.com/x.json")
        with self.assertRaises(remote.RemoteSecurityError):
            remote.fetch_bytes("https://example.com/x.json#frag")

    def test_browse_unknown_source_id_rejected(self) -> None:
        with self.assertRaises(remote.SourceConfigError):
            remote.browse_sources(remote.default_source_config(), ["missing"])


class AdapterTests(RemoteTestCase):
    def test_nexus_adapter_maps_records_without_download_links(self) -> None:
        secret = "nexus-secret-key-123456"
        routes = {
            "/v3/games/gta6/trending-mods": json_route(
                {
                    "data": {
                        "mods": [
                            {
                                "mod_id": 42,
                                "name": "Cool Mod",
                                "author": {"username": "alice"},
                                "version": "1.2",
                                "summary": "Does cool things.",
                            },
                            {"id": 7, "title": "Second", "uploaded_by": "bob"},
                            {"mod_id": "not-a-number"},
                            "bad",
                        ]
                    }
                }
            )
        }
        with HttpsFixtureServer(routes) as server:
            config = remote.validate_source_config_doc(
                {
                    "schema": remote.SOURCE_SCHEMA,
                    "sources": [
                        {
                            "id": "nexus",
                            "type": "nexus",
                            "game": "gta6",
                            "api_base": server.origin,
                        }
                    ],
                }
            )
            old = os.environ.get("NEXUS_API_KEY")
            os.environ["NEXUS_API_KEY"] = secret
            try:
                result = remote.browse_sources(config)
            finally:
                if old is None:
                    os.environ.pop("NEXUS_API_KEY", None)
                else:
                    os.environ["NEXUS_API_KEY"] = old
            self.assertEqual(result.errors, [])
            self.assertEqual(len(result.records), 2)
            first = result.records[0]
            self.assertEqual(first["id"], "nexus:gta6:42")
            self.assertEqual(first["name"], "Cool Mod")
            self.assertEqual(first["author"], "alice")
            self.assertEqual(first["version"], "1.2")
            self.assertEqual(
                first["page_url"], "https://www.nexusmods.com/gta6/mods/42"
            )
            self.assertFalse(first["installable"])
            self.assertIn("Nexus download", first["reason"])
            self.assertIsNone(first["url"])
            self.assertEqual(first["size"], 0)
            self.assertEqual(first["sha256"], "")
            self.assertEqual(first["kind"], "")
            self.assertEqual(result.records[1]["id"], "nexus:gta6:7")
            headers = {k.lower(): v for k, v in server.headers_seen[0].items()}
            self.assertEqual(headers.get("apikey"), secret)
            self.assertEqual(headers.get("application-name"), remote.TOOL_NAME)
            self.assertEqual(headers.get("user-agent"), remote.USER_AGENT)
            self.assertNotIn(secret, json.dumps(result.records))
            self.assertNotIn(secret, json.dumps(result.errors))
            # No installable records means an empty but valid catalog.
            doc = remote.build_catalog_document(result.records)
            self.assertEqual(doc["mods"], [])
            mb.validate_catalog_document(doc)

    def test_nexus_error_hides_api_key(self) -> None:
        secret = "super-secret-nexus-key"
        with HttpsFixtureServer({}) as server:
            config = remote.validate_source_config_doc(
                {
                    "schema": remote.SOURCE_SCHEMA,
                    "sources": [
                        {"id": "nexus", "type": "nexus", "api_base": server.origin}
                    ],
                }
            )
            old = os.environ.get("NEXUS_API_KEY")
            os.environ["NEXUS_API_KEY"] = secret
            try:
                result = remote.browse_sources(config)
            finally:
                if old is None:
                    os.environ.pop("NEXUS_API_KEY", None)
                else:
                    os.environ["NEXUS_API_KEY"] = old
            self.assertEqual(len(result.errors), 1)
            self.assertEqual(result.errors[0]["code"], "FETCH")
            self.assertNotIn(secret, json.dumps(result.errors))

    def test_github_topic_adapter_digest_rules(self) -> None:
        token = "github-secret-token-abcdef"
        sha_hex = "a" * 64

        def repo(full_name: str, description: str = "A repo") -> dict[str, Any]:
            return {
                "full_name": full_name,
                "name": full_name.split("/")[1],
                "owner": {"login": full_name.split("/")[0]},
                "html_url": f"https://github.com/{full_name}",
                "description": description,
            }

        routes = {
            github_search_path("gtavi-mods"): json_route(
                {
                    "items": [
                        repo("octo/mod-one", "Installable mod"),
                        repo("octo/mod-two", "No digest mod"),
                        repo("octo/no-release", ""),
                        repo("octo/no-zip"),
                        repo("octo/mod-one"),  # duplicate in results
                    ]
                }
            ),
            "/repos/octo/mod-one/releases/latest": json_route(
                {
                    "tag_name": "v1.0.0",
                    "assets": [
                        {
                            "name": "ModOne.zip",
                            "size": 4321,
                            "browser_download_url": "https://github.com/octo/mod-one/releases/download/v1.0.0/ModOne.zip",
                            "digest": f"sha256:{sha_hex}",
                        }
                    ],
                }
            ),
            "/repos/octo/mod-two/releases/latest": json_route(
                {
                    "tag_name": "v2.0",
                    "assets": [
                        {
                            "name": "ModTwo.zip",
                            "size": 999,
                            "browser_download_url": "https://github.com/octo/mod-two/releases/download/v2.0/ModTwo.zip",
                        }
                    ],
                }
            ),
            "/repos/octo/no-zip/releases/latest": json_route(
                {"tag_name": "v3", "assets": [{"name": "readme.txt", "size": 10}]}
            ),
        }
        with HttpsFixtureServer(routes) as server:
            config = remote.validate_source_config_doc(
                {
                    "schema": remote.SOURCE_SCHEMA,
                    "sources": [
                        {
                            "id": "github-gtavi",
                            "type": "github_topic",
                            "topics": ["gtavi-mods"],
                            "api_base": server.origin,
                            "per_page": 30,
                        }
                    ],
                }
            )
            old = os.environ.get("GITHUB_TOKEN")
            os.environ["GITHUB_TOKEN"] = token
            try:
                result = remote.browse_sources(config)
            finally:
                if old is None:
                    os.environ.pop("GITHUB_TOKEN", None)
                else:
                    os.environ["GITHUB_TOKEN"] = old
            self.assertEqual(result.errors, [])
            by_id = {r["id"]: r for r in result.records}
            self.assertEqual(len(by_id), 4)
            one = by_id["github-gtavi:octo/mod-one"]
            self.assertTrue(one["installable"])
            self.assertEqual(one["kind"], "vimod")
            self.assertEqual(one["runtime"], "vimodloader")
            self.assertEqual(one["size"], 4321)
            self.assertEqual(one["sha256"], sha_hex)
            self.assertEqual(one["version"], "v1.0.0")
            self.assertEqual(one["author"], "octo")
            self.assertEqual(one["summary"], "Installable mod")
            self.assertEqual(
                one["url"],
                "https://github.com/octo/mod-one/releases/download/v1.0.0/ModOne.zip",
            )
            two = by_id["github-gtavi:octo/mod-two"]
            self.assertFalse(two["installable"])
            self.assertEqual(two["reason"], "asset has no sha256 digest")
            missing = by_id["github-gtavi:octo/no-release"]
            self.assertFalse(missing["installable"])
            self.assertEqual(missing["reason"], "no published release")
            nozip = by_id["github-gtavi:octo/no-zip"]
            self.assertFalse(nozip["installable"])
            self.assertEqual(nozip["reason"], "no zip release asset")
            # Empty GitHub description uses a non-empty summary fallback.
            self.assertEqual(missing["summary"], "No description.")
            seen = [
                {k.lower(): v for k, v in h.items()} for h in server.headers_seen
            ]
            self.assertTrue(
                any(h.get("authorization") == f"Bearer {token}" for h in seen)
            )
            for header in seen:
                self.assertEqual(header.get("user-agent"), remote.USER_AGENT)
            self.assertNotIn(token, json.dumps(result.records))
            doc = remote.build_catalog_document(result.records)
            self.assertEqual(len(doc["mods"]), 1)
            self.assertEqual(doc["mods"][0]["id"], "octo-mod-one")
            self.assertEqual(doc["allowed_origins"], ["https://github.com"])
            mb.validate_catalog_document(doc)

    def test_catalog_feed_adapter_and_invalid_feed(self) -> None:
        with HttpsFixtureServer({}) as server:
            good = catalog_doc(server.origin, [vimod_entry(server.origin)])
            bad_doc = catalog_doc(server.origin, [vimod_entry(server.origin, path="/x")])
            bad_doc["mods"][0]["sha256"] = "NOTHEX"
            routes = {
                "/feed.json": json_route(good),
                "/bad-feed.json": json_route(bad_doc),
            }
        with HttpsFixtureServer(routes) as server:
            # Rebuild the good feed with this server's port.
            good = catalog_doc(server.origin, [vimod_entry(server.origin)])
            server.routes["/feed.json"] = json_route(good)
            config = remote.validate_source_config_doc(
                {
                    "schema": remote.SOURCE_SCHEMA,
                    "sources": [
                        {
                            "id": "community",
                            "type": "catalog_feed",
                            "url": f"{server.origin}/feed.json",
                        },
                        {
                            "id": "broken",
                            "type": "catalog_feed",
                            "url": f"{server.origin}/bad-feed.json",
                        },
                    ],
                }
            )
            result = remote.browse_sources(config)
            self.assertEqual(len(result.errors), 1)
            self.assertEqual(result.errors[0]["source"], "broken")
            self.assertEqual(result.errors[0]["code"], "FETCH")
            self.assertEqual(len(result.records), 1)
            rec = result.records[0]
            self.assertEqual(rec["id"], "community:feedmod")
            self.assertEqual(rec["kind"], "vimod")
            self.assertEqual(rec["runtime"], "vimodloader")
            self.assertEqual(rec["size"], 1234)
            self.assertEqual(rec["sha256"], sha("b"))
            self.assertTrue(rec["installable"])
            self.assertEqual(rec["reason"], "")
            self.assertEqual(
                rec["page_url"], f"{server.origin}/mod/feedmod"
            )
            self.assertNotIn("_entry", remote._public_record(rec))
            doc = remote.build_catalog_document(result.records)
            self.assertEqual(doc["mods"][0]["id"], "feedmod")
            self.assertEqual(doc["allowed_origins"], [server.origin])
            mb.validate_catalog_document(doc)

    def test_browse_continues_after_one_source_fails(self) -> None:
        with HttpsFixtureServer({}) as server:
            good = catalog_doc(
                server.origin,
                [
                    vimod_entry(server.origin, mod_id="one", path="/one.zip"),
                    vimod_entry(
                        server.origin,
                        mod_id="two",
                        name="Two",
                        path="/two.zip",
                        sha_char="c",
                    ),
                ],
            )
            server.routes["/feed.json"] = json_route(good)
            config = remote.validate_source_config_doc(
                {
                    "schema": remote.SOURCE_SCHEMA,
                    "sources": [
                        {"id": "nexus-down", "type": "nexus", "api_base": server.origin},
                        {
                            "id": "feed",
                            "type": "catalog_feed",
                            "url": f"{server.origin}/feed.json",
                        },
                    ],
                }
            )
            result = remote.browse_sources(config)
            self.assertEqual(len(result.errors), 1)
            self.assertEqual(result.errors[0]["source"], "nexus-down")
            self.assertEqual(len(result.records), 2)
            doc = remote.build_catalog_document(result.records)
            self.assertEqual({m["id"] for m in doc["mods"]}, {"one", "two"})
            mb.validate_catalog_document(doc)

    def test_build_and_merge_catalog_documents(self) -> None:
        origin = "https://example.com"
        rec = {
            "id": "feed:Example Mod!",
            "name": "Example",
            "version": "1.0",
            "author": "Tester",
            "summary": "Example summary.",
            "page_url": f"{origin}/mod",
            "installable": True,
            "kind": "vimod",
            "runtime": "vimodloader",
            "url": f"{origin}/x.zip",
            "size": 10,
            "sha256": sha("d"),
        }
        doc = remote.build_catalog_document([rec, {"id": "skip", "installable": False}])
        self.assertEqual(len(doc["mods"]), 1)
        self.assertEqual(doc["mods"][0]["id"], "example-mod")
        mb.validate_catalog_document(doc)

        other = catalog_doc(
            origin,
            [vimod_entry(origin, mod_id="example-mod", path="/other.zip", sha_char="e")],
        )
        other["mods"].append(
            vimod_entry(origin, mod_id="other", name="Other", path="/o.zip", sha_char="f")
        )
        merged = remote.merge_catalog_documents([doc, other])
        self.assertEqual([m["id"] for m in merged["mods"]], ["example-mod", "other"])
        # First document wins on duplicate id.
        self.assertEqual(merged["mods"][0]["url"], f"{origin}/x.zip")
        mb.validate_catalog_document(merged)

        bad = {"schema": mb.SCHEMA}
        with self.assertRaises(remote.RemoteError):
            remote.merge_catalog_documents([doc, bad])


class CliTests(RemoteTestCase):
    def test_cli_browse_json_table_and_secret_redaction(self) -> None:
        secret = "cli-secret-token-xyz"
        routes = {
            github_search_path("gtavi-mods"): json_route(
                {
                    "items": [
                        {
                            "full_name": "octo/cli-mod",
                            "name": "cli-mod",
                            "owner": {"login": "octo"},
                            "html_url": "https://github.com/octo/cli-mod",
                            "description": "CLI mod",
                        }
                    ]
                }
            ),
            "/repos/octo/cli-mod/releases/latest": json_route(
                {
                    "tag_name": "v1",
                    "assets": [
                        {
                            "name": "cli-mod.zip",
                            "size": 321,
                            "browser_download_url": "https://github.com/octo/cli-mod/releases/download/v1/cli-mod.zip",
                            "digest": "sha256:" + "1" * 64,
                        }
                    ],
                }
            ),
        }
        with HttpsFixtureServer(routes) as server:
            config = self.write_sources(
                [
                    {
                        "id": "github-gtavi",
                        "type": "github_topic",
                        "topics": ["gtavi-mods"],
                        "api_base": server.origin,
                    }
                ]
            )
            run = self.run_cli(
                ["browse", "--config", str(config), "--json"],
                {"GITHUB_TOKEN": secret},
            )
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            payload = json.loads(run.stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["errors"], [])
            self.assertEqual(len(payload["records"]), 1)
            self.assertNotIn("_entry", payload["records"][0])
            self.assertTrue(payload["records"][0]["installable"])
            self.assertNotIn(secret, run.stdout + run.stderr)

            run = self.run_cli(
                ["browse", "--config", str(config), "--source", "github-gtavi"],
                {"GITHUB_TOKEN": secret},
            )
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("github-gtavi:octo/cli-mod", run.stdout)
            self.assertIn("installable", run.stdout)
            self.assertNotIn(secret, run.stdout + run.stderr)

    def test_cli_import_feed_valid_invalid_and_http(self) -> None:
        with HttpsFixtureServer({}) as server:
            good = catalog_doc(server.origin, [vimod_entry(server.origin)])
            server.routes["/feed.json"] = json_route(good)
            server.routes["/bad.json"] = (200, {}, b"{}")
            out = self.dir / "imported.json"
            run = self.run_cli(
                ["import-feed", f"{server.origin}/feed.json", "--out", str(out)]
            )
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertEqual(out.stat().st_mode & 0o777, 0o644)
            catalog = mb.load_catalog(out)
            self.assertEqual([e.id for e in catalog.entries], ["feedmod"])

            out_bad = self.dir / "bad.json"
            run = self.run_cli(
                ["import-feed", f"{server.origin}/bad.json", "--out", str(out_bad)]
            )
            self.assertNotEqual(run.returncode, 0)
            self.assertFalse(out_bad.exists())
            self.assertIn("invalid catalog feed", run.stderr)

        run = self.run_cli(
            ["import-feed", "http://example.com/feed.json", "--out", str(self.dir / "x.json")]
        )
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("https://", run.stderr)

    def test_cli_collect_writes_valid_catalog(self) -> None:
        token = "collect-secret-token"
        routes = {
            github_search_path("viper-mods"): json_route(
                {
                    "items": [
                        {
                            "full_name": "octo/one",
                            "name": "one",
                            "owner": {"login": "octo"},
                            "html_url": "https://github.com/octo/one",
                            "description": "One",
                        },
                        {
                            "full_name": "octo/two",
                            "name": "two",
                            "owner": {"login": "octo"},
                            "html_url": "https://github.com/octo/two",
                            "description": "Two",
                        },
                    ]
                }
            ),
            "/repos/octo/one/releases/latest": json_route(
                {
                    "tag_name": "v1.0",
                    "assets": [
                        {
                            "name": "one.zip",
                            "size": 100,
                            "browser_download_url": "https://github.com/octo/one/releases/download/v1.0/one.zip",
                            "digest": "sha256:" + "2" * 64,
                        }
                    ],
                }
            ),
            "/repos/octo/two/releases/latest": json_route(
                {
                    "tag_name": "v2.0",
                    "assets": [
                        {
                            "name": "two.zip",
                            "size": 200,
                            "browser_download_url": "https://github.com/octo/two/releases/download/v2.0/two.zip",
                        }
                    ],
                }
            ),
        }
        with HttpsFixtureServer(routes) as server:
            config = self.write_sources(
                [
                    {
                        "id": "github-viper",
                        "type": "github_topic",
                        "topics": ["viper-mods"],
                        "api_base": server.origin,
                    }
                ]
            )
            out = self.dir / "collected.json"
            run = self.run_cli(
                ["collect", "--config", str(config), "--out", str(out), "--json"],
                {"GITHUB_TOKEN": token},
            )
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            summary = json.loads(run.stdout)
            self.assertTrue(summary["ok"])
            self.assertEqual(summary["discovered"], 2)
            self.assertEqual(summary["installable"], 1)
            self.assertEqual(summary["written"], 1)
            self.assertEqual(summary["errors"], [])
            self.assertNotIn(token, run.stdout + run.stderr + out.read_text(encoding="utf-8"))
            catalog = mb.load_catalog(out)
            self.assertEqual([e.id for e in catalog.entries], ["octo-one"])
            self.assertEqual(
                catalog.find("octo-one").sha256, "2" * 64
            )
            self.assertEqual(catalog.origins, ("https://github.com",))


if __name__ == "__main__":
    unittest.main()
