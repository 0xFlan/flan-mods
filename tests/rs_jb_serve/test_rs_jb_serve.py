#!/usr/bin/env python3.11
"""Loopback-only tests for the host wrapper page server."""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import io
import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
RETAIL_STACK = TESTS_DIR.parents[1]
TOOLS_DIR = RETAIL_STACK / "tools"
sys.path.insert(0, str(TOOLS_DIR))

import rs_jb_serve as srv  # noqa: E402

WRAPPER_ROOT = RETAIL_STACK / "xom" / "jailbreak-1442" / "el_nino"


@contextlib.contextmanager
def running_server(**kwargs):
    kwargs.setdefault("quiet", True)
    server = srv.make_server(**kwargs)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def request(port: int, method: str, target: str):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, target)
        response = conn.getresponse()
        body = response.read()
        headers = {key.lower(): value for key, value in response.getheaders()}
        return response.status, headers, body
    finally:
        conn.close()


class ServeConfigTests(unittest.TestCase):
    def test_defaults_are_loopback_and_expected_root(self):
        args = srv.build_parser().parse_args([])
        self.assertEqual(args.bind, "127.0.0.1")
        self.assertEqual(args.port, 8085)
        self.assertEqual(Path(args.root).resolve(), WRAPPER_ROOT.resolve())
        self.assertIsNone(args.elf)
        self.assertFalse(args.no_elf)
        self.assertFalse(args.quiet)

    def test_wildcard_bind_refused_and_explicit_lan_allowed(self):
        for bad in (
            "0.0.0.0", "::", "*", "", "  ", "0", "0000",
            "example.test", "localhost.example", "0:0:0:0:0:0:0:0",
        ):
            with self.assertRaises(srv.ServeError, msg=bad):
                srv.normalize_bind(bad)
        self.assertEqual(srv.normalize_bind("localhost"), "localhost")
        self.assertTrue(srv.is_loopback_bind("127.0.0.1"))
        self.assertTrue(srv.is_loopback_bind("localhost"))
        self.assertTrue(srv.is_loopback_bind("::1"))
        self.assertFalse(srv.is_loopback_bind("192.168.4.10"))
        with self.assertRaises(srv.ServeError):
            srv.make_server(root=WRAPPER_ROOT, bind="0.0.0.0", port=0)

    def test_port_validation(self):
        parser = srv.build_parser()
        for bad in ("0", "65536", "-1", "abc"):
            with self.assertRaises(SystemExit, msg=bad):
                with contextlib.redirect_stderr(io.StringIO()):
                    parser.parse_args(["--port", bad])
        self.assertEqual(parser.parse_args(["--port", "9000"]).port, 9000)
        with self.assertRaises(srv.ServeError):
            srv.make_server(root=WRAPPER_ROOT, port=70000)

    def test_invalid_elf_refused_and_no_elf_bypasses_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "index.html").write_text("<html>ok</html>", encoding="utf-8")
            with self.assertRaises(srv.ServeError):
                srv.make_server(root=root, port=0, enable_elf=True)
            with running_server(root=root, port=0, enable_elf=False) as server:
                status, _headers, body = request(server.server_address[1], "GET", "/")
                self.assertEqual(status, 200)
                self.assertEqual(body, b"<html>ok</html>")

            payload = root / "payloads" / "autoload.elf"
            payload.parent.mkdir()
            payload.write_bytes(b"\x7fELF" + b"x" * (srv.ELF_SIZE - 4))
            with self.assertRaises(srv.ServeError):
                srv.make_server(root=root, port=0, enable_elf=True)
            with self.assertRaises(srv.ServeError):
                srv.make_server(
                    root=root,
                    port=0,
                    enable_elf=True,
                    elf_path=root / "missing.elf",
                )

    def test_pinned_elf_loader_accepts_repo_asset(self):
        data = srv.load_verified_elf(WRAPPER_ROOT / "payloads" / "autoload.elf")
        self.assertEqual(len(data), srv.ELF_SIZE)
        self.assertEqual(hashlib.sha256(data).hexdigest(), srv.ELF_SHA256)

    def test_main_rejects_bad_config_without_binding(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            rc = srv.main(["--bind", "0.0.0.0", "--root", str(WRAPPER_ROOT)])
        self.assertEqual(rc, 2)
        self.assertIn("wildcard bind is refused", stderr.getvalue())

        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as ctx:
                srv.main(["--no-elf", "--elf", "x.elf"])
        self.assertEqual(ctx.exception.code, 2)


class ServeHttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._ctx = running_server(root=WRAPPER_ROOT, port=0, enable_elf=True, quiet=True)
        cls.server = cls._ctx.__enter__()
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls._ctx.__exit__(None, None, None)

    def test_wrapper_assets_headers_and_mime(self):
        cases = [
            ("/", "text/html", b"rs_handoff.js"),
            ("/styles.css", "text/css", b".rs-result"),
            ("/src/rs_handoff.js", "application/javascript", b"DEFAULT_PM_URI"),
            ("/project-logo.png", "image/png", b"\x89PNG"),
        ]
        for target, expected_type, marker in cases:
            with self.subTest(target=target):
                status, headers, body = request(self.port, "GET", target)
                self.assertEqual(status, 200)
                self.assertEqual(headers.get("content-type"), expected_type)
                self.assertEqual(headers.get("content-length"), str(len(body)))
                self.assertEqual(headers.get("cache-control"), "no-store, no-cache, must-revalidate")
                self.assertEqual(headers.get("x-content-type-options"), "nosniff")
                self.assertNotIn("content-encoding", headers)
                self.assertIn(marker, body)

    def test_query_string_ignored_for_file_lookup(self):
        status, headers, body = request(self.port, "GET", "/index.html?pmurl=x&x=1")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"), "text/html")
        self.assertIn(b"<title>", body)

    def test_autoload_elf_route_is_uncompressed_and_pinned(self):
        status, headers, body = request(self.port, "GET", srv.ELF_ROUTE + "?x=1")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"), "application/octet-stream")
        self.assertEqual(headers.get("content-length"), str(srv.ELF_SIZE))
        self.assertEqual(len(body), srv.ELF_SIZE)
        self.assertEqual(hashlib.sha256(body).hexdigest(), srv.ELF_SHA256)
        self.assertNotIn("content-encoding", headers)
        self.assertEqual(headers.get("cache-control"), "no-store, no-cache, must-revalidate")
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")

    def test_head_has_headers_but_no_body(self):
        for target in ("/", "/styles.css", srv.ELF_ROUTE):
            with self.subTest(target=target):
                status, headers, body = request(self.port, "HEAD", target)
                self.assertEqual(status, 200)
                self.assertEqual(body, b"")
                self.assertGreater(int(headers.get("content-length", "0")), 0)
                self.assertNotIn("content-encoding", headers)

    def test_non_get_methods_return_405(self):
        for method in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "BREW"):
            with self.subTest(method=method):
                status, headers, body = request(self.port, method, "/")
                self.assertEqual(status, 405)
                self.assertEqual(headers.get("allow"), "GET, HEAD")
                self.assertIn(b"method not allowed", body)
                self.assertEqual(headers.get("content-length"), str(len(body)))

    def test_directory_and_missing_paths_return_404(self):
        for target in (
            "/src/", "/src", "/missing.txt", "/%00", "/src%2fmain.js",
            "/payloads/", "/payloads/autoload.elf", "/payloads/pldmgr_v0.6.6.elf",
        ):
            with self.subTest(target=target):
                status, _headers, body = request(self.port, "GET", target)
                if target == "/src%2fmain.js":
                    # Encoded slash stays inside root and resolves to a real file.
                    self.assertEqual(status, 200)
                    self.assertIn(b"RSHandoff", body)
                else:
                    self.assertEqual(status, 404)
                    self.assertNotIn(b"rs_handoff.js", body)
                    self.assertNotIn(b"\x7fELF", body)

    def test_405_closes_connection_without_desync(self):
        payload = (
            b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\nhello"
            b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            sock.sendall(payload)
            chunks = []
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        finally:
            sock.close()
        data = b"".join(chunks)
        self.assertEqual(data.count(b"HTTP/1.1 "), 1, data[:200])
        self.assertIn(b"405", data.split(b"\r\n", 1)[0])
        self.assertIn(b"connection: close", data.lower())


class ServeSafetyTests(unittest.TestCase):
    def test_traversal_and_symlink_escape_are_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            outer = Path(tmp)
            root = outer / "root"
            root.mkdir()
            (root / "index.html").write_text("<html>root</html>", encoding="utf-8")
            (root / "subdir").mkdir()
            (root / "subdir" / "inside.txt").write_text("inside", encoding="utf-8")
            (outer / "secret.txt").write_text("OUTSIDE_SECRET", encoding="utf-8")
            try:
                os.symlink(outer / "secret.txt", root / "escape.txt")
            except (OSError, NotImplementedError):
                pass

            with running_server(root=root, port=0, enable_elf=False) as server:
                port = server.server_address[1]
                for target in (
                    "/../secret.txt",
                    "/%2e%2e/secret.txt",
                    "/%2e%2e%2fsecret.txt",
                    "/..%2fsecret.txt",
                    "/subdir/../../secret.txt",
                    "/..%5csecret.txt",
                    "/escape.txt",
                ):
                    with self.subTest(target=target):
                        status, _headers, body = request(port, "GET", target)
                        self.assertEqual(status, 404)
                        self.assertNotIn(b"OUTSIDE_SECRET", body)

                for target in ("/subdir", "/subdir/"):
                    status, _headers, body = request(port, "GET", target)
                    self.assertEqual(status, 404)
                    self.assertNotIn(b"inside.txt", body)

                status, _headers, body = request(port, "GET", "/subdir/inside.txt")
                self.assertEqual(status, 200)
                self.assertEqual(body, b"inside")

    def test_elf_route_disabled_returns_404(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "index.html").write_text("ok", encoding="utf-8")
            (root / "payloads").mkdir()
            (root / "payloads" / "autoload.elf").write_bytes(b"\x7fELF-SECRET")
            with running_server(root=root, port=0, enable_elf=False) as server:
                port = server.server_address[1]
                for target in (srv.ELF_ROUTE, "/payloads/autoload.elf", "/payloads/"):
                    with self.subTest(target=target):
                        status, _headers, body = request(port, "GET", target)
                        self.assertEqual(status, 404)
                        self.assertNotIn(b"SECRET", body)


if __name__ == "__main__":
    unittest.main()
