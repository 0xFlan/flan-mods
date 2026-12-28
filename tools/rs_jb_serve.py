#!/usr/bin/env python3.11
"""Host-only static HTTP server for the PS5 14.42 wrapper page (MIT).

Serves the wrapper page directory without compression or caching so a PS5
browser on the LAN can load it for Console Session 3. Optionally serves the
pinned autoload.elf bytes at /autoload.elf for direct ?pmurl= download tests.

The default bind is 127.0.0.1. To reach it from a PS5, pass the host LAN IP
explicitly, for example --bind 192.168.4.10. Wildcard binds are refused.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import sys
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional

ELF_SIZE = 2961104
ELF_SHA256 = "33a76cb08647876d16524e0bae8253b90e507b45f159bb41dd7e894885851529"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8085
DEFAULT_ROOT = (
    Path(__file__).resolve().parents[1] / "xom" / "jailbreak-1442" / "el_nino"
)
ELF_ROUTE = "/autoload.elf"

MIME_TYPES = {
    ".html": "text/html",
    ".css": "text/css",
    ".js": "application/javascript",
    ".mjs": "application/javascript",
    ".png": "image/png",
    ".elf": "application/octet-stream",
    ".json": "application/json",
    ".svg": "image/svg+xml",
    ".ico": "application/octet-stream",
}


class ServeError(Exception):
    """Configuration or asset error before the server starts."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_verified_elf(path: Path) -> bytes:
    """Load the pinned autoload.elf, refusing any wrong size or hash."""
    path = Path(path)
    if not path.is_file():
        raise ServeError(f"autoload ELF not found: {path}")
    size = path.stat().st_size
    if size != ELF_SIZE:
        raise ServeError(
            f"autoload ELF size is {size} bytes; expected {ELF_SIZE}: {path}"
        )
    data = path.read_bytes()
    if len(data) != ELF_SIZE:
        raise ServeError(f"autoload ELF readback size mismatch: {path}")
    digest = hashlib.sha256(data).hexdigest()
    if digest != ELF_SHA256:
        raise ServeError(
            f"autoload ELF SHA-256 is {digest}; expected {ELF_SHA256}: {path}"
        )
    return data


def normalize_bind(bind: str) -> str:
    text = str(bind or "").strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if not text:
        raise ServeError("bind address is empty")
    if text.lower() == "localhost":
        return "localhost"
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        raise ServeError(
            "bind must be an explicit IP literal or localhost; "
            f"got {bind!r}"
        ) from None
    if addr.is_unspecified:
        raise ServeError("wildcard bind is refused; pass an explicit IP address")
    return text


def is_loopback_bind(bind: str) -> bool:
    text = normalize_bind(bind)
    if text == "localhost":
        return True
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return False


def make_url_host(bind: str) -> str:
    text = normalize_bind(bind)
    if ":" in text and not text.startswith("["):
        return f"[{text}]"
    return text


def mime_type_for(path: Path) -> str:
    return MIME_TYPES.get(path.suffix.lower(), "application/octet-stream")


def resolve_request_path(root: Path, raw_path: str) -> Optional[Path]:
    """Map a request path to a regular file under root, or None."""
    raw_path = raw_path or "/"
    if not raw_path.startswith("/"):
        return None
    try:
        decoded = urllib.parse.unquote(raw_path, errors="strict")
    except (UnicodeDecodeError, ValueError):
        return None
    if "\x00" in decoded or "\\" in decoded:
        return None

    if decoded == "/":
        relative = "index.html"
    else:
        relative = decoded.lstrip("/")
        if not relative or decoded.endswith("/"):
            return None

    try:
        root_resolved = Path(root).resolve()
        candidate = (root_resolved / relative).resolve()
        resolved_relative = candidate.relative_to(root_resolved)
    except (OSError, ValueError):
        return None
    # Payload binaries are never served from the static tree; the only ELF
    # route is the pinned /autoload.elf endpoint (when enabled).
    if resolved_relative.parts and resolved_relative.parts[0].lower() == "payloads":
        return None
    if not candidate.is_file():
        return None
    return candidate


class WrapperHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    root: Path
    elf_bytes: Optional[bytes]
    elf_path: Optional[Path]
    quiet: bool

    def __init__(self, server_address, handler_class, *args, **kwargs):
        super().__init__(server_address, handler_class, *args, **kwargs)
        self.root = DEFAULT_ROOT
        self.elf_bytes = None
        self.elf_path = None
        self.quiet = False


class WrapperRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "rs-jb-serve"
    sys_version = ""

    server: WrapperHTTPServer

    def log_message(self, fmt, *args):
        if not self.server.quiet:
            super().log_message(fmt, *args)

    # ----- headers and errors -------------------------------------------
    def _common_headers(self, content_length: int, content_type: Optional[str] = None):
        self.send_header("Content-Length", str(content_length))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("X-Content-Type-Options", "nosniff")
        if content_type is not None:
            self.send_header("Content-Type", content_type)

    def _send_body(
        self,
        status: int,
        body: bytes,
        content_type: str,
        *,
        extra_headers: Optional[dict[str, str]] = None,
        head_only: bool = False,
    ) -> None:
        self.send_response(status)
        self._common_headers(
            len(body) if not head_only else self._current_content_length,
            content_type,
        )
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def _send_text_error(
        self,
        status: int,
        message: str,
        *,
        extra_headers: Optional[dict[str, str]] = None,
    ) -> None:
        body = (message + "\n").encode("utf-8")
        self._current_content_length = len(body)
        self._send_body(
            status,
            body,
            "text/plain",
            extra_headers=extra_headers,
            head_only=self.command == "HEAD",
        )

    def _send_method_not_allowed(self) -> None:
        body = b"method not allowed\n"
        self._current_content_length = len(body)
        # Close the connection so an unread request body cannot desynchronize
        # a following request on an HTTP/1.1 keep-alive connection.
        self.close_connection = True
        self.send_response(HTTPStatus.METHOD_NOT_ALLOWED)
        self._common_headers(len(body), "text/plain")
        self.send_header("Allow", "GET, HEAD")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    # ----- GET / HEAD ----------------------------------------------------
    def do_GET(self):
        self._serve(head_only=False)

    def do_HEAD(self):
        self._serve(head_only=True)

    def _serve(self, *, head_only: bool):
        parsed = urllib.parse.urlsplit(self.path)
        route = parsed.path or "/"

        if route == ELF_ROUTE:
            if self.server.elf_bytes is None:
                self._send_text_error(HTTPStatus.NOT_FOUND, "not found")
                return
            body = self.server.elf_bytes
            self._current_content_length = len(body)
            self._send_body(
                HTTPStatus.OK,
                body,
                "application/octet-stream",
                head_only=head_only,
            )
            return

        candidate = resolve_request_path(self.server.root, route)
        if candidate is None:
            self._send_text_error(HTTPStatus.NOT_FOUND, "not found")
            return
        try:
            body = candidate.read_bytes()
        except OSError:
            self._send_text_error(HTTPStatus.NOT_FOUND, "not found")
            return
        self._current_content_length = len(body)
        self._send_body(
            HTTPStatus.OK,
            body,
            mime_type_for(candidate),
            head_only=head_only,
        )

    # ----- all other methods ---------------------------------------------
    def __getattr__(self, name):
        # BaseHTTPRequestHandler looks up do_<METHOD>; map any unknown method
        # (including TRACE/CONNECT/custom verbs) to the same 405 response.
        if name.startswith("do_"):
            return self._send_method_not_allowed
        raise AttributeError(name)

    def do_POST(self):
        self._send_method_not_allowed()

    def do_PUT(self):
        self._send_method_not_allowed()

    def do_DELETE(self):
        self._send_method_not_allowed()

    def do_PATCH(self):
        self._send_method_not_allowed()

    def do_OPTIONS(self):
        self._send_method_not_allowed()


def make_server(
    root: Path,
    bind: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    elf_path: Optional[Path] = None,
    enable_elf: bool = True,
    quiet: bool = False,
) -> WrapperHTTPServer:
    """Create a bound server. Tests may pass port 0 for an ephemeral port."""
    bind = normalize_bind(bind)
    if isinstance(port, bool) or not isinstance(port, int) or not (0 <= port <= 65535):
        raise ServeError(f"port out of range: {port!r}")

    root_path = Path(root).expanduser()
    if not root_path.is_dir():
        raise ServeError(f"wrapper root directory not found: {root_path}")
    root_path = root_path.resolve()

    elf_bytes: Optional[bytes] = None
    resolved_elf: Optional[Path] = None
    if enable_elf:
        resolved_elf = Path(elf_path) if elf_path is not None else root_path / "payloads" / "autoload.elf"
        elf_bytes = load_verified_elf(resolved_elf)
        resolved_elf = resolved_elf.resolve()

    server = WrapperHTTPServer((bind, port), WrapperRequestHandler)
    server.root = root_path
    server.elf_bytes = elf_bytes
    server.elf_path = resolved_elf
    server.quiet = bool(quiet)
    return server


def port_arg(value: str) -> int:
    try:
        port = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("port must be an integer") from None
    if not (1 <= port <= 65535):
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return port


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Serve the PS5 14.42 wrapper page locally without compression or caching.",
    )
    parser.add_argument(
        "--root",
        default=str(DEFAULT_ROOT),
        help=f"wrapper page directory (default {DEFAULT_ROOT})",
    )
    parser.add_argument(
        "--bind",
        default=DEFAULT_HOST,
        help=f"explicit bind address; wildcard addresses are refused (default {DEFAULT_HOST})",
    )
    parser.add_argument(
        "--port",
        type=port_arg,
        default=DEFAULT_PORT,
        help=f"TCP port (default {DEFAULT_PORT})",
    )
    parser.add_argument(
        "--elf",
        default=None,
        help="autoload ELF to serve at /autoload.elf (default <root>/payloads/autoload.elf)",
    )
    parser.add_argument(
        "--no-elf",
        action="store_true",
        help="disable the /autoload.elf download-test route",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="suppress per-request logging (startup lines still print)",
    )
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.no_elf and args.elf:
        parser.error("--elf cannot be used with --no-elf")

    root = Path(args.root).expanduser()
    elf_path = None
    if not args.no_elf:
        elf_path = Path(args.elf).expanduser() if args.elf else root / "payloads" / "autoload.elf"

    try:
        server = make_server(
            root=root,
            bind=args.bind,
            port=args.port,
            elf_path=elf_path,
            enable_elf=not args.no_elf,
            quiet=args.quiet,
        )
    except ServeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"ERROR: cannot bind {args.bind}:{args.port}: {exc}", file=sys.stderr)
        return 2

    bind = normalize_bind(args.bind)
    actual_port = server.server_address[1]
    host_for_url = make_url_host(bind)
    base = f"http://{host_for_url}:{actual_port}"
    if not is_loopback_bind(bind):
        print(
            f"NOTE: binding {bind} exposes the page on the LAN; use only a trusted network.",
            flush=True,
        )
    print(f"Serving wrapper root: {server.root}", flush=True)
    print(f"Wrapper page: {base}/", flush=True)
    if server.elf_bytes is not None:
        print(
            f"Download-test ELF: {base}{ELF_ROUTE} "
            f"({len(server.elf_bytes)} bytes, SHA-256 {ELF_SHA256}, uncompressed)",
            flush=True,
        )
        pm = urllib.parse.quote(f"{base}{ELF_ROUTE}", safe="")
        print(
            f"Direct download test only: {base}/?pmurl={pm}",
            flush=True,
        )
    print(
        "The wrapper default handoff is the local file:/data/rs/payloads/autoload.elf; "
        "use ?pmurl= only for a download test.",
        flush=True,
    )
    print("Press Ctrl-C to stop.", flush=True)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.", flush=True)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
