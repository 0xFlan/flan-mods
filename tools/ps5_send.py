#!/usr/bin/env python3.11
"""Send an ELF payload to the PS5 elfldr socket server (TCP, default 9021).

Host-only, Python 3.11 standard library.  elfldr (ps5-payload-dev/elfldr)
detects the payload type from the first 4 bytes (ELF magic 0x7f 'E' 'L' 'F')
and reads the rest until the client closes its write side.  This tool sends
the raw ELF bytes, half-closes the connection (SHUT_WR), then reads any
short reply until EOF or a short timeout.  It never touches the console's
filesystem, never loads anything itself in kernel space, and no shell is
used.

Usage:
  python3.11 tools/ps5_send.py PAYLOAD.elf [--host 192.168.4.103] [--port 9021]
                              [--timeout 15] [--reply-timeout 1.5] [--dry-run]

Exit codes: 0 sent (or dry run ok), 2 usage/local file error, 1 network error.
Output: one JSON object on stdout (ok=true) or stderr (ok=false).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import socket
import sys
import time
from pathlib import Path

DEFAULT_HOST = "192.168.4.103"
DEFAULT_PORT = 9021
DEFAULT_TIMEOUT = 15.0
DEFAULT_REPLY_TIMEOUT = 1.5
MAX_BYTES = 256 * 1024 * 1024
CHUNK = 65536
ELF_MAGIC = b"\x7fELF"
MAX_REPLY_BYTES = 8192

EXIT_OK = 0
EXIT_NETWORK = 1
EXIT_USAGE = 2


class SendRefusal(Exception):
    def __init__(self, code: str, message: str, exit_code: int = EXIT_USAGE):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.exit_code = exit_code


def emit(obj: dict) -> None:
    print(json.dumps(obj, sort_keys=True, ensure_ascii=False))


def refuse(code: str, message: str, exit_code: int = EXIT_USAGE) -> None:
    raise SendRefusal(code, message, exit_code)


def validate_host_port(host: str, port: int) -> None:
    if (not isinstance(host, str) or not host or len(host) > 253 or
            any(ch in host for ch in " \t\r\n/\\\x00")):
        refuse("BAD_HOST", f"invalid host: {host!r}")
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        refuse("BAD_PORT", f"invalid port: {port!r}")


def validate_timeout(value: float, name: str, *, allow_zero: bool) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        refuse("BAD_TIMEOUT", f"{name} must be a number")
    if allow_zero:
        if not (0 <= value <= 60):
            refuse("BAD_TIMEOUT", f"{name} must be between 0 and 60 seconds")
    else:
        if not (0 < value <= 300):
            refuse("BAD_TIMEOUT", f"{name} must be between 0 and 300 seconds")


def load_payload(path_text: str, max_bytes: int) -> tuple[bytes, str]:
    path = Path(path_text)
    try:
        st = path.stat()
    except OSError as exc:
        refuse("FILE_UNAVAILABLE", f"cannot read {path}: {exc}")
    if not path.is_file():
        refuse("NOT_A_FILE", f"{path} is not a regular file")
    if st.st_size <= 0:
        refuse("EMPTY_FILE", f"{path} is empty")
    if st.st_size > max_bytes:
        refuse("TOO_LARGE", f"{path} is {st.st_size} bytes; limit is {max_bytes}")
    try:
        data = path.read_bytes()
    except OSError as exc:
        refuse("FILE_UNAVAILABLE", f"cannot read {path}: {exc}")
    if len(data) > max_bytes:
        refuse("TOO_LARGE", f"{path} grew past the {max_bytes}-byte limit")
    if data[:4] != ELF_MAGIC:
        refuse("NOT_ELF", f"{path} does not start with the ELF magic (7f 45 4c 46)")
    return data, hashlib.sha256(data).hexdigest()


def send_payload(host: str, port: int, data: bytes, timeout: float,
                 reply_timeout: float) -> str:
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError as exc:
        refuse("CONNECT_FAILED", f"cannot connect to {host}:{port}: {exc}", EXIT_NETWORK)
    reply = b""
    try:
        with sock:
            sock.settimeout(timeout)
            view = memoryview(data)
            sent = 0
            while sent < len(view):
                sent += sock.send(view[sent:sent + CHUNK])
            try:
                sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            if reply_timeout > 0:
                deadline = time.monotonic() + reply_timeout
                while len(reply) < MAX_REPLY_BYTES:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    sock.settimeout(remaining)
                    try:
                        chunk = sock.recv(1024)
                    except socket.timeout:
                        break
                    except OSError:
                        break
                    if not chunk:
                        break
                    reply += chunk
    except OSError as exc:
        refuse("SEND_FAILED", f"send to {host}:{port} failed: {exc}", EXIT_NETWORK)
    return reply[:MAX_REPLY_BYTES].decode("utf-8", "replace")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Send a PS5 ELF payload to the elfldr TCP socket (raw ELF bytes).")
    parser.add_argument("payload", help="path to a PS5 ELF file")
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"console IPv4 address (default {DEFAULT_HOST})")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"elfldr port (default {DEFAULT_PORT})")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="connect/send timeout in seconds")
    parser.add_argument("--reply-timeout", type=float, default=DEFAULT_REPLY_TIMEOUT,
                        help="seconds to wait for an optional reply after sending (0 disables)")
    parser.add_argument("--max-bytes", type=int, default=MAX_BYTES, help="payload size limit in bytes")
    parser.add_argument("--dry-run", action="store_true", help="validate and print the plan; do not connect")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        validate_host_port(args.host, args.port)
        validate_timeout(args.timeout, "--timeout", allow_zero=False)
        validate_timeout(args.reply_timeout, "--reply-timeout", allow_zero=True)
        if isinstance(args.max_bytes, bool) or not isinstance(args.max_bytes, int) or not (4 <= args.max_bytes <= MAX_BYTES):
            refuse("BAD_LIMIT", f"--max-bytes must be between 4 and {MAX_BYTES}")
        data, digest = load_payload(args.payload, args.max_bytes)
        if args.dry_run:
            emit({
                "ok": True,
                "dry_run": True,
                "command": "ps5_send",
                "host": args.host,
                "port": args.port,
                "payload": str(args.payload),
                "bytes": len(data),
                "sha256": digest,
                "would_connect": True,
                "note": "No connection was made. A real run sends the raw ELF bytes and closes the write side.",
            })
            return EXIT_OK
        reply = send_payload(args.host, args.port, data, args.timeout, args.reply_timeout)
        out = {
            "ok": True,
            "command": "ps5_send",
            "host": args.host,
            "port": args.port,
            "payload": str(args.payload),
            "sent_bytes": len(data),
            "sha256": digest,
        }
        if reply:
            out["reply"] = reply
        emit(out)
        return EXIT_OK
    except SendRefusal as exc:
        print(json.dumps({
            "ok": False,
            "error": {"code": exc.code, "message": exc.message},
        }, sort_keys=True), file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    sys.exit(main())
