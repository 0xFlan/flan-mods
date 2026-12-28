"""Offline tests for tools/ps5_send.py using a local loopback socket only."""

from __future__ import annotations

import hashlib
import json
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools" / "ps5_send.py"
TINY_ELF = b"\x7fELF" + bytes(range(1, 65))


class _Server:
    """One-shot loopback TCP server that records everything a client sends."""

    def __init__(self, reply: bytes = b""):
        self.reply = reply
        self.received = b""
        self.error: Exception | None = None
        self.accepted = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def _run(self) -> None:
        try:
            self.sock.settimeout(5.0)
            conn, _ = self.sock.accept()
            self.accepted.set()
            with conn:
                conn.settimeout(5.0)
                chunks = []
                while True:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                self.received = b"".join(chunks)
                if self.reply:
                    conn.sendall(self.reply)
        except Exception as exc:  # pragma: no cover - only on test failure
            self.error = exc

    def wait(self) -> None:
        self.thread.join(8.0)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


class Ps5SendTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.elf = Path(self.tmp.name) / "payload.elf"
        self.elf.write_bytes(TINY_ELF)

    def _run(self, *args: str, timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(TOOL), *args],
            capture_output=True, text=True, timeout=timeout,
        )

    def test_send_raw_elf_and_read_reply(self) -> None:
        srv = _Server(reply=b"loaded\n")
        srv.start()
        self.addCleanup(srv.close)
        proc = self._run(str(self.elf), "--host", "127.0.0.1", "--port", str(srv.port),
                         "--timeout", "5", "--reply-timeout", "2")
        srv.wait()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(srv.received, TINY_ELF)
        out = json.loads(proc.stdout)
        self.assertTrue(out["ok"])
        self.assertEqual(out["sent_bytes"], len(TINY_ELF))
        self.assertEqual(out["sha256"], hashlib.sha256(TINY_ELF).hexdigest())
        self.assertEqual(out["reply"], "loaded\n")
        self.assertIsNone(srv.error)

    def test_dry_run_does_not_connect(self) -> None:
        srv = _Server()
        srv.start()
        self.addCleanup(srv.close)
        proc = self._run(str(self.elf), "--host", "127.0.0.1", "--port", str(srv.port), "--dry-run")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertTrue(out["ok"])
        self.assertTrue(out["dry_run"])
        self.assertEqual(out["bytes"], len(TINY_ELF))
        self.assertEqual(out["sha256"], hashlib.sha256(TINY_ELF).hexdigest())
        self.assertFalse(srv.accepted.wait(0.4), "dry run must not connect")

    def test_rejects_non_elf(self) -> None:
        bad = Path(self.tmp.name) / "not_elf.bin"
        bad.write_bytes(b"this is not an ELF file")
        proc = self._run(str(bad), "--host", "127.0.0.1", "--port", "9")
        self.assertEqual(proc.returncode, 2)
        err = json.loads(proc.stderr)
        self.assertFalse(err["ok"])
        self.assertEqual(err["error"]["code"], "NOT_ELF")

    def test_rejects_missing_file(self) -> None:
        missing = Path(self.tmp.name) / "missing.elf"
        proc = self._run(str(missing), "--host", "127.0.0.1", "--port", "9")
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(json.loads(proc.stderr)["error"]["code"], "FILE_UNAVAILABLE")

    def test_rejects_bad_port_and_host(self) -> None:
        proc = self._run(str(self.elf), "--host", "127.0.0.1", "--port", "0")
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(json.loads(proc.stderr)["error"]["code"], "BAD_PORT")
        proc = self._run(str(self.elf), "--host", "bad host", "--port", "9021")
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(json.loads(proc.stderr)["error"]["code"], "BAD_HOST")

    def test_connection_refused_is_network_error(self) -> None:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        proc = self._run(str(self.elf), "--host", "127.0.0.1", "--port", str(port),
                         "--timeout", "2", "--reply-timeout", "0")
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(json.loads(proc.stderr)["error"]["code"], "CONNECT_FAILED")


if __name__ == "__main__":
    unittest.main()
