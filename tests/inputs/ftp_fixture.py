"""Local fake FTP fixture and CLI helpers for I0 input tool tests.

No test opens a socket or contacts the console.
"""

from __future__ import annotations

import contextlib
import ftplib
import hashlib
import io
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import inputs  # noqa: E402

REMOTE_ROOT = inputs.REMOTE_ROOT

WRITE_VERBS = {
    "STOR", "STOU", "APPE", "DELE", "RNFR", "RNTO", "MKD", "XMKD",
    "RMD", "XRMD", "SITE", "CHMOD", "ALLO", "REST",
}


class FakeFTP:
    """In-memory stand-in for ReadOnlyFTP, with the same read-only methods."""

    def __init__(
        self,
        tree: dict[str, bytes],
        *,
        mlsd_unsupported: bool = False,
        mlsd_no_size: bool = False,
        size_override: dict[str, int | None] | None = None,
        fail_retr: dict[str, int] | None = None,
        truncate_retr: dict[str, int] | None = None,
        corrupt_retr: dict[str, bytes] | None = None,
    ):
        self.tree = dict(tree)
        self.mlsd_unsupported = mlsd_unsupported
        self.mlsd_no_size = mlsd_no_size
        self.size_override = size_override or {}
        self.fail_retr = fail_retr or {}
        self.truncate_retr = truncate_retr or {}
        self.corrupt_retr = corrupt_retr or {}
        self.verbs: list[str] = []
        self.cwd_path = "/"
        self.retr_paths: list[str] = []
        self.size_paths: list[str] = []
        self.quit_called = False
        self.closed = False

    # -- command log -------------------------------------------------------
    def _log(self, verb: str) -> None:
        self.verbs.append(verb)

    def _rel_dir(self, path: str) -> str:
        if path in ("", "."):
            return ""
        if path.startswith("/"):
            raise ftplib.error_perm(f"550 unexpected absolute path {path}")
        return path.rstrip("/")

    def _children(self, rel_dir: str) -> tuple[list[str], dict[str, bytes]]:
        prefix = "" if not rel_dir else rel_dir + "/"
        dirs: set[str] = set()
        files: dict[str, bytes] = {}
        for full, data in self.tree.items():
            if not full.startswith(prefix):
                continue
            rest = full[len(prefix):]
            if "/" in rest:
                dirs.add(rest.split("/", 1)[0])
            else:
                files[rest] = data
        if rel_dir and not files and not any(full.startswith(prefix) for full in self.tree):
            raise ftplib.error_perm(f"550 no such directory {rel_dir}")
        return sorted(dirs), files

    # -- ftplib-like methods ----------------------------------------------
    def login(self, user: str = "anonymous", passwd: str = "anonymous@", acct: str = "") -> str:
        self._log("USER")
        if user != "anonymous":
            raise ftplib.error_perm("530 only anonymous login allowed")
        self._log("PASS")
        return "230 anonymous ok"

    def set_pasv(self, val: Any = True) -> None:
        if not val:
            raise ftplib.error_perm("500 active FTP blocked")

    def cwd(self, path: str) -> str:
        self._log("CWD")
        if path != REMOTE_ROOT:
            raise ftplib.error_perm(f"550 no such directory {path}")
        self.cwd_path = path
        return "250 ok"

    def pwd(self) -> str:
        self._log("PWD")
        return self.cwd_path

    def mlsd(self, path: str = "."):
        self._log("TYPE")
        self._log("MLSD")
        if self.mlsd_unsupported:
            raise ftplib.error_perm("500 MLSD not understood")
        rel_dir = self._rel_dir(path)
        dirs, files = self._children(rel_dir)
        rows: list[tuple[str, dict[str, str]]] = [
            (".", {"type": "cdir"}),
            ("..", {"type": "pdir"}),
        ]
        for name in dirs:
            rows.append((name, {"type": "dir"}))
        for name, data in sorted(files.items()):
            facts: dict[str, str] = {"type": "file"}
            if not self.mlsd_no_size:
                facts["size"] = str(len(data))
            rows.append((name, facts))
        return rows

    def retrlines(self, cmd: str, callback: Any) -> str:
        self._log("TYPE")
        verb = cmd.split(" ", 1)[0].upper()
        self._log(verb)
        if verb != "LIST":
            raise ftplib.error_perm(f"500 fake retrlines only supports LIST, got {verb}")
        rel_dir = ""
        if " " in cmd:
            rel_dir = self._rel_dir(cmd.split(" ", 1)[1])
        dirs, files = self._children(rel_dir)
        callback(f"total {sum(len(v) for v in files.values())}")
        for name in dirs:
            callback(f"drwxr-xr-x 2 root root 4096 Dec 27 00:00 {name}")
        for name, data in sorted(files.items()):
            callback(f"-rw-r--r-- 1 root root {len(data)} Dec 27 00:00 {name}")
        return "226 transfer complete"

    def size(self, path: str) -> int | None:
        self._log("SIZE")
        self.size_paths.append(path)
        if path in self.size_override:
            return self.size_override[path]
        if path not in self.tree:
            raise ftplib.error_perm(f"550 no such file {path}")
        return len(self.tree[path])

    def retrbinary(self, cmd: str, callback: Any, blocksize: int = 8192, rest: Any = None) -> str:
        self._log("TYPE")
        self._log("RETR")
        if not cmd.startswith("RETR "):
            raise ftplib.error_perm("500 fake retrbinary only supports RETR")
        rel = cmd[len("RETR "):]
        self.retr_paths.append(rel)
        if rel not in self.tree:
            raise ftplib.error_perm(f"550 no such file {rel}")
        data = self.corrupt_retr.get(rel, self.tree[rel])
        if rel in self.truncate_retr:
            data = data[: self.truncate_retr[rel]]
        fail_after = self.fail_retr.get(rel)
        if fail_after is not None:
            if fail_after > 0 and data:
                callback(data[:fail_after])
            raise ftplib.error_temp("426 connection closed; transfer aborted")
        for offset in range(0, len(data), blocksize):
            callback(data[offset:offset + blocksize])
        return "226 transfer complete"

    def voidcmd(self, cmd: str) -> str:
        verb = cmd.split(" ", 1)[0].upper()
        self._log(verb)
        if verb == "TYPE":
            return "200 type set"
        if verb == "QUIT":
            return "221 bye"
        raise ftplib.error_perm(f"500 fake voidcmd blocked {verb}")

    def quit(self) -> str:
        self._log("QUIT")
        self.quit_called = True
        self.closed = True
        return "221 bye"

    def close(self) -> None:
        self.closed = True


class ConnectRecorder:
    """connect_fn that records calls and returns the same FakeFTP."""

    def __init__(self, ftp: FakeFTP | None = None):
        self.ftp = ftp
        self.calls: list[tuple[str, int, float]] = []

    def __call__(self, host: str, port: int, timeout: float) -> FakeFTP:
        self.calls.append((host, port, timeout))
        if self.ftp is None:
            raise AssertionError("tool tried to connect during a dry-run or refusal test")
        return self.ftp


def make_listing_tree(*, app0_layout: bool = False) -> dict[str, bytes]:
    tree: dict[str, bytes] = {
        "common.rpf": b"R" * 9000,
        "other.rpf": b"r" * 4000,
        "data/levels/americas/vehicles/vehicles_cars_01.rpf": b"V" * 5000,
        "data/levels/americas/vehicles/vehicles_cars_02.rpf": b"W" * 3000,
        "data/levels/americas/vehicles/vehicles_cars_03.rpf": b"X" * 3000,
        "data/ttdb/vehicles/ttdb_vehicles.ttpf": b"T" * 700,
        "data/effects/a.zmt": b"Z" * 1200,
        "data/effects/b.zmt": b"z" * 600,
        "data/text/zeta.txt": b"t" * 1700,
        "data/text/alpha.csv": b"c" * 400,
        "data/text/notes.json": b"{}",
        "data/audio/big.awc": b"A" * 8000,
        "data/audio/small.awc": b"a" * 1500,
    }
    if app0_layout:
        tree["app0/eboot.bin"] = b"E" * 4096
        tree["app0/sce_sys/param.json"] = b'{"titleId":"PPSA01547"}'
    else:
        tree["eboot.bin"] = b"e" * 5000
        tree["app0/eboot.bin"] = b"E" * 4096
        tree["sce_sys/param.json"] = b'{"titleId":"PPSA01547"}'
    return tree


EXPECTED_PICKS = {
    "eboot": ("eboot.bin", 5000),
    "param": ("sce_sys/param.json", 23),
    "top_rpf": ("common.rpf", 9000),
    "vehicle_rpf": ("data/levels/americas/vehicles/vehicles_cars_02.rpf", 3000),
    "ttp": ("data/ttdb/vehicles/ttdb_vehicles.ttpf", 700),
    "zmt": ("data/effects/b.zmt", 600),
    "text_table": ("data/text/alpha.csv", 400),
    "awc": ("data/audio/small.awc", 1500),
}


def run_cli(argv: list[str], connect_fn: Any = None) -> tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        rc = inputs.main(argv, connect_fn=connect_fn)
    return rc, stdout.getvalue(), stderr.getvalue()


def parse_out(text: str) -> dict[str, Any]:
    return json.loads(text)


def parse_err(text: str) -> dict[str, Any]:
    return json.loads(text)


def write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_listing_and_plan(tmp: Path, tree: dict[str, bytes] | None = None) -> tuple[Path, Path, FakeFTP]:
    """Run list + plan against a fake and return (listing_path, plan_path, fake)."""
    tree = make_listing_tree() if tree is None else tree
    fake = FakeFTP(tree)
    listing = tmp / "i0-listing.json"
    rc, out, err = run_cli(
        ["list", "--host", "fake.test", "--port", "2121", "--out", str(listing)],
        connect_fn=ConnectRecorder(fake),
    )
    assert rc == 0, (rc, out, err)
    plan = tmp / "i0-plan.json"
    rc, out, err = run_cli(["plan", "--listing", str(listing), "--out", str(plan)])
    assert rc == 0, (rc, out, err)
    return listing, plan, fake
