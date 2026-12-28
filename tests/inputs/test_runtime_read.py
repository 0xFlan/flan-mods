"""Tests for tools/runtime_read.py (offline only; no network)."""

from __future__ import annotations

import contextlib
import ftplib
import hashlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import runtime_read  # noqa: E402

MNT = "/mnt/sandbox/pfsmnt/PPSA01547-app0"
PATCH = "/mnt/sandbox/pfsmnt/PPSA01547-app0-patch0-union"
NPXS = "/mnt/sandbox/NPXS40087_000"

EBOOT = b"E" * 4096
PARAM = b'{"titleId":"PPSA01547","contentVersion":"01.003.001"}'
HELLO = b"hello world\n"
COMMON = b"R" * 2048

WRITE_VERBS = (
    "STOR", "STOU", "APPE", "DELE", "RNFR", "RNTO", "MKD", "XMKD",
    "RMD", "XRMD", "SITE", "CHMOD", "ALLO", "REST",
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_files() -> dict[str, bytes]:
    return {
        f"{MNT}/eboot.bin": EBOOT,
        f"{MNT}/sce_sys/param.json": PARAM,
        f"{MNT}/data/text/hello.txt": HELLO,
        f"{MNT}/common.rpf": COMMON,
        f"{PATCH}/sce_sys/param.json": b'{"titleId":"PPSA01547","patch":true}',
        f"{NPXS}/app0/readme.txt": b"sys",
    }


def make_dirs() -> set[str]:
    return {"/mnt/sandbox", "/mnt/sandbox/pfsmnt", NPXS}


class FakeFTP:
    """In-memory absolute-path FTP stand-in for ReadOnlyFTP."""

    def __init__(self, files: dict[str, bytes], dirs: set[str] | None = None, *,
                 mlsd_unsupported: bool = False, mlsd_no_size: bool = False,
                 size_override: dict[str, int | None] | None = None,
                 fail_retr: dict[str, int] | None = None,
                 truncate_retr: dict[str, int] | None = None):
        self.files = dict(files)
        self.dirs = set(dirs or ())
        for name in self.files:
            parent = name.rsplit("/", 1)[0]
            while parent and parent != "/":
                self.dirs.add(parent)
                parent = parent.rsplit("/", 1)[0]
        self.dirs.add("/")
        self.mlsd_unsupported = mlsd_unsupported
        self.mlsd_no_size = mlsd_no_size
        self.size_override = size_override or {}
        self.fail_retr = fail_retr or {}
        self.truncate_retr = truncate_retr or {}
        self.verbs: list[str] = []
        self.retr_paths: list[str] = []
        self.size_paths: list[str] = []
        self.cwd_path = "/"
        self.quit_called = False
        self.closed = False

    def _log(self, verb: str) -> None:
        self.verbs.append(verb)

    def _abs(self, path: str) -> str:
        if path in ("", "."):
            return self.cwd_path
        if path.startswith("/"):
            ap = path
        else:
            base = self.cwd_path.rstrip("/")
            ap = (base + "/" + path) if base else ("/" + path)
        if len(ap) > 1:
            ap = ap.rstrip("/")
        return ap

    def _is_dir(self, ap: str) -> bool:
        if ap in self.dirs:
            return True
        pre = ap.rstrip("/") + "/"
        return any(name.startswith(pre) for name in self.files)

    def _children(self, ap: str) -> tuple[list[str], dict[str, bytes]]:
        pre = ap.rstrip("/") + "/"
        dirs: set[str] = set()
        files: dict[str, bytes] = {}
        for d in self.dirs:
            if d.startswith(pre):
                rest = d[len(pre):]
                if rest and "/" not in rest:
                    dirs.add(rest)
        for full, data in self.files.items():
            if full.startswith(pre):
                rest = full[len(pre):]
                if "/" in rest:
                    dirs.add(rest.split("/", 1)[0])
                elif rest:
                    files[rest] = data
        return sorted(dirs), files

    # -- ftplib-like interface ------------------------------------------
    def cwd(self, path: str) -> str:
        self._log("CWD")
        ap = self._abs(path)
        if not self._is_dir(ap):
            raise ftplib.error_perm(f"550 no such directory {path}")
        self.cwd_path = ap
        return "250 ok"

    def pwd(self) -> str:
        self._log("PWD")
        return self.cwd_path

    def mlsd(self, path: str = "."):
        self._log("TYPE")
        self._log("MLSD")
        if self.mlsd_unsupported:
            raise ftplib.error_perm("500 MLSD not understood")
        ap = self._abs(path)
        if not self._is_dir(ap):
            raise ftplib.error_perm(f"550 no such directory {path}")
        dirs, files = self._children(ap)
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

    def retrlines(self, cmd: str, callback) -> str:
        self._log("TYPE")
        verb = cmd.split(" ", 1)[0].upper()
        self._log(verb)
        if verb != "LIST":
            raise ftplib.error_perm(f"500 fake retrlines only supports LIST, got {verb}")
        rest = cmd.split(" ", 1)[1] if " " in cmd else "."
        ap = self._abs(rest)
        if not self._is_dir(ap):
            raise ftplib.error_perm(f"550 no such directory {rest}")
        dirs, files = self._children(ap)
        callback(f"total {sum(len(v) for v in files.values())}")
        for name in dirs:
            callback(f"drwxr-xr-x 2 root root 4096 Dec 27 00:00 {name}")
        for name, data in sorted(files.items()):
            callback(f"-rw-r--r-- 1 root root {len(data)} Dec 27 00:00 {name}")
        return "226 transfer complete"

    def size(self, path: str) -> int | None:
        self._log("SIZE")
        self.size_paths.append(path)
        ap = self._abs(path)
        if ap in self.size_override:
            return self.size_override[ap]
        if ap not in self.files:
            raise ftplib.error_perm(f"550 no such file {path}")
        return len(self.files[ap])

    def retrbinary(self, cmd: str, callback, blocksize: int = 8192, rest=None) -> str:
        self._log("TYPE")
        self._log("RETR")
        if not cmd.startswith("RETR "):
            raise ftplib.error_perm("500 fake retrbinary only supports RETR")
        rel = cmd[len("RETR "):]
        self.retr_paths.append(rel)
        ap = self._abs(rel)
        if ap not in self.files:
            raise ftplib.error_perm(f"550 no such file {rel}")
        data = self.files[ap]
        if ap in self.truncate_retr:
            data = data[:self.truncate_retr[ap]]
        fail_after = self.fail_retr.get(ap)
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

    def login(self, user: str = "anonymous", passwd: str = "anonymous@", acct: str = "") -> str:
        self._log("USER")
        if user != "anonymous":
            raise ftplib.error_perm("530 only anonymous login allowed")
        self._log("PASS")
        return "230 anonymous ok"

    def set_pasv(self, val=True) -> None:
        if not val:
            raise ftplib.error_perm("500 active FTP blocked")

    def quit(self) -> str:
        self._log("QUIT")
        self.quit_called = True
        self.closed = True
        return "221 bye"

    def close(self) -> None:
        self.closed = True


class ConnectRecorder:
    def __init__(self, ftp: FakeFTP | None = None):
        self.ftp = ftp
        self.calls: list[tuple[str, int, float]] = []

    def __call__(self, host: str, port: int, timeout: float) -> FakeFTP:
        self.calls.append((host, port, timeout))
        if self.ftp is None:
            raise AssertionError("tool tried to connect during a dry-run or refusal test")
        return self.ftp


def run_cli(argv: list[str], connect_fn=None) -> tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        rc = runtime_read.main(argv, connect_fn=connect_fn)
    return rc, stdout.getvalue(), stderr.getvalue()


def files_under(path: Path) -> list[Path]:
    if not path.exists():
        return []
    return [p for p in path.rglob("*") if p.is_file()]


class ReadOnlyGateTests(unittest.TestCase):
    def test_write_verbs_are_blocked(self):
        ftp = runtime_read.ReadOnlyFTP()
        for verb in WRITE_VERBS:
            with self.assertRaises(runtime_read.ReadOnlyViolation):
                ftp.putline(f"{verb} something")
        with self.assertRaises(runtime_read.ReadOnlyViolation):
            ftp.putline("RETR file\r\nDELE file")

    def test_allowed_verbs_have_no_write_verb(self):
        self.assertFalse(set(WRITE_VERBS) & set(runtime_read.ALLOWED_FTP_VERBS))
        for verb in ("USER", "PASS", "TYPE", "PASV", "EPSV", "CWD", "PWD",
                     "LIST", "MLSD", "SIZE", "RETR", "QUIT", "NOOP"):
            self.assertIn(verb, runtime_read.ALLOWED_FTP_VERBS)

    def test_login_is_anonymous_only(self):
        ftp = runtime_read.ReadOnlyFTP()
        with self.assertRaises(runtime_read.ReadOnlyViolation):
            ftp.login(user="root")
        with self.assertRaises(runtime_read.ReadOnlyViolation):
            ftp.login(acct="acct")

    def test_active_ftp_blocked(self):
        with self.assertRaises(runtime_read.ReadOnlyViolation):
            runtime_read.ReadOnlyFTP().set_pasv(False)

    def test_cap_helpers(self):
        self.assertEqual(runtime_read.file_cap("sce_sys/param.json", None), runtime_read.OTHER_CAP)
        self.assertEqual(runtime_read.file_cap("common.rpf", None), runtime_read.OTHER_CAP)
        self.assertEqual(runtime_read.file_cap("eboot.bin", 1234), 1234)
        self.assertEqual(runtime_read.file_cap("common.rpf", 1234), 1234)
        self.assertEqual(runtime_read.OTHER_CAP, runtime_read.MAX_FILE_CAP)
        self.assertLessEqual(runtime_read.MAX_FILE_CAP, 4 * 1024 * 1024)
        self.assertIn("eboot.bin", runtime_read.BLOCKED_FETCH_BASENAMES)

    def test_resolve_mount(self):
        self.assertEqual(runtime_read.resolve_mount("PPSA01547-app0"), MNT)
        self.assertEqual(runtime_read.resolve_mount(MNT), MNT)
        for bad in ("../x", "/etc", "a/b", "", "/mnt/sandbox/../x", "/mnt/sandbox/",
                    "/mnt/sandbox//pfsmnt/x", "x\\y", "/mnt/other/x"):
            with self.assertRaises(runtime_read.Refusal) as cm:
                runtime_read.resolve_mount(bad)
            self.assertEqual(cm.exception.code, "UNSAFE_MOUNT", bad)


class MountTests(unittest.TestCase):
    def test_mounts_found(self):
        fake = FakeFTP(make_files(), make_dirs())
        rec = ConnectRecorder(fake)
        rc, out, err = run_cli(["mounts", "--host", "fake.test", "--port", "2121"], connect_fn=rec)
        self.assertEqual(rc, 0, (out, err))
        self.assertEqual(rec.calls, [("fake.test", 2121, 30.0)])
        report = json.loads(out)
        self.assertTrue(report["ok"])
        self.assertTrue(report["found"])
        self.assertEqual(report["schema"], "rs-runtime-mounts/1")
        self.assertEqual([m["path"] for m in report["mounts"]], [MNT, PATCH])
        self.assertEqual([b["base"] for b in report["bases"]], ["/mnt/sandbox/pfsmnt", "/mnt/sandbox"])
        self.assertTrue(all(b["present"] for b in report["bases"]))
        self.assertTrue(report["read_only"])
        self.assertEqual(report["title_id"], "PPSA01547")
        self.assertNotIn("RETR", fake.verbs)

    def test_mounts_sandbox_style_dir(self):
        files = {"/mnt/sandbox/PPSA01547_000/app0/x.txt": b"x"}
        dirs = {"/mnt/sandbox", "/mnt/sandbox/pfsmnt", "/mnt/sandbox/PPSA01547_000"}
        fake = FakeFTP(files, dirs)
        rc, out, err = run_cli(["mounts", "--host", "fake.test", "--port", "2121"], connect_fn=ConnectRecorder(fake))
        self.assertEqual(rc, 0, (out, err))
        report = json.loads(out)
        self.assertEqual([m["path"] for m in report["mounts"]], ["/mnt/sandbox/PPSA01547_000"])

    def test_mounts_none_running_hint(self):
        files = {f"{NPXS}/app0/readme.txt": b"sys"}
        dirs = {"/mnt/sandbox", "/mnt/sandbox/pfsmnt", NPXS}
        fake = FakeFTP(files, dirs)
        rc, out, err = run_cli(["mounts", "--host", "fake.test", "--port", "2121"], connect_fn=ConnectRecorder(fake))
        self.assertEqual(rc, 0, (out, err))
        report = json.loads(out)
        self.assertFalse(report["found"])
        self.assertEqual(report["mounts"], [])
        self.assertIn("only while the title runs", report["note"])

    def test_mounts_missing_base(self):
        files = {f"{NPXS}/x.txt": b"x"}
        dirs = {"/mnt/sandbox", NPXS}
        fake = FakeFTP(files, dirs)
        rc, out, err = run_cli(["mounts", "--host", "fake.test", "--port", "2121"], connect_fn=ConnectRecorder(fake))
        self.assertEqual(rc, 0, (out, err))
        report = json.loads(out)
        self.assertFalse(report["found"])
        self.assertFalse(report["bases"][0]["present"])
        self.assertIsNotNone(report["bases"][0]["error"])
        self.assertTrue(report["bases"][1]["present"])

    def test_mounts_dry_run_no_connect(self):
        rec = ConnectRecorder(None)
        rc, out, err = run_cli(["mounts", "--dry-run"], connect_fn=rec)
        self.assertEqual(rc, 0, (out, err))
        self.assertEqual(rec.calls, [])
        report = json.loads(out)
        self.assertTrue(report["dry_run"])
        self.assertTrue(report["would_connect"])
        self.assertEqual(report["bases"], ["/mnt/sandbox/pfsmnt", "/mnt/sandbox"])


class ListTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rs_rt_list_"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _fake(self, **kw):
        return FakeFTP(make_files(), make_dirs(), **kw)

    def test_list_default_mount_full_report(self):
        fake = self._fake()
        rc, out, err = run_cli(
            ["list", "--host", "fake.test", "--port", "2121", "--timestamp", "2026-12-27T12:00:00Z"],
            connect_fn=ConnectRecorder(fake),
        )
        self.assertEqual(rc, 0, (out, err))
        rep = json.loads(out)
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["schema"], "rs-runtime-listing/1")
        self.assertEqual(rep["mount"], MNT)
        self.assertTrue(rep["complete"])
        self.assertEqual(rep["method"], "mlsd")
        self.assertEqual(rep["generated_at"], "2026-12-27T12:00:00Z")
        self.assertTrue(rep["read_only"])
        paths = [e["path"] for e in rep["entries"]]
        self.assertEqual(paths, [
            "common.rpf", "data", "data/text", "data/text/hello.txt",
            "eboot.bin", "sce_sys", "sce_sys/param.json",
        ])
        by = {e["path"]: e for e in rep["entries"]}
        self.assertEqual(by["eboot.bin"]["size"], len(EBOOT))
        self.assertEqual(by["data"]["type"], "dir")
        self.assertEqual(rep["stats"]["files"], 4)
        self.assertEqual(rep["stats"]["dirs"], 3)
        self.assertEqual(rep["stats"]["bytes"], len(EBOOT) + len(PARAM) + len(HELLO) + len(COMMON))
        self.assertNotIn("RETR", fake.verbs)

    def test_list_absolute_mount_path(self):
        fake = self._fake()
        rc, out, err = run_cli(["list", "--host", "fake.test", "--port", "2121", "--mount", MNT], connect_fn=ConnectRecorder(fake))
        self.assertEqual(rc, 0, (out, err))
        self.assertEqual(json.loads(out)["mount"], MNT)

    def test_list_out_file(self):
        fake = self._fake()
        outfile = self.tmp / "listing.json"
        rc, out, err = run_cli(
            ["list", "--host", "fake.test", "--port", "2121", "--out", str(outfile)],
            connect_fn=ConnectRecorder(fake),
        )
        self.assertEqual(rc, 0, (out, err))
        summ = json.loads(out)
        self.assertEqual(summ["out"], str(outfile))
        self.assertTrue(summ["complete"])
        rep = json.loads(outfile.read_text(encoding="utf-8"))
        self.assertEqual(rep["stats"]["files"], 4)
        self.assertEqual((outfile.stat().st_mode & 0o777), 0o600)
        self.assertEqual(list(self.tmp.glob(".*.tmp")), [])

    def test_list_refuses_overwrite_without_force(self):
        outfile = self.tmp / "listing.json"
        outfile.write_text("keep", encoding="utf-8")
        rec = ConnectRecorder(self._fake())
        rc, out, err = run_cli(["list", "--host", "fake.test", "--port", "2121", "--out", str(outfile)], connect_fn=rec)
        self.assertEqual(rc, 3)
        self.assertEqual(json.loads(err)["error"]["code"], "OUTPUT_EXISTS")
        self.assertEqual(rec.calls, [])
        self.assertEqual(outfile.read_text(encoding="utf-8"), "keep")
        rc, out, err = run_cli(
            ["list", "--host", "fake.test", "--port", "2121", "--out", str(outfile), "--force"],
            connect_fn=ConnectRecorder(self._fake()),
        )
        self.assertEqual(rc, 0, (out, err))
        self.assertIn("entries", json.loads(outfile.read_text(encoding="utf-8")))

    def test_list_falls_back_to_list_when_mlsd_unsupported(self):
        fake = self._fake(mlsd_unsupported=True)
        rc, out, err = run_cli(["list", "--host", "fake.test", "--port", "2121"], connect_fn=ConnectRecorder(fake))
        self.assertEqual(rc, 0, (out, err))
        rep = json.loads(out)
        self.assertEqual(rep["method"], "list")
        self.assertTrue(rep["complete"])
        self.assertEqual(rep["stats"]["files"], 4)
        by = {e["path"]: e for e in rep["entries"]}
        self.assertEqual(by["sce_sys/param.json"]["size"], len(PARAM))

    def test_list_dry_run(self):
        rec = ConnectRecorder(None)
        rc, out, err = run_cli(["list", "--dry-run", "--mount", "PPSA01547-app0"], connect_fn=rec)
        self.assertEqual(rc, 0, (out, err))
        self.assertEqual(rec.calls, [])
        rep = json.loads(out)
        self.assertTrue(rep["dry_run"])
        self.assertEqual(rep["mount"], MNT)

    def test_list_rejects_unsafe_mount(self):
        for bad in ("../x", "/etc/passwd", "/mnt/sandbox/../x"):
            rc, out, err = run_cli(["list", "--mount", bad])
            self.assertEqual(rc, 3, (bad, rc, out, err))
            self.assertEqual(json.loads(err)["error"]["code"], "UNSAFE_MOUNT")

    def test_list_mount_unavailable(self):
        files = {"/mnt/sandbox/x.txt": b"x"}
        dirs = {"/mnt/sandbox", "/mnt/sandbox/pfsmnt"}
        fake = FakeFTP(files, dirs)
        rc, out, err = run_cli(["list", "--host", "fake.test", "--port", "2121"], connect_fn=ConnectRecorder(fake))
        self.assertEqual(rc, 4)
        self.assertEqual(json.loads(err)["error"]["code"], "FTP_MOUNT_UNAVAILABLE")

    def test_list_max_entries_refusal(self):
        fake = self._fake()
        rc, out, err = run_cli(
            ["list", "--host", "fake.test", "--port", "2121", "--max-entries", "2"],
            connect_fn=ConnectRecorder(fake),
        )
        self.assertEqual(rc, 3)
        self.assertEqual(json.loads(err)["error"]["code"], "LISTING_TOO_LARGE")

    def test_list_depth_limit_marks_incomplete(self):
        files = {f"{MNT}/a/b/c/d/file.txt": b"x", f"{MNT}/top.txt": b"t"}
        dirs = {"/mnt/sandbox", "/mnt/sandbox/pfsmnt"}
        fake = FakeFTP(files, dirs)
        rc, out, err = run_cli(
            ["list", "--host", "fake.test", "--port", "2121", "--max-depth", "1"],
            connect_fn=ConnectRecorder(fake),
        )
        self.assertEqual(rc, 4, (out, err))
        rep = json.loads(out)
        self.assertFalse(rep["complete"])
        self.assertTrue(any("depth" in e["error"] for e in rep["errors"]))


class FetchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rs_rt_fetch_"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _args(self, *extra: str) -> list[str]:
        return [
            "fetch", "--host", "fake.test", "--port", "2121",
            "--dest", str(self.tmp / "dest"),
            "--manifest", str(self.tmp / "manifest.json"),
            *extra,
        ]

    def test_fetch_two_files_manifest(self):
        fake = FakeFTP(make_files(), make_dirs())
        rc, out, err = run_cli(
            self._args("--file", "common.rpf", "--file", "sce_sys/param.json",
                       "--timestamp", "2026-12-27T12:00:00Z"),
            connect_fn=ConnectRecorder(fake),
        )
        self.assertEqual(rc, 0, (out, err))
        res = json.loads(out)
        self.assertTrue(res["ok"])
        self.assertEqual(res["mount"], MNT)
        self.assertEqual(res["total_bytes"], len(COMMON) + len(PARAM))
        self.assertEqual((self.tmp / "dest" / "common.rpf").read_bytes(), COMMON)
        self.assertEqual((self.tmp / "dest" / "sce_sys" / "param.json").read_bytes(), PARAM)
        self.assertEqual(list((self.tmp / "dest").rglob("*.part")), [])
        man = json.loads((self.tmp / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(man["schema"], "rs-runtime-manifest/1")
        self.assertEqual(man["mount"], MNT)
        self.assertTrue(man["read_only"])
        self.assertEqual(man["generated_at"], "2026-12-27T12:00:00Z")
        files = {f["remote_path"]: f for f in man["files"]}
        self.assertEqual(files["common.rpf"]["sha256"], sha256(COMMON))
        self.assertEqual(files["common.rpf"]["bytes"], len(COMMON))
        self.assertEqual(files["sce_sys/param.json"]["sha256"], sha256(PARAM))
        self.assertNotIn("STOR", fake.verbs)

    def test_fetch_eboot_blocked_before_connect(self):
        for path in ("eboot.bin", "app0/eboot.bin", "app0/EBOOT.BIN"):
            rec = ConnectRecorder(None)
            rc, out, err = run_cli(self._args("--file", path), connect_fn=rec)
            self.assertEqual(rc, 3, (path, out, err))
            self.assertEqual(json.loads(err)["error"]["code"], "FETCH_BLOCKED", path)
            self.assertEqual(rec.calls, [], path)
            self.assertEqual(files_under(self.tmp / "dest"), [])
        rec = ConnectRecorder(None)
        rc, out, err = run_cli(self._args("--dry-run", "--file", "eboot.bin"), connect_fn=rec)
        self.assertEqual(rc, 3)
        self.assertEqual(json.loads(err)["error"]["code"], "FETCH_BLOCKED")
        self.assertEqual(rec.calls, [])

    def test_fetch_refuses_overwrite(self):
        first = FakeFTP(make_files(), make_dirs())
        rc, out, err = run_cli(self._args("--file", "common.rpf"), connect_fn=ConnectRecorder(first))
        self.assertEqual(rc, 0, (out, err))
        rec = ConnectRecorder(None)
        rc, out, err = run_cli(self._args("--file", "common.rpf"), connect_fn=rec)
        self.assertEqual(rc, 3)
        self.assertEqual(json.loads(err)["error"]["code"], "OUTPUT_EXISTS")
        self.assertEqual(rec.calls, [])

    def test_fetch_manifest_exists_refused_before_connect(self):
        (self.tmp / "manifest.json").write_text("{}", encoding="utf-8")
        rec = ConnectRecorder(None)
        rc, out, err = run_cli(self._args("--file", "common.rpf"), connect_fn=rec)
        self.assertEqual(rc, 3)
        self.assertEqual(json.loads(err)["error"]["code"], "OUTPUT_EXISTS")
        self.assertEqual(rec.calls, [])

    def test_fetch_size_over_cap_before_retr(self):
        fake = FakeFTP(make_files(), make_dirs())
        rc, out, err = run_cli(
            self._args("--file", "common.rpf", "--max-file-bytes", "100"),
            connect_fn=ConnectRecorder(fake),
        )
        self.assertEqual(rc, 3)
        self.assertEqual(json.loads(err)["error"]["code"], "SIZE_OVER_CAP")
        self.assertEqual(fake.retr_paths, [])
        self.assertEqual(files_under(self.tmp / "dest"), [])
        self.assertFalse((self.tmp / "manifest.json").exists())

    def test_fetch_total_cap_before_retr(self):
        fake = FakeFTP(make_files(), make_dirs())
        rc, out, err = run_cli(
            self._args("--file", "common.rpf", "--file", "sce_sys/param.json", "--total-cap", "100"),
            connect_fn=ConnectRecorder(fake),
        )
        self.assertEqual(rc, 3)
        self.assertEqual(json.loads(err)["error"]["code"], "TOTAL_OVER_CAP")
        self.assertEqual(fake.retr_paths, [])

    def test_fetch_unsafe_paths(self):
        for bad in ("../secret", "/etc/passwd", "a//b", "a\\b", "", "a/./b"):
            rec = ConnectRecorder(None)
            rc, out, err = run_cli(self._args("--file", bad), connect_fn=rec)
            self.assertEqual(rc, 3, (bad, rc, out, err))
            self.assertEqual(json.loads(err)["error"]["code"], "UNSAFE_PATH", bad)
            self.assertEqual(rec.calls, [])

    def test_fetch_duplicate_file(self):
        rec = ConnectRecorder(None)
        rc, out, err = run_cli(self._args("--file", "common.rpf", "--file", "common.rpf"), connect_fn=rec)
        self.assertEqual(rc, 3)
        self.assertEqual(json.loads(err)["error"]["code"], "DUPLICATE_FILE")
        self.assertEqual(rec.calls, [])

    def test_fetch_dry_run_no_connect(self):
        rec = ConnectRecorder(None)
        rc, out, err = run_cli(self._args("--dry-run", "--file", "sce_sys/param.json"), connect_fn=rec)
        self.assertEqual(rc, 0, (out, err))
        self.assertEqual(rec.calls, [])
        res = json.loads(out)
        self.assertTrue(res["dry_run"])
        self.assertEqual(res["files"][0]["remote_path"], "sce_sys/param.json")
        self.assertEqual(res["files"][0]["cap_bytes"], runtime_read.OTHER_CAP)
        self.assertFalse((self.tmp / "dest").exists())
        self.assertFalse((self.tmp / "manifest.json").exists())

    def test_fetch_truncated_transfer_cleans_up(self):
        fake = FakeFTP(
            make_files(), make_dirs(),
            truncate_retr={f"{MNT}/sce_sys/param.json": 5},
        )
        rc, out, err = run_cli(
            self._args("--file", "sce_sys/param.json"),
            connect_fn=ConnectRecorder(fake),
        )
        self.assertEqual(rc, 5, (out, err))
        self.assertEqual(json.loads(err)["error"]["code"], "SIZE_MISMATCH")
        self.assertEqual(files_under(self.tmp / "dest"), [])
        self.assertFalse((self.tmp / "manifest.json").exists())

    def test_fetch_size_unknown(self):
        fake = FakeFTP(make_files(), make_dirs(), size_override={f"{MNT}/common.rpf": None})
        rc, out, err = run_cli(self._args("--file", "common.rpf"), connect_fn=ConnectRecorder(fake))
        self.assertEqual(rc, 5)
        self.assertEqual(json.loads(err)["error"]["code"], "REMOTE_SIZE_UNKNOWN")
        self.assertEqual(fake.retr_paths, [])

    def test_fetch_mount_unavailable(self):
        fake = FakeFTP({"/mnt/sandbox/x": b"x"}, {"/mnt/sandbox", "/mnt/sandbox/pfsmnt"})
        rc, out, err = run_cli(self._args("--file", "common.rpf"), connect_fn=ConnectRecorder(fake))
        self.assertEqual(rc, 4)
        self.assertEqual(json.loads(err)["error"]["code"], "FTP_MOUNT_UNAVAILABLE")

    def test_fetch_max_file_bytes_limit_validated(self):
        for bad in ("0", "-1", str(runtime_read.MAX_FILE_CAP + 1)):
            rc, out, err = run_cli(
                self._args("--file", "common.rpf", "--max-file-bytes", bad),
                connect_fn=ConnectRecorder(None),
            )
            self.assertEqual(rc, 3, (bad, out, err))
            self.assertEqual(json.loads(err)["error"]["code"], "BAD_LIMIT")


if __name__ == "__main__":
    unittest.main()
