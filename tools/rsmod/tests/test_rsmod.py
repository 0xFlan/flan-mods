"""Tests for RetailStack .rsmod tools (stdlib unittest, Python 3.11)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import ed25519  # noqa: E402
import rsmodlib as lib  # noqa: E402

TOOLS = HERE
SCRIPT = b"\x1bLuaRS\x00fixture-bytecode-0123456789"
TEST_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
TEST_PUB = ed25519.publickey(TEST_SEED)
TEST_PUB_HEX = TEST_PUB.hex()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fentry(path: str, data: bytes) -> dict:
    return {"path": path, "sha256": sha(data), "size": len(data)}


def write_manifest(root: Path, manifest: dict) -> bytes:
    raw = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    (root / "manifest.json").write_bytes(raw)
    return raw


def base_manifest(**over) -> dict:
    m = {
        "format": "rs-mod/1",
        "id": "test.hello",
        "name": "Test Mod",
        "version": "1.0.0",
        "author": "Tester",
        "api_major": 1,
        "api_minor": 0,
        "kind": "luau",
        "capabilities": ["ui", "config", "events"],
        "entry": "scripts/main.luac",
        "files": [fentry("scripts/main.luac", SCRIPT)],
        "bytecode_version": 1,
    }
    m.update(over)
    return m


def new_pack(root: Path, *, signed: bool = False, kind: str = "luau") -> tuple[Path, dict]:
    (root / "scripts").mkdir(parents=True, exist_ok=True)
    (root / "scripts" / "main.luac").write_bytes(SCRIPT)
    m = base_manifest(kind=kind)
    write_manifest(root, m)
    if signed:
        sign_dir(root)
    return root, m


def sign_dir(root: Path, seed: bytes = TEST_SEED, allow_builtin: bool = False) -> dict:
    # The seed file must live outside the pack directory (extra files are refused).
    return lib.sign_rsmod_dir(root, _write_seed(seed, root.parent), allow_builtin=allow_builtin)


def _write_seed(seed: bytes, tmpdir: Path) -> Path:
    p = tmpdir / "test-seed.bin"
    if not p.exists():
        p.write_bytes(seed)
        os.chmod(p, 0o600)
    return p


def add_file(root: Path, m: dict, rel: str, data: bytes) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    m["files"].append(fentry(rel, data))


def zip_entries(entries: list[tuple[str, bytes]], compression=zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


def report_code(report: dict) -> str:
    """First error code, or 'OK'."""
    if report.get("ok"):
        return "OK"
    errs = report.get("errors") or []
    return errs[0].get("code", "?") if errs else "?"


class TmpCase(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="rsmod-test-")
        self.tmp = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def pack(self, name: str = "pack", **kw) -> tuple[Path, dict]:
        return new_pack(self.tmp / name, **kw)

    def validate(self, pack: Path, **kw) -> dict:
        kw.setdefault("allow_unsigned", True)
        return lib.validate_rsmod(pack, **kw)


class PathSafetyTests(unittest.TestCase):
    def test_unpaired_surrogate_path_is_refused(self) -> None:
        with self.assertRaises(lib.Refusal) as ctx:
            lib._check_path("\ud800", 120)
        self.assertEqual(ctx.exception.code, "UNSAFE_PATH")


class Ed25519Tests(unittest.TestCase):
    def test_rfc8032_vector1(self) -> None:
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        self.assertEqual(ed25519.publickey(seed), pub)
        self.assertEqual(ed25519.sign(seed, b""), sig)
        self.assertTrue(ed25519.verify(pub, b"", sig))

    def test_roundtrip_and_tamper(self) -> None:
        msg = b"RSMOD1-SIG-V1\x00hello"
        sig = ed25519.sign(TEST_SEED, msg)
        self.assertEqual(len(sig), 64)
        self.assertTrue(ed25519.verify(TEST_PUB, msg, sig))
        self.assertFalse(ed25519.verify(TEST_PUB, msg + b"x", sig))
        self.assertFalse(ed25519.verify(TEST_PUB, msg, sig[:-1] + bytes([sig[-1] ^ 1])))
        self.assertFalse(ed25519.verify(TEST_PUB, msg, sig[:32] + b"\xff" * 32))
        self.assertFalse(ed25519.verify(TEST_PUB, msg, b"short"))
        self.assertFalse(ed25519.verify(b"short", msg, sig))
        with self.assertRaises(ValueError):
            ed25519.sign(b"short", msg)
        with self.assertRaises(ValueError):
            ed25519.publickey(b"short")


class ValidateBasics(TmpCase):
    def test_valid_unsigned_dir(self) -> None:
        d, m = self.pack()
        r = self.validate(d)
        self.assertEqual(report_code(r), "OK", r)
        self.assertEqual(r["format"], "rs-mod/1")
        self.assertEqual(r["id"], "test.hello")
        self.assertEqual(r["kind"], "luau")
        self.assertEqual(r["file_count"], 1)
        self.assertEqual(r["script_count"], 1)
        self.assertEqual(r["total_bytes"], len((d / "manifest.json").read_bytes()) + len(SCRIPT))
        self.assertFalse(r["signed"])
        self.assertIsNone(r["signature_verified"])
        self.assertEqual(r["errors"], [])

    def test_unsigned_refused_by_default(self) -> None:
        d, _ = self.pack()
        r = lib.validate_rsmod(d)
        self.assertEqual(report_code(r), "SIGNATURE_MISSING")

    def test_builtin_flag(self) -> None:
        d, _ = self.pack(kind="builtin")
        self.assertEqual(report_code(self.validate(d)), "BUILTIN_REFUSED")
        self.assertEqual(report_code(self.validate(d, allow_builtin=True)), "OK")

    def test_signed_dir_and_zip(self) -> None:
        d, _ = self.pack(signed=True)
        r = self.validate(d, allow_unsigned=False)
        self.assertEqual(report_code(r), "OK")
        self.assertTrue(r["signed"])
        self.assertIsNone(r["signature_verified"])
        r = self.validate(d, allow_unsigned=False, pubkey_hex=TEST_PUB_HEX)
        self.assertEqual(report_code(r), "OK")
        self.assertTrue(r["signature_verified"])
        # wrong public key
        other = ed25519.publickey(b"\x22" * 32).hex()
        self.assertEqual(report_code(self.validate(d, allow_unsigned=False, pubkey_hex=other)), "SIGNATURE_BAD")
        # pack signed and validate the ZIP
        out = self.tmp / "signed.rsmod"
        rp = lib.pack_rsmod(d, out, allow_unsigned=False, pubkey_hex=TEST_PUB_HEX)
        self.assertEqual(report_code(rp), "OK")
        r = self.validate(out, allow_unsigned=False, pubkey_hex=TEST_PUB_HEX)
        self.assertEqual(report_code(r), "OK")
        self.assertTrue(r["signed"] and r["signature_verified"])
        # bad pubkey syntax -> UsageError
        with self.assertRaises(lib.UsageError):
            lib.validate_rsmod(d, pubkey_hex="zz")
        with self.assertRaises(lib.UsageError):
            lib.validate_rsmod(d, pubkey_hex="00" * 31)

    def test_dir_and_zip_validate_identically(self) -> None:
        d, _ = self.pack()
        out = self.tmp / "u.rsmod"
        lib.pack_rsmod(d, out, allow_unsigned=True)
        rd = self.validate(d)
        rz = self.validate(out)
        for k in ("ok", "format", "id", "kind", "file_count", "script_count", "total_bytes", "signed"):
            self.assertEqual(rd[k], rz[k], k)

    def test_pack_is_deterministic_and_sorted(self) -> None:
        d, m = self.pack()
        add_file(d, m, "README.md", b"hello docs\n")
        add_file(d, m, "config.json", b"{}\n")
        m["docs"] = "README.md"
        write_manifest(d, m)
        a, b = self.tmp / "a.rsmod", self.tmp / "b.rsmod"
        lib.pack_rsmod(d, a, allow_unsigned=True)
        lib.pack_rsmod(d, b, allow_unsigned=True)
        self.assertEqual(a.read_bytes(), b.read_bytes())
        with zipfile.ZipFile(a) as zf:
            names = zf.namelist()
            self.assertEqual(names, sorted(names))
            self.assertEqual(set(names), {"README.md", "config.json", "manifest.json", "scripts/main.luac"})
            for info in zf.infolist():
                self.assertEqual(info.date_time, (1980, 1, 1, 0, 0, 0))
                self.assertEqual(info.compress_type, zipfile.ZIP_DEFLATED)
                self.assertEqual(info.extra, b"")
                self.assertFalse(info.is_dir())
        # repack same explicit out path gives same bytes
        first = a.read_bytes()
        lib.pack_rsmod(d, a, allow_unsigned=True)
        self.assertEqual(a.read_bytes(), first)

    def test_pack_refusals(self) -> None:
        d, _ = self.pack()
        with self.assertRaises(lib.Refusal) as cm:
            lib.pack_rsmod(d, d / "inside.rsmod", allow_unsigned=True)
        self.assertEqual(cm.exception.code, "UNSAFE_PATH")
        self.assertFalse((d / "inside.rsmod").exists())
        with self.assertRaises(lib.Refusal):
            lib._refuse_output_inside_inputs(lib.ROOT / "inputs" / "x.rsmod")
        with self.assertRaises(lib.Refusal):
            lib.pack_rsmod(d, self.tmp / "x.rsmod")  # unsigned by default
        self.assertFalse((self.tmp / "x.rsmod").exists())
        with self.assertRaises(lib.Refusal) as cm:
            lib.pack_rsmod(self.tmp / "missing", self.tmp / "y.rsmod", allow_unsigned=True)
        self.assertEqual(cm.exception.code, "BAD_PACK")
        self.assertFalse((self.tmp / "y.rsmod").exists())


class RefusalsSchema(TmpCase):
    def _mut(self, fn) -> dict:
        d, m = self.pack()
        fn(m)
        write_manifest(d, m)
        return self.validate(d)

    def test_manifest_field_refusals(self) -> None:
        cases = [
            ("unknown field", lambda m: m.update(extra=1), "UNKNOWN_FIELD"),
            ("missing name", lambda m: m.pop("name"), "SCHEMA"),
            ("bad format", lambda m: m.update(format="rs-mod/2"), "SCHEMA"),
            ("bad id upper", lambda m: m.update(id="Test.Hello"), "SCHEMA"),
            ("bad id short", lambda m: m.update(id="a"), "SCHEMA"),
            ("bad version", lambda m: m.update(version="1.0"), "SCHEMA"),
            ("id trailing newline", lambda m: m.update(id="ab\n"), "SCHEMA"),
            ("version trailing newline", lambda m: m.update(version="1.0.0\n"), "SCHEMA"),
            ("name bytes > 64", lambda m: m.update(name="é" * 33), "SCHEMA"),
            ("author bytes > 64", lambda m: m.update(author="é" * 33), "SCHEMA"),
            ("version too long", lambda m: m.update(version="1.0.0+" + "a" * 30), "SCHEMA"),
            ("api major 2", lambda m: m.update(api_major=2), "SCHEMA"),
            ("api minor 1", lambda m: m.update(api_minor=1), "SCHEMA"),
            ("kind bad", lambda m: m.update(kind="elf"), "SCHEMA"),
            ("cap duplicate", lambda m: m.update(capabilities=["ui", "ui"]), "SCHEMA"),
            ("cap unknown", lambda m: m.update(capabilities=["teleport"]), "SCHEMA"),
            ("caps wrong type", lambda m: m.update(capabilities="ui"), "SCHEMA"),
            ("bytecode 0", lambda m: m.update(bytecode_version=0), "SCHEMA"),
            ("bytecode bool", lambda m: m.update(bytecode_version=True), "SCHEMA"),
            ("entry not listed", lambda m: m.update(entry="scripts/other.luac"), "SCHEMA"),
            ("entry outside scripts", lambda m: m.update(entry="config.json"), "SCHEMA"),
            ("dup files entry", lambda m: m["files"].append(dict(m["files"][0])), "SCHEMA"),
            ("icon missing file", lambda m: m.update(icon="icon.png"), "FILE_SET"),
            ("docs missing file", lambda m: m.update(docs="README.md"), "FILE_SET"),
            ("signature wrong alg", lambda m: m.update(signature={"alg": "rsa", "file": "manifest.sig"}), "SCHEMA"),
            ("signature extra field", lambda m: m.update(signature={"alg": "ed25519", "file": "manifest.sig", "x": 1}), "UNKNOWN_FIELD"),
        ]
        for name, fn, want in cases:
            with self.subTest(name=name):
                # fresh subdir per case
                d, m = new_pack(self.tmp / ("case-" + name.replace(" ", "_").replace("/", "_")))
                fn(m)
                write_manifest(d, m)
                r = self.validate(d)
                self.assertEqual(report_code(r), want, (name, r))

    def test_config_schema_refusals(self) -> None:
        cases = [
            ("not array", lambda m: m.update(config_schema={}), "SCHEMA"),
            ("too many keys", lambda m: m.update(config_schema=[{"key": f"k{i}", "type": "bool"} for i in range(17)]), "SCHEMA"),
            ("dup key", lambda m: m.update(config_schema=[{"key": "a", "type": "bool"}, {"key": "a", "type": "bool"}]), "SCHEMA"),
            ("bad key", lambda m: m.update(config_schema=[{"key": "Bad Key", "type": "bool"}]), "SCHEMA"),
            ("key trailing newline", lambda m: m.update(config_schema=[{"key": "a\n", "type": "bool"}]), "SCHEMA"),
            ("bad type", lambda m: m.update(config_schema=[{"key": "a", "type": "vec3"}]), "SCHEMA"),
            ("bool default int", lambda m: m.update(config_schema=[{"key": "a", "type": "bool", "default": 1}]), "SCHEMA"),
            ("int default bool", lambda m: m.update(config_schema=[{"key": "a", "type": "int", "default": True}]), "SCHEMA"),
            ("float default str", lambda m: m.update(config_schema=[{"key": "a", "type": "float", "default": "1"}]), "SCHEMA"),
            ("string default long", lambda m: m.update(config_schema=[{"key": "a", "type": "string", "default": "123456789", "max_len": 8}]), "SCHEMA"),
            ("choice no choices", lambda m: m.update(config_schema=[{"key": "a", "type": "choice"}]), "SCHEMA"),
            ("choice one", lambda m: m.update(config_schema=[{"key": "a", "type": "choice", "choices": ["x"]}]), "SCHEMA"),
            ("choice dup", lambda m: m.update(config_schema=[{"key": "a", "type": "choice", "choices": ["x", "x"]}]), "SCHEMA"),
            ("choice default bad", lambda m: m.update(config_schema=[{"key": "a", "type": "choice", "choices": ["x", "y"], "default": "z"}]), "SCHEMA"),
            ("min > max", lambda m: m.update(config_schema=[{"key": "a", "type": "int", "min": 5, "max": 2}]), "SCHEMA"),
            ("step zero", lambda m: m.update(config_schema=[{"key": "a", "type": "int", "step": 0}]), "SCHEMA"),
            ("step negative", lambda m: m.update(config_schema=[{"key": "a", "type": "float", "step": -0.5}]), "SCHEMA"),
            ("default off step", lambda m: m.update(config_schema=[{"key": "a", "type": "int", "min": 0, "max": 10, "step": 2, "default": 3}]), "SCHEMA"),
            ("max_len 0", lambda m: m.update(config_schema=[{"key": "a", "type": "string", "max_len": 0}]), "SCHEMA"),
            ("max_len 257", lambda m: m.update(config_schema=[{"key": "a", "type": "string", "max_len": 257}]), "SCHEMA"),
            ("bool with min", lambda m: m.update(config_schema=[{"key": "a", "type": "bool", "min": 0}]), "SCHEMA"),
            ("string with choices", lambda m: m.update(config_schema=[{"key": "a", "type": "string", "choices": ["a", "b"]}]), "SCHEMA"),
            ("choice with max_len", lambda m: m.update(config_schema=[{"key": "a", "type": "choice", "choices": ["a", "b"], "max_len": 4}]), "SCHEMA"),
        ]
        for i, (name, fn, want) in enumerate(cases):
            with self.subTest(name=name):
                d, m = new_pack(self.tmp / f"cfg-{i}")
                fn(m)
                write_manifest(d, m)
                r = self.validate(d)
                self.assertEqual(report_code(r), want, (name, r))

    def test_config_schema_huge_numbers_and_surrogates_refused(self) -> None:
        cases = [
            ("huge min", [{"key": "a", "type": "float", "min": 10 ** 400}]),
            ("huge step", [{"key": "a", "type": "int", "step": 10 ** 400}]),
            ("huge default with step", [{"key": "a", "type": "int", "step": 2, "default": 10 ** 400}]),
            ("surrogate default", [{"key": "a", "type": "string", "default": "\ud800"}]),
            ("surrogate choice", [{"key": "a", "type": "choice", "choices": ["\ud800", "b"]}]),
            ("extreme step range", [{"key": "a", "type": "float", "min": -1e308, "max": 1e308,
                                    "step": 1.0, "default": 1e308}]),
        ]
        for i, (name, cs) in enumerate(cases):
            with self.subTest(name=name):
                d, m = new_pack(self.tmp / f"cfg-bad-{i}")
                m["config_schema"] = cs
                (d / "manifest.json").write_bytes(
                    (json.dumps(m, ensure_ascii=True, indent=2) + "\n").encode("ascii"))
                self.assertEqual(report_code(self.validate(d)), "SCHEMA", name)

    def test_config_json_valid_and_refusals(self) -> None:
        cs = [
            {"key": "enabled", "type": "bool", "default": True},
            {"key": "count", "type": "int", "min": 0, "max": 10, "step": 2, "default": 4},
            {"key": "speed", "type": "float", "min": 0.0, "max": 1.0, "step": 0.25, "default": 0.5},
            {"key": "title", "type": "string", "default": "abc", "max_len": 8},
            {"key": "mode", "type": "choice", "choices": ["low", "high"], "default": "low"},
        ]
        d, m = self.pack()
        m["config_schema"] = cs
        good = {"enabled": False, "count": 6, "speed": 0.75, "title": "ok", "mode": "high"}
        add_file(d, m, "config.json", json.dumps(good).encode())
        write_manifest(d, m)
        self.assertEqual(report_code(self.validate(d)), "OK")

        bad_values = [
            ("unknown key", {"nope": True}, "SCHEMA"),
            ("wrong bool", {"enabled": 1}, "SCHEMA"),
            ("wrong int", {"count": 4.0}, "SCHEMA"),
            ("int out of range", {"count": 12}, "SCHEMA"),
            ("int off step", {"count": 5}, "SCHEMA"),
            ("float off step", {"speed": 0.6}, "SCHEMA"),
            ("string long", {"title": "123456789"}, "SCHEMA"),
            ("choice bad", {"mode": "mid"}, "SCHEMA"),
            ("non-object", [1, 2], "SCHEMA"),
        ]
        for i, (name, cfg, want) in enumerate(bad_values):
            with self.subTest(name=name):
                d2, m2 = new_pack(self.tmp / f"jcfg-{i}")
                m2["config_schema"] = cs
                add_file(d2, m2, "config.json", json.dumps(cfg).encode())
                write_manifest(d2, m2)
                self.assertEqual(report_code(self.validate(d2)), want, name)

        # invalid JSON variants for config.json
        for i, raw in enumerate([
            b"{enabled: false}",
            b'{"enabled": false, "enabled": true}',
            b"\xef\xbb\xbf{}",
            b'{"enabled": NaN}',
            b"{}{}",
        ]):
            with self.subTest(raw=raw):
                d3, m3 = new_pack(self.tmp / f"jraw-{i}")
                m3["config_schema"] = cs
                add_file(d3, m3, "config.json", raw)
                write_manifest(d3, m3)
                self.assertEqual(report_code(self.validate(d3)), "BAD_JSON")

    def test_manifest_json_strictness(self) -> None:
        d, m = self.pack()
        variants = [
            b"\xef\xbb\xbf" + (d / "manifest.json").read_bytes(),
            (d / "manifest.json").read_bytes() + b"trailing",
            b'{"format": "rs-mod/1", "format": "rs-mod/1"}',
            b'{"format": "rs-mod/1",}',
        ]
        for i, raw in enumerate(variants):
            with self.subTest(i=i):
                (d / "manifest.json").write_bytes(raw)
                r = self.validate(d)
                self.assertEqual(report_code(r), "BAD_JSON", r)
        # Valid JSON but not an object -> schema refusal
        (d / "manifest.json").write_bytes(b"[]")
        self.assertEqual(report_code(self.validate(d)), "SCHEMA")
        # too-large manifest
        (d / "manifest.json").write_bytes(b"{" + b" " * 70000 + b"}")
        self.assertEqual(report_code(self.validate(d)), "TOO_LARGE")


class RefusalsFiles(TmpCase):
    def test_hash_size_set(self) -> None:
        # hash mismatch (same length, different bytes)
        d, m = self.pack("h")
        (d / "scripts" / "main.luac").write_bytes(b"X" * len(SCRIPT))
        self.assertEqual(report_code(self.validate(d)), "HASH_MISMATCH")
        # size mismatch (manifest disagrees with actual but hash is of actual)
        d, m = self.pack("s")
        (d / "scripts" / "main.luac").write_bytes(b"changed")
        m["files"][0]["sha256"] = sha(b"changed")
        write_manifest(d, m)
        self.assertEqual(report_code(self.validate(d)), "SIZE_MISMATCH")
        # extra file
        d, m = self.pack("e")
        (d / "extra.txt").write_bytes(b"x")
        self.assertEqual(report_code(self.validate(d)), "FILE_SET")
        # missing listed file
        d, m = self.pack("m")
        (d / "scripts" / "main.luac").unlink()
        self.assertEqual(report_code(self.validate(d)), "FILE_SET")
        # missing manifest
        d, m = self.pack("nm")
        (d / "manifest.json").unlink()
        self.assertEqual(report_code(self.validate(d)), "FILE_SET")

    def test_scripts_limits(self) -> None:
        # 0 scripts / 9 scripts
        d, m = self.pack("zero")
        m["files"] = []
        (d / "scripts" / "main.luac").unlink()
        write_manifest(d, m)
        self.assertEqual(report_code(self.validate(d)), "SCHEMA")
        d, m = self.pack("nine")
        for i in range(8):
            add_file(d, m, f"scripts/s{i}.luac", b"x" * 10)
        write_manifest(d, m)
        self.assertEqual(report_code(self.validate(d)), "SCHEMA")
        # single script over cap
        d, m = self.pack("big")
        (d / "scripts" / "main.luac").write_bytes(b"a" * 262145)
        self.assertEqual(report_code(self.validate(d)), "TOO_LARGE")
        # total pack over 1 MiB (5 x 220 KiB scripts)
        d, m = self.pack("total")
        m["files"] = []
        for i in range(5):
            add_file(d, m, f"scripts/s{i}.luac", b"b" * 220000)
        write_manifest(d, m)
        self.assertEqual(report_code(self.validate(d)), "TOO_LARGE")

    def test_class_caps(self) -> None:
        cases = [
            ("config.json", 32769, lambda d, m: add_file(d, m, "config.json", b"{" + b" " * 32767 + b"}")),
            ("icon.png", 65537, lambda d, m: add_file(d, m, "icon.png", b"\x89PNG" + b"0" * 65533)),
            ("README.md", 65537, lambda d, m: add_file(d, m, "README.md", b"r" * 65537)),
        ]
        for i, (name, _n, fn) in enumerate(cases):
            with self.subTest(name=name):
                d, m = self.pack(f"cap-{i}")
                fn(d, m)
                write_manifest(d, m)
                self.assertEqual(report_code(self.validate(d)), "TOO_LARGE")

    def test_icon_docs_fields_ok(self) -> None:
        d, m = self.pack("icondoc")
        add_file(d, m, "icon.png", b"\x89PNG\r\n\x1a\n" + b"0" * 16)
        add_file(d, m, "README.md", b"docs\n")
        m["icon"] = "icon.png"
        m["docs"] = "README.md"
        write_manifest(d, m)
        r = self.validate(d)
        self.assertEqual(report_code(r), "OK", r)
        self.assertEqual(r["file_count"], 3)

    def test_unsafe_directory_entries(self) -> None:
        d, m = self.pack("sym")
        link = d / "link.txt"
        os.symlink("/tmp", link)
        self.assertEqual(report_code(self.validate(d)), "UNSAFE_PATH")
        link.unlink()
        # symlinked directory
        os.symlink("/tmp", d / "linkdir")
        self.assertEqual(report_code(self.validate(d)), "UNSAFE_PATH")
        os.unlink(d / "linkdir")
        # invalid filename chars
        bad = d / "bad name.txt"
        bad.write_bytes(b"x")
        self.assertEqual(report_code(self.validate(d)), "UNSAFE_PATH")

    def test_zip_traps(self) -> None:
        d, m = self.pack("zp")
        good_manifest = (d / "manifest.json").read_bytes()
        valid_entries = [("manifest.json", good_manifest), ("scripts/main.luac", SCRIPT)]
        cases = [
            ("traversal", [("manifest.json", good_manifest), ("../evil.txt", b"x")], "UNSAFE_PATH"),
            ("absolute", [("manifest.json", good_manifest), ("/evil.txt", b"x")], "UNSAFE_PATH"),
            ("backslash", [("manifest.json", good_manifest), ("a\\b.txt", b"x")], "UNSAFE_PATH"),
            ("dot segment", [("manifest.json", good_manifest), ("./scripts/main.luac", SCRIPT)], "UNSAFE_PATH"),
        ]
        for i, (name, entries, want) in enumerate(cases):
            with self.subTest(name=name):
                p = self.tmp / f"trap-{i}.rsmod"
                p.write_bytes(zip_entries(entries))
                self.assertEqual(report_code(self.validate(p)), want, name)

        # duplicate ZIP entries
        p = self.tmp / "dup.rsmod"
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("manifest.json", good_manifest)
            zf.writestr("scripts/main.luac", SCRIPT)
            zf.writestr("scripts/main.luac", SCRIPT)
        p.write_bytes(buf.getvalue())
        self.assertEqual(report_code(self.validate(p)), "DUPLICATE_PATH")

        # explicit directory entry
        p = self.tmp / "dirent.rsmod"
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("scripts/", b"")
            zf.writestr("manifest.json", good_manifest)
            zf.writestr("scripts/main.luac", SCRIPT)
        p.write_bytes(buf.getvalue())
        self.assertEqual(report_code(self.validate(p)), "UNSAFE_PATH")

        # symlink ZIP entry
        p = self.tmp / "symzip.rsmod"
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("manifest.json", good_manifest)
            zi = zipfile.ZipInfo("scripts/main.luac")
            zi.create_system = 3
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(zi, SCRIPT)
        p.write_bytes(buf.getvalue())
        self.assertEqual(report_code(self.validate(p)), "UNSAFE_PATH")

        # FIFO ZIP entry (non-regular file type) is refused like a symlink
        p = self.tmp / "fifozip.rsmod"
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("manifest.json", good_manifest)
            zi = zipfile.ZipInfo("scripts/main.luac")
            zi.create_system = 3
            zi.external_attr = (stat.S_IFIFO | 0o644) << 16
            zf.writestr(zi, SCRIPT)
        p.write_bytes(buf.getvalue())
        self.assertEqual(report_code(self.validate(p)), "UNSAFE_PATH")

        # strong-encryption flag is refused as ENCRYPTED_ENTRY
        p = self.tmp / "enczip.rsmod"
        raw = bytearray(zip_entries(valid_entries))
        for sig, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            start = 0
            while True:
                idx = raw.find(sig, start)
                if idx < 0:
                    break
                flag = int.from_bytes(raw[idx + offset:idx + offset + 2], "little") | 0x40
                raw[idx + offset:idx + offset + 2] = flag.to_bytes(2, "little")
                start = idx + 4
        p.write_bytes(bytes(raw))
        self.assertEqual(report_code(self.validate(p)), "ENCRYPTED_ENTRY")

        # bad zip bytes
        bad = self.tmp / "bad.rsmod"
        bad.write_bytes(b"not a zip at all")
        self.assertEqual(report_code(self.validate(bad)), "BAD_ZIP")

        # zip bomb: large declared entry, tiny compressed
        p = self.tmp / "bomb.rsmod"
        p.write_bytes(zip_entries([("manifest.json", good_manifest), ("scripts/big.luac", b"\x00" * 1200000)]))
        self.assertLess(p.stat().st_size, 200000)
        self.assertEqual(report_code(self.validate(p)), "TOO_LARGE")

        # encrypted flag: set bit 0 in local and central headers
        p = self.tmp / "enc.rsmod"
        p.write_bytes(zip_entries(valid_entries))
        raw = bytearray(p.read_bytes())
        idx = raw.find(b"PK\x03\x04")
        while idx != -1:
            raw[idx + 6] |= 1
            idx = raw.find(b"PK\x03\x04", idx + 4)
        idx = raw.find(b"PK\x01\x02")
        while idx != -1:
            raw[idx + 8] |= 1
            idx = raw.find(b"PK\x01\x02", idx + 4)
        p.write_bytes(bytes(raw))
        self.assertEqual(report_code(self.validate(p)), "ENCRYPTED_ENTRY")

    def test_signature_structure_refusals(self) -> None:
        # manifest.sig exists but manifest has no signature field
        d, m = self.pack("sig-extra")
        (d / "manifest.sig").write_bytes(b"\x00" * 64)
        self.assertEqual(report_code(self.validate(d)), "SIGNATURE_BAD")
        # signature field but no manifest.sig
        d, m = self.pack("sig-missing")
        m["signature"] = {"alg": "ed25519", "file": "manifest.sig"}
        write_manifest(d, m)
        self.assertEqual(report_code(self.validate(d, allow_unsigned=False)), "SIGNATURE_BAD")
        # wrong length
        d, m = self.pack("sig-short")
        sign_dir(d)
        (d / "manifest.sig").write_bytes(b"\x00" * 63)
        self.assertEqual(report_code(self.validate(d, allow_unsigned=False)), "SIGNATURE_BAD")
        # wrong signature bytes
        d, m = self.pack("sig-bad")
        sign_dir(d)
        sig = bytearray((d / "manifest.sig").read_bytes())
        sig[0] ^= 0xFF
        (d / "manifest.sig").write_bytes(bytes(sig))
        self.assertEqual(report_code(self.validate(d, allow_unsigned=False, pubkey_hex=TEST_PUB_HEX)), "SIGNATURE_BAD")
        # signature present but --allow-unsigned does not skip verification when pubkey given
        self.assertEqual(report_code(self.validate(d, allow_unsigned=True, pubkey_hex=TEST_PUB_HEX)), "SIGNATURE_BAD")

    def test_fuzz_manifest_no_crash(self) -> None:
        import random

        d, m = self.pack("fuzz")
        good = (d / "manifest.json").read_bytes()
        rng = random.Random(1234)
        for i in range(60):
            raw = bytearray(good)
            op = i % 3
            if op == 0:
                raw = raw[: rng.randrange(0, len(raw))]
            elif op == 1:
                pos = rng.randrange(len(raw))
                raw[pos] = rng.randrange(256)
            else:
                raw.extend(b" " * rng.randrange(1, 5) + bytes([rng.randrange(32, 127)]))
            (d / "manifest.json").write_bytes(bytes(raw))
            r = self.validate(d)
            self.assertIn("ok", r)
            self.assertIsInstance(r["ok"], bool)
            self.assertIsInstance(r["errors"], list)


class PackAndSign(TmpCase):
    def test_sign_and_verify_roundtrip(self) -> None:
        d, _ = self.pack("signme")
        seed_path = _write_seed(TEST_SEED, self.tmp)
        self.assertEqual(os.stat(seed_path).st_mode & 0o777, 0o600)
        r = lib.sign_rsmod_dir(d, seed_path)
        self.assertEqual(report_code(r), "OK")
        self.assertTrue(r["signed"] and r["signature_verified"])
        self.assertEqual(len((d / "manifest.sig").read_bytes()), 64)
        m = json.loads((d / "manifest.json").read_text())
        self.assertEqual(m["signature"], {"alg": "ed25519", "file": "manifest.sig"})
        # sign again is idempotent (same manifest bytes + same sig)
        sig1 = (d / "manifest.sig").read_bytes()
        man1 = (d / "manifest.json").read_bytes()
        lib.sign_rsmod_dir(d, seed_path)
        self.assertEqual((d / "manifest.sig").read_bytes(), sig1)
        self.assertEqual((d / "manifest.json").read_bytes(), man1)

    def test_sign_refusals_leave_dir_untouched(self) -> None:
        d, m = self.pack("badseed")
        bad_seed = self.tmp / "short.seed"
        bad_seed.write_bytes(b"short")
        man_before = (d / "manifest.json").read_bytes()
        with self.assertRaises(lib.Refusal) as cm:
            lib.sign_rsmod_dir(d, bad_seed)
        self.assertEqual(cm.exception.code, "BAD_KEY")
        self.assertEqual((d / "manifest.json").read_bytes(), man_before)
        self.assertFalse((d / "manifest.sig").exists())
        # invalid manifest is not modified
        d2, m2 = self.pack("badman")
        m2["format"] = "rs-mod/9"
        write_manifest(d2, m2)
        man_before = (d2 / "manifest.json").read_bytes()
        with self.assertRaises(lib.Refusal):
            lib.sign_rsmod_dir(d2, _write_seed(TEST_SEED, self.tmp))
        self.assertEqual((d2 / "manifest.json").read_bytes(), man_before)
        self.assertFalse((d2 / "manifest.sig").exists())

    def test_keygen_interrupt_cleans_partial_files(self) -> None:
        from unittest import mock
        seed = self.tmp / "kint" / "test.seed"
        pub = self.tmp / "kint" / "test.pub"
        with mock.patch("os.fsync", side_effect=[None, KeyboardInterrupt]):
            with self.assertRaises(KeyboardInterrupt):
                lib.keygen(seed, pub)
        self.assertFalse(seed.exists())
        self.assertFalse(pub.exists())

    def test_sign_interrupt_rolls_back(self) -> None:
        from unittest import mock
        d, _ = self.pack("signint")
        seed_path = _write_seed(TEST_SEED, self.tmp)
        before = (d / "manifest.json").read_bytes()
        real_atomic = lib._atomic_write
        calls = {"n": 0}

        def interrupt_second(path, data, mode=None):
            calls["n"] += 1
            if calls["n"] == 2:
                raise KeyboardInterrupt
            real_atomic(path, data, mode)

        with mock.patch.object(lib, "_atomic_write", side_effect=interrupt_second):
            with self.assertRaises(KeyboardInterrupt):
                lib.sign_rsmod_dir(d, seed_path)
        self.assertEqual((d / "manifest.json").read_bytes(), before)
        self.assertFalse((d / "manifest.sig").exists())

    def test_keygen(self) -> None:
        seed = self.tmp / "keys" / "test.seed"
        pub = self.tmp / "keys" / "test.pub"
        out = lib.keygen(seed, pub)
        self.assertTrue(out["ok"])
        self.assertEqual(out["pubkey"], ed25519.publickey(seed.read_bytes()).hex())
        self.assertEqual(len(seed.read_bytes()), 32)
        self.assertEqual(len(pub.read_bytes()), 32)
        self.assertEqual(stat.S_IMODE(seed.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(pub.stat().st_mode), 0o600)
        with self.assertRaises(lib.Refusal):
            lib.keygen(seed, pub)  # no overwrite
        with self.assertRaises(lib.UsageError):
            lib.keygen(seed, seed)


class CliTests(TmpCase):
    def run_cli(self, name: str, *args: object) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(TOOLS / name), *[str(a) for a in args]],
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_validate_cli(self) -> None:
        d, _ = self.pack("cli")
        p = self.run_cli("rs-modvalidate", d)
        self.assertEqual(p.returncode, 3)
        rep = json.loads(p.stdout)
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["errors"][0]["code"], "SIGNATURE_MISSING")
        p = self.run_cli("rs-modvalidate", d, "--allow-unsigned")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertTrue(json.loads(p.stdout)["ok"])
        # bad pubkey syntax -> exit 2
        p = self.run_cli("rs-modvalidate", d, "--allow-unsigned", "--pubkey", "nope")
        self.assertEqual(p.returncode, 2)
        self.assertEqual(json.loads(p.stdout)["errors"][0]["code"], "USAGE")
        # missing args -> JSON USAGE and exit 2 for all three CLIs
        for tool in ("rs-modvalidate", "rs-modpack", "rs-modsign"):
            p = self.run_cli(tool)
            self.assertEqual(p.returncode, 2, tool)
            self.assertEqual(json.loads(p.stdout)["errors"][0]["code"], "USAGE", tool)

    def test_pack_sign_verify_cli(self) -> None:
        d, _ = self.pack("cli-pack")
        out = self.tmp / "out.rsmod"
        p = self.run_cli("rs-modpack", d, "--out", out, "--allow-unsigned")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertTrue(out.exists())
        self.assertEqual(json.loads(p.stdout)["ok"], True)
        # pack refuses unsigned without dev flag
        out2 = self.tmp / "out2.rsmod"
        p = self.run_cli("rs-modpack", d, "--out", out2)
        self.assertEqual(p.returncode, 3)
        self.assertFalse(out2.exists())
        # keygen + sign + verify
        seed = self.tmp / "k.seed"
        pub = self.tmp / "k.pub"
        p = self.run_cli("rs-modsign", "keygen", "--seed-out", seed, "--pub-out", pub)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        pub_hex = json.loads(p.stdout)["pubkey"]
        p = self.run_cli("rs-modsign", "sign", d, "--seed", seed)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        p = self.run_cli("rs-modsign", "verify", d, "--pubkey", pub_hex)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        rep = json.loads(p.stdout)
        self.assertTrue(rep["ok"] and rep["signature_verified"])
        # verify with wrong pubkey -> exit 3
        other = "11" * 32
        p = self.run_cli("rs-modsign", "verify", d, "--pubkey", other)
        self.assertEqual(p.returncode, 3)
        self.assertEqual(json.loads(p.stdout)["errors"][0]["code"], "SIGNATURE_BAD")
        # signed zip via pack with pubkey
        p = self.run_cli("rs-modpack", d, "--out", out, "--pubkey", pub_hex)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        ver = lib.validate_rsmod(out, allow_unsigned=False, pubkey_hex=pub_hex)
        self.assertEqual(report_code(ver), "OK")


if __name__ == "__main__":
    unittest.main()
