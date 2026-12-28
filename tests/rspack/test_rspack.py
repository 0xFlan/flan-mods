"""Tests for RetailStack .rspack validation, packing, signing and CLI (host-only)."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "rspack"))

import ed25519_verify  # noqa: E402
import rspacklib  # noqa: E402

CLI = ROOT / "tools" / "rspack" / "rs-rspack"
PREFIX = b"RSPACK1-SIG-V1\x00"
SEED = bytes(range(32))
SEED2 = bytes(range(32, 64))
OVERLAY = b"OVERLAY!"
STOCK_OLD = b"STOCKOLD"
ARCHIVE_OLD = b"stock-archive"
DONOR = b"RPF9-DONOR-BYTES-0123456789"
_UNSET = object()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def base_override(name="override.one", mode="l1_stream", data_file="overlay.bin", **over):
    base = {
        "id": name,
        "archive": "common.rpf",
        "archive_sha256": sha(ARCHIVE_OLD),
        "entry": "data/example.dat",
        "mode": mode,
        "data_file": data_file,
        "data_offset": 0,
        "data_length": 8,
        "old_sha256": sha(STOCK_OLD),
        "new_sha256": sha(OVERLAY),
        "row_ceiling": 16,
        "lead_zero_bytes": 16,
        "alignment_preserved": True,
    }
    base.update(over)
    return base


def verify_override(override, offset=0):
    return {
        "id": override["id"],
        "offset": offset,
        "length": override["data_length"],
        "old_sha256": override["old_sha256"],
        "new_sha256": override["new_sha256"],
        "row_ceiling": override["row_ceiling"],
        "lead_zero_bytes": override["lead_zero_bytes"],
        "alignment_preserved": override["alignment_preserved"],
    }


def build_pack(
    root,
    *,
    mode="overlay",
    sign_seed=None,
    manifest_sig=_UNSET,
    overlay_data=OVERLAY,
    donor_data=DONOR,
    include_overlay=True,
    include_donor=True,
    extra_files=None,
    unlisted_files=None,
    roles=None,
    override_list=None,
    verify_mutator=None,
    manifest_mutator=None,
    raw_manifest=None,
):
    """Create an unpacked test pack. Returns its root Path."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    data_files: dict[str, bytes] = {}
    if include_overlay:
        data_files["overlay.bin"] = overlay_data
    if mode == "patch" and include_donor:
        data_files["pack.rpf"] = donor_data
    if extra_files:
        data_files.update(extra_files)
    for name, data in sorted(data_files.items()):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    if override_list is None:
        omode = "same_size" if mode == "patch" else "l1_stream"
        override_list = [base_override(mode=omode, new_sha256=sha(overlay_data[:8]))]
    overrides = copy.deepcopy(override_list)
    for override in overrides:
        if override["data_file"] == "overlay.bin":
            chunk = overlay_data[override["data_offset"]:override["data_offset"] + override["data_length"]]
            override["new_sha256"] = sha(chunk)

    verify_files = [
        {"path": name, "sha256": sha(data), "size": len(data)}
        for name, data in sorted(data_files.items())
    ]
    verify = {
        "format": "rs-asset-verify/1",
        "files": verify_files,
        "overrides": [verify_override(o) for o in overrides],
        "all_checks": True,
    }
    if verify_mutator is not None:
        verify_mutator(verify)
    raw_verify = (json.dumps(verify, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (root / "verify.json").write_bytes(raw_verify)

    role_map = {"verify.json": "verify", "pack.rpf": "donor_rpf", "overlay.bin": "overlay"}
    if roles:
        role_map.update(roles)
    manifest_files = [{"path": "verify.json", "sha256": sha(raw_verify), "size": len(raw_verify), "role": "verify"}]
    for name, data in sorted(data_files.items()):
        manifest_files.append({
            "path": name,
            "sha256": sha(data),
            "size": len(data),
            "role": role_map.get(name, "extra"),
        })
    manifest_files.sort(key=lambda item: item["path"])
    manifest = {
        "format": "rs-asset-pack/1",
        "id": "test.pack",
        "name": "Test Pack",
        "version": "1.0.0",
        "author": "RetailStack Tests",
        "mode": mode,
        "game_build": "01.003.001",
        "files": manifest_files,
        "verify_file": "verify.json",
        "verify_sha256": sha(raw_verify),
        "overrides": overrides,
    }
    if sign_seed is not None:
        manifest["signature"] = {"alg": "ed25519", "file": "manifest.sig"}
    if manifest_mutator is not None:
        manifest_mutator(manifest)
    if raw_manifest is not None:
        raw = raw_manifest if isinstance(raw_manifest, bytes) else raw_manifest.encode("utf-8")
    else:
        raw = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (root / "manifest.json").write_bytes(raw)
    if sign_seed is not None:
        _, sig = ed25519_verify.sign(sign_seed, PREFIX + raw)
        if manifest_sig is _UNSET:
            (root / "manifest.sig").write_bytes(sig)
        elif manifest_sig is not None:
            (root / "manifest.sig").write_bytes(manifest_sig)
    elif manifest_sig is not _UNSET and manifest_sig is not None:
        (root / "manifest.sig").write_bytes(manifest_sig)
    if unlisted_files:
        for name, data in unlisted_files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
    return root


def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def edit_pack(root, mutate):
    """Mutate manifest and verify together, then resync verify.json's hashes."""
    root = Path(root)
    manifest = load_json(root / "manifest.json")
    verify = load_json(root / "verify.json")
    mutate(manifest, verify)
    raw_verify = (json.dumps(verify, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (root / "verify.json").write_bytes(raw_verify)
    for entry in manifest["files"]:
        if entry["path"] == "verify.json":
            entry["sha256"] = sha(raw_verify)
            entry["size"] = len(raw_verify)
    manifest["verify_sha256"] = sha(raw_verify)
    raw_manifest = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (root / "manifest.json").write_bytes(raw_manifest)


def zip_from_dir(root, out, *, mutate=None, compress=zipfile.ZIP_DEFLATED, external_attr=None):
    root = Path(root)
    entries = [
        (p.relative_to(root).as_posix(), p.read_bytes())
        for p in sorted(root.rglob("*")) if p.is_file()
    ]
    if mutate is not None:
        entries = mutate(entries)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(out, "w") as zf:
            for name, data in entries:
                info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                info.compress_type = compress
                info.external_attr = external_attr if external_attr is not None else ((0o100644 & 0xFFFF) << 16)
                zf.writestr(info, data, compress_type=compress, compresslevel=9 if compress == zipfile.ZIP_DEFLATED else None)
    return Path(out)


def set_central_flag(path, entry_name, bit):
    """Set a general-purpose flag bit in the central directory entry."""
    blob = bytearray(Path(path).read_bytes())
    target = entry_name.encode("ascii")
    pos = 0
    found = False
    while True:
        pos = blob.find(b"PK\x01\x02", pos)
        if pos < 0:
            break
        name_len, extra_len, comment_len = struct.unpack_from("<HHH", blob, pos + 28)
        name = bytes(blob[pos + 46:pos + 46 + name_len])
        if name == target:
            flags = struct.unpack_from("<H", blob, pos + 8)[0]
            struct.pack_into("<H", blob, pos + 8, flags | bit)
            found = True
        pos += 46 + name_len + extra_len + comment_len
    if not found:
        raise AssertionError(f"central entry not found: {entry_name}")
    Path(path).write_bytes(blob)


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="rs-rspack-test-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def make(self, name="pack", **kwargs):
        return build_pack(self.tmp / name, **kwargs)

    def assertRefusal(self, code, fn, *args, **kwargs):
        with self.assertRaises(rspacklib.Refusal) as ctx:
            fn(*args, **kwargs)
        self.assertEqual(ctx.exception.code, code, str(ctx.exception))
        return ctx.exception


class Ed25519Tests(unittest.TestCase):
    def test_rfc8032_vector_1(self):
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        expected_pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        expected_sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        self.assertEqual(ed25519_verify.public_key(seed), expected_pub)
        pub, sig = ed25519_verify.sign(seed, b"")
        self.assertEqual(pub, expected_pub)
        self.assertEqual(sig, expected_sig)
        self.assertTrue(ed25519_verify.verify(expected_pub, b"", expected_sig))

    def test_verify_rejects_bad_inputs(self):
        pub, sig = ed25519_verify.sign(SEED, b"message")
        self.assertTrue(ed25519_verify.verify(pub, b"message", sig))
        self.assertFalse(ed25519_verify.verify(pub, b"other", sig))
        self.assertFalse(ed25519_verify.verify(pub, b"message", bytes([sig[0] ^ 1]) + sig[1:]))
        self.assertFalse(ed25519_verify.verify(pub, b"message", sig[:-1]))
        self.assertFalse(ed25519_verify.verify(pub, b"message", sig + b"\x00"))
        self.assertFalse(ed25519_verify.verify(pub[:-1], b"message", sig))
        self.assertFalse(ed25519_verify.verify(b"", b"message", sig))
        self.assertFalse(ed25519_verify.verify(pub, b"message", b""))
        self.assertFalse(ed25519_verify.verify("not bytes", b"message", sig))
        # s >= L is rejected (L = 2**252 + 27742317777372353535851937790883648493).
        l_value = 2**252 + 27742317777372353535851937790883648493
        bad_s = sig[:32] + (int.from_bytes(sig[32:], "little") + l_value).to_bytes(32, "little")
        self.assertFalse(ed25519_verify.verify(pub, b"message", bad_s))


class ValidPackTests(Base):
    def test_unsigned_overlay_dir_and_zip(self):
        root = self.make()
        self.assertRefusal("SIGNATURE_MISSING", rspacklib.load_pack, root)
        pack = rspacklib.load_pack(root, allow_unsigned=True)
        report = rspacklib.make_report(pack)
        self.assertTrue(report["ok"])
        self.assertEqual(report["format"], "rs-asset-pack/1")
        self.assertEqual(report["id"], "test.pack")
        self.assertEqual(report["mode"], "overlay")
        self.assertEqual(report["files_count"], 2)
        self.assertEqual(report["overrides_count"], 1)
        self.assertFalse(report["signed"])
        self.assertIsNone(report["signature_verified"])
        self.assertFalse(report["research_mode"])
        expected_bytes = (len((root / "manifest.json").read_bytes())
                          + len((root / "verify.json").read_bytes())
                          + len(OVERLAY))
        self.assertEqual(report["bytes"], expected_bytes)

        zpath = zip_from_dir(root, self.tmp / "pack.rspack")
        zpack = rspacklib.load_pack(zpath, allow_unsigned=True)
        self.assertEqual(rspacklib.make_report(zpack)["bytes"], expected_bytes)

    def test_signed_overlay_dir_and_zip(self):
        root = self.make(sign_seed=SEED)
        pub = ed25519_verify.public_key(SEED)
        pack = rspacklib.load_pack(root)
        self.assertTrue(pack.signed)
        self.assertFalse(pack.signature_verified)
        pack = rspacklib.load_pack(root, pubkey=pub)
        self.assertTrue(pack.signature_verified)
        report = rspacklib.make_report(pack)
        self.assertTrue(report["signed"])
        self.assertTrue(report["signature_verified"])

        zpath = zip_from_dir(root, self.tmp / "signed.rspack")
        zpack = rspacklib.load_pack(zpath, pubkey=pub)
        self.assertTrue(zpack.signature_verified)

    def test_patch_mode_valid_unsigned(self):
        root = self.make(mode="patch")
        pack = rspacklib.load_pack(root, allow_unsigned=True)
        self.assertEqual(pack.mode, "patch")
        self.assertIn("pack.rpf", pack.files)
        self.assertEqual(pack.meta["pack.rpf"]["role"], "donor_rpf")
        self.assertEqual(pack.meta["verify.json"]["role"], "verify")
        # Verify files cover every payload file except verify.json itself.
        self.assertEqual(
            {f["path"] for f in pack.verify["files"]},
            {"overlay.bin", "pack.rpf"},
        )

    def test_patch_override_can_reference_donor(self):
        override = base_override(mode="same_size", data_file="pack.rpf", data_length=8,
                                 new_sha256=sha(DONOR[:8]), row_ceiling=8)
        root = self.make(mode="patch", override_list=[override])
        pack = rspacklib.load_pack(root, allow_unsigned=True)
        self.assertEqual(pack.manifest["overrides"][0]["data_file"], "pack.rpf")

    def test_patch_pack_with_only_donor_and_verify(self):
        override = base_override(mode="same_size", data_file="pack.rpf", data_length=8,
                                 new_sha256=sha(DONOR[:8]), row_ceiling=8)
        root = self.make(mode="patch", include_overlay=False, override_list=[override])
        pack = rspacklib.load_pack(root, allow_unsigned=True)
        self.assertEqual(set(pack.meta), {"pack.rpf", "verify.json"})
        self.assertEqual(set(pack.files), {"pack.rpf", "verify.json"})

    def test_extra_role_file_is_covered_by_verify(self):
        root = self.make(extra_files={"notes.txt": b"hello"}, roles={"notes.txt": "extra"})
        pack = rspacklib.load_pack(root, allow_unsigned=True)
        self.assertEqual(pack.meta["notes.txt"]["role"], "extra")
        self.assertIn("notes.txt", {f["path"] for f in pack.verify["files"]})
        self.assertEqual(pack.files["notes.txt"], b"hello")

    def test_research_modes_refused_by_default_allowed_with_flag(self):
        for mode in ("rebuild", "new"):
            with self.subTest(mode=mode):
                root = self.make(mode=mode)
                self.assertRefusal("MODE_REFUSED", rspacklib.load_pack, root, allow_unsigned=True)
                pack = rspacklib.load_pack(root, allow_unsigned=True, sig_bypass_active=True)
                report = rspacklib.make_report(pack)
                self.assertEqual(report["mode"], mode)
                self.assertTrue(report["research_mode"])
        signed_root = self.make("signed_rebuild", mode="rebuild", sign_seed=SEED)
        pub = ed25519_verify.public_key(SEED)
        self.assertRefusal("MODE_REFUSED", rspacklib.load_pack, signed_root, pubkey=pub)
        self.assertRefusal("SIGNATURE_BAD", rspacklib.load_pack, signed_root,
                           pubkey=ed25519_verify.public_key(SEED2), sig_bypass_active=True)
        pack = rspacklib.load_pack(signed_root, pubkey=pub, sig_bypass_active=True)
        self.assertTrue(pack.signature_verified)

    def test_zip_with_permission_only_external_attr_validates(self):
        root = self.make()
        zpath = zip_from_dir(root, self.tmp / "perm.rspack", external_attr=(0o644 << 16))
        pack = rspacklib.load_pack(zpath, allow_unsigned=True)
        self.assertEqual(pack.mode, "overlay")


class SignatureTests(Base):
    def test_unsigned_policy(self):
        root = self.make()
        self.assertRefusal("SIGNATURE_MISSING", rspacklib.load_pack, root)
        self.assertTrue(rspacklib.load_pack(root, allow_unsigned=True).manifest)

    def test_signed_missing_sig_and_wrong_size(self):
        root = self.make("missing_sig", manifest_mutator=lambda m: m.__setitem__(
            "signature", {"alg": "ed25519", "file": "manifest.sig"}))
        self.assertRefusal("SIGNATURE_MISSING", rspacklib.load_pack, root)
        root63 = self.make("sig63", sign_seed=SEED, manifest_sig=b"\x00" * 63)
        self.assertRefusal("SIGNATURE_BAD", rspacklib.load_pack, root63)
        root65 = self.make("sig65", sign_seed=SEED, manifest_sig=b"\x00" * 65)
        self.assertRefusal("SIGNATURE_BAD", rspacklib.load_pack, root65)

    def test_stray_sig_without_signature_field(self):
        root = self.make(manifest_sig=b"\x00" * 64)
        self.assertRefusal("SIGNATURE_BAD", rspacklib.load_pack, root, allow_unsigned=True)

    def test_wrong_key_and_tamper(self):
        root = self.make(sign_seed=SEED)
        pub = ed25519_verify.public_key(SEED)
        self.assertRefusal("SIGNATURE_BAD", rspacklib.load_pack, root,
                           pubkey=ed25519_verify.public_key(SEED2))

        tampered = self.make("tampered", sign_seed=SEED)
        (tampered / "manifest.json").write_bytes((tampered / "manifest.json").read_bytes() + b" ")
        self.assertRefusal("SIGNATURE_BAD", rspacklib.load_pack, tampered, pubkey=pub)

        tampered_sig = self.make("tampered_sig", sign_seed=SEED)
        sig_path = tampered_sig / "manifest.sig"
        raw_sig = bytearray(sig_path.read_bytes())
        raw_sig[5] ^= 0x01
        sig_path.write_bytes(bytes(raw_sig))
        self.assertRefusal("SIGNATURE_BAD", rspacklib.load_pack, tampered_sig, pubkey=pub)

    def test_signature_over_raw_manifest_bytes(self):
        root = self.make(sign_seed=SEED)
        raw = (root / "manifest.json").read_bytes()
        sig = (root / "manifest.sig").read_bytes()
        pub = ed25519_verify.public_key(SEED)
        self.assertTrue(ed25519_verify.verify(pub, PREFIX + raw, sig))
        self.assertFalse(ed25519_verify.verify(pub, raw, sig))


class VerifyCrossCheckTests(Base):
    def test_verify_files_mismatches(self):
        mutators = {
            "omit": lambda v: v["files"].pop(0),
            "self": lambda v: v["files"].append({"path": "verify.json", "sha256": "0" * 64, "size": 1}),
            "manifest": lambda v: v["files"].append({"path": "manifest.json", "sha256": "0" * 64, "size": 1}),
            "wrong_hash": lambda v: v["files"][0].__setitem__("sha256", "0" * 64),
            "wrong_size": lambda v: v["files"][0].__setitem__("size", 999),
            "duplicate": lambda v: v["files"].append(copy.deepcopy(v["files"][0])),
        }
        for name, mutator in mutators.items():
            with self.subTest(case=name):
                root = self.make(name, verify_mutator=mutator)
                self.assertRefusal("VERIFY_MISMATCH", rspacklib.load_pack, root, allow_unsigned=True)

    def test_verify_sha_and_manifest_verify_entry(self):
        root = self.make("bad_verify_sha", manifest_mutator=lambda m: m.__setitem__("verify_sha256", "0" * 64))
        self.assertRefusal("VERIFY_MISMATCH", rspacklib.load_pack, root, allow_unsigned=True)

        root2 = self.make("bad_entry_hash", manifest_mutator=lambda m: [
            f.__setitem__("sha256", "0" * 64) for f in m["files"] if f["path"] == "verify.json"])
        self.assertRefusal("HASH_MISMATCH", rspacklib.load_pack, root2, allow_unsigned=True)

        root3 = self.make("bad_entry_size", manifest_mutator=lambda m: [
            f.__setitem__("size", f["size"] + 1) for f in m["files"] if f["path"] == "verify.json"])
        self.assertRefusal("SIZE_MISMATCH", rspacklib.load_pack, root3, allow_unsigned=True)

    def test_tampered_verify_file_on_disk(self):
        root = self.make()
        raw = bytearray((root / "verify.json").read_bytes())
        index = raw.find(b"rs-asset-verify/1")
        self.assertGreaterEqual(index, 0)
        raw[index] = ord("X")
        (root / "verify.json").write_bytes(bytes(raw))
        self.assertRefusal("HASH_MISMATCH", rspacklib.load_pack, root, allow_unsigned=True)

    def test_verify_schema_and_unknown_fields(self):
        cases = {
            "format": (lambda v: v.__setitem__("format", "rs-asset-verify/2"), "SCHEMA"),
            "all_checks": (lambda v: v.__setitem__("all_checks", False), "SCHEMA"),
            "all_checks_int": (lambda v: v.__setitem__("all_checks", 1), "SCHEMA"),
            "unknown": (lambda v: v.__setitem__("extra", True), "UNKNOWN_FIELD"),
            "offset_negative": (lambda v: v["overrides"][0].__setitem__("offset", -1), "SCHEMA"),
            "offset_bool": (lambda v: v["overrides"][0].__setitem__("offset", True), "SCHEMA"),
            "length_zero": (lambda v: v["overrides"][0].__setitem__("length", 0), "SCHEMA"),
            "bad_lead": (lambda v: v["overrides"][0].__setitem__("lead_zero_bytes", 8), "SCHEMA"),
            "lead_float": (lambda v: v["overrides"][0].__setitem__("lead_zero_bytes", 16.0), "SCHEMA"),
            "bad_alignment": (lambda v: v["overrides"][0].__setitem__("alignment_preserved", 1), "SCHEMA"),
        }
        for name, (mutator, code) in cases.items():
            with self.subTest(case=name):
                root = self.make(name, verify_mutator=mutator)
                self.assertRefusal(code, rspacklib.load_pack, root, allow_unsigned=True)

    def test_manifest_lead_zero_must_be_integer(self):
        root = self.make("manifest_lead_float", manifest_mutator=lambda m: m["overrides"][0].__setitem__("lead_zero_bytes", 16.0))
        self.assertRefusal("SCHEMA", rspacklib.load_pack, root, allow_unsigned=True)

    def test_verify_files_excludes_manifest_sig_on_signed_pack(self):
        root = self.make("verify_sig_excl", sign_seed=SEED)
        edit_pack(root, lambda m, v: v["files"].append(
            {"path": "manifest.sig", "sha256": "0" * 64, "size": 64}))
        self.assertRefusal("VERIFY_MISMATCH", rspacklib.load_pack, root, allow_unsigned=True)

    def test_verify_override_mismatches(self):
        def remove(v):
            v["overrides"].pop(0)

        def extra(v):
            item = copy.deepcopy(v["overrides"][0])
            item["id"] = "extra.id"
            v["overrides"].append(item)

        def duplicate(v):
            v["overrides"].append(copy.deepcopy(v["overrides"][0]))

        def bad_length(v):
            v["overrides"][0]["length"] += 1

        shared = ("old_sha256", "new_sha256", "row_ceiling")
        mutators = {"missing": remove, "extra": extra, "duplicate": duplicate, "length": bad_length}
        for field in shared:
            def mutate(v, field=field):
                value = v["overrides"][0][field]
                if isinstance(value, bool):
                    v["overrides"][0][field] = not value
                elif isinstance(value, int):
                    v["overrides"][0][field] = value + 1
                else:
                    v["overrides"][0][field] = "0" * 64
            mutators["shared_" + field] = mutate
        for name, mutator in mutators.items():
            with self.subTest(case=name):
                root = self.make("vo_" + name, verify_mutator=mutator)
                self.assertRefusal("VERIFY_MISMATCH", rspacklib.load_pack, root, allow_unsigned=True)


class ManifestRefusalTests(Base):
    def test_top_level_schema_refusals(self):
        cases = {
            "unknown": (lambda m: m.__setitem__("extra", 1), "UNKNOWN_FIELD"),
            "format": (lambda m: m.__setitem__("format", "rs-asset-pack/2"), "SCHEMA"),
            "id_upper": (lambda m: m.__setitem__("id", "Test.pack"), "SCHEMA"),
            "id_short": (lambda m: m.__setitem__("id", "a"), "SCHEMA"),
            "id_long": (lambda m: m.__setitem__("id", "a" * 33), "SCHEMA"),
            "name_empty": (lambda m: m.__setitem__("name", ""), "SCHEMA"),
            "name_utf8_bytes": (lambda m: m.__setitem__("name", "é" * 64), "SCHEMA"),
            "author_long": (lambda m: m.__setitem__("author", "x" * 65), "SCHEMA"),
            "version_bad": (lambda m: m.__setitem__("version", "1.0"), "SCHEMA"),
            "version_long": (lambda m: m.__setitem__("version", "1.0.0-" + "a" * 30), "SCHEMA"),
            "game_build": (lambda m: m.__setitem__("game_build", "01.002.001"), "SCHEMA"),
            "mode_bad": (lambda m: m.__setitem__("mode", "other"), "SCHEMA"),
            "verify_file": (lambda m: m.__setitem__("verify_file", "other.json"), "SCHEMA"),
            "verify_sha_type": (lambda m: m.__setitem__("verify_sha256", 1), "SCHEMA"),
            "files_empty": (lambda m: m.__setitem__("files", []), "SCHEMA"),
            "overrides_empty": (lambda m: m.__setitem__("overrides", []), "SCHEMA"),
            "signature_bad": (lambda m: m.__setitem__("signature", {"alg": "rsa", "file": "manifest.sig"}), "SCHEMA"),
            "signature_extra": (lambda m: m.__setitem__("signature", {"alg": "ed25519", "file": "manifest.sig", "x": 1}), "UNKNOWN_FIELD"),
        }
        for name, (mutator, code) in cases.items():
            with self.subTest(case=name):
                root = self.make("ms_" + name, manifest_mutator=mutator)
                self.assertRefusal(code, rspacklib.load_pack, root, allow_unsigned=True)

    def test_manifest_file_list_refusals(self):
        def add_entry(path, role="extra"):
            return lambda m: m["files"].append({"path": path, "sha256": "0" * 64, "size": 1, "role": role})

        def duplicate(m):
            m["files"].append(copy.deepcopy(next(f for f in m["files"] if f["path"] == "overlay.bin")))

        def remove_verify(m):
            m["files"] = [f for f in m["files"] if f["path"] != "verify.json"]
            m["files"].append({"path": "ghost.txt", "sha256": "0" * 64, "size": 1, "role": "extra"})

        cases = {
            "list_manifest": (add_entry("manifest.json"), "FILE_SET"),
            "list_sig": (add_entry("manifest.sig"), "FILE_SET"),
            "duplicate": (duplicate, "DUPLICATE_PATH"),
            "verify_role_other": (lambda m: [f.__setitem__("role", "verify") for f in m["files"]
                                             if f["path"] == "overlay.bin"], "FILE_SET"),
            "verify_json_wrong_role": (lambda m: [f.__setitem__("role", "overlay") for f in m["files"]
                                                  if f["path"] == "verify.json"], "FILE_SET"),
            "donor_wrong_path": (add_entry("other.rpf", "donor_rpf"), "FILE_SET"),
            "missing_verify": (remove_verify, "FILE_SET"),
            "overlay_role_unknown": (lambda m: m["files"][0].__setitem__("role", "bad"), "SCHEMA"),
            "file_extra_field": (lambda m: m["files"][0].__setitem__("extra", 1), "UNKNOWN_FIELD"),
            "file_size_negative": (lambda m: m["files"][0].__setitem__("size", -1), "SCHEMA"),
            "file_size_bool": (lambda m: m["files"][0].__setitem__("size", True), "SCHEMA"),
            "file_size_float": (lambda m: m["files"][0].__setitem__("size", 1.5), "SCHEMA"),
            "file_path_traversal": (lambda m: m["files"][0].__setitem__("path", "../evil"), "SCHEMA"),
        }
        for name, (mutator, code) in cases.items():
            with self.subTest(case=name):
                root = self.make("mf_" + name, manifest_mutator=mutator)
                self.assertRefusal(code, rspacklib.load_pack, root, allow_unsigned=True)

    def test_container_file_set_mismatches(self):
        root = self.make("extra_unlisted", unlisted_files={"extra.bin": b"x"})
        self.assertRefusal("FILE_SET", rspacklib.load_pack, root, allow_unsigned=True)

        def add_ghost(m):
            m["files"].append({"path": "ghost.bin", "sha256": "0" * 64, "size": 1, "role": "extra"})
        root2 = self.make("missing_listed", manifest_mutator=add_ghost)
        self.assertRefusal("FILE_SET", rspacklib.load_pack, root2, allow_unsigned=True)

    def test_overlay_size_and_hash_mismatch(self):
        root = self.make("size_mismatch")
        def bump(m, v):
            for item in m["files"]:
                if item["path"] == "overlay.bin":
                    item["size"] += 1
            for item in v["files"]:
                if item["path"] == "overlay.bin":
                    item["size"] += 1
        edit_pack(root, bump)
        self.assertRefusal("SIZE_MISMATCH", rspacklib.load_pack, root, allow_unsigned=True)

        root2 = self.make("hash_mismatch")
        data = bytearray((root2 / "overlay.bin").read_bytes())
        data[0] ^= 0x01
        (root2 / "overlay.bin").write_bytes(bytes(data))
        self.assertRefusal("HASH_MISMATCH", rspacklib.load_pack, root2, allow_unsigned=True)

    def test_too_many_files_schema(self):
        root = self.make()
        def fill(m):
            base = m["files"][0]
            for i in range(129):
                m["files"].append({"path": f"extra{i}.bin", "sha256": "0" * 64, "size": 0, "role": "extra"})
        root = build_pack(self.tmp / "too_many", manifest_mutator=fill)
        self.assertRefusal("TOO_LARGE", rspacklib.load_pack, root, allow_unsigned=True)

    def test_raw_manifest_strict_json(self):
        root = self.make("raw_base")
        good_raw = (root / "manifest.json").read_bytes()
        good_obj = json.loads(good_raw)
        cases = {
            "bom": b"\xef\xbb\xbf" + good_raw,
            "duplicate": b'{"format":"rs-asset-pack/1",' + good_raw[1:],
            "nan": good_raw.replace(b'"version": "1.0.0"', b'"version": NaN'),
            "trailing": good_raw + b" trailing",
            "truncated": good_raw[: len(good_raw) // 2],
            "utf8": b"\xff\xfe\x00",
            "surrogate": json.dumps(dict(good_obj, name="\ud800"), ensure_ascii=True).encode("utf-8"),
            "empty": b"",
        }
        for name, raw in cases.items():
            with self.subTest(case=name):
                p = build_pack(self.tmp / ("raw_" + name), raw_manifest=raw)
                self.assertRefusal("BAD_JSON", rspacklib.load_pack, p, allow_unsigned=True)
        p = build_pack(self.tmp / "raw_list", raw_manifest=b"[]")
        self.assertRefusal("SCHEMA", rspacklib.load_pack, p, allow_unsigned=True)

    def test_fuzz_manifest_mutations_never_crash(self):
        import random
        root = self.make("fuzz_base")
        good = (root / "manifest.json").read_bytes()
        rng = random.Random(1234)
        refusals = 0
        for i in range(60):
            data = bytearray(good)
            mode = i % 3
            if mode == 0:
                data = data[: rng.randrange(0, len(data))]
            elif mode == 1:
                pos = rng.randrange(len(data))
                data[pos] = rng.randrange(256)
            else:
                pos = rng.randrange(len(data))
                del data[pos:pos + rng.randrange(1, 8)]
            (root / "manifest.json").write_bytes(bytes(data))
            try:
                rspacklib.load_pack(root, allow_unsigned=True)
            except rspacklib.Refusal:
                refusals += 1
        self.assertGreater(refusals, 40)
        # Restore a valid manifest so the temp directory stays usable for cleanup.
        (root / "manifest.json").write_bytes(good)
        self.assertTrue(rspacklib.load_pack(root, allow_unsigned=True))


class OverrideRefusalTests(Base):
    def test_override_field_refusals(self):
        cases = {
            "data_file_missing": (lambda m, v: m["overrides"][0].__setitem__("data_file", "missing.bin"), "SCHEMA"),
            "data_file_verify": (lambda m, v: m["overrides"][0].__setitem__("data_file", "verify.json"), "MODE_MISMATCH"),
            "data_offset_bool": (lambda m, v: m["overrides"][0].__setitem__("data_offset", True), "SCHEMA"),
            "data_offset_negative": (lambda m, v: m["overrides"][0].__setitem__("data_offset", -1), "SCHEMA"),
            "data_length_zero": (lambda m, v: m["overrides"][0].__setitem__("data_length", 0), "SCHEMA"),
            "archive_bad_suffix": (lambda m, v: m["overrides"][0].__setitem__("archive", "common.bin"), "SCHEMA"),
            "entry_traversal": (lambda m, v: m["overrides"][0].__setitem__("entry", "../x"), "SCHEMA"),
            "lead_zero": (lambda m, v: m["overrides"][0].__setitem__("lead_zero_bytes", 8), "SCHEMA"),
            "alignment_preserved": (lambda m, v: m["overrides"][0].__setitem__("alignment_preserved", 1), "SCHEMA"),
            "unknown_field": (lambda m, v: m["overrides"][0].__setitem__("extra", 1), "UNKNOWN_FIELD"),
            "bad_joaat": (lambda m, v: m["overrides"][0].__setitem__("entry_joaat", 2**32), "SCHEMA"),
            "bad_archive_sha": (lambda m, v: m["overrides"][0].__setitem__("archive_sha256", "ABC"), "SCHEMA"),
        }
        for name, (mutator, code) in cases.items():
            with self.subTest(case=name):
                root = self.make("ov_" + name)
                edit_pack(root, mutator)
                self.assertRefusal(code, rspacklib.load_pack, root, allow_unsigned=True)

    def test_override_value_mismatches(self):
        root = self.make("row_ceiling")
        def too_small(m, v):
            m["overrides"][0]["row_ceiling"] = 4
            v["overrides"][0]["row_ceiling"] = 4
        edit_pack(root, too_small)
        self.assertRefusal("SIZE_MISMATCH", rspacklib.load_pack, root, allow_unsigned=True)

        root = self.make("slice_oob")
        def oob(m, v):
            m["overrides"][0]["data_offset"] = 4
            v["overrides"][0]["offset"] = 4
        edit_pack(root, oob)
        self.assertRefusal("SIZE_MISMATCH", rspacklib.load_pack, root, allow_unsigned=True)

        root = self.make("new_sha")
        def bad_new(m, v):
            m["overrides"][0]["new_sha256"] = "0" * 64
            v["overrides"][0]["new_sha256"] = "0" * 64
        edit_pack(root, bad_new)
        self.assertRefusal("HASH_MISMATCH", rspacklib.load_pack, root, allow_unsigned=True)

    def test_duplicate_override_ids_refused(self):
        root = self.make("dup_ids")
        edit_pack(root, lambda m, v: m["overrides"].append(copy.deepcopy(m["overrides"][0])))
        self.assertRefusal("SCHEMA", rspacklib.load_pack, root, allow_unsigned=True)

    def test_mode_cross_checks(self):
        root = self.make("overlay_same_size")
        def same_size(m, v):
            m["overrides"][0]["mode"] = "same_size"
        edit_pack(root, same_size)
        self.assertRefusal("MODE_MISMATCH", rspacklib.load_pack, root, allow_unsigned=True)

        root = self.make("patch_no_donor", mode="patch", include_donor=False)
        self.assertRefusal("MODE_MISMATCH", rspacklib.load_pack, root, allow_unsigned=True)

        override = base_override(mode="l1_stream", data_file="overlay.bin")
        root = self.make("patch_l1", mode="patch", override_list=[override])
        self.assertRefusal("MODE_MISMATCH", rspacklib.load_pack, root, allow_unsigned=True)

        root = self.make("l1_donor", mode="patch", override_list=[
            base_override(mode="l1_stream", data_file="pack.rpf", new_sha256=sha(DONOR[:8]))])
        self.assertRefusal("MODE_MISMATCH", rspacklib.load_pack, root, allow_unsigned=True)

        root = self.make("same_size_extra", extra_files={"notes.txt": b"hello"}, roles={"notes.txt": "extra"},
                         override_list=[base_override(mode="same_size", data_file="notes.txt")])
        # new_sha is computed for overlay.bin in build_pack only; set the real slice hash.
        edit_pack(root, lambda m, v: (
            m["overrides"][0].__setitem__("new_sha256", sha(b"hello")),
            m["overrides"][0].__setitem__("data_length", 5),
            v["overrides"][0].__setitem__("new_sha256", sha(b"hello")),
            v["overrides"][0].__setitem__("length", 5),
        ))
        self.assertRefusal("MODE_MISMATCH", rspacklib.load_pack, root, allow_unsigned=True)


class LimitTests(Base):
    def patched_load(self, root, **changes):
        from unittest import mock
        limits = dict(rspacklib.load_limits())
        limits.update(changes)
        with mock.patch.object(rspacklib, "load_limits", return_value=limits):
            return rspacklib.load_pack(root, allow_unsigned=True)

    def test_limits_match_frozen_values(self):
        lim = rspacklib.load_limits()
        self.assertEqual(lim["max_pack_bytes"], 134217728)
        self.assertEqual(lim["max_files"], 128)
        self.assertEqual(lim["max_manifest_bytes"], 262144)
        self.assertEqual(lim["max_verify_bytes"], 262144)
        self.assertEqual(lim["max_overlay_bytes"], 33554432)
        self.assertEqual(lim["max_donor_bytes"], 100663296)
        self.assertEqual(lim["max_overrides"], 256)
        self.assertEqual(lim["max_override_bytes"], 8388608)
        self.assertEqual(lim["max_path_len"], 255)

    def test_limited_files_and_overrides(self):
        root = self.make("max_files")
        self.assertRefusal("TOO_LARGE", self.patched_load, root, max_files=1)

        root2 = self.make("max_overrides", override_list=[base_override(name="ov.one"), base_override(name="ov.two")])
        self.assertRefusal("TOO_LARGE", self.patched_load, root2, max_overrides=1)

        root3 = self.make("max_overlay")
        self.assertRefusal("TOO_LARGE", self.patched_load, root3, max_overlay_bytes=4)

        root4 = self.make("donor_too_large", mode="patch")
        self.assertRefusal("TOO_LARGE", self.patched_load, root4, max_donor_bytes=16)

        root5 = self.make("override_bytes")
        self.assertRefusal("TOO_LARGE", self.patched_load, root5, max_override_bytes=4)

    def test_limited_pack_and_manifest_and_overlay_total(self):
        root = self.make("pack_total")
        zpath = zip_from_dir(root, self.tmp / "pack_total.rspack")
        for target in (root, zpath):
            self.assertRefusal("TOO_LARGE", self.patched_load, target, max_pack_bytes=10)

        root2 = self.make("manifest_cap")
        self.assertRefusal("TOO_LARGE", self.patched_load, root2, max_manifest_bytes=50)

        root3 = self.make("overlay_total", extra_files={"overlay2.bin": b"SECOND!!"},
                          roles={"overlay2.bin": "overlay"}, override_list=[base_override()])
        self.assertRefusal("TOO_LARGE", self.patched_load, root3, max_overlay_bytes=12)


class ContainerRefusalTests(Base):
    def test_empty_and_missing_manifest(self):
        empty = self.tmp / "empty"
        empty.mkdir()
        self.assertRefusal("FILE_SET", rspacklib.load_pack, empty, allow_unsigned=True)
        root = self.make()
        (root / "manifest.json").unlink()
        self.assertRefusal("FILE_SET", rspacklib.load_pack, root, allow_unsigned=True)

    def test_missing_path(self):
        self.assertRefusal("IO_ERROR", rspacklib.load_pack, self.tmp / "nope", allow_unsigned=True)

    def test_zip_path_and_entry_type_traps(self):
        base = self.make("zipbase")
        cases = {
            "traversal": lambda entries: entries + [("../evil", b"x")],
            "absolute": lambda entries: entries + [("/evil", b"x")],
            "backslash": lambda entries: entries + [("a\\b", b"x")],
            "nonascii": lambda entries: entries + [("é", b"x")],
            "dotfile": lambda entries: entries + [(".hidden", b"x")],
            "double_slash": lambda entries: entries + [("a//b", b"x")],
            "directory": lambda entries: entries + [("sub/", b"")],
        }
        for name, mutate in cases.items():
            with self.subTest(case=name):
                zpath = zip_from_dir(base, self.tmp / f"{name}.rspack", mutate=mutate)
                self.assertRefusal("UNSAFE_PATH", rspacklib.load_pack, zpath, allow_unsigned=True)

        dup = zip_from_dir(base, self.tmp / "dup.rspack",
                           mutate=lambda entries: entries + [("overlay.bin", b"dup")])
        self.assertRefusal("DUPLICATE_PATH", rspacklib.load_pack, dup, allow_unsigned=True)

        dup_manifest = zip_from_dir(base, self.tmp / "dup_manifest.rspack",
                                    mutate=lambda entries: entries + [("manifest.json", entries[0][1])])
        self.assertRefusal("DUPLICATE_PATH", rspacklib.load_pack, dup_manifest, allow_unsigned=True)

    def test_zip_symlink_and_compression_and_encryption_traps(self):
        base = self.make("zipbase2")
        entries = [(p.relative_to(base).as_posix(), p.read_bytes()) for p in sorted(base.rglob("*")) if p.is_file()]
        symlink_zip = self.tmp / "symlink.rspack"
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(symlink_zip, "w") as zf:
                for name, data in entries:
                    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                    info.external_attr = (0o100644 & 0xFFFF) << 16
                    zf.writestr(info, data)
                link = zipfile.ZipInfo("link", date_time=(1980, 1, 1, 0, 0, 0))
                link.external_attr = ((stat.S_IFLNK | 0o777) & 0xFFFF) << 16
                zf.writestr(link, b"target")
        self.assertRefusal("UNSAFE_PATH", rspacklib.load_pack, symlink_zip, allow_unsigned=True)

        bzip_zip = zip_from_dir(base, self.tmp / "bzip.rspack", compress=zipfile.ZIP_BZIP2)
        self.assertRefusal("BAD_ZIP", rspacklib.load_pack, bzip_zip, allow_unsigned=True)

        enc_zip = zip_from_dir(base, self.tmp / "enc.rspack")
        set_central_flag(enc_zip, "manifest.json", 0x1)
        self.assertRefusal("ENCRYPTED_ENTRY", rspacklib.load_pack, enc_zip, allow_unsigned=True)

    def test_bad_crc_and_truncated_zip(self):
        base = self.make("crcbase")
        zpath = zip_from_dir(base, self.tmp / "stored.rspack", compress=zipfile.ZIP_STORED)
        blob = bytearray(zpath.read_bytes())
        index = blob.find(OVERLAY)
        self.assertGreaterEqual(index, 0)
        blob[index] ^= 0x01
        zpath.write_bytes(bytes(blob))
        self.assertRefusal("BAD_ZIP", rspacklib.load_pack, zpath, allow_unsigned=True)

        zgood = zip_from_dir(base, self.tmp / "trunc.rspack")
        data = zgood.read_bytes()
        zgood.write_bytes(data[:-12])
        self.assertRefusal("BAD_ZIP", rspacklib.load_pack, zgood, allow_unsigned=True)

    def test_directory_symlinks_and_bad_names(self):
        root = self.make("dirbase")
        os.symlink(root / "overlay.bin", root / "link.bin")
        self.assertRefusal("UNSAFE_PATH", rspacklib.load_pack, root, allow_unsigned=True)

        root2 = self.make("dirbase2")
        (root2 / "bad name.bin").write_bytes(b"x")
        self.assertRefusal("UNSAFE_PATH", rspacklib.load_pack, root2, allow_unsigned=True)

        target = self.make("realpack")
        link = self.tmp / "rootlink"
        os.symlink(target, link)
        self.assertRefusal("UNSAFE_PATH", rspacklib.load_pack, link, allow_unsigned=True)


class PackingTests(Base):
    def test_deterministic_pack_and_entry_metadata(self):
        root = self.make(sign_seed=SEED)
        pub = ed25519_verify.public_key(SEED)
        out1 = self.tmp / "a" / "pack.rspack"
        out2 = self.tmp / "b" / "pack.rspack"
        r1 = rspacklib.pack_dir(root, out1, pubkey=pub)
        r2 = rspacklib.pack_dir(root, out2, pubkey=pub)
        self.assertTrue(r1["ok"])
        self.assertEqual(out1.read_bytes(), out2.read_bytes())
        self.assertEqual(r1["sha256"], sha(out1.read_bytes()))
        self.assertEqual(r1["size"], out1.stat().st_size)
        self.assertEqual(r1["entries"], 4)  # manifest, sig, overlay, verify
        with zipfile.ZipFile(out1) as zf:
            infos = zf.infolist()
            self.assertEqual([i.filename for i in infos], ["manifest.json", "manifest.sig", "overlay.bin", "verify.json"])
            for info in infos:
                self.assertEqual(info.date_time, (1980, 1, 1, 0, 0, 0))
                self.assertEqual(info.compress_type, zipfile.ZIP_DEFLATED)
                self.assertEqual(info.extra, b"")
                self.assertEqual(info.comment, b"")
                self.assertEqual(info.external_attr, (0o100644 & 0xFFFF) << 16)
                self.assertEqual(info.flag_bits, 0)
        pack = rspacklib.load_pack(out1, pubkey=pub)
        self.assertTrue(pack.signature_verified)

    def test_unsigned_pack_requires_allow_unsigned(self):
        root = self.make()
        self.assertRefusal("SIGNATURE_MISSING", rspacklib.pack_dir, root, self.tmp / "u.rspack")
        r = rspacklib.pack_dir(root, self.tmp / "u.rspack", allow_unsigned=True)
        self.assertTrue(r["ok"])
        self.assertEqual(len(rspacklib.load_pack(self.tmp / "u.rspack", allow_unsigned=True).files), 2)

    def test_output_refusals_and_force(self):
        root = self.make()
        out = self.tmp / "out.rspack"
        rspacklib.pack_dir(root, out, allow_unsigned=True)
        self.assertRefusal("OUTPUT_EXISTS", rspacklib.pack_dir, root, out, allow_unsigned=True)
        out.write_bytes(b"changed")
        rspacklib.pack_dir(root, out, allow_unsigned=True, force=True)
        self.assertNotEqual(out.read_bytes(), b"changed")
        self.assertTrue(rspacklib.load_pack(out, allow_unsigned=True))

        self.assertRefusal("UNSAFE_PATH", rspacklib.pack_dir, root,
                           ROOT / "inputs" / "out.rspack", allow_unsigned=True)
        self.assertRefusal("UNSAFE_PATH", rspacklib.pack_dir, root,
                           ROOT / "local-keys" / "out.rspack", allow_unsigned=True)
        self.assertRefusal("UNSAFE_PATH", rspacklib.pack_dir, root, root / "inside.rspack", allow_unsigned=True)
        # Output path may not overwrite the source ZIP either (source must be a directory).
        self.assertRefusal("IO_ERROR", rspacklib.pack_dir, out, self.tmp / "x.rspack", allow_unsigned=True)
        self.assertRefusal("IO_ERROR", rspacklib.pack_dir, self.tmp / "missing", self.tmp / "x.rspack",
                           allow_unsigned=True)

    def test_pack_does_not_follow_symlink_root(self):
        target = self.make("realtarget")
        link = self.tmp / "linkroot"
        os.symlink(target, link)
        self.assertRefusal("IO_ERROR", rspacklib.pack_dir, link, self.tmp / "out.rspack", allow_unsigned=True)

    def test_sign_and_keygen_library(self):
        seed_path = self.tmp / "keys" / "test.seed"
        pub_path = self.tmp / "keys" / "test.pub"
        result = rspacklib.keygen(seed_path, pub_path)
        self.assertTrue(result["ok"])
        seed = seed_path.read_bytes()
        pub = pub_path.read_bytes()
        self.assertEqual(len(seed), 32)
        self.assertEqual(len(pub), 32)
        self.assertEqual(result["pubkey"], pub.hex())
        self.assertEqual(ed25519_verify.public_key(seed), pub)
        self.assertEqual(stat.S_IMODE(seed_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(pub_path.stat().st_mode), 0o600)
        self.assertRefusal("OUTPUT_EXISTS", rspacklib.keygen, seed_path, self.tmp / "other.pub")
        with self.assertRaises(rspacklib.UsageError):
            rspacklib.keygen(self.tmp / "same.key", self.tmp / "same.key")

        from unittest import mock
        partial_seed = self.tmp / "keys" / "partial.seed"
        partial_pub = self.tmp / "keys" / "partial.pub"
        with mock.patch("os.fsync", side_effect=[None, OSError("disk full")]):
            self.assertRefusal("IO_ERROR", rspacklib.keygen, partial_seed, partial_pub)
        self.assertFalse(partial_seed.exists())
        self.assertFalse(partial_pub.exists())

        root = self.make("tosign")
        report = rspacklib.sign_pack_dir(root, seed_path)
        self.assertTrue(report["ok"])
        self.assertTrue(report["signed"])
        self.assertTrue(report["signature_verified"])
        self.assertTrue((root / "manifest.sig").is_file())
        pack = rspacklib.load_pack(root, pubkey=pub)
        self.assertTrue(pack.signature_verified)

    def test_keygen_and_sign_refuse_inputs_folder(self):
        from unittest import mock
        fake_root = self.tmp / "fakeroot"
        root = build_pack(fake_root / "inputs" / "pack")
        seed_path = self.tmp / "ok.seed"
        seed_path.write_bytes(SEED)
        with mock.patch.object(rspacklib, "PROJECT_ROOT", fake_root):
            self.assertRefusal("UNSAFE_PATH", rspacklib.keygen,
                               fake_root / "inputs" / "key.seed", self.tmp / "key.pub")
            before = (root / "manifest.json").read_bytes()
            self.assertRefusal("UNSAFE_PATH", rspacklib.sign_pack_dir, root, seed_path)
            self.assertEqual((root / "manifest.json").read_bytes(), before)
            self.assertFalse((root / "manifest.sig").exists())

    def test_sign_refuses_bad_inputs_and_leaves_pack_untouched(self):
        seed_bad = self.tmp / "bad.seed"
        seed_bad.write_bytes(b"\x00" * 31)
        root = self.make("badseed")
        before = (root / "manifest.json").read_bytes()
        self.assertRefusal("BAD_KEY", rspacklib.sign_pack_dir, root, seed_bad)
        self.assertEqual((root / "manifest.json").read_bytes(), before)

        seed_ok = self.tmp / "ok.seed"
        seed_ok.write_bytes(SEED)
        broken = self.make("broken")
        (broken / "overlay.bin").unlink()
        before_manifest = (broken / "manifest.json").read_bytes()
        self.assertRefusal("FILE_SET", rspacklib.sign_pack_dir, broken, seed_ok)
        self.assertEqual((broken / "manifest.json").read_bytes(), before_manifest)
        self.assertFalse((broken / "manifest.sig").exists())
        self.assertRefusal("IO_ERROR", rspacklib.sign_pack_dir, broken / "not_a_dir", seed_ok)


class InterruptSafetyTests(Base):
    def test_small_order_public_key_forgery_refused(self):
        identity = b"\x01" + b"\x00" * 31
        r_bytes = ed25519_verify._encode_point(ed25519_verify._B)
        forged = r_bytes + (1).to_bytes(32, "little")
        self.assertFalse(ed25519_verify.verify(identity, b"anything", forged))

    def test_pack_interrupt_removes_part(self):
        from unittest import mock
        root = self.make("packint")
        out = self.tmp / "packint.rspack"
        real_load = rspacklib.load_pack
        calls = {"n": 0}

        def interrupt_second(*args, **kwargs):
            calls["n"] += 1
            if calls["n"] == 2:
                raise KeyboardInterrupt
            return real_load(*args, **kwargs)

        with mock.patch.object(rspacklib, "load_pack", side_effect=interrupt_second):
            with self.assertRaises(KeyboardInterrupt):
                rspacklib.pack_dir(root, out, allow_unsigned=True)
        self.assertFalse(out.exists())
        self.assertEqual([p for p in self.tmp.iterdir() if p.name.startswith("packint.rspack.")], [])

    def test_sign_interrupt_rolls_back(self):
        from unittest import mock
        root = self.make("signint")
        seed_path = self.tmp / "signint.seed"
        seed_path.write_bytes(SEED)
        before = (root / "manifest.json").read_bytes()
        real_atomic = rspacklib._atomic_write
        calls = {"n": 0}

        def interrupt_second(path, data, mode=0o644):
            calls["n"] += 1
            if calls["n"] == 2:
                raise KeyboardInterrupt
            real_atomic(path, data, mode)

        with mock.patch.object(rspacklib, "_atomic_write", side_effect=interrupt_second):
            with self.assertRaises(KeyboardInterrupt):
                rspacklib.sign_pack_dir(root, seed_path)
        self.assertEqual((root / "manifest.json").read_bytes(), before)
        self.assertFalse((root / "manifest.sig").exists())


class CliTests(Base):
    def run_cli(self, *args):
        proc = subprocess.run([sys.executable, str(CLI), *map(str, args)],
                              capture_output=True, text=True, cwd=str(ROOT))
        return proc

    def json_out(self, proc):
        return json.loads(proc.stdout)

    def test_cli_is_executable(self):
        self.assertTrue(os.access(CLI, os.X_OK))
        first = CLI.read_bytes().split(b"\n", 1)[0]
        self.assertEqual(first, b"#!/usr/bin/env python3.11")

    def test_cli_validate_exit_codes_and_report(self):
        root = self.make()
        proc = self.run_cli("validate", root)
        self.assertEqual(proc.returncode, 3, proc.stderr)
        self.assertEqual(self.json_out(proc)["errors"][0]["code"], "SIGNATURE_MISSING")

        proc = self.run_cli("validate", root, "--allow-unsigned")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = self.json_out(proc)
        self.assertTrue(report["ok"])
        self.assertEqual(report["id"], "test.pack")

        proc = self.run_cli("validate", self.tmp / "missing", "--allow-unsigned")
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(self.json_out(proc)["errors"][0]["code"], "IO_ERROR")

    def test_cli_pack_and_force_and_validate_zip(self):
        root = self.make()
        out = self.tmp / "cli.rspack"
        proc = self.run_cli("pack", root, "--out", out, "--allow-unsigned")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(self.json_out(proc)["ok"])
        proc = self.run_cli("pack", root, "--out", out, "--allow-unsigned")
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(self.json_out(proc)["errors"][0]["code"], "OUTPUT_EXISTS")
        proc = self.run_cli("pack", root, "--out", out, "--allow-unsigned", "--force")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        proc = self.run_cli("validate", out, "--allow-unsigned")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self.json_out(proc)["mode"], "overlay")

    def test_cli_pubkey_errors_and_research_flag(self):
        proc = self.run_cli("validate", self.tmp / "missing", "--pubkey", "abcd")
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(self.json_out(proc)["errors"][0]["code"], "USAGE")
        proc = self.run_cli()
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(self.json_out(proc)["errors"][0]["code"], "USAGE")
        root = self.make("research", mode="new")
        proc = self.run_cli("validate", root, "--allow-unsigned")
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(self.json_out(proc)["errors"][0]["code"], "MODE_REFUSED")
        proc = self.run_cli("validate", root, "--allow-unsigned", "--sig-bypass-active")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(self.json_out(proc)["research_mode"])

    def test_cli_keygen_sign_validate_and_errors(self):
        seed = self.tmp / "cli.seed"
        pub = self.tmp / "cli.pub"
        proc = self.run_cli("keygen", "--seed-out", seed, "--pub-out", pub)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = self.json_out(proc)
        self.assertEqual(report["pubkey"], pub.read_bytes().hex())
        self.assertEqual(stat.S_IMODE(seed.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(pub.stat().st_mode), 0o600)
        proc = self.run_cli("keygen", "--seed-out", seed, "--pub-out", pub)
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(self.json_out(proc)["errors"][0]["code"], "OUTPUT_EXISTS")
        proc = self.run_cli("keygen", "--seed-out", self.tmp / "same", "--pub-out", self.tmp / "same")
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(self.json_out(proc)["errors"][0]["code"], "USAGE")

        root = self.make("cli_sign")
        proc = self.run_cli("sign", root, "--seed", seed)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        signed = self.json_out(proc)
        self.assertTrue(signed["signature_verified"])
        pubhex = pub.read_bytes().hex()
        proc = self.run_cli("validate", root, "--pubkey", "0x" + pubhex.upper())
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(self.json_out(proc)["signature_verified"])
        proc = self.run_cli("validate", root)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIsNone(self.json_out(proc)["signature_verified"])

        (root / "manifest.json").write_bytes((root / "manifest.json").read_bytes() + b" ")
        proc = self.run_cli("validate", root, "--pubkey", pubhex)
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(self.json_out(proc)["errors"][0]["code"], "SIGNATURE_BAD")

        bad_seed = self.tmp / "bad.seed"
        bad_seed.write_bytes(b"\x00" * 10)
        root2 = self.make("cli_bad_seed")
        proc = self.run_cli("sign", root2, "--seed", bad_seed)
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(self.json_out(proc)["errors"][0]["code"], "BAD_KEY")

        broken = self.make("cli_broken")
        (broken / "overlay.bin").unlink()
        proc = self.run_cli("sign", broken, "--seed", seed)
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(self.json_out(proc)["errors"][0]["code"], "FILE_SET")
        self.assertFalse((broken / "manifest.sig").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
