import os
import stat
import tempfile
import unittest
from pathlib import Path

from rs_archive.eboot.keyring import (
    GAME_VERSION,
    TITLE_ID,
    Keyring,
    validate_keyring_path,
)
from rs_archive.errors import KeyringError, KeyringPathError

FAKE_SHA = "ab" * 32


class KeyringTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.local = self.root / "local-keys"
        self.local.mkdir()

    def test_roundtrip_mode_and_binding(self):
        kr = Keyring(TITLE_ID, GAME_VERSION, FAKE_SHA, root_key=b"R" * 32, root_iv=b"I" * 16)
        kr.add_record(0x10000005, b"fake-blob-" + bytes(range(40)))
        path = kr.save(self.local / "fixture.keyring")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertNotIn("fake-blob", repr(kr))
        loaded = Keyring.load(path, expected_eboot_sha256=FAKE_SHA)
        self.assertEqual(loaded.root_key, b"R" * 32)
        self.assertEqual(loaded.root_iv, b"I" * 16)
        self.assertEqual(loaded.records[0x10000005], b"fake-blob-" + bytes(range(40)))
        with self.assertRaises(KeyringError):
            loaded.check_binding("cd" * 32)
        with self.assertRaises(KeyringError):
            Keyring.load(path, expected_eboot_sha256="cd" * 32)

    def test_repo_path_outside_local_keys_refused(self):
        retail_stack = Path(__file__).resolve().parents[3]
        target = retail_stack / "should-never-be-written.keyring"
        kr = Keyring(TITLE_ID, GAME_VERSION, FAKE_SHA)
        with self.assertRaises(KeyringPathError):
            kr.save(target, project_root=retail_stack)
        self.assertFalse(target.exists())
        with self.assertRaises(KeyringPathError):
            validate_keyring_path(retail_stack / "docs" / "x.keyring", retail_stack)
        # local-keys/ inside the project is allowed by the guard.
        allowed = retail_stack / "local-keys" / "probe.keyring"
        self.assertEqual(
            validate_keyring_path(allowed, retail_stack),
            allowed.resolve(),
        )

    def test_symlink_and_passphrase_refused(self):
        kr = Keyring(TITLE_ID, GAME_VERSION, FAKE_SHA)
        real = self.local / "real.keyring"
        link = self.local / "link.keyring"
        link.symlink_to(real)
        with self.assertRaises(KeyringPathError):
            kr.save(link)
        with self.assertRaises(KeyringError):
            kr.save(self.local / "enc.keyring", passphrase="secret")
        self.assertFalse((self.local / "enc.keyring").exists())

    def test_open_permissions_refused_on_load(self):
        kr = Keyring(TITLE_ID, GAME_VERSION, FAKE_SHA)
        path = kr.save(self.local / "badmode.keyring")
        os.chmod(path, 0o644)
        with self.assertRaises(KeyringError):
            Keyring.load(path)
        os.chmod(path, 0o600)
        self.assertEqual(Keyring.load(path).eboot_sha256, FAKE_SHA)

    def test_wrong_build_or_title_refused(self):
        with self.assertRaises(KeyringError):
            Keyring("PPSA00000", GAME_VERSION, FAKE_SHA)
        with self.assertRaises(KeyringError):
            Keyring(TITLE_ID, "01.002.001", FAKE_SHA)
        with self.assertRaises(KeyringError):
            Keyring(TITLE_ID, GAME_VERSION, "not-hex")


if __name__ == "__main__":
    unittest.main()
