"""TOC cipher boundary.

The real PS5 RPF9 TOC cipher is a table-driven white-box AES-like
construction (report 04 §2.2). It is NOT implemented in this skeleton.
``UnsupportedTocCipher`` refuses every real read with a clear error. The
``FixtureCipher`` is a deterministic XOR stream used ONLY by synthetic unit
tests; it is not the game cipher and must never be used for real archives.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Protocol

from ..errors import CipherUnsupported

FIXTURE_TAG_PREFIX = b"RSFIXTURE-NOT-GAME-CIPHER\0"


def _fixture_bytes(label: bytes, size: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < size:
        out += hashlib.sha256(label + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:size]


# Deterministic, public, test-only fixture keys (NOT game keys).
FIXTURE_ROOT_KEY = _fixture_bytes(b"rs-fixture-root-key-v1", 32)
FIXTURE_ROOT_IV = _fixture_bytes(b"rs-fixture-root-iv-v1", 16)


class TocCipher(Protocol):
    name: str

    def decrypt(self, data: bytes, *, key: bytes, iv: bytes, tag: bytes) -> bytes: ...
    def encrypt(self, data: bytes, *, key: bytes, iv: bytes, tag: bytes) -> bytes: ...


class UnsupportedTocCipher:
    """Real PS5 white-box cipher placeholder. Always refuses."""

    name = "unsupported-real-whitebox"
    is_fixture = False

    def _refuse(self, *args, **kwargs):
        raise CipherUnsupported(
            "real PS5 RPF9 white-box TOC cipher is NOT implemented in this skeleton; "
            "gate I0 inputs and a reviewed cipher/keyring implementation are required"
        )

    decrypt = _refuse
    encrypt = _refuse


class FixtureCipher:
    """TEST-ONLY deterministic stream cipher for synthetic fixture archives.

    This is NOT the PS5 white-box cipher. It exists to exercise the reader,
    writer, P0 planner and refusal paths with no game data.
    """

    name = "fixture-stream-not-game-cipher"
    is_fixture = True

    def __init__(self, root_key: bytes = FIXTURE_ROOT_KEY, root_iv: bytes = FIXTURE_ROOT_IV):
        if len(root_key) != 32 or len(root_iv) != 16:
            raise ValueError("fixture root key must be 32 bytes and IV 16 bytes")
        self.root_key = bytes(root_key)
        self.root_iv = bytes(root_iv)

    @staticmethod
    def _stream_xor(key: bytes, iv: bytes, data: bytes, tag: bytes) -> bytes:
        if len(key) not in (16, 32):
            raise ValueError("fixture cipher key must be 16 or 32 bytes")
        if len(iv) != 16:
            raise ValueError("fixture cipher IV must be 16 bytes")
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("data must be bytes")
        out = bytearray(len(data))
        macro = FIXTURE_TAG_PREFIX + len(tag).to_bytes(2, "big") + tag + key + iv
        block = 0
        for off in range(0, len(data), 32):
            ks = hashlib.sha256(macro + block.to_bytes(8, "big")).digest()
            chunk = data[off : off + 32]
            for i, b in enumerate(chunk):
                out[off + i] = b ^ ks[i]
            block += 1
        return bytes(out)

    def encrypt(self, data: bytes, *, key: bytes, iv: bytes, tag: bytes) -> bytes:
        return self._stream_xor(key, iv, data, tag)

    def decrypt(self, data: bytes, *, key: bytes, iv: bytes, tag: bytes) -> bytes:
        return self._stream_xor(key, iv, data, tag)

    @staticmethod
    def compute_signature(header_raw: bytes, content_cipher: bytes, dense_cipher: bytes) -> bytes:
        """TEST-ONLY signature stand-in (not RSA-2048)."""
        if len(header_raw) != 0x40:
            raise ValueError("header_raw must be 0x40 bytes")
        return hashlib.sha256(
            b"RSFIX-SIG-NOT-GAME-RSA\0" + header_raw + content_cipher + dense_cipher
        ).digest()

    @classmethod
    def verify_signature(
        cls, header_raw: bytes, content_cipher: bytes, dense_cipher: bytes, sig: bytes
    ) -> bool:
        expected = cls.compute_signature(header_raw, content_cipher, dense_cipher)
        return hmac.compare_digest(expected, sig)
