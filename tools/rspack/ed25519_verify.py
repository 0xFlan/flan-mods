"""Standalone RFC 8032 Ed25519 verify and offline sign helper.

RetailStack `.rspack` signatures are Ed25519 over the exact prefix
``RSPACK1-SIG-V1\\0`` plus the raw ``manifest.json`` bytes. This module uses
only the Python standard library and no external crypto package.

The ``sign`` and ``public_key`` helpers build test fixtures and back the
offline ``rs-rspack sign`` command. The code is not constant-time; it is an
offline host tool, not a hardened signing service.
"""

from __future__ import annotations

import hashlib

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
I = pow(2, (P - 1) // 4, P)
_IDENTITY = (0, 1, 1, 0)


def _xrecover(y: int) -> int | None:
    """Recover the even x coordinate for y on the Edwards curve."""
    xx = (y * y - 1) * pow((D * y * y + 1) % P, P - 2, P) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = (x * I) % P
    if (x * x - xx) % P != 0:
        return None
    if x % 2 != 0:
        x = P - x
    return x


_BY = 4 * pow(5, P - 2, P) % P
_BX = _xrecover(_BY)
if _BX is None:  # pragma: no cover - constant sanity
    raise RuntimeError("ed25519 base point not on curve")
_B = (_BX, _BY, 1, (_BX * _BY) % P)


def _point_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % P
    b = ((y1 + x1) * (y2 + x2)) % P
    c = (t1 * 2 * D * t2) % P
    d = (z1 * 2 * z2) % P
    e = (b - a) % P
    f = (d - c) % P
    g = (d + c) % P
    h = (b + a) % P
    return (e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P


def _scalarmult(point: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    if scalar < 0:
        raise ValueError("negative scalar")
    result = _IDENTITY
    addend = point
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return result


def _encode_point(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    zi = pow(z, P - 2, P)
    x = (x * zi) % P
    y = (y * zi) % P
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


def _decode_point(raw: bytes) -> tuple[int, int, int, int] | None:
    if len(raw) != 32:
        return None
    data = int.from_bytes(raw, "little")
    sign = (data >> 255) & 1
    y = data & ((1 << 255) - 1)
    if y >= P:
        return None
    x = _xrecover(y)
    if x is None:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = P - x
    return (x, y, 1, (x * y) % P)


def _point_equal(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % P == 0 and (y1 * z2 - y2 * z1) % P == 0


def _secret_scalar(seed: bytes) -> tuple[int, bytes]:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return scalar, digest[32:]


def public_key(seed: bytes) -> bytes:
    """Return the 32-byte public key for a 32-byte seed (test helper)."""
    scalar, _ = _secret_scalar(seed)
    return _encode_point(_scalarmult(_B, scalar))


def sign(seed: bytes, message: bytes) -> tuple[bytes, bytes]:
    """Return ``(public_key, signature)`` for a 32-byte seed (test helper)."""
    scalar, prefix = _secret_scalar(seed)
    pub = _encode_point(_scalarmult(_B, scalar))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % L
    r_bytes = _encode_point(_scalarmult(_B, r))
    k = int.from_bytes(hashlib.sha512(r_bytes + pub + message).digest(), "little") % L
    s = (r + k * scalar) % L
    return pub, r_bytes + s.to_bytes(32, "little")


def verify(public_key_bytes: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an RFC 8032 Ed25519 signature. Returns False on any bad input."""
    if not isinstance(public_key_bytes, (bytes, bytearray)) or len(public_key_bytes) != 32:
        return False
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
        return False
    if not isinstance(message, (bytes, bytearray)):
        return False
    public_key_b = bytes(public_key_bytes)
    signature_b = bytes(signature)
    message_b = bytes(message)

    point_a = _decode_point(public_key_b)
    if point_a is None or _point_equal(point_a, _IDENTITY):
        return False
    if not _point_equal(_scalarmult(point_a, L), _IDENTITY):
        return False
    r_bytes = signature_b[:32]
    s = int.from_bytes(signature_b[32:], "little")
    if s >= L:
        return False
    point_r = _decode_point(r_bytes)
    if point_r is None:
        return False
    k = int.from_bytes(hashlib.sha512(r_bytes + public_key_b + message_b).digest(), "little") % L
    left = _scalarmult(_B, s)
    right = _point_add(point_r, _scalarmult(point_a, k))
    return _point_equal(left, right)
