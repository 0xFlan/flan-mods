"""Pure-Python Ed25519 (RFC 8032) for the RetailStack .rsmod tools.

No third-party packages.  Only the 32-byte seed (private key) and the raw
32-byte public key / 64-byte signature formats are supported, matching the
frozen pack format in docs/contracts/FORMATS.md.

This file is MIT licensed (RetailStack host tool).  It is not constant-time
and is meant for offline pack signing/verification on the user's PC, never
for protecting secrets on a hostile shared machine.
"""

from __future__ import annotations

import hashlib

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
I = pow(2, (P - 1) // 4, P)


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _inv(x: int) -> int:
    return pow(x, P - 2, P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(D * y * y + 1) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = x * I % P
    if (x * x - xx) % P != 0:
        raise ValueError("point is not on the Ed25519 curve")
    return x


def _point_add(p: tuple[int, int, int, int], q: tuple[int, int, int, int]):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = 2 * t1 * t2 * D % P
    dd = 2 * z1 * z2 % P
    e = b - a
    f = dd - c
    g = dd + c
    h = b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _point_mul(s: int, p: tuple[int, int, int, int]):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _point_add(q, p)
        p = _point_add(p, p)
        s >>= 1
    return q


def _point_compress(p: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = p
    zinv = _inv(z)
    x = x * zinv % P
    y = y * zinv % P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _point_decompress(s: bytes):
    if len(s) != 32:
        raise ValueError("point must be 32 bytes")
    y = int.from_bytes(s, "little")
    sign = (y >> 255) & 1
    y &= (1 << 255) - 1
    if y >= P:
        raise ValueError("non-canonical point encoding")
    x = _xrecover(y)
    if (x & 1) != sign:
        x = P - x
    return (x, y, 1, x * y % P)


def _point_equal(p, q) -> bool:
    x1, y1, z1, _ = p
    x2, y2, z2, _ = q
    return (x1 * z2 - x2 * z1) % P == 0 and (y1 * z2 - y2 * z1) % P == 0


_BY = 4 * _inv(5) % P
_BX = _xrecover(_BY)
if _BX & 1:  # RFC 8032 base point has x even (encoded sign bit 0)
    _BX = P - _BX
_B = (_BX, _BY, 1, _BX * _BY % P)


def _clamp(h: bytes) -> int:
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a


def publickey(seed: bytes) -> bytes:
    """Return the raw 32-byte public key for a 32-byte seed."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    h = _sha512(bytes(seed))
    a = _clamp(h)
    return _point_compress(_point_mul(a, _B))


def sign(seed: bytes, msg: bytes) -> bytes:
    """Sign msg with a 32-byte seed; return the raw 64-byte signature."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    if not isinstance(msg, (bytes, bytearray)):
        raise TypeError("message must be bytes")
    seed = bytes(seed)
    msg = bytes(msg)
    h = _sha512(seed)
    a = _clamp(h)
    prefix = h[32:]
    pub = _point_compress(_point_mul(a, _B))
    r = int.from_bytes(_sha512(prefix + msg), "little") % L
    r_enc = _point_compress(_point_mul(r, _B))
    k = int.from_bytes(_sha512(r_enc + pub + msg), "little") % L
    s = (r + k * a) % L
    return r_enc + int.to_bytes(s, 32, "little")


def verify(pubkey: bytes, msg: bytes, sig: bytes) -> bool:
    """Verify a raw 64-byte signature against a raw 32-byte public key."""
    if not isinstance(pubkey, (bytes, bytearray)) or len(pubkey) != 32:
        return False
    if not isinstance(sig, (bytes, bytearray)) or len(sig) != 64:
        return False
    if not isinstance(msg, (bytes, bytearray)):
        return False
    pubkey = bytes(pubkey)
    sig = bytes(sig)
    msg = bytes(msg)
    s = int.from_bytes(sig[32:], "little")
    if s >= L:
        return False
    try:
        a = _point_decompress(pubkey)
        r = _point_decompress(sig[:32])
    except ValueError:
        return False
    k = int.from_bytes(_sha512(sig[:32] + pubkey + msg), "little") % L
    return _point_equal(_point_mul(s, _B), _point_add(r, _point_mul(k, a)))
