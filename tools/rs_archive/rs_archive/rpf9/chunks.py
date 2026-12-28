"""Entry body storage: 16-zero lead, stored / raw-DEFLATE, size ceilings."""

from __future__ import annotations

import zlib

from ..errors import FormatError, RefusalError
from .toc import CODEC_RAW_DEFLATE, CODEC_STORED, KNOWN_CODECS

LEAD_ZERO_BYTES = 16
MAX_DECODED_BYTES = 64 * 1024 * 1024


def raw_deflate(payload: bytes) -> bytes:
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("payload must be bytes")
    comp = zlib.compressobj(9, zlib.DEFLATED, -15)
    return comp.compress(bytes(payload)) + comp.flush()


def raw_inflate(data: bytes, expected_len: int, *, max_output: int = MAX_DECODED_BYTES) -> bytes:
    if expected_len < 0 or expected_len > max_output:
        raise FormatError(f"decoded size {expected_len} exceeds cap {max_output}")
    dec = zlib.decompressobj(-15)
    try:
        out = dec.decompress(data, expected_len + 1)
        if len(out) > expected_len:
            raise FormatError("raw DEFLATE output exceeds declared decoded size")
        out += dec.flush()
    except zlib.error as exc:
        raise FormatError(f"raw DEFLATE decode failed: {exc}") from exc
    if len(out) != expected_len:
        raise FormatError(f"raw DEFLATE decoded size {len(out)} != declared {expected_len}")
    if not dec.eof:
        raise FormatError("raw DEFLATE stream is truncated")
    if dec.unconsumed_tail:
        raise FormatError("raw DEFLATE stream has unconsumed input")
    if any(dec.unused_data):
        raise FormatError("non-zero bytes after raw DEFLATE stream")
    return out


def check_lead(body: bytes) -> None:
    if len(body) < LEAD_ZERO_BYTES:
        raise FormatError("entry body shorter than the 16-byte zero lead")
    if any(body[:LEAD_ZERO_BYTES]):
        raise FormatError("entry body does not start with 16 zero bytes")


def encode_body(payload: bytes, codec: int, decoded_size: int) -> bytes:
    """Encode payload (without padding); caller checks the stored-size ceiling."""
    if codec not in KNOWN_CODECS:
        raise FormatError(f"unsupported codec {codec}")
    if len(payload) != decoded_size:
        raise FormatError("payload length != decoded_size")
    lead = b"\x00" * LEAD_ZERO_BYTES
    if codec == CODEC_STORED:
        return lead + payload
    return lead + raw_deflate(payload)


def decode_body(
    body: bytes, codec: int, decoded_size: int, *, max_output: int = MAX_DECODED_BYTES
) -> bytes:
    check_lead(body)
    if codec == CODEC_STORED:
        payload = body[LEAD_ZERO_BYTES:]
        if len(payload) != decoded_size:
            raise FormatError(
                f"stored row length {len(payload)} != decoded size {decoded_size}"
            )
        return payload
    if codec == CODEC_RAW_DEFLATE:
        return raw_inflate(body[LEAD_ZERO_BYTES:], decoded_size, max_output=max_output)
    raise FormatError(f"unsupported codec {codec}")


def build_row_body(payload: bytes, codec: int, decoded_size: int, stored_size: int) -> bytes:
    """Build a replacement body for a fixed row ceiling (P0 same-size rule).

    The 16-zero lead is preserved. For raw DEFLATE, a compressed stream that
    is shorter than the fixed row ceiling is zero-padded to the original
    stored size; the reader ignores zero trailing padding. A stream larger
    than the ceiling is refused with SIZE_CEILING.
    """
    if stored_size < LEAD_ZERO_BYTES:
        raise RefusalError("SIZE_CEILING", "row stored size is smaller than the 16-byte lead")
    try:
        candidate = encode_body(payload, codec, decoded_size)
    except FormatError as exc:
        raise RefusalError("SIZE_CEILING", str(exc)) from exc
    if codec == CODEC_STORED:
        if len(candidate) != stored_size:
            raise RefusalError(
                "SIZE_CEILING",
                f"stored row needs {len(candidate)} bytes but row has {stored_size}",
            )
        return candidate
    if len(candidate) > stored_size:
        raise RefusalError(
            "SIZE_CEILING",
            f"raw-DEFLATE body needs {len(candidate)} bytes but row ceiling is {stored_size}",
        )
    return candidate + b"\x00" * (stored_size - len(candidate))
