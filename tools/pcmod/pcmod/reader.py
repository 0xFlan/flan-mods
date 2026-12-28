"""Bounds-checked byte reading and integer arithmetic helpers.

Every read takes an explicit error code (default PE_TRUNCATED) and raises
PcmodError instead of returning partial data.
"""

from __future__ import annotations

import struct
from typing import Union

from .errors import PcmodError

BytesLike = Union[bytes, bytearray, memoryview]


class Reader:
    """A cursor over a bytes-like buffer with overflow-safe bounds checks."""

    __slots__ = ("_data", "_len", "_pos", "error_code")

    def __init__(
        self,
        data: BytesLike,
        *,
        error_code: str = "PE_TRUNCATED",
        start: int = 0,
    ) -> None:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes-like")
        self._data = bytes(data)
        self._len = len(self._data)
        if not isinstance(error_code, str) or not error_code:
            raise ValueError("error_code must be a non-empty string")
        self.error_code = error_code
        if not isinstance(start, int) or isinstance(start, bool):
            raise PcmodError(error_code, "invalid reader start")
        if start < 0 or start > self._len:
            raise PcmodError(error_code, "reader start is outside the buffer")
        self._pos = start

    def __len__(self) -> int:
        return self._len

    @property
    def data(self) -> bytes:
        return self._data

    def tell(self) -> int:
        return self._pos

    def remaining(self) -> int:
        return self._len - self._pos

    def seek(self, pos: int) -> int:
        if not isinstance(pos, int) or isinstance(pos, bool) or pos < 0 or pos > self._len:
            raise PcmodError(self.error_code, f"seek position {pos!r} is outside the buffer")
        self._pos = pos
        return self._pos

    def _check(self, offset: int, size: int) -> int:
        if (
            not isinstance(offset, int)
            or isinstance(offset, bool)
            or not isinstance(size, int)
            or isinstance(size, bool)
            or offset < 0
            or size < 0
        ):
            raise PcmodError(self.error_code, "negative or non-integer range")
        end = offset + size
        if end < offset or end > self._len:
            raise PcmodError(
                self.error_code,
                f"read of {size} bytes at offset {offset} is outside the buffer ({self._len} bytes)",
            )
        return end

    def slice(self, offset: int, size: int) -> bytes:
        """Return bytes [offset, offset + size) without moving the cursor."""
        end = self._check(offset, size)
        return self._data[offset:end]

    def read_at(self, offset: int, size: int) -> bytes:
        """Alias of slice; does not move the cursor."""
        return self.slice(offset, size)

    def read(self, size: int) -> bytes:
        """Read size bytes from the cursor and advance it."""
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise PcmodError(self.error_code, "negative or non-integer read size")
        end = self._check(self._pos, size)
        out = self._data[self._pos : end]
        self._pos = end
        return out

    def _unpack(self, fmt: str, size: int) -> int:
        raw = self.read(size)
        return struct.unpack(fmt, raw)[0]

    def read_u8(self) -> int:
        return self._unpack("<B", 1)

    def read_u16(self) -> int:
        return self._unpack("<H", 2)

    def read_u32(self) -> int:
        return self._unpack("<I", 4)

    def read_u64(self) -> int:
        return self._unpack("<Q", 8)

    def read_cstring(self, max_len: int, *, error_code: str | None = None) -> str:
        """Read a NUL-terminated UTF-8 string of at most max_len bytes.

        The limit includes the NUL terminator, so the text is at most
        max_len - 1 bytes. Bytes from the string through the terminator are
        consumed on success.
        """
        code = self.error_code if error_code is None else error_code
        if not isinstance(max_len, int) or isinstance(max_len, bool) or max_len < 1:
            raise PcmodError(code, "invalid cstring limit")
        limit = min(self._len, self._pos + max_len)
        end = self._pos
        while end < limit and self._data[end] != 0:
            end += 1
        if end >= limit or end >= self._len:
            raise PcmodError(code, "unterminated or over-long string")
        raw = self._data[self._pos : end]
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PcmodError(code, "string is not valid UTF-8") from exc
        self._pos = end + 1
        return text


# Short alias used by some callers.
ByteReader = Reader


def checked_add(a: int, b: int, limit: int, code: str) -> int:
    """Return a + b, or raise if a/b are not non-negative ints or result > limit."""
    if (
        not isinstance(a, int)
        or isinstance(a, bool)
        or not isinstance(b, int)
        or isinstance(b, bool)
        or not isinstance(limit, int)
        or isinstance(limit, bool)
        or a < 0
        or b < 0
        or limit < 0
    ):
        raise PcmodError(code, "invalid operand for checked_add")
    if a > limit or b > limit:
        raise PcmodError(code, f"value exceeds limit {limit}")
    total = a + b
    if total > limit:
        raise PcmodError(code, f"range end {total} exceeds limit {limit}")
    return total


def checked_mul(a: int, b: int, limit: int, code: str) -> int:
    """Return a * b, or raise if non-negative ints fail or result > limit."""
    if (
        not isinstance(a, int)
        or isinstance(a, bool)
        or not isinstance(b, int)
        or isinstance(b, bool)
        or not isinstance(limit, int)
        or isinstance(limit, bool)
        or a < 0
        or b < 0
        or limit < 0
    ):
        raise PcmodError(code, "invalid operand for checked_mul")
    if a != 0 and b > limit // a:
        raise PcmodError(code, f"product {a}*{b} exceeds limit {limit}")
    total = a * b
    if total > limit:
        raise PcmodError(code, f"product {total} exceeds limit {limit}")
    return total


def checked_sub(a: int, b: int, code: str) -> int:
    """Return a - b, or raise if the result would be negative."""
    if (
        not isinstance(a, int)
        or isinstance(a, bool)
        or not isinstance(b, int)
        or isinstance(b, bool)
        or a < 0
        or b < 0
        or b > a
    ):
        raise PcmodError(code, "invalid operand for checked_sub")
    return a - b
