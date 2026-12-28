"""Strict, bounded PE32+ table parsers for the PC mod converter.

SPDX-License-Identifier: MIT

This module reads the tables that are needed to turn a Windows x64 image into
our relocatable package: imports, delay imports, exports, base relocations and
TLS callbacks. It never executes input and never trusts a header field before
checking it. All malformed input ends in a named ``PcmodError`` (see
``docs/contracts/RS-PCMOD.md``). The parsers depend on the read-only
``PeImage`` produced by ``pcmod.pe``.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from .errors import PcmodError
from .limits import (
    MAX_EXPORTS_PER_IMAGE,
    MAX_IMPORTS_PER_IMAGE,
    MAX_RELOCS_PER_IMAGE,
    MAX_TLS_CALLBACKS,
)

# Data directory indexes (PE32+ OptionalHeader.DataDirectory).
DIR_EXPORT = 0
DIR_IMPORT = 1
DIR_BASERELOC = 5
DIR_TLS = 9
DIR_DELAY_IMPORT = 13

_ORDINAL_FLAG64 = 0x8000000000000000
_MAX_NAME = 255
_DELAY_UNPARSED = "DELAY_IMPORT_UNPARSED"


@dataclass
class PeImport:
    """One import slot. ``name`` is set for named imports, ``ordinal`` for ordinal ones."""

    iat_rva: int
    dll: str
    name: str | None
    ordinal: int | None
    delay: bool = False


@dataclass
class PeExport:
    """One non-forwarded export entry. ``name`` is empty for ordinal-only entries."""

    rva: int
    name: str
    ordinal: int
    forwarded: bool = False


@dataclass
class PeTls:
    """TLS callbacks as RVAs (never VAs)."""

    callbacks: list[int] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Small bounded helpers


def _in_image(pe, rva: int, size: int) -> bool:
    if rva < 0 or size < 0:
        return False
    return rva + size <= pe.size_of_image


def _try_read(pe, rva: int, size: int) -> bytes | None:
    """Read raw-backed image bytes; return None on any refusal."""

    if not _in_image(pe, rva, size):
        return None
    try:
        return pe.read_rva(rva, size)
    except PcmodError:
        return None


def _unpack(pe, rva: int, fmt: str):
    size = struct.calcsize(fmt)
    raw = _try_read(pe, rva, size)
    if raw is None or len(raw) != size:
        return None
    return struct.unpack(fmt, raw)


def _dir(pe, index: int) -> tuple[int, int]:
    dirs = getattr(pe, "data_dirs", None) or []
    if index < 0 or index >= len(dirs):
        return 0, 0
    entry = dirs[index]
    if hasattr(entry, "rva"):
        return int(entry.rva), int(entry.size)
    return int(entry[0]), int(entry[1])


def _visible_ascii(raw: bytes) -> str | None:
    for b in raw:
        if b < 0x21 or b > 0x7E:
            return None
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError:  # pragma: no cover - guarded above
        return None


def _read_cstr(pe, rva: int, max_len: int = _MAX_NAME) -> str | None:
    """Read a NUL-terminated visible-ASCII string at ``rva`` (max_len bytes).

    Reads bounded chunks (up to 256 bytes) instead of one byte at a time so a
    hostile image with many long import names stays fast. If a chunk crosses
    the end of file-backed section data, the chunk size shrinks until the
    readable part is found; a string that ends at the raw-data boundary still
    parses.
    """

    if rva <= 0 or not _in_image(pe, rva, 1):
        return None
    out = bytearray()
    pos = 0
    max_chunk = 256
    limit = max_len + 1  # characters plus the NUL terminator
    while pos < limit:
        want = min(max_chunk, limit - pos)
        chunk = _try_read(pe, rva + pos, want)
        while chunk is None:
            if want <= 1:
                return None
            want = max(1, want // 2)
            max_chunk = want
            chunk = _try_read(pe, rva + pos, want)
        if chunk is None:  # pragma: no cover - loop above returns or sets chunk
            return None
        nul = chunk.find(0)
        take = chunk if nul < 0 else chunk[:nul]
        for b in take:
            if b < 0x21 or b > 0x7E:
                return None
        if nul >= 0:
            if not out and not take:
                return None
            out.extend(take)
            if not out:
                return None
            try:
                return out.decode("ascii")
            except UnicodeDecodeError:  # pragma: no cover - guarded above
                return None
        if len(out) + len(chunk) > max_len:
            return None  # no terminator inside the limit
        out.extend(chunk)
        pos += len(chunk)
    return None


def _valid_dll(name: str) -> bool:
    if not name or len(name.encode("ascii", "ignore")) != len(name):
        return False
    if any(c in name for c in ('/', '\\', '!', ':', '\0')):
        return False
    return all(0x21 <= ord(c) <= 0x7E for c in name)


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


# ---------------------------------------------------------------------------
# Imports


def _parse_import_thunks(pe, thunk_rva: int, iat_rva: int, dll: str, out: list[PeImport], *, delay: bool) -> None:
    """Append import slots for one descriptor until the zero thunk or a limit."""

    if not _in_image(pe, thunk_rva, 8) or not _in_image(pe, iat_rva, 8):
        raise PcmodError("PE_IMPORT_BAD", "import thunk table is outside the image")
    index = 0
    while True:
        if index >= MAX_IMPORTS_PER_IMAGE:
            raise PcmodError("PE_IMPORT_LIMIT", "import thunk table has no terminator")
        raw = _try_read(pe, thunk_rva + index * 8, 8)
        if raw is None:
            raise PcmodError("PE_IMPORT_BAD", "import thunk lies outside raw data")
        value = struct.unpack("<Q", raw)[0]
        if value == 0:
            return
        if len(out) >= MAX_IMPORTS_PER_IMAGE:
            raise PcmodError("PE_IMPORT_LIMIT", "image has too many imports")
        slot_rva = iat_rva + index * 8
        if not _in_image(pe, slot_rva, 8):
            raise PcmodError("PE_IMPORT_BAD", "import address slot is outside the image")
        if value & _ORDINAL_FLAG64:
            ordinal = value & 0xFFFF
            out.append(PeImport(iat_rva=slot_rva, dll=dll, name=None, ordinal=ordinal, delay=delay))
        else:
            if value > 0xFFFFFFFF:
                raise PcmodError("PE_IMPORT_BAD", "import name RVA is not 32-bit")
            # An IMAGE_IMPORT_BY_NAME record is a 2-byte hint followed by a
            # NUL-terminated ASCII name.
            name = _read_cstr(pe, value + 2)
            if name is None:
                raise PcmodError("PE_IMPORT_BAD", "bad import name")
            out.append(PeImport(iat_rva=slot_rva, dll=dll, name=name, ordinal=None, delay=delay))
        index += 1


def parse_imports(pe) -> list[PeImport]:
    """Parse the normal import directory (data directory 1)."""

    dir_rva, dir_size = _dir(pe, DIR_IMPORT)
    if dir_rva == 0 or dir_size == 0:
        return []
    if dir_rva + dir_size > pe.size_of_image or dir_size < 20:
        raise PcmodError("PE_IMPORT_BAD", "import directory is outside the image")

    imports: list[PeImport] = []
    count = dir_size // 20
    terminated = False
    for i in range(count):
        off = dir_rva + i * 20
        fields = _unpack(pe, off, "<IIIII")
        if fields is None:
            raise PcmodError("PE_IMPORT_BAD", "import descriptor is unreadable")
        oft, _stamp, _forwarder, name_rva, ft = fields
        if oft == 0 and name_rva == 0 and ft == 0:
            terminated = True
            break
        if name_rva == 0 or ft == 0:
            raise PcmodError("PE_IMPORT_BAD", "import descriptor is missing a DLL name or IAT")
        dll = _read_cstr(pe, name_rva)
        if dll is None or not _valid_dll(dll):
            raise PcmodError("PE_IMPORT_BAD", "bad import DLL name")
        thunk_rva = oft if oft != 0 else ft
        _parse_import_thunks(pe, thunk_rva, ft, dll, imports, delay=False)
    if not terminated:
        raise PcmodError("PE_IMPORT_BAD", "import directory has no zero terminator")
    return imports


def parse_delay_imports(pe) -> tuple[list[PeImport], list[str]]:
    """Parse the delay-import directory (data directory 13).

    A malformed or legacy (non-RVA) directory is not fatal: the caller gets an
    empty list and ``DELAY_IMPORT_UNPARSED``, which marks the image not
    loadable. Valid descriptors are returned with ``delay=True``.
    """

    dir_rva, dir_size = _dir(pe, DIR_DELAY_IMPORT)
    if dir_rva == 0 or dir_size == 0:
        return [], []
    if dir_rva + dir_size > pe.size_of_image or dir_size < 32:
        return [], [_DELAY_UNPARSED]

    out: list[PeImport] = []
    try:
        count = dir_size // 32
        terminated = False
        for i in range(count):
            off = dir_rva + i * 32
            fields = _unpack(pe, off, "<IIIIIIII")
            if fields is None:
                return [], [_DELAY_UNPARSED]
            attrs, dll_rva, _hmod, iat_rva, int_rva, _bound, _unload, _stamp = fields
            if attrs == 0 and dll_rva == 0 and iat_rva == 0 and int_rva == 0:
                terminated = True
                break
            if not (attrs & 1):  # only RVA-based delay descriptors are supported
                return [], [_DELAY_UNPARSED]
            if dll_rva == 0 or iat_rva == 0:
                return [], [_DELAY_UNPARSED]
            dll = _read_cstr(pe, dll_rva)
            if dll is None or not _valid_dll(dll):
                return [], [_DELAY_UNPARSED]
            thunk_rva = int_rva if int_rva != 0 else iat_rva
            before = len(out)
            _parse_import_thunks(pe, thunk_rva, iat_rva, dll, out, delay=True)
            if len(out) == before and int_rva == 0:
                # An empty delay descriptor is tolerated only if it has a terminator.
                raw = _try_read(pe, iat_rva, 8)
                if raw is None or struct.unpack("<Q", raw)[0] != 0:
                    return [], [_DELAY_UNPARSED]
        if not terminated:
            return [], [_DELAY_UNPARSED]
    except PcmodError:
        return [], [_DELAY_UNPARSED]
    return out, []


# ---------------------------------------------------------------------------
# Exports


def parse_exports(pe) -> tuple[list[PeExport], list[str]]:
    """Parse the export directory (data directory 0).

    Forwarded exports are left out and reported as ``PE_FORWARDED_EXPORT``.
    One export record is produced per exported function index; if several
    names alias one function, the lexicographically smallest name is kept.
    """

    dir_rva, dir_size = _dir(pe, DIR_EXPORT)
    if dir_rva == 0 or dir_size == 0:
        return [], []
    if dir_rva + dir_size > pe.size_of_image or dir_size < 40:
        raise PcmodError("PE_EXPORT_BAD", "export directory is outside the image")

    hdr = _unpack(pe, dir_rva, "<IIHHIIIIIII")
    if hdr is None:
        raise PcmodError("PE_EXPORT_BAD", "export directory header is unreadable")
    (_chars, _stamp, _maj, _min, _name_rva, base, num_funcs, num_names,
     addr_funcs, addr_names, addr_ordinals) = hdr
    if num_funcs > MAX_EXPORTS_PER_IMAGE or num_names > MAX_EXPORTS_PER_IMAGE:
        raise PcmodError("PE_EXPORT_LIMIT", "export table is too large")
    if num_funcs == 0:
        return [], []
    if base > 0xFFFF or base + num_funcs - 1 > 0xFFFF:
        raise PcmodError("PE_EXPORT_BAD", "export ordinal range is not 16-bit")

    func_bytes = num_funcs * 4
    name_bytes = num_names * 4
    ord_bytes = num_names * 2
    if (_try_read(pe, addr_funcs, func_bytes) is None
            or (num_names and _try_read(pe, addr_names, name_bytes) is None)
            or (num_names and _try_read(pe, addr_ordinals, ord_bytes) is None)):
        raise PcmodError("PE_EXPORT_BAD", "export arrays are outside raw data")
    funcs_raw = _try_read(pe, addr_funcs, func_bytes)
    if funcs_raw is None:
        raise PcmodError("PE_EXPORT_BAD", "export function table is unreadable")
    funcs = struct.unpack(f"<{num_funcs}I", funcs_raw)

    names_for: dict[int, list[str]] = {}
    for i in range(num_names):
        raw_name = _try_read(pe, addr_names + i * 4, 4)
        raw_ord = _try_read(pe, addr_ordinals + i * 2, 2)
        if raw_name is None or raw_ord is None:
            raise PcmodError("PE_EXPORT_BAD", "export name table is unreadable")
        name_rva = struct.unpack("<I", raw_name)[0]
        ordinal_index = struct.unpack("<H", raw_ord)[0]
        if ordinal_index >= num_funcs:
            raise PcmodError("PE_EXPORT_BAD", "export name ordinal index is out of range")
        name = _read_cstr(pe, name_rva)
        if name is None:
            raise PcmodError("PE_EXPORT_BAD", "bad export name")
        names_for.setdefault(ordinal_index, []).append(name)

    out: list[PeExport] = []
    warnings: list[str] = []
    for index, fn_rva in enumerate(funcs):
        if fn_rva == 0:
            continue
        if fn_rva >= pe.size_of_image:
            raise PcmodError("PE_EXPORT_BAD", "export function RVA is outside the image")
        if dir_rva <= fn_rva < dir_rva + dir_size:
            warnings.append("PE_FORWARDED_EXPORT")
            continue
        names = names_for.get(index, [])
        name = min(names) if names else ""
        ordinal = base + index
        out.append(PeExport(rva=fn_rva, name=name, ordinal=ordinal, forwarded=False))

    out.sort(key=lambda e: (e.ordinal, e.rva, e.name))
    return out, _dedupe(warnings)


# ---------------------------------------------------------------------------
# Base relocations


def parse_relocs(pe) -> tuple[list[int], list[str]]:
    """Parse base relocations (data directory 5).

    Only type 0 padding and IMAGE_REL_BASED_DIR64 (10) are accepted. Anything
    else is ``PE_RELOC_UNSUPPORTED``. The result is sorted and deduplicated.
    """

    dir_rva, dir_size = _dir(pe, DIR_BASERELOC)
    if dir_rva == 0 or dir_size == 0:
        return [], []
    if dir_rva + dir_size > pe.size_of_image or dir_size < 8:
        raise PcmodError("PE_RELOC_BOUNDS", "base relocation directory is outside the image")

    end = dir_rva + dir_size
    offset = dir_rva
    relocs: list[int] = []
    while offset < end:
        if end - offset < 8:
            raise PcmodError("PE_RELOC_BOUNDS", "truncated base relocation block header")
        hdr = _unpack(pe, offset, "<II")
        if hdr is None:
            raise PcmodError("PE_RELOC_BOUNDS", "base relocation block header is unreadable")
        page_rva, block_size = hdr
        if block_size < 8 or block_size % 4 != 0 or offset + block_size > end:
            raise PcmodError("PE_RELOC_BOUNDS", "invalid base relocation block size")
        if page_rva >= pe.size_of_image:
            raise PcmodError("PE_RELOC_BOUNDS", "base relocation page is outside the image")
        entries = (block_size - 8) // 2
        raw = _try_read(pe, offset + 8, block_size - 8)
        if raw is None:
            raise PcmodError("PE_RELOC_BOUNDS", "base relocation block is outside raw data")
        for i in range(entries):
            entry = struct.unpack_from("<H", raw, i * 2)[0]
            typ = entry >> 12
            if typ == 0:
                continue
            if typ != 10:  # IMAGE_REL_BASED_DIR64
                raise PcmodError("PE_RELOC_UNSUPPORTED", f"unsupported base relocation type {typ}")
            if len(relocs) >= MAX_RELOCS_PER_IMAGE:
                raise PcmodError("PE_RELOC_LIMIT", "image has too many base relocations")
            rva = page_rva + (entry & 0x0FFF)
            if not _in_image(pe, rva, 8):
                raise PcmodError("PE_RELOC_BOUNDS", "DIR64 relocation target is outside the image")
            relocs.append(rva)
        offset += block_size
    relocs = sorted(set(relocs))
    if len(relocs) > MAX_RELOCS_PER_IMAGE:
        raise PcmodError("PE_RELOC_LIMIT", "image has too many base relocations")
    return relocs, []


# ---------------------------------------------------------------------------
# TLS


def parse_tls(pe) -> tuple[list[int], list[str]]:
    """Parse the TLS directory (data directory 9) and return callback RVAs.

    Callback VAs are converted with ``image_base``; anything outside the image
    is rejected. The runtime reports the callbacks but never calls them.
    """

    dir_rva, dir_size = _dir(pe, DIR_TLS)
    if dir_rva == 0 or dir_size == 0:
        return [], []
    if dir_rva + dir_size > pe.size_of_image or dir_size < 40:
        raise PcmodError("PE_TLS_BAD", "TLS directory is outside the image")
    fields = _unpack(pe, dir_rva, "<QQQQII")
    if fields is None:
        raise PcmodError("PE_TLS_BAD", "TLS directory is unreadable")
    start_raw, end_raw, addr_index, addr_callbacks, _zero_fill, _chars = fields
    image_base = int(pe.image_base)
    size = int(pe.size_of_image)

    # Validate the image-relative fields that are present. Zero is allowed for
    # unused fields; any non-zero VA must sit inside this image.
    def _va_in_image(va: int) -> bool:
        return va == 0 or (image_base <= va < image_base + size)

    if not _va_in_image(start_raw) or not _va_in_image(end_raw) or not _va_in_image(addr_index):
        raise PcmodError("PE_TLS_BAD", "TLS data address is outside the image")
    if start_raw and end_raw and end_raw < start_raw:
        raise PcmodError("PE_TLS_BAD", "TLS raw data range is inverted")
    if end_raw - image_base > size:
        raise PcmodError("PE_TLS_BAD", "TLS raw data ends outside the image")
    if addr_index and addr_index - image_base + 8 > size:
        raise PcmodError("PE_TLS_BAD", "TLS index is outside the image")

    if addr_callbacks == 0:
        return [], []
    if addr_callbacks < image_base:
        raise PcmodError("PE_TLS_BAD", "TLS callback table is outside the image")
    cb_rva = addr_callbacks - image_base
    if cb_rva + 8 > size:
        raise PcmodError("PE_TLS_BAD", "TLS callback table is outside the image")

    callbacks: list[int] = []
    for i in range(MAX_TLS_CALLBACKS + 1):
        raw = _try_read(pe, cb_rva + i * 8, 8)
        if raw is None:
            raise PcmodError("PE_TLS_BAD", "TLS callback table is outside raw data")
        va = struct.unpack("<Q", raw)[0]
        if va == 0:
            return callbacks, []
        if i >= MAX_TLS_CALLBACKS:
            raise PcmodError("PE_TLS_LIMIT", "image has too many TLS callbacks")
        if va < image_base or va - image_base >= size:
            raise PcmodError("PE_TLS_BAD", "TLS callback is outside the image")
        callbacks.append(va - image_base)
    raise PcmodError("PE_TLS_LIMIT", "image has too many TLS callbacks")  # pragma: no cover


__all__ = [
    "PeImport",
    "PeExport",
    "PeTls",
    "parse_imports",
    "parse_delay_imports",
    "parse_exports",
    "parse_relocs",
    "parse_tls",
]
