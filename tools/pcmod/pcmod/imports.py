"""Import key normalization and compatibility classification for rs-pcmod.

Import keys have the form ``dll!FunctionName`` or ``dll!#ordinal`` (see
docs/contracts/RS-PCMOD.md, section 3.1):

- ``dll`` is ASCII lowercase with one trailing ``.dll`` removed.
- ``FunctionName`` is the exact ASCII import name from the PE (case kept).
- ``#ordinal`` is a decimal ordinal without leading zeros.

The compatibility database (``compat_db.json``, format
``rs-pcmod-compat/1``) maps lowercase names to shim groups. Lookups compare
``key.lower()`` and try only explicit, documented DLL aliases. Content in the
database is name data only; no code is loaded or executed here.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .errors import PcmodError
from .limits import COMPAT_FORMAT, MAX_KEY_BYTES

COMPAT_DB_PATH = Path(__file__).resolve().with_name("compat_db.json")
_DLL_PART_RE = re.compile(r"^[a-z0-9_][a-z0-9_.+-]*$")

# DLL names that are equivalent for classification. Values are tried in order
# after the importing DLL itself. These cover the Windows API-set CRT forwarders
# and the kernel32/kernelbase and ucrtbase/msvcrt pairs that the database lists
# with the same names.
_DLL_ALIASES: dict[str, tuple[str, ...]] = {
    "kernel32": ("kernelbase",),
    "kernelbase": ("kernel32",),
    "ucrtbase": ("msvcrt",),
    "msvcrt": ("ucrtbase",),
}

# Pseudo DLL names used for the game-facing APIs (ViceHook and VISE).
_PSEUDO_DLLS = ("vicehook", "vise")

_db_cache: dict[str, Any] | None = None


def _is_ascii_printable(text: str) -> bool:
    """True when every character is visible ASCII (0x21..0x7e)."""

    return all(0x21 <= ord(ch) <= 0x7E for ch in text)


def normalize_dll(dll: str) -> str:
    """Normalize a DLL name to its lowercase key prefix without ``.dll``.

    Raises PcmodError('PE_IMPORT_BAD') for empty or unsafe names.
    """

    if not isinstance(dll, str) or not dll:
        raise PcmodError("PE_IMPORT_BAD", "DLL name must be a non-empty string")
    if not dll.isascii() or not _is_ascii_printable(dll):
        raise PcmodError("PE_IMPORT_BAD", f"invalid characters in DLL name {dll!r}")
    lowered = dll.lower()
    if lowered.endswith(".dll"):
        lowered = lowered[:-4]
    if len(lowered) > MAX_KEY_BYTES:
        raise PcmodError("PE_IMPORT_BAD", "DLL name is too long")
    # The manifest import-key grammar is the single rule for DLL names.
    if _DLL_PART_RE.fullmatch(lowered) is None:
        raise PcmodError("PE_IMPORT_BAD", f"bad DLL name in import {dll!r}")
    return lowered


def make_key(dll: str, name: str | None, ordinal: int | None) -> str:
    """Build the canonical import key for one import entry.

    Exactly one of ``name`` or ``ordinal`` must be given. ``ordinal`` must be
    an integer in 0..65535. Raises PcmodError('PE_IMPORT_BAD') on bad input.
    """

    dll_part = normalize_dll(dll)
    if (name is None) == (ordinal is None):
        raise PcmodError("PE_IMPORT_BAD", "import needs exactly one of name or ordinal")
    if ordinal is not None:
        if isinstance(ordinal, bool) or not isinstance(ordinal, int):
            raise PcmodError("PE_IMPORT_BAD", "import ordinal must be an integer")
        if ordinal < 0 or ordinal > 0xFFFF:
            raise PcmodError("PE_IMPORT_BAD", f"import ordinal out of range: {ordinal}")
        func_part = f"#{ordinal}"
    else:
        assert name is not None
        if not isinstance(name, str) or not name:
            raise PcmodError("PE_IMPORT_BAD", "import name must be a non-empty string")
        if not _is_ascii_printable(name) or "!" in name:
            raise PcmodError("PE_IMPORT_BAD", f"invalid characters in import name {name!r}")
        func_part = name
    key = f"{dll_part}!{func_part}"
    if len(key) > MAX_KEY_BYTES:
        raise PcmodError("PE_IMPORT_BAD", "import key is too long")
    return key


def _load_db() -> dict[str, Any]:
    """Load and validate compat_db.json once. Raises PcmodError('INTERNAL')."""

    global _db_cache
    if _db_cache is not None:
        return _db_cache
    try:
        with COMPAT_DB_PATH.open("r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError) as exc:
        raise PcmodError("INTERNAL", f"cannot read compatibility database: {exc}") from exc
    if not isinstance(raw, dict) or raw.get("format") != COMPAT_FORMAT:
        raise PcmodError("INTERNAL", "compatibility database has a bad format marker")
    dlls = raw.get("dlls")
    vicehook = raw.get("vicehook")
    vise = raw.get("vise")
    if not isinstance(dlls, dict) or not isinstance(vicehook, dict) or not isinstance(vise, dict):
        raise PcmodError("INTERNAL", "compatibility database is missing tables")
    for table in (vicehook, vise):
        for key, value in table.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise PcmodError("INTERNAL", "compatibility database has non-string entries")
    for dll_table in dlls.values():
        if not isinstance(dll_table, dict):
            raise PcmodError("INTERNAL", "compatibility database DLL table is not an object")
        for key, value in dll_table.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise PcmodError("INTERNAL", "compatibility database has non-string entries")
    _db_cache = raw
    return raw


def _split_key(key: str) -> tuple[str, str]:
    """Split and validate an import key into (dll_without_dll, function part)."""

    if not isinstance(key, str) or "!" not in key:
        raise PcmodError("PE_IMPORT_BAD", f"invalid import key {key!r}")
    dll_part, func_part = key.split("!", 1)
    if not dll_part or not func_part:
        raise PcmodError("PE_IMPORT_BAD", f"invalid import key {key!r}")
    if len(key) > MAX_KEY_BYTES:
        raise PcmodError("PE_IMPORT_BAD", "import key is too long")
    if not _is_ascii_printable(dll_part) or not _is_ascii_printable(func_part):
        raise PcmodError("PE_IMPORT_BAD", f"invalid characters in import key {key!r}")
    if not dll_part.isascii():
        raise PcmodError("PE_IMPORT_BAD", f"invalid DLL in import key {key!r}")
    dll_norm = dll_part.lower()
    if dll_norm.endswith(".dll"):
        dll_norm = dll_norm[:-4]
    if _DLL_PART_RE.fullmatch(dll_norm) is None:
        raise PcmodError("PE_IMPORT_BAD", f"bad DLL in import key {key!r}")
    return dll_norm, func_part


def lookup_group(key: str) -> str:
    """Return the shim group for an import key, or '' when it is unknown."""

    dll_part, func_part = _split_key(key)
    db = _load_db()
    func_lower = func_part.lower()

    if dll_part in _PSEUDO_DLLS:
        return str(db[dll_part].get(func_lower, ""))

    dlls = db["dlls"]
    candidates: list[str] = []
    first = f"{dll_part}.dll"
    if first in dlls:
        candidates.append(first)
    if dll_part in dlls:
        candidates.append(dll_part)
    for alias in _DLL_ALIASES.get(dll_part, ()):
        alias_name = f"{alias}.dll" if not alias.endswith(".dll") else alias
        if alias_name in dlls and alias_name not in candidates:
            candidates.append(alias_name)
    # Windows API-set CRT forwarders (api-ms-win-crt-*.dll) resolve to the
    # universal CRT. Only the prefix is mapped; unknown suffixes stay unknown.
    if dll_part.startswith("api-ms-win-crt-"):
        for alias_name in ("ucrtbase.dll", "msvcrt.dll"):
            if alias_name in dlls and alias_name not in candidates:
                candidates.append(alias_name)
    # API-set synchronization forwarders resolve to kernelbase/kernel32.
    if dll_part.startswith("api-ms-win-core-synch-"):
        for alias_name in ("kernelbase.dll", "kernel32.dll"):
            if alias_name in dlls and alias_name not in candidates:
                candidates.append(alias_name)

    for candidate in candidates:
        group = dlls[candidate].get(func_lower)
        if isinstance(group, str) and group:
            return group
    return ""


def classify_key(key: str) -> tuple[str, bool]:
    """Return ``(group, covered)`` for an import key.

    ``covered`` is True only for a real shim group. Stub-only names (groups
    ending in ``.absent``) count as uncovered so the converter never claims
    they are supported.
    """

    group = lookup_group(key)
    if not group_supported(group):
        return "", False
    return group, True


def is_known_import(
    dll: str,
    name: str | None = None,
    ordinal: int | None = None,
) -> bool:
    """Convenience wrapper: True when the normalized import key is in the DB."""

    return classify_key(make_key(dll, name, ordinal))[1]


def group_supported(group: str) -> bool:
    """True for a real shim group; False for '' and stub-only '*.absent'."""

    return bool(group) and not group.endswith(".absent")
