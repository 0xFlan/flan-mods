"""Convert one PE32+ image into a flat, relocatable rs-pcmod/1 image.

Implements the converter rules of the ``rs-pcmod/1`` contract
(docs/contracts/RS-PCMOD.md, section 5.2). The input file is parsed only;
nothing in it is executed. The output is a zero-based flat image of
``SizeOfImage`` bytes (PE headers zeroed, sections copied at their RVAs)
plus the manifest metadata: sections, DIR64 relocations, imports, exports
and TLS callbacks.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .errors import PcmodError
from .imports import classify_key, make_key
from .limits import (
    MAX_EXPORTS_PER_IMAGE,
    MAX_IMAGE_SIZE,
    MAX_IMPORTS_PER_IMAGE,
    MAX_KEY_BYTES,
    MAX_NAME_BYTES,
    MAX_RELOCS_PER_IMAGE,
)
from .pe import parse_pe
from .pe_tables import (
    parse_delay_imports,
    parse_exports,
    parse_imports,
    parse_relocs,
    parse_tls,
)

# PE section characteristics -> manifest section flag bits.
_SEC_READ = 0x40000000
_SEC_WRITE = 0x80000000
_SEC_EXECUTE = 0x20000000
_SEC_CODE = 0x00000020
_SEC_INIT_DATA = 0x00000040

_FLAG_R = 1
_FLAG_W = 2
_FLAG_X = 4
_FLAG_CODE = 8
_FLAG_INIT = 16

# Runtime page size used for the W^X page-conflict check.
_PAGE_SIZE = 4096

_UNKNOWN_IMPORT = "UNKNOWN_IMPORT"
_WX_SECTION = "WX_SECTION"
_PE_NO_RELOCS = "PE_NO_RELOCS"
_DELAY_IMPORT_UNPARSED = "DELAY_IMPORT_UNPARSED"


@dataclass
class ConvertedImage:
    """Flat converted image plus its manifest metadata."""

    name: str
    image_size: int
    preferred_base: int
    entry_rva: int
    flags: dict[str, bool]
    sections: list[dict[str, int]] = field(default_factory=list)
    relocs: list[int] = field(default_factory=list)
    tls_callbacks: list[int] = field(default_factory=list)
    imports: list[dict[str, Any]] = field(default_factory=list)
    exports: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    blob: bytes = b""

    def manifest(self) -> dict[str, Any]:
        """Return the manifest image object (without the ``blob`` entry).

        The container adds the blob offset, size and SHA-256.
        """

        return {
            "name": self.name,
            "image_size": self.image_size,
            "preferred_base": self.preferred_base,
            "entry_rva": self.entry_rva,
            "flags": dict(self.flags),
            "sections": [dict(section) for section in self.sections],
            "relocs": list(self.relocs),
            "tls_callbacks": list(self.tls_callbacks),
            "imports": [dict(item) for item in self.imports],
            "exports": [dict(item) for item in self.exports],
        }


def _check_name(name: str) -> None:
    if not isinstance(name, str) or not name:
        raise PcmodError("INPUT_PATH", "image name must be a non-empty string")
    try:
        raw = name.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise PcmodError("INPUT_PATH", "image name is not valid UTF-8") from exc
    if len(raw) > MAX_NAME_BYTES:
        raise PcmodError("INPUT_PATH", f"image name exceeds {MAX_NAME_BYTES} bytes")
    if "/" in name or "\\" in name or "\0" in name:
        raise PcmodError("INPUT_PATH", "image name must not contain path separators")


def _add_warning(warnings: list[str], item: str) -> None:
    if item not in warnings:
        warnings.append(item)


def _section_flags(characteristics: int) -> int:
    flags = 0
    if characteristics & _SEC_READ:
        flags |= _FLAG_R
    if characteristics & _SEC_WRITE:
        flags |= _FLAG_W
    if characteristics & _SEC_EXECUTE:
        flags |= _FLAG_X
    if characteristics & _SEC_CODE:
        flags |= _FLAG_CODE
    if characteristics & _SEC_INIT_DATA:
        flags |= _FLAG_INIT
    return flags


def _in_image(rva: int, size: int, image_size: int) -> bool:
    return isinstance(rva, int) and isinstance(size, int) and rva >= 0 and size >= 0 and rva + size <= image_size


def convert_pe_image(name: str, data: bytes) -> ConvertedImage:
    """Validate and flatten one PE32+ x86-64 image.

    Raises ``PcmodError`` with a contract error code on invalid or
    unsupported input. The returned image is always self-consistent; when a
    compatibility gap exists (uncovered import, W+X page, unparsable delay
    imports) the ``flags["loadable"]`` entry is ``False`` and a warning is
    recorded.
    """

    _check_name(name)
    pe = parse_pe(data)
    image_size = int(pe.size_of_image)
    if image_size < 1 or image_size > MAX_IMAGE_SIZE:
        raise PcmodError("PE_IMAGE_TOO_LARGE", "image size is out of range")

    warnings: list[str] = []
    image = bytearray(image_size)

    # 1. Sections: copy raw data into a zeroed flat image at each RVA and
    #    record protection flags.
    sections: list[dict[str, int]] = []
    for section in pe.sections:
        va = int(section.virtual_address)
        vsize = max(int(section.virtual_size), int(section.raw_size))
        raw_size = int(section.raw_size)
        raw_offset = int(section.raw_offset)
        if va < 0 or va >= image_size or va + max(vsize, 1) > image_size:
            raise PcmodError("PE_SECTION_BOUNDS", f"section {section.name!r} is outside the image")
        if raw_size:
            if raw_offset < 0 or raw_offset + raw_size > len(pe.data) or va + raw_size > image_size:
                raise PcmodError("PE_SECTION_BOUNDS", f"section {section.name!r} raw data is out of bounds")
            image[va : va + raw_size] = pe.data[raw_offset : raw_offset + raw_size]
        sections.append(
            {
                "rva": va,
                "vsize": vsize,
                "flags": _section_flags(int(section.characteristics)),
            }
        )

    # 2. Base relocations. Only type 0 (padding) and DIR64 are accepted by
    #    the table parser; a missing directory is tolerated with a warning.
    reloc_dir = pe.dir(5)
    reloc_warnings: list[str] = []
    if reloc_dir.rva == 0 or reloc_dir.size == 0:
        relocs: list[int] = []
        if pe.image_base == 0:
            raise PcmodError("PE_OPTIONAL", "image has no relocations and ImageBase is zero")
        _add_warning(warnings, _PE_NO_RELOCS)
    else:
        relocs, reloc_warnings = parse_relocs(pe)
    for warning in reloc_warnings:
        _add_warning(warnings, warning)
    for rva in relocs:
        if not _in_image(rva, 8, image_size):
            raise PcmodError("PE_RELOC_BOUNDS", f"DIR64 target 0x{rva:x} is outside the image")
    if len(relocs) > MAX_RELOCS_PER_IMAGE:
        raise PcmodError("PE_RELOC_LIMIT", "image has too many base relocations")
    relocs = sorted(set(relocs))

    # 3. Imports (normal, then delay-load imports).
    normal_imports = parse_imports(pe)
    delay_imports, delay_warnings = parse_delay_imports(pe)
    for warning in delay_warnings:
        _add_warning(warnings, warning)
    all_imports = list(normal_imports) + list(delay_imports)
    if len(all_imports) > MAX_IMPORTS_PER_IMAGE:
        raise PcmodError("PE_IMPORT_LIMIT", "image has too many imports")

    imports: list[dict[str, Any]] = []
    for item in all_imports:
        if not _in_image(int(item.iat_rva), 8, image_size):
            raise PcmodError("PE_IMPORT_BAD", "import IAT slot is outside the image")
        if item.name is None and item.ordinal is None:
            raise PcmodError("PE_IMPORT_BAD", "import has neither a name nor an ordinal")
        key = make_key(item.dll, item.name, item.ordinal)
        if not isinstance(key, str) or not key or len(key.encode("utf-8", "surrogatepass")) > MAX_KEY_BYTES:
            raise PcmodError("PE_IMPORT_BAD", "import key is empty or too long")
        group, covered = classify_key(key)
        imports.append(
            {
                "iat_rva": int(item.iat_rva),
                "key": key,
                "group": group,
                "covered": bool(covered),
            }
        )
        if not covered:
            _add_warning(warnings, f"{_UNKNOWN_IMPORT}: {key}")

    # 4. Exports.
    exports_raw, export_warnings = parse_exports(pe)
    for warning in export_warnings:
        _add_warning(warnings, warning)
    if len(exports_raw) > MAX_EXPORTS_PER_IMAGE:
        raise PcmodError("PE_EXPORT_LIMIT", "image has too many exports")
    exports: list[dict[str, Any]] = []
    for item in exports_raw:
        if not (0 <= item.rva < image_size):
            raise PcmodError("PE_EXPORT_BAD", "export RVA is outside the image")
        exports.append({"rva": int(item.rva), "name": item.name, "ordinal": int(item.ordinal)})

    # 5. TLS metadata and exception directory.
    tls_dir = pe.dir(9)
    has_tls = tls_dir.rva != 0 and tls_dir.size != 0
    tls_callbacks: list[int] = []
    if has_tls:
        callbacks, tls_warnings = parse_tls(pe)
        for warning in tls_warnings:
            _add_warning(warnings, warning)
        for rva in callbacks:
            if not (0 <= rva < image_size):
                raise PcmodError("PE_TLS_BAD", "TLS callback RVA is outside the image")
        tls_callbacks = list(callbacks)

    exc_dir = pe.dir(3)
    has_exceptions = exc_dir.rva != 0 and exc_dir.size != 0

    # 6. Entry point.
    entry_rva = int(pe.entry_rva)
    if entry_rva < 0 or entry_rva >= image_size:
        raise PcmodError("PE_ENTRY", "entry RVA is outside the image")

    # 7. W^X check: a single section with W and X, or one 4 KiB page that
    #    receives write protection from one section and execute protection
    #    from another, makes the image not loadable.
    wx = False
    page_w: set[int] = set()
    page_x: set[int] = set()
    for section in sections:
        flags = section["flags"]
        if flags & _FLAG_W and flags & _FLAG_X:
            wx = True
        if not (flags & _FLAG_W or flags & _FLAG_X):
            continue
        start = section["rva"]
        span = max(section["vsize"], 1)
        first_page = start // _PAGE_SIZE
        last_page = (start + span - 1) // _PAGE_SIZE
        for page in range(first_page, last_page + 1):
            if flags & _FLAG_W:
                page_w.add(page)
            if flags & _FLAG_X:
                page_x.add(page)
    if page_w & page_x:
        wx = True
    if wx:
        _add_warning(warnings, _WX_SECTION)

    # 8. Loadability: every import covered, no W^X conflict, and no
    #    unparsable delay-import directory.
    loadable = (
        all(bool(item["covered"]) for item in imports)
        and _WX_SECTION not in warnings
        and _DELAY_IMPORT_UNPARSED not in warnings
    )

    flags = {
        "has_entry": entry_rva != 0,
        "has_tls": bool(has_tls),
        "has_exceptions": bool(has_exceptions),
        "loadable": bool(loadable),
    }

    return ConvertedImage(
        name=name,
        image_size=image_size,
        preferred_base=int(pe.image_base),
        entry_rva=entry_rva,
        flags=flags,
        sections=sections,
        relocs=relocs,
        tls_callbacks=tls_callbacks,
        imports=imports,
        exports=exports,
        warnings=warnings,
        blob=bytes(image),
    )


__all__ = ["ConvertedImage", "convert_pe_image"]
