"""Synthetic PE32+ (x86-64) builder for rs-pcmod tests.

Builds small, valid Windows PE images in memory so tests never commit
binaries. The layout follows docs/contracts/RS-PCMOD.md:

- PE32+ optional header (magic 0x20b), COFF machine 0x8664.
- Default sections (section_alignment=0x1000, file_alignment=0x200):
    .text   RVA 0x1000, vsize 0x1000, raw 0x200, byte 0xC3 (RX | code)
    .rdata  RVA 0x2000, vsize up to 0x800, generated tables (R)
    .data   RVA 0x2800, vsize 0x800, 0x100 zero bytes + reloc targets (RW)
- e_lfanew = 0x80. SizeOfHeaders = align_up(end of section table, file_alignment).

Supported inputs:
- imports: [(dll, [name, "#ordinal", ...]), ...] or {dll: [...]}.
- delay_imports: same shape as imports (RVA-based descriptors).
- exports: list of (name, rva) or (name, ordinal, rva) tuples / dicts
  {"name", "ordinal", "rva"}, or {"name": dll_name, "functions": [...]}.
  An empty or None name makes an ordinal-only export. Missing ordinals are
  assigned from 1 upward.
- relocs: list of RVAs for DIR64 entries. reloc_types: optional list of
  relocation type numbers; if given without relocs, targets default to
  .data (DEFAULT_DATA_RVA + 8*i). Default: no relocation directory.
- tls_callbacks: list of RVAs. Passing a list (even empty) creates a TLS
  directory with a zero-terminated callback VA array.

No external packages and no file I/O are needed.
"""

from __future__ import annotations

import struct
from collections.abc import Mapping, Sequence
from typing import Any

MACHINE_X64 = 0x8664
PE32PLUS_MAGIC = 0x20B

IMAGE_FILE_RELOCS_STRIPPED = 0x0001
IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002
IMAGE_FILE_LARGE_ADDRESS_AWARE = 0x0020
IMAGE_FILE_DLL = 0x2000

SECTION_CODE = 0x60000020  # CNT_CODE | MEM_EXECUTE | MEM_READ
SECTION_RDATA = 0x40000040  # CNT_INITIALIZED_DATA | MEM_READ
SECTION_DATA = 0xC0000040  # CNT_INITIALIZED_DATA | MEM_READ | MEM_WRITE

SCN_CNT_CODE = 0x00000020
SCN_CNT_INITIALIZED_DATA = 0x00000040
SCN_CNT_UNINITIALIZED_DATA = 0x00000080
SCN_MEM_EXECUTE = 0x20000000
SCN_MEM_READ = 0x40000000
SCN_MEM_WRITE = 0x80000000

DIR_EXPORT = 0
DIR_IMPORT = 1
DIR_BASERELOC = 5
DIR_TLS = 9
DIR_DELAY_IMPORT = 13
NUM_DATA_DIRS = 16

REL_BASED_DIR64 = 10

DEFAULT_E_LFANEW = 0x80
DEFAULT_TEXT_RVA = 0x1000
DEFAULT_RDATA_RVA = 0x2000
DEFAULT_DATA_RVA = 0x2800
DEFAULT_TEXT_VSIZE = 0x1000
DEFAULT_RDATA_VSIZE = 0x800
DEFAULT_DATA_VSIZE = 0x800
DEFAULT_DATA_BYTES = 0x100
DEFAULT_ENTRY_RVA = 0x1000

_ORDINAL_FLAG64 = 1 << 63
_MASK64 = (1 << 64) - 1


def _align_up(value: int, align: int) -> int:
    if align <= 0 or (align & (align - 1)) != 0:
        raise ValueError(f"alignment must be a power of two, got {align}")
    return (value + align - 1) & ~(align - 1)


def _ascii(text: str, what: str) -> bytes:
    if isinstance(text, bytes):
        raw = text
    else:
        try:
            raw = str(text).encode("ascii")
        except UnicodeEncodeError as exc:
            raise ValueError(f"{what} must be ASCII: {text!r}") from exc
    if b"\0" in raw:
        raise ValueError(f"{what} must not contain NUL")
    return raw


def _normalize_imports(imports: Any) -> list[tuple[str, list[tuple[str | None, int | None]]]]:
    """Return [(dll, [(name, ordinal), ...])]. Exactly one of name/ordinal is set."""
    if not imports:
        return []
    if isinstance(imports, Mapping):
        pairs = list(imports.items())
    else:
        pairs = list(imports)
    result: list[tuple[str, list[tuple[str | None, int | None]]]] = []
    for item in pairs:
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            raise ValueError("imports entries must be (dll, [functions]) pairs")
        dll, funcs = item
        dll_raw = _ascii(dll, "DLL name")
        if not dll_raw:
            raise ValueError("DLL name must not be empty")
        if isinstance(funcs, (str, bytes)):
            funcs = [funcs]
        entries: list[tuple[str | None, int | None]] = []
        for f in funcs:
            if isinstance(f, bool):
                raise ValueError("invalid import entry")
            if isinstance(f, int):
                if not 0 <= f <= 0xFFFF:
                    raise ValueError(f"import ordinal out of range: {f}")
                entries.append((None, f))
            else:
                text = _ascii(f, "import name").decode("ascii")
                if text.startswith("#"):
                    digits = text[1:]
                    if not digits.isdigit():
                        raise ValueError(f"bad ordinal import: {text!r}")
                    ordinal = int(digits, 10)
                    if not 0 <= ordinal <= 0xFFFF:
                        raise ValueError(f"import ordinal out of range: {ordinal}")
                    entries.append((None, ordinal))
                elif text:
                    entries.append((text, None))
                else:
                    raise ValueError("import name must not be empty")
        if not entries:
            raise ValueError(f"no imports listed for {dll!r}")
        result.append((dll_raw.decode("ascii"), entries))
    return result


def _normalize_exports(exports: Any) -> tuple[str, list[list[Any]]] | None:
    """Return (export_dll_name, [[name, ordinal, rva], ...]) or None."""
    if exports is None:
        return None
    dll_name = "mod.dll"
    if isinstance(exports, Mapping):
        if "functions" in exports:
            dll_name = str(exports.get("dll_name") or exports.get("name") or "mod.dll")
            raw_entries = list(exports["functions"])
        else:
            raw_entries = [(name, rva) for name, rva in exports.items()]
    else:
        raw_entries = list(exports)
    if not raw_entries:
        return None
    parsed: list[list[Any]] = []
    for entry in raw_entries:
        name: Any
        ordinal: Any
        rva: Any
        if isinstance(entry, Mapping):
            name = entry.get("name", "")
            ordinal = entry.get("ordinal")
            rva = entry["rva"]
        elif isinstance(entry, (tuple, list)):
            if len(entry) == 2:
                name, rva = entry
                ordinal = None
            elif len(entry) == 3:
                name, ordinal, rva = entry
            else:
                raise ValueError("export entry must be (name, rva) or (name, ordinal, rva)")
        else:
            raise ValueError("invalid export entry")
        if name is None:
            name = ""
        name_text = _ascii(name, "export name").decode("ascii")
        rva_i = int(rva)
        if rva_i < 0:
            raise ValueError("export rva must not be negative")
        ord_i = None if ordinal is None else int(ordinal)
        if ord_i is not None and not 0 <= ord_i <= 0xFFFF:
            raise ValueError(f"export ordinal out of range: {ord_i}")
        parsed.append([name_text, ord_i, rva_i])
    used = {p[1] for p in parsed if p[1] is not None}
    nxt = 1
    for p in parsed:
        if p[1] is None:
            while nxt in used:
                nxt += 1
            if nxt > 0xFFFF:
                raise ValueError("too many exports for automatic ordinals")
            p[1] = nxt
            used.add(nxt)
            nxt += 1
    return _ascii(dll_name, "export DLL name").decode("ascii"), parsed


def _normalize_relocs(relocs: Any, reloc_types: Any) -> list[tuple[int, int]]:
    if relocs is None and reloc_types is None:
        return []
    if reloc_types is None:
        rvas = [int(r) for r in relocs]
        types = [REL_BASED_DIR64] * len(rvas)
    elif relocs is None:
        types = [int(t) for t in reloc_types]
        rvas = [DEFAULT_DATA_RVA + 8 * i for i in range(len(types))]
    else:
        rvas = [int(r) for r in relocs]
        types = [int(t) for t in reloc_types]
        if len(rvas) != len(types):
            raise ValueError("relocs and reloc_types must have the same length")
    for rva in rvas:
        if not 0 <= rva < 0x100000000:
            raise ValueError(f"reloc rva out of range: {rva}")
    for kind in types:
        if not 0 <= kind <= 15:
            raise ValueError(f"reloc type out of range: {kind}")
    return list(zip(rvas, types))


def _coerce_sections(sections: Any, image_size: int) -> list[dict[str, Any]]:
    if sections is None:
        return [
            {
                "name": ".text",
                "rva": DEFAULT_TEXT_RVA,
                "vsize": DEFAULT_TEXT_VSIZE,
                "data": bytearray(b"\xC3"),
                "chars": SECTION_CODE,
            },
            {
                "name": ".rdata",
                "rva": DEFAULT_RDATA_RVA,
                "vsize": DEFAULT_RDATA_VSIZE,
                "data": bytearray(),
                "chars": SECTION_RDATA,
            },
            {
                "name": ".data",
                "rva": DEFAULT_DATA_RVA,
                "vsize": DEFAULT_DATA_VSIZE,
                "data": bytearray(DEFAULT_DATA_BYTES),
                "chars": SECTION_DATA,
            },
        ]
    out: list[dict[str, Any]] = []
    for item in sections:
        if isinstance(item, Mapping):
            name = item.get("name", ".sec")
            rva = int(item.get("rva", item.get("virtual_address", 0)))
            data = bytearray(item.get("data", b""))
            vsize = int(item.get("vsize", item.get("virtual_size", _align_up(max(len(data), 1), 0x10))))
            chars = int(item.get("characteristics", item.get("chars", item.get("flags", SECTION_RDATA))))
        elif isinstance(item, (tuple, list)) and len(item) in (3, 4):
            if len(item) == 4:
                name, rva, data, chars = item
            else:
                (name, rva, data), chars = item, SECTION_RDATA
            rva = int(rva)
            data = bytearray(data)
            chars = int(chars)
            vsize = _align_up(max(len(data), 1), 0x10)
        else:
            raise ValueError("section entry must be a mapping or (name, rva, data[, chars])")
        name_text = _ascii(name, "section name").decode("ascii")
        if len(name_text) > 8:
            raise ValueError(f"section name longer than 8 bytes: {name_text!r}")
        if not 0 <= rva < image_size:
            raise ValueError(f"section {name_text} rva outside the image")
        if vsize < 0:
            raise ValueError(f"section {name_text} vsize must not be negative")
        out.append({
            "name": name_text,
            "rva": rva,
            "vsize": vsize,
            "data": data,
            "chars": chars,
        })
    if not out:
        raise ValueError("at least one section is needed")
    return out


class _Rdata:
    """Append-only byte area inside the .rdata section with RVA tracking."""

    def __init__(self, section: dict[str, Any]) -> None:
        self.section = section
        self.base_rva = section["rva"]
        self.data = section["data"]

    def put(self, blob: bytes, align: int = 4) -> int:
        pad = (-len(self.data)) % align
        if pad:
            self.data.extend(b"\0" * pad)
        rva = self.base_rva + len(self.data)
        self.data.extend(blob)
        return rva

    def reserve(self, size: int, align: int = 4) -> int:
        return self.put(b"\0" * size, align)

    def write(self, rva: int, blob: bytes) -> None:
        offset = rva - self.base_rva
        if offset < 0 or offset + len(blob) > len(self.data):
            raise ValueError("write outside .rdata reservation")
        self.data[offset : offset + len(blob)] = blob


def _find_writable(sections: list[dict[str, Any]]) -> dict[str, Any] | None:
    for sec in sections:
        if sec["chars"] & SCN_MEM_WRITE:
            return sec
    return None


def _data_reserve(section: dict[str, Any], size: int, align: int = 8) -> int:
    pad = (-len(section["data"])) % align
    if pad:
        section["data"].extend(b"\0" * pad)
    rva = section["rva"] + len(section["data"])
    section["data"].extend(b"\0" * size)
    if len(section["data"]) > section["vsize"]:
        raise ValueError("section data no longer fits its virtual size")
    return rva


def _build_import_tables(rd: _Rdata, entries: list[tuple[str, list[tuple[str | None, int | None]]]], *, delay: bool) -> tuple[int, int] | None:
    if not entries:
        return None
    n = len(entries)
    desc_size = 32 if delay else 20
    desc_rva = rd.reserve((n + 1) * desc_size, 4)
    for i, (dll, funcs) in enumerate(entries):
        m = len(funcs)
        ilt_rva = rd.reserve((m + 1) * 8, 8)
        iat_rva = rd.reserve((m + 1) * 8, 8)
        thunks: list[int] = []
        for name, ordinal in funcs:
            if name is None:
                assert ordinal is not None
                thunks.append(_ORDINAL_FLAG64 | (ordinal & 0xFFFF))
            else:
                hint_name = struct.pack("<H", 0) + name.encode("ascii") + b"\0"
                thunks.append(rd.put(hint_name, 2))
        thunk_bytes = b"".join(struct.pack("<Q", value) for value in thunks)
        zero_tail = b"\0" * 8
        rd.write(ilt_rva, thunk_bytes + zero_tail)
        rd.write(iat_rva, thunk_bytes + zero_tail)
        dll_rva = rd.put(dll.encode("ascii") + b"\0", 1)
        if delay:
            desc = struct.pack("<8I", 1, dll_rva, 0, iat_rva, ilt_rva, 0, 0, 0)
        else:
            desc = struct.pack("<5I", ilt_rva, 0, 0, dll_rva, iat_rva)
        rd.write(desc_rva + i * desc_size, desc)
    return desc_rva, (n + 1) * desc_size


def _build_exports(rd: _Rdata, exports: tuple[str, list[list[Any]]]) -> tuple[int, int]:
    dll_name, parsed = exports
    ordinals = [p[1] for p in parsed]
    base = min(ordinals)
    if base < 0:
        raise ValueError("export ordinal base must not be negative")
    top = max(ordinals)
    nfunc = top - base + 1
    if nfunc > 0x10000:
        raise ValueError("export ordinal span is too large")
    dir_rva = rd.reserve(40, 4)
    funcs_rva = rd.reserve(4 * nfunc, 4)
    for name, ordinal, rva in parsed:
        rd.write(funcs_rva + 4 * (ordinal - base), struct.pack("<I", rva))
    named = sorted(((p[0], p[1], p[2]) for p in parsed if p[0]), key=lambda row: row[0].encode("ascii"))
    names_rva = 0
    ords_rva = 0
    if named:
        names_rva = rd.reserve(4 * len(named), 4)
        ords_rva = rd.reserve(2 * len(named), 2)
        for idx, (name, ordinal, _rva) in enumerate(named):
            name_rva = rd.put(name.encode("ascii") + b"\0", 1)
            rd.write(names_rva + 4 * idx, struct.pack("<I", name_rva))
            rd.write(ords_rva + 2 * idx, struct.pack("<H", ordinal - base))
    dll_rva = rd.put(dll_name.encode("ascii") + b"\0", 1)
    end_rva = rd.base_rva + len(rd.data)
    directory = struct.pack(
        "<IIHHIIIIIII",
        0,
        0,
        0,
        0,
        dll_rva,
        base,
        nfunc,
        len(named),
        funcs_rva,
        names_rva,
        ords_rva,
    )
    rd.write(dir_rva, directory)
    return dir_rva, end_rva - dir_rva


def build_pe(
    *,
    image_base: int = 0x180000000,
    size_of_image: int = 0x3000,
    entry_rva: int = DEFAULT_ENTRY_RVA,
    section_alignment: int = 0x1000,
    file_alignment: int = 0x200,
    dll: bool = True,
    sections: Any = None,
    imports: Any = None,
    exports: Any = None,
    relocs: Any = None,
    tls_callbacks: Sequence[int] | None = None,
    reloc_types: Any = None,
    delay_imports: Any = None,
) -> bytes:
    """Build one synthetic PE32+ x86-64 image and return its bytes."""
    image_base = int(image_base)
    size_of_image = int(size_of_image)
    entry_rva = int(entry_rva)
    section_alignment = int(section_alignment)
    file_alignment = int(file_alignment)
    if not 0 <= image_base <= _MASK64:
        raise ValueError("image_base out of range")
    if not 1 <= size_of_image <= 64 * 1024 * 1024:
        raise ValueError("size_of_image out of range")
    if not 0 <= entry_rva < size_of_image:
        raise ValueError("entry_rva outside the image")
    _align_up(section_alignment, section_alignment)
    _align_up(file_alignment, file_alignment)

    secs = _coerce_sections(sections, size_of_image)
    secs.sort(key=lambda s: (s["rva"], s["name"]))
    for a, b in zip(secs, secs[1:]):
        if a["rva"] == b["rva"]:
            raise ValueError("sections must not share an RVA")

    imp_entries = _normalize_imports(imports)
    delay_entries = _normalize_imports(delay_imports)
    exp_entries = _normalize_exports(exports)
    reloc_entries = _normalize_relocs(relocs, reloc_types)
    tls_rvas: list[int] | None = None
    if tls_callbacks is not None:
        tls_rvas = [int(r) for r in tls_callbacks]
        for r in tls_rvas:
            if not 0 <= r < size_of_image:
                raise ValueError(f"TLS callback rva outside the image: {r}")

    need_rdata = bool(imp_entries or delay_entries or exp_entries or reloc_entries or tls_rvas is not None)
    rdata_sec = next((s for s in secs if s["name"].lower() == ".rdata"), None)
    if rdata_sec is None and need_rdata:
        top = max(s["rva"] + max(s["vsize"], len(s["data"]), 1) for s in secs)
        new_rva = _align_up(top, 0x1000)
        if new_rva >= size_of_image:
            raise ValueError(".rdata does not fit in size_of_image")
        rdata_sec = {
            "name": ".rdata",
            "rva": new_rva,
            "vsize": min(0x1000, size_of_image - new_rva),
            "data": bytearray(),
            "chars": SECTION_RDATA,
        }
        secs.append(rdata_sec)
        secs.sort(key=lambda s: (s["rva"], s["name"]))
    dirs: list[tuple[int, int]] = [(0, 0)] * NUM_DATA_DIRS
    rd = _Rdata(rdata_sec) if rdata_sec is not None else None

    if rd is not None and exp_entries is not None:
        dirs[DIR_EXPORT] = _build_exports(rd, exp_entries)
    if rd is not None and imp_entries:
        result = _build_import_tables(rd, imp_entries, delay=False)
        assert result is not None
        dirs[DIR_IMPORT] = result
    if rd is not None and delay_entries:
        result = _build_import_tables(rd, delay_entries, delay=True)
        assert result is not None
        dirs[DIR_DELAY_IMPORT] = result
    if rd is not None and tls_rvas is not None:
        callbacks_rva = rd.reserve((len(tls_rvas) + 1) * 8, 8)
        for i, rva in enumerate(tls_rvas):
            rd.write(callbacks_rva + 8 * i, struct.pack("<Q", (image_base + rva) & _MASK64))
        tls_dir_rva = rd.reserve(40, 8)
        writable = _find_writable(secs)
        raw_start_va = 0
        raw_end_va = 0
        index_va = 0
        if writable is not None:
            raw_rva = _data_reserve(writable, 8, 8)
            index_rva = _data_reserve(writable, 8, 4)
            raw_start_va = (image_base + raw_rva) & _MASK64
            raw_end_va = (image_base + raw_rva + 8) & _MASK64
            index_va = (image_base + index_rva) & _MASK64
        rd.write(
            tls_dir_rva,
            struct.pack("<QQQQII", raw_start_va, raw_end_va, index_va, (image_base + callbacks_rva) & _MASK64, 0, 0),
        )
        dirs[DIR_TLS] = (tls_dir_rva, 40)
    if rd is not None and reloc_entries:
        by_page: dict[int, list[tuple[int, int]]] = {}
        for rva, kind in sorted(reloc_entries):
            by_page.setdefault(rva & ~0xFFF, []).append((rva & 0xFFF, kind))
        start_rva = -1
        for page in sorted(by_page):
            items = by_page[page]
            if len(items) % 2:
                items.append((0, 0))
            block = bytearray(struct.pack("<II", page, 8 + 2 * len(items)))
            for offset, kind in items:
                block.extend(struct.pack("<H", ((kind & 0xF) << 12) | (offset & 0xFFF)))
            rva = rd.put(bytes(block), 4)
            if start_rva < 0:
                start_rva = rva
        assert start_rva >= 0
        dirs[DIR_BASERELOC] = (start_rva, rd.base_rva + len(rd.data) - start_rva)

    # Give DIR64 targets in writable sections a valid preferred-base value.
    for rva, kind in reloc_entries:
        if kind != REL_BASED_DIR64:
            continue
        for sec in secs:
            if not (sec["chars"] & SCN_MEM_WRITE):
                continue
            if sec["rva"] <= rva and rva + 8 <= sec["rva"] + sec["vsize"]:
                offset = rva - sec["rva"]
                if len(sec["data"]) < offset + 8:
                    sec["data"].extend(b"\0" * (offset + 8 - len(sec["data"])))
                if not any(sec["data"][offset : offset + 8]):
                    sec["data"][offset : offset + 8] = struct.pack("<Q", (image_base + entry_rva) & _MASK64)
                break

    # Final section sizing and bounds checks.
    for idx, sec in enumerate(secs):
        limit = secs[idx + 1]["rva"] if idx + 1 < len(secs) else size_of_image
        need = max(len(sec["data"]), 1)
        if sec["vsize"] < need:
            sec["vsize"] = _align_up(need, 0x10)
        raw_size = _align_up(len(sec["data"]), file_alignment) if sec["data"] else 0
        span = max(sec["vsize"], raw_size)
        if sec["rva"] + span > size_of_image or sec["rva"] + span > limit:
            raise ValueError(f"section {sec['name']} does not fit within the image or overlaps the next section")

    # File layout.
    nt_offset = DEFAULT_E_LFANEW
    optional_size = 0xF0
    section_table_offset = nt_offset + 4 + 20 + optional_size
    if section_table_offset + 40 * len(secs) > 0x1000:
        raise ValueError("too many sections for the fixture header area")
    headers_size = _align_up(section_table_offset + 40 * len(secs), file_alignment)
    if headers_size > size_of_image:
        raise ValueError("SizeOfHeaders exceeds SizeOfImage")

    raw_offset = headers_size
    for sec in secs:
        raw_size = _align_up(len(sec["data"]), file_alignment) if sec["data"] else 0
        sec["raw_size"] = raw_size
        sec["raw_offset"] = raw_offset if raw_size else 0
        raw_offset += raw_size
    total_size = raw_offset

    buf = bytearray(total_size)
    # DOS header.
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, nt_offset)
    # NT signature + COFF file header.
    buf[nt_offset : nt_offset + 4] = b"PE\0\0"
    coff = nt_offset + 4
    characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE
    if dll:
        characteristics |= IMAGE_FILE_DLL
    struct.pack_into(
        "<HHIIIHH",
        buf,
        coff,
        MACHINE_X64,
        len(secs),
        0,
        0,
        0,
        optional_size,
        characteristics,
    )
    opt = coff + 20
    size_of_code = sum(s["raw_size"] for s in secs if s["chars"] & SCN_CNT_CODE)
    size_of_init = sum(s["raw_size"] for s in secs if s["chars"] & SCN_CNT_INITIALIZED_DATA)
    base_of_code = next((s["rva"] for s in secs if s["chars"] & SCN_CNT_CODE), 0)
    struct.pack_into(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        buf,
        opt,
        PE32PLUS_MAGIC,
        1,
        0,
        size_of_code,
        size_of_init,
        0,
        entry_rva,
        base_of_code,
        image_base,
        section_alignment,
        file_alignment,
        6,
        0,
        0,
        0,
        6,
        0,
        0,
        size_of_image,
        headers_size,
        0,
        3,
        0x8160,
        0x100000,
        0x1000,
        0x100000,
        0x1000,
        0,
        NUM_DATA_DIRS,
    )
    dd_offset = opt + 0x70
    for idx, (rva, size) in enumerate(dirs):
        struct.pack_into("<II", buf, dd_offset + 8 * idx, rva, size)

    sec_table = off = section_table_offset
    for sec in secs:
        name_raw = sec["name"].encode("ascii")[:8].ljust(8, b"\0")
        struct.pack_into(
            "<8sIIIIIIHHI",
            buf,
            off,
            name_raw,
            sec["vsize"],
            sec["rva"],
            sec["raw_size"],
            sec["raw_offset"],
            0,
            0,
            0,
            0,
            sec["chars"],
        )
        off += 40
        if sec["raw_size"]:
            data = bytes(sec["data"])
            buf[sec["raw_offset"] : sec["raw_offset"] + len(data)] = data

    return bytes(buf)


def truncate_pe(data: bytes, keep: int) -> bytes:
    """Return the first keep bytes of a fixture (for truncation tests)."""
    if not isinstance(keep, int):
        raise TypeError("keep must be an int")
    return bytes(data[: max(0, keep)])


def patch_bytes(data: bytes, offset: int, blob: bytes) -> bytes:
    """Return a copy of data with blob written at offset (for corruption tests)."""
    if offset < 0 or offset + len(blob) > len(data):
        raise ValueError("patch outside the buffer")
    out = bytearray(data)
    out[offset : offset + len(blob)] = blob
    return bytes(out)
