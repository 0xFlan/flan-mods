"""Deterministic synthetic x86-64 ELF fixtures for rs_calibrate_1442 tests.

These are our own tiny bytes, never Sony ELF data.  They exist only to exercise
the scanner's ELF parsing, gadget/syscall pattern matching, vtable/GOT
resolution, and refusal paths.
"""

from __future__ import annotations

import struct

# WebKit fixture layout (RX 0x0000..0x2000, RW 0x2000..0x3000)
WK_SIZE = 0x3000
WK_RX_SIZE = 0x2000
WK_GADGET_BASE = 0x200
WK_GADGET_STRIDE = 0x20
WK_RET_RESOLUTION_RVA = 0x1E00
WK_POP_RSI_RESOLUTION_RVA = 0x1E10
WK_EXTRA_RVA = 0x1B00
WK_FUNC0_RVA = 0x1A80
WK_FUNC1_RVA = 0x1A90
WK_VTABLE_CSS_RVA = 0x2200
WK_VTABLE_TRIVIAL_RVA = 0x2240
WK_ERRNO_GOT_RVA = 0x2100
WK_SECTION_HEADERS_RVA = 0x2800

GADGET_PATTERNS = {
    "wk_ret": "c3",
    "wk_pop_rax_ret": "58c3",
    "wk_pop_rdi_ret": "5fc3",
    "wk_pop_rsi_ret": "5ec3",
    "wk_pop_rdx_ret": "5ac3",
    "wk_pop_rcx_ret": "59c3",
    "wk_store_rax_ret": "488907c3",
    "wk_load_rax_rdi_ret": "488b07c3",
    "wk_pop_r14_ret": "415ec3",
    "wk_leave_ret": "c9c3",
    "wk_ret_true": "b801000000c3",
    "add_rax_rcx_ret": "4801c8c3",
    "push_rax_ret": "50c3",
    "jmp_rcx": "ffe1",
    "wk_pivot": "4889fc4889f84883e805c3",
}

# Kernel fixture layout (RX 0x0000..0xB000, RW 0xB000..0xC000)
KERNEL_SIZE = 0xC000
KERNEL_RX_SIZE = 0xB000
KERNEL_SYSCALL_BASE = 0x200
KERNEL_SYSCALL_STRIDE = 0x20
KERNEL_LK_ERRNO_RVA = 0xAFF0
KERNEL_LK_NOTIFY_RVA = 0x100
KERNEL_SECTION_HEADERS_RVA = 0xB800

REQUIRED_SYSCALL_NUMBERS = (
    5, 20, 24, 25, 54, 73, 74, 133, 203, 477, 480, 482, 533, 534, 563, 585, 588, 687
)
BUILD_STRING = b"r231233/releases/14.42 Dec 10 2026 11:49:12\x00"


def default_webkit_gadget_rvas() -> dict[str, int]:
    return {
        key: WK_GADGET_BASE + index * WK_GADGET_STRIDE
        for index, key in enumerate(GADGET_PATTERNS)
    }


def default_webkit_resolutions() -> dict[str, dict[str, str]]:
    return {
        "wk_ret": {
            "rva": f"0x{WK_RET_RESOLUTION_RVA:x}",
            "disassembly": "ret",
            "note": "analyst selected the dedicated plain ret byte",
        },
        "wk_pop_rsi_ret": {
            "rva": f"0x{WK_POP_RSI_RESOLUTION_RVA:x}",
            "disassembly": "pop rsi; ret",
            "note": "analyst selected the dedicated pop rsi; ret bytes",
        },
    }


def _write(buf: bytearray, offset: int, data: bytes) -> None:
    buf[offset : offset + len(data)] = data


def _write_qword(buf: bytearray, offset: int, value: int) -> None:
    struct.pack_into("<Q", buf, offset, value)


def _put_sections(
    buf: bytearray,
    *,
    shoff: int,
    names: list[str],
    sections: list[tuple[int, int, int, int, int, int, int, int, int, int]],
) -> None:
    """Write section headers; sections are (name_idx,type,flags,addr,off,size,link,info,align,entsize)."""
    for index, values in enumerate(sections):
        struct.pack_into("<IIQQQQIIQQ", buf, shoff + index * 64, *values)
    # names already written by callers


def build_webkit_elf(
    *,
    resolutions: dict[str, dict[str, str]] | None = None,
    gadget_overrides: dict[str, int | None] | None = None,
    duplicate_gadget: tuple[str, int] | None = None,
    extra_scan_bytes: dict[str, bytes] | None = None,
    vtable_css_rva: int = WK_VTABLE_CSS_RVA,
    vtable_trivial_rva: int = WK_VTABLE_TRIVIAL_RVA,
    vtable_entries: list[int] | None = None,
    errno_got_rva: int | None = WK_ERRNO_GOT_RVA,
    errno_got_value: int = KERNEL_LK_ERRNO_RVA,
    include_error_reloc: bool = True,
    include_vtables: bool = True,
) -> bytes:
    bug = bytearray(WK_SIZE)
    buf = bug
    # ELF64 header
    ident = b"\x7fELF" + bytes([2, 1, 1, 9]) + b"\x00" * 8
    _write(buf, 0, ident)
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        buf,
        16,
        3,  # ET_DYN
        62,  # EM_X86_64
        1,
        0,  # entry
        0x40,  # phoff
        WK_SECTION_HEADERS_RVA,  # shoff (stored inside RW segment)
        0,
        64,
        56,
        2,
        64,
        5,
        4,  # shstrndx
    )
    # Two PT_LOAD segments: RX 0..0x2000, RW 0x2000..0x3000.
    struct.pack_into("<IIQQQQQQ", buf, 0x40, 1, 5, 0, 0, 0, WK_RX_SIZE, WK_RX_SIZE, 0x1000)
    struct.pack_into(
        "<IIQQQQQQ", buf, 0x78, 1, 6, WK_RX_SIZE, WK_RX_SIZE, WK_RX_SIZE, 0x1000, 0x1000, 0x1000
    )

    gadget_rvas = default_webkit_gadget_rvas()
    if gadget_overrides:
        for key, rva in gadget_overrides.items():
            if key in gadget_rvas:
                if rva is None:
                    gadget_rvas.pop(key, None)
                else:
                    gadget_rvas[key] = rva
    for key, rva in gadget_rvas.items():
        _write(buf, rva, bytes.fromhex(GADGET_PATTERNS[key]))
    if duplicate_gadget is not None:
        key, rva = duplicate_gadget
        _write(buf, rva, bytes.fromhex(GADGET_PATTERNS[key]))

    # Dedicated resolution targets.
    _write(buf, WK_RET_RESOLUTION_RVA, b"\xc3")
    _write(buf, WK_POP_RSI_RESOLUTION_RVA, b"\x5e\xc3")

    # Functions referenced by vtables (return 2 / 3; not matching ret_true).
    _write(buf, WK_FUNC0_RVA, b"\xb8\x02\x00\x00\x00\xc3")
    _write(buf, WK_FUNC1_RVA, b"\xb8\x03\x00\x00\x00\xc3")

    # Extra scan markers (safe set that does not create duplicate main gadgets).
    _write(buf, WK_EXTRA_RVA + 0x00, b"\x5c\xc3")  # pop rsp; ret
    _write(buf, WK_EXTRA_RVA + 0x10, b"\x0f\x05\xc3")  # syscall; ret
    _write(buf, WK_EXTRA_RVA + 0x20, b"\xb8\x0f\x00\x00\x00\x0f\x05")  # rt_sigreturn candidate
    _write(buf, WK_EXTRA_RVA + 0x30, b"\x48\x94")  # xchg rsp, rax
    if extra_scan_bytes:
        for key, raw in extra_scan_bytes.items():
            rva = {
                "pop_r8_ret": WK_EXTRA_RVA + 0x40,
                "pop_r9_ret": WK_EXTRA_RVA + 0x50,
            }.get(key, WK_EXTRA_RVA + 0x60)
            _write(buf, rva, raw)

    # Vtable pair in RW segment.
    entries = vtable_entries or [WK_FUNC0_RVA, WK_FUNC1_RVA]
    if include_vtables:
        for base in (vtable_css_rva, vtable_trivial_rva):
            for index, target in enumerate(entries[:4]):
                _write_qword(buf, base + index * 8, target)
    else:
        _write_qword(buf, vtable_css_rva, WK_FUNC0_RVA)
        _write_qword(buf, vtable_css_rva + 8, WK_FUNC1_RVA)

    # GOT slot and relocation data (RW segment).
    if errno_got_rva is not None:
        _write_qword(buf, errno_got_rva, errno_got_value)
    # .dynstr at 0x2400, .shstrtab at 0x2480, .dynsym at 0x2500, .rela.dyn at 0x2600
    dynstr = b"\x00__error\x00"
    shstr = b"\x00.dynstr\x00.dynsym\x00.rela.dyn\x00.shstrtab\x00"
    _write(buf, 0x2400, dynstr)
    _write(buf, 0x2480, shstr)
    symbol_st = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0) + struct.pack(
        "<IBBHQQ", 1, 0x10, 0, 0, 0, 0
    )  # null symbol + undefined __error GLOB_DAT
    _write(buf, 0x2500, symbol_st)
    rela_section = (1, 4, 2, 0, 0, 0)
    if include_error_reloc and errno_got_rva is not None:
        rela = struct.pack("<QQq", errno_got_rva, (1 << 32) | 6, 0)
        _write(buf, 0x2600, rela)
        rela_section = (1, 4, 2, 0, 0, 24)
    # Section headers: null, .dynstr, .dynsym, .rela.dyn, .shstrtab
    _put_sections(
        buf,
        shoff=WK_SECTION_HEADERS_RVA,
        names=[],
        sections=[
            (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            (1, 3, 2, 0, 0x2400, len(dynstr), 0, 0, 1, 0),
            (9, 11, 2, 0, 0x2500, len(symbol_st), 1, 1, 8, 24),
            (17, 4, 2, 0, 0x2600, rela_section[5], 2, 0, 8, 24),
            (27, 3, 0, 0, 0x2480, len(shstr), 0, 0, 1, 0),
        ],
    )
    _write(buf, 0x2E00, BUILD_STRING)
    return bytes(buf)


def build_kernel_elf(
    *,
    syscall_numbers: tuple[int, ...] | list[int] | None = None,
    missing_syscall: int | None = None,
    duplicate_syscall: int | None = None,
    notify_rva: int | None = KERNEL_LK_NOTIFY_RVA,
    notify_bytes: bytes | None = None,
    errno_stub_rva: int = KERNEL_LK_ERRNO_RVA,
    errno_stub_bytes: bytes | None = None,
    include_error_symbol: bool = True,
) -> bytes:
    buf = bytearray(KERNEL_SIZE)
    ident = b"\x7fELF" + bytes([2, 1, 1, 9]) + b"\x00" * 8
    _write(buf, 0, ident)
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        buf,
        16,
        3,
        62,
        1,
        0,
        0x40,
        KERNEL_SECTION_HEADERS_RVA,
        0,
        64,
        56,
        2,
        64,
        4,
        3,  # shstrndx
    )
    struct.pack_into(
        "<IIQQQQQQ", buf, 0x40, 1, 5, 0, 0, 0, KERNEL_RX_SIZE, KERNEL_RX_SIZE, 0x1000
    )
    struct.pack_into(
        "<IIQQQQQQ",
        buf,
        0x78,
        1,
        6,
        KERNEL_RX_SIZE,
        KERNEL_RX_SIZE,
        KERNEL_RX_SIZE,
        0x1000,
        0x1000,
        0x1000,
    )
    if notify_rva is not None:
        raw = notify_bytes or b"\x55\x48\x89\xe5\x48\x83\xec\x10\x90\x90\x90\x90\x90\x90\x90\xc3"
        _write(buf, notify_rva, raw)
    stub = errno_stub_bytes or b"\x48\x8b\x05\x00\x00\x00\x00\xc3"
    _write(buf, errno_stub_rva, stub)

    numbers = list(REQUIRED_SYSCALL_NUMBERS if syscall_numbers is None else syscall_numbers)
    if missing_syscall is not None and missing_syscall in numbers:
        numbers.remove(missing_syscall)
    stub_slots: list[int] = []
    for index, number in enumerate(numbers):
        rva = KERNEL_SYSCALL_BASE + index * KERNEL_SYSCALL_STRIDE
        stub_bytes = (
            b"\xb8"
            + struct.pack("<I", number)
            + b"\x49\x89\xca\x0f\x05\x72\x03\x90\x90\x90\xc3"
        )
        _write(buf, rva, stub_bytes)
        stub_slots.append(rva)
    if duplicate_syscall is not None:
        rva = KERNEL_SYSCALL_BASE + len(numbers) * KERNEL_SYSCALL_STRIDE
        stub_bytes = (
            b"\xb8"
            + struct.pack("<I", duplicate_syscall)
            + b"\x49\x89\xca\x0f\x05\x72\x03\x90\x90\x90\xc3"
        )
        _write(buf, rva, stub_bytes)

    # Dynamic symbol data in RW segment.
    dynstr = b"\x00__error\x00not_error\x00"
    shstr = b"\x00.dynstr\x00.dynsym\x00.shstrtab\x00"
    _write(buf, 0xB100, dynstr)
    _write(buf, 0xB180, shstr)
    symbol_name = 1 if include_error_symbol else 9
    symbol = struct.pack("<IBBHQQ", symbol_name, 0x12, 0, 1, errno_stub_rva, len(stub))
    _write(buf, 0xB120, symbol)
    _put_sections(
        buf,
        shoff=KERNEL_SECTION_HEADERS_RVA,
        names=[],
        sections=[
            (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            (1, 3, 2, 0, 0xB100, len(dynstr), 0, 0, 1, 0),
            (9, 11, 2, 0, 0xB120, len(symbol), 1, 1, 8, 24),
            (17, 3, 0, 0, 0xB180, len(shstr), 0, 0, 1, 0),
        ],
    )
    _write(buf, 0xBA00, BUILD_STRING)
    return bytes(buf)
