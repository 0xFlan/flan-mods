#!/usr/bin/env python3.11
"""Offline hashing and static checks for the C0 entry-only bundle.

The tool reads only local files.  It never starts a browser, contacts a
console, sends a payload, or opens a network socket.  A bundle-only pass does
not authorize a console run: C0 stays blocked while the approval record is the
unfilled template.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_BUNDLE = "rs-c0-bundle/1"
SCHEMA_APPROVAL = "rs-c0-approval/1"
SCHEMA_CHECK = "rs-c0-check/1"
REGISTRY_ID = "14.42-c0-entry-only-r231233"
FIRMWARE = "14.42"
UA_EXACT = "PlayStation 5/14.42"
UA_TOKEN_RE = re.compile(r"(?:^|[^0-9A-Za-z_])PlayStation 5/14\.42(?![0-9A-Za-z_]|\.\d)")
FW_HEX = "0x14420001"
KERNEL_BUILD = "r231233/releases/14.42 Dec 10 2026 11:49:12"
KERNEL_BUILD_OFFSET = "0xdd4380"

EXIT_OK, EXIT_USAGE, EXIT_REJECT = 0, 2, 3
PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BUNDLE_DIR = PROJECT_ROOT / "chains" / "fontranges-1442" / "c0"

BUNDLE_FILES = ["LICENSE", "entry.js", "index.html"]
EXPECTED_BUNDLE_ENTRIES = {"LICENSE", "entry.js", "index.html", "bundle-manifest.json", "C0-APPROVAL.json"}
EXCLUDED_FROM_BUNDLE_HASH = {"bundle-manifest.json", "C0-APPROVAL.json"}
BUNDLE_HASH_METHOD = (
    "SHA-256 of UTF-8 lines '<sha256>  <path>\\n' concatenated in ascending path order; "
    "files excludes bundle-manifest.json and C0-APPROVAL.json."
)

PINNED = {
    "galberik_commit": "094e2620b6a391f2913b04ed925384de585657e6",
    "galberik_repo": "https://github.com/Andrew-dll/galberik-userland-2.0",
    "galberik_license_sha256": "97376fa2870b8f831eeda767f10cd1e2461ffcc96dd48c6332e5f53253dc2d82",
    "galberik_profiles_sha256": "97a8244d757220ebe89a63503a79ada4beea17199fb03a27c9d891a7633b60d4",
    "galberik_heap_sha256": "6bfb0320b82650bb1987db7ad5022c41e4ea436baa43b3c588de27c5a9552198",
    "galberik_rop_sha256": "a31f7a03d6c51c1beaded4d059f2dcd8101fe2518eb3f1268fec1950da123883",
    "galberik_fake_sha256": "8ba53921a0da2df00e5da249c481296c45586443150a187f31c183adc0fbb9f2",
    "galberik_exploit_sha256": "094bf3c7dd6dec53857ec6f253e2d233389b5c27085ec031aacd84f28145e1db",
    "galberik_calibrate_sha256": "1e5121d0e73150261e38020deaaeaf01021be99d4e7b98fd606da51d56b0f32a",
    "galberik_misc_sha256": "fc9fce782d81b53fcfab528b46e0bc1a642a2daf5ef7decae57ec1a9bf5485dc",
    "galberik_notify_sha256": "e22b6e59494146195be75c66694973795346db075c2c61ef0df653103ca135cd",
    "galberik_main_sha256": "04734cb6c144b0db15304328d858e37f37e23f43d0848e3cc009c67b237e0a60",
    "dump14.42_sha256": "46e735c5d3deb6a9693f451f8d2c549f1dd661aa4eb52683b93d17e6d1077c51",
    "dump14.42_bytes": 51920896,
    "dump14.40_stale_sha256": "18d1d823863b66d86ed6303cf5b2785cdce1cafc75ca4dd13db20ab1515cd83a",
    "calibration14.42_sha256": "426528ffa8155ba92f55727b51cf28ddb50268997386c291a39ebcf97da6fc83",
    "t2_reference_elf_sha256": "3a810d65aafe95d4a569a87009909ba46b016f9759673da0d7efc1c08ec3e0bb",
}

EXPECTED_OFFSETS = {
    "wk_ret": 0x2BC4,
    "wk_pop_rax_ret": 0x2BC3,
    "wk_pop_rdi_ret": 0x26D19,
    "wk_pop_rsi_ret": 0xDAA,
    "wk_pop_rdx_ret": 0x90362,
    "wk_pop_rcx_ret": 0x49797,
    "wk_store_rax_ret": 0x413DA,
    "wk_load_rax_rdi_ret": 0x5CC66,
    "wk_pop_r14_ret": 0xDA9,
    "wk_leave_ret": 0xEEEC,
    "wk_ret_true": 0x4E9E0,
    "wk_pivot": 0x2ACC47E,
    "wk_errno_got": 0x336A3C0,
    "lk_errno": 0xF890,
    "lk_notify": 0x49A0,
    "vtable_css_font_accessor": 0x3198DE8,
    "vtable_trivial_font_accessor": 0x3198E28,
    "add_rax_rcx_ret": 0x56884,
    "push_rax_ret": 0x38E43,
    "jmp_rcx": 0x376B0,
}

EXPECTED_LAYOUT = {
    "stringLen": 828,
    "bucketSize": 104,
    "bucketCount": 8,
    "valueCharOffset": 68,
    "bucketStride": 104,
    "unicodeRangeMax": 0x10FFFF,
    "chars": 828,
    "dataDelta": 20,
    "triggerChar": 0x30,
    "glyphValue": 2,
    "notifySize": 0xC30,
    "inlineRequestOffset": 0x2A4,
}

EXPECTED_OBJECTS = {
    "sf": 0x004,
    "font": 0x17C,
    "glyphPage": 0x230,
    "accessor": 0x278,
    "ranges": 0x14C,
    "table": 0x31C,
    "hashTable": 0x1AC,
    "r2": 0x13C,
    "backend": 0x164,
    "backendFn": 0x174,
}

BANNED_CODE_PATTERNS = [
    ("mprotect", r"\bmprotect\b"),
    ("mmap", r"\bmmap\b"),
    ("munmap", r"\bmunmap\b"),
    ("getpid", r"\bgetpid\b"),
    ("gettimeofday", r"\bgettimeofday\b"),
    ("is_in_sandbox", r"\bis_in_sandbox\b"),
    ("jitshm_create", r"\bjitshm_create\b"),
    ("jitshm_alias", r"\bjitshm_alias\b"),
    ("pipe2", r"\bpipe2\b"),
    ("ioctl", r"\bioctl\b"),
    ("dev_gc", r"/dev/gc"),
    ("nptxo", r"\bnptxo\b"),
    ("elfldr", r"\belfldr\b"),
    ("kexp", r"\bkexp\b"),
    ("loader", r"\bloader\b"),
    ("dlopen", r"\bdlopen\b"),
    ("dlsym", r"\bdlsym\b"),
    ("execve", r"\bexecve\b"),
    ("fork", r"\bfork\s*\("),
    ("system", r"\bsystem\s*\("),
    ("eval", r"\beval\s*\("),
    ("new_Function", r"\bnew\s+Function\b"),
    ("WebAssembly", r"\bWebAssembly\b"),
    ("fetch", r"\bfetch\s*\("),
    ("XMLHttpRequest", r"\bXMLHttpRequest\b"),
    ("sendBeacon", r"\bsendBeacon\b"),
    ("WebSocket", r"\bWebSocket\b"),
    ("indexedDB", r"\bindexedDB\b"),
    ("localStorage", r"\blocalStorage\b"),
    ("sessionStorage", r"\bsessionStorage\b"),
    ("serviceWorker", r"\bserviceWorker\b"),
    ("caches", r"\bcaches\b"),
    ("location_reload", r"\blocation\.reload\b"),
    ("window_open", r"\bwindow\.open\b"),
    ("setTimeout", r"\bsetTimeout\b"),
    ("setInterval", r"\bsetInterval\b"),
    ("requestAnimationFrame", r"\brequestAnimationFrame\b"),
    ("console", r"\bconsole\b"),
    ("innerHTML", r"\binnerHTML\b"),
    ("outerHTML", r"\bouterHTML\b"),
    ("insertAdjacentHTML", r"\binsertAdjacentHTML\b"),
    ("document_write", r"\bdocument\.write\b"),
    ("appendChild", r"\bappendChild\b"),
    ("alert", r"\balert\s*\("),
    ("prompt", r"\bprompt\s*\("),
    ("confirm", r"\bconfirm\s*\("),
    ("importScripts", r"\bimportScripts\b"),
    ("new_Worker", r"\bnew\s+Worker\b"),
    ("require", r"\brequire\s*\("),
    ("process", r"\bprocess\."),
    ("dynamic_import", r"\bimport\s*\("),
    ("arw_read", r"\barwRead\b"),
    ("arw_write", r"\barwWrite\b"),
    ("arw_retarget", r"\barwRetarget\b"),
    ("arw_restore", r"\barwRestore\b"),
    ("addrof", r"\baddrof\b"),
    ("buildRead64Chain", r"\bbuildRead64Chain\b"),
    ("buildWrite64Chain", r"\bbuildWrite64Chain\b"),
    ("buildCall4Chain", r"\bbuildCall4Chain\b"),
    ("buildCall6Chain", r"\bbuildCall6Chain\b"),
    ("wk_pop_r8_ret", r"\bwk_pop_r8_ret\b"),
    ("wk_pop_r9_ret", r"\bwk_pop_r9_ret\b"),
    ("wk_pop_rsp_ret", r"\bwk_pop_rsp_ret\b"),
    ("wk_capture", r"\bwk_capture\b"),
    ("wk_mov_rax_ptr_rdi", r"\bwk_mov_rax_ptr_rdi\b"),
    ("wk_mov_rdi_rax", r"\bwk_mov_rdi_rax\b"),
    ("wk_mov_rdx_rax", r"\bwk_mov_rdx_rax\b"),
    ("kernel_copyin", r"\bkernel_copyin\b"),
    ("kernel_mprotect", r"\bkernel_mprotect\b"),
    ("load_script", r"\bload_script\b"),
    ("load_file", r"\bload_file\b"),
    ("fr_read_memory", r"\bfr_read_memory\b"),
]

APPROVAL_SCOPE = {
    "entry_only": True,
    "arw": False,
    "r3": False,
    "kernel": False,
    "loader": False,
}


class C0CheckError(Exception):
    def __init__(self, code: str, message: str, exit_code: int = EXIT_REJECT, details: Any = None):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.exit_code = exit_code
        self.details = details


def fail(code: str, message: str, exit_code: int = EXIT_REJECT, details: Any = None):
    raise C0CheckError(code, message, exit_code, details)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        fail("IO_ERROR", f"cannot read {path}: {exc}", EXIT_USAGE)
    except ValueError as exc:
        fail("BAD_JSON", f"invalid JSON in {path}: {exc}")


def strip_js_comments(source: str) -> str:
    """Remove JS comments without touching strings, templates, or regexes.

    Fail closed with JS_LEX_ERROR for unterminated comments/literals.  This is
    a small lexer for the audit, not a full JavaScript parser.
    """
    if not isinstance(source, str):
        fail("JS_LEX_ERROR", "JavaScript source must be text")

    out: list[str] = []
    n = len(source)
    state = {"last": "start", "last_word": ""}
    regex_prefix_keywords = {
        "return", "throw", "case", "delete", "void", "typeof", "instanceof",
        "in", "of", "new", "do", "else", "yield", "await",
    }
    # A regex literal can start a statement after a control-flow condition.
    # Track the keyword before each `(` so closing that condition restores the
    # statement-start state instead of the ordinary expression-ending state.
    control_paren_keywords = {"if", "while", "for", "with", "switch", "catch"}
    paren_is_control: list[bool] = []

    def lex_fail(message: str) -> None:
        fail("JS_LEX_ERROR", message)

    def emit(text: str) -> None:
        out.append(text)

    def is_ident_start(ch: str) -> bool:
        return ch.isalpha() or ch in "_$"

    def is_ident_cont(ch: str) -> bool:
        return ch.isalnum() or ch in "_$"

    def scan_string(start: int, quote: str) -> int:
        i = start + 1
        while i < n:
            ch = source[i]
            if ch == "\\":
                if i + 1 >= n:
                    lex_fail("unterminated escape in string literal")
                i += 2
                continue
            if ch == quote:
                i += 1
                emit(source[start:i])
                state["last"] = "value"
                state["last_word"] = ""
                return i
            if ch in "\r\n":
                lex_fail("unterminated string literal")
            i += 1
        lex_fail("unterminated string literal")
        return n

    def scan_regex(start: int) -> int:
        i = start + 1
        in_class = False
        while i < n:
            ch = source[i]
            if ch == "\\":
                if i + 1 >= n or source[i + 1] in "\r\n":
                    lex_fail("unterminated escape in regex literal")
                i += 2
                continue
            if ch in "\r\n":
                lex_fail("unterminated regex literal")
            if in_class:
                if ch == "]":
                    in_class = False
                i += 1
                continue
            if ch == "[":
                in_class = True
                i += 1
                continue
            if ch == "/":
                i += 1
                while i < n and source[i].isalpha():
                    i += 1
                emit(source[start:i])
                state["last"] = "value"
                state["last_word"] = ""
                return i
            i += 1
        lex_fail("unterminated regex literal")
        return n

    def scan_template(start: int) -> int:
        emit("`")
        i = start + 1
        while i < n:
            ch = source[i]
            if ch == "\\":
                if i + 1 >= n:
                    lex_fail("unterminated escape in template literal")
                emit(source[i:i + 2])
                i += 2
                continue
            if ch == "`":
                emit("`")
                i += 1
                state["last"] = "value"
                state["last_word"] = ""
                return i
            if ch == "$" and i + 1 < n and source[i + 1] == "{":
                emit("${")
                i += 2
                state["last"] = "punct"
                state["last_word"] = ""
                i = scan_code(i, stop_on_brace=True, depth=1)
                continue
            emit(ch)
            i += 1
        lex_fail("unterminated template literal")
        return n

    def scan_code(start: int, stop_on_brace: bool = False, depth: int = 0) -> int:
        i = start
        while i < n:
            ch = source[i]
            if ch in "'\"":
                i = scan_string(i, ch)
                continue
            if ch == "`":
                i = scan_template(i)
                continue
            if ch == "/" and i + 1 < n and source[i + 1] == "/":
                j = source.find("\n", i + 2)
                if j < 0:
                    i = n
                else:
                    emit("\n")
                    i = j + 1
                continue
            if ch == "/" and i + 1 < n and source[i + 1] == "*":
                j = source.find("*/", i + 2)
                if j < 0:
                    lex_fail("unterminated block comment")
                emit(" " + "\n" * source.count("\n", i, j + 2))
                i = j + 2
                continue
            if ch == "/":
                if state["last"] in ("start", "punct", "keyword"):
                    i = scan_regex(i)
                else:
                    emit("/")
                    state["last"] = "punct"
                    i += 1
                continue
            if ch.isspace():
                emit(ch)
                i += 1
                continue
            if is_ident_start(ch):
                token_start = i
                i += 1
                while i < n and is_ident_cont(source[i]):
                    i += 1
                word = source[token_start:i]
                emit(word)
                state["last"] = "keyword" if word in regex_prefix_keywords else "value"
                state["last_word"] = word
                continue
            if ch.isdigit():
                token_start = i
                i += 1
                while i < n and (source[i].isalnum() or source[i] in "._"):
                    i += 1
                emit(source[token_start:i])
                state["last"] = "value"
                state["last_word"] = ""
                continue
            emit(ch)
            i += 1
            if ch == "(":
                paren_is_control.append(state["last_word"] in control_paren_keywords)
                state["last"] = "punct"
                state["last_word"] = ""
            elif ch == "{":
                if stop_on_brace:
                    depth += 1
                state["last"] = "punct"
                state["last_word"] = ""
            elif ch == "}":
                state["last"] = "punct"
                state["last_word"] = ""
                if stop_on_brace:
                    depth -= 1
                    if depth == 0:
                        return i
            elif ch == ")":
                is_control = paren_is_control.pop() if paren_is_control else False
                state["last"] = "punct" if is_control else "value"
                state["last_word"] = ""
            elif ch == "]":
                state["last"] = "value"
                state["last_word"] = ""
            else:
                state["last"] = "punct"
                state["last_word"] = ""
        if stop_on_brace and depth > 0:
            lex_fail("unterminated template expression")
        return i

    scan_code(0)
    return "".join(out)


def inline_scripts(html: str) -> list[str]:
    return [
        match.group(1)
        for match in re.finditer(r"<script(?![^>]*\bsrc\s*=)[^>]*>([\s\S]*?)</script>", html, flags=re.IGNORECASE)
    ]


def external_scripts(html: str) -> list[str]:
    return re.findall(r"<script\b[^>]*\bsrc\s*=\s*['\"]([^'\"]+)['\"]", html, flags=re.IGNORECASE)


def norm_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def compute_bundle_hash(files_meta: dict[str, dict[str, Any]]) -> str:
    lines = []
    for path in sorted(files_meta):
        meta = files_meta[path]
        lines.append(f"{meta['sha256']}  {path}\n")
    return sha256_bytes("".join(lines).encode("utf-8"))


def static_audit_entry(entry_source: str, index_source: str) -> list[tuple[str, str]]:
    errors: list[tuple[str, str]] = []

    def add(code: str, message: str) -> None:
        errors.append((code, message))

    def strip_for_audit(label: str, source: str) -> str:
        try:
            return strip_js_comments(source)
        except C0CheckError as exc:
            add("JS_LEX_ERROR", f"{label}: {exc.message}")
            return ""

    entry_code = strip_for_audit("entry.js", entry_source)
    scripts = inline_scripts(index_source)
    inline_code = "\n".join(
        strip_for_audit(f"index.inline[{index}]", script)
        for index, script in enumerate(scripts)
    )
    all_code = entry_code + "\n" + inline_code
    entry_norm = norm_ws(entry_code)

    # License and adaptation notice.
    if not entry_source.startswith("// SPDX-License-Identifier: MIT\n"):
        add("LICENSE_HEADER", "entry.js must start with the SPDX MIT header")
    for needle in (
        "Adapted from Galberik Userland 2.0",
        "https://github.com/Andrew-dll/galberik-userland-2.0",
        "Copyright (c) 2026 Andriushka.exe (Andrew-dll)",
        "Pinned commit: 094e2620b6a391f2913b04ed925384de585657e6",
        "License: MIT plus the credit/link condition in LICENSE.",
        "Changes:",
    ):
        if needle not in entry_source:
            add("LICENSE_HEADER", f"entry.js header lacks {needle!r}")
    if "Andriushka.exe" not in index_source or PINNED["galberik_repo"] not in index_source:
        add("CREDIT_MISSING", "index.html must show credit and the repository link")
    if "see LICENSE" not in index_source:
        add("CREDIT_MISSING", "index.html must point to LICENSE")

    # Exact runtime gate and registry metadata.
    for needle in (
        "const C0_REGISTRY_ID = '14.42-c0-entry-only-r231233';",
        "const C0_UA_EXACT = 'PlayStation 5/14.42';",
        "const C0_UA_TOKEN_RE = /(?:^|[^0-9A-Za-z_])PlayStation 5\\/14\\.42(?![0-9A-Za-z_]|\\.\\d)/;",
        "C0_UA_TOKEN_RE.test(ua)",
        "parseFirmware(ua) !== '14.42'",
        "registry !== C0_REGISTRY_ID",
        'meta[name="rs-c0-registry"]',
    ):
        if needle not in entry_code:
            add("UA_GATE", f"entry.js lacks exact gate piece {needle!r}")
    if "ua.includes(C0_UA_EXACT)" in entry_code or re.search(r"\bua\.includes\s*\(", entry_code):
        add("UA_GATE", "entry.js uses a plain substring UA check; use C0_UA_TOKEN_RE.test(ua)")
    if not re.search(
        r'<meta\s+name="rs-c0-registry"\s+content="14\.42-c0-entry-only-r231233"\s*/?>',
        index_source,
    ):
        add("REGISTRY_META", "index.html lacks the pinned registry meta tag")
    if len(external_scripts(index_source)) != 1 or external_scripts(index_source) != ["entry.js"]:
        add("SCRIPT_SOURCE", "index.html must load only entry.js")
    if len(scripts) != 1:
        add("ONE_TAP_PATH", "index.html must have exactly one inline control script")

    # One tap, one terminal row, no retry.
    if len(re.findall(r"<button\b", index_source, flags=re.IGNORECASE)) != 1:
        add("ONE_TAP_PATH", "index.html must have exactly one button")
    if index_source.count('id="tap"') != 1:
        add("ONE_TAP_PATH", "index.html must have one tap control")
    if len(re.findall(r"addEventListener\(\s*['\"]click['\"]", inline_code)) != 1:
        add("ONE_TAP_PATH", "index.html must attach one click handler")
    if inline_code.count("C0Entry.runOnce") != 1:
        add("ONE_TAP_PATH", "index.html must call C0Entry.runOnce exactly once")
    if "tap.disabled = true" not in inline_code or "if (used) return;" not in inline_code:
        add("ONE_TAP_PATH", "tap must be disabled and guarded against a second call")
    if inline_code.count("result.textContent") != 1:
        add("TERMINAL_ROW", "index.html must write one terminal row only")
    if "JSON.stringify(row)" not in inline_code:
        add("TERMINAL_ROW", "index.html must serialize the returned row")

    # Quiet numeric ring buffer; no logging or DOM append in entry.js.
    for needle in (
        "const C0_RING_SIZE = 64;",
        "new Uint32Array(C0_RING_SIZE)",
        "function c0Mark(code)",
        "c0Ring[c0RingPos % C0_RING_SIZE] = code >>> 0;",
    ):
        if needle not in entry_code:
            add("RING_BUFFER", f"entry.js lacks quiet ring buffer piece {needle!r}")
    doc_uses = sorted(set(re.findall(r"\bdocument\.[A-Za-z0-9_.]+", entry_code)))
    if doc_uses != ["document.fonts.add", "document.querySelector"]:
        add("DOM_USE", f"entry.js has unexpected document access: {doc_uses}")
    for word in ("console", "appendChild", "textContent", "innerHTML", "innerText", "insertAdjacentHTML", "document.write"):
        if word in entry_code:
            add("DOM_USE", f"entry.js must not use {word}")

    # Banned calls/tokens in executable code.
    for label, pattern in BANNED_CODE_PATTERNS:
        rx = re.compile(pattern)
        if rx.search(entry_code):
            add("BANNED_TOKEN", f"entry.js uses forbidden {label}")
        if rx.search(inline_code):
            add("BANNED_TOKEN", f"index inline script uses forbidden {label}")

    # Placeholders in executable code.
    for target_name, code in (("entry.js", entry_code), ("index.inline", inline_code)):
        if re.search(r"\b(TBD|TODO|FIXME|PLACEHOLDER)\b", code, flags=re.IGNORECASE):
            add("PLACEHOLDER", f"{target_name} contains a placeholder word")

    # Pinned layout and offsets.
    for key, expected in EXPECTED_OFFSETS.items():
        values = [int(x, 16) for x in re.findall(rf"\b{re.escape(key)}\s*:\s*(0x[0-9a-fA-F]+)", entry_code)]
        if values != [expected]:
            add("OFFSET_MISMATCH", f"entry.js offset {key} is {values}, expected [{hex(expected)}]")
    for key, expected in EXPECTED_LAYOUT.items():
        values = [
            int(x, 0)
            for x in re.findall(rf"\b{re.escape(key)}\s*:\s*(0x[0-9a-fA-F]+|\d+)", entry_code)
        ]
        if values != [expected]:
            add("LAYOUT_MISMATCH", f"entry.js layout {key} is {values}, expected [{hex(expected)}]")
    for key, expected in EXPECTED_OBJECTS.items():
        values = [int(x, 16) for x in re.findall(rf"\b{re.escape(key)}\s*:\s*(0x[0-9a-fA-F]+)", entry_code)]
        if values != [expected]:
            add("LAYOUT_MISMATCH", f"entry.js object {key} is {values}, expected [{hex(expected)}]")

    if "const NOTIFY_TEXT = 'POC, Hi my PS5!';" not in entry_source:
        add("NOTIFY_CONST", "entry.js must keep the original notification text constant")

    # The unmodified 28-qword notify ROP and clean tail.
    if entry_source.count("function buildRopQwords(moduleBase, chunkBase, requestAddr)") != 1:
        add("ROP_LAYOUT", "entry.js must have one buildRopQwords function")
    rop_start = entry_source.find("function buildRopQwords")
    rop_end = entry_source.find("//#endregion", rop_start) if rop_start >= 0 else -1
    if rop_start < 0 or rop_end < 0:
        add("ROP_LAYOUT", "cannot locate buildRopQwords body")
    else:
        rop_body = entry_source[rop_start:rop_end]
        if len(re.findall(r"\bP\s*\(", rop_body)) != 28:
            add("ROP_LAYOUT", "buildRopQwords must contain exactly 28 P(...) qwords")
        try:
            rop_norm = norm_ws(strip_js_comments(rop_body))
        except C0CheckError as exc:
            add("JS_LEX_ERROR", f"entry.js ROP body: {exc.message}")
            rop_norm = ""
        clean_tail = (
            "P(G(offsets.wk_pop_r14_ret)); P(U + BigInt(active.objects.sf)); "
            "P(G(offsets.wk_pop_rcx_ret)); P(G(offsets.wk_leave_ret)); "
            "P(G(offsets.wk_pop_rax_ret)); P(100n); P(G(offsets.jmp_rcx));"
        )
        if clean_tail not in rop_norm:
            add("ROP_LAYOUT", "clean-return tail changed")
        for key in ("push_rax_ret", "wk_errno_got", "wk_store_rax_ret", "wk_leave_ret", "wk_pop_r14_ret", "jmp_rcx"):
            if key not in rop_body:
                add("ROP_LAYOUT", f"ROP body lacks {key}")

    # Exactly the two original stageOob range writes; no extra write test.
    write_calls = re.findall(r"\brunWriteRound\s*\(", entry_code)
    if len(write_calls) != 3:
        add("RUNWRITE_CALL_COUNT", f"expected 3 runWriteRound occurrences, got {len(write_calls)}")
    for call in (
        "runWriteRound(chars, 2, active.unicodeRangeMax, config)",
        "runWriteRound(state.leak.chunk, 2, active.unicodeRangeMax, config)",
    ):
        if call not in entry_code:
            add("RUNWRITE_CALL_COUNT", f"missing original stageOob call {call!r}")
    if entry_source.count("function runWriteRound(target, from, to, config)") != 1:
        add("RUNWRITE_CALL_COUNT", "missing original runWriteRound definition")

    for needle in (
        "function buildFinalChunkBytes(moduleBase, chunkBase, requestAddr)",
        "function writeFakeFont(bytes, moduleBase, chunkBase)",
        "function writeFakeCairo(bytes, moduleBase, chunkBase)",
        "runFinalRound(runtime, 'galberik_2_0_fake_font_final')",
        "function runFinalRound(config, family)",
    ):
        if needle not in entry_code:
            add("CHAIN_PROVENANCE", f"entry.js lacks pinned chain piece {needle!r}")

    # 16 KiB module-base stop before the final round.
    if "(BigInt(runtime.moduleBase) & 0x3fffn) !== 0n" not in entry_norm:
        add("ALIGN_CHECK", "entry.js lacks the 16 KiB module-base alignment stop")
    if "throw new ExploitError('C0-STOP-ALIGN');" not in entry_code:
        add("ALIGN_CHECK", "entry.js lacks the fail-closed alignment throw")
    if "flags.align16k_ok = 1;" not in entry_code:
        add("ALIGN_CHECK", "entry.js lacks the alignment success flag")

    # C0 success logic must not count the notification or a partial run.
    if not re.search(
        r"flags\.leak_ok\s*&&\s*flags\.oob_ok\s*&&\s*flags\.vtable_ok\s*&&\s*flags\.align16k_ok\s*&&\s*flags\.clean_return",
        entry_norm,
    ):
        add("ENTRY_OK_LOGIC", "entry_ok must require leak, oob, vtable, 16 KiB alignment, and clean return")
    entry_ok_match = re.search(r"const\s+entryOk\s*=\s*Boolean\(([\s\S]*?)\);", entry_code)
    if not entry_ok_match or "notification_sent" in entry_ok_match.group(1):
        add("ENTRY_OK_LOGIC", "entry_ok must not depend on notification_sent")
    if "notification_counts_as_success: false" not in entry_code:
        add("ENTRY_OK_LOGIC", "row must state that notification is not success")
    if "flags.clean_return = 1;" not in entry_code or "flags.notification_sent = 1;" not in entry_code:
        add("ENTRY_OK_LOGIC", "missing clean-return or notification flags")

    return errors


def validate_approval(
    approval: Any,
    bundle_sha: str,
    manifest_sha: str,
) -> dict[str, Any]:
    if not isinstance(approval, dict):
        fail("BAD_APPROVAL", "C0-APPROVAL.json must be an object")
    if approval.get("schema") != SCHEMA_APPROVAL:
        fail("BAD_APPROVAL", f"approval schema must be {SCHEMA_APPROVAL!r}")
    for key, expected in (
        ("registry_id", REGISTRY_ID),
        ("firmware", FIRMWARE),
        ("ua_exact", UA_EXACT),
        ("fw_hex", FW_HEX),
        ("kernel_build", KERNEL_BUILD),
        ("kernel_build_offset", KERNEL_BUILD_OFFSET),
        ("bundle_sha256", bundle_sha),
        ("bundle_manifest_sha256", manifest_sha),
    ):
        if approval.get(key) != expected:
            code = "APPROVAL_BUNDLE_MISMATCH" if key in ("bundle_sha256", "bundle_manifest_sha256") else "APPROVAL_PIN_MISMATCH"
            fail(code, f"approval.{key} is {approval.get(key)!r}, expected {expected!r}")

    pinned = approval.get("pinned")
    if not isinstance(pinned, dict):
        fail("APPROVAL_PIN_MISMATCH", "approval.pinned must be an object")
    for key, expected in PINNED.items():
        if pinned.get(key) != expected:
            fail("APPROVAL_PIN_MISMATCH", f"approval.pinned.{key} is {pinned.get(key)!r}, expected {expected!r}")

    scope = approval.get("scope")
    if scope != APPROVAL_SCOPE:
        fail("APPROVAL_SCOPE_MISMATCH", f"approval.scope must equal {APPROVAL_SCOPE!r}")

    complete_flag = approval.get("approval_complete")
    run_flag = approval.get("run_authorized")
    if not isinstance(complete_flag, bool) or not isinstance(run_flag, bool):
        fail("BAD_APPROVAL", "approval_complete and run_authorized must be booleans")
    status = approval.get("status")
    if complete_flag != run_flag:
        fail("APPROVAL_INCONSISTENT", "approval_complete and run_authorized must agree")
    if complete_flag:
        if status != "APPROVED":
            fail("APPROVAL_INCONSISTENT", "a complete approval must have status APPROVED")
    elif status != "TEMPLATE_NOT_APPROVED":
        fail("APPROVAL_INCONSISTENT", "an incomplete approval must have status TEMPLATE_NOT_APPROVED")

    approval_block = approval.get("approval")
    if not isinstance(approval_block, dict):
        fail("APPROVAL_INCOMPLETE", "approval block is missing")
    missing: list[str] = []

    def placeholder(value: Any) -> bool:
        if value is None:
            return True
        if isinstance(value, str):
            text = value.strip()
            if not text or text.lower() in {"tbd", "todo", "pending", "placeholder", "null", "none", "n/a"}:
                return True
            if re.search(r"<[^>]*>", text):
                return True
        return False

    operator = approval_block.get("operator")
    if placeholder(operator):
        missing.append("approval.operator")
    elif not isinstance(operator, str):
        fail("BAD_APPROVAL", "approval.operator must be a string")

    approved_utc = approval_block.get("approved_utc")
    if placeholder(approved_utc):
        missing.append("approval.approved_utc")
    elif not isinstance(approved_utc, str) or not approved_utc.endswith("Z"):
        fail("BAD_APPROVAL", "approval.approved_utc must be an ISO-8601 UTC string ending in Z")
    else:
        try:
            parsed = datetime.fromisoformat(approved_utc.replace("Z", "+00:00"))
        except ValueError:
            fail("BAD_APPROVAL", "approval.approved_utc is not a valid UTC time")
        if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
            fail("BAD_APPROVAL", "approval.approved_utc must be UTC")

    boot_counter = approval_block.get("boot_counter")
    if boot_counter is None:
        missing.append("approval.boot_counter")
    elif isinstance(boot_counter, bool) or not isinstance(boot_counter, int) or boot_counter < 1:
        fail("BAD_APPROVAL", "approval.boot_counter must be an integer >= 1")

    console_state = approval_block.get("console_state")
    if not isinstance(console_state, dict):
        fail("APPROVAL_INCOMPLETE", "approval.console_state is missing")
    for key in ("fresh_full_power_off_on", "no_game_or_package_open", "not_rest_mode"):
        if console_state.get(key) is True:
            continue
        if console_state.get(key) is None or console_state.get(key) is False:
            missing.append(f"approval.console_state.{key}")
        else:
            fail("BAD_APPROVAL", f"approval.console_state.{key} must be boolean")
    if console_state.get("firmware_observed") == FIRMWARE:
        pass
    elif placeholder(console_state.get("firmware_observed")):
        missing.append("approval.console_state.firmware_observed")
    else:
        fail("APPROVAL_PIN_MISMATCH", "approval.console_state.firmware_observed must be 14.42")
    ua_observed = console_state.get("ua_observed")
    if placeholder(ua_observed):
        missing.append("approval.console_state.ua_observed")
    elif not isinstance(ua_observed, str) or UA_TOKEN_RE.search(ua_observed) is None:
        fail("APPROVAL_PIN_MISMATCH", "approval.console_state.ua_observed must contain exact UA token")
    loader_versions = console_state.get("existing_loader_versions")
    if loader_versions is None:
        missing.append("approval.console_state.existing_loader_versions")
    elif not isinstance(loader_versions, str) or not loader_versions.strip():
        fail("BAD_APPROVAL", "existing_loader_versions must be a non-empty string")
    elif re.search(r"<[^>]*>", loader_versions) or loader_versions.strip().lower() in {
        "tbd",
        "todo",
        "pending",
        "placeholder",
        "null",
        "n/a",
    }:
        missing.append("approval.console_state.existing_loader_versions")

    if not complete_flag:
        missing.append("approval_complete")
        missing.append("run_authorized")
    elif missing:
        fail("APPROVAL_INCOMPLETE", f"approval claims complete but is missing: {', '.join(missing)}")

    return {
        "approval_template_ok": True,
        "approval_complete": bool(complete_flag and not missing),
        "missing_approval_fields": missing,
    }


def audit_bundle(bundle_dir: Path, project_root: Path = PROJECT_ROOT) -> dict[str, Any]:
    if not bundle_dir.is_dir():
        fail("BUNDLE_MISSING", f"bundle directory not found: {bundle_dir}", EXIT_USAGE)
    entries = {path.name for path in bundle_dir.iterdir()}
    if any(path.is_dir() for path in bundle_dir.iterdir()):
        fail("UNEXPECTED_ENTRY", "bundle directory must not contain subdirectories")
    missing = sorted(EXPECTED_BUNDLE_ENTRIES - entries)
    extra = sorted(entries - EXPECTED_BUNDLE_ENTRIES)
    if missing:
        fail("MISSING_FILE", f"bundle lacks files: {missing}")
    if extra:
        fail("UNEXPECTED_FILE", f"bundle has unlisted files: {extra}")

    manifest_path = bundle_dir / "bundle-manifest.json"
    manifest = read_json(manifest_path)
    if not isinstance(manifest, dict):
        fail("BUNDLE_MANIFEST", "bundle-manifest.json must be an object")
    if manifest.get("schema") != SCHEMA_BUNDLE:
        fail("BUNDLE_MANIFEST", f"manifest schema must be {SCHEMA_BUNDLE!r}")
    for key, expected in (
        ("registry_id", REGISTRY_ID),
        ("firmware", FIRMWARE),
        ("ua_exact", UA_EXACT),
        ("galberik_commit", PINNED["galberik_commit"]),
        ("bundle_hash_method", BUNDLE_HASH_METHOD),
    ):
        if manifest.get(key) != expected:
            fail("BUNDLE_MANIFEST", f"manifest.{key} must be {expected!r}")
    files = manifest.get("files")
    if not isinstance(files, dict) or sorted(files) != BUNDLE_FILES:
        fail("BUNDLE_MANIFEST", f"manifest.files must contain exactly {BUNDLE_FILES}")

    actual_meta: dict[str, dict[str, Any]] = {}
    for rel in BUNDLE_FILES:
        path = bundle_dir / rel
        data = path.read_bytes()
        meta = {"path": rel, "bytes": len(data), "sha256": sha256_bytes(data)}
        actual_meta[rel] = meta
        listed = files.get(rel)
        if not isinstance(listed, dict):
            fail("BUNDLE_MANIFEST", f"manifest entry {rel} must be an object")
        if listed.get("bytes") != meta["bytes"] or listed.get("sha256") != meta["sha256"]:
            fail("FILE_HASH_MISMATCH", f"{rel} does not match bundle-manifest.json")
    computed_bundle_sha = compute_bundle_hash(actual_meta)
    if manifest.get("bundle_sha256") != computed_bundle_sha:
        fail("BUNDLE_HASH_MISMATCH", "manifest.bundle_sha256 does not match the file list")
    if actual_meta["LICENSE"]["sha256"] != PINNED["galberik_license_sha256"]:
        fail("LICENSE_MISMATCH", "LICENSE is not the pinned Galberik MIT-plus-credit text")
    manifest_sha = sha256_file(manifest_path)

    entry_source = (bundle_dir / "entry.js").read_text(encoding="utf-8")
    index_source = (bundle_dir / "index.html").read_text(encoding="utf-8")
    static_errors = static_audit_entry(entry_source, index_source)
    if static_errors:
        detail = "; ".join(f"{code}: {msg}" for code, msg in static_errors[:8])
        fail(static_errors[0][0], detail, details=static_errors)

    approval = read_json(bundle_dir / "C0-APPROVAL.json")
    approval_info = validate_approval(approval, computed_bundle_sha, manifest_sha)

    # Verify the dump and calibration files when the pins are used here.
    pinned_dump = project_root / "retail-stack" / "inputs" / "kstuff-dump" / "kernel_data.bin"
    if pinned_dump.is_file() and sha256_file(pinned_dump) != PINNED["dump14.42_sha256"]:
        fail("PIN_MISMATCH", "local 14.42 dump file does not match the pinned hash")
    cal = project_root / "console-data" / "2026-12-25-fwdump-1442" / "kernel-calibration-14.42.json"
    if cal.is_file() and sha256_file(cal) != PINNED["calibration14.42_sha256"]:
        fail("PIN_MISMATCH", "local 14.42 calibration file does not match the pinned hash")

    checks = {
        "license": True,
        "credit": True,
        "ua_gate": True,
        "registry_meta": True,
        "one_tap_path": True,
        "terminal_row": True,
        "quiet_ring_buffer": True,
        "no_out_of_scope_calls": True,
        "no_extra_run_write": True,
        "unmodified_28_qword_rop": True,
        "clean_tail": True,
        "align_16k_stop": True,
        "entry_ok_logic": True,
        "no_placeholders": True,
    }
    return {
        "schema": SCHEMA_CHECK,
        "ok": True,
        "registry_id": REGISTRY_ID,
        "firmware": FIRMWARE,
        "bundle_dir": str(bundle_dir),
        "bundle_sha256": computed_bundle_sha,
        "bundle_manifest_sha256": manifest_sha,
        "files": actual_meta,
        "static_checks": checks,
        "approval_template_ok": approval_info["approval_template_ok"],
        "approval_complete": approval_info["approval_complete"],
        "missing_approval_fields": approval_info["missing_approval_fields"],
        "run_ready": bool(approval_info["approval_complete"]),
        "console_run_authorized": bool(approval_info["approval_complete"]),
    }


def write_manifest(bundle_dir: Path) -> dict[str, Any]:
    if not bundle_dir.is_dir():
        fail("BUNDLE_MISSING", f"bundle directory not found: {bundle_dir}", EXIT_USAGE)
    files_meta: dict[str, dict[str, Any]] = {}
    for rel in BUNDLE_FILES:
        path = bundle_dir / rel
        if not path.is_file():
            fail("MISSING_FILE", f"bundle file not found: {rel}")
        data = path.read_bytes()
        files_meta[rel] = {"bytes": len(data), "sha256": sha256_bytes(data)}
    bundle_sha = compute_bundle_hash(files_meta)
    manifest = {
        "schema": SCHEMA_BUNDLE,
        "registry_id": REGISTRY_ID,
        "firmware": FIRMWARE,
        "ua_exact": UA_EXACT,
        "galberik_commit": PINNED["galberik_commit"],
        "bundle_hash_method": BUNDLE_HASH_METHOD,
        "files": files_meta,
        "bundle_sha256": bundle_sha,
    }
    manifest_path = bundle_dir / "bundle-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {
        "schema": SCHEMA_CHECK,
        "ok": True,
        "written": str(manifest_path),
        "bundle_sha256": bundle_sha,
        "bundle_manifest_sha256": sha256_file(manifest_path),
        "files": files_meta,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline C0 bundle hashing and static checks.")
    parser.add_argument("--bundle-dir", default=str(DEFAULT_BUNDLE_DIR), help="C0 bundle directory")
    parser.add_argument("--project-root", default=str(PROJECT_ROOT), help="root for pinned local files")
    parser.add_argument("--write-manifest", action="store_true", help="write bundle-manifest.json from current bundle files")
    parser.add_argument("--bundle-only", action="store_true", help="allow the incomplete approval template; never authorizes a run")
    args = parser.parse_args(argv)
    try:
        bundle_dir = Path(args.bundle_dir)
        if args.write_manifest:
            result = write_manifest(bundle_dir)
            print(json.dumps(result, indent=2, sort_keys=True) + "\n", end="")
            return EXIT_OK
        result = audit_bundle(bundle_dir, Path(args.project_root))
        if args.bundle_only:
            print(json.dumps(result, indent=2, sort_keys=True) + "\n", end="")
            return EXIT_OK
        if not result["run_ready"]:
            raise C0CheckError(
                "APPROVAL_INCOMPLETE",
                "C0 console run is blocked: approval record is incomplete (missing: "
                + ", ".join(result["missing_approval_fields"])
                + ")",
            )
        print(json.dumps(result, indent=2, sort_keys=True) + "\n", end="")
        return EXIT_OK
    except C0CheckError as exc:
        error = {
            "schema": "rs-c0-check-error/1",
            "ok": False,
            "error": {"code": exc.code, "message": exc.message},
        }
        if exc.details is not None:
            error["error"]["details"] = exc.details
        print(json.dumps(error, sort_keys=True), file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    sys.exit(main())
