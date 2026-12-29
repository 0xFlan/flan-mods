#!/usr/bin/env python3.11
"""Static JavaScript/HTML audit for the C0 and C0.1 entry-only bundles.

The lexer removes comments without touching strings, templates, or regexes
and fails closed on unterminated literals.  ``static_audit_entry`` is
parameterized by the profile descriptor from ``rs_c0_common``.
"""

from __future__ import annotations

import re

from rs_c0_common import (
    BANNED_CODE_PATTERNS,
    C0CheckError,
    EXPECTED_LAYOUT,
    EXPECTED_OBJECTS,
    EXPECTED_OFFSETS,
    PINNED,
    PROFILE_SPECS,
    fail,
    norm_ws,
)

__all__ = [
    "strip_js_comments",
    "inline_scripts",
    "external_scripts",
    "static_audit_entry",
    "static_audit_entry_c01",
]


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


def static_audit_entry(
    entry_source: str,
    index_source: str,
    profile: str = "c0",
) -> list[tuple[str, str]]:
    if profile not in PROFILE_SPECS:
        fail("BAD_PROFILE", f"unknown bundle profile {profile!r}")
    spec = PROFILE_SPECS[profile]
    is_c01 = profile == "c0.1"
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
    gate_needles = [
        f"const C0_REGISTRY_ID = '{spec['registry_id']}';",
        "const C0_UA_EXACT = 'PlayStation 5/14.42';",
        spec["ua_token_line"],
        "C0_UA_TOKEN_RE.test(ua)",
        "parseFirmware(ua) !== '14.42'",
        "registry !== C0_REGISTRY_ID",
        'meta[name="rs-c0-registry"]',
    ]
    if is_c01:
        gate_needles.insert(1, "const C0_ROW_SCHEMA = 'rs-c0-row/2';")
    for needle in gate_needles:
        if needle not in entry_code:
            add("UA_GATE", f"entry.js lacks exact gate piece {needle!r}")
    if "ua.includes(C0_UA_EXACT)" in entry_code or re.search(r"\bua\.includes\s*\(", entry_code):
        add("UA_GATE", "entry.js uses a plain substring UA check; use C0_UA_TOKEN_RE.test(ua)")
    if not re.search(spec["registry_meta_re"], index_source):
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

    if is_c01:
        # ASYNC_ROW: promise API + row schema + index .then().
        for needle in (
            "return new Promise(function (resolve) {",
            "return Promise.resolve(",
            "schema: C0_ROW_SCHEMA,",
            "rowSchema: C0_ROW_SCHEMA,",
            "post_return_task: flags.post_return_task,",
            "clean_return: flags.clean_return,",
            "health_ok: flags.health_ok,",
        ):
            if needle not in entry_code:
                add("ASYNC_ROW", f"entry.js lacks async row piece {needle!r}")
        if "C0Entry.runOnce().then(function (row) {" not in inline_code:
            add("ASYNC_ROW", "index.html must await runOnce().then(function (row) { ... })")
        if "schema: 'rs-c0-row/2'" in entry_code:
            add("ASYNC_ROW", "row schema must come from C0_ROW_SCHEMA, not a literal duplicate")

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

    # Banned calls/tokens in executable code (C0.1 handles setTimeout below).
    for label, pattern in BANNED_CODE_PATTERNS:
        if label in spec["banned_skip"]:
            continue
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
    if is_c01 and re.findall(r"\bC0_R2_OFFSET\s*=\s*(0x[0-9a-fA-F]+)", entry_code) != ["0x13c"]:
        add("U_R2_READBACK", "C0_R2_OFFSET must be 0x13c")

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

    if not is_c01:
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

    if is_c01:
        # FINAL_SPRAY_RETAINED: runFinalRound returns the winning string and
        # module state keeps it for the later task.
        for needle in (
            "return { str: spray[i], index: i, spray };",
            "const winner = runFinalRound(runtime, 'galberik_2_0_fake_font_final');",
            "state.finalSpray = winner.spray;",
            "state.winner = winner.str;",
            "runtime.winnerStr = winner.str;",
            "const winner = state.winner;",
            "winner === runtime.winnerStr",
            "winner_retained: flags.winner_retained,",
        ):
            if needle not in entry_code:
                add("FINAL_SPRAY_RETAINED", f"entry.js lacks retained-winner piece {needle!r}")

        # POST_RETURN_TASK: exactly two setTimeout calls (0 then delay), no others.
        call_count = len(re.findall(r"\bsetTimeout\s*\(", entry_code))
        total_count = len(re.findall(r"\bsetTimeout\b", entry_code))
        if call_count != 2:
            add("POST_RETURN_TASK", f"expected exactly 2 setTimeout calls, got {call_count}")
        if total_count != 3 or "typeof setTimeout !== 'function'" not in entry_code:
            add("POST_RETURN_TASK", "setTimeout may appear only in the two scheduled calls and the missing-timer guard")
        nested_timer = (
            "setTimeout(function () { setTimeout(function () { "
            "postReturnTask(runtime, flags, post, finish); }, C0_POST_RETURN_DELAY_MS); }, 0);"
        )
        if nested_timer not in entry_norm:
            add("POST_RETURN_TASK", "post-return task must be scheduled as setTimeout(0) then C0_POST_RETURN_DELAY_MS")
        for needle in (
            "const C0_POST_RETURN_DELAY_MS = 50;",
            "const C0_POST_RETURN_ALLOC_BYTES = 4096;",
            "function postReturnTask(runtime, flags, post, finish)",
            "function schedulePostReturn(runtime, flags, post, resolve)",
            "post.timerFired = true;",
            "post.ran = true;",
            "new Uint8Array(C0_POST_RETURN_ALLOC_BYTES)",
            "performance.now()",
        ):
            if needle not in entry_code:
                add("POST_RETURN_TASK", f"entry.js lacks post-return piece {needle!r}")

        # PREMATURE_CLEAN_RETURN: no success flags before the later task.
        post_fn_pos = entry_code.find("function postReturnTask(runtime, flags, post, finish)")
        sched_fn_pos = entry_code.find("function schedulePostReturn(runtime, flags, post, resolve)")
        auto_pos = entry_code.find("function autoCalibrateC0(runtime, flags)")
        if min(post_fn_pos, sched_fn_pos, auto_pos) < 0 or auto_pos > min(post_fn_pos, sched_fn_pos):
            add("PREMATURE_CLEAN_RETURN", "autoCalibrateC0 must come before postReturnTask and schedulePostReturn")
        else:
            auto_region = entry_code[auto_pos:min(post_fn_pos, sched_fn_pos)]
            for token in (
                "flags.clean_return",
                "flags.notification_sent",
                "flags.health_ok",
                "flags.post_return_task",
                "flags.u_r2_read_ok",
                "flags.winner_retained",
            ):
                if token in auto_region:
                    add("PREMATURE_CLEAN_RETURN", f"{token} is touched before the post-return task")
            for token in (
                "flags.clean_return = ",
                "flags.notification_sent = ",
                "flags.health_ok = ",
                "flags.post_return_task = ",
                "flags.u_r2_read_ok = ",
                "flags.winner_retained = ",
            ):
                occurrences = entry_code.count(token)
                pos = entry_code.find(token)
                if occurrences != 1 or pos < post_fn_pos:
                    add("PREMATURE_CLEAN_RETURN", f"{token.strip()} must be assigned exactly once inside postReturnTask")
        if re.search(r"\bclean_return\s*[:=]\s*1\b", entry_code):
            add("PREMATURE_CLEAN_RETURN", "clean_return must not be hard-set to 1")
        if re.search(r"\bhealth_ok\s*[:=]\s*1\b", entry_code):
            add("PREMATURE_CLEAN_RETURN", "health_ok must not be hard-set to 1")
        entry_ok_re = (
            r"preflightOk\s*&&\s*flags\.leak_ok\s*&&\s*flags\.oob_ok\s*&&\s*flags\.vtable_ok\s*&&\s*"
            r"flags\.align16k_ok\s*&&\s*flags\.final_ok\s*&&\s*flags\.clean_return\s*&&\s*"
            r"flags\.post_return_task\s*&&\s*flags\.health_ok\s*&&\s*flags\.u_r2_read_ok"
        )
        if not re.search(entry_ok_re, entry_norm):
            add("PREMATURE_CLEAN_RETURN", "entry_ok must require clean_return, post_return_task, health_ok and u_r2_read_ok")
        entry_ok_match = re.search(r"const\s+entryOk\s*=\s*Boolean\(([\s\S]*?)\);", entry_code)
        if not entry_ok_match or "notification_sent" in entry_ok_match.group(1):
            add("PREMATURE_CLEAN_RETURN", "entry_ok must not depend on notification_sent")
        if "flags.clean_return = post.timerFired" not in entry_code:
            add("PREMATURE_CLEAN_RETURN", "clean_return must be computed from observed post-return checks")
        if "notification_counts_as_success: false" not in entry_code:
            add("PREMATURE_CLEAN_RETURN", "row must state that notification is not success")

        # U_R2_READBACK: raw U+r2 value read via the same winner string.
        for needle in (
            "const C0_R2_OFFSET = 0x13c;",
            "winner.charCodeAt(C0_R2_OFFSET + i)",
            "uR2 = '0x' + value.toString(16).padStart(16, '0');",
            "u_r2_readback_only: true,",
            "u_r2_read_ok: flags.u_r2_read_ok,",
            "u_r2_hex: post ? post.uR2Hex : null,",
            "post.readOk = uR2 !== null;",
            "flags.u_r2_read_ok = post.readOk ? 1 : 0;",
        ):
            if needle not in entry_code:
                add("U_R2_READBACK", f"entry.js lacks U+r2 readback piece {needle!r}")
        if "u_r2_expected" in entry_code:
            add("U_R2_READBACK", "entry.js must record the raw value only; expectation belongs to the approval")

        # STAGE_TIMINGS: ms stage timings plus measured timer resolution.
        for needle in (
            "function nowMs()",
            "function elapsedMs(from, to)",
            "function probeTimerResolutionMs()",
            "probeTimerResolutionMs()",
            "timer_resolution_ms: t ? t.timerResolutionMs : null,",
            "post_return_delay_ms: C0_POST_RETURN_DELAY_MS,",
            "alloc_probe_bytes: C0_POST_RETURN_ALLOC_BYTES,",
            "gate_ms:",
            "leak_ms:",
            "oob_ms:",
            "module_ms:",
            "final_ms:",
            "post_return_ms:",
            "total_ms:",
        ):
            if needle not in entry_code:
                add("STAGE_TIMINGS", f"entry.js lacks timing piece {needle!r}")

    return errors


def static_audit_entry_c01(entry_source: str, index_source: str) -> list[tuple[str, str]]:
    return static_audit_entry(entry_source, index_source, "c0.1")
