#!/usr/bin/env python3.11
"""Shared constants and small helpers for the C0/C0.1 bundle checker.

This module holds the frozen old-C0 contract values, the C0.1 profile
descriptor and the common exception/hashing helpers.  The C0.1 schema
constants are imported from the shared ``rs_c0_contract`` module so the
bundle checker and the stage-evidence converter cannot drift apart.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

_TOOLS_DIR = str(Path(__file__).resolve().parent)
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)

from rs_ua import UA_EXACT as SHARED_UA_EXACT  # noqa: E402
from rs_ua import UA_RE as SHARED_UA_RE  # noqa: E402
from rs_ua import has_exact_ua  # noqa: E402
import rs_c0_contract as c0_contract  # noqa: E402

SCHEMA_BUNDLE = "rs-c0-bundle/1"
SCHEMA_APPROVAL = "rs-c0-approval/1"
SCHEMA_CHECK = "rs-c0-check/1"
REGISTRY_ID = "14.42-c0-entry-only-r231233"
FIRMWARE = "14.42"
UA_EXACT = SHARED_UA_EXACT
# Old C0 stays frozen with its original boundary rule; C0.1 uses the shared
# rs_ua rule (no adjacent [0-9A-Za-z_.]).
UA_TOKEN_RE = re.compile(r"(?:^|[^0-9A-Za-z_])PlayStation 5/14\.42(?![0-9A-Za-z_]|\.\d)")
FW_HEX = "0x14420001"
KERNEL_BUILD = "r231233/releases/14.42 Dec 10 2026 11:49:12"
KERNEL_BUILD_OFFSET = "0xdd4380"

EXIT_OK, EXIT_USAGE, EXIT_REJECT = 0, 2, 3
PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BUNDLE_DIR = PROJECT_ROOT / "chains" / "fontranges-1442" / "c0"

# C0.1 profile constants come from the single shared contract module.
C01_REGISTRY_ID = c0_contract.C01_REGISTRY_ID
C01_SCHEMA_BUNDLE = c0_contract.C0_BUNDLE_SCHEMA
C01_SCHEMA_APPROVAL = c0_contract.C0_APPROVAL_SCHEMA
C01_SCHEMA_CHECK = c0_contract.C0_CHECK_SCHEMA
C01_ROW_SCHEMA = c0_contract.C0_ROW_SCHEMA
C01_POST_RETURN_DELAY_MS = c0_contract.C0_POST_RETURN_DELAY_MS
C01_POST_RETURN_ALLOC_BYTES = c0_contract.C0_POST_RETURN_ALLOC_BYTES

BUNDLE_FILES = ["LICENSE", "entry.js", "index.html"]
EXPECTED_BUNDLE_ENTRIES = {"LICENSE", "entry.js", "index.html", "bundle-manifest.json", "C0-APPROVAL.json"}
EXCLUDED_FROM_BUNDLE_HASH = {"bundle-manifest.json", "C0-APPROVAL.json"}
BUNDLE_HASH_METHOD = (
    "SHA-256 of UTF-8 lines '<sha256>  <path>\\n' concatenated in ascending path order; "
    "files excludes bundle-manifest.json and C0-APPROVAL.json."
)

# Full pin table lives in the shared contract; keep the old alias for callers.
PINNED = c0_contract.C01_PINNED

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

PROFILE_SPECS: dict[str, dict[str, Any]] = {
    "c0": {
        "schema_bundle": SCHEMA_BUNDLE,
        "schema_approval": SCHEMA_APPROVAL,
        "schema_check": SCHEMA_CHECK,
        "registry_id": REGISTRY_ID,
        "row_schema": None,
        "registry_meta_re": r'<meta\s+name="rs-c0-registry"\s+content="14\.42-c0-entry-only-r231233"\s*/?>',
        "ua_token_line": "const C0_UA_TOKEN_RE = /(?:^|[^0-9A-Za-z_])PlayStation 5\\/14\\.42(?![0-9A-Za-z_]|\\.\\d)/;",
        "ua_regex": UA_TOKEN_RE,
        "banned_skip": frozenset(),
        "checks": (
            "license", "credit", "ua_gate", "registry_meta", "one_tap_path",
            "terminal_row", "quiet_ring_buffer", "no_out_of_scope_calls",
            "no_extra_run_write", "unmodified_28_qword_rop", "clean_tail",
            "align_16k_stop", "entry_ok_logic", "no_placeholders",
        ),
    },
    "c0.1": {
        "schema_bundle": C01_SCHEMA_BUNDLE,
        "schema_approval": C01_SCHEMA_APPROVAL,
        "schema_check": C01_SCHEMA_CHECK,
        "registry_id": C01_REGISTRY_ID,
        "row_schema": C01_ROW_SCHEMA,
        "registry_meta_re": r'<meta\s+name="rs-c0-registry"\s+content="14\.42-c0\.1-entry-only-r231233"\s*/?>',
        "ua_token_line": "const C0_UA_TOKEN_RE = /(?:^|[^0-9A-Za-z_.])PlayStation 5\\/14\\.42(?![0-9A-Za-z_.])/;",
        "ua_regex": SHARED_UA_RE,
        "banned_skip": frozenset({"setTimeout"}),
        "checks": (
            "license", "credit", "ua_gate", "registry_meta", "one_tap_path",
            "async_row", "terminal_row", "quiet_ring_buffer", "no_out_of_scope_calls",
            "no_extra_run_write", "unmodified_28_qword_rop", "clean_tail",
            "align_16k_stop", "final_spray_retained", "post_return_task",
            "premature_clean_return_blocked", "u_r2_readback", "stage_timings",
            "no_placeholders",
        ),
    },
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


def norm_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def compute_bundle_hash(files_meta: dict[str, dict[str, Any]]) -> str:
    lines = []
    for path in sorted(files_meta):
        meta = files_meta[path]
        lines.append(f"{meta['sha256']}  {path}\n")
    return sha256_bytes("".join(lines).encode("utf-8"))


__all__ = [
    "SCHEMA_BUNDLE", "SCHEMA_APPROVAL", "SCHEMA_CHECK", "REGISTRY_ID",
    "FIRMWARE", "UA_EXACT", "UA_TOKEN_RE", "FW_HEX", "KERNEL_BUILD",
    "KERNEL_BUILD_OFFSET", "EXIT_OK", "EXIT_USAGE", "EXIT_REJECT",
    "PROJECT_ROOT", "DEFAULT_BUNDLE_DIR", "C01_REGISTRY_ID",
    "C01_SCHEMA_BUNDLE", "C01_SCHEMA_APPROVAL", "C01_SCHEMA_CHECK",
    "C01_ROW_SCHEMA", "C01_POST_RETURN_DELAY_MS", "C01_POST_RETURN_ALLOC_BYTES",
    "BUNDLE_FILES", "EXPECTED_BUNDLE_ENTRIES", "EXCLUDED_FROM_BUNDLE_HASH",
    "BUNDLE_HASH_METHOD", "PINNED", "EXPECTED_OFFSETS", "EXPECTED_LAYOUT",
    "EXPECTED_OBJECTS", "BANNED_CODE_PATTERNS", "APPROVAL_SCOPE",
    "PROFILE_SPECS", "C0CheckError", "fail", "sha256_bytes", "sha256_file",
    "read_json", "norm_ws", "compute_bundle_hash", "SHARED_UA_EXACT",
    "SHARED_UA_RE", "has_exact_ua", "c0_contract",
]
