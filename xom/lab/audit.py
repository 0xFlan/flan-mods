#!/usr/bin/env python3.11
"""Offline source audit for the T2 controlled lab (no console, no network).

Checks all C sources and headers for forbidden kernel helpers, direct
syscalls/libc mappings, absolute or computed kernel addresses, preprocessor
aliases, inline asm/attributes, thread/process calls outside the wrapper
layer, extra files or headers, Makefile drift, and game-target references.
Kernel-call sites are also checked against the exact approved wrapper
functions and expected call counts.
"""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
C_FILES = ("t2_lab.c", "t2_sys.c", "t2_plan.c")
HDR_FILES = ("t2_plan.h", "t2_sys.h")
ALL_FILES = C_FILES + HDR_FILES
EXPECTED_FILES = set(ALL_FILES)

ALLOWED_KERNEL_CALLS = {
    "kernel_get_vmem_protection",
    "kernel_proc_getpaddr",
    "kernel_copyin",
    "kernel_copyout",
    "kernel_mprotect",
}
KERNEL_CALL_WRAPPERS = {
    "kernel_get_vmem_protection": {"t2_sys_vma_prot"},
    "kernel_proc_getpaddr": {"dmap_place", "t2_sys_paddr"},
    "kernel_copyin": {"t2_sys_dmap_write"},
    "kernel_copyout": {"t2_sys_dmap_readback", "t2_sys_dmap_check"},
    "kernel_mprotect": {"mprotect_own"},
}
EXPECTED_KERNEL_CALL_COUNTS = {
    ("t2_sys_vma_prot", "kernel_get_vmem_protection"): 1,
    ("dmap_place", "kernel_proc_getpaddr"): 1,
    ("t2_sys_paddr", "kernel_proc_getpaddr"): 1,
    ("t2_sys_dmap_write", "kernel_copyin"): 1,
    ("t2_sys_dmap_readback", "kernel_copyout"): 1,
    ("t2_sys_dmap_check", "kernel_copyout"): 1,
    ("mprotect_own", "kernel_mprotect"): 1,
}
SYSCALL_WRAPPERS = {
    "SYS_mmap": {"t2_sys_mmap_rw"},
    "SYS_mprotect": {"t2_sys_syscall_mprotect_ro"},
}
EXPECTED_SYSCALL_COUNTS = {
    ("t2_sys_mmap_rw", "SYS_mmap"): 1,
    ("t2_sys_syscall_mprotect_ro", "SYS_mprotect"): 1,
}
REQUIRED_SYS_EXPRESSIONS = (
    "return kernel_get_vmem_protection(g_self_pid, (intptr_t)addr, len);",
    "rc = kernel_proc_getpaddr(g_self_pid, (unsigned long)addr, &phys, &plen);",
    "if (kernel_proc_getpaddr(g_self_pid, (unsigned long)(addr + off), &phys, &pl) != 0) {",
    "if (kernel_copyin((const uint8_t *)src + off, (intptr_t)place, chunk) != 0) {",
    "if (kernel_copyout((intptr_t)place, (uint8_t *)dst + off, chunk) != 0) {",
    "if (kernel_copyout((intptr_t)place, tmp, chunk) != 0) {",
    "if (kernel_mprotect(g_self_pid, (intptr_t)addr, len, prot) != 0) {",
    "raw = __crt_syscall(SYS_mmap, (long)0, (long)len, (long)(PROT_READ | PROT_WRITE), "
    "(long)(MAP_PRIVATE | MAP_ANONYMOUS), (long)-1, (long)0);",
    "rc = __crt_syscall(SYS_mprotect, (long)(uintptr_t)addr, (long)len, (long)PROT_READ);",
    "pid = (long)getpid();",
    "g_self_pid = (pid_t)pid;",
    "if (!t2_self_pid_ok(pid)) { return -1; }",
    "g_dmap_base = (uint64_t)KERNEL_ADDRESS_DMAP_BASE;",
    "if (!t2_dmap_base_ok(g_dmap_base)) { g_dmap_base = 0; return -2; }",
    "int t2_sys_region_owned(uint64_t addr, size_t len) { if (!g_ready) { return 0; } "
    "for (int i = 0; i < g_region_count; i++) { "
    "if (t2_region_range_ok(g_regions[i].addr, g_regions[i].len, addr, len)) { return 1; } "
    "} return 0; }",
    "if (!g_ready || out == NULL || !t2_region_size_ok(len) || "
    "g_region_count >= T2_MAX_OWNED_REGIONS) { return -1; }",
    "g_regions[g_region_count].addr = addr; g_regions[g_region_count].len = len; "
    "g_region_count++;",
)

# A fresh anonymous mapping has no present PTEs until written. Both stages
# must fault in the own region with the probe word, check the fill result,
# then walk the page table with t2_sys_paddr. The check requires the exact
# normalized sequence at function top level (brace depth 1) and exactly one
# fill call and one paddr call, so a guarded, dead or duplicate call fails.
LAB_FAULT_IN_SEQUENCE = (
    "log_line(\"\", (unsigned long long)region); "
    "rc = t2_sys_user_fill(region, T2_REGION_SIZE, T2_PROBE_WORD); "
    "log_line(\"\", rc); "
    "if (rc != 0) { return fail(4, \"\", rc); } "
    "trace(T2_STEP_PADDR); "
    "rc = t2_sys_paddr(region, T2_REGION_SIZE, &paddr, &plen);"
)
LAB_FAULT_IN_FUNCTIONS = ("run_copyin", "run_dmap")

# Every function body in the three C files is pinned by normalized SHA-256.
# A future edit must update both the file hash and this function hash after
# human review; removing a guard, shadowing g_self_pid, or weakening the join
# fail-stop then fails the audit even when source hashes are repinned.
FUNCTION_SHA256 = {
    "t2_sys.c": {
        "t2_sys_ready": "ae79521fe3350288ab3961389cb83614e53750964755f1d10737bc51b10c7749",
        "t2_sys_self_pid": "a443768801b6a3853b0c1fe3660d12c4156cda696fbb9b5ad717fddeaec3392e",
        "t2_sys_dmap_base": "0dd8a2bc03948c4666e2b38dc8e8d7316417b0116a0ef5a5ac8f5eb53fa231d8",
        "t2_sys_init": "94ad2b402122f7cdd05973d42031b739b15c38c735675a3cd52c93411dfbe9d9",
        "t2_sys_region_owned": "6ce011d21d8605938b3c4de50049b3d75e3db75b89b19cb88984f4cbe78ebfd5",
        "t2_sys_mmap_rw": "0353a128d6e5753d4db8824861ac0504773cd7a93791b77a61e8e3a1f15b0651",
        "t2_sys_vma_prot": "98ef84f9ae93a3b35a019ed6a881e121a2a2317e9a68468b40df972cd5207a22",
        "chunk_at": "4e1e8bad427bf8ae84db99cdd9a75595e0c0b1813a3736748b5ddeb784cfd3b9",
        "dmap_place": "3de3a51f4f1bdb8dfa265161d92ec2b16f9078ab7af0a739294f9a2d21b514b0",
        "t2_sys_paddr": "5f2204cbf6c355dce93dbf1f48f4dd8f3ee6fa8335cb9a5d66b05df274b861c8",
        "t2_sys_dmap_write": "61bd3b6ef0f8a562298ccf6233c26821c83c575eae327d3f1338d17928af9547",
        "t2_sys_dmap_fill": "b43518b7a7941a02745c64ddaaefcf0e153708ae1a1aacccfbeaaadc8dc90c59",
        "t2_sys_dmap_readback": "452946b17cff68ebae96903f8e58a95226db0b3f4a389da0ce76170a8d7a961b",
        "t2_sys_dmap_check": "8413f014602c4898b164c0556ddf190ac44794bbdf903df109c72c0a3b85f275",
        "mprotect_own": "09e7d801c4816d12dad6db2c3d4a50ca2db42765b1bf63a2287f199ac096373e",
        "t2_sys_kernel_mprotect_rw": "a5dbaf2a037e720651039f4236dd73e30d8269ebbf4d77d1a26e7375387bf110",
        "t2_sys_kernel_mprotect_rwx": "158acf65525bd5375782c59719d0392ef023600c84769e289e979d67a27b47ab",
        "t2_sys_kernel_mprotect_rx": "87effd7669aff148d0645effdf8bddec1fa9f6c9ea02204d16fa7acd4bedec45",
        "t2_sys_syscall_mprotect_ro": "52c8b973cb1e96d60401be6d5fb04320803c6d1b30d37206eeec8815b2f2cccf",
        "t2_sys_user_write": "9c70a183d6fe0ad1c3213252690df5719579be69786140836e7c08e631394271",
        "t2_sys_user_read": "589ea0a7dbad5f60c6d19b0ceaf09c51b4ba8cdbf8d408c9d2f8e99202ccbe67",
        "user_fill_words": "8db7f58bb1f0fc43fc846a3a5798a23c237bb961a9bdad4ccb1d3aec857bab9a",
        "user_check_words": "2be59e55edb74b10ffbc4251c4c2a944a3f6d4bcb5a7c332fc575fbb736b0427",
        "t2_sys_user_fill": "843138efd58fa715c33bf198cc955a4276fd18e6cb28fd8fe0a9cb5f19055fc6",
        "t2_sys_user_check": "4ea2344471e17890dbb4953e4a4c45043def7f156771c1e5525adc5b7036e325",
        "t2_sys_user_fill_own": "b74ee0657fdd297380e319c8e4ca07c23c57de59c1a87ddab4d082d43261eb9d",
        "t2_sys_user_check_own": "0b90308244deb032ec7846efac1ae4568388807233015208b28f5e45f1c2fd50",
        "t2_sys_user_zero": "b961fe57a61ff43d6ba5f9cfa6889294f2be4d7730c819beb1557caa1ac16136",
        "t2_sys_user_check_zero": "25a0bd8d637ac750bf9cf802e4c14654f19dc06966902ce8f44fd423ad1f20bd",
        "thread_entry": "5758404fe82bd44480409c5598bf3615198516d5c98c9b8c13b2648f350e0d0e",
        "t2_sys_thread_create_join": "dca84767aae177b6d2f9be5371407888afa8665ba1135709ef9ee266b723d70d",
    },
    "t2_lab.c": {
        "log_line": "28beba2b2a8b179d19988737d7fe4c5968f8bf67efcb7860d0ef74b0cbfef55b",
        "fail": "a609af9a76fdbfe552578344f7774033a4e5223044c126fcfc9450e398a8c256",
        "trace": "56cfb31a7b5acdd854dc4b318762acf2a453d1a46f4cbb8977167340acf588a0",
        "done_pass": "157f4caa31e72b46378b4f2c14473e65e49d362aa5513e6ad4d946fbf4b9f18c",
        "cleanup_exec_mapping": "49a444b3ce7298dfa95c863daed2372aaea5c9290ce2f0220e43e821fe07f52f",
        "check_vma": "fcf40d66977e045b1c96d23aa4e25e56b6b5c9799b12e1718216975bdaf982ef",
        "do_mmap": "f5b93efab95e1f7670010153cca48667b5abdf30cf8ff6fa6309c3dd8d2f053c",
        "stub_thread_fn": "4afdbdb96eca0224378b988c2b040d20d0debd889867360803df520105c43cff",
        "flow_worker_fn": "8927820cc829b05f8655d7bf6830e32f40bc2fbf8d424c4c956df22371eaf82b",
        "run_copyin": "2c25829ef6cb2f4a9c4a294779b200e4d8a03fae22b7dc16d27c7e8589b12ee7",
        "run_mmap": "d3960c788458903056fac16b921e5c163ac3c15dd9325a49455815982f90d895",
        "run_dmap": "4556b675bb01b87dba9779e8b61897163c78542cc8d13c49fb1ccd27ddbf2afa",
        "run_mprotect": "5f611226f315280b1fac2ecae4f5cbbf3a9b1a86d067906c9fdf484af8310112",
        "run_stub": "30e08a46440bde1b9b71f5f34b6fddd780f9adfb6a13080b731d92a6049a1e75",
        "run_flow": "b89936a88d9719e11c808620228c095a639e91a07ca3bba08955e54a9c1d0613",
        "main": "7fe17e1dc0cc5d28a8089677785281c985c813131a670ba50a9ec455e6bc0a48",
    },
    "t2_plan.c": {
        "t2_stage_name": "c374af3ab9bf072320a297314cd2e16cdb8f476a78b8cf71b55f71c7abebba13",
        "t2_parse_stage": "123284d7557177989472c3b7598eb5a8086c04753e8485d59275f85efaa5673a",
        "t2_stage_steps": "9260d784c0393fbc5ed443e6de43d21949628b74719384dba6df8fc913b0500a",
        "t2_step_order_valid": "ef9288ed91dd87a2630d7e0905dc46f805209abf57da985b61b1e697cea41363",
        "t2_step_sequence_complete": "34c3fba4b91802cba360197590bcc88edd476549848cb6d185f5466590fb2ea8",
        "is_power_of_two": "ef59a137d152a4c1f34cbec1e2923eaaa9f8e85406b405825ef0d6af6abb4a6d",
        "t2_round_up": "0b7fd9cbc683e555f2e4614f0aaf4824a0899d12c1d4190fb6882d433fb04448",
        "t2_align_up_u64": "1b0e907bd3683a014c59c718d49289331cfa8b89d735b808584a3134ea7220eb",
        "t2_is_aligned_u64": "c156d9ac33bf49db2a36dd67c13255268d08c42e649ad5e897a7f01a587de264",
        "t2_self_pid_ok": "15c8c440af3b35fda2dfe179abd33ffb283c2d678d88ed5f20085b95fe252635",
        "t2_region_size_ok": "6df85fce9faa54d8860e4982e0655fcd849a70bf46daa52c355e6e2a8b86fd97",
        "t2_region_addr_ok": "dac2cfb407de11f98a42fb95f8fd3a2d94c8854ceb778032e1438a91dfb24354",
        "t2_region_range_ok": "ce178370e96cec69a0161d64b4d2b654fc4a54d29c9eacc8d552c8ad8194869d",
        "t2_flow_split_ok": "2a450b50c838c55a6b9d8fb2828178285a104a748b9a2fa8e201f83bbd9408e9",
        "t2_fill_word": "0b7fe7db7f7dbeb8d69dfb0f06daf7518320cda93754764d7a377efefd4f0a60",
        "t2_check_word": "f86dcbb3220f265cafa4a5d3631ad676be50a5c8719cd7626657f2e8d5d418ea",
        "t2_fill_own_address": "0b72511e58ab8ab72555ce8efb077c8d24c601389f3ee067b342eb11fcfaea06",
        "t2_check_own_address": "b0a657980e282f21c1f4dc5f5fdf3f75f40ad36442975adc5adc75b7afae6e29",
        "t2_build_stub": "cf5ecfef2f64fa0ab3d6f184e432ffe0310009916b215ecef4982ec7c510e838",
        "t2_check_stub": "1303a2ddf94d552c07ba3043f6bdfdacceea416bd99603bd5189e39da22a2642",
        "t2_vma_prot_matches": "ee86e86650eaec34ec8066c1e4be066ed0ea2352879f5b08146c8f3200825659",
        "t2_paddr_offset_ok": "d8a1fafbca272b6612d6819c181efc4dfea20d2eafb27b0998b902eed3001b98",
        "dmap_chunk_fits_page": "8fbd1e7a1af2588f6ff2036c49615f98dfbd36cbc965d9d36a051ec449189f53",
        "t2_dmap_chunk_ok": "4b33ae22dcf6c9b86404db51f2c54f70272952aa72b153711ee085d027e2c2ef",
        "t2_dmap_base_ok": "75803edb3fcaa5722e6aef5f75a024b7dd155c68dcb55aad5dac56bc09227fa7",
        "t2_dmap_addr_ok": "bf76097fb83ce0303877e230c9050e88fddcd9febed815b7e009069800256512",
    },
}

ALLOWED_SYSCALL_NUMBERS = set(SYSCALL_WRAPPERS)
ALLOWED_DIRECTIVES_C = {"include", "define"}
ALLOWED_DIRECTIVES_H = {"include", "define", "ifdef", "ifndef", "endif"}
ALLOWED_PS5_HEADERS = {
    "t2_lab.c": {"ps5/klog.h"},
    "t2_sys.c": {"ps5/kernel.h"},
}
ALLOWED_LOCAL_HEADERS = {
    "t2_lab.c": {"t2_plan.h", "t2_sys.h"},
    "t2_sys.c": {"t2_plan.h", "t2_sys.h"},
    "t2_plan.c": {"t2_plan.h"},
}
ALLOWED_SYSTEM_HEADERS = {
    "stdarg.h", "stddef.h", "stdint.h", "stdio.h", "string.h",
    "sys/mman.h", "pthread.h", "sys/syscall.h", "unistd.h",
}
THREAD_PROC_NAMES = ("pthread_create", "pthread_join", "_exit", "getpid")
THREAD_PROC_WRAPPERS = {
    "pthread_create": {"t2_sys_thread_create_join"},
    "pthread_join": {"t2_sys_thread_create_join"},
    "_exit": {"t2_sys_thread_create_join"},
    "getpid": {"t2_sys_init"},
}
EXPECTED_THREAD_PROC_COUNTS = {
    ("t2_sys_thread_create_join", "pthread_create"): 1,
    ("t2_sys_thread_create_join", "pthread_join"): 1,
    ("t2_sys_thread_create_join", "_exit"): 1,
    ("t2_sys_init", "getpid"): 1,
}
KERNEL_ADDR_MIN = 0xFFFF800000000000
ALLOWED_SHIFT_LINES = {
    "#define T2_USER_ADDR_LIMIT  (1ULL << 47)",
    "#define T2_KERNEL_ADDR_MIN  (0xffff8000ULL << 32)",
}
SOURCE_SHA256 = {
    "t2_lab.c": "47b8aceb8c2ace67960d4650d5c8042b236d9af1cec9c63044dc152ee940b99a",
    "t2_sys.c": "e79b2a44939f4e99853479662491954c33fd7ea5a288c9fe34fd4a7924ed0111",
    "t2_plan.c": "ffe925b974882a763a934e43e7c39de97994baff6f7d0f5921fe9c04cfc890a1",
    "t2_plan.h": "798b50b03faf6716af54e464e49852df533bb0af94eacd69e3b0c7712d4a0764",
    "t2_sys.h": "96882b86df071d03e0c74bbb89f8f29f51c5767ca6942fe7eba290f6ca694a39",
}
MAKEFILE_SHA256 = "16c6f95b33b70a53ab0ea7617acccfe1cd788d316fefce9110e65ff71aa11cf3"
SKELETON_SHA256 = {
    "t2_plan.h": "f4394e279dc0c35f384d8f6e1feb2a56bf11d5e4acd48bc63f183cdf1fee4efe",
    "t2_sys.h": "ff32b64026892b4e7f52c9f6782bfe02d23ae104812a265971ce79e65994a035",
    "t2_sys.c": "5bfd9307d81bd8d94b18e70d90740db8f83e7ceee4461c5487f3eb265155e2d3",
    "t2_lab.c": "45466c63bb6eb3986783043ccd69c3f62e3063e910f7073e00161429441ce49b",
    "t2_plan.c": "c7d10ac7faaf0ed9a109db28f7d85977c26c84ef73f121dc216669d7269cdcbb",
}
REQUIRED_MACROS = {
    "t2_plan.h": {
        "RS_T2_PLAN_H": "",
        "T2_PAGE_SIZE": "0x4000u",
        "T2_SMALL_PAGE_SIZE": "0x1000u",
        "T2_REGION_SIZE": "T2_PAGE_SIZE",
        "T2_FLOW_REGION_SIZE": "0x8000u",
        "T2_FLOW_CODE_PREFIX": "T2_PAGE_SIZE",
        "T2_MIN_USER_ADDR": "0x10000ULL",
        "T2_USER_ADDR_LIMIT": "(1ULL << 47)",
        "T2_KERNEL_ADDR_MIN": "(0xffff8000ULL << 32)",
        "T2_TEST_WORD": "0x525332544C414231ULL",
        "T2_PROBE_WORD": "0x50524F4245414C31ULL",
        "T2_STUB_RETURN": "0x2au",
        "T2_STUB_LEN": "8u",
        "T2_NOP": "0x90u",
    },
    "t2_sys.h": {
        "RS_T2_SYS_H": "",
        "T2_MAX_OWNED_REGIONS": "4",
    },
    "t2_lab.c": {
        "T2_TRACE_MAX": "64",
    },
}

_TOKEN_RE = re.compile(
    r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'",
    re.S,
)
_FORBIDDEN_NAME_RE = re.compile(
    r"\b(?:clear_xotext\w*|xotext_access\w*|nptxo_\w+|mdbg_\w*|"
    r"kernel_proc_copyin|kernel_proc_copyout|SYS_mdbg_call|"
    r"sysctl\w*|kexec\w*|ptrace|process_vm_readv|process_vm_writev|"
    r"fork\w*|vfork\w*|clone\d*|execve\w*|execv\w*|execl\w*|dlopen|dlsym|"
    r"_+fork\w*|_+Exit\w*|exit\w*|"
    r"_+pthread_create|_+pthread_join|"
    r"pthread_exit|pthread_cancel|pthread_detach|"
    r"(?:_+)?sceKernel[A-Za-z0-9_]*|"
    r"__asm__|__asm|asm|__attribute__|__attribute|__declspec|"
    r"_Pragma|__pragma)\b"
)
_MACRO_SENSITIVE_RE = re.compile(
    r"\b(?:kernel_[A-Za-z0-9_]*|__crt_syscall|SYS_mmap|SYS_mprotect|"
    r"pthread_create|pthread_join|_exit|getpid|mmap|mprotect|syscall|"
    r"KERNEL_ADDRESS_DMAP_BASE)\b"
)
_GAME_TARGET_RE = re.compile(r"\b(?:GTA|PPSA01547|gta5|gta6)\b")
_HEX_RE = re.compile(r"\b0[xX][0-9A-Fa-f]+\b")
_DEC_RE = re.compile(r"\b[0-9]{10,}\b")
_NUM_OP_RE = re.compile(
    r"(?:0[xX][0-9A-Fa-f]+|\d+)[uUlL]*\s*(?:\||\+|-|\*|/|%|&|\^)\s*"
    r"(?:0[xX][0-9A-Fa-f]+|\d+)[uUlL]*"
)
_DIRECT_MAP_RE = re.compile(
    r"\b(?:_+libc_|_+)?(?:mmap|mprotect|syscall)(?:64)?\b"
)
_FUNC_DEF_RE = re.compile(
    r"(?m)^[A-Za-z_][A-Za-z0-9_ \t\*]*\b([A-Za-z_][A-Za-z0-9_]*)\s*"
    r"\([^;{}]*\)\s*\{",
    re.S,
)
_PIPE_RE = re.compile(r"(?<!\|)\|(?!\|)")


def strip_c(text: str) -> str:
    """Blank comments, strings and char literals while keeping line count."""

    def repl(match: re.Match[str]) -> str:
        token = match.group(0)
        if token.startswith("/*"):
            return "\n" * token.count("\n")
        if token.startswith("//"):
            return ""
        return '""'

    return _TOKEN_RE.sub(repl, text)


def strip_comments(text: str) -> str:
    """Blank comments only, keeping strings for #include/#define checks."""

    def repl(match: re.Match[str]) -> str:
        token = match.group(0)
        if token.startswith("/*"):
            return "\n" * token.count("\n")
        if token.startswith("//"):
            return ""
        return token

    return _TOKEN_RE.sub(repl, text)


def line_no(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def function_ranges(text: str) -> list[tuple[int, int, str]]:
    ranges: list[tuple[int, int, str]] = []
    for match in _FUNC_DEF_RE.finditer(text):
        depth = 1
        pos = match.end()
        while pos < len(text) and depth:
            if text[pos] == "{":
                depth += 1
            elif text[pos] == "}":
                depth -= 1
            pos += 1
        if depth == 0:
            ranges.append((match.start(), pos, match.group(1)))
    return ranges


def skeleton_text(text: str, ranges: list[tuple[int, int, str]]) -> str:
    pieces: list[str] = []
    last = 0
    for start, end, name in ranges:
        pieces.append(text[last:start])
        pieces.append(f"FN:{name}")
        last = end
    pieces.append(text[last:])
    return " ".join("".join(pieces).split())


def single_pipe_ok(line: str) -> bool:
    cleaned = line.replace("||", "  ")
    for match in _PIPE_RE.finditer(cleaned):
        left = cleaned[:match.start()].rstrip()
        right = cleaned[match.end():].lstrip()
        left_tok = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*$", left)
        right_tok = re.match(r"\(*\s*([A-Za-z_][A-Za-z0-9_]*)", right)
        if left_tok is None or right_tok is None:
            return False
        if not (left_tok.group(1).startswith(("PROT_", "MAP_")) and
                right_tok.group(1).startswith(("PROT_", "MAP_"))):
            return False
    return True


def audit_dir(root: Path) -> list[str]:
    raw: dict[str, str] = {}
    clean: dict[str, str] = {}
    errors: list[str] = []

    discovered = {
        path.name
        for path in root.iterdir()
        if path.is_file() and path.suffix in (".c", ".h")
    }
    for extra in sorted(discovered - EXPECTED_FILES):
        errors.append(f"unexpected source/header file: {extra}")
    for path in root.iterdir():
        if path.is_file() and path.suffix == ".py" and path.name != "audit.py":
            errors.append(f"unexpected Python file: {path.name}")
    root_names = {path.name for path in root.iterdir()}
    for alt in ("GNUmakefile", "makefile"):
        if alt in root_names:
            errors.append(f"unexpected alternate makefile: {alt}")
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if len(rel.parts) > 1 and (
            path.suffix in (".c", ".h", ".py")
            or path.name in ("Makefile", "GNUmakefile", "makefile")
        ):
            errors.append(f"unexpected nested build/source file: {rel}")

    for name in ALL_FILES:
        path = root / name
        if not path.is_file():
            errors.append(f"missing source file: {name}")
            continue
        original_bytes = path.read_bytes()
        if hashlib.sha256(original_bytes).hexdigest() != SOURCE_SHA256.get(name):
            errors.append(f"{name} differs from the audited source")
        original = original_bytes.decode("utf-8")
        # C line splices join tokens for the compiler, so fold them first.
        folded = re.sub(r"\\\r?\n", "", original)
        raw[name] = folded
        clean[name] = strip_c(folded)

    makefile = root / "Makefile"
    if not makefile.is_file():
        errors.append("missing Makefile")
    elif hashlib.sha256(makefile.read_bytes()).hexdigest() != MAKEFILE_SHA256:
        errors.append("Makefile differs from the audited copy")

    def err(name: str, text: str, offset: int, message: str) -> None:
        errors.append(f"{name}:{line_no(text, offset)}: {message}")

    kernel_counts: dict[tuple[str, str], int] = {}
    syscall_counts: dict[tuple[str, str], int] = {}
    thread_counts: dict[tuple[str, str], int] = {}
    file_ranges: dict[str, list[tuple[int, int, str]]] = {}
    for fname in C_FILES:
        if fname not in clean:
            continue
        ranges = function_ranges(clean[fname])
        file_ranges[fname] = ranges
        expected_funcs = FUNCTION_SHA256.get(fname, {})
        seen_names: list[str] = []
        for start, end, fn_name in ranges:
            seen_names.append(fn_name)
            body = " ".join(clean[fname][start:end].split())
            digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
            if fn_name not in expected_funcs:
                errors.append(f"{fname}: unexpected function definition {fn_name!r}")
            elif digest != expected_funcs[fn_name]:
                errors.append(f"{fname}: function {fn_name!r} differs from the audited function")
        for i, (_, end1, name1) in enumerate(ranges):
            for start2, _, name2 in ranges[i + 1:]:
                if start2 < end1:
                    errors.append(f"{fname}: overlapping function ranges {name1}/{name2}")
        for dup in sorted({n for n in seen_names if seen_names.count(n) > 1}):
            errors.append(f"{fname}: duplicate function definition {dup!r}")
        for fn_name in expected_funcs:
            if fn_name not in seen_names:
                errors.append(f"{fname}: required function {fn_name!r} is missing or unparsed")
    for fname in ALL_FILES:
        if fname not in clean:
            continue
        skeleton = skeleton_text(clean[fname], file_ranges.get(fname, []))
        digest = hashlib.sha256(skeleton.encode("utf-8")).hexdigest()
        if digest != SKELETON_SHA256.get(fname):
            errors.append(f"{fname}: top-level text differs from the audited skeleton")
    for fname, ranges in file_ranges.items():
        text = clean[fname]
        covered = bytearray(len(text))
        for start, end, _ in ranges:
            end = min(end, len(text))
            covered[start:end] = b"\x01" * (end - start)
        for match in re.finditer(r"\b[A-Za-z_][A-Za-z0-9_]*\s*\([^;{}]*\)\s*\{", text):
            if not covered[match.start()]:
                errors.append(f"{fname}: unparsed function-like definition is not allowed")
        pos = 0
        prev_delim = 0
        text_len = len(text)
        while pos < text_len:
            if covered[pos]:
                while pos < text_len and covered[pos]:
                    pos += 1
                prev_delim = pos
                continue
            ch = text[pos]
            if ch == "{":
                chunk = text[prev_delim:pos]
                allowed_block = (
                    ("=" in chunk and ")" not in chunk)
                    or re.search(r"\b(?:struct|enum|union|typedef)\b", chunk) is not None
                )
                if not allowed_block:
                    errors.append(f"{fname}: unparsed top-level brace or definition is not allowed")
                    pos += 1
                    prev_delim = pos
                    continue
                depth = 1
                pos += 1
                while pos < text_len and depth:
                    if text[pos] == "{":
                        depth += 1
                    elif text[pos] == "}":
                        depth -= 1
                    pos += 1
                prev_delim = pos
                continue
            if ch in ";}":
                prev_delim = pos + 1
            pos += 1
    sys_ranges = file_ranges.get("t2_sys.c", [])

    def enclosing(pos: int) -> str | None:
        for start, end, fn_name in sys_ranges:
            if start <= pos < end:
                return fn_name
        return None

    for name in ALL_FILES:
        if name not in clean:
            continue
        text = clean[name]
        directive_lines = strip_comments(raw[name]).splitlines()
        for match in _FORBIDDEN_NAME_RE.finditer(text):
            err(name, text, match.start(), f"forbidden identifier {match.group(0)!r}")
        for match in re.finditer(r"\b_*[Ee]xit[A-Za-z0-9_]*\b", text):
            token = match.group(0)
            if token != "_exit":
                err(name, text, match.start(), f"forbidden exit variant {token!r}")
        for match in re.finditer(r"\b_*pthread_[A-Za-z0-9_]*\b", text):
            token = match.group(0)
            if token not in THREAD_PROC_NAMES and token != "pthread_t":
                err(name, text, match.start(), f"forbidden thread identifier {token!r}")
        for match in _HEX_RE.finditer(text):
            if int(match.group(0), 16) >= KERNEL_ADDR_MIN:
                err(name, text, match.start(), f"hard-coded kernel address {match.group(0)}")
        for match in _DEC_RE.finditer(text):
            if int(match.group(0), 10) >= KERNEL_ADDR_MIN:
                err(name, text, match.start(), f"hard-coded kernel address {match.group(0)}")
        for match in _NUM_OP_RE.finditer(text):
            err(name, text, match.start(), "computed numeric literal expression is not allowed")

        seen_macros: set[str] = set()
        for lineno, line in enumerate(directive_lines, 1):
            stripped = line.lstrip()
            if not stripped.startswith("#"):
                continue
            allowed_directives = ALLOWED_DIRECTIVES_C if name.endswith(".c") else ALLOWED_DIRECTIVES_H
            directive = re.match(r"#\s*([A-Za-z_][A-Za-z0-9_]*)", stripped)
            if directive is None or directive.group(1) not in allowed_directives:
                errors.append(f"{name}:{lineno}: disallowed or malformed preprocessor directive")
                continue
            word = directive.group(1)
            if word == "include":
                rest = stripped[directive.end():]
                local = re.match(r'\s*"([^"]+)"\s*$', rest)
                system = re.match(r"\s*<([^>]+)>\s*$", rest)
                if local:
                    header = local.group(1)
                    if header not in ALLOWED_LOCAL_HEADERS.get(name, set()):
                        errors.append(f"{name}:{lineno}: disallowed local header {header!r}")
                elif system:
                    header = system.group(1)
                    if header.startswith("ps5/"):
                        if header not in ALLOWED_PS5_HEADERS.get(name, set()):
                            errors.append(f"{name}:{lineno}: disallowed PS5 header {header!r}")
                    elif header not in ALLOWED_SYSTEM_HEADERS:
                        errors.append(f"{name}:{lineno}: unlisted system header {header!r}")
                else:
                    errors.append(f"{name}:{lineno}: computed or malformed #include is not allowed")
            elif word == "define":
                if "##" in stripped or "%:" in stripped or _MACRO_SENSITIVE_RE.search(stripped):
                    errors.append(f"{name}:{lineno}: macro alias or token paste is not allowed")
                mdef = re.match(r"#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)(.*)$", stripped)
                macro_name = mdef.group(1) if mdef else ""
                macro_tail = mdef.group(2) if mdef else ""
                if not (macro_name.startswith("T2_") or macro_name.startswith("RS_")):
                    errors.append(f"{name}:{lineno}: disallowed macro name {macro_name!r}")
                if macro_tail.startswith("("):
                    errors.append(f"{name}:{lineno}: function-like macro is not allowed")
                if "{" in macro_tail or "}" in macro_tail:
                    errors.append(f"{name}:{lineno}: brace in macro body is not allowed")
                if (_FORBIDDEN_NAME_RE.search(macro_tail)
                        or _DIRECT_MAP_RE.search(macro_tail)
                        or re.search(r"\bt2_[A-Za-z0-9_]*\b", macro_tail)
                        or re.search(r"\bg_(?:self_pid|dmap_base|ready|region_count|regions)\b", macro_tail)
                        or re.search(r"\b(?:KERNEL_ADDRESS_DMAP_BASE|__crt_syscall|SYS_[A-Za-z0-9_]+|pthread_|getpid|_exit)\b", macro_tail)):
                    errors.append(f"{name}:{lineno}: macro body aliases a protected identifier")
                if name in REQUIRED_MACROS:
                    seen_macros.add(macro_name)
                    req = REQUIRED_MACROS[name]
                    if macro_name not in req:
                        errors.append(f"{name}:{lineno}: unexpected macro {macro_name!r}")
                    elif " ".join(macro_tail.split()) != req[macro_name]:
                        errors.append(
                            f"{name}:{lineno}: macro {macro_name} differs from the audited value"
                        )
                rest = re.sub(
                    r"^#\s*define\s+[A-Za-z_][A-Za-z0-9_]*(?:\([^)]*\))?", "", stripped
                )
                if stripped not in ALLOWED_SHIFT_LINES and re.search(r"[|&^+*/%<>]", rest):
                    errors.append(f"{name}:{lineno}: operator-valued macro is not allowed")

        for macro_name in REQUIRED_MACROS.get(name, {}):
            if macro_name not in seen_macros:
                errors.append(f"{name}: required macro {macro_name!r} is missing")

        macro_numeric = set()
        for line in directive_lines:
            mdefn = re.match(r"\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)\s+(.+)$", line)
            if mdefn:
                val = re.sub(r"[\s()uUlL]", "", mdefn.group(2))
                if re.fullmatch(r"0[xX][0-9A-Fa-f]+|\d+", val):
                    macro_numeric.add(mdefn.group(1))
        flat_text = text.replace("(", " ").replace(")", " ")
        numeric_assigned = set(re.findall(
            r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:[A-Za-z_][A-Za-z0-9_]*\s+)*"
            r"(?:0[xX][0-9A-Fa-f]+|\d{10,})",
            flat_text,
        ))
        for m in re.finditer(
            r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:[A-Za-z_][A-Za-z0-9_]*\s+)*"
            r"([A-Za-z_][A-Za-z0-9_]*)\b",
            flat_text,
        ):
            if m.group(2) in macro_numeric:
                numeric_assigned.add(m.group(1))
        numeric_assigned |= macro_numeric
        for lineno, line in enumerate(text.splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue  # directives/includes are checked above
            for match in _DIRECT_MAP_RE.finditer(line):
                errors.append(
                    f"{name}:{lineno}: direct mapping/syscall identifier {match.group(0)!r}"
                )
            if re.search(r"~\s*\(*\s*(?:0[xX][0-9A-Fa-f]+|\d+)", line):
                errors.append(f"{name}:{lineno}: bitwise NOT of a numeric literal is not allowed")
            flat_line = line.replace("(", " ").replace(")", " ")
            flat_line = re.sub(
                r"(?:\s*[+-]\s*0\b|\s*\*\s*1\b|\s*/\s*1\b)", "", flat_line
            )
            for add in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\+\s*([A-Za-z_][A-Za-z0-9_]*)\b", flat_line):
                if add.group(1) in numeric_assigned and add.group(2) in numeric_assigned:
                    errors.append(
                        f"{name}:{lineno}: addition of numeric-literal variables may compose a kernel address"
                    )
            if "^" in line:
                errors.append(f"{name}:{lineno}: '^' operator is not allowed")
            if not single_pipe_ok(line):
                errors.append(f"{name}:{lineno}: bitwise OR outside allowlisted PROT/MAP flags")
            if "<<" in line or ">>" in line:
                allowed = (
                    name == "t2_plan.h" and line.strip() in ALLOWED_SHIFT_LINES
                    and ">>" not in line
                )
                if not allowed:
                    errors.append(f"{name}:{lineno}: bit-shift expression is not allowed")
            if "%:" in line:
                errors.append(f"{name}:{lineno}: digraph token paste/operator not allowed")

        for match in re.finditer(r"\b(kernel_[A-Za-z0-9_]*)\b", text):
            token = match.group(1)
            if name != "t2_sys.c":
                err(name, text, match.start(), f"kernel identifier {token} outside t2_sys.c")
                continue
            if token not in ALLOWED_KERNEL_CALLS:
                err(name, text, match.start(), f"kernel identifier {token} is not allowlisted")
                continue
            start = text.rfind("\n", 0, match.start()) + 1
            before = text[start:match.start()]
            after = text[match.end():]
            if before.rstrip().endswith("&") or not re.match(r"\s*\(", after):
                err(name, text, match.start(), f"{token} must only appear as a direct call")
                continue
            fn_name = enclosing(match.start())
            if fn_name is None:
                stmt_start = max(text.rfind(";", 0, match.start()),
                                 text.rfind("}", 0, match.start())) + 1
                stmt_end = text.find(";", match.start())
                if stmt_end == -1:
                    stmt_end = len(text)
                stmt = " ".join(text[stmt_start:stmt_end + 1].split())
                prototype = (
                    "int kernel_proc_getpaddr(pid_t pid, unsigned long vaddr, "
                    "unsigned long *paddr, unsigned long *plen);"
                )
                if not (token == "kernel_proc_getpaddr" and stmt == prototype):
                    err(name, text, match.start(),
                        f"{token} at file scope outside approved prototype")
                continue
            if fn_name not in KERNEL_CALL_WRAPPERS.get(token, set()):
                err(name, text, match.start(),
                    f"{token} called from unapproved wrapper {fn_name!r}")
                continue
            key = (fn_name, token)
            kernel_counts[key] = kernel_counts.get(key, 0) + 1

        for match in re.finditer(r"\b__crt_syscall\b", text):
            if name != "t2_sys.c":
                err(name, text, match.start(), "__crt_syscall outside t2_sys.c")
                continue
            start = text.rfind("\n", 0, match.start()) + 1
            before = text[start:match.start()]
            after = text[match.end():]
            if re.fullmatch(r"\s*long\s+", before) and re.match(r"\s*\(", after):
                continue  # function declaration, not a call
            call = re.match(r"\s*\(\s*(SYS_mmap|SYS_mprotect)\s*,", after)
            if call is None:
                err(name, text, match.start(), "__crt_syscall must be a direct allowlisted call")
                continue
            sysno = call.group(1)
            fn_name = enclosing(match.start())
            if fn_name not in SYSCALL_WRAPPERS.get(sysno, set()):
                err(name, text, match.start(),
                    f"__crt_syscall({sysno}) from unapproved wrapper {fn_name!r}")
                continue
            key = (fn_name, sysno)
            syscall_counts[key] = syscall_counts.get(key, 0) + 1

        for match in re.finditer(r"\b(?:pthread_create|pthread_join|_exit|getpid)\b", text):
            token = match.group(0)
            if name != "t2_sys.c":
                err(name, text, match.start(), f"{token} must stay in t2_sys.c")
                continue
            fn_name = enclosing(match.start())
            if fn_name not in THREAD_PROC_WRAPPERS.get(token, set()):
                err(name, text, match.start(),
                    f"{token} called from unapproved function {fn_name!r}")
                continue
            key = (fn_name, token)
            thread_counts[key] = thread_counts.get(key, 0) + 1

        if "##" in text:
            err(name, text, text.index("##"), "token paste '##' is not allowed")

    if "t2_sys.c" in clean:
        sys_text = clean["t2_sys.c"]
        for call in sorted(ALLOWED_KERNEL_CALLS):
            if not re.search(rf"\b{call}\b", sys_text):
                errors.append(f"t2_sys.c: expected allowlisted call {call} is missing")
        for call in THREAD_PROC_NAMES:
            if not re.search(rf"\b{call}\b", sys_text):
                errors.append(f"t2_sys.c: expected wrapper call {call} is missing")
        if not re.search(r"\b__crt_syscall\b", sys_text):
            errors.append("t2_sys.c: expected direct allowlisted __crt_syscall call is missing")
        if kernel_counts != EXPECTED_KERNEL_CALL_COUNTS:
            errors.append(
                "t2_sys.c: kernel call layout differs from audited wrappers: "
                f"{sorted(kernel_counts.items())}"
            )
        if syscall_counts != EXPECTED_SYSCALL_COUNTS:
            errors.append(
                "t2_sys.c: syscall wrapper layout differs from audited wrappers: "
                f"{sorted(syscall_counts.items())}"
            )
        if thread_counts != EXPECTED_THREAD_PROC_COUNTS:
            errors.append(
                "t2_sys.c: thread/process call layout differs from audited wrappers: "
                f"{sorted(thread_counts.items())}"
            )
        sys_norm = " ".join(sys_text.split())
        for expr in REQUIRED_SYS_EXPRESSIONS:
            if expr not in sys_norm:
                errors.append(f"t2_sys.c: required wrapper expression changed or missing: {expr}")
    if "t2_lab.c" in clean:
        if not re.search(r"\bklog_printf\b", clean["t2_lab.c"]):
            errors.append("t2_lab.c: expected klog_printf logging is missing")
        lab_bodies = {
            fn_name: " ".join(clean["t2_lab.c"][start:end].split())
            for start, end, fn_name in file_ranges.get("t2_lab.c", [])
        }
        for fn_name in LAB_FAULT_IN_FUNCTIONS:
            body = lab_bodies.get(fn_name, "")
            pos = body.find(LAB_FAULT_IN_SEQUENCE)
            depth = 0
            if pos != -1:
                for ch in body[:pos]:
                    if ch == "{":
                        depth += 1
                    elif ch == "}":
                        depth -= 1
            ok = (
                pos != -1
                and body.count(LAB_FAULT_IN_SEQUENCE) == 1
                and depth == 1
                and body.count("t2_sys_user_fill(") == 1
                and body.count("t2_sys_paddr(") == 1
            )
            if not ok:
                errors.append(
                    f"t2_lab.c: {fn_name} must fault in the own region with "
                    "T2_PROBE_WORD before t2_sys_paddr (exact top-level sequence)"
                )

    for name in ("t2_sys.c", "t2_plan.c", "t2_plan.h", "t2_sys.h"):
        if name in raw:
            for match in _GAME_TARGET_RE.finditer(raw[name]):
                errors.append(
                    f"{name}:{line_no(raw[name], match.start())}: "
                    f"game target reference {match.group(0)!r}"
                )

    return errors


def main() -> int:
    errors = audit_dir(HERE)
    if errors:
        for error in errors:
            print(f"FAIL source audit: {error}", file=sys.stderr)
        return 1
    print(
        "OK source audit: kernel calls confined to t2_sys.c approved wrappers, "
        "allowlisted primitives only, no forbidden helper, alias, extra file, "
        "or kernel address"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
