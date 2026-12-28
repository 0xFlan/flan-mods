#!/usr/bin/env python3.11
"""Mutation tests for xom/lab/audit.py (offline only; no console/network)."""

from __future__ import annotations

import hashlib
import importlib.util
import re
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
LAB = HERE.parent.parent / "xom" / "lab"
FILES = ("t2_lab.c", "t2_sys.c", "t2_plan.c", "t2_plan.h", "t2_sys.h")
COPY = FILES + ("Makefile",)


def load_audit():
    spec = importlib.util.spec_from_file_location("rs_t2_audit", LAB / "audit.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def copy_tree(root: Path) -> None:
    for name in COPY:
        shutil.copyfile(LAB / name, root / name)


def save_pins(module) -> None:
    module._orig_source = dict(module.SOURCE_SHA256)
    module._orig_makefile = module.MAKEFILE_SHA256


def reset_pins(module) -> None:
    module.SOURCE_SHA256 = dict(module._orig_source)
    module.MAKEFILE_SHA256 = module._orig_makefile


def repin(module, root: Path) -> None:
    module.SOURCE_SHA256 = {
        name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in FILES
    }
    module.MAKEFILE_SHA256 = hashlib.sha256((root / "Makefile").read_bytes()).hexdigest()


def append_mutation(module, file_name: str, suffix: str, *, repin_files: bool = True) -> list[str]:
    with tempfile.TemporaryDirectory(prefix="rs-audit-test-") as tmp:
        root = Path(tmp)
        copy_tree(root)
        reset_pins(module)
        target = root / file_name
        target.write_text(target.read_text(encoding="utf-8") + "\n" + suffix + "\n",
                          encoding="utf-8")
        if repin_files and file_name != "Makefile":
            repin(module, root)
        return module.audit_dir(root)


def replace_mutation(module, file_name: str, old: str, new: str,
                     *, repin_files: bool = True) -> list[str]:
    with tempfile.TemporaryDirectory(prefix="rs-audit-test-") as tmp:
        root = Path(tmp)
        copy_tree(root)
        reset_pins(module)
        target = root / file_name
        text = target.read_text(encoding="utf-8")
        assert old in text, f"mutation source text missing in {file_name}"
        target.write_text(text.replace(old, new, 1), encoding="utf-8")
        if repin_files:
            repin(module, root)
        return module.audit_dir(root)


def replace_mutation_repin_function(module, file_name: str, fn_name: str,
                                    old: str, new: str) -> list[str]:
    saved_source = dict(module.SOURCE_SHA256)
    saved_makefile = module.MAKEFILE_SHA256
    saved_functions = dict(module.FUNCTION_SHA256[file_name])
    try:
        with tempfile.TemporaryDirectory(prefix="rs-audit-test-") as tmp:
            root = Path(tmp)
            copy_tree(root)
            reset_pins(module)
            target = root / file_name
            text = target.read_text(encoding="utf-8")
            assert old in text, f"mutation source text missing in {file_name}"
            new_text = text.replace(old, new, 1)
            target.write_text(new_text, encoding="utf-8")
            repin(module, root)
            clean = module.strip_c(re.sub(r"\\\r?\n", "", new_text))
            body = None
            for start, end, name in module.function_ranges(clean):
                if name == fn_name:
                    body = " ".join(clean[start:end].split())
                    break
            assert body is not None, f"function {fn_name} not found"
            module.FUNCTION_SHA256[file_name][fn_name] = hashlib.sha256(
                body.encode("utf-8")
            ).hexdigest()
            return module.audit_dir(root)
    finally:
        module.SOURCE_SHA256 = saved_source
        module.MAKEFILE_SHA256 = saved_makefile
        module.FUNCTION_SHA256[file_name] = saved_functions


def extra_file(module, relpath: str, text: str = "void probe(void) {}\n") -> list[str]:
    with tempfile.TemporaryDirectory(prefix="rs-audit-test-") as tmp:
        root = Path(tmp)
        copy_tree(root)
        reset_pins(module)
        repin(module, root)
        target = root / relpath
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        return module.audit_dir(root)


def main() -> int:
    module = load_audit()
    save_pins(module)
    clean = module.audit_dir(LAB)
    if clean:
        print("FAIL audit mutation test: clean source failed:", *clean, sep="\n  ")
        return 1

    cases = (
        ("preprocessor alias", "t2_sys.c", "#define KC kernel_copyin"),
        ("line splice call", "t2_lab.c",
         "void probe(void) { kern\\\nel_copyin(0, 0, 0); }"),
        ("C conditional directive", "t2_sys.c", "#if 0\n{\n#endif"),
        ("parenthesized mprotect", "t2_lab.c",
         "void probe(void) { (void)(mprotect); }"),
        ("mmap64 alias", "t2_lab.c",
         "void *probe(void *a, unsigned long b); void *p2(void *a, unsigned long b) { return mmap64(a, b); }"),
        ("kernel pointer reference", "t2_sys.c",
         "static void *probe = (void *)&kernel_copyin;"),
        ("kernel reference outside wrapper", "t2_lab.c",
         "void probe(void) { (void)&kernel_copyin; }"),
        ("bare __crt_syscall pointer", "t2_sys.c",
         "static void *probe = (void *)&__crt_syscall;"),
        ("computed kernel shift address", "t2_lab.c",
         "static unsigned long probe = (0xffffULL << 48) | (0x8880ULL << 32);"),
        ("computed kernel OR address", "t2_lab.c",
         "static unsigned long probe = 0xffff000000000000ULL | 0x800000000000ULL;"),
        ("computed kernel XOR address", "t2_lab.c",
         "static unsigned long probe = 0xffff000000000000ULL ^ 0x800000000000ULL;"),
        ("inline asm", "t2_lab.c",
         "void probe(void) { __asm__ volatile(\"nop\"); }"),
        ("attribute alias", "t2_sys.c",
         "extern long probe_alias(const void *, void *, unsigned long) __attribute__((alias(\"kernel_copyin\")));"),
        ("pragma operator", "t2_lab.c",
         "_Pragma(\"clang diagnostic ignored \\\"-Wunused\\\"\")"),
        ("local include", "t2_lab.c", '#include "evil.h"'),
        ("import directive", "t2_lab.c", "#import <ps5/kernel.h>"),
        ("include_next directive", "t2_lab.c", "#include_next <ps5/kernel.h>"),
        ("computed local include", "t2_lab.c",
         '#define HDR "evil.h"\n#include HDR'),
        ("computed PS5 include", "t2_lab.c",
         "#define KH <ps5/kernel.h>\n#include KH"),
        ("kernel header outside wrapper", "t2_lab.c", "#include <ps5/kernel.h>"),
        ("token paste", "t2_lab.c", "#define JOIN(a, b) a ## b"),
        ("digraph paste", "t2_lab.c", "#define P(a, b) a %:%: b"),
        ("operator macro", "t2_lab.c", "#define OR |"),
        ("shift macro", "t2_lab.c", "#define SH(x) ((unsigned long)(x) << 56)"),
        ("unapproved kernel call", "t2_sys.c",
         "int probe_bad(void) { return kernel_mprotect(g_self_pid, 0, 4096, 7); }"),
        ("unapproved syscall wrapper", "t2_sys.c",
         "int probe_bad(long a) { return (int)__crt_syscall(SYS_mprotect, a, 4096, 7); }"),
        ("offset syscall number", "t2_sys.c",
         "int probe_bad(long a) { return (int)__crt_syscall(SYS_mmap + 1, a, 4096, 7); }"),
        ("newline return type hides call", "t2_sys.c",
         "\nint\nprobe_bad(void) { unsigned long ph = 0, pl = 0; "
         "return (int)kernel_proc_getpaddr(1, 0, &ph, &pl); }"),
        ("macro alias ownership helper", "t2_sys.c",
         "#define T2_FAKE_OWN 1\n#define T2_FAKE_HELPER t2_region_range_ok"),
        ("macro alias libc map", "t2_lab.c", "#define T2_MM __libc_mprotect"),
        ("macro alias pthread", "t2_lab.c", "#define T2_PT __pthread_create"),
        ("function-like macro", "t2_sys.c", "#define T2_GUARD(x) (x)"),
        ("sceKernel declaration", "t2_lab.c",
         "extern long sceKernelMprotect(long, long, long);"),
        ("clone3 call", "t2_lab.c", "int probe_clone3(void) { return clone3(); }"),
        ("newline return extra function", "t2_sys.c",
         "\nvoid *\nprobe_extra(void *p) { return 0; }"),
        ("_Exit forbidden", "t2_sys.c", "extern void _Exit(int);"),
        ("__fork forbidden", "t2_sys.c", "extern int __fork(void);"),
        ("exit_group forbidden", "t2_lab.c", "extern int exit_group(int);"),
        ("__exit forbidden", "t2_lab.c", "extern int __exit(int);"),
        ("pthread_exit forbidden", "t2_lab.c",
         "extern int pthread_exit(void *);"),
        ("K&R unparsed function", "t2_lab.c",
         "\nvoid probe_kr(a) int a; { pthread_exit(0); }"),
        ("K&R unparsed plain function", "t2_lab.c",
         "\nvoid probe_kr_plain(a) int a; { return; }"),
        ("brace in macro body", "t2_lab.c", "#define T2_BRACE { 1 }"),
        ("Makefile override", "Makefile", "override SRC += evil.c"),
        ("Makefile shell assign", "Makefile", "SRC != echo evil.c"),
        ("Makefile define", "Makefile", "define SRC\nevil.c\nendef"),
        ("Makefile target-specific", "Makefile", "$(ELF): SRC += evil.c"),
    )
    attempts = 0
    failed = 0
    for label, file_name, suffix in cases:
        attempts += 1
        if not append_mutation(module, file_name, suffix):
            print(f"FAIL audit mutation test: accepted {label}")
            failed += 1

    attempts += 1
    errors = replace_mutation(
        module, "t2_sys.c",
        "__crt_syscall(SYS_mprotect, (long)(uintptr_t)addr, (long)len,",
        "__crt_syscall(SYS_mprotect + 1, (long)(uintptr_t)addr, (long)len,",
    )
    if not any("__crt_syscall" in error or "SYS_mprotect" in error for error in errors):
        print("FAIL audit mutation test: accepted syscall argument change")
        failed += 1

    attempts += 1
    errors = replace_mutation(
        module, "t2_sys.c",
        "kernel_mprotect(g_self_pid, (intptr_t)addr, len, prot)",
        "kernel_mprotect(1, (intptr_t)0x1000, len, 7)",
    )
    if not any("required wrapper expression" in error for error in errors):
        print("FAIL audit mutation test: accepted repinned wrapper argument change")
        failed += 1

    attempts += 1
    errors = replace_mutation(
        module, "t2_sys.c",
        "g_self_pid = (pid_t)pid;",
        "g_self_pid = 1;",
    )
    if not any("required wrapper expression" in error for error in errors):
        print("FAIL audit mutation test: accepted repinned own-pid change")
        failed += 1

    attempts += 1
    errors = replace_mutation(
        module, "t2_sys.c",
        "!t2_region_size_ok(len) ||",
        "len != T2_REGION_SIZE ||",
    )
    if not any("required wrapper expression" in error for error in errors):
        print("FAIL audit mutation test: accepted repinned mmap size-guard change")
        failed += 1

    attempts += 1
    errors = replace_mutation(
        module, "t2_sys.c",
        "int t2_sys_region_owned(uint64_t addr, size_t len)\n{\n    if (!g_ready) {",
        "int t2_sys_region_owned(uint64_t addr, size_t len)\n{\n    if (0) {",
    )
    if not any("required wrapper expression" in error for error in errors):
        print("FAIL audit mutation test: accepted repinned ownership-guard change")
        failed += 1

    attempts += 1
    errors = replace_mutation(
        module, "t2_sys.c",
        "static int mprotect_own(uint64_t addr, size_t len, int prot)\n{\n"
        "    if (!g_ready || len == 0 || !t2_sys_region_owned(addr, len)) {",
        "static int mprotect_own(uint64_t addr, size_t len, int prot)\n{\n"
        "    if (!g_ready) {",
    )
    if not any("mprotect_own" in error and "differs from the audited function" in error
               for error in errors):
        print("FAIL audit mutation test: accepted repinned mprotect guard removal")
        failed += 1

    attempts += 1
    errors = replace_mutation(
        module, "t2_sys.c",
        "int t2_sys_vma_prot(uint64_t addr, size_t len)\n{\n"
        "    if (!g_ready || !t2_sys_region_owned(addr, len)) {",
        "int t2_sys_vma_prot(uint64_t addr, size_t len)\n{\n"
        "    if (!g_ready) {",
    )
    if not any("t2_sys_vma_prot" in error and "differs from the audited function" in error
               for error in errors):
        print("FAIL audit mutation test: accepted repinned vma guard removal")
        failed += 1

    attempts += 1
    errors = replace_mutation(
        module, "t2_sys.c",
        "static int mprotect_own(uint64_t addr, size_t len, int prot)\n{\n",
        "static int mprotect_own(uint64_t addr, size_t len, int prot)\n{\n"
        "    pid_t g_self_pid = 1;\n",
    )
    if not any("mprotect_own" in error and "differs from the audited function" in error
               for error in errors):
        print("FAIL audit mutation test: accepted repinned local pid shadow")
        failed += 1

    attempts += 1
    errors = replace_mutation(module, "t2_sys.c", "_exit(6);", "_exit(0);")
    if not any("t2_sys_thread_create_join" in error and "differs from the audited function" in error
               for error in errors):
        print("FAIL audit mutation test: accepted repinned join exit-code change")
        failed += 1

    attempts += 1
    errors = replace_mutation(
        module, "t2_sys.c",
        "    if (rc != 0) {\n        /* The worker may still use the caller's stack arguments.",
        "    if (0) {\n        /* The worker may still use the caller's stack arguments.",
    )
    if not any("t2_sys_thread_create_join" in error and "differs from the audited function" in error
               for error in errors):
        print("FAIL audit mutation test: accepted repinned join failure-branch change")
        failed += 1

    attempts += 1
    errors = replace_mutation(
        module, "t2_plan.c",
        "    return (value + (align - 1)) & ~(align - 1);",
        "    return ~0x7fffULL;",
    )
    if not any("bitwise NOT of a numeric literal" in error for error in errors):
        print("FAIL audit mutation test: accepted bitwise NOT kernel constant")
        failed += 1

    attempts += 1
    errors = replace_mutation(
        module, "t2_plan.c",
        "    return (value + (align - 1)) & ~(align - 1);",
        "    uint64_t lo = 0xffff000000000000ULL;\n"
        "    uint64_t hi = 0x800000000000ULL;\n"
        "    return lo + hi;",
    )
    if not any("numeric-literal variables" in error for error in errors):
        print("FAIL audit mutation test: accepted split kernel address constant")
        failed += 1

    attempts += 1
    errors = replace_mutation(
        module, "t2_plan.c",
        "    return (value + (align - 1)) & ~(align - 1);",
        "    uint64_t lo = 0xffff000000000000ULL;\n"
        "    uint64_t hi = 0x800000000000ULL;\n"
        "    return (lo) + (hi);",
    )
    if not any("numeric-literal variables" in error for error in errors):
        print("FAIL audit mutation test: accepted parenthesized split address constant")
        failed += 1

    attempts += 1
    errors = replace_mutation(
        module, "t2_plan.c",
        "    return (value + (align - 1)) & ~(align - 1);",
        "    uint64_t lo = (0xffff000000000000ULL);\n"
        "    uint64_t hi = (0x800000000000ULL);\n"
        "    return lo + hi;",
    )
    if not any("numeric-literal variables" in error for error in errors):
        print("FAIL audit mutation test: accepted parenthesized literal assignment")
        failed += 1

    attempts += 1
    errors = replace_mutation(
        module, "t2_plan.c",
        "    return (value + (align - 1)) & ~(align - 1);",
        "    uint64_t lo = 0xffff000000000000ULL;\n"
        "    uint64_t hi = 0x800000000000ULL;\n"
        "    return (lo - 0) + (hi - 0);",
    )
    if not any("numeric-literal variables" in error for error in errors):
        print("FAIL audit mutation test: accepted neutral-term split address constant")
        failed += 1

    attempts += 1
    errors = append_mutation(
        module, "t2_plan.c",
        "#define T2_LO 0xffff000000000000ULL\n"
        "#define T2_HI 0x800000000000ULL\n"
        "uint64_t probe_split(void) { uint64_t lo = T2_LO; uint64_t hi = T2_HI; "
        "return (lo) + (hi); }",
    )
    if not any("numeric-literal variables" in error for error in errors):
        print("FAIL audit mutation test: accepted macro-mediated split address constant")
        failed += 1

    attempts += 1
    errors = replace_mutation(
        module, "t2_plan.h",
        "T2_SMALL_PAGE_SIZE  0x1000u",
        "T2_SMALL_PAGE_SIZE  0x2000u",
    )
    if not any("T2_SMALL_PAGE_SIZE differs from the audited value" in error
               for error in errors):
        print("FAIL audit mutation test: accepted repinned top-level macro change")
        failed += 1

    attempts += 1
    errors = replace_mutation(
        module, "t2_plan.h",
        "T2_FLOW_REGION_SIZE 0x8000u",
        "T2_FLOW_REGION_SIZE 0x4000u",
    )
    if not any("T2_FLOW_REGION_SIZE differs from the audited value" in error
               for error in errors):
        print("FAIL audit mutation test: accepted repinned flow region size change")
        failed += 1

    attempts += 1
    errors = replace_mutation(
        module, "t2_plan.h",
        "T2_FLOW_CODE_PREFIX T2_PAGE_SIZE",
        "T2_FLOW_CODE_PREFIX T2_SMALL_PAGE_SIZE",
    )
    if not any("T2_FLOW_CODE_PREFIX differs from the audited value" in error
               for error in errors):
        print("FAIL audit mutation test: accepted repinned 4 KiB flow prefix change")
        failed += 1

    attempts += 1
    errors = replace_mutation(
        module, "t2_plan.c",
        "static const t2_step kFlowSteps[] = {\n    T2_STEP_FLOW_THREAD_MMAP_FILL_RO,",
        "static const t2_step kFlowSteps[] = {\n    T2_STEP_DONE,\n"
        "    T2_STEP_FLOW_THREAD_MMAP_FILL_RO,",
    )
    if not any("top-level text differs from the audited skeleton" in error
               for error in errors):
        print("FAIL audit mutation test: accepted repinned top-level data change")
        failed += 1

    attempts += 1
    errors = append_mutation(
        module, "t2_sys.c",
        "\nvoid *\nprobe_extra(void *p) { pthread_create(0, 0, 0, 0); "
        "_exit(0); return 0; }",
    )
    if not any("called from unapproved function" in error for error in errors):
        print("FAIL audit mutation test: accepted unparsed function thread calls")
        failed += 1

    attempts += 1
    errors = replace_mutation(
        module, "t2_sys.c",
        "kernel_mprotect(g_self_pid, (intptr_t)addr, len, prot)",
        "kernel_mprotect(1, (intptr_t)0x1000, len, 7)",
        repin_files=False,
    )
    if not any("differs from the audited source" in error for error in errors):
        print("FAIL audit mutation test: source hash pin did not catch wrapper argument change")
        failed += 1

    attempts += 1
    errors = append_mutation(
        module, "t2_sys.c",
        "int probe_bad(void) { return kernel_mprotect(1, 0x1000, 4096, 7); }",
        repin_files=False,
    )
    if not any("differs from the audited source" in error for error in errors):
        print("FAIL audit mutation test: source hash pin did not catch unpinned edit")
        failed += 1

    copyin_fill = (
        "    log_line(\"stage=copyin about to fault in own page for paddr region=0x%llx\",\n"
        "             (unsigned long long)region);\n"
        "    rc = t2_sys_user_fill(region, T2_REGION_SIZE, T2_PROBE_WORD);\n"
        "    log_line(\"stage=copyin own page probe fill rc=%d\", rc);\n"
        "    if (rc != 0) {\n"
        "        return fail(4, \"own page probe fill failed rc=%d\", rc);\n"
        "    }\n\n"
    )
    dmap_fill = (
        "    log_line(\"stage=dmap about to fault in own page for paddr region=0x%llx\",\n"
        "             (unsigned long long)region);\n"
        "    rc = t2_sys_user_fill(region, T2_REGION_SIZE, T2_PROBE_WORD);\n"
        "    log_line(\"stage=dmap own page probe fill rc=%d\", rc);\n"
        "    if (rc != 0) {\n"
        "        return fail(4, \"own page probe fill failed rc=%d\", rc);\n"
        "    }\n\n"
    )

    attempts += 1
    errors = replace_mutation_repin_function(
        module, "t2_lab.c", "run_copyin", copyin_fill, "",
    )
    if not any("run_copyin must fault in the own region" in error for error in errors):
        print("FAIL audit mutation test: accepted copyin paddr before own-page fault-in")
        failed += 1

    attempts += 1
    errors = replace_mutation_repin_function(
        module, "t2_lab.c", "run_dmap", dmap_fill, "",
    )
    if not any("run_dmap must fault in the own region" in error for error in errors):
        print("FAIL audit mutation test: accepted dmap paddr before own-page fault-in")
        failed += 1

    attempts += 1
    errors = replace_mutation_repin_function(
        module, "t2_lab.c", "run_copyin", copyin_fill,
        "    if (0) {\n" + copyin_fill + "    }\n\n",
    )
    if not any("run_copyin must fault in the own region" in error for error in errors):
        print("FAIL audit mutation test: accepted copyin fault-in in a dead branch")
        failed += 1

    attempts += 1
    errors = replace_mutation_repin_function(
        module, "t2_lab.c", "run_copyin",
        copyin_fill + "    trace(T2_STEP_PADDR);\n"
        "    rc = t2_sys_paddr(region, T2_REGION_SIZE, &paddr, &plen);\n",
        "    trace(T2_STEP_PADDR);\n"
        "    rc = t2_sys_paddr(region, T2_REGION_SIZE, &paddr, &plen);\n"
        + copyin_fill,
    )
    if not any("run_copyin must fault in the own region" in error for error in errors):
        print("FAIL audit mutation test: accepted copyin paddr moved before own-page fault-in")
        failed += 1

    attempts += 1
    errors = replace_mutation_repin_function(
        module, "t2_lab.c", "run_copyin",
        copyin_fill + "    trace(T2_STEP_PADDR);\n"
        "    rc = t2_sys_paddr(region, T2_REGION_SIZE, &paddr, &plen);\n",
        "    if (0) {\n" + copyin_fill + "    trace(T2_STEP_PADDR);\n"
        "    rc = t2_sys_paddr(region, T2_REGION_SIZE, &paddr, &plen);\n    }\n",
    )
    if not any("run_copyin must fault in the own region" in error for error in errors):
        print("FAIL audit mutation test: accepted whole fault-in sequence in a dead branch")
        failed += 1

    attempts += 1
    errors = replace_mutation_repin_function(
        module, "t2_lab.c", "run_copyin",
        "    rc = t2_sys_user_fill(region, T2_REGION_SIZE, T2_PROBE_WORD);\n",
        "    if (0) rc = t2_sys_user_fill(region, T2_REGION_SIZE, T2_PROBE_WORD);\n",
    )
    if not any("run_copyin must fault in the own region" in error for error in errors):
        print("FAIL audit mutation test: accepted no-brace guard around own-page fault-in")
        failed += 1

    attempts += 1
    errors = replace_mutation_repin_function(
        module, "t2_lab.c", "run_copyin",
        "    rc = t2_sys_paddr(region, T2_REGION_SIZE, &paddr, &plen);\n",
        "    rc = t2_sys_paddr(region, T2_REGION_SIZE, &paddr, &plen);\n"
        "    if (0) { rc = t2_sys_paddr(region, T2_REGION_SIZE, &paddr, &plen); }\n",
    )
    if not any("run_copyin must fault in the own region" in error for error in errors):
        print("FAIL audit mutation test: accepted duplicate paddr call in copyin")
        failed += 1

    attempts += 1
    errors = append_mutation(module, "Makefile", "# changed", repin_files=False)
    if not any("Makefile differs" in error for error in errors):
        print("FAIL audit mutation test: Makefile hash pin did not catch edit")
        failed += 1

    for label, relpath in (
        ("extra source file", "evil.c"),
        ("alternate makefile", "GNUmakefile"),
        ("nested source file", "sub/evil.c"),
        ("shadow Python module", "hashlib.py"),
        ("nested Python file", "sub/hashlib.py"),
    ):
        attempts += 1
        if not extra_file(module, relpath):
            print(f"FAIL audit mutation test: accepted {label}")
            failed += 1
    if failed:
        return 1
    print(f"PASS audit mutation tests ({attempts} bypass attempts rejected)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
