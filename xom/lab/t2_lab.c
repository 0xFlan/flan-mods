/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 RetailStack contributors
 *
 * rs_t2_lab.elf — expanded T2 controlled-lab payload (see README.md for status).
 *
 * - Runs in its own payload process. NEVER targets GTA VI or another pid.
 * - One stage per boot, selected by argv[1]:
 *     copyin | mmap | dmap | mprotect | stub | flow
 * - No nptxo call, no mdbg, no remote mprotect on any game, no kernel text
 *   reads, no unlisted kernel call. All addresses are own fresh mappings
 *   tracked by t2_sys.c; all kernel calls use getpid().
 * - Every check is fail-closed; no retry loop. A failed check exits.
 *
 * Exit codes: 0 pass, 2 usage/refused, 3 setup/precondition failure,
 *             4 verification mismatch, 5 kernel call failed.
 * Gate T2 needs source audit and host tests; run one stage per boot and
 * stop on any mismatch (see README.md).
 */
#include "t2_plan.h"
#include "t2_sys.h"

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#include <ps5/klog.h>

#define T2_TRACE_MAX 64

static t2_stage g_stage;
static const char *g_stage_name = "";
static t2_step g_seen[T2_TRACE_MAX];
static size_t g_seen_count;
static int g_trace_overflow;

static void log_line(const char *fmt, ...)
{
    char buf[384];
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    buf[sizeof(buf) - 1] = '\0';
    klog_printf("rs_t2_lab: %s\n", buf);
    printf("rs_t2_lab: %s\n", buf);
}

static int fail(int code, const char *fmt, ...)
{
    char reason[256];
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(reason, sizeof(reason), fmt, ap);
    va_end(ap);
    reason[sizeof(reason) - 1] = '\0';
    log_line("RESULT stage=%s status=FAIL exit=%d reason=%s",
             g_stage_name, code, reason);
    return code;
}

static void trace(t2_step step)
{
    if (g_seen_count < T2_TRACE_MAX) {
        g_seen[g_seen_count++] = step;
    } else {
        g_trace_overflow = 1;
    }
}

static int done_pass(void)
{
    if (g_trace_overflow ||
        !t2_step_sequence_complete(g_stage, g_seen, g_seen_count)) {
        return fail(4, "pipeline trace incomplete seen=%lu",
                    (unsigned long)g_seen_count);
    }
    log_line("RESULT stage=%s status=PASS exit=0 steps=%lu",
             g_stage_name, (unsigned long)g_seen_count);
    return 0;
}

/* Best-effort single cleanup after an executable protection was granted.
 * Never called after a failed restore (no retry); if restore fails, process
 * exit reclaims the mapping. */
static void cleanup_exec_mapping(const char *when, uint64_t region,
                                 size_t len)
{
    int rc = t2_sys_kernel_mprotect_rw(region, len);

    log_line("stage=%s cleanup restore_rw when=%s rc=%d",
             g_stage_name, when, rc);
    if (rc == 0) {
        int prot = t2_sys_vma_prot(region, len);
        int ok = t2_vma_prot_matches(prot, PROT_READ | PROT_WRITE);
        log_line("stage=%s cleanup vma when=%s observed=%d expected=%d ok=%d",
                 g_stage_name, when, prot, PROT_READ | PROT_WRITE, ok);
        if (!ok) {
            log_line("stage=%s cleanup zero skipped when=%s",
                     g_stage_name, when);
            return;
        }
        int zrc = t2_sys_user_zero(region, len);
        log_line("stage=%s cleanup zero when=%s rc=%d",
                 g_stage_name, when, zrc);
    }
}

static int check_vma(const char *when, uint64_t addr, size_t len, int expected_prot)
{
    int observed = t2_sys_vma_prot(addr, len);
    int ok = t2_vma_prot_matches(observed, expected_prot);

    log_line("stage=%s vma_check when=%s addr=0x%llx len=0x%lx expected=%d observed=%d ok=%d",
             g_stage_name, when, (unsigned long long)addr, (unsigned long)len,
             expected_prot, observed, ok);
    return ok ? 0 : -1;
}

static int do_mmap(void **out)
{
    int rc;

    log_line("stage=%s step=mmap_rw about to call SYS_mmap(477) len=0x%lx prot=RW flags=MAP_PRIVATE|MAP_ANON",
             g_stage_name, (unsigned long)T2_REGION_SIZE);
    rc = t2_sys_mmap_rw(T2_REGION_SIZE, out);
    log_line("stage=%s step=mmap_rw rc=%d addr=0x%llx",
             g_stage_name, rc,
             out != NULL && *out != NULL ? (unsigned long long)(uintptr_t)*out : 0ULL);
    return rc;
}

struct stub_call {
    uint64_t addr;
    uint32_t ret;
};

static int stub_thread_fn(void *arg)
{
    struct stub_call *call = (struct stub_call *)arg;
    uint32_t (*fn)(void) = (uint32_t (*)(void))(uintptr_t)call->addr;

    call->ret = fn();
    return 0;
}

/* Runs in the own fresh thread: mmap(RW) -> fill with own address ->
 * SYS_mprotect(74) PROT_READ on the code prefix. */
struct flow_ctx {
    uint64_t region;
    int mmap_ok;
    int mprotect_rc;
};

static int flow_worker_fn(void *arg)
{
    struct flow_ctx *ctx = (struct flow_ctx *)arg;
    void *p = NULL;
    int rc;

    ctx->region = 0;
    ctx->mmap_ok = 0;
    ctx->mprotect_rc = -1;
    log_line("stage=flow worker step=mmap_rw about to call SYS_mmap(477) len=0x%lx",
             (unsigned long)T2_FLOW_REGION_SIZE);
    rc = t2_sys_mmap_rw(T2_FLOW_REGION_SIZE, &p);
    if (rc != 0 || p == NULL) {
        log_line("stage=flow worker mmap_rw failed rc=%d", rc);
        return -1;
    }
    ctx->region = (uint64_t)(uintptr_t)p;
    ctx->mmap_ok = 1;
    log_line("stage=flow worker mmap_rw rc=0 region=0x%llx",
             (unsigned long long)ctx->region);
    rc = t2_sys_user_fill_own(ctx->region, T2_FLOW_REGION_SIZE);
    if (rc != 0) {
        log_line("stage=flow worker fill_with_address failed rc=%d", rc);
        return -2;
    }
    log_line("stage=flow worker fill_with_address done region=0x%llx qwords=0x%lx",
             (unsigned long long)ctx->region,
             (unsigned long)(T2_FLOW_REGION_SIZE / 8));
    log_line("stage=flow worker about to call SYS_mprotect(74) addr=0x%llx len=0x%lx prot=%d",
             (unsigned long long)ctx->region, (unsigned long)T2_FLOW_CODE_PREFIX,
             PROT_READ);
    ctx->mprotect_rc = t2_sys_syscall_mprotect_ro(ctx->region, T2_FLOW_CODE_PREFIX);
    log_line("stage=flow worker SYS_mprotect(74) rc=%d", ctx->mprotect_rc);
    return ctx->mprotect_rc == 0 ? 0 : -3;
}

static int run_copyin(void)
{
    void *p = NULL;
    uint64_t region;
    uint64_t paddr = 0;
    uint64_t plen = 0;
    uint8_t src[T2_SMALL_PAGE_SIZE];
    int rc;

    trace(T2_STEP_MMAP_RW);
    if ((rc = do_mmap(&p)) != 0) {
        return fail(3, "mmap_rw failed rc=%d", rc);
    }
    region = (uint64_t)(uintptr_t)p;

    trace(T2_STEP_VMA_RW);
    if (check_vma("after_mmap", region, T2_REGION_SIZE, PROT_READ | PROT_WRITE) != 0) {
        return fail(4, "VMA prot is not RW after mmap");
    }

    /* kernel_proc_getpaddr walks present PTEs. A fresh anonymous mapping has
     * none until the own page is written, so fault in every byte first. */
    log_line("stage=copyin about to fault in own page for paddr region=0x%llx",
             (unsigned long long)region);
    rc = t2_sys_user_fill(region, T2_REGION_SIZE, T2_PROBE_WORD);
    log_line("stage=copyin own page probe fill rc=%d", rc);
    if (rc != 0) {
        return fail(4, "own page probe fill failed rc=%d", rc);
    }

    trace(T2_STEP_PADDR);
    rc = t2_sys_paddr(region, T2_REGION_SIZE, &paddr, &plen);
    log_line("stage=copyin paddr rc=%d first_paddr=0x%llx first_plen=0x%llx",
             rc, (unsigned long long)paddr, (unsigned long long)plen);
    if (rc != 0) {
        return fail(3, "paddr preflight failed rc=%d", rc);
    }

    log_line("stage=copyin about to verify DMAP alias read-only region=0x%llx",
             (unsigned long long)region);
    rc = t2_sys_dmap_check(region, T2_REGION_SIZE, T2_PROBE_WORD);
    log_line("stage=copyin DMAP alias preflight rc=%d", rc);
    if (rc != 0) {
        return fail(4, "DMAP alias preflight failed rc=%d", rc);
    }

    trace(T2_STEP_DMAP_FILL);
    if (t2_fill_word(src, sizeof(src), T2_TEST_WORD) != 0) {
        return fail(3, "local pattern fill failed");
    }
    for (size_t off = 0; off < T2_REGION_SIZE; off += sizeof(src)) {
        log_line("stage=copyin about to call kernel_copyin region+0x%lx len=0x%lx",
                 (unsigned long)off, (unsigned long)sizeof(src));
        rc = t2_sys_dmap_write(region + off, src, sizeof(src));
        if (rc != 0) {
            return fail(5, "dmap copyin failed rc=%d at off=0x%lx",
                        rc, (unsigned long)off);
        }
    }

    trace(T2_STEP_DMAP_READBACK);
    rc = t2_sys_dmap_check(region, T2_REGION_SIZE, T2_TEST_WORD);
    if (rc != 0) {
        return fail(4, "kernel_copyout readback mismatch rc=%d", rc);
    }
    rc = t2_sys_user_check(region, T2_REGION_SIZE, T2_TEST_WORD);
    if (rc != 0) {
        return fail(4, "userland readback mismatch rc=%d", rc);
    }
    log_line("stage=copyin copyin/copyout readback match len=0x%lx",
             (unsigned long)T2_REGION_SIZE);

    trace(T2_STEP_VMA_RW_AGAIN);
    if (check_vma("after_dmap", region, T2_REGION_SIZE, PROT_READ | PROT_WRITE) != 0) {
        return fail(4, "VMA prot changed after DMAP copy");
    }

    trace(T2_STEP_ZERO_PAGE);
    rc = t2_sys_user_zero(region, T2_REGION_SIZE);
    if (rc != 0 || t2_sys_user_check_zero(region, T2_REGION_SIZE) != 0) {
        return fail(4, "zero page check failed");
    }

    trace(T2_STEP_DONE);
    return done_pass();
}

static int run_mmap(void)
{
    void *p = NULL;
    uint64_t region;
    int rc;

    trace(T2_STEP_MMAP_RW);
    if ((rc = do_mmap(&p)) != 0) {
        return fail(3, "mmap_rw failed rc=%d", rc);
    }
    region = (uint64_t)(uintptr_t)p;

    trace(T2_STEP_VMA_RW);
    if (check_vma("after_mmap", region, T2_REGION_SIZE, PROT_READ | PROT_WRITE) != 0) {
        return fail(4, "VMA prot is not RW after mmap");
    }
    if (!t2_region_addr_ok(region, T2_REGION_SIZE)) {
        return fail(4, "mapping address failed region rules");
    }

    trace(T2_STEP_MMAP_USER_CHECK);
    rc = t2_sys_user_fill_own(region, T2_REGION_SIZE);
    if (rc == 0) {
        rc = t2_sys_user_check_own(region, T2_REGION_SIZE);
    }
    if (rc != 0) {
        return fail(4, "fresh mapping userland fill/check failed rc=%d", rc);
    }
    log_line("stage=mmap mapping usable region=0x%llx len=0x%lx",
             (unsigned long long)region, (unsigned long)T2_REGION_SIZE);

    trace(T2_STEP_ZERO_PAGE);
    rc = t2_sys_user_zero(region, T2_REGION_SIZE);
    if (rc != 0 || t2_sys_user_check_zero(region, T2_REGION_SIZE) != 0) {
        return fail(4, "zero page check failed");
    }

    trace(T2_STEP_DONE);
    return done_pass();
}

static int run_dmap(void)
{
    void *p = NULL;
    uint64_t region;
    uint64_t paddr = 0;
    uint64_t plen = 0;
    int rc;

    trace(T2_STEP_MMAP_RW);
    if ((rc = do_mmap(&p)) != 0) {
        return fail(3, "mmap_rw failed rc=%d", rc);
    }
    region = (uint64_t)(uintptr_t)p;

    trace(T2_STEP_VMA_RW);
    if (check_vma("after_mmap", region, T2_REGION_SIZE, PROT_READ | PROT_WRITE) != 0) {
        return fail(4, "VMA prot is not RW after mmap");
    }

    /* Fresh anonymous mappings have no present PTEs until written. Fault in
     * the own page with the probe word before kernel_proc_getpaddr walks it. */
    log_line("stage=dmap about to fault in own page for paddr region=0x%llx",
             (unsigned long long)region);
    rc = t2_sys_user_fill(region, T2_REGION_SIZE, T2_PROBE_WORD);
    log_line("stage=dmap own page probe fill rc=%d", rc);
    if (rc != 0) {
        return fail(4, "own page probe fill failed rc=%d", rc);
    }

    trace(T2_STEP_PADDR);
    rc = t2_sys_paddr(region, T2_REGION_SIZE, &paddr, &plen);
    log_line("stage=dmap paddr rc=%d first_paddr=0x%llx first_plen=0x%llx",
             rc, (unsigned long long)paddr, (unsigned long long)plen);
    if (rc != 0) {
        return fail(3, "paddr preflight failed rc=%d", rc);
    }

    log_line("stage=dmap about to verify DMAP alias read-only region=0x%llx",
             (unsigned long long)region);
    rc = t2_sys_dmap_check(region, T2_REGION_SIZE, T2_PROBE_WORD);
    log_line("stage=dmap DMAP alias preflight rc=%d", rc);
    if (rc != 0) {
        return fail(4, "DMAP alias preflight failed rc=%d", rc);
    }

    trace(T2_STEP_DMAP_FILL);
    log_line("stage=dmap about to fill own page via DMAP word=0x%llx",
             (unsigned long long)T2_TEST_WORD);
    rc = t2_sys_dmap_fill(region, T2_TEST_WORD, T2_REGION_SIZE);
    if (rc != 0) {
        return fail(5, "dmap fill failed rc=%d", rc);
    }

    trace(T2_STEP_DMAP_READBACK);
    rc = t2_sys_dmap_check(region, T2_REGION_SIZE, T2_TEST_WORD);
    if (rc == 0) {
        rc = t2_sys_user_check(region, T2_REGION_SIZE, T2_TEST_WORD);
    }
    if (rc != 0) {
        return fail(4, "DMAP fill readback mismatch rc=%d", rc);
    }
    log_line("stage=dmap DMAP fill/readback match len=0x%lx",
             (unsigned long)T2_REGION_SIZE);

    trace(T2_STEP_VMA_RW_AGAIN);
    if (check_vma("after_dmap", region, T2_REGION_SIZE, PROT_READ | PROT_WRITE) != 0) {
        return fail(4, "VMA prot changed after DMAP fill");
    }

    trace(T2_STEP_ZERO_PAGE);
    rc = t2_sys_user_zero(region, T2_REGION_SIZE);
    if (rc != 0 || t2_sys_user_check_zero(region, T2_REGION_SIZE) != 0) {
        return fail(4, "zero page check failed");
    }

    trace(T2_STEP_DONE);
    return done_pass();
}

static int run_mprotect(void)
{
    void *p = NULL;
    uint64_t region;
    int rc;

    trace(T2_STEP_MMAP_RW);
    if ((rc = do_mmap(&p)) != 0) {
        return fail(3, "mmap_rw failed rc=%d", rc);
    }
    region = (uint64_t)(uintptr_t)p;

    trace(T2_STEP_VMA_RW);
    if (check_vma("after_mmap", region, T2_REGION_SIZE, PROT_READ | PROT_WRITE) != 0) {
        return fail(4, "VMA prot is not RW after mmap");
    }

    trace(T2_STEP_MPROTECT_RWX);
    log_line("stage=mprotect about to call kernel_mprotect RW->RWX addr=0x%llx len=0x%lx",
             (unsigned long long)region, (unsigned long)T2_REGION_SIZE);
    rc = t2_sys_kernel_mprotect_rwx(region, T2_REGION_SIZE);
    log_line("stage=mprotect kernel_mprotect RWX rc=%d", rc);
    if (rc != 0) {
        return fail(5, "kernel_mprotect RWX failed rc=%d", rc);
    }
    trace(T2_STEP_VMA_RWX);
    if (check_vma("after_rwx", region, T2_REGION_SIZE,
                  PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        cleanup_exec_mapping("mprotect_after_rwx_vma_fail", region,
                             T2_REGION_SIZE);
        return fail(4, "VMA prot is not RWX after kernel_mprotect");
    }

    trace(T2_STEP_MPROTECT_RW);
    log_line("stage=mprotect about to call kernel_mprotect RWX->RW addr=0x%llx len=0x%lx",
             (unsigned long long)region, (unsigned long)T2_REGION_SIZE);
    rc = t2_sys_kernel_mprotect_rw(region, T2_REGION_SIZE);
    log_line("stage=mprotect kernel_mprotect RW rc=%d", rc);
    if (rc != 0) {
        return fail(5, "kernel_mprotect RW failed rc=%d", rc);
    }

    trace(T2_STEP_VMA_RW_AGAIN);
    if (check_vma("after_rw_restore", region, T2_REGION_SIZE, PROT_READ | PROT_WRITE) != 0) {
        return fail(4, "VMA prot is not RW after restore");
    }

    trace(T2_STEP_ZERO_PAGE);
    rc = t2_sys_user_zero(region, T2_REGION_SIZE);
    if (rc != 0 || t2_sys_user_check_zero(region, T2_REGION_SIZE) != 0) {
        return fail(4, "zero page check failed");
    }

    trace(T2_STEP_DONE);
    return done_pass();
}

static int run_stub(void)
{
    void *p = NULL;
    uint64_t region;
    uint8_t stub[T2_STUB_LEN];
    uint8_t back[T2_STUB_LEN];
    struct stub_call call;
    int rc;
    int thread_rc = -9999;

    trace(T2_STEP_MMAP_RW);
    if ((rc = do_mmap(&p)) != 0) {
        return fail(3, "mmap_rw failed rc=%d", rc);
    }
    region = (uint64_t)(uintptr_t)p;

    trace(T2_STEP_VMA_RW);
    if (check_vma("after_mmap", region, T2_REGION_SIZE, PROT_READ | PROT_WRITE) != 0) {
        return fail(4, "VMA prot is not RW after mmap");
    }

    trace(T2_STEP_STUB_WRITE);
    memset(stub, 0x90, sizeof(stub));
    if (t2_build_stub(stub) != T2_STUB_LEN) {
        return fail(3, "stub build failed");
    }
    memset(back, 0, sizeof(back));
    rc = t2_sys_user_write(region, stub, sizeof(stub));
    if (rc == 0) {
        rc = t2_sys_user_read(region, back, sizeof(back));
    }
    if (rc != 0 || !t2_check_stub(back, sizeof(back))) {
        return fail(4, "stub bytes not present before mprotect rc=%d", rc);
    }

    trace(T2_STEP_MPROTECT_RWX);
    log_line("stage=stub about to call kernel_mprotect RW->RWX addr=0x%llx len=0x%lx",
             (unsigned long long)region, (unsigned long)T2_REGION_SIZE);
    rc = t2_sys_kernel_mprotect_rwx(region, T2_REGION_SIZE);
    log_line("stage=stub kernel_mprotect RWX rc=%d", rc);
    if (rc != 0) {
        return fail(5, "kernel_mprotect RWX failed rc=%d", rc);
    }
    trace(T2_STEP_VMA_RWX);
    if (check_vma("after_rwx", region, T2_REGION_SIZE,
                  PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        cleanup_exec_mapping("stub_after_rwx_vma_fail", region,
                             T2_REGION_SIZE);
        return fail(4, "VMA prot is not RWX after kernel_mprotect");
    }

    trace(T2_STEP_RUN_STUB);
    call.addr = region;
    call.ret = 0;
    rc = t2_sys_thread_create_join(stub_thread_fn, &call, &thread_rc);
    log_line("stage=stub own thread call rc=%d thread_rc=%d", rc, thread_rc);
    if (rc != 0 || thread_rc != 0) {
        cleanup_exec_mapping("stub_thread_fail", region,
                             T2_REGION_SIZE);
        return fail(3, "stub thread failed rc=%d thread_rc=%d", rc, thread_rc);
    }

    trace(T2_STEP_STUB_RETURN);
    log_line("stage=stub stub returned 0x%x (expected 0x%x)",
             (unsigned)call.ret, (unsigned)T2_STUB_RETURN);
    if (call.ret != T2_STUB_RETURN) {
        cleanup_exec_mapping("stub_return_mismatch", region,
                             T2_REGION_SIZE);
        return fail(4, "stub return mismatch got=0x%x", (unsigned)call.ret);
    }

    trace(T2_STEP_ZERO_PAGE);
    rc = t2_sys_user_zero(region, T2_REGION_SIZE);
    if (rc != 0 || t2_sys_user_check_zero(region, T2_REGION_SIZE) != 0) {
        cleanup_exec_mapping("stub_zero_fail", region,
                             T2_REGION_SIZE);
        return fail(4, "zero page check failed before RW restore");
    }

    trace(T2_STEP_MPROTECT_RW);
    log_line("stage=stub about to call kernel_mprotect RWX->RW addr=0x%llx len=0x%lx",
             (unsigned long long)region, (unsigned long)T2_REGION_SIZE);
    rc = t2_sys_kernel_mprotect_rw(region, T2_REGION_SIZE);
    log_line("stage=stub kernel_mprotect RW rc=%d", rc);
    if (rc != 0) {
        return fail(5, "kernel_mprotect RW failed rc=%d", rc);
    }

    trace(T2_STEP_VMA_RW_AGAIN);
    if (check_vma("after_rw_restore", region, T2_REGION_SIZE, PROT_READ | PROT_WRITE) != 0) {
        return fail(4, "VMA prot is not RW after restore");
    }

    trace(T2_STEP_DONE);
    return done_pass();
}

static int run_flow(void)
{
    struct flow_ctx ctx;
    struct stub_call call;
    uint64_t region = 0;
    uint64_t paddr = 0;
    uint64_t plen = 0;
    uint8_t src[T2_SMALL_PAGE_SIZE];
    uint8_t readback[T2_SMALL_PAGE_SIZE];
    uint8_t stub[T2_STUB_LEN];
    int rc;
    int thread_rc = -9999;

    memset(&ctx, 0, sizeof(ctx));
    if (!t2_flow_split_ok(T2_FLOW_REGION_SIZE, T2_FLOW_CODE_PREFIX)) {
        return fail(3, "flow split constants failed rules");
    }

    trace(T2_STEP_FLOW_THREAD_MMAP_FILL_RO);
    log_line("stage=flow about to start own thread: mmap(RW) -> fill with address -> SYS_mprotect(74) RO prefix len=0x%lx",
             (unsigned long)T2_FLOW_CODE_PREFIX);
    rc = t2_sys_thread_create_join(flow_worker_fn, &ctx, &thread_rc);
    log_line("stage=flow own thread create/join rc=%d thread_rc=%d", rc, thread_rc);

    trace(T2_STEP_FLOW_JOIN);
    if (rc != 0) {
        return fail(3, "flow thread create/join failed rc=%d", rc);
    }

    trace(T2_STEP_FLOW_THREAD_RESULT);
    log_line("stage=flow thread result mmap_ok=%d region=0x%llx mprotect_rc=%d thread_rc=%d",
             ctx.mmap_ok, (unsigned long long)ctx.region, ctx.mprotect_rc, thread_rc);
    if (!ctx.mmap_ok) {
        return fail(3, "flow worker did not map a region");
    }
    if (thread_rc != 0 && thread_rc != -3) {
        return fail(3, "flow worker failed thread_rc=%d", thread_rc);
    }
    if (ctx.mprotect_rc != 0) {
        return fail(5, "SYS_mprotect(74) RO prefix failed rc=%d", ctx.mprotect_rc);
    }
    if (thread_rc != 0) {
        return fail(3, "flow worker returned thread_rc=%d", thread_rc);
    }
    region = ctx.region;
    if (!t2_region_addr_ok(region, T2_FLOW_REGION_SIZE)) {
        return fail(4, "flow region failed region rules");
    }

    trace(T2_STEP_FLOW_PATTERN_CHECK);
    rc = t2_sys_user_check_own(region, T2_FLOW_REGION_SIZE);
    if (rc != 0) {
        return fail(4, "fill-with-address pattern mismatch rc=%d", rc);
    }
    log_line("stage=flow fill-with-address pattern OK every qword=0x%llx",
             (unsigned long long)region);

    trace(T2_STEP_FLOW_VMA_RO_CHECK);
    if (check_vma("flow_code_prefix_ro", region, T2_FLOW_CODE_PREFIX, PROT_READ) != 0) {
        return fail(4, "code prefix is not RO after SYS_mprotect");
    }
    if (check_vma("flow_data_after_ro", region + T2_FLOW_CODE_PREFIX,
                  T2_FLOW_REGION_SIZE - T2_FLOW_CODE_PREFIX,
                  PROT_READ | PROT_WRITE) != 0) {
        return fail(4, "data remainder is not RW after SYS_mprotect");
    }

    trace(T2_STEP_PADDR);
    rc = t2_sys_paddr(region, T2_FLOW_REGION_SIZE, &paddr, &plen);
    log_line("stage=flow paddr rc=%d first_paddr=0x%llx first_plen=0x%llx",
             rc, (unsigned long long)paddr, (unsigned long long)plen);
    if (rc != 0) {
        return fail(3, "paddr preflight failed rc=%d", rc);
    }

    log_line("stage=flow about to verify DMAP alias read-only prefix");
    rc = t2_sys_dmap_check(region, T2_FLOW_CODE_PREFIX, region);
    log_line("stage=flow DMAP alias preflight rc=%d", rc);
    if (rc != 0) {
        return fail(4, "flow DMAP alias preflight failed rc=%d", rc);
    }

    trace(T2_STEP_FLOW_DMAP_WRITE);
    memset(src, T2_NOP, sizeof(src));
    if (t2_build_stub(stub) != T2_STUB_LEN) {
        return fail(3, "stub build failed");
    }
    memcpy(src, stub, T2_STUB_LEN);
    log_line("stage=flow about to call kernel_copyin DMAP fill of code prefix len=0x%lx",
             (unsigned long)sizeof(src));
    rc = t2_sys_dmap_write(region, src, sizeof(src));
    if (rc != 0) {
        return fail(5, "flow DMAP code-prefix write failed rc=%d", rc);
    }

    trace(T2_STEP_FLOW_DMAP_READBACK);
    memset(readback, 0, sizeof(readback));
    rc = t2_sys_dmap_readback(region, readback, sizeof(readback));
    if (rc != 0) {
        return fail(5, "flow DMAP code-prefix readback call failed rc=%d", rc);
    }
    if (memcmp(src, readback, sizeof(src)) != 0 ||
        !t2_check_stub(readback, sizeof(readback))) {
        return fail(4, "flow DMAP code-prefix readback mismatch");
    }
    log_line("stage=flow DMAP code-prefix write/readback match len=0x%lx",
             (unsigned long)sizeof(src));

    trace(T2_STEP_MPROTECT_RX);
    log_line("stage=flow about to call kernel_mprotect RO->RX addr=0x%llx len=0x%lx",
             (unsigned long long)region, (unsigned long)T2_FLOW_CODE_PREFIX);
    rc = t2_sys_kernel_mprotect_rx(region, T2_FLOW_CODE_PREFIX);
    log_line("stage=flow kernel_mprotect RX rc=%d", rc);
    if (rc != 0) {
        return fail(5, "kernel_mprotect RX failed rc=%d", rc);
    }
    trace(T2_STEP_VMA_RX);
    if (check_vma("flow_code_prefix_rx", region, T2_FLOW_CODE_PREFIX,
                  PROT_READ | PROT_EXEC) != 0) {
        cleanup_exec_mapping("flow_after_rx_vma_fail", region,
                             T2_FLOW_CODE_PREFIX);
        return fail(4, "code prefix is not RX after kernel_mprotect");
    }
    if (check_vma("flow_data_after_rx", region + T2_FLOW_CODE_PREFIX,
                  T2_FLOW_REGION_SIZE - T2_FLOW_CODE_PREFIX,
                  PROT_READ | PROT_WRITE) != 0) {
        cleanup_exec_mapping("flow_data_vma_fail", region,
                             T2_FLOW_CODE_PREFIX);
        return fail(4, "data remainder is not RW after kernel_mprotect RX");
    }
    rc = t2_sys_user_check(region + T2_FLOW_CODE_PREFIX,
                           T2_FLOW_REGION_SIZE - T2_FLOW_CODE_PREFIX, region);
    if (rc != 0) {
        cleanup_exec_mapping("flow_data_pattern_fail", region,
                             T2_FLOW_CODE_PREFIX);
        return fail(4, "data remainder pattern changed after RX rc=%d", rc);
    }

    trace(T2_STEP_RUN_STUB);
    call.addr = region;
    call.ret = 0;
    rc = t2_sys_thread_create_join(stub_thread_fn, &call, &thread_rc);
    log_line("stage=flow own thread exec rc=%d thread_rc=%d", rc, thread_rc);
    if (rc != 0) {
        cleanup_exec_mapping("flow_thread_fail", region,
                             T2_FLOW_CODE_PREFIX);
        return fail(3, "flow exec thread failed rc=%d", rc);
    }

    trace(T2_STEP_STUB_RETURN);
    log_line("stage=flow code-prefix stub returned 0x%x (expected 0x%x)",
             (unsigned)call.ret, (unsigned)T2_STUB_RETURN);
    if (thread_rc != 0 || call.ret != T2_STUB_RETURN) {
        cleanup_exec_mapping("flow_stub_return_mismatch", region,
                             T2_FLOW_CODE_PREFIX);
        return fail(4, "flow stub return mismatch thread_rc=%d ret=0x%x",
                    thread_rc, (unsigned)call.ret);
    }

    trace(T2_STEP_MPROTECT_RW);
    log_line("stage=flow about to call kernel_mprotect RX->RW restore addr=0x%llx len=0x%lx",
             (unsigned long long)region, (unsigned long)T2_FLOW_CODE_PREFIX);
    rc = t2_sys_kernel_mprotect_rw(region, T2_FLOW_CODE_PREFIX);
    log_line("stage=flow kernel_mprotect RW restore rc=%d", rc);
    if (rc != 0) {
        return fail(5, "kernel_mprotect RW restore failed rc=%d", rc);
    }

    trace(T2_STEP_VMA_RW_AGAIN);
    if (check_vma("flow_code_prefix_rw_restore", region, T2_FLOW_CODE_PREFIX,
                  PROT_READ | PROT_WRITE) != 0) {
        return fail(4, "code prefix is not RW after restore");
    }

    trace(T2_STEP_ZERO_OR_RESTORE);
    rc = t2_sys_user_zero(region, T2_FLOW_REGION_SIZE);
    if (rc != 0 || t2_sys_user_check_zero(region, T2_FLOW_REGION_SIZE) != 0) {
        return fail(4, "zero page check failed");
    }

    trace(T2_STEP_DONE);
    return done_pass();
}

int main(int argc, char **argv)
{
    t2_stage stage;
    int rc;

    if (t2_parse_stage(argc, argv, &stage) != 0) {
        klog_printf("rs_t2_lab: refused: usage: rs_t2_lab.elf <copyin|mmap|dmap|mprotect|stub|flow>\n");
        printf("rs_t2_lab: refused: usage: rs_t2_lab.elf <copyin|mmap|dmap|mprotect|stub|flow>\n");
        return 2;
    }
    g_stage = stage;
    g_stage_name = t2_stage_name(stage);

    log_line("=== RS T2 LAB start stage=%s pid_self_only=1 never_gta=1 NOT_LOADED_WITHOUT_GATE_T2_APPROVAL ===",
             g_stage_name);
    rc = t2_sys_init();
    if (rc != 0) {
        return fail(3, "t2_sys_init failed rc=%d", rc);
    }
    log_line("init ok self_pid=%ld dmap_base=0x%llx stage=%s",
             t2_sys_self_pid(), (unsigned long long)t2_sys_dmap_base(), g_stage_name);

    switch (stage) {
    case T2_STAGE_COPYIN:
        rc = run_copyin();
        break;
    case T2_STAGE_MMAP:
        rc = run_mmap();
        break;
    case T2_STAGE_DMAP:
        rc = run_dmap();
        break;
    case T2_STAGE_MPROTECT:
        rc = run_mprotect();
        break;
    case T2_STAGE_STUB:
        rc = run_stub();
        break;
    case T2_STAGE_FLOW:
        rc = run_flow();
        break;
    default:
        rc = fail(2, "unreachable stage");
        break;
    }
    return rc;
}
