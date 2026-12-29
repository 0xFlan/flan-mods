/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 RetailStack contributors
 *
 * Hardware-entry boundary for the T3 lab payload.  The default build has no
 * verified true-14.42 gc_abi record and compiles only the fail-closed stub
 * below.  The real /dev/gc call path is compiled only when the build includes
 * a generated header from a separately verified gc_abi record
 * (RS_T3_HAVE_GC_ABI); no inherited values or invented ioctl numbers live in
 * this file.
 */
#include "rs_t3_hw.h"

#include <string.h>

#if !defined(RS_T3_HAVE_GC_ABI)

int rs_t3_hw_available(void)
{
    return 0;
}

int rs_t3_hw_run(const rs_t3_region *region, const rs_t3_inputs *inputs,
                 int write_report, rs_t3_execution *out)
{
    (void)region;
    (void)inputs;
    (void)write_report;
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
        out->status_code = RS_T3_ABI_INVALID;
        out->ok = 0;
    }
    return -1;
}

#else /* RS_T3_HAVE_GC_ABI */

#include "rs_t3_gc_abi_generated.h"

#if !defined(RS_T3_HAVE_HEALTH_OBSERVATION) || !defined(RS_T3_HAVE_TLB_READBACK) || \
    !defined(RS_T3_GC_IOCTL_HEALTH) || !defined(RS_T3_GC_IOCTL_READ_TLB)
#error "generated gc_abi is missing required health/TLB observation hooks"
#endif

#include <sys/syscall.h>
#include <unistd.h>

/* Numeric syscall numbers from the PS5 14.42 sysent dump facts.  Names for
 * 1/1, 4/3, 6/1 and 73/2 remain numeric-only until G1 verifies names on the
 * true 14.42 ELF; 5/3, 54/3 and 477/6 are confirmed local syent names. */
static long rs_t3_syscall6(long number, long a1, long a2, long a3, long a4,
                           long a5, long a6)
{
    return syscall(number, a1, a2, a3, a4, a5, a6);
}

typedef struct rs_t3_hw_state {
    int fd;
    int mapped;
    uint64_t base;
    uint64_t leaf;
    uint32_t vmid;
    uint8_t guard[RS_T3_MARKER_BYTES];
    int health_observed;
    int health_ok;
    int panic;
    int emit_enabled;
} rs_t3_hw_state;

typedef struct rs_t3_gc_map_req {
    uint64_t base;
    uint64_t len;
    uint32_t vmid;
    uint32_t reserved;
} rs_t3_gc_map_req;

typedef struct rs_t3_gc_packet_req {
    uint32_t dwords[RS_T3_PM4_DWORDS];
    uint32_t count;
    uint32_t reserved;
} rs_t3_gc_packet_req;

typedef struct rs_t3_gc_wait_req {
    uint32_t timeout_ms;
    uint32_t reserved;
} rs_t3_gc_wait_req;

typedef struct rs_t3_gc_leaf_req {
    uint64_t leaf;
} rs_t3_gc_leaf_req;

typedef struct rs_t3_gc_vmid_req {
    uint32_t vmid;
    uint32_t reserved;
} rs_t3_gc_vmid_req;

typedef struct rs_t3_gc_health_req {
    uint32_t health_ok;
    uint32_t panic;
    uint32_t reserved;
} rs_t3_gc_health_req;

typedef struct rs_t3_gc_tlb_req {
    uint32_t count;
    uint32_t reserved;
} rs_t3_gc_tlb_req;

static int hw_open_gc(void *ctx)
{
    rs_t3_hw_state *s = (rs_t3_hw_state *)ctx;
    long fd = rs_t3_syscall6(RS_T3_SYS_OPEN, (long)"/dev/gc",
                             (long)RS_T3_GC_OPEN_FLAGS, 0, 0, 0, 0);
    if (fd < 0) {
        return -1;
    }
    s->fd = (int)fd;
    return 0;
}

static int hw_get_vmid(void *ctx, uint32_t *out)
{
    rs_t3_hw_state *s = (rs_t3_hw_state *)ctx;
    rs_t3_gc_vmid_req req;
    memset(&req, 0, sizeof(req));
    if (s->fd < 0 ||
        rs_t3_syscall6(RS_T3_SYS_IOCTL, s->fd,
                       (long)RS_T3_GC_IOCTL_GET_VMID, (long)&req, 0, 0, 0) < 0) {
        return -1;
    }
    s->vmid = req.vmid;
    *out = req.vmid;
    return 0;
}

static int hw_map_region(void *ctx, uint64_t base, size_t len)
{
    rs_t3_hw_state *s = (rs_t3_hw_state *)ctx;
    rs_t3_gc_map_req req;
    uint64_t map_start = base - RS_T3_GUARD_PAGE_BYTES;
    uint64_t map_len = (uint64_t)len + 2u * RS_T3_GUARD_PAGE_BYTES;
    long got;
    if (s == NULL || s->fd < 0 || len != RS_T3_OWN_REGION_BYTES) {
        return -1;
    }
    got = rs_t3_syscall6(RS_T3_SYS_MMAP, (long)map_start, (long)map_len,
                         (long)RS_T3_GC_MMAP_PROT, (long)RS_T3_GC_MMAP_FLAGS,
                         (long)RS_T3_GC_MMAP_FD, (long)RS_T3_GC_MMAP_OFFSET);
    if (got < 0 || (uint64_t)got != map_start) {
        if (got >= 0) {
            (void)rs_t3_syscall6(RS_T3_SYS_MUNMAP_NUMERIC_ONLY, got,
                                 (long)map_len, 0, 0, 0, 0);
        }
        return -1;
    }
    memset(&req, 0, sizeof(req));
    req.base = base;
    req.len = len;
    req.vmid = s->vmid;
    if (rs_t3_syscall6(RS_T3_SYS_IOCTL, s->fd, (long)RS_T3_GC_IOCTL_MAP,
                       (long)&req, 0, 0, 0) < 0) {
        (void)rs_t3_syscall6(RS_T3_SYS_MUNMAP_NUMERIC_ONLY, got,
                             (long)map_len, 0, 0, 0, 0);
        return -1;
    }
    s->base = base;
    s->mapped = 1;
    return 0;
}

static int hw_init_own_region(void *ctx, uint64_t base,
                              const rs_t3_inputs *in)
{
    rs_t3_hw_state *s = (rs_t3_hw_state *)ctx;
    uint8_t *code;
    uint8_t *data;
    uint8_t *before;
    uint8_t *after;
    if (s == NULL || in == NULL || base != s->base) {
        return -1;
    }
    code = (uint8_t *)(uintptr_t)base;
    data = (uint8_t *)(uintptr_t)(base + RS_T3_DATA_PAGE_OFFSET);
    before = (uint8_t *)(uintptr_t)(base - RS_T3_GUARD_PAGE_BYTES);
    after = (uint8_t *)(uintptr_t)(base + RS_T3_OWN_REGION_BYTES);
    for (size_t i = 0; i < RS_T3_GUARD_PAGE_BYTES; i++) {
        before[i] = in->guard[i % RS_T3_MARKER_BYTES];
        after[i] = in->guard[i % RS_T3_MARKER_BYTES];
    }
    memset(code, 0xcc, RS_T3_OWN_PAGE_BYTES);
    memset(data, 0, RS_T3_OWN_PAGE_BYTES);
    memcpy(data + in->marker_a_offset, in->marker_a, RS_T3_MARKER_BYTES);
    memcpy(s->guard, in->guard, RS_T3_MARKER_BYTES);
    return 0;
}

static int hw_read_memory(void *ctx, uint64_t addr, uint8_t *out, size_t len)
{
    rs_t3_hw_state *s = (rs_t3_hw_state *)ctx;
    if (s == NULL || s->mapped == 0 || out == NULL || len == 0) {
        return -1;
    }
    if (addr < s->base - RS_T3_GUARD_PAGE_BYTES ||
        addr + len > s->base + RS_T3_OWN_REGION_BYTES + RS_T3_GUARD_PAGE_BYTES) {
        return -1;
    }
    memcpy(out, (const void *)(uintptr_t)addr, len);
    return 0;
}

static int hw_write_memory(void *ctx, uint64_t addr, const uint8_t *in, size_t len)
{
    rs_t3_hw_state *s = (rs_t3_hw_state *)ctx;
    if (s == NULL || s->mapped == 0 || in == NULL || len == 0) {
        return -1;
    }
    if (addr < s->base - RS_T3_GUARD_PAGE_BYTES ||
        addr + len > s->base + RS_T3_OWN_REGION_BYTES + RS_T3_GUARD_PAGE_BYTES) {
        return -1;
    }
    memcpy((void *)(uintptr_t)addr, in, len);
    return 0;
}

static int hw_submit_packet(void *ctx, const uint32_t *dwords, size_t count)
{
    rs_t3_hw_state *s = (rs_t3_hw_state *)ctx;
    rs_t3_gc_packet_req req;
    if (s == NULL || dwords == NULL || count != RS_T3_PM4_DWORDS) {
        return -1;
    }
    memset(&req, 0, sizeof(req));
    memcpy(req.dwords, dwords, count * sizeof(uint32_t));
    req.count = (uint32_t)count;
    if (rs_t3_syscall6(RS_T3_SYS_IOCTL, s->fd,
                       (long)RS_T3_GC_IOCTL_SUBMIT, (long)&req, 0, 0, 0) < 0) {
        return -1;
    }
    return 0;
}

static int hw_wait_fence(void *ctx, uint32_t timeout_ms)
{
    rs_t3_hw_state *s = (rs_t3_hw_state *)ctx;
    rs_t3_gc_wait_req req;
    memset(&req, 0, sizeof(req));
    req.timeout_ms = timeout_ms;
    if (s == NULL ||
        rs_t3_syscall6(RS_T3_SYS_IOCTL, s->fd,
                       (long)RS_T3_GC_IOCTL_WAIT, (long)&req, 0, 0, 0) < 0) {
        return -1;
    }
    return 0;
}

static int hw_get_dma_vmid(void *ctx, uint32_t *out)
{
    rs_t3_hw_state *s = (rs_t3_hw_state *)ctx;
    rs_t3_gc_vmid_req req;
    memset(&req, 0, sizeof(req));
    if (s == NULL || out == NULL ||
        rs_t3_syscall6(RS_T3_SYS_IOCTL, s->fd,
                       (long)RS_T3_GC_IOCTL_GET_DMA_VMID, (long)&req, 0, 0, 0) < 0) {
        return -1;
    }
    *out = req.vmid;
    return 0;
}

static int hw_read_leaf(void *ctx, uint64_t *out)
{
    rs_t3_hw_state *s = (rs_t3_hw_state *)ctx;
    rs_t3_gc_leaf_req req;
    memset(&req, 0, sizeof(req));
    if (s == NULL || out == NULL ||
        rs_t3_syscall6(RS_T3_SYS_IOCTL, s->fd,
                       (long)RS_T3_GC_IOCTL_READ_LEAF, (long)&req, 0, 0, 0) < 0) {
        return -1;
    }
    s->leaf = req.leaf;
    *out = req.leaf;
    return 0;
}

static int hw_restore_leaf(void *ctx, uint64_t snapshot, uint64_t *observed)
{
    rs_t3_hw_state *s = (rs_t3_hw_state *)ctx;
    rs_t3_gc_leaf_req req;
    memset(&req, 0, sizeof(req));
    req.leaf = snapshot;
    if (s == NULL ||
        rs_t3_syscall6(RS_T3_SYS_IOCTL, s->fd,
                       (long)RS_T3_GC_IOCTL_RESTORE_LEAF, (long)&req, 0, 0, 0) < 0) {
        return -1;
    }
    s->leaf = snapshot;
    if (observed != NULL) {
        *observed = snapshot;
    }
    return 0;
}

static int hw_tlb_readback(rs_t3_hw_state *s, uint32_t *out)
{
    rs_t3_gc_tlb_req req;
    if (s == NULL || out == NULL || s->fd < 0) {
        return -1;
    }
    memset(&req, 0, sizeof(req));
    if (rs_t3_syscall6(RS_T3_SYS_IOCTL, s->fd,
                       (long)RS_T3_GC_IOCTL_READ_TLB, (long)&req, 0, 0, 0) < 0) {
        return -1;
    }
    *out = req.count;
    return 0;
}

static int hw_invalidate_tlb(void *ctx, uint32_t *observed_count)
{
    rs_t3_hw_state *s = (rs_t3_hw_state *)ctx;
    uint32_t observed = 0;
    if (s == NULL || s->fd < 0 ||
        rs_t3_syscall6(RS_T3_SYS_IOCTL, s->fd,
                       (long)RS_T3_GC_IOCTL_INVALIDATE_TLB, 0, 0, 0, 0) < 0) {
        return -1;
    }
    /* Device TLB state is observed by reading the device counter; a payload
     * side call count is not accepted as TLB proof. */
    if (hw_tlb_readback(s, &observed) != 0) {
        return -1;
    }
    if (observed_count != NULL) {
        *observed_count = observed;
    }
    return 0;
}

static int hw_read_tlb_count(void *ctx, uint32_t *out)
{
    rs_t3_hw_state *s = (rs_t3_hw_state *)ctx;
    return hw_tlb_readback(s, out);
}

static int hw_zero_pages(void *ctx, uint64_t base, size_t len)
{
    rs_t3_hw_state *s = (rs_t3_hw_state *)ctx;
    if (s == NULL || base != s->base || len != RS_T3_OWN_REGION_BYTES) {
        return -1;
    }
    memset((void *)(uintptr_t)base, 0, len);
    return 0;
}

static int hw_close_gc(void *ctx)
{
    rs_t3_hw_state *s = (rs_t3_hw_state *)ctx;
    if (s == NULL || s->fd < 0) {
        return -1;
    }
    if (rs_t3_syscall6(RS_T3_SYS_CLOSE_NUMERIC_ONLY, s->fd, 0, 0, 0, 0, 0) < 0) {
        return -1;
    }
    s->fd = -1;
    return 0;
}

static int hw_is_fd_open(void *ctx, int *open)
{
    rs_t3_hw_state *s = (rs_t3_hw_state *)ctx;
    if (s == NULL || open == NULL) {
        return -1;
    }
    *open = (s->fd >= 0);
    return 0;
}

static int hw_unmap_region(void *ctx, uint64_t base, size_t len)
{
    rs_t3_hw_state *s = (rs_t3_hw_state *)ctx;
    uint64_t map_start = base - RS_T3_GUARD_PAGE_BYTES;
    uint64_t map_len = (uint64_t)len + 2u * RS_T3_GUARD_PAGE_BYTES;
    if (s == NULL || base != s->base) {
        return -1;
    }
    if (rs_t3_syscall6(RS_T3_SYS_MUNMAP_NUMERIC_ONLY, (long)map_start,
                       (long)map_len, 0, 0, 0, 0) < 0) {
        return -1;
    }
    s->mapped = 0;
    return 0;
}

static int hw_is_region_mapped(void *ctx, int *mapped)
{
    rs_t3_hw_state *s = (rs_t3_hw_state *)ctx;
    if (s == NULL || mapped == NULL) {
        return -1;
    }
    *mapped = s->mapped;
    return 0;
}

static int hw_health(void *ctx, int *health_ok, int *panic)
{
    rs_t3_hw_state *s = (rs_t3_hw_state *)ctx;
    rs_t3_gc_health_req req;
    if (s == NULL || health_ok == NULL || panic == NULL || s->fd < 0) {
        return -1;
    }
    memset(&req, 0, sizeof(req));
    if (rs_t3_syscall6(RS_T3_SYS_IOCTL, s->fd,
                       (long)RS_T3_GC_IOCTL_HEALTH, (long)&req, 0, 0, 0) < 0) {
        return -1;
    }
    if (req.health_ok > 1u || req.panic > 1u) {
        return -1;
    }
    s->health_observed = 1;
    s->health_ok = (int)req.health_ok;
    s->panic = (int)req.panic;
    *health_ok = s->health_ok;
    *panic = s->panic;
    return 0;
}

static int hw_emit_report(void *ctx, const uint8_t bytes[RS_T3_REPORT_BYTES])
{
    rs_t3_hw_state *s = (rs_t3_hw_state *)ctx;
    long fd;
    long wrote;
    if (s == NULL || s->emit_enabled == 0) {
        return -1;
    }
    fd = rs_t3_syscall6(RS_T3_SYS_OPEN, (long)RS_T3_EVIDENCE_LOG_PATH,
                        (long)RS_T3_EVIDENCE_OPEN_FLAGS, 0644, 0, 0, 0);
    if (fd < 0) {
        return -1;
    }
    wrote = rs_t3_syscall6(RS_T3_SYS_WRITE_NUMERIC_ONLY, fd,
                           (long)bytes, RS_T3_REPORT_BYTES, 0, 0, 0);
    (void)rs_t3_syscall6(RS_T3_SYS_CLOSE_NUMERIC_ONLY, fd, 0, 0, 0, 0, 0);
    return wrote == (long)RS_T3_REPORT_BYTES ? 0 : -1;
}

int rs_t3_hw_available(void)
{
    return 1;
}

int rs_t3_hw_run(const rs_t3_region *region, const rs_t3_inputs *inputs,
                 int write_report, rs_t3_execution *out)
{
    rs_t3_gc_abi abi;
    rs_t3_hw_state state;
    rs_t3_ops ops;
    memset(&abi, 0, sizeof(abi));
    memset(&state, 0, sizeof(state));
    memset(&ops, 0, sizeof(ops));
    strncpy(abi.id, RS_T3_GC_ABI_ID, RS_T3_MAX_GC_ABI_ID);
    abi.vmid = RS_T3_GC_ABI_VMID;
    abi.pm4_opcode = RS_T3_GC_ABI_PM4_OPCODE;
    abi.pm4_max_dwords = RS_T3_GC_ABI_PM4_MAX_DWORDS;
    abi.verified = 1u;
    abi.verified_14_42 = 1u;
    abi.fixture_only = 0u;
    strncpy(abi.provenance, RS_T3_GC_ABI_PROVENANCE, sizeof(abi.provenance) - 1u);
    state.fd = -1;
    state.base = region != NULL ? region->base : 0;
    /* Fail closed until hw_health() observes a post-restore health result
     * through RS_T3_GC_IOCTL_HEALTH; no health success is assumed. */
    state.health_observed = 0;
    state.health_ok = 0;
    state.panic = 1;
    state.emit_enabled = write_report != 0;
    ops.ctx = &state;
    ops.open_gc = hw_open_gc;
    ops.get_vmid = hw_get_vmid;
    ops.map_region = hw_map_region;
    ops.init_own_region = hw_init_own_region;
    ops.read_memory = hw_read_memory;
    ops.write_memory = hw_write_memory;
    ops.submit_packet = hw_submit_packet;
    ops.wait_fence = hw_wait_fence;
    ops.get_dma_vmid = hw_get_dma_vmid;
    ops.read_leaf = hw_read_leaf;
    ops.restore_leaf = hw_restore_leaf;
    ops.invalidate_tlb = hw_invalidate_tlb;
    ops.read_tlb_count = hw_read_tlb_count;
    ops.zero_pages = hw_zero_pages;
    ops.close_gc = hw_close_gc;
    ops.is_fd_open = hw_is_fd_open;
    ops.unmap_region = hw_unmap_region;
    ops.is_region_mapped = hw_is_region_mapped;
    ops.health = hw_health;
    ops.emit_report = write_report != 0 ? hw_emit_report : NULL;
    return rs_t3_execute(&ops, &abi, region, inputs, 0, out);
}

#endif /* RS_T3_HAVE_GC_ABI */
