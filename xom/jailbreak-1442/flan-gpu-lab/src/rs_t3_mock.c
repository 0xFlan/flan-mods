/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 RetailStack contributors
 *
 * Stateful in-process mock for the T3 lab core.  Every failure is injected
 * through a failing mock operation or an observed memory change; no outcome
 * flag is written directly by the core.
 */
#include "rs_t3_mock.h"

#include <string.h>

static int mock_mem(uint8_t **ptr, size_t *len, rs_t3_mock *m, uint64_t addr,
                    size_t want)
{
    uint64_t start;
    if (m == NULL || ptr == NULL || len == NULL || want == 0) {
        return -1;
    }
    if (addr >= m->base && addr < m->base + RS_T3_OWN_REGION_BYTES) {
        if (addr - m->base < RS_T3_OWN_PAGE_BYTES) {
            start = addr - m->base;
            if (start + want > RS_T3_OWN_PAGE_BYTES) {
                return -1;
            }
            *ptr = m->code + start;
            *len = RS_T3_OWN_PAGE_BYTES - (size_t)start;
            return 0;
        }
        start = addr - (m->base + RS_T3_DATA_PAGE_OFFSET);
        if (start + want > RS_T3_OWN_PAGE_BYTES) {
            return -1;
        }
        *ptr = m->data + start;
        *len = RS_T3_OWN_PAGE_BYTES - (size_t)start;
        return 0;
    }
    if (m->base >= RS_T3_GUARD_PAGE_BYTES &&
        addr >= m->base - RS_T3_GUARD_PAGE_BYTES &&
        addr < m->base) {
        start = addr - (m->base - RS_T3_GUARD_PAGE_BYTES);
        if (start + want > RS_T3_GUARD_PAGE_BYTES) {
            return -1;
        }
        *ptr = m->guard_before + start;
        *len = RS_T3_GUARD_PAGE_BYTES - (size_t)start;
        return 0;
    }
    if (addr >= m->base + RS_T3_OWN_REGION_BYTES &&
        addr < m->base + RS_T3_OWN_REGION_BYTES + RS_T3_GUARD_PAGE_BYTES) {
        start = addr - (m->base + RS_T3_OWN_REGION_BYTES);
        if (start + want > RS_T3_GUARD_PAGE_BYTES) {
            return -1;
        }
        *ptr = m->guard_after + start;
        *len = RS_T3_GUARD_PAGE_BYTES - (size_t)start;
        return 0;
    }
    return -1;
}

static int mock_open_gc(void *ctx)
{
    rs_t3_mock *m = (rs_t3_mock *)ctx;
    if (m == NULL || (m->faults & RS_T3_MOCK_FAULT_OPEN) != 0) {
        return -1;
    }
    m->fd_open = 1;
    return 0;
}

static int mock_get_vmid(void *ctx, uint32_t *out)
{
    rs_t3_mock *m = (rs_t3_mock *)ctx;
    if (m == NULL || out == NULL || m->fd_open == 0) {
        return -1;
    }
    *out = m->vmid;
    return 0;
}

static int mock_map_region(void *ctx, uint64_t base, size_t len)
{
    rs_t3_mock *m = (rs_t3_mock *)ctx;
    if (m == NULL || (m->faults & RS_T3_MOCK_FAULT_MAP) != 0) {
        return -1;
    }
    if (base != m->base || len != RS_T3_OWN_REGION_BYTES) {
        return -1;
    }
    m->mapped = 1;
    return 0;
}

static int mock_init_own_region(void *ctx, uint64_t base,
                                const rs_t3_inputs *in)
{
    rs_t3_mock *m = (rs_t3_mock *)ctx;
    if (m == NULL || in == NULL || (m->faults & RS_T3_MOCK_FAULT_INIT) != 0) {
        return -1;
    }
    if (base != m->base) {
        return -1;
    }
    for (size_t i = 0; i < RS_T3_GUARD_PAGE_BYTES; i++) {
        m->guard_before[i] = in->guard[i % RS_T3_MARKER_BYTES];
        m->guard_after[i] = in->guard[i % RS_T3_MARKER_BYTES];
    }
    if (m->faults & RS_T3_MOCK_FAULT_GUARD_BEFORE) {
        m->guard_before[0] ^= 1u;
    }
    if (m->faults & RS_T3_MOCK_FAULT_GUARD_AFTER) {
        m->guard_after[0] ^= 1u;
    }
    memset(m->code, 0xcc, sizeof(m->code));
    memset(m->data, 0, sizeof(m->data));
    memcpy(m->data + in->marker_a_offset, in->marker_a, RS_T3_MARKER_BYTES);
    return 0;
}

static int mock_read_memory(void *ctx, uint64_t addr, uint8_t *out, size_t len)
{
    rs_t3_mock *m = (rs_t3_mock *)ctx;
    uint8_t *p = NULL;
    size_t avail = 0;
    if (m == NULL || out == NULL || len == 0) {
        return -1;
    }
    if (mock_mem(&p, &avail, m, addr, len) != 0 || avail < len) {
        return -1;
    }
    memcpy(out, p, len);
    return 0;
}

static int mock_write_memory(void *ctx, uint64_t addr, const uint8_t *in, size_t len)
{
    rs_t3_mock *m = (rs_t3_mock *)ctx;
    uint8_t *p = NULL;
    size_t avail = 0;
    if (m == NULL || in == NULL || len == 0) {
        return -1;
    }
    if (mock_mem(&p, &avail, m, addr, len) != 0 || avail < len) {
        return -1;
    }
    memcpy(p, in, len);
    return 0;
}

static int mock_submit_packet(void *ctx, const uint32_t *dwords, size_t count)
{
    rs_t3_mock *m = (rs_t3_mock *)ctx;
    uint64_t src = 0;
    uint64_t dst = 0;
    uint32_t len = 0;
    uint8_t marker_a[RS_T3_MARKER_BYTES];
    uint8_t marker_b[RS_T3_MARKER_BYTES];
    uint64_t data_start;
    uint64_t data_end;
    size_t src_off;
    size_t dst_off;

    if (m == NULL || dwords == NULL || count != RS_T3_PM4_DWORDS ||
        (m->faults & RS_T3_MOCK_FAULT_SUBMIT) != 0) {
        return -1;
    }
    if (rs_t3_pm4_decode(dwords, count, NULL, &src, &dst, &len,
                         marker_a, marker_b) != 0 ||
        len != RS_T3_MARKER_BYTES) {
        return -1;
    }
    data_start = m->base + RS_T3_DATA_PAGE_OFFSET;
    data_end = m->base + RS_T3_OWN_REGION_BYTES;
    if (src < data_start || src + len > data_end ||
        dst < data_start || dst + len > data_end) {
        return -1;
    }
    src_off = (size_t)(src - data_start);
    dst_off = (size_t)(dst - data_start);
    if (memcmp(m->data + src_off, marker_a, RS_T3_MARKER_BYTES) != 0) {
        return -1;
    }
    memcpy(m->data + dst_off, marker_b, RS_T3_MARKER_BYTES);
    if (m->faults & RS_T3_MOCK_FAULT_MARKER_MISMATCH) {
        m->data[dst_off] ^= 1u;
    }
    if (m->faults & RS_T3_MOCK_FAULT_GUARD_BEFORE) {
        m->guard_before[1] ^= 1u;
    }
    if (m->faults & RS_T3_MOCK_FAULT_GUARD_AFTER) {
        m->guard_after[1] ^= 1u;
    }
    if (m->faults & RS_T3_MOCK_FAULT_BYTE_CHANGED) {
        m->code[0] ^= 1u;
    }
    return 0;
}

static int mock_wait_fence(void *ctx, uint32_t timeout_ms)
{
    rs_t3_mock *m = (rs_t3_mock *)ctx;
    if (m == NULL || timeout_ms == 0 ||
        (m->faults & RS_T3_MOCK_FAULT_WAIT) != 0) {
        return -1;
    }
    return 0;
}

static int mock_get_dma_vmid(void *ctx, uint32_t *out)
{
    rs_t3_mock *m = (rs_t3_mock *)ctx;
    if (m == NULL || out == NULL) {
        return -1;
    }
    *out = (m->faults & RS_T3_MOCK_FAULT_OTHER_VMID) ? (m->vmid + 1u) : m->vmid;
    return 0;
}

static int mock_read_leaf(void *ctx, uint64_t *out)
{
    rs_t3_mock *m = (rs_t3_mock *)ctx;
    if (m == NULL || out == NULL) {
        return -1;
    }
    *out = m->leaf_current;
    return 0;
}

static int mock_restore_leaf(void *ctx, uint64_t snapshot, uint64_t *observed)
{
    rs_t3_mock *m = (rs_t3_mock *)ctx;
    if (m == NULL) {
        return -1;
    }
    if (m->faults & RS_T3_MOCK_FAULT_RESTORE) {
        m->leaf_current = snapshot ^ 1u;
        if (observed != NULL) {
            *observed = m->leaf_current;
        }
        return -1;
    }
    m->leaf_current = snapshot;
    if (observed != NULL) {
        *observed = m->leaf_current;
    }
    return 0;
}

static int mock_invalidate_tlb(void *ctx, uint32_t *observed_count)
{
    rs_t3_mock *m = (rs_t3_mock *)ctx;
    if (m == NULL) {
        return -1;
    }
    if (m->faults & RS_T3_MOCK_FAULT_TLB) {
        m->tlb_count = 0;
        if (observed_count != NULL) {
            *observed_count = 0;
        }
        return -1;
    }
    m->tlb_count++;
    if (observed_count != NULL) {
        *observed_count = m->tlb_count;
    }
    return 0;
}

static int mock_read_tlb_count(void *ctx, uint32_t *out)
{
    rs_t3_mock *m = (rs_t3_mock *)ctx;
    if (m == NULL || out == NULL) {
        return -1;
    }
    *out = m->tlb_count;
    return 0;
}

static int mock_zero_pages(void *ctx, uint64_t base, size_t len)
{
    rs_t3_mock *m = (rs_t3_mock *)ctx;
    if (m == NULL || base != m->base || len != RS_T3_OWN_REGION_BYTES) {
        return -1;
    }
    if (m->faults & RS_T3_MOCK_FAULT_ZERO) {
        m->data[0] = 0xffu;
        return -1;
    }
    memset(m->code, 0, sizeof(m->code));
    memset(m->data, 0, sizeof(m->data));
    return 0;
}

static int mock_close_gc(void *ctx)
{
    rs_t3_mock *m = (rs_t3_mock *)ctx;
    if (m == NULL || (m->faults & RS_T3_MOCK_FAULT_CLOSE) != 0) {
        return -1;
    }
    m->fd_open = 0;
    return 0;
}

static int mock_is_fd_open(void *ctx, int *open)
{
    rs_t3_mock *m = (rs_t3_mock *)ctx;
    if (m == NULL || open == NULL) {
        return -1;
    }
    *open = m->fd_open;
    return 0;
}

static int mock_unmap_region(void *ctx, uint64_t base, size_t len)
{
    rs_t3_mock *m = (rs_t3_mock *)ctx;
    if (m == NULL || base != m->base || len != RS_T3_OWN_REGION_BYTES ||
        (m->faults & RS_T3_MOCK_FAULT_UNMAP) != 0) {
        return -1;
    }
    m->mapped = 0;
    return 0;
}

static int mock_is_region_mapped(void *ctx, int *mapped)
{
    rs_t3_mock *m = (rs_t3_mock *)ctx;
    if (m == NULL || mapped == NULL) {
        return -1;
    }
    *mapped = m->mapped;
    return 0;
}

static int mock_health(void *ctx, int *health_ok, int *panic)
{
    rs_t3_mock *m = (rs_t3_mock *)ctx;
    if (m == NULL || health_ok == NULL || panic == NULL) {
        return -1;
    }
    *health_ok = (m->faults & RS_T3_MOCK_FAULT_HEALTH) ? 0 : m->health_ok;
    *panic = (m->faults & RS_T3_MOCK_FAULT_PANIC) ? 1 : m->panic;
    return 0;
}

static int mock_emit_report(void *ctx, const uint8_t bytes[RS_T3_REPORT_BYTES])
{
    rs_t3_mock *m = (rs_t3_mock *)ctx;
    if (m == NULL || (m->faults & RS_T3_MOCK_FAULT_EMIT) != 0) {
        return -1;
    }
    memcpy(m->emitted, bytes, RS_T3_REPORT_BYTES);
    m->emitted_calls++;
    return 0;
}

void rs_t3_mock_init(rs_t3_mock *mock, uint64_t base, uint64_t leaf_snapshot,
                     uint32_t vmid)
{
    if (mock == NULL) {
        return;
    }
    memset(mock, 0, sizeof(*mock));
    mock->base = base;
    mock->leaf_current = leaf_snapshot;
    mock->vmid = vmid;
    mock->health_ok = 1;
}

void rs_t3_mock_set_faults(rs_t3_mock *mock, uint32_t faults)
{
    if (mock != NULL) {
        mock->faults = faults;
    }
}

void rs_t3_mock_fill_ops(rs_t3_ops *ops, rs_t3_mock *mock)
{
    if (ops == NULL) {
        return;
    }
    memset(ops, 0, sizeof(*ops));
    ops->ctx = mock;
    ops->open_gc = mock_open_gc;
    ops->get_vmid = mock_get_vmid;
    ops->map_region = mock_map_region;
    ops->init_own_region = mock_init_own_region;
    ops->read_memory = mock_read_memory;
    ops->write_memory = mock_write_memory;
    ops->submit_packet = mock_submit_packet;
    ops->wait_fence = mock_wait_fence;
    ops->get_dma_vmid = mock_get_dma_vmid;
    ops->read_leaf = mock_read_leaf;
    ops->restore_leaf = mock_restore_leaf;
    ops->invalidate_tlb = mock_invalidate_tlb;
    ops->read_tlb_count = mock_read_tlb_count;
    ops->zero_pages = mock_zero_pages;
    ops->close_gc = mock_close_gc;
    ops->is_fd_open = mock_is_fd_open;
    ops->unmap_region = mock_unmap_region;
    ops->is_region_mapped = mock_is_region_mapped;
    ops->health = mock_health;
    ops->emit_report = mock_emit_report;
}
