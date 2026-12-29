/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 RetailStack contributors
 *
 * Pure core for the T3 own GPU/DMA lab payload.  No console syscalls live
 * here; host tests and dry-run supply the mock operation table.
 */
#include "rs_t3_abi.h"

#include <string.h>

static void put_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static uint16_t get_u16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t get_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int is_printable_ascii(uint8_t c)
{
    return c >= 0x20u && c <= 0x7eu;
}

static int ascii_id_ok(const char id[RS_T3_MAX_GC_ABI_ID + 1u])
{
    size_t len = 0;
    if (id == NULL) {
        return 0;
    }
    while (len <= RS_T3_MAX_GC_ABI_ID && id[len] != '\0') {
        if (!is_printable_ascii((uint8_t)id[len])) {
            return 0;
        }
        len++;
    }
    if (len == 0 || len > RS_T3_MAX_GC_ABI_ID ||
        id[len] != '\0') {
        return 0;
    }
    return 1;
}

static int contains_ci(const char *haystack, const char *needle)
{
    size_t nlen;
    if (haystack == NULL || needle == NULL) {
        return 0;
    }
    nlen = strlen(needle);
    if (nlen == 0) {
        return 1;
    }
    for (size_t i = 0; haystack[i] != '\0'; i++) {
        size_t j = 0;
        while (j < nlen && haystack[i + j] != '\0') {
            char a = haystack[i + j];
            char b = needle[j];
            if (a >= 'a' && a <= 'z') {
                a = (char)(a - 'a' + 'A');
            }
            if (b >= 'a' && b <= 'z') {
                b = (char)(b - 'a' + 'A');
            }
            if (a != b) {
                break;
            }
            j++;
        }
        if (j == nlen) {
            return 1;
        }
    }
    return 0;
}

static int text_ok(const char *text, size_t max_len)
{
    size_t len = 0;
    if (text == NULL) {
        return 0;
    }
    while (len <= max_len && text[len] != '\0') {
        if (!is_printable_ascii((uint8_t)text[len])) {
            return 0;
        }
        len++;
    }
    if (len == 0 || len > max_len) {
        return 0;
    }
    return 1;
}

static int provenance_ok(const char *provenance)
{
    static const char *const banned[] = {
        "TODO", "TBD", "PLACEHOLDER", "UNVERIFIED", "INHERITED",
        "FIXTURE", "NO-ABI", "NONE"
    };
    if (!text_ok(provenance, 95)) {
        return 0;
    }
    for (size_t i = 0; i < sizeof(banned) / sizeof(banned[0]); i++) {
        if (contains_ci(provenance, banned[i])) {
            return 0;
        }
    }
    return 1;
}

static int bytes_all_zero(const uint8_t *p, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if (p[i] != 0) {
            return 0;
        }
    }
    return 1;
}

static int bytes_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    return memcmp(a, b, len) == 0;
}

const char *rs_t3_status_name(int status_code)
{
    switch (status_code) {
    case RS_T3_PASS: return "PASS";
    case RS_T3_IOCTL_ERROR: return "IOCTL_ERROR";
    case RS_T3_MAP_ERROR: return "MAP_ERROR";
    case RS_T3_GUARD_CHANGED: return "GUARD_CHANGED";
    case RS_T3_MARKER_MISMATCH: return "MARKER_MISMATCH";
    case RS_T3_VMID_MISMATCH: return "VMID_MISMATCH";
    case RS_T3_TIMEOUT: return "TIMEOUT";
    case RS_T3_RESTORE_FAILED: return "RESTORE_FAILED";
    case RS_T3_TLB_FAILED: return "TLB_FAILED";
    case RS_T3_HEALTH_FAILED: return "HEALTH_FAILED";
    case RS_T3_ABI_INVALID: return "ABI_INVALID";
    case RS_T3_BYTE_CHANGED: return "BYTE_CHANGED";
    case RS_T3_EXIT_NONZERO: return "EXIT_NONZERO";
    case RS_T3_INTERNAL_ERROR: return "INTERNAL_ERROR";
    default: return "UNKNOWN";
    }
}

const char *rs_t3_phase_name(unsigned index)
{
    static const char *const names[8] = {
        "OPEN", "MAP", "PRE", "SUBMIT", "WAIT", "VERIFY", "RESTORE", "REPORT"
    };
    if (index >= 8u) {
        return "UNKNOWN";
    }
    return names[index];
}

int rs_t3_validate_gc_abi(const rs_t3_gc_abi *abi, int host_model)
{
    if (abi == NULL) {
        return RS_T3_ABI_INVALID;
    }
    if (!ascii_id_ok(abi->id)) {
        return RS_T3_ABI_INVALID;
    }
    if (abi->vmid == 0) {
        return RS_T3_ABI_INVALID;
    }
    if (abi->pm4_opcode > 0xffffu) {
        return RS_T3_ABI_INVALID;
    }
    if (abi->pm4_max_dwords < RS_T3_PM4_DWORDS ||
        abi->pm4_max_dwords > 64u) {
        return RS_T3_ABI_INVALID;
    }
    if (abi->verified != 1u || abi->verified_14_42 != 1u) {
        return RS_T3_ABI_INVALID;
    }
    if (abi->fixture_only != 0u && abi->fixture_only != 1u) {
        return RS_T3_ABI_INVALID;
    }
    if (abi->fixture_only == 1u && host_model == 0) {
        return RS_T3_ABI_INVALID;
    }
    if (abi->fixture_only == 1u && !contains_ci(abi->provenance, "FIXTURE")) {
        return RS_T3_ABI_INVALID;
    }
    if (abi->fixture_only == 0u && !provenance_ok(abi->provenance)) {
        return RS_T3_ABI_INVALID;
    }
    if (!text_ok(abi->provenance, 95)) {
        return RS_T3_ABI_INVALID;
    }
    return RS_T3_PASS;
}

int rs_t3_validate_inputs(const rs_t3_gc_abi *abi, const rs_t3_region *region,
                          const rs_t3_inputs *inputs, int host_model)
{
    uint64_t end;
    if (region == NULL || inputs == NULL) {
        return RS_T3_ABI_INVALID;
    }
    if (rs_t3_validate_gc_abi(abi, host_model) != RS_T3_PASS) {
        return RS_T3_ABI_INVALID;
    }
    if (region->base == 0 || (region->base & (RS_T3_OWN_PAGE_BYTES - 1u)) != 0) {
        return RS_T3_ABI_INVALID;
    }
    if (region->base < RS_T3_GUARD_PAGE_BYTES) {
        return RS_T3_ABI_INVALID;
    }
    if (region->base >
        RS_T3_USERLAND_LIMIT - (RS_T3_OWN_REGION_BYTES + RS_T3_GUARD_PAGE_BYTES)) {
        return RS_T3_ABI_INVALID;
    }
    end = region->base + RS_T3_OWN_REGION_BYTES + RS_T3_GUARD_PAGE_BYTES;
    if (end > RS_T3_USERLAND_LIMIT) {
        return RS_T3_ABI_INVALID;
    }
    if (inputs->marker_a_offset > RS_T3_OWN_PAGE_BYTES - RS_T3_MARKER_BYTES ||
        inputs->marker_b_offset > RS_T3_OWN_PAGE_BYTES - RS_T3_MARKER_BYTES) {
        return RS_T3_ABI_INVALID;
    }
    if (inputs->marker_a_offset > inputs->marker_b_offset) {
        if (inputs->marker_a_offset - inputs->marker_b_offset < RS_T3_MARKER_BYTES) {
            return RS_T3_ABI_INVALID;
        }
    } else if (inputs->marker_b_offset - inputs->marker_a_offset < RS_T3_MARKER_BYTES) {
        return RS_T3_ABI_INVALID;
    }
    if (bytes_all_zero(inputs->marker_a, RS_T3_MARKER_BYTES) ||
        bytes_all_zero(inputs->marker_b, RS_T3_MARKER_BYTES) ||
        bytes_all_zero(inputs->guard, RS_T3_MARKER_BYTES) ||
        bytes_equal(inputs->marker_a, inputs->marker_b, RS_T3_MARKER_BYTES)) {
        return RS_T3_ABI_INVALID;
    }
    if (inputs->leaf_snapshot == 0) {
        return RS_T3_ABI_INVALID;
    }
    return RS_T3_PASS;
}

int rs_t3_encode_report(uint8_t out[RS_T3_REPORT_BYTES], const rs_t3_report *report)
{
    size_t id_len;
    if (out == NULL || report == NULL) {
        return -1;
    }
    if (report->status_code > RS_T3_INTERNAL_ERROR ||
        report->phase_mask > RS_T3_PASS_PHASE_MASK ||
        report->packet_count != RS_T3_PACKET_COUNT ||
        report->tlb_invalidations != RS_T3_TLB_INVALIDATIONS ||
        report->flags > RS_T3_PASS_FLAGS) {
        return -1;
    }
    if (!ascii_id_ok(report->gc_abi_id)) {
        return -1;
    }
    memset(out, 0, RS_T3_REPORT_BYTES);
    put_u32(out + 0, RS_T3_MAGIC);
    put_u16(out + 4, RS_T3_VERSION);
    put_u16(out + 6, RS_T3_REPORT_BYTES);
    put_u16(out + 8, report->status_code);
    put_u16(out + 10, report->phase_mask);
    put_u32(out + 12, report->packet_count);
    put_u32(out + 16, report->vmid);
    put_u32(out + 20, report->tlb_invalidations);
    put_u32(out + 24, report->exit_code);
    put_u32(out + 28, report->flags);
    id_len = strlen(report->gc_abi_id);
    if (id_len > RS_T3_MAX_GC_ABI_ID) {
        return -1;
    }
    memcpy(out + 32, report->gc_abi_id, id_len);
    memcpy(out + 48, report->marker_a, RS_T3_MARKER_BYTES);
    memcpy(out + 64, report->marker_b, RS_T3_MARKER_BYTES);
    memcpy(out + 80, report->guard, RS_T3_MARKER_BYTES);
    memcpy(out + 96, report->marker_b_readback, RS_T3_MARKER_BYTES);
    return 0;
}

int rs_t3_decode_report(const uint8_t in[RS_T3_REPORT_BYTES], rs_t3_report *out)
{
    size_t id_len = 0;
    if (in == NULL || out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->magic = get_u32(in + 0);
    out->version = get_u16(in + 4);
    out->report_bytes = get_u16(in + 6);
    out->status_code = get_u16(in + 8);
    out->phase_mask = get_u16(in + 10);
    out->packet_count = get_u32(in + 12);
    out->vmid = get_u32(in + 16);
    out->tlb_invalidations = get_u32(in + 20);
    out->exit_code = get_u32(in + 24);
    out->flags = get_u32(in + 28);
    if (out->magic != RS_T3_MAGIC || out->version != RS_T3_VERSION ||
        out->report_bytes != RS_T3_REPORT_BYTES) {
        return -1;
    }
    if (out->status_code > RS_T3_INTERNAL_ERROR ||
        out->phase_mask > RS_T3_PASS_PHASE_MASK ||
        out->packet_count != RS_T3_PACKET_COUNT ||
        out->tlb_invalidations != RS_T3_TLB_INVALIDATIONS ||
        out->flags > RS_T3_PASS_FLAGS) {
        return -1;
    }
    while (id_len < RS_T3_MAX_GC_ABI_ID && in[32 + id_len] != 0) {
        if (!is_printable_ascii(in[32 + id_len])) {
            return -1;
        }
        out->gc_abi_id[id_len] = (char)in[32 + id_len];
        id_len++;
    }
    if (id_len == 0) {
        return -1;
    }
    for (size_t i = 32 + id_len; i < 48; i++) {
        if (in[i] != 0) {
            return -1;
        }
    }
    out->gc_abi_id[id_len] = '\0';
    memcpy(out->marker_a, in + 48, RS_T3_MARKER_BYTES);
    memcpy(out->marker_b, in + 64, RS_T3_MARKER_BYTES);
    memcpy(out->guard, in + 80, RS_T3_MARKER_BYTES);
    memcpy(out->marker_b_readback, in + 96, RS_T3_MARKER_BYTES);
    if (!bytes_all_zero(in + 112, 16)) {
        return -1;
    }
    return 0;
}

int rs_t3_validate_report(const rs_t3_report *report, const rs_t3_gc_abi *abi,
                          const rs_t3_inputs *inputs)
{
    if (report == NULL) {
        return -1;
    }
    if (report->magic != RS_T3_MAGIC || report->version != RS_T3_VERSION ||
        report->report_bytes != RS_T3_REPORT_BYTES ||
        report->status_code > RS_T3_INTERNAL_ERROR ||
        report->phase_mask > RS_T3_PASS_PHASE_MASK ||
        report->packet_count != RS_T3_PACKET_COUNT ||
        report->tlb_invalidations != RS_T3_TLB_INVALIDATIONS ||
        report->flags > RS_T3_PASS_FLAGS ||
        !ascii_id_ok(report->gc_abi_id)) {
        return -1;
    }
    if (abi != NULL) {
        if (strcmp(report->gc_abi_id, abi->id) != 0 ||
            report->vmid != abi->vmid) {
            return -1;
        }
    }
    if (inputs != NULL) {
        if (!bytes_equal(report->marker_a, inputs->marker_a, RS_T3_MARKER_BYTES) ||
            !bytes_equal(report->marker_b, inputs->marker_b, RS_T3_MARKER_BYTES) ||
            !bytes_equal(report->guard, inputs->guard, RS_T3_MARKER_BYTES)) {
            return -1;
        }
    }
    if (report->status_code == RS_T3_PASS) {
        if (report->phase_mask != RS_T3_PASS_PHASE_MASK ||
            report->exit_code != 0 ||
            report->flags != RS_T3_PASS_FLAGS ||
            !bytes_equal(report->marker_b_readback, report->marker_b,
                         RS_T3_MARKER_BYTES)) {
            return -1;
        }
    }
    return 0;
}

int rs_t3_pm4_encode(uint32_t out[RS_T3_PM4_DWORDS], const rs_t3_gc_abi *abi,
                     const rs_t3_region *region, const rs_t3_inputs *inputs)
{
    uint64_t src;
    uint64_t dst;
    size_t id_len;
    if (out == NULL || abi == NULL || region == NULL || inputs == NULL) {
        return -1;
    }
    if (rs_t3_validate_inputs(abi, region, inputs, 1) != RS_T3_PASS) {
        return -1;
    }
    src = region->base + RS_T3_DATA_PAGE_OFFSET + inputs->marker_a_offset;
    dst = region->base + RS_T3_DATA_PAGE_OFFSET + inputs->marker_b_offset;
    if (src < region->base || dst < region->base ||
        src + RS_T3_MARKER_BYTES > region->base + RS_T3_OWN_REGION_BYTES ||
        dst + RS_T3_MARKER_BYTES > region->base + RS_T3_OWN_REGION_BYTES) {
        return -1;
    }
    out[0] = (RS_T3_PM4_TYPE << 30) |
             (((RS_T3_PM4_DWORDS - 1u) & 0x3fffu) << 16) |
             (abi->pm4_opcode & 0xffffu);
    out[1] = (uint32_t)(src & 0xffffffffull);
    out[2] = (uint32_t)((src >> 32) & 0xffffffffull);
    out[3] = (uint32_t)(dst & 0xffffffffull);
    out[4] = (uint32_t)((dst >> 32) & 0xffffffffull);
    out[5] = RS_T3_MARKER_BYTES;
    for (size_t i = 0; i < 4; i++) {
        size_t base = i * 4u;
        out[6 + i] = (uint32_t)inputs->marker_a[base] |
                     ((uint32_t)inputs->marker_a[base + 1] << 8) |
                     ((uint32_t)inputs->marker_a[base + 2] << 16) |
                     ((uint32_t)inputs->marker_a[base + 3] << 24);
        out[10 + i] = (uint32_t)inputs->marker_b[base] |
                      ((uint32_t)inputs->marker_b[base + 1] << 8) |
                      ((uint32_t)inputs->marker_b[base + 2] << 16) |
                      ((uint32_t)inputs->marker_b[base + 3] << 24);
    }
    id_len = strlen(abi->id);
    (void)id_len;
    return 0;
}

int rs_t3_pm4_decode(const uint32_t *dwords, size_t count, uint32_t *opcode,
                     uint64_t *src, uint64_t *dst, uint32_t *length_bytes,
                     uint8_t marker_a_out[RS_T3_MARKER_BYTES],
                     uint8_t marker_b_out[RS_T3_MARKER_BYTES])
{
    uint32_t header;
    uint32_t type;
    uint32_t dw_count;
    uint32_t len;
    uint64_t s;
    uint64_t d;
    if (dwords == NULL || count != RS_T3_PM4_DWORDS) {
        return -1;
    }
    header = dwords[0];
    type = (header >> 30) & 0x3u;
    dw_count = (header >> 16) & 0x3fffu;
    if (type != RS_T3_PM4_TYPE || dw_count != count - 1u) {
        return -1;
    }
    len = dwords[5];
    if (len != RS_T3_MARKER_BYTES) {
        return -1;
    }
    s = (uint64_t)dwords[1] | ((uint64_t)dwords[2] << 32);
    d = (uint64_t)dwords[3] | ((uint64_t)dwords[4] << 32);
    if (s >= RS_T3_USERLAND_LIMIT || d >= RS_T3_USERLAND_LIMIT) {
        return -1;
    }
    if (opcode != NULL) {
        *opcode = header & 0xffffu;
    }
    if (src != NULL) {
        *src = s;
    }
    if (dst != NULL) {
        *dst = d;
    }
    if (length_bytes != NULL) {
        *length_bytes = len;
    }
    if (marker_a_out != NULL) {
        for (size_t i = 0; i < 4; i++) {
            uint32_t v = dwords[6 + i];
            marker_a_out[i * 4u] = (uint8_t)(v & 0xffu);
            marker_a_out[i * 4u + 1u] = (uint8_t)((v >> 8) & 0xffu);
            marker_a_out[i * 4u + 2u] = (uint8_t)((v >> 16) & 0xffu);
            marker_a_out[i * 4u + 3u] = (uint8_t)((v >> 24) & 0xffu);
        }
    }
    if (marker_b_out != NULL) {
        for (size_t i = 0; i < 4; i++) {
            uint32_t v = dwords[10 + i];
            marker_b_out[i * 4u] = (uint8_t)(v & 0xffu);
            marker_b_out[i * 4u + 1u] = (uint8_t)((v >> 8) & 0xffu);
            marker_b_out[i * 4u + 2u] = (uint8_t)((v >> 16) & 0xffu);
            marker_b_out[i * 4u + 3u] = (uint8_t)((v >> 24) & 0xffu);
        }
    }
    return 0;
}

static void set_phase(rs_t3_execution *out, enum rs_t3_phase phase)
{
    out->phase_mask |= RS_T3_PHASE_BIT((unsigned)phase);
}

static void set_flag(rs_t3_execution *out, enum rs_t3_flag_bit bit, int ok)
{
    uint32_t mask = 1u << (unsigned)bit;
    if (ok) {
        out->flags |= mask;
    } else {
        out->flags &= ~mask;
    }
}

static void set_failure(rs_t3_execution *out, int status, int *first_error)
{
    (void)out;
    if (*first_error == RS_T3_PASS) {
        *first_error = status;
    }
}

static int op_read(rs_t3_ops const *ops, uint64_t addr, uint8_t *buf, size_t len)
{
    if (ops->read_memory == NULL) {
        return -1;
    }
    return ops->read_memory(ops->ctx, addr, buf, len);
}

static int check_bytes(rs_t3_ops const *ops, uint64_t addr,
                       const uint8_t *expected, size_t len)
{
    uint8_t buf[128];
    size_t off = 0;
    while (off < len) {
        size_t chunk = len - off;
        if (chunk > sizeof(buf)) {
            chunk = sizeof(buf);
        }
        if (op_read(ops, addr + off, buf, chunk) != 0) {
            return 0;
        }
        if (!bytes_equal(buf, expected + off, chunk)) {
            return 0;
        }
        off += chunk;
    }
    return 1;
}

static int check_guard_page(rs_t3_ops const *ops, uint64_t start,
                            const uint8_t guard[RS_T3_MARKER_BYTES])
{
    uint8_t expect[128];
    size_t off = 0;
    for (size_t i = 0; i < sizeof(expect); i++) {
        expect[i] = guard[i % RS_T3_MARKER_BYTES];
    }
    while (off < RS_T3_GUARD_PAGE_BYTES) {
        size_t chunk = RS_T3_GUARD_PAGE_BYTES - off;
        if (chunk > sizeof(expect)) {
            chunk = sizeof(expect);
        }
        if (!check_bytes(ops, start + off, expect, chunk)) {
            return 0;
        }
        off += chunk;
    }
    return 1;
}

static int check_zero_page(rs_t3_ops const *ops, uint64_t start, size_t len)
{
    uint8_t zero[128];
    size_t off = 0;
    memset(zero, 0, sizeof(zero));
    while (off < len) {
        size_t chunk = len - off;
        if (chunk > sizeof(zero)) {
            chunk = sizeof(zero);
        }
        if (!check_bytes(ops, start + off, zero, chunk)) {
            return 0;
        }
        off += chunk;
    }
    return 1;
}

static uint8_t expected_data_byte(uint32_t offset, const rs_t3_inputs *inputs,
                                  int after_dma)
{
    if (offset >= inputs->marker_a_offset &&
        offset < inputs->marker_a_offset + RS_T3_MARKER_BYTES) {
        return inputs->marker_a[offset - inputs->marker_a_offset];
    }
    if (after_dma && offset >= inputs->marker_b_offset &&
        offset < inputs->marker_b_offset + RS_T3_MARKER_BYTES) {
        return inputs->marker_b[offset - inputs->marker_b_offset];
    }
    return 0;
}

static int check_data_page(rs_t3_ops const *ops, uint64_t start,
                           const rs_t3_inputs *inputs, int after_dma)
{
    uint8_t expect[128];
    size_t off = 0;
    while (off < RS_T3_OWN_PAGE_BYTES) {
        size_t chunk = RS_T3_OWN_PAGE_BYTES - off;
        if (chunk > sizeof(expect)) {
            chunk = sizeof(expect);
        }
        for (size_t i = 0; i < chunk; i++) {
            expect[i] = expected_data_byte((uint32_t)(off + i), inputs, after_dma);
        }
        if (!check_bytes(ops, start + off, expect, chunk)) {
            return 0;
        }
        off += chunk;
    }
    return 1;
}

static int check_code_page(rs_t3_ops const *ops, uint64_t start)
{
    uint8_t expect[128];
    size_t off = 0;
    memset(expect, 0xcc, sizeof(expect));
    while (off < RS_T3_OWN_PAGE_BYTES) {
        size_t chunk = RS_T3_OWN_PAGE_BYTES - off;
        if (chunk > sizeof(expect)) {
            chunk = sizeof(expect);
        }
        if (!check_bytes(ops, start + off, expect, chunk)) {
            return 0;
        }
        off += chunk;
    }
    return 1;
}

static int finalize(rs_t3_execution *out, const rs_t3_ops *ops, int status,
                    int *first_error)
{
    rs_t3_report *rep = &out->report;
    int final_status = (*first_error != RS_T3_PASS) ? *first_error : status;
    out->emit_called = 0;
    out->emit_ok = 0;
    set_phase(out, RS_T3_PHASE_REPORT);
    rep->status_code = (uint16_t)final_status;
    rep->phase_mask = (uint16_t)out->phase_mask;
    rep->exit_code = (final_status == RS_T3_PASS) ? 0u : (uint32_t)final_status;
    rep->flags = out->flags & RS_T3_PASS_FLAGS;
    rep->packet_count = RS_T3_PACKET_COUNT;
    rep->tlb_invalidations = RS_T3_TLB_INVALIDATIONS;
    if (rs_t3_encode_report(out->report_bytes, rep) != 0) {
        out->ok = 0;
        out->status_code = RS_T3_INTERNAL_ERROR;
        return -1;
    }
    out->status_code = final_status;
    out->ok = (final_status == RS_T3_PASS);
    if (ops != NULL && ops->emit_report != NULL) {
        int rc;
        out->emit_called = 1;
        rc = ops->emit_report(ops->ctx, out->report_bytes);
        if (rc != 0) {
            out->emit_ok = 0;
            out->ok = 0;
            out->status_code = RS_T3_INTERNAL_ERROR;
            rep->status_code = RS_T3_INTERNAL_ERROR;
            rep->exit_code = RS_T3_INTERNAL_ERROR;
            if (rs_t3_encode_report(out->report_bytes, rep) == 0) {
                /* re-encoded for caller; no second write is attempted */
            }
            return -1;
        }
        out->emit_ok = 1;
    } else {
        out->emit_ok = 1;
    }
    return out->ok ? 0 : -1;
}

int rs_t3_execute(const rs_t3_ops *ops, const rs_t3_gc_abi *abi,
                  const rs_t3_region *region, const rs_t3_inputs *inputs,
                  int host_model, rs_t3_execution *out)
{
    rs_t3_report *rep;
    int first_error = RS_T3_PASS;
    int opened_ever = 0;
    int mapped_ever = 0;
    int op_rc;
    uint32_t vmid = 0;
    uint32_t dma_vmid = 0;
    uint64_t leaf = 0;
    uint64_t observed_leaf = 0;
    uint32_t tlb_count = 0;
    int fd_open = 0;
    int mapped = 0;
    int health_ok = 0;
    int panic = 0;
    uint32_t dwords[RS_T3_PM4_DWORDS];
    uint32_t decoded_opcode = 0;
    uint64_t decoded_src = 0;
    uint64_t decoded_dst = 0;
    uint32_t decoded_len = 0;
    uint8_t decoded_a[RS_T3_MARKER_BYTES];
    uint8_t decoded_b[RS_T3_MARKER_BYTES];

    if (out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (ops == NULL || abi == NULL || region == NULL || inputs == NULL) {
        out->status_code = RS_T3_ABI_INVALID;
        return -1;
    }
    if (rs_t3_validate_gc_abi(abi, host_model) != RS_T3_PASS) {
        out->status_code = RS_T3_ABI_INVALID;
        return -1;
    }
    rep = &out->report;
    rep->magic = RS_T3_MAGIC;
    rep->version = RS_T3_VERSION;
    rep->report_bytes = RS_T3_REPORT_BYTES;
    rep->status_code = RS_T3_PASS;
    rep->phase_mask = 0;
    rep->packet_count = RS_T3_PACKET_COUNT;
    rep->vmid = abi->vmid;
    rep->tlb_invalidations = RS_T3_TLB_INVALIDATIONS;
    rep->exit_code = 0;
    rep->flags = 0;
    memcpy(rep->gc_abi_id, abi->id, sizeof(rep->gc_abi_id));
    if (rs_t3_validate_inputs(abi, region, inputs, host_model) != RS_T3_PASS) {
        memcpy(rep->marker_a, inputs->marker_a, RS_T3_MARKER_BYTES);
        memcpy(rep->marker_b, inputs->marker_b, RS_T3_MARKER_BYTES);
        memcpy(rep->guard, inputs->guard, RS_T3_MARKER_BYTES);
        first_error = RS_T3_ABI_INVALID;
        (void)finalize(out, ops, RS_T3_ABI_INVALID, &first_error);
        return -1;
    }
    memcpy(rep->marker_a, inputs->marker_a, RS_T3_MARKER_BYTES);
    memcpy(rep->marker_b, inputs->marker_b, RS_T3_MARKER_BYTES);
    memcpy(rep->guard, inputs->guard, RS_T3_MARKER_BYTES);

    /* OPEN */
    if (ops->open_gc == NULL || ops->get_vmid == NULL) {
        set_failure(out, RS_T3_ABI_INVALID, &first_error);
    } else {
        op_rc = ops->open_gc(ops->ctx);
        if (op_rc != 0) {
            set_failure(out, RS_T3_IOCTL_ERROR, &first_error);
        } else {
            opened_ever = 1;
            if (ops->get_vmid(ops->ctx, &vmid) != 0) {
                set_failure(out, RS_T3_IOCTL_ERROR, &first_error);
            } else if (vmid != abi->vmid) {
                set_failure(out, RS_T3_VMID_MISMATCH, &first_error);
            } else {
                set_flag(out, RS_T3_FLAG_OWN_VMID_ONLY, 1);
                if (first_error == RS_T3_PASS) {
                    set_phase(out, RS_T3_PHASE_OPEN);
                }
            }
        }
    }

    /* MAP */
    if (first_error == RS_T3_PASS) {
        if (ops->map_region == NULL || ops->init_own_region == NULL ||
            ops->read_leaf == NULL) {
            set_failure(out, RS_T3_ABI_INVALID, &first_error);
        } else if (ops->map_region(ops->ctx, region->base,
                                   RS_T3_OWN_REGION_BYTES) != 0) {
            set_failure(out, RS_T3_MAP_ERROR, &first_error);
        } else {
            mapped_ever = 1;
            if (ops->init_own_region(ops->ctx, region->base, inputs) != 0) {
                set_failure(out, RS_T3_MAP_ERROR, &first_error);
            } else if (ops->read_leaf(ops->ctx, &leaf) != 0 ||
                       leaf != inputs->leaf_snapshot) {
                set_failure(out, RS_T3_RESTORE_FAILED, &first_error);
            } else {
                set_phase(out, RS_T3_PHASE_MAP);
            }
        }
    }

    /* PRE: guards, marker_a, code sentinel, data baseline. */
    if (first_error == RS_T3_PASS) {
        int marker_a_ok;
        int guard_before_ok;
        int guard_after_ok;
        int code_ok;
        int data_ok;
        if (ops->read_memory == NULL) {
            set_failure(out, RS_T3_ABI_INVALID, &first_error);
        } else {
            marker_a_ok = check_bytes(
                ops, region->base + RS_T3_DATA_PAGE_OFFSET + inputs->marker_a_offset,
                inputs->marker_a, RS_T3_MARKER_BYTES);
            guard_before_ok = check_guard_page(
                ops, region->base - RS_T3_GUARD_PAGE_BYTES, inputs->guard);
            guard_after_ok = check_guard_page(
                ops, region->base + RS_T3_OWN_REGION_BYTES, inputs->guard);
            code_ok = check_code_page(ops, region->base);
            data_ok = check_data_page(ops, region->base + RS_T3_DATA_PAGE_OFFSET,
                                      inputs, 0);
            set_flag(out, RS_T3_FLAG_MARKER_A_OK, marker_a_ok);
            set_flag(out, RS_T3_FLAG_GUARD_BEFORE_OK, guard_before_ok);
            set_flag(out, RS_T3_FLAG_GUARD_AFTER_OK, guard_after_ok);
            if (!guard_before_ok || !guard_after_ok) {
                set_failure(out, RS_T3_GUARD_CHANGED, &first_error);
            } else if (!marker_a_ok) {
                set_failure(out, RS_T3_MARKER_MISMATCH, &first_error);
            } else if (!code_ok || !data_ok) {
                set_failure(out, RS_T3_BYTE_CHANGED, &first_error);
            } else {
                set_phase(out, RS_T3_PHASE_PRE);
            }
        }
    }

    /* SUBMIT: one PM4/DMA packet into own data page. */
    if (first_error == RS_T3_PASS) {
        if (rs_t3_pm4_encode(dwords, abi, region, inputs) != 0 ||
            rs_t3_pm4_decode(dwords, RS_T3_PM4_DWORDS, &decoded_opcode,
                             &decoded_src, &decoded_dst, &decoded_len,
                             decoded_a, decoded_b) != 0 ||
            decoded_opcode != abi->pm4_opcode ||
            decoded_len != RS_T3_MARKER_BYTES ||
            !bytes_equal(decoded_a, inputs->marker_a, RS_T3_MARKER_BYTES) ||
            !bytes_equal(decoded_b, inputs->marker_b, RS_T3_MARKER_BYTES) ||
            decoded_src < region->base + RS_T3_DATA_PAGE_OFFSET ||
            decoded_src + RS_T3_MARKER_BYTES >
                region->base + RS_T3_OWN_REGION_BYTES ||
            decoded_dst < region->base + RS_T3_DATA_PAGE_OFFSET ||
            decoded_dst + RS_T3_MARKER_BYTES >
                region->base + RS_T3_OWN_REGION_BYTES) {
            set_failure(out, RS_T3_ABI_INVALID, &first_error);
        } else if (ops->submit_packet == NULL ||
                   ops->submit_packet(ops->ctx, dwords, RS_T3_PM4_DWORDS) != 0) {
            set_failure(out, RS_T3_IOCTL_ERROR, &first_error);
        } else {
            set_phase(out, RS_T3_PHASE_SUBMIT);
        }
    }

    /* WAIT: bounded fence wait. */
    if (first_error == RS_T3_PASS) {
        if (ops->wait_fence == NULL ||
            ops->wait_fence(ops->ctx, RS_T3_WAIT_TIMEOUT_MS) != 0) {
            set_failure(out, RS_T3_TIMEOUT, &first_error);
        } else {
            set_phase(out, RS_T3_PHASE_WAIT);
        }
    }

    /* VERIFY: CPU readbacks and full own-page/guard comparisons. */
    if (first_error == RS_T3_PASS) {
        int marker_a_ok;
        int marker_b_ok;
        int guard_before_ok;
        int guard_after_ok;
        int code_ok;
        int data_ok;
        int own_vmid_ok;
        if (ops->read_memory == NULL || ops->get_dma_vmid == NULL) {
            set_failure(out, RS_T3_ABI_INVALID, &first_error);
        } else {
            marker_a_ok = check_bytes(
                ops, region->base + RS_T3_DATA_PAGE_OFFSET + inputs->marker_a_offset,
                inputs->marker_a, RS_T3_MARKER_BYTES);
            marker_b_ok = check_bytes(
                ops, region->base + RS_T3_DATA_PAGE_OFFSET + inputs->marker_b_offset,
                inputs->marker_b, RS_T3_MARKER_BYTES);
            guard_before_ok = check_guard_page(
                ops, region->base - RS_T3_GUARD_PAGE_BYTES, inputs->guard);
            guard_after_ok = check_guard_page(
                ops, region->base + RS_T3_OWN_REGION_BYTES, inputs->guard);
            code_ok = check_code_page(ops, region->base);
            data_ok = check_data_page(ops, region->base + RS_T3_DATA_PAGE_OFFSET,
                                      inputs, 1);
            if (ops->get_dma_vmid(ops->ctx, &dma_vmid) != 0) {
                dma_vmid = 0;
                own_vmid_ok = 0;
            } else {
                own_vmid_ok = (dma_vmid == abi->vmid);
            }
            if (op_read(ops, region->base + RS_T3_DATA_PAGE_OFFSET +
                              inputs->marker_b_offset,
                        rep->marker_b_readback, RS_T3_MARKER_BYTES) != 0) {
                memset(rep->marker_b_readback, 0, RS_T3_MARKER_BYTES);
                marker_b_ok = 0;
            } else if (!bytes_equal(rep->marker_b_readback, inputs->marker_b,
                                    RS_T3_MARKER_BYTES)) {
                marker_b_ok = 0;
            }
            set_flag(out, RS_T3_FLAG_MARKER_A_OK, marker_a_ok);
            set_flag(out, RS_T3_FLAG_MARKER_B_OK, marker_b_ok);
            set_flag(out, RS_T3_FLAG_GUARD_BEFORE_OK, guard_before_ok);
            set_flag(out, RS_T3_FLAG_GUARD_AFTER_OK, guard_after_ok);
            set_flag(out, RS_T3_FLAG_OUTSIDE_UNCHANGED, code_ok && data_ok);
            set_flag(out, RS_T3_FLAG_OWN_VMID_ONLY, own_vmid_ok);
            if (!guard_before_ok || !guard_after_ok) {
                set_failure(out, RS_T3_GUARD_CHANGED, &first_error);
            } else if (!marker_a_ok || !marker_b_ok) {
                set_failure(out, RS_T3_MARKER_MISMATCH, &first_error);
            } else if (!code_ok || !data_ok) {
                set_failure(out, RS_T3_BYTE_CHANGED, &first_error);
            } else if (!own_vmid_ok) {
                set_failure(out, RS_T3_VMID_MISMATCH, &first_error);
            } else {
                set_phase(out, RS_T3_PHASE_VERIFY);
            }
        }
    }

    /* RESTORE: always attempted for acquired resources, observed only. */
    if (mapped_ever) {
        if (ops->restore_leaf == NULL || ops->read_leaf == NULL ||
            ops->invalidate_tlb == NULL || ops->read_tlb_count == NULL ||
            ops->zero_pages == NULL) {
            set_failure(out, RS_T3_ABI_INVALID, &first_error);
        } else {
            int leaf_ok;
            int tlb_ok;
            int zero_ok;
            int close_ok;
            int unmap_ok;
            int restore_ok = 1;
            uint64_t dummy_leaf = 0;
            uint32_t dummy_tlb = 0;

            if (ops->restore_leaf(ops->ctx, inputs->leaf_snapshot,
                                  &observed_leaf) != 0) {
                set_failure(out, RS_T3_RESTORE_FAILED, &first_error);
            }
            if (ops->read_leaf(ops->ctx, &dummy_leaf) != 0) {
                dummy_leaf = 0;
            }
            leaf_ok = (dummy_leaf == inputs->leaf_snapshot);
            if (!leaf_ok) {
                restore_ok = 0;
                set_failure(out, RS_T3_RESTORE_FAILED, &first_error);
            }
            set_flag(out, RS_T3_FLAG_LEAF_RESTORE_OK, leaf_ok);

            if (ops->invalidate_tlb(ops->ctx, &tlb_count) != 0) {
                set_failure(out, RS_T3_TLB_FAILED, &first_error);
            }
            if (ops->read_tlb_count(ops->ctx, &dummy_tlb) != 0) {
                dummy_tlb = 0;
            }
            tlb_ok = (tlb_count == RS_T3_TLB_INVALIDATIONS &&
                      dummy_tlb == RS_T3_TLB_INVALIDATIONS);
            if (!tlb_ok) {
                restore_ok = 0;
                set_failure(out, RS_T3_TLB_FAILED, &first_error);
            }

            if (ops->zero_pages(ops->ctx, region->base,
                                RS_T3_OWN_REGION_BYTES) != 0) {
                set_failure(out, RS_T3_RESTORE_FAILED, &first_error);
            }
            zero_ok = check_zero_page(ops, region->base,
                                      RS_T3_OWN_REGION_BYTES);
            if (!zero_ok) {
                restore_ok = 0;
                set_failure(out, RS_T3_RESTORE_FAILED, &first_error);
            }
            set_flag(out, RS_T3_FLAG_ZERO_PAGES_OK, zero_ok);

            if (opened_ever && ops->close_gc != NULL && ops->is_fd_open != NULL) {
                if (ops->close_gc(ops->ctx) != 0) {
                    set_failure(out, RS_T3_IOCTL_ERROR, &first_error);
                }
                if (ops->is_fd_open(ops->ctx, &fd_open) != 0) {
                    fd_open = 1;
                }
            } else {
                fd_open = 1;
            }
            close_ok = (opened_ever && fd_open == 0);
            if (!close_ok) {
                restore_ok = 0;
                set_failure(out, RS_T3_IOCTL_ERROR, &first_error);
            }
            set_flag(out, RS_T3_FLAG_FD_CLOSED_OK, close_ok);

            if (ops->unmap_region != NULL && ops->is_region_mapped != NULL) {
                if (ops->unmap_region(ops->ctx, region->base,
                                      RS_T3_OWN_REGION_BYTES) != 0) {
                    set_failure(out, RS_T3_RESTORE_FAILED, &first_error);
                }
                if (ops->is_region_mapped(ops->ctx, &mapped) != 0) {
                    mapped = 1;
                }
            } else {
                mapped = 1;
            }
            unmap_ok = (mapped == 0);
            if (!unmap_ok) {
                restore_ok = 0;
                set_failure(out, RS_T3_RESTORE_FAILED, &first_error);
            }
            set_flag(out, RS_T3_FLAG_UNMAP_OK, unmap_ok);

            if (ops->health != NULL &&
                ops->health(ops->ctx, &health_ok, &panic) == 0) {
                /* observed below */
            } else {
                health_ok = 0;
                panic = 1;
            }
            set_flag(out, RS_T3_FLAG_HEALTH_OK, health_ok == 1);
            set_flag(out, RS_T3_FLAG_NO_PANIC, panic == 0);
            if (health_ok != 1 || panic != 0) {
                restore_ok = 0;
                set_failure(out, RS_T3_HEALTH_FAILED, &first_error);
            }
            if (restore_ok && first_error == RS_T3_PASS) {
                set_phase(out, RS_T3_PHASE_RESTORE);
            }
        }
    } else if (opened_ever && ops->close_gc != NULL) {
        int fd_closed = 0;
        (void)ops->close_gc(ops->ctx);
        if (ops->is_fd_open != NULL &&
            ops->is_fd_open(ops->ctx, &fd_open) == 0 && fd_open == 0) {
            fd_closed = 1;
        }
        set_flag(out, RS_T3_FLAG_FD_CLOSED_OK, fd_closed);
        if (!fd_closed) {
            set_failure(out, RS_T3_RESTORE_FAILED, &first_error);
        }
        if (ops->health != NULL &&
            ops->health(ops->ctx, &health_ok, &panic) == 0) {
            set_flag(out, RS_T3_FLAG_HEALTH_OK, health_ok == 1);
            set_flag(out, RS_T3_FLAG_NO_PANIC, panic == 0);
            if (health_ok != 1 || panic != 0) {
                set_failure(out, RS_T3_HEALTH_FAILED, &first_error);
            }
        }
    }

    return finalize(out, ops,
                    first_error == RS_T3_PASS ? RS_T3_PASS : first_error,
                    &first_error);
}
