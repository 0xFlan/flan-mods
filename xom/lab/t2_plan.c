/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 RetailStack contributors
 *
 * Pure logic for the expanded T2 controlled lab. See t2_plan.h.
 */
#include "t2_plan.h"

#include <string.h>

static const char *const kStageNames[T2_STAGE_COUNT] = {
    "copyin", "mmap", "dmap", "mprotect", "stub", "flow",
};

static const t2_step kCopyinSteps[] = {
    T2_STEP_MMAP_RW,
    T2_STEP_VMA_RW,
    T2_STEP_PADDR,
    T2_STEP_DMAP_FILL,
    T2_STEP_DMAP_READBACK,
    T2_STEP_VMA_RW_AGAIN,
    T2_STEP_ZERO_PAGE,
    T2_STEP_DONE,
};

static const t2_step kMmapSteps[] = {
    T2_STEP_MMAP_RW,
    T2_STEP_VMA_RW,
    T2_STEP_MMAP_USER_CHECK,
    T2_STEP_ZERO_PAGE,
    T2_STEP_DONE,
};

static const t2_step kDmapSteps[] = {
    T2_STEP_MMAP_RW,
    T2_STEP_VMA_RW,
    T2_STEP_PADDR,
    T2_STEP_DMAP_FILL,
    T2_STEP_DMAP_READBACK,
    T2_STEP_VMA_RW_AGAIN,
    T2_STEP_ZERO_PAGE,
    T2_STEP_DONE,
};

static const t2_step kMprotectSteps[] = {
    T2_STEP_MMAP_RW,
    T2_STEP_VMA_RW,
    T2_STEP_MPROTECT_RWX,
    T2_STEP_VMA_RWX,
    T2_STEP_MPROTECT_RW,
    T2_STEP_VMA_RW_AGAIN,
    T2_STEP_ZERO_PAGE,
    T2_STEP_DONE,
};

static const t2_step kStubSteps[] = {
    T2_STEP_MMAP_RW,
    T2_STEP_VMA_RW,
    T2_STEP_STUB_WRITE,
    T2_STEP_MPROTECT_RWX,
    T2_STEP_VMA_RWX,
    T2_STEP_RUN_STUB,
    T2_STEP_STUB_RETURN,
    T2_STEP_ZERO_PAGE,
    T2_STEP_MPROTECT_RW,
    T2_STEP_VMA_RW_AGAIN,
    T2_STEP_DONE,
};

static const t2_step kFlowSteps[] = {
    T2_STEP_FLOW_THREAD_MMAP_FILL_RO,
    T2_STEP_FLOW_JOIN,
    T2_STEP_FLOW_THREAD_RESULT,
    T2_STEP_FLOW_PATTERN_CHECK,
    T2_STEP_FLOW_VMA_RO_CHECK,
    T2_STEP_PADDR,
    T2_STEP_FLOW_DMAP_WRITE,
    T2_STEP_FLOW_DMAP_READBACK,
    T2_STEP_MPROTECT_RX,
    T2_STEP_VMA_RX,
    T2_STEP_RUN_STUB,
    T2_STEP_STUB_RETURN,
    T2_STEP_MPROTECT_RW,
    T2_STEP_VMA_RW_AGAIN,
    T2_STEP_ZERO_OR_RESTORE,
    T2_STEP_DONE,
};

const char *t2_stage_name(t2_stage stage)
{
    if ((unsigned)stage >= (unsigned)T2_STAGE_COUNT) {
        return NULL;
    }
    return kStageNames[(unsigned)stage];
}

int t2_parse_stage(int argc, char **argv, t2_stage *out)
{
    if (argc != 2 || argv == NULL || argv[0] == NULL || argv[1] == NULL ||
        out == NULL) {
        return -1;
    }
    for (unsigned i = 0; i < (unsigned)T2_STAGE_COUNT; i++) {
        if (strcmp(argv[1], kStageNames[i]) == 0) {
            *out = (t2_stage)i;
            return 0;
        }
    }
    return -1;
}

const t2_step *t2_stage_steps(t2_stage stage, size_t *count)
{
    const t2_step *steps = NULL;
    size_t n = 0;

    switch (stage) {
    case T2_STAGE_COPYIN:
        steps = kCopyinSteps;
        n = sizeof(kCopyinSteps) / sizeof(kCopyinSteps[0]);
        break;
    case T2_STAGE_MMAP:
        steps = kMmapSteps;
        n = sizeof(kMmapSteps) / sizeof(kMmapSteps[0]);
        break;
    case T2_STAGE_DMAP:
        steps = kDmapSteps;
        n = sizeof(kDmapSteps) / sizeof(kDmapSteps[0]);
        break;
    case T2_STAGE_MPROTECT:
        steps = kMprotectSteps;
        n = sizeof(kMprotectSteps) / sizeof(kMprotectSteps[0]);
        break;
    case T2_STAGE_STUB:
        steps = kStubSteps;
        n = sizeof(kStubSteps) / sizeof(kStubSteps[0]);
        break;
    case T2_STAGE_FLOW:
        steps = kFlowSteps;
        n = sizeof(kFlowSteps) / sizeof(kFlowSteps[0]);
        break;
    default:
        break;
    }
    if (count != NULL) {
        *count = steps == NULL ? 0 : n;
    }
    return steps;
}

int t2_step_order_valid(t2_stage stage, const t2_step *observed, size_t count)
{
    size_t expected_count = 0;
    const t2_step *expected = t2_stage_steps(stage, &expected_count);

    if (expected == NULL) {
        return 0;
    }
    if (count > expected_count) {
        return 0;
    }
    if (count > 0 && observed == NULL) {
        return 0;
    }
    for (size_t i = 0; i < count; i++) {
        if (observed[i] != expected[i]) {
            return 0;
        }
    }
    return 1;
}

int t2_step_sequence_complete(t2_stage stage, const t2_step *observed, size_t count)
{
    size_t expected_count = 0;
    const t2_step *expected = t2_stage_steps(stage, &expected_count);

    if (expected == NULL || expected_count == 0 || count != expected_count) {
        return 0;
    }
    if (!t2_step_order_valid(stage, observed, count)) {
        return 0;
    }
    return expected[expected_count - 1] == T2_STEP_DONE;
}

static int is_power_of_two(size_t v)
{
    return v != 0 && (v & (v - 1)) == 0;
}

size_t t2_round_up(size_t value, size_t align)
{
    if (!is_power_of_two(align)) {
        return 0;
    }
    if (value > SIZE_MAX - (align - 1)) {
        return 0;
    }
    return (value + (align - 1)) & ~(align - 1);
}

int t2_align_up_u64(uint64_t value, uint64_t align, uint64_t *out)
{
    if (out == NULL || align == 0 || (align & (align - 1)) != 0) {
        return -1;
    }
    if (value > UINT64_MAX - (align - 1)) {
        return -1;
    }
    *out = (value + (align - 1)) & ~(align - 1);
    return 0;
}

int t2_is_aligned_u64(uint64_t value, size_t align)
{
    if (!is_power_of_two(align)) {
        return 0;
    }
    return (value & (uint64_t)(align - 1)) == 0;
}

int t2_self_pid_ok(long pid)
{
    return pid > 0;
}

int t2_region_size_ok(size_t len)
{
    return len == T2_REGION_SIZE || len == T2_FLOW_REGION_SIZE;
}

int t2_region_addr_ok(uint64_t addr, size_t len)
{
    if (!t2_region_size_ok(len)) {
        return 0;
    }
    if (addr < T2_MIN_USER_ADDR) {
        return 0;
    }
    if (!t2_is_aligned_u64(addr, T2_PAGE_SIZE)) {
        return 0;
    }
    if ((uint64_t)len > T2_USER_ADDR_LIMIT ||
        addr > T2_USER_ADDR_LIMIT - (uint64_t)len) {
        return 0;
    }
    return 1;
}

int t2_region_range_ok(uint64_t base, size_t base_len, uint64_t addr, size_t len)
{
    if (base == 0 || base_len == 0 || len == 0) {
        return 0;
    }
    if (base > UINT64_MAX - (uint64_t)base_len) {
        return 0;
    }
    if (addr < base || addr > UINT64_MAX - (uint64_t)len) {
        return 0;
    }
    return addr + (uint64_t)len <= base + (uint64_t)base_len;
}

int t2_flow_split_ok(size_t region_len, size_t code_prefix)
{
    return region_len == T2_FLOW_REGION_SIZE &&
           code_prefix == T2_FLOW_CODE_PREFIX;
}

int t2_fill_word(void *buf, size_t len, uint64_t word)
{
    if (buf == NULL || len == 0 || (len % sizeof(uint64_t)) != 0) {
        return -1;
    }
    memcpy(buf, &word, sizeof(word));
    for (size_t done = sizeof(word); done < len; done += sizeof(word)) {
        memcpy((uint8_t *)buf + done, &word, sizeof(word));
    }
    return 0;
}

int t2_check_word(const void *buf, size_t len, uint64_t word)
{
    if (buf == NULL || len == 0 || (len % sizeof(uint64_t)) != 0) {
        return -1;
    }
    for (size_t off = 0; off < len; off += sizeof(uint64_t)) {
        uint64_t got = 0;
        memcpy(&got, (const uint8_t *)buf + off, sizeof(got));
        if (got != word) {
            return -1;
        }
    }
    return 0;
}

int t2_fill_own_address(void *buf, size_t len, uint64_t region)
{
    if (buf == NULL || len == 0 || (len % sizeof(uint64_t)) != 0 || region == 0) {
        return -1;
    }
    for (size_t off = 0; off < len; off += sizeof(uint64_t)) {
        memcpy((uint8_t *)buf + off, &region, sizeof(region));
    }
    return 0;
}

int t2_check_own_address(const void *buf, size_t len, uint64_t region)
{
    if (buf == NULL || len == 0 || (len % sizeof(uint64_t)) != 0 || region == 0) {
        return -1;
    }
    for (size_t off = 0; off < len; off += sizeof(uint64_t)) {
        uint64_t got = 0;
        memcpy(&got, (const uint8_t *)buf + off, sizeof(got));
        if (got != region) {
            return -1;
        }
    }
    return 0;
}

size_t t2_build_stub(uint8_t out[T2_STUB_LEN])
{
    /* mov eax, 0x2a; ret; nop; nop */
    static const uint8_t kStub[T2_STUB_LEN] = {
        0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3, 0x90, 0x90,
    };
    if (out != NULL) {
        memcpy(out, kStub, sizeof(kStub));
    }
    return T2_STUB_LEN;
}

int t2_check_stub(const uint8_t *buf, size_t len)
{
    static const uint8_t kStub[T2_STUB_LEN] = {
        0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3, 0x90, 0x90,
    };
    if (buf == NULL || len < T2_STUB_LEN) {
        return 0;
    }
    return memcmp(buf, kStub, T2_STUB_LEN) == 0;
}

int t2_vma_prot_matches(int observed, int expected)
{
    if (observed < 0 || expected < 0) {
        return 0;
    }
    return observed == expected;
}

int t2_paddr_offset_ok(uint64_t vaddr, uint64_t paddr)
{
    if (paddr == 0) {
        return 0;
    }
    return (vaddr & (uint64_t)(T2_SMALL_PAGE_SIZE - 1)) ==
           (paddr & (uint64_t)(T2_SMALL_PAGE_SIZE - 1));
}

static int dmap_chunk_fits_page(uint64_t vaddr, size_t chunk_len)
{
    size_t voff = (size_t)(vaddr & (uint64_t)(T2_SMALL_PAGE_SIZE - 1));

    return chunk_len != 0 && chunk_len <= T2_SMALL_PAGE_SIZE &&
           voff + chunk_len <= T2_SMALL_PAGE_SIZE;
}

int t2_dmap_chunk_ok(uint64_t vaddr, size_t chunk_len, uint64_t paddr, uint64_t plen)
{
    if (vaddr == 0 || !dmap_chunk_fits_page(vaddr, chunk_len)) {
        return 0;
    }
    if (!t2_paddr_offset_ok(vaddr, paddr)) {
        return 0;
    }
    if (plen < (uint64_t)chunk_len) {
        return 0;
    }
    if (vaddr > UINT64_MAX - (uint64_t)chunk_len) {
        return 0;
    }
    if (paddr > UINT64_MAX - (uint64_t)chunk_len) {
        return 0;
    }
    return 1;
}

int t2_dmap_base_ok(uint64_t dmap_base)
{
    if (dmap_base < T2_KERNEL_ADDR_MIN) {
        return 0;
    }
    return (dmap_base & (uint64_t)(T2_SMALL_PAGE_SIZE - 1)) == 0;
}

int t2_dmap_addr_ok(uint64_t dmap_base, uint64_t paddr, uint64_t vaddr,
                    size_t chunk_len, uint64_t *out)
{
    if (out == NULL || !t2_dmap_base_ok(dmap_base)) {
        return 0;
    }
    if (vaddr == 0 || paddr == 0 || !dmap_chunk_fits_page(vaddr, chunk_len)) {
        return 0;
    }
    if (!t2_paddr_offset_ok(vaddr, paddr)) {
        return 0;
    }
    if (vaddr > UINT64_MAX - (uint64_t)chunk_len) {
        return 0;
    }
    if (paddr > UINT64_MAX - (uint64_t)chunk_len) {
        return 0;
    }
    if (paddr > UINT64_MAX - dmap_base) {
        return 0;
    }
    uint64_t addr = dmap_base + paddr;
    if (addr > UINT64_MAX - (uint64_t)chunk_len) {
        return 0;
    }
    *out = addr;
    return 1;
}
