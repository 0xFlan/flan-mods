/* SPDX-License-Identifier: MIT
 * Host tests for xom/lab/t2_plan.c. No SDK, no console, no syscalls.
 */
#include "t2_plan.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_checks;
static int g_failed;

#define CHECK(cond)                                                            \
    do {                                                                       \
        g_checks++;                                                            \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            g_failed++;                                                        \
        }                                                                      \
    } while (0)

static void test_names_and_parse(void)
{
    const char *expected[T2_STAGE_COUNT] = {
        "copyin", "mmap", "dmap", "mprotect", "stub", "flow",
    };
    static char arg_copyin[] = "copyin";
    static char arg_mmap[] = "mmap";
    static char arg_dmap[] = "dmap";
    static char arg_mprotect[] = "mprotect";
    static char arg_stub[] = "stub";
    static char arg_flow[] = "flow";
    static char *argv_ok[] = {"rs_t2_lab.elf", arg_copyin};
    static char *argv_mmap[] = {"rs_t2_lab.elf", arg_mmap};
    static char *argv_dmap[] = {"rs_t2_lab.elf", arg_dmap};
    static char *argv_mprotect[] = {"rs_t2_lab.elf", arg_mprotect};
    static char *argv_stub[] = {"rs_t2_lab.elf", arg_stub};
    static char *argv_flow[] = {"rs_t2_lab.elf", arg_flow};
    static char *argv_none[] = {"rs_t2_lab.elf"};
    static char *argv_unknown[] = {"rs_t2_lab.elf", "all"};
    static char *argv_upper[] = {"rs_t2_lab.elf", "COPYIN"};
    static char *argv_space[] = {"rs_t2_lab.elf", "copyin "};
    static char *argv_extra[] = {"rs_t2_lab.elf", "copyin", "again"};
    static char *argv_empty[] = {"rs_t2_lab.elf", ""};
    static char *argv_null[] = {"rs_t2_lab.elf", NULL};
    t2_stage stage = T2_STAGE_COUNT;

    CHECK(T2_STAGE_COUNT == 6);
    for (unsigned i = 0; i < (unsigned)T2_STAGE_COUNT; i++) {
        CHECK(t2_stage_name((t2_stage)i) != NULL);
        CHECK(strcmp(t2_stage_name((t2_stage)i), expected[i]) == 0);
    }
    CHECK(t2_stage_name(T2_STAGE_COUNT) == NULL);
    CHECK(t2_stage_name((t2_stage)99) == NULL);

    CHECK(t2_parse_stage(2, argv_ok, &stage) == 0 && stage == T2_STAGE_COPYIN);
    CHECK(t2_parse_stage(2, argv_mmap, &stage) == 0 && stage == T2_STAGE_MMAP);
    CHECK(t2_parse_stage(2, argv_dmap, &stage) == 0 && stage == T2_STAGE_DMAP);
    CHECK(t2_parse_stage(2, argv_mprotect, &stage) == 0 && stage == T2_STAGE_MPROTECT);
    CHECK(t2_parse_stage(2, argv_stub, &stage) == 0 && stage == T2_STAGE_STUB);
    CHECK(t2_parse_stage(2, argv_flow, &stage) == 0 && stage == T2_STAGE_FLOW);

    stage = T2_STAGE_COUNT;
    CHECK(t2_parse_stage(1, argv_none, &stage) == -1 && stage == T2_STAGE_COUNT);
    CHECK(t2_parse_stage(2, argv_unknown, &stage) == -1 && stage == T2_STAGE_COUNT);
    CHECK(t2_parse_stage(2, argv_upper, &stage) == -1);
    CHECK(t2_parse_stage(2, argv_space, &stage) == -1);
    CHECK(t2_parse_stage(3, argv_extra, &stage) == -1);
    CHECK(t2_parse_stage(2, argv_empty, &stage) == -1);
    CHECK(t2_parse_stage(2, argv_null, &stage) == -1);
    CHECK(t2_parse_stage(2, argv_ok, NULL) == -1);
    CHECK(t2_parse_stage(2, NULL, &stage) == -1);
    CHECK(t2_parse_stage(0, NULL, NULL) == -1);
}

static void test_step_orders(void)
{
    size_t count = 0;
    const t2_step *steps = NULL;
    const t2_step *mmap_steps = NULL;
    const t2_step *mprotect_steps = NULL;
    const t2_step *stub_steps = NULL;
    const t2_step *flow_steps = NULL;

    CHECK(t2_stage_steps(T2_STAGE_COUNT, &count) == NULL && count == 0);
    CHECK(t2_stage_steps((t2_stage)77, NULL) == NULL);

    steps = t2_stage_steps(T2_STAGE_COPYIN, &count);
    CHECK(steps != NULL && count == 8);
    CHECK(steps[0] == T2_STEP_MMAP_RW && steps[1] == T2_STEP_VMA_RW);
    CHECK(steps[2] == T2_STEP_PADDR && steps[3] == T2_STEP_DMAP_FILL);
    CHECK(steps[4] == T2_STEP_DMAP_READBACK && steps[5] == T2_STEP_VMA_RW_AGAIN);
    CHECK(steps[6] == T2_STEP_ZERO_PAGE && steps[7] == T2_STEP_DONE);

    mmap_steps = t2_stage_steps(T2_STAGE_MMAP, &count);
    CHECK(mmap_steps != NULL && count == 5);
    CHECK(mmap_steps[0] == T2_STEP_MMAP_RW && mmap_steps[2] == T2_STEP_MMAP_USER_CHECK);
    CHECK(mmap_steps[4] == T2_STEP_DONE);

    steps = t2_stage_steps(T2_STAGE_DMAP, &count);
    CHECK(steps != NULL && count == 8);
    CHECK(steps[3] == T2_STEP_DMAP_FILL && steps[4] == T2_STEP_DMAP_READBACK);

    mprotect_steps = t2_stage_steps(T2_STAGE_MPROTECT, &count);
    CHECK(mprotect_steps != NULL && count == 8);
    CHECK(mprotect_steps[2] == T2_STEP_MPROTECT_RWX);
    CHECK(mprotect_steps[3] == T2_STEP_VMA_RWX);
    CHECK(mprotect_steps[4] == T2_STEP_MPROTECT_RW);
    CHECK(mprotect_steps[5] == T2_STEP_VMA_RW_AGAIN);
    CHECK(mprotect_steps[7] == T2_STEP_DONE);

    stub_steps = t2_stage_steps(T2_STAGE_STUB, &count);
    CHECK(stub_steps != NULL && count == 11);
    CHECK(stub_steps[2] == T2_STEP_STUB_WRITE);
    CHECK(stub_steps[3] == T2_STEP_MPROTECT_RWX);
    CHECK(stub_steps[4] == T2_STEP_VMA_RWX);
    CHECK(stub_steps[5] == T2_STEP_RUN_STUB);
    CHECK(stub_steps[6] == T2_STEP_STUB_RETURN);
    CHECK(stub_steps[7] == T2_STEP_ZERO_PAGE);
    CHECK(stub_steps[8] == T2_STEP_MPROTECT_RW);
    CHECK(stub_steps[9] == T2_STEP_VMA_RW_AGAIN);
    CHECK(stub_steps[10] == T2_STEP_DONE);

    flow_steps = t2_stage_steps(T2_STAGE_FLOW, &count);
    CHECK(flow_steps != NULL && count == 16);
    CHECK(flow_steps[0] == T2_STEP_FLOW_THREAD_MMAP_FILL_RO);
    CHECK(flow_steps[1] == T2_STEP_FLOW_JOIN);
    CHECK(flow_steps[2] == T2_STEP_FLOW_THREAD_RESULT);
    CHECK(flow_steps[3] == T2_STEP_FLOW_PATTERN_CHECK);
    CHECK(flow_steps[4] == T2_STEP_FLOW_VMA_RO_CHECK);
    CHECK(flow_steps[5] == T2_STEP_PADDR);
    CHECK(flow_steps[6] == T2_STEP_FLOW_DMAP_WRITE);
    CHECK(flow_steps[7] == T2_STEP_FLOW_DMAP_READBACK);
    CHECK(flow_steps[8] == T2_STEP_MPROTECT_RX);
    CHECK(flow_steps[9] == T2_STEP_VMA_RX);
    CHECK(flow_steps[10] == T2_STEP_RUN_STUB);
    CHECK(flow_steps[11] == T2_STEP_STUB_RETURN);
    CHECK(flow_steps[12] == T2_STEP_MPROTECT_RW);
    CHECK(flow_steps[13] == T2_STEP_VMA_RW_AGAIN);
    CHECK(flow_steps[14] == T2_STEP_ZERO_OR_RESTORE);
    CHECK(flow_steps[15] == T2_STEP_DONE);

    /* Prefix acceptance. */
    CHECK(t2_step_order_valid(T2_STAGE_FLOW, flow_steps, 0) == 1);
    CHECK(t2_step_order_valid(T2_STAGE_FLOW, flow_steps, 5) == 1);
    CHECK(t2_step_order_valid(T2_STAGE_FLOW, flow_steps, count) == 1);
    CHECK(t2_step_order_valid(T2_STAGE_FLOW, NULL, 0) == 1);
    CHECK(t2_step_order_valid(T2_STAGE_FLOW, NULL, 1) == 0);
    CHECK(t2_step_order_valid(T2_STAGE_FLOW, flow_steps, count + 1) == 0);
    CHECK(t2_step_order_valid(T2_STAGE_COUNT, flow_steps, 1) == 0);

    /* Runtime pass trace must be complete, not just a prefix. */
    CHECK(t2_step_sequence_complete(T2_STAGE_FLOW, flow_steps, count) == 1);
    CHECK(t2_step_sequence_complete(T2_STAGE_STUB, stub_steps, 11) == 1);
    CHECK(t2_step_sequence_complete(T2_STAGE_FLOW, flow_steps, 5) == 0);
    CHECK(t2_step_sequence_complete(T2_STAGE_FLOW, flow_steps, count - 1) == 0);
    CHECK(t2_step_sequence_complete(T2_STAGE_FLOW, NULL, 0) == 0);
    CHECK(t2_step_sequence_complete(T2_STAGE_COUNT, flow_steps, count) == 0);

    /* Skipping, swapping, duplication and late steps must fail. */
    {
        t2_step bad_skip[3] = {
            T2_STEP_FLOW_THREAD_MMAP_FILL_RO,
            T2_STEP_FLOW_THREAD_RESULT,
            T2_STEP_DONE,
        };
        t2_step bad_swap[2] = {
            T2_STEP_FLOW_JOIN,
            T2_STEP_FLOW_THREAD_MMAP_FILL_RO,
        };
        t2_step bad_dup[3] = {
            T2_STEP_MMAP_RW,
            T2_STEP_MMAP_RW,
            T2_STEP_VMA_RW,
        };
        t2_step bad_early_done[2] = {T2_STEP_DONE, T2_STEP_DONE};
        CHECK(t2_step_order_valid(T2_STAGE_FLOW, bad_skip, 3) == 0);
        CHECK(t2_step_order_valid(T2_STAGE_FLOW, bad_swap, 2) == 0);
        CHECK(t2_step_order_valid(T2_STAGE_MPROTECT, bad_dup, 3) == 0);
        CHECK(t2_step_order_valid(T2_STAGE_MPROTECT, bad_early_done, 2) == 0);
    }

    /* stub: RX before running, RW restore only after the stub returned. */
    {
        size_t i_mprotect_rwx = 0, i_vma_rwx = 0, i_run = 0, i_ret = 0;
        size_t i_zero = 0, i_mprotect_rw = 0, i_vma_rw = 0;
        for (size_t i = 0; i < 11; i++) {
            switch (stub_steps[i]) {
            case T2_STEP_MPROTECT_RWX: i_mprotect_rwx = i; break;
            case T2_STEP_VMA_RWX: i_vma_rwx = i; break;
            case T2_STEP_RUN_STUB: i_run = i; break;
            case T2_STEP_STUB_RETURN: i_ret = i; break;
            case T2_STEP_ZERO_PAGE: i_zero = i; break;
            case T2_STEP_MPROTECT_RW: i_mprotect_rw = i; break;
            case T2_STEP_VMA_RW_AGAIN: i_vma_rw = i; break;
            default: break;
            }
        }
        CHECK(i_mprotect_rwx < i_vma_rwx && i_vma_rwx < i_run);
        CHECK(i_run < i_ret && i_ret < i_zero);
        CHECK(i_zero < i_mprotect_rw && i_mprotect_rw < i_vma_rw);
    }
    (void)mmap_steps;
}

static void test_align_math(void)
{
    uint64_t out = 0;

    CHECK(t2_round_up(0, 16) == 0);
    CHECK(t2_round_up(1, 16) == 16);
    CHECK(t2_round_up(16, 16) == 16);
    CHECK(t2_round_up(17, 16) == 32);
    CHECK(t2_round_up(4096, 0x4000) == 0x4000);
    CHECK(t2_round_up(0x4001, 0x4000) == 0x8000);
    CHECK(t2_round_up(1, 0) == 0);
    CHECK(t2_round_up(1, 3) == 0);
    CHECK(t2_round_up(SIZE_MAX, 16) == 0);
    CHECK(t2_round_up(SIZE_MAX - 14, 16) == 0);
    CHECK(t2_round_up(SIZE_MAX - 15, 16) == (SIZE_MAX - 15));

    CHECK(t2_align_up_u64(0, 16, &out) == 0 && out == 0);
    CHECK(t2_align_up_u64(1, 16, &out) == 0 && out == 16);
    CHECK(t2_align_up_u64(0x4000, 0x4000, &out) == 0 && out == 0x4000);
    CHECK(t2_align_up_u64(UINT64_MAX, 16, &out) == -1);
    CHECK(t2_align_up_u64(UINT64_MAX - 15, 16, &out) == 0 && out == UINT64_MAX - 15);
    CHECK(t2_align_up_u64(1, 0, &out) == -1);
    CHECK(t2_align_up_u64(1, 12, &out) == -1);
    CHECK(t2_align_up_u64(1, 16, NULL) == -1);

    CHECK(t2_is_aligned_u64(0, 0x4000) == 1);
    CHECK(t2_is_aligned_u64(0x4000, 0x4000) == 1);
    CHECK(t2_is_aligned_u64(0x1000, 0x4000) == 0);
    CHECK(t2_is_aligned_u64(0x3000, 0x1000) == 1);
    CHECK(t2_is_aligned_u64(8, 0) == 0);
    CHECK(t2_is_aligned_u64(8, 3) == 0);
}

static void test_region_rules(void)
{
    CHECK(t2_self_pid_ok(1) == 1);
    CHECK(t2_self_pid_ok(12345) == 1);
    CHECK(t2_self_pid_ok(0) == 0);
    CHECK(t2_self_pid_ok(-1) == 0);

    CHECK(T2_PAGE_SIZE == 0x4000);
    CHECK(T2_REGION_SIZE == 0x4000);
    CHECK(T2_SMALL_PAGE_SIZE == 0x1000);
    CHECK(T2_FLOW_REGION_SIZE == 0x8000);
    CHECK(T2_FLOW_CODE_PREFIX == 0x4000);
    CHECK(T2_FLOW_REGION_SIZE == 2 * T2_PAGE_SIZE);
    CHECK(T2_FLOW_CODE_PREFIX == T2_PAGE_SIZE);

    CHECK(t2_region_size_ok(T2_REGION_SIZE) == 1);
    CHECK(t2_region_size_ok(T2_FLOW_REGION_SIZE) == 1);
    CHECK(t2_region_size_ok(0) == 0);
    CHECK(t2_region_size_ok(0x1000) == 0);
    CHECK(t2_region_size_ok(0x2000) == 0);
    CHECK(t2_region_size_ok(0x10000) == 0);
    CHECK(t2_region_size_ok(SIZE_MAX) == 0);

    CHECK(t2_region_addr_ok(0x100000000ULL, T2_REGION_SIZE) == 1);
    CHECK(t2_region_addr_ok(0x100000000ULL, T2_FLOW_REGION_SIZE) == 1);
    CHECK(t2_region_addr_ok(0x00007fffffff8000ULL, T2_FLOW_REGION_SIZE) == 1);
    CHECK(t2_region_addr_ok(0x00007fffffffc000ULL, T2_FLOW_REGION_SIZE) == 0);
    CHECK(t2_region_addr_ok(0x100002000ULL, T2_FLOW_REGION_SIZE) == 0);
    CHECK(t2_region_addr_ok(T2_MIN_USER_ADDR, T2_REGION_SIZE) == 1);
    CHECK(t2_region_addr_ok(T2_MIN_USER_ADDR, T2_FLOW_REGION_SIZE) == 1);
    CHECK(t2_region_addr_ok(0x00007fffffffc000ULL, T2_REGION_SIZE) == 1);
    CHECK(t2_region_addr_ok(0x0000800000000000ULL, T2_REGION_SIZE) == 0);
    CHECK(t2_region_addr_ok(0x100000000ULL, 0x1000) == 0);
    CHECK(t2_region_addr_ok(0x100000000ULL, 0) == 0);
    CHECK(t2_region_addr_ok(0x100001000ULL, T2_REGION_SIZE) == 0);
    CHECK(t2_region_addr_ok(0, T2_REGION_SIZE) == 0);
    CHECK(t2_region_addr_ok(0x8000, T2_REGION_SIZE) == 0);
    CHECK(t2_region_addr_ok(UINT64_MAX & ~0x3fffULL, T2_REGION_SIZE) == 0);
    CHECK(t2_region_addr_ok(0xffffffffffff8000ULL, T2_REGION_SIZE) == 0);

    CHECK(t2_region_range_ok(0x1000000, 0x4000, 0x1000000, 0x4000) == 1);
    CHECK(t2_region_range_ok(0x1000000, 0x4000, 0x1000000, 0x1000) == 1);
    CHECK(t2_region_range_ok(0x1000000, 0x4000, 0x1003000, 0x1000) == 1);
    CHECK(t2_region_range_ok(0x1000000, 0x4000, 0x1004000, 0x1000) == 0);
    CHECK(t2_region_range_ok(0x1000000, 0x4000, 0x0fffff0, 0x20) == 0);
    CHECK(t2_region_range_ok(0x1000000, 0x4000, 0x1000000, 0) == 0);
    CHECK(t2_region_range_ok(0x1000000, 0x4000, 0x1000000, 0x4001) == 0);
    CHECK(t2_region_range_ok(0, 0x4000, 0x1000, 0x1000) == 0);
    CHECK(t2_region_range_ok(0x1000000, 0, 0x1000000, 0x1000) == 0);
    CHECK(t2_region_range_ok(0xffffffffffffc000ULL, 0x4000, 0xffffffffffffd000ULL, 0x1000) == 0);
    CHECK(t2_region_range_ok(0x1000000, T2_FLOW_REGION_SIZE, 0x1000000,
                             T2_FLOW_CODE_PREFIX) == 1);
    CHECK(t2_region_range_ok(0x1000000, T2_FLOW_REGION_SIZE, 0x1004000,
                             T2_FLOW_REGION_SIZE - T2_FLOW_CODE_PREFIX) == 1);
    CHECK(t2_region_range_ok(0x1000000, T2_FLOW_REGION_SIZE, 0x1004000,
                             T2_FLOW_REGION_SIZE) == 0);
    CHECK(t2_region_range_ok(0x1000000, T2_FLOW_REGION_SIZE, 0x1008000,
                             0x1000) == 0);

    CHECK(t2_flow_split_ok(T2_FLOW_REGION_SIZE, T2_FLOW_CODE_PREFIX) == 1);
    CHECK(t2_flow_split_ok(0x8000, 0x4000) == 1);
    CHECK(t2_flow_split_ok(T2_REGION_SIZE, T2_FLOW_CODE_PREFIX) == 0);
    CHECK(t2_flow_split_ok(0x8000, 0x1000) == 0);
    CHECK(t2_flow_split_ok(0x8000, 0x2000) == 0);
    CHECK(t2_flow_split_ok(0x8000, 0) == 0);
    CHECK(t2_flow_split_ok(0x8000, 0x4001) == 0);
    CHECK(t2_flow_split_ok(0x8000, 0x8000) == 0);
    CHECK(t2_flow_split_ok(0x10000, 0x4000) == 0);
    CHECK(t2_flow_split_ok(0x8000, 0x800) == 0);
}

static void test_patterns_and_stub(void)
{
    uint64_t words[8];
    uint64_t own[8];
    uint8_t stub[T2_STUB_LEN];
    uint8_t padded[16];
    const uint8_t expect[T2_STUB_LEN] = {0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3, 0x90, 0x90};

    memset(words, 0, sizeof(words));
    CHECK(t2_fill_word(words, sizeof(words), T2_TEST_WORD) == 0);
    CHECK(t2_check_word(words, sizeof(words), T2_TEST_WORD) == 0);
    CHECK(t2_check_word(words, sizeof(words), 0) == -1);
    CHECK(t2_fill_word(words, 7, T2_TEST_WORD) == -1);
    CHECK(t2_fill_word(words, 0, T2_TEST_WORD) == -1);
    CHECK(t2_fill_word(NULL, sizeof(words), T2_TEST_WORD) == -1);
    CHECK(t2_check_word(NULL, sizeof(words), T2_TEST_WORD) == -1);
    CHECK(t2_check_word(words, 12, T2_TEST_WORD) == -1);
    words[3] ^= 1u;
    CHECK(t2_check_word(words, sizeof(words), T2_TEST_WORD) == -1);

    memset(own, 0, sizeof(own));
    CHECK(t2_fill_own_address(own, sizeof(own), 0x7f0000000000ULL) == 0);
    CHECK(t2_check_own_address(own, sizeof(own), 0x7f0000000000ULL) == 0);
    CHECK(t2_check_own_address(own, sizeof(own), 0x7f0000004000ULL) == -1);
    CHECK(t2_fill_own_address(own, 12, 0x7f0000000000ULL) == -1);
    CHECK(t2_fill_own_address(own, sizeof(own), 0) == -1);
    CHECK(t2_check_own_address(NULL, sizeof(own), 0x7f0000000000ULL) == -1);

    memset(stub, 0, sizeof(stub));
    CHECK(t2_build_stub(stub) == T2_STUB_LEN);
    CHECK(memcmp(stub, expect, sizeof(expect)) == 0);
    CHECK(t2_build_stub(NULL) == T2_STUB_LEN);
    CHECK(t2_check_stub(stub, T2_STUB_LEN) == 1);
    CHECK(t2_check_stub(stub, T2_STUB_LEN - 1) == 0);
    CHECK(t2_check_stub(NULL, T2_STUB_LEN) == 0);
    stub[1] ^= 1u;
    CHECK(t2_check_stub(stub, T2_STUB_LEN) == 0);

    memset(padded, T2_NOP, sizeof(padded));
    memcpy(padded, expect, sizeof(expect));
    CHECK(t2_check_stub(padded, sizeof(padded)) == 1);
}

static void test_vma_and_dmap(void)
{
    uint64_t out = 0;

    CHECK(t2_vma_prot_matches(3, 3) == 1);
    CHECK(t2_vma_prot_matches(5, 5) == 1);
    CHECK(t2_vma_prot_matches(7, 7) == 1);
    CHECK(t2_vma_prot_matches(3, 7) == 0);
    CHECK(t2_vma_prot_matches(-1, 3) == 0);
    CHECK(t2_vma_prot_matches(3, -1) == 0);

    CHECK(t2_paddr_offset_ok(0x100000000ULL, 0x200000000ULL) == 1);
    CHECK(t2_paddr_offset_ok(0x100000800ULL, 0x200000800ULL) == 1);
    CHECK(t2_paddr_offset_ok(0x100000800ULL, 0x200000900ULL) == 0);
    CHECK(t2_paddr_offset_ok(0x100000000ULL, 0) == 0);

    CHECK(t2_dmap_chunk_ok(0x100000000ULL, 0x1000, 0x200000000ULL, 0x1000) == 1);
    CHECK(t2_dmap_chunk_ok(0x100000000ULL, 0x1000, 0x200000000ULL, 0x2000) == 1);
    CHECK(t2_dmap_chunk_ok(0x100000000ULL, 0x1000, 0x200000000ULL, 0xfff) == 0);
    CHECK(t2_dmap_chunk_ok(0x100000000ULL, 0, 0x200000000ULL, 0x1000) == 0);
    CHECK(t2_dmap_chunk_ok(0x100000000ULL, 0x1001, 0x200000000ULL, 0x2000) == 0);
    CHECK(t2_dmap_chunk_ok(0x100000000ULL, 0x1000, 0, 0x1000) == 0);
    CHECK(t2_dmap_chunk_ok(0x100000800ULL, 0x1000, 0x200000000ULL, 0x1000) == 0);
    CHECK(t2_dmap_chunk_ok(0x100000800ULL, 0x1000, 0x200000800ULL, 0x1000) == 0);
    CHECK(t2_dmap_chunk_ok(0x100000800ULL, 0x800, 0x200000800ULL, 0x800) == 1);
    CHECK(t2_dmap_chunk_ok(0x100000f00ULL, 0x100ULL, 0x200000f00ULL, 0x100) == 1);
    CHECK(t2_dmap_chunk_ok(0, 0x1000, 0x200000000ULL, 0x1000) == 0);
    CHECK(t2_dmap_chunk_ok(UINT64_MAX - 0x7ffULL, 0x800, 0x200000800ULL, 0x800) == 0);
    CHECK(t2_dmap_chunk_ok(0x100000000ULL, 0x1000, UINT64_MAX - 0x7ffULL, 0x1000) == 0);
    CHECK(t2_dmap_chunk_ok(0x100000800ULL, 0x800, UINT64_MAX - 0x7ffULL, 0x800) == 0);

    CHECK(t2_dmap_base_ok(0xffff888000000000ULL) == 1);
    CHECK(t2_dmap_base_ok(T2_KERNEL_ADDR_MIN) == 1);
    CHECK(t2_dmap_base_ok(0xffff7ffffffff000ULL) == 0);
    CHECK(t2_dmap_base_ok(0xffff000000000000ULL) == 0);
    CHECK(t2_dmap_base_ok(0xffff888000000800ULL) == 0);
    CHECK(t2_dmap_base_ok(0x100000000ULL) == 0);
    CHECK(t2_dmap_base_ok(0) == 0);

    CHECK(t2_dmap_addr_ok(0xffff888000000000ULL, 0x200000000ULL, 0x100000000ULL, 0x1000, &out) == 1);
    CHECK(out == 0xffff888200000000ULL);
    CHECK(t2_dmap_addr_ok(0xffff888000000000ULL, 0x200000800ULL, 0x100000800ULL, 0x800, &out) == 1);
    CHECK(out == 0xffff888200000800ULL);
    CHECK(t2_dmap_addr_ok(0xffff888000000000ULL, 0x200000800ULL, 0x100000800ULL, 0x1000, &out) == 0);
    CHECK(t2_dmap_addr_ok(0, 0x200000000ULL, 0x100000000ULL, 0x1000, &out) == 0);
    CHECK(t2_dmap_addr_ok(0xffff888000000800ULL, 0x200000000ULL, 0x100000000ULL, 0x1000, &out) == 0);
    CHECK(t2_dmap_addr_ok(0x100000000ULL, 0x200000000ULL, 0x100000000ULL, 0x1000, &out) == 0);
    CHECK(t2_dmap_addr_ok(0xffff888000000000ULL, 0x200000000ULL, 0x100000000ULL, 0x1000, NULL) == 0);
    CHECK(t2_dmap_addr_ok(0xffff888000000000ULL, 0, 0x100000000ULL, 0x1000, &out) == 0);
    CHECK(t2_dmap_addr_ok(0xffff888000000000ULL, 0x200000800ULL, 0x100000000ULL, 0x1000, &out) == 0);
    CHECK(t2_dmap_addr_ok(0xffff888000000000ULL, 0x200000000ULL, 0x100000000ULL, 0x1001, &out) == 0);
    CHECK(t2_dmap_addr_ok(0xffff888000000000ULL, 0x200000800ULL, UINT64_MAX - 0x7ffULL, 0x800, &out) == 0);
    CHECK(t2_dmap_addr_ok(0xfffffffffffff000ULL, 0x1000, 0x100000000ULL, 0x1000, &out) == 0);
    CHECK(t2_dmap_addr_ok(0xfffffffffffff000ULL, 0x800, 0x100000800ULL, 0x1000, &out) == 0);
}

int main(void)
{
    test_names_and_parse();
    test_step_orders();
    test_align_math();
    test_region_rules();
    test_patterns_and_stub();
    test_vma_and_dmap();

    if (g_failed != 0) {
        fprintf(stderr, "T2 host plan tests: %d checks, %d FAILED\n", g_checks, g_failed);
        return 1;
    }
    printf("T2 host plan tests: %d checks, 0 failed\n", g_checks);
    return 0;
}
