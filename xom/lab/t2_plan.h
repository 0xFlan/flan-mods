/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 RetailStack contributors
 *
 * Pure, host-testable logic for the expanded T2 controlled lab.
 * NO SDK headers, NO syscalls, NO console access here. Every function in
 * this header must be deterministic and safe to compile on a PC.
 */
#ifndef RS_T2_PLAN_H
#define RS_T2_PLAN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* PS5 mapping page size (PAGE_SHIFT 14 under __SCE__). */
#define T2_PAGE_SIZE        0x4000u
/* Offset granularity used by kernel_proc_getpaddr / DMAP checks (PR #8). */
#define T2_SMALL_PAGE_SIZE  0x1000u
#define T2_REGION_SIZE      T2_PAGE_SIZE
/* Flow region: one 16 KiB code page + one 16 KiB data page. */
#define T2_FLOW_REGION_SIZE 0x8000u
/* First 16 KiB page of the flow region: RO, then RX. */
#define T2_FLOW_CODE_PREFIX T2_PAGE_SIZE
/* Lowest user address accepted for a fresh own mapping. */
#define T2_MIN_USER_ADDR    0x10000ULL
/* Exclusive upper bound of canonical user space and lower bound of
 * canonical kernel/DMAP space (4-level x86-64; shifts keep raw kernel
 * addresses out of the source audit). */
#define T2_USER_ADDR_LIMIT  (1ULL << 47)
#define T2_KERNEL_ADDR_MIN  (0xffff8000ULL << 32)

/* Deterministic magic pattern for DMAP copyin/copyout tests. */
#define T2_TEST_WORD        0x525332544C414231ULL  /* ASCII "RS2TLAB1" in memory order */
/* Distinct userland probe pattern for read-only DMAP alias preflight. */
#define T2_PROBE_WORD       0x50524F4245414C31ULL  /* ASCII "PROBEAL1" */
/* Tiny x86-64 stub: mov eax, 0x2a ; ret ; nop ; nop */
#define T2_STUB_RETURN      0x2au
#define T2_STUB_LEN         8u
#define T2_NOP              0x90u

typedef enum t2_stage {
    T2_STAGE_COPYIN = 0,
    T2_STAGE_MMAP,
    T2_STAGE_DMAP,
    T2_STAGE_MPROTECT,
    T2_STAGE_STUB,
    T2_STAGE_FLOW,
    T2_STAGE_COUNT
} t2_stage;

/* Ordered pipeline steps. They are also the audit trace of a passing run. */
typedef enum t2_step {
    T2_STEP_NONE = 0,
    T2_STEP_MMAP_RW,
    T2_STEP_VMA_RW,
    T2_STEP_MMAP_USER_CHECK,
    T2_STEP_PADDR,
    T2_STEP_DMAP_FILL,
    T2_STEP_DMAP_READBACK,
    T2_STEP_STUB_WRITE,
    T2_STEP_MPROTECT_RWX,
    T2_STEP_VMA_RWX,
    T2_STEP_RUN_STUB,
    T2_STEP_STUB_RETURN,
    T2_STEP_ZERO_PAGE,
    T2_STEP_MPROTECT_RW,
    T2_STEP_VMA_RW_AGAIN,
    T2_STEP_FLOW_THREAD_MMAP_FILL_RO,
    T2_STEP_FLOW_JOIN,
    T2_STEP_FLOW_THREAD_RESULT,
    T2_STEP_FLOW_PATTERN_CHECK,
    T2_STEP_FLOW_VMA_RO_CHECK,
    T2_STEP_FLOW_DMAP_WRITE,
    T2_STEP_FLOW_DMAP_READBACK,
    T2_STEP_MPROTECT_RX,
    T2_STEP_VMA_RX,
    T2_STEP_ZERO_OR_RESTORE,
    T2_STEP_DONE,
    T2_STEP_COUNT
} t2_step;

/* Exact, case-sensitive stage name ("copyin", "mmap", ...), else NULL. */
const char *t2_stage_name(t2_stage stage);

/* Requires argc == 2 and argv[1] equal to one stage name. 0 = OK, -1 = refuse. */
int t2_parse_stage(int argc, char **argv, t2_stage *out);

/* Frozen ordered step list for a stage, or NULL if the stage is invalid. */
const t2_step *t2_stage_steps(t2_stage stage, size_t *count);

/* True only if observed[0..count) is an exact prefix of the stage's list. */
int t2_step_order_valid(t2_stage stage, const t2_step *observed, size_t count);

/* True only if observed is the complete stage list ending in T2_STEP_DONE. */
int t2_step_sequence_complete(t2_stage stage, const t2_step *observed, size_t count);

/* Small helpers with overflow checks. */
size_t t2_round_up(size_t value, size_t align);
int t2_align_up_u64(uint64_t value, uint64_t align, uint64_t *out);
int t2_is_aligned_u64(uint64_t value, size_t align);

/* Own-process checks: pid > 0; fresh region has an allowed size (16 KiB or
 * the 32 KiB flow region), is 16 KiB aligned, at or above T2_MIN_USER_ADDR
 * and wholly below T2_USER_ADDR_LIMIT. */
int t2_self_pid_ok(long pid);
int t2_region_size_ok(size_t len);
int t2_region_addr_ok(uint64_t addr, size_t len);

/* True if [addr, addr+len) is wholly inside [base, base+len). */
int t2_region_range_ok(uint64_t base, size_t base_len, uint64_t addr, size_t len);

/* Flow split: only the audited 32 KiB region with the 16 KiB code page
 * prefix is accepted (T2_FLOW_REGION_SIZE / T2_FLOW_CODE_PREFIX). */
int t2_flow_split_ok(size_t region_len, size_t code_prefix);

/* Fill/check a buffer with a repeated 64-bit word. Length must be a non-zero
 * multiple of 8. Return 0 on success / match, -1 on bad length or mismatch. */
int t2_fill_word(void *buf, size_t len, uint64_t word);
int t2_check_word(const void *buf, size_t len, uint64_t word);

/* PR #8 fill-with-address pattern: every qword equals the region address.
 * Length must be a non-zero multiple of 8. */
int t2_fill_own_address(void *buf, size_t len, uint64_t region);
int t2_check_own_address(const void *buf, size_t len, uint64_t region);

/* Build/check the 8-byte return stub. build returns T2_STUB_LEN. */
size_t t2_build_stub(uint8_t out[T2_STUB_LEN]);
int t2_check_stub(const uint8_t *buf, size_t len);

/* Protection checks use the kernel VMA byte: R=1, W=2, X=4. */
int t2_vma_prot_matches(int observed, int expected);

/* kernel_proc_getpaddr result checks: DPA offset must equal VA offset within
 * a 4 KiB small page; paddr non-zero; plen must cover this chunk. */
int t2_paddr_offset_ok(uint64_t vaddr, uint64_t paddr);
int t2_dmap_chunk_ok(uint64_t vaddr, size_t chunk_len, uint64_t paddr, uint64_t plen);
int t2_dmap_base_ok(uint64_t dmap_base);
int t2_dmap_addr_ok(uint64_t dmap_base, uint64_t paddr, uint64_t vaddr,
                    size_t chunk_len, uint64_t *out);

#ifdef __cplusplus
}
#endif

#endif /* RS_T2_PLAN_H */
