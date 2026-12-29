/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 RetailStack contributors
 *
 * rs-t3-abi/1 — own GPU/DMA lab payload contract for Flan's Jailbreak v1.
 *
 * Offline/host-testable core only.  The real /dev/gc ABI, vmid rule, PM4
 * opcode and ioctl layouts remain [U] until a separate verified true-14.42
 * gc_abi record exists and an approved console T3 run passes.  No values in
 * this file are inherited from another firmware or from El Nino.
 */
#ifndef RS_T3_ABI_H
#define RS_T3_ABI_H

#include <stddef.h>
#include <stdint.h>

#define RS_T3_MAGIC 0x31523354u /* ASCII "T3R1" little-endian */
#define RS_T3_VERSION 1u
#define RS_T3_REPORT_BYTES 128u
#define RS_T3_PACKET_COUNT 1u
#define RS_T3_TLB_INVALIDATIONS 1u
#define RS_T3_PM4_DWORDS 14u
#define RS_T3_PM4_TYPE 3u
#define RS_T3_MARKER_BYTES 16u
#define RS_T3_OWN_PAGE_BYTES 0x4000u
#define RS_T3_OWN_REGION_BYTES 0x8000u
#define RS_T3_GUARD_PAGE_BYTES 0x1000u
#define RS_T3_DATA_PAGE_OFFSET 0x4000u
#define RS_T3_USERLAND_LIMIT 0x0000800000000000ull
#define RS_T3_MAX_GC_ABI_ID 16u
#define RS_T3_WAIT_TIMEOUT_MS 1000u

/* Report status codes (rs-t3-report.schema.json x-status-codes). */
enum rs_t3_status {
    RS_T3_PASS = 0,
    RS_T3_IOCTL_ERROR = 1,
    RS_T3_MAP_ERROR = 2,
    RS_T3_GUARD_CHANGED = 3,
    RS_T3_MARKER_MISMATCH = 4,
    RS_T3_VMID_MISMATCH = 5,
    RS_T3_TIMEOUT = 6,
    RS_T3_RESTORE_FAILED = 7,
    RS_T3_TLB_FAILED = 8,
    RS_T3_HEALTH_FAILED = 9,
    RS_T3_ABI_INVALID = 10,
    RS_T3_BYTE_CHANGED = 11,
    RS_T3_EXIT_NONZERO = 12,
    RS_T3_INTERNAL_ERROR = 13
};

/* Phase bits 0..7: OPEN, MAP, PRE, SUBMIT, WAIT, VERIFY, RESTORE, REPORT. */
enum rs_t3_phase {
    RS_T3_PHASE_OPEN = 0,
    RS_T3_PHASE_MAP = 1,
    RS_T3_PHASE_PRE = 2,
    RS_T3_PHASE_SUBMIT = 3,
    RS_T3_PHASE_WAIT = 4,
    RS_T3_PHASE_VERIFY = 5,
    RS_T3_PHASE_RESTORE = 6,
    RS_T3_PHASE_REPORT = 7
};

#define RS_T3_PHASE_BIT(n) (1u << (n))
#define RS_T3_PASS_PHASE_MASK 0x00ffu
#define RS_T3_PASS_FLAGS 0x0fffu

/* Flag bits 0..11 (rs-t3-report.schema.json x-flag-bits). */
enum rs_t3_flag_bit {
    RS_T3_FLAG_MARKER_A_OK = 0,
    RS_T3_FLAG_MARKER_B_OK = 1,
    RS_T3_FLAG_GUARD_BEFORE_OK = 2,
    RS_T3_FLAG_GUARD_AFTER_OK = 3,
    RS_T3_FLAG_OUTSIDE_UNCHANGED = 4,
    RS_T3_FLAG_LEAF_RESTORE_OK = 5,
    RS_T3_FLAG_ZERO_PAGES_OK = 6,
    RS_T3_FLAG_FD_CLOSED_OK = 7,
    RS_T3_FLAG_UNMAP_OK = 8,
    RS_T3_FLAG_HEALTH_OK = 9,
    RS_T3_FLAG_NO_PANIC = 10,
    RS_T3_FLAG_OWN_VMID_ONLY = 11
};

/* Syscall numbers from the PS5 14.42 sysent dump facts.  Numbers marked
 * numeric-only have no confirmed local name; keep the comment as a number
 * until G1 verifies names on the true 14.42 ELF. */
#define RS_T3_SYS_EXIT_NUMERIC_ONLY 1u       /* 1/1 */
#define RS_T3_SYS_WRITE_NUMERIC_ONLY 4u      /* 4/3 */
#define RS_T3_SYS_OPEN 5u                    /* 5/3, confirmed open */
#define RS_T3_SYS_CLOSE_NUMERIC_ONLY 6u      /* 6/1 */
#define RS_T3_SYS_IOCTL 54u                  /* 54/3, confirmed ioctl */
#define RS_T3_SYS_MUNMAP_NUMERIC_ONLY 73u    /* 73/2 */
#define RS_T3_SYS_MMAP 477u                  /* 477/6, confirmed mmap */

typedef struct rs_t3_gc_abi {
    char id[RS_T3_MAX_GC_ABI_ID + 1u];
    uint32_t vmid;
    uint32_t pm4_opcode;
    uint32_t pm4_max_dwords;
    uint8_t verified;
    uint8_t verified_14_42;
    uint8_t fixture_only;
    char provenance[96];
} rs_t3_gc_abi;

typedef struct rs_t3_region {
    uint64_t base;
} rs_t3_region;

typedef struct rs_t3_inputs {
    uint8_t marker_a[RS_T3_MARKER_BYTES];
    uint8_t marker_b[RS_T3_MARKER_BYTES];
    uint8_t guard[RS_T3_MARKER_BYTES];
    uint32_t marker_a_offset;
    uint32_t marker_b_offset;
    uint64_t leaf_snapshot;
} rs_t3_inputs;

typedef struct rs_t3_report {
    uint32_t magic;
    uint16_t version;
    uint16_t report_bytes;
    uint16_t status_code;
    uint16_t phase_mask;
    uint32_t packet_count;
    uint32_t vmid;
    uint32_t tlb_invalidations;
    uint32_t exit_code;
    uint32_t flags;
    char gc_abi_id[RS_T3_MAX_GC_ABI_ID + 1u];
    uint8_t marker_a[RS_T3_MARKER_BYTES];
    uint8_t marker_b[RS_T3_MARKER_BYTES];
    uint8_t guard[RS_T3_MARKER_BYTES];
    uint8_t marker_b_readback[RS_T3_MARKER_BYTES];
} rs_t3_report;

/* Injected operation table.  Host tests and dry-run use the mock in
 * rs_t3_mock.c.  A hardware implementation is compiled only behind
 * RS_T3_HAVE_GC_ABI from a separately verified gc_abi record. */
typedef struct rs_t3_ops {
    void *ctx;
    int (*open_gc)(void *ctx);
    int (*get_vmid)(void *ctx, uint32_t *out);
    int (*map_region)(void *ctx, uint64_t base, size_t len);
    int (*init_own_region)(void *ctx, uint64_t base, const rs_t3_inputs *in);
    int (*read_memory)(void *ctx, uint64_t addr, uint8_t *out, size_t len);
    int (*write_memory)(void *ctx, uint64_t addr, const uint8_t *in, size_t len);
    int (*submit_packet)(void *ctx, const uint32_t *dwords, size_t count);
    int (*wait_fence)(void *ctx, uint32_t timeout_ms);
    int (*get_dma_vmid)(void *ctx, uint32_t *out);
    int (*read_leaf)(void *ctx, uint64_t *out);
    int (*restore_leaf)(void *ctx, uint64_t snapshot, uint64_t *observed);
    int (*invalidate_tlb)(void *ctx, uint32_t *observed_count);
    int (*read_tlb_count)(void *ctx, uint32_t *out);
    int (*zero_pages)(void *ctx, uint64_t base, size_t len);
    int (*close_gc)(void *ctx);
    int (*is_fd_open)(void *ctx, int *open);
    int (*unmap_region)(void *ctx, uint64_t base, size_t len);
    int (*is_region_mapped)(void *ctx, int *mapped);
    int (*health)(void *ctx, int *health_ok, int *panic);
    int (*emit_report)(void *ctx, const uint8_t bytes[RS_T3_REPORT_BYTES]);
} rs_t3_ops;

typedef struct rs_t3_execution {
    rs_t3_report report;
    uint8_t report_bytes[RS_T3_REPORT_BYTES];
    int ok;
    int status_code;
    int emit_ok;
    int emit_called;
    uint32_t phase_mask;
    uint32_t flags;
} rs_t3_execution;

/* Report codec and validation. */
int rs_t3_encode_report(uint8_t out[RS_T3_REPORT_BYTES], const rs_t3_report *report);
int rs_t3_decode_report(const uint8_t in[RS_T3_REPORT_BYTES], rs_t3_report *out);
int rs_t3_validate_report(const rs_t3_report *report, const rs_t3_gc_abi *abi,
                          const rs_t3_inputs *inputs);

/* Fail-closed validation.  host_model must be non-zero only for mock/dry-run
 * fixtures; a fixtureOnly gc_abi is always rejected for hardware mode. */
int rs_t3_validate_gc_abi(const rs_t3_gc_abi *abi, int host_model);
int rs_t3_validate_inputs(const rs_t3_gc_abi *abi, const rs_t3_region *region,
                          const rs_t3_inputs *inputs, int host_model);

/* PM4 fixtureOnly packet codec (14 dwords). */
int rs_t3_pm4_encode(uint32_t out[RS_T3_PM4_DWORDS], const rs_t3_gc_abi *abi,
                     const rs_t3_region *region, const rs_t3_inputs *inputs);
int rs_t3_pm4_decode(const uint32_t *dwords, size_t count, uint32_t *opcode,
                     uint64_t *src, uint64_t *dst, uint32_t *length_bytes,
                     uint8_t marker_a_out[RS_T3_MARKER_BYTES],
                     uint8_t marker_b_out[RS_T3_MARKER_BYTES]);

/* Fixed-phase execution.  emit_report is optional for dry-run; hardware mode
 * supplies it to append the 128-byte record only in an approved real run. */
int rs_t3_execute(const rs_t3_ops *ops, const rs_t3_gc_abi *abi,
                  const rs_t3_region *region, const rs_t3_inputs *inputs,
                  int host_model, rs_t3_execution *out);

const char *rs_t3_status_name(int status_code);
const char *rs_t3_phase_name(unsigned index);

#endif /* RS_T3_ABI_H */
