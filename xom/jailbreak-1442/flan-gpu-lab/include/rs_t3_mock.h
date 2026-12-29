/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 RetailStack contributors
 *
 * Stateful in-process mock for the T3 lab core.  Used by host tests and by
 * the default dry-run/preflight build.  It never touches /dev/gc, hardware,
 * or the filesystem.
 */
#ifndef RS_T3_MOCK_H
#define RS_T3_MOCK_H

#include "rs_t3_abi.h"

enum rs_t3_mock_fault {
    RS_T3_MOCK_FAULT_OPEN = 1u << 0,
    RS_T3_MOCK_FAULT_MAP = 1u << 1,
    RS_T3_MOCK_FAULT_INIT = 1u << 2,
    RS_T3_MOCK_FAULT_SUBMIT = 1u << 3,
    RS_T3_MOCK_FAULT_WAIT = 1u << 4,
    RS_T3_MOCK_FAULT_RESTORE = 1u << 5,
    RS_T3_MOCK_FAULT_TLB = 1u << 6,
    RS_T3_MOCK_FAULT_ZERO = 1u << 7,
    RS_T3_MOCK_FAULT_CLOSE = 1u << 8,
    RS_T3_MOCK_FAULT_UNMAP = 1u << 9,
    RS_T3_MOCK_FAULT_HEALTH = 1u << 10,
    RS_T3_MOCK_FAULT_PANIC = 1u << 11,
    RS_T3_MOCK_FAULT_GUARD_BEFORE = 1u << 12,
    RS_T3_MOCK_FAULT_GUARD_AFTER = 1u << 13,
    RS_T3_MOCK_FAULT_MARKER_MISMATCH = 1u << 14,
    RS_T3_MOCK_FAULT_OTHER_VMID = 1u << 15,
    RS_T3_MOCK_FAULT_BYTE_CHANGED = 1u << 16,
    RS_T3_MOCK_FAULT_EMIT = 1u << 17
};

typedef struct rs_t3_mock {
    uint64_t base;
    uint64_t leaf_current;
    uint32_t vmid;
    uint32_t tlb_count;
    uint32_t faults;
    int fd_open;
    int mapped;
    int health_ok;
    int panic;
    int emitted_calls;
    uint8_t guard_before[RS_T3_GUARD_PAGE_BYTES];
    uint8_t code[RS_T3_OWN_PAGE_BYTES];
    uint8_t data[RS_T3_OWN_PAGE_BYTES];
    uint8_t guard_after[RS_T3_GUARD_PAGE_BYTES];
    uint8_t emitted[RS_T3_REPORT_BYTES];
} rs_t3_mock;

void rs_t3_mock_init(rs_t3_mock *mock, uint64_t base, uint64_t leaf_snapshot,
                     uint32_t vmid);
void rs_t3_mock_fill_ops(rs_t3_ops *ops, rs_t3_mock *mock);
void rs_t3_mock_set_faults(rs_t3_mock *mock, uint32_t faults);

#endif /* RS_T3_MOCK_H */
