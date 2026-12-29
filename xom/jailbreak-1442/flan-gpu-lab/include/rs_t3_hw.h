/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 RetailStack contributors
 *
 * Hardware-entry boundary.  The default build has no verified 14.42 gc_abi
 * record, so rs_t3_hw_available() returns 0 and rs_t3_hw_run() fails closed
 * with ABI_INVALID without opening /dev/gc.
 */
#ifndef RS_T3_HW_H
#define RS_T3_HW_H

#include "rs_t3_abi.h"

int rs_t3_hw_available(void);
int rs_t3_hw_run(const rs_t3_region *region, const rs_t3_inputs *inputs,
                 int write_report, rs_t3_execution *out);

#endif /* RS_T3_HW_H */
