/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 RetailStack contributors
 *
 * Deterministic fixtureOnly inputs for preflight and dry-run.  These are [U]
 * host values, never a verified true-14.42 gc_abi record or console proof.
 */
#ifndef RS_T3_FIXTURE_H
#define RS_T3_FIXTURE_H

#include "rs_t3_abi.h"

void rs_t3_builtin_fixture(rs_t3_gc_abi *abi, rs_t3_region *region,
                           rs_t3_inputs *inputs);

#endif /* RS_T3_FIXTURE_H */
