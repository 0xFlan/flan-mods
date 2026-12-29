/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 RetailStack contributors
 */
#include "rs_t3_fixture.h"

#include <string.h>

void rs_t3_builtin_fixture(rs_t3_gc_abi *abi, rs_t3_region *region,
                           rs_t3_inputs *inputs)
{
    static const uint8_t kMarkerA[RS_T3_MARKER_BYTES] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    static const uint8_t kMarkerB[RS_T3_MARKER_BYTES] = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    static const uint8_t kGuard[RS_T3_MARKER_BYTES] = {
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
        0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf
    };
    if (abi != NULL) {
        memset(abi, 0, sizeof(*abi));
        strcpy(abi->id, "t3-fixture-1");
        abi->vmid = 7u;
        abi->pm4_opcode = 0x1234u;
        abi->pm4_max_dwords = 16u;
        abi->verified = 1u;
        abi->verified_14_42 = 1u;
        abi->fixture_only = 1u;
        strcpy(abi->provenance, "FIXTURE ONLY [U] - not a console 14.42 gc_abi");
    }
    if (region != NULL) {
        region->base = 0x1000000000ull;
    }
    if (inputs != NULL) {
        memset(inputs, 0, sizeof(*inputs));
        memcpy(inputs->marker_a, kMarkerA, sizeof(kMarkerA));
        memcpy(inputs->marker_b, kMarkerB, sizeof(kMarkerB));
        memcpy(inputs->guard, kGuard, sizeof(kGuard));
        inputs->marker_a_offset = 0x100u;
        inputs->marker_b_offset = 0x200u;
        inputs->leaf_snapshot = 0x1122334455667788ull;
    }
}
