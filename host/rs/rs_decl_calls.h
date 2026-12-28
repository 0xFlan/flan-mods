/* SPDX-License-Identifier: MIT */
/*
 * Shared allow-list for rs-mod-decl/1 action calls.
 *
 * Both the loader (validation) and the core (execution) include this header,
 * so a call id has one meaning everywhere.  The table is frozen by the
 * contract in docs/contracts/RS-DECLMOD.md.
 */
#pragma once

#include <stdint.h>

#include "rs_api.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum RsDeclCallId {
    RS_DECL_CALL_PLAYER_HEAL = 0,
    RS_DECL_CALL_PLAYER_SET_WANTED = 1,
    RS_DECL_CALL_PLAYER_SET_INVINCIBLE = 2,
    RS_DECL_CALL_VEHICLE_REPAIR = 3,
    RS_DECL_CALL_VEHICLE_SET_GOD = 4,
    RS_DECL_CALL_VEHICLE_BOOST = 5,
    RS_DECL_CALL_VEHICLE_REMOVE = 6,
    RS_DECL_CALL_WORLD_SET_WEATHER = 7,
    RS_DECL_CALL_WORLD_SET_TIME = 8,
    RS_DECL_CALL_WORLD_FREEZE_TIME = 9,
    RS_DECL_CALL_WORLD_NOTIFY = 10,
    RS_DECL_CALL_COUNT = 11
} RsDeclCallId;

typedef enum RsDeclArgType {
    RS_DECL_TYPE_BOOL = 0,
    RS_DECL_TYPE_INT = 1,
    RS_DECL_TYPE_FLOAT = 2,
    RS_DECL_TYPE_STRING = 3
} RsDeclArgType;

#define RS_DECL_MAX_CALL_ARGS 2u

typedef struct RsDeclCallSpec {
    const char *name;
    uint32_t capability;
    uint8_t arg_count;
    uint8_t arg_types[RS_DECL_MAX_CALL_ARGS];
    uint8_t has_min[RS_DECL_MAX_CALL_ARGS];
    uint8_t has_max[RS_DECL_MAX_CALL_ARGS];
    double minv[RS_DECL_MAX_CALL_ARGS];
    double maxv[RS_DECL_MAX_CALL_ARGS];
} RsDeclCallSpec;

static inline const RsDeclCallSpec *rs_decl_call_spec(uint32_t call_id) {
    static const RsDeclCallSpec specs[RS_DECL_CALL_COUNT] = {
        {"player.heal", RS_CAP_PLAYER, 1, {RS_DECL_TYPE_INT, 0}, {1, 0}, {1, 0}, {0.0, 0.0}, {10000.0, 0.0}},
        {"player.set_wanted", RS_CAP_PLAYER, 1, {RS_DECL_TYPE_INT, 0}, {1, 0}, {1, 0}, {0.0, 0.0}, {5.0, 0.0}},
        {"player.set_invincible", RS_CAP_PLAYER, 1, {RS_DECL_TYPE_BOOL, 0}, {0, 0}, {0, 0}, {0.0, 0.0}, {0.0, 0.0}},
        {"vehicle.repair", RS_CAP_VEHICLE, 0, {0, 0}, {0, 0}, {0, 0}, {0.0, 0.0}, {0.0, 0.0}},
        {"vehicle.set_god", RS_CAP_VEHICLE, 1, {RS_DECL_TYPE_BOOL, 0}, {0, 0}, {0, 0}, {0.0, 0.0}, {0.0, 0.0}},
        {"vehicle.boost", RS_CAP_VEHICLE, 0, {0, 0}, {0, 0}, {0, 0}, {0.0, 0.0}, {0.0, 0.0}},
        {"vehicle.remove", RS_CAP_VEHICLE, 0, {0, 0}, {0, 0}, {0, 0}, {0.0, 0.0}, {0.0, 0.0}},
        {"world.set_weather", RS_CAP_WORLD, 1, {RS_DECL_TYPE_INT, 0}, {1, 0}, {1, 0}, {0.0, 0.0}, {63.0, 0.0}},
        {"world.set_time", RS_CAP_WORLD, 2, {RS_DECL_TYPE_INT, RS_DECL_TYPE_INT}, {1, 1}, {1, 1},
         {0.0, 0.0}, {23.0, 59.0}},
        {"world.freeze_time", RS_CAP_WORLD, 1, {RS_DECL_TYPE_BOOL, 0}, {0, 0}, {0, 0}, {0.0, 0.0}, {0.0, 0.0}},
        {"world.notify", RS_CAP_WORLD, 1, {RS_DECL_TYPE_STRING, 0}, {0, 0}, {0, 0}, {0.0, 0.0}, {0.0, 0.0}},
    };
    return call_id < RS_DECL_CALL_COUNT ? &specs[call_id] : 0;
}

static inline uint32_t rs_decl_call_find(const char *name) {
    if (!name) {
        return RS_DECL_CALL_COUNT;
    }
    for (uint32_t i = 0; i < RS_DECL_CALL_COUNT; i++) {
        const RsDeclCallSpec *spec = rs_decl_call_spec(i);
        const char *a = name;
        const char *b = spec ? spec->name : "";
        while (*a && *a == *b) {
            a++;
            b++;
        }
        if (*a == '\0' && *b == '\0') {
            return i;
        }
    }
    return RS_DECL_CALL_COUNT;
}

#ifdef __cplusplus
}
#endif
