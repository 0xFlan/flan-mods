/* SPDX-License-Identifier: MIT */
/*
 * RetailStack (RS) — PAL for the in-core rs_host.
 *
 * The host validates capability, argument ranges and state for every typed
 * rs_api call.  The PAL only performs the game action through reviewed
 * olbase wrappers (rs_pal_ol.cpp) or returns RS_E_UNSUPPORTED / RS_E_NOTFOUND.
 * No PAL function may write game code, call a kernel helper or accept an
 * address, pointer or offset from a mod.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "rs_api.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct RsPal {
    /* player */
    rs_status (*player_heal)(int32_t amount);
    rs_status (*player_set_wanted)(uint32_t level);
    rs_status (*player_set_invincible)(bool enabled);
    rs_status (*player_get_position)(rs_vec3 *out);

    /* vehicle */
    rs_status (*vehicle_repair)(void);
    rs_status (*vehicle_set_god)(bool enabled);
    rs_status (*vehicle_boost)(void);
    rs_status (*vehicle_remove)(void);

    /* world */
    rs_status (*world_set_weather)(uint32_t weather_id);
    rs_status (*world_set_time)(uint32_t hour, uint32_t minute);
    rs_status (*world_freeze_time)(bool frozen);
    rs_status (*world_notify)(const char *text);

    /* Number of ids in this build's weather table; 0 means unavailable. */
    uint32_t weather_count;
} RsPal;

/* In-core PAL built on the olbase wrappers; NULL when the olbase build does
 * not include rs_pal_ol.cpp. */
const RsPal *rs_pal_ol(void);

#ifdef __cplusplus
}
#endif
