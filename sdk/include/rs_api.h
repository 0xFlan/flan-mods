/* SPDX-License-Identifier: MIT */
/*
 * RetailStack (RS) — rs_api v1.0
 * Frozen public, mod-facing C ABI for the RetailStack mod host.
 *
 * Target: GTA VI PPSA01547 01.003.001 (retail), PS5 FW 14.42.
 *
 * RULES (never break these):
 *  - The table is APPEND-ONLY. Existing fields never move, change type,
 *    or change meaning. A new field goes at the end and abi_minor bumps.
 *  - The first fields are magic, size, abi_major, abi_minor, host_flags, host.
 *  - There are NO generic native calls, NO raw memory read/write, NO
 *    pointers returned to mods, NO file/network/save APIs, NO kernel calls.
 *  - Only typed, capability-gated functions exist. The host checks the
 *    mod's declared capabilities (manifest) and every argument range.
 *  - All calls run on the game script tick (the host tick) only, except
 *    log(), which is also safe from any script-thread callback. Callbacks
 *    (events, timers, hooks) run on the script tick too. There are no
 *    worker threads for mods in v1.0.
 *  - Mods never hard-code game offsets or addresses. Everything is
 *    resolved through this table and the per-build profile.
 *
 * PHASE A: no readable/writable game .text. Some typed functions return
 *          RS_E_UNSUPPORTED until the needed native is extracted from the
 *          user's own 01.003.001 eboot and verified.
 * PHASE B: readable/writable game code was proven (PAID route). Typed
 *          functions may become available. hooks_* stays Phase B only.
 *
 * Header placement: sdk/include/rs_api.h (MIT). The compiled host may be
 * GPL-3.0-or-later as a whole; this public header stays MIT.
 */

#ifndef RS_API_H
#define RS_API_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------- */
/* Identity and version                                                      */
/* ------------------------------------------------------------------------- */

#define RS_API_MAGIC 0x52534150u /* "RSAP" */
#define RS_API_ABI_MAJOR 1u
#define RS_API_ABI_MINOR 0u

/* Host flags (rs_api.host_flags). Other bits are reserved, must be 0. */
#define RS_HOST_FLAG_PHASE_B (1u << 0)      /* Phase B code access is proven this boot */
#define RS_HOST_FLAG_PAID_APPLIED (1u << 1) /* PAID fallback-list write was applied this boot */
#define RS_HOST_FLAG_SAFE_MODE (1u << 2)    /* mods/overrides are off after an unclean exit */
#define RS_HOST_FLAG_VALID_MASK 0x7u

/* Capability bits. Manifest capability strings map 1:1 (lower-case). */
typedef enum rs_capability {
    RS_CAP_PLAYER = 1u << 0,
    RS_CAP_VEHICLE = 1u << 1,
    RS_CAP_WORLD = 1u << 2,
    RS_CAP_MOVEMENT = 1u << 3,
    RS_CAP_UI = 1u << 4,
    RS_CAP_CONFIG = 1u << 5,
    RS_CAP_EVENTS = 1u << 6,
    RS_CAP_ASSETS = 1u << 7,
    RS_CAP_HOOKS = 1u << 8
} rs_capability;

#define RS_CAP_ALL_V1_0                                                           \
    ((uint32_t)RS_CAP_PLAYER | (uint32_t)RS_CAP_VEHICLE | (uint32_t)RS_CAP_WORLD | \
     (uint32_t)RS_CAP_MOVEMENT | (uint32_t)RS_CAP_UI | (uint32_t)RS_CAP_CONFIG |  \
     (uint32_t)RS_CAP_EVENTS | (uint32_t)RS_CAP_ASSETS | (uint32_t)RS_CAP_HOOKS)

/* ------------------------------------------------------------------------- */
/* Limits (must match schemas/limits.json "api")                             */
/* ------------------------------------------------------------------------- */

#define RS_MAX_TEXT_BYTES 512u           /* UTF-8 bytes, not including NUL */
#define RS_MAX_PAGE_ID_BYTES 32u
#define RS_MAX_PAGE_TITLE_BYTES 64u
#define RS_MAX_ITEM_ID_BYTES 32u
#define RS_MAX_ITEM_LABEL_BYTES 64u
#define RS_MAX_CHOICE_LABEL_BYTES 64u
#define RS_MAX_UI_PAGES 16u
#define RS_MAX_UI_ITEMS 64u
#define RS_MAX_UI_CHOICES 16u
#define RS_MAX_CONFIG_KEY_BYTES 64u
#define RS_MAX_CONFIG_STRING_BYTES 256u
#define RS_MAX_TIMERS 16u
#define RS_MAX_EVENT_SUBS 32u
#define RS_MAX_HOOK_SUBS 32u
#define RS_MAX_PACK_ID_BYTES 32u
#define RS_MAX_PACK_NAME_BYTES 64u
#define RS_MAX_PACK_VERSION_BYTES 32u

/* ------------------------------------------------------------------------- */
/* Basic types                                                               */
/* ------------------------------------------------------------------------- */

typedef uint64_t rs_handle; /* opaque, host-owned: page, subscription, timer, hook */

typedef enum rs_status {
    RS_OK = 0,
    RS_E_INVAL = -1,       /* bad pointer, length, range or enum value */
    RS_E_NOMEM = -2,       /* host arena or quota exhausted */
    RS_E_UNSUPPORTED = -3, /* known feature not available in this phase/build */
    RS_E_NOTFOUND = -4,    /* no such native target, page, pack or handle */
    RS_E_DENIED = -5,      /* capability not declared by this mod */
    RS_E_ABI = -6,         /* bad magic, major mismatch or table too small */
    RS_E_BUDGET = -7,      /* instruction/time/byte budget exceeded */
    RS_E_STATE = -8,       /* wrong thread, phase, or lifecycle state */
    RS_E_FAULT = -9        /* internal host error; mod is disabled */
} rs_status;

typedef enum rs_log_level {
    RS_LOG_INFO = 0,
    RS_LOG_WARN = 1,
    RS_LOG_ERROR = 2
} rs_log_level;

typedef enum rs_phase {
    RS_PHASE_A = 0, /* Lane A only: no readable/writable game .text */
    RS_PHASE_B = 1  /* Code access proven (PAID route) this boot */
} rs_phase;

typedef struct rs_vec3 {
    float x;
    float y;
    float z;
} rs_vec3;

/* ------------------------------------------------------------------------- */
/* UI descriptors (host owns navigation, input and drawing)                  */
/* ------------------------------------------------------------------------- */

typedef enum rs_ui_item_type {
    RS_UI_ITEM_SUBMENU = 0,
    RS_UI_ITEM_TOGGLE = 1,
    RS_UI_ITEM_NUMBER = 2,
    RS_UI_ITEM_CHOICE = 3,
    RS_UI_ITEM_ACTION = 4,
    RS_UI_ITEM_INFO = 5
} rs_ui_item_type;

/*
 * One immutable descriptor item. Strings are UTF-8 and length-capped
 * (see RS_MAX_*). The host copies the whole descriptor graph into its own
 * arena during ui_register_page(); the mod must keep the source valid only
 * until that call returns.
 *
 * value_key: optional config key (local to the mod, no "mod.<id>." prefix).
 *   For TOGGLE/NUMBER/CHOICE it binds the item's value to that config key;
 *   the key must exist in the manifest config_schema for persisted values.
 *   NULL means the host keeps the value in memory for this session only.
 * help: optional one-line help text, <= RS_MAX_TEXT_BYTES, may be NULL.
 */
typedef struct rs_ui_item {
    uint32_t size;  /* sizeof(rs_ui_item) */
    rs_ui_item_type type;
    uint32_t flags; /* must be 0 in v1.0 */
    const char *id;
    const char *label;
    const char *help;
    const char *value_key;
    const char *const *choices; /* CHOICE only; otherwise NULL */
    uint32_t choice_count;      /* CHOICE only: 2..RS_MAX_UI_CHOICES; else 0 */
    double min_value;           /* NUMBER only */
    double max_value;           /* NUMBER only */
    double step;                /* NUMBER only; > 0 */
    const char *submenu_id;     /* SUBMENU only; target page id, else NULL */
} rs_ui_item;

typedef struct rs_ui_page {
    uint32_t size;  /* sizeof(rs_ui_page) */
    uint32_t flags; /* must be 0 in v1.0 */
    const char *id;
    const char *title;
    const rs_ui_item *items;
    uint32_t item_count; /* <= RS_MAX_UI_ITEMS */
} rs_ui_page;

/* ------------------------------------------------------------------------- */
/* Config value (fixed-size, no pointers; typed by manifest config_schema)   */
/* ------------------------------------------------------------------------- */

typedef enum rs_value_type {
    RS_VALUE_BOOL = 0,
    RS_VALUE_INT = 1,
    RS_VALUE_FLOAT = 2,
    RS_VALUE_STRING = 3
} rs_value_type;

typedef struct rs_value {
    rs_value_type type;
    uint32_t str_len; /* UTF-8 bytes excluding NUL; <= RS_MAX_CONFIG_STRING_BYTES */
    union {
        bool b;
        int64_t i;
        double f;
    } as;
    char str[RS_MAX_CONFIG_STRING_BYTES + 1u]; /* NUL-terminated */
} rs_value;

/* ------------------------------------------------------------------------- */
/* Asset pack info (IDs and metadata only; no file/archive pointers)         */
/* ------------------------------------------------------------------------- */

typedef enum rs_pack_mode {
    RS_PACK_OVERLAY = 0, /* L1 lazy-stream diff pack */
    RS_PACK_PATCH = 1,   /* same-size RPF9 donor pack (not mounted directly) */
    RS_PACK_REBUILD = 2, /* research only; refused by default */
    RS_PACK_NEW = 3      /* research only; refused by default */
} rs_pack_mode;

typedef struct rs_pack_info {
    uint32_t size; /* sizeof(rs_pack_info) */
    uint32_t active; /* 0 or 1 */
    rs_pack_mode mode;
    uint32_t override_count;
    char id[RS_MAX_PACK_ID_BYTES + 1u];
    char name[RS_MAX_PACK_NAME_BYTES + 1u];
    char version[RS_MAX_PACK_VERSION_BYTES + 1u];
} rs_pack_info;

/* ------------------------------------------------------------------------- */
/* Callbacks (always invoked on the script tick)                             */
/* ------------------------------------------------------------------------- */

typedef enum rs_event_id {
    RS_EVENT_PLAY_STARTED = 0,
    RS_EVENT_PLAYER_DIED = 1,
    RS_EVENT_VEHICLE_ENTERED = 2,
    RS_EVENT_VEHICLE_EXITED = 3,
    RS_EVENT_WANTED_CHANGED = 4,
    RS_EVENT_MENU_OPEN = 5,
    RS_EVENT_MENU_CLOSE = 6,
    RS_EVENT_COUNT = 7
} rs_event_id;

typedef void (*rs_event_cb)(void *user, rs_event_id event);
typedef void (*rs_timer_cb)(void *user);
typedef void (*rs_hook_cb)(void *user, const char *catalog_id);

/* ------------------------------------------------------------------------- */
/* The frozen table                                                          */
/* ------------------------------------------------------------------------- */

/*
 * Field order is frozen for ABI 1.x. Append new fields at the end only.
 * A host fills size = sizeof(rs_api) and abi_major/abi_minor. All function
 * pointers are non-NULL in a valid v1.0 host; a call can still return
 * RS_E_UNSUPPORTED (feature not available), RS_E_DENIED (capability not
 * declared) or RS_E_STATE (wrong thread/phase).
 */
typedef struct rs_api {
    /* --- header (frozen offsets: host is at byte 16 on LP64) --- */
    uint32_t magic; /* RS_API_MAGIC */
    uint32_t size;  /* bytes of this table supplied by the host */
    uint16_t abi_major;
    uint16_t abi_minor;
    uint32_t host_flags; /* RS_HOST_FLAG_* */
    void *host;          /* host-owned opaque; never dereferenced by mods */

    /* --- core (no capability bit needed) --- */
    void (*log)(void *host, rs_log_level level, const char *msg);
    const char *(*build_string)(void *host); /* e.g. "01.003.001"; never NULL */
    rs_phase (*phase)(void *host);

    /* --- player capability --- */
    rs_status (*player_heal)(void *host, int32_t amount);          /* 0..10000 */
    rs_status (*player_set_wanted)(void *host, uint32_t level);     /* 0..5 */
    rs_status (*player_set_invincible)(void *host, bool enabled);
    rs_status (*player_get_position)(void *host, rs_vec3 *out);

    /* --- vehicle capability (needs a current vehicle unless noted) --- */
    rs_status (*vehicle_repair)(void *host);
    rs_status (*vehicle_set_god)(void *host, bool enabled);
    rs_status (*vehicle_boost)(void *host);
    rs_status (*vehicle_remove)(void *host);
    rs_status (*vehicle_spawn_stock)(void *host, uint32_t model_hash); /* UNSUPPORTED until extracted */

    /* --- world capability --- */
    rs_status (*world_set_weather)(void *host, uint32_t weather_id);
    rs_status (*world_set_time)(void *host, uint32_t hour, uint32_t minute);
    rs_status (*world_freeze_time)(void *host, bool frozen);
    rs_status (*world_notify)(void *host, const char *text); /* UTF-8, <= RS_MAX_TEXT_BYTES */

    /* --- movement capability --- */
    rs_status (*movement_teleport_to_waypoint)(void *host); /* UNSUPPORTED until extracted */

    /* --- ui capability --- */
    rs_status (*ui_register_page)(void *host, const rs_ui_page *page, rs_handle *out_page);
    rs_status (*ui_open_page)(void *host, const char *page_id);

    /* --- config capability (keys are local to the mod; namespaced by host) --- */
    rs_status (*config_get)(void *host, const char *key, rs_value *out);
    rs_status (*config_set)(void *host, const char *key, const rs_value *value);

    /* --- events capability (fixed allow-list + timers) --- */
    rs_status (*event_subscribe)(void *host, rs_event_id event, rs_event_cb cb,
                                 void *user, rs_handle *out_sub);
    rs_status (*event_unsubscribe)(void *host, rs_handle sub);
    rs_status (*timer_after)(void *host, uint32_t delay_ms, rs_timer_cb cb,
                             void *user, rs_handle *out_timer);
    rs_status (*timer_every)(void *host, uint32_t interval_ms, rs_timer_cb cb,
                             void *user, rs_handle *out_timer);
    rs_status (*timer_cancel)(void *host, rs_handle timer);

    /* --- assets capability (pack IDs only) --- */
    rs_status (*assets_pack_active)(void *host, const char *pack_id, bool *out_active);
    rs_status (*assets_pack_info)(void *host, const char *pack_id, rs_pack_info *out);

    /* --- hooks capability (Phase B only; Phase A returns UNSUPPORTED) --- */
    rs_status (*hooks_subscribe)(void *host, const char *catalog_id, rs_hook_cb cb,
                                 void *user, rs_handle *out_sub);
    rs_status (*hooks_unsubscribe)(void *host, rs_handle sub);
} rs_api;

/* ------------------------------------------------------------------------- */
/* Version and layout checks                                                 */
/* ------------------------------------------------------------------------- */

#define RS_API_V1_0_SIZE ((uint32_t)sizeof(rs_api))

/* True when the host table is large enough to contain `field`. */
#define RS_API_FIELD_END(field) (offsetof(rs_api, field) + sizeof(((const rs_api *)0)->field))
#define RS_API_HAS(api, field) (((api) != NULL) && ((api)->size >= RS_API_FIELD_END(field)))

/*
 * Check the table before calling anything. A 1.0 mod must get RS_OK.
 * Future minor versions stay append-only, so a 1.0 mod still passes on a
 * 1.x host when the host is at least RS_API_V1_0_SIZE bytes.
 */
static inline rs_status rs_api_check(const rs_api *api) {
    if (api == NULL) {
        return RS_E_INVAL;
    }
    if (api->magic != RS_API_MAGIC) {
        return RS_E_ABI;
    }
    if (api->abi_major != RS_API_ABI_MAJOR) {
        return RS_E_ABI;
    }
    if (api->size < RS_API_V1_0_SIZE) {
        return RS_E_ABI;
    }
    return RS_OK;
}

#if defined(__cplusplus)
#define RS_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#else
#define RS_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif

RS_STATIC_ASSERT(offsetof(rs_api, host) == 16u, "rs_api header layout is frozen");
RS_STATIC_ASSERT(sizeof(void *) == 8u, "rs_api v1.0 targets LP64 hosts only");
RS_STATIC_ASSERT(offsetof(rs_api, player_heal) == 48u, "player group offset is frozen");
RS_STATIC_ASSERT(offsetof(rs_api, hooks_subscribe) == 248u, "hooks group offset is frozen");
RS_STATIC_ASSERT(sizeof(rs_api) == 264u, "rs_api v1.0 size is frozen at 264 bytes");
RS_STATIC_ASSERT(offsetof(rs_api, hooks_subscribe) > offsetof(rs_api, assets_pack_info),
                 "new groups append at the end");

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* RS_API_H */
