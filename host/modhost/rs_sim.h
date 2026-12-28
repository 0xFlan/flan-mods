/* SPDX-License-Identifier: MIT */
/*
 * RetailStack mod host simulator (host-only, no Luau VM, no game process).
 *
 * Implements the frozen rs_api v1.0 table (sdk/include/rs_api.h) over a
 * deterministic mock PAL.  It is a test/demo harness for host-side logic:
 * capability checks, argument validation, UI descriptors, config, events,
 * timers, assets and the hooks-unsupported path.  It never calls a native,
 * never touches game memory or the console, and waits for no external state.
 */
#ifndef RS_SIM_H
#define RS_SIM_H

#include "rs_api.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RS_SIM_MAX_CONFIG_KEYS 16u
#define RS_SIM_MAX_PAGES 16u
#define RS_SIM_MAX_ITEMS 64u
#define RS_SIM_MAX_CHOICES 16u
#define RS_SIM_MAX_EVENT_SUBS 32u
#define RS_SIM_MAX_TIMERS 16u
#define RS_SIM_MAX_HOOK_SUBS 32u
#define RS_SIM_MAX_PACKS 8u
#define RS_SIM_MAX_HOOK_CATALOG 8u
#define RS_SIM_LOG_CAPACITY 32u
#define RS_SIM_CHOICE_BYTES 64u
#define RS_SIM_MAX_WEATHER_IDS 32u

typedef enum rs_sim_cfg_type {
    RS_CFG_BOOL = 0,
    RS_CFG_INT = 1,
    RS_CFG_FLOAT = 2,
    RS_CFG_STRING = 3,
    RS_CFG_CHOICE = 4
} rs_sim_cfg_type;

typedef struct rs_sim_ui_item {
    rs_ui_item_type type;
    char id[RS_MAX_ITEM_ID_BYTES + 1u];
    char label[RS_MAX_ITEM_LABEL_BYTES + 1u];
    char help[RS_MAX_TEXT_BYTES + 1u];
    char value_key[RS_MAX_CONFIG_KEY_BYTES + 1u];
    char submenu_id[RS_MAX_PAGE_ID_BYTES + 1u];
    char choices[RS_MAX_UI_CHOICES][RS_SIM_CHOICE_BYTES + 1u];
    uint32_t choice_count;
    double min_value;
    double max_value;
    double step;
} rs_sim_ui_item;

typedef struct rs_sim_ui_page {
    char id[RS_MAX_PAGE_ID_BYTES + 1u];
    char title[RS_MAX_PAGE_TITLE_BYTES + 1u];
    uint32_t item_count;
    rs_sim_ui_item items[RS_SIM_MAX_ITEMS];
    rs_handle handle;
} rs_sim_ui_page;

typedef struct rs_sim_config_slot {
    bool used;
    char key[RS_MAX_CONFIG_KEY_BYTES + 1u];
    char full_key[128];
    rs_sim_cfg_type type;
    bool has_default;
    rs_value def;
    bool has_current;
    rs_value current;
    bool has_min;
    bool has_max;
    bool has_step;
    double minv;
    double maxv;
    double stepv;
    uint32_t max_len;
    uint32_t choice_count;
    char choices[RS_SIM_MAX_CHOICES][RS_SIM_CHOICE_BYTES + 1u];
} rs_sim_config_slot;

typedef struct rs_sim_event_sub {
    rs_handle handle;
    rs_event_id event;
    rs_event_cb cb;
    void *user;
} rs_sim_event_sub;

typedef struct rs_sim_timer {
    rs_handle handle;
    rs_timer_cb cb;
    void *user;
    bool repeating;
    uint64_t due_ms;
    uint64_t interval_ms;
} rs_sim_timer;

typedef struct rs_sim_hook_sub {
    rs_handle handle;
    char catalog_id[RS_MAX_CONFIG_KEY_BYTES + 1u];
    rs_hook_cb cb;
    void *user;
} rs_sim_hook_sub;

typedef struct rs_sim_pack {
    char id[RS_MAX_PACK_ID_BYTES + 1u];
    char name[RS_MAX_PACK_NAME_BYTES + 1u];
    char version[RS_MAX_PACK_VERSION_BYTES + 1u];
    rs_pack_mode mode;
    uint32_t override_count;
    bool active;
} rs_sim_pack;

typedef struct rs_sim_log_entry {
    rs_log_level level;
    char msg[RS_MAX_TEXT_BYTES + 1u];
} rs_sim_log_entry;

typedef struct rs_sim_pal {
    bool player_exists;
    int32_t health;
    uint32_t wanted;
    bool invincible;
    rs_vec3 pos;
    bool has_vehicle;
    bool vehicle_god;
    uint32_t vehicle_repairs;
    uint32_t vehicle_boosts;
    uint32_t weather_id;
    uint32_t hour;
    uint32_t minute;
    bool time_frozen;
    bool notify_set;
    char last_notify[RS_MAX_TEXT_BYTES + 1u];
} rs_sim_pal;

typedef struct rs_sim_host {
    rs_api api;
    char mod_id[RS_MAX_PACK_ID_BYTES + 1u];
    uint32_t capabilities;
    uint32_t host_flags;
    rs_phase phase;
    char build[32];
    uint64_t clock_ms;
    uint64_t tick_count;
    uint32_t next_handle;
    rs_sim_pal pal;
    uint32_t weather_table_count;
    rs_sim_config_slot config[RS_SIM_MAX_CONFIG_KEYS];
    uint32_t config_count;
    rs_sim_ui_page pages[RS_SIM_MAX_PAGES];
    uint32_t page_count;
    int32_t active_page; /* -1 when none */
    rs_sim_event_sub event_subs[RS_SIM_MAX_EVENT_SUBS];
    uint32_t event_sub_count;
    rs_sim_timer timers[RS_SIM_MAX_TIMERS];
    uint32_t timer_count;
    rs_sim_hook_sub hook_subs[RS_SIM_MAX_HOOK_SUBS];
    uint32_t hook_sub_count;
    bool hooks_catalog_enabled;
    char hook_catalog[RS_SIM_MAX_HOOK_CATALOG][RS_MAX_CONFIG_KEY_BYTES + 1u];
    uint32_t hook_catalog_count;
    rs_sim_pack packs[RS_SIM_MAX_PACKS];
    uint32_t pack_count;
    rs_sim_log_entry logs[RS_SIM_LOG_CAPACITY];
    uint32_t log_total;
    uint32_t log_retained;
    uint32_t log_start;
} rs_sim_host;

/* Create/destroy a host context.  host_flags are masked to RS_HOST_FLAG_VALID_MASK;
 * capabilities are masked to RS_CAP_ALL_V1_0.  Phase B requires RS_HOST_FLAG_PHASE_B. */
rs_status rs_sim_create(rs_sim_host **out, const char *mod_id, uint32_t capabilities, uint32_t host_flags);
void rs_sim_destroy(rs_sim_host *h);

/* Setup helpers (called before simulating a mod; allowed in any host state). */
rs_status rs_sim_add_config_bool(rs_sim_host *h, const char *key, bool has_default, bool def);
rs_status rs_sim_add_config_int(rs_sim_host *h, const char *key, bool has_default, int64_t def,
                                bool has_min, int64_t min, bool has_max, int64_t max,
                                bool has_step, uint32_t step);
rs_status rs_sim_add_config_float(rs_sim_host *h, const char *key, bool has_default, double def,
                                  bool has_min, double min, bool has_max, double max,
                                  bool has_step, double step);
rs_status rs_sim_add_config_string(rs_sim_host *h, const char *key, bool has_default, const char *def,
                                   uint32_t max_len);
rs_status rs_sim_add_config_choice(rs_sim_host *h, const char *key, const char *const *choices,
                                   uint32_t count, const char *def);
rs_status rs_sim_add_pack(rs_sim_host *h, const char *id, const char *name, const char *version,
                          rs_pack_mode mode, uint32_t override_count, bool active);
rs_status rs_sim_add_hook_catalog(rs_sim_host *h, const char *catalog_id);

/* Returns "mod.<id>.<key>" for a declared key, or NULL. */
const char *rs_sim_config_full_key(const rs_sim_host *h, const char *key);

/* Advance the mock clock by delta_ms and run due timers in (due_ms, handle) order.
 * Returns the number of timer callbacks fired (capped at 1024 per call).
 * Callbacks run synchronously on the caller thread (the simulated script tick). */
uint32_t rs_sim_tick(rs_sim_host *h, uint32_t delta_ms);

/* Fire all active subscribers of a fixed event in subscription (handle) order.
 * Returns the number of callbacks called; 0 for an invalid event or safe mode. */
uint32_t rs_sim_emit_event(rs_sim_host *h, rs_event_id event);

/* Simulator-only hook trigger: Phase B + enabled host catalog only, no registers,
 * no addresses, no bytes are ever passed.  Returns callbacks called. */
uint32_t rs_sim_emit_hook(rs_sim_host *h, const char *catalog_id);

/* Log ring accessors: index 0 is the oldest retained line. */
uint32_t rs_sim_log_count(const rs_sim_host *h);
const char *rs_sim_log_line(const rs_sim_host *h, uint32_t index, rs_log_level *out_level);

#ifdef __cplusplus
}
#endif

#endif /* RS_SIM_H */
