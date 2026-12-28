/* SPDX-License-Identifier: MIT */
/* SPDX-License-Identifier: MIT */
/* Host tests for the RetailStack in-core rs_host, with a mock PAL (no console, no game).
 * Ported from host/modhost/tests/test_rs_sim.c (same 741 checks) plus rs_host-only checks. */
#include "rs/rs_decl_parse.hpp"
#include "rs_decl.h"
#include "rs_host.h"
#include "rs_mods_block.h"
#include "rs_pal.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <string>
#include <vector>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond)                                                                   \
    do {                                                                              \
        g_checks++;                                                                   \
        if (!(cond)) {                                                                \
            g_fails++;                                                                \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                    \
        }                                                                             \
    } while (0)

#define CHECK_INT(actual, expected)                                                   \
    do {                                                                              \
        long long _a = (long long)(actual);                                           \
        long long _e = (long long)(expected);                                         \
        g_checks++;                                                                   \
        if (_a != _e) {                                                               \
            g_fails++;                                                                \
            printf("FAIL %s:%d: %s = %lld, want %lld\n", __FILE__, __LINE__, #actual, \
                   _a, _e);                                                           \
        }                                                                             \
    } while (0)

#define CHECK_STR(actual, expected)                                                      \
    do {                                                                                 \
        const char *_a = (actual);                                                       \
        const char *_e = (expected);                                                     \
        g_checks++;                                                                      \
        if (!_a || !_e || strcmp(_a, _e) != 0) {                                         \
            g_fails++;                                                                   \
            printf("FAIL %s:%d: %s = \"%s\", want \"%s\"\n", __FILE__, __LINE__, #actual, \
                   _a ? _a : "(null)", _e ? _e : "(null)");                              \
        }                                                                                \
    } while (0)

#define CHECK_ST(expr, want)                                                              \
    do {                                                                                  \
        rs_status _s = (expr);                                                            \
        g_checks++;                                                                       \
        if (_s != (want)) {                                                               \
            g_fails++;                                                                    \
            printf("FAIL %s:%d: %s = %d, want %d\n", __FILE__, __LINE__, #expr, (int)_s,  \
                   (int)(want));                                                          \
        }                                                                                 \
    } while (0)

static rs_ui_item mk_item(rs_ui_item_type type, const char *id, const char *label) {
    rs_ui_item it;
    memset(&it, 0, sizeof(it));
    it.size = (uint32_t)sizeof(it);
    it.type = type;
    it.id = id;
    it.label = label;
    return it;
}

static rs_ui_page mk_page(const char *id, const char *title, rs_ui_item *items, uint32_t count) {
    rs_ui_page p;
    memset(&p, 0, sizeof(p));
    p.size = (uint32_t)sizeof(p);
    p.id = id;
    p.title = title;
    p.items = items;
    p.item_count = count;
    return p;
}

static rs_value bool_value(bool b) {
    rs_value v;
    memset(&v, 0, sizeof(v));
    v.type = RS_VALUE_BOOL;
    v.as.b = b;
    return v;
}

static rs_value int_value(int64_t i) {
    rs_value v;
    memset(&v, 0, sizeof(v));
    v.type = RS_VALUE_INT;
    v.as.i = i;
    return v;
}

static rs_value float_value(double f) {
    rs_value v;
    memset(&v, 0, sizeof(v));
    v.type = RS_VALUE_FLOAT;
    v.as.f = f;
    return v;
}

static rs_value str_value(const char *s) {
    rs_value v;
    memset(&v, 0, sizeof(v));
    v.type = RS_VALUE_STRING;
    v.str_len = (uint32_t)strlen(s);
    memcpy(v.str, s, v.str_len + 1u);
    return v;
}



/* ---- mock PAL, shim context and adapter ---------------------------------- */

typedef struct MockPal {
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
} MockPal;

static MockPal g_pal;

static rs_status pal_player_heal(int32_t amount) {
    if (!g_pal.player_exists) {
        return RS_E_NOTFOUND;
    }
    int32_t next = g_pal.health + amount;
    if (next > 100) {
        next = 100;
    }
    g_pal.health = next;
    return RS_OK;
}

static rs_status pal_player_set_wanted(uint32_t level) {
    if (!g_pal.player_exists) {
        return RS_E_NOTFOUND;
    }
    g_pal.wanted = level;
    return RS_OK;
}

static rs_status pal_player_set_invincible(bool enabled) {
    if (!g_pal.player_exists) {
        return RS_E_NOTFOUND;
    }
    g_pal.invincible = enabled;
    return RS_OK;
}

static rs_status pal_player_get_position(rs_vec3 *out) {
    if (!g_pal.player_exists) {
        return RS_E_NOTFOUND;
    }
    *out = g_pal.pos;
    return RS_OK;
}

static rs_status pal_vehicle_repair(void) {
    if (!g_pal.has_vehicle) {
        return RS_E_NOTFOUND;
    }
    g_pal.vehicle_repairs++;
    return RS_OK;
}

static rs_status pal_vehicle_set_god(bool enabled) {
    if (!g_pal.has_vehicle) {
        return RS_E_NOTFOUND;
    }
    g_pal.vehicle_god = enabled;
    return RS_OK;
}

static rs_status pal_vehicle_boost(void) {
    if (!g_pal.has_vehicle) {
        return RS_E_NOTFOUND;
    }
    g_pal.vehicle_boosts++;
    return RS_OK;
}

static rs_status pal_vehicle_remove(void) {
    if (!g_pal.has_vehicle) {
        return RS_E_NOTFOUND;
    }
    g_pal.has_vehicle = false;
    g_pal.vehicle_god = false;
    return RS_OK;
}

static rs_status pal_world_set_weather(uint32_t weather_id) {
    g_pal.weather_id = weather_id;
    return RS_OK;
}

static rs_status pal_world_set_time(uint32_t hour, uint32_t minute) {
    g_pal.hour = hour;
    g_pal.minute = minute;
    return RS_OK;
}

static rs_status pal_world_freeze_time(bool frozen) {
    g_pal.time_frozen = frozen;
    return RS_OK;
}

static rs_status pal_world_notify(const char *text) {
    size_t n = strlen(text);
    if (n > RS_MAX_TEXT_BYTES) {
        n = RS_MAX_TEXT_BYTES;
    }
    memcpy(g_pal.last_notify, text, n);
    g_pal.last_notify[n] = '\0';
    g_pal.notify_set = true;
    return RS_OK;
}

static const RsPal kMockPal = {
    pal_player_heal,
    pal_player_set_wanted,
    pal_player_set_invincible,
    pal_player_get_position,
    pal_vehicle_repair,
    pal_vehicle_set_god,
    pal_vehicle_boost,
    pal_vehicle_remove,
    pal_world_set_weather,
    pal_world_set_time,
    pal_world_freeze_time,
    pal_world_notify,
    16u,
};

typedef struct SimHost {
    rs_api api;
    uint32_t capabilities;
    uint32_t host_flags;
    rs_phase phase;
    uint64_t clock_ms;
} SimHost;

/* The rs_host is a single static instance, like in the core.  Each create
 * resets it; only one SimHost is live at a time in these tests. */
static rs_status sim_create(SimHost **out, const char *mod_id, uint32_t capabilities,
                            uint32_t host_flags) {
    if (!out) {
        return RS_E_INVAL;
    }
    *out = NULL;
    if (!mod_id) {
        return RS_E_INVAL;
    }
    memset(&g_pal, 0, sizeof(g_pal));
    g_pal.player_exists = true;
    g_pal.health = 100;
    g_pal.has_vehicle = true;
    g_pal.hour = 12u;
    rs_host_init(&kMockPal);
    const rs_status st = rs_host_set_mod_identity(mod_id, capabilities);
    if (st != RS_OK) {
        return st;
    }
    rs_host_set_mods(NULL, host_flags);
    SimHost *h = (SimHost *)calloc(1, sizeof(*h));
    if (!h) {
        return RS_E_NOMEM;
    }
    h->api = *rs_host_api();
    h->capabilities = capabilities & RS_CAP_ALL_V1_0;
    h->host_flags = host_flags & RS_HOST_FLAG_VALID_MASK;
    h->phase = (h->host_flags & RS_HOST_FLAG_PHASE_B) != 0u ? RS_PHASE_B : RS_PHASE_A;
    h->clock_ms = 0;
    *out = h;
    return RS_OK;
}

static void sim_destroy(SimHost *h) {
    free(h);
}

static uint32_t sim_tick(SimHost *h, uint32_t delta_ms) {
    if (!h) {
        return 0u;
    }
    h->clock_ms += (uint64_t)delta_ms;
    return rs_host_tick(h->clock_ms);
}

static const uint32_t RS_SIM_MAX_CONFIG_KEYS = 16u;
static const uint32_t RS_SIM_MAX_PAGES = RS_MAX_UI_PAGES;
static const uint32_t RS_SIM_MAX_EVENT_SUBS = RS_MAX_EVENT_SUBS;
static const uint32_t RS_SIM_MAX_TIMERS = RS_MAX_TIMERS;
static const uint32_t RS_SIM_MAX_PACKS = 8u;
static const uint32_t RS_SIM_MAX_HOOK_SUBS = RS_MAX_HOOK_SUBS;
static const uint32_t RS_SIM_MAX_HOOK_CATALOG = 8u;
static const uint32_t RS_SIM_LOG_CAPACITY = 32u;

static SimHost *make_host(const char *id, uint32_t caps, uint32_t flags) {
    SimHost *h = NULL;
    rs_status st = sim_create(&h, id, caps, flags);
    CHECK_INT(st, RS_OK);
    CHECK(h != NULL);
    return h;
}

/* ---- callback recorders -------------------------------------------------- */

typedef struct rec {
    int marker;
    int count;
    rs_event_id last_event;
    char last_id[80];
    SimHost *h;
    rs_handle handle;
    rs_status unsub_status;
} rec;

static int g_order[128];
static int g_order_len = 0;

static void order_reset(void) {
    g_order_len = 0;
}

static void order_push(int marker) {
    if (g_order_len < (int)(sizeof(g_order) / sizeof(g_order[0]))) {
        g_order[g_order_len++] = marker;
    }
}

static void rec_event_cb(void *user, rs_event_id ev) {
    rec *r = (rec *)user;
    r->count++;
    r->last_event = ev;
    order_push(r->marker);
}

static void rec_timer_cb(void *user) {
    rec *r = (rec *)user;
    r->count++;
    order_push(r->marker);
}

static void rec_hook_cb(void *user, const char *catalog_id) {
    rec *r = (rec *)user;
    r->count++;
    if (catalog_id) {
        snprintf(r->last_id, sizeof(r->last_id), "%s", catalog_id);
    }
    order_push(r->marker);
}

static void rec_self_unsub_cb(void *user, rs_event_id ev) {
    rec *r = (rec *)user;
    (void)ev;
    r->count++;
    if (r->h) {
        r->unsub_status = r->h->api.event_unsubscribe(r->h->api.host, r->handle);
    }
    order_push(r->marker);
}

static void noop_event_cb(void *user, rs_event_id ev) {
    (void)user;
    (void)ev;
}

/* ---- ABI and create ------------------------------------------------------ */

static void test_abi(void) {
    SimHost *h = NULL;
    CHECK_ST(sim_create(NULL, "sim.abi", 0, 0), RS_E_INVAL);
    CHECK_ST(sim_create(&h, NULL, 0, 0), RS_E_INVAL);
    CHECK(h == NULL);
    CHECK_ST(sim_create(&h, "x", 0, 0), RS_E_INVAL);
    CHECK_ST(sim_create(&h, "Bad", 0, 0), RS_E_INVAL);
    CHECK_ST(sim_create(&h, "bad space", 0, 0), RS_E_INVAL);

    h = make_host("sim.abi", 0xFFFFFFFFu, 0xFFFFFFFFu);
    if (!h) {
        return;
    }
    CHECK_INT(sizeof(rs_api), 264);
    CHECK_INT(offsetof(rs_api, host), 16);
    CHECK_INT(offsetof(rs_api, player_heal), 48);
    CHECK_INT(offsetof(rs_api, hooks_subscribe), 248);
    CHECK_INT(h->capabilities, RS_CAP_ALL_V1_0);
    CHECK_INT(h->host_flags, RS_HOST_FLAG_VALID_MASK);
    CHECK(h->phase == RS_PHASE_B);
    CHECK_ST(rs_api_check(&h->api), RS_OK);
    CHECK_ST(rs_api_check(NULL), RS_E_INVAL);

    rs_api a = h->api;
    a.magic = 0;
    CHECK_ST(rs_api_check(&a), RS_E_ABI);
    a = h->api;
    a.abi_major = 2;
    CHECK_ST(rs_api_check(&a), RS_E_ABI);
    a = h->api;
    a.size = 263;
    CHECK_ST(rs_api_check(&a), RS_E_ABI);
    a = h->api;
    a.size = 264;
    CHECK_ST(rs_api_check(&a), RS_OK);

    CHECK(h->api.log != NULL);
    CHECK(h->api.build_string != NULL);
    CHECK(h->api.phase != NULL);
    CHECK(h->api.player_heal != NULL);
    CHECK(h->api.player_set_wanted != NULL);
    CHECK(h->api.player_set_invincible != NULL);
    CHECK(h->api.player_get_position != NULL);
    CHECK(h->api.vehicle_repair != NULL);
    CHECK(h->api.vehicle_set_god != NULL);
    CHECK(h->api.vehicle_boost != NULL);
    CHECK(h->api.vehicle_remove != NULL);
    CHECK(h->api.vehicle_spawn_stock != NULL);
    CHECK(h->api.world_set_weather != NULL);
    CHECK(h->api.world_set_time != NULL);
    CHECK(h->api.world_freeze_time != NULL);
    CHECK(h->api.world_notify != NULL);
    CHECK(h->api.movement_teleport_to_waypoint != NULL);
    CHECK(h->api.ui_register_page != NULL);
    CHECK(h->api.ui_open_page != NULL);
    CHECK(h->api.config_get != NULL);
    CHECK(h->api.config_set != NULL);
    CHECK(h->api.event_subscribe != NULL);
    CHECK(h->api.event_unsubscribe != NULL);
    CHECK(h->api.timer_after != NULL);
    CHECK(h->api.timer_every != NULL);
    CHECK(h->api.timer_cancel != NULL);
    CHECK(h->api.assets_pack_active != NULL);
    CHECK(h->api.assets_pack_info != NULL);
    CHECK(h->api.hooks_subscribe != NULL);
    CHECK(h->api.hooks_unsubscribe != NULL);
    CHECK_INT(h->api.abi_major, RS_API_ABI_MAJOR);
    CHECK_INT(h->api.abi_minor, RS_API_ABI_MINOR);
    CHECK_STR(h->api.build_string(h->api.host), "01.003.001");
    CHECK(h->api.phase(h->api.host) == RS_PHASE_B);
    sim_destroy(h);

    h = make_host("sim.abi", 0, RS_HOST_FLAG_PAID_APPLIED);
    if (!h) {
        return;
    }
    CHECK(h->phase == RS_PHASE_A);
    CHECK(h->api.phase(h->api.host) == RS_PHASE_A);
    CHECK((h->api.host_flags & RS_HOST_FLAG_PAID_APPLIED) != 0u);
    CHECK((h->api.host_flags & RS_HOST_FLAG_PHASE_B) == 0u);
    sim_destroy(h);
    sim_destroy(NULL);
}

/* ---- capability / check order ------------------------------------------- */

static void test_capability_order(void) {
    rec r;
    memset(&r, 0, sizeof(r));
    SimHost *h = make_host("sim.cap", RS_CAP_PLAYER, 0u);
    if (!h) {
        return;
    }
    CHECK_ST(h->api.vehicle_repair(h->api.host), RS_E_DENIED);
    CHECK_ST(h->api.world_set_time(h->api.host, 99, 99), RS_E_DENIED);
    CHECK_ST(h->api.ui_open_page(h->api.host, "nope"), RS_E_DENIED);
    CHECK_ST(h->api.config_get(h->api.host, "k", NULL), RS_E_DENIED);
    CHECK_ST(h->api.event_subscribe(h->api.host, RS_EVENT_PLAYER_DIED, rec_event_cb, &r, NULL),
             RS_E_DENIED);
    CHECK_ST(h->api.assets_pack_active(h->api.host, "p.pack", NULL), RS_E_DENIED);
    CHECK_ST(h->api.hooks_subscribe(h->api.host, "player.damage.pre", rec_hook_cb, &r, NULL),
             RS_E_DENIED);
    CHECK_ST(h->api.player_get_position(h->api.host, NULL), RS_E_INVAL);
    CHECK_ST(h->api.player_heal(h->api.host, 1), RS_OK);
    sim_destroy(h);

    h = make_host("sim.cap", 0u, 0u);
    if (!h) {
        return;
    }
    CHECK_ST(h->api.player_get_position(h->api.host, NULL), RS_E_DENIED);
    h->api.log(h->api.host, RS_LOG_INFO, "no cap needed");
    CHECK_INT(rs_host_log_count(), 1);
    CHECK(h->api.phase(h->api.host) == RS_PHASE_A);
    sim_destroy(h);

    /* hooks: Phase A availability precedes argument validation */
    h = make_host("sim.cap", RS_CAP_HOOKS, 0u);
    if (!h) {
        return;
    }
    rs_handle sub = 0;
    CHECK_ST(h->api.hooks_subscribe(h->api.host, "Bad id", NULL, NULL, &sub), RS_E_UNSUPPORTED);
    CHECK_ST(h->api.hooks_unsubscribe(h->api.host, 12345), RS_E_UNSUPPORTED);
    sim_destroy(h);

    /* unproven typed targets: unsupported even with capability, safe mode, bad args */
    h = make_host("sim.cap", RS_CAP_VEHICLE | RS_CAP_MOVEMENT, RS_HOST_FLAG_SAFE_MODE);
    if (!h) {
        return;
    }
    CHECK_ST(h->api.vehicle_spawn_stock(h->api.host, 0), RS_E_UNSUPPORTED);
    CHECK_ST(h->api.movement_teleport_to_waypoint(h->api.host), RS_E_UNSUPPORTED);
    sim_destroy(h);
    h = make_host("sim.cap", RS_CAP_MOVEMENT, 0u);
    if (!h) {
        return;
    }
    CHECK_ST(h->api.vehicle_spawn_stock(h->api.host, 0), RS_E_DENIED);
    CHECK_ST(h->api.movement_teleport_to_waypoint(h->api.host), RS_E_UNSUPPORTED);
    sim_destroy(h);
}

/* ---- player / vehicle / world / movement -------------------------------- */

static void test_player_vehicle_world(void) {
    SimHost *h = make_host("sim.pvw", RS_CAP_ALL_V1_0, 0u);
    if (!h) {
        return;
    }
    g_pal.pos = rs_vec3{1.5f, -2.0f, 3.25f};
    rs_vec3 pos = {0.0f, 0.0f, 0.0f};
    CHECK_ST(h->api.player_get_position(h->api.host, NULL), RS_E_INVAL);
    CHECK_ST(h->api.player_get_position(h->api.host, &pos), RS_OK);
    CHECK(pos.x == 1.5f && pos.y == -2.0f && pos.z == 3.25f);

    g_pal.health = 40;
    CHECK_ST(h->api.player_heal(h->api.host, 25), RS_OK);
    CHECK_INT(g_pal.health, 65);
    CHECK_ST(h->api.player_heal(h->api.host, 10000), RS_OK);
    CHECK_INT(g_pal.health, 100);
    CHECK_ST(h->api.player_heal(h->api.host, -1), RS_E_INVAL);
    CHECK_ST(h->api.player_heal(h->api.host, 10001), RS_E_INVAL);
    CHECK_ST(h->api.player_heal(h->api.host, 0), RS_OK);
    CHECK_ST(h->api.player_set_wanted(h->api.host, 6), RS_E_INVAL);
    CHECK_ST(h->api.player_set_wanted(h->api.host, 5), RS_OK);
    CHECK_INT(g_pal.wanted, 5);
    CHECK_ST(h->api.player_set_wanted(h->api.host, 0), RS_OK);
    CHECK_ST(h->api.player_set_invincible(h->api.host, true), RS_OK);
    CHECK(g_pal.invincible);
    CHECK_ST(h->api.player_set_invincible(h->api.host, false), RS_OK);
    CHECK(!g_pal.invincible);

    g_pal.player_exists = false;
    CHECK_ST(h->api.player_heal(h->api.host, -1), RS_E_INVAL);
    CHECK_ST(h->api.player_heal(h->api.host, 5), RS_E_NOTFOUND);
    CHECK_ST(h->api.player_set_wanted(h->api.host, 1), RS_E_NOTFOUND);
    CHECK_ST(h->api.player_set_invincible(h->api.host, true), RS_E_NOTFOUND);
    CHECK_ST(h->api.player_get_position(h->api.host, &pos), RS_E_NOTFOUND);
    g_pal.player_exists = true;

    /* vehicle */
    g_pal.has_vehicle = true;
    CHECK_ST(h->api.vehicle_repair(h->api.host), RS_OK);
    CHECK_INT(g_pal.vehicle_repairs, 1);
    CHECK_ST(h->api.vehicle_set_god(h->api.host, true), RS_OK);
    CHECK(g_pal.vehicle_god);
    CHECK_ST(h->api.vehicle_boost(h->api.host), RS_OK);
    CHECK_INT(g_pal.vehicle_boosts, 1);
    g_pal.has_vehicle = false;
    CHECK_ST(h->api.vehicle_repair(h->api.host), RS_E_NOTFOUND);
    CHECK_ST(h->api.vehicle_set_god(h->api.host, false), RS_E_NOTFOUND);
    CHECK_ST(h->api.vehicle_boost(h->api.host), RS_E_NOTFOUND);
    CHECK_ST(h->api.vehicle_remove(h->api.host), RS_E_NOTFOUND);
    g_pal.has_vehicle = true;
    CHECK_ST(h->api.vehicle_remove(h->api.host), RS_OK);
    CHECK(!g_pal.has_vehicle);
    CHECK(!g_pal.vehicle_god);
    CHECK_ST(h->api.vehicle_spawn_stock(h->api.host, 123), RS_E_UNSUPPORTED);

    /* world */
    CHECK_ST(h->api.world_set_weather(h->api.host, 15), RS_OK);
    CHECK_INT(g_pal.weather_id, 15);
    CHECK_ST(h->api.world_set_weather(h->api.host, 16), RS_E_INVAL);
    CHECK_ST(h->api.world_set_time(h->api.host, 23, 59), RS_OK);
    CHECK_INT(g_pal.hour, 23);
    CHECK_INT(g_pal.minute, 59);
    CHECK_ST(h->api.world_set_time(h->api.host, 24, 0), RS_E_INVAL);
    CHECK_ST(h->api.world_set_time(h->api.host, 0, 60), RS_E_INVAL);
    CHECK_ST(h->api.world_freeze_time(h->api.host, true), RS_OK);
    CHECK(g_pal.time_frozen);
    CHECK_ST(h->api.world_freeze_time(h->api.host, false), RS_OK);
    CHECK(!g_pal.time_frozen);
    CHECK_ST(h->api.world_notify(h->api.host, NULL), RS_E_INVAL);
    char text512[513];
    memset(text512, 'a', 512);
    text512[512] = '\0';
    char text513[514];
    memset(text513, 'b', 513);
    text513[513] = '\0';
    CHECK_ST(h->api.world_notify(h->api.host, text513), RS_E_INVAL);
    CHECK_ST(h->api.world_notify(h->api.host, text512), RS_OK);
    CHECK(g_pal.notify_set);
    CHECK_INT(strlen(g_pal.last_notify), 512);
    CHECK_ST(h->api.world_notify(h->api.host, "caf\xc3\xa9"), RS_OK);
    CHECK_STR(g_pal.last_notify, "caf\xc3\xa9");
    CHECK_ST(h->api.world_notify(h->api.host, "\xff\xfe"), RS_E_INVAL);
    CHECK_ST(h->api.world_notify(h->api.host, ""), RS_OK);
    CHECK_STR(g_pal.last_notify, "");
    rs_host_set_weather_count(0u);
    CHECK_ST(h->api.world_set_weather(h->api.host, 0), RS_E_UNSUPPORTED);
    CHECK_ST(h->api.world_set_weather(h->api.host, 999), RS_E_UNSUPPORTED);
    rs_host_set_weather_count(16u);

    /* movement */
    CHECK_ST(h->api.movement_teleport_to_waypoint(h->api.host), RS_E_UNSUPPORTED);
    sim_destroy(h);
}

/* ---- UI ----------------------------------------------------------------- */

static void test_ui(void) {
    SimHost *h = make_host("sim.ui", RS_CAP_UI | RS_CAP_CONFIG, 0u);
    if (!h) {
        return;
    }
    CHECK_ST(rs_host_add_config_bool("opt", true, true), RS_OK);
    CHECK_ST(rs_host_add_config_int("amount", true, 2, true, 0, true, 10, true, 1), RS_OK);
    const char *mode_choices[] = {"low", "high"};
    CHECK_ST(rs_host_add_config_choice("mode", mode_choices, 2, "low"), RS_OK);

    const char *choice_labels[] = {"Low", "High"};
    rs_ui_item items[6];
    memset(items, 0, sizeof(items));
    items[0] = mk_item(RS_UI_ITEM_SUBMENU, "open_sub", "Open Sub");
    items[0].submenu_id = "subpage";
    items[1] = mk_item(RS_UI_ITEM_TOGGLE, "toggle", "Toggle");
    items[1].value_key = "opt";
    items[2] = mk_item(RS_UI_ITEM_NUMBER, "number", "Number");
    items[2].value_key = "amount";
    items[2].min_value = 0.0;
    items[2].max_value = 10.0;
    items[2].step = 1.0;
    items[3] = mk_item(RS_UI_ITEM_CHOICE, "choice", "Choice");
    items[3].value_key = "mode";
    items[3].choices = choice_labels;
    items[3].choice_count = 2;
    items[4] = mk_item(RS_UI_ITEM_ACTION, "action", "Action");
    items[5] = mk_item(RS_UI_ITEM_INFO, "info", "Info");
    items[5].help = "help text";
    rs_ui_page main_page = mk_page("main", "Main Page", items, 6);
    rs_handle hmain = 0;
    CHECK_ST(h->api.ui_register_page(h->api.host, &main_page, &hmain), RS_OK);
    CHECK(hmain != 0);
    CHECK_INT(rs_host_page_count(), 1);
    CHECK_STR(rs_host_page_id(0), "main");
    CHECK_STR(rs_host_page_title(0), "Main Page");
    CHECK_INT(rs_host_page_item_count(0), 6);
    CHECK_INT(rs_host_page_item_type(0, 0), RS_UI_ITEM_SUBMENU);
    CHECK_STR(rs_host_page_item_submenu(0, 0), "subpage");
    CHECK_STR(rs_host_page_item_value_key(0, 1), "opt");
    CHECK_STR(rs_host_page_item_value_key(0, 2), "amount");
    double n_min = 0.0, n_max = 0.0, n_step = 0.0;
    CHECK(rs_host_page_item_number(0, 2, &n_min, &n_max, &n_step));
    CHECK(n_min == 0.0 && n_max == 10.0 && n_step == 1.0);
    CHECK_INT(rs_host_page_item_choice_count(0, 3), 2);
    CHECK_STR(rs_host_page_item_choice(0, 3, 0), "Low");
    CHECK_STR(rs_host_page_item_choice(0, 3, 1), "High");
    CHECK_STR(rs_host_page_item_help(0, 5), "help text");

    /* deep copy: source strings changed right after registration */
    char *title_buf = (char *)malloc(16);
    char *label_buf = (char *)malloc(16);
    CHECK(title_buf != NULL && label_buf != NULL);
    if (title_buf && label_buf) {
        strcpy(title_buf, "Sub Page");
        strcpy(label_buf, "Sub Label");
        rs_ui_item sub_items[1];
        memset(sub_items, 0, sizeof(sub_items));
        sub_items[0] = mk_item(RS_UI_ITEM_ACTION, "go", label_buf);
        rs_ui_page sub_page = mk_page("subpage", title_buf, sub_items, 1);
        rs_handle hsub = 0;
        CHECK_ST(h->api.ui_register_page(h->api.host, &sub_page, &hsub), RS_OK);
        title_buf[0] = 'X';
        label_buf[0] = 'Y';
        CHECK_STR(rs_host_page_title(1), "Sub Page");
        CHECK_STR(rs_host_page_item_label(1, 0), "Sub Label");
        free(title_buf);
        free(label_buf);
    }
    CHECK_INT(rs_host_page_count(), 2);
    CHECK_ST(h->api.ui_open_page(h->api.host, "main"), RS_OK);
    CHECK_INT(rs_host_active_page(), 0);
    CHECK_ST(h->api.ui_open_page(h->api.host, "subpage"), RS_OK);
    CHECK_INT(rs_host_active_page(), 1);
    CHECK_ST(h->api.ui_open_page(h->api.host, "missing"), RS_E_NOTFOUND);
    CHECK_ST(h->api.ui_open_page(h->api.host, "Bad"), RS_E_INVAL);
    CHECK_ST(h->api.ui_open_page(h->api.host, NULL), RS_E_INVAL);

    /* descriptor rejection cases */
    char long65[66];
    memset(long65, 'a', 65);
    long65[65] = '\0';
    char long513[514];
    memset(long513, 'a', 513);
    long513[513] = '\0';
    const char *ch2[2] = {"a", "b"};
    const char *ch_dup[2] = {"a", "a"};
    const char *ch17[17] = {"c0", "c1", "c2", "c3", "c4", "c5", "c6", "c7", "c8",
                            "c9", "c10", "c11", "c12", "c13", "c14", "c15", "c16"};
    const char *ch_long[2] = {long65, "ok"};
    rs_handle dummy = 0;
    const uint32_t baseline = rs_host_page_count();

    rs_ui_item b[2];
    b[0] = mk_item(RS_UI_ITEM_ACTION, "act", "Act");
    b[1] = mk_item(RS_UI_ITEM_INFO, "info", "Info");
    rs_ui_page q = mk_page("p1", "Page One", b, 2);
    CHECK_ST(h->api.ui_register_page(h->api.host, NULL, &dummy), RS_E_INVAL);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, NULL), RS_E_INVAL);
    q.size = 0;
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    q = mk_page("p1", "Page One", b, 2);
    q.flags = 1;
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    q = mk_page("p1", NULL, b, 2);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    q = mk_page("p1", "", b, 2);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    q = mk_page("p1", long65, b, 2);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    q = mk_page("Bad", "Page One", b, 2);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    q = mk_page("p1", "Page One", b, 2);
    q.id = NULL;
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    q = mk_page("p1", "Page One", b, 2);
    q.item_count = 65;
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    q = mk_page("p1", "Page One", NULL, 1);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    q = mk_page("main", "Duplicate", b, 2);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);

    rs_ui_item it;
    b[0] = mk_item(RS_UI_ITEM_ACTION, "act", "Act");
    b[1] = mk_item(RS_UI_ITEM_INFO, "info", "Info");
    b[0].size = 0;
    q = mk_page("p1", "Page One", b, 2);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    b[0] = mk_item(RS_UI_ITEM_ACTION, "act", "Act");
    b[0].flags = 1;
    q = mk_page("p1", "Page One", b, 2);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    b[0] = mk_item(RS_UI_ITEM_ACTION, "act", "Act");
    b[0].type = (rs_ui_item_type)99;
    q = mk_page("p1", "Page One", b, 2);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    b[0] = mk_item(RS_UI_ITEM_ACTION, "Bad", "Act");
    q = mk_page("p1", "Page One", b, 2);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    b[0] = mk_item(RS_UI_ITEM_ACTION, "act", "Act");
    b[1] = mk_item(RS_UI_ITEM_INFO, "act", "Info");
    q = mk_page("p1", "Page One", b, 2);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    b[0] = mk_item(RS_UI_ITEM_ACTION, "act", NULL);
    b[1] = mk_item(RS_UI_ITEM_INFO, "info", "Info");
    q = mk_page("p1", "Page One", b, 2);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    b[0] = mk_item(RS_UI_ITEM_ACTION, "act", "");
    q = mk_page("p1", "Page One", b, 2);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    b[0] = mk_item(RS_UI_ITEM_ACTION, "act", long65);
    q = mk_page("p1", "Page One", b, 2);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    b[0] = mk_item(RS_UI_ITEM_INFO, "act", "Act");
    b[0].help = long513;
    q = mk_page("p1", "Page One", b, 2);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);

    /* submenu */
    it = mk_item(RS_UI_ITEM_SUBMENU, "sub", "Sub");
    b[0] = it;
    b[1] = mk_item(RS_UI_ITEM_INFO, "info", "Info");
    q = mk_page("p1", "Page One", b, 1);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    it = mk_item(RS_UI_ITEM_SUBMENU, "sub", "Sub");
    it.submenu_id = "Bad Id";
    b[0] = it;
    q = mk_page("p1", "Page One", b, 1);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    it = mk_item(RS_UI_ITEM_SUBMENU, "sub", "Sub");
    it.submenu_id = "subpage";
    it.choices = ch2;
    it.choice_count = 2;
    b[0] = it;
    q = mk_page("p1", "Page One", b, 1);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    it = mk_item(RS_UI_ITEM_SUBMENU, "sub", "Sub");
    it.submenu_id = "subpage";
    it.value_key = "opt";
    b[0] = it;
    q = mk_page("p1", "Page One", b, 1);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);

    /* toggle */
    it = mk_item(RS_UI_ITEM_TOGGLE, "t", "Toggle");
    it.submenu_id = "subpage";
    b[0] = it;
    q = mk_page("p1", "Page One", b, 1);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    it = mk_item(RS_UI_ITEM_TOGGLE, "t", "Toggle");
    it.value_key = "missing";
    b[0] = it;
    q = mk_page("p1", "Page One", b, 1);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    it = mk_item(RS_UI_ITEM_TOGGLE, "t", "Toggle");
    it.value_key = "Bad Key";
    b[0] = it;
    q = mk_page("p1", "Page One", b, 1);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    it = mk_item(RS_UI_ITEM_TOGGLE, "t", "Toggle");
    it.choices = ch2;
    it.choice_count = 2;
    b[0] = it;
    q = mk_page("p1", "Page One", b, 1);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);

    /* number */
    it = mk_item(RS_UI_ITEM_NUMBER, "n", "Number");
    it.min_value = 5.0;
    it.max_value = 1.0;
    it.step = 1.0;
    b[0] = it;
    q = mk_page("p1", "Page One", b, 1);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    it = mk_item(RS_UI_ITEM_NUMBER, "n", "Number");
    it.step = 0.0;
    b[0] = it;
    q = mk_page("p1", "Page One", b, 1);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    it = mk_item(RS_UI_ITEM_NUMBER, "n", "Number");
    it.step = -1.0;
    b[0] = it;
    q = mk_page("p1", "Page One", b, 1);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    it = mk_item(RS_UI_ITEM_NUMBER, "n", "Number");
    it.min_value = NAN;
    it.max_value = 1.0;
    it.step = 1.0;
    b[0] = it;
    q = mk_page("p1", "Page One", b, 1);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    it = mk_item(RS_UI_ITEM_NUMBER, "n", "Number");
    it.max_value = INFINITY;
    it.step = 1.0;
    b[0] = it;
    q = mk_page("p1", "Page One", b, 1);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);

    /* choice */
    it = mk_item(RS_UI_ITEM_CHOICE, "c", "Choice");
    b[0] = it;
    q = mk_page("p1", "Page One", b, 1);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    it = mk_item(RS_UI_ITEM_CHOICE, "c", "Choice");
    it.choices = ch2;
    it.choice_count = 1;
    b[0] = it;
    q = mk_page("p1", "Page One", b, 1);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    it = mk_item(RS_UI_ITEM_CHOICE, "c", "Choice");
    it.choices = ch17;
    it.choice_count = 17;
    b[0] = it;
    q = mk_page("p1", "Page One", b, 1);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    it = mk_item(RS_UI_ITEM_CHOICE, "c", "Choice");
    it.choices = ch_dup;
    it.choice_count = 2;
    b[0] = it;
    q = mk_page("p1", "Page One", b, 1);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    it = mk_item(RS_UI_ITEM_CHOICE, "c", "Choice");
    it.choices = ch_long;
    it.choice_count = 2;
    b[0] = it;
    q = mk_page("p1", "Page One", b, 1);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);

    /* action/info restrictions */
    it = mk_item(RS_UI_ITEM_ACTION, "a", "Action");
    it.value_key = "opt";
    b[0] = it;
    q = mk_page("p1", "Page One", b, 1);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    it = mk_item(RS_UI_ITEM_INFO, "i", "Info");
    it.submenu_id = "subpage";
    b[0] = it;
    q = mk_page("p1", "Page One", b, 1);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    it = mk_item(RS_UI_ITEM_ACTION, "a", "Action");
    it.choices = ch2;
    it.choice_count = 2;
    b[0] = it;
    q = mk_page("p1", "Page One", b, 1);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_INVAL);
    CHECK_INT(rs_host_page_count(), baseline);

    /* page quota: fill to 16, then NOMEM */
    for (int i = (int)rs_host_page_count(); i < (int)RS_SIM_MAX_PAGES; i++) {
        char idbuf[16];
        snprintf(idbuf, sizeof(idbuf), "pg%d", i);
        char idstore[16];
        memcpy(idstore, idbuf, sizeof(idstore));
        b[0] = mk_item(RS_UI_ITEM_ACTION, "act", "Act");
        b[1] = mk_item(RS_UI_ITEM_ACTION, "act2", "Act2");
        rs_ui_page fill = mk_page(idstore, "Fill Page", b, 2);
        CHECK_ST(h->api.ui_register_page(h->api.host, &fill, &dummy), RS_OK);
    }
    CHECK_INT(rs_host_page_count(), RS_SIM_MAX_PAGES);
    b[0] = mk_item(RS_UI_ITEM_ACTION, "act", "Act");
    b[1] = mk_item(RS_UI_ITEM_ACTION, "act2", "Act2");
    q = mk_page("overflow", "Overflow", b, 2);
    CHECK_ST(h->api.ui_register_page(h->api.host, &q, &dummy), RS_E_NOMEM);
    sim_destroy(h);
}

/* ---- config ------------------------------------------------------------- */

static void test_config(void) {
    const char *choices3[] = {"low", "med", "high"};
    const char *choices_dup[] = {"a", "a"};
    const char *choices_one[] = {"only"};
    const char *choices_none[2] = {NULL, "b"};
    SimHost *h = make_host("cfg.mod", RS_CAP_CONFIG, 0u);
    if (!h) {
        return;
    }
    CHECK_ST(rs_host_add_config_bool("b_on", true, true), RS_OK);
    CHECK_ST(rs_host_add_config_bool("b_nodef", false, false), RS_OK);
    CHECK_ST(rs_host_add_config_int("i_step", true, 4, true, 0, true, 10, true, 2), RS_OK);
    CHECK_ST(rs_host_add_config_int("i_nodef", false, 0, false, 0, false, 0, false, 0), RS_OK);
    CHECK_ST(rs_host_add_config_float("f", true, 0.5, true, 0.0, true, 1.0, true, 0.25), RS_OK);
    CHECK_ST(rs_host_add_config_string("s", true, "abc", 8), RS_OK);
    CHECK_ST(rs_host_add_config_string("s_nodef", false, NULL, 4), RS_OK);
    CHECK_ST(rs_host_add_config_choice("c", choices3, 3, "med"), RS_OK);
    CHECK_ST(rs_host_add_config_choice("c_nodef", choices3, 3, NULL), RS_OK);
    const uint32_t base_count = rs_host_config_count();
    CHECK_INT(base_count, 9);
    CHECK_STR(rs_host_config_full_key("b_on"), "mod.cfg.mod.b_on");
    CHECK(rs_host_config_full_key("missing") == NULL);
    CHECK(rs_host_config_full_key("b_on") != NULL);

    /* invalid schema additions must not consume slots */
    CHECK_ST(rs_host_add_config_bool("b_on", false, false), RS_E_INVAL);
    CHECK_ST(rs_host_add_config_bool("Bad", false, false), RS_E_INVAL);
    CHECK_ST(rs_host_add_config_bool("", false, false), RS_E_INVAL);
    CHECK_ST(rs_host_add_config_bool(NULL, false, false), RS_E_INVAL);
    CHECK_ST(rs_host_add_config_int("i_bad1", false, 0, false, 0, false, 0, true, 0), RS_E_INVAL);
    CHECK_ST(rs_host_add_config_int("i_bad2", false, 0, true, 5, true, 2, false, 0), RS_E_INVAL);
    CHECK_ST(rs_host_add_config_int("i_bad3", true, 3, true, 0, true, 10, true, 2), RS_E_INVAL);
    CHECK_ST(rs_host_add_config_float("f_bad1", false, 0.0, false, 0.0, false, 0.0, true, 0.0), RS_E_INVAL);
    CHECK_ST(rs_host_add_config_float("f_bad2", false, 0.0, false, 0.0, false, 0.0, true, -1.0), RS_E_INVAL);
    CHECK_ST(rs_host_add_config_float("f_bad3", true, NAN, false, 0.0, false, 0.0, false, 0.0), RS_E_INVAL);
    CHECK_ST(rs_host_add_config_float("f_bad4", true, 0.6, true, 0.0, true, 1.0, true, 0.25), RS_E_INVAL);
    CHECK_ST(rs_host_add_config_float("f_bad5", false, 0.0, true, 2.0, true, 1.0, false, 0.0), RS_E_INVAL);
    CHECK_ST(rs_host_add_config_string("s_bad1", false, NULL, 0), RS_E_INVAL);
    CHECK_ST(rs_host_add_config_string("s_bad2", false, NULL, 257), RS_E_INVAL);
    CHECK_ST(rs_host_add_config_string("s_bad3", true, NULL, 4), RS_E_INVAL);
    CHECK_ST(rs_host_add_config_string("s_bad4", true, "123456789", 8), RS_E_INVAL);
    CHECK_ST(rs_host_add_config_string("s_bad5", true, "\xff", 8), RS_E_INVAL);
    CHECK_ST(rs_host_add_config_choice("c_bad1", NULL, 2, NULL), RS_E_INVAL);
    CHECK_ST(rs_host_add_config_choice("c_bad2", choices_one, 1, NULL), RS_E_INVAL);
    CHECK_ST(rs_host_add_config_choice("c_bad3", choices_dup, 2, NULL), RS_E_INVAL);
    CHECK_ST(rs_host_add_config_choice("c_bad4", choices_none, 2, NULL), RS_E_INVAL);
    CHECK_ST(rs_host_add_config_choice("c_bad5", choices3, 3, "zero"), RS_E_INVAL);
    CHECK_ST(rs_host_add_config_choice("c_bad6", choices3, 17, NULL), RS_E_INVAL);
    CHECK_INT(rs_host_config_count(), base_count);

    rs_value v;
    rs_value out;
    memset(&v, 0, sizeof(v));
    memset(&out, 0, sizeof(out));
    CHECK_ST(h->api.config_get(h->api.host, "b_on", &out), RS_OK);
    CHECK_INT(out.type, RS_VALUE_BOOL);
    CHECK(out.as.b == true);
    v = bool_value(false);
    CHECK_ST(h->api.config_set(h->api.host, "b_on", &v), RS_OK);
    memset(&out, 0, sizeof(out));
    CHECK_ST(h->api.config_get(h->api.host, "b_on", &out), RS_OK);
    CHECK(out.as.b == false);
    v = int_value(1);
    CHECK_ST(h->api.config_set(h->api.host, "b_on", &v), RS_E_INVAL);

    CHECK_ST(h->api.config_get(h->api.host, "b_nodef", &out), RS_E_NOTFOUND);
    v = bool_value(true);
    CHECK_ST(h->api.config_set(h->api.host, "b_nodef", &v), RS_OK);
    CHECK_ST(h->api.config_get(h->api.host, "b_nodef", &out), RS_OK);
    CHECK(out.as.b == true);

    CHECK_ST(h->api.config_get(h->api.host, "i_step", &out), RS_OK);
    CHECK_INT(out.type, RS_VALUE_INT);
    CHECK_INT(out.as.i, 4);
    v = int_value(6);
    CHECK_ST(h->api.config_set(h->api.host, "i_step", &v), RS_OK);
    v = int_value(5);
    CHECK_ST(h->api.config_set(h->api.host, "i_step", &v), RS_E_INVAL);
    v = int_value(-2);
    CHECK_ST(h->api.config_set(h->api.host, "i_step", &v), RS_E_INVAL);
    v = int_value(12);
    CHECK_ST(h->api.config_set(h->api.host, "i_step", &v), RS_E_INVAL);
    v = float_value(6.0);
    CHECK_ST(h->api.config_set(h->api.host, "i_step", &v), RS_E_INVAL);
    CHECK_ST(h->api.config_get(h->api.host, "i_step", &out), RS_OK);
    CHECK_INT(out.as.i, 6);
    CHECK_ST(h->api.config_get(h->api.host, "i_nodef", &out), RS_E_NOTFOUND);
    v = int_value(-7);
    CHECK_ST(h->api.config_set(h->api.host, "i_nodef", &v), RS_OK);
    CHECK_ST(h->api.config_get(h->api.host, "i_nodef", &out), RS_OK);
    CHECK_INT(out.as.i, -7);

    CHECK_ST(h->api.config_get(h->api.host, "f", &out), RS_OK);
    CHECK_INT(out.type, RS_VALUE_FLOAT);
    CHECK(out.as.f == 0.5);
    v = float_value(0.75);
    CHECK_ST(h->api.config_set(h->api.host, "f", &v), RS_OK);
    v = float_value(0.8);
    CHECK_ST(h->api.config_set(h->api.host, "f", &v), RS_E_INVAL);
    v = float_value(2.0);
    CHECK_ST(h->api.config_set(h->api.host, "f", &v), RS_E_INVAL);
    v = int_value(1);
    CHECK_ST(h->api.config_set(h->api.host, "f", &v), RS_E_INVAL);
    v = float_value(NAN);
    CHECK_ST(h->api.config_set(h->api.host, "f", &v), RS_E_INVAL);

    CHECK_ST(h->api.config_get(h->api.host, "s", &out), RS_OK);
    CHECK_INT(out.type, RS_VALUE_STRING);
    CHECK_STR(out.str, "abc");
    CHECK_INT(out.str_len, 3);
    v = str_value("12345678");
    CHECK_ST(h->api.config_set(h->api.host, "s", &v), RS_OK);
    v = str_value("123456789");
    CHECK_ST(h->api.config_set(h->api.host, "s", &v), RS_E_INVAL);
    v = str_value("");
    v.str_len = 0;
    CHECK_ST(h->api.config_set(h->api.host, "s", &v), RS_OK);
    /* embedded NUL inside str_len */
    memset(&v, 0, sizeof(v));
    v.type = RS_VALUE_STRING;
    v.str_len = 3;
    memcpy(v.str, "ab\0c", 4);
    CHECK_ST(h->api.config_set(h->api.host, "s", &v), RS_E_INVAL);
    /* missing terminator at str_len */
    memset(&v, 0, sizeof(v));
    v.type = RS_VALUE_STRING;
    v.str_len = 3;
    memcpy(v.str, "abcX", 4);
    CHECK_ST(h->api.config_set(h->api.host, "s", &v), RS_E_INVAL);
    /* invalid UTF-8 */
    memset(&v, 0, sizeof(v));
    v.type = RS_VALUE_STRING;
    v.str_len = 2;
    v.str[0] = (char)0xff;
    v.str[1] = (char)0xfe;
    v.str[2] = '\0';
    CHECK_ST(h->api.config_set(h->api.host, "s", &v), RS_E_INVAL);
    /* str_len above the frozen cap (but byte array cannot be addressed past 256)
       and wrong type */
    memset(&v, 0, sizeof(v));
    v.type = RS_VALUE_INT;
    v.as.i = 1;
    CHECK_ST(h->api.config_set(h->api.host, "s", &v), RS_E_INVAL);
    v = str_value("typed");
    CHECK_ST(h->api.config_set(h->api.host, "s", &v), RS_OK);
    CHECK_ST(h->api.config_get(h->api.host, "s", &out), RS_OK);
    CHECK_STR(out.str, "typed");

    CHECK_ST(h->api.config_get(h->api.host, "s_nodef", &out), RS_E_NOTFOUND);
    v = str_value("hi");
    CHECK_ST(h->api.config_set(h->api.host, "s_nodef", &v), RS_OK);
    CHECK_ST(h->api.config_get(h->api.host, "s_nodef", &out), RS_OK);
    CHECK_STR(out.str, "hi");

    CHECK_ST(h->api.config_get(h->api.host, "c", &out), RS_OK);
    CHECK_STR(out.str, "med");
    v = str_value("low");
    CHECK_ST(h->api.config_set(h->api.host, "c", &v), RS_OK);
    CHECK_ST(h->api.config_get(h->api.host, "c", &out), RS_OK);
    CHECK_STR(out.str, "low");
    v = str_value("bad");
    CHECK_ST(h->api.config_set(h->api.host, "c", &v), RS_E_INVAL);
    v = int_value(1);
    CHECK_ST(h->api.config_set(h->api.host, "c", &v), RS_E_INVAL);

    CHECK_ST(h->api.config_get(h->api.host, "missing", &out), RS_E_NOTFOUND);
    v = bool_value(true);
    CHECK_ST(h->api.config_set(h->api.host, "missing", &v), RS_E_NOTFOUND);
    CHECK_ST(h->api.config_get(h->api.host, "Bad", &out), RS_E_INVAL);
    CHECK_ST(h->api.config_get(h->api.host, NULL, &out), RS_E_INVAL);
    CHECK_ST(h->api.config_get(h->api.host, "b_on", NULL), RS_E_INVAL);
    CHECK_ST(h->api.config_set(h->api.host, "b_nodef", NULL), RS_E_INVAL);
    CHECK_ST(h->api.config_set(h->api.host, NULL, &v), RS_E_INVAL);
    sim_destroy(h);

    /* full capacity */
    h = make_host("cfg.full", RS_CAP_CONFIG, 0u);
    if (!h) {
        return;
    }
    for (int i = 0; i < (int)RS_SIM_MAX_CONFIG_KEYS; i++) {
        char kbuf[16];
        snprintf(kbuf, sizeof(kbuf), "k%d", i);
        CHECK_ST(rs_host_add_config_bool(kbuf, true, false), RS_OK);
    }
    CHECK_ST(rs_host_add_config_bool("k16", true, false), RS_E_NOMEM);
    CHECK_INT(rs_host_config_count(), RS_SIM_MAX_CONFIG_KEYS);
    sim_destroy(h);
}

/* ---- events and timers --------------------------------------------------- */

static void test_events(void) {
    order_reset();
    SimHost *h = make_host("ev.mod", RS_CAP_EVENTS, 0u);
    if (!h) {
        return;
    }
    rec r1, r2, r3;
    memset(&r1, 0, sizeof(r1));
    memset(&r2, 0, sizeof(r2));
    memset(&r3, 0, sizeof(r3));
    r1.marker = 1;
    r2.marker = 2;
    r3.marker = 3;
    rs_handle s1 = 0, s2 = 0, s3 = 0;
    CHECK_ST(h->api.event_subscribe(h->api.host, (rs_event_id)-1, rec_event_cb, &r1, &s1), RS_E_INVAL);
    CHECK_ST(h->api.event_subscribe(h->api.host, RS_EVENT_COUNT, rec_event_cb, &r1, &s1), RS_E_INVAL);
    CHECK_ST(h->api.event_subscribe(h->api.host, RS_EVENT_PLAYER_DIED, NULL, &r1, &s1), RS_E_INVAL);
    CHECK_ST(h->api.event_subscribe(h->api.host, RS_EVENT_PLAYER_DIED, rec_event_cb, &r1, NULL),
             RS_E_INVAL);
    CHECK_ST(h->api.event_subscribe(h->api.host, RS_EVENT_PLAYER_DIED, rec_event_cb, &r1, &s1), RS_OK);
    CHECK_ST(h->api.event_subscribe(h->api.host, RS_EVENT_PLAYER_DIED, rec_event_cb, &r2, &s2), RS_OK);
    CHECK(s1 != s2 && s1 != 0 && s2 != 0);
    CHECK_INT(rs_host_emit_event(RS_EVENT_VEHICLE_ENTERED), 0);
    CHECK_INT(rs_host_emit_event((rs_event_id)-1), 0);
    CHECK_INT(rs_host_emit_event(RS_EVENT_COUNT), 0);
    CHECK_INT(rs_host_emit_event(RS_EVENT_PLAYER_DIED), 2);
    CHECK_INT(g_order_len, 2);
    CHECK_INT(g_order[0], 1);
    CHECK_INT(g_order[1], 2);
    CHECK_INT(r1.count, 1);
    CHECK_INT(r2.count, 1);
    CHECK(r1.last_event == RS_EVENT_PLAYER_DIED && r2.last_event == RS_EVENT_PLAYER_DIED);
    CHECK_ST(h->api.event_subscribe(h->api.host, RS_EVENT_PLAYER_DIED, rec_event_cb, &r3, &s3), RS_OK);
    CHECK_INT(rs_host_emit_event(RS_EVENT_PLAYER_DIED), 3);
    CHECK_INT(g_order_len, 5);
    CHECK_INT(g_order[2], 1);
    CHECK_INT(g_order[3], 2);
    CHECK_INT(g_order[4], 3);
    CHECK_ST(h->api.event_unsubscribe(h->api.host, s2), RS_OK);
    order_reset();
    CHECK_INT(rs_host_emit_event(RS_EVENT_PLAYER_DIED), 2);
    CHECK_INT(g_order_len, 2);
    CHECK_INT(g_order[0], 1);
    CHECK_INT(g_order[1], 3);
    CHECK_ST(h->api.event_unsubscribe(h->api.host, s2), RS_E_NOTFOUND);
    CHECK_ST(h->api.event_unsubscribe(h->api.host, 9999), RS_E_NOTFOUND);
    CHECK_ST(h->api.event_unsubscribe(h->api.host, 0), RS_E_NOTFOUND);
    sim_destroy(h);

    /* self-unsubscribe during emit */
    h = make_host("ev.self", RS_CAP_EVENTS, 0u);
    if (!h) {
        return;
    }
    rec self, other;
    memset(&self, 0, sizeof(self));
    memset(&other, 0, sizeof(other));
    self.marker = 5;
    other.marker = 6;
    self.h = h;
    rs_handle hs = 0, ho = 0;
    CHECK_ST(h->api.event_subscribe(h->api.host, RS_EVENT_MENU_OPEN, rec_self_unsub_cb, &self, &hs),
             RS_OK);
    self.handle = hs;
    CHECK_ST(h->api.event_subscribe(h->api.host, RS_EVENT_MENU_OPEN, rec_event_cb, &other, &ho), RS_OK);
    order_reset();
    CHECK_INT(rs_host_emit_event(RS_EVENT_MENU_OPEN), 2);
    CHECK_INT(self.unsub_status, RS_OK);
    CHECK_INT(g_order_len, 2);
    CHECK_INT(g_order[0], 5);
    CHECK_INT(g_order[1], 6);
    order_reset();
    CHECK_INT(rs_host_emit_event(RS_EVENT_MENU_OPEN), 1);
    CHECK_INT(g_order_len, 1);
    CHECK_INT(g_order[0], 6);
    sim_destroy(h);

    /* subscription quota */
    h = make_host("ev.max", RS_CAP_EVENTS, 0u);
    if (!h) {
        return;
    }
    rs_handle handles[RS_SIM_MAX_EVENT_SUBS];
    for (uint32_t i = 0; i < RS_SIM_MAX_EVENT_SUBS; i++) {
        CHECK_ST(h->api.event_subscribe(h->api.host, RS_EVENT_PLAYER_DIED, noop_event_cb, NULL,
                                        &handles[i]),
                 RS_OK);
    }
    rs_handle extra = 0;
    CHECK_ST(h->api.event_subscribe(h->api.host, RS_EVENT_PLAYER_DIED, noop_event_cb, NULL, &extra),
             RS_E_NOMEM);
    CHECK_ST(h->api.event_unsubscribe(h->api.host, handles[0]), RS_OK);
    CHECK_ST(h->api.event_subscribe(h->api.host, RS_EVENT_PLAYER_DIED, noop_event_cb, NULL, &extra),
             RS_OK);
    sim_destroy(h);
}

static void test_timers(void) {
    order_reset();
    SimHost *h = make_host("tm.mod", RS_CAP_EVENTS, 0u);
    if (!h) {
        return;
    }
    rec after_rec, every_rec, o1, o2, o3;
    memset(&after_rec, 0, sizeof(after_rec));
    memset(&every_rec, 0, sizeof(every_rec));
    memset(&o1, 0, sizeof(o1));
    memset(&o2, 0, sizeof(o2));
    memset(&o3, 0, sizeof(o3));
    after_rec.marker = 10;
    every_rec.marker = 11;
    o1.marker = 21;
    o2.marker = 22;
    o3.marker = 23;
    rs_handle t = 0;
    CHECK_ST(h->api.timer_after(h->api.host, 49, rec_timer_cb, &after_rec, &t), RS_E_INVAL);
    CHECK_ST(h->api.timer_after(h->api.host, 86400001, rec_timer_cb, &after_rec, &t), RS_E_INVAL);
    CHECK_ST(h->api.timer_after(h->api.host, 100, NULL, &after_rec, &t), RS_E_INVAL);
    CHECK_ST(h->api.timer_after(h->api.host, 100, rec_timer_cb, &after_rec, NULL), RS_E_INVAL);
    CHECK_ST(h->api.timer_every(h->api.host, 49, rec_timer_cb, &every_rec, &t), RS_E_INVAL);
    CHECK_ST(h->api.timer_every(h->api.host, 100, NULL, &every_rec, &t), RS_E_INVAL);
    CHECK_INT(rs_host_timer_count(), 0);
    CHECK_ST(h->api.timer_after(h->api.host, 100, rec_timer_cb, &after_rec, &t), RS_OK);
    rs_handle after_handle = t;
    CHECK_INT(sim_tick(h, 99), 0);
    CHECK_INT(sim_tick(h, 1), 1);
    CHECK_INT(after_rec.count, 1);
    CHECK_INT(h->clock_ms, 100);
    CHECK_INT(sim_tick(h, 100), 0);
    CHECK_ST(h->api.timer_cancel(h->api.host, after_handle), RS_E_NOTFOUND);
    CHECK_ST(h->api.timer_cancel(h->api.host, 9999), RS_E_NOTFOUND);
    CHECK_INT(rs_host_timer_count(), 0);

    CHECK_ST(h->api.timer_every(h->api.host, 100, rec_timer_cb, &every_rec, &t), RS_OK);
    rs_handle every_handle = t;
    CHECK_INT(sim_tick(h, 99), 0);
    CHECK_INT(sim_tick(h, 1), 1);
    CHECK_INT(every_rec.count, 1);
    CHECK_INT(h->clock_ms, 300);
    CHECK_INT(sim_tick(h, 50), 0);
    CHECK_INT(sim_tick(h, 50), 1);
    CHECK_INT(every_rec.count, 2);
    CHECK_INT(sim_tick(h, 100), 1);
    CHECK_INT(every_rec.count, 3);
    CHECK_INT(h->clock_ms, 500);
    /* catch-up: due at 500, 600, 700 all within clock 750 */
    CHECK_INT(sim_tick(h, 350), 3);
    CHECK_INT(every_rec.count, 6);
    CHECK_ST(h->api.timer_cancel(h->api.host, every_handle), RS_OK);
    CHECK_INT(sim_tick(h, 100), 0);
    CHECK_ST(h->api.timer_cancel(h->api.host, every_handle), RS_E_NOTFOUND);
    sim_destroy(h);

    /* due-time then handle order; repeating only fires again */
    order_reset();
    h = make_host("tm.order", RS_CAP_EVENTS, 0u);
    if (!h) {
        return;
    }
    rs_handle ta = 0, tb = 0, tc = 0;
    CHECK_ST(h->api.timer_after(h->api.host, 100, rec_timer_cb, &o1, &ta), RS_OK);
    CHECK_ST(h->api.timer_after(h->api.host, 100, rec_timer_cb, &o2, &tb), RS_OK);
    CHECK_ST(h->api.timer_every(h->api.host, 100, rec_timer_cb, &o3, &tc), RS_OK);
    CHECK_INT(sim_tick(h, 100), 3);
    CHECK_INT(g_order_len, 3);
    CHECK_INT(g_order[0], 21);
    CHECK_INT(g_order[1], 22);
    CHECK_INT(g_order[2], 23);
    order_reset();
    CHECK_INT(sim_tick(h, 100), 1);
    CHECK_INT(g_order_len, 1);
    CHECK_INT(g_order[0], 23);
    sim_destroy(h);

    /* timer quota and slot reuse after one-shot */
    h = make_host("tm.max", RS_CAP_EVENTS, 0u);
    if (!h) {
        return;
    }
    rs_handle th[RS_SIM_MAX_TIMERS];
    for (uint32_t i = 0; i < RS_SIM_MAX_TIMERS; i++) {
        CHECK_ST(h->api.timer_every(h->api.host, 60000, rec_timer_cb, &o1, &th[i]), RS_OK);
    }
    rs_handle extra = 0;
    CHECK_ST(h->api.timer_every(h->api.host, 60000, rec_timer_cb, &o1, &extra), RS_E_NOMEM);
    CHECK_ST(h->api.timer_cancel(h->api.host, th[3]), RS_OK);
    CHECK_ST(h->api.timer_every(h->api.host, 60000, rec_timer_cb, &o1, &extra), RS_OK);
    sim_destroy(h);
    h = make_host("tm.reuse", RS_CAP_EVENTS, 0u);
    if (!h) {
        return;
    }
    for (uint32_t i = 0; i < RS_SIM_MAX_TIMERS; i++) {
        rs_handle one = 0;
        CHECK_ST(h->api.timer_after(h->api.host, 50, rec_timer_cb, &o1, &one), RS_OK);
    }
    CHECK_INT(sim_tick(h, 50), (int)RS_SIM_MAX_TIMERS);
    CHECK_INT(rs_host_timer_count(), 0);
    CHECK_ST(h->api.timer_after(h->api.host, 50, rec_timer_cb, &o1, &extra), RS_OK);
    sim_destroy(h);
}

/* ---- assets -------------------------------------------------------------- */

static void test_assets(void) {
    SimHost *h = make_host("as.mod", RS_CAP_ASSETS, 0u);
    if (!h) {
        return;
    }
    CHECK_ST(rs_host_add_pack("pack.overlay", "Overlay Pack", "1.0.0", RS_PACK_OVERLAY, 3, true),
             RS_OK);
    CHECK_ST(rs_host_add_pack("pack.patch", "Patch Pack", "1.2.3", RS_PACK_PATCH, 1, true), RS_OK);
    CHECK_ST(rs_host_add_pack("pack.rebuild", "Rebuild", "0.1.0", RS_PACK_REBUILD, 2, true),
             RS_OK);
    CHECK_ST(rs_host_add_pack("pack.new", "New", "0.1.0", RS_PACK_NEW, 1, true), RS_OK);
    CHECK_ST(rs_host_add_pack("pack.overlay", "Dup", "1.0.0", RS_PACK_OVERLAY, 0, true), RS_E_INVAL);
    CHECK_ST(rs_host_add_pack("Bad", "Bad", "1.0.0", RS_PACK_OVERLAY, 0, true), RS_E_INVAL);
    CHECK_ST(rs_host_add_pack("pack.badmode", "Bad", "1.0.0", (rs_pack_mode)99, 0, true), RS_E_INVAL);
    CHECK_ST(rs_host_add_pack("pack.badname", NULL, "1.0.0", RS_PACK_OVERLAY, 0, true), RS_E_INVAL);
    CHECK_ST(rs_host_add_pack("pack.badver", "X", "", RS_PACK_OVERLAY, 0, true), RS_E_INVAL);
    char longname[66];
    memset(longname, 'n', 65);
    longname[65] = '\0';
    CHECK_ST(rs_host_add_pack("pack.long", longname, "1.0.0", RS_PACK_OVERLAY, 0, true), RS_E_INVAL);
    bool active = false;
    CHECK_ST(h->api.assets_pack_active(h->api.host, "pack.overlay", &active), RS_OK);
    CHECK(active);
    CHECK_ST(h->api.assets_pack_active(h->api.host, "pack.patch", &active), RS_OK);
    CHECK(active);
    CHECK_ST(h->api.assets_pack_active(h->api.host, "pack.rebuild", &active), RS_OK);
    CHECK(!active);
    CHECK_ST(h->api.assets_pack_active(h->api.host, "pack.new", &active), RS_OK);
    CHECK(!active);
    CHECK_ST(h->api.assets_pack_active(h->api.host, "pack.missing", &active), RS_E_NOTFOUND);
    CHECK_ST(h->api.assets_pack_active(h->api.host, "Bad", &active), RS_E_INVAL);
    CHECK_ST(h->api.assets_pack_active(h->api.host, "pack.overlay", NULL), RS_E_INVAL);
    rs_pack_info info;
    memset(&info, 0, sizeof(info));
    CHECK_ST(h->api.assets_pack_info(h->api.host, "pack.overlay", NULL), RS_E_INVAL);
    info.size = 0;
    CHECK_ST(h->api.assets_pack_info(h->api.host, "pack.overlay", &info), RS_E_INVAL);
    info.size = (uint32_t)sizeof(info);
    CHECK_ST(h->api.assets_pack_info(h->api.host, "pack.overlay", &info), RS_OK);
    CHECK_INT(info.size, sizeof(rs_pack_info));
    CHECK_INT(info.active, 1);
    CHECK(info.mode == RS_PACK_OVERLAY);
    CHECK_INT(info.override_count, 3);
    CHECK_STR(info.id, "pack.overlay");
    CHECK_STR(info.name, "Overlay Pack");
    CHECK_STR(info.version, "1.0.0");
    memset(&info, 0, sizeof(info));
    info.size = (uint32_t)sizeof(info);
    CHECK_ST(h->api.assets_pack_info(h->api.host, "pack.rebuild", &info), RS_OK);
    CHECK_INT(info.active, 0);
    CHECK(info.mode == RS_PACK_REBUILD);
    CHECK_ST(h->api.assets_pack_info(h->api.host, "pack.missing", &info), RS_E_NOTFOUND);
    sim_destroy(h);

    /* pack quota */
    h = make_host("as.max", RS_CAP_ASSETS, 0u);
    if (!h) {
        return;
    }
    for (int i = 0; i < (int)RS_SIM_MAX_PACKS; i++) {
        char pid[32];
        snprintf(pid, sizeof(pid), "pack.p%d", i);
        CHECK_ST(rs_host_add_pack(pid, "Pack", "1.0.0", RS_PACK_OVERLAY, 1, true), RS_OK);
    }
    CHECK_ST(rs_host_add_pack("pack.extra", "Pack", "1.0.0", RS_PACK_OVERLAY, 1, true), RS_E_NOMEM);
    sim_destroy(h);
}

/* ---- hooks --------------------------------------------------------------- */

static void test_hooks(void) {
    order_reset();
    SimHost *h = make_host("hk.mod", RS_CAP_HOOKS, RS_HOST_FLAG_PHASE_B);
    if (!h) {
        return;
    }
    rec r1, r2, r3;
    memset(&r1, 0, sizeof(r1));
    memset(&r2, 0, sizeof(r2));
    memset(&r3, 0, sizeof(r3));
    r1.marker = 1;
    r2.marker = 2;
    r3.marker = 3;
    rs_handle s1 = 0, s2 = 0, s3 = 0;
    /* no catalog registered yet: hooks are not available */
    CHECK_ST(h->api.hooks_subscribe(h->api.host, "player.damage.pre", rec_hook_cb, &r1, &s1),
             RS_E_UNSUPPORTED);
    CHECK_ST(rs_host_add_hook_catalog("Bad Catalog"), RS_E_INVAL);
    CHECK_ST(rs_host_add_hook_catalog("player.damage.pre"), RS_OK);
    CHECK_ST(rs_host_add_hook_catalog("player.damage.pre"), RS_E_INVAL);
    CHECK_ST(rs_host_add_hook_catalog("vehicle.enter.pre"), RS_OK);
    CHECK_ST(h->api.hooks_subscribe(h->api.host, "Bad id", rec_hook_cb, &r1, &s1), RS_E_INVAL);
    CHECK_ST(h->api.hooks_subscribe(h->api.host, "player.damage.pre", NULL, &r1, &s1), RS_E_INVAL);
    CHECK_ST(h->api.hooks_subscribe(h->api.host, "player.damage.pre", rec_hook_cb, &r1, NULL),
             RS_E_INVAL);
    CHECK_ST(h->api.hooks_subscribe(h->api.host, "unknown.catalog.id", rec_hook_cb, &r1, &s1),
             RS_E_NOTFOUND);
    CHECK_ST(h->api.hooks_subscribe(h->api.host, "player.damage.pre", rec_hook_cb, &r1, &s1), RS_OK);
    CHECK_ST(h->api.hooks_subscribe(h->api.host, "player.damage.pre", rec_hook_cb, &r2, &s2), RS_OK);
    CHECK_ST(h->api.hooks_subscribe(h->api.host, "vehicle.enter.pre", rec_hook_cb, &r3, &s3), RS_OK);
    CHECK_INT(rs_host_emit_hook("player.damage.pre"), 2);
    CHECK_INT(g_order_len, 2);
    CHECK_INT(g_order[0], 1);
    CHECK_INT(g_order[1], 2);
    CHECK_STR(r1.last_id, "player.damage.pre");
    CHECK_STR(r2.last_id, "player.damage.pre");
    CHECK_INT(r3.count, 0);
    CHECK_INT(rs_host_emit_hook("vehicle.enter.pre"), 1);
    CHECK_INT(r3.count, 1);
    CHECK_STR(r3.last_id, "vehicle.enter.pre");
    CHECK_INT(rs_host_emit_hook("unknown.catalog.id"), 0);
    CHECK_INT(rs_host_emit_hook(NULL), 0);
    CHECK_ST(h->api.hooks_unsubscribe(h->api.host, s2), RS_OK);
    CHECK_ST(h->api.hooks_unsubscribe(h->api.host, s2), RS_E_NOTFOUND);
    order_reset();
    CHECK_INT(rs_host_emit_hook("player.damage.pre"), 1);
    CHECK_INT(g_order_len, 1);
    CHECK_INT(g_order[0], 1);
    sim_destroy(h);

    /* subscription quota */
    h = make_host("hk.max", RS_CAP_HOOKS, RS_HOST_FLAG_PHASE_B);
    if (!h) {
        return;
    }
    CHECK_ST(rs_host_add_hook_catalog("player.damage.pre"), RS_OK);
    rs_handle hh[RS_SIM_MAX_HOOK_SUBS];
    for (uint32_t i = 0; i < RS_SIM_MAX_HOOK_SUBS; i++) {
        CHECK_ST(h->api.hooks_subscribe(h->api.host, "player.damage.pre", rec_hook_cb, &r1, &hh[i]),
                 RS_OK);
    }
    rs_handle extra = 0;
    CHECK_ST(h->api.hooks_subscribe(h->api.host, "player.damage.pre", rec_hook_cb, &r1, &extra),
             RS_E_NOMEM);
    CHECK_ST(h->api.hooks_unsubscribe(h->api.host, hh[0]), RS_OK);
    CHECK_ST(h->api.hooks_subscribe(h->api.host, "player.damage.pre", rec_hook_cb, &r1, &extra),
             RS_OK);
    sim_destroy(h);

    /* catalog quota */
    h = make_host("hk.cat", RS_CAP_HOOKS, RS_HOST_FLAG_PHASE_B);
    if (!h) {
        return;
    }
    for (int i = 0; i < (int)RS_SIM_MAX_HOOK_CATALOG; i++) {
        char cid[32];
        snprintf(cid, sizeof(cid), "site.cat%d", i);
        CHECK_ST(rs_host_add_hook_catalog(cid), RS_OK);
    }
    CHECK_ST(rs_host_add_hook_catalog("site.extra"), RS_E_NOMEM);
    sim_destroy(h);
}

/* ---- logs ---------------------------------------------------------------- */

static void test_logs(void) {
    SimHost *h = make_host("log.mod", 0u, 0u);
    if (!h) {
        return;
    }
    rs_log_level lvl = RS_LOG_ERROR;
    CHECK_INT(rs_host_log_count(), 0);
    CHECK(rs_host_log_line(0, &lvl) == NULL);
    h->api.log(h->api.host, RS_LOG_INFO, "hello");
    CHECK_INT(rs_host_log_count(), 1);
    CHECK_STR(rs_host_log_line(0, &lvl), "hello");
    CHECK(lvl == RS_LOG_INFO);
    h->api.log(h->api.host, RS_LOG_WARN, NULL);
    CHECK_INT(rs_host_log_count(), 2);
    CHECK_STR(rs_host_log_line(1, &lvl), "(null)");
    CHECK(lvl == RS_LOG_WARN);
    h->api.log(h->api.host, (rs_log_level)99, "odd level");
    CHECK(rs_host_log_line(2, &lvl) != NULL);
    CHECK(lvl == RS_LOG_INFO);
    char big[701];
    memset(big, 'a', 700);
    big[700] = '\0';
    h->api.log(h->api.host, RS_LOG_ERROR, big);
    const char *trunc = rs_host_log_line(3, &lvl);
    CHECK(trunc != NULL);
    CHECK_INT(strlen(trunc), RS_MAX_TEXT_BYTES);
    CHECK(lvl == RS_LOG_ERROR);
    CHECK(rs_host_log_line(4, NULL) == NULL);
    sim_destroy(h);

    /* ring capacity: 40 lines keep the last 32 */
    h = make_host("log.ring", 0u, 0u);
    if (!h) {
        return;
    }
    for (int i = 0; i < 40; i++) {
        char line[16];
        snprintf(line, sizeof(line), "m%d", i);
        h->api.log(h->api.host, RS_LOG_INFO, line);
    }
    CHECK_INT(rs_host_log_count(), RS_SIM_LOG_CAPACITY);
    CHECK_STR(rs_host_log_line(0, NULL), "m8");
    CHECK_STR(rs_host_log_line(31, NULL), "m39");
    CHECK(rs_host_log_line(32, NULL) == NULL);
    CHECK_INT(rs_host_log_total(), 40);
    sim_destroy(h);
}

/* ---- safe mode ----------------------------------------------------------- */

static void test_safe_mode(void) {
    SimHost *h = make_host("safe.mod", RS_CAP_ALL_V1_0,
                               RS_HOST_FLAG_PHASE_B | RS_HOST_FLAG_PAID_APPLIED |
                                   RS_HOST_FLAG_SAFE_MODE);
    if (!h) {
        return;
    }
    CHECK(h->api.phase(h->api.host) == RS_PHASE_B);
    CHECK((h->api.host_flags & RS_HOST_FLAG_SAFE_MODE) != 0u);
    CHECK((h->api.host_flags & RS_HOST_FLAG_PAID_APPLIED) != 0u);
    CHECK_ST(rs_host_add_config_bool("opt", true, false), RS_OK);
    CHECK_ST(rs_host_add_pack("pack.one", "Pack One", "1.0.0", RS_PACK_OVERLAY, 1, true), RS_OK);
    CHECK_ST(rs_host_add_hook_catalog("player.damage.pre"), RS_OK);

    rs_handle handle = 0;
    rs_value v;
    memset(&v, 0, sizeof(v));
    rs_vec3 pos = {0.0f, 0.0f, 0.0f};
    CHECK_ST(h->api.player_heal(h->api.host, 1), RS_E_STATE);
    CHECK_ST(h->api.player_heal(h->api.host, -1), RS_E_INVAL);
    CHECK_ST(h->api.player_set_wanted(h->api.host, 1), RS_E_STATE);
    CHECK_ST(h->api.player_set_wanted(h->api.host, 9), RS_E_INVAL);
    CHECK_ST(h->api.player_set_invincible(h->api.host, true), RS_E_STATE);
    CHECK_ST(h->api.player_get_position(h->api.host, &pos), RS_E_STATE);
    CHECK_ST(h->api.player_get_position(h->api.host, NULL), RS_E_INVAL);
    CHECK_ST(h->api.vehicle_repair(h->api.host), RS_E_STATE);
    CHECK_ST(h->api.vehicle_boost(h->api.host), RS_E_STATE);
    CHECK_ST(h->api.world_set_time(h->api.host, 1, 1), RS_E_STATE);
    CHECK_ST(h->api.world_set_time(h->api.host, 24, 0), RS_E_INVAL);
    CHECK_ST(h->api.world_notify(h->api.host, "hi"), RS_E_STATE);
    CHECK_ST(h->api.world_notify(h->api.host, NULL), RS_E_INVAL);
    CHECK_ST(h->api.world_set_weather(h->api.host, 1), RS_E_STATE);
    CHECK_ST(h->api.vehicle_spawn_stock(h->api.host, 0), RS_E_UNSUPPORTED);
    CHECK_ST(h->api.movement_teleport_to_waypoint(h->api.host), RS_E_UNSUPPORTED);

    rs_ui_item it = mk_item(RS_UI_ITEM_ACTION, "act", "Act");
    rs_ui_page page = mk_page("p1", "Page", &it, 1);
    CHECK_ST(h->api.ui_register_page(h->api.host, &page, &handle), RS_E_STATE);
    CHECK_ST(h->api.ui_register_page(h->api.host, NULL, &handle), RS_E_INVAL);
    CHECK_ST(h->api.ui_open_page(h->api.host, "p1"), RS_E_STATE);
    CHECK_ST(h->api.ui_open_page(h->api.host, "Bad"), RS_E_INVAL);
    CHECK_ST(h->api.config_get(h->api.host, "opt", &v), RS_E_STATE);
    CHECK_ST(h->api.config_get(h->api.host, "missing", &v), RS_E_NOTFOUND);
    CHECK_ST(h->api.config_get(h->api.host, "Bad", &v), RS_E_INVAL);
    rs_value badv = int_value(1);
    CHECK_ST(h->api.config_set(h->api.host, "opt", &badv), RS_E_INVAL);
    rs_value goodv = bool_value(true);
    CHECK_ST(h->api.config_set(h->api.host, "opt", &goodv), RS_E_STATE);
    CHECK_ST(h->api.event_subscribe(h->api.host, RS_EVENT_PLAYER_DIED, noop_event_cb, NULL, &handle),
             RS_E_STATE);
    CHECK_ST(h->api.event_subscribe(h->api.host, (rs_event_id)-1, noop_event_cb, NULL, &handle),
             RS_E_INVAL);
    CHECK_ST(h->api.event_unsubscribe(h->api.host, 1), RS_E_STATE);
    CHECK_ST(h->api.timer_after(h->api.host, 100, rec_timer_cb, NULL, &handle), RS_E_STATE);
    CHECK_ST(h->api.timer_after(h->api.host, 10, rec_timer_cb, NULL, &handle), RS_E_INVAL);
    CHECK_ST(h->api.timer_cancel(h->api.host, 1), RS_E_STATE);
    CHECK_ST(h->api.assets_pack_active(h->api.host, "pack.one", NULL), RS_E_INVAL);
    bool active = false;
    CHECK_ST(h->api.assets_pack_active(h->api.host, "pack.one", &active), RS_E_STATE);
    rs_pack_info info;
    memset(&info, 0, sizeof(info));
    info.size = (uint32_t)sizeof(info);
    CHECK_ST(h->api.assets_pack_info(h->api.host, "pack.one", &info), RS_E_STATE);
    info.size = 0;
    CHECK_ST(h->api.assets_pack_info(h->api.host, "pack.one", &info), RS_E_INVAL);
    CHECK_ST(h->api.hooks_subscribe(h->api.host, "player.damage.pre", rec_hook_cb, NULL, &handle),
             RS_E_STATE);
    CHECK_ST(h->api.hooks_subscribe(h->api.host, "Bad id", rec_hook_cb, NULL, &handle), RS_E_INVAL);
    CHECK_ST(h->api.hooks_subscribe(h->api.host, "unknown.catalog", rec_hook_cb, NULL, &handle),
             RS_E_STATE);
    CHECK_ST(h->api.hooks_unsubscribe(h->api.host, 1), RS_E_STATE);
    CHECK_INT(rs_host_emit_event(RS_EVENT_PLAYER_DIED), 0);
    CHECK_INT(rs_host_emit_hook("player.damage.pre"), 0);
    CHECK_INT(sim_tick(h, 100), 0);
    h->api.log(h->api.host, RS_LOG_INFO, "safe mode still logs");
    CHECK_INT(rs_host_log_count(), 1);
    sim_destroy(h);
}

/* ---- loader mods block (rs_host-only) ------------------------------------ */

static void test_mods_block(void) {
    SimHost *h = make_host("mods.blk", RS_CAP_ALL_V1_0, 0u);
    if (!h) {
        return;
    }
    CHECK(rs_host_mods_block() == NULL);
    CHECK_INT(rs_host_mod_count(), 0);
    rs_host_set_mods(NULL, 0u);
    CHECK(rs_host_mods_block() == NULL);
    CHECK_INT(rs_host_mod_count(), 0);

    auto parse_block = [](std::vector<uint8_t> &storage, const std::string &id) {
        const std::string json = "{\"format\":\"rs-mod-decl/1\",\"id\":\"" + id +
                                 "\",\"name\":\"Test\",\"version\":\"1.0.0\",\"author\":\"T\","
                                 "\"capabilities\":[],\"page\":{\"title\":\"T\",\"items\":[]}}";
        rs::DeclMod mod;
        std::string err;
        if (!rs::parseDeclMod(json, mod, err)) {
            return false;
        }
        rs::initModsBlock(storage, false);
        return rs::appendDeclModToBlock(storage, mod, 0, err);
    };
    std::vector<uint8_t> storage;
    CHECK(parse_block(storage, "mod_one"));
    RsModsBlock &block = *reinterpret_cast<RsModsBlock *>(storage.data());
    block.mod_count = 1;
    rs_host_set_mods(&block, RS_HOST_FLAG_PHASE_B);
    CHECK(rs_host_mods_block() == &block);
    CHECK_INT(rs_host_mod_count(), 1);
    CHECK((rs_host_host_flags() & RS_HOST_FLAG_PHASE_B) != 0u);
    CHECK((rs_host_host_flags() & RS_HOST_FLAG_SAFE_MODE) == 0u);
    CHECK(h->api.phase(h->api.host) == RS_PHASE_B);

    /* the block's safe-mode flag turns safe mode on and hides mods */
    block.flags = RS_MODS_FLAG_SAFE_MODE;
    rs_host_set_mods(&block, 0u);
    CHECK(rs_host_mods_block() == &block);
    CHECK_INT(rs_host_mod_count(), 0);
    CHECK((rs_host_host_flags() & RS_HOST_FLAG_SAFE_MODE) != 0u);
    CHECK(h->api.phase(h->api.host) == RS_PHASE_A);
    /* safe mode from host flags also hides mods */
    block.flags = 0;
    rs_host_set_mods(&block, RS_HOST_FLAG_SAFE_MODE);
    CHECK(rs_host_mods_block() == &block);
    CHECK_INT(rs_host_mod_count(), 0);
    CHECK((rs_host_host_flags() & RS_HOST_FLAG_SAFE_MODE) != 0u);

    /* bad headers or corrupt records are ignored: no block, no mods */
    for (int which = 0; which < 8; which++) {
        std::vector<uint8_t> copy = storage;
        auto *bad = reinterpret_cast<RsModsBlock *>(copy.data());
        bad->flags = 0;
        if (which == 0) bad->magic = 0;
        if (which == 1) bad->version = 2;
        if (which == 2) bad->total_bytes = RS_MODS_BLOCK_MIN_BYTES - 1u;
        if (which == 3) bad->total_bytes = RS_MODS_BLOCK_MAX_BYTES + 4u;
        if (which == 4) bad->mod_count = RS_MODS_MAX + 1u;
        if (which == 5) bad->reserved = 1u;
        if (which == 6) bad->flags = 2u;
        if (which == 7) {
            auto *mod = const_cast<RsDeclModRecord *>(rs_mods_mod_record(bad, 0));
            mod->id_off = bad->total_bytes + 4u;
        }
        rs_host_set_mods(bad, 0u);
        CHECK(rs_host_mods_block() == NULL);
        CHECK_INT(rs_host_mod_count(), 0);
    }

    /* host flag mask drops unknown bits; bit 2 in the mask is safe mode */
    block.flags = 0;
    rs_host_set_mods(&block, 0xFFFFFFFFu);
    CHECK_INT(rs_host_host_flags(), RS_HOST_FLAG_VALID_MASK);
    CHECK(rs_host_mods_block() == &block);
    CHECK_INT(rs_host_mod_count(), 0);
    rs_host_set_mods(&block, 0u);
    CHECK(rs_host_mods_block() == &block);
    CHECK_INT(rs_host_mod_count(), 1);
    sim_destroy(h);
}

int main(void) {
    test_abi();
    test_capability_order();
    test_player_vehicle_world();
    test_ui();
    test_config();
    test_events();
    test_timers();
    test_assets();
    test_hooks();
    test_logs();
    test_safe_mode();
    test_mods_block();
    printf("rs_host tests: %d checks, %d failed\n", g_checks, g_fails);
    return g_fails == 0 ? 0 : 1;
}
