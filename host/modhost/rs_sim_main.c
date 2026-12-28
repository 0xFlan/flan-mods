/* SPDX-License-Identifier: MIT */
/*
 * rs-sim CLI: deterministic host-only demos for the RetailStack mod host
 * simulator.  No Luau VM, no game, no console, no network.
 */
#include "rs_sim.h"

#include <stdio.h>
#include <string.h>

static int failures = 0;
static int checks = 0;

static void expect(int cond, const char *what) {
    checks++;
    if (!cond) {
        failures++;
        printf("FAIL: %s\n", what);
    }
}

static void hook_noop(void *user, const char *catalog_id) {
    (void)user;
    (void)catalog_id;
}

static void timer_noop(void *user) {
    (void)user;
}

/* ---- selftest ---------------------------------------------------------- */

static int selftest(void) {
    rs_sim_host *h = NULL;
    rs_status st = rs_sim_create(&h, "sim.selftest", RS_CAP_ALL_V1_0,
                                 RS_HOST_FLAG_PHASE_B | RS_HOST_FLAG_PAID_APPLIED);
    expect(st == RS_OK && h != NULL, "create host");
    if (!h) {
        printf("rs-sim selftest FAILED\n");
        return 1;
    }
    expect(rs_api_check(&h->api) == RS_OK, "rs_api_check");
    expect(rs_sim_add_config_bool(h, "enabled", true, true) == RS_OK, "add config");
    expect(rs_sim_add_pack(h, "demo.pack", "Demo Pack", "1.0.0", RS_PACK_OVERLAY, 1, true) == RS_OK,
           "add pack");
    expect(rs_sim_add_hook_catalog(h, "player.damage.pre") == RS_OK, "add hook catalog");
    h->hooks_catalog_enabled = true;

    rs_ui_item item;
    memset(&item, 0, sizeof(item));
    item.size = (uint32_t)sizeof(item);
    item.type = RS_UI_ITEM_TOGGLE;
    item.id = "enabled";
    item.label = "Enabled";
    item.value_key = "enabled";
    rs_ui_page page;
    memset(&page, 0, sizeof(page));
    page.size = (uint32_t)sizeof(page);
    page.id = "main";
    page.title = "RS Test";
    page.items = &item;
    page.item_count = 1;
    rs_handle page_handle = 0;
    expect(h->api.ui_register_page(h->api.host, &page, &page_handle) == RS_OK, "register page");
    expect(h->api.ui_open_page(h->api.host, "main") == RS_OK, "open page");
    bool active = false;
    expect(h->api.assets_pack_active(h->api.host, "demo.pack", &active) == RS_OK && active, "pack active");
    expect(h->api.player_heal(h->api.host, 10) == RS_OK, "player heal");

    rs_handle hook_handle = 0;
    expect(h->api.hooks_subscribe(h->api.host, "player.damage.pre", hook_noop, h, &hook_handle) == RS_OK,
           "hook subscribe");
    expect(h->api.hooks_unsubscribe(h->api.host, hook_handle) == RS_OK, "hook unsubscribe");

    rs_handle timer_handle = 0;
    expect(h->api.timer_after(h->api.host, 50, timer_noop, h, &timer_handle) == RS_OK, "timer add");
    expect(rs_sim_tick(h, 50) == 1, "timer fires");
    h->api.log(h->api.host, RS_LOG_INFO, "selftest log");
    expect(rs_sim_log_count(h) == 1, "log line");
    rs_sim_destroy(h);
    if (failures) {
        printf("rs-sim selftest FAILED (%d of %d checks)\n", failures, checks);
        return 1;
    }
    printf("rs-sim selftest OK (%d checks)\n", checks);
    return 0;
}

/* ---- scenario: denied -------------------------------------------------- */

static int scenario_denied(void) {
    rs_sim_host *h = NULL;
    expect(rs_sim_create(&h, "sim.denied", RS_CAP_PLAYER, 0u) == RS_OK, "create");
    if (!h) {
        printf("scenario denied FAILED\n");
        return 1;
    }
    expect(h->api.vehicle_repair(h->api.host) == RS_E_DENIED, "vehicle denied");
    expect(h->api.player_get_position(h->api.host, NULL) == RS_E_INVAL, "bad arg after cap check");
    expect(h->api.player_heal(h->api.host, 0) == RS_OK, "player OK");
    expect(h->api.world_set_time(h->api.host, 99, 99) == RS_E_DENIED, "cap check precedes args");
    printf("scenario denied OK\n");
    rs_sim_destroy(h);
    return failures ? 1 : 0;
}

/* ---- scenario: page-mod ------------------------------------------------ */

static int scenario_page_mod(void) {
    rs_sim_host *h = NULL;
    expect(rs_sim_create(&h, "sim.page", RS_CAP_UI | RS_CAP_CONFIG, 0u) == RS_OK, "create");
    if (!h) {
        printf("scenario page-mod FAILED\n");
        return 1;
    }
    expect(rs_sim_add_config_bool(h, "god", true, false) == RS_OK, "cfg bool");
    expect(rs_sim_add_config_int(h, "amount", true, 25, true, 1, true, 100, true, 1) == RS_OK, "cfg int");
    expect(rs_sim_add_config_choice(h, "mode", (const char *const[]){"a", "b"}, 2, "a") == RS_OK,
           "cfg choice");
    const char *choices[] = {"Low", "High"};
    rs_ui_item items[4];
    memset(items, 0, sizeof(items));
    items[0].size = (uint32_t)sizeof(rs_ui_item);
    items[0].type = RS_UI_ITEM_TOGGLE;
    items[0].id = "god";
    items[0].label = "God Mode";
    items[0].value_key = "god";
    items[1].size = (uint32_t)sizeof(rs_ui_item);
    items[1].type = RS_UI_ITEM_NUMBER;
    items[1].id = "amount";
    items[1].label = "Amount";
    items[1].value_key = "amount";
    items[1].min_value = 1;
    items[1].max_value = 100;
    items[1].step = 1;
    items[2].size = (uint32_t)sizeof(rs_ui_item);
    items[2].type = RS_UI_ITEM_CHOICE;
    items[2].id = "mode";
    items[2].label = "Mode";
    items[2].value_key = "mode";
    items[2].choices = choices;
    items[2].choice_count = 2;
    items[3].size = (uint32_t)sizeof(rs_ui_item);
    items[3].type = RS_UI_ITEM_ACTION;
    items[3].id = "run";
    items[3].label = "Run";
    rs_ui_page page;
    memset(&page, 0, sizeof(page));
    page.size = (uint32_t)sizeof(page);
    page.id = "main";
    page.title = "Mod Page";
    page.items = items;
    page.item_count = 4;
    rs_handle handle = 0;
    expect(h->api.ui_register_page(h->api.host, &page, &handle) == RS_OK && handle != 0, "register");
    expect(h->api.ui_open_page(h->api.host, "main") == RS_OK, "open");
    rs_value value;
    memset(&value, 0, sizeof(value));
    expect(h->api.config_get(h->api.host, "amount", &value) == RS_OK && value.as.i == 25, "config get");
    printf("scenario page-mod OK pages=%u items=%u open=%d\n", h->page_count, page.item_count, (int)h->active_page);
    rs_sim_destroy(h);
    return failures ? 1 : 0;
}

/* ---- scenario: timers-events ------------------------------------------- */

static char scenario_order[16];
static int scenario_order_len = 0;

static void scenario_ev_cb(void *user, rs_event_id event) {
    (void)user;
    (void)event;
    if (scenario_order_len < (int)sizeof(scenario_order) - 1) {
        scenario_order[scenario_order_len++] = 'E';
        scenario_order[scenario_order_len] = '\0';
    }
}

static void scenario_tm_cb(void *user) {
    (void)user;
    if (scenario_order_len < (int)sizeof(scenario_order) - 1) {
        scenario_order[scenario_order_len++] = 'T';
        scenario_order[scenario_order_len] = '\0';
    }
    if (scenario_order_len < (int)sizeof(scenario_order) - 1) {
        scenario_order[scenario_order_len++] = 't';
        scenario_order[scenario_order_len] = '\0';
    }
}

static void order_reset(void) {
    scenario_order_len = 0;
    scenario_order[0] = '\0';
}

static int scenario_timers_events(void) {
    rs_sim_host *h = NULL;
    order_reset();
    expect(rs_sim_create(&h, "sim.timers", RS_CAP_EVENTS, 0u) == RS_OK, "create");
    if (!h) {
        printf("scenario timers-events FAILED\n");
        return 1;
    }
    rs_handle ev = 0, tm = 0;
    expect(h->api.event_subscribe(h->api.host, RS_EVENT_PLAYER_DIED, scenario_ev_cb, NULL, &ev) == RS_OK,
           "subscribe");
    expect(h->api.timer_every(h->api.host, 100, scenario_tm_cb, NULL, &tm) == RS_OK, "timer every");
    expect(rs_sim_emit_event(h, RS_EVENT_PLAYER_DIED) == 1, "emit event");
    expect(rs_sim_tick(h, 99) == 0, "no fire before due");
    expect(rs_sim_tick(h, 1) == 1, "fire at due");
    expect(strcmp(scenario_order, "ETt") == 0, "event then timer order");
    printf("scenario timers-events OK order=%s\n", scenario_order);
    rs_sim_destroy(h);
    return failures ? 1 : 0;
}

/* ---- scenario: safe-mode ----------------------------------------------- */

static int scenario_safe_mode(void) {
    rs_sim_host *h = NULL;
    expect(rs_sim_create(&h, "sim.safe", RS_CAP_ALL_V1_0, RS_HOST_FLAG_PHASE_B | RS_HOST_FLAG_SAFE_MODE) ==
               RS_OK,
           "create");
    if (!h) {
        printf("scenario safe-mode FAILED\n");
        return 1;
    }
    expect(h->api.phase(h->api.host) == RS_PHASE_B, "phase B flag");
    expect((h->api.host_flags & RS_HOST_FLAG_SAFE_MODE) != 0u, "safe flag");
    expect(h->api.player_heal(h->api.host, 1) == RS_E_STATE, "safe mode blocks valid call");
    expect(h->api.player_heal(h->api.host, -1) == RS_E_INVAL, "arg validation first");
    printf("scenario safe-mode OK phase=%d heal=%d\n", (int)h->api.phase(h->api.host),
           (int)h->api.player_heal(h->api.host, 1));
    rs_sim_destroy(h);
    return failures ? 1 : 0;
}

/* ---- scenario: phase-a-vs-b -------------------------------------------- */

static int scenario_phase_a_vs_b(void) {
    rs_sim_host *a = NULL;
    rs_sim_host *b = NULL;
    expect(rs_sim_create(&a, "sim.a", RS_CAP_ALL_V1_0, 0u) == RS_OK, "create A");
    expect(rs_sim_create(&b, "sim.b", RS_CAP_ALL_V1_0, RS_HOST_FLAG_PHASE_B) == RS_OK, "create B");
    if (!a || !b) {
        rs_sim_destroy(a);
        rs_sim_destroy(b);
        printf("scenario phase-a-vs-b FAILED\n");
        return 1;
    }
    expect(rs_sim_add_hook_catalog(a, "player.damage.pre") == RS_OK, "catalog A");
    expect(rs_sim_add_hook_catalog(b, "player.damage.pre") == RS_OK, "catalog B");
    a->hooks_catalog_enabled = true;
    b->hooks_catalog_enabled = true;
    rs_handle ha = 0, hb = 0;
    rs_status sa = a->api.hooks_subscribe(a->api.host, "player.damage.pre", hook_noop, NULL, &ha);
    rs_status sb = b->api.hooks_subscribe(b->api.host, "player.damage.pre", hook_noop, NULL, &hb);
    expect(sa == RS_E_UNSUPPORTED, "Phase A hooks unsupported");
    expect(sb == RS_OK, "Phase B hooks subscribe");
    expect(a->api.phase(a->api.host) == RS_PHASE_A, "phase A");
    expect(b->api.phase(b->api.host) == RS_PHASE_B, "phase B");
    printf("scenario phase-a-vs-b OK phaseA=%d phaseB=%d hooksA=%d hooksB=%d\n",
           (int)a->api.phase(a->api.host), (int)b->api.phase(b->api.host), (int)sa, (int)sb);
    rs_sim_destroy(a);
    rs_sim_destroy(b);
    return failures ? 1 : 0;
}

int main(int argc, char **argv) {
    int rc = 2;
    if (argc == 2 && strcmp(argv[1], "selftest") == 0) {
        rc = selftest();
    } else if (argc == 3 && strcmp(argv[1], "scenario") == 0) {
        if (strcmp(argv[2], "denied") == 0) {
            rc = scenario_denied();
        } else if (strcmp(argv[2], "page-mod") == 0) {
            rc = scenario_page_mod();
        } else if (strcmp(argv[2], "timers-events") == 0) {
            rc = scenario_timers_events();
        } else if (strcmp(argv[2], "safe-mode") == 0) {
            rc = scenario_safe_mode();
        } else if (strcmp(argv[2], "phase-a-vs-b") == 0) {
            rc = scenario_phase_a_vs_b();
        } else {
            fprintf(stderr, "unknown scenario: %s\n", argv[2]);
            rc = 2;
        }
    } else {
        fprintf(stderr, "usage: rs-sim selftest\n       rs-sim scenario <denied|page-mod|timers-events|safe-mode|phase-a-vs-b>\n");
        rc = 2;
    }
    return rc;
}
