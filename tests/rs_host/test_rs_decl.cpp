/* SPDX-License-Identifier: MIT */
/* Host tests for rs-mod-decl/1 block validation and typed execution. */
#include "rs/rs_decl_parse.hpp"
#include "rs_api.h"
#include "rs_decl.h"
#include "rs_host.h"
#include "rs_mods_block.h"
#include "rs_pal.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond)                                                                   \
    do {                                                                              \
        g_checks++;                                                                   \
        if (!(cond)) {                                                                \
            g_fails++;                                                                \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);               \
        }                                                                             \
    } while (0)

#define CHECK_INT(actual, expected)                                                   \
    do {                                                                              \
        const long long a_ = static_cast<long long>(actual);                          \
        const long long e_ = static_cast<long long>(expected);                        \
        g_checks++;                                                                   \
        if (a_ != e_) {                                                               \
            g_fails++;                                                                \
            std::printf("FAIL %s:%d: %s = %lld, want %lld\n", __FILE__, __LINE__,     \
                        #actual, a_, e_);                                             \
        }                                                                             \
    } while (0)

struct MockPal {
    int32_t health = 40;
    bool invincible = false;
    uint32_t wanted = 0;
    uint32_t repairs = 0;
    uint32_t weather = 99;
    uint32_t hour = 0;
    uint32_t minute = 0;
    bool frozen = false;
    char notify[RS_MAX_TEXT_BYTES + 1u] = {};
};

static MockPal g_pal;

static rs_status pal_heal(int32_t amount) {
    g_pal.health += amount;
    if (g_pal.health > 100) {
        g_pal.health = 100;
    }
    return RS_OK;
}
static rs_status pal_wanted(uint32_t level) {
    g_pal.wanted = level;
    return RS_OK;
}
static rs_status pal_invincible(bool enabled) {
    g_pal.invincible = enabled;
    return RS_OK;
}
static rs_status pal_pos(rs_vec3 *out) {
    *out = {1.0F, 2.0F, 3.0F};
    return RS_OK;
}
static rs_status pal_repair(void) {
    g_pal.repairs++;
    return RS_OK;
}
static rs_status pal_vehicle_god(bool) { return RS_OK; }
static rs_status pal_boost(void) { return RS_OK; }
static rs_status pal_remove(void) { return RS_OK; }
static rs_status pal_weather(uint32_t id) {
    g_pal.weather = id;
    return RS_OK;
}
static rs_status pal_time(uint32_t hour, uint32_t minute) {
    g_pal.hour = hour;
    g_pal.minute = minute;
    return RS_OK;
}
static rs_status pal_freeze(bool frozen) {
    g_pal.frozen = frozen;
    return RS_OK;
}
static rs_status pal_notify(const char *text) {
    std::strncpy(g_pal.notify, text, RS_MAX_TEXT_BYTES);
    g_pal.notify[RS_MAX_TEXT_BYTES] = '\0';
    return RS_OK;
}

static const RsPal kPal = {
    pal_heal, pal_wanted, pal_invincible, pal_pos, pal_repair, pal_vehicle_god,
    pal_boost, pal_remove, pal_weather, pal_time, pal_freeze, pal_notify, 14u,
};

static std::string demo_mod(const std::string &id) {
    return R"({
  "format": "rs-mod-decl/1",
  "id": ")" + id + R"(",
  "name": "Demo Trainer",
  "version": "1.0.0",
  "author": "RetailStack",
  "capabilities": ["player", "vehicle", "world", "config"],
  "config": [
    {"key": "god", "type": "bool", "default": false},
    {"key": "heal", "type": "int", "default": 25, "min": 0, "max": 100, "step": 5},
    {"key": "hour", "type": "int", "default": 12, "min": 0, "max": 23, "step": 1},
    {"key": "weather", "type": "choice", "choices": ["Sunny", "Clear", "Clouds"], "default": "Clear"}
  ],
  "page": {
    "title": "Demo Trainer",
    "items": [
      {"type": "toggle", "id": "god_mode", "label": "God mode", "config": "god",
       "actions": [{"call": "player.set_invincible", "args": ["$value"]}]},
      {"type": "action", "id": "heal", "label": "Heal player",
       "actions": [{"call": "player.heal", "args": [{"config": "heal"}]}]},
      {"type": "number", "id": "hour", "label": "Hour", "config": "hour"},
      {"type": "action", "id": "set_time", "label": "Set time",
       "actions": [{"call": "world.set_time", "args": [{"config": "hour"}, 30]}]},
      {"type": "choice", "id": "weather", "label": "Weather", "config": "weather",
       "actions": [{"call": "world.set_weather", "args": [{"config": "weather"}]}]},
      {"type": "action", "id": "notify", "label": "Notify",
       "actions": [{"call": "world.notify", "args": ["Mod says hi"]}]},
      {"type": "action", "id": "repair", "label": "Repair",
       "actions": [{"call": "vehicle.repair", "args": []}]},
      {"type": "info", "id": "about", "label": "About", "text": "Example mod"}
    ]
  }
})";
}

static bool build_block(const std::string &id, std::vector<uint8_t> &storage) {
    rs::DeclMod mod;
    std::string error;
    if (!rs::parseDeclMod(demo_mod(id), mod, error)) {
        std::printf("parse failed: %s\n", error.c_str());
        return false;
    }
    rs::initModsBlock(storage, false);
    if (!rs::appendDeclModToBlock(storage, mod, 0, error)) {
        std::printf("build failed: %s\n", error.c_str());
        return false;
    }
    return true;
}

int main(void) {
    std::vector<uint8_t> storage;
    CHECK(build_block("demo_trainer", storage));
    const RsModsBlock *block = reinterpret_cast<const RsModsBlock *>(storage.data());
    CHECK(rs_decl_validate_block(block));
    CHECK_INT(block->mod_count, 1);

    /* header and range validation */
    {
        std::vector<uint8_t> bad;
        rs::initModsBlock(bad, false);
        auto *h = reinterpret_cast<RsModsBlock *>(bad.data());
        h->magic = 0;
        CHECK(!rs_decl_validate_block(h));
        rs::initModsBlock(bad, false);
        h = reinterpret_cast<RsModsBlock *>(bad.data());
        h->total_bytes = RS_MODS_BLOCK_MIN_BYTES - 1u;
        CHECK(!rs_decl_validate_block(h));
        rs::initModsBlock(bad, false);
        h = reinterpret_cast<RsModsBlock *>(bad.data());
        h->total_bytes = RS_MODS_BLOCK_MAX_BYTES + 8u;
        CHECK(!rs_decl_validate_block(h));
        rs::initModsBlock(bad, false);
        h = reinterpret_cast<RsModsBlock *>(bad.data());
        h->flags = 2u;
        CHECK(!rs_decl_validate_block(h));
        rs::initModsBlock(bad, false);
        CHECK(rs_decl_validate_block(reinterpret_cast<const RsModsBlock *>(bad.data())));
    }
    /* corrupt record offsets / call id are rejected */
    {
        std::vector<uint8_t> bad = storage;
        auto *b = reinterpret_cast<RsModsBlock *>(bad.data());
        auto *mod = const_cast<RsDeclModRecord *>(rs_mods_mod_record(b, 0));
        const uint32_t saved = mod->config_off;
        mod->config_off = 7; /* misaligned */
        CHECK(!rs_decl_validate_block(b));
        mod->config_off = saved;
        CHECK(rs_decl_validate_block(b));
        auto *base = reinterpret_cast<uint8_t *>(bad.data());
        const uint32_t action_off = mod->action_off;
        auto *act = reinterpret_cast<RsDeclActionRecord *>(base + action_off);
        const uint32_t saved_call = act->call_id;
        act->call_id = 999;
        CHECK(!rs_decl_validate_block(b));
        act->call_id = saved_call;
        CHECK(rs_decl_validate_block(b));
    }

    /* host integration: counts, safe mode and validation */
    g_pal = MockPal{};
    rs_host_init(&kPal);
    rs_host_set_mods(block, 0);
    CHECK(rs_host_mods_block() == block);
    CHECK_INT(rs_host_mod_count(), 1);
    rs_host_set_mods(block, RS_HOST_FLAG_SAFE_MODE);
    CHECK_INT(rs_host_mod_count(), 0);
    rs_host_set_mods(block, 0);
    CHECK_INT(rs_host_mod_count(), 1);

    /* config defaults and setters */
    const RsDeclModRecord *mod = rs_mods_mod_record(block, 0);
    const auto *cfgs = reinterpret_cast<const RsDeclConfigRecord *>(
        reinterpret_cast<const uint8_t *>(block) + mod->config_off);
    RsDeclConfigValue cfg[4] = {};
    for (uint32_t i = 0; i < 4; i++) {
        rs_decl_config_default(&cfgs[i], &cfg[i]);
    }
    CHECK(!cfg[0].b);
    CHECK_INT(cfg[1].i, 25);
    CHECK_INT(cfg[3].choice, 1);
    RsDeclValue v = {};
    v.type = 1u;
    v.i = 60;
    RsDeclConfigValue next = {};
    CHECK(rs_decl_config_set(&cfgs[1], &v, &next));
    CHECK_INT(next.i, 60);
    v.i = 101;
    CHECK(!rs_decl_config_set(&cfgs[1], &v, &next));
    v.i = 3;
    CHECK(!rs_decl_config_set(&cfgs[3], &v, &next));
    v.i = 2;
    CHECK(rs_decl_config_set(&cfgs[3], &v, &next));
    CHECK_INT(next.choice, 2);

    /* execute toggle $value, config arg, choice arg, literal args */
    char err[48] = {};
    v = {};
    v.type = 0u;
    v.b = true;
    CHECK(rs_decl_exec_item(block, 0, 0, true, &v, cfg, 4, err, sizeof(err)));
    CHECK(g_pal.invincible);
    v.b = false;
    CHECK(rs_decl_exec_item(block, 0, 0, true, &v, cfg, 4, err, sizeof(err)));
    CHECK(!g_pal.invincible);
    CHECK(!rs_decl_exec_item(block, 0, 0, false, nullptr, cfg, 4, err, sizeof(err)));
    CHECK_INT(g_pal.health, 40);
    CHECK(rs_decl_exec_item(block, 0, 1, false, nullptr, cfg, 4, err, sizeof(err)));
    CHECK_INT(g_pal.health, 65);
    cfg[2].i = 7;
    CHECK(rs_decl_exec_item(block, 0, 3, false, nullptr, cfg, 4, err, sizeof(err)));
    CHECK_INT(g_pal.hour, 7);
    CHECK_INT(g_pal.minute, 30);
    cfg[3].choice = 2;
    CHECK(rs_decl_exec_item(block, 0, 4, false, nullptr, cfg, 4, err, sizeof(err)));
    CHECK_INT(g_pal.weather, 2);
    CHECK(rs_decl_exec_item(block, 0, 5, false, nullptr, cfg, 4, err, sizeof(err)));
    CHECK(std::strcmp(g_pal.notify, "Mod says hi") == 0);
    CHECK(rs_decl_exec_item(block, 0, 6, false, nullptr, cfg, 4, err, sizeof(err)));
    CHECK_INT(g_pal.repairs, 1);
    /* info item has no actions: succeeds trivially */
    CHECK(rs_decl_exec_item(block, 0, 7, false, nullptr, cfg, 4, err, sizeof(err)));

    /* safe mode makes execution fail cleanly */
    rs_host_set_mods(block, RS_HOST_FLAG_SAFE_MODE);
    CHECK(!rs_decl_exec_item(block, 0, 1, false, nullptr, cfg, 4, err, sizeof(err)));
    rs_host_set_mods(block, 0);
    /* bad mod/item indexes fail without touching the PAL */
    CHECK(!rs_decl_exec_item(block, 1, 0, false, nullptr, cfg, 4, err, sizeof(err)));
    CHECK(!rs_decl_exec_item(block, 0, 99, false, nullptr, cfg, 4, err, sizeof(err)));
    CHECK(!rs_decl_exec_item(block, 0, 1, false, nullptr, nullptr, 0, err, sizeof(err)));

    std::printf("rs_decl tests: %d checks, %d failed\n", g_checks, g_fails);
    return g_fails == 0 ? 0 : 1;
}
