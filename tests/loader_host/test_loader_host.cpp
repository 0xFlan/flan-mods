/* SPDX-License-Identifier: MIT */
/* Host tests for the RetailStack loader side: session markers and mod scan. */
#include "rs/rs_decl_parse.hpp"
#include "rs/rs_mod_loader.hpp"
#include "rs/rs_session.hpp"
#include "rs_api.h"
#include "rs_decl.h"
#include "rs_mods_block.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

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
        long long a_ = static_cast<long long>(actual);                                \
        long long e_ = static_cast<long long>(expected);                              \
        g_checks++;                                                                   \
        if (a_ != e_) {                                                               \
            g_fails++;                                                                \
            std::printf("FAIL %s:%d: %s = %lld, want %lld\n", __FILE__, __LINE__,     \
                        #actual, a_, e_);                                             \
        }                                                                             \
    } while (0)

static std::string g_tmp;

static std::string make_tmp(const char *tag) {
    std::string path = g_tmp + "/" + tag;
    mkdir(path.c_str(), 0777);
    return path;
}

static void write_raw(const std::string &path, const std::string &text) {
    const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        if (!text.empty()) {
            const ssize_t ignored = write(fd, text.data(), text.size());
            (void)ignored;
        }
        close(fd);
    }
}

static uint32_t get_u32(const std::vector<uint8_t> &bytes, size_t at) {
    return static_cast<uint32_t>(bytes[at]) | (static_cast<uint32_t>(bytes[at + 1]) << 8) |
           (static_cast<uint32_t>(bytes[at + 2]) << 16) |
           (static_cast<uint32_t>(bytes[at + 3]) << 24);
}

/* ---- session markers ----------------------------------------------------- */

static void test_session(void) {
    const std::string dir = g_tmp + "/state";
    rs::SessionInfo info;

    /* no marker yet: fresh start */
    CHECK(rs::readSession(dir, &info) == rs::SessionRead::Missing);
    CHECK(!rs::isStaleSession(dir));
    CHECK(rs::readSession(g_tmp + "/nope", &info) == rs::SessionRead::Missing);

    /* a full lifecycle writes and reads back */
    CHECK(rs::beginSession(dir, "fnv1a64:0123456789abcdef"));
    CHECK(rs::readSession(dir, &info) == rs::SessionRead::Ok);
    CHECK(info.stage == "prepare");
    CHECK(info.active);
    CHECK(!info.clean);
    CHECK(info.payload == "fnv1a64:0123456789abcdef");
    CHECK(rs::isStaleSession(dir)); /* active && !clean */

    CHECK(rs::markSessionReady(dir, "fnv1a64:0123456789abcdef"));
    CHECK(rs::readSession(dir, &info) == rs::SessionRead::Ok);
    CHECK(info.stage == "ready");
    CHECK(info.active && !info.clean);
    CHECK(rs::isStaleSession(dir));

    CHECK(rs::markSessionFailed(dir, "fnv1a64:0123456789abcdef"));
    CHECK(rs::readSession(dir, &info) == rs::SessionRead::Ok);
    CHECK(info.stage == "load-failed");
    CHECK(rs::isStaleSession(dir)); /* still active: restart is needed */

    CHECK(rs::endSession(dir, "fnv1a64:0123456789abcdef"));
    CHECK(rs::readSession(dir, &info) == rs::SessionRead::Ok);
    CHECK(info.stage == "clean");
    CHECK(!info.active);
    CHECK(info.clean);
    CHECK(!rs::isStaleSession(dir));

    /* invalid tokens and stages are refused and leave the file alone */
    CHECK(!rs::writeSession(dir, rs::SessionInfo{.stage = "", .active = true, .clean = false,
                                                 .payload = "tok"}));
    CHECK(!rs::writeSession(dir, rs::SessionInfo{.stage = "Bad Stage", .active = true,
                                                 .clean = false, .payload = "tok"}));
    CHECK(!rs::writeSession(dir, rs::SessionInfo{.stage = "prepare", .active = true,
                                                 .clean = false, .payload = "has space"}));
    CHECK(!rs::writeSession(dir, rs::SessionInfo{.stage = "prepare", .active = true,
                                                 .clean = false, .payload = std::string(65, 'a')}));
    CHECK(rs::readSession(dir, &info) == rs::SessionRead::Ok);
    CHECK(info.stage == "clean");

    /* corrupt or odd files fail closed (stale => safe mode) */
    const std::string bad_dir = make_tmp("state-bad");
    write_raw(bad_dir + "/session", "garbage\n");
    CHECK(rs::readSession(bad_dir, &info) == rs::SessionRead::Invalid);
    CHECK(info.stage == "clean"); /* untouched on Invalid */
    CHECK(rs::isStaleSession(bad_dir));
    write_raw(bad_dir + "/session", "stage=clean\nactive=1\nclean=1\npayload=tok\n");
    CHECK(!rs::isStaleSession(bad_dir)); /* stale means active=1 with clean=0 */
    write_raw(bad_dir + "/session",
              "stage=ready\nactive=1\nclean=0\npayload=tok\nextra=1\n");
    CHECK(rs::readSession(bad_dir, &info) == rs::SessionRead::Invalid);
    CHECK(rs::isStaleSession(bad_dir));
    write_raw(bad_dir + "/session", "stage=ready\nactive=2\nclean=0\npayload=tok\n");
    CHECK(rs::readSession(bad_dir, &info) == rs::SessionRead::Invalid);
    write_raw(bad_dir + "/session", "stage=ready\nactive=1\nclean=0\n");
    CHECK(rs::readSession(bad_dir, &info) == rs::SessionRead::Invalid);
    write_raw(bad_dir + "/session", "stage=ready\nactive=1\nclean=0\npayload=tok\n");
    CHECK(rs::isStaleSession(bad_dir)); /* well-formed stale marker */
    write_raw(bad_dir + "/session", std::string(600, 'x'));
    CHECK(rs::readSession(bad_dir, &info) == rs::SessionRead::Invalid);
    write_raw(bad_dir + "/session", "stage=clean\nactive=0\nclean=1\npayload=tok\n");
    CHECK(rs::readSession(bad_dir, &info) == rs::SessionRead::Ok);
    CHECK(!rs::isStaleSession(bad_dir));

    /* a directory where the marker belongs is not a marker */
    const std::string dir_dir = make_tmp("state-dir");
    mkdir((dir_dir + "/session").c_str(), 0777);
    CHECK(rs::readSession(dir_dir, &info) == rs::SessionRead::Invalid);
    CHECK(rs::isStaleSession(dir_dir));

    /* nested dirs are created by writeSession */
    const std::string nested = g_tmp + "/a/b/c/state";
    CHECK(rs::writeSession(nested, rs::SessionInfo{.stage = "prepare", .active = true,
                                                   .clean = false, .payload = "tok"}));
    CHECK(rs::readSession(nested, &info) == rs::SessionRead::Ok);
    CHECK(info.stage == "prepare");

    /* the temp file is renamed away, no stray file left behind */
    CHECK(access((dir + "/session.tmp").c_str(), F_OK) != 0);

    /* a file where a directory is needed makes the write fail, not crash */
    const std::string file_path = g_tmp + "/not-a-dir";
    write_raw(file_path, "x");
    CHECK(!rs::writeSession(file_path + "/state", rs::SessionInfo{.stage = "prepare",
                                                                  .active = true,
                                                                  .clean = false,
                                                                  .payload = "tok"}));
}

/* ---- mod scan / block builder -------------------------------------------- */

static std::string minimal_mod_json(const std::string &id) {
    return "{\"format\":\"rs-mod-decl/1\",\"id\":\"" + id +
           "\",\"name\":\"Test Mod\",\"version\":\"1.0.0\",\"author\":\"Tester\","
           "\"capabilities\":[],\"page\":{\"title\":\"Test\",\"items\":[]}}";
}

static std::string demo_mod_json(void) {
    return R"({
  "format": "rs-mod-decl/1",
  "id": "demo_trainer",
  "name": "Demo Trainer",
  "version": "1.0.0",
  "author": "RetailStack",
  "capabilities": ["player", "vehicle", "world", "config"],
  "config": [
    {"key": "god", "type": "bool", "default": false},
    {"key": "heal", "type": "int", "default": 25, "min": 0, "max": 100, "step": 5},
    {"key": "hour", "type": "int", "default": 12, "min": 0, "max": 23, "step": 1},
    {"key": "weather", "type": "choice", "choices": ["Sunny", "Clear", "Clouds"], "default": "Sunny"}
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
       "actions": [{"call": "world.set_time", "args": [{"config": "hour"}, 0]}]},
      {"type": "choice", "id": "weather", "label": "Weather", "config": "weather",
       "actions": [{"call": "world.set_weather", "args": [{"config": "weather"}]}]},
      {"type": "action", "id": "repair", "label": "Repair vehicle",
       "actions": [{"call": "vehicle.repair", "args": []}]},
      {"type": "info", "id": "about", "label": "About", "text": "Example mod"}
    ]
  }
})";
}

static void test_decl_parser(void) {
    rs::DeclMod mod;
    std::string error;
    CHECK(rs::parseDeclMod(demo_mod_json(), mod, error));
    CHECK(mod.id == "demo_trainer");
    CHECK_INT(mod.capabilities,
              RS_CAP_PLAYER | RS_CAP_VEHICLE | RS_CAP_WORLD | RS_CAP_CONFIG);
    CHECK_INT(mod.configs.size(), 4);
    CHECK_INT(mod.items.size(), 7);
    CHECK_INT(mod.items[0].actions[0].args[0].kind, RS_DECL_ARG_VALUE);
    CHECK_INT(mod.items[2].actions.size(), 0);

    /* strict JSON: duplicate key, unknown field, trailing data, bad escape */
    CHECK(!rs::parseDeclMod(R"({"format":"rs-mod-decl/1","format":"rs-mod-decl/1"})", mod,
                            error));
    CHECK(!rs::parseDeclMod(
        R"({"format":"rs-mod-decl/1","id":"x1","name":"N","version":"1","author":"A","capabilities":[],"page":{"title":"T","items":[]},"extra":1})",
        mod, error));
    CHECK(!rs::parseDeclMod(minimal_mod_json("x1") + "x", mod, error));
    CHECK(rs::parseDeclMod(minimal_mod_json("x1"), mod, error));
    CHECK(!rs::parseDeclMod(
        R"({"format":"rs-mod-decl/1","id":"x1","name":"bad\q","version":"1","author":"A","capabilities":[],"page":{"title":"T","items":[]}})",
        mod, error));
    CHECK(!rs::parseDeclMod(
        R"({"format":"rs-mod-decl/1","id":"x1","name":"N\u0000","version":"1","author":"A","capabilities":[],"page":{"title":"T","items":[]}})",
        mod, error));

    /* schema: missing capability, out-of-range literal, unknown call */
    const auto replace_once = [](std::string s, const std::string &from, const std::string &to) {
        const size_t at = s.find(from);
        if (at != std::string::npos) {
            s.replace(at, from.size(), to);
        }
        return s;
    };
    std::string no_cap = replace_once(demo_mod_json(),
                                      "[\"player\", \"vehicle\", \"world\", \"config\"]",
                                      "[\"player\", \"config\"]");
    CHECK(!rs::parseDeclMod(no_cap, mod, error));
    std::string bad_heal = replace_once(
        demo_mod_json(),
        "[{\"call\": \"player.heal\", \"args\": [{\"config\": \"heal\"}]}]",
        "[{\"call\": \"player.heal\", \"args\": [99999]}]") ;
    CHECK(!rs::parseDeclMod(bad_heal, mod, error));
    std::string bad_call = replace_once(demo_mod_json(), "\"vehicle.repair\"", "\"vehicle.teleport\"");
    CHECK(!rs::parseDeclMod(bad_call, mod, error));
}

static void test_mod_loader(void) {
    /* empty block has reserved record slots, normal and safe mode */
    for (const bool safe : {false, true}) {
        const std::vector<uint8_t> block = rs::emptyModsBlock(safe);
        CHECK_INT(block.size(), RS_MODS_BLOCK_MIN_BYTES);
        CHECK_INT(get_u32(block, 0), RS_MODS_BLOCK_MAGIC);
        CHECK_INT(get_u32(block, 4), RS_MODS_BLOCK_VERSION);
        CHECK_INT(get_u32(block, 8), RS_MODS_BLOCK_MIN_BYTES);
        CHECK_INT(get_u32(block, 12), 0);
        CHECK_INT(get_u32(block, 16), safe ? RS_MODS_FLAG_SAFE_MODE : 0u);
        CHECK_INT(get_u32(block, 20), 0);
        CHECK(rs_decl_validate_block(reinterpret_cast<const RsModsBlock *>(block.data())));
    }

    /* missing directory is an empty result with a note */
    rs::ModsLoad missing = rs::loadMods(g_tmp + "/no-mods-here", false);
    CHECK_INT(missing.found, 0);
    CHECK_INT(missing.loaded, 0);
    CHECK_INT(missing.skipped, 0);
    CHECK_INT(missing.block.size(), RS_MODS_BLOCK_MIN_BYTES);
    CHECK_INT(missing.flags, 0);
    CHECK_INT(missing.notes.size(), 1);

    const std::string dir = make_tmp("mods");
    /* valid rs-mod-decl/1 file */
    write_raw(dir + "/demo_trainer.json", demo_mod_json());
    /* bad names */
    write_raw(dir + "/Bad.json", minimal_mod_json("bad"));
    write_raw(dir + "/a.json", minimal_mod_json("a"));
    write_raw(dir + "/has space.json", minimal_mod_json("space"));
    /* wrong content */
    write_raw(dir + "/notjson.json", "hello world");
    write_raw(dir + "/wrongformat.json", "{\"format\":\"other/1\"}");
    write_raw(dir + "/array.json", "[\"rs-mod-decl/1\"]");
    /* empty file and oversized file */
    write_raw(dir + "/empty.json", "");
    write_raw(dir + "/big.json", "{\"format\":\"rs-mod-decl/1\",\"pad\":\"" +
                                     std::string(8192, 'a') + "\"}");
    /* non-JSON files and hidden files are ignored */
    write_raw(dir + "/readme.txt", "{\"format\":\"rs-mod-decl/1\"}");
    write_raw(dir + "/.hidden.json", minimal_mod_json("hidden"));
    mkdir((dir + "/dir.json").c_str(), 0777);

    rs::ModsLoad r = rs::loadMods(dir, false);
    CHECK_INT(r.found, 10); /* all *.json entries except hidden (dir.json included) */
    CHECK_INT(r.loaded, 1);
    CHECK_INT(r.skipped, 9);
    CHECK_INT(r.flags, 0);
    CHECK_INT(get_u32(r.block, 8), r.block.size());
    CHECK_INT(get_u32(r.block, 12), 1); /* mod_count */
    CHECK_INT(get_u32(r.block, 16), 0);
    CHECK(rs_decl_validate_block(reinterpret_cast<const RsModsBlock *>(r.block.data())));
    CHECK(!r.notes.empty());
    CHECK(r.notes.size() <= 8); /* notes are bounded */

    /* safe mode: block and flags carry RS_MODS_FLAG_SAFE_MODE, nothing loads */
    rs::ModsLoad s = rs::loadMods(dir, true);
    CHECK_INT(s.found, 10);
    CHECK_INT(s.loaded, 0);
    CHECK_INT(s.skipped, 10);
    CHECK_INT(s.block.size(), RS_MODS_BLOCK_MIN_BYTES);
    CHECK_INT(s.flags, RS_MODS_FLAG_SAFE_MODE);
    CHECK_INT(get_u32(s.block, 16), RS_MODS_FLAG_SAFE_MODE);
    CHECK(rs_decl_validate_block(reinterpret_cast<const RsModsBlock *>(s.block.data())));
    CHECK(!s.notes.empty());

    /* file name and mod id must agree */
    const std::string mismatch = make_tmp("mods-mismatch");
    write_raw(mismatch + "/wanted.json", minimal_mod_json("other"));
    rs::ModsLoad mm = rs::loadMods(mismatch, false);
    CHECK_INT(mm.loaded, 0);
    CHECK_INT(mm.skipped, 1);

    /* mod limit: 8 loaded, the 9th is skipped */
    const std::string many = make_tmp("mods-many");
    for (int i = 0; i < 9; i++) {
        const std::string id = "mod_" + std::to_string(i);
        write_raw(many + "/" + id + ".json", minimal_mod_json(id));
    }
    rs::ModsLoad m = rs::loadMods(many, false);
    CHECK_INT(m.found, 9);
    CHECK_INT(m.loaded, 8);
    CHECK_INT(m.skipped, 1);
    CHECK(rs_decl_validate_block(reinterpret_cast<const RsModsBlock *>(m.block.data())));

    /* empty directory: no candidates, no notes */
    const std::string empty = make_tmp("mods-empty");
    rs::ModsLoad e = rs::loadMods(empty, false);
    CHECK_INT(e.found, 0);
    CHECK_INT(e.skipped, 0);
    CHECK_INT(e.loaded, 0);
    CHECK_INT(e.notes.size(), 0);
    CHECK_INT(e.block.size(), RS_MODS_BLOCK_MIN_BYTES);

    /* a directory where the mods directory should be: no crash, empty result */
    write_raw(g_tmp + "/mods-file", "x");
    rs::ModsLoad f = rs::loadMods(g_tmp + "/mods-file", false);
    CHECK_INT(f.found, 0);
    CHECK_INT(f.block.size(), RS_MODS_BLOCK_MIN_BYTES);
}

int main() {
    char templ[] = "/tmp/rs-loader-tests.XXXXXX";
    const char *made = mkdtemp(templ);
    if (!made) {
        std::printf("FAIL: mkdtemp\n");
        return 1;
    }
    g_tmp = made;

    test_session();
    test_decl_parser();
    test_mod_loader();

    /* best-effort cleanup */
    const std::string cmd = "rm -rf '" + g_tmp + "'";
    const int ignored = std::system(cmd.c_str());
    (void)ignored;

    std::printf("loader host tests: %d checks, %d failed\n", g_checks, g_fails);
    return g_fails == 0 ? 0 : 1;
}
