#include "check.hpp"
#include "game.hpp"

#include "ol/ol.hpp"
#include "rs_api.h"
#include "rs_decl.h"
#include "rs_decl_calls.h"
#include "rs_host.h"
#include "rs_mods_block.h"

#include <cstring>
#include <vector>

using namespace ol;

/* The loader turns the block's RS_MODS_FLAG_SAFE_MODE into Host::rsHostFlags = RS_HOST_FLAG_SAFE_MODE
 * (base/loader/src/map.cpp). The menu must read that host flag, not the block flag. */
TEST(rsModsPageShowsSafeModeFromHostFlag) {
    test::start();
    CHECK_EQUAL(config.theme.style, static_cast<int32_t>(MenuStyle::Interaction));
    test::game.host.rsHostFlags = RS_HOST_FLAG_SAFE_MODE;
    test::game.host.rsModCount = 0;
    test::openMenu();
    CHECK(test::shows("FLAN MODS"));
    CHECK(test::shows("github.com/0xFlan"));
    CHECK(test::shows("Based on Open Leonida"));
    CHECK(test::choose("Mods"));
    CHECK(test::shows(">LOADED<"));
    CHECK(test::shows("safe mode - mods off"));
    CHECK(test::shows(">SAFE MODE<"));
    CHECK(test::shows(">on<"));
    CHECK(!test::shows(">off<"));
    CHECK(!test::shows(">0 mods<"));

    /* Without safe mode, the page shows the host's mod count. */
    test::game.host.rsHostFlags = 0;
    test::game.host.rsModCount = 2;
    test::frame();
    CHECK(test::shows(">2 mods<"));
    CHECK(test::shows(">off<"));
    CHECK(!test::shows(">on<"));
    CHECK(!test::shows("safe mode - mods off"));
}

TEST(rsStatusPageShowsSafeModeFromHostFlag) {
    test::start();
    test::game.host.rsHostFlags = RS_HOST_FLAG_SAFE_MODE;
    test::game.host.rsModCount = 0;
    test::openMenu();
    CHECK(test::choose("Status / Logs"));
    CHECK(test::shows("safe mode - mods off"));
    CHECK(test::shows(">on<"));
}

namespace {

void w32(std::vector<uint8_t> &b, size_t at, uint32_t v) {
    b[at + 0] = static_cast<uint8_t>(v & 0xffu);
    b[at + 1] = static_cast<uint8_t>((v >> 8) & 0xffu);
    b[at + 2] = static_cast<uint8_t>((v >> 16) & 0xffu);
    b[at + 3] = static_cast<uint8_t>((v >> 24) & 0xffu);
}

uint32_t str(std::vector<uint8_t> &b, const char *s) {
    const uint32_t off = static_cast<uint32_t>(b.size());
    while (*s) {
        b.push_back(static_cast<uint8_t>(*s++));
    }
    b.push_back(0);
    return off;
}

void align8(std::vector<uint8_t> &b) {
    while (b.size() % 8u != 0u) {
        b.push_back(0);
    }
}

std::vector<uint8_t> make_test_block() {
    std::vector<uint8_t> b(RS_MODS_BLOCK_MIN_BYTES, 0);
    align8(b);
    const uint32_t config_off = static_cast<uint32_t>(b.size());
    b.resize(b.size() + sizeof(RsDeclConfigRecord));
    align8(b);
    const uint32_t item_off = static_cast<uint32_t>(b.size());
    b.resize(b.size() + 3u * sizeof(RsDeclItemRecord));
    align8(b);
    const uint32_t action_off = static_cast<uint32_t>(b.size());
    b.resize(b.size() + 2u * sizeof(RsDeclActionRecord));
    align8(b);
    const uint32_t arg_off = static_cast<uint32_t>(b.size());
    b.resize(b.size() + sizeof(RsDeclArgRecord));

    const uint32_t id = str(b, "testmod");
    const uint32_t name = str(b, "Test Mod");
    const uint32_t version = str(b, "1.0.0");
    const uint32_t author = str(b, "Tester");
    const uint32_t key = str(b, "god");
    const uint32_t item0 = str(b, "god_mode");
    const uint32_t label0 = str(b, "God mode");
    const uint32_t item1 = str(b, "repair");
    const uint32_t label1 = str(b, "Repair vehicle");
    const uint32_t item2 = str(b, "about");
    const uint32_t label2 = str(b, "About");
    const uint32_t text2 = str(b, "Example mod");
    const uint32_t call0 = str(b, "player.set_invincible");
    const uint32_t call1 = str(b, "vehicle.repair");

    w32(b, config_off + 0, key);
    w32(b, config_off + 4, RS_DECL_CFG_BOOL);
    w32(b, config_off + 8, 0);
    w32(b, config_off + 12, 0);
    w32(b, config_off + 16, 0);

    w32(b, item_off + 0, RS_DECL_ITEM_TOGGLE);
    w32(b, item_off + 4, item0);
    w32(b, item_off + 8, label0);
    w32(b, item_off + 12, 0);
    w32(b, item_off + 16, 0);
    w32(b, item_off + 20, 0);
    w32(b, item_off + 24, 1);
    w32(b, item_off + 32, RS_DECL_ITEM_ACTION);
    w32(b, item_off + 36, item1);
    w32(b, item_off + 40, label1);
    w32(b, item_off + 44, RS_DECL_NO_INDEX);
    w32(b, item_off + 48, 0);
    w32(b, item_off + 52, 1);
    w32(b, item_off + 56, 1);
    w32(b, item_off + 64, RS_DECL_ITEM_INFO);
    w32(b, item_off + 68, item2);
    w32(b, item_off + 72, label2);
    w32(b, item_off + 76, RS_DECL_NO_INDEX);
    w32(b, item_off + 80, text2);
    w32(b, item_off + 84, 0);
    w32(b, item_off + 88, 0);

    w32(b, action_off + 0, RS_DECL_CALL_PLAYER_SET_INVINCIBLE);
    w32(b, action_off + 4, call0);
    w32(b, action_off + 8, 0);
    w32(b, action_off + 12, 1);
    w32(b, action_off + 16, RS_DECL_CALL_VEHICLE_REPAIR);
    w32(b, action_off + 20, call1);
    w32(b, action_off + 24, 0);
    w32(b, action_off + 28, 0);
    w32(b, arg_off + 0, RS_DECL_ARG_VALUE);
    w32(b, arg_off + 4, 0);
    w32(b, arg_off + 8, 0);

    const size_t mod_rec = RS_MODS_RECORDS_OFF;
    w32(b, mod_rec + 0, id);
    w32(b, mod_rec + 4, name);
    w32(b, mod_rec + 8, version);
    w32(b, mod_rec + 12, author);
    w32(b, mod_rec + 16, RS_CAP_PLAYER | RS_CAP_VEHICLE);
    w32(b, mod_rec + 20, config_off);
    w32(b, mod_rec + 24, 1);
    w32(b, mod_rec + 28, item_off);
    w32(b, mod_rec + 32, 3);
    w32(b, mod_rec + 36, action_off);
    w32(b, mod_rec + 40, 2);
    w32(b, mod_rec + 44, arg_off);
    w32(b, mod_rec + 48, 1);
    w32(b, mod_rec + 52, 0);

    w32(b, 0, RS_MODS_BLOCK_MAGIC);
    w32(b, 4, RS_MODS_BLOCK_VERSION);
    w32(b, 8, static_cast<uint32_t>(b.size()));
    w32(b, 12, 1);
    w32(b, 16, 0);
    w32(b, 20, 0);
    return b;
}

} // namespace

TEST(rsModsPageListsModsAndOpensGeneratedPage) {
    test::start();
    std::vector<uint8_t> storage = make_test_block();
    const auto *block = reinterpret_cast<const RsModsBlock *>(storage.data());
    CHECK(rs_decl_validate_block(block));
    test::game.host.rsMods = block;
    test::game.host.rsModsSize = storage.size();
    test::game.host.rsModCount = 1;
    test::game.host.rsHostFlags = 0;
    rs_host_set_mods(block, 0);
    test::openMenu();
    CHECK(test::choose("Mods"));
    CHECK(test::shows(">1 mod<"));
    CHECK(test::shows("TEST MOD"));
    CHECK(test::choose("Test Mod"));
    CHECK(test::shows("GOD MODE"));
    CHECK(test::shows("REPAIR VEHICLE"));
    CHECK(test::shows("ABOUT"));
    /* Pressing an action must not crash even when the PAL reports unsupported. */
    CHECK(test::choose("Repair vehicle"));
    CHECK(test::shows("GOD MODE"));
}
