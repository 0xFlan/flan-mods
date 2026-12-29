#include "check.hpp"
#include "game.hpp"

#include "ol/ol.hpp"
#include "core/shared.hpp"
#include "rs_api.h"
#include "rs_browser.h"
#include "rs_catalog_block.h"
#include "rs_decl.h"
#include "rs_decl_calls.h"
#include "rs_host.h"
#include "rs_mods_block.h"
#include "rs_pcmods_block.h"
#include "rs_pcmods_block_builder.hpp"

#include <cstring>
#include <string>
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
    CHECK(test::shows("FLAN MOD MENU"));
    CHECK(test::shows("github.com/0xFlan"));
    CHECK(!test::shows("Open Leonida"));
    CHECK(!test::shows("Flan Mods"));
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

struct CatalogDef {
    const char *id;
    const char *name;
    const char *author;
    const char *version;
    const char *kindName;
    const char *runtime;
    const char *summary;
    const char *needs;
    const char *source;
    const char *installed;
    uint32_t kindCode;
    uint32_t state;
    uint64_t size;
};

void w64(std::vector<uint8_t> &b, size_t at, uint64_t v) {
    w32(b, at, static_cast<uint32_t>(v & 0xffffffffu));
    w32(b, at + 4, static_cast<uint32_t>(v >> 32));
}

std::vector<uint8_t> make_catalog_block(const CatalogDef *defs, uint32_t count, uint32_t flags = 0) {
    std::vector<uint8_t> b(RS_CATALOG_BLOCK_MIN_BYTES, 0);
    for (uint32_t i = 0; i < count && i < RS_CATALOG_MAX; i++) {
        const size_t rec = RS_CATALOG_RECORDS_OFF + static_cast<size_t>(i) * RS_CATALOG_ENTRY_SIZE;
        w32(b, rec + 0, str(b, defs[i].id));
        w32(b, rec + 4, str(b, defs[i].name));
        w32(b, rec + 8, str(b, defs[i].author));
        w32(b, rec + 12, str(b, defs[i].version));
        w32(b, rec + 16, defs[i].summary[0] ? str(b, defs[i].summary) : 0u);
        w32(b, rec + 20, str(b, defs[i].kindName));
        w32(b, rec + 24, str(b, defs[i].runtime));
        w32(b, rec + 28, defs[i].needs[0] ? str(b, defs[i].needs) : 0u);
        w32(b, rec + 32, defs[i].source[0] ? str(b, defs[i].source) : 0u);
        w32(b, rec + 36, defs[i].installed[0] ? str(b, defs[i].installed) : 0u);
        w32(b, rec + 40, defs[i].kindCode);
        w32(b, rec + 44, defs[i].state);
        w32(b, rec + 48, 0);
        w32(b, rec + 52, 0);
        w64(b, rec + 56, defs[i].size);
    }
    w32(b, 0, RS_CATALOG_BLOCK_MAGIC);
    w32(b, 4, RS_CATALOG_BLOCK_VERSION);
    w32(b, 8, static_cast<uint32_t>(b.size()));
    w32(b, 12, count);
    w32(b, 16, flags);
    w32(b, 20, 0);
    return b;
}

struct PcModDef {
    const char *id;
    const char *name;
    uint32_t state;
    const char *reason;
};

std::vector<uint8_t> make_pcmods_block(const PcModDef *defs, uint32_t count, uint32_t flags) {
    const uint32_t n = count < RS_PCMODS_MAX ? count : RS_PCMODS_MAX;
    std::vector<RsPcModsBlockItem> items;
    items.reserve(n);
    for (uint32_t i = 0; i < n; i++) {
        RsPcModsBlockItem item;
        item.id = defs[i].id;
        item.name = defs[i].name;
        item.version = "";
        item.reason = defs[i].reason;
        item.state = defs[i].state;
        item.image_count = 1;
        items.push_back(item);
    }
    return rs_pcmods_build_block(items.data(), n, flags);
}

void attach_pcmods(std::vector<uint8_t> &storage, uint32_t count, uint32_t flags) {
    test::game.host.rsPcMods = storage.data();
    test::game.host.rsPcModsSize = storage.size();
    test::game.host.rsPcModsCount = count;
    test::game.host.rsPcModsFlags = flags;
}

void attach_catalog(std::vector<uint8_t> &storage, uint32_t count) {
    test::game.host.rsCatalog = reinterpret_cast<const RsCatalogBlock *>(storage.data());
    test::game.host.rsCatalogSize = storage.size();
    test::game.host.rsCatalogCount = count;
    rsBrowserReset();
}

void choose_browser() {
    test::openMenu();
    CHECK(test::choose("Mods"));
    CHECK(test::shows("BROWSE MODS"));
    CHECK(test::choose("Browse mods"));
    CHECK(test::shows("FLAN MOD MENU"));
    CHECK(test::shows("CATALOG"));
}

} // namespace

TEST(rsBrowserListsAndStagesEveryModKind) {
    test::start();
    const CatalogDef defs[] = {
        {"decl-one", "Decl Mod", "Tester", "1.0.0", "decl", "decl", "A decl mod", "rs-decl/1", "catalog/mods.json", "",
         RS_CATALOG_KIND_DECL, RS_CATALOG_STATE_AVAILABLE, 1200},
        {"pcm-one", "PCM Mod", "Tester", "1.1.0", "pcm", "pcm", "A pcm mod", "", "catalog/mods.json", "",
         RS_CATALOG_KIND_PCM, RS_CATALOG_STATE_AVAILABLE, 2048},
        {"rsmod-one", "RSMod", "Tester", "1.2.0", "rsmod", "rsmod", "A script mod", "rsmod/1", "catalog/mods.json", "",
         RS_CATALOG_KIND_RSMOD, RS_CATALOG_STATE_AVAILABLE, 4096},
        {"vimod-one", "VIMod Mod", "Tester", "1.3.0", "vimod", "vimod-loader", "A vimod beta mod", "", "catalog/mods.json", "",
         RS_CATALOG_KIND_VIMOD, RS_CATALOG_STATE_AVAILABLE, 8192},
        {"vehicle-one", "Real Vehicles Pack", "Tester", "1.4.0", "vehicle_pack", "vehicle_pack", "A vehicle pack", "",
         "catalog/mods.json", "", RS_CATALOG_KIND_VEHICLE_PACK, RS_CATALOG_STATE_AVAILABLE, 3710220096ULL},
    };
    std::vector<uint8_t> storage = make_catalog_block(defs, 5);
    attach_catalog(storage, 5);
    choose_browser();
    CHECK(test::shows("FILTER: ALL"));
    CHECK(test::shows("MODS 5/5"));
    CHECK(test::shows("Decl Mod"));
    CHECK(test::shows("PCM Mod"));
    CHECK(test::shows("Real Vehicles Pack"));
    CHECK(test::shows("3.46 GB"));
    SharedBlock *shared = test::game.host.shared;
    for (uint32_t i = 0; i < 5; i++) {
        if (i > 0) {
            CHECK(test::shows(defs[i].name));
            test::press(buttons::padDown);
        }
        test::press(buttons::cross);
        CHECK(test::shows("MOD DETAIL"));
        CHECK(test::shows(defs[i].name));
        CHECK(test::shows(defs[i].summary));
        CHECK(test::shows(defs[i].kindName));
        CHECK(test::shows(defs[i].runtime));
        CHECK(test::shows("ACCEPT: STAGE"));
        test::press(buttons::cross);
        CHECK_EQUAL(static_cast<int32_t>(shared->browserRequestAction), 1);
        CHECK(std::strcmp(shared->browserRequestId, defs[i].id) == 0);
        CHECK((shared->browserRequestSequence & 1u) == 0u);
        CHECK(test::shows("Queueing "));
        CHECK(test::shows(defs[i].name));
        CHECK(test::shows("..."));
        shared->browserAckSequence = shared->browserRequestSequence;
        shared->browserAckStatus = SharedBlock::browserStatusOk;
        test::frame();
        CHECK(test::shows("Queued "));
        CHECK(test::shows("ACCEPT: QUEUED"));
        test::press(buttons::circle);
    }
    test::press(test::openCombo);
    CHECK(!test::shows("MOD DETAIL"));
    CHECK(!test::shows("FLAN MOD MENU"));
}

TEST(rsBrowserFiltersAndShowsUpdateState) {
    test::start();
    const CatalogDef defs[] = {
        {"alpha", "Alpha", "Tester", "1.0.0", "decl", "decl", "Available decl", "", "", "",
         RS_CATALOG_KIND_DECL, RS_CATALOG_STATE_AVAILABLE, 100},
        {"beta", "Beta", "Tester", "3.0.0", "vimod", "vimod-loader", "Needs an update", "vimod-loader/0.34",
         "https://github.com/example/beta", "2.9.0", RS_CATALOG_KIND_VIMOD, RS_CATALOG_STATE_UPDATE, 200},
        {"gamma", "Gamma", "Tester", "1.0.0", "pcm", "pcm", "Installed pcm", "", "", "1.0.0",
         RS_CATALOG_KIND_PCM, RS_CATALOG_STATE_INSTALLED, 300},
        {"delta", "Delta", "Tester", "1.0.0", "vehicle_pack", "vehicle_pack", "Available pack", "", "", "",
         RS_CATALOG_KIND_VEHICLE_PACK, RS_CATALOG_STATE_AVAILABLE, 400},
    };
    std::vector<uint8_t> storage = make_catalog_block(defs, 4);
    attach_catalog(storage, 4);
    choose_browser();
    CHECK(test::shows("MODS 4/4"));
    test::press(buttons::r1);
    CHECK(test::shows("FILTER: INSTALLED"));
    CHECK(test::shows("MODS 2/4"));
    CHECK(test::shows("Beta"));
    CHECK(test::shows("Gamma"));
    CHECK(!test::shows("Alpha"));
    CHECK(!test::shows("Delta"));
    test::press(buttons::r1);
    CHECK(test::shows("FILTER: AVAILABLE"));
    CHECK(test::shows("MODS 2/4"));
    CHECK(test::shows("Alpha"));
    CHECK(test::shows("Delta"));
    CHECK(!test::shows("Beta"));
    CHECK(!test::shows("Gamma"));
    test::press(buttons::r1);
    CHECK(test::shows("FILTER: UPDATES"));
    CHECK(test::shows("MODS 1/4"));
    CHECK(test::shows("Beta"));
    CHECK(!test::shows("Alpha"));
    test::press(buttons::cross);
    CHECK(test::shows("VERSION: 3.0.0 (INSTALLED 2.9.0)"));
    CHECK(test::shows("STATE: UPDATE"));
    CHECK(test::shows("NEEDS: vimod-loader/0.34"));
    CHECK(test::shows("ACCEPT: STAGE UPDATE"));
    test::press(buttons::l1);
    CHECK(test::shows("FILTER: AVAILABLE"));
    CHECK(!test::shows("ACCEPT: STAGE UPDATE"));
    test::press(buttons::r1);
    test::press(buttons::cross);
    test::press(buttons::cross);
    SharedBlock *shared = test::game.host.shared;
    CHECK_EQUAL(static_cast<int32_t>(shared->browserRequestAction), 1);
    CHECK(std::strcmp(shared->browserRequestId, "beta") == 0);
    shared->browserAckSequence = shared->browserRequestSequence;
    shared->browserAckStatus = SharedBlock::browserStatusDenied;
    test::frame();
    CHECK(test::shows("ERROR: Request denied"));
}

TEST(rsBrowserFilterKeepsQueuedStatusAndInstalledUpdate) {
    test::start();
    const CatalogDef defs[] = {
        {"alpha", "Alpha", "Tester", "1.0.0", "decl", "decl", "Available decl", "", "", "",
         RS_CATALOG_KIND_DECL, RS_CATALOG_STATE_AVAILABLE, 100},
        {"beta", "Beta", "Tester", "1.0.0", "decl", "decl", "Other decl", "", "", "",
         RS_CATALOG_KIND_DECL, RS_CATALOG_STATE_AVAILABLE, 200},
    };
    std::vector<uint8_t> storage = make_catalog_block(defs, 2);
    attach_catalog(storage, 2);
    choose_browser();
    test::press(buttons::cross);
    test::press(buttons::cross);
    SharedBlock *shared = test::game.host.shared;
    CHECK_EQUAL(static_cast<int32_t>(shared->browserRequestAction), 1);
    CHECK(std::strcmp(shared->browserRequestId, "alpha") == 0);
    const uint32_t sequence = shared->browserRequestSequence;
    /* The loader marks the mapped entry queued before it acknowledges. */
    w32(storage, RS_CATALOG_RECORDS_OFF + 44, RS_CATALOG_STATE_QUEUED);
    shared->browserAckSequence = sequence;
    shared->browserAckStatus = SharedBlock::browserStatusOk;
    test::frame();
    CHECK(test::shows("Queued "));
    CHECK(test::shows("ACCEPT: QUEUED"));

    /* Filter changes keep the queued message and do not send a new request. */
    test::press(buttons::r1);
    CHECK(test::shows("FILTER: INSTALLED"));
    CHECK(test::shows("Queued "));
    CHECK_EQUAL(static_cast<int32_t>(shared->browserRequestSequence), static_cast<int32_t>(sequence));
    test::press(buttons::l1);
    CHECK(test::shows("FILTER: ALL"));
    CHECK(test::shows("Queued "));
    CHECK(test::shows("QUEUED"));
    CHECK_EQUAL(static_cast<int32_t>(shared->browserRequestSequence), static_cast<int32_t>(sequence));

    /* When the host worker finishes, the loader updates the block state. */
    w32(storage, RS_CATALOG_RECORDS_OFF + 44, RS_CATALOG_STATE_INSTALLED);
    test::frame();
    CHECK(test::shows("Installed "));
    CHECK(test::shows("INSTALLED"));
    CHECK(!test::shows("QUEUED"));
}

TEST(rsBrowserSafeModeBlocksStage) {
    test::start();
    const CatalogDef defs[] = {
        {"safe-one", "Safe Mod", "Tester", "1.0.0", "decl", "decl", "Safe mode test", "", "", "",
         RS_CATALOG_KIND_DECL, RS_CATALOG_STATE_AVAILABLE, 100},
    };
    std::vector<uint8_t> storage = make_catalog_block(defs, 1);
    attach_catalog(storage, 1);
    test::game.host.rsHostFlags = RS_HOST_FLAG_SAFE_MODE;
    choose_browser();
    CHECK(test::shows("SAFE MODE"));
    test::press(buttons::cross);
    CHECK(test::shows("ACCEPT: STAGE"));
    test::press(buttons::cross);
    CHECK(test::shows("ERROR: Safe mode: staging is off"));
    CHECK_EQUAL(static_cast<int32_t>(test::game.host.shared->browserRequestSequence), 0);
    test::press(buttons::circle);
    test::press(buttons::circle);
    CHECK(test::shows("BROWSE MODS"));
}

TEST(rsPcModsPageShowsInstallResultNotPlanState) {
    test::start();
    const PcModDef defs[] = {
        {"good", "Good Mod", RS_PCMODS_STATE_INSTALLED, ""},
        {"bad", "Bad Mod", RS_PCMODS_STATE_INSTALL_FAILED, "could not write image"},
        {"blocked", "Blocked Mod", RS_PCMODS_STATE_NEEDS_VISE, "needs VISE/Luau"},
    };
    const uint32_t flags = RS_PCMODS_FLAG_PLAN_COMPLETE | RS_PCMODS_FLAG_INSTALL_RESULT;
    std::vector<uint8_t> storage = make_pcmods_block(defs, 3, flags);
    CHECK(!storage.empty());
    CHECK(rs_pcmods_result_valid(reinterpret_cast<const RsPcModsBlock *>(storage.data()),
                                 static_cast<uint32_t>(storage.size())));
    attach_pcmods(storage, 3, flags);
    test::openMenu();
    CHECK(test::choose("Mods"));
    CHECK(test::choose("PC mods"));
    CHECK(test::select("Install"));
    CHECK(test::shows("1 installed, 1 failed, 1 not installed"));
    CHECK(test::select("Good Mod"));
    CHECK(test::shows("installed - 0.0 MB"));
    CHECK(test::select("Bad Mod"));
    CHECK(test::shows("install failed - 0.0 MB - could not write image"));
    CHECK(test::select("Blocked Mod"));
    CHECK(test::shows("not installed - needs VISE"));
    CHECK(!test::shows("planned"));
}

TEST(rsPcModsStatusShowsInstallCounts) {
    test::start();
    const PcModDef defs[] = {
        {"good", "Good Mod", RS_PCMODS_STATE_INSTALLED, ""},
        {"bad", "Bad Mod", RS_PCMODS_STATE_INSTALL_FAILED, "could not write image"},
    };
    const uint32_t flags = RS_PCMODS_FLAG_PLAN_COMPLETE | RS_PCMODS_FLAG_INSTALL_RESULT;
    std::vector<uint8_t> storage = make_pcmods_block(defs, 2, flags);
    attach_pcmods(storage, 2, flags);
    test::openMenu();
    CHECK(test::choose("Status / Logs"));
    CHECK(test::shows("1 installed / 2 mods, 1 failed"));
    CHECK(!test::shows("planned"));
}

TEST(rsPcModsPageRejectsPlanOnlyBlock) {
    test::start();
    const PcModDef defs[] = {{"ready", "Ready Mod", RS_PCMODS_STATE_READY, "ready to install"}};
    const uint32_t flags = RS_PCMODS_FLAG_PLAN_COMPLETE;
    std::vector<uint8_t> storage = make_pcmods_block(defs, 1, flags);
    attach_pcmods(storage, 1, flags);
    test::openMenu();
    CHECK(test::choose("Mods"));
    CHECK(test::choose("PC mods"));
    CHECK(test::shows("install status unavailable"));
    CHECK(!test::shows("planned"));
    CHECK(!test::shows("ready to install"));
}

TEST(rsPcModsPageHandlesZeroAndSafeModeResults) {
    {
        test::start();
        const uint32_t flags = RS_PCMODS_FLAG_PLAN_COMPLETE | RS_PCMODS_FLAG_INSTALL_RESULT;
        std::vector<uint8_t> storage = make_pcmods_block(nullptr, 0, flags);
        CHECK(!storage.empty());
        if (storage.empty()) {
            return;
        }
        const auto *block = reinterpret_cast<const RsPcModsBlock *>(storage.data());
        CHECK(rs_pcmods_result_valid(block, static_cast<uint32_t>(storage.size())));
        attach_pcmods(storage, 0, flags);
        test::openMenu();
        CHECK(test::choose("Mods"));
        CHECK(test::choose("PC mods"));
        CHECK(test::select("Install"));
        CHECK(test::shows("no mods"));
        CHECK(test::select("Mods"));
        CHECK(test::shows("No PC mods installed"));
        CHECK(!test::shows("planned"));
    }
    {
        test::start();
        const PcModDef defs[] = {{"safe", "Safe Mod", RS_PCMODS_STATE_SAFE_MODE, "safe mode"}};
        const uint32_t flags = RS_PCMODS_FLAG_PLAN_COMPLETE | RS_PCMODS_FLAG_SAFE_MODE |
                               RS_PCMODS_FLAG_INSTALL_RESULT;
        std::vector<uint8_t> storage = make_pcmods_block(defs, 1, flags);
        CHECK(!storage.empty());
        if (storage.empty()) {
            return;
        }
        const auto *block = reinterpret_cast<const RsPcModsBlock *>(storage.data());
        CHECK(rs_pcmods_result_valid(block, static_cast<uint32_t>(storage.size())));
        attach_pcmods(storage, 1, flags);
        test::openMenu();
        CHECK(test::choose("Mods"));
        CHECK(test::choose("PC mods"));
        CHECK(test::select("Auto-load"));
        CHECK(test::shows("off - safe mode"));
        CHECK(test::select("Install"));
        CHECK(test::shows("0 installed, 1 not installed"));
        CHECK(!test::shows("planned"));
    }
}

TEST(rsPcModsResultBlockTruncatesReasonAtUtf8Boundary) {
    std::string longReason;
    for (int i = 0; i < 60; i++) {
        longReason += "\xE2\x82\xAC";
    }
    const PcModDef defs[] = {{"bad", "Bad Mod", RS_PCMODS_STATE_INSTALL_FAILED, longReason.c_str()}};
    const uint32_t flags = RS_PCMODS_FLAG_PLAN_COMPLETE | RS_PCMODS_FLAG_INSTALL_RESULT;
    std::vector<uint8_t> storage = make_pcmods_block(defs, 1, flags);
    CHECK(!storage.empty());
    if (storage.empty()) {
        return;
    }
    const auto *block = reinterpret_cast<const RsPcModsBlock *>(storage.data());
    CHECK(rs_pcmods_result_valid(block, static_cast<uint32_t>(storage.size())));
    const RsPcModsRecord *rec = rs_pcmods_record(block, 0);
    CHECK(rec != nullptr);
    if (rec) {
        const std::string got(rs_pcmods_string(block, rec->reason_off));
        CHECK(got.size() == 159u);
        CHECK(got == longReason.substr(0, 159));
    }
}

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
