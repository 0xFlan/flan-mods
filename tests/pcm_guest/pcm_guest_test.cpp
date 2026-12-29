/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Host tests for the minimal freestanding PC-mod guest runtime.
 * No converted Windows code is loaded or run. A host-compiled synthetic
 * routine goes through the real guest scheduler and shim import table. */
#include "pcm_guest.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>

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

namespace {

using GetTickCount64Fn = uint64_t (PCM_GUEST_ABI *)(void);
using ScriptRegisterFn = void (PCM_GUEST_ABI *)(void *module, pcm::guest::ScriptMain main);
using ScriptUnregisterFn = void (PCM_GUEST_ABI *)(void *module);
using ShowNotificationFn = void (PCM_GUEST_ABI *)(const char *utf8);
using LogLineFn = void (PCM_GUEST_ABI *)(const char *text);
using EntryFn = uint32_t (PCM_GUEST_ABI *)(void *module, uint32_t reason, void *reserved);

uint64_t g_ticks_value = 424242;
int g_ticks_calls = 0;
int g_log_calls = 0;
int g_notify_calls = 0;
char g_log_text[1024];
char g_notify_text[1024];

uint64_t hostTicks(void *ctx) {
    (void)ctx;
    g_ticks_calls++;
    return g_ticks_value;
}

void hostLog(void *ctx, const char *text) {
    (void)ctx;
    g_log_calls++;
    std::snprintf(g_log_text, sizeof(g_log_text), "%s", text != nullptr ? text : "");
}

void hostNotify(void *ctx, const char *text) {
    (void)ctx;
    g_notify_calls++;
    std::snprintf(g_notify_text, sizeof(g_notify_text), "%s", text != nullptr ? text : "");
}

void resetCallbacks() {
    g_ticks_calls = 0;
    g_log_calls = 0;
    g_notify_calls = 0;
    g_log_text[0] = '\0';
    g_notify_text[0] = '\0';
}

pcm::guest::Host makeHost() {
    pcm::guest::Host host{};
    host.ctx = nullptr;
    host.ticks_ms = &hostTicks;
    host.log = &hostLog;
    host.show_notification = &hostNotify;
    return host;
}

GetTickCount64Fn g_synth_tick = nullptr;
ShowNotificationFn g_synth_notify = nullptr;
LogLineFn g_synth_log = nullptr;
int g_synth_runs = 0;
uint64_t g_synth_seen_tick = 0;
char g_synth_seen_text[1024];

void PCM_GUEST_ABI syntheticScript(void) {
    g_synth_runs++;
    if (g_synth_tick != nullptr) {
        g_synth_seen_tick = g_synth_tick();
    }
    if (g_synth_log != nullptr) {
        g_synth_log("raw log from script");
    }
    if (g_synth_notify != nullptr) {
        g_synth_notify("raw notify from script");
        std::snprintf(g_synth_seen_text, sizeof(g_synth_seen_text), "%s", g_notify_text);
    }
}

int g_noop_runs = 0;
void PCM_GUEST_ABI noopScript(void) {
    g_noop_runs++;
}

int g_script_a_runs = 0;
int g_script_b_runs = 0;
void PCM_GUEST_ABI scriptA(void) {
    g_script_a_runs++;
}
void PCM_GUEST_ABI scriptB(void) {
    g_script_b_runs++;
}

int g_entry_calls = 0;
int g_entry_result = 1;
void *g_entry_module = nullptr;
uint32_t g_entry_reason = 0;
void *g_entry_reserved = nullptr;

uint32_t PCM_GUEST_ABI entryRoutine(void *module, uint32_t reason, void *reserved) {
    g_entry_calls++;
    g_entry_module = module;
    g_entry_reason = reason;
    g_entry_reserved = reserved;
    return g_entry_result != 0 ? 1u : 0u;
}

pcm::guest::ImageDesc imageForFunction(const void *fn, uint32_t mod_index, uint32_t flags) {
    const uint64_t address = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(fn));
    const uint64_t base = address & ~(pcm::guest::kPageSize - 1u);
    pcm::guest::ImageDesc image{};
    image.mod_index = mod_index;
    image.flags = flags;
    image.base = base;
    image.size = pcm::guest::kPageSize;
    image.entry_rva = static_cast<uint32_t>(address - base);
    image.reserved = 0;
    return image;
}

/* Makes a valid descriptor block whose image pages cover the host script
 * routines used by the scheduler tests. Script entry is not run. */
pcm::guest::Block makeScriptBlock() {
    const void *functions[] = {
        reinterpret_cast<const void *>(&syntheticScript),
        reinterpret_cast<const void *>(&noopScript),
        reinterpret_cast<const void *>(&scriptA),
        reinterpret_cast<const void *>(&scriptB),
    };
    pcm::guest::Block block{};
    block.magic = pcm::guest::kBlockMagic;
    block.version = pcm::guest::kBlockVersion;
    block.flags = 0;
    for (const void *fn : functions) {
        const pcm::guest::ImageDesc candidate = imageForFunction(fn, block.image_count, 0);
        bool exists = false;
        for (uint32_t i = 0; i < block.image_count; i++) {
            if (block.images[i].base == candidate.base) {
                exists = true;
                break;
            }
        }
        if (!exists) {
            pcm::guest::ImageDesc image = candidate;
            image.mod_index = block.image_count;
            block.images[block.image_count++] = image;
        }
    }
    return block;
}

bool initScriptGuest(const pcm::guest::Host &host) {
    const pcm::guest::Block block = makeScriptBlock();
    return pcm::guest::init(&host, &block, sizeof(block));
}

pcm::guest::ImportFunction resolveOrNull(const char *key) {
    pcm::guest::ImportFunction fn = nullptr;
    if (!pcm::guest::resolveImport(key, &fn)) {
        return nullptr;
    }
    return fn;
}

void testImports() {
    CHECK(pcm::guest::importCount() >= 6);
    CHECK(pcm::guest::importKey(0) != nullptr);
    CHECK(pcm::guest::importKey(pcm::guest::importCount()) == nullptr);
    CHECK(pcm::guest::importFunction(pcm::guest::importCount()) == nullptr);
    CHECK(pcm::guest::importFunction(0) != nullptr);

    const pcm::guest::ImportFunction tick = resolveOrNull("kernel32!GetTickCount64");
    const pcm::guest::ImportFunction tick_alias = resolveOrNull("KERNELBASE!gettickcount64");
    CHECK(tick != nullptr);
    CHECK(tick_alias == tick);
    CHECK(resolveOrNull("vicehook!scriptRegister") != nullptr);
    CHECK(resolveOrNull("VICEHOOK!SCRIPTREGISTERADDITIONALTHREAD") != nullptr);
    CHECK(resolveOrNull("vicehook!scriptUnregister") != nullptr);
    CHECK(resolveOrNull("vicehook!showNotification") != nullptr);
    CHECK(resolveOrNull("VICEHOOK!SHOWNOTIFICATION") ==
          resolveOrNull("vicehook!showNotification"));
    CHECK(resolveOrNull("vicehook!logLine") != nullptr);

    CHECK(resolveOrNull("vicehook!scriptWait") == nullptr);
    CHECK(resolveOrNull("kernel32!ReadFile") == nullptr);
    CHECK(resolveOrNull("kernel32!") == nullptr);
    CHECK(resolveOrNull("!GetTickCount64") == nullptr);
    CHECK(resolveOrNull("GetTickCount64") == nullptr);
    CHECK(resolveOrNull("") == nullptr);
    CHECK(resolveOrNull(nullptr) == nullptr);

    pcm::guest::ImportFunction out = tick;
    CHECK(!pcm::guest::resolveImport(nullptr, &out));
    CHECK(out == nullptr);
    CHECK(!pcm::guest::resolveImport("vicehook!missing", nullptr));
    CHECK(!pcm::guest::resolveImport("vicehook!missing", &out));
    CHECK(out == nullptr);

    const void *raw_table = pcm::guest::importTable();
    CHECK(raw_table != nullptr);
    CHECK(reinterpret_cast<uintptr_t>(raw_table) % 16u == 0u);
    const auto *table = static_cast<const RsPcModsGuestImports *>(raw_table);
    CHECK_INT(table->magic, RS_PCMODS_GUEST_IMPORTS_MAGIC);
    CHECK_INT(table->version, RS_PCMODS_GUEST_IMPORTS_VERSION);
    CHECK_INT(table->count, pcm::guest::importCount());
    CHECK(table->count <= RS_PCMODS_GUEST_MAX_IMPORTS);
    CHECK_INT(table->reserved, 0);
    for (uint32_t i = 0; i < table->count; i++) {
        CHECK(table->entries[i].key != 0);
        CHECK(table->entries[i].function != 0);
        const char *key = reinterpret_cast<const char *>(static_cast<uintptr_t>(table->entries[i].key));
        const char *catalog_key = pcm::guest::importKey(i);
        CHECK(catalog_key != nullptr);
        CHECK(std::strcmp(key, catalog_key) == 0);
        pcm::guest::ImportFunction resolved = nullptr;
        CHECK(pcm::guest::resolveImport(key, &resolved));
        const pcm::guest::ImportFunction table_fn =
            reinterpret_cast<pcm::guest::ImportFunction>(static_cast<uintptr_t>(table->entries[i].function));
        CHECK(resolved == table_fn);
        CHECK(table_fn == pcm::guest::importFunction(i));
    }
    for (uint32_t i = table->count; i < RS_PCMODS_GUEST_MAX_IMPORTS; i++) {
        CHECK(table->entries[i].key == 0);
        CHECK(table->entries[i].function == 0);
    }
}

void testBlocks() {
    CHECK(!pcm::guest::validBlock(nullptr));

    pcm::guest::Block block{};
    block.magic = pcm::guest::kBlockMagic;
    block.version = pcm::guest::kBlockVersion;
    block.flags = 0;
    block.image_count = 1;
    block.images[0].mod_index = 0;
    block.images[0].flags = 0;
    block.images[0].base = 0x100000;
    block.images[0].size = 0x4000;
    block.images[0].entry_rva = 0x100;
    block.images[0].reserved = 0;
    CHECK(pcm::guest::validBlock(&block));

    block.image_count = 0;
    CHECK(pcm::guest::validBlock(&block));

    block.image_count = pcm::guest::kMaxImages;
    for (uint32_t i = 0; i < pcm::guest::kMaxImages; i++) {
        block.images[i].mod_index = i;
        block.images[i].flags = 0;
        block.images[i].base = 0x100000 + static_cast<uint64_t>(i) * 0x4000;
        block.images[i].size = 0x4000;
        block.images[i].entry_rva = 0;
        block.images[i].reserved = 0;
    }
    CHECK(pcm::guest::validBlock(&block));

    block.image_count = pcm::guest::kMaxImages + 1;
    CHECK(!pcm::guest::validBlock(&block));

    block.image_count = 1;
    block.flags = 1;
    CHECK(!pcm::guest::validBlock(&block));
    block.flags = 0;

    block.images[0].mod_index = pcm::guest::kMaxMods;
    CHECK(!pcm::guest::validBlock(&block));
    block.images[0].mod_index = 0;

    block.images[0].flags = 2;
    CHECK(!pcm::guest::validBlock(&block));
    block.images[0].flags = pcm::guest::kImageFlagRunEntry;
    CHECK(pcm::guest::validBlock(&block));
    block.images[0].flags = 0;

    block.images[0].base = 0;
    CHECK(!pcm::guest::validBlock(&block));
    block.images[0].base = 0x100001;
    CHECK(!pcm::guest::validBlock(&block));
    block.images[0].base = 0x101000;
    CHECK(!pcm::guest::validBlock(&block));
    block.images[0].base = 0x100000;

    block.images[0].size = 0;
    CHECK(!pcm::guest::validBlock(&block));
    block.images[0].size = 0x1000;
    CHECK(!pcm::guest::validBlock(&block));
    block.images[0].size = pcm::guest::kMaxImageBytes + pcm::guest::kPageSize;
    CHECK(!pcm::guest::validBlock(&block));
    block.images[0].size = pcm::guest::kMaxImageBytes;
    CHECK(pcm::guest::validBlock(&block));
    block.images[0].size = 0x4000;

    block.images[0].base = UINT64_MAX - 0x10;
    CHECK(!pcm::guest::validBlock(&block));
    block.images[0].base = 0x100000;

    block.images[0].entry_rva = 0x4000;
    CHECK(!pcm::guest::validBlock(&block));
    block.images[0].entry_rva = 0x100;

    block.images[0].reserved = 1;
    CHECK(!pcm::guest::validBlock(&block));
    block.images[0].reserved = 0;

    block.image_count = 2;
    block.images[1] = block.images[0];
    block.images[1].mod_index = 1;
    block.images[1].base = 0x100000 + 0x2000; /* overlaps first image */
    CHECK(!pcm::guest::validBlock(&block));
    block.images[1].base = 0x100000 + 0x4000; /* adjacent is allowed */
    CHECK(pcm::guest::validBlock(&block));
    block.image_count = 1;

    block.magic = 0;
    CHECK(!pcm::guest::validBlock(&block));
    block.magic = pcm::guest::kBlockMagic;
    block.version = 2;
    CHECK(!pcm::guest::validBlock(&block));
    block.version = pcm::guest::kBlockVersion;
    block.images[0].flags = static_cast<uint32_t>(~pcm::guest::kImageFlagMask);
    CHECK(!pcm::guest::validBlock(&block));
}

void testInitAndEmptyState() {
    pcm::guest::getStats(nullptr);

    pcm::guest::Stats stats{};
    pcm::guest::getStats(&stats);
    CHECK_INT(stats.ticks, 0);

    pcm::guest::tick(100);
    pcm::guest::getStats(&stats);
    CHECK_INT(stats.invalid_calls, 1);

    CHECK(pcm::guest::init(nullptr, nullptr, 0));
    pcm::guest::getStats(&stats);
    CHECK_INT(stats.ticks, 0);
    CHECK_INT(stats.images, 0);
    CHECK_INT(stats.invalid_calls, 0);

    pcm::guest::tick(123);
    pcm::guest::getStats(&stats);
    CHECK_INT(stats.ticks, 1);

    const GetTickCount64Fn tick = reinterpret_cast<GetTickCount64Fn>(
        resolveOrNull("kernel32!GetTickCount64"));
    CHECK(tick != nullptr);
    CHECK_INT(tick(), 123);

    pcm::guest::Block bad{};
    bad.magic = 0;
    CHECK(!pcm::guest::init(nullptr, &bad, sizeof(bad)));
    pcm::guest::getStats(&stats);
    CHECK_INT(stats.invalid_calls, 1);
    CHECK_INT(stats.images, 0);
    CHECK_INT(stats.ticks, 0);
    pcm::guest::tick(456);
    pcm::guest::getStats(&stats);
    CHECK_INT(stats.invalid_calls, 2);
    CHECK_INT(stats.ticks, 0);

    CHECK(!pcm::guest::init(nullptr, nullptr, 1));
    CHECK(!pcm::guest::init(nullptr, &bad, 0));

    pcm::guest::Block valid{};
    valid.magic = pcm::guest::kBlockMagic;
    valid.version = pcm::guest::kBlockVersion;
    valid.image_count = 0;
    CHECK(pcm::guest::init(nullptr, &valid, sizeof(valid)));
    CHECK(!pcm::guest::init(nullptr, &valid, sizeof(valid) - 1));
}

void testValidBlockInit() {
    pcm::guest::Block block{};
    block.magic = pcm::guest::kBlockMagic;
    block.version = pcm::guest::kBlockVersion;
    block.flags = 0;
    block.image_count = 1;
    block.images[0] = {0, 0, 0x200000, 0x8000, 0x200, 0};

    const pcm::guest::Host host = makeHost();
    CHECK(pcm::guest::init(&host, &block, sizeof(block)));
    pcm::guest::Stats stats{};
    pcm::guest::getStats(&stats);
    CHECK_INT(stats.images, 1);
    CHECK_INT(stats.ticks, 0);

    block.image_count = pcm::guest::kMaxImages;
    for (uint32_t i = 0; i < pcm::guest::kMaxImages; i++) {
        block.images[i] = {i, 0, 0x200000 + static_cast<uint64_t>(i) * 0x4000, 0x4000, 0, 0};
    }
    CHECK(pcm::guest::init(nullptr, &block, sizeof(block)));
    pcm::guest::getStats(&stats);
    CHECK_INT(stats.images, pcm::guest::kMaxImages);
}

void testEntryDispatch() {
    const pcm::guest::Host host = makeHost();

    /* Entry runs once on the first tick with DllMain-style arguments. */
    {
        g_entry_calls = 0;
        g_entry_result = 1;
        g_entry_module = nullptr;
        g_entry_reason = 0;
        g_entry_reserved = reinterpret_cast<void *>(static_cast<uintptr_t>(0x1));
        pcm::guest::Block block{};
        block.magic = pcm::guest::kBlockMagic;
        block.version = pcm::guest::kBlockVersion;
        block.image_count = 1;
        block.images[0] = imageForFunction(
            reinterpret_cast<const void *>(&entryRoutine), 0, pcm::guest::kImageFlagRunEntry);
        const uint64_t expected_base = block.images[0].base;
        CHECK(pcm::guest::validBlock(&block));
        CHECK(pcm::guest::init(&host, &block, sizeof(block)));
        pcm::guest::Stats stats{};
        pcm::guest::getStats(&stats);
        CHECK_INT(stats.images, 1);
        CHECK_INT(stats.entries_run, 0);

        pcm::guest::tick(10);
        pcm::guest::getStats(&stats);
        CHECK_INT(g_entry_calls, 1);
        CHECK(g_entry_module == reinterpret_cast<void *>(static_cast<uintptr_t>(expected_base)));
        CHECK_INT(g_entry_reason, 1u);
        CHECK(g_entry_reserved == nullptr);
        CHECK_INT(stats.entries_run, 1);
        CHECK_INT(stats.entry_failed, 0);

        pcm::guest::tick(20);
        pcm::guest::getStats(&stats);
        CHECK_INT(g_entry_calls, 1);
        CHECK_INT(stats.entries_run, 1);
        CHECK_INT(stats.entry_failed, 0);
    }

    /* A false return counts as failure and does not cause a retry. */
    {
        g_entry_calls = 0;
        g_entry_result = 0;
        pcm::guest::Block block{};
        block.magic = pcm::guest::kBlockMagic;
        block.version = pcm::guest::kBlockVersion;
        block.image_count = 1;
        block.images[0] = imageForFunction(
            reinterpret_cast<const void *>(&entryRoutine), 0, pcm::guest::kImageFlagRunEntry);
        CHECK(pcm::guest::init(&host, &block, sizeof(block)));
        pcm::guest::tick(30);
        pcm::guest::Stats stats{};
        pcm::guest::getStats(&stats);
        CHECK_INT(g_entry_calls, 1);
        CHECK_INT(stats.entries_run, 1);
        CHECK_INT(stats.entry_failed, 1);
        pcm::guest::tick(40);
        pcm::guest::getStats(&stats);
        CHECK_INT(g_entry_calls, 1);
        CHECK_INT(stats.entry_failed, 1);
    }

    /* flags 0 and entry_rva 0 do not run anything. */
    {
        g_entry_calls = 0;
        g_entry_result = 1;
        pcm::guest::Block block{};
        block.magic = pcm::guest::kBlockMagic;
        block.version = pcm::guest::kBlockVersion;
        block.image_count = 1;
        block.images[0] = imageForFunction(reinterpret_cast<const void *>(&entryRoutine), 0, 0);
        CHECK(pcm::guest::init(&host, &block, sizeof(block)));
        pcm::guest::tick(50);
        pcm::guest::Stats stats{};
        pcm::guest::getStats(&stats);
        CHECK_INT(g_entry_calls, 0);
        CHECK_INT(stats.entries_run, 0);
        CHECK_INT(stats.entry_failed, 0);
    }
    {
        pcm::guest::Block block{};
        block.magic = pcm::guest::kBlockMagic;
        block.version = pcm::guest::kBlockVersion;
        block.image_count = 1;
        block.images[0] = {0, pcm::guest::kImageFlagRunEntry, 0x100000, 0x4000, 0, 0};
        CHECK(pcm::guest::validBlock(&block));
        CHECK(pcm::guest::init(&host, &block, sizeof(block)));
        pcm::guest::tick(60);
        pcm::guest::Stats stats{};
        pcm::guest::getStats(&stats);
        CHECK_INT(stats.entries_run, 0);
    }
}

void testSyntheticScript() {
    resetCallbacks();
    g_synth_runs = 0;
    g_synth_seen_tick = 0;
    g_synth_seen_text[0] = '\0';

    const pcm::guest::Host host = makeHost();
    CHECK(initScriptGuest(host));

    g_synth_tick = reinterpret_cast<GetTickCount64Fn>(resolveOrNull("kernel32!GetTickCount64"));
    g_synth_notify = reinterpret_cast<ShowNotificationFn>(
        resolveOrNull("vicehook!showNotification"));
    g_synth_log = reinterpret_cast<LogLineFn>(resolveOrNull("vicehook!logLine"));
    CHECK(g_synth_tick != nullptr);
    CHECK(g_synth_notify != nullptr);
    CHECK(g_synth_log != nullptr);
    CHECK_INT(g_synth_tick(), 424242);
    CHECK_INT(g_ticks_calls, 1);

    const ScriptRegisterFn script_register = reinterpret_cast<ScriptRegisterFn>(
        resolveOrNull("vicehook!scriptRegister"));
    CHECK(script_register != nullptr);
    script_register(reinterpret_cast<void *>(static_cast<uintptr_t>(0x1111)), &syntheticScript);

    pcm::guest::Stats stats{};
    pcm::guest::getStats(&stats);
    CHECK_INT(stats.scripts_registered, 1);
    CHECK_INT(stats.scripts_completed, 0);

    pcm::guest::tick(777);
    pcm::guest::getStats(&stats);
    CHECK_INT(g_synth_runs, 1);
    CHECK_INT(g_synth_seen_tick, 424242);
    CHECK_INT(g_notify_calls, 1);
    CHECK(std::strcmp(g_notify_text, "raw notify from script") == 0);
    CHECK(std::strcmp(g_synth_seen_text, "raw notify from script") == 0);
    CHECK_INT(g_log_calls, 1);
    CHECK(std::strcmp(g_log_text, "raw log from script") == 0);
    CHECK_INT(stats.ticks, 1);
    CHECK_INT(stats.scripts_completed, 1);
    CHECK_INT(stats.notifications, 1);
    CHECK_INT(stats.logs, 1);

    pcm::guest::tick(800);
    pcm::guest::getStats(&stats);
    CHECK_INT(g_synth_runs, 1);
    CHECK_INT(stats.ticks, 2);
    CHECK_INT(stats.scripts_completed, 1);

    const ScriptRegisterFn additional = reinterpret_cast<ScriptRegisterFn>(
        resolveOrNull("vicehook!scriptRegisterAdditionalThread"));
    CHECK(additional != nullptr);
    additional(reinterpret_cast<void *>(static_cast<uintptr_t>(0x2222)), &syntheticScript);
    pcm::guest::tick(900);
    pcm::guest::getStats(&stats);
    CHECK_INT(g_synth_runs, 2);
    CHECK_INT(stats.scripts_registered, 2);
    CHECK_INT(stats.scripts_completed, 2);
}

void testScriptRangeChecks() {
    const pcm::guest::Host host = makeHost();
    const ScriptRegisterFn script_register = reinterpret_cast<ScriptRegisterFn>(
        resolveOrNull("vicehook!scriptRegister"));
    const ScriptRegisterFn additional = reinterpret_cast<ScriptRegisterFn>(
        resolveOrNull("vicehook!scriptRegisterAdditionalThread"));
    CHECK(script_register != nullptr);
    CHECK(additional != nullptr);

    /* No image list: every script pointer is outside the image ranges. */
    CHECK(pcm::guest::init(&host, nullptr, 0));
    script_register(reinterpret_cast<void *>(static_cast<uintptr_t>(0x1)), &syntheticScript);
    pcm::guest::Stats stats{};
    pcm::guest::getStats(&stats);
    CHECK_INT(stats.invalid_calls, 1);
    CHECK_INT(stats.scripts_registered, 0);

    CHECK(initScriptGuest(host));

    /* Null module and null main are rejected. */
    script_register(nullptr, &syntheticScript);
    script_register(reinterpret_cast<void *>(static_cast<uintptr_t>(0x1)), nullptr);
    pcm::guest::getStats(&stats);
    CHECK_INT(stats.scripts_registered, 0);
    CHECK_INT(stats.invalid_calls, 2);

    /* A script function outside every image range is rejected. */
    const pcm::guest::ScriptMain outside =
        reinterpret_cast<pcm::guest::ScriptMain>(static_cast<uintptr_t>(0x1000));
    script_register(reinterpret_cast<void *>(static_cast<uintptr_t>(0x1)), outside);
    additional(reinterpret_cast<void *>(static_cast<uintptr_t>(0x2)), outside);
    pcm::guest::getStats(&stats);
    CHECK_INT(stats.scripts_registered, 0);
    CHECK_INT(stats.scripts_rejected, 0);
    CHECK_INT(stats.invalid_calls, 4);

    /* A script function in an image range is accepted. */
    script_register(reinterpret_cast<void *>(static_cast<uintptr_t>(0x1)), &syntheticScript);
    pcm::guest::getStats(&stats);
    CHECK_INT(stats.scripts_registered, 1);
    CHECK_INT(stats.invalid_calls, 4);
}

void testQueueBounds() {
    resetCallbacks();
    g_noop_runs = 0;
    const pcm::guest::Host host = makeHost();
    CHECK(initScriptGuest(host));
    const ScriptRegisterFn script_register = reinterpret_cast<ScriptRegisterFn>(
        resolveOrNull("vicehook!scriptRegister"));
    CHECK(script_register != nullptr);

    script_register(nullptr, nullptr);
    pcm::guest::Stats stats{};
    pcm::guest::getStats(&stats);
    CHECK_INT(stats.invalid_calls, 1);
    CHECK_INT(stats.scripts_registered, 0);

    for (uint32_t i = 0; i < pcm::guest::kMaxScripts + 8; i++) {
        script_register(reinterpret_cast<void *>(static_cast<uintptr_t>(i + 1)), &noopScript);
    }
    pcm::guest::getStats(&stats);
    CHECK_INT(stats.scripts_registered, pcm::guest::kMaxScripts);
    CHECK_INT(stats.scripts_rejected, 8);
    CHECK_INT(stats.scripts_completed, 0);

    pcm::guest::tick(1);
    pcm::guest::getStats(&stats);
    CHECK_INT(g_noop_runs, pcm::guest::kMaxScriptsPerTick);
    CHECK_INT(stats.scripts_completed, pcm::guest::kMaxScriptsPerTick);

    for (uint32_t i = 0; i < 7; i++) {
        pcm::guest::tick(2 + i);
    }
    pcm::guest::getStats(&stats);
    CHECK_INT(g_noop_runs, pcm::guest::kMaxScripts);
    CHECK_INT(stats.scripts_completed, pcm::guest::kMaxScripts);
    CHECK_INT(stats.ticks, 8);

    pcm::guest::tick(100);
    pcm::guest::getStats(&stats);
    CHECK_INT(g_noop_runs, pcm::guest::kMaxScripts);
    CHECK_INT(stats.ticks, 9);
}

void testUnregister() {
    g_script_a_runs = 0;
    g_script_b_runs = 0;
    const pcm::guest::Host host = makeHost();
    CHECK(initScriptGuest(host));
    const ScriptRegisterFn script_register = reinterpret_cast<ScriptRegisterFn>(
        resolveOrNull("vicehook!scriptRegister"));
    const ScriptUnregisterFn script_unregister = reinterpret_cast<ScriptUnregisterFn>(
        resolveOrNull("vicehook!scriptUnregister"));
    CHECK(script_register != nullptr);
    CHECK(script_unregister != nullptr);

    void *const mod_a = reinterpret_cast<void *>(static_cast<uintptr_t>(0x10));
    void *const mod_b = reinterpret_cast<void *>(static_cast<uintptr_t>(0x20));
    script_register(mod_a, &scriptA);
    script_register(mod_b, &scriptB);
    script_register(mod_a, &scriptA);

    pcm::guest::Stats stats{};
    pcm::guest::getStats(&stats);
    CHECK_INT(stats.scripts_registered, 3);

    script_unregister(mod_a);
    pcm::guest::getStats(&stats);
    CHECK_INT(stats.scripts_removed, 2);

    pcm::guest::tick(10);
    pcm::guest::getStats(&stats);
    CHECK_INT(g_script_a_runs, 0);
    CHECK_INT(g_script_b_runs, 1);
    CHECK_INT(stats.scripts_completed, 1);

    pcm::guest::tick(20);
    pcm::guest::getStats(&stats);
    CHECK_INT(g_script_a_runs, 0);
    CHECK_INT(g_script_b_runs, 1);
    CHECK_INT(stats.scripts_completed, 1);

    script_unregister(mod_b);
    script_register(mod_b, &scriptB);
    pcm::guest::getStats(&stats);
    CHECK_INT(stats.scripts_registered, 4);
    pcm::guest::tick(30);
    pcm::guest::getStats(&stats);
    CHECK_INT(g_script_b_runs, 2);
}

void testNotificationBoundsAndNulls() {
    resetCallbacks();
    const pcm::guest::Host host = makeHost();
    CHECK(pcm::guest::init(&host, nullptr, 0));
    const ShowNotificationFn show = reinterpret_cast<ShowNotificationFn>(
        resolveOrNull("vicehook!showNotification"));
    const LogLineFn log_line = reinterpret_cast<LogLineFn>(resolveOrNull("vicehook!logLine"));
    CHECK(show != nullptr);
    CHECK(log_line != nullptr);

    char long_text[pcm::guest::kMaxTextBytes + 64];
    for (uint32_t i = 0; i < sizeof(long_text) - 1; i++) {
        long_text[i] = 'A';
    }
    long_text[sizeof(long_text) - 1] = '\0';
    show(long_text);
    pcm::guest::Stats stats{};
    pcm::guest::getStats(&stats);
    CHECK_INT(stats.notifications, 1);
    CHECK_INT(g_notify_calls, 1);
    CHECK_INT(std::strlen(g_notify_text), pcm::guest::kMaxTextBytes);

    show(nullptr);
    log_line(nullptr);
    pcm::guest::getStats(&stats);
    CHECK_INT(stats.invalid_calls, 2);
    CHECK_INT(stats.notifications, 1);
    CHECK_INT(stats.logs, 0);

    CHECK(pcm::guest::init(nullptr, nullptr, 0));
    show("no host callback");
    log_line("no host callback");
    pcm::guest::getStats(&stats);
    CHECK_INT(stats.notifications, 0);
    CHECK_INT(stats.logs, 0);
    CHECK_INT(stats.invalid_calls, 2);
}

} // namespace

int main() {
    testImports();
    testBlocks();
    testInitAndEmptyState();
    testValidBlockInit();
    testEntryDispatch();
    testSyntheticScript();
    testScriptRangeChecks();
    testQueueBounds();
    testUnregister();
    testNotificationBoundsAndNulls();

    std::printf("pcm guest host tests: %d checks, %d failed\n", g_checks, g_fails);
    return g_fails == 0 ? 0 : 1;
}
