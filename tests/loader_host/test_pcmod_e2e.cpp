/* SPDX-License-Identifier: MIT */
/*
 * Host end-to-end test for the PC-mod launch path.
 *
 * A small synthetic rs-pcmod/1 package goes through the real planner, the
 * real loader installer (with host memory callbacks in place of game
 * memory), guest block initialization, and the first guest tick. The image
 * entry is a tiny host machine-code stub written into the package blob; no
 * Windows code, console, or real game is touched. The test also checks that
 * failed packages still count against the memory cap and that a dirty memory
 * room stops the installer before any further work.
 */
#include "rs/rs_pcmod_install.hpp"
#include "rs/rs_pcmod_plan.hpp"
#include "rs_pcmods_block.h"
#include "rs_pcmods_guest_block.h"
#include "pcm_crc32.hpp"
#include "pcm_guest.hpp"
#include "pcm_package.hpp"
#include "pcm_sha256.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <span>
#include <string>
#include <vector>

#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS MAP_ANON
#endif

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

#define CHECK_STR(actual, expected)                                                   \
    do {                                                                              \
        const std::string a_ = std::string(actual);                                   \
        const std::string e_ = std::string(expected);                                 \
        g_checks++;                                                                   \
        if (a_ != e_) {                                                               \
            g_fails++;                                                                \
            std::printf("FAIL %s:%d: %s = '%s', want '%s'\n", __FILE__, __LINE__,     \
                        #actual, a_.c_str(), e_.c_str());                             \
        }                                                                             \
    } while (0)

namespace {

constexpr uint64_t kPage = RS_PCMODS_GUEST_PAGE_SIZE;
constexpr uint32_t kImageSize = 0x2000;
constexpr uint32_t kEntryRva = 0x100;
constexpr uint32_t kIatRva = 0x200;

#if defined(__aarch64__)
/* mov w0, #1 ; ret */
constexpr uint8_t kEntryCode[] = {0x20, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6};
#elif defined(__x86_64__)
/* mov eax, 1 ; ret */
constexpr uint8_t kEntryCode[] = {0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3};
#else
#error "the end-to-end host test needs a small host entry stub for this architecture"
#endif

uint64_t align16(uint64_t value) { return (value + 15u) & ~uint64_t{15u}; }

void putU32(std::vector<uint8_t> &out, size_t at, uint32_t value) {
    for (size_t i = 0; i < 4; i++) {
        out[at + i] = static_cast<uint8_t>(value >> (8 * i));
    }
}

void putU64(std::vector<uint8_t> &out, size_t at, uint64_t value) {
    for (size_t i = 0; i < 8; i++) {
        out[at + i] = static_cast<uint8_t>(value >> (8 * i));
    }
}

std::string shaHex(const uint8_t *data, size_t size) {
    const pcm::PcmSha256Digest digest = pcm::pcm_sha256(data, size);
    char hex[65];
    pcm::pcm_sha256_to_hex(digest, hex);
    return std::string(hex);
}

std::string makeManifest(const std::string &id, const std::string &name, uint64_t blobOffset,
                         const std::string &blobSha) {
    return "{\"files\":[],\"format\":\"rs-pcmod/1\",\"generator\":\"rs-pcmod 0.1.0\",\"id\":\"" + id +
           "\",\"images\":[{\"blob\":{\"offset\":" + std::to_string(blobOffset) +
           ",\"sha256\":\"" + blobSha + "\",\"size\":" + std::to_string(kImageSize) +
           "},\"entry_rva\":" + std::to_string(kEntryRva) +
           ",\"exports\":[],\"flags\":{\"has_entry\":true,\"has_exceptions\":false,\"has_tls\":false,"
           "\"loadable\":true},\"image_size\":" + std::to_string(kImageSize) +
           ",\"imports\":[{\"covered\":true,\"group\":\"vicehook\",\"iat_rva\":" +
           std::to_string(kIatRva) + ",\"key\":\"vicehook!showNotification\"}],\"name\":\"synth.asi\","
           "\"preferred_base\":6442450944,\"relocs\":[],\"sections\":[{\"flags\":5,\"rva\":0,"
           "\"vsize\":" + std::to_string(kImageSize) + "}],\"tls_callbacks\":[]}],\"name\":\"" + name + "\"}";
}

std::vector<uint8_t> makePackage(const std::string &id, const std::string &name) {
    std::vector<uint8_t> blob(kImageSize, 0);
    std::memcpy(blob.data() + kEntryRva, kEntryCode, sizeof(kEntryCode));
    const std::string blobSha = shaHex(blob.data(), blob.size());

    uint64_t blobOffset = 0;
    std::string manifest;
    for (int i = 0; i < 32; i++) {
        manifest = makeManifest(id, name, blobOffset, blobSha);
        const uint64_t next = align16(80u + manifest.size());
        if (next == blobOffset) {
            break;
        }
        blobOffset = next;
    }
    manifest = makeManifest(id, name, blobOffset, blobSha);

    const uint64_t total = std::max<uint64_t>(blobOffset + blob.size(), 80u + manifest.size());
    std::vector<uint8_t> out(total, 0);
    std::memcpy(out.data(), "RSPCMOD1", 8);
    putU32(out, 8, 1);                    /* format version */
    putU32(out, 12, 80);                  /* header size */
    putU64(out, 16, total);
    putU64(out, 24, 80);                  /* manifest offset */
    putU64(out, 32, manifest.size());
    putU32(out, 40, pcm::pcm_crc32(reinterpret_cast<const uint8_t *>(manifest.data()), manifest.size()));
    putU32(out, 44, 0);
    const pcm::PcmSha256Digest manifestSha =
        pcm::pcm_sha256(reinterpret_cast<const uint8_t *>(manifest.data()), manifest.size());
    std::memcpy(out.data() + 48, manifestSha.bytes, 32);
    std::memcpy(out.data() + 80, manifest.data(), manifest.size());
    std::memcpy(out.data() + blobOffset, blob.data(), blob.size());
    return out;
}

bool writeFile(const std::string &path, const std::vector<uint8_t> &bytes) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        return false;
    }
    out.write(reinterpret_cast<const char *>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    return static_cast<bool>(out);
}

bool readFile(const std::string &path, std::vector<uint8_t> &out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return false;
    }
    out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    return !out.empty();
}

bool importSupportedCallback(void *ctx, const char *key) {
    return rs::pcModGuestImportSupported(*static_cast<const rs::PcModGuestImportTable *>(ctx), key);
}

rs::PcModGuestImportTable makeImportTable(uint64_t *showNotificationAddress) {
    rs::PcModGuestImportTable table{};
    const char *wanted = "vicehook!showNotification";
    for (uint32_t i = 0; i < pcm::guest::importCount(); i++) {
        const char *key = pcm::guest::importKey(i);
        if (key != nullptr && std::strcmp(key, wanted) == 0) {
            table.valid = true;
            table.count = 1;
            table.entries[0].key = key;
            table.entries[0].rva = static_cast<uint64_t>(
                reinterpret_cast<uintptr_t>(pcm::guest::importFunction(i)));
            if (showNotificationAddress != nullptr) {
                *showNotificationAddress = table.entries[0].rva;
            }
            return table;
        }
    }
    return table;
}

struct HostMemory {
    struct Mapping {
        void *raw;
        size_t raw_size;
        uint64_t base;
    };
    std::vector<Mapping> mappings;
    int allocate_calls = 0;
    int write_calls = 0;
    int protect_calls = 0;
    bool fail_write = false;

    ~HostMemory() {
        for (const Mapping &m : mappings) {
            munmap(m.raw, m.raw_size);
        }
    }

    bool contains(uint64_t base, size_t size) const {
        for (const Mapping &m : mappings) {
            if (base >= m.base && base - m.base <= m.raw_size &&
                size <= m.raw_size - static_cast<size_t>(base - m.base)) {
                return true;
            }
        }
        return false;
    }
};

bool hostAllocate(void *ctx, uint64_t size, uint64_t *base, bool *room_clean, bool *is_taken) {
    auto *memory = static_cast<HostMemory *>(ctx);
    memory->allocate_calls++;
    *base = 0;
    *room_clean = true;
    *is_taken = false;
    if (size == 0 || size % kPage != 0 || size > 0x100000u) {
        return false;
    }
    const size_t mapSize = static_cast<size_t>(size) + static_cast<size_t>(kPage);
    void *raw = mmap(nullptr, mapSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (raw == MAP_FAILED) {
        return false;
    }
    const uintptr_t addr = reinterpret_cast<uintptr_t>(raw);
    const uint64_t aligned = (addr + kPage - 1u) & ~(kPage - 1u);
    memory->mappings.push_back({raw, mapSize, aligned});
    *base = aligned;
    *is_taken = true;
    return true;
}

bool hostWrite(void *ctx, uint64_t base, std::span<const uint8_t> bytes) {
    auto *memory = static_cast<HostMemory *>(ctx);
    memory->write_calls++;
    if (memory->fail_write || bytes.empty() || !memory->contains(base, bytes.size())) {
        return false;
    }
    auto *dst = reinterpret_cast<uint8_t *>(static_cast<uintptr_t>(base));
    std::memcpy(dst, bytes.data(), bytes.size());
    __builtin___clear_cache(reinterpret_cast<char *>(dst), reinterpret_cast<char *>(dst + bytes.size()));
    return std::memcmp(dst, bytes.data(), bytes.size()) == 0;
}

bool hostProtect(void *ctx, uint64_t base, uint64_t size, uint32_t protection) {
    auto *memory = static_cast<HostMemory *>(ctx);
    memory->protect_calls++;
    int hostProtection = 0;
    switch (protection) {
    case 1:
        hostProtection = PROT_READ;
        break;
    case 3:
        hostProtection = PROT_READ | PROT_WRITE;
        break;
    case 5:
        hostProtection = PROT_READ | PROT_EXEC;
        break;
    default:
        return false;
    }
    if (size == 0 || base % kPage != 0 || size % kPage != 0 || !memory->contains(base, size)) {
        return false;
    }
    return mprotect(reinterpret_cast<void *>(static_cast<uintptr_t>(base)), static_cast<size_t>(size),
                    hostProtection) == 0;
}

std::string g_stagedSuccess;
std::string g_stagedCap;

bool readStagedPackage(const std::string &dir, const std::string &id, std::vector<uint8_t> &out,
                       std::string &error) {
    if (!readFile(dir + "/" + id + ".pcm", out)) {
        error = "cannot read staged package";
        return false;
    }
    return true;
}

struct InstallContext {
    HostMemory *memory;
    const std::string *staged;
};

bool installRead(void *ctx, const std::string &id, std::vector<uint8_t> &out, std::string &error) {
    return readStagedPackage(*static_cast<InstallContext *>(ctx)->staged, id, out, error);
}

bool installAllocate(void *ctx, uint64_t size, uint64_t *base, bool *room_clean, bool *is_taken) {
    return hostAllocate(static_cast<InstallContext *>(ctx)->memory, size, base, room_clean, is_taken);
}

bool installWrite(void *ctx, uint64_t base, std::span<const uint8_t> bytes) {
    return hostWrite(static_cast<InstallContext *>(ctx)->memory, base, bytes);
}

bool installProtect(void *ctx, uint64_t base, uint64_t size, uint32_t protection) {
    return hostProtect(static_cast<InstallContext *>(ctx)->memory, base, size, protection);
}

void collectorLog(void *, const char *) {}

uint64_t guestTicks(void *) { return 1234; }
void guestLog(void *, const char *) {}
void guestNotify(void *, const char *) {}

void testEndToEnd() {
    const std::string packagePath = g_stagedSuccess + "/synthetic.pcm";
    CHECK(writeFile(packagePath, makePackage("synthetic", "Synthetic Entry")));

    rs::PcModGuestImportTable imports{};
    uint64_t importAddress = 0;
    imports = makeImportTable(&importAddress);
    CHECK(imports.valid);
    CHECK_INT(imports.count, 1);
    CHECK(importAddress != 0);

    rs::PcModPlanOptions options;
    options.staged_dir = g_stagedSuccess;
    options.loadout_path = g_stagedSuccess + "/missing-loadout.txt";
    options.raw_dir = g_stagedSuccess + "/missing-raw";
    options.memory_cap_bytes = rs::kPcModsDefaultMemoryCap;
    options.imports.ctx = &imports;
    options.imports.is_supported = &importSupportedCallback;
    const rs::PcModPlan plan = rs::buildPcModPlan(options);
    CHECK_INT(plan.mods.size(), 1);
    CHECK(!plan.mods.empty());
    if (plan.mods.empty()) {
        return;
    }
    CHECK_STR(plan.mods[0].id, "synthetic");
    CHECK_STR(plan.mods[0].name, "Synthetic Entry");
    CHECK_INT(plan.mods[0].state, RS_PCMODS_STATE_READY);
    CHECK_INT(plan.mods[0].memory_bytes, kPage);
    CHECK_INT(plan.mods[0].image_count, 1);

    const std::vector<uint8_t> blockBytes = rs::buildPcModsBlock(plan);
    CHECK(rs_pcmods_valid(reinterpret_cast<const RsPcModsBlock *>(blockBytes.data()),
                          static_cast<uint32_t>(blockBytes.size())));

    RsPcModsGuestBlock block{};
    CHECK(rs::pcModsGuestBlockInit(block));
    HostMemory memory;
    InstallContext installContext{&memory, &g_stagedSuccess};
    rs::PcModInstallOps ops{};
    ops.ctx = &installContext;
    ops.read_package = &installRead;
    ops.allocate = &installAllocate;
    ops.write = &installWrite;
    ops.protect = &installProtect;
    ops.log = &collectorLog;
    rs::PcModInstallResult result{};
    CHECK(rs::installPcModImages(plan, 0, imports, block, ops, result));
    CHECK(!result.fatal);
    CHECK_INT(result.installed_mods, 1);
    CHECK_INT(result.installed_images, 1);
    CHECK_INT(result.allocated_bytes, kPage);
    CHECK_INT(block.image_count, 1);
    CHECK_INT(memory.allocate_calls, 1);
    CHECK_INT(memory.write_calls, 1);
    CHECK_INT(memory.protect_calls, 1);
    const std::vector<uint8_t> resultBlock = rs::buildPcModsResultBlock(plan, result);
    CHECK(!resultBlock.empty());
    const auto *resultHeader = reinterpret_cast<const RsPcModsBlock *>(resultBlock.data());
    if (!resultBlock.empty()) {
        CHECK(rs_pcmods_result_valid(resultHeader, static_cast<uint32_t>(resultBlock.size())));
        const RsPcModsRecord *resultRec = rs_pcmods_record(resultHeader, 0);
        CHECK(resultRec != nullptr);
        if (resultRec) {
            CHECK_INT(resultRec->state, RS_PCMODS_STATE_INSTALLED);
            CHECK_INT(resultRec->image_count, 1);
            CHECK_STR(rs_pcmods_string(resultHeader, resultRec->reason_off), "");
        }
    }
    CHECK(!rs_pcmods_result_valid(reinterpret_cast<const RsPcModsBlock *>(blockBytes.data()),
                                  static_cast<uint32_t>(blockBytes.size())));
    {
        std::vector<uint8_t> badPlan = blockBytes;
        badPlan[RS_PCMODS_RECORDS_OFF + 16] = static_cast<uint8_t>(RS_PCMODS_STATE_INSTALLED);
        CHECK(!rs_pcmods_valid(reinterpret_cast<const RsPcModsBlock *>(badPlan.data()),
                               static_cast<uint32_t>(badPlan.size())));
    }
    if (!resultBlock.empty()) {
        std::vector<uint8_t> badResult = resultBlock;
        badResult[RS_PCMODS_RECORDS_OFF + 16] = static_cast<uint8_t>(RS_PCMODS_STATE_READY);
        CHECK(!rs_pcmods_valid(reinterpret_cast<const RsPcModsBlock *>(badResult.data()),
                               static_cast<uint32_t>(badResult.size())));
        CHECK(!rs_pcmods_result_valid(reinterpret_cast<const RsPcModsBlock *>(badResult.data()),
                                      static_cast<uint32_t>(badResult.size())));
    }
    if (block.image_count != 1) {
        return;
    }
    const RsPcModsGuestImage &image = block.images[0];
    CHECK_INT(image.mod_index, 0);
    CHECK_INT(image.flags, RS_PCMODS_GUEST_IMAGE_FLAG_RUN_ENTRY);
    CHECK_INT(image.size, kPage);
    CHECK_INT(image.entry_rva, kEntryRva);
    CHECK(image.base != 0 && image.base % kPage == 0);
    CHECK(pcm::guest::validBlock(&block));

    auto *basePtr = reinterpret_cast<const uint8_t *>(static_cast<uintptr_t>(image.base));
    CHECK(std::memcmp(basePtr + kEntryRva, kEntryCode, sizeof(kEntryCode)) == 0);
    uint64_t bound = 0;
    std::memcpy(&bound, basePtr + kIatRva, sizeof(bound));
    CHECK(bound == importAddress);

    pcm::guest::Host host{};
    host.ticks_ms = &guestTicks;
    host.log = &guestLog;
    host.show_notification = &guestNotify;
    CHECK(pcm::guest::init(&host, &block, sizeof(block)));
    pcm::guest::Stats stats{};
    pcm::guest::getStats(&stats);
    CHECK_INT(stats.images, 1);
    CHECK_INT(stats.ticks, 0);
    CHECK_INT(stats.entries_run, 0);
    pcm::guest::tick(100);
    pcm::guest::getStats(&stats);
    CHECK_INT(stats.ticks, 1);
    CHECK_INT(stats.entries_run, 1);
    CHECK_INT(stats.entry_failed, 0);
    pcm::guest::tick(200);
    pcm::guest::getStats(&stats);
    CHECK_INT(stats.ticks, 2);
    CHECK_INT(stats.entries_run, 1);
    CHECK_INT(stats.entry_failed, 0);
    CHECK_INT(stats.invalid_calls, 0);
}

struct FakeState {
    int allocate_calls = 0;
    int write_calls = 0;
    int protect_calls = 0;
    bool dirty_room = false;
    bool fail_write = false;
};

bool fakeRead(void *ctx, const std::string &id, std::vector<uint8_t> &out, std::string &error) {
    (void)ctx;
    return readStagedPackage(g_stagedCap, id, out, error);
}

bool fakeAllocate(void *ctx, uint64_t size, uint64_t *base, bool *room_clean, bool *is_taken) {
    auto *state = static_cast<FakeState *>(ctx);
    state->allocate_calls++;
    *base = 0x40000000u + static_cast<uint64_t>(state->allocate_calls) * kPage;
    *room_clean = !state->dirty_room;
    *is_taken = true;
    (void)size;
    return !state->dirty_room;
}

bool fakeWrite(void *ctx, uint64_t base, std::span<const uint8_t> bytes) {
    auto *state = static_cast<FakeState *>(ctx);
    state->write_calls++;
    (void)base;
    (void)bytes;
    return !state->fail_write;
}

bool fakeProtect(void *ctx, uint64_t base, uint64_t size, uint32_t protection) {
    auto *state = static_cast<FakeState *>(ctx);
    state->protect_calls++;
    (void)base;
    (void)size;
    (void)protection;
    return true;
}

void fakeLog(void *, const char *) {}

rs::PcModPlan makeFakePlan(uint64_t cap, const std::vector<std::string> &ids) {
    rs::PcModPlan plan;
    plan.memory_cap_bytes = cap;
    for (const std::string &id : ids) {
        rs::PcModPlanMod mod;
        mod.id = id;
        mod.name = id;
        mod.state = RS_PCMODS_STATE_READY;
        mod.memory_bytes = kPage;
        mod.image_count = 1;
        plan.mods.push_back(std::move(mod));
    }
    return plan;
}

void testFailedAllocationCountsAgainstCap() {
    CHECK(writeFile(g_stagedCap + "/failpack.pcm", makePackage("failpack", "Fail Pack")));
    CHECK(writeFile(g_stagedCap + "/nextpack.pcm", makePackage("nextpack", "Next Pack")));
    const rs::PcModPlan plan = makeFakePlan(kPage, {"failpack", "nextpack"});
    rs::PcModGuestImportTable imports{};
    uint64_t unused = 0;
    imports = makeImportTable(&unused);
    RsPcModsGuestBlock block{};
    CHECK(rs::pcModsGuestBlockInit(block));
    FakeState state;
    state.fail_write = true;
    rs::PcModInstallOps ops{};
    ops.ctx = &state;
    ops.read_package = &fakeRead;
    ops.allocate = &fakeAllocate;
    ops.write = &fakeWrite;
    ops.protect = &fakeProtect;
    ops.log = &fakeLog;
    rs::PcModInstallResult result{};
    CHECK(rs::installPcModImages(plan, 0, imports, block, ops, result));
    CHECK(!result.fatal);
    CHECK_INT(result.allocated_bytes, kPage); /* failed package still counts */
    CHECK_INT(result.installed_images, 0);
    CHECK_INT(result.installed_mods, 0);
    CHECK_INT(block.image_count, 0);
    CHECK_INT(state.allocate_calls, 1); /* second package skipped: cap is full */
    CHECK_INT(state.write_calls, 1);    /* the first package failed at write */
    CHECK_INT(state.protect_calls, 0);
    CHECK_INT(result.outcomes.size(), 2);
    if (result.outcomes.size() == 2) {
        CHECK_INT(result.outcomes[0].state, rs::PcModInstallOutcomeFailed);
        CHECK(result.outcomes[0].reason.find("write") != std::string::npos);
        CHECK_INT(result.outcomes[1].state, rs::PcModInstallOutcomeFailed);
        CHECK(result.outcomes[1].reason.find("cap") != std::string::npos);
    }
    const std::vector<uint8_t> resultBlock = rs::buildPcModsResultBlock(plan, result);
    CHECK(!resultBlock.empty());
    if (!resultBlock.empty()) {
        const auto *header = reinterpret_cast<const RsPcModsBlock *>(resultBlock.data());
        CHECK(rs_pcmods_result_valid(header, static_cast<uint32_t>(resultBlock.size())));
        const RsPcModsRecord *r0 = rs_pcmods_record(header, 0);
        const RsPcModsRecord *r1 = rs_pcmods_record(header, 1);
        CHECK(r0 != nullptr && r1 != nullptr);
        if (r0 && r1) {
            CHECK_INT(r0->state, RS_PCMODS_STATE_INSTALL_FAILED);
            CHECK_INT(r1->state, RS_PCMODS_STATE_INSTALL_FAILED);
            CHECK(rs_pcmods_string(header, r0->reason_off)[0] != '\0');
            CHECK(rs_pcmods_string(header, r1->reason_off)[0] != '\0');
        }
    }
}

void testDirtyRoomStopsInstaller() {
    const rs::PcModPlan plan = makeFakePlan(kPage * 2, {"failpack", "nextpack"});
    rs::PcModGuestImportTable imports{};
    uint64_t unused = 0;
    imports = makeImportTable(&unused);
    RsPcModsGuestBlock block{};
    CHECK(rs::pcModsGuestBlockInit(block));
    FakeState state;
    state.dirty_room = true;
    rs::PcModInstallOps ops{};
    ops.ctx = &state;
    ops.read_package = &fakeRead;
    ops.allocate = &fakeAllocate;
    ops.write = &fakeWrite;
    ops.protect = &fakeProtect;
    ops.log = &fakeLog;
    rs::PcModInstallResult result{};
    CHECK(!rs::installPcModImages(plan, 0, imports, block, ops, result));
    CHECK(result.fatal);
    CHECK_INT(result.allocated_bytes, kPage);
    CHECK_INT(result.installed_images, 0);
    CHECK_INT(block.image_count, 0);
    CHECK_INT(state.allocate_calls, 1); /* no second allocation after dirty room */
    CHECK_INT(state.write_calls, 0);
    CHECK_INT(state.protect_calls, 0);
    CHECK_INT(result.outcomes.size(), 2);
    if (!result.outcomes.empty()) {
        CHECK_INT(result.outcomes[0].state, rs::PcModInstallOutcomeFailed);
        CHECK(result.outcomes[0].reason.find("not clean") != std::string::npos);
    }
}

void testResultBlockKeepsBlockedStateAndFailsClosed() {
    rs::PcModPlan plan = makeFakePlan(kPage, {"blocked", "ready"});
    plan.mods[0].state = RS_PCMODS_STATE_NEEDS_VISE;
    plan.mods[0].reason = "needs VISE/Luau";
    rs::PcModInstallResult result;
    result.outcomes.resize(2);
    const std::vector<uint8_t> bytes = rs::buildPcModsResultBlock(plan, result);
    CHECK(!bytes.empty());
    if (!bytes.empty()) {
        const auto *header = reinterpret_cast<const RsPcModsBlock *>(bytes.data());
        CHECK(rs_pcmods_result_valid(header, static_cast<uint32_t>(bytes.size())));
        const RsPcModsRecord *r0 = rs_pcmods_record(header, 0);
        const RsPcModsRecord *r1 = rs_pcmods_record(header, 1);
        CHECK(r0 != nullptr && r1 != nullptr);
        if (r0 && r1) {
            CHECK_INT(r0->state, RS_PCMODS_STATE_NEEDS_VISE);
            CHECK_STR(rs_pcmods_string(header, r0->reason_off), "needs VISE/Luau");
            CHECK_INT(r1->state, RS_PCMODS_STATE_INSTALL_FAILED);
            CHECK_STR(rs_pcmods_string(header, r1->reason_off), "install result missing");
        }
    }
    rs::PcModInstallResult missing;
    CHECK(rs::buildPcModsResultBlock(plan, missing).empty());
}

void testResultBlockEmptySafeModeAndBounds() {
    {
        rs::PcModPlan plan;
        rs::PcModInstallResult result;
        const std::vector<uint8_t> block = rs::buildPcModsResultBlock(plan, result);
        CHECK(!block.empty());
        if (!block.empty()) {
            const auto *header = reinterpret_cast<const RsPcModsBlock *>(block.data());
            CHECK(rs_pcmods_result_valid(header, static_cast<uint32_t>(block.size())));
            CHECK_INT(header->mod_count, 0);
            CHECK((header->flags & RS_PCMODS_FLAG_INSTALL_RESULT) != 0u);
        }
    }
    {
        rs::PcModPlan plan = makeFakePlan(kPage, {"blocked"});
        plan.safe_mode = true;
        plan.mods[0].state = RS_PCMODS_STATE_SAFE_MODE;
        plan.mods[0].reason = "safe mode";
        rs::PcModInstallResult result;
        result.outcomes.resize(1);
        const std::vector<uint8_t> block = rs::buildPcModsResultBlock(plan, result);
        CHECK(!block.empty());
        if (!block.empty()) {
            const auto *header = reinterpret_cast<const RsPcModsBlock *>(block.data());
            CHECK(rs_pcmods_result_valid(header, static_cast<uint32_t>(block.size())));
            CHECK((header->flags & RS_PCMODS_FLAG_SAFE_MODE) != 0u);
            const RsPcModsRecord *rec = rs_pcmods_record(header, 0);
            CHECK(rec != nullptr);
            if (rec) {
                CHECK_INT(rec->state, RS_PCMODS_STATE_SAFE_MODE);
                CHECK_STR(rs_pcmods_string(header, rec->reason_off), "safe mode");
            }
        }
    }
    {
        rs::PcModPlan plan = makeFakePlan(kPage, {"longreason"});
        rs::PcModInstallResult result;
        result.outcomes.resize(1);
        result.outcomes[0].state = rs::PcModInstallOutcomeFailed;
        std::string euros;
        for (int i = 0; i < 60; i++) {
            euros += "\xE2\x82\xAC";
        }
        result.outcomes[0].reason = euros;
        const std::vector<uint8_t> block = rs::buildPcModsResultBlock(plan, result);
        CHECK(!block.empty());
        if (!block.empty()) {
            const auto *header = reinterpret_cast<const RsPcModsBlock *>(block.data());
            CHECK(rs_pcmods_result_valid(header, static_cast<uint32_t>(block.size())));
            const RsPcModsRecord *rec = rs_pcmods_record(header, 0);
            CHECK(rec != nullptr);
            if (rec) {
                const std::string got(rs_pcmods_string(header, rec->reason_off));
                CHECK(got.size() <= RS_PCMODS_MAX_REASON_BYTES);
                CHECK_STR(got.c_str(), euros.substr(0, 159).c_str());
            }
        }
    }
}

} // namespace

int main(int argc, char **argv) {
    if (argc != 2) {
        std::printf("usage: test_pcmod_e2e WORK_DIR\n");
        return 2;
    }
    const std::string work = argv[1];
    g_stagedSuccess = work + "/staged-success";
    g_stagedCap = work + "/staged-cap";
    mkdir(g_stagedSuccess.c_str(), 0755);
    mkdir(g_stagedCap.c_str(), 0755);

    testEndToEnd();
    testFailedAllocationCountsAgainstCap();
    testDirtyRoomStopsInstaller();
    testResultBlockKeepsBlockedStateAndFailsClosed();
    testResultBlockEmptySafeModeAndBounds();

    std::printf("pcmod install end-to-end tests: %d checks, %d failed\n", g_checks, g_fails);
    return g_fails == 0 ? 0 : 1;
}
