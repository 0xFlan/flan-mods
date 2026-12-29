/* SPDX-License-Identifier: MIT */
/* Host tests for PC-mod image installation helpers: guest import scanner,
 * staged path checks, allocation/protection validation, guest block builder
 * and the raw game-memory stub encoding. No game or console is touched. */
#include "rs/rs_pcmod_install.hpp"

#include "ol_loader/stub.hpp"

#include <cstdint>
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

namespace {

constexpr size_t kTableOffset = 16;
constexpr size_t kKeyOne = 512;
constexpr size_t kKeyTwo = 560;
constexpr uint64_t kFnOne = 0x100;
constexpr uint64_t kFnTwo = 0x200;

void putU32(std::vector<uint8_t> &buf, size_t at, uint32_t value) {
    for (size_t i = 0; i < 4; i++) {
        buf[at + i] = static_cast<uint8_t>(value >> (8 * i));
    }
}

void putU64(std::vector<uint8_t> &buf, size_t at, uint64_t value) {
    for (size_t i = 0; i < 8; i++) {
        buf[at + i] = static_cast<uint8_t>(value >> (8 * i));
    }
}

void putText(std::vector<uint8_t> &buf, size_t at, const char *text) {
    std::memcpy(buf.data() + at, text, std::strlen(text) + 1);
}

struct TableFixture {
    std::vector<uint8_t> image;
    size_t table = kTableOffset;
    size_t key_one = kKeyOne;
    size_t key_two = kKeyTwo;
};

TableFixture makeFixture(size_t table_offset = kTableOffset) {
    TableFixture fixture;
    fixture.table = table_offset;
    fixture.image.assign(1024, 0);
    putU64(fixture.image, fixture.table, RS_PCMODS_GUEST_IMPORTS_MAGIC);
    putU32(fixture.image, fixture.table + 8, RS_PCMODS_GUEST_IMPORTS_VERSION);
    putU32(fixture.image, fixture.table + 12, 2);
    putText(fixture.image, fixture.key_one, "kernel32!GetTickCount64");
    putText(fixture.image, fixture.key_two, "vicehook!showNotification");
    putU64(fixture.image, fixture.table + 16, fixture.key_one);
    putU64(fixture.image, fixture.table + 24, kFnOne);
    putU64(fixture.image, fixture.table + 32, fixture.key_two);
    putU64(fixture.image, fixture.table + 40, kFnTwo);
    putU64(fixture.image, fixture.table + 16 + RS_PCMODS_GUEST_MAX_IMPORTS * 16, 0);
    return fixture;
}

void testGuestImportScanner() {
    {
        TableFixture fixture = makeFixture();
        rs::PcModGuestImportTable table;
        CHECK(rs::parsePcModGuestImports(fixture.image, table));
        CHECK(table.valid);
        CHECK_INT(table.count, 2);
        CHECK(table.entries[0].key == "kernel32!GetTickCount64");
        CHECK_INT(table.entries[0].rva, kFnOne);
        CHECK(table.entries[1].key == "vicehook!showNotification");
        CHECK_INT(table.entries[1].rva, kFnTwo);

        uint64_t rva = 0;
        CHECK(rs::pcModGuestImportLookup(table, "kernel32!GetTickCount64", &rva));
        CHECK_INT(rva, kFnOne);
        CHECK(rs::pcModGuestImportLookup(table, "KERNELBASE!gettickcount64", &rva));
        CHECK_INT(rva, kFnOne);
        CHECK(rs::pcModGuestImportLookup(table, "VICEHOOK!SHOWNOTIFICATION", &rva));
        CHECK_INT(rva, kFnTwo);
        CHECK(rs::pcModGuestImportSupported(table, "kernelbase!GetTickCount64"));
        CHECK(!rs::pcModGuestImportLookup(table, "vicehook!missing", &rva));
        CHECK_INT(rva, 0);
        CHECK(!rs::pcModGuestImportLookup(table, "kernel32!GetTickCount64", nullptr));
        CHECK(!rs::pcModGuestImportLookup(table, nullptr, &rva));
        CHECK(!rs::pcModGuestImportSupported(table, "kernel32!"));

        rs::PcModGuestImportTable empty;
        CHECK(!rs::pcModGuestImportSupported(empty, "kernel32!GetTickCount64"));
        CHECK(!rs::pcModGuestImportLookup(empty, "kernel32!GetTickCount64", &rva));
    }
    {
        TableFixture fixture = makeFixture();
        fixture.image[fixture.table + 8] = 2; /* bad version */
        rs::PcModGuestImportTable table;
        CHECK(!rs::parsePcModGuestImports(fixture.image, table));
        CHECK(!table.valid);
    }
    {
        TableFixture fixture = makeFixture();
        putU32(fixture.image, fixture.table + 12, 0);
        rs::PcModGuestImportTable table;
        CHECK(!rs::parsePcModGuestImports(fixture.image, table));
    }
    {
        TableFixture fixture = makeFixture();
        putU32(fixture.image, fixture.table + 12, RS_PCMODS_GUEST_MAX_IMPORTS + 1);
        rs::PcModGuestImportTable table;
        CHECK(!rs::parsePcModGuestImports(fixture.image, table));
    }
    {
        TableFixture fixture = makeFixture();
        putU64(fixture.image, fixture.table + 16 + RS_PCMODS_GUEST_MAX_IMPORTS * 16, 1);
        rs::PcModGuestImportTable table;
        CHECK(!rs::parsePcModGuestImports(fixture.image, table));
    }
    {
        TableFixture fixture = makeFixture();
        putU64(fixture.image, fixture.table + 16, 0);
        rs::PcModGuestImportTable table;
        CHECK(!rs::parsePcModGuestImports(fixture.image, table));
    }
    {
        TableFixture fixture = makeFixture();
        putU64(fixture.image, fixture.table + 24, 0);
        rs::PcModGuestImportTable table;
        CHECK(!rs::parsePcModGuestImports(fixture.image, table));
    }
    {
        TableFixture fixture = makeFixture();
        putU64(fixture.image, fixture.table + 16, fixture.image.size());
        rs::PcModGuestImportTable table;
        CHECK(!rs::parsePcModGuestImports(fixture.image, table));
    }
    {
        TableFixture fixture = makeFixture();
        putU64(fixture.image, fixture.table + 24, fixture.image.size());
        rs::PcModGuestImportTable table;
        CHECK(!rs::parsePcModGuestImports(fixture.image, table));
    }
    {
        TableFixture fixture = makeFixture();
        putU64(fixture.image, fixture.table + 32, fixture.key_one);
        putU64(fixture.image, fixture.table + 40, 0x300);
        rs::PcModGuestImportTable table;
        CHECK(!rs::parsePcModGuestImports(fixture.image, table)); /* duplicate key */
    }
    {
        TableFixture fixture = makeFixture();
        putText(fixture.image, fixture.key_two, "KERNELBASE!gettickcount64");
        rs::PcModGuestImportTable table;
        CHECK(!rs::parsePcModGuestImports(fixture.image, table)); /* alias duplicate */
    }
    {
        TableFixture fixture = makeFixture();
        putText(fixture.image, fixture.key_one, "bad key!func");
        rs::PcModGuestImportTable table;
        CHECK(!rs::parsePcModGuestImports(fixture.image, table));
    }
    {
        TableFixture fixture = makeFixture();
        putText(fixture.image, fixture.key_one, "nobang");
        rs::PcModGuestImportTable table;
        CHECK(!rs::parsePcModGuestImports(fixture.image, table));
    }
    {
        TableFixture fixture = makeFixture();
        putU64(fixture.image, fixture.table + 16, fixture.image.size() - 4);
        for (size_t i = fixture.image.size() - 4; i < fixture.image.size(); i++) {
            fixture.image[i] = 'A';
        }
        rs::PcModGuestImportTable table;
        CHECK(!rs::parsePcModGuestImports(fixture.image, table)); /* no terminator */
    }
    {
        TableFixture fixture = makeFixture();
        putU64(fixture.image, fixture.table + 32, 0);
        putU64(fixture.image, fixture.table + 16, 0);
        rs::PcModGuestImportTable table;
        CHECK(!rs::parsePcModGuestImports(fixture.image, table)); /* two magic matches */
    }
    {
        TableFixture fixture = makeFixture();
        putU64(fixture.image, fixture.table, RS_PCMODS_GUEST_IMPORTS_MAGIC + 1);
        rs::PcModGuestImportTable table;
        CHECK(!rs::parsePcModGuestImports(fixture.image, table)); /* no magic */
    }
    {
        TableFixture fixture = makeFixture(4); /* unaligned table is not scanned */
        rs::PcModGuestImportTable table;
        CHECK(!rs::parsePcModGuestImports(fixture.image, table));
    }
    {
        const std::vector<uint8_t> shortImage(8, 0);
        rs::PcModGuestImportTable table;
        CHECK(!rs::parsePcModGuestImports(shortImage, table));
        CHECK(!rs::parsePcModGuestImports({}, table));
    }
}

void testStagedPath() {
    std::string path;
    CHECK(rs::pcModsStagedPackagePath("/data/rs/staged", "fightclub", path));
    CHECK(path == "/data/rs/staged/fightclub.pcm");
    CHECK(rs::pcModsStagedPackagePath("/data/rs/staged/", "mod_1.2", path));
    CHECK(path == "/data/rs/staged/mod_1.2.pcm");
    CHECK(!rs::pcModsStagedPackagePath("", "fightclub", path));
    CHECK(path.empty());
    CHECK(!rs::pcModsStagedPackagePath("/data/rs/staged", "..", path));
    CHECK(!rs::pcModsStagedPackagePath("/data/rs/staged", "../fightclub", path));
    CHECK(!rs::pcModsStagedPackagePath("/data/rs/staged", "a/b", path));
    CHECK(!rs::pcModsStagedPackagePath("/data/rs/staged", "Amod", path));
    CHECK(!rs::pcModsStagedPackagePath("/data/rs/staged", "a", path));
    CHECK(rs::pcModsStagedPackagePath("/data/rs/staged", "1mod", path));
    CHECK(!rs::pcModsStagedPackagePath("/data/rs/staged", "abcdefghijklmnopqrstuvwxyz0123456", path));
    CHECK(rs::pcModsStagedPackagePath("/data/rs/staged", "abcdefghijklmnopqrstuvwxyz012345", path));
}

void testAllocationAndRuns() {
    pcm::PcmImage image;
    uint64_t size = 0;
    image.image_size = 1;
    CHECK(rs::pcModsImageAllocationSize(image, 0x4000, 64ull * 1024ull * 1024ull, &size));
    CHECK_INT(size, 0x4000);
    image.image_size = 0x4000;
    CHECK(rs::pcModsImageAllocationSize(image, 0x4000, 64ull * 1024ull * 1024ull, &size));
    CHECK_INT(size, 0x4000);
    image.image_size = 0x4001;
    CHECK(rs::pcModsImageAllocationSize(image, 0x4000, 64ull * 1024ull * 1024ull, &size));
    CHECK_INT(size, 0x8000);
    image.image_size = 0;
    CHECK(!rs::pcModsImageAllocationSize(image, 0x4000, 64ull * 1024ull * 1024ull, &size));
    CHECK_INT(size, 0);
    image.image_size = 0x4000;
    CHECK(!rs::pcModsImageAllocationSize(image, 0, 64ull * 1024ull * 1024ull, &size));
    CHECK(!rs::pcModsImageAllocationSize(image, 0x3000, 64ull * 1024ull * 1024ull, &size));
    CHECK(!rs::pcModsImageAllocationSize(image, 0x4000, 0x3fff, &size));
    CHECK(!rs::pcModsImageAllocationSize(image, 0x4000, 64ull * 1024ull * 1024ull, nullptr));

    std::vector<pcm::PcmProtectionRun> runs = {
        {.offset = 0, .size = 0x4000, .protection = 5},
        {.offset = 0x4000, .size = 0x4000, .protection = 3},
    };
    CHECK(rs::pcModsValidProtectionRuns(runs, 0x8000, 0x6000, 0x4000));
    CHECK(!rs::pcModsValidProtectionRuns(runs, 0x8000, 0x8001, 0x4000));
    CHECK(!rs::pcModsValidProtectionRuns(runs, 0xc000, 0x6000, 0x4000));
    CHECK(!rs::pcModsValidProtectionRuns({}, 0x4000, 0x4000, 0x4000));
    CHECK(!rs::pcModsValidProtectionRuns(runs, 0x8000, 0x6000, 0x8000));
    runs[0].offset = 0x1000;
    CHECK(!rs::pcModsValidProtectionRuns(runs, 0x8000, 0x6000, 0x4000));
    runs[0].offset = 0;
    runs[1].offset = 0x8000;
    CHECK(!rs::pcModsValidProtectionRuns(runs, 0x8000, 0x6000, 0x4000));
    runs[1].offset = 0x4000;
    runs[0].protection = 7; /* write+execute */
    CHECK(!rs::pcModsValidProtectionRuns(runs, 0x8000, 0x6000, 0x4000));
    runs[0].protection = 6;
    CHECK(!rs::pcModsValidProtectionRuns(runs, 0x8000, 0x6000, 0x4000));
    runs[0].protection = 4; /* execute-only */
    CHECK(!rs::pcModsValidProtectionRuns(runs, 0x8000, 0x6000, 0x4000));
    runs[0].protection = 1;
    runs[1].size = 0x1000;
    CHECK(!rs::pcModsValidProtectionRuns(runs, 0x8000, 0x6000, 0x4000));
    runs[1].size = 0;
    CHECK(!rs::pcModsValidProtectionRuns(runs, 0x8000, 0x6000, 0x4000));
}

void testGuestBlockBuilder() {
    RsPcModsGuestBlock block;
    CHECK(rs::pcModsGuestBlockInit(block));
    CHECK(block.magic == RS_PCMODS_GUEST_BLOCK_MAGIC);
    CHECK(block.version == RS_PCMODS_GUEST_BLOCK_VERSION);
    CHECK(block.image_count == 0);
    CHECK(block.flags == 0);
    std::vector<uint8_t> bytes;
    CHECK(rs::pcModsGuestBlockBytes(block, bytes));
    CHECK_INT(bytes.size(), sizeof(RsPcModsGuestBlock));

    CHECK(rs::pcModsGuestBlockAddImage(block, 0, 0x100000, 0x4000, 0x100, true));
    CHECK_INT(block.image_count, 1);
    CHECK(block.images[0].mod_index == 0);
    CHECK_INT(block.images[0].flags, RS_PCMODS_GUEST_IMAGE_FLAG_RUN_ENTRY);
    CHECK(block.images[0].base == 0x100000);
    CHECK(block.images[0].size == 0x4000);
    CHECK(block.images[0].entry_rva == 0x100);
    CHECK(block.images[0].reserved == 0);
    CHECK(!rs::pcModsGuestBlockAddImage(block, 1, 0x100000, 0x4000, 0, false)); /* overlap */
    CHECK(!rs::pcModsGuestBlockAddImage(block, 1, 0x104000, 0x4000, 0x4000, false)); /* entry too big */
    CHECK(!rs::pcModsGuestBlockAddImage(block, 1, 0, 0x4000, 0, false));
    CHECK(!rs::pcModsGuestBlockAddImage(block, 1, 0x104001, 0x4000, 0, false));
    CHECK(!rs::pcModsGuestBlockAddImage(block, 1, 0x104000, 0x1000, 0, false));
    CHECK(!rs::pcModsGuestBlockAddImage(block, 1, 0x104000, 0, 0, false));
    CHECK(!rs::pcModsGuestBlockAddImage(block, 16, 0x104000, 0x4000, 0, false));
    CHECK(!rs::pcModsGuestBlockAddImage(block, 1, UINT64_MAX - 0x3fff, 0x4000, 0, false));
    CHECK(rs::pcModsGuestBlockAddImage(block, 1, 0x104000, 0x4000, 0, false));
    CHECK_INT(block.image_count, 2);
    CHECK_INT(block.images[1].flags, 0);

    for (uint32_t i = 2; i < RS_PCMODS_GUEST_MAX_IMAGES; i++) {
        CHECK(rs::pcModsGuestBlockAddImage(block, i, 0x100000 + static_cast<uint64_t>(i) * 0x4000, 0x4000,
                                           0x10, false));
    }
    CHECK_INT(block.image_count, RS_PCMODS_GUEST_MAX_IMAGES);
    CHECK(!rs::pcModsGuestBlockAddImage(block, 0, 0x200000, 0x4000, 0, false));

    RsPcModsGuestBlock bad;
    CHECK(rs::pcModsGuestBlockInit(bad));
    bad.magic = 0;
    CHECK(!rs::pcModsGuestBlockAddImage(bad, 0, 0x100000, 0x4000, 0, false));
    CHECK(rs::pcModsGuestBlockInit(bad));
    bad.flags = 1;
    CHECK(!rs::pcModsGuestBlockAddImage(bad, 0, 0x100000, 0x4000, 0, false));
}

void testRawMemoryStub() {
    const uint64_t previous = 0x1111111111111111ull;
    const uint64_t request = 0x2222222222222222ull;
    const uint64_t systemCall = 0x3333333333333333ull;
    CHECK(ol::loader::memoryStubRaw(previous, request, systemCall, 0x4000).size() > 0);
    const ol::loader::MachineCode one = ol::loader::memoryStubRaw(previous, request, systemCall, 0x4000);
    const ol::loader::MachineCode two = ol::loader::memoryStubRaw(previous, request, systemCall, 0x4000);
    CHECK(one == two);
    CHECK(ol::loader::memoryStubRaw(previous, request, systemCall, 0x8000).size() > 0);
    CHECK(ol::loader::memoryStubRaw(previous, request, systemCall, 0).empty());
    CHECK(ol::loader::memoryStubRaw(previous, request, systemCall, 0x1000).empty());
    CHECK(ol::loader::memoryStubRaw(previous, request, systemCall, 0x4001).empty());
    CHECK(ol::loader::memoryStubRaw(previous, request, systemCall,
                                    static_cast<uint64_t>(UINT32_MAX) + 0x4000).empty());
    CHECK(ol::loader::memoryStubRaw(0, request, systemCall, 0x4000).empty());
    CHECK(ol::loader::memoryStubRaw(previous, 0, systemCall, 0x4000).empty());
    CHECK(ol::loader::memoryStubRaw(previous, request, 0, 0x4000).empty());

    const ol::loader::MachineCode padded =
        ol::loader::memoryStub(previous, request, systemCall, 0x4000, 0x4000);
    CHECK(padded.size() > one.size()); /* raw stub has no mprotect setup */
}

} // namespace

int main() {
    testGuestImportScanner();
    testStagedPath();
    testAllocationAndRuns();
    testGuestBlockBuilder();
    testRawMemoryStub();
    std::printf("pcmod install host tests: %d checks, %d failed\n", g_checks, g_fails);
    return g_fails == 0 ? 0 : 1;
}
