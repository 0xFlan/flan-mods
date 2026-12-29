/* SPDX-License-Identifier: MIT */
/* Host tests for the loader catalog block builder and browser mailbox markers. */
#include "rs/rs_catalog_loader.hpp"
#include "rs/rs_mailbox.hpp"
#include "rs_catalog_block.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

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

#define CHECK_EQ(actual, expected)                                                    \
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

static std::string g_tmp;

static void make_dirs(const std::string &path) {
    if (path.empty()) {
        return;
    }
    std::string current;
    size_t pos = 0;
    if (path[0] == '/') {
        current = "/";
        pos = 1;
    }
    while (pos <= path.size()) {
        const size_t slash = path.find('/', pos);
        const size_t end = slash == std::string::npos ? path.size() : slash;
        if (end > pos) {
            if (!current.empty() && current.back() != '/') {
                current += '/';
            }
            current += path.substr(pos, end - pos);
            (void)mkdir(current.c_str(), 0777);
        }
        if (slash == std::string::npos) {
            break;
        }
        pos = slash + 1;
    }
}

static std::string make_tmp(const char *tag) {
    const std::string path = g_tmp + "/" + tag;
    make_dirs(path);
    return path;
}

static void write_raw(const std::string &path, const std::string &text) {
    const size_t slash = path.rfind('/');
    if (slash != std::string::npos) {
        make_dirs(path.substr(0, slash));
    }
    const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        if (!text.empty()) {
            const ssize_t ignored = write(fd, text.data(), text.size());
            (void)ignored;
        }
        close(fd);
    }
}

static uint32_t test_crc32(const std::string &data) {
    uint32_t crc = 0xFFFFFFFFu;
    for (unsigned char byte : data) {
        crc ^= byte;
        for (int bit = 0; bit < 8; bit++) {
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
        }
    }
    return ~crc;
}

static void put_u32(std::string &out, size_t at, uint32_t value) {
    for (size_t i = 0; i < 4; i++) {
        out[at + i] = static_cast<char>((value >> (8u * i)) & 0xffu);
    }
}

static void put_u64(std::string &out, size_t at, uint64_t value) {
    for (size_t i = 0; i < 8; i++) {
        out[at + i] = static_cast<char>((value >> (8u * i)) & 0xffu);
    }
}

/* Small valid rs-pcmod/1 header + manifest for catalog-state tests.  Only the
 * fields checked by the catalog loader are filled; full packages are covered
 * by the PCM runtime/planner tests. */
static std::string pcm_bytes(const std::string &file_id, const std::string &manifest_id = "") {
    const std::string packed_id = manifest_id.empty() ? file_id : manifest_id;
    const std::string manifest =
        "{\"format\":\"rs-pcmod/1\",\"id\":\"" + packed_id +
        "\",\"name\":\"Test\",\"images\":[],\"files\":[]}";
    std::string out(80, '\0');
    std::memcpy(out.data(), "RSPCMOD1", 8);
    put_u32(out, 8, 1);
    put_u32(out, 12, 80);
    put_u64(out, 16, 80 + manifest.size());
    put_u64(out, 24, 80);
    put_u64(out, 32, manifest.size());
    put_u32(out, 40, test_crc32(manifest));
    put_u32(out, 44, 0);
    out += manifest;
    return out;
}

static uint32_t get_u32(const std::vector<uint8_t> &bytes, size_t at) {
    return static_cast<uint32_t>(bytes[at]) | (static_cast<uint32_t>(bytes[at + 1]) << 8) |
           (static_cast<uint32_t>(bytes[at + 2]) << 16) | (static_cast<uint32_t>(bytes[at + 3]) << 24);
}

static uint64_t get_u64(const std::vector<uint8_t> &bytes, size_t at) {
    uint64_t value = 0;
    for (size_t i = 0; i < 8; i++) {
        value |= static_cast<uint64_t>(bytes[at + i]) << (8u * i);
    }
    return value;
}

static std::string str_at(const std::vector<uint8_t> &bytes, uint32_t off) {
    std::string out;
    if (off >= bytes.size()) {
        return out;
    }
    while (off < bytes.size() && bytes[off] != 0) {
        out.push_back(static_cast<char>(bytes[off++]));
    }
    return out;
}

static const RsCatalogEntryRecord *find_entry(const std::vector<uint8_t> &bytes, const std::string &id) {
    const auto *block = reinterpret_cast<const RsCatalogBlock *>(bytes.data());
    for (uint32_t i = 0; i < block->entry_count; i++) {
        const RsCatalogEntryRecord *rec = rs_catalog_entry(block, i);
        if (rec && str_at(bytes, rec->id_off) == id) {
            return rec;
        }
    }
    return nullptr;
}

/* Checks every field of the block against the frozen contract. */
static void validate_block(const std::vector<uint8_t> &bytes) {
    CHECK(bytes.size() >= RS_CATALOG_BLOCK_MIN_BYTES);
    CHECK(bytes.size() <= RS_CATALOG_BLOCK_MAX_BYTES);
    CHECK_EQ(get_u32(bytes, 0), RS_CATALOG_BLOCK_MAGIC);
    CHECK_EQ(get_u32(bytes, 4), RS_CATALOG_BLOCK_VERSION);
    CHECK_EQ(get_u32(bytes, 8), bytes.size());
    const uint32_t count = get_u32(bytes, 12);
    CHECK(count <= RS_CATALOG_MAX);
    CHECK_EQ(get_u32(bytes, 20), 0);
    const auto check_string = [&](uint32_t off, bool required, uint32_t max_len) {
        if (off == 0) {
            CHECK(!required);
            return;
        }
        CHECK(off >= RS_CATALOG_RECORDS_OFF);
        CHECK(off < bytes.size());
        size_t n = 0;
        while (off + n < bytes.size() && bytes[off + n] != 0) {
            n++;
        }
        CHECK(off + n < bytes.size());
        CHECK(n <= max_len);
        if (required) {
            CHECK(n > 0);
        }
    };
    for (uint32_t i = 0; i < count; i++) {
        const size_t rec = RS_CATALOG_RECORDS_OFF + static_cast<size_t>(i) * RS_CATALOG_ENTRY_SIZE;
        CHECK(rec + RS_CATALOG_ENTRY_SIZE <= bytes.size());
        check_string(get_u32(bytes, rec + 0), true, 32);   /* id */
        check_string(get_u32(bytes, rec + 4), true, 80);   /* name */
        check_string(get_u32(bytes, rec + 8), true, 64);   /* author */
        check_string(get_u32(bytes, rec + 12), true, 32);  /* version */
        check_string(get_u32(bytes, rec + 16), false, 240); /* summary */
        check_string(get_u32(bytes, rec + 20), true, 16);  /* kind */
        check_string(get_u32(bytes, rec + 24), true, 32);  /* runtime */
        check_string(get_u32(bytes, rec + 28), false, 80); /* requires */
        check_string(get_u32(bytes, rec + 32), false, 240); /* source */
        check_string(get_u32(bytes, rec + 36), false, 32); /* installed_version */
        CHECK(get_u32(bytes, rec + 40) <= RS_CATALOG_KIND_VEHICLE_PACK);
        CHECK(get_u32(bytes, rec + 44) <= RS_CATALOG_STATE_UPDATE);
        CHECK_EQ(get_u32(bytes, rec + 48), 0);
        CHECK_EQ(get_u32(bytes, rec + 52), 0);
        CHECK(get_u64(bytes, rec + 56) > 0);
    }
    CHECK(rs_catalog_entry(reinterpret_cast<const RsCatalogBlock *>(bytes.data()), RS_CATALOG_MAX) == nullptr);
    CHECK(rs_catalog_entry(nullptr, 0) == nullptr);
}

static std::string installed_stamp_text(const std::string &id, const std::string &version,
                                        const std::string &kind) {
    return "schema=rs-installed/1\nid=" + id + "\nversion=" + version + "\nkind=" + kind +
           "\nsha256=-\n";
}

static const char *kDeclJson =
    "{"
    "\"format\":\"rs-mod-decl/1\","
    "\"id\":\"declmod\","
    "\"name\":\"Decl Mod\","
    "\"version\":\"0.9.0\","
    "\"author\":\"Tester\","
    "\"capabilities\":[\"player\"],"
    "\"config\":[{\"key\":\"god\",\"type\":\"bool\",\"default\":false}],"
    "\"page\":{\"title\":\"Decl Mod\",\"items\":[{\"type\":\"toggle\",\"id\":\"god_mode\","
    "\"label\":\"God mode\",\"config\":\"god\",\"actions\":[{\"call\":\"player.set_invincible\",\"args\":[\"$value\"]}]}]}"
    "}";

static void test_catalog_states(void) {
    const std::string root = make_tmp("cat-main");
    const std::string catalog = root + "/catalog";
    const std::string staged = root + "/staged";
    const std::string mods = root + "/mods";
    const std::string mailbox = root + "/mailbox";
    make_dirs(catalog);
    make_dirs(staged);
    make_dirs(mods);
    make_dirs(mailbox);

    write_raw(mods + "/declmod.json", kDeclJson);
    write_raw(staged + "/vimodmod/vimodmod.zip", "PK\x05\x06" + std::string(18, '\0'));
    write_raw(staged + "/vimodmod.pcm", pcm_bytes("vimodmod"));
    write_raw(staged + "/vimodmod.installed", installed_stamp_text("vimodmod", "4.0.0", "vimod"));
    write_raw(staged + "/vimodraw/vimodraw.zip", "PK\x05\x06" + std::string(18, '\0'));
    write_raw(staged + "/packmod/Real Vehicles Pack/levels.o6tail.part1", "raw");
    write_raw(mailbox + "/pcmmod.stage", "action=stage\nid=pcmmod\n");

    const std::string body =
        "{"
        "\"schema\":\"rs-modbrowser-catalog/2\","
        "\"allowed_origins\":[\"https://example.com\"],"
        "\"limits\":{\"max_download_bytes\":4294967296,\"timeout_seconds\":300},"
        "\"mods\":["
        "{\"id\":\"declmod\",\"name\":\"Decl Mod\",\"version\":\"1.0.0\",\"author\":\"Tester\","
        "\"summary\":\"decl kind\",\"kind\":\"decl\",\"runtime\":\"rs-loader\",\"size\":100,"
        "\"url\":\"https://example.com/declmod.json\",\"sha256\":\"00\"},"
        "{\"id\":\"pcmmod\",\"name\":\"PCM Mod\",\"version\":\"2.0.0\",\"author\":\"Tester\","
        "\"kind\":\"pcm\",\"size\":200,\"url\":\"https://example.com/pcm.pcm\"},"
        "{\"id\":\"rsmodmod\",\"name\":\"RSMod\",\"version\":\"3.0.0\",\"author\":\"Tester\","
        "\"kind\":\"rsmod\",\"requires\":[\"vise\",\"config\"],\"size\":300,"
        "\"url\":\"https://example.com/rsmod.rsmod\"},"
        "{\"id\":\"vimodmod\",\"name\":\"VIMod\",\"version\":\"4.0.0\",\"author\":\"Tester\","
        "\"summary\":\"vimod kind\",\"kind\":\"vimod\",\"runtime\":\"vimodloader\",\"size\":400,"
        "\"source_page\":\"https://example.com/vimod\",\"url\":\"https://example.com/v.zip\"},"
        "{\"id\":\"vimodraw\",\"name\":\"VIMod Raw\",\"version\":\"4.0.0\",\"author\":\"Tester\","
        "\"summary\":\"raw vimod only\",\"kind\":\"vimod\",\"size\":10,"
        "\"url\":\"https://example.com/raw.zip\"},"
        "{\"id\":\"packmod\",\"name\":\"Pack Mod\",\"version\":\"5.0.0\",\"author\":\"Tester\","
        "\"kind\":\"vehicle_pack\",\"runtime\":\"vimodloader\","
        "\"files\":[{\"name\":\"Real Vehicles Pack/a\",\"size\":1000},"
        "{\"name\":\"Real Vehicles Pack/b\",\"size\":2000}]}"
        "]"
        "}";
    write_raw(catalog + "/mods.json", body);

    rs::CatalogLoad load = rs::loadCatalog(catalog, staged, mods, mailbox, false);
    CHECK_EQ(load.catalogs, 1);
    CHECK_EQ(load.entries, 6);
    CHECK_EQ(load.skipped, 0);
    CHECK_EQ(load.ids.size(), 6);
    CHECK(!load.block.empty());
    validate_block(load.block);
    CHECK_EQ(get_u32(load.block, 16), 0u);

    const RsCatalogEntryRecord *decl = find_entry(load.block, "declmod");
    CHECK(decl != nullptr);
    if (decl) {
        CHECK_EQ(decl->kind, RS_CATALOG_KIND_DECL);
        CHECK_EQ(decl->state, RS_CATALOG_STATE_UPDATE);
        CHECK_EQ(decl->size, 100u);
        CHECK(str_at(load.block, decl->installed_version_off) == "0.9.0");
        CHECK(str_at(load.block, decl->runtime_off) == "rs-loader");
        CHECK(str_at(load.block, decl->kind_off) == "decl");
    }
    const RsCatalogEntryRecord *pcm = find_entry(load.block, "pcmmod");
    CHECK(pcm != nullptr);
    if (pcm) {
        CHECK_EQ(pcm->kind, RS_CATALOG_KIND_PCM);
        CHECK_EQ(pcm->state, RS_CATALOG_STATE_QUEUED);
        CHECK(str_at(load.block, pcm->runtime_off) == "rs-loader");
    }
    const RsCatalogEntryRecord *rsmod = find_entry(load.block, "rsmodmod");
    CHECK(rsmod != nullptr);
    if (rsmod) {
        CHECK_EQ(rsmod->kind, RS_CATALOG_KIND_RSMOD);
        CHECK_EQ(rsmod->state, RS_CATALOG_STATE_AVAILABLE);
        CHECK(str_at(load.block, rsmod->requires_off) == "vise,config");
    }
    const RsCatalogEntryRecord *vimod = find_entry(load.block, "vimodmod");
    CHECK(vimod != nullptr);
    if (vimod) {
        CHECK_EQ(vimod->kind, RS_CATALOG_KIND_VIMOD);
        CHECK_EQ(vimod->state, RS_CATALOG_STATE_INSTALLED);
        CHECK(str_at(load.block, vimod->runtime_off) == "vimodloader");
        CHECK(str_at(load.block, vimod->source_off) == "https://example.com/vimod");
    }
    const RsCatalogEntryRecord *vimod_raw = find_entry(load.block, "vimodraw");
    CHECK(vimod_raw != nullptr);
    if (vimod_raw) {
        CHECK_EQ(vimod_raw->kind, RS_CATALOG_KIND_VIMOD);
        CHECK_EQ(vimod_raw->state, RS_CATALOG_STATE_AVAILABLE);
    }
    const RsCatalogEntryRecord *pack = find_entry(load.block, "packmod");
    CHECK(pack != nullptr);
    if (pack) {
        CHECK_EQ(pack->kind, RS_CATALOG_KIND_VEHICLE_PACK);
        CHECK_EQ(pack->state, RS_CATALOG_STATE_INSTALLED);
        CHECK_EQ(pack->size, 3000u);
        CHECK(str_at(load.block, pack->runtime_off) == "vimodloader");
    }

    /* Installed but same version is INSTALLED, not UPDATE. */
    write_raw(catalog + "/aaa.json",
              "{\"schema\":\"rs-modbrowser-catalog/2\",\"mods\":[{\"id\":\"decl-same\",\"name\":"
              "\"Same\",\"version\":\"0.9.0\",\"author\":\"T\",\"kind\":\"decl\",\"size\":1}]}");
    write_raw(mods + "/decl-same.json",
              "{\"format\":\"rs-mod-decl/1\",\"id\":\"decl-same\",\"name\":\"Same\",\"version\":\"0.9.0\","
              "\"author\":\"T\",\"capabilities\":[],\"page\":{\"title\":\"Same\",\"items\":[]}}");
    rs::CatalogLoad same = rs::loadCatalog(catalog, staged, mods, mailbox, false);
    validate_block(same.block);
    const RsCatalogEntryRecord *same_rec = find_entry(same.block, "decl-same");
    CHECK(same_rec != nullptr);
    if (same_rec) {
        CHECK_EQ(same_rec->state, RS_CATALOG_STATE_INSTALLED);
        CHECK(str_at(same.block, same_rec->installed_version_off) == "0.9.0");
    }

    /* Safe mode lists everything and sets the block flag. */
    rs::CatalogLoad safe = rs::loadCatalog(catalog, staged, mods, mailbox, true);
    validate_block(safe.block);
    CHECK((get_u32(safe.block, 16) & RS_CATALOG_FLAG_SAFE_MODE) != 0u);
    CHECK_EQ(safe.entries, load.entries + 1u);
}

static void test_catalog_filtering_and_limits(void) {
    const std::string root = make_tmp("cat-filter");
    const std::string catalog = root + "/catalog";
    const std::string staged = root + "/staged";
    const std::string mods = root + "/mods";
    const std::string mailbox = root + "/mailbox";
    make_dirs(catalog);

    /* aa.json has duplicate, invalid kind, bad size, bad id; bb.json adds one good entry. */
    write_raw(catalog + "/aa.json",
              "{"
              "\"schema\":\"rs-modbrowser-catalog/2\","
              "\"mods\":["
              "{\"id\":\"goodmod\",\"name\":\"Good\",\"version\":\"1\",\"author\":\"T\",\"kind\":\"rsmod\",\"size\":10},"
              "{\"id\":\"goodmod\",\"name\":\"Dup\",\"version\":\"1\",\"author\":\"T\",\"kind\":\"rsmod\",\"size\":10},"
              "{\"id\":\"badkind\",\"name\":\"Bad\",\"version\":\"1\",\"author\":\"T\",\"kind\":\"exe\",\"size\":10},"
              "{\"id\":\"badsize\",\"name\":\"Bad\",\"version\":\"1\",\"author\":\"T\",\"kind\":\"pcm\",\"size\":-1},"
              "{\"id\":\"BadId\",\"name\":\"Bad\",\"version\":\"1\",\"author\":\"T\",\"kind\":\"pcm\",\"size\":10},"
              "{\"id\":\"badsize2\",\"name\":\"Bad\",\"version\":\"1\",\"author\":\"T\",\"kind\":\"pcm\",\"size\":4294967297},"
              "{\"id\":\"longsummary\",\"name\":\"Long\",\"version\":\"1\",\"author\":\"T\",\"kind\":\"pcm\","
              "\"size\":5,\"summary\":\"" + std::string(300, 'S') + "\"}"
              "]"
              "}");
    write_raw(catalog + "/bb.json",
              "{\"schema\":\"rs-modbrowser-catalog/2\",\"mods\":["
              "{\"id\":\"secondmod\",\"name\":\"Second\",\"version\":\"1\",\"author\":\"T\",\"kind\":\"decl\",\"size\":20}"
              "]}");
    write_raw(catalog + "/cc-bad.json", "{not json");
    write_raw(catalog + "/dd-schema.json", "{\"schema\":\"other/1\",\"mods\":[]}");
    write_raw(catalog + "/notes.json", "");

    rs::CatalogLoad load = rs::loadCatalog(catalog, staged, mods, mailbox, false);
    validate_block(load.block);
    CHECK_EQ(load.catalogs, 2);
    CHECK_EQ(load.entries, 3);
    CHECK_EQ(load.skipped, 5);
    CHECK(find_entry(load.block, "goodmod") != nullptr);
    CHECK(find_entry(load.block, "secondmod") != nullptr);
    CHECK(find_entry(load.block, "BadId") == nullptr);
    const RsCatalogEntryRecord *good = find_entry(load.block, "goodmod");
    CHECK(good && str_at(load.block, good->name_off) == "Good");
    const RsCatalogEntryRecord *long_summary = find_entry(load.block, "longsummary");
    CHECK(long_summary != nullptr);
    if (long_summary) {
        CHECK_EQ(str_at(load.block, long_summary->summary_off).size(), 240);
    }

    /* Entry cap: 40 valid entries -> 32 in block, 8 skipped. */
    const std::string cap_dir = make_tmp("cat-cap");
    std::string body = "{\"schema\":\"rs-modbrowser-catalog/2\",\"mods\":[";
    for (int i = 0; i < 40; i++) {
        char id[16];
        std::snprintf(id, sizeof id, "mod%02d", i);
        if (i) {
            body += ",";
        }
        body += std::string("{\"id\":\"") + id +
                "\",\"name\":\"M\",\"version\":\"1\",\"author\":\"T\",\"kind\":\"rsmod\",\"size\":1}";
    }
    body += "]}";
    write_raw(cap_dir + "/mods.json", body);
    rs::CatalogLoad cap = rs::loadCatalog(cap_dir, staged, mods, mailbox, false);
    validate_block(cap.block);
    CHECK_EQ(cap.entries, RS_CATALOG_MAX);
    CHECK_EQ(cap.skipped, 8);
    CHECK_EQ(cap.ids.size(), RS_CATALOG_MAX);

    /* Missing directories give an empty valid block. */
    const std::string missing = g_tmp + "/does-not-exist";
    rs::CatalogLoad empty = rs::loadCatalog(missing, missing, missing, missing, false);
    validate_block(empty.block);
    CHECK_EQ(empty.entries, 0);
    CHECK_EQ(empty.catalogs, 0);
    CHECK(empty.block.size() == RS_CATALOG_BLOCK_MIN_BYTES);
    CHECK(!empty.notes.empty());
}

static void test_mailbox(void) {
    const std::string dir = make_tmp("mailbox-test");
    CHECK(!rs::validStageId(""));
    CHECK(!rs::validStageId("a"));
    CHECK(!rs::validStageId("Bad"));
    CHECK(!rs::validStageId("../escape"));
    CHECK(!rs::validStageId("a/b"));
    CHECK(rs::validStageId("ab"));
    CHECK(rs::validStageId("real-vehicles-pack"));

    CHECK(rs::ensureMailboxDir(dir + "/a/b"));
    CHECK(rs::hasStageRequest(dir + "/a/b", "ab") == false);
    std::string error;
    CHECK(rs::writeStageRequest(dir + "/a/b", "ab", error));
    CHECK(error.empty());
    CHECK(rs::hasStageRequest(dir + "/a/b", "ab"));
    std::string content;
    {
        const std::string path = dir + "/a/b/ab.stage";
        const int fd = open(path.c_str(), O_RDONLY);
        CHECK(fd >= 0);
        if (fd >= 0) {
            char buffer[128];
            const ssize_t n = read(fd, buffer, sizeof buffer);
            if (n > 0) {
                content.assign(buffer, static_cast<size_t>(n));
            }
            close(fd);
        }
    }
    CHECK(content == "action=stage\nid=ab\n");
    /* Idempotent on an existing regular marker. */
    CHECK(rs::writeStageRequest(dir + "/a/b", "ab", error));
    CHECK(rs::clearStageRequest(dir + "/a/b", "ab"));
    CHECK(!rs::hasStageRequest(dir + "/a/b", "ab"));
    CHECK(!rs::clearStageRequest(dir + "/a/b", "ab"));

    /* Invalid ids are refused before making files. */
    CHECK(!rs::writeStageRequest(dir + "/a/b", "../x", error));
    CHECK(!error.empty());
    CHECK(!rs::writeStageRequest(dir + "/a/b", "Bad", error));

    /* A symlink at the marker path is neither reported nor overwritten. */
    const std::string target = dir + "/target.txt";
    write_raw(target, "keep");
    const std::string link_path = dir + "/a/b/evil.stage";
    CHECK(symlink(target.c_str(), link_path.c_str()) == 0);
    CHECK(!rs::hasStageRequest(dir + "/a/b", "evil"));
    error.clear();
    CHECK(!rs::writeStageRequest(dir + "/a/b", "evil", error));
    CHECK(!error.empty());
    CHECK(!rs::clearStageRequest(dir + "/a/b", "evil"));
    CHECK(access(link_path.c_str(), F_OK) == 0); /* symlink itself stays */
    std::string kept;
    {
        const int fd = open(target.c_str(), O_RDONLY);
        CHECK(fd >= 0);
        if (fd >= 0) {
            char buffer[16];
            const ssize_t n = read(fd, buffer, sizeof buffer);
            if (n > 0) {
                kept.assign(buffer, static_cast<size_t>(n));
            }
            close(fd);
        }
    }
    CHECK(kept == "keep");
    CHECK(unlink(link_path.c_str()) == 0);

    /* Missing parent directory: write creates it. */
    CHECK(rs::writeStageRequest(dir + "/new/sub", "vimod-mod", error));
    CHECK(rs::hasStageRequest(dir + "/new/sub", "vimod-mod"));
}

static void test_catalog_stamp_and_refresh(void) {
    const std::string root = make_tmp("cat-refresh");
    const std::string catalog = root + "/catalog";
    const std::string staged = root + "/staged";
    const std::string mods = root + "/mods";
    const std::string mailbox = root + "/mailbox";
    make_dirs(catalog);
    make_dirs(staged);
    make_dirs(mods);
    make_dirs(mailbox);

    const std::string body =
        "{\"schema\":\"rs-modbrowser-catalog/2\",\"mods\":["
        "{\"id\":\"declrefresh\",\"name\":\"Decl Refresh\",\"version\":\"0.9.0\","
        "\"author\":\"T\",\"kind\":\"decl\",\"size\":10},"
        "{\"id\":\"pcmrefresh\",\"name\":\"PCM Refresh\",\"version\":\"1.0.0\","
        "\"author\":\"T\",\"kind\":\"pcm\",\"size\":10},"
        "{\"id\":\"vimodrefresh\",\"name\":\"VIMod Refresh\",\"version\":\"2.0.0\","
        "\"author\":\"T\",\"kind\":\"vimod\",\"size\":10},"
        "{\"id\":\"packrefresh\",\"name\":\"Pack Refresh\",\"version\":\"2.0.0\","
        "\"author\":\"T\",\"kind\":\"vehicle_pack\",\"size\":10}"
        "]}";
    write_raw(catalog + "/mods.json", body);
    std::string stage_error;
    for (const char *id : {"declrefresh", "pcmrefresh", "vimodrefresh", "packrefresh"}) {
        CHECK(rs::writeStageRequest(mailbox, id, stage_error));
    }

    rs::CatalogLoad queued = rs::loadCatalog(catalog, staged, mods, mailbox, false);
    validate_block(queued.block);
    for (const char *id : {"declrefresh", "pcmrefresh", "vimodrefresh", "packrefresh"}) {
        const RsCatalogEntryRecord *rec = find_entry(queued.block, id);
        CHECK(rec != nullptr);
        if (rec) {
            CHECK_EQ(rec->state, RS_CATALOG_STATE_QUEUED);
        }
    }

    std::vector<rs::CatalogStateChange> changes;
    CHECK_EQ(rs::checkQueuedCatalogUpdates(queued.block.data(), queued.block.size(), staged, mods, mailbox,
                                           changes),
             0u);

    write_raw(mods + "/declrefresh.json", kDeclJson);
    write_raw(staged + "/vimodrefresh/vimodrefresh.zip", "PK\x05\x06" + std::string(18, '\0'));
    write_raw(staged + "/vimodrefresh.installed", installed_stamp_text("vimodrefresh", "2.0.0", "vimod"));
    write_raw(staged + "/packrefresh.installed", installed_stamp_text("packrefresh", "2.0.0", "vehicle_pack"));
    CHECK(rs::clearStageRequest(mailbox, "pcmrefresh"));

    /* Raw VIModLoader files plus a stamp are not enough for a vimod entry. */
    CHECK_EQ(rs::checkQueuedCatalogUpdates(queued.block.data(), queued.block.size(), staged, mods, mailbox,
                                           changes),
             3u);
    for (const rs::CatalogStateChange &change : changes) {
        CHECK_EQ(change.previous_state, RS_CATALOG_STATE_QUEUED);
        CHECK(rs::setCatalogEntryState(queued.block, change.index, change.state));
    }
    validate_block(queued.block);
    const RsCatalogEntryRecord *decl = find_entry(queued.block, "declrefresh");
    const RsCatalogEntryRecord *pcm = find_entry(queued.block, "pcmrefresh");
    const RsCatalogEntryRecord *vimod = find_entry(queued.block, "vimodrefresh");
    const RsCatalogEntryRecord *pack = find_entry(queued.block, "packrefresh");
    CHECK(decl && decl->state == RS_CATALOG_STATE_INSTALLED);
    CHECK(pcm && pcm->state == RS_CATALOG_STATE_AVAILABLE);
    CHECK(vimod && vimod->state == RS_CATALOG_STATE_QUEUED);
    CHECK(pack && pack->state == RS_CATALOG_STATE_INSTALLED);

    write_raw(staged + "/vimodrefresh.pcm", pcm_bytes("vimodrefresh"));
    CHECK_EQ(rs::checkQueuedCatalogUpdates(queued.block.data(), queued.block.size(), staged, mods, mailbox,
                                           changes),
             1u);
    for (const rs::CatalogStateChange &change : changes) {
        CHECK_EQ(change.previous_state, RS_CATALOG_STATE_QUEUED);
        CHECK(rs::setCatalogEntryState(queued.block, change.index, change.state));
    }
    validate_block(queued.block);
    vimod = find_entry(queued.block, "vimodrefresh");
    CHECK(vimod && vimod->state == RS_CATALOG_STATE_INSTALLED);
    CHECK_EQ(rs::checkQueuedCatalogUpdates(queued.block.data(), queued.block.size(), staged, mods, mailbox,
                                           changes),
             0u);

    uint32_t index = 99;
    CHECK(rs::setCatalogEntryStateById(queued.block, "vimodrefresh", RS_CATALOG_STATE_QUEUED, index));
    CHECK_EQ(index, 2u);
    CHECK_EQ(rs::checkQueuedCatalogUpdates(queued.block.data(), queued.block.size(), staged, mods, mailbox,
                                           changes),
             1u);
    CHECK(!rs::setCatalogEntryStateById(queued.block, "missing", RS_CATALOG_STATE_QUEUED, index));

    /* An installed stamp with an older version is an UPDATE. */
    const std::string update_root = make_tmp("cat-stamp-update");
    write_raw(update_root + "/staged/vimodstamp.pcm", pcm_bytes("vimodstamp"));
    write_raw(update_root + "/staged/vimodstamp.installed",
              installed_stamp_text("vimodstamp", "1.0.0", "vimod"));
    write_raw(update_root + "/staged/wrong.installed",
              installed_stamp_text("wrong-id", "1.0.0", "vimod"));
    write_raw(update_root + "/staged/vimodwrong.pcm", pcm_bytes("vimodwrong", "another-id"));
    write_raw(update_root + "/staged/vimodwrong.installed",
              installed_stamp_text("vimodwrong", "2.0.0", "vimod"));
    std::string crc_bad = pcm_bytes("vimodcrc");
    crc_bad.back() ^= 1;
    write_raw(update_root + "/staged/vimodcrc.pcm", crc_bad);
    write_raw(update_root + "/staged/vimodcrc.installed",
              installed_stamp_text("vimodcrc", "2.0.0", "vimod"));
    write_raw(update_root + "/staged/vimodkind.pcm", pcm_bytes("vimodkind"));
    write_raw(update_root + "/staged/vimodkind.installed",
              installed_stamp_text("vimodkind", "2.0.0", "pcm"));
    write_raw(update_root + "/catalog/mods.json",
              "{\"schema\":\"rs-modbrowser-catalog/2\",\"mods\":["
              "{\"id\":\"vimodstamp\",\"name\":\"VIMod Stamp\",\"version\":\"2.0.0\","
              "\"author\":\"T\",\"kind\":\"vimod\",\"size\":10},"
              "{\"id\":\"vimodwrong\",\"name\":\"VIMod Wrong\",\"version\":\"2.0.0\","
              "\"author\":\"T\",\"kind\":\"vimod\",\"size\":10},"
              "{\"id\":\"vimodcrc\",\"name\":\"VIMod CRC\",\"version\":\"2.0.0\","
              "\"author\":\"T\",\"kind\":\"vimod\",\"size\":10},"
              "{\"id\":\"vimodkind\",\"name\":\"VIMod Kind\",\"version\":\"2.0.0\","
              "\"author\":\"T\",\"kind\":\"vimod\",\"size\":10}]}");
    rs::CatalogLoad update = rs::loadCatalog(update_root + "/catalog", update_root + "/staged",
                                             update_root + "/mods", update_root + "/mailbox", false);
    validate_block(update.block);
    const RsCatalogEntryRecord *stamp = find_entry(update.block, "vimodstamp");
    CHECK(stamp != nullptr);
    if (stamp) {
        CHECK_EQ(stamp->state, RS_CATALOG_STATE_UPDATE);
        CHECK(str_at(update.block, stamp->installed_version_off) == "1.0.0");
    }
    const RsCatalogEntryRecord *wrong_id = find_entry(update.block, "vimodwrong");
    CHECK(wrong_id && wrong_id->state == RS_CATALOG_STATE_AVAILABLE);
    const RsCatalogEntryRecord *bad_crc = find_entry(update.block, "vimodcrc");
    CHECK(bad_crc && bad_crc->state == RS_CATALOG_STATE_AVAILABLE);
    const RsCatalogEntryRecord *bad_kind = find_entry(update.block, "vimodkind");
    CHECK(bad_kind && bad_kind->state == RS_CATALOG_STATE_AVAILABLE);
}

int main() {
    char base[] = "/tmp/rs-catalog-test-XXXXXX";
    char *created = mkdtemp(base);
    if (!created) {
        std::printf("FAIL: mkdtemp\n");
        return 1;
    }
    g_tmp = created;

    test_catalog_states();
    test_catalog_filtering_and_limits();
    test_mailbox();
    test_catalog_stamp_and_refresh();

    const std::string cleanup = "rm -rf '" + g_tmp + "'";
    (void)std::system(cleanup.c_str());
    std::printf("catalog_host: %d checks, %d failed\n", g_checks, g_fails);
    return g_fails == 0 ? 0 : 1;
}
