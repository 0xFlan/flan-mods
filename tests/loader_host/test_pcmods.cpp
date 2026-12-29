/* SPDX-License-Identifier: MIT */
/* Host tests for the PC-mod loader contract helpers:
 * RsPcModsBlock bounds, loadout parsing, bounded .pcm metadata reader,
 * deterministic host load planning, raw folder detection and hook ownership. */
#include "rs/rs_pcmod_plan.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include <unistd.h>

namespace fs = std::filesystem;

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

constexpr uint8_t kMagic[8] = {'R', 'S', 'P', 'C', 'M', 'O', 'D', '1'};

uint32_t crc32_ieee(const uint8_t *data, size_t size) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < size; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
        }
    }
    return ~crc;
}

uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

void sha256(const uint8_t *data, size_t size, uint8_t out[32]) {
    static constexpr uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
        0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
        0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
        0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
        0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
        0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};
    uint32_t h[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                     0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    std::vector<uint8_t> block(data, data + size);
    const uint64_t bits = static_cast<uint64_t>(size) * 8u;
    block.push_back(0x80);
    while (block.size() % 64 != 56) {
        block.push_back(0);
    }
    for (int i = 7; i >= 0; i--) {
        block.push_back(static_cast<uint8_t>((bits >> (8 * i)) & 0xFFu));
    }
    for (size_t at = 0; at < block.size(); at += 64) {
        const uint8_t *p = block.data() + at;
        uint32_t w[64] = {};
        for (int i = 0; i < 16; i++) {
            w[i] = (static_cast<uint32_t>(p[4 * i]) << 24) |
                   (static_cast<uint32_t>(p[4 * i + 1]) << 16) |
                   (static_cast<uint32_t>(p[4 * i + 2]) << 8) |
                   static_cast<uint32_t>(p[4 * i + 3]);
        }
        for (int i = 16; i < 64; i++) {
            const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; i++) {
            const uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const uint32_t ch = (e & f) ^ (~e & g);
            const uint32_t t1 = hh + s1 + ch + k[i] + w[i];
            const uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t t2 = s0 + maj;
            hh = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
        h[5] += f;
        h[6] += g;
        h[7] += hh;
    }
    for (int i = 0; i < 8; i++) {
        out[4 * i + 0] = static_cast<uint8_t>((h[i] >> 24) & 0xFFu);
        out[4 * i + 1] = static_cast<uint8_t>((h[i] >> 16) & 0xFFu);
        out[4 * i + 2] = static_cast<uint8_t>((h[i] >> 8) & 0xFFu);
        out[4 * i + 3] = static_cast<uint8_t>(h[i] & 0xFFu);
    }
}

void put_u32(std::vector<uint8_t> &out, size_t off, uint32_t value) {
    out[off + 0] = static_cast<uint8_t>(value & 0xFFu);
    out[off + 1] = static_cast<uint8_t>((value >> 8) & 0xFFu);
    out[off + 2] = static_cast<uint8_t>((value >> 16) & 0xFFu);
    out[off + 3] = static_cast<uint8_t>((value >> 24) & 0xFFu);
}

void put_u64(std::vector<uint8_t> &out, size_t off, uint64_t value) {
    for (int i = 0; i < 8; i++) {
        out[off + i] = static_cast<uint8_t>((value >> (8 * i)) & 0xFFu);
    }
}

uint32_t get_u32(const std::vector<uint8_t> &in, size_t off) {
    return static_cast<uint32_t>(in[off]) | (static_cast<uint32_t>(in[off + 1]) << 8) |
           (static_cast<uint32_t>(in[off + 2]) << 16) |
           (static_cast<uint32_t>(in[off + 3]) << 24);
}

std::string sha256_hex(const std::vector<uint8_t> &bytes) {
    static const uint8_t empty = 0;
    uint8_t digest[32] = {};
    sha256(bytes.empty() ? &empty : bytes.data(), bytes.size(), digest);
    static const char *const hex = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (int i = 0; i < 32; i++) {
        out.push_back(hex[digest[i] >> 4]);
        out.push_back(hex[digest[i] & 0x0Fu]);
    }
    return out;
}

std::string make_import(const std::string &key, const std::string &group = "", bool covered = true) {
    return "{\"iat_rva\":0,\"key\":\"" + key + "\",\"group\":\"" + group +
           "\",\"covered\":" + (covered ? "true" : "false") + "}";
}

bool json_string_field(const std::string &json, const std::string &key, std::string &out) {
    const std::string prefix = "\"" + key + "\":\"";
    const size_t at = json.find(prefix);
    if (at == std::string::npos) {
        return false;
    }
    const size_t start = at + prefix.size();
    const size_t end = json.find('"', start);
    if (end == std::string::npos) {
        return false;
    }
    out = json.substr(start, end - start);
    return true;
}

bool file_spec_from_json(const std::string &files_json, std::string &path, std::string &role) {
    path.clear();
    role.clear();
    if (files_json.empty()) {
        return false;
    }
    return json_string_field(files_json, "path", path) && json_string_field(files_json, "role", role);
}

std::string build_manifest_text(const std::string &id, const std::string &name,
                                uint32_t image_size, bool loadable,
                                const std::string &imports_json, const std::string &file_path,
                                const std::string &file_role, uint64_t image_offset,
                                uint64_t file_offset, const std::string &image_sha,
                                const std::string &file_sha) {
    std::string images = "[";
    if (image_size != 0) {
        images += "{\"name\":\"mod.asi\",\"image_size\":" + std::to_string(image_size) +
                  ",\"preferred_base\":0,\"entry_rva\":0,\"flags\":{\"has_entry\":false,"
                  "\"has_tls\":false,\"has_exceptions\":false,\"loadable\":" +
                  (loadable ? "true" : "false") + "},\"blob\":{\"offset\":" +
                  std::to_string(image_offset) + ",\"size\":" + std::to_string(image_size) +
                  ",\"sha256\":\"" + image_sha + "\"},\"sections\":[],\"relocs\":[],"
                  "\"tls_callbacks\":[],\"imports\":[" + imports_json + "],\"exports\":[]}";
    }
    images += "]";
    std::string files = "[";
    if (!file_path.empty()) {
        files += "{\"path\":\"" + file_path + "\",\"role\":\"" + file_role +
                 "\",\"offset\":" + std::to_string(file_offset) +
                 ",\"size\":8,\"sha256\":\"" + file_sha + "\"}";
    }
    files += "]";
    return "{\"format\":\"rs-pcmod/1\",\"id\":\"" + id + "\",\"name\":\"" + name +
           "\",\"images\":" + images + ",\"files\":" + files + "}";
}

void layout_for(const std::string &manifest_text, uint32_t image_size, bool has_file,
                uint64_t &image_offset, uint64_t &file_offset, uint64_t &file_size) {
    uint64_t cursor = 80 + manifest_text.size();
    image_offset = 0;
    file_offset = 0;
    if (image_size != 0) {
        image_offset = (cursor + 15u) & ~uint64_t{15u};
        cursor = image_offset + image_size;
    }
    if (has_file) {
        file_offset = (cursor + 15u) & ~uint64_t{15u};
        cursor = file_offset + 8u;
    }
    file_size = cursor;
}

std::string manifest(const std::string &id, const std::string &name, uint32_t image_size,
                     bool loadable, const std::string &imports_json,
                     const std::string &files_json) {
    std::string file_path;
    std::string file_role;
    const bool has_file = file_spec_from_json(files_json, file_path, file_role);
    const std::string image_sha =
        image_size != 0 ? sha256_hex(std::vector<uint8_t>(image_size, 0)) : "";
    const std::string file_sha = has_file ? sha256_hex(std::vector<uint8_t>(8, 0)) : "";
    uint64_t image_offset = 0;
    uint64_t file_offset = 0;
    std::string text;
    for (int i = 0; i < 16; i++) {
        text = build_manifest_text(id, name, image_size, loadable, imports_json, file_path, file_role,
                                   image_offset, file_offset, image_sha, file_sha);
        uint64_t next_image = 0;
        uint64_t next_file = 0;
        uint64_t next_size = 0;
        layout_for(text, image_size, has_file, next_image, next_file, next_size);
        if (next_image == image_offset && next_file == file_offset) {
            break;
        }
        image_offset = next_image;
        file_offset = next_file;
    }
    return text;
}

std::vector<uint8_t> make_package(const std::string &manifest_text) {
    std::vector<uint8_t> out(80 + manifest_text.size(), 0);
    std::memcpy(out.data(), kMagic, 8);
    put_u32(out, 8, 1);
    put_u32(out, 12, 80);
    put_u64(out, 16, out.size());
    put_u64(out, 24, 80);
    put_u64(out, 32, manifest_text.size());
    const auto *bytes = reinterpret_cast<const uint8_t *>(manifest_text.data());
    put_u32(out, 40, crc32_ieee(bytes, manifest_text.size()));
    put_u32(out, 44, 0);
    uint8_t digest[32] = {};
    sha256(bytes, manifest_text.size(), digest);
    std::memcpy(out.data() + 48, digest, 32);
    std::memcpy(out.data() + 80, manifest_text.data(), manifest_text.size());
    return out;
}

std::vector<uint8_t> build_valid_package(const std::string &id, const std::string &name,
                                         uint32_t image_size, bool loadable,
                                         const std::string &imports_json,
                                         const std::string &files_json) {
    const std::string text = manifest(id, name, image_size, loadable, imports_json, files_json);
    std::string file_path;
    std::string file_role;
    const bool has_file = file_spec_from_json(files_json, file_path, file_role);
    uint64_t image_offset = 0;
    uint64_t file_offset = 0;
    uint64_t file_size = 0;
    layout_for(text, image_size, has_file, image_offset, file_offset, file_size);
    std::vector<uint8_t> out(static_cast<size_t>(file_size), 0);
    std::memcpy(out.data(), kMagic, 8);
    put_u32(out, 8, 1);
    put_u32(out, 12, 80);
    put_u64(out, 16, out.size());
    put_u64(out, 24, 80);
    put_u64(out, 32, text.size());
    const auto *bytes = reinterpret_cast<const uint8_t *>(text.data());
    put_u32(out, 40, crc32_ieee(bytes, text.size()));
    put_u32(out, 44, 0);
    uint8_t digest[32] = {};
    sha256(bytes, text.size(), digest);
    std::memcpy(out.data() + 48, digest, 32);
    std::memcpy(out.data() + 80, text.data(), text.size());
    return out;
}

std::vector<uint8_t> make_package_with_blobs(const std::string &manifest_text, uint32_t image_size,
                                           bool has_file) {
    uint64_t image_offset = 0;
    uint64_t file_offset = 0;
    uint64_t file_size = 0;
    layout_for(manifest_text, image_size, has_file, image_offset, file_offset, file_size);
    std::vector<uint8_t> out(static_cast<size_t>(file_size), 0);
    std::memcpy(out.data(), kMagic, 8);
    put_u32(out, 8, 1);
    put_u32(out, 12, 80);
    put_u64(out, 16, out.size());
    put_u64(out, 24, 80);
    put_u64(out, 32, manifest_text.size());
    const auto *bytes = reinterpret_cast<const uint8_t *>(manifest_text.data());
    put_u32(out, 40, crc32_ieee(bytes, manifest_text.size()));
    put_u32(out, 44, 0);
    uint8_t digest[32] = {};
    sha256(bytes, manifest_text.size(), digest);
    std::memcpy(out.data() + 48, digest, 32);
    std::memcpy(out.data() + 80, manifest_text.data(), manifest_text.size());
    return out;
}

void write_bytes(const fs::path &path, const std::vector<uint8_t> &bytes) {
    fs::create_directories(path.parent_path());
    std::ofstream file(path, std::ios::binary);
    file.write(reinterpret_cast<const char *>(bytes.data()),
               static_cast<std::streamsize>(bytes.size()));
}

void write_text(const fs::path &path, const std::string &text) {
    write_bytes(path, std::vector<uint8_t>(text.begin(), text.end()));
}

void write_package(const fs::path &path, const std::string &id, const std::string &name,
                   uint32_t image_size, bool loadable,
                   const std::string &imports_json = "",
                   const std::string &files_json = "") {
    write_bytes(path, build_valid_package(id, name, image_size, loadable, imports_json, files_json));
}

bool replace_once_in(std::string &text, const std::string &from, const std::string &to) {
    const size_t at = text.find(from);
    if (at == std::string::npos) {
        return false;
    }
    text.replace(at, from.size(), to);
    return true;
}

const rs::PcModPlanMod *find_mod(const rs::PcModPlan &plan, const std::string &id) {
    for (const auto &mod : plan.mods) {
        if (mod.id == id) {
            return &mod;
        }
    }
    return nullptr;
}

bool import_supported(void *ctx, const char *key) {
    const char *allow = static_cast<const char *>(ctx);
    return key != nullptr && allow != nullptr && std::strcmp(key, allow) == 0;
}

void test_block_bounds() {
    static_assert(sizeof(RsPcModsBlock) == 24);
    static_assert(sizeof(RsPcModsRecord) == 64);
    CHECK_INT(RS_PCMODS_BLOCK_MIN_BYTES, 1048);

    rs::PcModPlan plan;
    plan.safe_mode = true;
    plan.raw_files_found = true;
    rs::PcModPlanMod mod;
    mod.id = "alpha";
    mod.name = "Alpha Mod";
    mod.version = "1.2.3";
    mod.reason = "ready for test";
    mod.state = RS_PCMODS_STATE_READY;
    mod.memory_bytes = 8192;
    mod.package_bytes = 12345;
    mod.image_count = 2;
    mod.file_count = 7;
    plan.mods.push_back(mod);

    const std::vector<uint8_t> block = rs::buildPcModsBlock(plan);
    CHECK(!block.empty());
    CHECK(block.size() >= RS_PCMODS_BLOCK_MIN_BYTES);
    CHECK(block.size() <= RS_PCMODS_BLOCK_MAX_BYTES);
    const auto *header = reinterpret_cast<const RsPcModsBlock *>(block.data());
    CHECK(header->magic == RS_PCMODS_BLOCK_MAGIC);
    CHECK_INT(header->version, RS_PCMODS_BLOCK_VERSION);
    CHECK_INT(header->total_bytes, block.size());
    CHECK_INT(header->mod_count, 1);
    CHECK((header->flags & RS_PCMODS_FLAG_SAFE_MODE) != 0);
    CHECK((header->flags & RS_PCMODS_FLAG_RAW_FILES) != 0);
    CHECK((header->flags & RS_PCMODS_FLAG_PLAN_COMPLETE) != 0);
    CHECK(rs_pcmods_valid(header, static_cast<uint32_t>(block.size())));
    CHECK(!rs_pcmods_valid(header, static_cast<uint32_t>(block.size() - 1)));
    CHECK(!rs_pcmods_valid(nullptr, static_cast<uint32_t>(block.size())));

    const RsPcModsRecord *rec = rs_pcmods_record(header, 0);
    CHECK(rec != nullptr);
    CHECK(!rs_pcmods_record(header, RS_PCMODS_MAX));
    CHECK_INT(rec->state, RS_PCMODS_STATE_READY);
    CHECK_INT(rec->image_count, 2);
    CHECK_INT(rec->file_count, 7);
    CHECK_INT(rec->image_bytes, 8192);
    CHECK_INT(rec->package_bytes, 12345);
    CHECK(std::string(rs_pcmods_string(header, rec->id_off)) == "alpha");
    CHECK(std::string(rs_pcmods_string(header, rec->name_off)) == "Alpha Mod");
    CHECK(std::string(rs_pcmods_string(header, rec->version_off)) == "1.2.3");
    CHECK(std::string(rs_pcmods_string(header, rec->reason_off)) == "ready for test");

    /* Determinism. */
    CHECK(rs::buildPcModsBlock(plan) == block);

    /* Empty plan block. */
    const std::vector<uint8_t> empty = rs::buildPcModsBlock(rs::PcModPlan{});
    CHECK_INT(empty.size(), RS_PCMODS_BLOCK_MIN_BYTES);
    CHECK(rs_pcmods_valid(reinterpret_cast<const RsPcModsBlock *>(empty.data()),
                          static_cast<uint32_t>(empty.size())));

    /* Maximum record count truncates to 16 and stays valid. */
    rs::PcModPlan many;
    for (int i = 0; i < 20; i++) {
        rs::PcModPlanMod m;
        m.id = "mod" + std::to_string(i);
        m.name = "Mod " + std::to_string(i);
        m.state = RS_PCMODS_STATE_READY;
        many.mods.push_back(m);
    }
    const std::vector<uint8_t> capped = rs::buildPcModsBlock(many);
    CHECK(!capped.empty());
    CHECK(rs_pcmods_valid(reinterpret_cast<const RsPcModsBlock *>(capped.data()),
                          static_cast<uint32_t>(capped.size())));
    CHECK_INT(reinterpret_cast<const RsPcModsBlock *>(capped.data())->mod_count,
              RS_PCMODS_MAX);

    /* Mutations fail closed. */
    std::vector<uint8_t> bad = block;
    bad[0] ^= 0xFFu;
    CHECK(!rs_pcmods_valid(reinterpret_cast<const RsPcModsBlock *>(bad.data()),
                           static_cast<uint32_t>(bad.size())));
    bad = block;
    put_u32(bad, 4, 2); /* version */
    CHECK(!rs_pcmods_valid(reinterpret_cast<const RsPcModsBlock *>(bad.data()),
                           static_cast<uint32_t>(bad.size())));
    bad = block;
    put_u32(bad, 8, RS_PCMODS_BLOCK_MAX_BYTES + 1);
    CHECK(!rs_pcmods_valid(reinterpret_cast<const RsPcModsBlock *>(bad.data()),
                           static_cast<uint32_t>(bad.size())));
    bad = block;
    put_u32(bad, 12, RS_PCMODS_MAX + 1);
    CHECK(!rs_pcmods_valid(reinterpret_cast<const RsPcModsBlock *>(bad.data()),
                           static_cast<uint32_t>(bad.size())));
    bad = block;
    put_u32(bad, RS_PCMODS_RECORDS_OFF + 16, RS_PCMODS_STATE_MAX + 1);
    CHECK(!rs_pcmods_valid(reinterpret_cast<const RsPcModsBlock *>(bad.data()),
                           static_cast<uint32_t>(bad.size())));
    bad = block;
    put_u32(bad, 16, 0x80u); /* unknown flag */
    CHECK(!rs_pcmods_valid(reinterpret_cast<const RsPcModsBlock *>(bad.data()),
                           static_cast<uint32_t>(bad.size())));
    bad = block;
    put_u32(bad, RS_PCMODS_RECORDS_OFF + 20, 1); /* record flags */
    CHECK(!rs_pcmods_valid(reinterpret_cast<const RsPcModsBlock *>(bad.data()),
                           static_cast<uint32_t>(bad.size())));
    bad = block;
    put_u32(bad, RS_PCMODS_RECORDS_OFF + 48, 1); /* reserved0 */
    CHECK(!rs_pcmods_valid(reinterpret_cast<const RsPcModsBlock *>(bad.data()),
                           static_cast<uint32_t>(bad.size())));
    bad = block;
    put_u32(bad, RS_PCMODS_RECORDS_OFF, static_cast<uint32_t>(bad.size() - 1)); /* empty id */
    CHECK(!rs_pcmods_valid(reinterpret_cast<const RsPcModsBlock *>(bad.data()),
                           static_cast<uint32_t>(bad.size())));

    /* String length boundary: max and max+1. */
    std::vector<uint8_t> custom(RS_PCMODS_BLOCK_MIN_BYTES + 200, 0);
    put_u32(custom, 0, RS_PCMODS_BLOCK_MAGIC);
    put_u32(custom, 4, RS_PCMODS_BLOCK_VERSION);
    put_u32(custom, 8, static_cast<uint32_t>(custom.size()));
    auto *custom_block = reinterpret_cast<RsPcModsBlock *>(custom.data());
    const uint32_t at = RS_PCMODS_BLOCK_MIN_BYTES;
    std::memset(custom.data() + at, 'a', 32);
    custom[at + 32] = 0;
    CHECK(rs_pcmods_string_ok(custom_block, at, 32, 1));
    CHECK(!rs_pcmods_string_ok(custom_block, at, 31, 1));
    custom[at + 32] = 'a';
    custom[at + 33] = 0;
    CHECK(!rs_pcmods_string_ok(custom_block, at, 32, 1));
    CHECK(rs_pcmods_string_ok(custom_block, at, 33, 1));
    CHECK(rs_pcmods_string_ok(custom_block, 0, 32, 0));
    CHECK(!rs_pcmods_string_ok(custom_block, 0, 32, 1));
    CHECK(!rs_pcmods_string_ok(custom_block, static_cast<uint32_t>(custom.size()), 32, 0));
    CHECK(!rs_pcmods_string_ok(custom_block, at, 32, 1) ||
          rs_pcmods_string_ok(custom_block, at, 33, 1));
}

void test_loadout_parser() {
    rs::PcModLoadout empty = rs::parsePcModsLoadout("");
    CHECK(empty.present);
    CHECK(empty.entries.empty());
    CHECK(empty.notes.empty());

    const std::string text =
        "# comment\r\n"
        "  alpha on  \r\n"
        "\tbeta\toff\t\n"
        "\n"
        "alpha off\n"
        "bad line here\n"
        "gamma maybe\n"
        "a on\n"
        "id_with_underscore-1.0 on\n"
        "duplicate.on on\n"
        "duplicate.on off\n";
    rs::PcModLoadout parsed = rs::parsePcModsLoadout(text);
    CHECK(parsed.present);
    CHECK_INT(parsed.entries.size(), 4);
    bool on = true;
    CHECK(rs::pcModLoadoutFind(parsed, "alpha", &on));
    CHECK(on);
    on = true;
    CHECK(rs::pcModLoadoutFind(parsed, "beta", &on));
    CHECK(!on);
    CHECK(rs::pcModLoadoutFind(parsed, "id_with_underscore-1.0", nullptr));
    CHECK(rs::pcModLoadoutFind(parsed, "duplicate.on", &on));
    CHECK(on); /* first value wins */
    CHECK(!rs::pcModLoadoutFind(parsed, "missing", &on));
    CHECK(parsed.notes.size() >= 4); /* duplicate + malformed lines */

    const std::string oversized(rs::kPcModsLoadoutMaxBytes + 1, 'x');
    rs::PcModLoadout too_big = rs::parsePcModsLoadout(oversized);
    CHECK(too_big.present);
    CHECK(too_big.entries.empty());
    CHECK(!too_big.notes.empty());

    std::string long_valid = "abcdefghijklmnopqrstuvwxyz012345 on"; /* 32 chars */
    rs::PcModLoadout edge = rs::parsePcModsLoadout(long_valid + "\n" +
                                                   std::string(33, 'a') + " on\n");
    CHECK_INT(edge.entries.size(), 1);
    CHECK(edge.entries[0].id.size() == 32);
    CHECK(edge.entries[0].on);
    CHECK(!edge.notes.empty());
}

void test_package_meta(const fs::path &root) {
    const std::string imports = make_import("kernel32!Sleep", "win32.sync", true);
    const fs::path good = root / "alpha.pcm";
    write_package(good, "alpha", "Alpha Mod", 4096, true, imports,
                  "{\"path\":\"data/a.bin\",\"role\":\"data\"}");

    rs::PcModPackageInfo info;
    std::string error;
    CHECK(rs::readPcModPackageMeta(good.string(), info, error));
    CHECK(error.empty());
    CHECK(info.id == "alpha");
    CHECK(info.name == "Alpha Mod");
    CHECK_INT(info.images.size(), 1);
    CHECK_INT(info.images[0].image_size, 4096);
    CHECK(info.images[0].loadable);
    CHECK_INT(info.images[0].imports.size(), 1);
    CHECK(info.images[0].imports[0].key == "kernel32!Sleep");
    CHECK(info.images[0].imports[0].group == "win32.sync");
    CHECK(info.images[0].imports[0].covered);
    CHECK_INT(info.file_count, 1);
    CHECK(!info.has_vehicle_pack);
    CHECK(!info.has_script_or_plugin);

    /* VISE markers from files and imports. */
    const fs::path vise_file = root / "visefile.pcm";
    write_package(vise_file, "visefile", "Vise File", 4096, true, "",
                  "{\"path\":\"SuperGTA/mods/x.luau\",\"role\":\"script\"}");
    CHECK(rs::readPcModPackageMeta(vise_file.string(), info, error));
    CHECK(info.has_script_or_plugin);
    const fs::path vise_import = root / "viseimp.pcm";
    write_package(vise_import, "viseimp", "Vise Import", 4096, true,
                  make_import("vise!foo", "vise.core", true), "");
    CHECK(rs::readPcModPackageMeta(vise_import.string(), info, error));
    CHECK(!info.has_script_or_plugin); /* import check happens in planner */

    const fs::path vehicle = root / "vehicle.pcm";
    write_package(vehicle, "vehicle", "Vehicle", 0, true, "",
                  "{\"path\":\"Real Vehicles Pack/levels.o6tail.part1\",\"role\":\"vehicle_pack\"}");
    CHECK(rs::readPcModPackageMeta(vehicle.string(), info, error));
    CHECK(info.has_vehicle_pack);
    CHECK_INT(info.images.size(), 0);

    /* Corrupt packages fail closed. */
    const std::string valid_manifest = manifest("alpha", "Alpha Mod", 4096, true, imports, "");
    std::vector<uint8_t> raw = make_package(valid_manifest);
    const fs::path bad = root / "bad.pcm";

    auto reject = [&](const std::vector<uint8_t> &bytes) {
        write_bytes(bad, bytes);
        rs::PcModPackageInfo out;
        std::string err;
        const bool ok = rs::readPcModPackageMeta(bad.string(), out, err);
        return !ok && !err.empty();
    };
    CHECK(reject(std::vector<uint8_t>(raw.begin(), raw.begin() + 40)));
    std::vector<uint8_t> bad_raw = raw;
    bad_raw[0] = 'X';
    CHECK(reject(bad_raw));
    bad_raw = raw;
    put_u32(bad_raw, 8, 2);
    CHECK(reject(bad_raw));
    bad_raw = raw;
    put_u32(bad_raw, 12, 64);
    CHECK(reject(bad_raw));
    bad_raw = raw;
    put_u64(bad_raw, 16, bad_raw.size() + 1);
    CHECK(reject(bad_raw));
    bad_raw = raw;
    put_u64(bad_raw, 32, 1);
    CHECK(reject(bad_raw));
    bad_raw = raw;
    put_u32(bad_raw, 40, get_u32(bad_raw, 40) ^ 1u);
    CHECK(reject(bad_raw));
    bad_raw = raw;
    bad_raw[48] ^= 0x01u;
    CHECK(reject(bad_raw));
    bad_raw = raw;
    bad_raw[80] = 'X'; /* manifest SHA and CRC now wrong */
    CHECK(reject(bad_raw));
    bad_raw = make_package("{\"format\":\"rs-pcmod/1\",\"id\":\"a\"}");
    CHECK(reject(bad_raw));
    bad_raw = make_package(manifest("bad id", "Bad", 4096, true, imports, ""));
    CHECK(reject(bad_raw));
    bad_raw = make_package(valid_manifest + "x");
    CHECK(reject(bad_raw));

    /* Strict manifest rules from the contract and Wave 4 audit. */
    auto reject_manifest = [&](const std::string &text) {
        write_bytes(bad, make_package(text));
        rs::PcModPackageInfo out;
        std::string err;
        return !rs::readPcModPackageMeta(bad.string(), out, err) && !err.empty();
    };
    /* Exact malformed example from the audit. */
    CHECK(reject_manifest(
        "{\"format\":\"rs-pcmod/1\",\"id\":\"alpha\",\"name\":\"Alpha\","
        "\"images\":[{\"name\":\"a.asi\",\"image_size\":1,\"flags\":{\"loadable\":true}}],"
        "\"files\":[],\"bogus\":1}"));
    CHECK(reject_manifest(
        "{\"format\":\"rs-pcmod/1\",\"id\":\"alpha\",\"name\":\"Alpha\",\"images\":[]}"));
    CHECK(reject_manifest(
        "{\"format\":\"rs-pcmod/1\",\"id\":\"alpha\",\"images\":[],\"files\":[]}"));
    CHECK(reject_manifest(
        "{\"id\":\"alpha\",\"name\":\"Alpha\",\"images\":[],\"files\":[]}"));

    const std::string too_long_name = manifest("alpha", std::string(65, 'n'), 0, true, "", "");
    CHECK(reject_manifest(too_long_name));
    const std::string max_name = manifest("alpha", std::string(64, 'n'), 0, true, "", "");
    write_bytes(bad, make_package(max_name));
    {
        rs::PcModPackageInfo out;
        std::string err;
        CHECK(rs::readPcModPackageMeta(bad.string(), out, err));
        CHECK_INT(out.name.size(), 64);
    }

    std::string invalid_utf8 = manifest("alpha", "Alpha", 0, true, "", "");
    CHECK(replace_once_in(invalid_utf8, "Alpha", std::string("Al\xffpha", 6)));
    CHECK(reject_manifest(invalid_utf8));

    std::string unknown_top = valid_manifest;
    CHECK(replace_once_in(unknown_top, "\"files\":[]}", "\"files\":[],\"bogus\":1}"));
    CHECK(reject_manifest(unknown_top));

    std::string duplicate_key = valid_manifest;
    CHECK(replace_once_in(duplicate_key, "\"files\":[]}", "\"files\":[],\"files\":[]}"));
    CHECK(reject_manifest(duplicate_key));

    std::string leading_zero = valid_manifest;
    CHECK(replace_once_in(leading_zero, "\"image_size\":4096", "\"image_size\":04096"));
    CHECK(reject_manifest(leading_zero));

    std::string negative_zero = valid_manifest;
    CHECK(replace_once_in(negative_zero, "\"entry_rva\":0", "\"entry_rva\":-0"));
    CHECK(reject_manifest(negative_zero));

    /* Corrupt image/file blobs and truncated package data fail closed. */
    const std::string blob_files = "{\"path\":\"data/a.bin\",\"role\":\"data\"}";
    const std::vector<uint8_t> valid_blob_pkg =
        build_valid_package("alpha", "Alpha Mod", 4096, true, imports, blob_files);
    {
        const std::string blob_manifest = manifest("alpha", "Alpha Mod", 4096, true, imports, blob_files);
        uint64_t image_offset = 0, file_offset = 0, package_size = 0;
        layout_for(blob_manifest, 4096, true, image_offset, file_offset, package_size);
        CHECK(valid_blob_pkg.size() == package_size);
        std::vector<uint8_t> image_bad = valid_blob_pkg;
        image_bad[static_cast<size_t>(image_offset) + 7] ^= 0x5Au;
        CHECK(reject(image_bad));
        std::vector<uint8_t> file_bad = valid_blob_pkg;
        file_bad[static_cast<size_t>(file_offset) + 3] ^= 0x5Au;
        CHECK(reject(file_bad));
        std::vector<uint8_t> truncated = valid_blob_pkg;
        truncated.resize(truncated.size() - 1);
        CHECK(reject(truncated));

        write_bytes(bad, image_bad);
        rs::PcModPackageInfo wrong_out;
        std::string wrong_error;
        CHECK(!rs::readPcModPackageMeta(bad.string(), wrong_out, wrong_error));
        CHECK(wrong_error.find("SHA-256 mismatch") != std::string::npos);
        write_bytes(bad, file_bad);
        CHECK(!rs::readPcModPackageMeta(bad.string(), wrong_out, wrong_error));
        CHECK(wrong_error.find("SHA-256 mismatch") != std::string::npos);
    }

    std::string extra_image_key = valid_manifest;
    CHECK(replace_once_in(extra_image_key, "\"exports\":[]}", "\"exports\":[],\"bogus\":1}"));
    CHECK(reject_manifest(extra_image_key));

    std::string extra_blob_key = valid_manifest;
    CHECK(replace_once_in(extra_blob_key, "\"sha256\":\"" + sha256_hex(std::vector<uint8_t>(4096, 0)) + "\"}",
                          "\"sha256\":\"" + sha256_hex(std::vector<uint8_t>(4096, 0)) + "\",\"bogus\":1}"));
    CHECK(reject_manifest(extra_blob_key));

    std::string extra_import_key = valid_manifest;
    CHECK(replace_once_in(extra_import_key, "\"covered\":true}", "\"covered\":true,\"bogus\":1}"));
    CHECK(reject_manifest(extra_import_key));

    std::string absent_tls = valid_manifest;
    CHECK(replace_once_in(absent_tls, ",\"tls_callbacks\":[]", ""));
    for (int i = 0; i < 16; i++) {
        uint64_t io = 0, fo = 0, fs = 0;
        layout_for(absent_tls, 4096, false, io, fo, fs);
        const std::string marker = "\"blob\":{\"offset\":";
        const size_t at = absent_tls.find(marker);
        if (at == std::string::npos) {
            break;
        }
        const size_t start = at + marker.size();
        const size_t end = absent_tls.find(',', start);
        if (end == std::string::npos) {
            break;
        }
        const uint64_t current = std::stoull(absent_tls.substr(start, end - start));
        if (current == io) {
            break;
        }
        absent_tls.replace(start, end - start, std::to_string(io));
    }
    write_bytes(bad, make_package_with_blobs(absent_tls, 4096, false));
    {
        rs::PcModPackageInfo out;
        std::string err;
        /* tls_callbacks is optional in the contract. */
        CHECK(rs::readPcModPackageMeta(bad.string(), out, err));
    }

    std::string entry_mismatch = valid_manifest;
    CHECK(replace_once_in(entry_mismatch, "\"entry_rva\":0", "\"entry_rva\":1"));
    CHECK(reject_manifest(entry_mismatch));

    std::string flag_mismatch = valid_manifest;
    CHECK(replace_once_in(flag_mismatch, "\"has_entry\":false", "\"has_entry\":true"));
    CHECK(reject_manifest(flag_mismatch));

    CHECK(reject_manifest(manifest("alpha", "Alpha", 4096, true,
                                   make_import("kernel32!Sleep", "win32.sync", false), "")));

    std::string wx_section = valid_manifest;
    CHECK(replace_once_in(wx_section, "\"sections\":[]",
                          "\"sections\":[{\"rva\":0,\"vsize\":16,\"flags\":6}]"));
    CHECK(reject_manifest(wx_section));

    std::string wx_page = valid_manifest;
    CHECK(replace_once_in(wx_page, "\"sections\":[]",
                          "\"sections\":[{\"rva\":0,\"vsize\":16,\"flags\":2},"
                          "{\"rva\":16,\"vsize\":16,\"flags\":4}]"));
    CHECK(reject_manifest(wx_page));

    std::string bad_image_key = valid_manifest;
    CHECK(replace_once_in(bad_image_key, "\"name\":\"mod.asi\"", "\"name\":\"a/b.asi\""));
    CHECK(reject_manifest(bad_image_key));

    CHECK(reject_manifest(manifest("alpha", "Alpha", 4096, true, make_import("badkey"), "")));
    CHECK(reject_manifest(manifest("alpha", "Alpha", 4096, true,
                                   make_import("kernel32!Sleep", std::string(65, 'g'), true), "")));
    CHECK(reject_manifest(manifest("alpha", "Alpha", 4096, true, imports,
                                   "{\"path\":\"../escape\",\"role\":\"data\"}")));
    CHECK(reject_manifest(manifest("alpha", "Alpha", 4096, true, imports,
                                   "{\"path\":\"data/a.bin\",\"role\":\"bogus\"}")));

    std::string extra_file_key = manifest("alpha", "Alpha", 0, true, "",
                                          "{\"path\":\"data/a.bin\",\"role\":\"data\"}");
    CHECK(replace_once_in(extra_file_key, "\"role\":\"data\",", "\"role\":\"data\",\"bogus\":1,"));
    CHECK(reject_manifest(extra_file_key));

    /* Deeply nested JSON is refused (nesting above the schema is invalid). */
    CHECK(reject_manifest(
        "{\"format\":\"rs-pcmod/1\",\"id\":\"alpha\",\"name\":\"Alpha\","
        "\"images\":[[[[[[[[[]]]]]]]]],\"files\":[]}"));

    error.clear();
    CHECK(!rs::readPcModPackageMeta((root / "missing.pcm").string(), info, error));
    CHECK(!error.empty());
}

void test_planner(const fs::path &root) {
    const fs::path staged = root / "staged";
    const fs::path raw = root / "raw";
    fs::create_directories(staged);
    fs::create_directories(raw);

    const std::string sleep_import = make_import("kernel32!Sleep", "win32.sync", true);
    const std::string bad_import = make_import("kernel32!Unsupported", "win32.test", true);
    write_package(staged / "alpha.pcm", "alpha", "Alpha", 4096, true, sleep_import,
                  "{\"path\":\"data/a.bin\",\"role\":\"data\"}");
    write_package(staged / "beta.pcm", "beta", "Beta", 8192, true, sleep_import, "");
    write_package(staged / "delta.pcm", "delta", "Delta", 4096, true, sleep_import, "");
    write_package(staged / "gamma.pcm", "gamma", "Gamma", 4096, true, sleep_import,
                  "{\"path\":\"VI-Emotes/plugins/x.luau\",\"role\":\"plugin\"}");
    write_package(staged / "vehicle.pcm", "vehicle", "Vehicle", 0, true, "",
                  "{\"path\":\"Real Vehicles Pack/levels.o6tail.part1\",\"role\":\"vehicle_pack\"}");
    write_package(staged / "zeta.pcm", "zeta", "Zeta", 4096, true, bad_import, "");
    write_package(staged / "viseimp.pcm", "viseimp", "Vise Import", 4096, true,
                  make_import("vise!foo", "vise.core", true), "");
    write_text(staged / "broken.pcm", "not a package");
    write_package(staged / "wrong.pcm", "notwrong", "Wrong", 4096, true, sleep_import, "");
    write_text(staged / "alpha.installed",
               "schema=rs-installed/1\nid=alpha\nversion=1.2.3\n");

    write_bytes(raw / "Kerosene.asi", {1, 2, 3});
    write_bytes(raw / "Real Vehicles Pack" / "levels.o6tail.part1", {1});
    write_bytes(raw / "VISE" / "plugins" / "vise-luau.asi", {1});
    write_bytes(raw / "FightClub" / "fight_club.dll", {1});
    write_bytes(raw / "SuperGTA" / "mods" / "x.luau", {1});
    write_bytes(raw / "VI-Emotes" / "plugins" / "x.luau", {1});
    write_bytes(raw / "LooseScripts" / "script.luau", {1});
    write_bytes(raw / "top.luau", {1});
    std::error_code ec;
    fs::create_symlink(raw / "Kerosene.asi", raw / "link.asi", ec);
    CHECK(!ec);

    const fs::path loadout = root / "loadout.txt";
    write_text(loadout,
               "# test loadout\n"
               "alpha on\n"
               "beta off\n"
               "gamma on\n"
               "vehicle on\n"
               "zeta on\n"
               "viseimp on\n"
               "ghost on\n"
               "alpha off\n"
               "bad line\n");

    rs::PcModPlanOptions options;
    options.staged_dir = staged.string();
    options.loadout_path = loadout.string();
    options.raw_dir = raw.string();
    options.imports.ctx = const_cast<char *>("kernel32!Sleep");
    options.imports.is_supported = import_supported;

    const rs::PcModPlan plan = rs::buildPcModPlan(options);
    CHECK(plan.loadout.present);
    CHECK(plan.raw_files_found);
    CHECK(plan.safe_mode == false);
    CHECK_INT(plan.memory_cap_bytes, rs::kPcModsDefaultMemoryCap);
    CHECK_INT(plan.mods.size(), 9); /* all .pcm names, including broken and wrong */

    /* Sorted by id (file stem). */
    std::vector<std::string> ids;
    for (const auto &mod : plan.mods) {
        ids.push_back(mod.id);
    }
    CHECK(std::is_sorted(ids.begin(), ids.end()));

    const auto *alpha = find_mod(plan, "alpha");
    CHECK(alpha != nullptr);
    if (alpha) {
        CHECK_INT(alpha->state, RS_PCMODS_STATE_READY);
        CHECK(alpha->version == "1.2.3");
        CHECK(alpha->name == "Alpha");
        CHECK_INT(alpha->memory_bytes, 16384);
        CHECK_INT(alpha->image_count, 1);
        CHECK_INT(alpha->file_count, 1);
        CHECK(alpha->package_bytes > 80);
    }
    const auto *beta = find_mod(plan, "beta");
    CHECK(beta && beta->state == RS_PCMODS_STATE_OFF);
    const auto *delta = find_mod(plan, "delta");
    CHECK(delta && delta->state == RS_PCMODS_STATE_NOT_IN_LOADOUT);
    const auto *gamma = find_mod(plan, "gamma");
    CHECK(gamma && gamma->state == RS_PCMODS_STATE_NEEDS_VISE);
    const auto *vehicle = find_mod(plan, "vehicle");
    CHECK(vehicle && vehicle->state == RS_PCMODS_STATE_VEHICLE_PACK_UNSUPPORTED);
    const auto *zeta = find_mod(plan, "zeta");
    CHECK(zeta && zeta->state == RS_PCMODS_STATE_IMPORT_UNSUPPORTED);
    CHECK(zeta && zeta->reason.find("kernel32!Unsupported") != std::string::npos);
    const auto *viseimp = find_mod(plan, "viseimp");
    CHECK(viseimp && viseimp->state == RS_PCMODS_STATE_NEEDS_VISE);
    const auto *broken = find_mod(plan, "broken");
    CHECK(broken && broken->state == RS_PCMODS_STATE_MALFORMED);
    const auto *wrong = find_mod(plan, "wrong");
    CHECK(wrong && wrong->state == RS_PCMODS_STATE_MALFORMED);
    CHECK_INT(plan.ready_memory_bytes, 16384);

    CHECK(plan.notes.size() >= 3);
    bool ghost_note = false;
    for (const auto &note : plan.notes) {
        if (note.find("ghost") != std::string::npos) {
            ghost_note = true;
        }
    }
    CHECK(ghost_note);

    /* Raw entries: sorted, symlink skipped, known kinds, script-only folders. */
    CHECK_INT(plan.raw.size(), 8);
    std::vector<std::string> raw_names;
    for (const auto &entry : plan.raw) {
        raw_names.push_back(entry.name);
    }
    CHECK(std::is_sorted(raw_names.begin(), raw_names.end()));
    CHECK(std::find(raw_names.begin(), raw_names.end(), "link.asi") == raw_names.end());
    bool found_module = false, found_vehicle = false, found_vise = false, found_folder_module = false;
    bool found_supergta = false, found_vi_emotes = false, found_loose = false, found_top = false;
    for (const auto &entry : plan.raw) {
        if (entry.name == "Kerosene.asi" && entry.kind == rs::PcModRawKind::Module) {
            found_module = true;
        }
        if (entry.name == "Real Vehicles Pack" && entry.kind == rs::PcModRawKind::VehiclePack) {
            found_vehicle = true;
        }
        if (entry.name == "VISE" && entry.kind == rs::PcModRawKind::Vise) {
            found_vise = true;
        }
        if (entry.name == "FightClub" && entry.kind == rs::PcModRawKind::Module) {
            found_folder_module = true;
        }
        if (entry.name == "SuperGTA" && entry.kind == rs::PcModRawKind::Module) {
            found_supergta = true;
        }
        if (entry.name == "VI-Emotes" && entry.kind == rs::PcModRawKind::Module) {
            found_vi_emotes = true;
        }
        if (entry.name == "LooseScripts" && entry.kind == rs::PcModRawKind::Module) {
            found_loose = true;
        }
        if (entry.name == "top.luau" && entry.kind == rs::PcModRawKind::Module) {
            found_top = true;
        }
    }
    CHECK(found_module && found_vehicle && found_vise && found_folder_module);
    CHECK(found_supergta && found_vi_emotes && found_loose && found_top);
    CHECK(std::string(rs::pcModRawKindName(rs::PcModRawKind::Module)) == "module");
    CHECK(std::string(rs::pcModRawKindName(rs::PcModRawKind::VehiclePack)) == "vehicle_pack");
    CHECK(std::string(rs::pcModRawKindName(rs::PcModRawKind::Vise)) == "vise");

    /* Determinism: same inputs produce the same plan fields and block bytes. */
    const rs::PcModPlan again = rs::buildPcModPlan(options);
    CHECK(rs::buildPcModsBlock(plan) == rs::buildPcModsBlock(again));
    CHECK_INT(again.mods.size(), plan.mods.size());

    /* Missing loadout file means every valid package is on. */
    rs::PcModPlanOptions no_loadout = options;
    no_loadout.loadout_path = (root / "absent.txt").string();
    const rs::PcModPlan all_on = rs::buildPcModPlan(no_loadout);
    const auto *alpha2 = find_mod(all_on, "alpha");
    const auto *beta2 = find_mod(all_on, "beta");
    const auto *delta2 = find_mod(all_on, "delta");
    CHECK(alpha2 && alpha2->state == RS_PCMODS_STATE_READY);
    CHECK(beta2 && beta2->state == RS_PCMODS_STATE_READY);
    CHECK(delta2 && delta2->state == RS_PCMODS_STATE_READY);

    /* Missing import-support callback fails closed. */
    rs::PcModPlanOptions no_callback = no_loadout;
    no_callback.imports.is_supported = nullptr;
    const rs::PcModPlan fail_closed = rs::buildPcModPlan(no_callback);
    CHECK(find_mod(fail_closed, "alpha") &&
          find_mod(fail_closed, "alpha")->state == RS_PCMODS_STATE_IMPORT_UNSUPPORTED);

    /* Covered=false import is unsupported even when a callback says yes. */
    write_package(staged / "uncovered.pcm", "uncovered", "Uncovered", 4096, false,
                  make_import("kernel32!Gap", "", false), "");
    rs::PcModPlanOptions uncovered_opts = no_loadout;
    uncovered_opts.imports.ctx = const_cast<char *>("kernel32!Gap");
    const rs::PcModPlan uncovered_plan = rs::buildPcModPlan(uncovered_opts);
    const auto *uncovered = find_mod(uncovered_plan, "uncovered");
    CHECK(uncovered && uncovered->state == RS_PCMODS_STATE_IMPORT_UNSUPPORTED);

    /* Memory cap: alpha fits, beta does not; later ready mods stay skipped. */
    rs::PcModPlanOptions cap_opts = options;
    cap_opts.memory_cap_bytes = 16384;
    const fs::path cap_loadout = root / "cap-loadout.txt";
    write_text(cap_loadout, "alpha on\nbeta on\ndelta on\ngamma off\nvehicle off\nzeta off\n"
                            "viseimp off\nbroken off\nwrong off\n");
    cap_opts.loadout_path = cap_loadout.string();
    const rs::PcModPlan capped = rs::buildPcModPlan(cap_opts);
    const auto *alpha3 = find_mod(capped, "alpha");
    const auto *beta3 = find_mod(capped, "beta");
    const auto *delta3 = find_mod(capped, "delta");
    CHECK(alpha3 && alpha3->state == RS_PCMODS_STATE_READY);
    CHECK(beta3 && beta3->state == RS_PCMODS_STATE_OVER_MEMORY);
    CHECK(delta3 && delta3->state == RS_PCMODS_STATE_OVER_MEMORY);
    CHECK_INT(capped.ready_memory_bytes, 16384);

    /* Safe mode wins over loadout and readiness. */
    rs::PcModPlanOptions safe_opts = options;
    safe_opts.safe_mode = true;
    const rs::PcModPlan safe = rs::buildPcModPlan(safe_opts);
    CHECK(safe.safe_mode);
    for (const auto &mod : safe.mods) {
        if (mod.id == "alpha") {
            CHECK_INT(mod.state, RS_PCMODS_STATE_SAFE_MODE);
        }
    }
    CHECK_INT(safe.ready_memory_bytes, 0);

    /* Empty options and missing directories do not error. */
    const rs::PcModPlan empty_plan = rs::buildPcModPlan(rs::PcModPlanOptions{});
    CHECK(empty_plan.mods.empty());
    CHECK(empty_plan.raw.empty());
    CHECK(!empty_plan.raw_files_found);
    CHECK(!empty_plan.loadout.present);

    /* Block built from the real plan is valid and carries all records. */
    const std::vector<uint8_t> block = rs::buildPcModsBlock(plan);
    CHECK(!block.empty());
    CHECK(rs_pcmods_valid(reinterpret_cast<const RsPcModsBlock *>(block.data()),
                          static_cast<uint32_t>(block.size())));
    CHECK_INT(reinterpret_cast<const RsPcModsBlock *>(block.data())->mod_count, 9);
}

void test_planner_more_cases(const fs::path &root) {
    const fs::path staged = root / "many-staged";
    fs::create_directories(staged);
    const std::string imports = make_import("kernel32!Sleep", "win32.sync", true);
    for (int i = 0; i < 18; i++) {
        const std::string id = "mod" + std::string(i < 10 ? "0" : "") + std::to_string(i);
        write_package(staged / (id + ".pcm"), id, id, 4096, true, imports, "");
    }
    rs::PcModPlanOptions options;
    options.staged_dir = staged.string();
    options.imports.is_supported = import_supported;
    options.imports.ctx = const_cast<char *>("kernel32!Sleep");
    const rs::PcModPlan plan = rs::buildPcModPlan(options);
    CHECK_INT(plan.mods.size(), RS_PCMODS_MAX);
    CHECK(plan.mods.front().id == "mod00");
    CHECK(plan.mods.back().id == "mod15");
    CHECK(!plan.notes.empty());

    /* Not-loadable image and data-only package. */
    write_package(staged / "zz-notloadable.pcm", "zz-notloadable", "No", 4096, false, imports, "");
    write_package(staged / "zz-noimage.pcm", "zz-noimage", "No Image", 0, true, "", "");
    const rs::PcModPlan extra = rs::buildPcModPlan(options);
    /* Still capped at 16 sorted packages; use a small directory for these states. */
    const fs::path small = root / "small-staged";
    fs::create_directories(small);
    write_package(small / "notloadable.pcm", "notloadable", "No", 4096, false, imports, "");
    write_package(small / "noimage.pcm", "noimage", "No Image", 0, true, "", "");
    write_package(small / "ok.pcm", "ok", "Okay", 4096, true, imports, "");
    rs::PcModPlanOptions small_opts;
    small_opts.staged_dir = small.string();
    small_opts.imports.is_supported = import_supported;
    small_opts.imports.ctx = const_cast<char *>("kernel32!Sleep");
    const rs::PcModPlan small_plan = rs::buildPcModPlan(small_opts);
    CHECK(find_mod(small_plan, "notloadable") &&
          find_mod(small_plan, "notloadable")->state == RS_PCMODS_STATE_NOT_LOADABLE);
    CHECK(find_mod(small_plan, "noimage") &&
          find_mod(small_plan, "noimage")->state == RS_PCMODS_STATE_NO_IMAGE);
    CHECK(find_mod(small_plan, "ok") &&
          find_mod(small_plan, "ok")->state == RS_PCMODS_STATE_READY);
    CHECK_INT(small_plan.ready_memory_bytes, 16384);

    /* 16 KiB game page rounding for a non-multiple image size. */
    const fs::path rounding = root / "rounding-staged";
    fs::create_directories(rounding);
    write_package(rounding / "round.pcm", "round", "Round", 16385, true, imports, "");
    rs::PcModPlanOptions round_opts;
    round_opts.staged_dir = rounding.string();
    round_opts.imports.is_supported = import_supported;
    round_opts.imports.ctx = const_cast<char *>("kernel32!Sleep");
    const rs::PcModPlan round_plan = rs::buildPcModPlan(round_opts);
    const auto *round = find_mod(round_plan, "round");
    CHECK(round && round->state == RS_PCMODS_STATE_READY);
    CHECK(round && round->memory_bytes == 32768);
    CHECK_INT(round_plan.ready_memory_bytes, 32768);
}

void test_hook_ownership() {
    rs::HookSnapshot snap;
    snap.pad_slot = 0x10;
    snap.pad_expected = 0x10;
    snap.render_slot = 0x20;
    snap.render_expected = 0x20;
    snap.image_slot = 0x30;
    snap.image_expected = 0x30;
    CHECK(rs::checkHookOwnership(snap) == rs::HookCheckResult::Ok);
    CHECK(rs::hookCheckOk(rs::checkHookOwnership(snap)));
    CHECK(std::string(rs::hookCheckReason(rs::HookCheckResult::Ok)) == "hook slots match");

    snap.vimodloader_port_busy = true;
    snap.pad_slot = 0;
    CHECK(rs::checkHookOwnership(snap) == rs::HookCheckResult::VimodloaderRunning);
    CHECK(std::string(rs::hookCheckReason(rs::HookCheckResult::VimodloaderRunning)) ==
          "VIModLoader port is busy");

    snap.vimodloader_port_busy = false;
    snap = rs::HookSnapshot{};
    CHECK(rs::checkHookOwnership(snap) == rs::HookCheckResult::InvalidInput);
    CHECK(!rs::hookCheckOk(rs::HookCheckResult::InvalidInput));

    snap.pad_slot = 0x10;
    snap.pad_expected = 0x10;
    snap.render_slot = 0x20;
    snap.render_expected = 0x20;
    snap.image_slot = 0x30;
    snap.image_expected = 0x30;
    snap.pad_slot = 0x11;
    snap.render_slot = 0x21;
    snap.image_slot = 0x31;
    CHECK(rs::checkHookOwnership(snap) == rs::HookCheckResult::PadSlotMismatch);
    snap.pad_slot = snap.pad_expected;
    CHECK(rs::checkHookOwnership(snap) == rs::HookCheckResult::RenderSlotMismatch);
    snap.render_slot = snap.render_expected;
    CHECK(rs::checkHookOwnership(snap) == rs::HookCheckResult::ImageSlotMismatch);
    snap.image_slot = snap.image_expected;
    CHECK(rs::checkHookOwnership(snap) == rs::HookCheckResult::Ok);
    CHECK(std::string(rs::hookCheckReason(rs::HookCheckResult::PadSlotMismatch)) ==
          "controller slot is not the expected routine");
    CHECK(std::string(rs::hookCheckReason(rs::HookCheckResult::RenderSlotMismatch)) ==
          "render slot is not the expected routine");
    CHECK(std::string(rs::hookCheckReason(rs::HookCheckResult::ImageSlotMismatch)) ==
          "image slot is not the expected routine");
    CHECK(std::string(rs::hookCheckReason(rs::HookCheckResult::InvalidInput)) ==
          "hook snapshot has a zero address");
}

} // namespace

int main() {
    char templ[] = "/tmp/rs-pcmods-tests.XXXXXX";
    const char *made = mkdtemp(templ);
    if (made == nullptr) {
        std::printf("FAIL: mkdtemp\n");
        return 1;
    }
    const fs::path root = made;

    test_block_bounds();
    test_loadout_parser();
    test_package_meta(root);
    test_planner(root);
    test_planner_more_cases(root);
    test_hook_ownership();

    std::error_code ec;
    fs::remove_all(root, ec);

    std::printf("pcmods host tests: %d checks, %d failed\n", g_checks, g_fails);
    return g_fails == 0 ? 0 : 1;
}
