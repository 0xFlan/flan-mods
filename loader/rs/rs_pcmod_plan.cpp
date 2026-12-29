/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "rs/rs_pcmod_plan.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <set>
#include <utility>

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace rs {

namespace {

constexpr uint64_t kPcmHeaderSize = 80;
constexpr uint64_t kPcmMaxManifestBytes = 8ull * 1024ull * 1024ull;
constexpr uint64_t kPcmMaxImageSize = 64ull * 1024ull * 1024ull;
constexpr uint32_t kPcmMaxImages = RS_PCMODS_MAX_IMAGES;
constexpr uint32_t kPcmMaxSectionsPerImage = 96;
constexpr uint32_t kPcmMaxImportsPerImage = 16384;
constexpr uint32_t kPcmMaxExportsPerImage = 8192;
constexpr uint32_t kPcmMaxRelocsPerImage = 1000000;
constexpr uint32_t kPcmMaxTlsCallbacks = 256;
constexpr uint32_t kPcmMaxFiles = 32768;
constexpr size_t kPcmMaxJsonValues = 1500000;
constexpr size_t kPcmMaxJsonDepth = 6;
constexpr size_t kPcmMaxPackageNameBytes = 64;
constexpr uint32_t kPcmMaxPathBytes = 240;
constexpr uint32_t kPcmMaxKeyBytes = 255;
constexpr uint32_t kPcmMaxGroupBytes = 64;
constexpr uint32_t kPcmMaxExportNameBytes = 255;
constexpr uint32_t kPcmSectionFlagMask = 31;
constexpr size_t kLoadoutNoteCap = 8;

uint32_t load_u32_le(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t load_u64_le(const uint8_t *p) {
    return static_cast<uint64_t>(load_u32_le(p)) |
           (static_cast<uint64_t>(load_u32_le(p + 4)) << 32);
}

void write_u32(std::vector<uint8_t> &block, size_t off, uint32_t value) {
    block[off + 0] = static_cast<uint8_t>(value & 0xffu);
    block[off + 1] = static_cast<uint8_t>((value >> 8) & 0xffu);
    block[off + 2] = static_cast<uint8_t>((value >> 16) & 0xffu);
    block[off + 3] = static_cast<uint8_t>((value >> 24) & 0xffu);
}

void write_u64(std::vector<uint8_t> &block, size_t off, uint64_t value) {
    for (size_t i = 0; i < 8; i++) {
        block[off + i] = static_cast<uint8_t>((value >> (8u * i)) & 0xffu);
    }
}

std::string lower_ascii(const std::string &text) {
    std::string out = text;
    for (char &c : out) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return out;
}

bool ends_with(const std::string &text, const char *suffix) {
    const size_t n = std::strlen(suffix);
    return text.size() >= n && text.compare(text.size() - n, n, suffix) == 0;
}

bool starts_with(const std::string &text, const char *prefix) {
    const size_t n = std::strlen(prefix);
    return text.size() >= n && text.compare(0, n, prefix) == 0;
}

std::string base_name(const std::string &path) {
    const size_t slash = path.rfind('/');
    return slash == std::string::npos ? path : path.substr(slash + 1);
}

bool valid_id(const std::string &id) {
    if (id.size() < 2 || id.size() > 32) {
        return false;
    }
    const auto alnum = [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); };
    if (!alnum(id[0])) {
        return false;
    }
    for (size_t i = 1; i < id.size(); i++) {
        const char c = id[i];
        if (!alnum(c) && c != '_' && c != '.' && c != '-') {
            return false;
        }
    }
    return true;
}

std::string cap_utf8(const std::string &text, size_t max_bytes) {
    if (text.size() <= max_bytes) {
        return text;
    }
    size_t cut = max_bytes;
    while (cut > 0 && (static_cast<unsigned char>(text[cut]) & 0xC0u) == 0x80u) {
        cut--;
    }
    return text.substr(0, cut);
}

void add_note(std::vector<std::string> &notes, const std::string &text, size_t cap = kPcModsMaxNotes) {
    if (notes.size() < cap) {
        notes.push_back(text);
    }
}

bool regular_file_size(const std::string &path, uint64_t &size, std::string &error) {
    struct stat st = {};
    if (lstat(path.c_str(), &st) != 0) {
        error = "cannot stat file";
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        error = "not a regular file";
        return false;
    }
    if (st.st_size < 0) {
        error = "bad file size";
        return false;
    }
    size = static_cast<uint64_t>(st.st_size);
    return true;
}

bool directory_exists(const std::string &path) {
    struct stat st = {};
    return lstat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

bool read_file_limited(const std::string &path, size_t max_bytes, std::string &out, std::string &error) {
    out.clear();
    uint64_t size = 0;
    if (!regular_file_size(path, size, error)) {
        return false;
    }
    if (size > max_bytes) {
        error = "file too large";
        return false;
    }
#ifdef O_NOFOLLOW
    int fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW);
#else
    int fd = open(path.c_str(), O_RDONLY);
#endif
    if (fd < 0) {
        error = "cannot open file";
        return false;
    }
    out.resize(static_cast<size_t>(size));
    size_t done = 0;
    while (done < out.size()) {
        const ssize_t got = read(fd, out.data() + done, out.size() - done);
        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            out.clear();
            error = "read failed";
            return false;
        }
        if (got == 0) {
            close(fd);
            out.clear();
            error = "short read";
            return false;
        }
        done += static_cast<size_t>(got);
    }
    if (close(fd) != 0) {
        out.clear();
        error = "close failed";
        return false;
    }
    return true;
}

struct FdCloser {
    int fd = -1;
    ~FdCloser() {
        if (fd >= 0) {
            close(fd);
        }
    }
};

bool read_exact_at(int fd, uint64_t offset, void *out, size_t length, std::string &error) {
    auto *bytes = static_cast<uint8_t *>(out);
    size_t done = 0;
    while (done < length) {
        const ssize_t got = pread(fd, bytes + done, length - done,
                                  static_cast<off_t>(offset + done));
        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            error = "read failed";
            return false;
        }
        if (got == 0) {
            error = "short read";
            return false;
        }
        done += static_cast<size_t>(got);
    }
    return true;
}

struct BlobRef {
    uint64_t offset = 0;
    uint64_t size = 0;
    std::string sha256;
};

/* ---- CRC-32/IEEE and SHA-256 for the manifest only ---------------------- */

uint32_t crc32_ieee(const uint8_t *data, size_t length) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < length; i++) {
        crc ^= data[i];
        for (int bit = 0; bit < 8; bit++) {
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
        }
    }
    return ~crc;
}

class Sha256 {
  public:
    void update(const uint8_t *data, size_t length) {
        total_ += length;
        while (length > 0) {
            if (used_ == 0 && length >= 64) {
                transform(data);
                data += 64;
                length -= 64;
                continue;
            }
            const size_t take = std::min(length, static_cast<size_t>(64 - used_));
            std::memcpy(block_ + used_, data, take);
            used_ += take;
            data += take;
            length -= take;
            if (used_ == 64) {
                transform(block_);
                used_ = 0;
            }
        }
    }

    void finish(uint8_t out[32]) {
        const uint64_t bits = total_ * 8u;
        block_[used_++] = 0x80u;
        if (used_ > 56) {
            while (used_ < 64) {
                block_[used_++] = 0;
            }
            transform(block_);
            used_ = 0;
        }
        while (used_ < 56) {
            block_[used_++] = 0;
        }
        for (int i = 0; i < 8; i++) {
            block_[56 + i] = static_cast<uint8_t>((bits >> (56 - 8 * i)) & 0xffu);
        }
        transform(block_);
        for (int i = 0; i < 8; i++) {
            out[4 * i + 0] = static_cast<uint8_t>((h_[i] >> 24) & 0xffu);
            out[4 * i + 1] = static_cast<uint8_t>((h_[i] >> 16) & 0xffu);
            out[4 * i + 2] = static_cast<uint8_t>((h_[i] >> 8) & 0xffu);
            out[4 * i + 3] = static_cast<uint8_t>(h_[i] & 0xffu);
        }
    }

  private:
    static uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }

    void transform(const uint8_t *p) {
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
        uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3];
        uint32_t e = h_[4], f = h_[5], g = h_[6], h = h_[7];
        for (int i = 0; i < 64; i++) {
            const uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const uint32_t ch = (e & f) ^ (~e & g);
            const uint32_t temp1 = h + s1 + ch + k[i] + w[i];
            const uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temp2 = s0 + maj;
            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }
        h_[0] += a;
        h_[1] += b;
        h_[2] += c;
        h_[3] += d;
        h_[4] += e;
        h_[5] += f;
        h_[6] += g;
        h_[7] += h;
    }

    uint32_t h_[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                      0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    uint64_t total_ = 0;
    uint8_t block_[64] = {};
    size_t used_ = 0;
};

void sha256_bytes(const uint8_t *data, size_t length, uint8_t out[32]) {
    Sha256 hash;
    hash.update(data, length);
    hash.finish(out);
}

bool decode_sha256_hex(const std::string &text, uint8_t out[32]) {
    if (text.size() != 64) {
        return false;
    }
    for (const char c : text) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    for (int i = 0; i < 32; i++) {
        const auto hex_value = [](char c) -> uint8_t {
            return c <= '9' ? static_cast<uint8_t>(c - '0')
                            : static_cast<uint8_t>(c - 'a' + 10);
        };
        out[i] = static_cast<uint8_t>((hex_value(text[2 * i]) << 4) |
                                      hex_value(text[2 * i + 1]));
    }
    return true;
}

bool verify_blob_hashes(int fd, uint64_t file_size, const std::vector<BlobRef> &images,
                        const std::vector<BlobRef> &files, std::string &error) {
    constexpr size_t kChunkSize = 64u * 1024u;
    std::vector<uint8_t> buffer(kChunkSize);
    const auto check_one = [&](const BlobRef &blob, const char *what) -> bool {
        if (blob.offset > file_size || blob.size > file_size - blob.offset) {
            error = std::string("blob is outside package: ") + what;
            return false;
        }
        uint8_t want[32] = {};
        if (!decode_sha256_hex(blob.sha256, want)) {
            error = std::string("bad blob sha256: ") + what;
            return false;
        }
        Sha256 hash;
        uint64_t left = blob.size;
        uint64_t at = blob.offset;
        while (left > 0) {
            const size_t take = static_cast<size_t>(std::min<uint64_t>(left, buffer.size()));
            if (!read_exact_at(fd, at, buffer.data(), take, error)) {
                error = std::string(what) + " blob: " + error;
                return false;
            }
            hash.update(buffer.data(), take);
            at += take;
            left -= take;
        }
        uint8_t got[32] = {};
        hash.finish(got);
        if (std::memcmp(got, want, sizeof(got)) != 0) {
            error = std::string(what) + " blob SHA-256 mismatch";
            return false;
        }
        return true;
    };
    for (const BlobRef &blob : images) {
        if (!check_one(blob, "image")) {
            return false;
        }
    }
    for (const BlobRef &blob : files) {
        if (!check_one(blob, "file")) {
            return false;
        }
    }
    return true;
}

/* ---- Bounded manifest subset parser ------------------------------------- */

void append_utf8(std::string &out, uint32_t cp) {
    if (cp < 0x80u) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800u) {
        out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp < 0x10000u) {
        out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
        out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

bool is_vehicle_pack_path(const std::string &lower_path) {
    if (starts_with(lower_path, "real vehicles pack/")) {
        return true;
    }
    const std::string base = base_name(lower_path);
    if (base == "pack-extras.zip") {
        return true;
    }
    const std::string prefix = "levels.o6tail.part";
    if (starts_with(base, prefix.c_str()) && base.size() > prefix.size()) {
        bool digits = true;
        for (size_t i = prefix.size(); i < base.size(); i++) {
            if (base[i] < '0' || base[i] > '9') {
                digits = false;
                break;
            }
        }
        if (digits) {
            return true;
        }
    }
    return false;
}

bool is_vise_path(const std::string &lower_path) {
    if (lower_path == "vise" || starts_with(lower_path, "vise/")) {
        return true;
    }
    if (starts_with(lower_path, "plugins/") || starts_with(lower_path, "scripts/") ||
        lower_path.find("/plugins/") != std::string::npos ||
        lower_path.find("/scripts/") != std::string::npos) {
        return true;
    }
    return base_name(lower_path) == "vise.mod.json";
}

bool valid_utf8_no_nul(const std::string &text) {
    const auto *data = reinterpret_cast<const uint8_t *>(text.data());
    const size_t size = text.size();
    size_t i = 0;
    while (i < size) {
        const uint8_t lead = data[i];
        if (lead == 0) {
            return false;
        }
        if (lead < 0x80) {
            ++i;
            continue;
        }
        size_t length = 0;
        uint32_t code = 0;
        if ((lead & 0xE0u) == 0xC0u) {
            length = 2;
            code = lead & 0x1Fu;
            if (code < 2) {
                return false;
            }
        } else if ((lead & 0xF0u) == 0xE0u) {
            length = 3;
            code = lead & 0x0Fu;
        } else if ((lead & 0xF8u) == 0xF0u) {
            length = 4;
            code = lead & 0x07u;
        } else {
            return false;
        }
        if (size - i < length) {
            return false;
        }
        for (size_t k = 1; k < length; k++) {
            const uint8_t next = data[i + k];
            if ((next & 0xC0u) != 0x80u) {
                return false;
            }
            code = (code << 6) | (next & 0x3Fu);
        }
        if (length == 3 && code < 0x800u) {
            return false;
        }
        if (length == 4 && (code < 0x10000u || code > 0x10FFFFu)) {
            return false;
        }
        if (code >= 0xD800u && code <= 0xDFFFu) {
            return false;
        }
        i += length;
    }
    return true;
}

bool ascii_hex64(const std::string &text) {
    if (text.size() != 64) {
        return false;
    }
    for (const char c : text) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return true;
}

std::string ascii_fold(const std::string &text) {
    std::string out = text;
    for (char &c : out) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return out;
}

bool valid_dll_part(const std::string &dll) {
    if (dll.empty()) {
        return false;
    }
    const auto first_ok = [](unsigned char c) {
        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
    };
    if (!first_ok(static_cast<unsigned char>(dll[0]))) {
        return false;
    }
    for (size_t i = 1; i < dll.size(); i++) {
        const unsigned char c = static_cast<unsigned char>(dll[i]);
        if (!first_ok(c) && c != '.' && c != '+' && c != '-') {
            return false;
        }
    }
    if (dll.size() >= 4 && dll.compare(dll.size() - 4, 4, ".dll") == 0) {
        return false;
    }
    return true;
}

bool valid_ordinal_part(const std::string &func) {
    const std::string digits = func.substr(1);
    if (digits.empty()) {
        return false;
    }
    if (digits == "0") {
        return true;
    }
    if (digits[0] < '1' || digits[0] > '9' || digits.size() > 5) {
        return false;
    }
    uint32_t value = 0;
    for (const char raw : digits) {
        const unsigned char c = static_cast<unsigned char>(raw);
        if (c < '0' || c > '9') {
            return false;
        }
        value = value * 10u + static_cast<uint32_t>(c - '0');
    }
    return value <= 65535u;
}

bool valid_import_key(const std::string &key) {
    if (key.size() < 3 || key.size() > kPcmMaxKeyBytes) {
        return false;
    }
    for (const char raw : key) {
        const unsigned char c = static_cast<unsigned char>(raw);
        if (c == 0 || c > 0x7Fu) {
            return false;
        }
    }
    const size_t bang = key.find('!');
    if (bang == std::string::npos) {
        return false;
    }
    const std::string dll = key.substr(0, bang);
    const std::string func = key.substr(bang + 1);
    if (!valid_dll_part(dll) || func.empty()) {
        return false;
    }
    if (func[0] == '#') {
        return valid_ordinal_part(func);
    }
    for (const char raw : func) {
        const unsigned char c = static_cast<unsigned char>(raw);
        if (c < 0x21u || c > 0x7Eu || c == '!') {
            return false;
        }
    }
    return true;
}

bool valid_rel_path(const std::string &path) {
    if (path.empty() || path.size() > kPcmMaxPathBytes || path[0] == '/') {
        return false;
    }
    for (const char raw : path) {
        const unsigned char c = static_cast<unsigned char>(raw);
        if (c == 0 || c == '\\' || c == ':') {
            return false;
        }
    }
    size_t start = 0;
    while (true) {
        const size_t slash = path.find('/', start);
        const size_t end = slash == std::string::npos ? path.size() : slash;
        const size_t len = end - start;
        if (len == 0 || (len == 1 && path[start] == '.') ||
            (len == 2 && path[start] == '.' && path[start + 1] == '.')) {
            return false;
        }
        if (slash == std::string::npos) {
            break;
        }
        start = slash + 1;
    }
    return true;
}

bool valid_file_role(const std::string &role) {
    return role == "data" || role == "script" || role == "plugin" || role == "vehicle_pack";
}

class ManifestParser {
  public:
    ManifestParser(const std::string &text, uint64_t file_size, uint64_t manifest_size)
        : text_(text), file_size_(file_size), manifest_end_(kPcmHeaderSize + manifest_size) {}

    bool parse(PcModPackageInfo &out, std::string &error) {
        out = PcModPackageInfo{};
        image_blobs_.clear();
        file_blobs_.clear();
        if (text_.empty() || text_.size() > kPcmMaxManifestBytes) {
            return fail(error, "manifest size is out of range");
        }
        if (text_.size() >= 3 && static_cast<uint8_t>(text_[0]) == 0xEFu &&
            static_cast<uint8_t>(text_[1]) == 0xBBu && static_cast<uint8_t>(text_[2]) == 0xBFu) {
            return fail(error, "manifest BOM is not allowed");
        }
        if (!valid_utf8_no_nul(text_)) {
            return fail(error, "manifest is not valid UTF-8");
        }
        skip_ws();
        if (!parse_root(out, error)) {
            return false;
        }
        skip_ws();
        if (pos_ != text_.size()) {
            return fail(error, "trailing characters after JSON");
        }
        if (!have_format_ || format_ != "rs-pcmod/1") {
            return fail(error, "manifest format must be rs-pcmod/1");
        }
        if (!have_id_ || !valid_id(out.id)) {
            return fail(error, "manifest id is missing or invalid");
        }
        if (!have_name_ || out.name.empty() || out.name.size() > kPcmMaxPackageNameBytes) {
            return fail(error, "manifest name is missing or too long");
        }
        if (!have_images_ || !have_files_) {
            return fail(error, "manifest needs images and files");
        }
        if (!validate_blob_layout(error)) {
            return false;
        }
        return true;
    }

    const std::vector<BlobRef> &imageBlobs() const { return image_blobs_; }
    const std::vector<BlobRef> &fileBlobs() const { return file_blobs_; }

  private:
    static constexpr size_t kMaxDepth = kPcmMaxJsonDepth;

    bool fail(std::string &error, const char *message) {
        error = message;
        return false;
    }

    bool touch(std::string &error) {
        if (values_ >= kPcmMaxJsonValues) {
            return fail(error, "manifest has too many JSON values");
        }
        values_++;
        return true;
    }

    bool validate_blob_layout(std::string &error) {
        uint64_t cursor = manifest_end_;
        const auto check = [&](const BlobRef &blob) -> bool {
            if ((blob.offset & 15u) != 0u) {
                return fail(error, "blob offset is not 16-byte aligned");
            }
            const uint64_t expected = (cursor + 15u) & ~uint64_t{15u};
            if (blob.offset < manifest_end_ || blob.offset != expected ||
                blob.offset > file_size_ || blob.size > file_size_ - blob.offset) {
                return fail(error, "blob is outside the canonical package layout");
            }
            cursor = blob.offset + blob.size;
            return true;
        };
        for (const BlobRef &blob : image_blobs_) {
            if (!check(blob)) {
                return false;
            }
        }
        for (const BlobRef &blob : file_blobs_) {
            if (!check(blob)) {
                return false;
            }
        }
        if (cursor != file_size_) {
            return fail(error, "package has trailing or missing bytes after the last blob");
        }
        return true;
    }

    void skip_ws() {
        while (pos_ < text_.size()) {
            const char c = text_[pos_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                pos_++;
            } else {
                break;
            }
        }
    }

    bool take(char want, std::string &error) {
        skip_ws();
        if (pos_ >= text_.size() || text_[pos_] != want) {
            return fail(error, "unexpected JSON token");
        }
        pos_++;
        return true;
    }

    bool parse_key(std::string &out, std::string &error) { return parse_string_impl(out, error); }

    bool parse_string(std::string &out, std::string &error) {
        if (!touch(error)) {
            return false;
        }
        return parse_string_impl(out, error);
    }

    bool parse_string_impl(std::string &out, std::string &error) {
        skip_ws();
        if (pos_ >= text_.size() || text_[pos_] != '"') {
            return fail(error, "string expected");
        }
        pos_++;
        out.clear();
        while (pos_ < text_.size()) {
            const unsigned char c = static_cast<unsigned char>(text_[pos_++]);
            if (c == '"') {
                return true;
            }
            if (c < 0x20u) {
                return fail(error, "control character in string");
            }
            if (c != '\\') {
                out.push_back(static_cast<char>(c));
                continue;
            }
            if (pos_ >= text_.size()) {
                return fail(error, "unterminated escape");
            }
            const char esc = text_[pos_++];
            switch (esc) {
            case '"':
                out.push_back('"');
                break;
            case '\\':
                out.push_back('\\');
                break;
            case '/':
                out.push_back('/');
                break;
            case 'b':
                out.push_back('\b');
                break;
            case 'f':
                out.push_back('\f');
                break;
            case 'n':
                out.push_back('\n');
                break;
            case 'r':
                out.push_back('\r');
                break;
            case 't':
                out.push_back('\t');
                break;
            case 'u': {
                uint32_t cp = 0;
                if (!parse_hex4(cp, error)) {
                    return false;
                }
                if (cp >= 0xD800u && cp <= 0xDBFFu) {
                    if (pos_ + 2 > text_.size() || text_[pos_] != '\\' || text_[pos_ + 1] != 'u') {
                        return fail(error, "lone high surrogate");
                    }
                    pos_ += 2;
                    uint32_t low = 0;
                    if (!parse_hex4(low, error) || low < 0xDC00u || low > 0xDFFFu) {
                        return fail(error, "bad surrogate pair");
                    }
                    cp = 0x10000u + ((cp - 0xD800u) << 10) + (low - 0xDC00u);
                } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                    return fail(error, "lone low surrogate");
                }
                if (cp == 0u) {
                    return fail(error, "NUL in string");
                }
                append_utf8(out, cp);
                break;
            }
            default:
                return fail(error, "bad string escape");
            }
        }
        return fail(error, "unterminated string");
    }

    bool parse_hex4(uint32_t &value, std::string &error) {
        if (pos_ + 4 > text_.size()) {
            return fail(error, "short unicode escape");
        }
        value = 0;
        for (int i = 0; i < 4; i++) {
            const char c = text_[pos_++];
            value <<= 4;
            if (c >= '0' && c <= '9') {
                value |= static_cast<uint32_t>(c - '0');
            } else if (c >= 'a' && c <= 'f') {
                value |= static_cast<uint32_t>(c - 'a' + 10);
            } else if (c >= 'A' && c <= 'F') {
                value |= static_cast<uint32_t>(c - 'A' + 10);
            } else {
                return fail(error, "bad unicode escape");
            }
        }
        return true;
    }

    bool parse_u64(uint64_t &out, std::string &error) {
        if (!touch(error)) {
            return false;
        }
        skip_ws();
        if (pos_ >= text_.size() || text_[pos_] < '0' || text_[pos_] > '9') {
            return fail(error, "unsigned integer expected");
        }
        uint64_t value = 0;
        if (text_[pos_] == '0') {
            pos_++;
            if (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
                return fail(error, "leading zero in number");
            }
        } else {
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
                const uint64_t digit = static_cast<uint64_t>(text_[pos_] - '0');
                if (value > (UINT64_MAX - digit) / 10u) {
                    return fail(error, "integer overflow");
                }
                value = value * 10u + digit;
                pos_++;
            }
        }
        if (pos_ < text_.size()) {
            const char next = text_[pos_];
            if (next == '.' || next == 'e' || next == 'E' || next == '+' || next == '-') {
                return fail(error, "integer expected");
            }
        }
        out = value;
        return true;
    }

    bool parse_bool(bool &out, std::string &error) {
        if (!touch(error)) {
            return false;
        }
        skip_ws();
        if (pos_ + 4 <= text_.size() && text_.compare(pos_, 4, "true") == 0) {
            pos_ += 4;
            out = true;
            return true;
        }
        if (pos_ + 5 <= text_.size() && text_.compare(pos_, 5, "false") == 0) {
            pos_ += 5;
            out = false;
            return true;
        }
        return fail(error, "boolean expected");
    }

    bool skip_number(std::string &error) {
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == '-') {
            pos_++;
        }
        if (pos_ >= text_.size()) {
            return fail(error, "bad number");
        }
        if (text_[pos_] == '0') {
            pos_++;
            if (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
                return fail(error, "leading zero in number");
            }
        } else if (text_[pos_] >= '1' && text_[pos_] <= '9') {
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
                pos_++;
            }
        } else {
            return fail(error, "bad number");
        }
        if (pos_ < text_.size() && text_[pos_] == '.') {
            pos_++;
            if (pos_ >= text_.size() || text_[pos_] < '0' || text_[pos_] > '9') {
                return fail(error, "bad fraction");
            }
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
                pos_++;
            }
        }
        if (pos_ < text_.size() && (text_[pos_] == 'e' || text_[pos_] == 'E')) {
            pos_++;
            if (pos_ < text_.size() && (text_[pos_] == '+' || text_[pos_] == '-')) {
                pos_++;
            }
            if (pos_ >= text_.size() || text_[pos_] < '0' || text_[pos_] > '9') {
                return fail(error, "bad exponent");
            }
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
                pos_++;
            }
        }
        return true;
    }

    bool skip_value(size_t depth, std::string &error) {
        if (depth > kMaxDepth) {
            return fail(error, "JSON nesting too deep");
        }
        if (!touch(error)) {
            return false;
        }
        skip_ws();
        if (pos_ >= text_.size()) {
            return fail(error, "unexpected end of JSON");
        }
        const char c = text_[pos_];
        if (c == '"') {
            std::string ignored;
            return parse_string(ignored, error);
        }
        if (c == '{') {
            pos_++;
            skip_ws();
            if (pos_ < text_.size() && text_[pos_] == '}') {
                pos_++;
                return true;
            }
            for (;;) {
                std::string key;
                if (!parse_string(key, error) || !take(':', error) || !skip_value(depth + 1, error)) {
                    return false;
                }
                skip_ws();
                if (pos_ < text_.size() && text_[pos_] == ',') {
                    pos_++;
                    continue;
                }
                if (pos_ < text_.size() && text_[pos_] == '}') {
                    pos_++;
                    return true;
                }
                return fail(error, "expected ',' or '}'");
            }
        }
        if (c == '[') {
            pos_++;
            skip_ws();
            if (pos_ < text_.size() && text_[pos_] == ']') {
                pos_++;
                return true;
            }
            for (;;) {
                if (!skip_value(depth + 1, error)) {
                    return false;
                }
                skip_ws();
                if (pos_ < text_.size() && text_[pos_] == ',') {
                    pos_++;
                    continue;
                }
                if (pos_ < text_.size() && text_[pos_] == ']') {
                    pos_++;
                    return true;
                }
                return fail(error, "expected ',' or ']'");
            }
        }
        if (c == 't') {
            if (pos_ + 4 <= text_.size() && text_.compare(pos_, 4, "true") == 0) {
                pos_ += 4;
                return true;
            }
            return fail(error, "bad literal");
        }
        if (c == 'f') {
            if (pos_ + 5 <= text_.size() && text_.compare(pos_, 5, "false") == 0) {
                pos_ += 5;
                return true;
            }
            return fail(error, "bad literal");
        }
        if (c == 'n') {
            if (pos_ + 4 <= text_.size() && text_.compare(pos_, 4, "null") == 0) {
                pos_ += 4;
                return true;
            }
            return fail(error, "bad literal");
        }
        if (c == '-' || (c >= '0' && c <= '9')) {
            return skip_number(error);
        }
        return fail(error, "invalid JSON value");
    }

    static bool mark_key(std::vector<std::string> &seen, const std::string &key, std::string &error) {
        for (const std::string &old : seen) {
            if (old == key) {
                error = "duplicate key: " + key;
                return false;
            }
        }
        seen.push_back(key);
        return true;
    }

    struct SectionInfo {
        uint64_t rva = 0;
        uint64_t vsize = 0;
        uint32_t flags = 0;
    };

    struct ImportInfo {
        uint64_t iat_rva = 0;
        std::string key;
        std::string group;
        bool covered = false;
    };

    struct ExportInfo {
        uint64_t rva = 0;
        std::string name;
        uint64_t ordinal = 0;
    };

    bool parse_flags(bool &has_entry, bool &has_tls, bool &has_exceptions, bool &loadable,
                     size_t depth, std::string &error) {
        if (depth > kMaxDepth) {
            return fail(error, "JSON nesting too deep");
        }
        if (!touch(error) || !take('{', error)) {
            return false;
        }
        std::vector<std::string> seen;
        bool seen_entry = false;
        bool seen_tls = false;
        bool seen_exceptions = false;
        bool seen_loadable = false;
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == '}') {
            return fail(error, "image flags are incomplete");
        }
        for (;;) {
            std::string key;
            if (!parse_key(key, error) || !mark_key(seen, key, error) || !take(':', error)) {
                return false;
            }
            if (key == "has_entry") {
                if (!parse_bool(has_entry, error)) {
                    return false;
                }
                seen_entry = true;
            } else if (key == "has_tls") {
                if (!parse_bool(has_tls, error)) {
                    return false;
                }
                seen_tls = true;
            } else if (key == "has_exceptions") {
                if (!parse_bool(has_exceptions, error)) {
                    return false;
                }
                seen_exceptions = true;
            } else if (key == "loadable") {
                if (!parse_bool(loadable, error)) {
                    return false;
                }
                seen_loadable = true;
            } else {
                return fail(error, "unknown image flag");
            }
            skip_ws();
            if (pos_ < text_.size() && text_[pos_] == ',') {
                pos_++;
                continue;
            }
            if (pos_ < text_.size() && text_[pos_] == '}') {
                pos_++;
                break;
            }
            return fail(error, "expected ',' or '}'");
        }
        if (!seen_entry || !seen_tls || !seen_exceptions || !seen_loadable) {
            return fail(error, "image flags are incomplete");
        }
        return true;
    }

    bool parse_imports(std::vector<ImportInfo> &imports, size_t depth, std::string &error) {
        if (depth > kMaxDepth) {
            return fail(error, "JSON nesting too deep");
        }
        if (!touch(error) || !take('[', error)) {
            return false;
        }
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == ']') {
            pos_++;
            return true;
        }
        for (;;) {
            if (imports.size() >= kPcmMaxImportsPerImage) {
                return fail(error, "too many imports");
            }
            if (depth + 1 > kMaxDepth) {
                return fail(error, "JSON nesting too deep");
            }
            if (!touch(error) || !take('{', error)) {
                return false;
            }
            ImportInfo info;
            bool have_iat = false;
            bool have_key = false;
            bool have_group = false;
            bool have_covered = false;
            std::vector<std::string> seen;
            skip_ws();
            if (pos_ < text_.size() && text_[pos_] == '}') {
                return fail(error, "import object is incomplete");
            }
            for (;;) {
                std::string key;
                if (!parse_key(key, error) || !mark_key(seen, key, error) || !take(':', error)) {
                    return false;
                }
                if (key == "iat_rva") {
                    if (!parse_u64(info.iat_rva, error)) {
                        return false;
                    }
                    have_iat = true;
                } else if (key == "key") {
                    if (!parse_string(info.key, error)) {
                        return false;
                    }
                    have_key = true;
                } else if (key == "group") {
                    if (!parse_string(info.group, error)) {
                        return false;
                    }
                    have_group = true;
                } else if (key == "covered") {
                    if (!parse_bool(info.covered, error)) {
                        return false;
                    }
                    have_covered = true;
                } else {
                    return fail(error, "unknown import key");
                }
                skip_ws();
                if (pos_ < text_.size() && text_[pos_] == ',') {
                    pos_++;
                    continue;
                }
                if (pos_ < text_.size() && text_[pos_] == '}') {
                    pos_++;
                    break;
                }
                return fail(error, "expected ',' or '}'");
            }
            if (!have_iat || !have_key || !have_group || !have_covered) {
                return fail(error, "import object is incomplete");
            }
            if (!valid_import_key(info.key)) {
                return fail(error, "invalid import key");
            }
            if (info.group.size() > kPcmMaxGroupBytes) {
                return fail(error, "import group is too long");
            }
            imports.push_back(std::move(info));
            skip_ws();
            if (pos_ < text_.size() && text_[pos_] == ',') {
                pos_++;
                continue;
            }
            if (pos_ < text_.size() && text_[pos_] == ']') {
                pos_++;
                return true;
            }
            return fail(error, "expected ',' or ']'");
        }
    }

    bool parse_blob(uint64_t &offset, uint64_t &size, std::string &out_sha, size_t depth,
                    std::string &error) {
        if (depth > kMaxDepth) {
            return fail(error, "JSON nesting too deep");
        }
        if (!touch(error) || !take('{', error)) {
            return false;
        }
        bool have_offset = false;
        bool have_size = false;
        bool have_sha = false;
        out_sha.clear();
        std::vector<std::string> seen;
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == '}') {
            return fail(error, "blob object is incomplete");
        }
        for (;;) {
            std::string key;
            if (!parse_key(key, error) || !mark_key(seen, key, error) || !take(':', error)) {
                return false;
            }
            if (key == "offset") {
                if (!parse_u64(offset, error)) {
                    return false;
                }
                have_offset = true;
            } else if (key == "size") {
                if (!parse_u64(size, error)) {
                    return false;
                }
                have_size = true;
            } else if (key == "sha256") {
                if (!parse_string(out_sha, error)) {
                    return false;
                }
                if (!ascii_hex64(out_sha)) {
                    return fail(error, "blob sha256 must be 64 lowercase hex digits");
                }
                have_sha = true;
            } else {
                return fail(error, "unknown blob key");
            }
            skip_ws();
            if (pos_ < text_.size() && text_[pos_] == ',') {
                pos_++;
                continue;
            }
            if (pos_ < text_.size() && text_[pos_] == '}') {
                pos_++;
                break;
            }
            return fail(error, "expected ',' or '}'");
        }
        if (!have_offset || !have_size || !have_sha) {
            return fail(error, "blob object is incomplete");
        }
        return true;
    }

    bool parse_sections(std::vector<SectionInfo> &sections, size_t depth, std::string &error) {
        if (depth > kMaxDepth) {
            return fail(error, "JSON nesting too deep");
        }
        if (!touch(error) || !take('[', error)) {
            return false;
        }
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == ']') {
            pos_++;
            return true;
        }
        for (;;) {
            if (sections.size() >= kPcmMaxSectionsPerImage) {
                return fail(error, "too many sections");
            }
            if (depth + 1 > kMaxDepth) {
                return fail(error, "JSON nesting too deep");
            }
            if (!touch(error) || !take('{', error)) {
                return false;
            }
            SectionInfo section;
            bool have_rva = false;
            bool have_vsize = false;
            bool have_flags = false;
            std::vector<std::string> seen;
            skip_ws();
            if (pos_ < text_.size() && text_[pos_] == '}') {
                return fail(error, "section object is incomplete");
            }
            for (;;) {
                std::string key;
                if (!parse_key(key, error) || !mark_key(seen, key, error) || !take(':', error)) {
                    return false;
                }
                if (key == "rva") {
                    if (!parse_u64(section.rva, error)) {
                        return false;
                    }
                    have_rva = true;
                } else if (key == "vsize") {
                    if (!parse_u64(section.vsize, error)) {
                        return false;
                    }
                    have_vsize = true;
                } else if (key == "flags") {
                    uint64_t flags = 0;
                    if (!parse_u64(flags, error)) {
                        return false;
                    }
                    if (flags > kPcmSectionFlagMask) {
                        return fail(error, "section flags are invalid");
                    }
                    section.flags = static_cast<uint32_t>(flags);
                    have_flags = true;
                } else {
                    return fail(error, "unknown section key");
                }
                skip_ws();
                if (pos_ < text_.size() && text_[pos_] == ',') {
                    pos_++;
                    continue;
                }
                if (pos_ < text_.size() && text_[pos_] == '}') {
                    pos_++;
                    break;
                }
                return fail(error, "expected ',' or '}'");
            }
            if (!have_rva || !have_vsize || !have_flags) {
                return fail(error, "section object is incomplete");
            }
            sections.push_back(section);
            skip_ws();
            if (pos_ < text_.size() && text_[pos_] == ',') {
                pos_++;
                continue;
            }
            if (pos_ < text_.size() && text_[pos_] == ']') {
                pos_++;
                return true;
            }
            return fail(error, "expected ',' or ']'");
        }
    }

    bool parse_relocs(std::vector<uint32_t> &relocs, size_t depth, std::string &error) {
        if (depth > kMaxDepth) {
            return fail(error, "JSON nesting too deep");
        }
        if (!touch(error) || !take('[', error)) {
            return false;
        }
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == ']') {
            pos_++;
            return true;
        }
        for (;;) {
            if (relocs.size() >= kPcmMaxRelocsPerImage) {
                return fail(error, "too many relocations");
            }
            uint64_t rva = 0;
            if (!parse_u64(rva, error)) {
                return false;
            }
            if (rva > UINT32_MAX) {
                return fail(error, "relocation RVA is out of range");
            }
            if (!relocs.empty() && rva <= relocs.back()) {
                return fail(error, "relocs must be strictly ascending");
            }
            relocs.push_back(static_cast<uint32_t>(rva));
            skip_ws();
            if (pos_ < text_.size() && text_[pos_] == ',') {
                pos_++;
                continue;
            }
            if (pos_ < text_.size() && text_[pos_] == ']') {
                pos_++;
                return true;
            }
            return fail(error, "expected ',' or ']'");
        }
    }

    bool parse_tls_callbacks(std::vector<uint32_t> &callbacks, size_t depth, std::string &error) {
        if (depth > kMaxDepth) {
            return fail(error, "JSON nesting too deep");
        }
        if (!touch(error) || !take('[', error)) {
            return false;
        }
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == ']') {
            pos_++;
            return true;
        }
        for (;;) {
            if (callbacks.size() >= kPcmMaxTlsCallbacks) {
                return fail(error, "too many TLS callbacks");
            }
            uint64_t rva = 0;
            if (!parse_u64(rva, error)) {
                return false;
            }
            if (rva > UINT32_MAX) {
                return fail(error, "TLS callback RVA is out of range");
            }
            callbacks.push_back(static_cast<uint32_t>(rva));
            skip_ws();
            if (pos_ < text_.size() && text_[pos_] == ',') {
                pos_++;
                continue;
            }
            if (pos_ < text_.size() && text_[pos_] == ']') {
                pos_++;
                return true;
            }
            return fail(error, "expected ',' or ']'");
        }
    }

    bool parse_exports(std::vector<ExportInfo> &exports, size_t depth, std::string &error) {
        if (depth > kMaxDepth) {
            return fail(error, "JSON nesting too deep");
        }
        if (!touch(error) || !take('[', error)) {
            return false;
        }
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == ']') {
            pos_++;
            return true;
        }
        for (;;) {
            if (exports.size() >= kPcmMaxExportsPerImage) {
                return fail(error, "too many exports");
            }
            if (depth + 1 > kMaxDepth) {
                return fail(error, "JSON nesting too deep");
            }
            if (!touch(error) || !take('{', error)) {
                return false;
            }
            ExportInfo exp;
            bool have_rva = false;
            bool have_name = false;
            bool have_ordinal = false;
            std::vector<std::string> seen;
            skip_ws();
            if (pos_ < text_.size() && text_[pos_] == '}') {
                return fail(error, "export object is incomplete");
            }
            for (;;) {
                std::string key;
                if (!parse_key(key, error) || !mark_key(seen, key, error) || !take(':', error)) {
                    return false;
                }
                if (key == "rva") {
                    if (!parse_u64(exp.rva, error)) {
                        return false;
                    }
                    have_rva = true;
                } else if (key == "name") {
                    if (!parse_string(exp.name, error)) {
                        return false;
                    }
                    if (exp.name.size() > kPcmMaxExportNameBytes) {
                        return fail(error, "export name is too long");
                    }
                    have_name = true;
                } else if (key == "ordinal") {
                    if (!parse_u64(exp.ordinal, error)) {
                        return false;
                    }
                    if (exp.ordinal > 65535u) {
                        return fail(error, "export ordinal is out of range");
                    }
                    have_ordinal = true;
                } else {
                    return fail(error, "unknown export key");
                }
                skip_ws();
                if (pos_ < text_.size() && text_[pos_] == ',') {
                    pos_++;
                    continue;
                }
                if (pos_ < text_.size() && text_[pos_] == '}') {
                    pos_++;
                    break;
                }
                return fail(error, "expected ',' or '}'");
            }
            if (!have_rva || !have_name || !have_ordinal) {
                return fail(error, "export object is incomplete");
            }
            exports.push_back(std::move(exp));
            skip_ws();
            if (pos_ < text_.size() && text_[pos_] == ',') {
                pos_++;
                continue;
            }
            if (pos_ < text_.size() && text_[pos_] == ']') {
                pos_++;
                return true;
            }
            return fail(error, "expected ',' or ']'");
        }
    }

    bool parse_image(PcModImageInfo &image, size_t depth, std::string &error) {
        if (depth > kMaxDepth) {
            return fail(error, "JSON nesting too deep");
        }
        if (!touch(error) || !take('{', error)) {
            return false;
        }
        std::string name;
        uint64_t image_size = 0;
        uint64_t preferred_base = 0;
        uint64_t entry_rva = 0;
        bool has_entry = false;
        bool has_tls = false;
        bool has_exceptions = false;
        bool loadable = false;
        uint64_t blob_offset = 0;
        uint64_t blob_size = 0;
        std::string blob_sha;
        bool have_name = false;
        bool have_size = false;
        bool have_pref = false;
        bool have_entry = false;
        bool have_flags = false;
        bool have_blob = false;
        bool have_sections = false;
        bool have_relocs = false;
        bool have_tls = false;
        bool have_imports = false;
        bool have_exports = false;
        std::vector<SectionInfo> sections;
        std::vector<uint32_t> relocs;
        std::vector<uint32_t> tls_callbacks;
        std::vector<ImportInfo> raw_imports;
        std::vector<ExportInfo> exports;
        std::vector<std::string> seen;
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == '}') {
            return fail(error, "image object is incomplete");
        }
        for (;;) {
            std::string key;
            if (!parse_key(key, error) || !mark_key(seen, key, error) || !take(':', error)) {
                return false;
            }
            if (key == "name") {
                if (!parse_string(name, error)) {
                    return false;
                }
                have_name = true;
            } else if (key == "image_size") {
                if (!parse_u64(image_size, error)) {
                    return false;
                }
                have_size = true;
            } else if (key == "preferred_base") {
                if (!parse_u64(preferred_base, error)) {
                    return false;
                }
                have_pref = true;
            } else if (key == "entry_rva") {
                if (!parse_u64(entry_rva, error)) {
                    return false;
                }
                have_entry = true;
            } else if (key == "flags") {
                if (!parse_flags(has_entry, has_tls, has_exceptions, loadable, depth + 1, error)) {
                    return false;
                }
                have_flags = true;
            } else if (key == "blob") {
                if (!parse_blob(blob_offset, blob_size, blob_sha, depth + 1, error)) {
                    return false;
                }
                have_blob = true;
            } else if (key == "sections") {
                if (!parse_sections(sections, depth + 1, error)) {
                    return false;
                }
                have_sections = true;
            } else if (key == "relocs") {
                if (!parse_relocs(relocs, depth + 1, error)) {
                    return false;
                }
                have_relocs = true;
            } else if (key == "tls_callbacks") {
                if (!parse_tls_callbacks(tls_callbacks, depth + 1, error)) {
                    return false;
                }
                have_tls = true;
            } else if (key == "imports") {
                if (!parse_imports(raw_imports, depth + 1, error)) {
                    return false;
                }
                have_imports = true;
            } else if (key == "exports") {
                if (!parse_exports(exports, depth + 1, error)) {
                    return false;
                }
                have_exports = true;
            } else {
                return fail(error, "unknown image key");
            }
            skip_ws();
            if (pos_ < text_.size() && text_[pos_] == ',') {
                pos_++;
                continue;
            }
            if (pos_ < text_.size() && text_[pos_] == '}') {
                pos_++;
                break;
            }
            return fail(error, "expected ',' or '}'");
        }
        (void)preferred_base;
        (void)have_tls;
        if (!have_name || !have_size || !have_pref || !have_entry || !have_flags ||
            !have_blob || !have_sections || !have_relocs || !have_imports || !have_exports) {
            return fail(error, "image object is incomplete");
        }
        if (name.empty() || name.size() > 255 || name.find('/') != std::string::npos ||
            name.find('\\') != std::string::npos) {
            return fail(error, "image name is missing or invalid");
        }
        if (image_size == 0 || image_size > kPcmMaxImageSize) {
            return fail(error, "image_size is out of range");
        }
        if (entry_rva >= image_size) {
            return fail(error, "entry_rva is out of range");
        }
        if (has_entry != (entry_rva != 0)) {
            return fail(error, "has_entry does not match entry_rva");
        }
        if (blob_size != image_size) {
            return fail(error, "image blob size must equal image_size");
        }

        std::vector<PcModImportInfo> imports;
        imports.reserve(raw_imports.size());
        for (const ImportInfo &raw : raw_imports) {
            if (image_size < 8 || raw.iat_rva > image_size - 8) {
                return fail(error, "import iat_rva is out of range");
            }
            imports.push_back(PcModImportInfo{raw.key, raw.group, raw.covered});
        }

        if (loadable) {
            std::vector<uint8_t> page_bits(static_cast<size_t>((image_size + 4095u) / 4096u), 0);
            for (const SectionInfo &section : sections) {
                if (section.rva >= image_size) {
                    return fail(error, "section RVA is out of range");
                }
                const uint64_t effective = section.vsize > 1 ? section.vsize : 1;
                if (effective > image_size - section.rva) {
                    return fail(error, "section span is outside the image");
                }
                const uint32_t prot_bits = section.flags & 6u;
                if (prot_bits == 6u) {
                    return fail(error, "loadable image has a W+X section");
                }
                const uint64_t first = section.rva / 4096u;
                const uint64_t last = (section.rva + effective - 1) / 4096u;
                for (uint64_t page = first; page <= last; page++) {
                    if (page >= page_bits.size()) {
                        return fail(error, "section page is outside the image");
                    }
                    page_bits[static_cast<size_t>(page)] |= static_cast<uint8_t>(prot_bits);
                }
            }
            for (const uint8_t bits : page_bits) {
                if ((bits & 6u) == 6u) {
                    return fail(error, "loadable image has a W+X page");
                }
            }
            for (const PcModImportInfo &imp : imports) {
                if (!imp.covered) {
                    return fail(error, "loadable image has uncovered imports");
                }
            }
        } else {
            for (const SectionInfo &section : sections) {
                if (section.rva >= image_size) {
                    return fail(error, "section RVA is out of range");
                }
                const uint64_t effective = section.vsize > 1 ? section.vsize : 1;
                if (effective > image_size - section.rva) {
                    return fail(error, "section span is outside the image");
                }
            }
        }
        for (const uint32_t rva : relocs) {
            if (image_size < 8 || static_cast<uint64_t>(rva) > image_size - 8) {
                return fail(error, "relocation RVA is out of range");
            }
        }
        for (const uint32_t rva : tls_callbacks) {
            if (rva >= image_size) {
                return fail(error, "TLS callback RVA is out of range");
            }
        }
        for (const ExportInfo &exp : exports) {
            if (exp.rva >= image_size) {
                return fail(error, "export RVA is out of range");
            }
        }
        image_blobs_.push_back(BlobRef{blob_offset, blob_size, blob_sha});
        image.name = std::move(name);
        image.image_size = static_cast<uint32_t>(image_size);
        image.loadable = loadable;
        image.imports = std::move(imports);
        return true;
    }

    bool parse_images(std::vector<PcModImageInfo> &images, size_t depth, std::string &error) {
        if (depth > kMaxDepth) {
            return fail(error, "JSON nesting too deep");
        }
        if (!touch(error) || !take('[', error)) {
            return false;
        }
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == ']') {
            pos_++;
            return true;
        }
        std::set<std::string> seen_folds;
        for (;;) {
            if (images.size() >= kPcmMaxImages) {
                return fail(error, "too many images");
            }
            if (depth + 1 > kMaxDepth) {
                return fail(error, "JSON nesting too deep");
            }
            PcModImageInfo image;
            if (!parse_image(image, depth + 1, error)) {
                return false;
            }
            if (!images.empty() && !(images.back().name < image.name)) {
                return fail(error, "images are not sorted by unique name");
            }
            if (!seen_folds.insert(ascii_fold(image.name)).second) {
                return fail(error, "duplicate image name under case folding");
            }
            images.push_back(std::move(image));
            skip_ws();
            if (pos_ < text_.size() && text_[pos_] == ',') {
                pos_++;
                continue;
            }
            if (pos_ < text_.size() && text_[pos_] == ']') {
                pos_++;
                return true;
            }
            return fail(error, "expected ',' or ']'");
        }
    }

    bool parse_file_entry(PcModPackageInfo &out, std::string &path_out, size_t depth, std::string &error) {
        if (depth > kMaxDepth) {
            return fail(error, "JSON nesting too deep");
        }
        if (!touch(error) || !take('{', error)) {
            return false;
        }
        std::string path;
        std::string role;
        std::string sha;
        uint64_t offset = 0;
        uint64_t size = 0;
        bool have_path = false;
        bool have_role = false;
        bool have_offset = false;
        bool have_size = false;
        bool have_sha = false;
        std::vector<std::string> seen;
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == '}') {
            return fail(error, "file object is incomplete");
        }
        for (;;) {
            std::string key;
            if (!parse_key(key, error) || !mark_key(seen, key, error) || !take(':', error)) {
                return false;
            }
            if (key == "path") {
                if (!parse_string(path, error)) {
                    return false;
                }
                have_path = true;
            } else if (key == "role") {
                if (!parse_string(role, error)) {
                    return false;
                }
                have_role = true;
            } else if (key == "offset") {
                if (!parse_u64(offset, error)) {
                    return false;
                }
                have_offset = true;
            } else if (key == "size") {
                if (!parse_u64(size, error)) {
                    return false;
                }
                have_size = true;
            } else if (key == "sha256") {
                if (!parse_string(sha, error)) {
                    return false;
                }
                if (!ascii_hex64(sha)) {
                    return fail(error, "file sha256 must be 64 lowercase hex digits");
                }
                have_sha = true;
            } else {
                return fail(error, "unknown file key");
            }
            skip_ws();
            if (pos_ < text_.size() && text_[pos_] == ',') {
                pos_++;
                continue;
            }
            if (pos_ < text_.size() && text_[pos_] == '}') {
                pos_++;
                break;
            }
            return fail(error, "expected ',' or '}'");
        }
        if (!have_path || !have_role || !have_offset || !have_size || !have_sha) {
            return fail(error, "file object is incomplete");
        }
        if (!valid_rel_path(path)) {
            return fail(error, "file path is unsafe");
        }
        if (!valid_file_role(role)) {
            return fail(error, "unknown file role");
        }
        if (size > kPcModsMaxPackageBytes) {
            return fail(error, "file size is out of range");
        }
        if (out.file_count >= kPcmMaxFiles) {
            return fail(error, "too many files");
        }
        const std::string lower_path = lower_ascii(path);
        if (role == "vehicle_pack" || is_vehicle_pack_path(lower_path)) {
            out.has_vehicle_pack = true;
        }
        if (role == "script" || role == "plugin" || is_vise_path(lower_path)) {
            out.has_script_or_plugin = true;
        }
        file_blobs_.push_back(BlobRef{offset, size, sha});
        path_out = path;
        out.file_count++;
        return true;
    }

    bool parse_files(PcModPackageInfo &out, size_t depth, std::string &error) {
        if (depth > kMaxDepth) {
            return fail(error, "JSON nesting too deep");
        }
        if (!touch(error) || !take('[', error)) {
            return false;
        }
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == ']') {
            pos_++;
            return true;
        }
        std::set<std::string> seen_folds;
        std::string previous;
        bool have_previous = false;
        for (;;) {
            if (out.file_count >= kPcmMaxFiles) {
                return fail(error, "too many files");
            }
            if (depth + 1 > kMaxDepth) {
                return fail(error, "JSON nesting too deep");
            }
            std::string path;
            if (!parse_file_entry(out, path, depth + 1, error)) {
                return false;
            }
            if (have_previous && !(previous < path)) {
                return fail(error, "files are not sorted by unique path");
            }
            if (!seen_folds.insert(ascii_fold(path)).second) {
                return fail(error, "duplicate file path under case folding");
            }
            previous = std::move(path);
            have_previous = true;
            skip_ws();
            if (pos_ < text_.size() && text_[pos_] == ',') {
                pos_++;
                continue;
            }
            if (pos_ < text_.size() && text_[pos_] == ']') {
                pos_++;
                return true;
            }
            return fail(error, "expected ',' or ']'");
        }
    }

    bool parse_root(PcModPackageInfo &out, std::string &error) {
        if (1 > kMaxDepth || !touch(error) || !take('{', error)) {
            return false;
        }
        std::vector<std::string> seen;
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == '}') {
            pos_++;
            return true;
        }
        for (;;) {
            std::string key;
            if (!parse_key(key, error) || !mark_key(seen, key, error) || !take(':', error)) {
                return false;
            }
            if (key == "format") {
                if (!parse_string(format_, error)) {
                    return false;
                }
                have_format_ = true;
            } else if (key == "id") {
                if (!parse_string(out.id, error)) {
                    return false;
                }
                have_id_ = true;
            } else if (key == "name") {
                if (!parse_string(out.name, error)) {
                    return false;
                }
                have_name_ = true;
            } else if (key == "generator") {
                std::string generator;
                if (!parse_string(generator, error)) {
                    return false;
                }
            } else if (key == "images") {
                if (!parse_images(out.images, 2, error)) {
                    return false;
                }
                have_images_ = true;
            } else if (key == "files") {
                if (!parse_files(out, 2, error)) {
                    return false;
                }
                have_files_ = true;
            } else {
                return fail(error, "unknown manifest key");
            }
            skip_ws();
            if (pos_ < text_.size() && text_[pos_] == ',') {
                pos_++;
                continue;
            }
            if (pos_ < text_.size() && text_[pos_] == '}') {
                pos_++;
                return true;
            }
            return fail(error, "expected ',' or '}'");
        }
    }

    const std::string &text_;
    uint64_t file_size_ = 0;
    uint64_t manifest_end_ = 0;
    size_t pos_ = 0;
    uint32_t values_ = 0;
    bool have_format_ = false;
    bool have_id_ = false;
    bool have_name_ = false;
    bool have_images_ = false;
    bool have_files_ = false;
    std::string format_;
    std::vector<BlobRef> image_blobs_;
    std::vector<BlobRef> file_blobs_;
};

/* ---- File and directory helpers ----------------------------------------- */

bool list_directory(const std::string &dir, std::vector<std::string> &names, bool &exists,
                    std::string &error) {
    names.clear();
    exists = false;
    DIR *handle = opendir(dir.c_str());
    if (!handle) {
        if (errno == ENOENT) {
            return true;
        }
        error = "cannot open directory";
        return false;
    }
    exists = true;
    while (const struct dirent *entry = readdir(handle)) {
        const std::string name = entry->d_name;
        if (name.empty() || name[0] == '.') {
            continue;
        }
        names.push_back(name);
    }
    closedir(handle);
    std::sort(names.begin(), names.end());
    return true;
}

bool has_raw_mod_content(const std::string &path, int depth) {
    if (depth < 0 || !directory_exists(path)) {
        return false;
    }
    DIR *handle = opendir(path.c_str());
    if (!handle) {
        return false;
    }
    bool found = false;
    while (const struct dirent *entry = readdir(handle)) {
        const std::string name = entry->d_name;
        if (name.empty() || name[0] == '.') {
            continue;
        }
        const std::string lower = lower_ascii(name);
        const std::string child = path + "/" + name;
        struct stat st = {};
        if (lstat(child.c_str(), &st) != 0) {
            continue;
        }
        if (S_ISREG(st.st_mode)) {
            if (ends_with(lower, ".asi") || ends_with(lower, ".dll") ||
                ends_with(lower, ".luau") || ends_with(lower, ".lua") ||
                lower == "vise.mod.json") {
                found = true;
                break;
            }
        } else if (S_ISDIR(st.st_mode)) {
            if (lower == "plugins" || lower == "scripts") {
                found = true;
                break;
            }
            if (depth > 0 && has_raw_mod_content(child, depth - 1)) {
                found = true;
                break;
            }
        }
    }
    closedir(handle);
    return found;
}

bool read_stamp_version(const std::string &staged_dir, const std::string &id, std::string &version) {
    version.clear();
    std::string data;
    std::string error;
    const std::string path = staged_dir + "/" + id + ".installed";
    if (!read_file_limited(path, 512, data, error)) {
        return false;
    }
    bool schema_ok = false;
    bool id_ok = false;
    std::string found;
    size_t pos = 0;
    while (pos < data.size()) {
        const size_t end = data.find('\n', pos);
        const size_t line_end = end == std::string::npos ? data.size() : end;
        std::string line = data.substr(pos, line_end - pos);
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        const size_t eq = line.find('=');
        if (eq != std::string::npos) {
            const std::string key = line.substr(0, eq);
            const std::string value = line.substr(eq + 1);
            if (key == "schema") {
                schema_ok = value == "rs-installed/1";
            } else if (key == "id") {
                id_ok = value == id;
            } else if (key == "version") {
                found = value;
            }
        }
        if (end == std::string::npos) {
            break;
        }
        pos = end + 1;
    }
    if (!schema_ok || !id_ok || found.empty()) {
        return false;
    }
    version = cap_utf8(found, RS_PCMODS_MAX_VERSION_BYTES);
    return !version.empty();
}

void add_loadout_note(PcModLoadout &loadout, const std::string &text) {
    add_note(loadout.notes, text, kLoadoutNoteCap);
}

std::string trim_ascii(const std::string &text) {
    size_t start = 0;
    size_t end = text.size();
    while (start < end && (text[start] == ' ' || text[start] == '\t')) {
        start++;
    }
    while (end > start && (text[end - 1] == ' ' || text[end - 1] == '\t')) {
        end--;
    }
    return text.substr(start, end - start);
}

bool has_vise_import(const PcModPackageInfo &meta) {
    for (const PcModImageInfo &image : meta.images) {
        for (const PcModImportInfo &imp : image.imports) {
            const std::string key = lower_ascii(imp.key);
            const std::string group = lower_ascii(imp.group);
            if (starts_with(key, "vise!") || starts_with(group, "vise.")) {
                return true;
            }
        }
    }
    return false;
}

std::string first_unsupported_import(const PcModPackageInfo &meta, const PcModImportSupport &support) {
    for (const PcModImageInfo &image : meta.images) {
        for (const PcModImportInfo &imp : image.imports) {
            bool supported = imp.covered;
            if (supported && support.is_supported != nullptr) {
                supported = support.is_supported(support.ctx, imp.key.c_str());
            } else if (supported) {
                supported = false; /* fail closed without a support callback */
            }
            if (!supported) {
                return imp.key;
            }
        }
    }
    return "";
}

uint64_t rounded_image_bytes(const PcModPackageInfo &meta) {
    uint64_t total = 0;
    for (const PcModImageInfo &image : meta.images) {
        const uint64_t size = image.image_size;
        if (size > UINT64_MAX - kPcModsPageSize) {
            return UINT64_MAX;
        }
        total += (size + kPcModsPageSize - 1) / kPcModsPageSize * kPcModsPageSize;
        if (total > UINT64_MAX - kPcModsPageSize) {
            return UINT64_MAX;
        }
    }
    return total;
}

uint32_t append_block_string(std::vector<uint8_t> &block, const std::string &text, size_t max_bytes) {
    const std::string capped = cap_utf8(text, max_bytes);
    if (capped.empty()) {
        return 0u;
    }
    const uint32_t off = static_cast<uint32_t>(block.size());
    block.insert(block.end(), capped.begin(), capped.end());
    block.push_back(0);
    return off;
}

} // namespace

/* ---- Public package metadata reader ------------------------------------- */

bool readPcModPackageMeta(const std::string &path, PcModPackageInfo &out, std::string &error) {
    out = PcModPackageInfo{};
    error.clear();
#ifdef O_NOFOLLOW
    const int fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW);
#else
    const int fd = open(path.c_str(), O_RDONLY);
#endif
    if (fd < 0) {
        error = "cannot open package";
        return false;
    }
    FdCloser closer{fd};
    struct stat st = {};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        error = "not a regular package file";
        return false;
    }
    const uint64_t file_size = static_cast<uint64_t>(st.st_size);
    if (file_size < kPcmHeaderSize || file_size > kPcModsMaxPackageBytes) {
        error = "package size is out of range";
        return false;
    }
    uint8_t header[kPcmHeaderSize] = {};
    if (!read_exact_at(fd, 0, header, sizeof(header), error)) {
        return false;
    }
    const uint8_t *bytes = header;
    if (std::memcmp(bytes, "RSPCMOD1", 8) != 0) {
        error = "bad package magic";
        return false;
    }
    const uint32_t version = load_u32_le(bytes + 8);
    const uint32_t header_size = load_u32_le(bytes + 12);
    const uint64_t stored_size = load_u64_le(bytes + 16);
    const uint64_t manifest_offset = load_u64_le(bytes + 24);
    const uint64_t manifest_size = load_u64_le(bytes + 32);
    const uint32_t manifest_crc = load_u32_le(bytes + 40);
    const uint32_t flags = load_u32_le(bytes + 44);
    if (version != 1 || header_size != kPcmHeaderSize) {
        error = "unsupported package header";
        return false;
    }
    if (flags != 0 || stored_size != file_size || manifest_offset != kPcmHeaderSize) {
        error = "bad package header fields";
        return false;
    }
    if (manifest_size < 2 || manifest_size > kPcmMaxManifestBytes ||
        manifest_size > file_size - kPcmHeaderSize) {
        error = "manifest size is out of range";
        return false;
    }
    std::string manifest(static_cast<size_t>(manifest_size), '\0');
    if (!read_exact_at(fd, kPcmHeaderSize, manifest.data(), manifest.size(), error)) {
        return false;
    }
    const auto *manifest_bytes = reinterpret_cast<const uint8_t *>(manifest.data());
    if (crc32_ieee(manifest_bytes, manifest.size()) != manifest_crc) {
        error = "manifest CRC-32 mismatch";
        return false;
    }
    uint8_t digest[32] = {};
    sha256_bytes(manifest_bytes, manifest.size(), digest);
    if (std::memcmp(digest, bytes + 48, 32) != 0) {
        error = "manifest SHA-256 mismatch";
        return false;
    }
    ManifestParser parser(manifest, file_size, manifest_size);
    if (!parser.parse(out, error)) {
        out = PcModPackageInfo{};
        return false;
    }
    if (!verify_blob_hashes(fd, file_size, parser.imageBlobs(), parser.fileBlobs(), error)) {
        out = PcModPackageInfo{};
        return false;
    }
    return true;
}

/* ---- Public loadout parser ---------------------------------------------- */

PcModLoadout parsePcModsLoadout(const std::string &text) {
    PcModLoadout loadout;
    loadout.present = true;
    if (text.size() > kPcModsLoadoutMaxBytes) {
        add_loadout_note(loadout, "loadout is larger than 4096 bytes");
        return loadout;
    }
    size_t pos = 0;
    int line_number = 0;
    while (pos < text.size()) {
        const size_t newline = text.find('\n', pos);
        const size_t end = newline == std::string::npos ? text.size() : newline;
        line_number++;
        std::string line = text.substr(pos, end - pos);
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        line = trim_ascii(line);
        if (!line.empty() && line[0] != '#') {
            std::vector<std::string> tokens;
            size_t at = 0;
            while (at < line.size()) {
                while (at < line.size() && (line[at] == ' ' || line[at] == '\t')) {
                    at++;
                }
                const size_t start = at;
                while (at < line.size() && line[at] != ' ' && line[at] != '\t') {
                    at++;
                }
                if (at > start) {
                    tokens.push_back(line.substr(start, at - start));
                }
            }
            if (tokens.size() != 2 || !valid_id(tokens[0]) ||
                (tokens[1] != "on" && tokens[1] != "off")) {
                add_loadout_note(loadout, "malformed loadout line " + std::to_string(line_number));
            } else {
                bool duplicate = false;
                for (const PcModLoadoutEntry &entry : loadout.entries) {
                    if (entry.id == tokens[0]) {
                        duplicate = true;
                        break;
                    }
                }
                if (duplicate) {
                    add_loadout_note(loadout, "duplicate loadout id ignored: " + tokens[0]);
                } else if (loadout.entries.size() >= kPcModsMaxLoadoutEntries) {
                    add_loadout_note(loadout, "too many loadout entries");
                } else {
                    loadout.entries.push_back(PcModLoadoutEntry{tokens[0], tokens[1] == "on"});
                }
            }
        }
        if (newline == std::string::npos) {
            break;
        }
        pos = newline + 1;
    }
    return loadout;
}

bool pcModLoadoutFind(const PcModLoadout &loadout, const std::string &id, bool *on) {
    for (const PcModLoadoutEntry &entry : loadout.entries) {
        if (entry.id == id) {
            if (on != nullptr) {
                *on = entry.on;
            }
            return true;
        }
    }
    return false;
}

const char *pcModRawKindName(PcModRawKind kind) {
    switch (kind) {
    case PcModRawKind::Module:
        return "module";
    case PcModRawKind::VehiclePack:
        return "vehicle_pack";
    case PcModRawKind::Vise:
        return "vise";
    }
    return "module";
}

/* ---- Public planner ------------------------------------------------------ */

PcModPlan buildPcModPlan(const PcModPlanOptions &options) {
    PcModPlan plan;
    plan.safe_mode = options.safe_mode;
    plan.memory_cap_bytes = options.memory_cap_bytes;

    /* Loadout (missing file means all valid packages are on). */
    if (!options.loadout_path.empty()) {
        struct stat st = {};
        if (lstat(options.loadout_path.c_str(), &st) != 0) {
            if (errno != ENOENT) {
                plan.loadout.present = true;
                add_loadout_note(plan.loadout, "loadout cannot be read; failing closed");
                add_note(plan.notes, "loadout cannot be read; failing closed");
            }
        } else if (!S_ISREG(st.st_mode)) {
            plan.loadout.present = true;
            add_loadout_note(plan.loadout, "loadout is not a regular file; failing closed");
            add_note(plan.notes, "loadout is not a regular file; failing closed");
        } else {
            std::string text;
            std::string error;
            if (!read_file_limited(options.loadout_path, kPcModsLoadoutMaxBytes, text, error)) {
                plan.loadout.present = true;
                add_loadout_note(plan.loadout, "loadout cannot be read; failing closed");
                add_note(plan.notes, "loadout cannot be read; failing closed");
            } else {
                plan.loadout = parsePcModsLoadout(text);
                for (const std::string &note : plan.loadout.notes) {
                    add_note(plan.notes, note);
                }
            }
        }
    }

    /* Installed .pcm packages, sorted by file name (max 16 records). */
    std::vector<std::string> names;
    bool exists = false;
    std::string dir_error;
    if (!options.staged_dir.empty()) {
        if (!list_directory(options.staged_dir, names, exists, dir_error)) {
            add_note(plan.notes, "staged dir cannot be read");
        } else if (!exists) {
            add_note(plan.notes, "staged dir not found");
        }
    }
    std::vector<std::string> package_names;
    for (const std::string &name : names) {
        if (ends_with(name, ".pcm")) {
            package_names.push_back(name);
        }
    }
    if (package_names.size() > RS_PCMODS_MAX) {
        add_note(plan.notes, "too many packages; only first 16 sorted are considered");
        package_names.resize(RS_PCMODS_MAX);
    }

    uint64_t used_memory = 0;
    for (const std::string &file_name : package_names) {
        const std::string stem = file_name.substr(0, file_name.size() - 4);
        if (!valid_id(stem)) {
            add_note(plan.notes, "skipped invalid package name: " + file_name);
            continue;
        }
        const std::string path = options.staged_dir + "/" + file_name;
        PcModPlanMod mod;
        mod.id = stem;
        mod.name = stem;
        uint64_t package_bytes = 0;
        std::string stat_error;
        (void)regular_file_size(path, package_bytes, stat_error);
        mod.package_bytes = package_bytes;
        PcModPackageInfo meta;
        std::string meta_error;
        const bool meta_ok = readPcModPackageMeta(path, meta, meta_error);
        if (!meta_ok) {
            mod.state = RS_PCMODS_STATE_MALFORMED;
            mod.reason = cap_utf8(meta_error.empty() ? "invalid package" : meta_error,
                                  RS_PCMODS_MAX_REASON_BYTES);
        } else if (meta.id != stem) {
            mod.state = RS_PCMODS_STATE_MALFORMED;
            mod.reason = "package id does not match file name";
        } else {
            mod.name = meta.name.empty() ? stem : meta.name;
            mod.image_count = static_cast<uint32_t>(meta.images.size());
            mod.file_count = meta.file_count;
            mod.memory_bytes = rounded_image_bytes(meta);
            (void)read_stamp_version(options.staged_dir, stem, mod.version);

            bool loadout_on = true;
            const bool in_loadout = plan.loadout.present &&
                                    pcModLoadoutFind(plan.loadout, stem, &loadout_on);
            const bool unlisted = plan.loadout.present && !in_loadout;

            if (options.safe_mode) {
                mod.state = RS_PCMODS_STATE_SAFE_MODE;
                mod.reason = "safe mode: PC mods off";
            } else if (in_loadout && !loadout_on) {
                mod.state = RS_PCMODS_STATE_OFF;
                mod.reason = "off in loadout";
            } else if (unlisted) {
                mod.state = RS_PCMODS_STATE_NOT_IN_LOADOUT;
                mod.reason = "not in loadout";
            } else if (meta.has_vehicle_pack) {
                mod.state = RS_PCMODS_STATE_VEHICLE_PACK_UNSUPPORTED;
                mod.reason = "vehicle packs are not supported";
            } else if (meta.has_script_or_plugin || has_vise_import(meta)) {
                mod.state = RS_PCMODS_STATE_NEEDS_VISE;
                mod.reason = "needs VISE/Luau";
            } else {
                const std::string unsupported = first_unsupported_import(meta, options.imports);
                if (!unsupported.empty()) {
                    mod.state = RS_PCMODS_STATE_IMPORT_UNSUPPORTED;
                    mod.reason = cap_utf8("unsupported import: " + unsupported,
                                          RS_PCMODS_MAX_REASON_BYTES);
                } else if (meta.images.empty()) {
                    mod.state = RS_PCMODS_STATE_NO_IMAGE;
                    mod.reason = "package has no images";
                } else {
                    bool all_loadable = true;
                    for (const PcModImageInfo &image : meta.images) {
                        if (!image.loadable) {
                            all_loadable = false;
                            break;
                        }
                    }
                    if (!all_loadable) {
                        mod.state = RS_PCMODS_STATE_NOT_LOADABLE;
                        mod.reason = "one or more images are not loadable";
                    } else if (mod.memory_bytes > options.memory_cap_bytes ||
                               used_memory > options.memory_cap_bytes - mod.memory_bytes) {
                        mod.state = RS_PCMODS_STATE_OVER_MEMORY;
                        mod.reason = "memory budget exceeded";
                    } else {
                        mod.state = RS_PCMODS_STATE_READY;
                        used_memory += mod.memory_bytes;
                    }
                }
            }
        }
        plan.mods.push_back(std::move(mod));
    }
    std::sort(plan.mods.begin(), plan.mods.end(),
              [](const PcModPlanMod &a, const PcModPlanMod &b) { return a.id < b.id; });
    plan.ready_memory_bytes = used_memory;

    /* Notes for loadout ids that are not installed. */
    if (plan.loadout.present) {
        for (const PcModLoadoutEntry &entry : plan.loadout.entries) {
            bool found = false;
            for (const PcModPlanMod &mod : plan.mods) {
                if (mod.id == entry.id) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                add_note(plan.notes, "loadout id not installed: " + entry.id);
            }
        }
    }

    /* Raw VIModLoader folder: detection only, never converted or run. */
    if (!options.raw_dir.empty()) {
        std::vector<std::string> raw_names;
        bool raw_exists = false;
        std::string raw_error;
        if (!list_directory(options.raw_dir, raw_names, raw_exists, raw_error)) {
            add_note(plan.notes, "raw mod dir cannot be read");
        } else if (raw_exists) {
            if (raw_names.size() > kPcModsMaxRawEntries) {
                add_note(plan.notes, "too many raw entries; only first 64 sorted are checked");
                raw_names.resize(kPcModsMaxRawEntries);
            }
            for (const std::string &name : raw_names) {
                const std::string path = options.raw_dir + "/" + name;
                struct stat st = {};
                if (lstat(path.c_str(), &st) != 0) {
                    continue;
                }
                const std::string lower = lower_ascii(name);
                if (S_ISREG(st.st_mode)) {
                    if (ends_with(lower, ".asi") || ends_with(lower, ".dll") ||
                        ends_with(lower, ".luau") || ends_with(lower, ".lua") ||
                        lower == "vise.mod.json") {
                        plan.raw.push_back(PcModRawEntry{name, PcModRawKind::Module});
                    }
                } else if (S_ISDIR(st.st_mode)) {
                    if (lower == "real vehicles pack") {
                        plan.raw.push_back(PcModRawEntry{name, PcModRawKind::VehiclePack});
                    } else if (lower == "vise") {
                        plan.raw.push_back(PcModRawEntry{name, PcModRawKind::Vise});
                    } else if (lower == "supergta" || lower == "vi-emotes" ||
                               has_raw_mod_content(path, 2)) {
                        plan.raw.push_back(PcModRawEntry{name, PcModRawKind::Module});
                    }
                }
            }
        }
    }
    std::sort(plan.raw.begin(), plan.raw.end(),
              [](const PcModRawEntry &a, const PcModRawEntry &b) { return a.name < b.name; });
    plan.raw_files_found = !plan.raw.empty();
    for (const PcModRawEntry &entry : plan.raw) {
        if (entry.kind == PcModRawKind::VehiclePack) {
            add_note(plan.notes, "raw vehicle pack is unsupported: " + entry.name);
        } else {
            add_note(plan.notes, "raw PC mod needs host conversion: " + entry.name);
        }
    }
    return plan;
}

std::vector<uint8_t> buildPcModsBlock(const PcModPlan &plan) {
    std::vector<uint8_t> block(RS_PCMODS_BLOCK_MIN_BYTES, 0);
    write_u32(block, 0, RS_PCMODS_BLOCK_MAGIC);
    write_u32(block, 4, RS_PCMODS_BLOCK_VERSION);
    write_u32(block, 16, RS_PCMODS_FLAG_PLAN_COMPLETE |
                             (plan.safe_mode ? RS_PCMODS_FLAG_SAFE_MODE : 0u) |
                             (plan.raw_files_found || !plan.raw.empty() ? RS_PCMODS_FLAG_RAW_FILES : 0u));
    write_u32(block, 20, 0);
    const size_t count = std::min(plan.mods.size(), static_cast<size_t>(RS_PCMODS_MAX));
    for (size_t i = 0; i < count; i++) {
        const PcModPlanMod &mod = plan.mods[i];
        const std::string id = mod.id.empty() ? std::string("mod") : mod.id;
        const std::string name = mod.name.empty() ? id : mod.name;
        const uint32_t id_off = append_block_string(block, id, RS_PCMODS_MAX_ID_BYTES);
        const uint32_t name_off = append_block_string(block, name, RS_PCMODS_MAX_NAME_BYTES);
        const uint32_t version_off = append_block_string(block, mod.version, RS_PCMODS_MAX_VERSION_BYTES);
        const uint32_t reason_off = append_block_string(block, mod.reason, RS_PCMODS_MAX_REASON_BYTES);
        if (block.size() > RS_PCMODS_BLOCK_MAX_BYTES) {
            return {};
        }
        const size_t rec = RS_PCMODS_RECORDS_OFF + i * RS_PCMODS_RECORD_SIZE;
        write_u32(block, rec + 0, id_off);
        write_u32(block, rec + 4, name_off);
        write_u32(block, rec + 8, version_off);
        write_u32(block, rec + 12, reason_off);
        write_u32(block, rec + 16, mod.state <= RS_PCMODS_STATE_MAX ? mod.state : RS_PCMODS_STATE_MALFORMED);
        write_u32(block, rec + 20, 0);
        write_u32(block, rec + 24, std::min(mod.image_count, RS_PCMODS_MAX_IMAGES));
        write_u32(block, rec + 28, mod.file_count);
        write_u64(block, rec + 32, mod.memory_bytes);
        write_u64(block, rec + 40, mod.package_bytes);
        write_u32(block, rec + 48, 0);
        write_u32(block, rec + 52, 0);
        write_u32(block, rec + 56, 0);
        write_u32(block, rec + 60, 0);
    }
    write_u32(block, 8, static_cast<uint32_t>(block.size()));
    write_u32(block, 12, static_cast<uint32_t>(count));
    return block;
}

/* ---- Public hook-ownership decision ------------------------------------- */

HookCheckResult checkHookOwnership(const HookSnapshot &snapshot) {
    if (snapshot.vimodloader_port_busy) {
        return HookCheckResult::VimodloaderRunning;
    }
    if (snapshot.pad_slot == 0 || snapshot.pad_expected == 0 || snapshot.render_slot == 0 ||
        snapshot.render_expected == 0 || snapshot.image_slot == 0 ||
        snapshot.image_expected == 0) {
        return HookCheckResult::InvalidInput;
    }
    if (snapshot.pad_slot != snapshot.pad_expected) {
        return HookCheckResult::PadSlotMismatch;
    }
    if (snapshot.render_slot != snapshot.render_expected) {
        return HookCheckResult::RenderSlotMismatch;
    }
    if (snapshot.image_slot != snapshot.image_expected) {
        return HookCheckResult::ImageSlotMismatch;
    }
    return HookCheckResult::Ok;
}

const char *hookCheckReason(HookCheckResult result) {
    switch (result) {
    case HookCheckResult::Ok:
        return "hook slots match";
    case HookCheckResult::InvalidInput:
        return "hook snapshot has a zero address";
    case HookCheckResult::VimodloaderRunning:
        return "VIModLoader port is busy";
    case HookCheckResult::PadSlotMismatch:
        return "controller slot is not the expected routine";
    case HookCheckResult::RenderSlotMismatch:
        return "render slot is not the expected routine";
    case HookCheckResult::ImageSlotMismatch:
        return "image slot is not the expected routine";
    }
    return "unknown hook state";
}

} // namespace rs
