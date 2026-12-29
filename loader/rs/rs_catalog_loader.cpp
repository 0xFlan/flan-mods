/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "rs/rs_catalog_loader.hpp"

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "rs/rs_decl_parse.hpp"
#include "rs/rs_mailbox.hpp"
#include "rs_catalog_block.h"

namespace rs {

namespace {

constexpr size_t kMaxCatalogFileBytes = 512 * 1024;
constexpr size_t kMaxCatalogFiles = 16;
constexpr size_t kMaxNotes = 16;
constexpr size_t kMaxEntriesPerCatalog = 512;
constexpr uint64_t kMaxPackageBytes = 4294967296ULL; /* 4 GiB */
constexpr size_t kPcmHeaderBytes = 80;
constexpr size_t kPcmMaxManifestBytes = 8 * 1024 * 1024;
constexpr uint64_t kPcmMaxFileBytes = 8ull * 1024ull * 1024ull * 1024ull;

bool ends_with(const std::string &text, const char *suffix) {
    const size_t n = std::strlen(suffix);
    return text.size() >= n && text.compare(text.size() - n, n, suffix) == 0;
}

bool valid_id(const std::string &s) {
    if (s.size() < 2 || s.size() > 32) {
        return false;
    }
    const auto alnum = [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); };
    if (!alnum(s[0])) {
        return false;
    }
    for (size_t i = 1; i < s.size(); i++) {
        const char c = s[i];
        if (!alnum(c) && c != '_' && c != '.' && c != '-') {
            return false;
        }
    }
    return true;
}

bool utf8_valid(const std::string &s) {
    const auto *p = reinterpret_cast<const unsigned char *>(s.data());
    const size_t n = s.size();
    size_t i = 0;
    while (i < n) {
        const unsigned int c = p[i];
        if (c < 0x80u) {
            if (c == 0u) {
                return false;
            }
            i += 1;
            continue;
        }
        size_t need = 0;
        unsigned int cp = 0;
        if ((c & 0xE0u) == 0xC0u) {
            need = 2;
            cp = c & 0x1Fu;
        } else if ((c & 0xF0u) == 0xE0u) {
            need = 3;
            cp = c & 0x0Fu;
        } else if ((c & 0xF8u) == 0xF0u) {
            need = 4;
            cp = c & 0x07u;
        } else {
            return false;
        }
        if (i + need > n) {
            return false;
        }
        for (size_t k = 1; k < need; k++) {
            if ((p[i + k] & 0xC0u) != 0x80u) {
                return false;
            }
            cp = (cp << 6) | (p[i + k] & 0x3Fu);
        }
        if ((need == 2 && cp < 0x80u) || (need == 3 && cp < 0x800u) ||
            (need == 4 && cp < 0x10000u) || cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu)) {
            return false;
        }
        i += need;
    }
    return true;
}

void append_utf8(std::string &out, unsigned int cp) {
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

struct JValue {
    enum class Type { Null, Bool, Number, String, Array, Object } type = Type::Null;
    bool b = false;
    bool is_int = false;
    int64_t i = 0;
    double num = 0.0;
    std::string str;
    std::vector<JValue> arr;
    std::vector<std::pair<std::string, JValue>> obj;

    const JValue *find(const char *key) const {
        if (type != Type::Object) {
            return nullptr;
        }
        for (const auto &entry : obj) {
            if (entry.first == key) {
                return &entry.second;
            }
        }
        return nullptr;
    }
};

class JsonParser {
  public:
    explicit JsonParser(const std::string &data, size_t max_bytes = kMaxCatalogFileBytes)
        : data_(data), max_bytes_(max_bytes) {}

    bool parse(JValue &out, std::string &error) {
        if (data_.size() > max_bytes_) {
            error = "file too large";
            return false;
        }
        if (data_.size() >= 3 && static_cast<unsigned char>(data_[0]) == 0xEF &&
            static_cast<unsigned char>(data_[1]) == 0xBB &&
            static_cast<unsigned char>(data_[2]) == 0xBF) {
            error = "UTF-8 BOM is not allowed";
            return false;
        }
        skip_ws();
        if (!parseValue(out, 0, error)) {
            return false;
        }
        skip_ws();
        if (pos_ != data_.size()) {
            error = "trailing characters after JSON value";
            return false;
        }
        return true;
    }

  private:
    static constexpr size_t kMaxDepth = 16;

    void skip_ws() {
        while (pos_ < data_.size()) {
            const char c = data_[pos_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                pos_++;
            } else {
                break;
            }
        }
    }

    bool parseValue(JValue &out, size_t depth, std::string &error) {
        if (depth > kMaxDepth) {
            error = "JSON nesting too deep";
            return false;
        }
        skip_ws();
        if (pos_ >= data_.size()) {
            error = "unexpected end of JSON";
            return false;
        }
        const char c = data_[pos_];
        if (c == '{') {
            return parseObject(out, depth, error);
        }
        if (c == '[') {
            return parseArray(out, depth, error);
        }
        if (c == '"') {
            out = JValue{};
            out.type = JValue::Type::String;
            return parseString(out.str, error);
        }
        if (c == 't') {
            return parseLiteral("true", out, JValue::Type::Bool, true, error);
        }
        if (c == 'f') {
            return parseLiteral("false", out, JValue::Type::Bool, false, error);
        }
        if (c == 'n') {
            return parseLiteral("null", out, JValue::Type::Null, false, error);
        }
        if (c == '-' || (c >= '0' && c <= '9')) {
            return parseNumber(out, error);
        }
        error = "unexpected character in JSON";
        return false;
    }

    bool parseLiteral(const char *text, JValue &out, JValue::Type type, bool b, std::string &error) {
        const size_t n = std::strlen(text);
        if (data_.compare(pos_, n, text) != 0) {
            error = "bad JSON literal";
            return false;
        }
        pos_ += n;
        out = JValue{};
        out.type = type;
        out.b = b;
        return true;
    }

    bool parseObject(JValue &out, size_t depth, std::string &error) {
        out = JValue{};
        out.type = JValue::Type::Object;
        pos_++;
        skip_ws();
        if (pos_ < data_.size() && data_[pos_] == '}') {
            pos_++;
            return true;
        }
        for (;;) {
            skip_ws();
            if (pos_ >= data_.size() || data_[pos_] != '"') {
                error = "object key must be a string";
                return false;
            }
            std::string key;
            if (!parseString(key, error)) {
                return false;
            }
            for (const auto &entry : out.obj) {
                if (entry.first == key) {
                    error = "duplicate object key";
                    return false;
                }
            }
            skip_ws();
            if (pos_ >= data_.size() || data_[pos_] != ':') {
                error = "missing colon after object key";
                return false;
            }
            pos_++;
            JValue value;
            if (!parseValue(value, depth + 1, error)) {
                return false;
            }
            out.obj.emplace_back(std::move(key), std::move(value));
            skip_ws();
            if (pos_ >= data_.size()) {
                error = "unterminated object";
                return false;
            }
            if (data_[pos_] == '}') {
                pos_++;
                return true;
            }
            if (data_[pos_] != ',') {
                error = "expected ',' or '}' in object";
                return false;
            }
            pos_++;
        }
    }

    bool parseArray(JValue &out, size_t depth, std::string &error) {
        out = JValue{};
        out.type = JValue::Type::Array;
        pos_++;
        skip_ws();
        if (pos_ < data_.size() && data_[pos_] == ']') {
            pos_++;
            return true;
        }
        for (;;) {
            JValue value;
            if (!parseValue(value, depth + 1, error)) {
                return false;
            }
            out.arr.push_back(std::move(value));
            skip_ws();
            if (pos_ >= data_.size()) {
                error = "unterminated array";
                return false;
            }
            if (data_[pos_] == ']') {
                pos_++;
                return true;
            }
            if (data_[pos_] != ',') {
                error = "expected ',' or ']' in array";
                return false;
            }
            pos_++;
        }
    }

    static int hex_digit(char c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    }

    bool parseHex4(unsigned int &out, std::string &error) {
        if (pos_ + 4 > data_.size()) {
            error = "short \\u escape";
            return false;
        }
        unsigned int value = 0;
        for (int i = 0; i < 4; i++) {
            const int d = hex_digit(data_[pos_ + static_cast<size_t>(i)]);
            if (d < 0) {
                error = "bad \\u escape";
                return false;
            }
            value = (value << 4) | static_cast<unsigned int>(d);
        }
        pos_ += 4;
        out = value;
        return true;
    }

    bool parseString(std::string &out, std::string &error) {
        if (pos_ >= data_.size() || data_[pos_] != '"') {
            error = "string expected";
            return false;
        }
        pos_++;
        out.clear();
        while (pos_ < data_.size()) {
            const unsigned char c = static_cast<unsigned char>(data_[pos_++]);
            if (c == '"') {
                if (!utf8_valid(out)) {
                    error = "invalid UTF-8 in string";
                    return false;
                }
                return true;
            }
            if (c < 0x20u) {
                error = "control character in string";
                return false;
            }
            if (c != '\\') {
                out.push_back(static_cast<char>(c));
                continue;
            }
            if (pos_ >= data_.size()) {
                error = "unterminated escape";
                return false;
            }
            const char esc = data_[pos_++];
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
                unsigned int cp = 0;
                if (!parseHex4(cp, error)) {
                    return false;
                }
                if (cp >= 0xD800u && cp <= 0xDBFFu) {
                    if (pos_ + 2 > data_.size() || data_[pos_] != '\\' || data_[pos_ + 1] != 'u') {
                        error = "lone high surrogate";
                        return false;
                    }
                    pos_ += 2;
                    unsigned int low = 0;
                    if (!parseHex4(low, error) || low < 0xDC00u || low > 0xDFFFu) {
                        error = "bad surrogate pair";
                        return false;
                    }
                    cp = 0x10000u + ((cp - 0xD800u) << 10) + (low - 0xDC00u);
                } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                    error = "lone low surrogate";
                    return false;
                }
                if (cp == 0u) {
                    error = "NUL in string";
                    return false;
                }
                append_utf8(out, cp);
                break;
            }
            default:
                error = "bad string escape";
                return false;
            }
        }
        error = "unterminated string";
        return false;
    }

    bool parseNumber(JValue &out, std::string &error) {
        const size_t start = pos_;
        if (data_[pos_] == '-') {
            pos_++;
        }
        if (pos_ >= data_.size()) {
            error = "bad number";
            return false;
        }
        if (data_[pos_] == '0') {
            pos_++;
            if (pos_ < data_.size() && data_[pos_] >= '0' && data_[pos_] <= '9') {
                error = "leading zero in number";
                return false;
            }
        } else if (data_[pos_] >= '1' && data_[pos_] <= '9') {
            while (pos_ < data_.size() && data_[pos_] >= '0' && data_[pos_] <= '9') {
                pos_++;
            }
        } else {
            error = "bad number";
            return false;
        }
        bool integer = true;
        if (pos_ < data_.size() && data_[pos_] == '.') {
            integer = false;
            pos_++;
            if (pos_ >= data_.size() || data_[pos_] < '0' || data_[pos_] > '9') {
                error = "bad fraction";
                return false;
            }
            while (pos_ < data_.size() && data_[pos_] >= '0' && data_[pos_] <= '9') {
                pos_++;
            }
        }
        if (pos_ < data_.size() && (data_[pos_] == 'e' || data_[pos_] == 'E')) {
            integer = false;
            pos_++;
            if (pos_ < data_.size() && (data_[pos_] == '+' || data_[pos_] == '-')) {
                pos_++;
            }
            if (pos_ >= data_.size() || data_[pos_] < '0' || data_[pos_] > '9') {
                error = "bad exponent";
                return false;
            }
            while (pos_ < data_.size() && data_[pos_] >= '0' && data_[pos_] <= '9') {
                pos_++;
            }
        }
        const std::string token = data_.substr(start, pos_ - start);
        out = JValue{};
        out.type = JValue::Type::Number;
        out.is_int = integer;
        if (integer) {
            errno = 0;
            char *end = nullptr;
            const long long v = std::strtoll(token.c_str(), &end, 10);
            if (errno != 0 || !end || *end != '\0') {
                error = "integer out of range";
                return false;
            }
            out.i = static_cast<int64_t>(v);
            out.num = static_cast<double>(v);
        } else {
            errno = 0;
            char *end = nullptr;
            const double v = std::strtod(token.c_str(), &end);
            if (errno == ERANGE || !end || *end != '\0' || !std::isfinite(v)) {
                error = "number out of range";
                return false;
            }
            out.num = v;
        }
        return true;
    }

    const std::string &data_;
    size_t max_bytes_ = 0;
    size_t pos_ = 0;
};

bool string_field(const JValue &obj, const char *key, size_t max_len, bool required, bool truncate,
                  std::string &out, std::string &error) {
    out.clear();
    const JValue *value = obj.find(key);
    if (!value) {
        if (required) {
            error = std::string("missing ") + key;
            return false;
        }
        return true;
    }
    if (value->type != JValue::Type::String) {
        error = std::string(key) + " must be a string";
        return false;
    }
    if (value->str.size() > max_len) {
        if (truncate) {
            out = cap_utf8(value->str, max_len);
            return true;
        }
        error = std::string(key) + " is too long";
        return false;
    }
    if (required && value->str.empty()) {
        error = std::string(key) + " is empty";
        return false;
    }
    out = value->str;
    return true;
}

struct CatalogEntry {
    std::string id;
    std::string name;
    std::string version;
    std::string author;
    std::string summary;
    std::string kind;
    std::string runtime;
    std::string needs;
    std::string source;
    uint32_t kind_id = RS_CATALOG_KIND_DECL;
    uint64_t size = 0;
};

bool kind_from_name(const std::string &kind, uint32_t &out) {
    if (kind == "decl") {
        out = RS_CATALOG_KIND_DECL;
    } else if (kind == "pcm") {
        out = RS_CATALOG_KIND_PCM;
    } else if (kind == "rsmod") {
        out = RS_CATALOG_KIND_RSMOD;
    } else if (kind == "vimod") {
        out = RS_CATALOG_KIND_VIMOD;
    } else if (kind == "vehicle_pack") {
        out = RS_CATALOG_KIND_VEHICLE_PACK;
    } else {
        return false;
    }
    return true;
}

bool valid_token(const std::string &s, size_t max_len) {
    if (s.empty() || s.size() > max_len) {
        return false;
    }
    const auto alnum = [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); };
    if (!alnum(s[0])) {
        return false;
    }
    for (size_t i = 1; i < s.size(); i++) {
        const char c = s[i];
        if (!alnum(c) && c != '_' && c != '.' && c != '-') {
            return false;
        }
    }
    return true;
}

bool parse_entry(const JValue &value, CatalogEntry &out, std::string &error) {
    if (value.type != JValue::Type::Object) {
        error = "entry must be an object";
        return false;
    }
    if (!string_field(value, "id", 32, true, false, out.id, error) || !valid_id(out.id)) {
        if (error.empty()) {
            error = "bad id";
        }
        return false;
    }
    if (!string_field(value, "name", 80, true, false, out.name, error) ||
        !string_field(value, "version", 32, true, false, out.version, error) ||
        !string_field(value, "author", 64, true, false, out.author, error) ||
        !string_field(value, "summary", 240, false, true, out.summary, error) ||
        !string_field(value, "kind", 16, true, false, out.kind, error)) {
        return false;
    }
    if (!kind_from_name(out.kind, out.kind_id)) {
        error = "unknown kind";
        return false;
    }
    if (!string_field(value, "runtime", 32, false, false, out.runtime, error)) {
        return false;
    }
    if (out.runtime.empty()) {
        out.runtime = (out.kind_id == RS_CATALOG_KIND_VIMOD || out.kind_id == RS_CATALOG_KIND_VEHICLE_PACK)
                          ? "vimodloader"
                          : "rs-loader";
    }
    if (!valid_token(out.runtime, 32)) {
        error = "bad runtime";
        return false;
    }
    if (!string_field(value, "source_page", 240, false, true, out.source, error)) {
        return false;
    }

    out.needs.clear();
    if (const JValue *requires_value = value.find("requires")) {
        if (requires_value->type != JValue::Type::Array || requires_value->arr.size() > 8) {
            error = "requires must be an array of at most 8 tokens";
            return false;
        }
        for (const JValue &item : requires_value->arr) {
            if (item.type != JValue::Type::String || !valid_token(item.str, 32)) {
                error = "bad requires token";
                return false;
            }
            if (!out.needs.empty()) {
                out.needs.push_back(',');
            }
            out.needs += item.str;
            if (out.needs.size() > 80) {
                error = "requires is too long";
                return false;
            }
        }
    }

    const JValue *size_value = value.find("size");
    if (size_value) {
        if (size_value->type != JValue::Type::Number || !size_value->is_int || size_value->i <= 0 ||
            static_cast<uint64_t>(size_value->i) > kMaxPackageBytes) {
            error = "bad size";
            return false;
        }
        out.size = static_cast<uint64_t>(size_value->i);
    } else if (out.kind_id == RS_CATALOG_KIND_VEHICLE_PACK) {
        const JValue *files = value.find("files");
        if (!files || files->type != JValue::Type::Array || files->arr.empty() || files->arr.size() > 64) {
            error = "vehicle_pack needs files[]";
            return false;
        }
        uint64_t total = 0;
        for (const JValue &file : files->arr) {
            if (file.type != JValue::Type::Object) {
                error = "bad files entry";
                return false;
            }
            const JValue *file_size = file.find("size");
            if (!file_size || file_size->type != JValue::Type::Number || !file_size->is_int ||
                file_size->i <= 0) {
                error = "bad files size";
                return false;
            }
            const uint64_t part = static_cast<uint64_t>(file_size->i);
            if (part > kMaxPackageBytes || total > kMaxPackageBytes - part) {
                error = "files total is too large";
                return false;
            }
            total += part;
        }
        if (total == 0) {
            error = "files total is zero";
            return false;
        }
        out.size = total;
    } else {
        error = "missing size";
        return false;
    }
    return true;
}

void write_u32(std::vector<uint8_t> &block, size_t off, uint32_t v) {
    block[off + 0] = static_cast<uint8_t>(v & 0xffu);
    block[off + 1] = static_cast<uint8_t>((v >> 8) & 0xffu);
    block[off + 2] = static_cast<uint8_t>((v >> 16) & 0xffu);
    block[off + 3] = static_cast<uint8_t>((v >> 24) & 0xffu);
}

uint32_t peek_u32(const uint8_t *data, size_t off) {
    return static_cast<uint32_t>(data[off + 0]) | (static_cast<uint32_t>(data[off + 1]) << 8) |
           (static_cast<uint32_t>(data[off + 2]) << 16) | (static_cast<uint32_t>(data[off + 3]) << 24);
}

void write_u64(std::vector<uint8_t> &block, size_t off, uint64_t v) {
    for (size_t i = 0; i < 8; i++) {
        block[off + i] = static_cast<uint8_t>((v >> (8u * i)) & 0xffu);
    }
}

uint32_t append_string(std::vector<uint8_t> &block, const std::string &text) {
    if (text.empty()) {
        return 0;
    }
    const uint32_t off = static_cast<uint32_t>(block.size());
    block.insert(block.end(), text.begin(), text.end());
    block.push_back(0);
    return off;
}

bool regular_file(const std::string &path) {
    struct stat st = {};
    return lstat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode);
}

bool directory_exists(const std::string &path) {
    struct stat st = {};
    return lstat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

/* True when `path` is a directory with a regular file in it, up to `depth` levels below. */
bool directory_has_regular(const std::string &path, int depth) {
    if (depth < 0 || !directory_exists(path)) {
        return false;
    }
    DIR *dir = opendir(path.c_str());
    if (!dir) {
        return false;
    }
    bool found = false;
    while (const struct dirent *entry = readdir(dir)) {
        const std::string name = entry->d_name;
        if (name.empty() || name == "." || name == "..") {
            continue;
        }
        const std::string child = path + "/" + name;
        struct stat st = {};
        if (lstat(child.c_str(), &st) != 0) {
            continue;
        }
        if (S_ISREG(st.st_mode)) {
            found = true;
            break;
        }
        if (S_ISDIR(st.st_mode) && depth > 0 && directory_has_regular(child, depth - 1)) {
            found = true;
            break;
        }
    }
    closedir(dir);
    return found;
}

bool read_file_limited(const std::string &path, std::string &out) {
    const int fd = open(path.c_str(), O_RDONLY);
    if (fd < 0) {
        return false;
    }
    struct stat st = {};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        static_cast<unsigned long long>(st.st_size) > kMaxCatalogFileBytes) {
        close(fd);
        return false;
    }
    out.clear();
    out.reserve(static_cast<size_t>(st.st_size));
    char buffer[4096];
    for (;;) {
        const ssize_t n = read(fd, buffer, sizeof(buffer));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return false;
        }
        if (n == 0) {
            break;
        }
        out.append(buffer, static_cast<size_t>(n));
        if (out.size() > kMaxCatalogFileBytes) {
            close(fd);
            return false;
        }
    }
    close(fd);
    return !out.empty();
}

/* Reads only a declaration JSON file to learn its installed version. */
bool decl_installed_version(const std::string &path, std::string &version) {
    version.clear();
    const int fd = open(path.c_str(), O_RDONLY);
    if (fd < 0) {
        return false;
    }
    struct stat st = {};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 8192) {
        close(fd);
        return false;
    }
    std::string data;
    data.resize(static_cast<size_t>(st.st_size));
    size_t done = 0;
    while (done < data.size()) {
        const ssize_t n = read(fd, data.data() + done, data.size() - done);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return false;
        }
        if (n == 0) {
            break;
        }
        done += static_cast<size_t>(n);
    }
    close(fd);
    if (done != data.size()) {
        return false;
    }
    DeclMod mod;
    std::string error;
    if (!parseDeclMod(data, mod, error)) {
        return false;
    }
    if (mod.version.size() > 32) {
        version = cap_utf8(mod.version, 32);
    } else {
        version = mod.version;
    }
    return !version.empty();
}

bool read_small_file(const std::string &path, size_t max_bytes, std::string &out) {
    out.clear();
    const int fd = open(path.c_str(), O_RDONLY);
    if (fd < 0) {
        return false;
    }
    struct stat st = {};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        static_cast<unsigned long long>(st.st_size) > max_bytes) {
        close(fd);
        return false;
    }
    out.resize(static_cast<size_t>(st.st_size));
    size_t done = 0;
    while (done < out.size()) {
        const ssize_t n = read(fd, out.data() + done, out.size() - done);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            out.clear();
            return false;
        }
        if (n == 0) {
            break;
        }
        done += static_cast<size_t>(n);
    }
    close(fd);
    if (done != out.size()) {
        out.clear();
        return false;
    }
    return true;
}

uint32_t pcm_crc32(const uint8_t *data, size_t size) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < size; i++) {
        crc ^= data[i];
        for (int bit = 0; bit < 8; bit++) {
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
        }
    }
    return ~crc;
}

uint32_t pcm_u32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t pcm_u64(const uint8_t *p) {
    return static_cast<uint64_t>(pcm_u32(p)) | (static_cast<uint64_t>(pcm_u32(p + 4)) << 32);
}

bool read_exact(int fd, uint8_t *out, size_t size) {
    size_t done = 0;
    while (done < size) {
        const ssize_t n = read(fd, out + done, size - done);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        done += static_cast<size_t>(n);
    }
    return true;
}

/* Lightweight rs-pcmod/1 header + manifest check for catalog state.  The
 * full package, blob hashes and imports are verified again by the PC-mod
 * planner/runtime before anything loads.  This only stops a renamed, corrupt
 * or mismatched package from showing INSTALLED for the wrong catalog id. */
bool pcm_manifest_matches_id(const std::string &path, const std::string &expected_id) {
#ifdef O_NOFOLLOW
    const int fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW);
#else
    const int fd = open(path.c_str(), O_RDONLY);
#endif
    if (fd < 0) {
        return false;
    }
    struct stat st = {};
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= static_cast<off_t>(kPcmHeaderBytes) &&
              static_cast<uint64_t>(st.st_size) <= kPcmMaxFileBytes;
    uint8_t header[kPcmHeaderBytes] = {};
    if (!ok || !read_exact(fd, header, sizeof header)) {
        close(fd);
        return false;
    }
    if (std::memcmp(header, "RSPCMOD1", 8) != 0) {
        close(fd);
        return false;
    }
    const uint32_t version = pcm_u32(header + 8);
    const uint32_t header_size = pcm_u32(header + 12);
    const uint64_t file_size = pcm_u64(header + 16);
    const uint64_t manifest_offset = pcm_u64(header + 24);
    const uint64_t manifest_size = pcm_u64(header + 32);
    const uint32_t manifest_crc = pcm_u32(header + 40);
    const uint32_t flags = pcm_u32(header + 44);
    if (version != 1u || header_size != kPcmHeaderBytes || manifest_offset != kPcmHeaderBytes || flags != 0u ||
        file_size != static_cast<uint64_t>(st.st_size) || manifest_size < 2u ||
        manifest_size > kPcmMaxManifestBytes || manifest_size > file_size - kPcmHeaderBytes) {
        close(fd);
        return false;
    }
    std::string manifest;
    manifest.resize(static_cast<size_t>(manifest_size));
    ok = read_exact(fd, reinterpret_cast<uint8_t *>(manifest.data()), manifest.size());
    struct stat after = {};
    if (ok && (fstat(fd, &after) != 0 || after.st_size != st.st_size)) {
        ok = false;
    }
    close(fd);
    if (!ok) {
        return false;
    }
    if (pcm_crc32(reinterpret_cast<const uint8_t *>(manifest.data()), manifest.size()) != manifest_crc) {
        return false;
    }
    JValue root;
    std::string error;
    JsonParser parser(manifest, kPcmMaxManifestBytes);
    if (!parser.parse(root, error) || root.type != JValue::Type::Object) {
        return false;
    }
    const JValue *format = root.find("format");
    const JValue *id = root.find("id");
    return format != nullptr && format->type == JValue::Type::String && format->str == "rs-pcmod/1" &&
           id != nullptr && id->type == JValue::Type::String && id->str == expected_id;
}

/* Reads the host-written installed stamp: schema, id, optional kind and version lines. */
bool installed_stamp_version(const std::string &path, const std::string &expected_id,
                             std::string &version, const char *expected_kind = nullptr) {
    version.clear();
    std::string data;
    if (!read_small_file(path, 512, data)) {
        return false;
    }
    bool schema_ok = false;
    bool id_ok = false;
    bool kind_ok = expected_kind == nullptr;
    std::string found;
    size_t pos = 0;
    while (pos <= data.size()) {
        size_t end = data.find('\n', pos);
        if (end == std::string::npos) {
            end = data.size();
        }
        std::string line = data.substr(pos, end - pos);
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
                id_ok = value == expected_id;
            } else if (key == "kind") {
                kind_ok = expected_kind == nullptr || value == expected_kind;
            } else if (key == "version") {
                found = value;
            }
        }
        if (end == data.size()) {
            break;
        }
        pos = end + 1;
    }
    if (!schema_ok || !id_ok || !kind_ok || found.empty()) {
        return false;
    }
    version = found.size() > 32 ? cap_utf8(found, 32) : found;
    return !version.empty();
}

/* Detects one catalog entry against the console folders. */
bool entry_installed(uint32_t kind, const std::string &id, const std::string &catalog_version,
                     const std::string &staged_dir, const std::string &mods_dir,
                     std::string &installed_version, uint32_t &state) {
    installed_version.clear();
    state = RS_CATALOG_STATE_AVAILABLE;
    bool installed = false;
    switch (kind) {
    case RS_CATALOG_KIND_DECL: {
        const std::string mod_path = mods_dir + "/" + id + ".json";
        if (regular_file(mod_path)) {
            installed = true;
            if (decl_installed_version(mod_path, installed_version) && installed_version != catalog_version) {
                state = RS_CATALOG_STATE_UPDATE;
            } else {
                state = RS_CATALOG_STATE_INSTALLED;
            }
        }
        break;
    }
    case RS_CATALOG_KIND_PCM:
        installed = regular_file(staged_dir + "/" + id + ".pcm");
        break;
    case RS_CATALOG_KIND_RSMOD:
        installed = regular_file(staged_dir + "/" + id + ".rsmod");
        break;
    case RS_CATALOG_KIND_VIMOD:
        /* Converted PC mods live in staged/<id>.pcm; raw VIModLoader trees
         * alone are not counted as installed. */
        if (pcm_manifest_matches_id(staged_dir + "/" + id + ".pcm", id) &&
            installed_stamp_version(staged_dir + "/" + id + ".installed", id, installed_version, "vimod")) {
            installed = true;
        }
        break;
    case RS_CATALOG_KIND_VEHICLE_PACK:
        if (directory_has_regular(staged_dir + "/" + id, 3)) {
            installed = true;
        } else if (installed_stamp_version(staged_dir + "/" + id + ".installed", id, installed_version,
                                           "vehicle_pack")) {
            installed = true;
        }
        break;
    default:
        break;
    }
    if (installed && state == RS_CATALOG_STATE_AVAILABLE) {
        if (!installed_version.empty() && installed_version != catalog_version) {
            state = RS_CATALOG_STATE_UPDATE;
        } else {
            state = RS_CATALOG_STATE_INSTALLED;
        }
    }
    return installed;
}

bool block_string(const uint8_t *block, size_t size, uint32_t off, size_t max_len, std::string &out) {
    out.clear();
    if (off == 0u || off >= size) {
        return false;
    }
    for (size_t n = 0; n <= max_len && off + n < size; n++) {
        const char c = static_cast<char>(block[off + n]);
        if (c == '\0') {
            return !out.empty();
        }
        out.push_back(c);
    }
    return false;
}

bool block_header_ok(const uint8_t *block, size_t size, uint32_t &total, uint32_t &count) {
    if (!block || size < RS_CATALOG_BLOCK_MIN_BYTES) {
        return false;
    }
    if (peek_u32(block, 0) != RS_CATALOG_BLOCK_MAGIC || peek_u32(block, 4) != RS_CATALOG_BLOCK_VERSION) {
        return false;
    }
    total = peek_u32(block, 8);
    count = peek_u32(block, 12);
    if (total < RS_CATALOG_BLOCK_MIN_BYTES || total > size || total > RS_CATALOG_BLOCK_MAX_BYTES ||
        count > RS_CATALOG_MAX) {
        return false;
    }
    return true;
}

void add_note(CatalogLoad &load, const std::string &text) {
    if (load.notes.size() < kMaxNotes) {
        load.notes.push_back(text);
    }
}

bool append_entry(std::vector<uint8_t> &block, uint32_t index, const CatalogEntry &entry,
                  uint32_t state, const std::string &installed_version, std::string &error) {
    const size_t start = block.size();
    const auto rollback = [&]() {
        block.resize(start);
        return false;
    };
    if (index >= RS_CATALOG_MAX) {
        error = "catalog entry limit reached";
        return false;
    }
    if (entry.name.size() > 80 || entry.version.size() > 32 || entry.author.size() > 64 ||
        entry.summary.size() > 240 || entry.runtime.size() > 32 || entry.needs.size() > 80 ||
        entry.source.size() > 240 || installed_version.size() > 32 || entry.id.size() > 32) {
        error = "entry string too long";
        return false;
    }
    const uint32_t id_off = append_string(block, entry.id);
    const uint32_t name_off = append_string(block, entry.name);
    const uint32_t author_off = append_string(block, entry.author);
    const uint32_t version_off = append_string(block, entry.version);
    const uint32_t summary_off = append_string(block, entry.summary);
    const uint32_t kind_off = append_string(block, entry.kind);
    const uint32_t runtime_off = append_string(block, entry.runtime);
    const uint32_t requires_off = append_string(block, entry.needs);
    const uint32_t source_off = append_string(block, entry.source);
    const uint32_t installed_version_off = append_string(block, installed_version);
    if (block.size() > RS_CATALOG_BLOCK_MAX_BYTES) {
        error = "catalog block is full";
        return rollback();
    }
    const size_t rec = RS_CATALOG_RECORDS_OFF + static_cast<size_t>(index) * RS_CATALOG_ENTRY_SIZE;
    write_u32(block, rec + 0, id_off);
    write_u32(block, rec + 4, name_off);
    write_u32(block, rec + 8, author_off);
    write_u32(block, rec + 12, version_off);
    write_u32(block, rec + 16, summary_off);
    write_u32(block, rec + 20, kind_off);
    write_u32(block, rec + 24, runtime_off);
    write_u32(block, rec + 28, requires_off);
    write_u32(block, rec + 32, source_off);
    write_u32(block, rec + 36, installed_version_off);
    write_u32(block, rec + 40, entry.kind_id);
    write_u32(block, rec + 44, state);
    write_u32(block, rec + 48, 0);
    write_u32(block, rec + 52, 0);
    write_u64(block, rec + 56, entry.size);
    write_u32(block, 8, static_cast<uint32_t>(block.size()));
    write_u32(block, 12, index + 1u);
    return true;
}

} // namespace

std::vector<uint8_t> emptyCatalogBlock(bool safeMode) {
    std::vector<uint8_t> block(RS_CATALOG_BLOCK_MIN_BYTES, 0);
    write_u32(block, 0, RS_CATALOG_BLOCK_MAGIC);
    write_u32(block, 4, RS_CATALOG_BLOCK_VERSION);
    write_u32(block, 8, static_cast<uint32_t>(block.size()));
    write_u32(block, 12, 0);
    write_u32(block, 16, safeMode ? RS_CATALOG_FLAG_SAFE_MODE : 0u);
    write_u32(block, 20, 0);
    return block;
}

CatalogLoad loadCatalog(const std::string &catalog_dir, const std::string &staged_dir,
                        const std::string &mods_dir, const std::string &mailbox_dir,
                        bool safeMode) {
    CatalogLoad result;
    result.block = emptyCatalogBlock(safeMode);

    DIR *handle = opendir(catalog_dir.c_str());
    if (!handle) {
        add_note(result, "catalog dir not found: " + catalog_dir);
        return result;
    }
    std::vector<std::string> files;
    while (const struct dirent *entry = readdir(handle)) {
        const std::string name = entry->d_name;
        if (name.empty() || name[0] == '.' || !ends_with(name, ".json")) {
            continue;
        }
        if (!regular_file(catalog_dir + "/" + name)) {
            continue;
        }
        files.push_back(name);
    }
    closedir(handle);
    std::sort(files.begin(), files.end());
    if (files.size() > kMaxCatalogFiles) {
        add_note(result, "too many catalog files; only the first 16 are read");
        files.resize(kMaxCatalogFiles);
    }

    for (const std::string &name : files) {
        const std::string path = catalog_dir + "/" + name;
        std::string data;
        if (!read_file_limited(path, data)) {
            add_note(result, name + ": not a regular file of 1..524288 bytes (skipped)");
            continue;
        }
        JValue root;
        std::string error;
        JsonParser parser(data);
        if (!parser.parse(root, error)) {
            add_note(result, name + ": invalid JSON: " + error + " (skipped)");
            continue;
        }
        if (root.type != JValue::Type::Object) {
            add_note(result, name + ": catalog root must be an object (skipped)");
            continue;
        }
        const JValue *schema = root.find("schema");
        const JValue *mods = root.find("mods");
        if (!schema || schema->type != JValue::Type::String ||
            schema->str != "rs-modbrowser-catalog/2") {
            add_note(result, name + ": schema must be rs-modbrowser-catalog/2 (skipped)");
            continue;
        }
        if (!mods || mods->type != JValue::Type::Array || mods->arr.size() > kMaxEntriesPerCatalog) {
            add_note(result, name + ": mods must be an array of at most 512 entries (skipped)");
            continue;
        }
        result.catalogs++;
        for (size_t i = 0; i < mods->arr.size(); i++) {
            CatalogEntry entry;
            std::string entry_error;
            if (!parse_entry(mods->arr[i], entry, entry_error)) {
                result.skipped++;
                add_note(result, name + " entry: " + entry_error + " (skipped)");
                continue;
            }
            bool duplicate = false;
            for (const std::string &seen : result.ids) {
                if (seen == entry.id) {
                    duplicate = true;
                    break;
                }
            }
            if (duplicate) {
                result.skipped++;
                add_note(result, name + ": duplicate id " + entry.id + " (skipped)");
                continue;
            }
            if (result.entries >= RS_CATALOG_MAX) {
                result.skipped++;
                add_note(result, name + ": catalog entry limit reached (skipped)");
                continue;
            }

            std::string installed_version;
            uint32_t state = RS_CATALOG_STATE_AVAILABLE;
            const bool installed = entry_installed(entry.kind_id, entry.id, entry.version, staged_dir,
                                                   mods_dir, installed_version, state);
            if (!installed && hasStageRequest(mailbox_dir, entry.id)) {
                state = RS_CATALOG_STATE_QUEUED;
            }

            std::string block_error;
            if (!append_entry(result.block, result.entries, entry, state, installed_version, block_error)) {
                result.skipped++;
                add_note(result, name + " entry " + entry.id + ": " + block_error + " (skipped)");
                continue;
            }
            result.ids.push_back(entry.id);
            result.entries++;
        }
    }
    return result;
}

uint32_t checkQueuedCatalogUpdates(const uint8_t *block, size_t size,
                                   const std::string &staged_dir,
                                   const std::string &mods_dir,
                                   const std::string &mailbox_dir,
                                   std::vector<CatalogStateChange> &changes) {
    changes.clear();
    uint32_t total = 0;
    uint32_t count = 0;
    if (!block_header_ok(block, size, total, count)) {
        return 0;
    }
    for (uint32_t i = 0; i < count; i++) {
        const size_t rec = RS_CATALOG_RECORDS_OFF + static_cast<size_t>(i) * RS_CATALOG_ENTRY_SIZE;
        if (rec + RS_CATALOG_ENTRY_SIZE > total) {
            break;
        }
        if (peek_u32(block, rec + 44) != RS_CATALOG_STATE_QUEUED) {
            continue;
        }
        const uint32_t kind = peek_u32(block, rec + 40);
        if (kind > RS_CATALOG_KIND_VEHICLE_PACK) {
            continue;
        }
        std::string id;
        std::string version;
        if (!block_string(block, total, peek_u32(block, rec + 0), 32, id) ||
            !block_string(block, total, peek_u32(block, rec + 12), 32, version)) {
            continue;
        }
        std::string installed_version;
        uint32_t state = RS_CATALOG_STATE_AVAILABLE;
        const bool installed = entry_installed(kind, id, version, staged_dir, mods_dir,
                                               installed_version, state);
        if (!installed) {
            if (hasStageRequest(mailbox_dir, id)) {
                continue;
            }
            state = RS_CATALOG_STATE_AVAILABLE;
        }
        if (state != RS_CATALOG_STATE_QUEUED) {
            changes.push_back(CatalogStateChange{i, RS_CATALOG_STATE_QUEUED, state});
        }
    }
    return static_cast<uint32_t>(changes.size());
}

bool setCatalogEntryState(std::vector<uint8_t> &block, uint32_t index, uint32_t state) {
    uint32_t total = 0;
    uint32_t count = 0;
    if (!block_header_ok(block.data(), block.size(), total, count) || index >= count ||
        state > RS_CATALOG_STATE_UPDATE) {
        return false;
    }
    const size_t rec = RS_CATALOG_RECORDS_OFF + static_cast<size_t>(index) * RS_CATALOG_ENTRY_SIZE;
    if (rec + RS_CATALOG_ENTRY_SIZE > block.size()) {
        return false;
    }
    write_u32(block, rec + 44, state);
    return true;
}

bool setCatalogEntryStateById(std::vector<uint8_t> &block, const std::string &id, uint32_t state,
                              uint32_t &index) {
    uint32_t total = 0;
    uint32_t count = 0;
    if (!block_header_ok(block.data(), block.size(), total, count) || state > RS_CATALOG_STATE_UPDATE) {
        return false;
    }
    for (uint32_t i = 0; i < count; i++) {
        const size_t rec = RS_CATALOG_RECORDS_OFF + static_cast<size_t>(i) * RS_CATALOG_ENTRY_SIZE;
        if (rec + RS_CATALOG_ENTRY_SIZE > total) {
            break;
        }
        std::string entry_id;
        if (block_string(block.data(), total, peek_u32(block.data(), rec + 0), 32, entry_id) &&
            entry_id == id) {
            write_u32(block, rec + 44, state);
            index = i;
            return true;
        }
    }
    return false;
}

} // namespace rs
