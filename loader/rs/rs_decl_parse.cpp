/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "rs/rs_decl_parse.hpp"

#include <cerrno>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <utility>

#include "rs_api.h"
#include "rs_decl_calls.h"

namespace rs {

namespace {

constexpr size_t kMaxJsonBytes = 8192;
constexpr size_t kMaxDepth = 16;
constexpr double kMaxFloatMagnitude = 1.0e9;

bool fail(std::string &error, const char *message) {
    error = message;
    return false;
}

bool valid_id(const std::string &s, size_t min_len, size_t max_len) {
    if (s.size() < min_len || s.size() > max_len) {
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
    explicit JsonParser(const std::string &data) : data_(data) {}

    bool parse(JValue &out, std::string &error) {
        if (data_.size() > kMaxJsonBytes) {
            return fail(error, "file too large");
        }
        if (data_.size() >= 3 && static_cast<unsigned char>(data_[0]) == 0xEF &&
            static_cast<unsigned char>(data_[1]) == 0xBB &&
            static_cast<unsigned char>(data_[2]) == 0xBF) {
            return fail(error, "UTF-8 BOM is not allowed");
        }
        skip_ws();
        if (!parseValue(out, 0, error)) {
            return false;
        }
        skip_ws();
        if (pos_ != data_.size()) {
            return fail(error, "trailing characters after JSON value");
        }
        return true;
    }

  private:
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
            return fail(error, "JSON nesting too deep");
        }
        skip_ws();
        if (pos_ >= data_.size()) {
            return fail(error, "unexpected end of JSON");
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
        return fail(error, "unexpected character in JSON");
    }

    bool parseLiteral(const char *text, JValue &out, JValue::Type type, bool b,
                      std::string &error) {
        const size_t n = std::strlen(text);
        if (data_.compare(pos_, n, text) != 0) {
            return fail(error, "bad JSON literal");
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
        pos_++; /* { */
        skip_ws();
        if (pos_ < data_.size() && data_[pos_] == '}') {
            pos_++;
            return true;
        }
        for (;;) {
            skip_ws();
            if (pos_ >= data_.size() || data_[pos_] != '"') {
                return fail(error, "object key must be a string");
            }
            std::string key;
            if (!parseString(key, error)) {
                return false;
            }
            for (const auto &entry : out.obj) {
                if (entry.first == key) {
                    return fail(error, "duplicate object key");
                }
            }
            skip_ws();
            if (pos_ >= data_.size() || data_[pos_] != ':') {
                return fail(error, "missing colon after object key");
            }
            pos_++;
            JValue value;
            if (!parseValue(value, depth + 1, error)) {
                return false;
            }
            out.obj.emplace_back(std::move(key), std::move(value));
            skip_ws();
            if (pos_ >= data_.size()) {
                return fail(error, "unterminated object");
            }
            if (data_[pos_] == '}') {
                pos_++;
                return true;
            }
            if (data_[pos_] != ',') {
                return fail(error, "expected ',' or '}' in object");
            }
            pos_++;
        }
    }

    bool parseArray(JValue &out, size_t depth, std::string &error) {
        out = JValue{};
        out.type = JValue::Type::Array;
        pos_++; /* [ */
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
                return fail(error, "unterminated array");
            }
            if (data_[pos_] == ']') {
                pos_++;
                return true;
            }
            if (data_[pos_] != ',') {
                return fail(error, "expected ',' or ']' in array");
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
            return fail(error, "short \\u escape");
        }
        unsigned int value = 0;
        for (int i = 0; i < 4; i++) {
            const int d = hex_digit(data_[pos_ + static_cast<size_t>(i)]);
            if (d < 0) {
                return fail(error, "bad \\u escape");
            }
            value = (value << 4) | static_cast<unsigned int>(d);
        }
        pos_ += 4;
        out = value;
        return true;
    }

    bool parseString(std::string &out, std::string &error) {
        if (pos_ >= data_.size() || data_[pos_] != '"') {
            return fail(error, "string expected");
        }
        pos_++;
        out.clear();
        while (pos_ < data_.size()) {
            const unsigned char c = static_cast<unsigned char>(data_[pos_++]);
            if (c == '"') {
                if (!utf8_valid(out)) {
                    return fail(error, "invalid UTF-8 in string");
                }
                return true;
            }
            if (c < 0x20u) {
                return fail(error, "control character in string");
            }
            if (c != '\\') {
                out.push_back(static_cast<char>(c));
                continue;
            }
            if (pos_ >= data_.size()) {
                return fail(error, "unterminated escape");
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
                    if (pos_ + 2 > data_.size() || data_[pos_] != '\\' ||
                        data_[pos_ + 1] != 'u') {
                        return fail(error, "lone high surrogate");
                    }
                    pos_ += 2;
                    unsigned int low = 0;
                    if (!parseHex4(low, error) || low < 0xDC00u || low > 0xDFFFu) {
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

    bool parseNumber(JValue &out, std::string &error) {
        const size_t start = pos_;
        if (data_[pos_] == '-') {
            pos_++;
        }
        if (pos_ >= data_.size()) {
            return fail(error, "bad number");
        }
        if (data_[pos_] == '0') {
            pos_++;
            if (pos_ < data_.size() && data_[pos_] >= '0' && data_[pos_] <= '9') {
                return fail(error, "leading zero in number");
            }
        } else if (data_[pos_] >= '1' && data_[pos_] <= '9') {
            while (pos_ < data_.size() && data_[pos_] >= '0' && data_[pos_] <= '9') {
                pos_++;
            }
        } else {
            return fail(error, "bad number");
        }
        bool integer = true;
        if (pos_ < data_.size() && data_[pos_] == '.') {
            integer = false;
            pos_++;
            if (pos_ >= data_.size() || data_[pos_] < '0' || data_[pos_] > '9') {
                return fail(error, "bad fraction");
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
                return fail(error, "bad exponent");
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
                return fail(error, "integer out of range");
            }
            out.i = static_cast<int64_t>(v);
            out.num = static_cast<double>(v);
        } else {
            errno = 0;
            char *end = nullptr;
            const double v = std::strtod(token.c_str(), &end);
            if (errno == ERANGE || !end || *end != '\0' || !std::isfinite(v)) {
                return fail(error, "number out of range");
            }
            out.num = v;
        }
        return true;
    }

    const std::string &data_;
    size_t pos_ = 0;
};

bool check_keys(const JValue &obj, std::initializer_list<const char *> allowed,
                std::string &error) {
    if (obj.type != JValue::Type::Object) {
        return fail(error, "object expected");
    }
    for (const auto &entry : obj.obj) {
        bool ok = false;
        for (const char *name : allowed) {
            if (entry.first == name) {
                ok = true;
                break;
            }
        }
        if (!ok) {
            return fail(error, "unknown field");
        }
    }
    return true;
}

bool get_string(const JValue &v, size_t max_len, bool allow_empty, std::string &out,
                std::string &error) {
    if (v.type != JValue::Type::String) {
        return fail(error, "string expected");
    }
    if (v.str.size() > max_len || (!allow_empty && v.str.empty())) {
        return fail(error, "string length out of range");
    }
    out = v.str;
    return true;
}

uint32_t capability_bit(const std::string &name, bool &known) {
    known = true;
    if (name == "player") {
        return RS_CAP_PLAYER;
    }
    if (name == "vehicle") {
        return RS_CAP_VEHICLE;
    }
    if (name == "world") {
        return RS_CAP_WORLD;
    }
    if (name == "ui") {
        return RS_CAP_UI;
    }
    if (name == "config") {
        return RS_CAP_CONFIG;
    }
    known = false;
    return 0;
}

bool arg_type_matches_config(uint32_t target, uint32_t cfg_type) {
    if (target == RS_DECL_TYPE_BOOL) {
        return cfg_type == RS_DECL_CFG_BOOL;
    }
    if (target == RS_DECL_TYPE_INT) {
        return cfg_type == RS_DECL_CFG_INT || cfg_type == RS_DECL_CFG_CHOICE;
    }
    if (target == RS_DECL_TYPE_FLOAT) {
        return cfg_type == RS_DECL_CFG_INT || cfg_type == RS_DECL_CFG_FLOAT;
    }
    if (target == RS_DECL_TYPE_STRING) {
        return cfg_type == RS_DECL_CFG_CHOICE;
    }
    return false;
}

bool range_ok(const RsDeclCallSpec *spec, uint32_t arg, double value) {
    if (spec->has_min[arg] != 0u && value < spec->minv[arg]) {
        return false;
    }
    if (spec->has_max[arg] != 0u && value > spec->maxv[arg]) {
        return false;
    }
    return true;
}

bool parseConfig(const JValue &value, DeclConfig &out, std::string &error) {
    if (!check_keys(value, {"key", "type", "default", "min", "max", "step", "choices"}, error)) {
        return false;
    }
    const JValue *key = value.find("key");
    const JValue *type = value.find("type");
    const JValue *def = value.find("default");
    if (!key || !type || !def) {
        return fail(error, "config needs key, type and default");
    }
    if (!get_string(*key, 32, false, out.key, error) || !valid_id(out.key, 2, 32)) {
        return fail(error, "bad config key");
    }
    std::string type_name;
    if (!get_string(*type, 8, false, type_name, error)) {
        return false;
    }
    const JValue *minv = value.find("min");
    const JValue *maxv = value.find("max");
    const JValue *step = value.find("step");
    const JValue *choices = value.find("choices");
    if (type_name == "bool") {
        if (def->type != JValue::Type::Bool) {
            return fail(error, "bool config default must be true or false");
        }
        if (minv || maxv || step || choices) {
            return fail(error, "bool config takes no range or choices");
        }
        out.type = RS_DECL_CFG_BOOL;
        out.b = def->b;
        out.def = def->b ? 1.0 : 0.0;
        return true;
    }
    if (type_name == "int") {
        if (def->type != JValue::Type::Number || !def->is_int || def->i < INT32_MIN ||
            def->i > INT32_MAX) {
            return fail(error, "int config default must be a 32-bit integer");
        }
        if (choices) {
            return fail(error, "int config takes no choices");
        }
        out.type = RS_DECL_CFG_INT;
        out.i = static_cast<int32_t>(def->i);
        out.def = static_cast<double>(def->i);
        double lo = static_cast<double>(INT32_MIN);
        double hi = static_cast<double>(INT32_MAX);
        if (minv) {
            if (minv->type != JValue::Type::Number || !minv->is_int || minv->i < INT32_MIN ||
                minv->i > INT32_MAX) {
                return fail(error, "int config min is out of range");
            }
            out.flags |= RS_DECL_CFG_FLAG_HAS_MIN;
            out.minv = static_cast<double>(minv->i);
            lo = out.minv;
        }
        if (maxv) {
            if (maxv->type != JValue::Type::Number || !maxv->is_int || maxv->i < INT32_MIN ||
                maxv->i > INT32_MAX) {
                return fail(error, "int config max is out of range");
            }
            out.flags |= RS_DECL_CFG_FLAG_HAS_MAX;
            out.maxv = static_cast<double>(maxv->i);
            hi = out.maxv;
        }
        if (step) {
            if (step->type != JValue::Type::Number || !step->is_int || step->i < 1 ||
                step->i > INT32_MAX) {
                return fail(error, "int config step must be a positive integer");
            }
            out.flags |= RS_DECL_CFG_FLAG_HAS_STEP;
            out.step = static_cast<double>(step->i);
        }
        if (lo > hi) {
            return fail(error, "config min > max");
        }
        if (out.def < lo || out.def > hi) {
            return fail(error, "config default outside min/max");
        }
        return true;
    }
    if (type_name == "float") {
        if (def->type != JValue::Type::Number) {
            return fail(error, "float config default must be a number");
        }
        if (choices) {
            return fail(error, "float config takes no choices");
        }
        out.type = RS_DECL_CFG_FLOAT;
        const double d = def->is_int ? static_cast<double>(def->i) : def->num;
        if (!std::isfinite(d) || std::fabs(d) > kMaxFloatMagnitude) {
            return fail(error, "float config default out of range");
        }
        out.def = d;
        out.f = static_cast<float>(d);
        double lo = -kMaxFloatMagnitude;
        double hi = kMaxFloatMagnitude;
        if (minv) {
            if (minv->type != JValue::Type::Number) {
                return fail(error, "float config min must be a number");
            }
            out.flags |= RS_DECL_CFG_FLAG_HAS_MIN;
            out.minv = minv->is_int ? static_cast<double>(minv->i) : minv->num;
            if (!std::isfinite(out.minv) || std::fabs(out.minv) > kMaxFloatMagnitude) {
                return fail(error, "float config min out of range");
            }
            lo = out.minv;
        }
        if (maxv) {
            if (maxv->type != JValue::Type::Number) {
                return fail(error, "float config max must be a number");
            }
            out.flags |= RS_DECL_CFG_FLAG_HAS_MAX;
            out.maxv = maxv->is_int ? static_cast<double>(maxv->i) : maxv->num;
            if (!std::isfinite(out.maxv) || std::fabs(out.maxv) > kMaxFloatMagnitude) {
                return fail(error, "float config max out of range");
            }
            hi = out.maxv;
        }
        if (step) {
            if (step->type != JValue::Type::Number) {
                return fail(error, "float config step must be a number");
            }
            out.flags |= RS_DECL_CFG_FLAG_HAS_STEP;
            out.step = step->is_int ? static_cast<double>(step->i) : step->num;
            if (!std::isfinite(out.step) || !(out.step > 0.0) || out.step > kMaxFloatMagnitude) {
                return fail(error, "float config step must be positive");
            }
        }
        if (lo > hi || out.def < lo || out.def > hi) {
            return fail(error, "float config default outside min/max");
        }
        return true;
    }
    if (type_name == "choice") {
        if (minv || maxv || step) {
            return fail(error, "choice config takes no min, max or step");
        }
        if (!choices || choices->type != JValue::Type::Array || choices->arr.size() < 2 ||
            choices->arr.size() > RS_DECL_MAX_CHOICES) {
            return fail(error, "choice config needs 2..16 choices");
        }
        out.type = RS_DECL_CFG_CHOICE;
        for (size_t i = 0; i < choices->arr.size(); i++) {
            std::string choice;
            if (!get_string(choices->arr[i], 64, false, choice, error)) {
                return false;
            }
            for (const std::string &prev : out.choices) {
                if (prev == choice) {
                    return fail(error, "duplicate choice string");
                }
            }
            out.choices.push_back(std::move(choice));
        }
        std::string def_name;
        if (!get_string(*def, 64, false, def_name, error)) {
            return false;
        }
        bool found = false;
        for (size_t i = 0; i < out.choices.size(); i++) {
            if (out.choices[i] == def_name) {
                out.choice = static_cast<uint32_t>(i);
                out.def = static_cast<double>(i);
                found = true;
                break;
            }
        }
        if (!found) {
            return fail(error, "choice config default is not in choices");
        }
        return true;
    }
    return fail(error, "unknown config type");
}

bool is_string(const JValue *v, const char *text) {
    return v && v->type == JValue::Type::String && v->str == text;
}

} // namespace

bool parseDeclMod(const std::string &data, DeclMod &out, std::string &error) {
    error.clear();
    out = DeclMod{};
    JValue root;
    JsonParser parser(data);
    if (!parser.parse(root, error)) {
        return false;
    }
    if (!check_keys(root, {"format", "id", "name", "version", "author", "capabilities", "config",
                           "page"},
                    error)) {
        return false;
    }
    const JValue *format = root.find("format");
    const JValue *id = root.find("id");
    const JValue *name = root.find("name");
    const JValue *version = root.find("version");
    const JValue *author = root.find("author");
    const JValue *caps = root.find("capabilities");
    const JValue *configs = root.find("config");
    const JValue *page = root.find("page");
    if (!format || !id || !name || !version || !author || !caps || !page) {
        return fail(error, "missing required field");
    }
    if (!is_string(format, "rs-mod-decl/1")) {
        return fail(error, "format must be rs-mod-decl/1");
    }
    if (!get_string(*id, 32, false, out.id, error) || !valid_id(out.id, 2, 32)) {
        return fail(error, "bad mod id");
    }
    if (!get_string(*name, 64, false, out.name, error) ||
        !get_string(*version, 32, false, out.version, error) ||
        !get_string(*author, 64, false, out.author, error)) {
        return false;
    }
    if (caps->type != JValue::Type::Array || caps->arr.size() > 5) {
        return fail(error, "capabilities must be a small array");
    }
    for (const JValue &cap : caps->arr) {
        if (cap.type != JValue::Type::String) {
            return fail(error, "capability must be a string");
        }
        bool known = false;
        const uint32_t bit = capability_bit(cap.str, known);
        if (!known) {
            return fail(error, "unknown capability");
        }
        if ((out.capabilities & bit) != 0u) {
            return fail(error, "duplicate capability");
        }
        out.capabilities |= bit;
    }
    if (configs) {
        if (configs->type != JValue::Type::Array || configs->arr.size() > RS_DECL_MAX_CONFIGS) {
            return fail(error, "config must be an array of at most 16 entries");
        }
        for (const JValue &entry : configs->arr) {
            DeclConfig cfg;
            if (!parseConfig(entry, cfg, error)) {
                return false;
            }
            for (const DeclConfig &prev : out.configs) {
                if (prev.key == cfg.key) {
                    return fail(error, "duplicate config key");
                }
            }
            out.configs.push_back(std::move(cfg));
        }
    }
    if (page->type != JValue::Type::Object || !check_keys(*page, {"title", "items"}, error)) {
        return false;
    }
    const JValue *title = page->find("title");
    const JValue *items = page->find("items");
    if (!title || !items) {
        return fail(error, "page needs title and items");
    }
    std::string page_title;
    if (!get_string(*title, 64, false, page_title, error)) {
        return false;
    }
    if (items->type != JValue::Type::Array || items->arr.size() > RS_DECL_MAX_ITEMS) {
        return fail(error, "page items must be an array of at most 32 entries");
    }
    uint32_t total_actions = 0;
    uint32_t total_args = 0;
    for (const JValue &item_value : items->arr) {
        if (!check_keys(item_value, {"type", "id", "label", "text", "config", "actions"}, error)) {
            return false;
        }
        const JValue *type = item_value.find("type");
        const JValue *item_id = item_value.find("id");
        const JValue *label = item_value.find("label");
        const JValue *text = item_value.find("text");
        const JValue *config = item_value.find("config");
        const JValue *actions = item_value.find("actions");
        if (!type || !item_id || !label) {
            return fail(error, "item needs type, id and label");
        }
        DeclItem item;
        std::string type_name;
        if (!get_string(*type, 16, false, type_name, error)) {
            return false;
        }
        if (type_name == "toggle") {
            item.type = RS_DECL_ITEM_TOGGLE;
        } else if (type_name == "number") {
            item.type = RS_DECL_ITEM_NUMBER;
        } else if (type_name == "choice") {
            item.type = RS_DECL_ITEM_CHOICE;
        } else if (type_name == "action") {
            item.type = RS_DECL_ITEM_ACTION;
        } else if (type_name == "info") {
            item.type = RS_DECL_ITEM_INFO;
        } else {
            return fail(error, "unknown item type");
        }
        if (!get_string(*item_id, 32, false, item.id, error) || !valid_id(item.id, 2, 32)) {
            return fail(error, "bad item id");
        }
        for (const DeclItem &prev : out.items) {
            if (prev.id == item.id) {
                return fail(error, "duplicate item id");
            }
        }
        if (!get_string(*label, 64, false, item.label, error)) {
            return false;
        }
        if (item.type == RS_DECL_ITEM_INFO) {
            if (!text || config || (actions && (!actions->arr.empty()))) {
                return fail(error, "info item takes text and no config or actions");
            }
            if (!get_string(*text, 512, true, item.text, error)) {
                return false;
            }
        } else {
            if (text) {
                return fail(error, "text is only for info items");
            }
            if (item.type == RS_DECL_ITEM_ACTION) {
                if (config) {
                    return fail(error, "action item takes no config");
                }
            } else {
                if (!config) {
                    return fail(error, "item needs a config key");
                }
                if (!get_string(*config, 32, false, item.config, error) ||
                    !valid_id(item.config, 2, 32)) {
                    return fail(error, "bad item config key");
                }
                const DeclConfig *found = nullptr;
                for (const DeclConfig &cfg : out.configs) {
                    if (cfg.key == item.config) {
                        found = &cfg;
                        break;
                    }
                }
                if (!found) {
                    return fail(error, "item config key not found");
                }
                if ((item.type == RS_DECL_ITEM_TOGGLE && found->type != RS_DECL_CFG_BOOL) ||
                    (item.type == RS_DECL_ITEM_NUMBER && found->type != RS_DECL_CFG_INT &&
                     found->type != RS_DECL_CFG_FLOAT) ||
                    (item.type == RS_DECL_ITEM_CHOICE && found->type != RS_DECL_CFG_CHOICE)) {
                    return fail(error, "item config type mismatch");
                }
            }
        }
        if (actions) {
            if (actions->type != JValue::Type::Array || actions->arr.size() > 8) {
                return fail(error, "actions must be an array of at most 8 entries");
            }
        }
        const size_t action_count = actions ? actions->arr.size() : 0;
        if (item.type == RS_DECL_ITEM_ACTION && action_count == 0) {
            return fail(error, "action item needs at least one action");
        }
        for (const JValue &action_value : actions ? actions->arr : std::vector<JValue>{}) {
            /* unreachable when actions is absent: the loop body runs 0 times */
            if (!check_keys(action_value, {"call", "args"}, error)) {
                return false;
            }
            const JValue *call = action_value.find("call");
            const JValue *args = action_value.find("args");
            if (!call) {
                return fail(error, "action needs call");
            }
            std::string call_name;
            if (!get_string(*call, 64, false, call_name, error)) {
                return false;
            }
            const uint32_t call_id = rs_decl_call_find(call_name.c_str());
            const RsDeclCallSpec *spec = rs_decl_call_spec(call_id);
            if (!spec) {
                return fail(error, "unknown call");
            }
            if ((out.capabilities & spec->capability) == 0u) {
                return fail(error, "call capability not declared");
            }
            if (args && args->type != JValue::Type::Array) {
                return fail(error, "args must be an array");
            }
            const size_t arg_count = args ? args->arr.size() : 0;
            if (arg_count != spec->arg_count) {
                return fail(error, "wrong number of args");
            }
            DeclAction action;
            action.call_id = call_id;
            action.call = call_name;
            for (size_t k = 0; k < arg_count; k++) {
                const JValue &arg = args->arr[k];
                const uint32_t target = spec->arg_types[k];
                DeclArg out_arg;
                if (arg.type == JValue::Type::String) {
                    if (arg.str == "$value") {
                        if (item.type == RS_DECL_ITEM_TOGGLE) {
                            if (target != RS_DECL_TYPE_BOOL) {
                                return fail(error, "$value type mismatch");
                            }
                        } else if (item.type == RS_DECL_ITEM_NUMBER) {
                            const DeclConfig *found = nullptr;
                            for (const DeclConfig &cfg : out.configs) {
                                if (cfg.key == item.config) {
                                    found = &cfg;
                                    break;
                                }
                            }
                            if (!found ||
                                (found->type == RS_DECL_CFG_INT && target != RS_DECL_TYPE_INT) ||
                                (found->type == RS_DECL_CFG_FLOAT &&
                                 target != RS_DECL_TYPE_FLOAT)) {
                                return fail(error, "$value type mismatch");
                            }
                        } else {
                            return fail(error, "$value is only for toggle and number items");
                        }
                        out_arg.kind = RS_DECL_ARG_VALUE;
                    } else {
                        if (target != RS_DECL_TYPE_STRING || arg.str.size() > RS_MAX_TEXT_BYTES) {
                            return fail(error, "string arg type or length mismatch");
                        }
                        out_arg.kind = RS_DECL_ARG_STRING;
                        out_arg.text = arg.str;
                    }
                } else if (arg.type == JValue::Type::Object) {
                    if (arg.obj.size() != 1 || arg.obj[0].first != "config" ||
                        arg.obj[0].second.type != JValue::Type::String) {
                        return fail(error, "object arg must be {\"config\": \"key\"}");
                    }
                    const std::string &key = arg.obj[0].second.str;
                    const DeclConfig *found = nullptr;
                    for (const DeclConfig &cfg : out.configs) {
                        if (cfg.key == key) {
                            found = &cfg;
                            break;
                        }
                    }
                    if (!found || !arg_type_matches_config(target, found->type)) {
                        return fail(error, "config arg key or type mismatch");
                    }
                    out_arg.kind = RS_DECL_ARG_CONFIG;
                    out_arg.text = key;
                } else if (arg.type == JValue::Type::Bool) {
                    if (target != RS_DECL_TYPE_BOOL) {
                        return fail(error, "bool arg type mismatch");
                    }
                    out_arg.kind = RS_DECL_ARG_BOOL;
                    out_arg.num = arg.b ? 1.0 : 0.0;
                } else if (arg.type == JValue::Type::Number) {
                    const double value = arg.is_int ? static_cast<double>(arg.i) : arg.num;
                    if (arg.is_int && (target == RS_DECL_TYPE_INT || target == RS_DECL_TYPE_FLOAT)) {
                        if (!range_ok(spec, k, value)) {
                            return fail(error, "int arg out of range");
                        }
                        out_arg.kind = RS_DECL_ARG_INT;
                        out_arg.num = value;
                    } else if (target == RS_DECL_TYPE_FLOAT && std::isfinite(value) &&
                               range_ok(spec, k, value)) {
                        out_arg.kind = RS_DECL_ARG_FLOAT;
                        out_arg.num = value;
                    } else {
                        return fail(error, "number arg type or range mismatch");
                    }
                } else {
                    return fail(error, "unsupported arg value");
                }
                action.args.push_back(std::move(out_arg));
                total_args++;
            }
            total_actions++;
            item.actions.push_back(std::move(action));
        }
        out.items.push_back(std::move(item));
    }
    if (total_actions > RS_DECL_MAX_ACTIONS || total_args > RS_DECL_MAX_ARGS) {
        return fail(error, "mod exceeds action or argument limit");
    }
    return true;
}

namespace {

void write_u32(std::vector<uint8_t> &block, size_t off, uint32_t v) {
    block[off + 0] = static_cast<uint8_t>(v & 0xffu);
    block[off + 1] = static_cast<uint8_t>((v >> 8) & 0xffu);
    block[off + 2] = static_cast<uint8_t>((v >> 16) & 0xffu);
    block[off + 3] = static_cast<uint8_t>((v >> 24) & 0xffu);
}

void write_f64(std::vector<uint8_t> &block, size_t off, double v) {
    uint64_t bits = 0;
    std::memcpy(&bits, &v, sizeof(bits));
    for (size_t i = 0; i < 8; i++) {
        block[off + i] = static_cast<uint8_t>((bits >> (8u * i)) & 0xffu);
    }
}

void align_to(std::vector<uint8_t> &block, size_t align) {
    while (block.size() % align != 0) {
        block.push_back(0);
    }
}

uint32_t append_string(std::vector<uint8_t> &block, const std::string &text) {
    const uint32_t off = static_cast<uint32_t>(block.size());
    block.insert(block.end(), text.begin(), text.end());
    block.push_back(0);
    return off;
}

} // namespace

void initModsBlock(std::vector<uint8_t> &block, bool safeMode) {
    block.assign(RS_MODS_BLOCK_MIN_BYTES, 0);
    write_u32(block, 0, RS_MODS_BLOCK_MAGIC);
    write_u32(block, 4, RS_MODS_BLOCK_VERSION);
    write_u32(block, 8, static_cast<uint32_t>(block.size()));
    write_u32(block, 12, 0);
    write_u32(block, 16, safeMode ? RS_MODS_FLAG_SAFE_MODE : 0u);
    write_u32(block, 20, 0);
}

bool appendDeclModToBlock(std::vector<uint8_t> &block, const DeclMod &mod, uint32_t index,
                          std::string &error) {
    if (block.size() < RS_MODS_BLOCK_MIN_BYTES || index >= RS_MODS_MAX) {
        return fail(error, "bad block or mod index");
    }
    const size_t start = block.size();
    const auto rollback = [&]() {
        block.resize(start);
        return false;
    };
    if (mod.configs.size() > RS_DECL_MAX_CONFIGS || mod.items.size() > RS_DECL_MAX_ITEMS) {
        error = "mod record limit";
        return rollback();
    }
    uint32_t action_count = 0;
    uint32_t arg_count = 0;
    for (const DeclItem &item : mod.items) {
        action_count += static_cast<uint32_t>(item.actions.size());
        for (const DeclAction &action : item.actions) {
            arg_count += static_cast<uint32_t>(action.args.size());
        }
    }
    if (action_count > RS_DECL_MAX_ACTIONS || arg_count > RS_DECL_MAX_ARGS) {
        error = "mod action/arg limit";
        return rollback();
    }

    align_to(block, 8);
    const uint32_t config_off = static_cast<uint32_t>(block.size());
    block.resize(block.size() + mod.configs.size() * sizeof(RsDeclConfigRecord));
    for (size_t i = 0; i < mod.configs.size(); i++) {
        const DeclConfig &cfg = mod.configs[i];
        const size_t rec = config_off + i * sizeof(RsDeclConfigRecord);
        const uint32_t key_off = append_string(block, cfg.key);
        uint32_t choices_off = 0;
        if (cfg.type == RS_DECL_CFG_CHOICE) {
            align_to(block, 4);
            choices_off = static_cast<uint32_t>(block.size());
            const size_t arr = block.size();
            block.resize(block.size() + cfg.choices.size() * 4u);
            for (size_t c = 0; c < cfg.choices.size(); c++) {
                write_u32(block, arr + c * 4u, append_string(block, cfg.choices[c]));
            }
        }
        write_u32(block, rec + 0, key_off);
        write_u32(block, rec + 4, cfg.type);
        write_u32(block, rec + 8, cfg.flags);
        write_u32(block, rec + 12, static_cast<uint32_t>(cfg.choices.size()));
        write_u32(block, rec + 16, choices_off);
        write_u32(block, rec + 20, 0);
        write_f64(block, rec + 24, cfg.def);
        write_f64(block, rec + 32, cfg.minv);
        write_f64(block, rec + 40, cfg.maxv);
        write_f64(block, rec + 48, cfg.step);
    }

    align_to(block, 8);
    const uint32_t item_off = static_cast<uint32_t>(block.size());
    block.resize(block.size() + mod.items.size() * sizeof(RsDeclItemRecord));
    align_to(block, 8);
    const uint32_t action_off = static_cast<uint32_t>(block.size());
    block.resize(block.size() + action_count * sizeof(RsDeclActionRecord));
    align_to(block, 8);
    const uint32_t arg_off = static_cast<uint32_t>(block.size());
    block.resize(block.size() + arg_count * sizeof(RsDeclArgRecord));

    uint32_t action_cursor = 0;
    uint32_t arg_cursor = 0;
    for (size_t it = 0; it < mod.items.size(); it++) {
        const DeclItem &item = mod.items[it];
        const size_t item_rec = item_off + it * sizeof(RsDeclItemRecord);
        uint32_t config_index = RS_DECL_NO_INDEX;
        if (!item.config.empty()) {
            for (size_t c = 0; c < mod.configs.size(); c++) {
                if (mod.configs[c].key == item.config) {
                    config_index = static_cast<uint32_t>(c);
                    break;
                }
            }
        }
        const uint32_t item_action_index = action_cursor;
        for (const DeclAction &action : item.actions) {
            const size_t action_rec = action_off + action_cursor * sizeof(RsDeclActionRecord);
            const uint32_t call_off = append_string(block, action.call);
            const uint32_t action_arg_index = arg_cursor;
            for (const DeclArg &arg : action.args) {
                const size_t arg_rec = arg_off + arg_cursor * sizeof(RsDeclArgRecord);
                uint32_t off = 0;
                if (arg.kind == RS_DECL_ARG_CONFIG || arg.kind == RS_DECL_ARG_STRING) {
                    off = append_string(block, arg.text);
                }
                write_u32(block, arg_rec + 0, arg.kind);
                write_u32(block, arg_rec + 4, off);
                write_f64(block, arg_rec + 8, arg.num);
                arg_cursor++;
            }
            write_u32(block, action_rec + 0, action.call_id);
            write_u32(block, action_rec + 4, call_off);
            write_u32(block, action_rec + 8, action_arg_index);
            write_u32(block, action_rec + 12, static_cast<uint32_t>(action.args.size()));
            action_cursor++;
        }
        const uint32_t id_off = append_string(block, item.id);
        const uint32_t label_off = append_string(block, item.label);
        const uint32_t text_off = item.type == RS_DECL_ITEM_INFO ? append_string(block, item.text) : 0;
        write_u32(block, item_rec + 0, item.type);
        write_u32(block, item_rec + 4, id_off);
        write_u32(block, item_rec + 8, label_off);
        write_u32(block, item_rec + 12, config_index);
        write_u32(block, item_rec + 16, text_off);
        write_u32(block, item_rec + 20, item_action_index);
        write_u32(block, item_rec + 24, static_cast<uint32_t>(item.actions.size()));
        write_u32(block, item_rec + 28, 0);
    }

    const uint32_t id_off = append_string(block, mod.id);
    const uint32_t name_off = append_string(block, mod.name);
    const uint32_t version_off = append_string(block, mod.version);
    const uint32_t author_off = append_string(block, mod.author);
    if (block.size() > RS_MODS_BLOCK_MAX_BYTES) {
        error = "mod does not fit in 64 KiB block";
        return rollback();
    }
    const size_t mod_rec = RS_MODS_RECORDS_OFF + index * RS_MODS_MOD_RECORD_SIZE;
    write_u32(block, mod_rec + 0, id_off);
    write_u32(block, mod_rec + 4, name_off);
    write_u32(block, mod_rec + 8, version_off);
    write_u32(block, mod_rec + 12, author_off);
    write_u32(block, mod_rec + 16, mod.capabilities);
    write_u32(block, mod_rec + 20, config_off);
    write_u32(block, mod_rec + 24, static_cast<uint32_t>(mod.configs.size()));
    write_u32(block, mod_rec + 28, item_off);
    write_u32(block, mod_rec + 32, static_cast<uint32_t>(mod.items.size()));
    write_u32(block, mod_rec + 36, action_off);
    write_u32(block, mod_rec + 40, action_count);
    write_u32(block, mod_rec + 44, arg_off);
    write_u32(block, mod_rec + 48, arg_count);
    write_u32(block, mod_rec + 52, 0);
    write_u32(block, 8, static_cast<uint32_t>(block.size()));
    write_u32(block, 12, index + 1u);
    return true;
}

} // namespace rs
