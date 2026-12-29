/* SPDX-License-Identifier: MIT */
// Strict bounded JSON reader for rs-pcmod/1 manifests.
// Contract: docs/contracts/RS-PCMOD.md (sections 3 and 6).
#include "pcm_json.hpp"

#include <cstdint>
#include <limits>
#include <new>
#include <string>
#include <utility>

#include "pcm_exceptions.hpp"

namespace pcm {

const PcmJsonValue* PcmJsonValue::find(const char* key) const {
  if (type != Type::Object || key == nullptr) {
    return nullptr;
  }
  for (const auto& entry : object) {
    if (entry.first == key) {
      return &entry.second;
    }
  }
  return nullptr;
}

namespace {

void set_error(std::string* err, const char* message) {
  if (err != nullptr) {
#if PCM_HAS_EXCEPTIONS
    try {
      *err = message;
    } catch (...) {
      // Error text is optional; never let it escape the API.
    }
#else
    *err = message;
#endif
  }
}

// True when [data, data + size) is valid UTF-8 without NUL bytes.
bool valid_utf8(const uint8_t* data, size_t size) {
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
    if ((lead & 0xE0) == 0xC0) {
      length = 2;
      code = lead & 0x1F;
      if (code < 2) {
        return false;  // overlong
      }
    } else if ((lead & 0xF0) == 0xE0) {
      length = 3;
      code = lead & 0x0F;
    } else if ((lead & 0xF8) == 0xF0) {
      length = 4;
      code = lead & 0x07;
    } else {
      return false;  // invalid lead byte (continuation or > U+10FFFF)
    }
    if (size - i < length) {
      return false;
    }
    for (size_t k = 1; k < length; ++k) {
      const uint8_t next = data[i + k];
      if ((next & 0xC0) != 0x80) {
        return false;
      }
      code = (code << 6) | (next & 0x3F);
    }
    if (length == 3 && code < 0x800) {
      return false;  // overlong
    }
    if (length == 4 && (code < 0x10000 || code > 0x10FFFF)) {
      return false;  // overlong or out of range
    }
    if (code >= 0xD800 && code <= 0xDFFF) {
      return false;  // surrogate code point in raw UTF-8
    }
    i += length;
  }
  return true;
}

class Parser {
 public:
  Parser(const uint8_t* data, size_t size, size_t max_values)
      : data_(data), size_(size), max_values_(max_values) {}

  bool parse(PcmJsonValue& out) {
    skip_space();
    if (!parse_value(out, 1)) {
      return false;
    }
    skip_space();
    return pos_ == size_;
  }

  PcmStatus error_status() const { return error_; }

 private:
  const uint8_t* data_;
  size_t size_;
  size_t max_values_;
  size_t pos_ = 0;
  size_t value_count_ = 0;
  PcmStatus error_ = PcmStatus::ManifestJson;

  void skip_space() {
    while (pos_ < size_) {
      const uint8_t c = data_[pos_];
      if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
        ++pos_;
      } else {
        break;
      }
    }
  }

  bool parse_value(PcmJsonValue& out, size_t depth) {
    if (value_count_ >= max_values_) {
      error_ = PcmStatus::BadLimit;
      return false;
    }
    ++value_count_;
    if (pos_ >= size_) {
      return false;
    }
    const uint8_t c = data_[pos_];
    switch (c) {
      case '{':
        return parse_object(out, depth);
      case '[':
        return parse_array(out, depth);
      case '"':
        out.type = PcmJsonValue::Type::String;
        return parse_string(out.string);
      case 't':
        return parse_literal("true", 4, out, PcmJsonValue::Type::Bool, true);
      case 'f':
        return parse_literal("false", 5, out, PcmJsonValue::Type::Bool, false);
      case 'n':
        return parse_literal("null", 4, out, PcmJsonValue::Type::Null, false);
      default:
        if (c == '-' || (c >= '0' && c <= '9')) {
          return parse_number(out);
        }
        return false;
    }
  }

  bool parse_literal(const char* text, size_t length, PcmJsonValue& out,
                     PcmJsonValue::Type type, bool boolean) {
    if (size_ - pos_ < length) {
      return false;
    }
    for (size_t i = 0; i < length; ++i) {
      if (data_[pos_ + i] != static_cast<uint8_t>(text[i])) {
        return false;
      }
    }
    pos_ += length;
    out.type = type;
    out.boolean = boolean;
    return true;
  }

  bool parse_number(PcmJsonValue& out) {
    bool negative = false;
    if (data_[pos_] == '-') {
      negative = true;
      ++pos_;
      if (pos_ >= size_) {
        return false;
      }
    }
    if (data_[pos_] < '0' || data_[pos_] > '9') {
      return false;
    }
    uint64_t value = 0;
    if (data_[pos_] == '0') {
      ++pos_;
      if (pos_ < size_ && data_[pos_] >= '0' && data_[pos_] <= '9') {
        return false;  // leading zero
      }
    } else {
      while (pos_ < size_ && data_[pos_] >= '0' && data_[pos_] <= '9') {
        const uint64_t digit = static_cast<uint64_t>(data_[pos_] - '0');
        if (value > (std::numeric_limits<uint64_t>::max() - digit) / 10) {
          error_ = PcmStatus::ManifestSchema;  // integer above UINT64_MAX
          return false;
        }
        value = value * 10 + digit;
        ++pos_;
      }
    }
    if (pos_ < size_) {
      const uint8_t next = data_[pos_];
      if (next == '.' || next == 'e' || next == 'E' || next == '+' || next == '-') {
        return false;  // fractions and exponents are not accepted
      }
    }
    out.type = PcmJsonValue::Type::Int;
    out.negative = negative;
    out.number = value;
    return true;
  }

  int hex_digit(uint8_t c) const {
    if (c >= '0' && c <= '9') {
      return static_cast<int>(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
      return static_cast<int>(c - 'a') + 10;
    }
    if (c >= 'A' && c <= 'F') {
      return static_cast<int>(c - 'A') + 10;
    }
    return -1;
  }

  bool parse_hex4(uint32_t& out) {
    if (size_ - pos_ < 4) {
      return false;
    }
    uint32_t value = 0;
    for (int i = 0; i < 4; ++i) {
      const int digit = hex_digit(data_[pos_ + static_cast<size_t>(i)]);
      if (digit < 0) {
        return false;
      }
      value = (value << 4) | static_cast<uint32_t>(digit);
    }
    pos_ += 4;
    out = value;
    return true;
  }

  static void append_utf8(std::string& out, uint32_t code) {
    if (code < 0x80) {
      out.push_back(static_cast<char>(code));
    } else if (code < 0x800) {
      out.push_back(static_cast<char>(0xC0 | (code >> 6)));
      out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
    } else if (code < 0x10000) {
      out.push_back(static_cast<char>(0xE0 | (code >> 12)));
      out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
    } else {
      out.push_back(static_cast<char>(0xF0 | (code >> 18)));
      out.push_back(static_cast<char>(0x80 | ((code >> 12) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
    }
  }

  bool parse_string(std::string& out) {
    if (pos_ >= size_ || data_[pos_] != '"') {
      return false;
    }
    ++pos_;
    for (;;) {
      if (pos_ >= size_) {
        return false;
      }
      const uint8_t c = data_[pos_++];
      if (c == '"') {
        return true;
      }
      if (c < 0x20) {
        return false;  // unescaped control character
      }
      if (c != '\\') {
        out.push_back(static_cast<char>(c));
        continue;
      }
      if (pos_ >= size_) {
        return false;
      }
      const uint8_t esc = data_[pos_++];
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
          uint32_t unit = 0;
          if (!parse_hex4(unit)) {
            return false;
          }
          if (unit >= 0xDC00 && unit <= 0xDFFF) {
            return false;  // lone low surrogate
          }
          if (unit >= 0xD800 && unit <= 0xDBFF) {
            if (size_ - pos_ < 2 || data_[pos_] != '\\' || data_[pos_ + 1] != 'u') {
              return false;
            }
            pos_ += 2;
            uint32_t low = 0;
            if (!parse_hex4(low) || low < 0xDC00 || low > 0xDFFF) {
              return false;
            }
            unit = 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00);
          }
          append_utf8(out, unit);
          break;
        }
        default:
          return false;
      }
    }
  }

  bool parse_object(PcmJsonValue& out, size_t depth) {
    if (depth > kPcmJsonMaxDepth) {
      error_ = PcmStatus::ManifestSchema;
      return false;
    }
    ++pos_;  // '{'
    out.type = PcmJsonValue::Type::Object;
    skip_space();
    if (pos_ < size_ && data_[pos_] == '}') {
      ++pos_;
      return true;
    }
    for (;;) {
      skip_space();
      if (pos_ >= size_ || data_[pos_] != '"') {
        return false;
      }
      std::string key;
      if (!parse_string(key)) {
        return false;
      }
      skip_space();
      if (pos_ >= size_ || data_[pos_] != ':') {
        return false;
      }
      ++pos_;
      skip_space();
      PcmJsonValue value;
      if (!parse_value(value, depth + 1)) {
        return false;
      }
      for (const auto& entry : out.object) {
        if (entry.first == key) {
          return false;  // duplicate key
        }
      }
      out.object.emplace_back(std::move(key), std::move(value));
      skip_space();
      if (pos_ >= size_) {
        return false;
      }
      if (data_[pos_] == ',') {
        ++pos_;
        continue;
      }
      if (data_[pos_] == '}') {
        ++pos_;
        return true;
      }
      return false;
    }
  }

  bool parse_array(PcmJsonValue& out, size_t depth) {
    if (depth > kPcmJsonMaxDepth) {
      error_ = PcmStatus::ManifestSchema;
      return false;
    }
    ++pos_;  // '['
    out.type = PcmJsonValue::Type::Array;
    skip_space();
    if (pos_ < size_ && data_[pos_] == ']') {
      ++pos_;
      return true;
    }
    for (;;) {
      skip_space();
      PcmJsonValue value;
      if (!parse_value(value, depth + 1)) {
        return false;
      }
      out.array.emplace_back(std::move(value));
      skip_space();
      if (pos_ >= size_) {
        return false;
      }
      if (data_[pos_] == ',') {
        ++pos_;
        continue;
      }
      if (data_[pos_] == ']') {
        ++pos_;
        return true;
      }
      return false;
    }
  }
};

}  // namespace

PcmStatus pcm_json_parse(const uint8_t* data, size_t size, PcmJsonValue& out,
                         std::string* err, size_t max_values) {
#if PCM_HAS_EXCEPTIONS
  try {
#endif
    out = PcmJsonValue{};
    if (data == nullptr) {
      set_error(err, "json: null data");
      return size == 0 ? PcmStatus::ManifestJson : PcmStatus::NullArgument;
    }
    if (size == 0) {
      set_error(err, "json: empty input");
      return PcmStatus::ManifestJson;
    }
    if (size >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF) {
      set_error(err, "json: BOM not allowed");
      return PcmStatus::ManifestJson;
    }
    if (!valid_utf8(data, size)) {
      set_error(err, "json: invalid UTF-8");
      return PcmStatus::ManifestJson;
    }
    Parser parser(data, size, max_values);
    PcmJsonValue parsed;
    if (!parser.parse(parsed)) {
      const PcmStatus status = parser.error_status();
      if (status == PcmStatus::BadLimit) {
        set_error(err, "json: value budget exceeded");
      } else if (status == PcmStatus::ManifestSchema) {
        set_error(err, "json: value out of range or nesting too deep");
      } else {
        set_error(err, "json: syntax error");
      }
      out = PcmJsonValue{};
      return status;
    }
    out = std::move(parsed);
    return PcmStatus::Ok;
#if PCM_HAS_EXCEPTIONS
  } catch (const std::bad_alloc&) {
    set_error(err, "json: out of memory");
    out = PcmJsonValue{};
    return PcmStatus::OutOfMemory;
  } catch (...) {
    set_error(err, "json: internal error");
    out = PcmJsonValue{};
    return PcmStatus::Internal;
  }
#endif
}

}  // namespace pcm
