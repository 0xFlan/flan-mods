/* SPDX-License-Identifier: MIT */
// Strict bounded JSON reader for rs-pcmod/1 manifests.
// Contract: docs/contracts/RS-PCMOD.md (sections 3 and 6).
// Reads untrusted bytes only. Never executes code, never reads files.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "pcm_limits.hpp"
#include "pcm_status.hpp"

namespace pcm {

// Container nesting limit from the contract (root container is depth 1).
inline constexpr size_t kPcmJsonMaxDepth = 6;

// Parsed JSON value. The manifest reader checks types and ranges itself.
struct PcmJsonValue {
  enum class Type { Null, Bool, Int, String, Array, Object };

  Type type = Type::Null;
  bool boolean = false;
  bool negative = false;  // Int: a leading '-' was present (-0 is accepted as 0)
  uint64_t number = 0;    // Int: absolute value, 0..UINT64_MAX
  std::string string;     // String
  std::vector<PcmJsonValue> array;
  std::vector<std::pair<std::string, PcmJsonValue>> object;

  // Returns the first member with this key, or nullptr when absent or not an
  // object. Duplicate keys are rejected by the parser, so there is at most one.
  const PcmJsonValue* find(const char* key) const;
};

// Parses exactly one JSON value from [data, data + size).
// Rules: no BOM, valid UTF-8, no NUL bytes; integers only (no fraction or
// exponent, no leading zeros, range 0..UINT64_MAX absolute); standard string
// escapes including surrogate pairs; duplicate object keys rejected; nesting
// depth at most kPcmJsonMaxDepth; at most max_values JSON values in total
// (each object, array and scalar counted once); no trailing bytes.
// Status: ManifestJson for malformed syntax/UTF-8/duplicate keys; ManifestSchema
// for nesting deeper than kPcmJsonMaxDepth or an integer above UINT64_MAX;
// BadLimit when more than max_values values appear; NullArgument, OutOfMemory
// or Internal on internal failures. On failure `out` is empty and `err` (when
// given) gets a short message.
PcmStatus pcm_json_parse(const uint8_t* data, size_t size, PcmJsonValue& out,
                         std::string* err = nullptr,
                         size_t max_values = kMaxJsonValues);

}  // namespace pcm
