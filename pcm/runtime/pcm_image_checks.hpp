/* SPDX-License-Identifier: MIT */
// Shared image validation helpers for the rs-pcmod/1 runtime.
// These functions only read the caller's package buffer; they never map
// memory, call resolvers, or execute code.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "pcm_package.hpp"
#include "pcm_status.hpp"

namespace pcm::detail {

inline constexpr uint64_t kMaxPagePlanPages = 1ull << 24;

bool is_power_of_two(uint32_t value);
void set_error(std::string* err, const char* message);
uint64_t read_u64_le(const uint8_t* base, uint32_t offset);
void write_u64_le(uint8_t* base, uint32_t offset, uint64_t value);

// Validate everything about one image before any output memory or callback
// is touched: index, loadable flag, size and entry fields, covered imports,
// blob bounds and SHA-256, sections, relocations, TLS callbacks and import
// slots. On success *image_out points into pkg and *blob_out points at the
// verified image bytes. On failure err is set and the status is returned.
PcmStatus validate_image(const PcmPackage& pkg, size_t index,
                         const PcmImage** image_out,
                         const uint8_t** blob_out, std::string* err);

// Validate page_size (a power of two >= 4096), build the per-page protection
// plan for IMAGE (pages without a section get read-only), and refuse any
// page that would be both writable and executable. page_prot is cleared on
// failure. The caller must have validated IMAGE's sections first.
PcmStatus build_page_protection(const PcmImage& image, uint32_t page_size,
                                std::vector<uint8_t>& page_prot,
                                std::string* err);

}  // namespace pcm::detail
