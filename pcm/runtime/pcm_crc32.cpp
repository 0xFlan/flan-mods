/* SPDX-License-Identifier: MIT */
#include "pcm_crc32.hpp"

#include <array>

namespace pcm {
namespace {

constexpr std::array<uint32_t, 256> make_crc32_table() {
  std::array<uint32_t, 256> table{};
  for (uint32_t i = 0; i < 256; ++i) {
    uint32_t c = i;
    for (int bit = 0; bit < 8; ++bit) {
      c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
    }
    table[i] = c;
  }
  return table;
}

constexpr std::array<uint32_t, 256> kCrc32Table = make_crc32_table();

}  // namespace

void PcmCrc32::update(const uint8_t* data, size_t size) {
  if (data == nullptr || size == 0) {
    return;
  }
  uint32_t crc = crc_;
  for (size_t i = 0; i < size; ++i) {
    crc = kCrc32Table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
  }
  crc_ = crc;
}

uint32_t PcmCrc32::value() const {
  return crc_ ^ 0xFFFFFFFFu;
}

uint32_t PcmCrc32::final() const {
  return value();
}

uint32_t pcm_crc32(const uint8_t* data, size_t size) {
  PcmCrc32 crc;
  crc.update(data, size);
  return crc.final();
}

}  // namespace pcm
