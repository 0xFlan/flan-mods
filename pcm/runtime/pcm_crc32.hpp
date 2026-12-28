/* SPDX-License-Identifier: MIT */
#pragma once

#include <cstddef>
#include <cstdint>

namespace pcm {

// CRC-32/IEEE (reflected polynomial 0xEDB88320, init/xorout 0xFFFFFFFF),
// identical to zlib crc32(). update(nullptr, size) is a no-op; callers must
// pass a valid pointer when size is non-zero.
class PcmCrc32 {
 public:
  void update(const uint8_t* data, size_t size);
  uint32_t final() const;
  uint32_t value() const;

 private:
  uint32_t crc_ = 0xFFFFFFFFu;
};

uint32_t pcm_crc32(const uint8_t* data, size_t size);

}  // namespace pcm
