/* SPDX-License-Identifier: MIT */
#pragma once

#include <cstddef>
#include <cstdint>

namespace pcm {

// SHA-256 digest (FIPS 180-4), raw bytes.
struct PcmSha256Digest {
  uint8_t bytes[32];
};

// Streaming SHA-256. final() works on a copy of the state, so it can be
// called more than once and does not change the object. update(nullptr, size)
// is a no-op; callers must pass a valid pointer when size is non-zero.
class PcmSha256 {
 public:
  PcmSha256();
  void update(const uint8_t* data, size_t size);
  PcmSha256Digest final() const;

 private:
  void compress(const uint8_t block[64]);
  uint32_t h_[8];
  uint8_t buffer_[64];
  size_t buffer_size_;
  uint64_t total_size_;
};

PcmSha256Digest pcm_sha256(const uint8_t* data, size_t size);

// Strict lowercase hex check for exactly 64 characters.
bool pcm_sha256_equals_hex(const PcmSha256Digest& digest,
                           const char* hex_lowercase_64);

// Writes 64 lowercase hex characters plus a NUL terminator.
void pcm_sha256_to_hex(const PcmSha256Digest& digest, char out[65]);

}  // namespace pcm
