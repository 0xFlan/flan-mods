/* SPDX-License-Identifier: MIT */
#include "pcm_sha256.hpp"

#include <cstring>

namespace pcm {
namespace {

constexpr uint32_t kRoundConstants[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu,
    0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u,
    0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u,
    0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u,
    0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
    0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u,
    0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u, 0x1e376c08u,
    0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu,
    0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

inline uint32_t rotr(uint32_t value, unsigned count) {
  return (value >> count) | (value << (32u - count));
}

inline uint32_t load_be32(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 24) |
         (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) |
         static_cast<uint32_t>(p[3]);
}

inline void store_be32(uint8_t* p, uint32_t value) {
  p[0] = static_cast<uint8_t>(value >> 24);
  p[1] = static_cast<uint8_t>(value >> 16);
  p[2] = static_cast<uint8_t>(value >> 8);
  p[3] = static_cast<uint8_t>(value);
}

void compress_block(uint32_t state[8], const uint8_t block[64]) {
  uint32_t w[64];
  for (int i = 0; i < 16; ++i) {
    w[i] = load_be32(block + static_cast<size_t>(i) * 4);
  }
  for (int i = 16; i < 64; ++i) {
    const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
    const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }

  uint32_t a = state[0];
  uint32_t b = state[1];
  uint32_t c = state[2];
  uint32_t d = state[3];
  uint32_t e = state[4];
  uint32_t f = state[5];
  uint32_t g = state[6];
  uint32_t h = state[7];

  for (int i = 0; i < 64; ++i) {
    const uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
    const uint32_t ch = (e & f) ^ (~e & g);
    const uint32_t temp1 = h + s1 + ch + kRoundConstants[i] + w[i];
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

  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;
  state[4] += e;
  state[5] += f;
  state[6] += g;
  state[7] += h;
}

}  // namespace

PcmSha256::PcmSha256() : h_{}, buffer_{}, buffer_size_(0), total_size_(0) {
  h_[0] = 0x6a09e667u;
  h_[1] = 0xbb67ae85u;
  h_[2] = 0x3c6ef372u;
  h_[3] = 0xa54ff53au;
  h_[4] = 0x510e527fu;
  h_[5] = 0x9b05688cu;
  h_[6] = 0x1f83d9abu;
  h_[7] = 0x5be0cd19u;
}

void PcmSha256::compress(const uint8_t block[64]) {
  compress_block(h_, block);
}

void PcmSha256::update(const uint8_t* data, size_t size) {
  if (data == nullptr || size == 0) {
    return;
  }
  total_size_ += static_cast<uint64_t>(size);
  size_t offset = 0;
  if (buffer_size_ != 0) {
    const size_t need = 64 - buffer_size_;
    const size_t take = (size < need) ? size : need;
    std::memcpy(buffer_ + buffer_size_, data, take);
    buffer_size_ += take;
    offset += take;
    if (buffer_size_ == 64) {
      compress(buffer_);
      buffer_size_ = 0;
    }
  }
  while (size - offset >= 64) {
    compress(data + offset);
    offset += 64;
  }
  if (offset < size) {
    const size_t left = size - offset;
    std::memcpy(buffer_, data + offset, left);
    buffer_size_ = left;
  }
}

PcmSha256Digest PcmSha256::final() const {
  uint32_t state[8];
  uint8_t buffer[64];
  std::memcpy(state, h_, sizeof(state));
  std::memcpy(buffer, buffer_, buffer_size_);
  size_t buffer_size = buffer_size_;

  const uint64_t bit_length = total_size_ * 8u;
  buffer[buffer_size++] = 0x80u;
  if (buffer_size > 56) {
    std::memset(buffer + buffer_size, 0, 64 - buffer_size);
    compress_block(state, buffer);
    buffer_size = 0;
  }
  std::memset(buffer + buffer_size, 0, 56 - buffer_size);
  store_be32(buffer + 56, static_cast<uint32_t>(bit_length >> 32));
  store_be32(buffer + 60, static_cast<uint32_t>(bit_length));
  compress_block(state, buffer);

  PcmSha256Digest digest{};
  for (int i = 0; i < 8; ++i) {
    store_be32(digest.bytes + static_cast<size_t>(i) * 4, state[i]);
  }
  return digest;
}

PcmSha256Digest pcm_sha256(const uint8_t* data, size_t size) {
  PcmSha256 sha;
  sha.update(data, size);
  return sha.final();
}

void pcm_sha256_to_hex(const PcmSha256Digest& digest, char out[65]) {
  static constexpr char kHex[] = "0123456789abcdef";
  for (size_t i = 0; i < 32; ++i) {
    out[i * 2] = kHex[digest.bytes[i] >> 4];
    out[i * 2 + 1] = kHex[digest.bytes[i] & 0x0Fu];
  }
  out[64] = '\0';
}

bool pcm_sha256_equals_hex(const PcmSha256Digest& digest,
                           const char* hex_lowercase_64) {
  if (hex_lowercase_64 == nullptr) {
    return false;
  }
  static constexpr char kHex[] = "0123456789abcdef";
  char expected[65];
  for (size_t i = 0; i < 32; ++i) {
    expected[i * 2] = kHex[digest.bytes[i] >> 4];
    expected[i * 2 + 1] = kHex[digest.bytes[i] & 0x0Fu];
  }
  expected[64] = '\0';
  for (size_t i = 0; i < 64; ++i) {
    const char c = hex_lowercase_64[i];
    if (c == '\0') {
      return false;
    }
    if (c != expected[i]) {
      return false;
    }
  }
  return hex_lowercase_64[64] == '\0';
}

}  // namespace pcm
