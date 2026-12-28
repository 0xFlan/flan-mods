/* SPDX-License-Identifier: MIT */
// Runtime image mapper for rs-pcmod/1 packages.
// Contract: docs/contracts/RS-PCMOD.md (section 6).
// Maps one converted image with a caller-supplied PAL, applies DIR64
// relocations, binds imports through a host resolver and applies a W^X
// protection plan. It never executes image code.
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "pcm_package.hpp"
#include "pcm_status.hpp"

namespace pcm {

// Resolver callback. Returns Ok and a non-zero address in *out_addr on
// success, or a non-Ok status. UnknownImport is reported as-is; any other
// non-Ok result (or a zero address) fails mapping with ResolverFailed.
using ImportResolver = PcmStatus (*)(void* ctx, const char* key,
                                     uint64_t* out_addr);

// Memory operations supplied by the host. map() returns zero-filled memory
// aligned to page_size with at least round_up(size, page_size) bytes.
// protect() receives page-aligned ranges and protection bits:
// bit 0 = read, bit 1 = write, bit 2 = execute. unmap() gets the same base and
// size that map() received.
struct PcmMemoryOps {
  void* (*map)(void* ctx, size_t size);
  PcmStatus (*protect)(void* ctx, void* base, size_t size, uint32_t prot);
  void (*unmap)(void* ctx, void* base, size_t size);
  uint32_t page_size = 0;
};

struct PcmLoadedImage {
  uint64_t base = 0;
  size_t size = 0;
  uint32_t page_size = 0;
  uint32_t entry_rva = 0;
  bool has_entry = false;
  std::vector<uint32_t> tls_callbacks;
};

// Maps image `index` of `pkg`. All validation and the protection plan are
// computed before map() is called. On failure nothing stays mapped and `out`
// is zeroed.
PcmStatus map_image(const PcmPackage& pkg, size_t index,
                    const PcmMemoryOps& mem, void* mem_ctx,
                    ImportResolver resolve, void* resolve_ctx,
                    PcmLoadedImage& out, std::string* err = nullptr);

// Releases an image returned by map_image().
PcmStatus unmap_image(const PcmLoadedImage& img, const PcmMemoryOps& mem,
                      void* mem_ctx);

}  // namespace pcm
