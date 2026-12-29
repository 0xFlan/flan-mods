/* SPDX-License-Identifier: MIT */
// Pure image layout for rs-pcmod/1 packages.
// Prepares one converted image for a caller-chosen target address without
// mapping memory or executing code. A loader can copy the returned bytes to
// another process, then apply the protection runs with its own memory path.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "pcm_loader.hpp"
#include "pcm_status.hpp"

namespace pcm {

// One contiguous run of pages with the same protection. OFFSET and SIZE are
// bytes from the image target base and are page aligned. PROTECTION uses
// bit 0 = read, bit 1 = write, bit 2 = execute. A valid run is read-only,
// read-write, or read-execute; it is never write+execute.
struct PcmProtectionRun {
  uint32_t offset = 0;
  uint32_t size = 0;
  uint32_t protection = 0;
};

struct PcmPreparedImage {
  uint64_t target_base = 0;
  size_t size = 0;  // exact image_size, not rounded to a page
  uint32_t page_size = 0;
  uint32_t entry_rva = 0;
  bool has_entry = false;
  std::vector<uint8_t> bytes;  // relocated and import-bound image bytes
  std::vector<PcmProtectionRun> protections;
  std::vector<uint32_t> tls_callbacks;
};

// Validate image INDEX, then build relocated bytes for TARGET_BASE and bind
// imports through RESOLVE in manifest order. Neither memory nor any callback
// is touched before all structural validation and the protection plan pass.
// TARGET_BASE must be non-zero and page aligned; PAGE_SIZE must be a power of
// two >= 4096. On failure OUT is cleared, ERR is set, and no partial image is
// returned. On success ERR is empty. TLS callbacks are reported, not called.
// When C++ exceptions are enabled, an exception thrown by RESOLVE is caught;
// OUT is cleared and Internal is returned. A build with -fno-exceptions omits
// exception-only guards and cannot catch a throwing resolver. Never throws
// in a normal exceptions-enabled build.
PcmStatus layout_image(const PcmPackage& pkg, size_t index,
                       uint64_t target_base, uint32_t page_size,
                       ImportResolver resolve, void* resolve_ctx,
                       PcmPreparedImage& out, std::string* err = nullptr);

}  // namespace pcm
