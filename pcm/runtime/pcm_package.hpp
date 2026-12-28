/* SPDX-License-Identifier: MIT */
// Reader and verifier for rs-pcmod/1 packages.
// Contract: docs/contracts/RS-PCMOD.md (sections 2-4, 6, 8).
// The parser only reads the caller's buffer. It never executes code and
// never touches the file system.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "pcm_status.hpp"

namespace pcm {

// One blob (image or data file) inside the package.
struct PcmBlobRef {
  uint64_t offset = 0;
  uint64_t size = 0;
  uint8_t sha256[32] = {};
};

struct PcmSection {
  uint32_t rva = 0;
  uint32_t vsize = 0;
  uint32_t flags = 0;
};

struct PcmImport {
  uint32_t iat_rva = 0;
  std::string key;
  std::string group;
  bool covered = false;
};

struct PcmExport {
  uint32_t rva = 0;
  std::string name;
  uint16_t ordinal = 0;
};

struct PcmImage {
  std::string name;
  uint32_t image_size = 0;
  uint64_t preferred_base = 0;
  uint32_t entry_rva = 0;
  bool has_entry = false;
  bool has_tls = false;
  bool has_exceptions = false;
  bool loadable = false;
  PcmBlobRef blob;
  std::vector<PcmSection> sections;
  std::vector<uint32_t> relocs;
  std::vector<uint32_t> tls_callbacks;
  std::vector<PcmImport> imports;
  std::vector<PcmExport> exports;
};

struct PcmFile {
  std::string path;
  std::string role;
  PcmBlobRef blob;
};

struct PcmPackage {
  std::string id;
  std::string name;
  std::string generator;
  std::vector<PcmImage> images;
  std::vector<PcmFile> files;
  // Caller buffer that was parsed. Valid as long as the caller keeps it.
  const uint8_t* data = nullptr;
  size_t size = 0;
};

// Parse and validate an rs-pcmod/1 package held in memory, including manifest
// CRC-32/SHA-256 and every blob SHA-256. On failure `out` is empty and the
// status is one of the contract status codes. Never throws.
PcmStatus parse_package(const uint8_t* data, size_t size, PcmPackage& out,
                        std::string* err = nullptr);

// Re-check blob bounds and SHA-256 hashes of an already parsed package
// against [data, data + size). Never throws.
PcmStatus verify_package(const uint8_t* data, size_t size,
                         const PcmPackage& pkg, std::string* err = nullptr);

}  // namespace pcm
