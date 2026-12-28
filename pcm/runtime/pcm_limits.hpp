/* SPDX-License-Identifier: MIT */
#pragma once

#include <cstddef>
#include <cstdint>

// Format limits for rs-pcmod/1. Keep in sync with
// tools/pcmod/pcmod/limits.py and docs/contracts/RS-PCMOD.md section 4.
namespace pcm {

inline constexpr uint64_t kMaxPackageBytes = 8ull * 1024ull * 1024ull * 1024ull;
inline constexpr uint64_t kMaxManifestBytes = 8ull * 1024ull * 1024ull;
inline constexpr uint64_t kMaxImageSize = 64ull * 1024ull * 1024ull;
inline constexpr uint32_t kMaxImages = 16;
inline constexpr uint32_t kMaxSectionsPerImage = 96;
inline constexpr uint32_t kMaxRelocsPerImage = 1000000;
inline constexpr uint32_t kMaxImportsPerImage = 16384;
inline constexpr uint32_t kMaxExportsPerImage = 8192;
inline constexpr uint32_t kMaxTlsCallbacks = 256;
inline constexpr uint32_t kMaxFiles = 32768;
inline constexpr uint32_t kMaxPathBytes = 240;
inline constexpr uint32_t kMaxKeyBytes = 255;
inline constexpr uint32_t kMaxNameBytes = 255;
inline constexpr uint32_t kMaxInputFiles = 100000;
inline constexpr uint64_t kMaxPeFileBytes = 512ull * 1024ull * 1024ull;
inline constexpr size_t kMaxJsonValues = 1500000;

// Package header constants.
inline constexpr uint32_t kFormatVersion = 1;
inline constexpr uint32_t kHeaderSize = 80;
inline constexpr uint64_t kManifestOffset = 80;
inline constexpr uint64_t kBlobAlign = 16;
inline constexpr char kFormatString[] = "rs-pcmod/1";
inline constexpr uint8_t kMagic[8] = {'R', 'S', 'P', 'C', 'M', 'O', 'D', '1'};

// Fixed manifest limits.
inline constexpr uint32_t kMaxManifestDepth = 6;
inline constexpr uint32_t kMaxGroupBytes = 64;
inline constexpr uint32_t kMaxPackageNameBytes = 64;
inline constexpr uint32_t kMaxExportNameBytes = 255;

// Section flag bits.
inline constexpr uint32_t kSectionFlagMask = 31;
inline constexpr uint32_t kSectionRead = 1;
inline constexpr uint32_t kSectionWrite = 2;
inline constexpr uint32_t kSectionExecute = 4;

}  // namespace pcm
