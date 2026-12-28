/* SPDX-License-Identifier: MIT */
#pragma once

#include <cstddef>

#include "pcm_shim.hpp"

namespace pcm {

struct PcmShimEntry {
  const char* key;  // lower case "dll!function"
  void* fn;
};

const PcmShimEntry* pcm_shim_crt_entries(size_t* count);
const PcmShimEntry* pcm_shim_win32_entries(size_t* count);
const PcmShimEntry* pcm_shim_vicehook_entries(size_t* count);

// Find a ViceHook export by name (ASCII case-insensitive) for GetProcAddress
// on the ViceHook module handle. Returns nullptr for an unknown name.
void* pcm_shim_vicehook_lookup(const char* export_name);

// Active shim or nullptr when none is initialized.
PcmShim* pcm_shim_active();

// Free sync objects owned by SHIM (called by init and shutdown).
void pcm_shim_win32_cleanup(PcmShim* shim);

}  // namespace pcm
