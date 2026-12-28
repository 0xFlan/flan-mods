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
const PcmShimEntry* pcm_shim_win32_ext_entries(size_t* count);
const PcmShimEntry* pcm_shim_file_entries(size_t* count);
const PcmShimEntry* pcm_shim_gdiplus_entries(size_t* count);
const PcmShimEntry* pcm_shim_vicehook_entries(size_t* count);

// Find a ViceHook export by name (ASCII case-insensitive) for GetProcAddress
// on the ViceHook module handle. Returns nullptr for an unknown name.
void* pcm_shim_vicehook_lookup(const char* export_name);

// Active shim or nullptr when none is initialized.
PcmShim* pcm_shim_active();

// Free sync objects owned by SHIM (called by init and shutdown).
void pcm_shim_win32_cleanup(PcmShim* shim);
void pcm_shim_file_cleanup(PcmShim* shim);
void pcm_shim_win32_ext_cleanup(PcmShim* shim);
void pcm_shim_gdiplus_cleanup();

// Close a file, search or mapping handle. Returns true when HANDLE was one.
bool pcm_shim_file_close(void* handle);
// Free a GDI region object if OBJECT is one. Returns true when freed.
bool pcm_shim_region_delete(void* object);
// Wait on Win32 sync handles (used by MsgWaitForMultipleObjectsEx).
uint32_t pcm_shim_wait_objects(uint32_t count, void* const* handles,
                                int32_t wait_all, uint32_t ms);

}  // namespace pcm
