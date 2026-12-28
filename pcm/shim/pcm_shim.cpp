/* SPDX-License-Identifier: MIT */
#include "pcm_shim_internal.hpp"

#include <cstring>

namespace pcm {
namespace {

PcmShim* g_active = nullptr;

// Lower-case an ASCII key into OUT. Rejects empty keys, non-ASCII bytes,
// control characters and keys that do not fit.
bool ascii_lower_copy(const char* in, char* out, size_t cap) {
  if (in == nullptr || out == nullptr || cap == 0) return false;
  size_t i = 0;
  for (; in[i] != '\0'; ++i) {
    if (i + 1 >= cap) return false;
    unsigned char c = static_cast<unsigned char>(in[i]);
    if (c < 0x20 || c > 0x7E) return false;
    if (c >= 'A' && c <= 'Z') {
      c = static_cast<unsigned char>(c - 'A' + 'a');
    }
    out[i] = static_cast<char>(c);
  }
  out[i] = '\0';
  return i > 0;
}

void* find_in(const PcmShimEntry* entries, size_t count, const char* key) {
  for (size_t i = 0; i < count; ++i) {
    if (std::strcmp(entries[i].key, key) == 0) return entries[i].fn;
  }
  return nullptr;
}

bool make_key(char* out, size_t cap, const char* dll, const char* func) {
  size_t pos = 0;
  for (size_t i = 0; dll[i] != '\0'; ++i) {
    if (pos + 2 >= cap) return false;
    out[pos++] = dll[i];
  }
  if (pos + 2 >= cap) return false;
  out[pos++] = '!';
  for (size_t i = 0; func[i] != '\0'; ++i) {
    if (pos + 2 >= cap) return false;
    out[pos++] = func[i];
  }
  out[pos] = '\0';
  return true;
}

struct TableSet {
  const PcmShimEntry* entries;
  size_t count;
};

TableSet tables[5];
bool tables_loaded = false;
void load_tables() {
  if (tables_loaded) return;
  size_t c = 0;
  tables[0].entries = pcm_shim_crt_entries(&c);
  tables[0].count = c;
  tables[1].entries = pcm_shim_win32_entries(&c);
  tables[1].count = c;
  tables[2].entries = pcm_shim_win32_ext_entries(&c);
  tables[2].count = c;
  tables[3].entries = pcm_shim_file_entries(&c);
  tables[3].count = c;
  tables[4].entries = pcm_shim_gdiplus_entries(&c);
  tables[4].count = c;
  tables_loaded = true;
}

void* find_any(const char* key) {
  load_tables();
  for (const TableSet& t : tables) {
    void* fn = find_in(t.entries, t.count, key);
    if (fn != nullptr) return fn;
  }
  return nullptr;
}

// Look up one canonical lower-case key, then try documented DLL aliases.
// Kernel and CRT functions have one table entry each.
void* lookup_canonical(const char* key) {
  size_t vh_count = 0;
  const PcmShimEntry* vh = pcm_shim_vicehook_entries(&vh_count);
  void* fn = find_any(key);
  if (fn == nullptr) fn = find_in(vh, vh_count, key);
  if (fn != nullptr) return fn;

  const char* bang = std::strchr(key, '!');
  if (bang == nullptr) return nullptr;
  const size_t dll_len = static_cast<size_t>(bang - key);
  const char* func = bang + 1;
  if (dll_len == 0 || *func == '\0') return nullptr;

  const char* aliases[3] = {nullptr, nullptr, nullptr};
  int alias_count = 0;
  if (dll_len == 8 && std::strncmp(key, "kernel32", 8) == 0) {
    aliases[alias_count++] = "kernelbase";
  } else if (dll_len == 10 && std::strncmp(key, "kernelbase", 10) == 0) {
    aliases[alias_count++] = "kernel32";
  } else if (dll_len == 8 && std::strncmp(key, "ucrtbase", 8) == 0) {
    aliases[alias_count++] = "msvcrt";
  } else if (dll_len == 6 && std::strncmp(key, "msvcrt", 6) == 0) {
    aliases[alias_count++] = "ucrtbase";
  } else if (dll_len > 17 &&
             std::strncmp(key, "api-ms-win-crt-", 15) == 0) {
    aliases[alias_count++] = "ucrtbase";
    aliases[alias_count++] = "msvcrt";
  } else if (dll_len > 22 &&
             std::strncmp(key, "api-ms-win-core-synch-", 22) == 0) {
    aliases[alias_count++] = "kernelbase";
    aliases[alias_count++] = "kernel32";
  }

  char candidate[256];
  for (int i = 0; i < alias_count; ++i) {
    if (!make_key(candidate, sizeof(candidate), aliases[i], func)) continue;
    fn = find_any(candidate);
    if (fn != nullptr) return fn;
  }
  return nullptr;
}

}  // namespace

PcmShim* pcm_shim_active() {
  if (g_active == nullptr || !g_active->initialized) return nullptr;
  return g_active;
}

PcmShim* pcm_shim_init(PcmShim* shim, const PcmShimHost* host) {
  if (shim == nullptr) return nullptr;
  if (g_active != nullptr) {
    if (g_active->initialized) {
      pcm_shim_file_cleanup(g_active);
      pcm_shim_win32_ext_cleanup(g_active);
      pcm_shim_gdiplus_cleanup();
      pcm_shim_win32_cleanup(g_active);
    }
    g_active->initialized = false;
    g_active = nullptr;
  }
  if (shim->initialized) {
    pcm_shim_file_cleanup(shim);
    pcm_shim_win32_ext_cleanup(shim);
    pcm_shim_gdiplus_cleanup();
    pcm_shim_win32_cleanup(shim);
  }
  *shim = PcmShim{};
  if (host != nullptr) shim->host = *host;
  if (shim->host.module_path == nullptr) shim->host.module_path = "mods\\mod.asi";
  if (shim->host.game_build_name == nullptr) {
    shim->host.game_build_name = "Xbox Series 1.0.2.1";
  }
  if (shim->host.hook_build == nullptr) shim->host.hook_build = "0.33.0-shim";
  if (shim->host.performance_frequency == 0) {
    shim->host.performance_frequency = 1000000;
  }
  shim->own_module = reinterpret_cast<void*>(static_cast<uintptr_t>(0x50434D000001ull));
  shim->vicehook_module =
      reinterpret_cast<void*>(static_cast<uintptr_t>(0x50434D000002ull));
  shim->initialized = true;
  g_active = shim;
  return shim;
}

void pcm_shim_shutdown(PcmShim* shim) {
  if (shim == nullptr) return;
  if (shim->initialized) {
    pcm_shim_file_cleanup(shim);
    pcm_shim_win32_ext_cleanup(shim);
    pcm_shim_gdiplus_cleanup();
    pcm_shim_win32_cleanup(shim);
  }
  shim->initialized = false;
  if (g_active == shim) g_active = nullptr;
}

PcmStatus pcm_shim_resolve(void* ctx, const char* key, uint64_t* out_addr) {
  if (out_addr != nullptr) *out_addr = 0;
  if (ctx == nullptr || key == nullptr || out_addr == nullptr) {
    return PcmStatus::NullArgument;
  }
  PcmShim* shim = static_cast<PcmShim*>(ctx);
  if (!shim->initialized) return PcmStatus::Internal;
  char lower[256];
  if (!ascii_lower_copy(key, lower, sizeof(lower))) {
    return PcmStatus::UnknownImport;
  }
  void* fn = lookup_canonical(lower);
  if (fn == nullptr) return PcmStatus::UnknownImport;
  *out_addr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(fn));
  return PcmStatus::Ok;
}

bool pcm_shim_has(const char* key) {
  char lower[256];
  if (!ascii_lower_copy(key, lower, sizeof(lower))) return false;
  return lookup_canonical(lower) != nullptr;
}

const char* pcm_shim_key(size_t index) {
  load_tables();
  size_t vh_count = 0;
  const PcmShimEntry* vh = pcm_shim_vicehook_entries(&vh_count);
  for (const TableSet& t : tables) {
    if (index < t.count) return t.entries[index].key;
    index -= t.count;
  }
  if (index < vh_count) return vh[index].key;
  return nullptr;
}

size_t pcm_shim_count() {
  load_tables();
  size_t vh_count = 0;
  pcm_shim_vicehook_entries(&vh_count);
  size_t total = vh_count;
  for (const TableSet& t : tables) total += t.count;
  return total;
}

}  // namespace pcm
