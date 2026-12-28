/* SPDX-License-Identifier: MIT */
// Win32 shims (kernel32, user32, gdi32, advapi32, winmm, xinput, shell32).
// Functions here are table targets, not exported C symbols.
#include "pcm_shim_internal.hpp"

#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <new>
#include <unordered_map>

namespace pcm {
namespace {

template <typename Fn>
void* fn_addr(Fn fn) {
  return reinterpret_cast<void*>(fn);
}

// ---- Common types and helpers -------------------------------------------

struct PcmRect {
  int32_t left;
  int32_t top;
  int32_t right;
  int32_t bottom;
};

struct PcmPoint {
  int32_t x;
  int32_t y;
};

struct PcmSystemTime {
  uint16_t year;
  uint16_t month;
  uint16_t day_of_week;
  uint16_t day;
  uint16_t hour;
  uint16_t minute;
  uint16_t second;
  uint16_t milliseconds;
};

struct PcmFileTime {
  uint32_t low;
  uint32_t high;
};

struct PcmCpInfo {
  uint32_t max_char_size;
  uint8_t default_char[2];
  uint8_t lead_byte[12];
};

struct PcmSystemInfo {
  uint32_t oem_id;
  uint32_t page_size;
  void* min_app;
  void* max_app;
  uint64_t active_mask;
  uint32_t num_procs;
  uint32_t proc_type;
  uint32_t alloc_gran;
  uint16_t proc_level;
  uint16_t proc_rev;
};
static_assert(sizeof(PcmSystemInfo) == 48, "SYSTEM_INFO size");

struct PcmMemoryBasicInformation {
  void* base_address;
  void* allocation_base;
  uint32_t allocation_protect;
  uint32_t pad0;
  uint64_t region_size;
  uint32_t state;
  uint32_t protect;
  uint32_t type;
  uint32_t pad1;
};
static_assert(sizeof(PcmMemoryBasicInformation) == 48, "MEMORY_BASIC_INFORMATION size");

constexpr uint32_t kPageSize = 4096;
constexpr size_t kMaxTls = 64;
constexpr uint32_t kWaitObject0 = 0;
constexpr uint32_t kWaitTimeout = 258;
constexpr uint32_t kWaitFailed = 0xFFFFFFFFu;
constexpr uint32_t kInfinite = 0xFFFFFFFFu;
constexpr uint32_t kTlsOutOfIndexes = 0xFFFFFFFFu;

PcmShim* active() { return pcm_shim_active(); }

uint64_t host_ticks() {
  PcmShim* s = active();
  if (s != nullptr && s->host.ticks_ms != nullptr) {
    return s->host.ticks_ms(s->host.ctx);
  }
  return 0;
}

uint64_t host_wall_ms() {
  PcmShim* s = active();
  if (s == nullptr) return 0;
  if (s->host.wall_clock_ms != nullptr) return s->host.wall_clock_ms(s->host.ctx);
  return host_ticks();
}

void host_sleep(uint32_t ms) {
  PcmShim* s = active();
  if (s != nullptr && s->host.sleep_ms != nullptr) {
    s->host.sleep_ms(s->host.ctx, ms);
  }
}

void set_error(uint32_t code) {
  PcmShim* s = active();
  if (s != nullptr) s->last_error = code;
}

uint32_t process_id() {
  PcmShim* s = active();
  if (s != nullptr && s->host.process_id != nullptr) {
    return static_cast<uint32_t>(s->host.process_id(s->host.ctx));
  }
  return 1;
}

bool ascii_ieq(const char* a, const char* b) {
  if (a == nullptr || b == nullptr) return false;
  for (;;) {
    unsigned char ca = static_cast<unsigned char>(*a++);
    unsigned char cb = static_cast<unsigned char>(*b++);
    if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
    if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
    if (ca != cb) return false;
    if (ca == 0) return true;
  }
}

bool wide_ieq_ascii(const char16_t* w, const char* a) {
  if (w == nullptr || a == nullptr) return false;
  size_t i = 0;
  for (; a[i] != '\0'; ++i) {
    char16_t c = w[i];
    if (c == 0) return false;
    if (c >= u'A' && c <= u'Z') c = static_cast<char16_t>(c - u'A' + u'a');
    char b = a[i];
    if (b >= 'A' && b <= 'Z') b = static_cast<char>(b - 'A' + 'a');
    if (c != static_cast<char16_t>(static_cast<unsigned char>(b))) return false;
  }
  return w[i] == 0;
}

bool next_utf8(const char*& p, uint32_t* out) {
  const unsigned char* s = reinterpret_cast<const unsigned char*>(p);
  const unsigned char c = s[0];
  if (c < 0x80) {
    *out = c;
    p += 1;
    return true;
  }
  int extra = 0;
  uint32_t cp = 0;
  uint32_t min_cp = 0;
  if ((c & 0xE0) == 0xC0) {
    extra = 1;
    cp = c & 0x1Fu;
    min_cp = 0x80;
  } else if ((c & 0xF0) == 0xE0) {
    extra = 2;
    cp = c & 0x0Fu;
    min_cp = 0x800;
  } else if ((c & 0xF8) == 0xF0) {
    extra = 3;
    cp = c & 0x07u;
    min_cp = 0x10000;
  } else {
    return false;
  }
  for (int i = 1; i <= extra; ++i) {
    if ((s[i] & 0xC0) != 0x80) return false;
    cp = (cp << 6) | (s[i] & 0x3Fu);
  }
  if (cp < min_cp || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
    return false;
  }
  *out = cp;
  p += extra + 1;
  return true;
}

int encode_utf8(uint32_t cp, char* out) {
  if (cp < 0x80) {
    out[0] = static_cast<char>(cp);
    return 1;
  }
  if (cp < 0x800) {
    out[0] = static_cast<char>(0xC0 | (cp >> 6));
    out[1] = static_cast<char>(0x80 | (cp & 0x3F));
    return 2;
  }
  if (cp < 0x10000) {
    out[0] = static_cast<char>(0xE0 | (cp >> 12));
    out[1] = static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
    out[2] = static_cast<char>(0x80 | (cp & 0x3F));
    return 3;
  }
  out[0] = static_cast<char>(0xF0 | (cp >> 18));
  out[1] = static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
  out[2] = static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
  out[3] = static_cast<char>(0x80 | (cp & 0x3F));
  return 4;
}

void put_utf16(char16_t* dst, int cap, int& n, uint32_t cp) {
  if (cp <= 0xFFFF) {
    if (dst != nullptr && n < cap) dst[n] = static_cast<char16_t>(cp);
    ++n;
    return;
  }
  const uint32_t v = cp - 0x10000;
  const char16_t hi = static_cast<char16_t>(0xD800 + (v >> 10));
  const char16_t lo = static_cast<char16_t>(0xDC00 + (v & 0x3FF));
  if (dst != nullptr && n < cap) dst[n] = hi;
  ++n;
  if (dst != nullptr && n < cap) dst[n] = lo;
  ++n;
}

// Convert a NUL-terminated UTF-8 string to UTF-16. Writes at most CAP units
// (including the NUL when CAP > 0) and returns the full length in units.
size_t utf8_to_utf16(const char* src, char16_t* dst, size_t cap) {
  size_t n = 0;
  const char* p = src != nullptr ? src : "";
  while (*p != '\0') {
    uint32_t cp = 0;
    const char* before = p;
    if (!next_utf8(p, &cp)) {
      cp = '?';
      p = before + 1;
    }
    char16_t tmp[2];
    int len = 0;
    if (cp <= 0xFFFF) {
      tmp[0] = static_cast<char16_t>(cp);
      len = 1;
    } else {
      const uint32_t v = cp - 0x10000;
      tmp[0] = static_cast<char16_t>(0xD800 + (v >> 10));
      tmp[1] = static_cast<char16_t>(0xDC00 + (v & 0x3FF));
      len = 2;
    }
    for (int i = 0; i < len; ++i) {
      if (dst != nullptr && n < cap) dst[n] = tmp[i];
      ++n;
    }
  }
  if (dst != nullptr && cap > 0) dst[n < cap ? n : cap - 1] = 0;
  return n;
}

// ---- Kernel: errors, process, module, console ----------------------------

PCM_SHIM_ABI uint32_t shim_GetLastError() {
  PcmShim* s = active();
  return s != nullptr ? s->last_error : 0;
}

PCM_SHIM_ABI void shim_SetLastError(uint32_t code) { set_error(code); }

PCM_SHIM_ABI void* shim_EncodePointer(void* ptr) {
  PcmShim* s = active();
  const uint64_t cookie = s != nullptr ? s->pointer_cookie : 0;
  return reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(ptr) ^
                                 static_cast<uintptr_t>(cookie));
}

PCM_SHIM_ABI void* shim_DecodePointer(void* ptr) { return shim_EncodePointer(ptr); }

PCM_SHIM_ABI int32_t shim_IsDebuggerPresent() { return 0; }

PCM_SHIM_ABI int32_t shim_IsProcessorFeaturePresent(uint32_t feature) {
  if (feature == 10 || feature == 23) return 1;  // SSE2, fastfail
  return 0;
}

PCM_SHIM_ABI void shim_GetSystemInfo(PcmSystemInfo* info) {
  if (info == nullptr) return;
  std::memset(info, 0, sizeof(*info));
  info->oem_id = 9;  // PROCESSOR_ARCHITECTURE_AMD64
  info->page_size = kPageSize;
  info->min_app = reinterpret_cast<void*>(static_cast<uintptr_t>(0x10000));
  info->max_app = reinterpret_cast<void*>(static_cast<uintptr_t>(0x7FFFFFFEFFFFull));
  info->active_mask = 1;
  info->num_procs = 1;
  info->proc_type = 8664;
  info->alloc_gran = 65536;
  info->proc_level = 6;
  info->proc_rev = 0;
}

PCM_SHIM_ABI void* shim_GetCurrentProcess() {
  return reinterpret_cast<void*>(static_cast<intptr_t>(-1));
}

PCM_SHIM_ABI void* shim_GetCurrentThread() {
  return reinterpret_cast<void*>(static_cast<intptr_t>(-2));
}

PCM_SHIM_ABI uint32_t shim_GetCurrentProcessId() { return process_id(); }

PCM_SHIM_ABI uint32_t shim_GetCurrentThreadId() { return 1; }

PCM_SHIM_ABI char* shim_GetCommandLineA() {
  static char empty[] = "";
  return empty;
}

PCM_SHIM_ABI char16_t* shim_GetCommandLineW() {
  static char16_t empty[] = u"";
  return empty;
}

PCM_SHIM_ABI uint32_t shim_GetEnvironmentVariableW(const char16_t* name,
                                                   char16_t* buffer,
                                                   uint32_t size) {
  (void)name;
  if (buffer != nullptr && size > 0) buffer[0] = 0;
  set_error(203);  // ERROR_ENVVAR_NOT_FOUND
  return 0;
}

PCM_SHIM_ABI int32_t shim_ReadProcessMemory(void* process, const void* address,
                                            void* buffer, size_t size,
                                            size_t* read) {
  (void)process;
  (void)address;
  (void)buffer;
  (void)size;
  if (read != nullptr) *read = 0;
  set_error(5);  // ERROR_ACCESS_DENIED
  return 0;
}

PCM_SHIM_ABI int32_t shim_WriteProcessMemory(void* process, void* address,
                                             const void* buffer, size_t size,
                                             size_t* written) {
  (void)process;
  (void)address;
  (void)buffer;
  (void)size;
  if (written != nullptr) *written = 0;
  set_error(5);
  return 0;
}

PCM_SHIM_ABI void* shim_CreateToolhelp32Snapshot(uint32_t flags,
                                                 uint32_t pid) {
  (void)flags;
  (void)pid;
  set_error(5);
  return reinterpret_cast<void*>(static_cast<intptr_t>(-1));
}

PCM_SHIM_ABI int32_t shim_Module32FirstW(void* snapshot, void* entry) {
  (void)snapshot;
  (void)entry;
  return 0;
}

PCM_SHIM_ABI int32_t shim_Module32NextW(void* snapshot, void* entry) {
  (void)snapshot;
  (void)entry;
  return 0;
}

PCM_SHIM_ABI int32_t shim_TerminateProcess(void* process, uint32_t code) {
  (void)process;
  (void)code;
  return 0;
}

PCM_SHIM_ABI void shim_ExitProcess(uint32_t code) {
  // Never end the loader process from mod code.
  (void)code;
  PcmShim* s = active();
  if (s != nullptr && s->host.log != nullptr) {
    s->host.log(s->host.ctx, "ExitProcess ignored by pcm shim");
  }
}

PCM_SHIM_ABI void* shim_GetStdHandle(uint32_t which) {
  (void)which;
  return reinterpret_cast<void*>(static_cast<intptr_t>(-1));
}

PCM_SHIM_ABI int32_t shim_GetConsoleMode(void* handle, uint32_t* mode) {
  (void)handle;
  if (mode != nullptr) *mode = 0;
  return 0;
}

PCM_SHIM_ABI uint32_t shim_GetConsoleOutputCP() { return 65001; }

PCM_SHIM_ABI void* module_handle_from_name(const char16_t* wide,
                                           const char* narrow) {
  PcmShim* s = active();
  if (s == nullptr) return nullptr;
  if ((wide == nullptr && narrow == nullptr) ||
      (wide != nullptr && wide[0] == 0) ||
      (narrow != nullptr && narrow[0] == '\0')) {
    return s->own_module;
  }
  const bool vh = wide != nullptr ? wide_ieq_ascii(wide, "vicehook.dll")
                                  : ascii_ieq(narrow, "vicehook.dll");
  if (vh) return s->vicehook_module;
  const bool self = wide != nullptr ? wide_ieq_ascii(wide, "mod.asi")
                                    : ascii_ieq(narrow, "mod.asi");
  if (self) return s->own_module;
  set_error(126);  // ERROR_MOD_NOT_FOUND
  return nullptr;
}

PCM_SHIM_ABI void* shim_GetModuleHandleW(const char16_t* name) {
  return module_handle_from_name(name, nullptr);
}

PCM_SHIM_ABI void* shim_GetModuleHandleA(const char* name) {
  return module_handle_from_name(nullptr, name);
}

PCM_SHIM_ABI int32_t shim_GetModuleHandleExW(uint32_t flags,
                                             const char16_t* name,
                                             void** out) {
  (void)flags;
  if (out == nullptr) return 0;
  void* handle = module_handle_from_name(name, nullptr);
  if (handle == nullptr) return 0;
  *out = handle;
  return 1;
}

PCM_SHIM_ABI int32_t shim_GetModuleHandleExA(uint32_t flags, const char* name,
                                             void** out) {
  (void)flags;
  if (out == nullptr) return 0;
  void* handle = module_handle_from_name(nullptr, name);
  if (handle == nullptr) return 0;
  *out = handle;
  return 1;
}

const char* module_path_utf8() {
  PcmShim* s = active();
  if (s != nullptr && s->host.module_path != nullptr) return s->host.module_path;
  return "mods\\mod.asi";
}

PCM_SHIM_ABI uint32_t shim_GetModuleFileNameW(void* module, char16_t* out,
                                              uint32_t cap) {
  (void)module;
  if (out == nullptr || cap == 0) return 0;
  const size_t full = utf8_to_utf16(module_path_utf8(), out, cap);
  return static_cast<uint32_t>(full >= cap ? cap : full);
}

PCM_SHIM_ABI void* shim_GetProcAddress(void* module, const char* name) {
  PcmShim* s = active();
  if (module == nullptr || name == nullptr ||
      reinterpret_cast<uintptr_t>(name) < 0x10000) {
    set_error(127);  // ERROR_PROC_NOT_FOUND
    return nullptr;
  }
  if (s != nullptr && module == s->vicehook_module) {
    void* fn = pcm_shim_vicehook_lookup(name);
    if (fn != nullptr) return fn;
  }
  set_error(127);
  return nullptr;
}

PCM_SHIM_ABI void* shim_LoadLibraryW(const char16_t* name) {
  return module_handle_from_name(name, nullptr);
}

PCM_SHIM_ABI void* shim_LoadLibraryA(const char* name) {
  return module_handle_from_name(nullptr, name);
}

PCM_SHIM_ABI void* shim_LoadLibraryExW(const char16_t* name, void* file,
                                       uint32_t flags) {
  (void)file;
  (void)flags;
  return module_handle_from_name(name, nullptr);
}

PCM_SHIM_ABI void* shim_LoadLibraryExA(const char* name, void* file,
                                       uint32_t flags) {
  (void)file;
  (void)flags;
  return module_handle_from_name(nullptr, name);
}

PCM_SHIM_ABI int32_t shim_FreeLibrary(void* module) {
  (void)module;
  return 1;
}

PCM_SHIM_ABI int32_t shim_DisableThreadLibraryCalls(void* module) {
  (void)module;
  return 1;
}

// ---- Kernel: heap and virtual memory -------------------------------------

std::mutex g_heap_mutex;
std::unordered_map<void*, size_t> g_heap_blocks;

bool heap_insert(void* ptr, size_t size) {
  try {
    std::lock_guard<std::mutex> lock(g_heap_mutex);
    g_heap_blocks.emplace(ptr, size);
  } catch (...) {
    return false;
  }
  return true;
}

bool heap_lookup(const void* ptr, size_t* size) {
  if (ptr == nullptr) return false;
  std::lock_guard<std::mutex> lock(g_heap_mutex);
  const auto it = g_heap_blocks.find(const_cast<void*>(ptr));
  if (it == g_heap_blocks.end()) return false;
  if (size != nullptr) *size = it->second;
  return true;
}

bool heap_erase(void* ptr, size_t* size) {
  if (ptr == nullptr) return false;
  std::lock_guard<std::mutex> lock(g_heap_mutex);
  const auto it = g_heap_blocks.find(ptr);
  if (it == g_heap_blocks.end()) return false;
  if (size != nullptr) *size = it->second;
  g_heap_blocks.erase(it);
  return true;
}

void heap_clear() {
  std::lock_guard<std::mutex> lock(g_heap_mutex);
  for (auto& item : g_heap_blocks) std::free(item.first);
  g_heap_blocks.clear();
}

void* heap_alloc_raw(size_t bytes) {
  const size_t want = bytes == 0 ? 1 : bytes;
  void* ptr = std::malloc(want);
  if (ptr == nullptr) return nullptr;
  std::memset(ptr, 0, want);
  if (!heap_insert(ptr, want)) {
    std::free(ptr);
    return nullptr;
  }
  return ptr;
}

bool heap_free_raw(void* ptr) {
  if (!heap_erase(ptr, nullptr)) return false;
  std::free(ptr);
  return true;
}

PCM_SHIM_ABI void* shim_GetProcessHeap() {
  return reinterpret_cast<void*>(static_cast<uintptr_t>(0x50434D48ull));
}

PCM_SHIM_ABI void* shim_HeapAlloc(void* heap, uint32_t flags, size_t bytes) {
  (void)heap;
  (void)flags;  // memory is always zeroed
  void* p = heap_alloc_raw(bytes);
  if (p == nullptr) set_error(8);  // ERROR_NOT_ENOUGH_MEMORY
  return p;
}

PCM_SHIM_ABI int32_t shim_HeapFree(void* heap, uint32_t flags, void* ptr) {
  (void)heap;
  (void)flags;
  if (ptr == nullptr) return 1;
  if (!heap_free_raw(ptr)) return 0;
  return 1;
}

PCM_SHIM_ABI void* shim_HeapReAlloc(void* heap, uint32_t flags, void* ptr,
                                    size_t bytes) {
  (void)heap;
  (void)flags;
  if (ptr == nullptr) return shim_HeapAlloc(nullptr, 0, bytes);
  size_t old_size = 0;
  if (!heap_lookup(ptr, &old_size)) {
    set_error(87);
    return nullptr;
  }
  void* out = heap_alloc_raw(bytes);
  if (out == nullptr) {
    set_error(8);
    return nullptr;
  }
  const size_t want = bytes == 0 ? 1 : bytes;
  const size_t copy = old_size < want ? old_size : want;
  std::memcpy(out, ptr, copy);
  heap_free_raw(ptr);
  return out;
}

PCM_SHIM_ABI size_t shim_HeapSize(void* heap, uint32_t flags, const void* ptr) {
  (void)heap;
  (void)flags;
  size_t size = 0;
  if (!heap_lookup(ptr, &size)) return static_cast<size_t>(-1);
  return size;
}

PCM_SHIM_ABI void* shim_VirtualAlloc(void* address, size_t size,
                                     uint32_t allocation_type,
                                     uint32_t protect) {
  (void)address;
  (void)allocation_type;
  (void)protect;
  if (size == 0 || size > static_cast<size_t>(-1) - kPageSize) {
    set_error(87);
    return nullptr;
  }
  const size_t rounded = ((size + kPageSize - 1) / kPageSize) * kPageSize;
  void* out = nullptr;
#if defined(_MSC_VER)
  out = std::calloc(1, rounded);
#else
  if (posix_memalign(&out, kPageSize, rounded) != 0) out = nullptr;
  if (out != nullptr) std::memset(out, 0, rounded);
#endif
  if (out == nullptr) set_error(8);
  return out;
}

PCM_SHIM_ABI int32_t shim_VirtualFree(void* address, size_t size,
                                      uint32_t free_type) {
  if (address == nullptr) {
    return (free_type == 0x8000u && size == 0) ? 1 : 0;
  }
  if ((free_type & 0x8000u) != 0) {  // MEM_RELEASE
    if (size != 0) {
      set_error(87);
      return 0;
    }
    std::free(address);
    return 1;
  }
  if ((free_type & 0x4000u) != 0) {  // MEM_DECOMMIT
    if (size > 0) std::memset(address, 0, size);
    return 1;
  }
  set_error(87);
  return 0;
}

PCM_SHIM_ABI int32_t shim_VirtualProtect(void* address, size_t size,
                                         uint32_t new_protect,
                                         uint32_t* old_protect) {
  if (address == nullptr) {
    set_error(487);
    return 0;
  }
  (void)size;
  (void)new_protect;
  if (old_protect != nullptr) *old_protect = 0x04u;  // PAGE_READWRITE
  return 1;
}

PCM_SHIM_ABI size_t shim_VirtualQuery(const void* address,
                                      PcmMemoryBasicInformation* out,
                                      size_t length) {
  if (out == nullptr || length < sizeof(*out)) return 0;
  std::memset(out, 0, sizeof(*out));
  const uintptr_t addr = reinterpret_cast<uintptr_t>(address);
  const uintptr_t base = addr & ~static_cast<uintptr_t>(kPageSize - 1);
  out->base_address = reinterpret_cast<void*>(base);
  out->allocation_base = reinterpret_cast<void*>(base);
  out->allocation_protect = 0x04u;
  out->region_size = kPageSize;
  out->state = 0x1000u;    // MEM_COMMIT
  out->protect = 0x04u;    // PAGE_READWRITE
  out->type = 0x20000u;    // MEM_PRIVATE
  return sizeof(*out);
}

PCM_SHIM_ABI int32_t shim_FlushInstructionCache(void* process,
                                                const void* base, size_t size) {
  (void)process;
  (void)base;
  (void)size;
  return 1;
}

PCM_SHIM_ABI void* shim_GlobalAlloc(uint32_t flags, size_t bytes) {
  (void)flags;  // memory is always zeroed
  return heap_alloc_raw(bytes);
}

PCM_SHIM_ABI void* shim_GlobalFree(void* ptr) {
  if (ptr == nullptr) return nullptr;
  if (!heap_free_raw(ptr)) return ptr;
  return nullptr;
}

PCM_SHIM_ABI void* shim_GlobalLock(void* ptr) { return ptr; }

PCM_SHIM_ABI int32_t shim_GlobalUnlock(void* ptr) {
  return ptr != nullptr ? 1 : 0;
}

PCM_SHIM_ABI size_t shim_GlobalSize(void* ptr) {
  size_t size = 0;
  return heap_lookup(ptr, &size) ? size : 0;
}

// ---- Kernel: time --------------------------------------------------------

void unix_ms_to_system_time(uint64_t unix_ms, PcmSystemTime* st) {
  const uint64_t secs = unix_ms / 1000;
  const uint64_t ms = unix_ms % 1000;
  uint64_t days = secs / 86400;
  const uint64_t rem = secs % 86400;
  // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
  const uint64_t z = days + 719468;
  const uint64_t era = z / 146097;
  const uint64_t doe = z - era * 146097;
  const uint64_t yoe =
      (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  const uint64_t y = yoe + era * 400;
  const uint64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  const uint64_t mp = (5 * doy + 2) / 153;
  const uint64_t d = doy - (153 * mp + 2) / 5 + 1;
  const uint64_t m = mp < 10 ? mp + 3 : mp - 9;
  const uint64_t year = m <= 2 ? y + 1 : y;
  st->year = static_cast<uint16_t>(year);
  st->month = static_cast<uint16_t>(m);
  st->day_of_week = static_cast<uint16_t>((days + 4) % 7);
  st->day = static_cast<uint16_t>(d);
  st->hour = static_cast<uint16_t>(rem / 3600);
  st->minute = static_cast<uint16_t>((rem % 3600) / 60);
  st->second = static_cast<uint16_t>(rem % 60);
  st->milliseconds = static_cast<uint16_t>(ms);
}

void unix_ms_to_file_time(uint64_t unix_ms, PcmFileTime* ft) {
  const uint64_t value = unix_ms * 10000ull + 116444736000000000ull;
  ft->low = static_cast<uint32_t>(value & 0xFFFFFFFFu);
  ft->high = static_cast<uint32_t>(value >> 32);
}

PCM_SHIM_ABI uint32_t shim_GetTickCount() {
  return static_cast<uint32_t>(host_ticks());
}

PCM_SHIM_ABI uint64_t shim_GetTickCount64() { return host_ticks(); }

PCM_SHIM_ABI int32_t shim_QueryPerformanceCounter(int64_t* out) {
  if (out == nullptr) return 0;
  PcmShim* s = active();
  uint64_t value = 0;
  if (s != nullptr && s->host.performance_counter != nullptr) {
    value = s->host.performance_counter(s->host.ctx);
  } else {
    value = host_ticks();
  }
  *out = static_cast<int64_t>(value);
  return 1;
}

PCM_SHIM_ABI int32_t shim_QueryPerformanceFrequency(int64_t* out) {
  if (out == nullptr) return 0;
  PcmShim* s = active();
  uint64_t freq = s != nullptr ? s->host.performance_frequency : 1000000;
  if (freq == 0) freq = 1000000;
  *out = static_cast<int64_t>(freq);
  return 1;
}

PCM_SHIM_ABI void shim_GetSystemTimeAsFileTime(PcmFileTime* ft) {
  if (ft == nullptr) return;
  unix_ms_to_file_time(host_wall_ms(), ft);
}

PCM_SHIM_ABI void shim_GetSystemTimePreciseAsFileTime(PcmFileTime* ft) {
  shim_GetSystemTimeAsFileTime(ft);
}

PCM_SHIM_ABI void shim_GetLocalTime(PcmSystemTime* st) {
  if (st == nullptr) return;
  unix_ms_to_system_time(host_wall_ms(), st);
}

PCM_SHIM_ABI int32_t shim_CompareFileTime(const PcmFileTime* a,
                                          const PcmFileTime* b) {
  if (a == nullptr || b == nullptr) return 0;
  const uint64_t va = (static_cast<uint64_t>(a->high) << 32) | a->low;
  const uint64_t vb = (static_cast<uint64_t>(b->high) << 32) | b->low;
  if (va < vb) return -1;
  if (va > vb) return 1;
  return 0;
}

PCM_SHIM_ABI uint32_t shim_GetTimeZoneInformation(void* out) {
  if (out != nullptr) std::memset(out, 0, 172);
  return 0;  // TIME_ZONE_ID_UNKNOWN: times are reported as UTC
}

// ---- Kernel: TLS and FLS -------------------------------------------------

PCM_SHIM_ABI uint32_t shim_TlsAlloc() {
  PcmShim* s = active();
  if (s == nullptr) return kTlsOutOfIndexes;
  for (size_t i = 0; i < kMaxTls; ++i) {
    if (!s->tls_used[i]) {
      s->tls_used[i] = true;
      s->tls[i] = nullptr;
      return static_cast<uint32_t>(i);
    }
  }
  return kTlsOutOfIndexes;
}

PCM_SHIM_ABI int32_t shim_TlsFree(uint32_t index) {
  PcmShim* s = active();
  if (s == nullptr || index >= kMaxTls || !s->tls_used[index]) return 0;
  s->tls_used[index] = false;
  s->tls[index] = nullptr;
  return 1;
}

PCM_SHIM_ABI void* shim_TlsGetValue(uint32_t index) {
  PcmShim* s = active();
  if (s == nullptr || index >= kMaxTls || !s->tls_used[index]) {
    set_error(87);
    return nullptr;
  }
  return s->tls[index];
}

PCM_SHIM_ABI int32_t shim_TlsSetValue(uint32_t index, void* value) {
  PcmShim* s = active();
  if (s == nullptr || index >= kMaxTls || !s->tls_used[index]) {
    set_error(87);
    return 0;
  }
  s->tls[index] = value;
  return 1;
}

PCM_SHIM_ABI uint32_t shim_FlsAlloc(void* callback) {
  (void)callback;
  PcmShim* s = active();
  if (s == nullptr) return kTlsOutOfIndexes;
  for (size_t i = 0; i < kMaxTls; ++i) {
    if (!s->fls_used[i]) {
      s->fls_used[i] = true;
      s->fls[i] = nullptr;
      return static_cast<uint32_t>(i);
    }
  }
  return kTlsOutOfIndexes;
}

PCM_SHIM_ABI int32_t shim_FlsFree(uint32_t index) {
  PcmShim* s = active();
  if (s == nullptr || index >= kMaxTls || !s->fls_used[index]) return 0;
  s->fls_used[index] = false;
  s->fls[index] = nullptr;
  return 1;
}

PCM_SHIM_ABI void* shim_FlsGetValue(uint32_t index) {
  PcmShim* s = active();
  if (s == nullptr || index >= kMaxTls || !s->fls_used[index]) return nullptr;
  return s->fls[index];
}

PCM_SHIM_ABI int32_t shim_FlsSetValue(uint32_t index, void* value) {
  PcmShim* s = active();
  if (s == nullptr || index >= kMaxTls || !s->fls_used[index]) return 0;
  s->fls[index] = value;
  return 1;
}

// ---- Kernel: sync objects ------------------------------------------------

enum class SyncKind { Event, Mutex, Timer };

struct SyncObject {
  SyncKind kind = SyncKind::Event;
  bool manual_reset = false;
  bool signaled = false;
  uint32_t owner = 0;  // mutex owner thread id; 0 = unowned
  uint32_t recursion = 0;
  std::mutex lock;
  std::condition_variable cv;
};

bool track_sync(PcmShim* s, void* handle) {
  for (size_t i = 0; i < kMaxTls; ++i) {
    if (s->sync_objects[i] == nullptr) {
      s->sync_objects[i] = handle;
      return true;
    }
  }
  return false;
}

SyncObject* find_sync(PcmShim* s, void* handle) {
  if (s == nullptr || handle == nullptr) return nullptr;
  for (size_t i = 0; i < kMaxTls; ++i) {
    if (s->sync_objects[i] == handle) return static_cast<SyncObject*>(handle);
  }
  return nullptr;
}

void untrack_sync(PcmShim* s, void* handle) {
  if (s == nullptr) return;
  for (size_t i = 0; i < kMaxTls; ++i) {
    if (s->sync_objects[i] == handle) {
      s->sync_objects[i] = nullptr;
      return;
    }
  }
}

void* create_sync(SyncKind kind, bool manual_reset, bool initial) {
  PcmShim* s = active();
  if (s == nullptr) {
    set_error(6);
    return nullptr;
  }
  SyncObject* o = new (std::nothrow) SyncObject();
  if (o == nullptr) {
    set_error(8);
    return nullptr;
  }
  o->kind = kind;
  o->manual_reset = manual_reset;
  o->signaled = initial;
  if (!track_sync(s, o)) {
    delete o;
    set_error(8);
    return nullptr;
  }
  return o;
}

bool sync_ready(SyncObject* o) {
  if (o->kind == SyncKind::Mutex) return o->owner == 0 || o->owner == 1;
  return o->signaled;
}

void sync_take(SyncObject* o) {
  if (o->kind == SyncKind::Mutex) {
    o->owner = 1;
    ++o->recursion;
  } else if (!o->manual_reset) {
    o->signaled = false;
  }
}

uint32_t wait_single_impl(void* handle, uint32_t ms) {
  SyncObject* o = find_sync(active(), handle);
  if (o == nullptr) {
    set_error(6);  // ERROR_INVALID_HANDLE
    return kWaitFailed;
  }
  std::unique_lock<std::mutex> lk(o->lock);
  auto ready = [o]() { return sync_ready(o); };
  if (!ready()) {
    if (ms == 0) return kWaitTimeout;
    if (ms == kInfinite) {
      o->cv.wait(lk, ready);
    } else if (!o->cv.wait_for(lk, std::chrono::milliseconds(ms), ready)) {
      return kWaitTimeout;
    }
  }
  sync_take(o);
  return kWaitObject0;
}

PCM_SHIM_ABI int32_t shim_CloseHandle(void* handle) {
  if (handle == nullptr) {
    set_error(6);
    return 0;
  }
  PcmShim* s = active();
  if (SyncObject* o = find_sync(s, handle)) {
    untrack_sync(s, handle);
    delete o;
    return 1;
  }
  if (handle == reinterpret_cast<void*>(static_cast<intptr_t>(-1)) ||
      handle == reinterpret_cast<void*>(static_cast<intptr_t>(-2))) {
    set_error(6);
    return 0;
  }
  return 1;
}

PCM_SHIM_ABI void* shim_CreateEventW(void* attrs, int32_t manual_reset,
                                     int32_t initial_state,
                                     const char16_t* name) {
  (void)attrs;
  (void)name;
  return create_sync(SyncKind::Event, manual_reset != 0, initial_state != 0);
}

PCM_SHIM_ABI void* shim_CreateEventA(void* attrs, int32_t manual_reset,
                                     int32_t initial_state, const char* name) {
  (void)attrs;
  (void)name;
  return create_sync(SyncKind::Event, manual_reset != 0, initial_state != 0);
}

PCM_SHIM_ABI void* shim_OpenEventW(uint32_t access, int32_t inherit,
                                   const char16_t* name) {
  (void)access;
  (void)inherit;
  (void)name;
  set_error(2);  // named objects are not supported
  return nullptr;
}

PCM_SHIM_ABI int32_t shim_SetEvent(void* handle) {
  SyncObject* o = find_sync(active(), handle);
  if (o == nullptr || o->kind != SyncKind::Event) {
    set_error(6);
    return 0;
  }
  {
    std::lock_guard<std::mutex> lk(o->lock);
    o->signaled = true;
  }
  o->cv.notify_all();
  return 1;
}

PCM_SHIM_ABI int32_t shim_ResetEvent(void* handle) {
  SyncObject* o = find_sync(active(), handle);
  if (o == nullptr || o->kind != SyncKind::Event) {
    set_error(6);
    return 0;
  }
  std::lock_guard<std::mutex> lk(o->lock);
  o->signaled = false;
  return 1;
}

PCM_SHIM_ABI void* shim_CreateMutexW(void* attrs, int32_t initial_owner,
                                     const char16_t* name) {
  (void)attrs;
  (void)name;
  void* h = create_sync(SyncKind::Mutex, false, false);
  if (h != nullptr && initial_owner != 0) {
    SyncObject* o = static_cast<SyncObject*>(h);
    o->owner = 1;
    o->recursion = 1;
  }
  return h;
}

PCM_SHIM_ABI void* shim_CreateMutexA(void* attrs, int32_t initial_owner,
                                     const char* name) {
  (void)attrs;
  (void)name;
  void* h = create_sync(SyncKind::Mutex, false, false);
  if (h != nullptr && initial_owner != 0) {
    SyncObject* o = static_cast<SyncObject*>(h);
    o->owner = 1;
    o->recursion = 1;
  }
  return h;
}

PCM_SHIM_ABI int32_t shim_ReleaseMutex(void* handle) {
  SyncObject* o = find_sync(active(), handle);
  if (o == nullptr || o->kind != SyncKind::Mutex || o->owner != 1) {
    set_error(288);  // ERROR_NOT_OWNER
    return 0;
  }
  {
    std::lock_guard<std::mutex> lk(o->lock);
    if (o->recursion > 0) --o->recursion;
    if (o->recursion == 0) o->owner = 0;
  }
  o->cv.notify_all();
  return 1;
}

PCM_SHIM_ABI uint32_t shim_WaitForSingleObject(void* handle, uint32_t ms) {
  return wait_single_impl(handle, ms);
}

PCM_SHIM_ABI uint32_t shim_WaitForSingleObjectEx(void* handle, uint32_t ms,
                                                 int32_t alertable) {
  (void)alertable;
  return wait_single_impl(handle, ms);
}

PCM_SHIM_ABI uint32_t shim_WaitForMultipleObjects(uint32_t count,
                                                  void* const* handles,
                                                  int32_t wait_all,
                                                  uint32_t ms) {
  if (count == 0 || count > kMaxTls || handles == nullptr) {
    set_error(87);
    return kWaitFailed;
  }
  PcmShim* s = active();
  SyncObject* objects[kMaxTls] = {};
  for (uint32_t i = 0; i < count; ++i) {
    objects[i] = find_sync(s, handles[i]);
    if (objects[i] == nullptr) {
      set_error(6);
      return kWaitFailed;
    }
  }
  if (count == 1) return wait_single_impl(handles[0], ms);

  uint64_t start = host_ticks();
  uint64_t elapsed = 0;
  for (;;) {
    uint32_t signaled_count = 0;
    uint32_t first = 0;
    bool have_first = false;
    for (uint32_t i = 0; i < count; ++i) {
      std::lock_guard<std::mutex> lk(objects[i]->lock);
      if (sync_ready(objects[i])) {
        ++signaled_count;
        if (!have_first) {
          first = i;
          have_first = true;
        }
      }
    }
    if (wait_all != 0 ? signaled_count == count : have_first) {
      if (wait_all != 0) {
        for (uint32_t i = 0; i < count; ++i) {
          std::lock_guard<std::mutex> lk(objects[i]->lock);
          if (sync_ready(objects[i])) sync_take(objects[i]);
        }
        return kWaitObject0;
      }
      return wait_single_impl(handles[first], 0);
    }
    if (ms == 0) return kWaitTimeout;
    if (s == nullptr || s->host.sleep_ms == nullptr) return kWaitTimeout;
    host_sleep(1);
    const uint64_t now = host_ticks();
    if (now >= start) elapsed += now - start;
    start = now;
    if (ms != kInfinite && elapsed >= ms) return kWaitTimeout;
  }
}

PCM_SHIM_ABI void* shim_CreateWaitableTimerExW(void* attrs,
                                               const char16_t* name,
                                               uint32_t flags,
                                               uint32_t access) {
  (void)attrs;
  (void)name;
  (void)flags;
  (void)access;
  return create_sync(SyncKind::Timer, true, false);
}

PCM_SHIM_ABI int32_t shim_SetWaitableTimer(void* handle, const int64_t* due,
                                           int32_t period, void* completion,
                                           void* arg, int32_t resume) {
  (void)due;
  (void)period;
  (void)completion;
  (void)arg;
  (void)resume;
  SyncObject* o = find_sync(active(), handle);
  if (o == nullptr || o->kind != SyncKind::Timer) {
    set_error(6);
    return 0;
  }
  {
    std::lock_guard<std::mutex> lk(o->lock);
    o->signaled = true;
  }
  o->cv.notify_all();
  return 1;
}

PCM_SHIM_ABI void shim_InitializeCriticalSection(void* cs) { (void)cs; }
PCM_SHIM_ABI int32_t shim_InitializeCriticalSectionAndSpinCount(void* cs,
                                                                 uint32_t spin) {
  (void)cs;
  (void)spin;
  return 1;
}
PCM_SHIM_ABI int32_t shim_InitializeCriticalSectionEx(void* cs, uint32_t spin,
                                                      uint32_t flags) {
  (void)cs;
  (void)spin;
  (void)flags;
  return 1;
}
PCM_SHIM_ABI void shim_EnterCriticalSection(void* cs) { (void)cs; }
PCM_SHIM_ABI void shim_LeaveCriticalSection(void* cs) { (void)cs; }
PCM_SHIM_ABI int32_t shim_TryEnterCriticalSection(void* cs) {
  (void)cs;
  return 1;
}
PCM_SHIM_ABI void shim_DeleteCriticalSection(void* cs) { (void)cs; }
PCM_SHIM_ABI void shim_InitializeSRWLock(void* lock) { (void)lock; }
PCM_SHIM_ABI void shim_AcquireSRWLockExclusive(void* lock) { (void)lock; }
PCM_SHIM_ABI void shim_AcquireSRWLockShared(void* lock) { (void)lock; }
PCM_SHIM_ABI void shim_ReleaseSRWLockExclusive(void* lock) { (void)lock; }
PCM_SHIM_ABI void shim_ReleaseSRWLockShared(void* lock) { (void)lock; }
PCM_SHIM_ABI uint8_t shim_TryAcquireSRWLockExclusive(void* lock) {
  (void)lock;
  return 1;
}
PCM_SHIM_ABI uint8_t shim_TryAcquireSRWLockShared(void* lock) {
  (void)lock;
  return 1;
}
PCM_SHIM_ABI void shim_InitializeConditionVariable(void* cond) { (void)cond; }
PCM_SHIM_ABI int32_t shim_SleepConditionVariableCS(void* cond, void* cs,
                                                   uint32_t ms) {
  (void)cond;
  (void)cs;
  (void)ms;
  return 1;
}
PCM_SHIM_ABI int32_t shim_SleepConditionVariableSRW(void* cond, void* lock,
                                                    uint32_t ms,
                                                    uint32_t flags) {
  (void)cond;
  (void)lock;
  (void)ms;
  (void)flags;
  return 1;
}
PCM_SHIM_ABI void shim_WakeConditionVariable(void* cond) { (void)cond; }
PCM_SHIM_ABI void shim_WakeAllConditionVariable(void* cond) { (void)cond; }
PCM_SHIM_ABI void shim_InitializeSListHead(void* head) {
  if (head != nullptr) std::memset(head, 0, 16);
}
PCM_SHIM_ABI void* shim_InterlockedFlushSList(void* head) {
  (void)head;
  return nullptr;
}

// ---- Kernel: threads and sleeps ------------------------------------------

PCM_SHIM_ABI void shim_Sleep(uint32_t ms) {
  host_sleep(ms == kInfinite ? 1u : ms);
}

PCM_SHIM_ABI int32_t shim_SwitchToThread() { return 1; }

PCM_SHIM_ABI int32_t shim_IsThreadAFiber() { return 0; }

PCM_SHIM_ABI int32_t shim_SetThreadPriority(void* thread, int32_t priority) {
  (void)thread;
  (void)priority;
  return 1;
}

PCM_SHIM_ABI uint32_t shim_ResumeThread(void* thread) {
  (void)thread;
  return 0;
}

PCM_SHIM_ABI uint32_t shim_SuspendThread(void* thread) {
  (void)thread;
  return 0;
}

PCM_SHIM_ABI int32_t shim_SetThreadStackGuarantee(uint32_t* size) {
  if (size != nullptr && *size < 65536) *size = 65536;
  return 1;
}

PCM_SHIM_ABI void* shim_CreateThread(void* attrs, size_t stack_size,
                                     PcmThreadStart start, void* param,
                                     uint32_t flags, uint32_t* thread_id) {
  (void)attrs;
  (void)stack_size;
  (void)flags;
  if (thread_id != nullptr) *thread_id = 1;
  if (start == nullptr) {
    set_error(87);
    return nullptr;
  }
  PcmShim* s = active();
  if (s == nullptr || s->host.thread_create == nullptr) {
    set_error(8);
    return nullptr;
  }
  void* handle = s->host.thread_create(s->host.ctx, start, param);
  if (handle == nullptr) set_error(8);
  return handle;
}

// ---- Kernel: strings and code pages --------------------------------------

int32_t compare_strings(const char16_t* a, int32_t ca, const char16_t* b,
                        int32_t cb, bool ignore_case) {
  auto at = [](const char16_t* s, int32_t c, int32_t i) -> char16_t {
    if (c < 0) return s[i];
    return i < c ? s[i] : 0;
  };
  auto fold = [ignore_case](char16_t c) -> char16_t {
    if (ignore_case && c >= u'A' && c <= u'Z') {
      return static_cast<char16_t>(c - u'A' + u'a');
    }
    return c;
  };
  for (int32_t i = 0;; ++i) {
    char16_t x = at(a, ca, i);
    char16_t y = at(b, cb, i);
    if (ca >= 0 && i >= ca) x = 0;
    if (cb >= 0 && i >= cb) y = 0;
    const char16_t fx = fold(x);
    const char16_t fy = fold(y);
    if (fx != fy) return fx < fy ? 1 : 3;
    if (fx == 0) return 2;
  }
}

PCM_SHIM_ABI int32_t shim_MultiByteToWideChar(uint32_t code_page,
                                              uint32_t flags,
                                              const char* src, int32_t src_len,
                                              char16_t* dst, int32_t dst_cap) {
  (void)flags;
  if (src == nullptr || src_len < -1 || dst_cap < 0) {
    set_error(87);
    return 0;
  }
  if (src_len == 0) return 0;
  const bool latin1 = code_page == 437 || code_page == 1252;
  if (!(code_page == 0 || code_page == 65001 || latin1)) {
    set_error(87);
    return 0;
  }
  size_t in_len = 0;
  bool include_nul = false;
  if (src_len < 0) {
    in_len = std::strlen(src);
    include_nul = true;
  } else {
    in_len = static_cast<size_t>(src_len);
  }
  int n = 0;
  const char* p = src;
  const char* end = src + in_len;
  while (p < end) {
    uint32_t cp = 0;
    if (latin1) {
      cp = static_cast<unsigned char>(*p++);
    } else {
      if (!next_utf8(p, &cp) || p > end) {
        set_error(13);  // ERROR_INVALID_DATA
        return 0;
      }
    }
    put_utf16(dst, dst_cap, n, cp);
  }
  if (include_nul) put_utf16(dst, dst_cap, n, 0);
  if (dst != nullptr && dst_cap > 0 && n > dst_cap) {
    set_error(122);  // ERROR_INSUFFICIENT_BUFFER
    return 0;
  }
  return n;
}

PCM_SHIM_ABI int32_t shim_WideCharToMultiByte(uint32_t code_page,
                                              uint32_t flags,
                                              const char16_t* src,
                                              int32_t src_len, char* dst,
                                              int32_t dst_cap,
                                              const char* default_char,
                                              int32_t* used_default) {
  (void)flags;
  if (used_default != nullptr) *used_default = 0;
  if (src == nullptr || src_len < -1 || dst_cap < 0) {
    set_error(87);
    return 0;
  }
  if (src_len == 0) return 0;
  const bool latin1 = code_page == 437 || code_page == 1252;
  if (!(code_page == 0 || code_page == 65001 || latin1)) {
    set_error(87);
    return 0;
  }
  size_t in_len = 0;
  bool include_nul = false;
  if (src_len < 0) {
    while (src[in_len] != 0) ++in_len;
    include_nul = true;
  } else {
    in_len = static_cast<size_t>(src_len);
  }
  char fallback = (default_char != nullptr) ? default_char[0] : '?';
  if (fallback == '\0') fallback = '?';
  int n = 0;
  auto put_byte = [&](uint8_t byte) {
    if (dst != nullptr && n < dst_cap) dst[n] = static_cast<char>(byte);
    ++n;
  };
  auto put_utf8 = [&](uint32_t cp) {
    char tmp[4];
    const int len = encode_utf8(cp, tmp);
    for (int i = 0; i < len; ++i) put_byte(static_cast<uint8_t>(tmp[i]));
  };
  for (size_t i = 0; i < in_len; ++i) {
    uint32_t cp = src[i];
    if (cp >= 0xD800 && cp <= 0xDBFF) {
      if (i + 1 < in_len && src[i + 1] >= 0xDC00 && src[i + 1] <= 0xDFFF) {
        cp = 0x10000 + ((cp - 0xD800) << 10) + (src[i + 1] - 0xDC00);
        ++i;
      } else {
        if (used_default != nullptr) *used_default = 1;
        put_byte(static_cast<uint8_t>(fallback));
        continue;
      }
    } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
      if (used_default != nullptr) *used_default = 1;
      put_byte(static_cast<uint8_t>(fallback));
      continue;
    }
    if (latin1) {
      if (cp <= 0xFF) {
        put_byte(static_cast<uint8_t>(cp));
      } else {
        if (used_default != nullptr) *used_default = 1;
        put_byte(static_cast<uint8_t>(fallback));
      }
    } else {
      put_utf8(cp);
    }
  }
  if (include_nul) put_byte(0);
  if (dst != nullptr && dst_cap > 0 && n > dst_cap) {
    set_error(122);
    return 0;
  }
  return n;
}

PCM_SHIM_ABI int32_t shim_lstrlenW(const char16_t* s) {
  if (s == nullptr) return 0;
  int32_t n = 0;
  while (s[n] != 0) ++n;
  return n;
}

PCM_SHIM_ABI uint32_t shim_GetACP() { return 65001; }
PCM_SHIM_ABI uint32_t shim_GetOEMCP() { return 437; }

PCM_SHIM_ABI int32_t shim_IsValidCodePage(uint32_t code_page) {
  return (code_page == 65001 || code_page == 437 || code_page == 1252) ? 1 : 0;
}

PCM_SHIM_ABI int32_t shim_GetCPInfo(uint32_t code_page, PcmCpInfo* info) {
  if (info == nullptr) return 0;
  std::memset(info, 0, sizeof(*info));
  info->max_char_size = (code_page == 65001 || code_page == 0) ? 4u : 1u;
  info->default_char[0] = '?';
  return 1;
}

PCM_SHIM_ABI int32_t shim_CompareStringW(uint32_t locale, uint32_t flags,
                                         const char16_t* a, int32_t ca,
                                         const char16_t* b, int32_t cb) {
  (void)locale;
  if (a == nullptr || b == nullptr) {
    set_error(87);
    return 0;
  }
  return compare_strings(a, ca, b, cb, (flags & 1u) != 0);  // NORM_IGNORECASE
}

PCM_SHIM_ABI int32_t shim_CompareStringOrdinal(const char16_t* a, int32_t ca,
                                               const char16_t* b, int32_t cb,
                                               int32_t ignore_case) {
  if (a == nullptr || b == nullptr) return 0;
  return compare_strings(a, ca, b, cb, ignore_case != 0);
}

PCM_SHIM_ABI uint32_t shim_GetUserDefaultLCID() { return 0x0409; }

PCM_SHIM_ABI int32_t shim_IsValidLocale(uint32_t locale, uint32_t flags) {
  (void)locale;
  (void)flags;
  return 1;
}

// ---- user32 --------------------------------------------------------------

PcmShim* shim_state() { return active(); }

void window_box(int32_t* left, int32_t* top, int32_t* right, int32_t* bottom) {
  int32_t l = 0;
  int32_t t = 0;
  int32_t r = 1280;
  int32_t b = 720;
  PcmShim* s = shim_state();
  if (s != nullptr && s->host.window_rect != nullptr) {
    s->host.window_rect(s->host.ctx, &l, &t, &r, &b);
  }
  if (left != nullptr) *left = l;
  if (top != nullptr) *top = t;
  if (right != nullptr) *right = r;
  if (bottom != nullptr) *bottom = b;
}

PCM_SHIM_ABI int32_t shim_GetClientRect(void* hwnd, PcmRect* out) {
  (void)hwnd;
  if (out == nullptr) return 0;
  int32_t l = 0, t = 0, r = 0, b = 0;
  window_box(&l, &t, &r, &b);
  out->left = 0;
  out->top = 0;
  out->right = r - l;
  out->bottom = b - t;
  return 1;
}

PCM_SHIM_ABI int32_t shim_GetWindowRect(void* hwnd, PcmRect* out) {
  (void)hwnd;
  if (out == nullptr) return 0;
  window_box(&out->left, &out->top, &out->right, &out->bottom);
  return 1;
}

PCM_SHIM_ABI int32_t shim_ClientToScreen(void* hwnd, PcmPoint* point) {
  (void)hwnd;
  return point != nullptr ? 1 : 0;
}

PCM_SHIM_ABI int32_t shim_ScreenToClient(void* hwnd, PcmPoint* point) {
  (void)hwnd;
  return point != nullptr ? 1 : 0;
}

PCM_SHIM_ABI int32_t shim_GetCursorPos(PcmPoint* out) {
  if (out == nullptr) return 0;
  out->x = 0;
  out->y = 0;
  PcmShim* s = shim_state();
  if (s != nullptr && s->host.cursor_pos != nullptr) {
    return s->host.cursor_pos(s->host.ctx, &out->x, &out->y);
  }
  return 1;
}

PCM_SHIM_ABI int32_t shim_SetCursorPos(int32_t x, int32_t y) {
  (void)x;
  (void)y;
  return 1;
}

PCM_SHIM_ABI int32_t shim_GetClipCursor(PcmRect* out) {
  if (out == nullptr) return 0;
  return shim_GetWindowRect(nullptr, out);
}

PCM_SHIM_ABI int32_t shim_ClipCursor(const PcmRect* rect) {
  (void)rect;
  return 1;
}

PCM_SHIM_ABI void* shim_GetForegroundWindow() {
  return reinterpret_cast<void*>(static_cast<uintptr_t>(0x10001));
}

PCM_SHIM_ABI int32_t shim_IsWindow(void* hwnd) { return hwnd != nullptr ? 1 : 0; }

PCM_SHIM_ABI int32_t shim_IsWindowVisible(void* hwnd) {
  return hwnd != nullptr ? 1 : 0;
}

PCM_SHIM_ABI int32_t shim_GetSystemMetrics(int32_t index) {
  int32_t l = 0, t = 0, r = 0, b = 0;
  window_box(&l, &t, &r, &b);
  if (index == 0) return r - l;
  if (index == 1) return b - t;
  return 0;
}

PCM_SHIM_ABI int16_t shim_GetAsyncKeyState(int32_t vk) {
  PcmShim* s = shim_state();
  if (s != nullptr && s->host.key_state != nullptr) {
    return static_cast<int16_t>(s->host.key_state(s->host.ctx, vk));
  }
  return 0;
}

PCM_SHIM_ABI int16_t shim_GetKeyState(int32_t vk) {
  (void)vk;
  return 0;
}

PCM_SHIM_ABI int32_t shim_OpenClipboard(void* hwnd) {
  (void)hwnd;
  return 1;
}

PCM_SHIM_ABI int32_t shim_CloseClipboard() { return 1; }
PCM_SHIM_ABI int32_t shim_EmptyClipboard() { return 1; }

PCM_SHIM_ABI void* shim_GetClipboardData(uint32_t format) {
  (void)format;
  return nullptr;
}

PCM_SHIM_ABI void* shim_SetClipboardData(uint32_t format, void* data) {
  (void)format;
  (void)data;
  return nullptr;
}

PCM_SHIM_ABI int32_t shim_GetClassNameW(void* hwnd, char16_t* out, int32_t cap) {
  (void)hwnd;
  if (out != nullptr && cap > 0) out[0] = 0;
  return 0;
}

PCM_SHIM_ABI int64_t shim_GetWindowLongPtrW(void* hwnd, int32_t index) {
  (void)hwnd;
  (void)index;
  return 0;
}

PCM_SHIM_ABI int64_t shim_SetWindowLongPtrW(void* hwnd, int32_t index,
                                            int64_t value) {
  (void)hwnd;
  (void)index;
  (void)value;
  return 0;
}

PCM_SHIM_ABI void* shim_GetPropW(void* hwnd, const char16_t* name) {
  (void)hwnd;
  (void)name;
  return nullptr;
}

PCM_SHIM_ABI int32_t shim_SetPropW(void* hwnd, const char16_t* name,
                                   void* data) {
  (void)hwnd;
  (void)name;
  (void)data;
  return 1;
}

PCM_SHIM_ABI void* shim_RemovePropW(void* hwnd, const char16_t* name) {
  (void)hwnd;
  (void)name;
  return nullptr;
}

PCM_SHIM_ABI int32_t shim_EnumWindows(void* callback, intptr_t lparam) {
  (void)callback;
  (void)lparam;
  return 1;
}

PCM_SHIM_ABI uint32_t shim_GetWindowThreadProcessId(void* hwnd,
                                                    uint32_t* pid) {
  (void)hwnd;
  if (pid != nullptr) *pid = process_id();
  return 1;
}

PCM_SHIM_ABI int64_t shim_DefWindowProcW(void* hwnd, uint32_t msg,
                                         uint64_t wparam, int64_t lparam) {
  (void)hwnd;
  (void)msg;
  (void)wparam;
  (void)lparam;
  return 0;
}

PCM_SHIM_ABI int64_t shim_CallWindowProcW(void* prev, void* hwnd, uint32_t msg,
                                          uint64_t wparam, int64_t lparam) {
  (void)prev;
  (void)hwnd;
  (void)msg;
  (void)wparam;
  (void)lparam;
  return 0;
}

PCM_SHIM_ABI void* shim_SetCursor(void* cursor) {
  (void)cursor;
  return nullptr;
}

PCM_SHIM_ABI void* shim_LoadCursorW(void* instance, void* name) {
  (void)instance;
  (void)name;
  return nullptr;
}

PCM_SHIM_ABI uint16_t shim_RegisterClassW(const void* wc) {
  (void)wc;
  return 0xC001;
}

PCM_SHIM_ABI uint16_t shim_RegisterClassExW(const void* wc) {
  (void)wc;
  return 0xC002;
}

PCM_SHIM_ABI int32_t shim_UnregisterClassW(const char16_t* name,
                                           void* instance) {
  (void)name;
  (void)instance;
  return 1;
}

PCM_SHIM_ABI void* shim_CreateWindowExW(uint32_t ex_style, const char16_t* cls,
                                        const char16_t* title, uint32_t style,
                                        int32_t x, int32_t y, int32_t w,
                                        int32_t h, void* parent, void* menu,
                                        void* instance, void* param) {
  (void)ex_style;
  (void)cls;
  (void)title;
  (void)style;
  (void)x;
  (void)y;
  (void)w;
  (void)h;
  (void)parent;
  (void)menu;
  (void)instance;
  (void)param;
  return reinterpret_cast<void*>(static_cast<uintptr_t>(0x10001));
}

PCM_SHIM_ABI int32_t shim_DestroyWindow(void* hwnd) {
  (void)hwnd;
  return 1;
}

PCM_SHIM_ABI int32_t shim_PeekMessageW(void* msg, void* hwnd, uint32_t min_msg,
                                       uint32_t max_msg, uint32_t remove) {
  (void)msg;
  (void)hwnd;
  (void)min_msg;
  (void)max_msg;
  (void)remove;
  return 0;
}

PCM_SHIM_ABI int32_t shim_GetMessageW(void* msg, void* hwnd, uint32_t min_msg,
                                      uint32_t max_msg) {
  (void)msg;
  (void)hwnd;
  (void)min_msg;
  (void)max_msg;
  return 0;
}

PCM_SHIM_ABI int32_t shim_TranslateMessage(const void* msg) {
  (void)msg;
  return 0;
}

PCM_SHIM_ABI int64_t shim_DispatchMessageW(const void* msg) {
  (void)msg;
  return 0;
}

PCM_SHIM_ABI int32_t shim_PostMessageW(void* hwnd, uint32_t msg,
                                       uint64_t wparam, int64_t lparam) {
  (void)hwnd;
  (void)msg;
  (void)wparam;
  (void)lparam;
  return 1;
}

PCM_SHIM_ABI int32_t shim_SetForegroundWindow(void* hwnd) {
  (void)hwnd;
  return 1;
}

PCM_SHIM_ABI int32_t shim_SetWindowPos(void* hwnd, void* after, int32_t x,
                                       int32_t y, int32_t cx, int32_t cy,
                                       uint32_t flags) {
  (void)hwnd;
  (void)after;
  (void)x;
  (void)y;
  (void)cx;
  (void)cy;
  (void)flags;
  return 1;
}

PCM_SHIM_ABI int32_t shim_ShowWindow(void* hwnd, int32_t cmd) {
  (void)hwnd;
  (void)cmd;
  return 1;
}

PCM_SHIM_ABI int32_t shim_SetLayeredWindowAttributes(void* hwnd,
                                                     uint32_t color_key,
                                                     uint8_t alpha,
                                                     uint32_t flags) {
  (void)hwnd;
  (void)color_key;
  (void)alpha;
  (void)flags;
  return 1;
}

PCM_SHIM_ABI int32_t shim_IsIconic(void* hwnd) {
  (void)hwnd;
  return 0;
}

PCM_SHIM_ABI void* shim_SetCapture(void* hwnd) {
  (void)hwnd;
  return nullptr;
}

PCM_SHIM_ABI int32_t shim_ReleaseCapture() { return 1; }

PCM_SHIM_ABI void* shim_GetCapture() { return nullptr; }

PCM_SHIM_ABI uint32_t shim_MsgWaitForMultipleObjects(uint32_t count,
                                                     const void* handles,
                                                     int32_t wait_all,
                                                     uint32_t ms,
                                                     uint32_t wake_mask) {
  (void)count;
  (void)handles;
  (void)wait_all;
  (void)ms;
  (void)wake_mask;
  return kWaitTimeout;
}

PCM_SHIM_ABI uint32_t shim_GetDpiForSystem() { return 96; }

PCM_SHIM_ABI uint32_t shim_GetDpiForWindow(void* hwnd) {
  (void)hwnd;
  return 96;
}

PCM_SHIM_ABI int64_t shim_SendMessageW(void* hwnd, uint32_t msg,
                                       uint64_t wparam, int64_t lparam) {
  (void)hwnd;
  (void)msg;
  (void)wparam;
  (void)lparam;
  return 0;
}

PCM_SHIM_ABI void* shim_SetWindowsHookExW(int32_t id, void* fn, void* mod,
                                          uint32_t thread_id) {
  (void)id;
  (void)fn;
  (void)mod;
  (void)thread_id;
  return nullptr;
}

PCM_SHIM_ABI int32_t shim_UnhookWindowsHookEx(void* hook) {
  (void)hook;
  return 1;
}

PCM_SHIM_ABI int64_t shim_CallNextHookEx(void* hook, int32_t code,
                                         uint64_t wparam, int64_t lparam) {
  (void)hook;
  (void)code;
  (void)wparam;
  (void)lparam;
  return 0;
}

PCM_SHIM_ABI void shim_PostQuitMessage(int32_t code) { (void)code; }

PCM_SHIM_ABI int32_t shim_WaitMessage() { return 1; }

// ---- gdi32 ---------------------------------------------------------------

PCM_SHIM_ABI int32_t shim_DeleteObject(void* object) {
  (void)object;
  return 1;
}

PCM_SHIM_ABI void* shim_CreateCompatibleDC(void* dc) {
  (void)dc;
  return reinterpret_cast<void*>(static_cast<uintptr_t>(0x2001));
}

PCM_SHIM_ABI int32_t shim_DeleteDC(void* dc) {
  (void)dc;
  return 1;
}

PCM_SHIM_ABI void* shim_SelectObject(void* dc, void* object) {
  (void)dc;
  (void)object;
  return nullptr;
}

PCM_SHIM_ABI void* shim_CreateDIBSection(void* dc, const void* bmi,
                                         uint32_t usage, void** bits,
                                         void* section, uint32_t offset) {
  (void)dc;
  (void)bmi;
  (void)usage;
  (void)section;
  (void)offset;
  if (bits != nullptr) *bits = nullptr;
  return nullptr;
}

PCM_SHIM_ABI int32_t shim_GdiFlush() { return 1; }

// ---- advapi32, winmm, xinput, shell32 ------------------------------------

PCM_SHIM_ABI int32_t shim_RegOpenKeyExA(void* key, const char* subkey,
                                        uint32_t options, uint32_t sam,
                                        void** out) {
  (void)key;
  (void)subkey;
  (void)options;
  (void)sam;
  if (out != nullptr) *out = nullptr;
  return 2;  // ERROR_FILE_NOT_FOUND
}

PCM_SHIM_ABI int32_t shim_RegQueryValueExA(void* key, const char* name,
                                           uint32_t* reserved,
                                           uint32_t* type, uint8_t* data,
                                           uint32_t* size) {
  (void)key;
  (void)name;
  (void)reserved;
  (void)type;
  (void)data;
  if (size != nullptr) *size = 0;
  return 2;
}

PCM_SHIM_ABI int32_t shim_RegSetValueExA(void* key, const char* name,
                                         uint32_t reserved, uint32_t type,
                                         const uint8_t* data, uint32_t size) {
  (void)key;
  (void)name;
  (void)reserved;
  (void)type;
  (void)data;
  (void)size;
  return 5;  // ERROR_ACCESS_DENIED
}

PCM_SHIM_ABI int32_t shim_RegCreateKeyExA(void* key, const char* subkey,
                                          uint32_t reserved,
                                          const char* class_name,
                                          uint32_t options, uint32_t sam,
                                          void* security, void** out,
                                          uint32_t* disposition) {
  (void)key;
  (void)subkey;
  (void)reserved;
  (void)class_name;
  (void)options;
  (void)sam;
  (void)security;
  if (out != nullptr) *out = nullptr;
  if (disposition != nullptr) *disposition = 0;
  return 5;
}

PCM_SHIM_ABI int32_t shim_PlaySoundW(const char16_t* sound, void* module,
                                     uint32_t flags) {
  (void)sound;
  (void)module;
  (void)flags;
  return 0;
}

PCM_SHIM_ABI uint32_t shim_waveOutGetNumDevs() { return 0; }

PCM_SHIM_ABI int32_t shim_waveOutOpen(void** handle, uint32_t device,
                                      void* format, uint64_t callback,
                                      uint64_t instance, uint32_t flags) {
  (void)device;
  (void)format;
  (void)callback;
  (void)instance;
  (void)flags;
  if (handle != nullptr) *handle = nullptr;
  return 6;  // MMSYSERR_NODRIVER
}

PCM_SHIM_ABI int32_t shim_waveOutClose(void* handle) {
  (void)handle;
  return 0;
}

PCM_SHIM_ABI int32_t shim_waveOutPrepareHeader(void* handle, void* header,
                                               uint32_t size) {
  (void)handle;
  (void)header;
  (void)size;
  return 6;
}

PCM_SHIM_ABI int32_t shim_waveOutUnprepareHeader(void* handle, void* header,
                                                 uint32_t size) {
  (void)handle;
  (void)header;
  (void)size;
  return 0;
}

PCM_SHIM_ABI int32_t shim_waveOutWrite(void* handle, void* header,
                                       uint32_t size) {
  (void)handle;
  (void)header;
  (void)size;
  return 6;
}

PCM_SHIM_ABI int32_t shim_waveOutReset(void* handle) {
  (void)handle;
  return 0;
}

PCM_SHIM_ABI int32_t shim_XInputGetState(uint32_t index, void* state) {
  (void)index;
  (void)state;
  return 1167;  // ERROR_DEVICE_NOT_CONNECTED
}

PCM_SHIM_ABI int32_t shim_SHGetKnownFolderPath(const void* id, uint32_t flags,
                                               void* token, char16_t** out) {
  (void)id;
  (void)flags;
  (void)token;
  if (out != nullptr) *out = nullptr;
  return static_cast<int32_t>(0x80004005u);  // E_FAIL
}

PCM_SHIM_ABI uint32_t shim_DragQueryFileW(void* drop, uint32_t index,
                                          char16_t* out, uint32_t cap) {
  (void)drop;
  (void)index;
  if (out != nullptr && cap > 0) out[0] = 0;
  return 0;
}

const PcmShimEntry kWin32Entries[] = {
    // kernel32: errors, process, module, console
    {"kernel32!getlasterror", fn_addr(&shim_GetLastError)},
    {"kernel32!setlasterror", fn_addr(&shim_SetLastError)},
    {"kernel32!closehandle", fn_addr(&shim_CloseHandle)},
    {"kernel32!encodepointer", fn_addr(&shim_EncodePointer)},
    {"kernel32!decodepointer", fn_addr(&shim_DecodePointer)},
    {"kernel32!getsysteminfo", fn_addr(&shim_GetSystemInfo)},
    {"kernel32!isdebuggerpresent", fn_addr(&shim_IsDebuggerPresent)},
    {"kernel32!isprocessorfeaturepresent",
     fn_addr(&shim_IsProcessorFeaturePresent)},
    {"kernel32!getprocessheap", fn_addr(&shim_GetProcessHeap)},
    {"kernel32!heapalloc", fn_addr(&shim_HeapAlloc)},
    {"kernel32!heapfree", fn_addr(&shim_HeapFree)},
    {"kernel32!heaprealloc", fn_addr(&shim_HeapReAlloc)},
    {"kernel32!heapsize", fn_addr(&shim_HeapSize)},
    {"kernel32!virtualalloc", fn_addr(&shim_VirtualAlloc)},
    {"kernel32!virtualfree", fn_addr(&shim_VirtualFree)},
    {"kernel32!virtualprotect", fn_addr(&shim_VirtualProtect)},
    {"kernel32!virtualquery", fn_addr(&shim_VirtualQuery)},
    {"kernel32!flushinstructioncache", fn_addr(&shim_FlushInstructionCache)},
    {"kernel32!globalalloc", fn_addr(&shim_GlobalAlloc)},
    {"kernel32!globalfree", fn_addr(&shim_GlobalFree)},
    {"kernel32!globallock", fn_addr(&shim_GlobalLock)},
    {"kernel32!globalsize", fn_addr(&shim_GlobalSize)},
    {"kernel32!globalunlock", fn_addr(&shim_GlobalUnlock)},
    // kernel32: time
    {"kernel32!gettickcount", fn_addr(&shim_GetTickCount)},
    {"kernel32!gettickcount64", fn_addr(&shim_GetTickCount64)},
    {"kernel32!queryperformancecounter", fn_addr(&shim_QueryPerformanceCounter)},
    {"kernel32!queryperformancefrequency",
     fn_addr(&shim_QueryPerformanceFrequency)},
    {"kernel32!getsystemtimeasfiletime",
     fn_addr(&shim_GetSystemTimeAsFileTime)},
    {"kernel32!getsystemtimepreciseasfiletime",
     fn_addr(&shim_GetSystemTimePreciseAsFileTime)},
    {"kernel32!getlocaltime", fn_addr(&shim_GetLocalTime)},
    {"kernel32!comparefiletime", fn_addr(&shim_CompareFileTime)},
    {"kernel32!gettimezoneinformation",
     fn_addr(&shim_GetTimeZoneInformation)},
    // kernel32: TLS and FLS
    {"kernel32!tlsalloc", fn_addr(&shim_TlsAlloc)},
    {"kernel32!tlsfree", fn_addr(&shim_TlsFree)},
    {"kernel32!tlsgetvalue", fn_addr(&shim_TlsGetValue)},
    {"kernel32!tlssetvalue", fn_addr(&shim_TlsSetValue)},
    {"kernel32!flsalloc", fn_addr(&shim_FlsAlloc)},
    {"kernel32!flsfree", fn_addr(&shim_FlsFree)},
    {"kernel32!flsgetvalue", fn_addr(&shim_FlsGetValue)},
    {"kernel32!flssetvalue", fn_addr(&shim_FlsSetValue)},
    // kernel32: synchronization
    {"kernel32!initializecriticalsection",
     fn_addr(&shim_InitializeCriticalSection)},
    {"kernel32!initializecriticalsectionandspincount",
     fn_addr(&shim_InitializeCriticalSectionAndSpinCount)},
    {"kernel32!initializecriticalsectionex",
     fn_addr(&shim_InitializeCriticalSectionEx)},
    {"kernel32!entercriticalsection", fn_addr(&shim_EnterCriticalSection)},
    {"kernel32!leavecriticalsection", fn_addr(&shim_LeaveCriticalSection)},
    {"kernel32!tryentercriticalsection",
     fn_addr(&shim_TryEnterCriticalSection)},
    {"kernel32!deletecriticalsection", fn_addr(&shim_DeleteCriticalSection)},
    {"kernel32!acquiresrwlockexclusive", fn_addr(&shim_AcquireSRWLockExclusive)},
    {"kernel32!acquiresrwlockshared", fn_addr(&shim_AcquireSRWLockShared)},
    {"kernel32!releasesrwlockexclusive", fn_addr(&shim_ReleaseSRWLockExclusive)},
    {"kernel32!releasesrwlockshared", fn_addr(&shim_ReleaseSRWLockShared)},
    {"kernel32!tryacquiresrwlockexclusive",
     fn_addr(&shim_TryAcquireSRWLockExclusive)},
    {"kernel32!tryacquiresrwlockshared",
     fn_addr(&shim_TryAcquireSRWLockShared)},
    {"kernel32!initializesrwlock", fn_addr(&shim_InitializeSRWLock)},
    {"kernel32!initializeconditionvariable",
     fn_addr(&shim_InitializeConditionVariable)},
    {"kernel32!sleepconditionvariablecs",
     fn_addr(&shim_SleepConditionVariableCS)},
    {"kernel32!sleepconditionvariablesrw",
     fn_addr(&shim_SleepConditionVariableSRW)},
    {"kernel32!wakeconditionvariable", fn_addr(&shim_WakeConditionVariable)},
    {"kernel32!wakeallconditionvariable", fn_addr(&shim_WakeAllConditionVariable)},
    {"kernel32!initializeslisthead", fn_addr(&shim_InitializeSListHead)},
    {"kernel32!interlockedflushslist", fn_addr(&shim_InterlockedFlushSList)},
    {"kernel32!createeventw", fn_addr(&shim_CreateEventW)},
    {"kernel32!createeventa", fn_addr(&shim_CreateEventA)},
    {"kernel32!openeventw", fn_addr(&shim_OpenEventW)},
    {"kernel32!setevent", fn_addr(&shim_SetEvent)},
    {"kernel32!resetevent", fn_addr(&shim_ResetEvent)},
    {"kernel32!createmutexw", fn_addr(&shim_CreateMutexW)},
    {"kernel32!createmutexa", fn_addr(&shim_CreateMutexA)},
    {"kernel32!releasemutex", fn_addr(&shim_ReleaseMutex)},
    {"kernel32!waitforsingleobject", fn_addr(&shim_WaitForSingleObject)},
    {"kernel32!waitforsingleobjectex", fn_addr(&shim_WaitForSingleObjectEx)},
    {"kernel32!waitformultipleobjects", fn_addr(&shim_WaitForMultipleObjects)},
    {"kernel32!createwaitabletimerexw", fn_addr(&shim_CreateWaitableTimerExW)},
    {"kernel32!setwaitabletimer", fn_addr(&shim_SetWaitableTimer)},
    // kernel32: strings and locales
    {"kernel32!multibytetowidechar", fn_addr(&shim_MultiByteToWideChar)},
    {"kernel32!widechartomultibyte", fn_addr(&shim_WideCharToMultiByte)},
    {"kernel32!lstrlenw", fn_addr(&shim_lstrlenW)},
    {"kernel32!getacp", fn_addr(&shim_GetACP)},
    {"kernel32!getoemcp", fn_addr(&shim_GetOEMCP)},
    {"kernel32!isvalidcodepage", fn_addr(&shim_IsValidCodePage)},
    {"kernel32!getcpinfo", fn_addr(&shim_GetCPInfo)},
    {"kernel32!comparestringw", fn_addr(&shim_CompareStringW)},
    {"kernel32!comparestringordinal", fn_addr(&shim_CompareStringOrdinal)},
    {"kernel32!getuserdefaultlcid", fn_addr(&shim_GetUserDefaultLCID)},
    {"kernel32!isvalidlocale", fn_addr(&shim_IsValidLocale)},
    // kernel32: modules
    {"kernel32!getmodulehandlew", fn_addr(&shim_GetModuleHandleW)},
    {"kernel32!getmodulehandlea", fn_addr(&shim_GetModuleHandleA)},
    {"kernel32!getmodulehandleexw", fn_addr(&shim_GetModuleHandleExW)},
    {"kernel32!getmodulehandleexa", fn_addr(&shim_GetModuleHandleExA)},
    {"kernel32!getmodulefilenamew", fn_addr(&shim_GetModuleFileNameW)},
    {"kernel32!getprocaddress", fn_addr(&shim_GetProcAddress)},
    {"kernel32!loadlibraryw", fn_addr(&shim_LoadLibraryW)},
    {"kernel32!loadlibrarya", fn_addr(&shim_LoadLibraryA)},
    {"kernel32!loadlibraryexw", fn_addr(&shim_LoadLibraryExW)},
    {"kernel32!loadlibraryexa", fn_addr(&shim_LoadLibraryExA)},
    {"kernel32!freelibrary", fn_addr(&shim_FreeLibrary)},
    {"kernel32!disablethreadlibrarycalls",
     fn_addr(&shim_DisableThreadLibraryCalls)},
    // kernel32: threads and processes
    {"kernel32!getcurrentthread", fn_addr(&shim_GetCurrentThread)},
    {"kernel32!getcurrentthreadid", fn_addr(&shim_GetCurrentThreadId)},
    {"kernel32!getcurrentprocess", fn_addr(&shim_GetCurrentProcess)},
    {"kernel32!getcurrentprocessid", fn_addr(&shim_GetCurrentProcessId)},
    {"kernel32!sleep", fn_addr(&shim_Sleep)},
    {"kernel32!switchtothread", fn_addr(&shim_SwitchToThread)},
    {"kernel32!isthreadafiber", fn_addr(&shim_IsThreadAFiber)},
    {"kernel32!setthreadstackguarantee",
     fn_addr(&shim_SetThreadStackGuarantee)},
    {"kernel32!setthreadpriority", fn_addr(&shim_SetThreadPriority)},
    {"kernel32!resumethread", fn_addr(&shim_ResumeThread)},
    {"kernel32!suspendthread", fn_addr(&shim_SuspendThread)},
    {"kernel32!createthread", fn_addr(&shim_CreateThread)},
    {"kernel32!getcommandlinea", fn_addr(&shim_GetCommandLineA)},
    {"kernel32!getcommandlinew", fn_addr(&shim_GetCommandLineW)},
    {"kernel32!getenvironmentvariablew",
     fn_addr(&shim_GetEnvironmentVariableW)},
    {"kernel32!readprocessmemory", fn_addr(&shim_ReadProcessMemory)},
    {"kernel32!writeprocessmemory", fn_addr(&shim_WriteProcessMemory)},
    {"kernel32!createtoolhelp32snapshot",
     fn_addr(&shim_CreateToolhelp32Snapshot)},
    {"kernel32!module32firstw", fn_addr(&shim_Module32FirstW)},
    {"kernel32!module32nextw", fn_addr(&shim_Module32NextW)},
    {"kernel32!terminateprocess", fn_addr(&shim_TerminateProcess)},
    {"kernel32!exitprocess", fn_addr(&shim_ExitProcess)},
    {"kernel32!getstdhandle", fn_addr(&shim_GetStdHandle)},
    {"kernel32!getconsolemode", fn_addr(&shim_GetConsoleMode)},
    {"kernel32!getconsoleoutputcp", fn_addr(&shim_GetConsoleOutputCP)},
    // user32
    {"user32!getclientrect", fn_addr(&shim_GetClientRect)},
    {"user32!getwindowrect", fn_addr(&shim_GetWindowRect)},
    {"user32!clienttoscreen", fn_addr(&shim_ClientToScreen)},
    {"user32!screentoclient", fn_addr(&shim_ScreenToClient)},
    {"user32!getcursorpos", fn_addr(&shim_GetCursorPos)},
    {"user32!setcursorpos", fn_addr(&shim_SetCursorPos)},
    {"user32!getclipcursor", fn_addr(&shim_GetClipCursor)},
    {"user32!clipcursor", fn_addr(&shim_ClipCursor)},
    {"user32!getforegroundwindow", fn_addr(&shim_GetForegroundWindow)},
    {"user32!iswindow", fn_addr(&shim_IsWindow)},
    {"user32!iswindowvisible", fn_addr(&shim_IsWindowVisible)},
    {"user32!getsystemmetrics", fn_addr(&shim_GetSystemMetrics)},
    {"user32!getasynckeystate", fn_addr(&shim_GetAsyncKeyState)},
    {"user32!getkeystate", fn_addr(&shim_GetKeyState)},
    {"user32!openclipboard", fn_addr(&shim_OpenClipboard)},
    {"user32!closeclipboard", fn_addr(&shim_CloseClipboard)},
    {"user32!emptyclipboard", fn_addr(&shim_EmptyClipboard)},
    {"user32!getclipboarddata", fn_addr(&shim_GetClipboardData)},
    {"user32!setclipboarddata", fn_addr(&shim_SetClipboardData)},
    {"user32!getclassnamew", fn_addr(&shim_GetClassNameW)},
    {"user32!getwindowlongptrw", fn_addr(&shim_GetWindowLongPtrW)},
    {"user32!setwindowlongptrw", fn_addr(&shim_SetWindowLongPtrW)},
    {"user32!getpropw", fn_addr(&shim_GetPropW)},
    {"user32!setpropw", fn_addr(&shim_SetPropW)},
    {"user32!removepropw", fn_addr(&shim_RemovePropW)},
    {"user32!enumwindows", fn_addr(&shim_EnumWindows)},
    {"user32!getwindowthreadprocessid",
     fn_addr(&shim_GetWindowThreadProcessId)},
    {"user32!defwindowprocw", fn_addr(&shim_DefWindowProcW)},
    {"user32!callwindowprocw", fn_addr(&shim_CallWindowProcW)},
    {"user32!setcursor", fn_addr(&shim_SetCursor)},
    {"user32!loadcursorw", fn_addr(&shim_LoadCursorW)},
    {"user32!registerclassw", fn_addr(&shim_RegisterClassW)},
    {"user32!registerclassexw", fn_addr(&shim_RegisterClassExW)},
    {"user32!unregisterclassw", fn_addr(&shim_UnregisterClassW)},
    {"user32!createwindowexw", fn_addr(&shim_CreateWindowExW)},
    {"user32!destroywindow", fn_addr(&shim_DestroyWindow)},
    {"user32!peekmessagew", fn_addr(&shim_PeekMessageW)},
    {"user32!getmessagew", fn_addr(&shim_GetMessageW)},
    {"user32!translatemessage", fn_addr(&shim_TranslateMessage)},
    {"user32!dispatchmessagew", fn_addr(&shim_DispatchMessageW)},
    {"user32!postmessagew", fn_addr(&shim_PostMessageW)},
    {"user32!setforegroundwindow", fn_addr(&shim_SetForegroundWindow)},
    {"user32!setwindowpos", fn_addr(&shim_SetWindowPos)},
    {"user32!showwindow", fn_addr(&shim_ShowWindow)},
    {"user32!setlayeredwindowattributes",
     fn_addr(&shim_SetLayeredWindowAttributes)},
    {"user32!isiconic", fn_addr(&shim_IsIconic)},
    {"user32!setcapture", fn_addr(&shim_SetCapture)},
    {"user32!releasecapture", fn_addr(&shim_ReleaseCapture)},
    {"user32!getcapture", fn_addr(&shim_GetCapture)},
    {"user32!msgwaitformultipleobjects",
     fn_addr(&shim_MsgWaitForMultipleObjects)},
    {"user32!getdpiforsystem", fn_addr(&shim_GetDpiForSystem)},
    {"user32!getdpiforwindow", fn_addr(&shim_GetDpiForWindow)},
    {"user32!sendmessagew", fn_addr(&shim_SendMessageW)},
    {"user32!setwindowshookexw", fn_addr(&shim_SetWindowsHookExW)},
    {"user32!unhookwindowshookex", fn_addr(&shim_UnhookWindowsHookEx)},
    {"user32!callnexthookex", fn_addr(&shim_CallNextHookEx)},
    {"user32!postquitmessage", fn_addr(&shim_PostQuitMessage)},
    {"user32!waitmessage", fn_addr(&shim_WaitMessage)},
    // gdi32
    {"gdi32!deleteobject", fn_addr(&shim_DeleteObject)},
    {"gdi32!createcompatibledc", fn_addr(&shim_CreateCompatibleDC)},
    {"gdi32!deletedc", fn_addr(&shim_DeleteDC)},
    {"gdi32!selectobject", fn_addr(&shim_SelectObject)},
    {"gdi32!createdibsection", fn_addr(&shim_CreateDIBSection)},
    {"gdi32!gdiflush", fn_addr(&shim_GdiFlush)},
    // advapi32
    {"advapi32!regopenkeyexa", fn_addr(&shim_RegOpenKeyExA)},
    {"advapi32!regqueryvalueexa", fn_addr(&shim_RegQueryValueExA)},
    {"advapi32!regsetvalueexa", fn_addr(&shim_RegSetValueExA)},
    {"advapi32!regcreatekeyexa", fn_addr(&shim_RegCreateKeyExA)},
    // winmm
    {"winmm!playsoundw", fn_addr(&shim_PlaySoundW)},
    {"winmm!waveoutgetnumdevs", fn_addr(&shim_waveOutGetNumDevs)},
    {"winmm!waveoutopen", fn_addr(&shim_waveOutOpen)},
    {"winmm!waveoutclose", fn_addr(&shim_waveOutClose)},
    {"winmm!waveoutprepareheader", fn_addr(&shim_waveOutPrepareHeader)},
    {"winmm!waveoutunprepareheader", fn_addr(&shim_waveOutUnprepareHeader)},
    {"winmm!waveoutwrite", fn_addr(&shim_waveOutWrite)},
    {"winmm!waveoutreset", fn_addr(&shim_waveOutReset)},
    // xinput and shell32
    {"xinput1_4!xinputgetstate", fn_addr(&shim_XInputGetState)},
    {"shell32!shgetknownfolderpath", fn_addr(&shim_SHGetKnownFolderPath)},
    {"shell32!dragqueryfilew", fn_addr(&shim_DragQueryFileW)},
};

}  // namespace

const PcmShimEntry* pcm_shim_win32_entries(size_t* count) {
  if (count != nullptr) {
    *count = sizeof(kWin32Entries) / sizeof(kWin32Entries[0]);
  }
  return kWin32Entries;
}

void pcm_shim_win32_cleanup(PcmShim* shim) {
  heap_clear();
  if (shim == nullptr) return;
  for (size_t i = 0; i < kMaxTls; ++i) {
    if (shim->sync_objects[i] != nullptr) {
      delete static_cast<SyncObject*>(shim->sync_objects[i]);
      shim->sync_objects[i] = nullptr;
    }
  }
}

}  // namespace pcm
