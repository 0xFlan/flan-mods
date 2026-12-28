/* SPDX-License-Identifier: MIT */
// Extended Win32 shims: gap imports needed by Kerosene and Homestead plus the
// covered Win32 keys those images import (locale, environment, exception,
// console, toolhelp, user32/gdi32 regions, winhttp, hid, setupapi, combase and
// bcryptprimitives). Table targets are internal functions.
#include "pcm_shim_internal.hpp"

#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <new>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcm {
namespace {

template <typename Fn>
void* fn_addr(Fn fn) {
  return reinterpret_cast<void*>(fn);
}

PcmShim* active() { return pcm_shim_active(); }

void set_error(uint32_t code) {
  PcmShim* s = active();
  if (s != nullptr) s->last_error = code;
}

uint64_t host_ticks() {
  PcmShim* s = active();
  if (s != nullptr && s->host.ticks_ms != nullptr) {
    return s->host.ticks_ms(s->host.ctx);
  }
  return 0;
}

void host_sleep(uint32_t ms) {
  PcmShim* s = active();
  if (s != nullptr && s->host.sleep_ms != nullptr) {
    s->host.sleep_ms(s->host.ctx, ms);
  }
}

void host_log_text(const char* text) {
  PcmShim* s = active();
  if (s != nullptr && s->host.log != nullptr && text != nullptr) {
    s->host.log(s->host.ctx, text);
  }
}

constexpr uint32_t kErrInvalidHandle = 6;
constexpr uint32_t kErrNotEnoughMemory = 8;
constexpr uint32_t kErrInvalidParameter = 87;
constexpr uint32_t kErrInsufficientBuffer = 122;
constexpr uint32_t kErrNotSupported = 50;

// ---- UTF helpers ---------------------------------------------------------

void append_utf8(std::string& out, uint32_t cp) {
  if (cp < 0x80) {
    out.push_back(static_cast<char>(cp));
  } else if (cp < 0x800) {
    out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else if (cp < 0x10000) {
    out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else {
    out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  }
}

std::string utf16_to_utf8(const char16_t* src, size_t units) {
  std::string out;
  for (size_t i = 0; i < units; ++i) {
    uint32_t cp = src[i];
    if (cp >= 0xD800 && cp <= 0xDBFF) {
      if (i + 1 < units && src[i + 1] >= 0xDC00 && src[i + 1] <= 0xDFFF) {
        cp = 0x10000 + ((cp - 0xD800) << 10) + (src[i + 1] - 0xDC00);
        ++i;
      } else {
        cp = '?';
      }
    } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
      cp = '?';
    }
    append_utf8(out, cp);
  }
  return out;
}

std::string utf16_to_utf8(const char16_t* src) {
  if (src == nullptr) return std::string();
  size_t units = 0;
  while (src[units] != 0) ++units;
  return utf16_to_utf8(src, units);
}

size_t utf8_to_utf16(const char* src, char16_t* dst, size_t cap) {
  const unsigned char* p =
      reinterpret_cast<const unsigned char*>(src != nullptr ? src : "");
  size_t n = 0;
  while (*p != 0) {
    uint32_t cp = '?';
    const unsigned char c = *p;
    if (c < 0x80) {
      cp = c;
      p += 1;
    } else if ((c & 0xE0) == 0xC0) {
      if ((p[1] & 0xC0) != 0x80) {
        p += 1;
      } else {
        cp = ((c & 0x1Fu) << 6) | (p[1] & 0x3Fu);
        p += 2;
      }
    } else if ((c & 0xF0) == 0xE0) {
      if ((p[1] & 0xC0) != 0x80 || (p[2] & 0xC0) != 0x80) {
        p += 1;
      } else {
        cp = ((c & 0x0Fu) << 12) | ((p[1] & 0x3Fu) << 6) | (p[2] & 0x3Fu);
        p += 3;
      }
    } else if ((c & 0xF8) == 0xF0) {
      if ((p[1] & 0xC0) != 0x80 || (p[2] & 0xC0) != 0x80 ||
          (p[3] & 0xC0) != 0x80) {
        p += 1;
      } else {
        cp = ((c & 0x07u) << 18) | ((p[1] & 0x3Fu) << 12) |
             ((p[2] & 0x3Fu) << 6) | (p[3] & 0x3Fu);
        p += 4;
      }
    } else {
      p += 1;
    }
    if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) cp = '?';
    if (cp <= 0xFFFF) {
      if (dst != nullptr && n < cap) dst[n] = static_cast<char16_t>(cp);
      ++n;
    } else {
      const uint32_t v = cp - 0x10000;
      if (dst != nullptr && n < cap) dst[n] = static_cast<char16_t>(0xD800 + (v >> 10));
      ++n;
      if (dst != nullptr && n < cap) dst[n] = static_cast<char16_t>(0xDC00 + (v & 0x3FF));
      ++n;
    }
  }
  if (dst != nullptr && cap > 0) dst[n < cap ? n : cap - 1] = 0;
  return n;
}

std::string ascii_upper(std::string s) {
  for (char& ch : s) {
    unsigned char c = static_cast<unsigned char>(ch);
    if (c >= 'a' && c <= 'z') ch = static_cast<char>(c - 'a' + 'A');
  }
  return s;
}

// ---- Tracked local allocations (LocalFree / env strings) ------------------

std::mutex g_alloc_mutex;
std::unordered_set<void*> g_local_allocs;

void* local_alloc(size_t bytes) {
  const size_t want = bytes == 0 ? 1 : bytes;
  void* p = std::calloc(1, want);
  if (p == nullptr) return nullptr;
  try {
    std::lock_guard<std::mutex> lock(g_alloc_mutex);
    g_local_allocs.insert(p);
  } catch (...) {
    std::free(p);
    return nullptr;
  }
  return p;
}

bool local_release(void* p) {
  if (p == nullptr) return false;
  std::lock_guard<std::mutex> lock(g_alloc_mutex);
  auto it = g_local_allocs.find(p);
  if (it == g_local_allocs.end()) return false;
  g_local_allocs.erase(it);
  std::free(p);
  return true;
}

// ---- Environment ---------------------------------------------------------

std::mutex g_env_mutex;
std::map<std::string, std::string> g_env;

std::string env_name_key(const char16_t* name) {
  return ascii_upper(utf16_to_utf8(name));
}

PCM_SHIM_ABI uint32_t shim_GetEnvironmentVariableW(const char16_t* name,
                                                   char16_t* buffer,
                                                   uint32_t size) {
  if (name == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  std::string value;
  bool found = false;
  {
    std::lock_guard<std::mutex> lock(g_env_mutex);
    auto it = g_env.find(env_name_key(name));
    if (it != g_env.end()) {
      value = it->second;
      found = true;
    }
  }
  if (!found) {
    if (buffer != nullptr && size > 0) buffer[0] = 0;
    set_error(203);  // ERROR_ENVVAR_NOT_FOUND
    return 0;
  }
  const size_t units = utf8_to_utf16(value.c_str(), nullptr, 0);
  const size_t needed = units + 1;
  if (buffer == nullptr || size < needed) {
    if (buffer != nullptr && size > 0) buffer[0] = 0;
    set_error(kErrInsufficientBuffer);
    return static_cast<uint32_t>(needed);
  }
  utf8_to_utf16(value.c_str(), buffer, size);
  return static_cast<uint32_t>(units);
}

PCM_SHIM_ABI uint32_t shim_GetEnvironmentVariableA(const char* name,
                                                   char* buffer,
                                                   uint32_t size) {
  if (name == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  std::string value;
  bool found = false;
  {
    std::lock_guard<std::mutex> lock(g_env_mutex);
    auto it = g_env.find(ascii_upper(std::string(name)));
    if (it != g_env.end()) {
      value = it->second;
      found = true;
    }
  }
  if (!found) {
    if (buffer != nullptr && size > 0) buffer[0] = 0;
    set_error(203);
    return 0;
  }
  const size_t needed = value.size() + 1;
  if (buffer == nullptr || size < needed) {
    if (buffer != nullptr && size > 0) buffer[0] = 0;
    set_error(kErrInsufficientBuffer);
    return static_cast<uint32_t>(needed);
  }
  std::memcpy(buffer, value.c_str(), needed);
  return static_cast<uint32_t>(value.size());
}

PCM_SHIM_ABI int32_t shim_SetEnvironmentVariableW(const char16_t* name,
                                                  const char16_t* value) {
  if (name == nullptr || name[0] == 0) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  const std::string key = env_name_key(name);
  std::lock_guard<std::mutex> lock(g_env_mutex);
  try {
    if (value == nullptr || value[0] == 0) {
      g_env.erase(key);
    } else {
      g_env[key] = utf16_to_utf8(value);
    }
  } catch (...) {
    set_error(kErrNotEnoughMemory);
    return 0;
  }
  return 1;
}

PCM_SHIM_ABI int32_t shim_SetEnvironmentVariableA(const char* name,
                                                  const char* value) {
  if (name == nullptr || name[0] == 0) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  const std::string key = ascii_upper(std::string(name));
  std::lock_guard<std::mutex> lock(g_env_mutex);
  try {
    if (value == nullptr || value[0] == 0) {
      g_env.erase(key);
    } else {
      g_env[key] = std::string(value);
    }
  } catch (...) {
    set_error(kErrNotEnoughMemory);
    return 0;
  }
  return 1;
}

PCM_SHIM_ABI char16_t* shim_GetEnvironmentStringsW() {
  std::vector<std::string> entries;
  {
    std::lock_guard<std::mutex> lock(g_env_mutex);
    for (const auto& item : g_env) entries.push_back(item.first + "=" + item.second);
  }
  size_t total = 1;
  for (const std::string& e : entries) {
    total += utf8_to_utf16(e.c_str(), nullptr, 0) + 1;
  }
  char16_t* out =
      static_cast<char16_t*>(local_alloc(total * sizeof(char16_t)));
  if (out == nullptr) {
    set_error(kErrNotEnoughMemory);
    return nullptr;
  }
  size_t pos = 0;
  for (const std::string& e : entries) {
    const size_t n = utf8_to_utf16(e.c_str(), out + pos, total - pos);
    pos += n + 1;
  }
  out[pos] = 0;
  return out;
}

PCM_SHIM_ABI int32_t shim_FreeEnvironmentStringsW(char16_t* block) {
  return local_release(block) ? 1 : 0;
}

// ---- FormatMessage / LocalFree / debug / console -------------------------

PCM_SHIM_ABI void* shim_LocalFree(void* ptr) {
  if (ptr == nullptr) return nullptr;
  if (local_release(ptr)) return nullptr;
  set_error(kErrInvalidParameter);
  return ptr;
}

std::string format_message_text(uint32_t flags, const void* source,
                                uint32_t message_id, int wide) {
  std::string out;
  if ((flags & 0x400u) != 0 && source != nullptr) {  // FROM_STRING
    if (wide != 0) {
      out = utf16_to_utf8(static_cast<const char16_t*>(source));
    } else {
      out = static_cast<const char*>(source);
    }
    return out;
  }
  char idbuf[32];
  std::snprintf(idbuf, sizeof(idbuf), "%u", message_id);
  out = "error ";
  out += idbuf;
  return out;
}

PCM_SHIM_ABI uint32_t shim_FormatMessageW(uint32_t flags, const void* source,
                                          uint32_t message_id,
                                          uint32_t language_id,
                                          char16_t* buffer, uint32_t size,
                                          void* args) {
  (void)language_id;
  (void)args;
  const std::string text = format_message_text(flags, source, message_id, 1);
  const size_t units = utf8_to_utf16(text.c_str(), nullptr, 0);
  if ((flags & 0x100u) != 0 && buffer != nullptr) {  // ALLOCATE_BUFFER
    char16_t* out = static_cast<char16_t*>(
        local_alloc((units + 1) * sizeof(char16_t)));
    if (out == nullptr) {
      set_error(kErrNotEnoughMemory);
      return 0;
    }
    utf8_to_utf16(text.c_str(), out, units + 1);
    *reinterpret_cast<char16_t**>(buffer) = out;
    return static_cast<uint32_t>(units);
  }
  if (buffer == nullptr || size == 0) {
    set_error(kErrInsufficientBuffer);
    return 0;
  }
  if (units >= size) {
    utf8_to_utf16(text.c_str(), buffer, size);
    buffer[size - 1] = 0;
    set_error(kErrInsufficientBuffer);
    return 0;
  }
  utf8_to_utf16(text.c_str(), buffer, size);
  return static_cast<uint32_t>(units);
}

PCM_SHIM_ABI uint32_t shim_FormatMessageA(uint32_t flags, const void* source,
                                          uint32_t message_id,
                                          uint32_t language_id, char* buffer,
                                          uint32_t size, void* args) {
  (void)language_id;
  (void)args;
  const std::string text = format_message_text(flags, source, message_id, 0);
  if ((flags & 0x100u) != 0 && buffer != nullptr) {
    char* out = static_cast<char*>(local_alloc(text.size() + 1));
    if (out == nullptr) {
      set_error(kErrNotEnoughMemory);
      return 0;
    }
    std::memcpy(out, text.c_str(), text.size() + 1);
    *reinterpret_cast<char**>(buffer) = out;
    return static_cast<uint32_t>(text.size());
  }
  if (buffer == nullptr || size == 0) {
    set_error(kErrInsufficientBuffer);
    return 0;
  }
  if (text.size() >= size) {
    std::memcpy(buffer, text.c_str(), size - 1);
    buffer[size - 1] = 0;
    set_error(kErrInsufficientBuffer);
    return 0;
  }
  std::memcpy(buffer, text.c_str(), text.size() + 1);
  return static_cast<uint32_t>(text.size());
}

PCM_SHIM_ABI void shim_OutputDebugStringW(const char16_t* text) {
  if (text == nullptr) return;
  host_log_text(utf16_to_utf8(text).c_str());
}

PCM_SHIM_ABI uint32_t shim_GetModuleFileNameA(void* module, char* out,
                                              uint32_t cap) {
  (void)module;
  PcmShim* s = active();
  const char* path =
      (s != nullptr && s->host.module_path != nullptr) ? s->host.module_path
                                                       : "mods\\mod.asi";
  const size_t full = std::strlen(path);
  if (out == nullptr || cap == 0) return 0;
  const size_t take = full < cap - 1 ? full : cap - 1;
  if (take > 0) std::memcpy(out, path, take);
  out[take] = 0;
  return static_cast<uint32_t>(full >= cap ? cap : full);
}

PCM_SHIM_ABI uint32_t shim_WriteConsoleW(void* handle, const void* buffer,
                                         uint32_t len, uint32_t* written,
                                         void* reserved) {
  (void)handle;
  (void)reserved;
  if (written != nullptr) *written = 0;
  if (buffer == nullptr && len > 0) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  if (buffer != nullptr && len > 0) {
    host_log_text(utf16_to_utf8(static_cast<const char16_t*>(buffer), len)
                      .c_str());
  }
  if (written != nullptr) *written = len;
  return 1;
}

PCM_SHIM_ABI int32_t shim_ReadConsoleW(void* handle, void* buffer, uint32_t len,
                                       uint32_t* read, void* control) {
  (void)handle;
  (void)buffer;
  (void)len;
  (void)control;
  if (read != nullptr) *read = 0;
  set_error(kErrInvalidHandle);
  return 0;
}

PCM_SHIM_ABI int32_t shim_SetStdHandle(uint32_t which, void* handle) {
  (void)which;
  (void)handle;
  return 1;
}

// ---- Process, thread, module extras --------------------------------------

PCM_SHIM_ABI int32_t shim_AreFileApisANSI() { return 1; }

PCM_SHIM_ABI int32_t shim_GetProcessTimes(void* process, void* creation,
                                          void* exit_time, void* kernel,
                                          void* user) {
  (void)process;
  void* targets[4] = {creation, exit_time, kernel, user};
  for (void* t : targets) {
    if (t != nullptr) std::memset(t, 0, 8);
  }
  return 1;
}

PCM_SHIM_ABI int32_t shim_GetThreadContext(void* thread, void* context) {
  (void)thread;
  if (context == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  std::memset(context, 0, 1232);  // zeroed x64 CONTEXT; registers unavailable
  return 1;
}

PCM_SHIM_ABI void* shim_OpenThread(uint32_t access, int32_t inherit,
                                   uint32_t thread_id) {
  (void)access;
  (void)inherit;
  if (thread_id != 1) {
    set_error(kErrInvalidParameter);
    return nullptr;
  }
  return reinterpret_cast<void*>(static_cast<uintptr_t>(0x50434D000003ull));
}

PCM_SHIM_ABI int32_t shim_Thread32First(void* snapshot, void* entry) {
  (void)snapshot;
  (void)entry;
  set_error(kErrInvalidHandle);
  return 0;
}

PCM_SHIM_ABI int32_t shim_Thread32Next(void* snapshot, void* entry) {
  (void)snapshot;
  (void)entry;
  set_error(kErrInvalidHandle);
  return 0;
}

PCM_SHIM_ABI uint32_t shim_GetLogicalDriveStringsW(uint32_t cap, char16_t* out) {
  constexpr uint32_t kRequired = 5;  // "C:\\" + two NUL units
  if (out == nullptr || cap < kRequired) {
    set_error(kErrInsufficientBuffer);
    return kRequired;
  }
  out[0] = u'C';
  out[1] = u':';
  out[2] = u'\\';
  out[3] = 0;
  out[4] = 0;
  return 4;
}

PCM_SHIM_ABI uint32_t shim_QueryDosDeviceW(const char16_t* device,
                                           char16_t* target, uint32_t cap) {
  if (device == nullptr || target == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  const std::string name = ascii_upper(utf16_to_utf8(device));
  if (!(name == "C:" || name == "C:\\")) {
    set_error(2);
    return 0;
  }
  static const char* kTarget = "\\Device\\PcmRoot";
  const size_t units = std::strlen(kTarget);
  if (cap < units + 1) {
    set_error(kErrInsufficientBuffer);
    return 0;
  }
  utf8_to_utf16(kTarget, target, cap);
  return static_cast<uint32_t>(units);
}

PCM_SHIM_ABI void shim_FreeLibraryAndExitThread(void* module, uint32_t code) {
  (void)module;
  (void)code;
  host_log_text("FreeLibraryAndExitThread ignored by pcm shim");
}

PCM_SHIM_ABI void shim_GetStartupInfoW(void* out) {
  if (out == nullptr) return;
  std::memset(out, 0, 104);
  uint32_t cb = 104;
  std::memcpy(out, &cb, 4);
}

// ---- Locale --------------------------------------------------------------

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

int copy_out_result(const std::string& text, char16_t* out, int32_t cap) {
  const size_t units = utf8_to_utf16(text.c_str(), nullptr, 0);
  if (out == nullptr || cap <= 0) return static_cast<int>(units + 1);
  if (units + 1 > static_cast<size_t>(cap)) {
    out[0] = 0;
    set_error(kErrInsufficientBuffer);
    return 0;
  }
  utf8_to_utf16(text.c_str(), out, static_cast<size_t>(cap));
  return static_cast<int>(units);
}

PCM_SHIM_ABI int32_t shim_GetLocaleInfoEx(const char16_t* locale,
                                          uint32_t lc_type, char16_t* out,
                                          int32_t cap) {
  (void)locale;
  std::string v;
  switch (lc_type & 0xFFFFu) {
    case 0x02: v = "English (United States)"; break;
    case 0x03: v = "ENU"; break;
    case 0x04: v = "English"; break;
    case 0x05: v = "US"; break;
    case 0x0E: v = "."; break;
    case 0x0F: v = ","; break;
    case 0x10: v = "3;0"; break;
    case 0x11: v = "2"; break;
    case 0x1D: v = "/"; break;
    case 0x1E: v = ":"; break;
    case 0x1F: v = "M/d/yyyy"; break;
    case 0x20: v = "dddd, MMMM d, yyyy"; break;
    case 0x28: v = "AM"; break;
    case 0x29: v = "PM"; break;
    case 0x59: v = "en"; break;
    case 0x5A: v = "US"; break;
    case 0x1003: v = "H:mm:ss"; break;
    default: v.clear(); break;
  }
  return copy_out_result(v, out, cap);
}

PCM_SHIM_ABI int32_t shim_GetLocaleInfoW(uint32_t locale, uint32_t lc_type,
                                         char16_t* out, int32_t cap) {
  (void)locale;
  return shim_GetLocaleInfoEx(nullptr, lc_type, out, cap);
}

PCM_SHIM_ABI int32_t shim_GetDateFormatW(uint32_t locale, uint32_t flags,
                                         const PcmSystemTime* st,
                                         const char16_t* fmt, char16_t* out,
                                         int32_t cap) {
  (void)locale;
  (void)flags;
  if (st == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  const std::string pattern = fmt != nullptr ? utf16_to_utf8(fmt) : "M/d/yyyy";
  std::string res;
  char buf[32];
  for (size_t i = 0; i < pattern.size();) {
    if (pattern.compare(i, 4, "yyyy") == 0) {
      std::snprintf(buf, sizeof(buf), "%04u", st->year);
      res += buf;
      i += 4;
    } else if (pattern.compare(i, 2, "yy") == 0) {
      std::snprintf(buf, sizeof(buf), "%02u", st->year % 100u);
      res += buf;
      i += 2;
    } else if (pattern.compare(i, 2, "MM") == 0) {
      std::snprintf(buf, sizeof(buf), "%02u", st->month);
      res += buf;
      i += 2;
    } else if (pattern[i] == 'M') {
      std::snprintf(buf, sizeof(buf), "%u", st->month);
      res += buf;
      i += 1;
    } else if (pattern.compare(i, 2, "dd") == 0) {
      std::snprintf(buf, sizeof(buf), "%02u", st->day);
      res += buf;
      i += 2;
    } else if (pattern[i] == 'd') {
      std::snprintf(buf, sizeof(buf), "%u", st->day);
      res += buf;
      i += 1;
    } else {
      res.push_back(pattern[i++]);
    }
  }
  return copy_out_result(res, out, cap);
}

PCM_SHIM_ABI int32_t shim_GetTimeFormatW(uint32_t locale, uint32_t flags,
                                         const PcmSystemTime* st,
                                         const char16_t* fmt, char16_t* out,
                                         int32_t cap) {
  (void)locale;
  (void)flags;
  if (st == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  const std::string pattern = fmt != nullptr ? utf16_to_utf8(fmt) : "H:mm:ss";
  std::string res;
  char buf[32];
  for (size_t i = 0; i < pattern.size();) {
    if (pattern.compare(i, 2, "HH") == 0) {
      std::snprintf(buf, sizeof(buf), "%02u", st->hour);
      res += buf;
      i += 2;
    } else if (pattern[i] == 'H') {
      std::snprintf(buf, sizeof(buf), "%u", st->hour);
      res += buf;
      i += 1;
    } else if (pattern.compare(i, 2, "hh") == 0) {
      unsigned h = st->hour % 12u;
      if (h == 0) h = 12;
      std::snprintf(buf, sizeof(buf), "%02u", h);
      res += buf;
      i += 2;
    } else if (pattern.compare(i, 2, "mm") == 0) {
      std::snprintf(buf, sizeof(buf), "%02u", st->minute);
      res += buf;
      i += 2;
    } else if (pattern[i] == 'm') {
      std::snprintf(buf, sizeof(buf), "%u", st->minute);
      res += buf;
      i += 1;
    } else if (pattern.compare(i, 2, "ss") == 0) {
      std::snprintf(buf, sizeof(buf), "%02u", st->second);
      res += buf;
      i += 2;
    } else if (pattern[i] == 's') {
      std::snprintf(buf, sizeof(buf), "%u", st->second);
      res += buf;
      i += 1;
    } else {
      res.push_back(pattern[i++]);
    }
  }
  return copy_out_result(res, out, cap);
}

using LocaleEnumProc = int32_t (PCM_SHIM_ABI*)(char16_t*);

PCM_SHIM_ABI int32_t shim_EnumSystemLocalesW(LocaleEnumProc proc,
                                             uint32_t flags) {
  (void)flags;
  if (proc == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  static char16_t kName[] = u"en-US";
  return proc(kName) != 0 ? 1 : 0;
}

PCM_SHIM_ABI int32_t shim_GetStringTypeW(uint32_t info_type,
                                         const char16_t* src, int32_t count,
                                         uint16_t* types) {
  if (info_type != 1) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  if (src == nullptr || types == nullptr || count < -1) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  if (count == -1) {
    count = 0;
    while (src[count] != 0) ++count;
  }
  for (int32_t i = 0; i < count; ++i) {
    const char16_t c = src[i];
    uint16_t t = 0;
    if (c >= u'A' && c <= u'Z') t |= 0x0001 | 0x0100;
    else if (c >= u'a' && c <= u'z') t |= 0x0002 | 0x0100;
    else if (c >= u'0' && c <= u'9') t |= 0x0004 | 0x0080;
    else if (c == u' ' || c == u'\t') t |= 0x0008 | 0x0040;
    else if (c == u'\r' || c == u'\n' || c == u'\v' || c == u'\f') {
      t |= 0x0008 | 0x0020;
    } else if (c == 0 || c < 0x20 || c == 0x7F) t |= 0x0020;
    else if ((c >= u'!' && c <= u'/') || (c >= u':' && c <= u'@') ||
             (c >= u'[' && c <= u'`') || (c >= u'{' && c <= u'~')) {
      t |= 0x0010;
    }
    types[i] = t;
  }
  return 1;
}

PCM_SHIM_ABI int32_t shim_LCMapStringW(uint32_t locale, uint32_t flags,
                                       const char16_t* src, int32_t count,
                                       char16_t* dst, int32_t cap) {
  (void)locale;
  if (src == nullptr || count < -1 || (flags & 0x400u) != 0) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  size_t n = 0;
  if (count < 0) {
    while (src[n] != 0) ++n;
    ++n;
  } else {
    n = static_cast<size_t>(count);
  }
  const bool lower = (flags & 0x100u) != 0;  // LCMAP_LOWERCASE
  const bool upper = (flags & 0x200u) != 0;  // LCMAP_UPPERCASE
  if (dst == nullptr || cap == 0) {
    return static_cast<int32_t>(n);
  }
  if (static_cast<size_t>(cap) < n) {
    set_error(kErrInsufficientBuffer);
    return 0;
  }
  for (size_t i = 0; i < n; ++i) {
    char16_t c = src[i];
    if (lower && c >= u'A' && c <= u'Z') c = static_cast<char16_t>(c - u'A' + u'a');
    if (upper && c >= u'a' && c <= u'z') c = static_cast<char16_t>(c - u'a' + u'A');
    dst[i] = c;
  }
  if (static_cast<size_t>(cap) > n) dst[n] = 0;
  return static_cast<int32_t>(n);
}

PCM_SHIM_ABI int32_t shim_LCMapStringEx(const char16_t* locale,
                                        uint32_t flags, const char16_t* src,
                                        int32_t count, char16_t* dst,
                                        int32_t cap, void* version,
                                        void* reserved, intptr_t sort_key) {
  (void)locale;
  (void)version;
  (void)reserved;
  (void)sort_key;
  return shim_LCMapStringW(0, flags, src, count, dst, cap);
}

// ---- Exceptions and memory facts ----------------------------------------

PCM_SHIM_ABI void* shim_AddVectoredExceptionHandler(uint32_t first,
                                                    void* handler) {
  (void)first;
  PcmShim* s = active();
  if (s == nullptr || handler == nullptr) {
    set_error(kErrInvalidParameter);
    return nullptr;
  }
  if (s->vectored_handler_count >= 8) {
    set_error(kErrNotEnoughMemory);
    return nullptr;
  }
  s->vectored_handlers[s->vectored_handler_count++] = handler;
  return handler;
}

PCM_SHIM_ABI uint32_t shim_RemoveVectoredExceptionHandler(void* handle) {
  PcmShim* s = active();
  if (s == nullptr || handle == nullptr) return 0;
  for (int i = 0; i < s->vectored_handler_count; ++i) {
    if (s->vectored_handlers[i] == handle) {
      for (int j = i + 1; j < s->vectored_handler_count; ++j) {
        s->vectored_handlers[j - 1] = s->vectored_handlers[j];
      }
      --s->vectored_handler_count;
      return 1;
    }
  }
  return 0;
}

PCM_SHIM_ABI void* shim_SetUnhandledExceptionFilter(void* filter) {
  PcmShim* s = active();
  if (s == nullptr) return nullptr;
  void* prev = s->unhandled_filter;
  s->unhandled_filter = filter;
  return prev;
}

PCM_SHIM_ABI int32_t shim_UnhandledExceptionFilter(void* info) {
  (void)info;
  return 1;  // EXCEPTION_EXECUTE_HANDLER; filters are not invoked
}

PCM_SHIM_ABI void shim_RaiseException(uint32_t code, uint32_t flags,
                                      uint32_t argc, const void* args) {
  (void)code;
  (void)flags;
  (void)argc;
  (void)args;
  host_log_text("RaiseException ignored by pcm shim");
}

PCM_SHIM_ABI uint8_t shim_RtlAddFunctionTable(void* table, uint32_t count,
                                              uint64_t base) {
  (void)table;
  (void)count;
  (void)base;
  return 1;  // table registration is a no-op; no unwinding is done
}

PCM_SHIM_ABI void shim_RtlCaptureContext(void* context) {
  if (context != nullptr) std::memset(context, 0, 1232);
}

PCM_SHIM_ABI void* shim_RtlLookupFunctionEntry(uint64_t pc, uint64_t* base,
                                               void* history) {
  (void)pc;
  (void)history;
  if (base != nullptr) *base = 0;
  return nullptr;
}

PCM_SHIM_ABI void* shim_RtlVirtualUnwind(uint32_t handler_type,
                                         uint64_t image_base,
                                         uint64_t control_pc, void* entry,
                                         void* context, void** handler_data,
                                         uint64_t* establisher,
                                         void* context_pointers) {
  (void)handler_type;
  (void)image_base;
  (void)control_pc;
  (void)entry;
  (void)context;
  (void)context_pointers;
  if (handler_data != nullptr) *handler_data = nullptr;
  if (establisher != nullptr) *establisher = 0;
  return nullptr;
}

PCM_SHIM_ABI void shim_RtlUnwind(void* target_frame, void* target_ip,
                                 void* exception_record, void* return_value) {
  (void)target_frame;
  (void)target_ip;
  (void)exception_record;
  (void)return_value;
}

PCM_SHIM_ABI void shim_RtlUnwindEx(void* target_frame, void* target_ip,
                                   void* exception_record, void* return_value,
                                   void* context, void* history) {
  (void)target_frame;
  (void)target_ip;
  (void)exception_record;
  (void)return_value;
  (void)context;
  (void)history;
}

PCM_SHIM_ABI void* shim_RtlPcToFileHeader(void* pc, void** base) {
  (void)pc;
  if (base != nullptr) *base = nullptr;
  return nullptr;
}

PCM_SHIM_ABI int32_t shim_K32QueryWorkingSetEx(void* process, void* pv,
                                               uint32_t size) {
  (void)process;
  if (pv == nullptr || size < 16) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  uint8_t* b = static_cast<uint8_t*>(pv);
  std::memset(b + 8, 0, 8);
  b[8] = 1;  // Valid bit of PSAPI_WORKING_SET_EX_BLOCK
  return 1;
}

// ---- WaitOnAddress / WakeByAddress ---------------------------------------

std::mutex g_wait_mutex;
std::map<const void*, std::pair<std::condition_variable, int>> g_waiters;

PCM_SHIM_ABI int32_t shim_WaitOnAddress(void* address, const void* compare,
                                        size_t size, uint32_t ms) {
  if (address == nullptr || compare == nullptr ||
      !(size == 1 || size == 2 || size == 4 || size == 8)) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  std::unique_lock<std::mutex> lock(g_wait_mutex);
  auto same = [&]() { return std::memcmp(address, compare, size) == 0; };
  if (!same()) return 1;  // value already differs from compare
  if (ms == 0) {
    set_error(1460);  // ERROR_TIMEOUT
    return 0;
  }
  auto& slot = g_waiters[address];
  std::condition_variable& cv = slot.first;
  ++slot.second;
  auto changed = [&]() { return !same(); };
  bool woken = false;
  if (ms == 0xFFFFFFFFu) {
    // Wait in bounded slices so the shim cannot block the loader forever.
    for (int i = 0; i < 1000; ++i) {
      if (cv.wait_for(lock, std::chrono::milliseconds(10), changed)) {
        woken = true;
        break;
      }
    }
  } else {
    woken = cv.wait_for(lock, std::chrono::milliseconds(ms), changed);
  }
  if (--slot.second <= 0) g_waiters.erase(address);
  if (!woken) set_error(1460);
  return woken ? 1 : 0;
}

PCM_SHIM_ABI void shim_WakeByAddressSingle(void* address) {
  std::lock_guard<std::mutex> lock(g_wait_mutex);
  auto it = g_waiters.find(address);
  if (it != g_waiters.end()) it->second.first.notify_one();
}

PCM_SHIM_ABI void shim_WakeByAddressAll(void* address) {
  std::lock_guard<std::mutex> lock(g_wait_mutex);
  auto it = g_waiters.find(address);
  if (it != g_waiters.end()) it->second.first.notify_all();
}

// ---- user32 gaps ---------------------------------------------------------

PCM_SHIM_ABI int32_t shim_EqualRect(const void* a, const void* b) {
  if (a == nullptr || b == nullptr) return 0;
  return std::memcmp(a, b, 16) == 0 ? 1 : 0;
}

PCM_SHIM_ABI void* shim_FindWindowExW(void* parent, void* child_after,
                                      const char16_t* cls,
                                      const char16_t* title) {
  (void)parent;
  (void)child_after;
  (void)cls;
  (void)title;
  set_error(2);  // ERROR_FILE_NOT_FOUND: no real top-level windows
  return nullptr;
}

PCM_SHIM_ABI uint64_t shim_GetClassLongPtrW(void* hwnd, int32_t index) {
  (void)hwnd;
  (void)index;
  return 0;
}

PCM_SHIM_ABI int32_t shim_GetGUIThreadInfo(uint32_t thread_id, void* out) {
  (void)thread_id;
  if (out == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  uint32_t cb = 0;
  std::memcpy(&cb, out, 4);
  if (cb != 72) {  // sizeof(GUITHREADINFO) on x64
    set_error(kErrInvalidParameter);
    return 0;
  }
  std::memset(out, 0, 72);
  std::memcpy(out, &cb, 4);
  return 1;
}

PCM_SHIM_ABI uint32_t shim_GetMessageTime() {
  return static_cast<uint32_t>(host_ticks());
}

PCM_SHIM_ABI int32_t shim_GetMonitorInfoW(void* monitor, void* out) {
  (void)monitor;
  if (out == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  uint8_t* b = static_cast<uint8_t*>(out);
  uint32_t cb = 0;
  std::memcpy(&cb, b, 4);
  std::memset(b, 0, 40);
  std::memcpy(b, &cb, 4);
  int32_t l = 0, t = 0, r = 1280, bo = 720;
  PcmShim* s = active();
  if (s != nullptr && s->host.window_rect != nullptr) {
    s->host.window_rect(s->host.ctx, &l, &t, &r, &bo);
  }
  int32_t vals[8] = {l, t, r, bo, l, t, r, bo};
  std::memcpy(b + 4, vals, sizeof(vals));
  uint32_t flags = 1;  // MONITORINFOF_PRIMARY
  std::memcpy(b + 36, &flags, 4);
  return 1;
}

PCM_SHIM_ABI uint32_t shim_GetRawInputData(void* raw_input, uint32_t command,
                                           void* data, uint32_t* size,
                                           uint32_t header_size) {
  (void)raw_input;
  (void)command;
  (void)data;
  (void)header_size;
  if (size == nullptr) {
    set_error(kErrInvalidParameter);
    return 0xFFFFFFFFu;
  }
  *size = 0;
  return 0;
}

PCM_SHIM_ABI void* shim_GetWindow(void* hwnd, uint32_t cmd) {
  (void)hwnd;
  (void)cmd;
  return nullptr;
}

PCM_SHIM_ABI int32_t shim_GetWindowDisplayAffinity(void* hwnd,
                                                   uint32_t* affinity) {
  (void)hwnd;
  if (affinity == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  *affinity = 0;  // WDA_NONE
  return 1;
}

PCM_SHIM_ABI int32_t shim_GetWindowLongW(void* hwnd, int32_t index) {
  (void)hwnd;
  (void)index;
  return 0;
}

PCM_SHIM_ABI int32_t shim_GetWindowRgn(void* hwnd, void* rgn) {
  (void)hwnd;
  (void)rgn;
  return 1;  // NULLREGION
}

PCM_SHIM_ABI void* shim_MonitorFromWindow(void* hwnd, uint32_t flags) {
  (void)hwnd;
  (void)flags;
  return reinterpret_cast<void*>(static_cast<uintptr_t>(0x4D4F4E01ull));
}

PCM_SHIM_ABI void* shim_SetThreadDpiAwarenessContext(void* context) {
  (void)context;
  return reinterpret_cast<void*>(static_cast<intptr_t>(-1));
}

PCM_SHIM_ABI int32_t shim_SetWindowDisplayAffinity(void* hwnd,
                                                   uint32_t affinity) {
  (void)hwnd;
  (void)affinity;
  return 1;
}

PCM_SHIM_ABI int32_t shim_SetWindowRgn(void* hwnd, void* rgn,
                                       int32_t redraw) {
  (void)hwnd;
  (void)rgn;
  (void)redraw;
  return 1;
}

PCM_SHIM_ABI uint32_t shim_MsgWaitForMultipleObjectsEx(uint32_t count,
                                                       void* const* handles,
                                                       uint32_t ms,
                                                       uint32_t wake_mask,
                                                       uint32_t flags) {
  (void)wake_mask;
  if (count == 0) {
    if (ms != 0 && ms != 0xFFFFFFFFu) host_sleep(ms);
    return 258;  // WAIT_TIMEOUT: no message queue exists
  }
  if (count > 64 || handles == nullptr) {
    set_error(kErrInvalidParameter);
    return 0xFFFFFFFFu;
  }
  const int32_t wait_all = (flags & 0x1u) != 0 ? 1 : 0;
  const uint32_t rc = pcm_shim_wait_objects(count, handles, wait_all, ms);
  if (rc == 0xFFFFFFFFu) return rc;
  if (rc < count) return rc;
  return 258;
}

PCM_SHIM_ABI int32_t shim_PrintWindow(void* hwnd, void* hdc, uint32_t flags) {
  (void)hwnd;
  (void)hdc;
  (void)flags;
  return 1;
}

PCM_SHIM_ABI int32_t shim_UpdateLayeredWindowIndirect(void* hwnd,
                                                      const void* info) {
  (void)hwnd;
  (void)info;
  return 1;
}

// ---- gdi32 region gaps ---------------------------------------------------

struct PcmRegion {
  int32_t left;
  int32_t top;
  int32_t right;
  int32_t bottom;
};

std::mutex g_region_mutex;
std::unordered_map<void*, PcmRegion*> g_regions;

PCM_SHIM_ABI void* shim_CreateRectRgn(int32_t left, int32_t top,
                                      int32_t right, int32_t bottom) {
  PcmRegion* r = new (std::nothrow) PcmRegion{left, top, right, bottom};
  if (r == nullptr) {
    set_error(kErrNotEnoughMemory);
    return nullptr;
  }
  try {
    std::lock_guard<std::mutex> lock(g_region_mutex);
    g_regions.emplace(r, r);
  } catch (...) {
    delete r;
    set_error(kErrNotEnoughMemory);
    return nullptr;
  }
  return r;
}

bool region_delete_impl(void* object) {
  if (object == nullptr) return false;
  PcmRegion* r = nullptr;
  {
    std::lock_guard<std::mutex> lock(g_region_mutex);
    auto it = g_regions.find(object);
    if (it == g_regions.end()) return false;
    r = it->second;
    g_regions.erase(it);
  }
  delete r;
  return true;
}

PCM_SHIM_ABI int32_t shim_CombineRgn(void* dst, void* src1, void* src2,
                                     int32_t mode) {
  (void)src2;
  if (mode != 5) return 0;  // only RGN_COPY is supported; ERROR
  std::lock_guard<std::mutex> lock(g_region_mutex);
  auto di = g_regions.find(dst);
  auto ai = g_regions.find(src1);
  if (di == g_regions.end() || ai == g_regions.end()) return 0;
  const PcmRegion& a = *ai->second;
  if (a.left >= a.right || a.top >= a.bottom) {
    *di->second = PcmRegion{0, 0, 0, 0};
    return 1;  // NULLREGION
  }
  *di->second = a;
  return 2;  // SIMPLEREGION
}

PCM_SHIM_ABI int32_t shim_EqualRgn(void* a, void* b) {
  if (a == nullptr || b == nullptr) return 0;
  if (a == b) return 1;
  std::lock_guard<std::mutex> lock(g_region_mutex);
  auto ia = g_regions.find(a);
  auto ib = g_regions.find(b);
  if (ia == g_regions.end() || ib == g_regions.end()) return 0;
  const PcmRegion* ra = ia->second;
  const PcmRegion* rb = ib->second;
  return (ra->left == rb->left && ra->top == rb->top &&
          ra->right == rb->right && ra->bottom == rb->bottom)
             ? 1
             : 0;
}

// ---- advapi32 ------------------------------------------------------------

PCM_SHIM_ABI int32_t shim_RegCloseKey(void* key) {
  if (key == nullptr) return 6;  // ERROR_INVALID_HANDLE
  return 0;                      // ERROR_SUCCESS
}

// ---- winhttp (no network) ------------------------------------------------

PCM_SHIM_ABI void* shim_WinHttpOpen(const char16_t* agent,
                                    uint32_t access_type,
                                    const char16_t* proxy,
                                    const char16_t* bypass, uint32_t flags) {
  (void)agent;
  (void)access_type;
  (void)proxy;
  (void)bypass;
  (void)flags;
  set_error(kErrNotSupported);
  return nullptr;
}

PCM_SHIM_ABI void* shim_WinHttpConnect(void* session, const char16_t* host,
                                       uint32_t port, uint32_t reserved) {
  (void)session;
  (void)host;
  (void)port;
  (void)reserved;
  set_error(kErrNotSupported);
  return nullptr;
}

PCM_SHIM_ABI void* shim_WinHttpOpenRequest(void* connect, const char16_t* verb,
                                           const char16_t* object,
                                           const char16_t* version,
                                           const char16_t* referrer,
                                           const char16_t* accept_types,
                                           uint32_t flags) {
  (void)connect;
  (void)verb;
  (void)object;
  (void)version;
  (void)referrer;
  (void)accept_types;
  (void)flags;
  set_error(kErrNotSupported);
  return nullptr;
}

PCM_SHIM_ABI int32_t shim_WinHttpSendRequest(void* request, void* headers,
                                             uint32_t headers_len,
                                             void* optional,
                                             uint32_t optional_len,
                                             uint32_t total_len,
                                             void* context) {
  (void)request;
  (void)headers;
  (void)headers_len;
  (void)optional;
  (void)optional_len;
  (void)total_len;
  (void)context;
  set_error(kErrNotSupported);
  return 0;
}

PCM_SHIM_ABI int32_t shim_WinHttpReceiveResponse(void* request,
                                                 void* reserved) {
  (void)request;
  (void)reserved;
  set_error(kErrNotSupported);
  return 0;
}

PCM_SHIM_ABI int32_t shim_WinHttpQueryHeaders(void* request, uint32_t info,
                                              const char16_t* name,
                                              void* buffer, uint32_t* size,
                                              uint32_t* index) {
  (void)request;
  (void)info;
  (void)name;
  (void)buffer;
  (void)index;
  if (size != nullptr) *size = 0;
  set_error(kErrNotSupported);
  return 0;
}

PCM_SHIM_ABI int32_t shim_WinHttpReadData(void* request, void* buffer,
                                          uint32_t to_read,
                                          uint32_t* read) {
  (void)request;
  (void)buffer;
  (void)to_read;
  if (read != nullptr) *read = 0;
  set_error(kErrNotSupported);
  return 0;
}

PCM_SHIM_ABI int32_t shim_WinHttpSetOption(void* handle, uint32_t option,
                                           void* buffer, uint32_t size) {
  (void)handle;
  (void)option;
  (void)buffer;
  (void)size;
  set_error(kErrNotSupported);
  return 0;
}

PCM_SHIM_ABI int32_t shim_WinHttpSetTimeouts(void* session, int32_t resolve,
                                             int32_t connect, int32_t send,
                                             int32_t receive) {
  (void)session;
  (void)resolve;
  (void)connect;
  (void)send;
  (void)receive;
  set_error(kErrNotSupported);
  return 0;
}

PCM_SHIM_ABI int32_t shim_WinHttpCloseHandle(void* handle) {
  (void)handle;
  return 1;
}

// ---- hid / setupapi ------------------------------------------------------

PCM_SHIM_ABI void shim_HidD_GetHidGuid(void* guid) {
  if (guid != nullptr) std::memset(guid, 0, 16);
}

PCM_SHIM_ABI int32_t shim_HidD_GetAttributes(void* device, void* attrs) {
  (void)device;
  if (attrs != nullptr) std::memset(attrs, 0, 12);
  return 0;
}

PCM_SHIM_ABI int32_t shim_HidD_GetPreparsedData(void* device, void** out) {
  (void)device;
  if (out != nullptr) *out = nullptr;
  return 0;
}

PCM_SHIM_ABI int32_t shim_HidD_FreePreparsedData(void* data) {
  (void)data;
  return 1;
}

PCM_SHIM_ABI int32_t shim_HidP_GetCaps(void* data, void* caps) {
  (void)data;
  if (caps != nullptr) std::memset(caps, 0, 64);
  return static_cast<int32_t>(0xC0000001u);  // STATUS_UNSUCCESSFUL
}

PCM_SHIM_ABI void* shim_SetupDiGetClassDevsW(const void* class_guid,
                                             const char16_t* enumerator,
                                             void* hwnd_parent,
                                             uint32_t flags) {
  (void)class_guid;
  (void)enumerator;
  (void)hwnd_parent;
  (void)flags;
  set_error(2);  // ERROR_FILE_NOT_FOUND: no device interfaces
  return reinterpret_cast<void*>(static_cast<intptr_t>(-1));
}

PCM_SHIM_ABI int32_t shim_SetupDiDestroyDeviceInfoList(void* info) {
  (void)info;
  return 1;
}

PCM_SHIM_ABI int32_t shim_SetupDiEnumDeviceInterfaces(void* info,
                                                      void* dev_info,
                                                      const void* guid,
                                                      uint32_t index,
                                                      void* data) {
  (void)info;
  (void)dev_info;
  (void)guid;
  (void)index;
  (void)data;
  set_error(259);  // ERROR_NO_MORE_ITEMS
  return 0;
}

PCM_SHIM_ABI int32_t shim_SetupDiGetDeviceInterfaceDetailW(
    void* info, void* iface, void* detail, uint32_t detail_size,
    uint32_t* required, void* dev_info) {
  (void)info;
  (void)iface;
  (void)detail;
  (void)detail_size;
  (void)dev_info;
  if (required != nullptr) *required = 0;
  set_error(259);
  return 0;
}

// ---- combase / bcryptprimitives ------------------------------------------

PCM_SHIM_ABI void* shim_CoTaskMemAlloc(size_t bytes) {
  return std::malloc(bytes == 0 ? 1 : bytes);
}

PCM_SHIM_ABI void shim_CoTaskMemFree(void* ptr) { std::free(ptr); }

PCM_SHIM_ABI int32_t shim_ProcessPrng(uint8_t* out, size_t len) {
  if (out == nullptr && len > 0) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  PcmShim* s = active();
  if (s == nullptr || s->host.random_bytes == nullptr) {
    set_error(kErrNotSupported);
    return 0;
  }
  if (s->host.random_bytes(s->host.ctx, out, len) == 0) {
    set_error(31);  // ERROR_GEN_FAILURE
    return 0;
  }
  return 1;
}

// ---- Cleanup -------------------------------------------------------------

void cleanup_impl(PcmShim* shim) {
  (void)shim;
  {
    std::lock_guard<std::mutex> lock(g_env_mutex);
    g_env.clear();
  }
  {
    std::lock_guard<std::mutex> lock(g_alloc_mutex);
    for (void* p : g_local_allocs) std::free(p);
    g_local_allocs.clear();
  }
  {
    std::lock_guard<std::mutex> lock(g_region_mutex);
    for (auto& item : g_regions) delete item.second;
    g_regions.clear();
  }
}

const PcmShimEntry kWin32ExtEntries[] = {
    {"kernel32!getenvironmentvariablew",
     fn_addr(&shim_GetEnvironmentVariableW)},
    {"kernel32!getenvironmentvariablea",
     fn_addr(&shim_GetEnvironmentVariableA)},
    {"kernel32!setenvironmentvariablew",
     fn_addr(&shim_SetEnvironmentVariableW)},
    {"kernel32!setenvironmentvariablea",
     fn_addr(&shim_SetEnvironmentVariableA)},
    {"kernel32!getenvironmentstringsw",
     fn_addr(&shim_GetEnvironmentStringsW)},
    {"kernel32!freeenvironmentstringsw",
     fn_addr(&shim_FreeEnvironmentStringsW)},
    {"kernel32!localfree", fn_addr(&shim_LocalFree)},
    {"kernel32!formatmessagew", fn_addr(&shim_FormatMessageW)},
    {"kernel32!formatmessagea", fn_addr(&shim_FormatMessageA)},
    {"kernel32!outputdebugstringw", fn_addr(&shim_OutputDebugStringW)},
    {"kernel32!getmodulefilenamea", fn_addr(&shim_GetModuleFileNameA)},
    {"kernel32!writeconsolew", fn_addr(&shim_WriteConsoleW)},
    {"kernel32!readconsolew", fn_addr(&shim_ReadConsoleW)},
    {"kernel32!setstdhandle", fn_addr(&shim_SetStdHandle)},
    {"kernel32!arefileapisansi", fn_addr(&shim_AreFileApisANSI)},
    {"kernel32!getprocesstimes", fn_addr(&shim_GetProcessTimes)},
    {"kernel32!getthreadcontext", fn_addr(&shim_GetThreadContext)},
    {"kernel32!openthread", fn_addr(&shim_OpenThread)},
    {"kernel32!thread32first", fn_addr(&shim_Thread32First)},
    {"kernel32!thread32next", fn_addr(&shim_Thread32Next)},
    {"kernel32!getlogicaldrivestringsw",
     fn_addr(&shim_GetLogicalDriveStringsW)},
    {"kernel32!querydosdevicew", fn_addr(&shim_QueryDosDeviceW)},
    {"kernel32!freelibraryandexitthread",
     fn_addr(&shim_FreeLibraryAndExitThread)},
    {"kernel32!getstartupinfow", fn_addr(&shim_GetStartupInfoW)},
    {"kernel32!getlocaleinfoex", fn_addr(&shim_GetLocaleInfoEx)},
    {"kernel32!getlocaleinfow", fn_addr(&shim_GetLocaleInfoW)},
    {"kernel32!getdateformatw", fn_addr(&shim_GetDateFormatW)},
    {"kernel32!gettimeformatw", fn_addr(&shim_GetTimeFormatW)},
    {"kernel32!enumsystemlocalesw", fn_addr(&shim_EnumSystemLocalesW)},
    {"kernel32!getstringtypew", fn_addr(&shim_GetStringTypeW)},
    {"kernel32!lcmapstringw", fn_addr(&shim_LCMapStringW)},
    {"kernel32!lcmapstringex", fn_addr(&shim_LCMapStringEx)},
    {"kernel32!addvectoredexceptionhandler",
     fn_addr(&shim_AddVectoredExceptionHandler)},
    {"kernel32!removevectoredexceptionhandler",
     fn_addr(&shim_RemoveVectoredExceptionHandler)},
    {"kernel32!setunhandledexceptionfilter",
     fn_addr(&shim_SetUnhandledExceptionFilter)},
    {"kernel32!unhandledexceptionfilter",
     fn_addr(&shim_UnhandledExceptionFilter)},
    {"kernel32!raiseexception", fn_addr(&shim_RaiseException)},
    {"kernel32!rtladdfunctiontable", fn_addr(&shim_RtlAddFunctionTable)},
    {"kernel32!rtlcapturecontext", fn_addr(&shim_RtlCaptureContext)},
    {"kernel32!rtllookupfunctionentry",
     fn_addr(&shim_RtlLookupFunctionEntry)},
    {"kernel32!rtlvirtualunwind", fn_addr(&shim_RtlVirtualUnwind)},
    {"kernel32!rtlunwind", fn_addr(&shim_RtlUnwind)},
    {"kernel32!rtlunwindex", fn_addr(&shim_RtlUnwindEx)},
    {"kernel32!rtlpctofileheader", fn_addr(&shim_RtlPcToFileHeader)},
    {"kernel32!k32queryworkingsetex",
     fn_addr(&shim_K32QueryWorkingSetEx)},
    {"kernel32!waitonaddress", fn_addr(&shim_WaitOnAddress)},
    {"kernel32!wakebyaddresssingle", fn_addr(&shim_WakeByAddressSingle)},
    {"kernel32!wakebyaddressall", fn_addr(&shim_WakeByAddressAll)},
    {"user32!equalrect", fn_addr(&shim_EqualRect)},
    {"user32!findwindowexw", fn_addr(&shim_FindWindowExW)},
    {"user32!getclasslongptrw", fn_addr(&shim_GetClassLongPtrW)},
    {"user32!getguithreadinfo", fn_addr(&shim_GetGUIThreadInfo)},
    {"user32!getmessagetime", fn_addr(&shim_GetMessageTime)},
    {"user32!getmonitorinfow", fn_addr(&shim_GetMonitorInfoW)},
    {"user32!getrawinputdata", fn_addr(&shim_GetRawInputData)},
    {"user32!getwindow", fn_addr(&shim_GetWindow)},
    {"user32!getwindowdisplayaffinity",
     fn_addr(&shim_GetWindowDisplayAffinity)},
    {"user32!getwindowlongw", fn_addr(&shim_GetWindowLongW)},
    {"user32!getwindowrgn", fn_addr(&shim_GetWindowRgn)},
    {"user32!monitorfromwindow", fn_addr(&shim_MonitorFromWindow)},
    {"user32!setthreaddpiawarenesscontext",
     fn_addr(&shim_SetThreadDpiAwarenessContext)},
    {"user32!setwindowdisplayaffinity",
     fn_addr(&shim_SetWindowDisplayAffinity)},
    {"user32!setwindowrgn", fn_addr(&shim_SetWindowRgn)},
    {"user32!msgwaitformultipleobjectsex",
     fn_addr(&shim_MsgWaitForMultipleObjectsEx)},
    {"user32!printwindow", fn_addr(&shim_PrintWindow)},
    {"user32!updatelayeredwindowindirect",
     fn_addr(&shim_UpdateLayeredWindowIndirect)},
    {"gdi32!createrectrgn", fn_addr(&shim_CreateRectRgn)},
    {"gdi32!combinergn", fn_addr(&shim_CombineRgn)},
    {"gdi32!equalrgn", fn_addr(&shim_EqualRgn)},
    {"advapi32!regclosekey", fn_addr(&shim_RegCloseKey)},
    {"winhttp!winhttpopen", fn_addr(&shim_WinHttpOpen)},
    {"winhttp!winhttpconnect", fn_addr(&shim_WinHttpConnect)},
    {"winhttp!winhttpopenrequest", fn_addr(&shim_WinHttpOpenRequest)},
    {"winhttp!winhttpsendrequest", fn_addr(&shim_WinHttpSendRequest)},
    {"winhttp!winhttpreceiveresponse",
     fn_addr(&shim_WinHttpReceiveResponse)},
    {"winhttp!winhttpqueryheaders", fn_addr(&shim_WinHttpQueryHeaders)},
    {"winhttp!winhttpreaddata", fn_addr(&shim_WinHttpReadData)},
    {"winhttp!winhttpsetoption", fn_addr(&shim_WinHttpSetOption)},
    {"winhttp!winhttpsettimeouts", fn_addr(&shim_WinHttpSetTimeouts)},
    {"winhttp!winhttpclosehandle", fn_addr(&shim_WinHttpCloseHandle)},
    {"hid!hidd_gethidguid", fn_addr(&shim_HidD_GetHidGuid)},
    {"hid!hidd_getattributes", fn_addr(&shim_HidD_GetAttributes)},
    {"hid!hidd_getpreparseddata", fn_addr(&shim_HidD_GetPreparsedData)},
    {"hid!hidd_freepreparseddata", fn_addr(&shim_HidD_FreePreparsedData)},
    {"hid!hidp_getcaps", fn_addr(&shim_HidP_GetCaps)},
    {"setupapi!setupdigetclassdevsw", fn_addr(&shim_SetupDiGetClassDevsW)},
    {"setupapi!setupdidestroydeviceinfolist",
     fn_addr(&shim_SetupDiDestroyDeviceInfoList)},
    {"setupapi!setupdienumdeviceinterfaces",
     fn_addr(&shim_SetupDiEnumDeviceInterfaces)},
    {"setupapi!setupdigetdeviceinterfacedetailw",
     fn_addr(&shim_SetupDiGetDeviceInterfaceDetailW)},
    {"combase!cotaskmemalloc", fn_addr(&shim_CoTaskMemAlloc)},
    {"combase!cotaskmemfree", fn_addr(&shim_CoTaskMemFree)},
    {"bcryptprimitives!processprng", fn_addr(&shim_ProcessPrng)},
};

}  // namespace

bool pcm_shim_region_delete(void* object) { return region_delete_impl(object); }

const PcmShimEntry* pcm_shim_win32_ext_entries(size_t* count) {
  if (count != nullptr) {
    *count = sizeof(kWin32ExtEntries) / sizeof(kWin32ExtEntries[0]);
  }
  return kWin32ExtEntries;
}

void pcm_shim_win32_ext_cleanup(PcmShim* shim) { cleanup_impl(shim); }

}  // namespace pcm
