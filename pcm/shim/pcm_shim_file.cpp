/* SPDX-License-Identifier: MIT */
// Win32 file APIs and file mappings on top of the host filesystem callbacks
// in PcmShimHostFs. Host paths are UTF-8 with '/' separators; Win32 paths are
// UTF-16. Members of the shim table are internal functions, not exports.
#include "pcm_shim_internal.hpp"

#include <cctype>
#include <cstdlib>
#include <cstring>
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

const PcmShimHostFs* host_fs() {
  PcmShim* s = active();
  return s != nullptr ? &s->host.fs : nullptr;
}

void* host_fs_ctx() {
  PcmShim* s = active();
  if (s == nullptr) return nullptr;
  return s->host.fs.ctx != nullptr ? s->host.fs.ctx : s->host.ctx;
}

void* const kInvalidHandle = reinterpret_cast<void*>(static_cast<intptr_t>(-1));
constexpr uint32_t kErrFileNotFound = 2;
constexpr uint32_t kErrPathNotFound = 3;
constexpr uint32_t kErrAccessDenied = 5;
constexpr uint32_t kErrInvalidHandle = 6;
constexpr uint32_t kErrNotEnoughMemory = 8;
constexpr uint32_t kErrInvalidParameter = 87;
constexpr uint32_t kErrInsufficientBuffer = 122;
constexpr uint32_t kErrNotSupported = 50;
constexpr uint32_t kErrNoMoreFiles = 18;
constexpr uint32_t kErrFileExists = 80;
constexpr uint32_t kErrBadLength = 24;
constexpr uint32_t kErrInvalidAddress = 487;
constexpr uint32_t kFileAttributeDirectory = 0x10;
constexpr uint32_t kFileAttributeNormal = 0x80;
constexpr uint32_t kFileFlagDeleteOnClose = 0x04000000;
constexpr uint32_t kFileFlagBackupSemantics = 0x02000000;
constexpr uint64_t kFiletimeEpoch = 116444736000000000ull;

// ---- UTF-8 / UTF-16 helpers ----------------------------------------------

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

// Convert UTF-8 text to UTF-16. Writes at most CAP units and always NUL
// terminates when CAP > 0. Returns the full length in UTF-16 units.
size_t utf8_to_utf16(const char* src, char16_t* dst, size_t cap) {
  const unsigned char* p = reinterpret_cast<const unsigned char*>(
      src != nullptr ? src : "");
  size_t n = 0;
  while (*p != 0) {
    uint32_t cp = '?';
    int extra = 0;
    const unsigned char c = *p;
    if (c < 0x80) {
      cp = c;
      extra = 0;
    } else if ((c & 0xE0) == 0xC0) {
      cp = c & 0x1Fu;
      extra = 1;
    } else if ((c & 0xF0) == 0xE0) {
      cp = c & 0x0Fu;
      extra = 2;
    } else if ((c & 0xF8) == 0xF0) {
      cp = c & 0x07u;
      extra = 3;
    } else {
      extra = -1;
    }
    if (extra >= 0) {
      bool ok = true;
      for (int i = 1; i <= extra; ++i) {
        if ((p[i] & 0xC0) != 0x80) {
          ok = false;
          break;
        }
        cp = (cp << 6) | (p[i] & 0x3Fu);
      }
      if (!ok || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
        cp = '?';
        extra = 0;
      }
      p += extra + 1;
    } else {
      cp = '?';
      p += 1;
    }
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

bool ascii_ieq(const std::string& a, const std::string& b) {
  if (a.size() != b.size()) return false;
  for (size_t i = 0; i < a.size(); ++i) {
    unsigned char ca = static_cast<unsigned char>(a[i]);
    unsigned char cb = static_cast<unsigned char>(b[i]);
    if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
    if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
    if (ca != cb) return false;
  }
  return true;
}

// ---- Path normalization --------------------------------------------------

// Normalize a Win32 path for the host: '\' becomes '/', empty and "." parts
// drop, ".." folds lexically, and "\\?\" prefixes are removed.
std::string normalize_path(const std::string& raw) {
  std::string input = raw;
  if (input.compare(0, 4, "\\\\?\\") == 0) {
    input.erase(0, 4);
    if (input.compare(0, 4, "UNC\\") == 0) input.replace(0, 4, "//");
  }
  if (input.size() >= 2 && std::isalpha(static_cast<unsigned char>(input[0])) &&
      input[1] == ':') {
    input.erase(0, 2);  // drive letters map to the host root
  }
  const bool absolute = !input.empty() && (input[0] == '\\' || input[0] == '/');
  std::vector<std::string> parts;
  size_t i = 0;
  while (i <= input.size()) {
    size_t j = i;
    while (j < input.size() && input[j] != '\\' && input[j] != '/') ++j;
    std::string part = input.substr(i, j - i);
    if (part.empty() || part == ".") {
      // skip
    } else if (part == "..") {
      if (!parts.empty() && parts.back() != "..") {
        parts.pop_back();
      } else if (!absolute) {
        parts.push_back(part);
      }
    } else {
      parts.push_back(part);
    }
    if (j == input.size()) break;
    i = j + 1;
  }
  std::string out;
  if (absolute) out.push_back('/');
  for (size_t k = 0; k < parts.size(); ++k) {
    if (k > 0) out.push_back('/');
    out += parts[k];
  }
  return out;
}

bool is_absolute_host_path(const std::string& p) {
  if (!p.empty() && p[0] == '/') return true;
  if (p.size() >= 2 && std::isalpha(static_cast<unsigned char>(p[0])) &&
      p[1] == ':') {
    return true;
  }
  return false;
}

std::string host_path_from_wide(const char16_t* wide) {
  return normalize_path(utf16_to_utf8(wide));
}

std::string host_cwd() {
  const PcmShimHostFs* fs = host_fs();
  if (fs == nullptr || fs->current_dir == nullptr) return std::string();
  char buf[1024];
  const int64_t n = fs->current_dir(host_fs_ctx(), buf, sizeof(buf));
  if (n < 0 || static_cast<size_t>(n) >= sizeof(buf)) return std::string();
  buf[n] = 0;
  return normalize_path(std::string(buf, static_cast<size_t>(n)));
}

std::string full_host_path(const char16_t* wide) {
  std::string norm = host_path_from_wide(wide);
  if (is_absolute_host_path(norm)) return norm;
  std::string cwd = host_cwd();
  if (cwd.empty()) return norm;
  if (norm.empty()) return cwd;
  return normalize_path(cwd + "/" + norm);
}

std::string win_display_path(const std::string& host_path) {
  std::string out = host_path;
  for (char& ch : out) {
    if (ch == '/') ch = '\\';
  }
  return out;
}

// ---- Host filesystem wrappers --------------------------------------------

void* fs_open(const std::string& path, uint32_t flags, uint32_t* err) {
  const PcmShimHostFs* fs = host_fs();
  if (fs == nullptr || fs->open == nullptr) {
    if (err != nullptr) *err = kErrNotSupported;
    return nullptr;
  }
  *err = 0;
  void* h = fs->open(host_fs_ctx(), path.c_str(), flags, err);
  if (h == nullptr && *err == 0) *err = kErrFileNotFound;
  return h;
}

int64_t fs_read(void* file, uint64_t offset, void* out, size_t cap,
                uint32_t* err) {
  const PcmShimHostFs* fs = host_fs();
  if (fs == nullptr || fs->read == nullptr) {
    if (err != nullptr) *err = kErrNotSupported;
    return -1;
  }
  *err = 0;
  const int64_t n = fs->read(host_fs_ctx(), file, offset, out, cap, err);
  if (n < 0 && *err == 0) *err = 30;  // ERROR_READ_FAULT
  return n;
}

int64_t fs_write(void* file, uint64_t offset, const void* data, size_t len,
                 uint32_t* err) {
  const PcmShimHostFs* fs = host_fs();
  if (fs == nullptr || fs->write == nullptr) {
    if (err != nullptr) *err = kErrNotSupported;
    return -1;
  }
  *err = 0;
  const int64_t n = fs->write(host_fs_ctx(), file, offset, data, len, err);
  if (n < 0 && *err == 0) *err = 29;  // ERROR_WRITE_FAULT
  return n;
}

int64_t fs_size(void* file, uint32_t* err) {
  const PcmShimHostFs* fs = host_fs();
  if (fs == nullptr || fs->size == nullptr) {
    if (err != nullptr) *err = kErrNotSupported;
    return -1;
  }
  *err = 0;
  const int64_t n = fs->size(host_fs_ctx(), file, err);
  if (n < 0 && *err == 0) *err = kErrInvalidHandle;
  return n;
}

bool fs_resize(void* file, uint64_t size, uint32_t* err) {
  const PcmShimHostFs* fs = host_fs();
  if (fs == nullptr || fs->resize == nullptr) {
    if (err != nullptr) *err = kErrNotSupported;
    return false;
  }
  *err = 0;
  if (!fs->resize(host_fs_ctx(), file, size, err)) {
    if (*err == 0) *err = 29;
    return false;
  }
  return true;
}

bool fs_flush(void* file, uint32_t* err) {
  const PcmShimHostFs* fs = host_fs();
  if (fs == nullptr || fs->flush == nullptr) {
    if (err != nullptr) *err = kErrNotSupported;
    return false;
  }
  *err = 0;
  if (!fs->flush(host_fs_ctx(), file, err)) {
    if (*err == 0) *err = 29;
    return false;
  }
  return true;
}

void fs_close(void* file) {
  const PcmShimHostFs* fs = host_fs();
  if (fs != nullptr && fs->close != nullptr && file != nullptr) {
    fs->close(host_fs_ctx(), file);
  }
}

bool fs_stat(const std::string& path, PcmShimFileInfo* out, uint32_t* err) {
  const PcmShimHostFs* fs = host_fs();
  if (fs == nullptr || fs->stat == nullptr) {
    if (err != nullptr) *err = kErrNotSupported;
    return false;
  }
  *err = 0;
  std::memset(out, 0, sizeof(*out));
  if (!fs->stat(host_fs_ctx(), path.c_str(), out, err)) {
    if (*err == 0) *err = kErrFileNotFound;
    return false;
  }
  out->name[sizeof(out->name) - 1] = 0;
  return true;
}

bool fs_set_times(void* file, uint32_t mask, uint64_t creation_ms,
                  uint64_t access_ms, uint64_t write_ms, uint32_t* err) {
  const PcmShimHostFs* fs = host_fs();
  if (fs == nullptr || fs->set_times == nullptr) {
    if (err != nullptr) *err = kErrNotSupported;
    return false;
  }
  *err = 0;
  if (!fs->set_times(host_fs_ctx(), file, mask, creation_ms, access_ms,
                     write_ms, err)) {
    if (*err == 0) *err = kErrAccessDenied;
    return false;
  }
  return true;
}

void fill_info_attrs(PcmShimFileInfo* info) {
  if (info->attributes == 0) info->attributes = kFileAttributeNormal;
  if ((info->attributes & kFileAttributeDirectory) != 0) {
    info->attributes &= ~kFileAttributeNormal;
  }
}

void unix_ms_to_ft(uint64_t ms, uint32_t* low, uint32_t* high) {
  const uint64_t v = ms * 10000ull + kFiletimeEpoch;
  *low = static_cast<uint32_t>(v & 0xFFFFFFFFu);
  *high = static_cast<uint32_t>(v >> 32);
}

uint64_t ft_to_unix_ms(uint32_t low, uint32_t high) {
  const uint64_t v = (static_cast<uint64_t>(high) << 32) | low;
  if (v < kFiletimeEpoch) return 0;
  return (v - kFiletimeEpoch) / 10000ull;
}

void write_u32(uint8_t* base, size_t off, uint32_t v) {
  std::memcpy(base + off, &v, 4);
}

void write_u64(uint8_t* base, size_t off, uint64_t v) {
  std::memcpy(base + off, &v, 8);
}

void write_filetime(uint8_t* base, size_t off, uint64_t ms) {
  uint32_t lo = 0;
  uint32_t hi = 0;
  unix_ms_to_ft(ms, &lo, &hi);
  write_u32(base, off, lo);
  write_u32(base, off + 4, hi);
}

// Write one WIN32_FIND_DATAW (592 bytes) from host info.
void write_find_data(void* out_ptr, PcmShimFileInfo* info) {
  fill_info_attrs(info);
  info->name[sizeof(info->name) - 1] = 0;
  uint8_t* out = static_cast<uint8_t*>(out_ptr);
  std::memset(out, 0, 592);
  write_u32(out, 0, info->attributes);
  write_filetime(out, 4, info->creation_ms);
  write_filetime(out, 12, info->access_ms);
  write_filetime(out, 20, info->write_ms);
  write_u32(out, 28, static_cast<uint32_t>(info->size >> 32));
  write_u32(out, 32, static_cast<uint32_t>(info->size & 0xFFFFFFFFu));
  utf8_to_utf16(info->name, reinterpret_cast<char16_t*>(out + 44), 260);
}

// ---- Handle registry -----------------------------------------------------

enum class HandleKind { File, Search, Mapping };

struct FileHandle {
  HandleKind kind = HandleKind::File;
  void* host = nullptr;
  std::string path;
  uint64_t position = 0;
  bool readable = false;
  bool writable = false;
  bool append = false;
  bool delete_on_close = false;
  // Mapping state (kind == Mapping).
  uint8_t* map_data = nullptr;
  size_t map_size = 0;
  size_t map_refs = 0;
  bool map_from_file = false;
  bool map_writable = false;
  bool map_writeback = false;
  bool map_handle_closed = false;
};

struct MappingView {
  FileHandle* mapping = nullptr;
  size_t size = 0;
  bool writable = false;
  int refs = 0;
};

std::mutex g_handle_mutex;
std::unordered_map<void*, FileHandle*> g_handles;
std::unordered_map<void*, MappingView> g_views;

FileHandle* lookup_handle(void* token, HandleKind kind) {
  if (token == nullptr) return nullptr;
  std::lock_guard<std::mutex> lock(g_handle_mutex);
  auto it = g_handles.find(token);
  if (it == g_handles.end() || it->second->kind != kind) return nullptr;
  return it->second;
}

bool insert_handle(FileHandle* h) {
  try {
    std::lock_guard<std::mutex> lock(g_handle_mutex);
    g_handles.emplace(h, h);
  } catch (...) {
    return false;
  }
  return true;
}

void writeback_mapping(FileHandle* mapping) {
  if (!mapping->map_from_file || mapping->path.empty() ||
      mapping->map_data == nullptr || mapping->map_size == 0) {
    return;
  }
  uint32_t err = 0;
  void* f = fs_open(mapping->path,
                    kPcmShimOpenWrite | kPcmShimOpenTruncate, &err);
  if (f == nullptr) return;
  size_t done = 0;
  while (done < mapping->map_size) {
    const int64_t n = fs_write(f, done, mapping->map_data + done,
                               mapping->map_size - done, &err);
    if (n <= 0) break;
    done += static_cast<size_t>(n);
  }
  fs_flush(f, &err);
  fs_close(f);
}

void destroy_mapping_handle(FileHandle* h) {
  if (h == nullptr) return;
  std::free(h->map_data);
  delete h;
}

bool close_handle_impl(void* token) {
  FileHandle* h = nullptr;
  {
    std::lock_guard<std::mutex> lock(g_handle_mutex);
    auto it = g_handles.find(token);
    if (it == g_handles.end()) return false;
    h = it->second;
    g_handles.erase(it);
  }
  if (h->kind == HandleKind::Search) {
    const PcmShimHostFs* fs = host_fs();
    if (fs != nullptr && fs->find_close != nullptr && h->host != nullptr) {
      fs->find_close(host_fs_ctx(), h->host);
    }
    delete h;
    return true;
  }
  if (h->kind == HandleKind::Mapping) {
    h->map_handle_closed = true;
    if (h->map_refs > 0) --h->map_refs;
    if (h->map_refs == 0) destroy_mapping_handle(h);
    return true;
  }
  fs_close(h->host);
  if (h->delete_on_close && !h->path.empty()) {
    const PcmShimHostFs* fs = host_fs();
    if (fs != nullptr && fs->remove != nullptr) {
      uint32_t err = 0;
      fs->remove(host_fs_ctx(), h->path.c_str(), &err);
    }
  }
  delete h;
  return true;
}

bool file_close_impl(void* handle) { return close_handle_impl(handle); }

// ---- File handles --------------------------------------------------------

void* open_file_handle(const char16_t* name, uint32_t access,
                       uint32_t creation, uint32_t attrs_flags,
                       uint32_t* out_error) {
  *out_error = 0;
  if (name == nullptr || name[0] == 0) {
    *out_error = kErrInvalidParameter;
    return nullptr;
  }
  std::string path = host_path_from_wide(name);
  if (path.size() > 32768) {
    *out_error = 206;  // ERROR_FILENAME_EXCED_RANGE
    return nullptr;
  }
  uint32_t flags = 0;
  switch (creation) {
    case 1: flags = kPcmShimOpenCreate | kPcmShimOpenExclusive; break;
    case 2: flags = kPcmShimOpenCreate | kPcmShimOpenTruncate; break;
    case 3: flags = 0; break;
    case 4: flags = kPcmShimOpenCreate; break;
    case 5: flags = kPcmShimOpenTruncate; break;
    default:
      *out_error = kErrInvalidParameter;
      return nullptr;
  }
  const bool all = (access & 0x10000000u) != 0;  // GENERIC_ALL
  const bool generic_write = (access & 0x40000000u) != 0;
  const bool write_data = (access & 0x2u) != 0;
  const bool append_data = (access & 0x4u) != 0;
  const bool write = all || generic_write || write_data || append_data;
  const bool read =
      all || (access & (0x80000000u | 0x1u | 0x8u | 0x20u)) != 0;
  if (read) flags |= kPcmShimOpenRead;
  if (write) flags |= kPcmShimOpenWrite;
  if ((attrs_flags & kFileFlagBackupSemantics) != 0) {
    flags |= kPcmShimOpenDirectory;
  }
  uint32_t err = 0;
  void* host = fs_open(path, flags, &err);
  if (host == nullptr) {
    *out_error = err != 0 ? err : kErrAccessDenied;
    return nullptr;
  }
  FileHandle* h = new (std::nothrow) FileHandle();
  if (h == nullptr) {
    fs_close(host);
    *out_error = kErrNotEnoughMemory;
    return nullptr;
  }
  h->kind = HandleKind::File;
  h->host = host;
  h->path = path;
  h->readable = read;
  h->writable = write;
  h->append = append_data && !write_data && !generic_write && !all;
  h->delete_on_close = (attrs_flags & kFileFlagDeleteOnClose) != 0;
  if (!insert_handle(h)) {
    fs_close(host);
    delete h;
    *out_error = kErrNotEnoughMemory;
    return nullptr;
  }
  return h;
}

PCM_SHIM_ABI void* shim_CreateFileW(const char16_t* name, uint32_t access,
                                    uint32_t share, void* security,
                                    uint32_t creation, uint32_t attrs_flags,
                                    void* template_file) {
  (void)share;
  (void)security;
  (void)template_file;
  uint32_t err = 0;
  void* h = open_file_handle(name, access, creation, attrs_flags, &err);
  if (h == nullptr) {
    set_error(err != 0 ? err : kErrInvalidParameter);
    return kInvalidHandle;
  }
  return h;
}

PCM_SHIM_ABI int32_t shim_ReadFile(void* handle, void* buffer, uint32_t to_read,
                                   uint32_t* read_out, void* overlapped) {
  FileHandle* f = lookup_handle(handle, HandleKind::File);
  if (f == nullptr) {
    set_error(kErrInvalidHandle);
    return 0;
  }
  if (!f->readable) {
    set_error(kErrAccessDenied);
    return 0;
  }
  if (to_read > 0 && buffer == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  if (read_out != nullptr) *read_out = 0;
  uint64_t offset = f->position;
  bool explicit_offset = false;
  uint8_t* ov = static_cast<uint8_t*>(overlapped);
  if (ov != nullptr) {
    uint32_t low = 0, high = 0;
    std::memcpy(&low, ov + 16, 4);
    std::memcpy(&high, ov + 20, 4);
    if (!(low == 0xFFFFFFFFu && high == 0xFFFFFFFFu)) {
      offset = (static_cast<uint64_t>(high) << 32) | low;
      explicit_offset = true;
    }
  }
  uint32_t done = 0;
  if (to_read > 0) {
    uint32_t err = 0;
    const int64_t n = fs_read(f->host, offset, buffer, to_read, &err);
    if (n < 0) {
      if (ov != nullptr) {
        write_u64(ov, 0, 0xC0000001ull);
        write_u64(ov, 8, 0);
      }
      set_error(err != 0 ? err : 30);
      return 0;
    }
    done = static_cast<uint32_t>(n > to_read ? to_read : n);
  }
  if (!explicit_offset) f->position = offset + done;
  if (ov != nullptr) {
    write_u64(ov, 0, 0);
    write_u64(ov, 8, done);
  }
  if (read_out != nullptr) *read_out = done;
  return 1;
}

PCM_SHIM_ABI int32_t shim_WriteFile(void* handle, const void* buffer,
                                    uint32_t to_write, uint32_t* written_out,
                                    void* overlapped) {
  FileHandle* f = lookup_handle(handle, HandleKind::File);
  if (f == nullptr) {
    set_error(kErrInvalidHandle);
    return 0;
  }
  if (!f->writable) {
    set_error(kErrAccessDenied);
    return 0;
  }
  if (to_write > 0 && buffer == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  if (written_out != nullptr) *written_out = 0;
  uint64_t offset = f->position;
  bool explicit_offset = false;
  uint8_t* ov = static_cast<uint8_t*>(overlapped);
  if (ov != nullptr) {
    uint32_t low = 0, high = 0;
    std::memcpy(&low, ov + 16, 4);
    std::memcpy(&high, ov + 20, 4);
    if (!(low == 0xFFFFFFFFu && high == 0xFFFFFFFFu)) {
      offset = (static_cast<uint64_t>(high) << 32) | low;
      explicit_offset = true;
    }
  }
  if (f->append && !explicit_offset) {
    uint32_t err = 0;
    const int64_t sz = fs_size(f->host, &err);
    if (sz < 0) {
      set_error(err != 0 ? err : 29);
      return 0;
    }
    offset = static_cast<uint64_t>(sz);
  }
  uint32_t done = 0;
  if (to_write > 0) {
    uint32_t err = 0;
    const int64_t n = fs_write(f->host, offset, buffer, to_write, &err);
    if (n < 0) {
      if (ov != nullptr) {
        write_u64(ov, 0, 0xC0000001ull);
        write_u64(ov, 8, 0);
      }
      set_error(err != 0 ? err : 29);
      return 0;
    }
    done = static_cast<uint32_t>(n > to_write ? to_write : n);
  }
  if (!explicit_offset) f->position = offset + done;
  if (ov != nullptr) {
    write_u64(ov, 0, 0);
    write_u64(ov, 8, done);
  }
  if (written_out != nullptr) *written_out = done;
  return 1;
}

PCM_SHIM_ABI int32_t shim_FlushFileBuffers(void* handle) {
  FileHandle* f = lookup_handle(handle, HandleKind::File);
  if (f == nullptr) {
    set_error(kErrInvalidHandle);
    return 0;
  }
  if (!f->writable) {
    set_error(kErrAccessDenied);
    return 0;
  }
  uint32_t err = 0;
  if (!fs_flush(f->host, &err)) {
    set_error(err != 0 ? err : 29);
    return 0;
  }
  return 1;
}

PCM_SHIM_ABI int32_t shim_SetEndOfFile(void* handle) {
  FileHandle* f = lookup_handle(handle, HandleKind::File);
  if (f == nullptr) {
    set_error(kErrInvalidHandle);
    return 0;
  }
  if (!f->writable) {
    set_error(kErrAccessDenied);
    return 0;
  }
  uint32_t err = 0;
  if (!fs_resize(f->host, f->position, &err)) {
    set_error(err != 0 ? err : 29);
    return 0;
  }
  return 1;
}

PCM_SHIM_ABI int32_t shim_SetFilePointerEx(void* handle, int64_t distance,
                                           int64_t* new_pos, uint32_t method) {
  FileHandle* f = lookup_handle(handle, HandleKind::File);
  if (f == nullptr) {
    set_error(kErrInvalidHandle);
    return 0;
  }
  int64_t base = 0;
  if (method == 0) {
    base = 0;
  } else if (method == 1) {
    base = static_cast<int64_t>(f->position);
  } else if (method == 2) {
    uint32_t err = 0;
    const int64_t sz = fs_size(f->host, &err);
    if (sz < 0) {
      set_error(err != 0 ? err : kErrInvalidHandle);
      return 0;
    }
    base = sz;
  } else {
    set_error(kErrInvalidParameter);
    return 0;
  }
  if ((distance > 0 && base > INT64_MAX - distance) ||
      (distance < 0 && base < INT64_MIN - distance)) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  const int64_t target = base + distance;
  if (target < 0) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  f->position = static_cast<uint64_t>(target);
  if (new_pos != nullptr) *new_pos = target;
  return 1;
}

PCM_SHIM_ABI int32_t shim_GetFileSizeEx(void* handle, int64_t* out) {
  FileHandle* f = lookup_handle(handle, HandleKind::File);
  if (f == nullptr) {
    set_error(kErrInvalidHandle);
    return 0;
  }
  if (out == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  uint32_t err = 0;
  const int64_t sz = fs_size(f->host, &err);
  if (sz < 0) {
    set_error(err != 0 ? err : kErrInvalidHandle);
    return 0;
  }
  *out = sz;
  return 1;
}

PCM_SHIM_ABI uint32_t shim_GetFileType(void* handle) {
  if (lookup_handle(handle, HandleKind::File) != nullptr ||
      lookup_handle(handle, HandleKind::Mapping) != nullptr) {
    return 1;  // FILE_TYPE_DISK
  }
  set_error(kErrInvalidHandle);
  return 0;  // FILE_TYPE_UNKNOWN
}

PCM_SHIM_ABI int32_t shim_LockFileEx(void* handle, uint32_t flags,
                                     uint32_t reserved, uint32_t low,
                                     uint32_t high, void* overlapped) {
  (void)flags;
  (void)reserved;
  (void)low;
  (void)high;
  if (lookup_handle(handle, HandleKind::File) == nullptr) {
    set_error(kErrInvalidHandle);
    return 0;
  }
  if (overlapped == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  return 1;  // single-host-process advisory lock: nothing to conflict with
}

PCM_SHIM_ABI int32_t shim_UnlockFileEx(void* handle, uint32_t reserved,
                                       uint32_t low, uint32_t high,
                                       void* overlapped) {
  (void)reserved;
  (void)low;
  (void)high;
  if (lookup_handle(handle, HandleKind::File) == nullptr) {
    set_error(kErrInvalidHandle);
    return 0;
  }
  if (overlapped == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  return 1;
}

PCM_SHIM_ABI int32_t shim_CancelIoEx(void* handle, void* overlapped) {
  (void)overlapped;
  if (lookup_handle(handle, HandleKind::File) == nullptr) {
    set_error(kErrInvalidHandle);
    return 0;
  }
  return 1;  // all shim I/O completes synchronously
}

PCM_SHIM_ABI int32_t shim_GetOverlappedResult(void* handle, void* overlapped,
                                              uint32_t* transferred,
                                              int32_t wait) {
  (void)wait;
  if (lookup_handle(handle, HandleKind::File) == nullptr) {
    set_error(kErrInvalidHandle);
    return 0;
  }
  if (overlapped == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  const uint8_t* ov = static_cast<const uint8_t*>(overlapped);
  uint64_t internal = 0;
  uint64_t high = 0;
  std::memcpy(&internal, ov + 0, 8);
  std::memcpy(&high, ov + 8, 8);
  if (transferred != nullptr) {
    *transferred = static_cast<uint32_t>(high);
  }
  if (internal != 0) {
    set_error(internal == 0xC0000011ull ? 38u : 1u);
    return 0;
  }
  return 1;
}

// ---- Attributes, times and information -----------------------------------

PCM_SHIM_ABI uint32_t shim_GetFileAttributesW(const char16_t* name) {
  constexpr uint32_t kInvalidAttrs = 0xFFFFFFFFu;
  if (name == nullptr) {
    set_error(kErrInvalidParameter);
    return kInvalidAttrs;
  }
  const std::string path = host_path_from_wide(name);
  PcmShimFileInfo info{};
  uint32_t err = 0;
  if (!fs_stat(path, &info, &err)) {
    set_error(err);
    return kInvalidAttrs;
  }
  fill_info_attrs(&info);
  return info.attributes;
}

PCM_SHIM_ABI int32_t shim_GetFileAttributesExW(const char16_t* name,
                                               uint32_t level, void* out) {
  if (level != 0 || out == nullptr || name == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  const std::string path = host_path_from_wide(name);
  PcmShimFileInfo info{};
  uint32_t err = 0;
  if (!fs_stat(path, &info, &err)) {
    set_error(err);
    return 0;
  }
  fill_info_attrs(&info);
  uint8_t* b = static_cast<uint8_t*>(out);
  std::memset(b, 0, 36);
  write_u32(b, 0, info.attributes);
  write_filetime(b, 4, info.creation_ms);
  write_filetime(b, 12, info.access_ms);
  write_filetime(b, 20, info.write_ms);
  write_u32(b, 28, static_cast<uint32_t>(info.size >> 32));
  write_u32(b, 32, static_cast<uint32_t>(info.size & 0xFFFFFFFFu));
  return 1;
}

uint64_t path_hash64(const std::string& s) {
  uint64_t h = 1469598103934665603ull;
  for (unsigned char c : s) {
    h ^= c;
    h *= 1099511628211ull;
  }
  return h;
}

PCM_SHIM_ABI int32_t shim_GetFileInformationByHandle(void* handle,
                                                     void* out) {
  FileHandle* f = lookup_handle(handle, HandleKind::File);
  if (f == nullptr) {
    set_error(kErrInvalidHandle);
    return 0;
  }
  if (out == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  PcmShimFileInfo info{};
  uint32_t err = 0;
  if (!fs_stat(f->path, &info, &err)) {
    set_error(err);
    return 0;
  }
  fill_info_attrs(&info);
  uint8_t* b = static_cast<uint8_t*>(out);
  std::memset(b, 0, 52);
  write_u32(b, 0, info.attributes);
  write_filetime(b, 4, info.creation_ms);
  write_filetime(b, 12, info.access_ms);
  write_filetime(b, 20, info.write_ms);
  write_u32(b, 28, 0x50434D46u);  // volume serial "PCMF"
  write_u32(b, 32, static_cast<uint32_t>(info.size >> 32));
  write_u32(b, 36, static_cast<uint32_t>(info.size & 0xFFFFFFFFu));
  write_u32(b, 40, 1);  // number of links
  const uint64_t id = info.file_id != 0 ? info.file_id : path_hash64(f->path);
  write_u32(b, 44, static_cast<uint32_t>(id >> 32));
  write_u32(b, 48, static_cast<uint32_t>(id & 0xFFFFFFFFu));
  return 1;
}

PCM_SHIM_ABI int32_t shim_GetFileInformationByHandleEx(void* handle,
                                                       uint32_t info_class,
                                                       void* out,
                                                       uint32_t size) {
  FileHandle* f = lookup_handle(handle, HandleKind::File);
  if (f == nullptr) {
    set_error(kErrInvalidHandle);
    return 0;
  }
  if (out == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  uint8_t* b = static_cast<uint8_t*>(out);
  if (info_class == 2) {  // FileNameInfo: no host stat needed
    const std::string disp = win_display_path(f->path);
    const size_t units = utf8_to_utf16(disp.c_str(), nullptr, 0);
    const uint64_t bytes = units * 2;
    if (bytes > 0xFFFFFFFFull - 4) {
      set_error(kErrInvalidParameter);
      return 0;
    }
    const uint32_t needed = 4 + static_cast<uint32_t>(bytes);
    if (size < needed) {
      set_error(kErrBadLength);
      return 0;
    }
    std::memset(b, 0, needed);
    write_u32(b, 0, static_cast<uint32_t>(bytes));
    std::vector<char16_t> wide(units + 1, 0);
    utf8_to_utf16(disp.c_str(), wide.data(), units + 1);
    if (bytes > 0) std::memcpy(b + 4, wide.data(), static_cast<size_t>(bytes));
    return 1;
  }
  if (info_class != 0 && info_class != 1) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  PcmShimFileInfo info{};
  uint32_t err = 0;
  if (!fs_stat(f->path, &info, &err)) {
    set_error(err);
    return 0;
  }
  fill_info_attrs(&info);
  if (info_class == 0) {  // FileBasicInfo
    if (size < 40) {
      set_error(kErrBadLength);
      return 0;
    }
    std::memset(b, 0, 40);
    uint64_t t = info.creation_ms * 10000ull + kFiletimeEpoch;
    write_u64(b, 0, t);
    t = info.access_ms * 10000ull + kFiletimeEpoch;
    write_u64(b, 8, t);
    t = info.write_ms * 10000ull + kFiletimeEpoch;
    write_u64(b, 16, t);
    write_u64(b, 24, t);
    write_u32(b, 32, info.attributes);
    return 1;
  }
  if (info_class == 1) {  // FileStandardInfo
    if (size < 24) {
      set_error(kErrBadLength);
      return 0;
    }
    std::memset(b, 0, 24);
    const uint64_t alloc = (info.size + 4095ull) & ~4095ull;
    write_u64(b, 0, alloc);
    write_u64(b, 8, info.size);
    write_u32(b, 16, 1);  // NumberOfLinks
    b[20] = f->delete_on_close ? 1 : 0;
    b[21] = (info.attributes & kFileAttributeDirectory) != 0 ? 1 : 0;
    return 1;
  }
  set_error(kErrInvalidParameter);
  return 0;
}

bool rename_host(const std::string& from, const std::string& to, bool replace,
                 uint32_t* err) {
  const PcmShimHostFs* fs = host_fs();
  if (fs == nullptr || fs->rename == nullptr) {
    if (err != nullptr) *err = kErrNotSupported;
    return false;
  }
  *err = 0;
  if (!fs->rename(host_fs_ctx(), from.c_str(), to.c_str(), replace ? 1u : 0u,
                  err)) {
    if (*err == 0) *err = kErrAccessDenied;
    return false;
  }
  return true;
}

PCM_SHIM_ABI int32_t shim_SetFileInformationByHandle(void* handle,
                                                     uint32_t info_class,
                                                     const void* info,
                                                     uint32_t size) {
  FileHandle* f = lookup_handle(handle, HandleKind::File);
  if (f == nullptr) {
    set_error(kErrInvalidHandle);
    return 0;
  }
  if (info == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  const uint8_t* b = static_cast<const uint8_t*>(info);
  if (info_class == 0) {  // FileBasicInfo
    if (size < 40) {
      set_error(kErrBadLength);
      return 0;
    }
    uint32_t want_attrs = 0;
    std::memcpy(&want_attrs, b + 32, 4);
    if (want_attrs != 0) {
      PcmShimFileInfo cur{};
      uint32_t err = 0;
      if (!fs_stat(f->path, &cur, &err)) {
        set_error(err);
        return 0;
      }
      fill_info_attrs(&cur);
      if (want_attrs != cur.attributes) {
        set_error(kErrNotSupported);
        return 0;
      }
    }
    uint64_t times[3] = {0, 0, 0};
    uint32_t mask = 0;
    for (int i = 0; i < 3; ++i) {
      uint64_t v = 0;
      std::memcpy(&v, b + i * 8, 8);
      if (v != 0) {
        const uint64_t ms = v < kFiletimeEpoch ? 0 : (v - kFiletimeEpoch) / 10000ull;
        times[i] = ms;
        mask |= 1u << i;
      }
    }
    if (mask == 0) return 1;
    uint32_t err = 0;
    if (!fs_set_times(f->host, mask, times[0], times[1], times[2], &err)) {
      set_error(err != 0 ? err : kErrAccessDenied);
      return 0;
    }
    return 1;
  }
  if (info_class == 3) {  // FileRenameInfo
    if (size < 20) {
      set_error(kErrBadLength);
      return 0;
    }
    uint32_t flags = 0;
    uint32_t name_len = 0;
    std::memcpy(&flags, b + 0, 4);
    std::memcpy(&name_len, b + 16, 4);
    if (name_len > size - 20 || (name_len % 2) != 0) {
      set_error(kErrInvalidParameter);
      return 0;
    }
    const std::string want =
        utf16_to_utf8(reinterpret_cast<const char16_t*>(b + 20),
                      name_len / 2);
    std::string new_path = normalize_path(want);
    if (!is_absolute_host_path(new_path)) {
      const size_t slash = f->path.find_last_of('/');
      if (slash != std::string::npos) {
        new_path = normalize_path(f->path.substr(0, slash + 1) + want);
      }
    }
    uint32_t err = 0;
    if (!rename_host(f->path, new_path, (flags & 1u) != 0, &err)) {
      set_error(err);
      return 0;
    }
    f->path = new_path;
    return 1;
  }
  if (info_class == 4) {  // FileDispositionInfo
    if (size < 1) {
      set_error(kErrBadLength);
      return 0;
    }
    f->delete_on_close = b[0] != 0;
    return 1;
  }
  if (info_class == 5) return 1;  // FileAllocationInfo: advisory only
  if (info_class == 6) {  // FileEndOfFileInfo
    if (size < 8) {
      set_error(kErrBadLength);
      return 0;
    }
    int64_t eof = 0;
    std::memcpy(&eof, b, 8);
    if (eof < 0) {
      set_error(kErrInvalidParameter);
      return 0;
    }
    if (!f->writable) {
      set_error(kErrAccessDenied);
      return 0;
    }
    uint32_t err = 0;
    if (!fs_resize(f->host, static_cast<uint64_t>(eof), &err)) {
      set_error(err != 0 ? err : 29);
      return 0;
    }
    return 1;
  }
  set_error(kErrInvalidParameter);
  return 0;
}

PCM_SHIM_ABI int32_t shim_SetFileTime(void* handle, const void* creation,
                                      const void* access, const void* write) {
  FileHandle* f = lookup_handle(handle, HandleKind::File);
  if (f == nullptr) {
    set_error(kErrInvalidHandle);
    return 0;
  }
  uint32_t mask = 0;
  uint64_t times[3] = {0, 0, 0};
  const void* inputs[3] = {creation, access, write};
  for (int i = 0; i < 3; ++i) {
    if (inputs[i] != nullptr) {
      uint32_t lo = 0, hi = 0;
      std::memcpy(&lo, inputs[i], 4);
      std::memcpy(&hi, static_cast<const uint8_t*>(inputs[i]) + 4, 4);
      times[i] = ft_to_unix_ms(lo, hi);
      mask |= 1u << i;
    }
  }
  if (mask == 0) return 1;
  uint32_t err = 0;
  if (!fs_set_times(f->host, mask, times[0], times[1], times[2], &err)) {
    set_error(err != 0 ? err : kErrAccessDenied);
    return 0;
  }
  return 1;
}

// ---- Paths ---------------------------------------------------------------

PCM_SHIM_ABI uint32_t shim_GetCurrentDirectoryW(uint32_t cap, char16_t* out) {
  const PcmShimHostFs* fs = host_fs();
  std::string cwd;
  if (fs != nullptr && fs->current_dir != nullptr) {
    cwd = host_cwd();
    if (cwd.empty()) cwd = host_path_from_wide(u".");
  }
  if (cwd.empty()) cwd = ".";
  const std::string disp = win_display_path(cwd);
  const size_t units = utf8_to_utf16(disp.c_str(), nullptr, 0);
  const size_t needed = units + 1;
  if (out == nullptr || cap < needed) {
    if (out != nullptr && cap > 0) out[0] = 0;
    set_error(kErrInsufficientBuffer);
    return static_cast<uint32_t>(needed);
  }
  utf8_to_utf16(disp.c_str(), out, cap);
  return static_cast<uint32_t>(units);
}

PCM_SHIM_ABI uint32_t shim_GetFullPathNameW(const char16_t* name, uint32_t cap,
                                            char16_t* out,
                                            char16_t** file_part) {
  if (name == nullptr || name[0] == 0) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  const std::string full = full_host_path(name);
  const std::string disp = win_display_path(full);
  const size_t units = utf8_to_utf16(disp.c_str(), nullptr, 0);
  const size_t needed = units + 1;
  if (out == nullptr || cap < needed) {
    if (out != nullptr && cap > 0) out[0] = 0;
    set_error(kErrInsufficientBuffer);
    return static_cast<uint32_t>(needed);
  }
  utf8_to_utf16(disp.c_str(), out, cap);
  if (file_part != nullptr) {
    char16_t* p = out;
    char16_t* last = out;
    for (char16_t* it = out; *it != 0; ++it) {
      if (*it == u'\\' || *it == u'/') last = it + 1;
      else if (*it == u':') last = it + 1;
    }
    p = last;
    *file_part = p;
  }
  return static_cast<uint32_t>(units);
}

PCM_SHIM_ABI uint32_t shim_GetFinalPathNameByHandleW(void* handle,
                                                     char16_t* out,
                                                     uint32_t cap,
                                                     uint32_t flags) {
  if ((flags & ~0xFu) != 0) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  FileHandle* f = lookup_handle(handle, HandleKind::File);
  if (f == nullptr) {
    set_error(kErrInvalidHandle);
    return 0;
  }
  std::string disp = win_display_path(f->path);
  if ((flags & 4u) == 0) disp = "\\\\?\\" + disp;
  const size_t units = utf8_to_utf16(disp.c_str(), nullptr, 0);
  const size_t needed = units + 1;
  if (out == nullptr || cap < needed) {
    if (out != nullptr && cap > 0) out[0] = 0;
    return static_cast<uint32_t>(needed);
  }
  utf8_to_utf16(disp.c_str(), out, cap);
  return static_cast<uint32_t>(units);
}

// ---- Directory operations ------------------------------------------------

PCM_SHIM_ABI int32_t shim_CreateDirectoryW(const char16_t* name,
                                           void* security) {
  (void)security;
  if (name == nullptr || name[0] == 0) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  const PcmShimHostFs* fs = host_fs();
  if (fs == nullptr || fs->mkdir == nullptr) {
    set_error(kErrNotSupported);
    return 0;
  }
  const std::string path = host_path_from_wide(name);
  uint32_t err = 0;
  if (!fs->mkdir(host_fs_ctx(), path.c_str(), &err)) {
    set_error(err != 0 ? err : kErrAccessDenied);
    return 0;
  }
  return 1;
}

PCM_SHIM_ABI int32_t shim_DeleteFileW(const char16_t* name) {
  if (name == nullptr || name[0] == 0) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  const PcmShimHostFs* fs = host_fs();
  if (fs == nullptr || fs->remove == nullptr) {
    set_error(kErrNotSupported);
    return 0;
  }
  const std::string path = host_path_from_wide(name);
  uint32_t err = 0;
  if (!fs->remove(host_fs_ctx(), path.c_str(), &err)) {
    set_error(err != 0 ? err : kErrAccessDenied);
    return 0;
  }
  return 1;
}

PCM_SHIM_ABI int32_t shim_MoveFileExW(const char16_t* from, const char16_t* to,
                                      uint32_t flags) {
  if (from == nullptr || to == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  if ((flags & 4u) != 0) {  // MOVEFILE_DELAY_UNTIL_REBOOT
    set_error(kErrNotSupported);
    return 0;
  }
  uint32_t err = 0;
  if (!rename_host(host_path_from_wide(from), host_path_from_wide(to),
                   (flags & 1u) != 0, &err)) {
    set_error(err);
    return 0;
  }
  return 1;
}

PCM_SHIM_ABI int32_t shim_MoveFileW(const char16_t* from, const char16_t* to) {
  return shim_MoveFileExW(from, to, 0);
}

PCM_SHIM_ABI int32_t shim_CopyFileW(const char16_t* from, const char16_t* to,
                                    int32_t fail_if_exists) {
  if (from == nullptr || to == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  const std::string host_from = host_path_from_wide(from);
  const std::string host_to = host_path_from_wide(to);
  if (host_from == host_to) {
    set_error(32);  // ERROR_SHARING_VIOLATION
    return 0;
  }
  uint32_t err = 0;
  PcmShimFileInfo dest_info{};
  if (fail_if_exists != 0 && fs_stat(host_to, &dest_info, &err)) {
    set_error(kErrFileExists);
    return 0;
  }
  uint32_t open_flags = kPcmShimOpenRead;
  void* src = fs_open(host_from, open_flags, &err);
  if (src == nullptr) {
    set_error(err);
    return 0;
  }
  uint64_t total = 0;
  const int64_t sz = fs_size(src, &err);
  if (sz < 0) {
    const PcmShimHostFs* fs = host_fs();
    if (fs != nullptr && fs->close != nullptr) fs->close(host_fs_ctx(), src);
    set_error(err != 0 ? err : 29);
    return 0;
  }
  total = static_cast<uint64_t>(sz);
  uint32_t dest_flags =
      kPcmShimOpenWrite | kPcmShimOpenCreate | kPcmShimOpenTruncate;
  if (fail_if_exists != 0) dest_flags |= kPcmShimOpenExclusive;
  void* dst = fs_open(host_to, dest_flags, &err);
  if (dst == nullptr) {
    const PcmShimHostFs* fs = host_fs();
    if (fs != nullptr && fs->close != nullptr) fs->close(host_fs_ctx(), src);
    set_error(err);
    return 0;
  }
  uint64_t offset = 0;
  uint8_t buf[16384];
  bool ok = true;
  while (offset < total) {
    const size_t want = static_cast<size_t>(
        (total - offset) < sizeof(buf) ? (total - offset) : sizeof(buf));
    const int64_t n = fs_read(src, offset, buf, want, &err);
    if (n <= 0) {
      ok = false;
      break;
    }
    const int64_t w = fs_write(dst, offset, buf, static_cast<size_t>(n), &err);
    if (w != n) {
      ok = false;
      break;
    }
    offset += static_cast<uint64_t>(n);
  }
  if (ok && !fs_flush(dst, &err)) ok = false;
  const PcmShimHostFs* fs = host_fs();
  if (fs != nullptr && fs->close != nullptr) {
    fs->close(host_fs_ctx(), src);
    fs->close(host_fs_ctx(), dst);
  }
  if (!ok) {
    set_error(err != 0 ? err : 29);
    return 0;
  }
  return 1;
}

PCM_SHIM_ABI void* shim_FindFirstFileW(const char16_t* pattern,
                                       void* find_data) {
  if (pattern == nullptr || find_data == nullptr) {
    set_error(kErrInvalidParameter);
    return kInvalidHandle;
  }
  const PcmShimHostFs* fs = host_fs();
  if (fs == nullptr || fs->find_first == nullptr) {
    set_error(kErrNotSupported);
    return kInvalidHandle;
  }
  const std::string host_pattern = host_path_from_wide(pattern);
  PcmShimFileInfo info{};
  uint32_t err = 0;
  void* search = fs->find_first(host_fs_ctx(), host_pattern.c_str(), &info, &err);
  if (search == nullptr) {
    set_error(err != 0 ? err : kErrFileNotFound);
    return kInvalidHandle;
  }
  FileHandle* h = new (std::nothrow) FileHandle();
  if (h == nullptr) {
    if (fs->find_close != nullptr) fs->find_close(host_fs_ctx(), search);
    set_error(kErrNotEnoughMemory);
    return kInvalidHandle;
  }
  h->kind = HandleKind::Search;
  h->host = search;
  h->path = host_pattern;
  if (!insert_handle(h)) {
    if (fs->find_close != nullptr) fs->find_close(host_fs_ctx(), search);
    delete h;
    set_error(kErrNotEnoughMemory);
    return kInvalidHandle;
  }
  write_find_data(find_data, &info);
  return h;
}

PCM_SHIM_ABI void* shim_FindFirstFileExW(const char16_t* pattern,
                                         uint32_t info_level,
                                         void* find_data, uint32_t search_op,
                                         void* filter, uint32_t flags) {
  (void)search_op;
  (void)filter;
  (void)flags;
  if (info_level > 1) {
    set_error(kErrInvalidParameter);
    return kInvalidHandle;
  }
  return shim_FindFirstFileW(pattern, find_data);
}

PCM_SHIM_ABI int32_t shim_FindNextFileW(void* handle, void* find_data) {
  FileHandle* h = lookup_handle(handle, HandleKind::Search);
  if (h == nullptr) {
    set_error(kErrInvalidHandle);
    return 0;
  }
  if (find_data == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  const PcmShimHostFs* fs = host_fs();
  if (fs == nullptr || fs->find_next == nullptr) {
    set_error(kErrNotSupported);
    return 0;
  }
  PcmShimFileInfo info{};
  uint32_t err = 0;
  if (!fs->find_next(host_fs_ctx(), h->host, &info, &err)) {
    set_error(err != 0 ? err : kErrNoMoreFiles);
    return 0;
  }
  write_find_data(find_data, &info);
  return 1;
}

PCM_SHIM_ABI int32_t shim_FindClose(void* handle) {
  FileHandle* h = lookup_handle(handle, HandleKind::Search);
  if (h == nullptr) {
    set_error(kErrInvalidHandle);
    return 0;
  }
  return close_handle_impl(handle) ? 1 : 0;
}

PCM_SHIM_ABI void* shim_FindFirstChangeNotificationW(const char16_t* path,
                                                     int32_t watch_subtree,
                                                     uint32_t filter,
                                                     int32_t dirs_only) {
  (void)path;
  (void)watch_subtree;
  (void)filter;
  (void)dirs_only;
  set_error(kErrNotSupported);
  return kInvalidHandle;
}

PCM_SHIM_ABI int32_t shim_FindNextChangeNotification(void* handle) {
  (void)handle;
  set_error(kErrNotSupported);
  return 0;
}

PCM_SHIM_ABI int32_t shim_FindCloseChangeNotification(void* handle) {
  (void)handle;
  set_error(kErrInvalidHandle);  // notifications are never created
  return 0;
}

// ---- Private profile INI APIs --------------------------------------------

bool read_all(const std::string& path, std::string* out, bool* exists) {
  out->clear();
  *exists = false;
  uint32_t err = 0;
  void* f = fs_open(path, kPcmShimOpenRead, &err);
  if (f == nullptr) {
    if (err == kErrFileNotFound || err == kErrPathNotFound) return true;
    set_error(err);
    return false;
  }
  *exists = true;
  const int64_t sz = fs_size(f, &err);
  if (sz < 0 || sz > 8 * 1024 * 1024) {
    fs_close(f);
    set_error(sz < 0 ? (err != 0 ? err : 29) : kErrInvalidParameter);
    return false;
  }
  uint64_t offset = 0;
  const uint64_t total = static_cast<uint64_t>(sz);
  out->resize(static_cast<size_t>(total));
  while (offset < total) {
    const int64_t n = fs_read(f, offset, &(*out)[offset],
                              static_cast<size_t>(total - offset), &err);
    if (n <= 0) {
      fs_close(f);
      set_error(err != 0 ? err : 30);
      return false;
    }
    offset += static_cast<uint64_t>(n);
  }
  fs_close(f);
  return true;
}

bool write_all(const std::string& path, const std::string& data) {
  uint32_t err = 0;
  void* f = fs_open(path,
                    kPcmShimOpenWrite | kPcmShimOpenCreate |
                        kPcmShimOpenTruncate,
                    &err);
  if (f == nullptr) {
    set_error(err);
    return false;
  }
  size_t done = 0;
  while (done < data.size()) {
    const int64_t n = fs_write(f, done, data.data() + done, data.size() - done,
                               &err);
    if (n <= 0) {
      fs_close(f);
      set_error(err != 0 ? err : 29);
      return false;
    }
    done += static_cast<size_t>(n);
  }
  if (!fs_flush(f, &err)) {
    fs_close(f);
    set_error(err != 0 ? err : 29);
    return false;
  }
  fs_close(f);
  return true;
}

std::string trim_ascii(const std::string& s) {
  size_t a = 0;
  size_t b = s.size();
  while (a < b && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
  while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
  return s.substr(a, b - a);
}

std::vector<std::string> split_lines(const std::string& text) {
  std::vector<std::string> lines;
  size_t i = 0;
  while (i <= text.size()) {
    size_t j = text.find('\n', i);
    if (j == std::string::npos) j = text.size();
    std::string line = text.substr(i, j - i);
    if (!line.empty() && line.back() == '\r') line.pop_back();
    lines.push_back(line);
    if (j == text.size()) break;
    i = j + 1;
  }
  if (!text.empty() && text.back() == '\n' && !lines.empty() && lines.back().empty()) {
    lines.pop_back();
  }
  return lines;
}

bool ini_lookup(const std::string& text, const std::string& section,
                const std::string& key, std::string* value) {
  bool in_section = false;
  for (const std::string& raw : split_lines(text)) {
    const std::string line = trim_ascii(raw);
    if (line.empty() || line[0] == ';' || line[0] == '#') continue;
    if (line.front() == '[') {
      const size_t close = line.find(']');
      if (close != std::string::npos) {
        in_section = ascii_ieq(trim_ascii(line.substr(1, close - 1)), section);
      }
      continue;
    }
    if (!in_section) continue;
    const size_t eq = line.find('=');
    if (eq == std::string::npos) continue;
    if (!ascii_ieq(trim_ascii(line.substr(0, eq)), key)) continue;
    std::string v = trim_ascii(line.substr(eq + 1));
    if (v.size() >= 2 && ((v.front() == '"' && v.back() == '"') ||
                          (v.front() == '\'' && v.back() == '\''))) {
      v = v.substr(1, v.size() - 2);
    }
    *value = v;
    return true;
  }
  return false;
}

std::string ini_update(const std::string& text, const std::string& section,
                       const std::string& key, const std::string* value) {
  std::vector<std::string> lines = split_lines(text);
  size_t section_start = std::string::npos;
  size_t section_end = lines.size();
  for (size_t i = 0; i < lines.size(); ++i) {
    const std::string line = trim_ascii(lines[i]);
    if (!line.empty() && line.front() == '[') {
      const size_t close = line.find(']');
      if (close == std::string::npos) continue;
      const std::string name = trim_ascii(line.substr(1, close - 1));
      if (section_start != std::string::npos) {
        section_end = i;
        break;
      }
      if (ascii_ieq(name, section)) section_start = i;
    }
  }
  const std::string entry =
      key + "=" + (value != nullptr ? *value : std::string());
  if (section_start == std::string::npos) {
    if (value == nullptr) return text;
    if (!lines.empty() && !lines.back().empty()) lines.push_back("");
    lines.push_back("[" + section + "]");
    lines.push_back(entry);
  } else {
    bool replaced = false;
    for (size_t i = section_start + 1; i < section_end; ++i) {
      const std::string line = trim_ascii(lines[i]);
      if (line.empty() || line[0] == ';' || line[0] == '#') continue;
      if (line.front() == '[') break;
      const size_t eq = line.find('=');
      if (eq == std::string::npos) continue;
      if (!ascii_ieq(trim_ascii(line.substr(0, eq)), key)) continue;
      if (value != nullptr) {
        lines[i] = entry;
      } else {
        lines.erase(lines.begin() + static_cast<long>(i));
        --section_end;
      }
      replaced = true;
      break;
    }
    if (!replaced && value != nullptr) {
      lines.insert(lines.begin() + static_cast<long>(section_end), entry);
    }
  }
  std::string out;
  for (size_t i = 0; i < lines.size(); ++i) {
    out += lines[i];
    out.push_back('\n');
  }
  return out;
}

PCM_SHIM_ABI uint32_t shim_GetPrivateProfileStringW(const char16_t* section,
                                                    const char16_t* key,
                                                    const char16_t* def,
                                                    char16_t* out,
                                                    uint32_t cap,
                                                    const char16_t* file) {
  if (out == nullptr || cap == 0) return 0;
  out[0] = 0;
  if (section == nullptr || key == nullptr || file == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  std::string text;
  bool exists = false;
  if (!read_all(host_path_from_wide(file), &text, &exists)) return 0;
  std::string value;
  bool found = exists && ini_lookup(text, utf16_to_utf8(section),
                                    utf16_to_utf8(key), &value);
  const std::string result = found ? value : utf16_to_utf8(def);
  const size_t units = utf8_to_utf16(result.c_str(), nullptr, 0);
  const size_t copy = units < cap - 1 ? units : cap - 1;
  utf8_to_utf16(result.c_str(), out, cap);
  out[copy] = 0;
  return static_cast<uint32_t>(copy);
}

PCM_SHIM_ABI uint32_t shim_GetPrivateProfileIntW(const char16_t* section,
                                                 const char16_t* key,
                                                 int32_t def,
                                                 const char16_t* file) {
  if (section == nullptr || key == nullptr || file == nullptr) return static_cast<uint32_t>(def);
  std::string text;
  bool exists = false;
  if (!read_all(host_path_from_wide(file), &text, &exists) || !exists) {
    return static_cast<uint32_t>(def);
  }
  std::string value;
  if (!ini_lookup(text, utf16_to_utf8(section), utf16_to_utf8(key), &value)) {
    return static_cast<uint32_t>(def);
  }
  const std::string t = trim_ascii(value);
  if (t.empty()) return static_cast<uint32_t>(def);
  char* end = nullptr;
  const long n = std::strtol(t.c_str(), &end, 10);
  if (end == t.c_str()) return static_cast<uint32_t>(def);
  return static_cast<uint32_t>(static_cast<int32_t>(n));
}

std::string ini_remove_section(const std::string& text,
                               const std::string& section) {
  std::vector<std::string> lines = split_lines(text);
  size_t start = std::string::npos;
  for (size_t i = 0; i < lines.size(); ++i) {
    const std::string line = trim_ascii(lines[i]);
    if (line.empty() || line.front() != '[') continue;
    const size_t close = line.find(']');
    if (close == std::string::npos) continue;
    if (ascii_ieq(trim_ascii(line.substr(1, close - 1)), section)) {
      start = i;
      break;
    }
  }
  if (start == std::string::npos) return text;
  size_t end = start + 1;
  while (end < lines.size()) {
    const std::string line = trim_ascii(lines[end]);
    if (!line.empty() && line.front() == '[' &&
        line.find(']') != std::string::npos) {
      break;
    }
    ++end;
  }
  lines.erase(lines.begin() + static_cast<long>(start),
              lines.begin() + static_cast<long>(end));
  std::string out;
  for (const std::string& line : lines) {
    out += line;
    out.push_back('\n');
  }
  return out;
}

PCM_SHIM_ABI int32_t shim_WritePrivateProfileStringW(const char16_t* section,
                                                     const char16_t* key,
                                                     const char16_t* value,
                                                     const char16_t* file) {
  if (section == nullptr || file == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  const std::string path = host_path_from_wide(file);
  std::string text;
  bool exists = false;
  if (!read_all(path, &text, &exists)) return 0;
  if (!exists) text.clear();
  std::string updated;
  if (key == nullptr) {  // null key deletes the whole section
    updated = ini_remove_section(text, utf16_to_utf8(section));
  } else {
    std::string v;
    const std::string* vp = nullptr;
    if (value != nullptr) {
      v = utf16_to_utf8(value);
      vp = &v;
    }
    updated = ini_update(text, utf16_to_utf8(section), utf16_to_utf8(key), vp);
  }
  return write_all(path, updated) ? 1 : 0;
}

// ---- NT file APIs --------------------------------------------------------

constexpr uint32_t kStatusSuccess = 0;
constexpr uint32_t kStatusUnsuccessful = 0xC0000001u;
constexpr uint32_t kStatusInvalidHandle = 0xC0000008u;
constexpr uint32_t kStatusInvalidParameter = 0xC000000Du;
constexpr uint32_t kStatusEndOfFile = 0xC0000011u;
constexpr uint32_t kStatusAccessDenied = 0xC0000022u;
constexpr uint32_t kStatusObjectNameNotFound = 0xC0000034u;
constexpr uint32_t kStatusObjectPathNotFound = 0xC000003Au;

void write_iosb(void* iosb, uint32_t status, uint64_t info) {
  if (iosb == nullptr) return;
  uint8_t* b = static_cast<uint8_t*>(iosb);
  std::memset(b, 0, 16);
  write_u32(b, 0, status);
  write_u64(b, 8, info);
}

uint32_t win32_to_nt(uint32_t err) {
  switch (err) {
    case kErrFileNotFound: return kStatusObjectNameNotFound;
    case kErrPathNotFound: return kStatusObjectPathNotFound;
    case kErrAccessDenied: return kStatusAccessDenied;
    case kErrInvalidHandle: return kStatusInvalidHandle;
    case kErrInvalidParameter: return kStatusInvalidParameter;
    case 38: return kStatusEndOfFile;
    default: return kStatusUnsuccessful;
  }
}

PCM_SHIM_ABI int32_t shim_NtReadFile(void* handle, void* event, void* apc,
                                     void* apc_ctx, void* iosb, void* buffer,
                                     uint32_t length, const int64_t* offset,
                                     void* key) {
  (void)event;
  (void)apc;
  (void)apc_ctx;
  (void)key;
  FileHandle* f = lookup_handle(handle, HandleKind::File);
  if (f == nullptr) {
    write_iosb(iosb, kStatusInvalidHandle, 0);
    return static_cast<int32_t>(kStatusInvalidHandle);
  }
  if ((length > 0 && buffer == nullptr) || iosb == nullptr) {
    write_iosb(iosb, kStatusInvalidParameter, 0);
    return static_cast<int32_t>(kStatusInvalidParameter);
  }
  if (!f->readable) {
    write_iosb(iosb, kStatusAccessDenied, 0);
    return static_cast<int32_t>(kStatusAccessDenied);
  }
  uint64_t off = f->position;
  bool explicit_offset = false;
  if (offset != nullptr) {
    if (*offset < 0) {
      write_iosb(iosb, kStatusInvalidParameter, 0);
      return static_cast<int32_t>(kStatusInvalidParameter);
    }
    off = static_cast<uint64_t>(*offset);
    explicit_offset = true;
  }
  uint32_t err = 0;
  const int64_t n = length == 0 ? 0 : fs_read(f->host, off, buffer, length, &err);
  if (n < 0) {
    const uint32_t st = win32_to_nt(err != 0 ? err : 30);
    write_iosb(iosb, st, 0);
    return static_cast<int32_t>(st);
  }
  const uint32_t done = static_cast<uint32_t>(n);
  if (!explicit_offset) f->position = off + done;
  if (length > 0 && done == 0) {
    write_iosb(iosb, kStatusEndOfFile, 0);
    return static_cast<int32_t>(kStatusEndOfFile);
  }
  write_iosb(iosb, kStatusSuccess, done);
  return static_cast<int32_t>(kStatusSuccess);
}

PCM_SHIM_ABI int32_t shim_NtWriteFile(void* handle, void* event, void* apc,
                                      void* apc_ctx, void* iosb,
                                      const void* buffer, uint32_t length,
                                      const int64_t* offset, void* key) {
  (void)event;
  (void)apc;
  (void)apc_ctx;
  (void)key;
  FileHandle* f = lookup_handle(handle, HandleKind::File);
  if (f == nullptr) {
    write_iosb(iosb, kStatusInvalidHandle, 0);
    return static_cast<int32_t>(kStatusInvalidHandle);
  }
  if ((length > 0 && buffer == nullptr) || iosb == nullptr) {
    write_iosb(iosb, kStatusInvalidParameter, 0);
    return static_cast<int32_t>(kStatusInvalidParameter);
  }
  if (!f->writable) {
    write_iosb(iosb, kStatusAccessDenied, 0);
    return static_cast<int32_t>(kStatusAccessDenied);
  }
  uint64_t off = f->position;
  bool explicit_offset = false;
  if (offset != nullptr) {
    if (*offset < 0) {
      write_iosb(iosb, kStatusInvalidParameter, 0);
      return static_cast<int32_t>(kStatusInvalidParameter);
    }
    off = static_cast<uint64_t>(*offset);
    explicit_offset = true;
  }
  uint32_t err = 0;
  const int64_t n =
      length == 0 ? 0 : fs_write(f->host, off, buffer, length, &err);
  if (n < 0) {
    const uint32_t st = win32_to_nt(err != 0 ? err : 29);
    write_iosb(iosb, st, 0);
    return static_cast<int32_t>(st);
  }
  const uint32_t done = static_cast<uint32_t>(n);
  if (!explicit_offset) f->position = off + done;
  write_iosb(iosb, kStatusSuccess, done);
  return static_cast<int32_t>(kStatusSuccess);
}

PCM_SHIM_ABI uint32_t shim_RtlNtStatusToDosError(uint32_t status) {
  switch (status) {
    case 0: return 0;
    case 0xC0000002u: return 1;   // STATUS_NOT_IMPLEMENTED
    case 0xC000000Du: return 87;  // STATUS_INVALID_PARAMETER
    case 0xC000000Fu: return 2;   // STATUS_NO_SUCH_FILE
    case 0xC0000008u: return 6;   // STATUS_INVALID_HANDLE
    case 0xC0000011u: return 38;  // STATUS_END_OF_FILE
    case 0xC0000022u: return 5;   // STATUS_ACCESS_DENIED
    case 0xC0000023u: return 122; // STATUS_BUFFER_TOO_SMALL
    case 0xC0000034u: return 2;   // STATUS_OBJECT_NAME_NOT_FOUND
    case 0xC000003Au: return 3;   // STATUS_OBJECT_PATH_NOT_FOUND
    case 0xC0000043u: return 32;  // STATUS_SHARING_VIOLATION
    case 0xC000007Fu: return 112; // STATUS_DISK_FULL
    case 0xC00000BAu: return 267; // STATUS_DIRECTORY_IS_A_REPARSE_POINT? unused
    default: return 317;          // ERROR_MR_MID_NOT_FOUND
  }
}

// ---- File mappings -------------------------------------------------------

PCM_SHIM_ABI void* shim_CreateFileMappingW(void* file, void* attrs,
                                           uint32_t protect,
                                           uint32_t max_high,
                                           uint32_t max_low,
                                           const char16_t* name) {
  (void)attrs;
  (void)name;
  if (name != nullptr && name[0] != 0) {
    set_error(kErrNotSupported);  // named mappings are not supported
    return nullptr;
  }
  const uint32_t page = protect & 0xFFu;
  if (!(page == 0x02 || page == 0x04 || page == 0x08 || page == 0x20 ||
        page == 0x40 || page == 0x80)) {
    set_error(kErrInvalidParameter);
    return nullptr;
  }
  const bool writable = page == 0x04 || page == 0x40;  // writes back to host
  const bool view_writable = writable || page == 0x08 || page == 0x80;
  uint64_t requested = (static_cast<uint64_t>(max_high) << 32) | max_low;
  FileHandle* fh = nullptr;
  uint64_t file_size = 0;
  if (file != kInvalidHandle) {
    fh = lookup_handle(file, HandleKind::File);
    if (fh == nullptr) {
      set_error(kErrInvalidHandle);
      return nullptr;
    }
    if (!fh->readable || (writable && !fh->writable)) {
      set_error(kErrAccessDenied);
      return nullptr;
    }
    uint32_t err = 0;
    const int64_t sz = fs_size(fh->host, &err);
    if (sz < 0) {
      set_error(err != 0 ? err : kErrInvalidHandle);
      return nullptr;
    }
    file_size = static_cast<uint64_t>(sz);
    if (requested == 0) {
      if (file_size == 0) {
        set_error(1006);  // ERROR_FILE_INVALID: empty file needs a size
        return nullptr;
      }
      requested = file_size;
    } else if (requested < file_size) {
      set_error(kErrInvalidParameter);
      return nullptr;
    }
  } else if (requested == 0 || requested > (1ull << 32)) {
    set_error(kErrInvalidParameter);
    return nullptr;
  }
  FileHandle* m = new (std::nothrow) FileHandle();
  if (m == nullptr) {
    set_error(kErrNotEnoughMemory);
    return nullptr;
  }
  m->kind = HandleKind::Mapping;
  m->map_size = static_cast<size_t>(requested);
  m->map_refs = 1;
  m->map_from_file = fh != nullptr;
  m->map_writable = view_writable;
  m->map_writeback = writable;
  m->path = fh != nullptr ? fh->path : std::string();
  if (m->map_size > 0) {
    m->map_data = static_cast<uint8_t*>(std::calloc(1, m->map_size));
    if (m->map_data == nullptr) {
      delete m;
      set_error(kErrNotEnoughMemory);
      return nullptr;
    }
  }
  if (fh != nullptr && file_size > 0) {
    uint32_t err = 0;
    const int64_t n = fs_read(fh->host, 0, m->map_data,
                              static_cast<size_t>(file_size), &err);
    if (n < 0) {
      destroy_mapping_handle(m);
      set_error(err != 0 ? err : 30);
      return nullptr;
    }
  }
  if (!insert_handle(m)) {
    destroy_mapping_handle(m);
    set_error(kErrNotEnoughMemory);
    return nullptr;
  }
  return m;
}

PCM_SHIM_ABI void* shim_OpenFileMappingW(uint32_t access, int32_t inherit,
                                         const char16_t* name) {
  (void)access;
  (void)inherit;
  (void)name;
  set_error(kErrFileNotFound);  // named mappings are not supported
  return nullptr;
}

PCM_SHIM_ABI void* shim_MapViewOfFileEx(void* mapping, uint32_t access,
                                        uint32_t off_high, uint32_t off_low,
                                        size_t view_size, void* base) {
  (void)base;
  FileHandle* m = lookup_handle(mapping, HandleKind::Mapping);
  if (m == nullptr) {
    set_error(kErrInvalidHandle);
    return nullptr;
  }
  const uint64_t offset =
      (static_cast<uint64_t>(off_high) << 32) | off_low;
  if (offset > m->map_size) {
    set_error(kErrInvalidAddress);
    return nullptr;
  }
  const bool want_read =
      (access & (4u | 0x20u)) != 0 || access == 0xF001Fu;
  const bool want_write = (access & 2u) != 0 || access == 0xF001Fu;
  if (!want_read && !want_write) {
    set_error(kErrInvalidParameter);
    return nullptr;
  }
  if (want_write && !m->map_writable) {
    set_error(kErrAccessDenied);
    return nullptr;
  }
  size_t size = view_size;
  if (size == 0) size = m->map_size - static_cast<size_t>(offset);
  if (size > m->map_size - static_cast<size_t>(offset)) {
    set_error(kErrInvalidAddress);
    return nullptr;
  }
  if (m->map_data == nullptr) {
    set_error(kErrInvalidAddress);
    return nullptr;
  }
  void* address = m->map_data + offset;
  {
    std::lock_guard<std::mutex> lock(g_handle_mutex);
    try {
      auto it = g_views.find(address);
      if (it != g_views.end()) {
        if (it->second.mapping != m) {
          set_error(kErrInvalidAddress);
          return nullptr;
        }
        ++it->second.refs;
        if (want_write) it->second.writable = true;
        if (size > it->second.size) it->second.size = size;
      } else {
        g_views.emplace(address,
                        MappingView{m, size, want_write, 1});
      }
      ++m->map_refs;
    } catch (...) {
      set_error(kErrNotEnoughMemory);
      return nullptr;
    }
  }
  return address;
}

PCM_SHIM_ABI void* shim_MapViewOfFile(void* mapping, uint32_t access,
                                      uint32_t off_high, uint32_t off_low,
                                      size_t view_size) {
  return shim_MapViewOfFileEx(mapping, access, off_high, off_low, view_size,
                              nullptr);
}

PCM_SHIM_ABI int32_t shim_UnmapViewOfFile(const void* address) {
  if (address == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  FileHandle* mapping = nullptr;
  bool writable = false;
  bool last = false;
  {
    std::lock_guard<std::mutex> lock(g_handle_mutex);
    auto it = g_views.find(const_cast<void*>(address));
    if (it == g_views.end()) {
      set_error(kErrInvalidAddress);
      return 0;
    }
    mapping = it->second.mapping;
    writable = it->second.writable;
    if (--it->second.refs <= 0) {
      last = true;
      g_views.erase(it);
    }
  }
  if (last && mapping != nullptr && writable && mapping->map_writeback) {
    writeback_mapping(mapping);
  }
  bool destroy = false;
  if (mapping != nullptr) {
    std::lock_guard<std::mutex> lock(g_handle_mutex);
    if (mapping->map_refs > 0) --mapping->map_refs;
    if (mapping->map_refs == 0 && mapping->map_handle_closed) destroy = true;
  }
  if (destroy) destroy_mapping_handle(mapping);
  return 1;
}

PCM_SHIM_ABI int32_t shim_FlushViewOfFile(const void* address, size_t bytes) {
  (void)bytes;
  if (address == nullptr) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  FileHandle* mapping = nullptr;
  bool writable = false;
  {
    std::lock_guard<std::mutex> lock(g_handle_mutex);
    auto it = g_views.find(const_cast<void*>(address));
    if (it == g_views.end()) {
      set_error(kErrInvalidAddress);
      return 0;
    }
    mapping = it->second.mapping;
    writable = it->second.writable;
  }
  if (mapping->map_from_file && mapping->map_writeback && writable) {
    writeback_mapping(mapping);
  }
  return 1;
}

PCM_SHIM_ABI uint32_t shim_K32GetMappedFileNameW(void* process,
                                                 const void* address,
                                                 char16_t* out,
                                                 uint32_t cap) {
  (void)process;
  if (out != nullptr && cap > 0) out[0] = 0;
  if (address == nullptr || out == nullptr || cap == 0) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  std::string path;
  {
    std::lock_guard<std::mutex> lock(g_handle_mutex);
    const uintptr_t addr = reinterpret_cast<uintptr_t>(address);
    for (const auto& item : g_views) {
      const uintptr_t base = reinterpret_cast<uintptr_t>(item.first);
      if (addr >= base && addr < base + item.second.size) {
        path = item.second.mapping->path;
        break;
      }
    }
  }
  if (path.empty()) {
    set_error(kErrInvalidParameter);
    return 0;
  }
  const std::string disp = win_display_path(path);
  const size_t units = utf8_to_utf16(disp.c_str(), nullptr, 0);
  if (units + 1 > cap) {
    set_error(kErrInsufficientBuffer);
    return 0;
  }
  utf8_to_utf16(disp.c_str(), out, cap);
  return static_cast<uint32_t>(units);
}

// ---- Cleanup -------------------------------------------------------------

void file_cleanup_impl(PcmShim* shim) {
  std::unordered_map<void*, FileHandle*> handles;
  std::unordered_map<void*, MappingView> views;
  {
    std::lock_guard<std::mutex> lock(g_handle_mutex);
    handles.swap(g_handles);
    views.swap(g_views);
  }
  const PcmShimHostFs* fs = shim != nullptr ? &shim->host.fs : nullptr;
  void* ctx = shim != nullptr && shim->host.fs.ctx != nullptr
                  ? shim->host.fs.ctx
                  : (shim != nullptr ? shim->host.ctx : nullptr);
  std::unordered_set<FileHandle*> mappings;
  for (const auto& item : handles) {
    FileHandle* h = item.second;
    if (h == nullptr) continue;
    if (h->kind == HandleKind::Mapping) {
      mappings.insert(h);
    } else if (h->kind == HandleKind::Search) {
      if (fs != nullptr && fs->find_close != nullptr && h->host != nullptr) {
        fs->find_close(ctx, h->host);
      }
      delete h;
    } else {
      if (fs != nullptr && fs->close != nullptr && h->host != nullptr) {
        fs->close(ctx, h->host);
      }
      delete h;
    }
  }
  for (const auto& item : views) {
    if (item.second.mapping != nullptr) mappings.insert(item.second.mapping);
  }
  for (FileHandle* m : mappings) destroy_mapping_handle(m);
}

const PcmShimEntry kFileEntries[] = {
    {"kernel32!createfilew", fn_addr(&shim_CreateFileW)},
    {"kernel32!readfile", fn_addr(&shim_ReadFile)},
    {"kernel32!writefile", fn_addr(&shim_WriteFile)},
    {"kernel32!flushfilebuffers", fn_addr(&shim_FlushFileBuffers)},
    {"kernel32!setendoffile", fn_addr(&shim_SetEndOfFile)},
    {"kernel32!setfilepointerex", fn_addr(&shim_SetFilePointerEx)},
    {"kernel32!getfilesizeex", fn_addr(&shim_GetFileSizeEx)},
    {"kernel32!getfiletype", fn_addr(&shim_GetFileType)},
    {"kernel32!lockfileex", fn_addr(&shim_LockFileEx)},
    {"kernel32!unlockfileex", fn_addr(&shim_UnlockFileEx)},
    {"kernel32!cancelioex", fn_addr(&shim_CancelIoEx)},
    {"kernel32!getoverlappedresult", fn_addr(&shim_GetOverlappedResult)},
    {"kernel32!getfileattributesw", fn_addr(&shim_GetFileAttributesW)},
    {"kernel32!getfileattributesexw", fn_addr(&shim_GetFileAttributesExW)},
    {"kernel32!getfileinformationbyhandle",
     fn_addr(&shim_GetFileInformationByHandle)},
    {"kernel32!getfileinformationbyhandleex",
     fn_addr(&shim_GetFileInformationByHandleEx)},
    {"kernel32!setfileinformationbyhandle",
     fn_addr(&shim_SetFileInformationByHandle)},
    {"kernel32!setfiletime", fn_addr(&shim_SetFileTime)},
    {"kernel32!getcurrentdirectoryw", fn_addr(&shim_GetCurrentDirectoryW)},
    {"kernel32!getfullpathnamew", fn_addr(&shim_GetFullPathNameW)},
    {"kernel32!getfinalpathnamebyhandlew",
     fn_addr(&shim_GetFinalPathNameByHandleW)},
    {"kernel32!createdirectoryw", fn_addr(&shim_CreateDirectoryW)},
    {"kernel32!deletefilew", fn_addr(&shim_DeleteFileW)},
    {"kernel32!movefilew", fn_addr(&shim_MoveFileW)},
    {"kernel32!movefileexw", fn_addr(&shim_MoveFileExW)},
    {"kernel32!copyfilew", fn_addr(&shim_CopyFileW)},
    {"kernel32!findfirstfilew", fn_addr(&shim_FindFirstFileW)},
    {"kernel32!findfirstfileexw", fn_addr(&shim_FindFirstFileExW)},
    {"kernel32!findnextfilew", fn_addr(&shim_FindNextFileW)},
    {"kernel32!findclose", fn_addr(&shim_FindClose)},
    {"kernel32!findfirstchangenotificationw",
     fn_addr(&shim_FindFirstChangeNotificationW)},
    {"kernel32!findnextchangenotification",
     fn_addr(&shim_FindNextChangeNotification)},
    {"kernel32!findclosechangenotification",
     fn_addr(&shim_FindCloseChangeNotification)},
    {"kernel32!getprivateprofilestringw",
     fn_addr(&shim_GetPrivateProfileStringW)},
    {"kernel32!getprivateprofileintw",
     fn_addr(&shim_GetPrivateProfileIntW)},
    {"kernel32!writeprivateprofilestringw",
     fn_addr(&shim_WritePrivateProfileStringW)},
    {"kernel32!ntreadfile", fn_addr(&shim_NtReadFile)},
    {"kernel32!ntwritefile", fn_addr(&shim_NtWriteFile)},
    {"kernel32!rtlntstatustodoserror", fn_addr(&shim_RtlNtStatusToDosError)},
    {"ntdll!ntreadfile", fn_addr(&shim_NtReadFile)},
    {"ntdll!ntwritefile", fn_addr(&shim_NtWriteFile)},
    {"ntdll!rtlntstatustodoserror", fn_addr(&shim_RtlNtStatusToDosError)},
    {"kernel32!createfilemappingw", fn_addr(&shim_CreateFileMappingW)},
    {"kernel32!openfilemappingw", fn_addr(&shim_OpenFileMappingW)},
    {"kernel32!mapviewoffile", fn_addr(&shim_MapViewOfFile)},
    {"kernel32!mapviewoffileex", fn_addr(&shim_MapViewOfFileEx)},
    {"kernel32!unmapviewoffile", fn_addr(&shim_UnmapViewOfFile)},
    {"kernel32!flushviewoffile", fn_addr(&shim_FlushViewOfFile)},
    {"kernel32!k32getmappedfilenamew", fn_addr(&shim_K32GetMappedFileNameW)},
};

}  // namespace

bool pcm_shim_file_close(void* handle) { return file_close_impl(handle); }

void pcm_shim_file_cleanup(PcmShim* shim) { file_cleanup_impl(shim); }

const PcmShimEntry* pcm_shim_file_entries(size_t* count) {
  if (count != nullptr) {
    *count = sizeof(kFileEntries) / sizeof(kFileEntries[0]);
  }
  return kFileEntries;
}

}  // namespace pcm
