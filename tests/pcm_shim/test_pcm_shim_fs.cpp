// Host tests for the pcm/shim host filesystem layer, gap shims and GDI+
// stubs. No converted mod code is executed: every call goes through the
// resolved shim function with an in-memory host filesystem.

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "pcm_loader.hpp"
#include "pcm_package.hpp"
#include "pcm_shim.hpp"
#include "pcm_status.hpp"
#include "mem_fs.hpp"

namespace {

using pcm::PcmShim;
using pcm::PcmShimHost;
using PcmStatus = pcm::PcmStatus;

int g_checks = 0;
int g_failures = 0;

void check_impl(bool ok, const char* expr, int line) {
  ++g_checks;
  if (!ok) {
    ++g_failures;
    std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, line, expr);
  }
}

#define CHECK(cond) check_impl((cond), #cond, __LINE__)

#define CHECK_STATUS(expr, want)                                               \
  do {                                                                         \
    ++g_checks;                                                                \
    const pcm::PcmStatus st__ = (expr);                                        \
    if (st__ != (want)) {                                                      \
      ++g_failures;                                                            \
      std::fprintf(stderr, "FAIL %s:%d: %s -> %s, want %s\n", __FILE__,       \
                   __LINE__, #expr, pcm::pcm_status_name(st__),                \
                   pcm::pcm_status_name(want));                                \
    }                                                                          \
  } while (0)

std::vector<uint8_t> read_file(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return {};
  return std::vector<uint8_t>((std::istreambuf_iterator<char>(in)),
                              std::istreambuf_iterator<char>());
}

std::string narrow(const char16_t* text) {
  std::string out;
  if (text == nullptr) return out;
  for (const char16_t* p = text; *p != 0; ++p) {
    out.push_back(*p < 128 ? static_cast<char>(*p) : '?');
  }
  return out;
}

// ---- Host state and in-memory filesystem ---------------------------------

struct HostState : memfs::State {
  int log_calls = 0;
  std::string last_log;
  uint64_t ticks = 1000;
  int random_calls = 0;
  uint8_t random_byte = 0xAB;
  int32_t win_left = 10;
  int32_t win_top = 20;
  int32_t win_right = 330;
  int32_t win_bottom = 240;
};

HostState* hs(void* ctx) { return static_cast<HostState*>(ctx); }

void host_log(void* ctx, const char* text) {
  HostState* h = hs(ctx);
  ++h->log_calls;
  h->last_log = text != nullptr ? text : "";
}

uint64_t host_ticks(void* ctx) { return hs(ctx)->ticks; }

void host_sleep(void* ctx, uint32_t ms) {
  (void)ctx;
  (void)ms;
}

void host_window_rect(void* ctx, int32_t* l, int32_t* t, int32_t* r,
                      int32_t* b) {
  HostState* s = hs(ctx);
  if (l != nullptr) *l = s->win_left;
  if (t != nullptr) *t = s->win_top;
  if (r != nullptr) *r = s->win_right;
  if (b != nullptr) *b = s->win_bottom;
}

int host_random(void* ctx, void* out, size_t len) {
  HostState* s = hs(ctx);
  ++s->random_calls;
  if (out != nullptr) std::memset(out, s->random_byte, len);
  return 1;
}

PcmShimHost make_host(HostState* st) {
  PcmShimHost host;
  host.ctx = st;
  host.fs.ctx = static_cast<memfs::State*>(st);
  host.log = &host_log;
  host.ticks_ms = &host_ticks;
  host.sleep_ms = &host_sleep;
  host.module_path = "mods\\kerosene.asi";
  host.window_rect = &host_window_rect;
  host.random_bytes = &host_random;
  host.fs.open = &memfs::fs_open;
  host.fs.read = &memfs::fs_read;
  host.fs.write = &memfs::fs_write;
  host.fs.size = &memfs::fs_size;
  host.fs.resize = &memfs::fs_resize;
  host.fs.flush = &memfs::fs_flush;
  host.fs.close = &memfs::fs_close;
  host.fs.stat = &memfs::fs_stat;
  host.fs.mkdir = &memfs::fs_mkdir;
  host.fs.rename = &memfs::fs_rename;
  host.fs.remove = &memfs::fs_remove;
  host.fs.set_times = &memfs::fs_set_times;
  host.fs.find_first = &memfs::fs_find_first;
  host.fs.find_next = &memfs::fs_find_next;
  host.fs.find_close = &memfs::fs_find_close;
  host.fs.current_dir = &memfs::fs_current_dir;
  return host;
}

template <typename Fn>
Fn resolve_fn(PcmShim* shim, const char* key) {
  uint64_t addr = 0;
  const PcmStatus st = pcm::pcm_shim_resolve(shim, key, &addr);
  if (st != PcmStatus::Ok || addr == 0) {
    ++g_checks;
    ++g_failures;
    std::fprintf(stderr, "FAIL resolve %s -> %s\n", key,
                 pcm::pcm_status_name(st));
    return nullptr;
  }
  return reinterpret_cast<Fn>(static_cast<uintptr_t>(addr));
}

using GetLastErrorFn = uint32_t (PCM_SHIM_ABI*)();
using CloseHandleFn = int32_t (PCM_SHIM_ABI*)(void*);
using CreateFileWFn = void* (PCM_SHIM_ABI*)(const char16_t*, uint32_t,
                                            uint32_t, void*, uint32_t, uint32_t,
                                            void*);
using ReadFileFn = int32_t (PCM_SHIM_ABI*)(void*, void*, uint32_t, uint32_t*,
                                           void*);
using WriteFileFn = int32_t (PCM_SHIM_ABI*)(void*, const void*, uint32_t,
                                            uint32_t*, void*);
using HandleFn = int32_t (PCM_SHIM_ABI*)(void*);
using SetFilePointerExFn = int32_t (PCM_SHIM_ABI*)(void*, int64_t, int64_t*,
                                                   uint32_t);
using GetFileSizeExFn = int32_t (PCM_SHIM_ABI*)(void*, int64_t*);
using GetFileTypeFn = uint32_t (PCM_SHIM_ABI*)(void*);
using LockFileExFn = int32_t (PCM_SHIM_ABI*)(void*, uint32_t, uint32_t, uint32_t,
                                             uint32_t, void*);
using UnlockFileExFn = int32_t (PCM_SHIM_ABI*)(void*, uint32_t, uint32_t,
                                               uint32_t, void*);
using CancelIoExFn = int32_t (PCM_SHIM_ABI*)(void*, void*);
using GetOverlappedResultFn = int32_t (PCM_SHIM_ABI*)(void*, void*, uint32_t*,
                                                      int32_t);
using GetFileAttributesWFn = uint32_t (PCM_SHIM_ABI*)(const char16_t*);
using GetFileAttributesExWFn = int32_t (PCM_SHIM_ABI*)(const char16_t*, uint32_t,
                                                       void*);
using GetFileInformationByHandleFn = int32_t (PCM_SHIM_ABI*)(void*, void*);
using GetFileInformationByHandleExFn = int32_t (PCM_SHIM_ABI*)(void*, uint32_t,
                                                               void*, uint32_t);
using SetFileInformationByHandleFn = int32_t (PCM_SHIM_ABI*)(void*, uint32_t,
                                                             const void*,
                                                             uint32_t);
using SetFileTimeFn = int32_t (PCM_SHIM_ABI*)(void*, const void*, const void*,
                                              const void*);
using GetCurrentDirectoryWFn = uint32_t (PCM_SHIM_ABI*)(uint32_t, char16_t*);
using GetFullPathNameWFn = uint32_t (PCM_SHIM_ABI*)(const char16_t*, uint32_t,
                                                    char16_t*, char16_t**);
using GetFinalPathNameByHandleWFn = uint32_t (PCM_SHIM_ABI*)(void*, char16_t*,
                                                             uint32_t, uint32_t);
using CreateDirectoryWFn = int32_t (PCM_SHIM_ABI*)(const char16_t*, void*);
using DeleteFileWFn = int32_t (PCM_SHIM_ABI*)(const char16_t*);
using MoveFileExWFn = int32_t (PCM_SHIM_ABI*)(const char16_t*, const char16_t*,
                                              uint32_t);
using MoveFileWFn = int32_t (PCM_SHIM_ABI*)(const char16_t*, const char16_t*);
using CopyFileWFn = int32_t (PCM_SHIM_ABI*)(const char16_t*, const char16_t*,
                                            int32_t);
using FindFirstFileWFn = void* (PCM_SHIM_ABI*)(const char16_t*, void*);
using FindFirstFileExWFn = void* (PCM_SHIM_ABI*)(const char16_t*, uint32_t,
                                                 void*, uint32_t, void*, uint32_t);
using FindNextFileWFn = int32_t (PCM_SHIM_ABI*)(void*, void*);
using FindCloseFn = int32_t (PCM_SHIM_ABI*)(void*);
using FindFirstChangeNotificationWFn = void* (PCM_SHIM_ABI*)(const char16_t*,
                                                             int32_t, uint32_t,
                                                             int32_t);
using FindCloseChangeNotificationFn = int32_t (PCM_SHIM_ABI*)(void*);
using GetPrivateProfileStringWFn = uint32_t (PCM_SHIM_ABI*)(
    const char16_t*, const char16_t*, const char16_t*, char16_t*, uint32_t,
    const char16_t*);
using GetPrivateProfileIntWFn = int32_t (PCM_SHIM_ABI*)(const char16_t*,
                                                        const char16_t*, int32_t,
                                                        const char16_t*);
using WritePrivateProfileStringWFn = int32_t (PCM_SHIM_ABI*)(
    const char16_t*, const char16_t*, const char16_t*, const char16_t*);
using NtReadFileFn = int32_t (PCM_SHIM_ABI*)(void*, void*, void*, void*, void*,
                                             void*, uint32_t, const int64_t*,
                                             void*);
using NtWriteFileFn = int32_t (PCM_SHIM_ABI*)(void*, void*, void*, void*, void*,
                                              const void*, uint32_t,
                                              const int64_t*, void*);
using RtlNtStatusToDosErrorFn = uint32_t (PCM_SHIM_ABI*)(uint32_t);
using CreateFileMappingWFn = void* (PCM_SHIM_ABI*)(void*, void*, uint32_t,
                                                   uint32_t, uint32_t,
                                                   const char16_t*);
using OpenFileMappingWFn = void* (PCM_SHIM_ABI*)(uint32_t, int32_t,
                                                 const char16_t*);
using MapViewOfFileFn = void* (PCM_SHIM_ABI*)(void*, uint32_t, uint32_t,
                                              uint32_t, size_t);
using UnmapViewOfFileFn = int32_t (PCM_SHIM_ABI*)(const void*);
using FlushViewOfFileFn = int32_t (PCM_SHIM_ABI*)(const void*, size_t);
using K32GetMappedFileNameWFn = uint32_t (PCM_SHIM_ABI*)(void*, const void*,
                                                         char16_t*, uint32_t);

constexpr uint32_t kRead = 0x80000000u;
constexpr uint32_t kWrite = 0x40000000u;
bool bad_handle(void* h) {
  return h == nullptr || h == reinterpret_cast<void*>(static_cast<intptr_t>(-1));
}

void test_file_apis(PcmShim* shim, HostState* st) {
  auto get_error = resolve_fn<GetLastErrorFn>(shim, "kernel32!GetLastError");
  auto close = resolve_fn<CloseHandleFn>(shim, "kernel32!CloseHandle");
  auto create = resolve_fn<CreateFileWFn>(shim, "kernel32!CreateFileW");
  auto read = resolve_fn<ReadFileFn>(shim, "kernel32!ReadFile");
  auto write = resolve_fn<WriteFileFn>(shim, "kernel32!WriteFile");
  auto flush = resolve_fn<HandleFn>(shim, "kernel32!FlushFileBuffers");
  auto set_eof = resolve_fn<HandleFn>(shim, "kernel32!SetEndOfFile");
  auto seek = resolve_fn<SetFilePointerExFn>(shim, "kernel32!SetFilePointerEx");
  auto get_size = resolve_fn<GetFileSizeExFn>(shim, "kernel32!GetFileSizeEx");
  auto get_type = resolve_fn<GetFileTypeFn>(shim, "kernel32!GetFileType");
  auto lock = resolve_fn<LockFileExFn>(shim, "kernel32!LockFileEx");
  auto unlock = resolve_fn<UnlockFileExFn>(shim, "kernel32!UnlockFileEx");
  auto cancel = resolve_fn<CancelIoExFn>(shim, "kernel32!CancelIoEx");
  auto ov_result =
      resolve_fn<GetOverlappedResultFn>(shim, "kernel32!GetOverlappedResult");
  auto get_attrs =
      resolve_fn<GetFileAttributesWFn>(shim, "kernel32!GetFileAttributesW");
  auto get_attrs_ex = resolve_fn<GetFileAttributesExWFn>(
      shim, "kernel32!GetFileAttributesExW");
  auto info_by_handle = resolve_fn<GetFileInformationByHandleFn>(
      shim, "kernel32!GetFileInformationByHandle");
  auto info_ex = resolve_fn<GetFileInformationByHandleExFn>(
      shim, "kernel32!GetFileInformationByHandleEx");
  auto set_info = resolve_fn<SetFileInformationByHandleFn>(
      shim, "kernel32!SetFileInformationByHandle");
  auto set_time = resolve_fn<SetFileTimeFn>(shim, "kernel32!SetFileTime");
  auto get_cwd =
      resolve_fn<GetCurrentDirectoryWFn>(shim, "kernel32!GetCurrentDirectoryW");
  auto get_full = resolve_fn<GetFullPathNameWFn>(
      shim, "kernel32!GetFullPathNameW");
  auto get_final = resolve_fn<GetFinalPathNameByHandleWFn>(
      shim, "kernel32!GetFinalPathNameByHandleW");
  auto mkdir = resolve_fn<CreateDirectoryWFn>(shim, "kernel32!CreateDirectoryW");
  auto remove = resolve_fn<DeleteFileWFn>(shim, "kernel32!DeleteFileW");
  auto move_ex =
      resolve_fn<MoveFileExWFn>(shim, "kernel32!MoveFileExW");
  auto move = resolve_fn<MoveFileWFn>(shim, "kernel32!MoveFileW");
  auto copy = resolve_fn<CopyFileWFn>(shim, "kernel32!CopyFileW");
  auto find_first = resolve_fn<FindFirstFileWFn>(
      shim, "kernel32!FindFirstFileW");
  auto find_first_ex = resolve_fn<FindFirstFileExWFn>(
      shim, "kernel32!FindFirstFileExW");
  auto find_next =
      resolve_fn<FindNextFileWFn>(shim, "kernel32!FindNextFileW");
  auto find_close = resolve_fn<FindCloseFn>(shim, "kernel32!FindClose");
  auto change_notify = resolve_fn<FindFirstChangeNotificationWFn>(
      shim, "kernel32!FindFirstChangeNotificationW");
  auto change_close = resolve_fn<FindCloseChangeNotificationFn>(
      shim, "kernel32!FindCloseChangeNotification");
  auto get_ini = resolve_fn<GetPrivateProfileStringWFn>(
      shim, "kernel32!GetPrivateProfileStringW");
  auto get_ini_int = resolve_fn<GetPrivateProfileIntWFn>(
      shim, "kernel32!GetPrivateProfileIntW");
  auto write_ini = resolve_fn<WritePrivateProfileStringWFn>(
      shim, "kernel32!WritePrivateProfileStringW");
  auto nt_read = resolve_fn<NtReadFileFn>(shim, "ntdll!NtReadFile");
  auto nt_write = resolve_fn<NtWriteFileFn>(shim, "ntdll!NtWriteFile");
  auto nt_error = resolve_fn<RtlNtStatusToDosErrorFn>(
      shim, "ntdll!RtlNtStatusToDosError");
  auto create_mapping = resolve_fn<CreateFileMappingWFn>(
      shim, "kernel32!CreateFileMappingW");
  auto open_mapping = resolve_fn<OpenFileMappingWFn>(
      shim, "kernel32!OpenFileMappingW");
  auto map_view = resolve_fn<MapViewOfFileFn>(shim, "kernel32!MapViewOfFile");
  auto unmap_view =
      resolve_fn<UnmapViewOfFileFn>(shim, "kernel32!UnmapViewOfFile");
  auto flush_view =
      resolve_fn<FlushViewOfFileFn>(shim, "kernel32!FlushViewOfFile");
  auto mapped_name = resolve_fn<K32GetMappedFileNameWFn>(
      shim, "kernel32!K32GetMappedFileNameW");
  if (!get_error || !close || !create || !read || !write || !flush ||
      !set_eof || !seek || !get_size || !get_type || !lock || !unlock ||
      !cancel || !ov_result || !get_attrs || !get_attrs_ex ||
      !info_by_handle || !info_ex || !set_info || !set_time || !get_cwd ||
      !get_full || !get_final || !mkdir || !remove || !move_ex || !move ||
      !copy || !find_first || !find_first_ex || !find_next || !find_close ||
      !change_notify || !change_close || !get_ini || !get_ini_int ||
      !write_ini || !nt_read || !nt_write || !nt_error || !create_mapping ||
      !open_mapping || !map_view || !unmap_view || !flush_view ||
      !mapped_name) {
    return;
  }

  // Missing host callback fails with ERROR_NOT_SUPPORTED (50).
  auto saved_open = shim->host.fs.open;
  shim->host.fs.open = nullptr;
  CHECK(bad_handle(create(u"data\\x", kRead | kWrite, 0, nullptr, 4, 0x80,
                          nullptr)));
  CHECK(get_error() == 50);
  shim->host.fs.open = saved_open;

  // Directory creation and basic file I/O.
  CHECK(mkdir(u"data", nullptr) == 1);
  CHECK(mkdir(u"data", nullptr) == 0 && get_error() == 183);
  CHECK(get_attrs(u"data") == 0x10);
  CHECK(get_attrs(u"data\\missing.bin") == 0xFFFFFFFFu && get_error() == 2);
  CHECK(get_attrs(nullptr) == 0xFFFFFFFFu && get_error() == 87);

  void* f = create(u"data\\a.bin", kRead | kWrite, 0, nullptr, 2, 0x80,
                   nullptr);
  CHECK(!bad_handle(f));
  CHECK(get_type(f) == 1);
  uint32_t done = 0;
  CHECK(write(f, "hello", 5, &done, nullptr) == 1 && done == 5);
  CHECK(flush(f) == 1);
  int64_t size = -1;
  CHECK(get_size(f, &size) == 1 && size == 5);
  int64_t pos = -1;
  CHECK(seek(f, 0, &pos, 0) == 1 && pos == 0);
  char buf[32] = {};
  CHECK(read(f, buf, 5, &done, nullptr) == 1 && done == 5);
  CHECK(std::memcmp(buf, "hello", 5) == 0);
  CHECK(read(f, buf, 5, &done, nullptr) == 1 && done == 0);
  CHECK(seek(f, 10, nullptr, 0) == 1);
  CHECK(set_eof(f) == 1);
  CHECK(get_size(f, &size) == 1 && size == 10);
  CHECK(seek(f, 0, nullptr, 0) == 1);
  std::memset(buf, 'x', sizeof(buf));
  CHECK(read(f, buf, 10, &done, nullptr) == 1 && done == 10);
  CHECK(std::memcmp(buf, "hello", 5) == 0 && buf[5] == 0 && buf[9] == 0);

  // Overlapped read uses an explicit offset and does not move the pointer.
  CHECK(seek(f, 0, nullptr, 0) == 1);
  uint8_t ov[32] = {};
  uint32_t low = 1, high = 0;
  std::memcpy(ov + 16, &low, 4);
  std::memcpy(ov + 20, &high, 4);
  char obuf[8] = {};
  CHECK(read(f, obuf, 3, &done, ov) == 1 && done == 3);
  CHECK(std::memcmp(obuf, "ell", 3) == 0);
  CHECK(ov_result(f, ov, &done, 1) == 1 && done == 3);
  char rest[8] = {};
  CHECK(read(f, rest, 2, &done, nullptr) == 1 && done == 2);
  CHECK(std::memcmp(rest, "he", 2) == 0);
  CHECK(cancel(f, nullptr) == 1);
  CHECK(lock(f, 0, 0, 0, 1, ov) == 1);
  CHECK(lock(f, 0, 0, 0, 1, nullptr) == 0 && get_error() == 87);
  CHECK(unlock(f, 0, 0, 1, ov) == 1);
  CHECK(seek(f, -1, &pos, 2) == 1 && pos == 9);
  CHECK(write(f, "!", 1, &done, nullptr) == 1 && done == 1);
  CHECK(close(f) == 1);
  CHECK(read(f, buf, 1, &done, nullptr) == 0 && get_error() == 6);
  CHECK(close(nullptr) == 0 && get_error() == 6);

  // CREATE_NEW on an existing file and OPEN_EXISTING on a missing file.
  CHECK(bad_handle(create(u"data\\a.bin", kRead | kWrite, 0, nullptr, 1,
                          0x80, nullptr)));
  CHECK(get_error() == 80);
  CHECK(bad_handle(create(u"data\\nope.bin", kRead, 0, nullptr, 3, 0x80,
                          nullptr)));
  CHECK(get_error() == 2);
  CHECK(bad_handle(create(u"", kRead, 0, nullptr, 3, 0x80, nullptr)));
  CHECK(get_error() == 87);

  // Access flags: zero is metadata-only, read-only flush fails, and only
  // FILE_APPEND_DATA without write data forces append.
  f = create(u"data\\a.bin", 0, 0, nullptr, 3, 0x80, nullptr);
  CHECK(!bad_handle(f));
  CHECK(read(f, buf, 1, &done, nullptr) == 0 && get_error() == 5);
  CHECK(write(f, "x", 1, &done, nullptr) == 0 && get_error() == 5);
  CHECK(flush(f) == 0 && get_error() == 5);
  CHECK(close(f) == 1);
  f = create(u"data\\a.bin", kRead, 0, nullptr, 3, 0x80, nullptr);
  CHECK(!bad_handle(f));
  CHECK(flush(f) == 0 && get_error() == 5);
  CHECK(close(f) == 1);
  f = create(u"data\\acc.bin", kRead | kWrite, 0, nullptr, 2, 0x80, nullptr);
  CHECK(!bad_handle(f));
  CHECK(write(f, "ABCD", 4, &done, nullptr) == 1);
  CHECK(close(f) == 1);
  f = create(u"data\\acc.bin", 0x001F01FFu, 0, nullptr, 3, 0x80, nullptr);
  CHECK(!bad_handle(f));
  CHECK(seek(f, 0, nullptr, 0) == 1);
  CHECK(write(f, "x", 1, &done, nullptr) == 1);
  CHECK(close(f) == 1);
  CHECK(st->nodes["mods/kero/data/acc.bin"].data == "xBCD");
  f = create(u"data\\a.bin", kWrite, 0, nullptr, 3, 0x80, nullptr);
  CHECK(!bad_handle(f));
  CHECK(read(f, buf, 1, &done, nullptr) == 0 && get_error() == 5);
  CHECK(close(f) == 1);
  f = create(u"data\\a.bin", 0x4u, 0, nullptr, 3, 0x80, nullptr);
  CHECK(!bad_handle(f));
  CHECK(write(f, "?", 1, &done, nullptr) == 1 && done == 1);
  CHECK(close(f) == 1);
  CHECK(st->nodes["mods/kero/data/a.bin"].data.size() == 11);
  CHECK(st->nodes["mods/kero/data/a.bin"].data[10] == '?');

  // Attributes, times and information classes.
  CHECK(get_attrs(u"data\\a.bin") == 0x80u);
  uint8_t ax[36] = {};
  CHECK(get_attrs_ex(u"data\\a.bin", 0, ax) == 1);
  uint32_t attrs = 0, size_lo = 0;
  std::memcpy(&attrs, ax + 0, 4);
  std::memcpy(&size_lo, ax + 32, 4);
  CHECK(attrs == 0x80u && size_lo == 11);
  CHECK(get_attrs_ex(u"data\\a.bin", 1, ax) == 0 && get_error() == 87);
  f = create(u"data\\a.bin", kRead | kWrite, 0, nullptr, 3, 0x80, nullptr);
  CHECK(!bad_handle(f));
  uint8_t bh[52] = {};
  CHECK(info_by_handle(f, bh) == 1);
  uint32_t links = 0, volume = 0;
  std::memcpy(&links, bh + 40, 4);
  std::memcpy(&volume, bh + 28, 4);
  std::memcpy(&size_lo, bh + 36, 4);
  CHECK(links == 1 && volume == 0x50434D46u && size_lo == 11);

  const uint64_t epoch = 116444736000000000ull;
  const uint64_t ms2020 = 1577836800000ull;
  uint64_t ft = ms2020 * 10000ull + epoch;
  CHECK(set_time(f, nullptr, nullptr, &ft) == 1);
  CHECK(st->nodes["mods/kero/data/a.bin"].write_ms == ms2020);

  uint8_t basic[40] = {};
  std::memcpy(basic + 16, &ft, 8);
  CHECK(info_ex(f, 0, basic, 40) == 1);
  uint64_t got_ft = 0;
  std::memcpy(&got_ft, basic + 16, 8);
  CHECK(got_ft == ft);
  std::memcpy(&attrs, basic + 32, 4);
  CHECK(attrs == 0x80u);
  CHECK(info_ex(f, 0, basic, 8) == 0 && get_error() == 24);
  uint8_t standard[24] = {};
  CHECK(info_ex(f, 1, standard, 24) == 1);
  uint64_t std_size = 0;
  std::memcpy(&std_size, standard + 8, 8);
  CHECK(std_size == 11 && standard[20] == 0 && standard[21] == 0);
  uint8_t namebuf[128] = {};
  CHECK(info_ex(f, 2, namebuf, 128) == 1);
  uint32_t name_bytes = 0;
  std::memcpy(&name_bytes, namebuf, 4);
  CHECK(name_bytes == 20);
  CHECK(std::u16string(reinterpret_cast<const char16_t*>(namebuf + 4)) ==
        u"data\\a.bin");
  CHECK(info_ex(f, 2, namebuf, 4) == 0 && get_error() == 24);

  uint64_t eof3 = 3;
  CHECK(set_info(f, 6, &eof3, 8) == 1);
  CHECK(get_size(f, &size) == 1 && size == 3);
  uint64_t ms2021 = 1609459200000ull;
  uint64_t ft2 = ms2021 * 10000ull + epoch;
  uint8_t set_basic[40] = {};
  std::memcpy(set_basic + 8, &ft2, 8);
  std::memcpy(set_basic + 16, &ft2, 8);
  CHECK(set_info(f, 0, set_basic, 40) == 1);
  CHECK(st->nodes["mods/kero/data/a.bin"].access_ms == ms2021);
  CHECK(st->nodes["mods/kero/data/a.bin"].write_ms == ms2021);
  uint32_t bad_attrs = 0x20;
  std::memcpy(set_basic + 32, &bad_attrs, 4);
  CHECK(set_info(f, 0, set_basic, 40) == 0 && get_error() == 50);
  uint32_t same_attrs = 0x80;
  std::memcpy(set_basic + 32, &same_attrs, 4);
  CHECK(set_info(f, 0, set_basic, 40) == 1);
  uint8_t dispose = 1;
  CHECK(set_info(f, 4, &dispose, 1) == 1);
  CHECK(close(f) == 1);
  CHECK(get_attrs(u"data\\a.bin") == 0xFFFFFFFFu && get_error() == 2);

  // Current directory and path helpers.
  char16_t pathbuf[128] = {};
  CHECK(get_cwd(128, pathbuf) == 9);
  CHECK(narrow(pathbuf) == "mods\\kero");
  pathbuf[0] = u'x';
  CHECK(get_cwd(3, pathbuf) == 10 && pathbuf[0] == 0 && get_error() == 122);
  char16_t* part = nullptr;
  CHECK(get_full(u"data\\x.bin", 128, pathbuf, &part) == 20);
  CHECK(narrow(pathbuf) == "mods\\kero\\data\\x.bin");
  CHECK(narrow(part) == "x.bin");
  CHECK(get_full(u"data\\x.bin", 4, pathbuf, nullptr) == 21 &&
        get_error() == 122);
  CHECK(get_full(u"", 128, pathbuf, nullptr) == 0 && get_error() == 87);

  // Relative paths resolve against the host cwd; '/root' and drive prefixes
  // address the host root.
  f = create(u"data\\abs.bin", kRead | kWrite, 0, nullptr, 2, 0x80, nullptr);
  CHECK(!bad_handle(f) && close(f) == 1);
  f = create(u"\\mods\\kero\\data\\abs.bin", kRead, 0, nullptr, 3, 0x80,
             nullptr);
  CHECK(!bad_handle(f) && close(f) == 1);
  f = create(u"C:\\mods\\kero\\data\\abs.bin", kRead, 0, nullptr, 3, 0x80,
             nullptr);
  CHECK(!bad_handle(f) && close(f) == 1);
  CHECK(remove(u"data\\abs.bin") == 1);

  // Create, copy, move, delete.
  f = create(u"data\\b.bin", kRead | kWrite, 0, nullptr, 2, 0x80, nullptr);
  CHECK(!bad_handle(f));
  CHECK(write(f, "bbb", 3, &done, nullptr) == 1);
  CHECK(close(f) == 1);
  CHECK(move(u"data\\b.bin", u"data\\c.bin") == 1);
  CHECK(get_attrs(u"data\\b.bin") == 0xFFFFFFFFu);
  f = create(u"data\\b.bin", kRead | kWrite, 0, nullptr, 2, 0x80, nullptr);
  CHECK(!bad_handle(f));
  CHECK(write(f, "B2", 2, &done, nullptr) == 1);
  CHECK(close(f) == 1);
  CHECK(move(u"data\\b.bin", u"data\\c.bin") == 0 && get_error() == 183);
  CHECK(move_ex(u"data\\b.bin", u"data\\c.bin", 1) == 1);
  CHECK(st->nodes["mods/kero/data/c.bin"].data == "B2");
  CHECK(copy(u"data\\c.bin", u"data\\d.bin", 1) == 1);
  CHECK(st->nodes["mods/kero/data/d.bin"].data == "B2");
  CHECK(copy(u"data\\c.bin", u"data\\d.bin", 1) == 0 && get_error() == 80);
  CHECK(copy(u"data\\c.bin", u"data\\c.bin", 0) == 0 && get_error() == 32);
  CHECK(remove(u"data\\d.bin") == 1);
  CHECK(copy(u"data\\c.bin", u"data\\d.bin", 0) == 1);
  CHECK(remove(u"data\\d.bin") == 1);
  CHECK(remove(u"data\\d.bin") == 0 && get_error() == 2);
  CHECK(move_ex(u"data\\c.bin", u"elsewhere\\c.bin", 0) == 0 &&
        get_error() == 3);

  // Final path by handle and file type.
  f = create(u"data\\c.bin", kRead, 0, nullptr, 3, 0x80, nullptr);
  CHECK(!bad_handle(f));
  CHECK(get_type(f) == 1);
  CHECK(get_final(f, pathbuf, 128, 4) == 10);
  CHECK(narrow(pathbuf) == "data\\c.bin");
  CHECK(get_final(f, pathbuf, 128, 0) == 14);
  CHECK(narrow(pathbuf) == "\\\\?\\data\\c.bin");
  pathbuf[0] = u'x';
  CHECK(get_final(f, pathbuf, 4, 0) == 15 && pathbuf[0] == 0);
  CHECK(get_final(f, pathbuf, 128, 99) == 0 && get_error() == 87);
  CHECK(close(f) == 1);

  // Directory search.
  CHECK(mkdir(u"find", nullptr) == 1);
  const char* names[3] = {"find/one.txt", "find/two.txt", "find/three.bin"};
  for (const char* n : names) {
    std::string wide;
    for (const char* p = n; *p; ++p) wide.push_back(*p == '/' ? '\\' : *p);
    std::u16string w;
    for (char c : wide) w.push_back(static_cast<char16_t>(c));
    f = create(w.c_str(), kRead | kWrite, 0, nullptr, 2, 0x80, nullptr);
    CHECK(!bad_handle(f));
    CHECK(write(f, n, 1, &done, nullptr) == 1);
    CHECK(close(f) == 1);
  }
  uint8_t fd[592] = {};
  void* search = find_first(u"find\\*.txt", fd);
  CHECK(!bad_handle(search));
  std::vector<std::string> found;
  found.push_back(narrow(reinterpret_cast<const char16_t*>(fd + 44)));
  while (find_next(search, fd) != 0) {
    found.push_back(narrow(reinterpret_cast<const char16_t*>(fd + 44)));
  }
  CHECK(get_error() == 18);
  CHECK(found.size() == 2 && found[0] == "one.txt" && found[1] == "two.txt");
  CHECK(find_close(search) == 1);
  CHECK(find_close(search) == 0 && get_error() == 6);
  CHECK(bad_handle(find_first(u"find\\*.nope", fd)) && get_error() == 2);
  CHECK(bad_handle(find_first_ex(u"find\\*.txt", 2, fd, 0, nullptr, 0)) &&
        get_error() == 87);
  search = find_first_ex(u"find\\t*", 0, fd, 0, nullptr, 0);
  CHECK(!bad_handle(search));
  CHECK(narrow(reinterpret_cast<const char16_t*>(fd + 44)) == "three.bin");
  CHECK(find_close(search) == 1);
  CHECK(bad_handle(change_notify(u"find", 1, 0x10, 0)) && get_error() == 50);
  CHECK(change_close(nullptr) == 0 && get_error() == 6);

  // Private profile INI APIs.
  char16_t ib[32] = {};
  CHECK(write_ini(u"General", u"Name", u"Kero", u"cfg.ini") == 1);
  CHECK(write_ini(u"General", u"Count", u"7", u"cfg.ini") == 1);
  CHECK(get_ini(u"general", u"NAME", u"def", ib, 32, u"cfg.ini") == 4);
  CHECK(narrow(ib) == "Kero");
  CHECK(get_ini(u"General", u"Missing", u"def", ib, 32, u"cfg.ini") == 3);
  CHECK(narrow(ib) == "def");
  CHECK(get_ini(u"General", u"Name", u"def", ib, 3, u"cfg.ini") == 2);
  CHECK(narrow(ib) == "Ke");
  CHECK(get_ini_int(u"General", u"Count", 5, u"cfg.ini") == 7);
  CHECK(get_ini_int(u"General", u"Missing", 5, u"cfg.ini") == 5);
  CHECK(get_ini(u"Nope", u"Name", u"def", ib, 32, u"cfg.ini") == 3);
  CHECK(write_ini(u"General", u"Name", nullptr, u"cfg.ini") == 1);
  CHECK(get_ini(u"General", u"Name", u"def", ib, 32, u"cfg.ini") == 3);
  CHECK(st->nodes.count("mods/kero/cfg.ini") == 1);
  CHECK(get_ini(u"General", u"Name", u"def", ib, 0, u"cfg.ini") == 0);

  // NT file APIs and status mapping.
  f = create(u"data\\nt.bin", kRead | kWrite, 0, nullptr, 2, 0x80, nullptr);
  CHECK(!bad_handle(f));
  uint8_t iosb[16] = {};
  const char* nt_data = "XYZ";
  int64_t off = 0;
  CHECK(nt_write(f, nullptr, nullptr, nullptr, iosb, nt_data, 3, &off,
                 nullptr) == 0);
  uint32_t iosb_status = 0;
  uint64_t iosb_info = 0;
  std::memcpy(&iosb_status, iosb, 4);
  std::memcpy(&iosb_info, iosb + 8, 8);
  CHECK(iosb_status == 0 && iosb_info == 3);
  char nbuf[8] = {};
  off = 0;
  CHECK(nt_read(f, nullptr, nullptr, nullptr, iosb, nbuf, 8, &off, nullptr) ==
        0);
  std::memcpy(&iosb_info, iosb + 8, 8);
  CHECK(iosb_info == 3 && std::memcmp(nbuf, "XYZ", 3) == 0);
  off = 100;
  const int32_t eof_rc =
      nt_read(f, nullptr, nullptr, nullptr, iosb, nbuf, 1, &off, nullptr);
  std::memcpy(&iosb_status, iosb, 4);
  CHECK(static_cast<uint32_t>(eof_rc) == 0xC0000011u &&
        iosb_status == 0xC0000011u);
  CHECK(nt_error(0xC0000011u) == 38);
  CHECK(nt_error(0xC0000034u) == 2);
  CHECK(nt_error(0xC0000022u) == 5);
  CHECK(nt_error(0xC0000008u) == 6);
  CHECK(nt_error(0) == 0);
  CHECK(close(f) == 1);

  // File mappings: read-only view, writeback, anonymous mapping, handle
  // closed before unmap.
  f = create(u"data\\m.bin", kRead | kWrite, 0, nullptr, 2, 0x80, nullptr);
  CHECK(!bad_handle(f));
  CHECK(write(f, "mapped!", 7, &done, nullptr) == 1);
  CHECK(close(f) == 1);
  f = create(u"data\\m.bin", kRead | kWrite, 0, nullptr, 3, 0x80, nullptr);
  CHECK(!bad_handle(f));
  void* mapping = create_mapping(f, nullptr, 2, 0, 0, nullptr);
  CHECK(mapping != nullptr);
  const void* view = map_view(mapping, 4, 0, 0, 0);
  CHECK(view != nullptr && std::memcmp(view, "mapped!", 7) == 0);
  CHECK(mapped_name(nullptr, view, pathbuf, 128) == 10);
  CHECK(narrow(pathbuf) == "data\\m.bin");
  CHECK(flush_view(view, 0) == 1);
  const void* view2 = map_view(mapping, 4, 0, 0, 0);
  CHECK(view2 == view);
  CHECK(unmap_view(view2) == 1);
  CHECK(unmap_view(view) == 1);
  CHECK(unmap_view(view) == 0 && get_error() == 487);
  CHECK(create_mapping(f, nullptr, 4, 0, 0, u"named") == nullptr &&
        get_error() == 50);
  CHECK(close(mapping) == 1);
  CHECK(close(f) == 1);

  f = create(u"data\\w.bin", kRead | kWrite, 0, nullptr, 2, 0x80, nullptr);
  CHECK(!bad_handle(f));
  CHECK(write(f, "abc", 3, &done, nullptr) == 1);
  CHECK(close(f) == 1);
  f = create(u"data\\w.bin", kRead | kWrite, 0, nullptr, 3, 0x80, nullptr);
  CHECK(!bad_handle(f));
  mapping = create_mapping(f, nullptr, 4, 0, 0, nullptr);
  CHECK(mapping != nullptr);
  void* wview = map_view(mapping, 6, 0, 0, 0);
  CHECK(wview != nullptr);
  static_cast<uint8_t*>(wview)[0] = 'X';
  CHECK(flush_view(wview, 1) == 1);
  CHECK(close(mapping) == 1);  // view keeps the mapping alive
  CHECK(static_cast<uint8_t*>(wview)[0] == 'X');
  CHECK(unmap_view(wview) == 1);
  CHECK(close(f) == 1);
  f = create(u"data\\w.bin", kRead, 0, nullptr, 3, 0x80, nullptr);
  CHECK(!bad_handle(f));
  char wbuf[8] = {};
  CHECK(read(f, wbuf, 3, &done, nullptr) == 1 && done == 3);
  CHECK(std::memcmp(wbuf, "Xbc", 3) == 0);
  CHECK(close(f) == 1);
  mapping = create_mapping(f, nullptr, 4, 0, 0, nullptr);
  CHECK(mapping == nullptr && get_error() == 6);
  mapping = create_mapping(
      reinterpret_cast<void*>(static_cast<intptr_t>(-1)), nullptr, 4, 0, 4096,
      nullptr);
  CHECK(mapping != nullptr);
  wview = map_view(mapping, 6, 0, 0, 0);
  CHECK(wview != nullptr);
  static_cast<uint8_t*>(wview)[0] = 'Q';
  CHECK(unmap_view(wview) == 1);
  CHECK(close(mapping) == 1);
  CHECK(bad_handle(create_mapping(
      reinterpret_cast<void*>(static_cast<intptr_t>(-1)), nullptr, 4, 0, 0,
      nullptr)));
  CHECK(get_error() == 87);
  CHECK(open_mapping(4, 0, u"name") == nullptr && get_error() == 2);
  f = create(u"data\\empty.bin", kRead | kWrite, 0, nullptr, 2, 0x80, nullptr);
  CHECK(!bad_handle(f));
  CHECK(create_mapping(f, nullptr, 2, 0, 0, nullptr) == nullptr &&
        get_error() == 1006);
  CHECK(close(f) == 1);

  // Missing filesystem callbacks fail with ERROR_NOT_SUPPORTED (50).
  f = create(u"data\\cb.bin", kRead | kWrite, 0, nullptr, 2, 0x80, nullptr);
  CHECK(!bad_handle(f));
  {
    auto saved = shim->host.fs.read;
    shim->host.fs.read = nullptr;
    CHECK(read(f, buf, 1, &done, nullptr) == 0 && get_error() == 50);
    shim->host.fs.read = saved;
  }
  {
    auto saved = shim->host.fs.write;
    shim->host.fs.write = nullptr;
    CHECK(write(f, "x", 1, &done, nullptr) == 0 && get_error() == 50);
    shim->host.fs.write = saved;
  }
  {
    auto saved = shim->host.fs.flush;
    shim->host.fs.flush = nullptr;
    CHECK(flush(f) == 0 && get_error() == 50);
    shim->host.fs.flush = saved;
  }
  {
    auto saved = shim->host.fs.resize;
    shim->host.fs.resize = nullptr;
    CHECK(set_eof(f) == 0 && get_error() == 50);
    shim->host.fs.resize = saved;
  }
  {
    uint64_t cb_ft = epoch;
    auto saved = shim->host.fs.set_times;
    shim->host.fs.set_times = nullptr;
    CHECK(set_time(f, nullptr, nullptr, &cb_ft) == 0 && get_error() == 50);
    shim->host.fs.set_times = saved;
  }
  {
    auto saved = shim->host.fs.stat;
    shim->host.fs.stat = nullptr;
    CHECK(get_attrs(u"data\\cb.bin") == 0xFFFFFFFFu && get_error() == 50);
    shim->host.fs.stat = saved;
  }
  CHECK(close(f) == 1);
  {
    auto saved = shim->host.fs.remove;
    shim->host.fs.remove = nullptr;
    CHECK(remove(u"data\\cb.bin") == 0 && get_error() == 50);
    shim->host.fs.remove = saved;
  }
  {
    auto saved = shim->host.fs.rename;
    shim->host.fs.rename = nullptr;
    CHECK(move(u"data\\cb.bin", u"data\\cb2.bin") == 0 && get_error() == 50);
    shim->host.fs.rename = saved;
  }
  CHECK(remove(u"data\\cb.bin") == 1);
  {
    auto saved = shim->host.fs.find_first;
    shim->host.fs.find_first = nullptr;
    CHECK(bad_handle(find_first(u"data\\*", fd)) && get_error() == 50);
    shim->host.fs.find_first = saved;
  }
  {
    auto saved = shim->host.fs.mkdir;
    shim->host.fs.mkdir = nullptr;
    CHECK(mkdir(u"data\\nope", nullptr) == 0 && get_error() == 50);
    shim->host.fs.mkdir = saved;
  }
}

struct SysTime {
  uint16_t year, month, day_of_week, day, hour, minute, second, ms;
};

std::string g_locale_seen;
int32_t PCM_SHIM_ABI test_locale_proc(char16_t* name) {
  g_locale_seen = narrow(name);
  return 1;
}

void test_gap_shims(PcmShim* shim, HostState* st) {
  auto get_error = resolve_fn<GetLastErrorFn>(shim, "kernel32!GetLastError");
  if (!get_error) return;
  auto exp2f = resolve_fn<float (PCM_SHIM_ABI*)(float)>(shim, "ucrtbase!exp2f");
  auto log2f = resolve_fn<float (PCM_SHIM_ABI*)(float)>(
      shim, "api-ms-win-crt-math-l1-1-0!log2f");
  CHECK(exp2f != nullptr && log2f != nullptr);
  if (exp2f && log2f) {
    CHECK(exp2f(3.0f) == 8.0f);
    CHECK(log2f(8.0f) == 3.0f);
  }

  // WaitOnAddress / WakeByAddress.
  using WaitOnAddressFn = int32_t (PCM_SHIM_ABI*)(void*, const void*, size_t,
                                                  uint32_t);
  using WakeFn = void (PCM_SHIM_ABI*)(void*);
  auto wait_addr = resolve_fn<WaitOnAddressFn>(
      shim, "api-ms-win-core-synch-l1-2-0!WaitOnAddress");
  auto wake_all = resolve_fn<WakeFn>(
      shim, "api-ms-win-core-synch-l1-2-0!WakeByAddressAll");
  auto wake_one = resolve_fn<WakeFn>(
      shim, "api-ms-win-core-synch-l1-2-0!WakeByAddressSingle");
  if (wait_addr && wake_all && wake_one) {
    int32_t value = 5;
    int32_t cmp = 6;
    CHECK(wait_addr(&value, &cmp, 4, 0) == 1);  // already differs
    cmp = 5;
    CHECK(wait_addr(&value, &cmp, 4, 0) == 0 && get_error() == 1460);
    wake_one(&value);
    wake_all(&value);
    CHECK(wait_addr(&value, &cmp, 3, 0) == 0 && get_error() == 87);
  }

  // ProcessPrng uses host entropy.
  using ProcessPrngFn = int32_t (PCM_SHIM_ABI*)(uint8_t*, size_t);
  auto prng = resolve_fn<ProcessPrngFn>(shim, "bcryptprimitives!ProcessPrng");
  if (prng) {
    uint8_t bytes[8] = {};
    CHECK(prng(bytes, 8) == 1);
    CHECK(st->random_calls == 1);
    for (uint8_t b : bytes) CHECK(b == 0xAB);
    CHECK(prng(nullptr, 4) == 0 && get_error() == 87);
    auto saved_random = shim->host.random_bytes;
    shim->host.random_bytes = nullptr;
    CHECK(prng(bytes, 8) == 0 && get_error() == 50);
    shim->host.random_bytes = saved_random;
  }

  // CoTaskMemAlloc / CoTaskMemFree.
  using AllocFn = void* (PCM_SHIM_ABI*)(size_t);
  using FreeFn = void (PCM_SHIM_ABI*)(void*);
  auto task_alloc = resolve_fn<AllocFn>(shim, "combase!CoTaskMemAlloc");
  auto task_free = resolve_fn<FreeFn>(shim, "combase!CoTaskMemFree");
  if (task_alloc && task_free) {
    void* p = task_alloc(32);
    CHECK(p != nullptr);
    if (p) {
      std::memset(p, 0x5A, 32);
      task_free(p);
    }
    task_free(nullptr);
  }

  // FormatMessage A/W, LocalFree, console, module name.
  using FormatMessageWFn = uint32_t (PCM_SHIM_ABI*)(
      uint32_t, const void*, uint32_t, uint32_t, char16_t*, uint32_t, void*);
  using FormatMessageAFn = uint32_t (PCM_SHIM_ABI*)(
      uint32_t, const void*, uint32_t, uint32_t, char*, uint32_t, void*);
  using LocalFreeFn = void* (PCM_SHIM_ABI*)(void*);
  using WriteConsoleWFn = uint32_t (PCM_SHIM_ABI*)(void*, const void*, uint32_t,
                                                   uint32_t*, void*);
  using ReadConsoleWFn = int32_t (PCM_SHIM_ABI*)(void*, void*, uint32_t,
                                                 uint32_t*, void*);
  auto fmt_w = resolve_fn<FormatMessageWFn>(shim, "kernel32!FormatMessageW");
  auto fmt_a = resolve_fn<FormatMessageAFn>(shim, "kernel32!FormatMessageA");
  auto local_free = resolve_fn<LocalFreeFn>(shim, "kernel32!LocalFree");
  auto write_console = resolve_fn<WriteConsoleWFn>(shim, "kernel32!WriteConsoleW");
  auto read_console =
      resolve_fn<ReadConsoleWFn>(shim, "kernel32!ReadConsoleW");
  auto module_a = resolve_fn<uint32_t (PCM_SHIM_ABI*)(void*, char*, uint32_t)>(
      shim, "kernel32!GetModuleFileNameA");
  if (fmt_w && fmt_a && local_free && write_console && read_console && module_a) {
    char16_t wb[64] = {};
    CHECK(fmt_w(0, nullptr, 5, 0, wb, 64, nullptr) == 7);
    CHECK(narrow(wb) == "error 5");
    char16_t* alloc = nullptr;
    CHECK(fmt_w(0x100, nullptr, 7, 0, reinterpret_cast<char16_t*>(&alloc), 0,
                nullptr) == 7);
    CHECK(alloc != nullptr && narrow(alloc) == "error 7");
    CHECK(local_free(alloc) == nullptr);
    CHECK(local_free(alloc) == alloc && get_error() == 87);
    char ab[32] = {};
    CHECK(fmt_a(0, "from-string", 0, 0, ab, 32, nullptr) == 7);
    CHECK(std::strcmp(ab, "error 0") == 0);
    CHECK(fmt_a(0x400, "from-string", 0, 0, ab, 32, nullptr) == 11);
    CHECK(std::strcmp(ab, "from-string") == 0);
    uint32_t written = 0;
    const char16_t text[] = u"console";
    CHECK(write_console(nullptr, text, 7, &written, nullptr) == 1 &&
          written == 7);
    CHECK(st->last_log == "console");
    CHECK(read_console(nullptr, wb, 4, &written, nullptr) == 0 &&
          written == 0 && get_error() == 6);
    char mb[64] = {};
    CHECK(module_a(nullptr, mb, 64) == 17);
    CHECK(std::strcmp(mb, "mods\\kerosene.asi") == 0);
    char small[6] = {};
    CHECK(module_a(nullptr, small, 6) == 6 && std::strcmp(small, "mods\\") == 0);
    CHECK(module_a(nullptr, nullptr, 0) == 0);
  }

  // Environment variables and strings block.
  using GetEnvWFn = uint32_t (PCM_SHIM_ABI*)(const char16_t*, char16_t*, uint32_t);
  using SetEnvWFn = int32_t (PCM_SHIM_ABI*)(const char16_t*, const char16_t*);
  using SetEnvAFn = int32_t (PCM_SHIM_ABI*)(const char*, const char*);
  using GetEnvAFn = uint32_t (PCM_SHIM_ABI*)(const char*, char*, uint32_t);
  using GetEnvStringsWFn = char16_t* (PCM_SHIM_ABI*)();
  using FreeEnvStringsWFn = int32_t (PCM_SHIM_ABI*)(char16_t*);
  auto get_env_w = resolve_fn<GetEnvWFn>(shim, "kernel32!GetEnvironmentVariableW");
  auto set_env_w =
      resolve_fn<SetEnvWFn>(shim, "kernel32!SetEnvironmentVariableW");
  auto get_env_a = resolve_fn<GetEnvAFn>(shim, "kernel32!GetEnvironmentVariableA");
  auto set_env_a =
      resolve_fn<SetEnvAFn>(shim, "kernel32!SetEnvironmentVariableA");
  auto env_strings =
      resolve_fn<GetEnvStringsWFn>(shim, "kernel32!GetEnvironmentStringsW");
  auto free_env_strings = resolve_fn<FreeEnvStringsWFn>(
      shim, "kernel32!FreeEnvironmentStringsW");
  if (get_env_w && set_env_w && get_env_a && set_env_a && env_strings &&
      free_env_strings) {
    char16_t eb[32] = {};
    CHECK(set_env_w(u"FOO", u"bar") == 1);
    CHECK(get_env_w(u"foo", eb, 32) == 3 && narrow(eb) == "bar");
    CHECK(get_env_w(u"FOO", nullptr, 0) == 4 && get_error() == 122);
    CHECK(set_env_a("A", "B") == 1);
    char abuf[16] = {};
    CHECK(get_env_a("a", abuf, 16) == 1 && std::strcmp(abuf, "B") == 0);
    char16_t* block = env_strings();
    CHECK(block != nullptr);
    if (block != nullptr) {
      std::vector<std::string> entries;
      for (const char16_t* p = block; *p != 0;) {
        size_t len = 0;
        while (p[len] != 0) ++len;
        entries.push_back(narrow(p));
        p += len + 1;
      }
      CHECK(std::find(entries.begin(), entries.end(), "FOO=bar") !=
            entries.end());
      CHECK(std::find(entries.begin(), entries.end(), "A=B") !=
            entries.end());
      CHECK(free_env_strings(block) == 1);
      CHECK(free_env_strings(block) == 0);
    }
    CHECK(set_env_w(u"FOO", nullptr) == 1);
    CHECK(get_env_w(u"FOO", eb, 32) == 0 && get_error() == 203);
    CHECK(set_env_w(nullptr, u"x") == 0 && get_error() == 87);
  }

  // Startup info, drives, DOS devices.
  auto startup = resolve_fn<void (PCM_SHIM_ABI*)(void*)>(
      shim, "kernel32!GetStartupInfoW");
  auto drives = resolve_fn<uint32_t (PCM_SHIM_ABI*)(uint32_t, char16_t*)>(
      shim, "kernel32!GetLogicalDriveStringsW");
  auto dos_device = resolve_fn<uint32_t (PCM_SHIM_ABI*)(
      const char16_t*, char16_t*, uint32_t)>(shim, "kernel32!QueryDosDeviceW");
  if (startup && drives && dos_device) {
    uint8_t si[104] = {};
    startup(si);
    uint32_t cb = 0;
    std::memcpy(&cb, si, 4);
    CHECK(cb == 104 && si[4] == 0);
    char16_t db[16] = {};
    CHECK(drives(16, db) == 4);
    CHECK(db[0] == u'C' && db[1] == u':' && db[2] == u'\\' && db[3] == 0 &&
          db[4] == 0);
    CHECK(drives(4, db) == 5 && get_error() == 122);
    CHECK(drives(0, nullptr) == 5 && get_error() == 122);
    CHECK(dos_device(u"c:", db, 16) == 15);
    CHECK(narrow(db) == "\\Device\\PcmRoot");
    CHECK(dos_device(u"Z:", db, 16) == 0 && get_error() == 2);
    CHECK(dos_device(u"C:", db, 4) == 0 && get_error() == 122);
  }

  // Locale APIs.
  using GetLocaleInfoExFn = int32_t (PCM_SHIM_ABI*)(const char16_t*, uint32_t,
                                                    char16_t*, int32_t);
  using GetLocaleInfoWFn = int32_t (PCM_SHIM_ABI*)(uint32_t, uint32_t,
                                                   char16_t*, int32_t);
  using GetDateFormatWFn = int32_t (PCM_SHIM_ABI*)(uint32_t, uint32_t,
                                                   const void*, const char16_t*,
                                                   char16_t*, int32_t);
  using GetTimeFormatWFn = int32_t (PCM_SHIM_ABI*)(uint32_t, uint32_t,
                                                   const void*, const char16_t*,
                                                   char16_t*, int32_t);
  using LocaleEnumProc = int32_t (PCM_SHIM_ABI*)(char16_t*);
  using EnumLocalesWFn = int32_t (PCM_SHIM_ABI*)(LocaleEnumProc, uint32_t);
  using GetStringTypeWFn = int32_t (PCM_SHIM_ABI*)(uint32_t, const char16_t*,
                                                   int32_t, uint16_t*);
  using LCMapStringWFn = int32_t (PCM_SHIM_ABI*)(uint32_t, uint32_t,
                                                 const char16_t*, int32_t,
                                                 char16_t*, int32_t);
  using LCMapStringExFn = int32_t (PCM_SHIM_ABI*)(
      const char16_t*, uint32_t, const char16_t*, int32_t, char16_t*, int32_t,
      void*, void*, intptr_t);
  auto locale_ex =
      resolve_fn<GetLocaleInfoExFn>(shim, "kernel32!GetLocaleInfoEx");
  auto locale_w =
      resolve_fn<GetLocaleInfoWFn>(shim, "kernel32!GetLocaleInfoW");
  auto date_fmt =
      resolve_fn<GetDateFormatWFn>(shim, "kernel32!GetDateFormatW");
  auto time_fmt =
      resolve_fn<GetTimeFormatWFn>(shim, "kernel32!GetTimeFormatW");
  auto enum_locales =
      resolve_fn<EnumLocalesWFn>(shim, "kernel32!EnumSystemLocalesW");
  auto string_type =
      resolve_fn<GetStringTypeWFn>(shim, "kernel32!GetStringTypeW");
  auto lc_map = resolve_fn<LCMapStringWFn>(shim, "kernel32!LCMapStringW");
  auto lc_map_ex =
      resolve_fn<LCMapStringExFn>(shim, "kernel32!LCMapStringEx");
  if (locale_ex && locale_w && date_fmt && time_fmt && enum_locales &&
      string_type && lc_map && lc_map_ex) {
    char16_t lb[32] = {};
    CHECK(locale_ex(u"en-US", 0x0E, lb, 32) == 1);
    CHECK(narrow(lb) == ".");
    CHECK(locale_ex(u"en-US", 0x59, lb, 32) == 2);
    CHECK(narrow(lb) == "en");
    CHECK(locale_ex(u"en-US", 0x0E, lb, 1) == 0 && get_error() == 122);
    CHECK(locale_ex(u"en-US", 0x0E, nullptr, 0) == 2);
    CHECK(locale_ex(u"en-US", 0x0E, lb, 0) == 2);
    CHECK(locale_w(0x409, 0x0F, lb, 32) == 1 && narrow(lb) == ",");
    SysTime stm{};
    stm.year = 2024;
    stm.month = 3;
    stm.day = 5;
    stm.hour = 7;
    stm.minute = 8;
    stm.second = 9;
    CHECK(date_fmt(0x409, 0, &stm, u"yyyy-MM-dd", lb, 32) == 10);
    CHECK(narrow(lb) == "2024-03-05");
    CHECK(time_fmt(0x409, 0, &stm, u"HH:mm:ss", lb, 32) == 8);
    CHECK(narrow(lb) == "07:08:09");
    CHECK(date_fmt(0x409, 0, nullptr, u"yyyy", lb, 32) == 0 &&
          get_error() == 87);
    g_locale_seen.clear();
    CHECK(enum_locales(&test_locale_proc, 0) == 1);
    CHECK(g_locale_seen == "en-US");
    CHECK(enum_locales(nullptr, 0) == 0 && get_error() == 87);
    uint16_t types[4] = {};
    CHECK(string_type(1, u"a1 X", 4, types) == 1);
    CHECK(types[0] == 0x0102 && types[1] == 0x0084 && types[2] == 0x0048 &&
          types[3] == 0x0101);
    uint16_t ws_types[2] = {};
    CHECK(string_type(1, u"\r\n", 2, ws_types) == 1);
    CHECK((ws_types[0] & 0x0008) != 0 && (ws_types[1] & 0x0008) != 0 &&
          (ws_types[0] & 0x0020) != 0);
    CHECK(string_type(2, u"a", 1, types) == 0 && get_error() == 87);
    CHECK(lc_map(0, 0x200, u"abc", 3, lb, 32) == 3);
    CHECK(narrow(lb) == "ABC");
    CHECK(lc_map(0, 0x100, u"ABC", -1, lb, 32) == 4);
    CHECK(narrow(lb) == "abc");
    CHECK(lc_map_ex(u"en-US", 0x200, u"xy", 2, lb, 32, nullptr, nullptr, 0) ==
          2);
    CHECK(narrow(lb) == "XY");
    CHECK(lc_map(0, 0x200, u"abc", 3, lb, 2) == 0 && get_error() == 122);
    CHECK(lc_map(0, 0x400, u"abc", 3, lb, 32) == 0 && get_error() == 87);
  }

  // Thread/process extras, exceptions and unwinding.
  using AddVehFn = void* (PCM_SHIM_ABI*)(uint32_t, void*);
  using RemoveVehFn = uint32_t (PCM_SHIM_ABI*)(void*);
  using SetFilterFn = void* (PCM_SHIM_ABI*)(void*);
  using UnhandledFn = int32_t (PCM_SHIM_ABI*)(void*);
  using RaiseFn = void (PCM_SHIM_ABI*)(uint32_t, uint32_t, uint32_t,
                                       const void*);
  using RtlAddFn = uint8_t (PCM_SHIM_ABI*)(void*, uint32_t, uint64_t);
  using RtlCaptureFn = void (PCM_SHIM_ABI*)(void*);
  using RtlLookupFn = void* (PCM_SHIM_ABI*)(uint64_t, uint64_t*, void*);
  using RtlVirtualFn = void* (PCM_SHIM_ABI*)(uint32_t, uint64_t, uint64_t,
                                             void*, void*, void**, uint64_t*,
                                             void*);
  using RtlUnwindFn = void (PCM_SHIM_ABI*)(void*, void*, void*, void*);
  using RtlUnwindExFn = void (PCM_SHIM_ABI*)(void*, void*, void*, void*, void*,
                                             void*);
  using PcToFileFn = void* (PCM_SHIM_ABI*)(void*, void**);
  using QueryWsFn = int32_t (PCM_SHIM_ABI*)(void*, void*, uint32_t);
  using OpenThreadFn = void* (PCM_SHIM_ABI*)(uint32_t, int32_t, uint32_t);
  using GetThreadContextFn = int32_t (PCM_SHIM_ABI*)(void*, void*);
  using Thread32Fn = int32_t (PCM_SHIM_ABI*)(void*, void*);
  using GetProcessTimesFn = int32_t (PCM_SHIM_ABI*)(void*, void*, void*, void*,
                                                   void*);
  auto add_veh = resolve_fn<AddVehFn>(shim, "kernel32!AddVectoredExceptionHandler");
  auto remove_veh = resolve_fn<RemoveVehFn>(
      shim, "kernel32!RemoveVectoredExceptionHandler");
  auto set_filter =
      resolve_fn<SetFilterFn>(shim, "kernel32!SetUnhandledExceptionFilter");
  auto unhandled =
      resolve_fn<UnhandledFn>(shim, "kernel32!UnhandledExceptionFilter");
  auto raise = resolve_fn<RaiseFn>(shim, "kernel32!RaiseException");
  auto rtl_add = resolve_fn<RtlAddFn>(shim, "kernel32!RtlAddFunctionTable");
  auto rtl_capture =
      resolve_fn<RtlCaptureFn>(shim, "kernel32!RtlCaptureContext");
  auto rtl_lookup =
      resolve_fn<RtlLookupFn>(shim, "kernelbase!RtlLookupFunctionEntry");
  auto rtl_virtual =
      resolve_fn<RtlVirtualFn>(shim, "kernelbase!RtlVirtualUnwind");
  auto rtl_unwind = resolve_fn<RtlUnwindFn>(shim, "kernel32!RtlUnwind");
  auto rtl_unwind_ex =
      resolve_fn<RtlUnwindExFn>(shim, "kernel32!RtlUnwindEx");
  auto pc_to_file = resolve_fn<PcToFileFn>(shim, "kernel32!RtlPcToFileHeader");
  auto query_ws =
      resolve_fn<QueryWsFn>(shim, "kernel32!K32QueryWorkingSetEx");
  auto open_thread = resolve_fn<OpenThreadFn>(shim, "kernel32!OpenThread");
  auto get_context = resolve_fn<GetThreadContextFn>(
      shim, "kernel32!GetThreadContext");
  auto thread32 =
      resolve_fn<Thread32Fn>(shim, "kernel32!Thread32First");
  auto thread32_next =
      resolve_fn<Thread32Fn>(shim, "kernel32!Thread32Next");
  auto proc_times =
      resolve_fn<GetProcessTimesFn>(shim, "kernel32!GetProcessTimes");
  auto are_ansi =
      resolve_fn<int32_t (PCM_SHIM_ABI*)()>(shim, "kernel32!AreFileApisANSI");
  if (add_veh && remove_veh && set_filter && unhandled && raise && rtl_add &&
      rtl_capture && rtl_lookup && rtl_virtual && rtl_unwind && rtl_unwind_ex &&
      pc_to_file && query_ws && open_thread && get_context && thread32 &&
      thread32_next && proc_times && are_ansi) {
    void* handler = reinterpret_cast<void*>(static_cast<uintptr_t>(0x1234));
    void* handle = add_veh(1, handler);
    CHECK(handle == handler && shim->vectored_handler_count == 1);
    CHECK(add_veh(0, nullptr) == nullptr && get_error() == 87);
    CHECK(remove_veh(handle) == 1);
    CHECK(remove_veh(handle) == 0 && shim->vectored_handler_count == 0);
    void* filter = reinterpret_cast<void*>(static_cast<uintptr_t>(0x5678));
    CHECK(set_filter(filter) == nullptr);
    CHECK(set_filter(nullptr) == filter);
    CHECK(unhandled(nullptr) == 1);
    raise(0xC0000005u, 0, 0, nullptr);
    CHECK(st->last_log.find("RaiseException") != std::string::npos);
    CHECK(rtl_add(nullptr, 0, 0) == 1);
    uint8_t ctx[1232];
    std::memset(ctx, 0xEE, sizeof(ctx));
    rtl_capture(ctx);
    CHECK(ctx[0] == 0 && ctx[1231] == 0);
    uint64_t base = 123;
    CHECK(rtl_lookup(0x1000, &base, nullptr) == nullptr && base == 0);
    void* hdata = handler;
    uint64_t establisher = 99;
    CHECK(rtl_virtual(0, 0, 0, nullptr, ctx, &hdata, &establisher, nullptr) ==
          nullptr);
    CHECK(hdata == nullptr && establisher == 0);
    rtl_unwind(nullptr, nullptr, nullptr, nullptr);
    rtl_unwind_ex(nullptr, nullptr, nullptr, nullptr, ctx, nullptr);
    void* pbase = handler;
    CHECK(pc_to_file(nullptr, &pbase) == nullptr && pbase == nullptr);
    uint8_t ws[32] = {};
    CHECK(query_ws(nullptr, ws, 32) == 1 && ws[8] == 1);
    CHECK(query_ws(nullptr, ws, 8) == 0 && get_error() == 87);
    CHECK(open_thread(0, 0, 1) != nullptr);
    CHECK(open_thread(0, 0, 2) == nullptr && get_error() == 87);
    uint8_t tctx[1232];
    std::memset(tctx, 0xEE, sizeof(tctx));
    CHECK(get_context(nullptr, tctx) == 1 && tctx[0] == 0);
    CHECK(get_context(nullptr, nullptr) == 0 && get_error() == 87);
    CHECK(thread32(nullptr, nullptr) == 0 && get_error() == 6);
    CHECK(thread32_next(nullptr, nullptr) == 0 && get_error() == 6);
    uint64_t times[4] = {9, 9, 9, 9};
    CHECK(proc_times(nullptr, &times[0], &times[1], &times[2], &times[3]) == 1);
    CHECK(times[0] == 0 && times[3] == 0);
    CHECK(are_ansi() == 1);
  }

  // user32, gdi32 regions, registry, winhttp, hid, setupapi, vcruntime.
  using EqualRectFn = int32_t (PCM_SHIM_ABI*)(const void*, const void*);
  auto equal_rect =
      resolve_fn<EqualRectFn>(shim, "user32!EqualRect");
  auto find_window =
      resolve_fn<void* (PCM_SHIM_ABI*)(void*, void*, const char16_t*,
                                       const char16_t*)>(
          shim, "user32!FindWindowExW");
  auto class_long = resolve_fn<uint64_t (PCM_SHIM_ABI*)(void*, int32_t)>(
      shim, "user32!GetClassLongPtrW");
  auto gui_info = resolve_fn<int32_t (PCM_SHIM_ABI*)(uint32_t, void*)>(
      shim, "user32!GetGUIThreadInfo");
  auto msg_time = resolve_fn<uint32_t (PCM_SHIM_ABI*)()>(
      shim, "user32!GetMessageTime");
  auto monitor_info = resolve_fn<int32_t (PCM_SHIM_ABI*)(void*, void*)>(
      shim, "user32!GetMonitorInfoW");
  auto raw_input = resolve_fn<uint32_t (PCM_SHIM_ABI*)(
      void*, uint32_t, void*, uint32_t*, uint32_t)>(shim, "user32!GetRawInputData");
  auto get_window = resolve_fn<void* (PCM_SHIM_ABI*)(void*, uint32_t)>(
      shim, "user32!GetWindow");
  auto display_affinity = resolve_fn<int32_t (PCM_SHIM_ABI*)(void*, uint32_t*)>(
      shim, "user32!GetWindowDisplayAffinity");
  auto window_long = resolve_fn<int32_t (PCM_SHIM_ABI*)(void*, int32_t)>(
      shim, "user32!GetWindowLongW");
  auto window_rgn_get = resolve_fn<int32_t (PCM_SHIM_ABI*)(void*, void*)>(
      shim, "user32!GetWindowRgn");
  auto monitor_from = resolve_fn<void* (PCM_SHIM_ABI*)(void*, uint32_t)>(
      shim, "user32!MonitorFromWindow");
  auto set_dpi = resolve_fn<void* (PCM_SHIM_ABI*)(void*)>(
      shim, "user32!SetThreadDpiAwarenessContext");
  auto set_affinity = resolve_fn<int32_t (PCM_SHIM_ABI*)(void*, uint32_t)>(
      shim, "user32!SetWindowDisplayAffinity");
  auto set_rgn = resolve_fn<int32_t (PCM_SHIM_ABI*)(void*, void*, int32_t)>(
      shim, "user32!SetWindowRgn");
  auto msg_wait = resolve_fn<uint32_t (PCM_SHIM_ABI*)(
      uint32_t, void* const*, uint32_t, uint32_t, uint32_t)>(
      shim, "user32!MsgWaitForMultipleObjectsEx");
  auto print_window = resolve_fn<int32_t (PCM_SHIM_ABI*)(void*, void*, uint32_t)>(
      shim, "user32!PrintWindow");
  auto layered = resolve_fn<int32_t (PCM_SHIM_ABI*)(void*, const void*)>(
      shim, "user32!UpdateLayeredWindowIndirect");
  auto create_rgn = resolve_fn<void* (PCM_SHIM_ABI*)(int32_t, int32_t, int32_t,
                                                      int32_t)>(
      shim, "gdi32!CreateRectRgn");
  auto combine_rgn = resolve_fn<int32_t (PCM_SHIM_ABI*)(void*, void*, void*,
                                                         int32_t)>(
      shim, "gdi32!CombineRgn");
  auto equal_rgn = resolve_fn<int32_t (PCM_SHIM_ABI*)(void*, void*)>(
      shim, "gdi32!EqualRgn");
  auto delete_object = resolve_fn<int32_t (PCM_SHIM_ABI*)(void*)>(
      shim, "gdi32!DeleteObject");
  auto reg_close = resolve_fn<int32_t (PCM_SHIM_ABI*)(void*)>(
      shim, "advapi32!RegCloseKey");
  if (equal_rect && find_window && class_long && gui_info && msg_time &&
      monitor_info && raw_input && get_window && display_affinity &&
      window_long && window_rgn_get && monitor_from && set_dpi &&
      set_affinity && set_rgn && msg_wait && print_window && layered &&
      create_rgn && combine_rgn && equal_rgn && delete_object && reg_close) {
    int32_t ra[4] = {1, 2, 3, 4};
    int32_t rb[4] = {1, 2, 3, 4};
    int32_t rc[4] = {1, 2, 3, 5};
    CHECK(equal_rect(ra, rb) == 1 && equal_rect(ra, rc) == 0);
    CHECK(find_window(nullptr, nullptr, nullptr, nullptr) == nullptr &&
          get_error() == 2);
    CHECK(class_long(nullptr, 0) == 0);
    uint8_t gti[72];
    std::memset(gti, 0xEE, sizeof(gti));
    uint32_t gti_cb = 72;
    std::memcpy(gti, &gti_cb, 4);
    CHECK(gui_info(0, gti) == 1 && gti[4] == 0 && gti[71] == 0);
    std::memcpy(&gti_cb, gti, 4);
    CHECK(gti_cb == 72);
    uint32_t bad_cb = 48;
    std::memcpy(gti, &bad_cb, 4);
    CHECK(gui_info(0, gti) == 0 && get_error() == 87);
    CHECK(gui_info(0, nullptr) == 0 && get_error() == 87);
    CHECK(msg_time() == 1000);
    int32_t mi[10] = {};
    mi[0] = 40;
    CHECK(monitor_info(nullptr, mi) == 1);
    CHECK(mi[0] == 40 && mi[1] == 10 && mi[2] == 20 && mi[3] == 330 &&
          mi[4] == 240 && mi[5] == 10 && mi[9] == 1);
    CHECK(monitor_info(nullptr, nullptr) == 0 && get_error() == 87);
    uint32_t raw_size = 99;
    CHECK(raw_input(nullptr, 0, nullptr, &raw_size, 0) == 0 && raw_size == 0);
    CHECK(raw_input(nullptr, 0, nullptr, nullptr, 0) == 0xFFFFFFFFu &&
          get_error() == 87);
    CHECK(get_window(nullptr, 4) == nullptr);
    uint32_t affinity = 99;
    CHECK(display_affinity(nullptr, &affinity) == 1 && affinity == 0);
    CHECK(display_affinity(nullptr, nullptr) == 0 && get_error() == 87);
    CHECK(window_long(nullptr, -16) == 0);
    CHECK(window_rgn_get(nullptr, nullptr) == 1);
    CHECK(monitor_from(nullptr, 2) != nullptr);
    CHECK(reinterpret_cast<intptr_t>(set_dpi(nullptr)) == -1);
    CHECK(set_affinity(nullptr, 0) == 1);
    CHECK(set_rgn(nullptr, nullptr, 1) == 1);
    CHECK(msg_wait(0, nullptr, 0, 0, 0) == 258);
    CHECK(msg_wait(0, nullptr, 5, 0, 0) == 258);
    CHECK(msg_wait(2, nullptr, 0, 0, 0) == 0xFFFFFFFFu && get_error() == 87);
    auto create_event = resolve_fn<void* (PCM_SHIM_ABI*)(void*, int32_t, int32_t,
                                                         const char16_t*)>(
        shim, "kernel32!CreateEventW");
    auto set_event = resolve_fn<int32_t (PCM_SHIM_ABI*)(void*)>(
        shim, "kernel32!SetEvent");
    if (create_event && set_event) {
      void* ev = create_event(nullptr, 1, 1, nullptr);
      CHECK(ev != nullptr);
      void* const handles[1] = {ev};
      CHECK(msg_wait(1, handles, 0, 0, 0) == 0);
      CHECK(msg_wait(1, handles, 0, 0, 1) == 0);
      CHECK(set_event(ev) == 1);
    }
    CHECK(print_window(nullptr, nullptr, 0) == 1);
    CHECK(layered(nullptr, nullptr) == 1);

    void* r1 = create_rgn(0, 0, 10, 10);
    void* r2 = create_rgn(0, 0, 10, 10);
    void* r3 = create_rgn(0, 0, 20, 20);
    CHECK(r1 != nullptr && r2 != nullptr && r3 != nullptr);
    CHECK(equal_rgn(r1, r2) == 1 && equal_rgn(r1, r3) == 0);
    CHECK(combine_rgn(r3, r1, nullptr, 5) == 2);
    CHECK(equal_rgn(r3, r1) == 1);
    CHECK(combine_rgn(r3, r1, nullptr, 2) == 0);
    CHECK(combine_rgn(nullptr, r1, nullptr, 5) == 0);
    void* empty_rgn = create_rgn(5, 5, 5, 5);
    CHECK(empty_rgn != nullptr && combine_rgn(r3, empty_rgn, nullptr, 5) == 1);
    CHECK(delete_object(empty_rgn) == 1);
    CHECK(delete_object(r1) == 1);
    CHECK(delete_object(r2) == 1 && delete_object(r3) == 1);
    CHECK(reg_close(nullptr) == 6);
    CHECK(reg_close(reinterpret_cast<void*>(static_cast<uintptr_t>(1))) == 0);
  }

  // WinHTTP, HID and SetupAPI stubs fail closed.
  using WinHttpOpenFn = void* (PCM_SHIM_ABI*)(const char16_t*, uint32_t,
                                              const char16_t*, const char16_t*,
                                              uint32_t);
  using WinHttpOpenReqFn = void* (PCM_SHIM_ABI*)(
      void*, const char16_t*, const char16_t*, const char16_t*,
      const char16_t*, const char16_t*, uint32_t);
  using WinHttpSendFn = int32_t (PCM_SHIM_ABI*)(void*, void*, uint32_t, void*,
                                                uint32_t, uint32_t, void*);
  auto wh_open =
      resolve_fn<WinHttpOpenFn>(shim, "winhttp!WinHttpOpen");
  using WinHttpConnectFn = void* (PCM_SHIM_ABI*)(void*, const char16_t*,
                                                 uint32_t, uint32_t);
  auto wh_connect =
      resolve_fn<WinHttpConnectFn>(shim, "winhttp!WinHttpConnect");
  auto wh_req =
      resolve_fn<WinHttpOpenReqFn>(shim, "winhttp!WinHttpOpenRequest");
  auto wh_send = resolve_fn<WinHttpSendFn>(shim, "winhttp!WinHttpSendRequest");
  auto wh_recv = resolve_fn<int32_t (PCM_SHIM_ABI*)(void*, void*)>(
      shim, "winhttp!WinHttpReceiveResponse");
  auto wh_query = resolve_fn<int32_t (PCM_SHIM_ABI*)(
      void*, uint32_t, const char16_t*, void*, uint32_t*, uint32_t*)>(
      shim, "winhttp!WinHttpQueryHeaders");
  auto wh_read = resolve_fn<int32_t (PCM_SHIM_ABI*)(void*, void*, uint32_t,
                                                     uint32_t*)>(
      shim, "winhttp!WinHttpReadData");
  auto wh_option = resolve_fn<int32_t (PCM_SHIM_ABI*)(void*, uint32_t, void*,
                                                      uint32_t)>(
      shim, "winhttp!WinHttpSetOption");
  auto wh_timeouts = resolve_fn<int32_t (PCM_SHIM_ABI*)(void*, int32_t, int32_t,
                                                        int32_t, int32_t)>(
      shim, "winhttp!WinHttpSetTimeouts");
  auto wh_close = resolve_fn<int32_t (PCM_SHIM_ABI*)(void*)>(
      shim, "winhttp!WinHttpCloseHandle");
  if (wh_open && wh_connect && wh_req && wh_send && wh_recv && wh_query &&
      wh_read && wh_option && wh_timeouts && wh_close) {
    CHECK(wh_open(u"agent", 0, nullptr, nullptr, 0) == nullptr &&
          get_error() == 50);
    CHECK(wh_connect(nullptr, u"host", 80, 0) == nullptr && get_error() == 50);
    CHECK(wh_req(nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, 0) ==
          nullptr && get_error() == 50);
    CHECK(wh_send(nullptr, nullptr, 0, nullptr, 0, 0, nullptr) == 0 &&
          get_error() == 50);
    CHECK(wh_recv(nullptr, nullptr) == 0 && get_error() == 50);
    uint32_t sz = 0, idx = 0, read_n = 0;
    char tmp[8];
    CHECK(wh_query(nullptr, 0, nullptr, tmp, &sz, &idx) == 0 &&
          get_error() == 50);
    CHECK(wh_read(nullptr, tmp, 8, &read_n) == 0 && get_error() == 50);
    CHECK(wh_option(nullptr, 0, nullptr, 0) == 0 && get_error() == 50);
    CHECK(wh_timeouts(nullptr, 1, 2, 3, 4) == 0 && get_error() == 50);
    CHECK(wh_close(nullptr) == 1);
  }
  auto hid_guid = resolve_fn<void (PCM_SHIM_ABI*)(void*)>(
      shim, "hid!HidD_GetHidGuid");
  auto hid_attrs = resolve_fn<int32_t (PCM_SHIM_ABI*)(void*, void*)>(
      shim, "hid!HidD_GetAttributes");
  auto hid_get = resolve_fn<int32_t (PCM_SHIM_ABI*)(void*, void**)>(
      shim, "hid!HidD_GetPreparsedData");
  auto hid_free = resolve_fn<int32_t (PCM_SHIM_ABI*)(void*)>(
      shim, "hid!HidD_FreePreparsedData");
  auto hid_caps = resolve_fn<int32_t (PCM_SHIM_ABI*)(void*, void*)>(
      shim, "hid!HidP_GetCaps");
  if (hid_guid && hid_attrs && hid_get && hid_free && hid_caps) {
    uint8_t guid[16];
    std::memset(guid, 0xEE, sizeof(guid));
    hid_guid(guid);
    CHECK(guid[0] == 0 && guid[15] == 0);
    CHECK(hid_attrs(nullptr, nullptr) == 0);
    void* pre = reinterpret_cast<void*>(static_cast<uintptr_t>(1));
    CHECK(hid_get(nullptr, &pre) == 0 && pre == nullptr);
    CHECK(hid_free(nullptr) == 1);
    uint8_t caps[64] = {};
    CHECK(static_cast<uint32_t>(hid_caps(nullptr, caps)) == 0xC0000001u);
  }
  auto setup_class = resolve_fn<void* (PCM_SHIM_ABI*)(const void*,
                                                      const char16_t*, void*,
                                                      uint32_t)>(
      shim, "setupapi!SetupDiGetClassDevsW");
  auto setup_destroy = resolve_fn<int32_t (PCM_SHIM_ABI*)(void*)>(
      shim, "setupapi!SetupDiDestroyDeviceInfoList");
  auto setup_enum = resolve_fn<int32_t (PCM_SHIM_ABI*)(void*, void*, const void*,
                                                       uint32_t, void*)>(
      shim, "setupapi!SetupDiEnumDeviceInterfaces");
  auto setup_detail = resolve_fn<int32_t (PCM_SHIM_ABI*)(
      void*, void*, void*, uint32_t, uint32_t*, void*)>(
      shim, "setupapi!SetupDiGetDeviceInterfaceDetailW");
  if (setup_class && setup_destroy && setup_enum && setup_detail) {
    CHECK(setup_class(nullptr, nullptr, nullptr, 0) ==
          reinterpret_cast<void*>(static_cast<intptr_t>(-1)));
    CHECK(get_error() == 2);
    CHECK(setup_destroy(nullptr) == 1);
    CHECK(setup_enum(nullptr, nullptr, nullptr, 0, nullptr) == 0 &&
          get_error() == 259);
    uint32_t required = 99;
    CHECK(setup_detail(nullptr, nullptr, nullptr, 0, &required, nullptr) == 0 &&
          get_error() == 259 && required == 0);
  }
  using VcruntimeHandlerFn = int32_t (PCM_SHIM_ABI*)(void*, void*, void*, void*);
  using CxxThrowFn = void (PCM_SHIM_ABI*)(void*, void*);
  auto c_handler = resolve_fn<VcruntimeHandlerFn>(
      shim, "vcruntime140!__C_specific_handler");
  auto cxx_handler = resolve_fn<VcruntimeHandlerFn>(
      shim, "vcruntime140!__CxxFrameHandler3");
  auto cxx_throw =
      resolve_fn<CxxThrowFn>(shim, "vcruntime140!_CxxThrowException");
  if (c_handler && cxx_handler && cxx_throw) {
    CHECK(c_handler(nullptr, nullptr, nullptr, nullptr) == 1);
    CHECK(cxx_handler(nullptr, nullptr, nullptr, nullptr) == 1);
    cxx_throw(nullptr, nullptr);
    CHECK(st->last_log.find("exception ignored") != std::string::npos);
  }
}

void test_gdiplus(PcmShim* shim) {
  using StartupFn = int32_t (PCM_SHIM_ABI*)(uint64_t*, const void*, void*);
  using ShutdownFn = void (PCM_SHIM_ABI*)(uint64_t);
  using CreateBitmapFn = int32_t (PCM_SHIM_ABI*)(int32_t, int32_t, int32_t,
                                                 uint32_t, void*, void**);
  using CreateObjFn = int32_t (PCM_SHIM_ABI*)(void**);
  using DeleteFn = int32_t (PCM_SHIM_ABI*)(void*);
  using GetDimFn = int32_t (PCM_SHIM_ABI*)(void*, uint32_t*);
  using GetGraphicsFn = int32_t (PCM_SHIM_ABI*)(void*, void**);
  using CreateFamilyFn = int32_t (PCM_SHIM_ABI*)(const char16_t*, void*,
                                                 void**);
  using CreateFontFn = int32_t (PCM_SHIM_ABI*)(const void*, float, int32_t,
                                               int32_t, void**);
  using CreateFormatFn = int32_t (PCM_SHIM_ABI*)(int32_t, uint16_t, void**);
  using CreatePathFn = int32_t (PCM_SHIM_ABI*)(int32_t, void**);
  using CreatePenFn = int32_t (PCM_SHIM_ABI*)(uint32_t, float, int32_t,
                                              void**);
  using CreateSolidFn = int32_t (PCM_SHIM_ABI*)(uint32_t, void**);
  using LoadImageFn = int32_t (PCM_SHIM_ABI*)(const char16_t*, void**);
  using SaveImageFn = int32_t (PCM_SHIM_ABI*)(void*, const char16_t*,
                                              const void*, void*);
  using MeasureFn = int32_t (PCM_SHIM_ABI*)(void*, const char16_t*, int32_t,
                                            const void*, const void*,
                                            const void*, void*, int32_t*,
                                            int32_t*);
  using DrawStringFn = int32_t (PCM_SHIM_ABI*)(void*, const char16_t*, int32_t,
                                               const void*, const void*,
                                               const void*, const void*);
  using DrawImageFn = int32_t (PCM_SHIM_ABI*)(void*, void*, float, float,
                                              float, float);
  using DrawImageRectRectFn = int32_t (PCM_SHIM_ABI*)(
      void*, void*, float, float, float, float, float, float, float, float,
      int32_t, void*, void*, void*);
  using DrawLineFn = int32_t (PCM_SHIM_ABI*)(void*, void*, float, float, float,
                                             float);
  using DrawPathFn = int32_t (PCM_SHIM_ABI*)(void*, void*, void*);
  using AddArcFn = int32_t (PCM_SHIM_ABI*)(void*, float, float, float, float,
                                           float, float);
  using AddBezierFn = int32_t (PCM_SHIM_ABI*)(void*, float, float, float, float,
                                              float, float, float, float);
  using TransformFn = int32_t (PCM_SHIM_ABI*)(void*, float, float, int32_t);
  using RotateFn = int32_t (PCM_SHIM_ABI*)(void*, float, int32_t);
  using SetClipPathFn = int32_t (PCM_SHIM_ABI*)(void*, void*, int32_t);
  using SetWrapFn = int32_t (PCM_SHIM_ABI*)(void*, int32_t, uint32_t, int32_t);
  using SetModeFn = int32_t (PCM_SHIM_ABI*)(void*, int32_t);
  auto startup = resolve_fn<StartupFn>(shim, "gdiplus!GdiplusStartup");
  auto shutdown = resolve_fn<ShutdownFn>(shim, "gdiplus!GdiplusShutdown");
  auto create_bitmap = resolve_fn<CreateBitmapFn>(
      shim, "gdiplus!GdipCreateBitmapFromScan0");
  auto load_image = resolve_fn<LoadImageFn>(shim, "gdiplus!GdipLoadImageFromFile");
  auto save_image =
      resolve_fn<SaveImageFn>(shim, "gdiplus!GdipSaveImageToFile");
  auto dispose_image =
      resolve_fn<DeleteFn>(shim, "gdiplus!GdipDisposeImage");
  auto get_width =
      resolve_fn<GetDimFn>(shim, "gdiplus!GdipGetImageWidth");
  auto get_height =
      resolve_fn<GetDimFn>(shim, "gdiplus!GdipGetImageHeight");
  auto get_graphics = resolve_fn<GetGraphicsFn>(
      shim, "gdiplus!GdipGetImageGraphicsContext");
  auto create_family = resolve_fn<CreateFamilyFn>(
      shim, "gdiplus!GdipCreateFontFamilyFromName");
  auto create_font =
      resolve_fn<CreateFontFn>(shim, "gdiplus!GdipCreateFont");
  auto create_format = resolve_fn<CreateFormatFn>(
      shim, "gdiplus!GdipCreateStringFormat");
  auto create_path =
      resolve_fn<CreatePathFn>(shim, "gdiplus!GdipCreatePath");
  auto create_pen = resolve_fn<CreatePenFn>(shim, "gdiplus!GdipCreatePen1");
  auto create_solid =
      resolve_fn<CreateSolidFn>(shim, "gdiplus!GdipCreateSolidFill");
  auto create_attrs = resolve_fn<CreateObjFn>(
      shim, "gdiplus!GdipCreateImageAttributes");
  auto del_brush =
      resolve_fn<DeleteFn>(shim, "gdiplus!GdipDeleteBrush");
  auto del_font = resolve_fn<DeleteFn>(shim, "gdiplus!GdipDeleteFont");
  auto del_family =
      resolve_fn<DeleteFn>(shim, "gdiplus!GdipDeleteFontFamily");
  auto del_graphics =
      resolve_fn<DeleteFn>(shim, "gdiplus!GdipDeleteGraphics");
  auto del_path = resolve_fn<DeleteFn>(shim, "gdiplus!GdipDeletePath");
  auto del_pen = resolve_fn<DeleteFn>(shim, "gdiplus!GdipDeletePen");
  auto del_format =
      resolve_fn<DeleteFn>(shim, "gdiplus!GdipDeleteStringFormat");
  auto dispose_attrs =
      resolve_fn<DeleteFn>(shim, "gdiplus!GdipDisposeImageAttributes");
  auto add_arc = resolve_fn<AddArcFn>(shim, "gdiplus!GdipAddPathArc");
  auto add_bezier =
      resolve_fn<AddBezierFn>(shim, "gdiplus!GdipAddPathBezier");
  auto close_figure =
      resolve_fn<DeleteFn>(shim, "gdiplus!GdipClosePathFigure");
  auto draw_image =
      resolve_fn<DrawImageFn>(shim, "gdiplus!GdipDrawImageRect");
  auto draw_image_rect = resolve_fn<DrawImageRectRectFn>(
      shim, "gdiplus!GdipDrawImageRectRect");
  auto draw_line = resolve_fn<DrawLineFn>(shim, "gdiplus!GdipDrawLine");
  auto draw_path = resolve_fn<DrawPathFn>(shim, "gdiplus!GdipDrawPath");
  auto draw_string =
      resolve_fn<DrawStringFn>(shim, "gdiplus!GdipDrawString");
  auto fill_path = resolve_fn<DrawPathFn>(shim, "gdiplus!GdipFillPath");
  auto measure =
      resolve_fn<MeasureFn>(shim, "gdiplus!GdipMeasureString");
  auto reset_clip =
      resolve_fn<DeleteFn>(shim, "gdiplus!GdipResetClip");
  auto reset_world =
      resolve_fn<DeleteFn>(shim, "gdiplus!GdipResetWorldTransform");
  auto rotate_world =
      resolve_fn<RotateFn>(shim, "gdiplus!GdipRotateWorldTransform");
  auto translate_world = resolve_fn<TransformFn>(
      shim, "gdiplus!GdipTranslateWorldTransform");
  auto set_clip_path =
      resolve_fn<SetClipPathFn>(shim, "gdiplus!GdipSetClipPath");
  auto set_wrap = resolve_fn<SetWrapFn>(
      shim, "gdiplus!GdipSetImageAttributesWrapMode");
  auto set_interp = resolve_fn<SetModeFn>(
      shim, "gdiplus!GdipSetInterpolationMode");
  auto set_pixel =
      resolve_fn<SetModeFn>(shim, "gdiplus!GdipSetPixelOffsetMode");
  auto set_smooth =
      resolve_fn<SetModeFn>(shim, "gdiplus!GdipSetSmoothingMode");
  auto set_align =
      resolve_fn<SetModeFn>(shim, "gdiplus!GdipSetStringFormatAlign");
  auto set_flags =
      resolve_fn<SetModeFn>(shim, "gdiplus!GdipSetStringFormatFlags");
  auto set_line_align =
      resolve_fn<SetModeFn>(shim, "gdiplus!GdipSetStringFormatLineAlign");
  auto set_trimming =
      resolve_fn<SetModeFn>(shim, "gdiplus!GdipSetStringFormatTrimming");
  auto set_text_render =
      resolve_fn<SetModeFn>(shim, "gdiplus!GdipSetTextRenderingHint");
  if (!startup || !shutdown || !create_bitmap || !load_image || !save_image ||
      !dispose_image || !get_width || !get_height || !get_graphics ||
      !create_family || !create_font || !create_format || !create_path ||
      !create_pen || !create_solid || !create_attrs || !del_brush || !del_font ||
      !del_family || !del_graphics || !del_path || !del_pen || !del_format ||
      !dispose_attrs || !add_arc || !add_bezier || !close_figure ||
      !draw_image || !draw_image_rect || !draw_line || !draw_path ||
      !draw_string || !fill_path || !measure || !reset_clip || !reset_world ||
      !rotate_world || !translate_world || !set_clip_path || !set_wrap ||
      !set_interp || !set_pixel || !set_smooth || !set_align || !set_flags ||
      !set_line_align || !set_trimming || !set_text_render) {
    return;
  }
  uint64_t token = 0;
  CHECK(startup(&token, nullptr, nullptr) == 0 && token != 0);
  void* bitmap = nullptr;
  CHECK(create_bitmap(64, 32, 0, 0x26200Au, nullptr, &bitmap) == 0);
  CHECK(bitmap != nullptr);
  uint32_t w = 0, h = 0;
  CHECK(get_width(bitmap, &w) == 0 && w == 64);
  CHECK(get_height(bitmap, &h) == 0 && h == 32);
  void* graphics = nullptr;
  CHECK(get_graphics(bitmap, &graphics) == 0 && graphics != nullptr);
  void* family = nullptr;
  CHECK(create_family(u"Arial", nullptr, &family) == 0 && family != nullptr);
  void* font = nullptr;
  CHECK(create_font(family, 12.0f, 0, 2, &font) == 0 && font != nullptr);
  void* format = nullptr;
  CHECK(create_format(0, 0, &format) == 0 && format != nullptr);
  void* path = nullptr;
  CHECK(create_path(0, &path) == 0 && path != nullptr);
  void* pen = nullptr;
  CHECK(create_pen(0xFF0000FFu, 2.0f, 2, &pen) == 0 && pen != nullptr);
  void* brush = nullptr;
  CHECK(create_solid(0x00FF00FFu, &brush) == 0 && brush != nullptr);
  void* attrs = nullptr;
  CHECK(create_attrs(&attrs) == 0 && attrs != nullptr);

  float box[4] = {9, 9, 9, 9};
  int32_t fitted = -1, lines = -1;
  float layout[4] = {0, 0, 100, 50};
  CHECK(measure(graphics, u"Hello", 5, font, layout, format, box, &fitted,
                &lines) == 0);
  CHECK(box[0] == 0 && box[1] == 0 && box[2] == 0 && box[3] == 0);
  CHECK(fitted == 5 && lines == 1);
  CHECK(draw_string(graphics, u"Hello", 5, font, layout, format, brush) == 0);
  CHECK(draw_image(graphics, bitmap, 0, 0, 64, 32) == 0);
  CHECK(draw_image_rect(graphics, bitmap, 0, 0, 64, 32, 0, 0, 64, 32, 2,
                        attrs, nullptr, nullptr) == 0);
  CHECK(draw_line(graphics, pen, 0, 0, 10, 10) == 0);
  CHECK(draw_path(graphics, pen, path) == 0);
  CHECK(fill_path(graphics, brush, path) == 0);
  CHECK(add_arc(path, 0, 0, 10, 10, 0, 90) == 0);
  CHECK(add_bezier(path, 0, 0, 1, 1, 2, 2, 3, 3) == 0);
  CHECK(close_figure(path) == 0);
  CHECK(reset_clip(graphics) == 0 && reset_world(graphics) == 0);
  CHECK(rotate_world(graphics, 45.0f, 0) == 0);
  CHECK(translate_world(graphics, 1.0f, 2.0f, 0) == 0);
  CHECK(set_clip_path(graphics, path, 0) == 0);
  CHECK(set_wrap(attrs, 0, 0, 0) == 0);
  CHECK(set_interp(graphics, 1) == 0 && set_pixel(graphics, 1) == 0 &&
        set_smooth(graphics, 1) == 0);
  CHECK(set_align(format, 1) == 0 && set_flags(format, 1) == 0 &&
        set_line_align(format, 1) == 0 && set_trimming(format, 1) == 0);
  CHECK(set_text_render(graphics, 1) == 0);
  CHECK(save_image(bitmap, u"out.png", nullptr, nullptr) == 0);

  void* loaded = nullptr;
  CHECK(load_image(u"x.png", &loaded) == 0 && loaded != nullptr);
  w = h = 0;
  CHECK(get_width(loaded, &w) == 0 && w == 1);
  CHECK(get_height(loaded, &h) == 0 && h == 1);
  CHECK(dispose_image(loaded) == 0);
  CHECK(del_brush(brush) == 0 && dispose_attrs(attrs) == 0 &&
        del_graphics(graphics) == 0 && del_pen(pen) == 0 &&
        del_path(path) == 0 && del_format(format) == 0 &&
        del_font(font) == 0 && del_family(family) == 0);
  CHECK(dispose_image(bitmap) == 0);
  CHECK(create_bitmap(64, 32, 0, 0x26200Au, nullptr, &bitmap) == 0);
  CHECK(create_bitmap(0, 10, 0, 0x26200Au, nullptr, &bitmap) == 2);
  CHECK(create_bitmap(10, 10, 0, 0x26200Au, nullptr, nullptr) == 2);
  shutdown(token);
}

// ---- map_image with the file/gap fixture ---------------------------------

struct PalState {
  int map_calls = 0;
  int unmap_calls = 0;
};

void* pal_map(void* ctx, size_t size) {
  PalState* st = static_cast<PalState*>(ctx);
  ++st->map_calls;
  const size_t rounded = (size + 4095) & ~static_cast<size_t>(4095);
  void* p = nullptr;
  if (posix_memalign(&p, 4096, rounded == 0 ? 4096 : rounded) != 0) {
    return nullptr;
  }
  std::memset(p, 0, rounded == 0 ? 4096 : rounded);
  return p;
}

PcmStatus pal_protect(void* ctx, void* base, size_t size, uint32_t prot) {
  (void)ctx;
  if (base == nullptr || size == 0 || (size % 4096) != 0) {
    return PcmStatus::IoError;
  }
  if ((prot & 2u) != 0 && (prot & 4u) != 0) return PcmStatus::WxSection;
  return PcmStatus::Ok;
}

void pal_unmap(void* ctx, void* base, size_t size) {
  (void)size;
  ++static_cast<PalState*>(ctx)->unmap_calls;
  std::free(base);
}

void test_map_filegap(PcmShim* shim, const std::string& fixtures) {
  const std::vector<uint8_t> bytes = read_file(fixtures + "/filegap.pcm");
  CHECK(!bytes.empty());
  if (bytes.empty()) return;
  pcm::PcmPackage pkg;
  std::string err;
  CHECK_STATUS(pcm::parse_package(bytes.data(), bytes.size(), pkg, &err),
               PcmStatus::Ok);
  CHECK_STATUS(pcm::verify_package(bytes.data(), bytes.size(), pkg, &err),
               PcmStatus::Ok);
  if (pkg.images.empty()) return;
  PalState pal;
  pcm::PcmMemoryOps ops{};
  ops.map = &pal_map;
  ops.protect = &pal_protect;
  ops.unmap = &pal_unmap;
  ops.page_size = 4096;
  pcm::PcmLoadedImage img;
  CHECK_STATUS(
      pcm::map_image(pkg, 0, ops, &pal, &pcm::pcm_shim_resolve, shim, img, &err),
      PcmStatus::Ok);
  CHECK(img.base != 0);
  const pcm::PcmImage& image = pkg.images[0];
  CHECK(image.imports.size() == 8);
  size_t bound = 0;
  for (const pcm::PcmImport& imp : image.imports) {
    uint64_t want = 0;
    uint64_t got = 0;
    if (pcm::pcm_shim_resolve(shim, imp.key.c_str(), &want) != PcmStatus::Ok ||
        want == 0) {
      continue;
    }
    std::memcpy(&got, reinterpret_cast<const void*>(img.base + imp.iat_rva),
                sizeof(got));
    if (got == want) ++bound;
  }
  CHECK(bound == image.imports.size());
  CHECK_STATUS(pcm::unmap_image(img, ops, &pal), PcmStatus::Ok);
  CHECK(pal.unmap_calls == 1);
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 2) {
    std::fprintf(stderr, "usage: test_pcm_shim_fs FIXTURE_DIR\n");
    return 2;
  }
  HostState st;
  const PcmShimHost host = make_host(&st);
  static PcmShim shim{};
  CHECK(pcm::pcm_shim_init(nullptr, &host) == nullptr);
  CHECK(pcm::pcm_shim_init(&shim, &host) == &shim);
  CHECK(pcm::pcm_shim_count() >= 513);
  uint64_t addr = 0;
  CHECK_STATUS(pcm::pcm_shim_resolve(&shim, "kernel32!CreateFileW", &addr),
               PcmStatus::Ok);
  CHECK_STATUS(pcm::pcm_shim_resolve(&shim, "api-ms-win-core-synch-l1-2-0!WaitOnAddress",
                                     &addr),
               PcmStatus::Ok);
  CHECK_STATUS(pcm::pcm_shim_resolve(&shim, "bcryptprimitives!ProcessPrng", &addr),
               PcmStatus::Ok);
  test_file_apis(&shim, &st);
  test_gap_shims(&shim, &st);
  test_gdiplus(&shim);
  test_map_filegap(&shim, argv[1]);
  pcm::pcm_shim_shutdown(&shim);
  std::printf("%d checks, %d failures\n", g_checks, g_failures);
  return g_failures == 0 ? 0 : 1;
}

