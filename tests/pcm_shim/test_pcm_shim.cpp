// Host tests for the pcm/shim starter (Win32 + ViceHook shim table and
// resolver). No converted code is executed; all calls go to shim functions
// located through pcm_shim_resolve or GetProcAddress(vicehook, ...).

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

// ---- Small test callbacks -------------------------------------------------

int g_init_count = 0;
int g_after_exit = 0;
std::string g_exit_order;

void PCM_SHIM_ABI test_init_a() { ++g_init_count; }
void PCM_SHIM_ABI test_init_b() { ++g_init_count; }
int PCM_SHIM_ABI test_init_fail() { return 7; }
void PCM_SHIM_ABI test_exit_a() { g_exit_order += 'a'; }
void PCM_SHIM_ABI test_exit_b() { g_exit_order += 'b'; }
void PCM_SHIM_ABI fake_script() {}
void PCM_SHIM_ABI fake_script2() {}
void PCM_SHIM_ABI fake_key_handler(uint32_t, uint16_t, uint8_t, int32_t,
                                   int32_t, int32_t, int32_t) {}
void PCM_SHIM_ABI fake_key_handler2(uint32_t, uint16_t, uint8_t, int32_t,
                                    int32_t, int32_t, int32_t) {}

struct HandlerCtx {
  int calls = 0;
  std::string name;
  std::string json;
};

void PCM_SHIM_ABI test_event_handler(const char* name, const char* json,
                                     void* user) {
  HandlerCtx* h = static_cast<HandlerCtx*>(user);
  if (h == nullptr) return;
  ++h->calls;
  h->name = name != nullptr ? name : "";
  h->json = json != nullptr ? json : "";
}

struct HostState : memfs::State {
  int log_calls = 0;
  std::string last_log;
  uint64_t ticks = 1000;
  uint64_t perf = 5000;
  uint64_t wall_ms = 1700000000000ull;
  int sleep_calls = 0;
  uint32_t last_sleep = 0;
  int script_launch_calls = 0;
  pcm::PcmScriptMain last_script = nullptr;
  int native_calls = 0;
  uint64_t last_native_id = 0;
  int last_argc = 0;
  uint64_t last_arg0 = 0;
  uint64_t last_arg1 = 0;
  int native_exists_calls = 0;
  int thread_creates = 0;
  uint32_t thread_result = 0;
  int draw_rect_calls = 0;
  float rect_x = 0;
  float rect_y = 0;
  float rect_w = 0;
  float rect_h = 0;
  uint32_t rect_rgba = 0;
  int draw_text_calls = 0;
  std::string text;
  float text_x = 0;
  float text_y = 0;
  float text_size = 0;
  uint32_t text_rgba = 0;
  int text_align = 0;
  int text_width_calls = 0;
  int create_texture_calls = 0;
  int create_pixels_calls = 0;
  int draw_image_calls = 0;
  int notify_calls = 0;
  std::string last_notify;
  int pad_calls = 0;
  int block_calls = 0;
  uint32_t last_block = 0;
  int cursor_calls = 0;
  int key_state_calls = 0;
  int event_sub_calls = 0;
  int event_unsub_calls = 0;
  int event_emit_calls = 0;
  std::string last_event_name;
  std::string last_event_json;
  pcm::PcmEventHandler stored_handler = nullptr;
  void* stored_user = nullptr;
  int spawn_calls = 0;
  int last_spawn_kind = -1;
  uint64_t last_spawn_model = 0;
  float spawn_x = 0;
  float spawn_y = 0;
  float spawn_z = 0;
  float spawn_heading = 0;
  int32_t win_left = 10;
  int32_t win_top = 20;
  int32_t win_right = 330;
  int32_t win_bottom = 240;
  int32_t cursor_x = 100;
  int32_t cursor_y = 200;
  int random_calls = 0;
  uint8_t random_byte = 0xAB;
};

HostState* hs(void* ctx) { return static_cast<HostState*>(ctx); }

int host_random(void* ctx, void* out, size_t len) {
  HostState* s = hs(ctx);
  ++s->random_calls;
  if (out != nullptr) std::memset(out, s->random_byte, len);
  return 1;
}

void host_log(void* ctx, const char* text) {
  HostState* h = hs(ctx);
  ++h->log_calls;
  h->last_log = text != nullptr ? text : "";
}

uint64_t host_ticks(void* ctx) { return hs(ctx)->ticks; }
uint64_t host_perf(void* ctx) { return hs(ctx)->perf; }
uint64_t host_wall(void* ctx) { return hs(ctx)->wall_ms; }

void host_sleep(void* ctx, uint32_t ms) {
  HostState* h = hs(ctx);
  ++h->sleep_calls;
  h->last_sleep = ms;
}

uint64_t host_pid(void* ctx) {
  (void)ctx;
  return 4242;
}

void host_script_launch(void* ctx, pcm::PcmScriptMain main) {
  HostState* h = hs(ctx);
  ++h->script_launch_calls;
  h->last_script = main;
}

uint32_t PCM_SHIM_ABI test_thread_start(void* param) {
  int* counter = static_cast<int*>(param);
  if (counter != nullptr) ++*counter;
  return 5;
}

void* host_thread_create(void* ctx, pcm::PcmThreadStart start, void* param) {
  HostState* h = hs(ctx);
  ++h->thread_creates;
  h->thread_result = start(param);
  return reinterpret_cast<void*>(static_cast<uintptr_t>(0x77));
}

int host_native_exists(void* ctx, uint64_t id) {
  ++hs(ctx)->native_exists_calls;
  return id == 0x1234 ? 1 : 0;
}

int host_native_call(void* ctx, uint64_t id, const uint64_t* args, int argc,
                     uint64_t* out, int out_cap) {
  HostState* h = hs(ctx);
  ++h->native_calls;
  h->last_native_id = id;
  h->last_argc = argc;
  h->last_arg0 = argc > 0 ? args[0] : 0;
  h->last_arg1 = argc > 1 ? args[1] : 0;
  if (id == 0x1234 && argc == 2 && out_cap >= 2) {
    out[0] = args[0] + args[1];
    out[1] = 0xABCD;
    return 2;
  }
  return -1;
}

void host_draw_rect(void* ctx, float x, float y, float w, float h,
                    uint32_t rgba) {
  HostState* s = hs(ctx);
  ++s->draw_rect_calls;
  s->rect_x = x;
  s->rect_y = y;
  s->rect_w = w;
  s->rect_h = h;
  s->rect_rgba = rgba;
}

void host_draw_text(void* ctx, const char* utf8, float x, float y, float size,
                    uint32_t rgba, int align) {
  HostState* s = hs(ctx);
  ++s->draw_text_calls;
  s->text = utf8 != nullptr ? utf8 : "";
  s->text_x = x;
  s->text_y = y;
  s->text_size = size;
  s->text_rgba = rgba;
  s->text_align = align;
}

float host_text_width(void* ctx, const char* utf8, float size) {
  HostState* s = hs(ctx);
  ++s->text_width_calls;
  return static_cast<float>(std::strlen(utf8)) * size;
}

int host_create_texture(void* ctx, const char* utf8_path) {
  ++hs(ctx)->create_texture_calls;
  return (utf8_path != nullptr && std::strcmp(utf8_path, "ok.png") == 0) ? 7 : -1;
}

int host_create_pixels(void* ctx, const uint32_t* bgra, int w, int h) {
  (void)bgra;
  ++hs(ctx)->create_pixels_calls;
  return (w == 2 && h == 2) ? 9 : -1;
}

void host_draw_image(void* ctx, int texture, float x, float y, float w,
                     float h, float opacity) {
  HostState* s = hs(ctx);
  ++s->draw_image_calls;
  s->rect_x = static_cast<float>(texture);
  s->text_x = x;
  s->text_y = y;
  s->rect_w = w;
  s->rect_h = h;
  s->text_size = opacity;
}

void host_notify(void* ctx, const char* utf8) {
  HostState* s = hs(ctx);
  ++s->notify_calls;
  s->last_notify = utf8 != nullptr ? utf8 : "";
}

int host_pad_state(void* ctx, void* pad12) {
  ++hs(ctx)->pad_calls;
  const unsigned char raw[12] = {0x34, 0x12, 0x40, 0x80, 0x10, 0x00,
                                 0xF0, 0xFF, 0x01, 0x00, 0x02, 0x00};
  std::memcpy(pad12, raw, 12);
  return 1;
}

void host_block_input(void* ctx, uint32_t what) {
  HostState* s = hs(ctx);
  ++s->block_calls;
  s->last_block = what;
}

void host_window_rect(void* ctx, int32_t* l, int32_t* t, int32_t* r,
                      int32_t* b) {
  HostState* s = hs(ctx);
  if (l != nullptr) *l = s->win_left;
  if (t != nullptr) *t = s->win_top;
  if (r != nullptr) *r = s->win_right;
  if (b != nullptr) *b = s->win_bottom;
}

int host_cursor_pos(void* ctx, int32_t* x, int32_t* y) {
  HostState* s = hs(ctx);
  ++s->cursor_calls;
  if (x != nullptr) *x = s->cursor_x;
  if (y != nullptr) *y = s->cursor_y;
  return 1;
}

int host_key_state(void* ctx, int vk) {
  ++hs(ctx)->key_state_calls;
  return vk == 0x41 ? 0x8001 : 0;
}

int host_event_subscribe(void* ctx, const char* name, pcm::PcmEventHandler h,
                         void* user) {
  HostState* s = hs(ctx);
  ++s->event_sub_calls;
  s->stored_handler = h;
  s->stored_user = user;
  if (h != nullptr) h(name, "{\"n\":1}", user);
  return 42;
}

int host_event_unsubscribe(void* ctx, int token) {
  ++hs(ctx)->event_unsub_calls;
  return token == 42 ? 1 : 0;
}

int host_event_emit(void* ctx, const char* name, const char* json) {
  HostState* s = hs(ctx);
  ++s->event_emit_calls;
  s->last_event_name = name != nullptr ? name : "";
  s->last_event_json = json != nullptr ? json : "";
  return 1;
}

int host_spawn(void* ctx, int kind, uint64_t model, float x, float y, float z,
               float heading, void* out16) {
  HostState* s = hs(ctx);
  ++s->spawn_calls;
  s->last_spawn_kind = kind;
  s->last_spawn_model = model;
  s->spawn_x = x;
  s->spawn_y = y;
  s->spawn_z = z;
  s->spawn_heading = heading;
  if (model == 0) return 0;
  if (out16 != nullptr) {
    uint64_t vals[2] = {static_cast<uint64_t>(kind), model};
    std::memcpy(out16, vals, 16);
  }
  return 1;
}

PcmShimHost make_host(HostState* st) {
  PcmShimHost host;
  host.ctx = st;
  host.fs.ctx = static_cast<memfs::State*>(st);
  host.log = &host_log;
  host.ticks_ms = &host_ticks;
  host.performance_counter = &host_perf;
  host.performance_frequency = 1000000;
  host.wall_clock_ms = &host_wall;
  host.sleep_ms = &host_sleep;
  host.game_base = 0x500000000ull;
  host.module_path = "mods\\kerosene.asi";
  host.process_id = &host_pid;
  host.script_launch = &host_script_launch;
  host.thread_create = &host_thread_create;
  host.native_exists = &host_native_exists;
  host.native_call = &host_native_call;
  host.draw_rect = &host_draw_rect;
  host.draw_text = &host_draw_text;
  host.text_width = &host_text_width;
  host.create_texture = &host_create_texture;
  host.create_texture_from_pixels = &host_create_pixels;
  host.draw_image = &host_draw_image;
  host.show_notification = &host_notify;
  host.get_pad_state = &host_pad_state;
  host.block_input = &host_block_input;
  host.window_rect = &host_window_rect;
  host.cursor_pos = &host_cursor_pos;
  host.key_state = &host_key_state;
  host.event_subscribe = &host_event_subscribe;
  host.event_unsubscribe = &host_event_unsubscribe;
  host.event_emit = &host_event_emit;
  host.spawn_entity = &host_spawn;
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

// ---- Resolved function pointer types --------------------------------------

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
using SetLastErrorFn = void (PCM_SHIM_ABI*)(uint32_t);
using EncodePointerFn = void* (PCM_SHIM_ABI*)(void*);
using DecodePointerFn = void* (PCM_SHIM_ABI*)(void*);
using GetSystemInfoFn = void (PCM_SHIM_ABI*)(void*);
using HeapAllocFn = void* (PCM_SHIM_ABI*)(void*, uint32_t, size_t);
using HeapFreeFn = int32_t (PCM_SHIM_ABI*)(void*, uint32_t, void*);
using HeapReAllocFn = void* (PCM_SHIM_ABI*)(void*, uint32_t, void*, size_t);
using HeapSizeFn = size_t (PCM_SHIM_ABI*)(void*, uint32_t, const void*);
using VirtualAllocFn = void* (PCM_SHIM_ABI*)(void*, size_t, uint32_t, uint32_t);
using VirtualFreeFn = int32_t (PCM_SHIM_ABI*)(void*, size_t, uint32_t);
using VirtualProtectFn = int32_t (PCM_SHIM_ABI*)(void*, size_t, uint32_t,
                                                 uint32_t*);
using VirtualQueryFn = size_t (PCM_SHIM_ABI*)(const void*, void*, size_t);
using GlobalAllocFn = void* (PCM_SHIM_ABI*)(uint32_t, size_t);
using GlobalFreeFn = void* (PCM_SHIM_ABI*)(void*);
using GlobalLockFn = void* (PCM_SHIM_ABI*)(void*);
using GlobalUnlockFn = int32_t (PCM_SHIM_ABI*)(void*);
using GlobalSizeFn = size_t (PCM_SHIM_ABI*)(void*);
using TlsAllocFn = uint32_t (PCM_SHIM_ABI*)();
using TlsSetFn = int32_t (PCM_SHIM_ABI*)(uint32_t, void*);
using TlsGetFn = void* (PCM_SHIM_ABI*)(uint32_t);
using TlsFreeFn = int32_t (PCM_SHIM_ABI*)(uint32_t);
using MultiByteFn = int32_t (PCM_SHIM_ABI*)(uint32_t, uint32_t, const char*,
                                            int32_t, char16_t*, int32_t);
using WideCharFn = int32_t (PCM_SHIM_ABI*)(uint32_t, uint32_t, const char16_t*,
                                           int32_t, char*, int32_t, const char*,
                                           int32_t*);
using GetTickCount64Fn = uint64_t (PCM_SHIM_ABI*)();
using QpcFn = int32_t (PCM_SHIM_ABI*)(int64_t*);
using QpfFn = int32_t (PCM_SHIM_ABI*)(int64_t*);
using GetFileTimeFn = void (PCM_SHIM_ABI*)(void*);
using GetLocalTimeFn = void (PCM_SHIM_ABI*)(void*);
using CreateEventFn = void* (PCM_SHIM_ABI*)(void*, int32_t, int32_t,
                                            const char16_t*);
using SetEventFn = int32_t (PCM_SHIM_ABI*)(void*);
using ResetEventFn = int32_t (PCM_SHIM_ABI*)(void*);
using WaitSingleFn = uint32_t (PCM_SHIM_ABI*)(void*, uint32_t);
using WaitMultipleFn = uint32_t (PCM_SHIM_ABI*)(uint32_t, void* const*,
                                                int32_t, uint32_t);
using CreateMutexFn = void* (PCM_SHIM_ABI*)(void*, int32_t, const char16_t*);
using ReleaseMutexFn = int32_t (PCM_SHIM_ABI*)(void*);
using CreateTimerFn = void* (PCM_SHIM_ABI*)(void*, const char16_t*, uint32_t,
                                            uint32_t);
using SetTimerFn = int32_t (PCM_SHIM_ABI*)(void*, const int64_t*, int32_t, void*,
                                           void*, int32_t);
using CloseHandleFn = int32_t (PCM_SHIM_ABI*)(void*);
using GetModuleHandleWFn = void* (PCM_SHIM_ABI*)(const char16_t*);
using LoadLibraryWFn = void* (PCM_SHIM_ABI*)(const char16_t*);
using GetModuleFileNameWFn = uint32_t (PCM_SHIM_ABI*)(void*, char16_t*,
                                                      uint32_t);
using GetProcAddressFn = void* (PCM_SHIM_ABI*)(void*, const char*);
using GetCommandLineAFn = char* (PCM_SHIM_ABI*)();
using GetEnvWFn = uint32_t (PCM_SHIM_ABI*)(const char16_t*, char16_t*, uint32_t);
using ReadProcessMemoryFn = int32_t (PCM_SHIM_ABI*)(void*, const void*, void*,
                                                    size_t, size_t*);
using CompareStringWFn = int32_t (PCM_SHIM_ABI*)(uint32_t, uint32_t,
                                                 const char16_t*, int32_t,
                                                 const char16_t*, int32_t);
using CpInfoFn = int32_t (PCM_SHIM_ABI*)(uint32_t, void*);
using GetAcpFn = uint32_t (PCM_SHIM_ABI*)();
using CreateThreadFn = void* (PCM_SHIM_ABI*)(void*, size_t,
                                             pcm::PcmThreadStart, void*, uint32_t,
                                             uint32_t*);
using SleepFn = void (PCM_SHIM_ABI*)(uint32_t);
using GetClientRectFn = int32_t (PCM_SHIM_ABI*)(void*, void*);
using GetWindowRectFn = int32_t (PCM_SHIM_ABI*)(void*, void*);
using GetCursorPosFn = int32_t (PCM_SHIM_ABI*)(void*);
using GetSystemMetricsFn = int32_t (PCM_SHIM_ABI*)(int32_t);
using GetAsyncKeyStateFn = int16_t (PCM_SHIM_ABI*)(int32_t);
using GetForegroundWindowFn = void* (PCM_SHIM_ABI*)();
using IsWindowFn = int32_t (PCM_SHIM_ABI*)(void*);
using GetWindowThreadPidFn = uint32_t (PCM_SHIM_ABI*)(void*, uint32_t*);
using GetDpiFn = uint32_t (PCM_SHIM_ABI*)();
using RegOpenKeyExAFn = int32_t (PCM_SHIM_ABI*)(void*, const char*, uint32_t,
                                                uint32_t, void**);
using WaveOutOpenFn = int32_t (PCM_SHIM_ABI*)(void**, uint32_t, void*, uint64_t,
                                              uint64_t, uint32_t);
using XInputGetStateFn = int32_t (PCM_SHIM_ABI*)(uint32_t, void*);
using ShGetKnownFolderPathFn = int32_t (PCM_SHIM_ABI*)(const void*, uint32_t,
                                                       void*, char16_t**);
using MallocFn = void* (PCM_SHIM_ABI*)(size_t);
using CallocFn = void* (PCM_SHIM_ABI*)(size_t, size_t);
using ReallocFn = void* (PCM_SHIM_ABI*)(void*, size_t);
using FreeFn = void (PCM_SHIM_ABI*)(void*);
using AlignedMallocFn = void* (PCM_SHIM_ABI*)(size_t, size_t);
using MemcpyFn = void* (PCM_SHIM_ABI*)(void*, const void*, size_t);
using MemsetFn = void* (PCM_SHIM_ABI*)(void*, int, size_t);
using StrlenFn = size_t (PCM_SHIM_ABI*)(const char*);
using StrcmpFn = int32_t (PCM_SHIM_ABI*)(const char*, const char*);
using StrchrFn = char* (PCM_SHIM_ABI*)(const char*, int);
using WcsicmpFn = int32_t (PCM_SHIM_ABI*)(const char16_t*, const char16_t*);
using SinFFn = float (PCM_SHIM_ABI*)(float);
using CosFFn = float (PCM_SHIM_ABI*)(float);
using PowFFn = float (PCM_SHIM_ABI*)(float, float);
using FmodFFn = float (PCM_SHIM_ABI*)(float, float);
using RoundFFn = float (PCM_SHIM_ABI*)(float);
using HypotFFn = float (PCM_SHIM_ABI*)(float, float);
using AtofFn = double (PCM_SHIM_ABI*)(const char*);
using AtoiFn = int32_t (PCM_SHIM_ABI*)(const char*);
using SrandFn = void (PCM_SHIM_ABI*)(uint32_t);
using RandFn = int32_t (PCM_SHIM_ABI*)();
using InittermFn = void (PCM_SHIM_ABI*)(void**, void**);
using InittermEFn = int32_t (PCM_SHIM_ABI*)(void**, void**);
using AtexitFn = int32_t (PCM_SHIM_ABI*)(pcm::PcmExitHandler);
using OnexitFn = int32_t (PCM_SHIM_ABI*)(void*, pcm::PcmExitHandler);
using ExecuteOnexitFn = int32_t (PCM_SHIM_ABI*)(void*);
using CexitFn = void (PCM_SHIM_ABI*)();
using ExitFn = void (PCM_SHIM_ABI*)(int32_t);
using DestroyListFn = void (PCM_SHIM_ABI*)(void*);

using ScriptRegisterFn = void (PCM_SHIM_ABI*)(void*, pcm::PcmScriptMain);
using ScriptUnregisterFn = void (PCM_SHIM_ABI*)(void*);
using ScriptWaitFn = void (PCM_SHIM_ABI*)(uint32_t);
using NativeInitFn = void (PCM_SHIM_ABI*)(uint64_t);
using NativePushFn = void (PCM_SHIM_ABI*)(uint64_t);
using NativeCallFn = uint64_t* (PCM_SHIM_ABI*)();
using NativeExistsFn = int32_t (PCM_SHIM_ABI*)(uint64_t);
using KeyHandlerFn = void (PCM_SHIM_ABI*)(pcm::PcmKeyboardHandler);
using BlockInputFn = void (PCM_SHIM_ABI*)(uint32_t);
using BlockKeyFn = void (PCM_SHIM_ABI*)(int32_t);
using KeyToTextFn = int32_t (PCM_SHIM_ABI*)(uint32_t, char*, int32_t);
using PadStateFn = int32_t (PCM_SHIM_ABI*)(void*);
using PadKindFn = int32_t (PCM_SHIM_ABI*)();
using MouseStateFn = int32_t (PCM_SHIM_ABI*)(void*);
using DrawRectFn = void (PCM_SHIM_ABI*)(float, float, float, float, uint32_t);
using DrawTextFn = void (PCM_SHIM_ABI*)(const char*, float, float, float,
                                        uint32_t, int32_t);
using DrawTextFontFn = void (PCM_SHIM_ABI*)(const char*, float, float, float,
                                            uint32_t, int32_t, int32_t);
using GetTextWidthFn = float (PCM_SHIM_ABI*)(const char*, float);
using CreateTextureFn = int32_t (PCM_SHIM_ABI*)(const char*);
using CreatePixelsFn = int32_t (PCM_SHIM_ABI*)(const uint32_t*, int32_t,
                                               int32_t);
using SetPixelsFn = int32_t (PCM_SHIM_ABI*)(int32_t, const uint32_t*, int32_t,
                                            int32_t);
using DrawImageFn = void (PCM_SHIM_ABI*)(int32_t, float, float, float, float,
                                         float);
using NotifyFn = void (PCM_SHIM_ABI*)(const char*);
using GetGameVersionFn = uint32_t (PCM_SHIM_ABI*)();
using GetVersionFn = uint32_t (PCM_SHIM_ABI*)();
using TextOutFn = int32_t (PCM_SHIM_ABI*)(char*, int32_t);
using GetHookFeatureFn = int32_t (PCM_SHIM_ABI*)(const char*);
using StoryKnownFn = bool (PCM_SHIM_ABI*)();
using GameInViewFn = int32_t (PCM_SHIM_ABI*)();
using LogLineFn = void (PCM_SHIM_ABI*)(const char*);
using GetGameBaseFn = void* (PCM_SHIM_ABI*)();

struct PcmVec3 {
  float x;
  float y;
  float z;
  float w;
};
struct PcmEntity {
  uint64_t a;
  uint64_t b;
};
using SpawnObjFn = int32_t (PCM_SHIM_ABI*)(uint64_t, PcmVec3, PcmEntity*);
using SpawnVehFn = int32_t (PCM_SHIM_ABI*)(uint64_t, PcmVec3, float,
                                           PcmEntity*);
using EventSubscribeFn = int32_t (PCM_SHIM_ABI*)(void*, const char*,
                                                 pcm::PcmEventHandler, void*);
using EventUnsubscribeFn = int32_t (PCM_SHIM_ABI*)(int32_t);
using EventEmitFn = int32_t (PCM_SHIM_ABI*)(const char*, const char*);

// ---- Mock PAL for map_image -----------------------------------------------

struct PalState {
  uint32_t page_size = 4096;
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

// ---- Test groups ----------------------------------------------------------

void test_table_and_resolver(PcmShim* shim) {
  CHECK(pcm::pcm_shim_count() > 300);
  CHECK(std::strcmp(pcm::pcm_shim_key(0), "ucrtbase!malloc") == 0);
  CHECK(pcm::pcm_shim_key(pcm::pcm_shim_count()) == nullptr);

  uint64_t addr = 0;
  uint64_t addr2 = 0;
  CHECK_STATUS(pcm::pcm_shim_resolve(shim, "kernel32!VirtualAlloc", &addr),
               PcmStatus::Ok);
  CHECK(addr != 0);
  CHECK_STATUS(pcm::pcm_shim_resolve(shim, "KERNEL32!virtualalloc", &addr2),
               PcmStatus::Ok);
  CHECK(addr == addr2);
  CHECK_STATUS(pcm::pcm_shim_resolve(shim, "kernelbase!VirtualAlloc", &addr2),
               PcmStatus::Ok);
  CHECK(addr == addr2);
  CHECK_STATUS(pcm::pcm_shim_resolve(shim, "kernel32!GetLastError", &addr),
               PcmStatus::Ok);
  CHECK_STATUS(pcm::pcm_shim_resolve(shim, "kernelbase!GetLastError", &addr2),
               PcmStatus::Ok);
  CHECK(addr == addr2);
  CHECK_STATUS(pcm::pcm_shim_resolve(shim, "api-ms-win-crt-string-l1-1-0!strlen",
                                     &addr),
               PcmStatus::Ok);
  CHECK_STATUS(pcm::pcm_shim_resolve(shim, "ucrtbase!strlen", &addr2),
               PcmStatus::Ok);
  CHECK(addr == addr2);
  CHECK_STATUS(pcm::pcm_shim_resolve(shim, "msvcrt!strlen", &addr2),
               PcmStatus::Ok);
  CHECK(addr == addr2);
  CHECK_STATUS(pcm::pcm_shim_resolve(shim, "api-ms-win-crt-heap-l1-1-0!malloc",
                                     &addr),
               PcmStatus::Ok);
  CHECK(addr != 0);
  CHECK_STATUS(pcm::pcm_shim_resolve(shim, "api-ms-win-crt-math-l1-1-0!powf",
                                     &addr),
               PcmStatus::Ok);
  CHECK_STATUS(pcm::pcm_shim_resolve(shim, "vcruntime140!memcpy", &addr),
               PcmStatus::Ok);
  CHECK_STATUS(pcm::pcm_shim_resolve(shim, "vicehook!drawRect", &addr),
               PcmStatus::Ok);
  CHECK_STATUS(pcm::pcm_shim_resolve(shim, "VICEHOOK!DRAWRECT", &addr2),
               PcmStatus::Ok);
  CHECK(addr == addr2);

  // Unknown names and uncovered gap imports fail closed with a zero address.
  addr = 0x1234;
  CHECK_STATUS(pcm::pcm_shim_resolve(shim, "kernel32!TotallyFakeApi", &addr),
               PcmStatus::UnknownImport);
  CHECK(addr == 0);
  CHECK_STATUS(pcm::pcm_shim_resolve(shim, "kernel32!CreatePipe", &addr),
               PcmStatus::UnknownImport);
  CHECK_STATUS(pcm::pcm_shim_resolve(shim, "api-ms-win-crt-math-l1-1-0!sin2f",
                                     &addr),
               PcmStatus::UnknownImport);
  CHECK_STATUS(pcm::pcm_shim_resolve(shim, "kernelbase!TotallyFakeBaseApi",
                                     &addr),
               PcmStatus::UnknownImport);
  CHECK_STATUS(pcm::pcm_shim_resolve(shim, "vicehook!Nope", &addr),
               PcmStatus::UnknownImport);
  CHECK_STATUS(pcm::pcm_shim_resolve(shim, "no-bang", &addr),
               PcmStatus::UnknownImport);
  CHECK_STATUS(pcm::pcm_shim_resolve(shim, "", &addr), PcmStatus::UnknownImport);
  CHECK_STATUS(pcm::pcm_shim_resolve(shim, nullptr, &addr),
               PcmStatus::NullArgument);
  CHECK_STATUS(pcm::pcm_shim_resolve(shim, "kernel32!VirtualAlloc", nullptr),
               PcmStatus::NullArgument);
  CHECK_STATUS(pcm::pcm_shim_resolve(nullptr, "kernel32!VirtualAlloc", &addr),
               PcmStatus::NullArgument);
  PcmShim uninit{};
  CHECK_STATUS(pcm::pcm_shim_resolve(&uninit, "kernel32!VirtualAlloc", &addr),
               PcmStatus::Internal);

  CHECK(pcm::pcm_shim_has("KERNEL32!VirtualAlloc"));
  CHECK(pcm::pcm_shim_has("api-ms-win-crt-runtime-l1-1-0!_initterm"));
  CHECK(!pcm::pcm_shim_has("kernel32!TotallyFakeApi"));
  CHECK(!pcm::pcm_shim_has(nullptr));
  CHECK(!pcm::pcm_shim_has(""));

  // Every table key must resolve to a non-zero address.
  const size_t count = pcm::pcm_shim_count();
  size_t ok = 0;
  for (size_t i = 0; i < count; ++i) {
    const char* key = pcm::pcm_shim_key(i);
    uint64_t a = 0;
    if (key != nullptr &&
        pcm::pcm_shim_resolve(shim, key, &a) == PcmStatus::Ok && a != 0) {
      ++ok;
    }
  }
  CHECK(ok == count);
}

void test_map_good_with_shim(PcmShim* shim, const std::string& fixtures) {
  const std::vector<uint8_t> bytes = read_file(fixtures + "/good.pcm");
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
  CHECK_STATUS(pcm::map_image(pkg, 0, ops, &pal, &pcm::pcm_shim_resolve, shim,
                              img, &err),
               PcmStatus::Ok);
  CHECK(img.base != 0);
  CHECK(pkg.images[0].imports.size() == 2);
  if (pkg.images[0].imports.size() == 2) {
    const pcm::PcmImport& a = pkg.images[0].imports[0];
    const pcm::PcmImport& b = pkg.images[0].imports[1];
    CHECK(a.key == "kernel32!VirtualAlloc");
    CHECK(b.key == "kernel32!GetLastError");
    uint64_t want_a = 0;
    uint64_t want_b = 0;
    CHECK_STATUS(pcm::pcm_shim_resolve(shim, a.key.c_str(), &want_a),
                 PcmStatus::Ok);
    CHECK_STATUS(pcm::pcm_shim_resolve(shim, b.key.c_str(), &want_b),
                 PcmStatus::Ok);
    uint64_t got_a = 0;
    uint64_t got_b = 0;
    std::memcpy(&got_a,
                reinterpret_cast<const void*>(img.base + a.iat_rva),
                sizeof(got_a));
    std::memcpy(&got_b,
                reinterpret_cast<const void*>(img.base + b.iat_rva),
                sizeof(got_b));
    CHECK(got_a != 0 && got_a == want_a);
    CHECK(got_b != 0 && got_b == want_b);
  }
  CHECK_STATUS(pcm::unmap_image(img, ops, &pal), PcmStatus::Ok);
  CHECK(pal.unmap_calls == 1);

  // The gap fixture is marked not loadable (its import is an unknown gap),
  // so map_image rejects it before import binding.
  const std::vector<uint8_t> gap = read_file(fixtures + "/gap.pcm");
  CHECK(!gap.empty());
  if (!gap.empty()) {
    pcm::PcmPackage gap_pkg;
    CHECK_STATUS(pcm::parse_package(gap.data(), gap.size(), gap_pkg, &err),
                 PcmStatus::Ok);
    PalState gpal;
    pcm::PcmLoadedImage gimg;
    CHECK_STATUS(pcm::map_image(gap_pkg, 0, ops, &gpal,
                                &pcm::pcm_shim_resolve, shim, gimg, &err),
                 PcmStatus::NotLoadable);
    CHECK(gpal.unmap_calls == 0);
  }
}

void test_kernel_and_memory(PcmShim* shim) {
  auto set_error = resolve_fn<SetLastErrorFn>(shim, "kernel32!SetLastError");
  auto get_error = resolve_fn<GetLastErrorFn>(shim, "kernel32!GetLastError");
  auto encode = resolve_fn<EncodePointerFn>(shim, "kernel32!EncodePointer");
  auto decode = resolve_fn<DecodePointerFn>(shim, "kernel32!DecodePointer");
  auto sysinfo = resolve_fn<GetSystemInfoFn>(shim, "kernel32!GetSystemInfo");
  if (set_error && get_error) {
    set_error(1234);
    CHECK(get_error() == 1234);
  }
  if (encode && decode) {
    int local = 0;
    void* enc = encode(&local);
    CHECK(enc != &local);
    CHECK(decode(enc) == &local);
  }
  if (sysinfo) {
    uint8_t raw[64];
    std::memset(raw, 0xAA, sizeof(raw));
    sysinfo(raw);
    uint32_t oem = 0, page = 0, procs = 0, gran = 0;
    uint64_t mask = 0;
    std::memcpy(&oem, raw + 0, 4);
    std::memcpy(&page, raw + 4, 4);
    std::memcpy(&mask, raw + 24, 8);
    std::memcpy(&procs, raw + 32, 4);
    std::memcpy(&gran, raw + 40, 4);
    CHECK(oem == 9);
    CHECK(page == 4096);
    CHECK(mask == 1);
    CHECK(procs == 1);
    CHECK(gran == 65536);
    CHECK(raw[48] == 0xAA);  // no write past 48 bytes
  }

  auto heap_alloc = resolve_fn<HeapAllocFn>(shim, "kernel32!HeapAlloc");
  auto heap_free = resolve_fn<HeapFreeFn>(shim, "kernel32!HeapFree");
  auto heap_realloc = resolve_fn<HeapReAllocFn>(shim, "kernel32!HeapReAlloc");
  auto heap_size = resolve_fn<HeapSizeFn>(shim, "kernel32!HeapSize");
  if (heap_alloc && heap_free && heap_realloc && heap_size) {
    uint8_t* p = static_cast<uint8_t*>(heap_alloc(nullptr, 0, 16));
    CHECK(p != nullptr);
    if (p != nullptr) {
      bool zeroed = true;
      for (int i = 0; i < 16; ++i) zeroed = zeroed && p[i] == 0;
      CHECK(zeroed);
      for (int i = 0; i < 16; ++i) p[i] = static_cast<uint8_t>(i + 1);
      CHECK(heap_size(nullptr, 0, p) == 16);
      p = static_cast<uint8_t*>(heap_realloc(nullptr, 0, p, 32));
      CHECK(p != nullptr);
      if (p != nullptr) {
        CHECK(heap_size(nullptr, 0, p) == 32);
        CHECK(p[0] == 1 && p[15] == 16 && p[16] == 0);
        CHECK(heap_free(nullptr, 0, p) == 1);
      }
    }
    CHECK(heap_free(nullptr, 0, nullptr) == 1);
    int not_heap = 0;
    CHECK(heap_free(nullptr, 0, &not_heap) == 0);
  }

  auto valloc = resolve_fn<VirtualAllocFn>(shim, "kernel32!VirtualAlloc");
  auto vfree = resolve_fn<VirtualFreeFn>(shim, "kernel32!VirtualFree");
  auto vprotect =
      resolve_fn<VirtualProtectFn>(shim, "kernel32!VirtualProtect");
  auto vquery = resolve_fn<VirtualQueryFn>(shim, "kernel32!VirtualQuery");
  if (valloc && vfree && vprotect && vquery) {
    uint8_t* p = static_cast<uint8_t*>(valloc(nullptr, 5000, 0x3000, 0x04));
    CHECK(p != nullptr);
    if (p != nullptr) {
      CHECK((reinterpret_cast<uintptr_t>(p) % 4096) == 0);
      CHECK(p[0] == 0 && p[4999] == 0 && p[8191] == 0);
      p[100] = 0x5A;
      uint32_t old = 0;
      CHECK(vprotect(p, 5000, 0x02, &old) == 1);
      CHECK(old == 0x04);
      uint8_t mbi[48];
      std::memset(mbi, 0xCC, sizeof(mbi));
      CHECK(vquery(p + 100, mbi, sizeof(mbi)) == 48);
      uintptr_t base = 0;
      uint64_t region = 0;
      uint32_t state = 0;
      std::memcpy(&base, mbi + 0, sizeof(base));
      std::memcpy(&region, mbi + 24, sizeof(region));
      std::memcpy(&state, mbi + 32, sizeof(state));
      CHECK(base == reinterpret_cast<uintptr_t>(p));
      CHECK(region == 4096);
      CHECK(state == 0x1000);
      CHECK(vfree(p + 100, 100, 0x4000) == 1);  // MEM_DECOMMIT zeroes pages
      CHECK(p[100] == 0);
      CHECK(vfree(p, 0, 0x8000) == 1);  // MEM_RELEASE
    }
    CHECK(valloc(nullptr, 0, 0x3000, 0x04) == nullptr);
  }

  auto galloc = resolve_fn<GlobalAllocFn>(shim, "kernel32!GlobalAlloc");
  auto gfree = resolve_fn<GlobalFreeFn>(shim, "kernel32!GlobalFree");
  auto glock = resolve_fn<GlobalLockFn>(shim, "kernel32!GlobalLock");
  auto gunlock = resolve_fn<GlobalUnlockFn>(shim, "kernel32!GlobalUnlock");
  auto gsize = resolve_fn<GlobalSizeFn>(shim, "kernel32!GlobalSize");
  if (galloc && gfree && glock && gunlock && gsize) {
    void* g = galloc(0x40, 24);
    CHECK(g != nullptr);
    if (g != nullptr) {
      CHECK(glock(g) == g);
      CHECK(gsize(g) == 24);
      CHECK(gunlock(g) == 1);
      CHECK(gfree(g) == nullptr);
    }
  }

  auto tls_alloc = resolve_fn<TlsAllocFn>(shim, "kernel32!TlsAlloc");
  auto tls_set = resolve_fn<TlsSetFn>(shim, "kernel32!TlsSetValue");
  auto tls_get = resolve_fn<TlsGetFn>(shim, "kernel32!TlsGetValue");
  auto tls_free = resolve_fn<TlsFreeFn>(shim, "kernel32!TlsFree");
  if (tls_alloc && tls_set && tls_get && tls_free) {
    uint32_t i0 = tls_alloc();
    uint32_t i1 = tls_alloc();
    CHECK(i0 < 64 && i1 < 64 && i0 != i1);
    if (i0 < 64 && i1 < 64) {
      int local = 0;
      CHECK(tls_get(i0) == nullptr);
      CHECK(tls_set(i0, &local) == 1);
      CHECK(tls_get(i0) == &local);
      CHECK(tls_get(i1) == nullptr);
      CHECK(tls_free(i0) == 1);
      CHECK(tls_free(i0) == 0);
      CHECK(tls_free(i1) == 1);
    }
  }
}

void test_strings_and_time(PcmShim* shim, HostState* st) {
  auto mb = resolve_fn<MultiByteFn>(shim, "kernel32!MultiByteToWideChar");
  auto wc = resolve_fn<WideCharFn>(shim, "kernel32!WideCharToMultiByte");
  auto set_error = resolve_fn<SetLastErrorFn>(shim, "kernel32!SetLastError");
  auto get_error = resolve_fn<GetLastErrorFn>(shim, "kernel32!GetLastError");
  if (mb && wc && set_error && get_error) {
    char16_t wbuf[64];
    char out[64];
    CHECK(mb(65001, 0, "abc", -1, wbuf, 64) == 4);
    CHECK(wbuf[0] == u'a' && wbuf[1] == u'b' && wbuf[2] == u'c' &&
          wbuf[3] == 0);
    CHECK(wc(65001, 0, u"abc", -1, out, 64, nullptr, nullptr) == 4);
    CHECK(std::strcmp(out, "abc") == 0);

    const char* utf8 = "h\xC3\xA9llo \xE2\x86\x92 \xF0\x9F\x98\x80";
    const int32_t wlen = mb(65001, 0, utf8, -1, nullptr, 0);
    CHECK(wlen == 11);
    CHECK(mb(65001, 0, utf8, -1, wbuf, 64) == wlen);
    const int32_t blen = wc(65001, 0, wbuf, -1, nullptr, 0, nullptr, nullptr);
    CHECK(blen == static_cast<int32_t>(std::strlen(utf8)) + 1);
    CHECK(wc(65001, 0, wbuf, -1, out, 64, nullptr, nullptr) == blen);
    CHECK(std::strcmp(out, utf8) == 0);

    // Buffer too small: 0 and ERROR_INSUFFICIENT_BUFFER.
    set_error(0);
    CHECK(wc(65001, 0, wbuf, -1, out, 3, nullptr, nullptr) == 0);
    CHECK(get_error() == 122);
    set_error(0);
    CHECK(mb(65001, 0, utf8, -1, wbuf, 3) == 0);
    CHECK(get_error() == 122);

    // Invalid UTF-8: 0 and ERROR_INVALID_DATA.
    set_error(0);
    CHECK(mb(65001, 0, "\xFF", 1, wbuf, 64) == 0);
    CHECK(get_error() == 13);
    CHECK(mb(65001, 0, "\xC3", 1, wbuf, 64) == 0);

    // Code page 437 maps single bytes to U+0000..U+00FF here.
    CHECK(mb(437, 0, "\xE9", 1, wbuf, 64) == 1);
    CHECK(wbuf[0] == 0x00E9);
    int32_t used_default = 0;
    const char16_t euro = 0x20AC;
    CHECK(wc(437, 0, &euro, 1, out, 64, nullptr, &used_default) == 1);
    CHECK(out[0] == '?');
    CHECK(used_default == 1);
    const char16_t eacute = 0x00E9;
    CHECK(wc(437, 0, &eacute, 1, out, 64, nullptr, nullptr) == 1);
    CHECK(static_cast<unsigned char>(out[0]) == 0xE9);

    // Unpaired surrogate uses the fallback character.
    const char16_t lone = 0xD800;
    used_default = 0;
    CHECK(wc(65001, 0, &lone, 1, out, 64, "!", &used_default) == 1);
    CHECK(out[0] == '!');
    CHECK(used_default == 1);
  }

  auto cmp = resolve_fn<CompareStringWFn>(shim, "kernel32!CompareStringW");
  if (cmp) {
    CHECK(cmp(0x409, 1, u"AbC", 3, u"aBc", 3) == 2);
    CHECK(cmp(0x409, 0, u"AbC", 3, u"aBc", 3) == 1);
    CHECK(cmp(0x409, 0, u"abc", -1, u"abc", -1) == 2);
    CHECK(cmp(0x409, 0, u"abd", 3, u"abc", 3) == 3);
  }
  auto get_acp = resolve_fn<GetAcpFn>(shim, "kernel32!GetACP");
  auto cp_info = resolve_fn<CpInfoFn>(shim, "kernel32!GetCPInfo");
  if (get_acp) CHECK(get_acp() == 65001);
  if (cp_info) {
    uint8_t info[20];
    std::memset(info, 0xAA, sizeof(info));
    CHECK(cp_info(65001, info) == 1);
    uint32_t max_char = 0;
    std::memcpy(&max_char, info, 4);
    CHECK(max_char == 4);
    CHECK(info[4] == '?');
    CHECK(info[20 - 1] == 0);
  }

  auto wcsicmp = resolve_fn<WcsicmpFn>(shim, "ucrtbase!_wcsicmp");
  auto strlen_fn =
      resolve_fn<StrlenFn>(shim, "api-ms-win-crt-string-l1-1-0!strlen");
  auto strcmp_fn = resolve_fn<StrcmpFn>(shim, "ucrtbase!strcmp");
  auto strchr_fn = resolve_fn<StrchrFn>(shim, "ucrtbase!strchr");
  if (wcsicmp) {
    CHECK(wcsicmp(u"ViceHook.dll", u"vicehook.DLL") == 0);
    CHECK(wcsicmp(u"a", u"b") < 0);
  }
  if (strlen_fn) CHECK(strlen_fn("hello") == 5);
  if (strcmp_fn) {
    CHECK(strcmp_fn("a", "a") == 0);
    CHECK(strcmp_fn("a", "b") < 0);
  }
  if (strchr_fn) CHECK(std::strcmp(strchr_fn("abc", 'b'), "bc") == 0);

  auto tick64 = resolve_fn<GetTickCount64Fn>(shim, "kernel32!GetTickCount64");
  auto qpc = resolve_fn<QpcFn>(shim, "kernel32!QueryPerformanceCounter");
  auto qpf = resolve_fn<QpfFn>(shim, "kernel32!QueryPerformanceFrequency");
  auto filetime =
      resolve_fn<GetFileTimeFn>(shim, "kernel32!GetSystemTimeAsFileTime");
  auto localtime = resolve_fn<GetLocalTimeFn>(shim, "kernel32!GetLocalTime");
  if (tick64) {
    st->ticks = 123456;
    CHECK(tick64() == 123456);
  }
  if (qpc && qpf) {
    int64_t c = 0, f = 0;
    st->perf = 777;
    CHECK(qpc(&c) == 1 && c == 777);
    CHECK(qpf(&f) == 1 && f == 1000000);
    CHECK(qpc(nullptr) == 0);
  }
  if (filetime) {
    uint32_t lo = 0, hi = 0;
    uint8_t raw[8];
    filetime(raw);
    std::memcpy(&lo, raw, 4);
    std::memcpy(&hi, raw + 4, 4);
    const uint64_t want =
        1700000000000ull * 10000ull + 116444736000000000ull;
    CHECK(((static_cast<uint64_t>(hi) << 32) | lo) == want);
  }
  if (localtime) {
    uint8_t raw[16];
    st->wall_ms = 1700000000000ull;
    localtime(raw);
    uint16_t v[8];
    std::memcpy(v, raw, sizeof(v));
    CHECK(v[0] == 2023);
    CHECK(v[1] == 11);
    CHECK(v[2] == 2);  // Tuesday
    CHECK(v[3] == 14);
    CHECK(v[4] == 22);
    CHECK(v[5] == 13);
    CHECK(v[6] == 20);
    CHECK(v[7] == 0);
  }
}

void test_sync(PcmShim* shim) {
  auto create_event = resolve_fn<CreateEventFn>(shim, "kernel32!CreateEventW");
  auto set_event = resolve_fn<SetEventFn>(shim, "kernel32!SetEvent");
  auto reset_event = resolve_fn<ResetEventFn>(shim, "kernel32!ResetEvent");
  auto wait_one = resolve_fn<WaitSingleFn>(shim, "kernel32!WaitForSingleObject");
  auto wait_many =
      resolve_fn<WaitMultipleFn>(shim, "kernel32!WaitForMultipleObjects");
  auto close = resolve_fn<CloseHandleFn>(shim, "kernel32!CloseHandle");
  auto create_mutex = resolve_fn<CreateMutexFn>(shim, "kernel32!CreateMutexW");
  auto release_mutex =
      resolve_fn<ReleaseMutexFn>(shim, "kernel32!ReleaseMutex");
  auto create_timer =
      resolve_fn<CreateTimerFn>(shim, "kernel32!CreateWaitableTimerExW");
  auto set_timer = resolve_fn<SetTimerFn>(shim, "kernel32!SetWaitableTimer");
  if (!create_event || !set_event || !reset_event || !wait_one || !wait_many ||
      !close || !create_mutex || !release_mutex || !create_timer ||
      !set_timer) {
    return;
  }
  void* manual = create_event(nullptr, 1, 0, nullptr);
  CHECK(manual != nullptr);
  if (manual != nullptr) {
    CHECK(wait_one(manual, 0) == 258);
    CHECK(set_event(manual) == 1);
    CHECK(wait_one(manual, 0) == 0);
    CHECK(wait_one(manual, 0) == 0);  // manual reset stays set
    CHECK(reset_event(manual) == 1);
    CHECK(wait_one(manual, 0) == 258);
    CHECK(close(manual) == 1);
    CHECK(wait_one(manual, 0) == 0xFFFFFFFFu);
  }
  void* auto_ev = create_event(nullptr, 0, 1, nullptr);
  CHECK(auto_ev != nullptr);
  if (auto_ev != nullptr) {
    CHECK(wait_one(auto_ev, 0) == 0);
    CHECK(wait_one(auto_ev, 0) == 258);
    CHECK(close(auto_ev) == 1);
  }

  void* mutex = create_mutex(nullptr, 0, nullptr);
  CHECK(mutex != nullptr);
  if (mutex != nullptr) {
    CHECK(wait_one(mutex, 0) == 0);
    CHECK(wait_one(mutex, 0) == 0);  // recursive ownership
    CHECK(release_mutex(mutex) == 1);
    CHECK(release_mutex(mutex) == 1);
    CHECK(release_mutex(mutex) == 0);
    CHECK(close(mutex) == 1);
  }
  void* owned = create_mutex(nullptr, 1, nullptr);
  CHECK(owned != nullptr);
  if (owned != nullptr) {
    CHECK(wait_one(owned, 0) == 0);
    CHECK(release_mutex(owned) == 1);
    CHECK(release_mutex(owned) == 1);
    CHECK(wait_one(owned, 0) == 0);
    CHECK(release_mutex(owned) == 1);
    CHECK(close(owned) == 1);
  }

  void* a = create_event(nullptr, 1, 0, nullptr);
  void* b = create_event(nullptr, 1, 0, nullptr);
  CHECK(a != nullptr && b != nullptr);
  if (a != nullptr && b != nullptr) {
    void* handles[2] = {a, b};
    CHECK(wait_many(2, handles, 1, 0) == 258);
    CHECK(set_event(a) == 1);
    CHECK(wait_many(2, handles, 1, 0) == 258);
    CHECK(wait_many(2, handles, 0, 0) == 0);
    CHECK(wait_many(2, handles, 0, 0) == 0);
    CHECK(set_event(b) == 1);
    CHECK(wait_many(2, handles, 1, 0) == 0);
    CHECK(wait_many(2, handles, 1, 0) == 0);  // manual events stay set
    CHECK(wait_many(1, handles, 0, 0) == 0);
    CHECK(close(a) == 1);
    CHECK(close(b) == 1);
    CHECK(wait_many(2, handles, 0, 0) == 0xFFFFFFFFu);
  }

  void* timer = create_timer(nullptr, nullptr, 0, 0);
  CHECK(timer != nullptr);
  if (timer != nullptr) {
    CHECK(wait_one(timer, 0) == 258);
    CHECK(set_timer(timer, nullptr, 0, nullptr, nullptr, 0) == 1);
    CHECK(wait_one(timer, 0) == 0);
    CHECK(close(timer) == 1);
  }
  CHECK(close(nullptr) == 0);
  CHECK(wait_one(nullptr, 0) == 0xFFFFFFFFu);
}

void test_modules_process_user32(PcmShim* shim, HostState* st) {
  auto get_mod_w =
      resolve_fn<GetModuleHandleWFn>(shim, "kernel32!GetModuleHandleW");
  auto load_w = resolve_fn<LoadLibraryWFn>(shim, "kernel32!LoadLibraryW");
  auto get_name_w =
      resolve_fn<GetModuleFileNameWFn>(shim, "kernel32!GetModuleFileNameW");
  auto get_proc = resolve_fn<GetProcAddressFn>(shim, "kernel32!GetProcAddress");
  auto get_cmd = resolve_fn<GetCommandLineAFn>(shim, "kernel32!GetCommandLineA");
  auto get_env = resolve_fn<GetEnvWFn>(shim, "kernel32!GetEnvironmentVariableW");
  auto rpm = resolve_fn<ReadProcessMemoryFn>(shim, "kernel32!ReadProcessMemory");
  auto set_error = resolve_fn<SetLastErrorFn>(shim, "kernel32!SetLastError");
  auto get_error = resolve_fn<GetLastErrorFn>(shim, "kernel32!GetLastError");
  auto create_thread =
      resolve_fn<CreateThreadFn>(shim, "kernel32!CreateThread");
  auto sleep_fn = resolve_fn<SleepFn>(shim, "kernel32!Sleep");
  void* own = get_mod_w ? get_mod_w(nullptr) : nullptr;
  CHECK(own != nullptr);
  void* vh = get_mod_w ? get_mod_w(u"ViceHook.dll") : nullptr;
  CHECK(vh != nullptr && vh != own);
  if (load_w) CHECK(load_w(u"VICEHOOK.DLL") == vh);
  if (get_mod_w && set_error && get_error) {
    set_error(0);
    CHECK(get_mod_w(u"kernel32.dll") == nullptr);
    CHECK(get_error() == 126);
  }
  if (get_name_w) {
    char16_t path[64];
    CHECK(get_name_w(own, path, 64) == 17);
    CHECK(std::u16string(path) == u"mods\\kerosene.asi");
    CHECK(get_name_w(own, path, 8) == 8);
    CHECK(path[7] == 0);
  }
  if (get_proc && vh != nullptr && own != nullptr) {
    uint64_t want = 0;
    CHECK_STATUS(pcm::pcm_shim_resolve(shim, "vicehook!drawRect", &want),
                 PcmStatus::Ok);
    void* dr = get_proc(vh, "drawRect");
    CHECK(reinterpret_cast<uintptr_t>(dr) == want);
    CHECK(get_proc(vh, "DRAWRECT") == dr);
    CHECK(get_proc(vh, "noSuchExport") == nullptr);
    CHECK(get_proc(own, "drawRect") == nullptr);
    if (set_error && get_error) {
      set_error(0);
      CHECK(get_proc(vh, "noSuchExport") == nullptr);
      CHECK(get_error() == 127);
    }
  }
  if (get_cmd) {
    char* cmd = get_cmd();
    CHECK(cmd != nullptr && cmd[0] == '\0');
  }
  if (get_env && set_error && get_error) {
    char16_t buf[8] = u"xx";
    set_error(0);
    CHECK(get_env(u"PATH", buf, 8) == 0);
    CHECK(buf[0] == 0);
    CHECK(get_error() == 203);
  }
  if (rpm) {
    size_t read = 99;
    uint8_t buf[4];
    CHECK(rpm(nullptr, buf, buf, 4, &read) == 0);
    CHECK(read == 0);
  }
  if (create_thread) {
    int start_count = 0;
    uint32_t tid = 0;
    void* handle =
        create_thread(nullptr, 0, &test_thread_start, &start_count, 0, &tid);
    CHECK(reinterpret_cast<uintptr_t>(handle) == 0x77);
    CHECK(tid == 1);
    CHECK(st->thread_creates == 1);
    CHECK(start_count == 1);
    CHECK(st->thread_result == 5);
    CHECK(create_thread(nullptr, 0, nullptr, nullptr, 0, nullptr) == nullptr);
  }
  if (sleep_fn) {
    sleep_fn(9);
    CHECK(st->sleep_calls == 1 && st->last_sleep == 9);
  }

  auto get_client = resolve_fn<GetClientRectFn>(shim, "user32!GetClientRect");
  auto get_window = resolve_fn<GetWindowRectFn>(shim, "user32!GetWindowRect");
  auto metrics =
      resolve_fn<GetSystemMetricsFn>(shim, "user32!GetSystemMetrics");
  auto cursor = resolve_fn<GetCursorPosFn>(shim, "user32!GetCursorPos");
  auto key_state =
      resolve_fn<GetAsyncKeyStateFn>(shim, "user32!GetAsyncKeyState");
  auto fg =
      resolve_fn<GetForegroundWindowFn>(shim, "user32!GetForegroundWindow");
  auto is_window = resolve_fn<IsWindowFn>(shim, "user32!IsWindow");
  auto win_pid =
      resolve_fn<GetWindowThreadPidFn>(shim, "user32!GetWindowThreadProcessId");
  auto dpi = resolve_fn<GetDpiFn>(shim, "user32!GetDpiForSystem");
  if (get_client) {
    uint8_t raw[16];
    CHECK(get_client(nullptr, raw) == 1);
    int32_t r[4];
    std::memcpy(r, raw, sizeof(r));
    CHECK(r[0] == 0 && r[1] == 0 && r[2] == 320 && r[3] == 220);
  }
  if (get_window) {
    uint8_t raw[16];
    CHECK(get_window(nullptr, raw) == 1);
    int32_t r[4];
    std::memcpy(r, raw, sizeof(r));
    CHECK(r[0] == 10 && r[1] == 20 && r[2] == 330 && r[3] == 240);
  }
  if (metrics) {
    CHECK(metrics(0) == 320);
    CHECK(metrics(1) == 220);
    CHECK(metrics(99) == 0);
  }
  if (cursor) {
    uint8_t raw[8];
    CHECK(cursor(raw) == 1);
    int32_t xy[2];
    std::memcpy(xy, raw, sizeof(xy));
    CHECK(xy[0] == 100 && xy[1] == 200);
    CHECK(st->cursor_calls == 1);
  }
  if (key_state) {
    CHECK(key_state(0x41) == static_cast<int16_t>(0x8001));
    CHECK(key_state(0x42) == 0);
  }
  if (fg) CHECK(fg() != nullptr);
  if (is_window) {
    CHECK(is_window(fg != nullptr ? fg() : nullptr) == 1);
    CHECK(is_window(nullptr) == 0);
  }
  if (win_pid) {
    uint32_t pid = 0;
    CHECK(win_pid(nullptr, &pid) == 1 && pid == 4242);
  }
  if (dpi) CHECK(dpi() == 96);

  auto reg_open = resolve_fn<RegOpenKeyExAFn>(shim, "advapi32!RegOpenKeyExA");
  if (reg_open) {
    void* key = reinterpret_cast<void*>(static_cast<uintptr_t>(1));
    CHECK(reg_open(key, "Software", 0, 0, &key) == 2);
    CHECK(key == nullptr);
  }
  auto wave_open = resolve_fn<WaveOutOpenFn>(shim, "winmm!waveOutOpen");
  if (wave_open) {
    void* handle = reinterpret_cast<void*>(static_cast<uintptr_t>(1));
    CHECK(wave_open(&handle, 0, nullptr, 0, 0, 0) == 6);
    CHECK(handle == nullptr);
  }
  auto xinput = resolve_fn<XInputGetStateFn>(shim, "xinput1_4!XInputGetState");
  if (xinput) {
    uint8_t state[16];
    CHECK(xinput(0, state) == 1167);
  }
  auto known_folder = resolve_fn<ShGetKnownFolderPathFn>(
      shim, "shell32!SHGetKnownFolderPath");
  if (known_folder) {
    char16_t* out = reinterpret_cast<char16_t*>(static_cast<uintptr_t>(1));
    CHECK(known_folder(nullptr, 0, nullptr, &out) ==
          static_cast<int32_t>(0x80004005u));
    CHECK(out == nullptr);
  }
}

void test_crt(PcmShim* shim) {
  auto malloc_fn = resolve_fn<MallocFn>(shim, "ucrtbase!malloc");
  auto calloc_fn = resolve_fn<CallocFn>(shim, "ucrtbase!calloc");
  auto realloc_fn = resolve_fn<ReallocFn>(shim, "ucrtbase!realloc");
  auto free_fn = resolve_fn<FreeFn>(shim, "ucrtbase!free");
  auto aligned_fn =
      resolve_fn<AlignedMallocFn>(shim, "ucrtbase!_aligned_malloc");
  auto aligned_free = resolve_fn<FreeFn>(shim, "ucrtbase!_aligned_free");
  auto memcpy_fn = resolve_fn<MemcpyFn>(shim, "vcruntime140!memcpy");
  auto memset_fn = resolve_fn<MemsetFn>(shim, "ucrtbase!memset");
  if (malloc_fn && calloc_fn && realloc_fn && free_fn && aligned_fn &&
      aligned_free && memcpy_fn && memset_fn) {
    uint8_t* p = static_cast<uint8_t*>(malloc_fn(8));
    CHECK(p != nullptr);
    if (p != nullptr) {
      memset_fn(p, 0xAA, 8);
      CHECK(p[0] == 0xAA && p[7] == 0xAA);
      p = static_cast<uint8_t*>(realloc_fn(p, 16));
      CHECK(p != nullptr && p[0] == 0xAA && p[7] == 0xAA);
      uint8_t src[4] = {1, 2, 3, 4};
      CHECK(memcpy_fn(p, src, 4) == p);
      CHECK(p[0] == 1 && p[3] == 4);
      free_fn(p);
    }
    uint8_t* c = static_cast<uint8_t*>(calloc_fn(4, 8));
    CHECK(c != nullptr);
    if (c != nullptr) {
      bool zeroed = true;
      for (int i = 0; i < 32; ++i) zeroed = zeroed && c[i] == 0;
      CHECK(zeroed);
      free_fn(c);
    }
    void* a = aligned_fn(100, 64);
    CHECK(a != nullptr);
    if (a != nullptr) {
      CHECK((reinterpret_cast<uintptr_t>(a) % 64) == 0);
      aligned_free(a);
    }
    CHECK(aligned_fn(16, 3) == nullptr);
  }

  auto sinf_fn = resolve_fn<SinFFn>(shim, "api-ms-win-crt-math-l1-1-0!sinf");
  auto cosf_fn = resolve_fn<CosFFn>(shim, "ucrtbase!cosf");
  auto powf_fn = resolve_fn<PowFFn>(shim, "ucrtbase!powf");
  auto fmodf_fn = resolve_fn<FmodFFn>(shim, "ucrtbase!fmodf");
  auto roundf_fn = resolve_fn<RoundFFn>(shim, "ucrtbase!roundf");
  auto hypotf_fn = resolve_fn<HypotFFn>(shim, "ucrtbase!_hypotf");
  auto atof_fn = resolve_fn<AtofFn>(shim, "ucrtbase!atof");
  auto atoi_fn = resolve_fn<AtoiFn>(shim, "ucrtbase!atoi");
  auto srand_fn = resolve_fn<SrandFn>(shim, "ucrtbase!srand");
  auto rand_fn = resolve_fn<RandFn>(shim, "ucrtbase!rand");
  if (sinf_fn) CHECK(sinf_fn(0.0f) == 0.0f);
  if (cosf_fn) CHECK(cosf_fn(0.0f) == 1.0f);
  if (powf_fn) CHECK(powf_fn(2.0f, 10.0f) == 1024.0f);
  if (fmodf_fn) CHECK(fmodf_fn(5.5f, 2.0f) == 1.5f);
  if (roundf_fn) {
    CHECK(roundf_fn(2.5f) == 3.0f);
    CHECK(roundf_fn(-2.5f) == -3.0f);
  }
  if (hypotf_fn) CHECK(hypotf_fn(3.0f, 4.0f) == 5.0f);
  if (atof_fn) CHECK(atof_fn("1.5") == 1.5);
  if (atoi_fn) CHECK(atoi_fn("-42") == -42);
  if (srand_fn && rand_fn) {
    srand_fn(1);
    const int32_t r1 = rand_fn();
    const int32_t r2 = rand_fn();
    srand_fn(1);
    CHECK(rand_fn() == r1);
    CHECK(rand_fn() == r2);
    CHECK(r1 != r2);
    CHECK(r1 >= 0 && r1 <= 0x7FFF);
  }

  auto initterm = resolve_fn<InittermFn>(shim, "ucrtbase!_initterm");
  auto initterm_e = resolve_fn<InittermEFn>(shim, "ucrtbase!_initterm_e");
  auto atexit_fn = resolve_fn<AtexitFn>(shim, "ucrtbase!_crt_atexit");
  auto onexit_fn =
      resolve_fn<OnexitFn>(shim, "ucrtbase!_register_onexit_function");
  auto exec_onexit =
      resolve_fn<ExecuteOnexitFn>(shim, "ucrtbase!_execute_onexit_table");
  auto cexit_fn = resolve_fn<CexitFn>(shim, "ucrtbase!_cexit");
  auto exit_fn = resolve_fn<ExitFn>(shim, "ucrtbase!exit");
  auto abort_fn = resolve_fn<CexitFn>(shim, "ucrtbase!abort");
  auto destroy_fn = resolve_fn<DestroyListFn>(
      shim, "vcruntime140!__std_type_info_destroy_list");
  if (initterm) {
    g_init_count = 0;
    void* inits[2] = {reinterpret_cast<void*>(&test_init_a),
                      reinterpret_cast<void*>(&test_init_b)};
    initterm(inits, inits + 2);
    CHECK(g_init_count == 2);
    initterm(nullptr, nullptr);
  }
  if (initterm_e) {
    g_init_count = 0;
    void* inits[2] = {reinterpret_cast<void*>(&test_init_fail),
                      reinterpret_cast<void*>(&test_init_b)};
    CHECK(initterm_e(inits, inits + 2) == 7);
    CHECK(g_init_count == 0);
  }
  if (atexit_fn && onexit_fn && exec_onexit && cexit_fn) {
    g_exit_order.clear();
    CHECK(atexit_fn(&test_exit_a) == 0);
    CHECK(onexit_fn(nullptr, &test_exit_b) == 0);
    CHECK(exec_onexit(nullptr) == 0);
    CHECK(g_exit_order == "ba");
    g_exit_order.clear();
    CHECK(atexit_fn(&test_exit_a) == 0);
    cexit_fn();
    CHECK(g_exit_order == "a");
  }
  if (exit_fn) {
    g_after_exit = 0;
    exit_fn(1);
    g_after_exit = 1;
    CHECK(g_after_exit == 1);
  }
  if (abort_fn) {
    g_after_exit = 0;
    abort_fn();
    g_after_exit = 1;
    CHECK(g_after_exit == 1);
  }
  if (destroy_fn) destroy_fn(nullptr);
}

void test_vicehook(PcmShim* shim, HostState* st) {
  auto get_proc = resolve_fn<GetProcAddressFn>(shim, "kernel32!GetProcAddress");
  auto get_mod =
      resolve_fn<GetModuleHandleWFn>(shim, "kernel32!GetModuleHandleW");
  void* own = get_mod ? get_mod(nullptr) : nullptr;
  void* vh = get_mod ? get_mod(u"ViceHook.dll") : nullptr;
  CHECK(own != nullptr && vh != nullptr);
  if (get_proc && vh != nullptr) {
    uint64_t want = 0;
    CHECK_STATUS(pcm::pcm_shim_resolve(shim, "vicehook!scriptRegister", &want),
                 PcmStatus::Ok);
    CHECK(reinterpret_cast<uintptr_t>(get_proc(vh, "scriptRegister")) == want);
    CHECK_STATUS(pcm::pcm_shim_resolve(shim, "vicehook!getHookVersion", &want),
                 PcmStatus::Ok);
    CHECK(reinterpret_cast<uintptr_t>(get_proc(vh, "GETHOOKVERSION")) == want);
  }

  auto script_reg =
      resolve_fn<ScriptRegisterFn>(shim, "vicehook!scriptRegister");
  auto script_reg_thread = resolve_fn<ScriptRegisterFn>(
      shim, "vicehook!scriptRegisterAdditionalThread");
  auto script_unreg =
      resolve_fn<ScriptUnregisterFn>(shim, "vicehook!scriptUnregister");
  auto script_wait = resolve_fn<ScriptWaitFn>(shim, "vicehook!scriptWait");
  if (script_reg && script_reg_thread && script_unreg && script_wait) {
    script_reg(own, &fake_script);
    CHECK(st->script_launch_calls == 1);
    CHECK(st->last_script == &fake_script);
    CHECK(shim->script_count == 1);
    script_reg_thread(own, &fake_script2);
    CHECK(st->script_launch_calls == 2);
    CHECK(shim->script_count == 2);
    script_unreg(own);
    CHECK(shim->script_count == 0);
    const int sleeps_before = st->sleep_calls;
    script_wait(5);
    CHECK(st->sleep_calls == sleeps_before + 1);
    CHECK(st->last_sleep == 5);
  }

  auto native_init = resolve_fn<NativeInitFn>(shim, "vicehook!nativeInit");
  auto native_push =
      resolve_fn<NativePushFn>(shim, "vicehook!nativePush64");
  auto native_call = resolve_fn<NativeCallFn>(shim, "vicehook!nativeCall");
  auto native_exists =
      resolve_fn<NativeExistsFn>(shim, "vicehook!nativeExists");
  if (native_init && native_push && native_call && native_exists) {
    native_init(0x1234);
    native_push(11);
    native_push(22);
    uint64_t* result = native_call();
    CHECK(result != nullptr);
    if (result != nullptr) {
      CHECK(result[0] == 33);
      CHECK(result[1] == 0xABCD);
      CHECK(result[2] == 0);
    }
    CHECK(st->native_calls == 1);
    CHECK(st->last_native_id == 0x1234);
    CHECK(st->last_argc == 2);
    CHECK(st->last_arg0 == 11 && st->last_arg1 == 22);
    native_init(0x9999);
    result = native_call();
    CHECK(result != nullptr);
    if (result != nullptr) {
      CHECK(result[0] == 0);
      CHECK(result[1] == 0);
    }
    CHECK(native_exists(0x1234) == 1);
    CHECK(native_exists(1) == 0);
  }

  auto kb_reg =
      resolve_fn<KeyHandlerFn>(shim, "vicehook!keyboardHandlerRegister");
  auto kb_unreg =
      resolve_fn<KeyHandlerFn>(shim, "vicehook!keyboardHandlerUnregister");
  if (kb_reg && kb_unreg) {
    kb_reg(&fake_key_handler);
    kb_reg(&fake_key_handler);
    CHECK(shim->keyboard_handler_count == 1);
    kb_reg(&fake_key_handler2);
    CHECK(shim->keyboard_handler_count == 2);
    kb_unreg(&fake_key_handler);
    CHECK(shim->keyboard_handler_count == 1);
    CHECK(shim->keyboard_handlers[0] == &fake_key_handler2);
    kb_unreg(&fake_key_handler2);
    CHECK(shim->keyboard_handler_count == 0);
  }

  auto block_input =
      resolve_fn<BlockInputFn>(shim, "vicehook!blockGameInput");
  auto block_key = resolve_fn<BlockKeyFn>(shim, "vicehook!blockGameKey");
  if (block_input && block_key) {
    block_input(0x30001);
    CHECK(shim->last_block_input == 0x30001);
    CHECK(st->block_calls == 1 && st->last_block == 0x30001);
    block_key(0x41);
    CHECK(shim->last_block_key == 0x41);
    CHECK(st->last_block == 0x80000041u);
  }

  auto k2t = resolve_fn<KeyToTextFn>(shim, "vicehook!keyToText");
  if (k2t) {
    char buf[4] = {'x', 'y', 'z', 'w'};
    CHECK(k2t('A', buf, 4) == 1 && std::strcmp(buf, "a") == 0);
    CHECK(k2t('5', buf, 4) == 1 && std::strcmp(buf, "5") == 0);
    CHECK(k2t(0x20, buf, 4) == 1 && std::strcmp(buf, " ") == 0);
    CHECK(k2t(0x0D, buf, 4) == 0 && buf[0] == 0);
    CHECK(k2t('Z', nullptr, 0) == 1);
    char tiny[2] = {'x', 'y'};
    CHECK(k2t('7', tiny, 1) == 1);
    CHECK(tiny[0] == '7' && tiny[1] == 'y');
  }

  auto pad = resolve_fn<PadStateFn>(shim, "vicehook!getPadState");
  auto pad_kind = resolve_fn<PadKindFn>(shim, "vicehook!getPadKind");
  if (pad) {
    uint8_t raw[12];
    std::memset(raw, 0xCC, sizeof(raw));
    CHECK(pad(raw) == 1);
    CHECK(raw[0] == 0x34 && raw[1] == 0x12 && raw[11] == 0x00);
    CHECK(st->pad_calls == 1);
    CHECK(pad(nullptr) == 0);
  }
  if (pad_kind) CHECK(pad_kind() == 0);
  auto mouse = resolve_fn<MouseStateFn>(shim, "vicehook!getMouseState");
  if (mouse) {
    uint8_t raw[24];
    std::memset(raw, 0xCC, sizeof(raw));
    CHECK(mouse(raw) == 0);
    uint32_t size = 0;
    std::memcpy(&size, raw, 4);
    CHECK(size == 24);
    bool zeros = true;
    for (int i = 4; i < 24; ++i) zeros = zeros && raw[i] == 0;
    CHECK(zeros);
  }

  auto draw_rect = resolve_fn<DrawRectFn>(shim, "vicehook!drawRect");
  auto draw_text = resolve_fn<DrawTextFn>(shim, "vicehook!drawText");
  auto draw_text_font =
      resolve_fn<DrawTextFontFn>(shim, "vicehook!drawTextFont");
  auto text_width = resolve_fn<GetTextWidthFn>(shim, "vicehook!getTextWidth");
  auto create_texture =
      resolve_fn<CreateTextureFn>(shim, "vicehook!createTexture");
  auto create_pixels =
      resolve_fn<CreatePixelsFn>(shim, "vicehook!createTextureFromPixels");
  auto set_pixels = resolve_fn<SetPixelsFn>(shim, "vicehook!setTexturePixels");
  auto draw_image = resolve_fn<DrawImageFn>(shim, "vicehook!drawImage");
  auto notify = resolve_fn<NotifyFn>(shim, "vicehook!showNotification");
  if (draw_rect) {
    draw_rect(0.1f, 0.2f, 0.3f, 0.4f, 0x11223344u);
    CHECK(st->draw_rect_calls == 1);
    CHECK(st->rect_x == 0.1f && st->rect_y == 0.2f);
    CHECK(st->rect_w == 0.3f && st->rect_h == 0.4f);
    CHECK(st->rect_rgba == 0x11223344u);
  }
  if (draw_text) {
    draw_text("hi", 0.5f, 0.6f, 24.0f, 0xAABBCCDDu, 1);
    CHECK(st->draw_text_calls == 1);
    CHECK(st->text == "hi");
    CHECK(st->text_x == 0.5f && st->text_y == 0.6f);
    CHECK(st->text_size == 24.0f && st->text_rgba == 0xAABBCCDDu);
    CHECK(st->text_align == 1);
  }
  if (draw_text_font) {
    draw_text_font("font", 0.1f, 0.2f, 12.0f, 0xFFu, 0, 3);
    CHECK(st->draw_text_calls == 2);
    CHECK(st->text == "font" && st->text_align == 0);
  }
  if (text_width) {
    CHECK(text_width("abcd", 2.0f) == 8.0f);
    CHECK(st->text_width_calls == 1);
  }
  if (create_texture) {
    CHECK(create_texture("ok.png") == 7);
    CHECK(create_texture("no.png") == -1);
    CHECK(st->create_texture_calls == 2);
  }
  if (create_pixels) {
    uint32_t px[4] = {0, 0, 0, 0};
    CHECK(create_pixels(px, 2, 2) == 9);
    CHECK(create_pixels(px, 3, 1) == -1);
    CHECK(st->create_pixels_calls == 2);
  }
  if (set_pixels) {
    uint32_t px[4] = {0, 0, 0, 0};
    CHECK(set_pixels(9, px, 2, 2) == 0);
  }
  if (draw_image) {
    draw_image(9, 0.5f, 0.25f, 0.5f, 0.5f, 0.75f);
    CHECK(st->draw_image_calls == 1);
    CHECK(st->rect_x == 9.0f && st->text_x == 0.5f && st->text_y == 0.25f);
    CHECK(st->rect_w == 0.5f && st->rect_h == 0.5f && st->text_size == 0.75f);
  }
  if (notify) {
    notify("note");
    CHECK(st->notify_calls == 1 && st->last_notify == "note");
  }

  auto game_ver =
      resolve_fn<GetGameVersionFn>(shim, "vicehook!getGameVersion");
  auto hook_ver =
      resolve_fn<GetVersionFn>(shim, "vicehook!getHookVersion");
  auto build_name =
      resolve_fn<TextOutFn>(shim, "vicehook!getGameBuildName");
  auto hook_build = resolve_fn<TextOutFn>(shim, "vicehook!getHookBuild");
  auto feature = resolve_fn<GetHookFeatureFn>(shim, "vicehook!getHookFeature");
  auto story = resolve_fn<StoryKnownFn>(shim, "vicehook!gameStoryKnown");
  auto in_view = resolve_fn<GameInViewFn>(shim, "vicehook!gameInView");
  auto log_line = resolve_fn<LogLineFn>(shim, "vicehook!logLine");
  auto game_base = resolve_fn<GetGameBaseFn>(shim, "vicehook!getGameBase");
  if (game_ver) CHECK(game_ver() == 1794606036u);
  if (hook_ver) CHECK(hook_ver() == 0x00210000u);
  if (build_name) {
    char buf[64];
    CHECK(build_name(buf, 64) == 19);
    CHECK(std::strcmp(buf, "Xbox Series 1.0.2.1") == 0);
    char small[8];
    std::memset(small, 'x', sizeof(small));
    CHECK(build_name(small, 8) == 19);
    CHECK(std::strcmp(small, "Xbox Se") == 0);
    CHECK(build_name(nullptr, 0) == 19);
  }
  if (hook_build) {
    char buf[32];
    CHECK(hook_build(buf, 32) == 11);
    CHECK(std::strcmp(buf, "0.33.0-shim") == 0);
  }
  if (feature) {
    CHECK(feature("drawRect") == 0);
    CHECK(feature("noSuchThing") == -1);
    CHECK(feature(nullptr) == -1);
    CHECK(feature("") == -1);
  }
  if (story) CHECK(!story());
  if (in_view) CHECK(in_view() == 1);
  if (log_line) {
    log_line("hello");
    CHECK(st->log_calls == 1 && st->last_log == "hello");
  }
  if (game_base) {
    CHECK(game_base() ==
          reinterpret_cast<void*>(static_cast<uintptr_t>(0x500000000ull)));
  }

  auto spawn_obj = resolve_fn<SpawnObjFn>(shim, "vicehook!spawnObject");
  auto spawn_veh = resolve_fn<SpawnVehFn>(shim, "vicehook!spawnVehicle");
  auto spawn_ped = resolve_fn<SpawnVehFn>(shim, "vicehook!spawnPed");
  PcmVec3 pos{1.0f, 2.0f, 3.0f, 0.0f};
  PcmEntity ent{0xEE, 0xEE};
  if (spawn_obj) {
    CHECK(spawn_obj(77, pos, &ent) == 1);
    CHECK(st->spawn_calls == 1 && st->last_spawn_kind == 0);
    CHECK(st->last_spawn_model == 77);
    CHECK(st->spawn_x == 1.0f && st->spawn_y == 2.0f && st->spawn_z == 3.0f);
    CHECK(st->spawn_heading == 0.0f);
    CHECK(ent.a == 0 && ent.b == 77);
  }
  if (spawn_veh) {
    ent = {0xEE, 0xEE};
    CHECK(spawn_veh(88, pos, 90.0f, &ent) == 1);
    CHECK(st->last_spawn_kind == 1 && st->last_spawn_model == 88);
    CHECK(st->spawn_heading == 90.0f);
    CHECK(ent.a == 1 && ent.b == 88);
    ent = {0xEE, 0xEE};
    CHECK(spawn_veh(0, pos, 10.0f, &ent) == 0);
    CHECK(ent.a == 0 && ent.b == 0);
  }
  if (spawn_ped) {
    ent = {0xEE, 0xEE};
    CHECK(spawn_ped(99, pos, 45.0f, &ent) == 1);
    CHECK(st->last_spawn_kind == 2 && st->last_spawn_model == 99);
    CHECK(st->spawn_heading == 45.0f);
    CHECK(ent.a == 2 && ent.b == 99);
  }

  auto sub = resolve_fn<EventSubscribeFn>(shim, "vicehook!eventSubscribe");
  auto unsub =
      resolve_fn<EventUnsubscribeFn>(shim, "vicehook!eventUnsubscribe");
  auto emit = resolve_fn<EventEmitFn>(shim, "vicehook!eventEmit");
  if (sub && unsub && emit) {
    HandlerCtx hctx;
    CHECK(sub(own, "greet", &test_event_handler, &hctx) == 42);
    CHECK(st->event_sub_calls == 1);
    CHECK(st->stored_handler == &test_event_handler);
    CHECK(st->stored_user == &hctx);
    CHECK(hctx.calls == 1 && hctx.name == "greet" &&
          hctx.json == "{\"n\":1}");
    CHECK(unsub(42) == 1);
    CHECK(unsub(7) == 0);
    CHECK(st->event_unsub_calls == 2);
    CHECK(emit("greet", "{\"x\":2}") == 1);
    CHECK(st->event_emit_calls == 1);
    CHECK(st->last_event_name == "greet" &&
          st->last_event_json == "{\"x\":2}");
  }
}

}  // namespace

int main(int argc, char** argv) {
  if (argc == 2 && std::strcmp(argv[1], "--list-keys") == 0) {
    const size_t count = pcm::pcm_shim_count();
    std::printf("count %zu\n", count);
    for (size_t i = 0; i < count; ++i) {
      const char* key = pcm::pcm_shim_key(i);
      if (key != nullptr) std::printf("%s\n", key);
    }
    return 0;
  }
  if (argc != 2) {
    std::fprintf(stderr, "usage: test_pcm_shim FIXTURE_DIR | --list-keys\n");
    return 2;
  }
  const std::string fixtures = argv[1];
  HostState st;
  const PcmShimHost host_template = make_host(&st);
  static PcmShim shim{};
  CHECK(pcm::pcm_shim_init(nullptr, &host_template) == nullptr);
  CHECK(pcm::pcm_shim_init(&shim, &host_template) == &shim);
  CHECK(pcm::pcm_shim_init(&shim, &host_template) == &shim);  // re-init

  test_table_and_resolver(&shim);
  test_map_good_with_shim(&shim, fixtures);
  test_kernel_and_memory(&shim);
  test_strings_and_time(&shim, &st);
  test_sync(&shim);
  test_modules_process_user32(&shim, &st);
  test_crt(&shim);
  test_vicehook(&shim, &st);

  pcm::pcm_shim_shutdown(&shim);
  CHECK(!shim.initialized);
  uint64_t addr = 0;
  CHECK_STATUS(pcm::pcm_shim_resolve(&shim, "kernel32!VirtualAlloc", &addr),
               PcmStatus::Internal);
  CHECK(pcm::pcm_shim_has("kernel32!VirtualAlloc"));
  CHECK(pcm::pcm_shim_init(&shim, nullptr) == &shim);
  CHECK(pcm::pcm_shim_resolve(&shim, "kernel32!VirtualAlloc", &addr) ==
        PcmStatus::Ok);
  CHECK(addr != 0);
  auto get_proc = resolve_fn<GetProcAddressFn>(&shim, "kernel32!GetProcAddress");
  if (get_proc) {
    auto gh = resolve_fn<GetModuleHandleWFn>(&shim, "kernel32!GetModuleHandleW");
    void* vh = gh ? gh(u"ViceHook.dll") : nullptr;
    uint64_t want = 0;
    CHECK_STATUS(pcm::pcm_shim_resolve(&shim, "vicehook!logLine", &want),
                 PcmStatus::Ok);
    CHECK(reinterpret_cast<uintptr_t>(get_proc(vh, "logLine")) == want);
  }
  pcm::pcm_shim_shutdown(&shim);

  std::printf("%d checks, %d failures\n", g_checks, g_failures);
  return g_failures == 0 ? 0 : 1;
}
