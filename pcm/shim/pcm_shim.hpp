/* SPDX-License-Identifier: MIT */
#pragma once

// Win32, CRT, GDI+ and ViceHook shim for converted PC mod images. The shim is
// a resolver table plus host callbacks (including a host filesystem); it does
// not execute mod code by itself. See README.md for the ABI note and limits.

#include <cstddef>
#include <cstdint>

#include "../runtime/pcm_status.hpp"

#if defined(_MSC_VER)
#define PCM_SHIM_ABI
#elif defined(__x86_64__) || defined(_M_X64)
#define PCM_SHIM_ABI __attribute__((ms_abi))
#else
#define PCM_SHIM_ABI
#endif

namespace pcm {

// ViceHook script entry point. The loader passes a copy of this pointer to
// host.script_launch, which runs the entry point in the script fiber/thread.
using PcmScriptMain = void (PCM_SHIM_ABI*)(void);
// Thread start routine passed to host.thread_create (CreateThread shim).
using PcmThreadStart = uint32_t (PCM_SHIM_ABI*)(void*);
// ViceHook keyboard handler (VK, repeats, scan code, extended, alt, was down, is up).
using PcmKeyboardHandler = void (PCM_SHIM_ABI*)(uint32_t key, uint16_t repeats,
                                                uint8_t scan_code,
                                                int32_t is_extended,
                                                int32_t is_with_alt,
                                                int32_t was_down_before,
                                                int32_t is_up_now);
// ViceHook event handler ("name", "json", user).
using PcmEventHandler = void (PCM_SHIM_ABI*)(const char* name,
                                             const char* json, void* user);
// CRT exit handler (atexit / onexit table).
using PcmExitHandler = void (PCM_SHIM_ABI*)(void);

// One directory entry or file status returned by the host filesystem.
// `name` is a UTF-8 base name for directory searches (stat ignores it).
// Times are Unix milliseconds (0 = unknown). `attributes` uses Win32
// FILE_ATTRIBUTE_* bits; `file_id` is an optional stable file identifier.
struct PcmShimFileInfo {
  char name[256] = {};
  uint64_t size = 0;
  uint64_t creation_ms = 0;
  uint64_t access_ms = 0;
  uint64_t write_ms = 0;
  uint64_t file_id = 0;
  uint32_t attributes = 0;
  uint32_t pad = 0;
};

// Host filesystem callbacks. Paths are UTF-8 with '/' separators (the shim
// normalizes Win32 UTF-16 paths before calling these). A callback reports a
// Win32 error code through `error` when it fails (null allowed). Every
// callback is optional; a missing callback fails the Win32 call with
// ERROR_NOT_SUPPORTED (50).
enum PcmShimOpenFlags : uint32_t {
  kPcmShimOpenRead = 1,
  kPcmShimOpenWrite = 2,
  kPcmShimOpenCreate = 4,     // create when missing
  kPcmShimOpenExclusive = 8,  // fail with ERROR_FILE_EXISTS when present
  kPcmShimOpenTruncate = 16,  // start at size 0
  kPcmShimOpenDirectory = 32,
};

struct PcmShimHostFs {
  void* ctx = nullptr;  // null = use PcmShimHost::ctx
  void* (*open)(void* ctx, const char* path, uint32_t flags,
                uint32_t* error) = nullptr;
  // Read up to cap bytes at offset; returns bytes read, or -1 on error.
  int64_t (*read)(void* ctx, void* file, uint64_t offset, void* out,
                  size_t cap, uint32_t* error) = nullptr;
  // Write len bytes at offset; returns bytes written, or -1 on error.
  int64_t (*write)(void* ctx, void* file, uint64_t offset, const void* data,
                   size_t len, uint32_t* error) = nullptr;
  // Current file size, or -1 on error.
  int64_t (*size)(void* ctx, void* file, uint32_t* error) = nullptr;
  // Change size to size bytes; returns 1 ok, 0 error.
  int (*resize)(void* ctx, void* file, uint64_t size, uint32_t* error) = nullptr;
  // Flush buffered data; returns 1 ok, 0 error.
  int (*flush)(void* ctx, void* file, uint32_t* error) = nullptr;
  void (*close)(void* ctx, void* file) = nullptr;
  // Stat a path; fills out (name ignored); returns 1 ok, 0 error.
  int (*stat)(void* ctx, const char* path, PcmShimFileInfo* out,
              uint32_t* error) = nullptr;
  // Create one directory; returns 1 ok, 0 error.
  int (*mkdir)(void* ctx, const char* path, uint32_t* error) = nullptr;
  // Rename FROM to TO; flags bit 0 = replace existing; 1 ok, 0 error.
  int (*rename)(void* ctx, const char* from, const char* to,
                uint32_t flags, uint32_t* error) = nullptr;
  // Delete one file; returns 1 ok, 0 error.
  int (*remove)(void* ctx, const char* path, uint32_t* error) = nullptr;
  // Set file times; mask bit 0 creation, 1 access, 2 write.
  int (*set_times)(void* ctx, void* file, uint32_t mask,
                   uint64_t creation_ms, uint64_t access_ms,
                   uint64_t write_ms, uint32_t* error) = nullptr;
  // Directory search. PATTERN is a normalized UTF-8 path whose last
  // component may contain '*' and '?'. Returns a search handle or null.
  void* (*find_first)(void* ctx, const char* pattern, PcmShimFileInfo* out,
                      uint32_t* error) = nullptr;
  int (*find_next)(void* ctx, void* search, PcmShimFileInfo* out,
                   uint32_t* error) = nullptr;
  void (*find_close)(void* ctx, void* search) = nullptr;
  // Current directory as UTF-8; returns full length or -1 when unsupported.
  int64_t (*current_dir)(void* ctx, char* out, size_t cap) = nullptr;
};

// Host services. Zero-initialized fields are safe: each shim falls back to a
// fixed no-op value and says so where the mod can see it.
struct PcmShimHost {
  void* ctx = nullptr;

  // Logging and time. All time values are milliseconds unless noted.
  void (*log)(void* ctx, const char* text) = nullptr;
  uint64_t (*ticks_ms)(void* ctx) = nullptr;  // monotonic, for GetTickCount(64)
  uint64_t (*performance_counter)(void* ctx) = nullptr;  // QPC counter value
  uint64_t performance_frequency = 1000000;              // QPC ticks/second
  uint64_t (*wall_clock_ms)(void* ctx) = nullptr;  // Unix time; 0 = use ticks
  void (*sleep_ms)(void* ctx, uint32_t ms) = nullptr;

  // Process/game facts.
  uint64_t game_base = 0;
  const char* module_path = "mods\\mod.asi";  // UTF-8, for GetModuleFileName
  const char* game_build_name = "Xbox Series 1.0.2.1";
  const char* hook_build = "0.33.0-shim";
  uint64_t (*process_id)(void* ctx) = nullptr;
  // Optional entropy source for ProcessPrng; returns 1 on success.
  int (*random_bytes)(void* ctx, void* out, size_t len) = nullptr;
  // Host filesystem for Win32 file APIs.
  PcmShimHostFs fs;

  // Script and native call bridge.
  void (*script_launch)(void* ctx, PcmScriptMain main) = nullptr;
  void* (*thread_create)(void* ctx, PcmThreadStart start, void* param) = nullptr;
  int (*native_exists)(void* ctx, uint64_t id) = nullptr;
  // Writes up to out_cap result cells; returns the count written or -1 if the
  // native id is unknown.
  int (*native_call)(void* ctx, uint64_t id, const uint64_t* args, int argc,
                     uint64_t* out, int out_cap) = nullptr;

  // Drawing. Colors are 0xRRGGBBAA. Texture ids are host-owned handles (> 0).
  void (*draw_rect)(void* ctx, float x, float y, float w, float h,
                    uint32_t rgba) = nullptr;
  void (*draw_text)(void* ctx, const char* utf8, float x, float y, float size,
                    uint32_t rgba, int align) = nullptr;
  float (*text_width)(void* ctx, const char* utf8, float size) = nullptr;
  int (*create_texture)(void* ctx, const char* utf8_path) = nullptr;
  int (*create_texture_from_pixels)(void* ctx, const uint32_t* bgra, int w,
                                    int h) = nullptr;
  void (*draw_image)(void* ctx, int texture, float x, float y, float w,
                     float h, float opacity) = nullptr;
  void (*show_notification)(void* ctx, const char* utf8) = nullptr;

  // Input. pad12 is the 12-byte VhPad layout. block_input WHAT is the
  // blockGameInput mask, or 0x80000000 | vk for blockGameKey.
  int (*get_pad_state)(void* ctx, void* pad12) = nullptr;
  void (*block_input)(void* ctx, uint32_t what) = nullptr;
  void (*window_rect)(void* ctx, int32_t* left, int32_t* top, int32_t* right,
                      int32_t* bottom) = nullptr;
  int (*cursor_pos)(void* ctx, int32_t* x, int32_t* y) = nullptr;
  int (*key_state)(void* ctx, int vk) = nullptr;

  // Events and entity spawn. Spawn kinds: 0 object, 1 vehicle, 2 ped. The
  // callback writes 16 bytes to out16 and returns 1 when it spawned.
  int (*event_subscribe)(void* ctx, const char* name, PcmEventHandler handler,
                         void* user) = nullptr;
  int (*event_unsubscribe)(void* ctx, int token) = nullptr;
  int (*event_emit)(void* ctx, const char* name, const char* json) = nullptr;
  int (*spawn_entity)(void* ctx, int kind, uint64_t model_key, float x,
                      float y, float z, float heading, void* out16) = nullptr;
};

// Mutable shim state. The caller owns this storage and keeps it alive while
// functions from the shim table can be called. Initialize with
// pcm_shim_init(), which also makes it the process-wide active shim.
struct PcmShim {
  PcmShimHost host{};
  bool initialized = false;
  uint32_t last_error = 0;
  uint64_t pointer_cookie = 0x9E3779B97F4A7C15ull;
  void* tls[64] = {};
  void* fls[64] = {};
  bool tls_used[64] = {};
  bool fls_used[64] = {};
  PcmScriptMain scripts[32] = {};
  void* script_modules[32] = {};
  int script_count = 0;
  PcmKeyboardHandler keyboard_handlers[16] = {};
  int keyboard_handler_count = 0;
  uint64_t native_id = 0;
  uint64_t native_args[16] = {};
  int native_argc = 0;
  uint64_t native_result[16] = {};
  PcmExitHandler exit_handlers[32] = {};
  int exit_handler_count = 0;
  void* own_module = nullptr;
  void* vicehook_module = nullptr;
  int last_block_input = 0;
  int last_block_key = 0;
  void* sync_objects[64] = {};
  void* vectored_handlers[8] = {};
  int vectored_handler_count = 0;
  void* unhandled_filter = nullptr;
};

// Initialize SHIM from HOST (a null HOST is allowed) and return it. Any
// earlier active shim is cleaned up first. Returns nullptr if SHIM is null.
PcmShim* pcm_shim_init(PcmShim* shim, const PcmShimHost* host);
// Remove the active shim, release its sync objects and return it. Safe to
// call when SHIM is not the active shim.
void pcm_shim_shutdown(PcmShim* shim);

// ImportResolver for pcm::map_image. Finds DLL and function names without
// regard to ASCII case. Resolves kernel32/kernelbase and
// ucrtbase/msvcrt/api-ms-win-crt-* aliases. Returns Ok, NullArgument or
// UnknownImport. On success *out_addr is a non-zero address.
PcmStatus pcm_shim_resolve(void* ctx, const char* key, uint64_t* out_addr);

// True when KEY names a function in the shim table (same aliases as resolve).
bool pcm_shim_has(const char* key);
// Key name ("dll!function", lower case) of table entry INDEX, or nullptr.
const char* pcm_shim_key(size_t index);
// Number of table entries (aliases not included).
size_t pcm_shim_count();

}  // namespace pcm
