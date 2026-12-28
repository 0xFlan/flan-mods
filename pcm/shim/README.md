# PC mod shim starter (`pcm/shim`)

C++17 starter for the Win32 and ViceHook shim layer needed to run converted
`rs-pcmod/1` packages. It provides a 320-entry import resolver table and host
callbacks. It never executes mod code by itself.

**Status:** host-tested only. The shim is not linked into the console loader,
has no console test and has not run in the game.

## Files

| File | Purpose |
| --- | --- |
| `pcm_shim.hpp` | Public API: `PcmShimHost`, `PcmShim`, `pcm_shim_init`, `pcm_shim_shutdown`, `pcm_shim_resolve`, `pcm_shim_has`, `pcm_shim_key`, `pcm_shim_count`. |
| `pcm_shim_internal.hpp` | Internal table entries and the ViceHook export lookup. |
| `pcm_shim.cpp` | Active shim, key normalization, DLL aliases and the resolver. |
| `pcm_shim_crt.cpp` | 78 CRT keys: heap, string/memory, math, startup and exit. |
| `pcm_shim_win32.cpp` | 201 Win32 keys: kernel32, user32, gdi32, advapi32, winmm, xinput1_4, shell32. |
| `pcm_shim_vicehook.cpp` | 41 ViceHook keys: script/native bridge, input, overlay drawing, events, spawn and version calls. |

## Using it with the loader

```cpp
pcm::PcmShim shim{};
pcm::PcmShimHost host{};
host.ctx = my_state;
host.log = my_log;
host.ticks_ms = my_ticks;
host.sleep_ms = my_sleep;
host.draw_rect = my_draw_rect;
// ... set other callbacks that the host can serve.

pcm::pcm_shim_init(&shim, &host);
pcm::PcmLoadedImage img;
std::string err;
pcm::PcmStatus st = pcm::map_image(pkg, 0, ops, mem_ctx,
                                   &pcm::pcm_shim_resolve, &shim, img, &err);
```

- The caller owns `shim` and keeps it alive while mod code can call shim
  functions. `pcm_shim_init` makes it the single active shim.
- `pcm_shim_shutdown` clears the active shim, releases sync objects and frees
  tracked heap blocks.
- A null host callback is allowed. Each shim falls back to a fixed no-op value
  (for example `QueryPerformanceFrequency` reports 1000000, `createTexture`
  returns -1, `getGameBuildName` returns `"Xbox Series 1.0.2.1"`).

## Resolver rules

- Keys are `dll!function`. Lookup ignores ASCII case. Keys longer than 255
  bytes, empty keys, non-ASCII keys and keys without one `!` return
  `UnknownImport` and a zero address.
- Aliases: `kernel32` and `kernelbase` resolve each other; `ucrtbase`,
  `msvcrt` and `api-ms-win-crt-*` resolve to the same CRT entries;
  `vcruntime140` has its own entries.
- Unknown keys return `UnknownImport`. A null argument returns `NullArgument`.
  Calling the resolver with a shim that is not initialized returns `Internal`.
- Every table key is covered by `tools/pcmod/pcmod/compat_db.json` (groups
  ending in `.absent` do not count). The table does not change `compat_db`
  coverage.

## What the table covers

| Area | Keys | Examples |
| --- | --- | --- |
| CRT heap | 6 | `malloc`, `calloc`, `realloc`, `free`, `_aligned_malloc` |
| CRT string/memory | 14 | `memcpy`, `memset`, `strlen`, `strcmp`, `wcslen`, `_wcsicmp` |
| CRT math | 36 | `sinf`, `powf`, `_hypotf`, `roundf`, `rand`, `srand` |
| CRT runtime | 22 | `_initterm`, `_initterm_e`, `_crt_atexit`, `_cexit`, `_seh_filter_dll` |
| kernel32 memory/kernel/process/module/console | 23 | `HeapAlloc`, `VirtualAlloc`, `VirtualQuery`, `GetLastError`, `GetSystemInfo`, `GetModuleHandleW`, `GetProcAddress`, `GetStdHandle` |
| kernel32 time | 9 | `GetTickCount64`, `QueryPerformanceCounter`, `GetSystemTimeAsFileTime`, `GetLocalTime` |
| kernel32 TLS and FLS | 8 | `TlsAlloc`, `TlsSetValue`, `FlsAlloc`, `FlsSetValue` |
| kernel32 synchronization | 34 | `CreateEventW`, `CreateMutexW`, `WaitForSingleObject`, `WaitForMultipleObjects`, `SetWaitableTimer` |
| kernel32 strings and locales | 11 | `MultiByteToWideChar`, `WideCharToMultiByte`, `CompareStringW`, `GetACP` |
| kernel32 modules | 12 | `GetModuleHandleW`, `GetProcAddress`, `LoadLibraryW`, `GetModuleFileNameW` |
| kernel32 threads and processes | 25 | `CreateThread`, `Sleep`, `ReadProcessMemory`, `GetCurrentProcessId`, `ExitProcess` |
| user32 | 58 | `GetClientRect`, `GetSystemMetrics`, `GetAsyncKeyState`, `PeekMessageW` |
| gdi32, advapi32, winmm, xinput1_4, shell32 | 21 | `DeleteObject`, `RegOpenKeyExA`, `waveOutOpen`, `XInputGetState` |
| ViceHook | 41 | `scriptRegister`, `nativeCall`, `drawRect`, `getPadState`, `eventSubscribe`, `spawnVehicle` |

`GetProcAddress` on the `ViceHook.dll` module handle returns the ViceHook
table entries by name (case-insensitive). `GetModuleFileNameW` returns
`host.module_path`.

## Host callbacks

- Logging and time: `log`, `ticks_ms`, `performance_counter`,
  `performance_frequency`, `wall_clock_ms`, `sleep_ms`.
- Process and facts: `game_base`, `module_path`, `game_build_name`,
  `hook_build`, `process_id`.
- Bridge: `script_launch`, `thread_create`, `native_exists`, `native_call`.
- Drawing: `draw_rect`, `draw_text`, `text_width`, `create_texture`,
  `create_texture_from_pixels`, `draw_image`, `show_notification`.
- Input and window: `get_pad_state`, `block_input`, `window_rect`,
  `cursor_pos`, `key_state`.
- Events and spawn: `event_subscribe`, `event_unsubscribe`, `event_emit`,
  `spawn_entity` (kind 0 object, 1 vehicle, 2 ped).
- `native_call` writes up to `out_cap` 64-bit result cells and returns the
  count, or -1 for an unknown native id. `nativeCall` then returns zeroed
  results.
- `block_input` receives the `blockGameInput` mask, or `0x80000000 | vk` for
  `blockGameKey`.

## ABI note

- `PCM_SHIM_ABI` expands to `__attribute__((ms_abi))` on x86-64 and to
  nothing on other targets. The host test build on arm64 calls the same table
  functions with the native ABI.
- Table functions are internal (`shim_*` in an anonymous namespace), not
  exported symbols. Converting code binds to them only through the IAT
  address from the resolver.
- Windows x64 sizes used by the table: 8-byte pointers, `Vector3` and `Entity`
  16 bytes passed by value, `VhPad` 12 bytes, `VhMouse` 24 bytes.
- The CRT startup shims call init/exit function pointers with the same
  `PCM_SHIM_ABI`.

## Limits (not in this starter)

- **File APIs are not shimmed yet.** `CreateFileW`, `ReadFile`, `FindFirstFileW`
  and the other covered file keys have no table entry. Mapping a real mod
  fails at the first such import with `UnknownImport` until a host filesystem
  interface exists.
- **Exception and unwind APIs:** `RtlCaptureContext`, `RtlLookupFunctionEntry`,
  `RtlVirtualUnwind`, `RtlUnwind`, `RtlAddFunctionTable` and vectored
  exception handlers are absent.
- **Threads and sync are minimal:** `CreateThread` only calls an optional host
  callback. TLS/FLS are per shim, not per thread. Mutex owner id is fixed to
  1. Critical sections, SRW locks and condition variables are no-ops. Named
  events/mutexes are not supported. `VirtualProtect` reports the old
  protection and changes nothing. `VirtualFree(MEM_DECOMMIT)` zeroes memory.
  `GetLocalTime` returns UTC and `GetTimeZoneInformation` reports unknown.
- **String conversion** handles UTF-8, ASCII and single-byte code pages
  437/1252 (as Latin-1). Other code pages fail with error 87.
- **Win32 UI and GDI** calls are stubs with fixed results; no window or
  message loop exists. `GetMessageW` returns 0.
- **Not implemented at all:** gdiplus, D3D/graphics device, WinHTTP, HID,
  SetupAPI, bcrypt/ProcessPrng, combase, VISE, sound output, clipboard data,
  registry reads (`RegOpenKeyExA` returns `ERROR_FILE_NOT_FOUND`), WinMM audio
  (`waveOutOpen` returns `MMSYSERR_NODRIVER`), XInput (`XInputGetState`
  returns `ERROR_DEVICE_NOT_CONNECTED`).
- **Running mod code** is out of scope here. The runtime maps images and never
  calls entry points or TLS callbacks.

## Tests

```sh
./tests/pcm_shim/run_tests.sh
```

The runner builds the runtime core and shim with AddressSanitizer and
UndefinedBehaviorSanitizer (`-Wall -Wextra -Werror`), runs 421 host checks,
maps the synthetic `good.pcm` fixture with `pcm_shim_resolve`, and verifies
that every table key resolves and is covered by `compat_db.json`.
