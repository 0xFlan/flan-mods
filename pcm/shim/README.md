# PC mod shim (`pcm/shim`)

C++17 Win32, CRT, GDI+ and ViceHook shim layer for converted `rs-pcmod/1`
packages. It provides a 513-entry import resolver table, host callbacks and
a host filesystem interface. It never executes mod code by itself.

**Status:** host-tested only. The shim is not linked into the console loader,
has no console test and has not run in the game. Both real mods (Kerosene and
Homestead) re-convert with no gaps and map with every import bound through
`pcm_shim_resolve` on the host. This does not prove that they run.

## Files

| File | Purpose |
| --- | --- |
| `pcm_shim.hpp` | Public API: `PcmShimHost`, `PcmShimHostFs`, `PcmShimFileInfo`, `PcmShim`, init/shutdown, resolver and key list. |
| `pcm_shim_internal.hpp` | Internal entry sets and cleanup hooks. |
| `pcm_shim.cpp` | Active shim, key normalization, DLL aliases and the resolver. |
| `pcm_shim_crt.cpp` | 83 CRT keys: heap, string/memory, math, startup, exit and vcruntime exception handlers. |
| `pcm_shim_win32.cpp` | 200 Win32 keys: kernel32, user32, gdi32, advapi32, winmm, xinput1_4, shell32. |
| `pcm_shim_file.cpp` | 49 file keys: file I/O, attributes, directories, search, INI profiles, NT file calls and file mappings. |
| `pcm_shim_win32_ext.cpp` | 92 gap keys: kernel32/ntdll extras, locales, exceptions/unwind, WaitOnAddress, user32/gdi32 gaps, winhttp, hid, setupapi, combase, bcryptprimitives. |
| `pcm_shim_gdiplus.cpp` | 48 GDI+ keys: token-tracked objects and no-op drawing. |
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
host.fs.open = my_fs_open;      // host filesystem callbacks
host.fs.read = my_fs_read;
// ... set other callbacks that the host can serve.

pcm::pcm_shim_init(&shim, &host);
pcm::PcmLoadedImage img;
std::string err;
pcm::PcmStatus st = pcm::map_image(pkg, 0, ops, mem_ctx,
                                   &pcm::pcm_shim_resolve, &shim, img, &err);
```

- The caller owns `shim` and keeps it alive while mod code can call shim
  functions. `pcm_shim_init` makes it the single active shim.
- `pcm_shim_shutdown` clears the active shim and releases files, searches,
  mappings, sync objects, regions, environment strings, local allocations,
  GDI+ tokens and tracked heap blocks.
- A null host callback is allowed. Each shim falls back to a fixed result
  (for example `QueryPerformanceFrequency` reports 1000000, `createTexture`
  returns -1). A missing host filesystem callback fails the Win32 call with
  error 50 (`ERROR_NOT_SUPPORTED`).

## Resolver rules

- Keys are `dll!function`. Lookup ignores ASCII case. Keys longer than 255
  bytes, empty keys, non-ASCII keys and keys without one `!` return
  `UnknownImport` and a zero address.
- Aliases: `kernel32` and `kernelbase` resolve each other; `ucrtbase`,
  `msvcrt` and `api-ms-win-crt-*` resolve to the same CRT entries;
  `api-ms-win-core-synch-*` resolves to `kernelbase`/`kernel32` sync entries;
  `vcruntime140` has its own entries.
- Unknown keys return `UnknownImport`. A null argument returns `NullArgument`.
  Calling the resolver with a shim that is not initialized returns `Internal`.
- Every table key is covered by `tools/pcmod/pcmod/compat_db.json` (groups
  ending in `.absent` do not count).

## Host filesystem interface

All Win32 paths are UTF-16. Members of `PcmShimFileInfo` and `PcmShimHostFs`
are documented in `pcm_shim.hpp`.

- Paths given to host callbacks are UTF-8 with `/` separators. A leading
  `/` is the host root, and a drive letter maps to the root (`C:\x` becomes
  `/x`). `\\?\` is stripped and `.`/`..` are folded. Relative paths stay
  relative (for example `data/a.bin`); the host resolves them against
  `current_dir`. Path queries (`GetFullPathNameW`, `GetCurrentDirectoryW`)
  use the same rule.
- `open(ctx, path, flags, &error)` returns an opaque host handle. Flags are
  `kPcmShimOpenRead`, `Write`, `Create`, `Exclusive`, `Truncate`,
  `Directory`. Read, write and resize are positioned calls. `close` releases
  the handle.
- `stat`, `mkdir`, `rename` (bit 0 = replace), `remove`, `set_times`
  (bit 0/1/2 = creation/access/write), `find_first`/`find_next`/`find_close`
  (the last path component may contain `*` and `?`) and `current_dir` fill
  the rest of the table.
- `host.fs.ctx` defaults to `host.ctx` when null. Times are Unix milliseconds;
  attributes use `FILE_ATTRIBUTE_*` bits.
- A missing callback fails the Win32 call with error 50, except `close` and
  `find_close` (no-op) and `current_dir` (`GetCurrentDirectoryW` falls back
  to `.`).

## What the table covers

| Table | Keys | Examples |
| --- | --- | --- |
| CRT (`pcm_shim_crt.cpp`) | 83 | `malloc`, `memcpy`, `exp2f`, `log2f`, `_initterm`, `__C_specific_handler`, `_CxxThrowException` |
| Starter Win32 (`pcm_shim_win32.cpp`) | 200 | `VirtualAlloc`, `GetLastError`, `CreateThread`, `CreateEventW`, `MultiByteToWideChar`, `GetClientRect`, `waveOutOpen` |
| File APIs (`pcm_shim_file.cpp`) | 49 | `CreateFileW`, `ReadFile`, `WriteFile`, `FindFirstFileW`, `MoveFileExW`, `GetPrivateProfileStringW`, `CreateFileMappingW`, `MapViewOfFile`, `NtReadFile` |
| Extended Win32 gaps (`pcm_shim_win32_ext.cpp`) | 92 | `WriteConsoleW`, `FormatMessageA/W`, `GetEnvironmentStringsW`, `GetDateFormatW`, `LCMapStringW`, `RtlCaptureContext`, `RtlVirtualUnwind`, `WaitOnAddress`, user32/gdi32 gaps, `WinHttpOpen`, `HidD_GetHidGuid`, `SetupDiGetClassDevsW`, `CoTaskMemFree`, `ProcessPrng` |
| GDI+ (`pcm_shim_gdiplus.cpp`) | 48 | `GdiplusStartup`, `GdipCreateBitmapFromScan0`, `GdipDrawString`, `GdipMeasureString`, `GdipSaveImageToFile` |
| ViceHook (`pcm_shim_vicehook.cpp`) | 41 | `scriptRegister`, `nativeCall`, `drawRect`, `getPadState`, `eventSubscribe`, `spawnVehicle` |

## File API behavior

- `CreateFileW` maps `CREATE_NEW`/`CREATE_ALWAYS`/`OPEN_EXISTING`/
  `OPEN_ALWAYS`/`TRUNCATE_EXISTING` to host open flags. Data access needs
  `GENERIC_READ`/`GENERIC_WRITE`, `FILE_READ_DATA` or `FILE_WRITE_DATA`;
  access 0 is metadata-only. Only `FILE_APPEND_DATA` without write data
  forces append. `FILE_FLAG_BACKUP_SEMANTICS` opens directories;
  `FILE_FLAG_DELETE_ON_CLOSE` removes the file on close. `FlushFileBuffers`
  fails with error 5 on a read-only handle.
- `ReadFile`/`WriteFile` support synchronous calls, explicit `OVERLAPPED`
  offsets (bytes 16..23) and `FILE_APPEND_DATA`. `GetOverlappedResult`,
  `CancelIoEx`, `LockFileEx` and `UnlockFileEx` complete synchronously.
- Attributes, `GetFileAttributesExW`, `GetFileInformationByHandle(Ex)`,
  `SetFileInformationByHandle` (basic, rename, disposition, allocation,
  end-of-file), `SetFileTime`, `SetFilePointerEx`, `SetEndOfFile` and
  `GetFinalPathNameByHandleW` use real host results. File IDs are the host
  `file_id` or a FNV-1a hash of the path. Basic-info attribute changes fail
  with error 50 (only 0 or the current value is accepted). `FileNameInfo`
  works without calling host `stat`.
- `FindFirstFileW`/`FindFirstFileExW`/`FindNextFileW` walk host search
  callbacks. Change notifications return error 50, and closing one fails
  with error 6.
- INI profile calls read and update a small INI file through the host
  filesystem (case-insensitive section/key names, `;` and `#` comments,
  quotes stripped, up to 8 MiB).
- `NtReadFile`/`NtWriteFile` (kernel32 and ntdll) use an explicit offset when
  given, otherwise the file position, and write a 16-byte IOSB with NTSTATUS
  and byte count. `RtlNtStatusToDosError` maps the common statuses.
- File mappings copy the file into a heap buffer on `CreateFileMappingW`.
  `MapViewOfFile` returns a pointer into that buffer; duplicate views share
  one reference-counted entry. Read-write views write back on
  `FlushViewOfFile` and the last `UnmapViewOfFile`; write-copy views stay in
  memory. Named mappings fail with error 50 on `CreateFileMappingW` and
  error 2 on `OpenFileMappingW`. An empty file needs an explicit size
  (otherwise error 1006). `K32GetMappedFileNameW` reports the mapped path.

## Gap shim behavior

- **Locales:** `GetLocaleInfoEx/W`, `GetDateFormatW` and `GetTimeFormatW`
  return fixed en-US values (cap 0 returns the required size).
  `GetDateFormatW`/`GetTimeFormatW` format `yyyy/yy/MM/M/dd/d` and
  `HH/H/hh/mm/m/ss/s`; `EnumSystemLocalesW` reports `en-US`;
  `GetStringTypeW` implements `CT_CTYPE1`; `LCMapStringW/Ex` map ASCII case
  and reject `LCMAP_SORTKEY` with error 87. `GetLogicalDriveStringsW`
  reports one `C:\` drive and returns 5 with error 122 when the buffer is
  too small.
- **Exceptions/unwind:** `AddVectoredExceptionHandler` tracks up to 8 handlers;
  `SetUnhandledExceptionFilter` stores and returns the previous filter;
  `RaiseException`, `RtlUnwind(Ex)` and `RtlAddFunctionTable` are logged or
  no-op; `RtlCaptureContext` zeroes the 1232-byte CONTEXT;
  `RtlLookupFunctionEntry` returns null. No stack unwinding or SEH dispatch
  runs. vcruntime `__C_specific_handler` and `__CxxFrameHandler3` return 1 and
  `_CxxThrowException` only logs.
- **Env/console/strings:** environment variables are kept per shim in a
  case-insensitive store; `FormatMessageA/W` return `error <id>` or a
  FROM_STRING copy; `WriteConsoleW` logs through `host.log`.
- **Sync:** `WaitOnAddress` returns 1 when the value already differs, uses a
  condition variable per address, and fails with error 1460 on timeout. An
  infinite wait is bounded to about 1000 x 10 ms so it cannot hang the loader.
- **WinHTTP, HID and SetupAPI:** fail closed with error 50 (WinHTTP),
  zeroed GUID / error returns (HID) and error 2 or 259 (SetupAPI). No network
  or device access exists.
- **user32/gdi32:** `GetGUIThreadInfo` requires `cbSize` 72 (x64) and
  returns zero handles. Monitor info uses `host.window_rect`; regions track
  rectangles, `CombineRgn` supports only `RGN_COPY` (returns 1/2 for empty/
  non-empty and 0 for invalid handles or other modes), `EqualRgn` compares
  rectangles, and `DeleteObject` frees them. `MsgWaitForMultipleObjectsEx`
  waits on shim sync handles and returns WAIT_TIMEOUT (258) when none
  signals.
- **ProcessPrng:** uses `host.random_bytes`; a missing callback fails with
  error 50 and a failed callback fails with error 31. There is no fallback
  generator.
- **GDI+:** object creation returns tracked tokens; `GdipCreateBitmapFromScan0`
  remembers width and height; `GdipMeasureString` zeroes the bounding box and
  reports all code points on one line. Drawing calls do nothing.
  `GdipLoadImageFromFile` returns a blank 1x1 image and
  `GdipSaveImageToFile` returns Ok without writing a file. No pixel is drawn,
  read or written.

## Limits

- **No console integration:** the shim is not linked into the console
  payload, and converted code is not executed in the host tests.
- **File mappings** are whole-file heap copies, not OS mappings. Sharing
  between handles or processes is not modelled; a mapping sees the file
  content from `CreateFileMappingW` time. Mapping protections other than the
  accepted read/read-write/write-copy/execute variants fail with error 87.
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
- **Not implemented at all:** D3D/graphics device, VISE, sound output,
  clipboard data, registry reads (`RegOpenKeyExA` returns
  `ERROR_FILE_NOT_FOUND`), WinMM audio (`waveOutOpen` returns
  `MMSYSERR_NODRIVER`), XInput (`XInputGetState` returns
  `ERROR_DEVICE_NOT_CONNECTED`), stack unwinding, TLS callbacks for C++
  exceptions and real GDI+ rendering.
- **Running mod code** is out of scope here. The runtime maps images and never
  calls entry points or TLS callbacks.

## Tests

```sh
./tests/pcm_shim/run_tests.sh
```

The runner builds the runtime core and shim with AddressSanitizer and
UndefinedBehaviorSanitizer (`-Wall -Wextra -Werror`) and runs two host
binaries:

- `test_pcm_shim`: 421 checks for the resolver, starter table, sync,
  modules/process/user32, CRT, ViceHook and the `good.pcm` map.
- `test_pcm_shim_fs`: 477 checks with a shared in-memory host filesystem
  (`tests/pcm_shim/mem_fs.hpp`) for the file APIs, NT calls, mappings, INI
  profiles, missing callbacks, gap shims, GDI+ tokens and the synthetic
  `filegap.pcm` package (file, gap and GDI+ imports bound through
  `map_image`).

It also verifies that every table key resolves and is covered by
`compat_db.json` (513 keys).

Real-package check on the host (no mod code executed):

- Kerosene: re-converted with exit 0, loadable; `map_image` bound 260/260
  imports.
- Homestead: re-converted with exit 0, loadable; `map_image` bound 237/237
  imports.
