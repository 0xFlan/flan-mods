# Real PC mod conversion gaps (2026-12-28)

Offline conversion of two real PC mods with `rs-pcmod`. Nothing was run on a
console or in the game. The converted packages and reports were written to
`/tmp/pcmod-out/` and are not part of the repository.

## Results

| Mod | Source | Package | Size | SHA-256 | Exit | Image | Imports covered | Relocs | Files |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Kerosene | `ACDevkit/Kerosene` `v0.15.0-alpha-larp` | `kerosene.pcm` | 26,818,299 | `19100db2743d7e665f02fbc06fcae4e2b405d765a58fba9670419c8e058bbf67` | 3 | `Kerosene.asi` 9,232,384 bytes | 196 / 260 (64 unknown) | 40,794 | 52 data, 17,227,238 bytes |
| Homestead | `seven/homestead` `v0.5.3` | `homestead.pcm` | 99,295,291 | `93a76c4ec9db74aa322f12adc313fa15838c05272af067f59558465cb8b02dba` | 3 | `homestead.dll` 40,472,576 bytes | 222 / 237 (15 unknown) | 4,057 | 3,464 data, 58,143,992 bytes |

Both images have `loadable: false`, so `pcm::map_image` rejects them with
`NOT_LOADABLE`. Kerosene has 40,794 relocations, 7 sections, 0 exports.
Homestead has 4,057 relocations, 5 sections, 1 export (`DllMain`).
Installer files were skipped with `SKIP_INSTALLER`.

Commands:

```sh
python3.11 tools/pcmod/rs-pcmod convert /tmp/pcmod-realms/kero/mods \
    --out /tmp/pcmod-out/kerosene.pcm --id kerosene --name Kerosene
python3.11 tools/pcmod/rs-pcmod convert /tmp/pcmod-realms/home \
    --out /tmp/pcmod-out/homestead.pcm --id homestead --name Homestead
python3.11 tools/pcmod/rs-pcmod inspect /tmp/pcmod-realms/kero/mods
python3.11 tools/pcmod/rs-pcmod inspect /tmp/pcmod-realms/home
```

## Kerosene gaps (64 unknown imports)

| DLL | Count | Unknown imports |
| --- | --- | --- |
| kernel32 | 27 | AreFileApisANSI, CancelIoEx, FormatMessageA, GetEnvironmentVariableA, GetLogicalDriveStringsW, GetModuleFileNameA, GetOverlappedResult, GetProcessTimes, GetThreadContext, K32GetMappedFileNameW, LocalFree, OpenThread, OutputDebugStringW, QueryDosDeviceW, ReadConsoleW, RtlAddFunctionTable, RtlCaptureContext, RtlLookupFunctionEntry, RtlUnwind, RtlUnwindEx, RtlVirtualUnwind, SetEnvironmentVariableA, SetEnvironmentVariableW, SetStdHandle, Thread32First, Thread32Next, WriteConsoleW |
| user32 | 15 | EqualRect, FindWindowExW, GetClassLongPtrW, GetGUIThreadInfo, GetMessageTime, GetMonitorInfoW, GetRawInputData, GetWindow, GetWindowDisplayAffinity, GetWindowLongW, GetWindowRgn, MonitorFromWindow, SetThreadDpiAwarenessContext, SetWindowDisplayAffinity, SetWindowRgn |
| winhttp | 10 | WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption, WinHttpSetTimeouts |
| hid | 5 | HidD_FreePreparsedData, HidD_GetAttributes, HidD_GetHidGuid, HidD_GetPreparsedData, HidP_GetCaps |
| gdi32 | 3 | CombineRgn, CreateRectRgn, EqualRgn |
| setupapi | 3 | SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInterfaces, SetupDiGetDeviceInterfaceDetailW |
| advapi32 | 1 | RegCloseKey |

## Homestead gaps (15 unknown imports)

| DLL | Count | Unknown imports |
| --- | --- | --- |
| kernel32 | 4 | RtlCaptureContext, RtlLookupFunctionEntry, RtlVirtualUnwind, WriteConsoleW |
| user32 | 3 | MsgWaitForMultipleObjectsEx, PrintWindow, UpdateLayeredWindowIndirect |
| api-ms-win-core-synch-l1-2-0 | 3 | WaitOnAddress, WakeByAddressAll, WakeByAddressSingle |
| api-ms-win-crt-math-l1-1-0 | 2 | exp2f, log2f |
| bcryptprimitives | 1 | ProcessPrng |
| combase | 1 | CoTaskMemFree |
| gdiplus | 1 | GdipSaveImageToFile |

Homestead has no ViceHook imports. Its covered imports include gdiplus (46
keys), CRT (32), user32 (32), file (19) and winmm sound (7).

## Shim status after this change

The 79 gap imports above are now implemented in `pcm/shim/` and covered by
`compat_db.json`. The shim table has 513 keys, all covered: 83 CRT, 49 file,
48 GDI+, 92 extended Win32 gap keys, 200 starter Win32 keys and 41 ViceHook
keys. `api-ms-win-core-synch-*` imports resolve to the kernelbase/kernel32
sync entries. See `pcm/shim/README.md`.

- `compat_db.json` now marks the gap keys as real groups (`win32.file`,
  `win32.ui`, `win32.device`, `win32.net`, `win32.exception`, `win32.console`,
  `win32.crypto`, `win32.memory`, `win32.registry`, `crt.math`, `gdiplus`,
  `win32.sync`) and adds `kernelbase`, `winhttp.dll`, `hid.dll`,
  `setupapi.dll`, `combase.dll` and `bcryptprimitives.dll` entries.
- Both mods were re-converted offline with the updated database:
  `kerosene.pcm` and `homestead.pcm` now write with **exit 0** and
  `loadable: true` (0 unknown imports). `rs-pcmod verify` returns `ok` for
  both.
- A host-only `map_image` check with `pcm_shim_resolve` (no mod code run)
  binds all imports: Kerosene 260 / 260, Homestead 237 / 237. Both images map
  and unmap cleanly.
- Host tests in `tests/pcm_shim/run_tests.sh` pass: 421 checks in
  `test_pcm_shim`, 477 checks in `test_pcm_shim_fs` with a shared in-memory
  host filesystem, and 513 table keys covered.
- The shim is **not linked into the console loader** and there is **no console
  test**. Converted packages still do not run in-game; actual Win32 behavior,
  rendering, threading and file access on the console remain unverified.
