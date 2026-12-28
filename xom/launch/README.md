# `xom/launch` — userland title launcher (`rs_launch.elf`)

Small PS5 **userland** payload that asks the system to launch a title by ID.
Default title: **PPSA01547** (GTA VI). It makes **no kernel calls and no
kernel memory writes**: it only calls `libSceSystemService` and
`libSceUserService` entry points and appends a log file.

Status: built offline on 2026-12-27. **Not yet sent to the console** in
this wave.

## What it does

1. Validates `argv[1]` (optional) as `PPSA`/`CUSA` + 5 digits. Default is
   `PPSA01547`. Extra arguments exit 2.
2. Appends to `/data/rs_launch.log` and prints the same lines to stdout.
3. Calls, in this order:
   - `sceUserServiceInitialize(NULL)` (accepts "already initialised")
   - `sceUserServiceGetForegroundUser(&user)`
   - `sceLncUtilInitialize()`
   - `sceLncUtilGetAppIdOfRunningBigApp()` (diagnostic only)
4. Builds the 32-byte launch parameter block (`size`, `user_id`, `app_opt`,
   `crash_report`, `check_flag`; static asserts pin size and offsets) and
   calls `sceLncUtilLaunchApp(title, NULL, &param)`.
5. If that returns an error other than "already running", it tries
   `sceSystemServiceLaunchApp(title, NULL, &param)` as a fallback.
6. If a positive app id comes back, calls `sceLncUtilSetAppFocus(app_id, 0)`
   (best effort; only logged).
7. Logs a `RESULT PASS|FAIL ...` line and exits 0 (accepted or already
   running), 2 (usage) or 3 (launch refused).

Known return codes (psdevwiki): `0x8094000c` = already running (treated as
success, logged `_ALREADY_RUNNING`); `0x80940010` = another app is running
and must be killed first; `0x80940031` = title not installed;
`0x80940033` = invalid contents location (also reported when
ShadowMount+ is busy or the title is not a proper installed package);
`0x80940005` = invalid parameter. The tool only logs these; it does not
retry.

## Build (offline)

Uses the sdk-nxg snapshot pinned for the vendored MIT loader base
(commit `9633e3d991c6862b1ce15e39fa52d152cd5ec266`):

```sh
cd /path/to/retail-stack
make -C xom/launch host-check   # host syntax check only
make -C xom/launch all PS5_PAYLOAD_SDK=/tmp/ps5-sdk-nxg-build
make -C xom/launch sha256
```

Output (not committed; `build/` is gitignored):
`build/launch/rs_launch.elf`

- Size: **112,880** bytes
- SHA-256: `e69d5e6c922dde6bc9a62c5bb2a62bab085cd4e062c89e4d363db3316744454a`
- ELF64 PIE, x86-64 FreeBSD, dynamically linked
- NEEDED: `libSceSystemService.sprx`, `libSceUserService.sprx`,
  `libkernel_web.sprx`, `libSceLibcInternal.sprx`, `libSceNet.sprx`
- Undefined symbols: the six `sceLncUtil*`/`sceUserService*`/
  `sceSystemServiceLaunchApp` calls above plus libc stdio/string only.
  **No kernel helpers** (`kernel_copyin`, `kernel_copyout`,
  `kernel_mprotect`, `kernel_set_ucred_authid`, `kernel_get_proc`,
  `mdbg_*`) and no raw syscalls.

## Use (console step, separate wave)

Send `build/launch/rs_launch.elf` to the running `elfldr` socket (port
9021) or load it with pldmgr, then read `/data/rs_launch.log` over FTP:

```sh
python3.11 tools/ps5_send.py build/launch/rs_launch.elf --dry-run
python3.11 tools/ps5_send.py build/launch/rs_launch.elf
```

Preconditions before launching GTA VI: a fresh save backup exists, no
other title is running (or close it first), the jailbreak chain is healthy
(kstuff loaded, ShadowMount+ not mid-scan), and only one menu payload will
be sent after the game reaches story mode. If the launch returns
`0x80940033` or `0x80940031`, stop and check the console state; do not
retry in a loop.

Reference: the console's existing `local/launch-p99801` payload does the
same calls for `PPSA99801`; its log shows `launch_rc=0x00000018` when the
launch succeeded earlier and `0x80940033` when it was refused.

## Safety notes

- Userland only; no kernel writes, no memory patch, no ptrace, no
  autoload or stock-file edit.
- Logs to stdout and `/data/rs_launch.log` only.
- The companion host sender is `tools/ps5_send.py` (raw ELF bytes to port
  9021, half-close, short optional reply read; no shell).
- Tests: `tests/inputs/test_ps5_send.py` (loopback only; no console).

## Files

- `rs_launch.c` — launcher payload source (GPL-3.0-or-later).
- `Makefile` — sdk-nxg build into `../../build/launch/`.
- `README.md` — this file.
