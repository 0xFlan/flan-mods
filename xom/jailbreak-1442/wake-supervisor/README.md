# `wake-supervisor` — Rest Mode wake helper for PS5 14.42

Userland-only resident payload. It waits for `SIGCONT` after Rest Mode wake
and makes one bounded attempt to re-arm the pinned autoload payload through
the resident elfldr on `127.0.0.1:9021`. It does not touch kernel memory,
does not call kernel helpers, does not call `mprotect`, does not run El Nino,
and does not launch a game or FPKG.

This is a **one-shot** helper. After one wake action it exits. It is not
automatically re-armed by the current pldmgr autoload configuration. Reload
it after each wake if another Rest Mode cycle must be tested.

## Files and build

- `rs_wake_supervisor.c` — supervisor (default target
  `/data/rs/payloads/autoload.elf`, 2,961,104 bytes, SHA-256
  `33a76cb08647876d16524e0bae8253b90e507b45f159bb41dd7e894885851529`).
- `rs_wake_target.c` — harmless marker target for Rest Mode tests.
- `LICENSE` — full GPL-3.0-or-later text (same as `retail-stack/xom/LICENSE`).
- `Makefile` — SDK build, host syntax check, hash output, clean.

```sh
cd retail-stack/xom/jailbreak-1442/wake-supervisor
make all                 # builds rs_wake_supervisor.elf + rs_wake_target.elf
make test-supervisor     # test build pinned to /data/rs_wake_target.elf
make sha256              # builds all three and writes .sha256 sidecars
make host-check          # syntax check only
```

Host tests run with `bash retail-stack/tests/rs_wake_supervisor/run_tests.sh`.
They include the SHA-256 self-test and a host behavioral test of the
read-only service-health scan and exit-7 branches.

Outputs go to `retail-stack/build/jailbreak-1442/wake/` (build outputs are
not source files and are gitignored):

- `rs_wake_supervisor.elf` — default autoload target.
- `rs_wake_target.elf` — marker test target.
- `rs_wake_supervisor_test.elf` — test build for the marker target; its
  size and hash are computed at build time and compiled in. It only accepts
  `/data/rs_wake_target.elf` and forces one send attempt even when pldmgr is
  alive.
- Each ELF has a `.sha256` sidecar.

At runtime the supervisor sets its process name to `rs_wake_super.elf`
(production) or `rs_wake_test.elf` (test). `rs_jb_wake.py` matches those
exact names. Its `--load` commands refuse with `SUPERVISOR_RUNNING` when
either one is already running; upload-only still works.

## Behavior

On startup the supervisor sets its process name, opens its log, and scans
for either pinned supervisor name. A duplicate or scan failure logs
`RESULT FAIL action=none ... exit=6` and exits 6 before loading the target or
arming `SIGCONT`.

1. Startup opens the target with `O_NOFOLLOW`, then `fstat`s that same
   descriptor. It requires a regular file, under `/data/rs/payloads/` (exact
   `/data/rs_wake_target.elf` for the test build), within 8 MiB, with the
   exact pinned size and SHA-256. The SHA-256 is computed in C. A mismatch
   logs an error and exits 1 before arming SIGCONT.
2. Opens `/data/rs_wake.log` with `O_NOFOLLOW`, requires a regular file, and
   trims it at startup when it is larger than 128 KiB. Then it logs a start
   line to stdout and the log (append + `fsync`), installs
   `signal(SIGCONT, handler)`, and sleeps in 100 ms slices. The target log uses
   the same safe open and trim rule.
3. On one `SIGCONT` edge it logs one resume line and waits up to 5 s for
   elfldr on `127.0.0.1:9021`. Timers use `CLOCK_MONOTONIC`.
4. Production build checks Payload Manager on `127.0.0.1:8084` with bounded
   HTTP/1.0 `GET /version` attempts (one 3 s poll budget, 750 ms per attempt;
   header `X-PLDMGR-Request: 1`). A live answer must be HTTP 200 with an
   exact trimmed body `0.6.6`. No substring match is accepted.
   - pldmgr answers exactly `0.6.6` and elfldr is ready: scan the process list
     for `kstuff.elf`, `shadowmountplus.elf`, and `ftpsrv.elf` with a bounded
     read-only `KERN_PROC_ALL` scan. If all three are present, log
     `RESULT PASS action=skip skip=pldmgr_alive pldmgr=0.6.6 elfldr=ready
     kstuff=present shadowmountplus=present ftpsrv=present exit=0` and exit 0;
     no duplicate launch. If any service is missing, log
     `RESULT FAIL action=skip skip=pldmgr_alive ... error=service_missing ...
     exit=7` and exit 7. If the scan fails, log `error=service_scan_failed` and
     exit 7. The supervisor does not relaunch or repair services.
   - pldmgr answers exactly `0.6.6` but elfldr is not ready: log
     `RESULT FAIL action=skip skip=pldmgr_alive error=elfldr_not_ready` and
     exit 2. It does not claim PASS.
   - HTTP is not ready but a `pldmgr.elf` process exists (bounded userland
     `KERN_PROC_ALL` scan): log `skip=pldmgr_process_alive` with
     `error=pldmgr_http_not_ready` and exit 4. It does not start a duplicate
     pldmgr.
   - HTTP is not ready and the process scan fails: log
     `RESULT FAIL action=skip skip=pldmgr_scan error=pldmgr_scan_failed` and
     exit 5. It does not send the payload.
   - pldmgr is absent and elfldr is ready: stream the verified ELF to
     elfldr once with a 15 s transfer bound, log bytes sent, exit 0.
   - no elfldr: exit 2. Send/connect failure: exit 3.
5. **Test-target build** (`rs_wake_supervisor_test.elf`, `RS_WAKE_TEST_TARGET`)
   bypasses the pldmgr-alive skip and always takes the send path once. It
   logs `test_target bypass_pldmgr_skip=1` and `force=test_target`. It cannot
   target the real autoloader. This proves the send path while pldmgr is
   still running.
6. After the one wake action it exits. It never sleeps forever after wake.

Exit codes: 0 sent or skipped, 1 startup/log/verify error, 2 elfldr not ready,
3 send/connect failure, 4 pldmgr process exists but HTTP is not ready,
5 wake-time pldmgr process scan failed, 6 startup duplicate supervisor or
startup scan failed, 7 pldmgr skip path found a missing service or the
service scan failed.

## Test plan (later, on the console — not yet run)

1. Back up saves first. Do not run with GTA VI or any FPKG open. Use the
   existing one-tap entry to get a fresh jailbreak.
2. Stage `rs_wake_target.elf` as `/data/rs_wake_target.elf`. Upload and load
   the supervisor ELF through pldmgr (`/manage:upload`, then
   `/loadpayload:<slot>`). pldmgr runs on the console and can reach the
   console-loopback elfldr. Do not use a host-to-port-9021 tool for loopback
   elfldr.
3. **Skip-path test first.** Load the production `rs_wake_supervisor.elf`
   while pldmgr, elfldr, kstuff, ShadowMountPlus, and ftpsrv are all alive.
   Check `/data/rs_wake.log` has `target verified` and
   `ready waiting_for_sigcont`. Enter Rest Mode, wait about 60 s, wake, and
   fetch the log. Pass: `RESULT PASS action=skip skip=pldmgr_alive pldmgr=0.6.6
   elfldr=ready kstuff=present shadowmountplus=present ftpsrv=present
   exit=0`, no duplicate pldmgr, and elfldr still alive. Stop on failure.
   If the stock autoload sequence was aborted during its countdown so
   kstuff/ShadowMountPlus are absent, expect `RESULT FAIL ...
   error=service_missing ... exit=7`. That is an expected failure for a
   minimal stack, not a skip PASS; do not treat it as Rest Mode success.
4. **Send-path marker test.** Load `rs_wake_supervisor_test.elf` (pldmgr may
   be alive because this build bypasses the skip). Enter Rest Mode, wait
   about 60 s, wake, and fetch `/data/rs_wake.log` and
   `/data/rs_wake_target.log`. Pass: exactly one `resume count=1` line, one
   `test_target bypass_pldmgr_skip=1` line, one fresh marker line, and one
   `RESULT PASS action=send force=test_target bytes=...` line.
5. **Default target test.** Only after both tests pass, load the production
   `rs_wake_supervisor.elf` and test the real `/data/rs/payloads/autoload.elf`
   path, with no game/FPKG open. Pass requires
   `RESULT PASS action=send bytes=<n> target=/data/rs/payloads/autoload.elf exit=0`
   and no duplicate pldmgr. If the log shows `action=skip skip=pldmgr_alive` or
   `skip=pldmgr_process_alive`, that only repeats the skip test and does NOT
   verify the default send path; record that path as unverified.
6. Stop on any panic, reboot, storage repair, hang, missing marker, or double
   launch. Power-cycle and inspect the logs. Do not retry in the same boot.
7. Rest Mode with stock kstuff (`65bfd555…`) is risky with an open FPKG or
   game. Keep GTA VI closed. The rest-safe kstuff-ng v1.06 build
   (`4774ca67…`) is a separate console test.

## Honest limits

- This does not survive cold boot, power-off, reboot, panic, or storage
  repair. One-tap entry is still required after every cold boot.
- It is not a kernel or hypervisor persistence mechanism. It cannot repair a
  crashed kernel, stale kstuff patch, or dead elfldr.
- If pldmgr is alive, this supervisor skips the launch after a read-only
  check that kstuff, ShadowMountPlus, and ftpsrv are present. It does **not**
  relaunch or repair them; a missing service fails with exit 7. pldmgr's own
  wake handler resets autoload status and restarts HTTP, but it does not
  rerun the autoload list.
- If pldmgr's process exists but HTTP is not ready after 3 s, the supervisor
  exits 4 and does not launch a second pldmgr.
- It exits after one wake action and is not automatically re-armed.
- No console test has been run yet. The build is offline-verified only.
