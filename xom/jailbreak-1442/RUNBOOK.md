# PS5 14.42 full-jailbreak runbook

**Console status: NOT YET RUN for this build.** Offline checks pass. Run the
sessions below in order on the owned console. Stop on any panic, hang,
wrong hash, storage repair, missing service, or double launch. Do not retry
in the same boot after a chain failure.

## Preconditions

- PS5 firmware is **14.42**. The page rejects every other version and the
  lookalike token `PlayStation 5/14.420`.
- Close GTA VI and confirm no `eboot.bin` process is running.
- Back up saves before any console session.
- For the first offline tile install, an existing El Nino jailbreak must be
  active and pldmgr must answer on `:8084`. pldmgr version must be `0.6.6`.
- Use a trusted LAN only. Do not expose pldmgr, FTP, elfldr, or the page
  server to the internet.
- Do not run Rest Mode tests with a game or FPKG open on stock kstuff
  `65bfd555…`.

Host shell setup:

```sh
cd /path/to/ps5-webkit-recon
PY=python3.11
CONSOLE_IP=192.168.4.103
HOST_LAN_IP=192.168.4.10
```

Change `CONSOLE_IP` to the console IP and `HOST_LAN_IP` to the PC LAN IP when
needed.

Option order matters:

- `rs_jb_stage.py`, `rs_jb_tile.py`, and `rs_jb_wake.py` take global options
  such as `--host` **before** the subcommand:
  `rs_jb_stage.py --host "$CONSOLE_IP" status`.
- `rs_jb_bench.py` takes `--host` **after** the subcommand:
  `rs_jb_bench.py probe --host "$CONSOLE_IP" --json`.
- `rs_jb_serve.py` is a standalone server:
  `rs_jb_serve.py --bind "$HOST_LAN_IP" --port 8085`.

Use `--help` on each tool for optional flags.

## Session 1 — baseline, staging, and autoload config

State: current working El Nino/pldmgr boot. GTA VI closed.

Read the baseline first:

```sh
$PY retail-stack/tools/rs_jb_stage.py --host "$CONSOLE_IP" status
$PY retail-stack/tools/rs_jb_stage.py --host "$CONSOLE_IP" json-status
$PY retail-stack/tools/rs_jb_bench.py probe --host "$CONSOLE_IP" --json
$PY retail-stack/tools/rs_jb_tile.py --host "$CONSOLE_IP" status
```

`rs_jb_stage.py status` and `json-status` print the complete report and exit
`1` when the stack is unhealthy. In JSON, top-level `ok` equals `healthy`, so
both are `false` on exit `1`. `healthy:false` and `blockers` name the
failed check: pldmgr must be `0.6.6`; FTP must be reachable; `pldmgr.elf`,
`elfldr.elf`, `kstuff.elf`, `shadowmountplus.elf`, and `ftpsrv.elf` must be
present; the three required slots must exist; and no `eboot.bin` process may
run.

`rs_jb_bench.py probe` exits `0` when pldmgr `0.6.6` answers. Add
`--require-ready` if the command must exit nonzero unless the full stack is
ready; it also fails when `eboot.bin` is running.

Pass: `rs_jb_stage.py status` exits `0` with `Healthy: yes`, all five
required services are present, the three required slots exist, and no
unexpected game process runs. Stop if the status command exits `1` or the
console looks unhealthy. Do not stage or configure on a failed baseline.

Stage the pinned autoloader to the wrapper default path:

```sh
$PY retail-stack/tools/rs_jb_stage.py --host "$CONSOLE_IP" stage
```

This checks pldmgr version, that no game runs, and that required services and
FTP are healthy before any upload. It validates the local asset, uploads it
to `/data/rs/payloads/autoload.elf` by temp file plus FTP rename, and verifies
size and SHA-256 by FTP read-back.

Add `--reuse-autoloader` only to copy an already verified
`/data/elnino_autoloader/autoload.elf` to the default
`/data/rs/payloads/autoload.elf` path. It does not leave the wrapper pointing
at the legacy path.

Configure the proven pldmgr autoload list:

```sh
$PY retail-stack/tools/rs_jb_stage.py --host "$CONSOLE_IP" configure
$PY retail-stack/tools/rs_jb_stage.py --host "$CONSOLE_IP" json-status
```

This preflights pldmgr version, game state, required services, the three
existing slots, and FTP before any backup or config write. It saves a
rollback backup at `retail-stack/console-state/pldmgr-before-rs-jb.json`,
writes the config and `/data/pldmgr/autoload.txt`, and reads them back. It
does not change slots or the old `/data/elnino_autoloader/` files.

Expected sequence: `local/ftpsrv`, `local/kstuff`, `!10000`,
`repo/shadowmountplus@e8cce5d1`.

Do not launch a game or FPKG until at least 65 s after kstuff starts. Wait
about 1 minute after ShadowMountPlus starts before opening homebrew apps or
GTA VI.

Stop if any hash or readback fails. Do not write config again.

**Baseline note:** Session 2 is **not** a stock/no-autoload baseline. Both
Session 2 and the wrapper runs use the same proven autoload list above, so
timing and success compare the same stack.

## Session 2 — fresh-boot El Nino baseline

State: full power-off and power-on. Launch the existing El Nino tile once.
Do not enable or open the new page in this run.

Record the tap time in UTC and start the host wait. The wait checks pldmgr
`/version` = `0.6.6`, all required processes, config, slots, and autoload
`done` with `outcomes=sss`. Use a 180 s timeout to cover the El Nino chain and
the short autoload list (5 s countdown, `ftpsrv`, `kstuff`, 10 s wait,
`ShadowMountPlus`).

```sh
$PY retail-stack/tools/rs_jb_bench.py wait-ready \
  --host "$CONSOLE_IP" \
  --label elnino-baseline --mode cold --timeout 180 \
  --start-utc <tap-UTC> \
  --log retail-stack/console-state/rs-jb-runs.jsonl
```

If the tap time was not passed, record the row manually with `row` using the
measured `pldmgr_first_ms` and `stack_ready_ms`. Then inspect results:

```sh
$PY retail-stack/tools/rs_jb_bench.py summary --label elnino-baseline --mode cold
```

Pass: state `ready`, pldmgr `0.6.6`, processes include pldmgr, elfldr,
kstuff, ShadowMountPlus, and ftpsrv, and autoload outcomes are `sss`.
Stop on timeout or missing service. Power-cycle and record the failure.

## Session 3 — LAN wrapper page test

State: fresh full power-off and power-on. The old El Nino tile must not run
first. Our page is the entry.

Start the host page server on the explicit PC LAN IP. Wildcard bind and the
default `127.0.0.1` bind do not let the PS5 reach the page.

```sh
$PY retail-stack/tools/rs_jb_serve.py --bind "$HOST_LAN_IP" --port 8085
```

Open this URL on the PS5 browser:

```text
http://HOST_LAN_IP:8085/
```

Use the real value of `HOST_LAN_IP` in the console URL, for example
`http://192.168.4.10:8085/`. The server blocks static `/payloads/` paths. Only
the verified `/autoload.elf` route serves an ELF, and only when it is
enabled and matches the pinned hash.

### PS5 browser entry for Session 3

Local notes do not record a repeatable clean-boot manual URL-bar entry for a
plain HTTP LAN URL on 14.42. Earlier console sessions opened the browser by
pointing the PS5 DNS at the PC and opening **User's Guide** (see
`docs/REMOTE-ACCESS-PLAN.md` section 1 and `delivery/`). That lab uses DNS
plus HTTPS on port 443; `rs_jb_serve.py` is plain HTTP on port 8085 and does
not provide that redirect lab.

Try the known User's Guide/browser entry, then navigate to
`http://HOST_LAN_IP:8085/`. If the console cannot open the LAN URL
reproducibly, **stop and record the entry gap**. Do not launch the old El
Nino tile and call that Session 3. A repeatable clean-boot browser entry
still needs an agreed console procedure.

The page default handoff is the local
`file:/data/rs/payloads/autoload.elf`. For a direct-download test only, the
server prints a `?pmurl=` URL for its uncompressed `/autoload.elf` route.
Keep the local path as the normal path. A bad `?pmurl=` stops before the
chain with `bad_pmurl`.

Record the page-open time, open the page on the PS5, and watch these items:

1. The El Nino 14.42 interim baseline terminal shows a dark generic page
   titled `El Nino 14.42 Full Jailbreak — interim baseline`. The first log
   lines are the El Nino credit (`El Nino 14.42 Full Jailbreak — interim
   baseline — El Nino chain by BreadJS, Ascend & GK1899 (GPL-3.0)`) and the
   component credit line (autoloader by eymenhuda; Payload Manager by itsPLK;
   elfldr by ps5-payload-dev). Curated milestones follow; only major
   milestones show. The terminal then reports Payload Manager completion and
   the elfldr handoff. Script URLs have no `?v=` query strings, so the cached
   page and LAN page match AppCache keys.
2. One compact `#rs-result` row appears. Expect `stage=handoff`, `ok=true`,
   the local URI, `entry_ms`, and `handoff_ms`.
   - On HTTP, `probe_ok=true` with a probe attempt count means elfldr answered
     the probe.
   - If the probe times out on the cached page, the row has `probe_ok=false`,
     `fallback=true`, `ok=true`, `error=null`; after the HTTP fallback delay
     (default 500 ms, or `?plddelay=<ms>`) the page makes one top-level
     navigation.
   - HTTPS pages skip the probe (`probe_ok=null`, `fallback=false`) and wait
     1000 ms by default; they honor `?plddelay=<ms>`. Other non-HTTP pages
     wait a fixed 1000 ms and ignore `?plddelay`.
3. Host wait reports the full stack ready:

```sh
$PY retail-stack/tools/rs_jb_bench.py wait-ready \
  --host "$CONSOLE_IP" \
  --label our-wrapper --mode cold --timeout 180 \
  --start-utc <open-UTC> \
  --log retail-stack/console-state/rs-jb-runs.jsonl
$PY retail-stack/tools/rs_jb_bench.py summary --label our-wrapper --mode cold
```

4. pldmgr `:8084` returns `0.6.6`, `pldmgr.elf` is in `/processes_list`,
   `/autoload_status` is `done` with `outcomes=sss`, and kstuff,
   ShadowMountPlus, and ftpsrv are running.
   `rs_jb_stage.py --host "$CONSOLE_IP" status` shows the same state.

Stop if the page shows a failure row, wrong URI, chain failure, or the
handoff navigation does not bring pldmgr up. A `probe_ok=false` fallback row
with `ok=true` is not itself a stop if pldmgr and the stack come up; if they
do not, stop and power-cycle. Do not reload or retry in the same boot after
a chain failure.

Repeat this session on at least two more fresh boots before comparing timings.
Use only a small number of fresh-boot runs while developing; keep the larger
20-boot sheet for the release comparison.

## Session 4 — offline tile install and one-tap test

State: a working jailbreak with pldmgr active. GTA VI closed. Saves backed up.

Check state first:

```sh
$PY retail-stack/tools/rs_jb_tile.py --host "$CONSOLE_IP" status
$PY retail-stack/tools/rs_jb_tile.py --host "$CONSOLE_IP" status --json
$PY retail-stack/tools/rs_jb_tile.py --host "$CONSOLE_IP" status --require-installed
```

Default `status` is read-only and stays exit 0 while the tile is not yet
installed. `status --require-installed` exits 1 unless `installed_ok`,
pldmgr `0.6.6`, and FTP are all good.

Upload and load the rebuilt offline installer:

```sh
$PY retail-stack/tools/rs_jb_tile.py --host "$CONSOLE_IP" setup
```

The tool pins local installer size `2,770,176` bytes and SHA-256
`5e40715d30efc5e209e3cf086262ee26c82a312a745db4dda06f57eaaaec8aa8`, and
also checks the build sidecar
`retail-stack/build/jailbreak-1442/autoloader/rs-elnino-autoloader.elf.sha256`.
It uploads through pldmgr, verifies the remote slot hash, refuses a stale
running `elna.elf`, deletes `/data/rs/payloads/tile-version` before load, and
loads the slot. During install polling it reads only process state and the
256-byte tile marker; it does full autoload, marker, param, and icon
verification at startup, when the marker appears, when the installer exits,
at grace expiry, on timeout, and at final verification. It tolerates a
transient autoload rewrite while the installer is running.

The installer opens the PS5 browser, caches 20 wrapper files, installs the
`ELNA00001` tile after the cache is complete, and writes the embedded pinned
autoloader to both `/data/elnino_autoloader/autoload.elf` and
`/data/rs/payloads/autoload.elf` at startup with safe writes. It writes
`/data/rs/payloads/tile-version` (`1.0.7-rs1\n`) only after `/install`
succeeds.

Pass criteria:

- `installed_ok=true` and the tile marker check is true (`marker_ok=true` and
  `tile_marker.matches=true` in the JSON result; text status shows
  `Tile marker ...: OK`).
- `/data/rs/payloads/tile-version` contains exactly `1.0.7-rs1` (one line).
- Installer process `elna.elf` is gone.
- Both autoload paths match size 2,961,104 and SHA-256
  `33a76cb0…851529`.
- Param title is `ElNino eymenhuda's Fork v1.0.7`; deeplink is
  `http://127.0.0.1:18183/app/index.html`; icon is present.

Stop if either autoload path has a wrong hash, the marker is missing or
wrong, or install times out.

Confirm state again:

```sh
$PY retail-stack/tools/rs_jb_tile.py --host "$CONSOLE_IP" status
```

Then test one-tap offline cold boot:

1. Stop the page server. Shut down or disconnect the PC. No PC, DNS, or
   network service should be needed after install.
2. Full power-off, wait at least 30 s, then boot.
3. Tap the `ELNA00001` tile once.
4. The cached El Nino interim baseline page must run the chain and hand off
   to the local autoloader. The credit header, milestone logs, one `#rs-result`
   row, and the Payload Manager completion copy (with offline cold-boot tile
   guidance) confirm the page step. On-screen pldmgr/payload activity confirms
   the rest. The wrapper page does not install the tile; the Session 4
   installer already created `ELNA00001`.
5. If the PS5 network is on, reconnect the PC and check pldmgr and the stack
   with `rs_jb_stage.py --host "$CONSOLE_IP" status` and
   `rs_jb_bench.py probe --host "$CONSOLE_IP" --json`. If the PS5 network is
   off, use the PS5 screen for the first check, then reconnect the LAN and
   verify the host checks.

Pass: one tap after cold boot reaches pldmgr and the normal payload stack with
no prompt for the PC, DNS, or a remote server. Do not claim zero-tap cold
boot. One tap is still required at power-on. Do not launch a game or FPKG
until at least 65 s after kstuff starts. Wait about 1 minute after
ShadowMountPlus starts before opening homebrew apps or GTA VI.

## Session 5 — Rest Mode wake supervisor

Read `retail-stack/xom/jailbreak-1442/wake-supervisor/README.md` first.
Use the harmless test target and test supervisor before the default autoload
target. Do not run with GTA VI or any FPKG open.

State: fresh jailbreak, no game or FPKG open, saves backed up. Stock kstuff
`65bfd555…` has known Rest Mode risk; keep games and FPKGs closed. The
skip-path PASS test needs the full stack alive: pldmgr `0.6.6`, elfldr,
kstuff, ShadowMountPlus, and ftpsrv. If stock autoload was aborted so kstuff
or ShadowMountPlus is absent, the supervisor logs
`RESULT FAIL action=skip ... error=service_missing ... exit=7`; that is an
expected minimal-stack failure for fail-closed service reporting, not a
Rest Mode PASS. It does not relaunch or repair services.

Final wake build files under `retail-stack/build/jailbreak-1442/wake/`, each
with a `.sha256` sidecar:

| File | Size (bytes) | SHA-256 |
| --- | ---: | --- |
| `rs_wake_supervisor.elf` | 154,664 | `ac3323823811f55bbea49fe3d54efa3c4db7551177b7ab33e4d692b8125a82f8` |
| `rs_wake_supervisor_test.elf` | 137,936 | `a310c4387f9c43e1b72638d687e7b3fcc551b7784074b06006b2f924c2d80c06` |
| `rs_wake_target.elf` | 112,416 | `e507a280386b8a915fee637cee3261e9eff9d21bf527130999c83b960ad85699` |

`rs_jb_wake.py` uses pldmgr HTTP and FTP. It stages the test target over
FTP, uploads/loads supervisor slots through pldmgr, and reads the logs. It
does not use host port 9021. Elfldr `127.0.0.1:9021` is console loopback.
The supervisor sets its process name to `rs_wake_super.elf` (production) or
`rs_wake_test.elf` (test); `rs_jb_wake.py` matches only those two names.
`stage-supervisor --load` and `stage-test --load` refuse with
`SUPERVISOR_RUNNING` when either one is already running. Upload-only still
works. Never start a second supervisor: wait for the current one to finish
its one wake action, or power-cycle the console.

Minimal-stack run (expected failure): after a fresh jailbreak you may press
the PS button during the 5 s pldmgr autoload countdown to abort the stock
kstuff sequence (documented in `retail-stack/docs/AUTOSTART.md`).
`rs_jb_wake.py` needs FTP for target staging and log reads; if ftpsrv did
not load, load `local/ftpsrv` from pldmgr before using the tool. Because
kstuff and ShadowMountPlus are missing, expect
`RESULT FAIL action=skip skip=pldmgr_alive ... error=service_missing ...
exit=7`. This checks only fail-closed service reporting. Do not call it Rest
Mode success. For the PASS skip test, use a fresh jailbreak with the full
stack alive and no game/FPKG open.

Check state and logs:

```sh
$PY retail-stack/tools/rs_jb_wake.py --host "$CONSOLE_IP" status
$PY retail-stack/tools/rs_jb_wake.py --host "$CONSOLE_IP" status --require-pass
```

Default `status` is read-only and nonfatal. It includes the parsed latest
`RESULT` block as `wake_result`. `status --require-pass` exits nonzero unless
the latest complete `RESULT` line is `PASS`; stale earlier `PASS` lines and
missing or malformed results fail closed.

### Step A — skip-path test first (production supervisor)

1. Load the production supervisor while pldmgr and elfldr are alive:

```sh
$PY retail-stack/tools/rs_jb_wake.py --host "$CONSOLE_IP" stage-supervisor --load
$PY retail-stack/tools/rs_jb_wake.py --host "$CONSOLE_IP" logs --lines 20
```

`stage-supervisor` checks that `/data/rs/payloads/autoload.elf` matches the
pinned autoloader before upload.

2. Confirm `/data/rs_wake.log` has `target verified` and
   `ready waiting_for_sigcont`.
3. Enter Rest Mode. Wait about 60 s. Wake the console.
4. Read logs:

```sh
$PY retail-stack/tools/rs_jb_wake.py --host "$CONSOLE_IP" logs --lines 20
```

Pass: `RESULT PASS action=skip skip=pldmgr_alive pldmgr=0.6.6
elfldr=ready kstuff=present shadowmountplus=present ftpsrv=present exit=0`,
no duplicate pldmgr, and elfldr still alive. If any service is missing, the
log has `RESULT FAIL ... error=service_missing ... exit=7`; if the service
scan fails, `error=service_scan_failed ... exit=7`. Stop on failure.
`rs_jb_wake.py status --require-pass` must exit 0 for the PASS case. The
supervisor exits after one wake action. Confirm it is gone before loading
another one. A startup duplicate or startup scan failure logs `exit=6` and
does not arm; a wake-time pldmgr scan failure logs `exit=5`.

### Step B — marker send test (test supervisor)

The test build bypasses the pldmgr-alive skip and forces one send to
`/data/rs_wake_target.elf`. It cannot target the real autoloader.

1. Stage the marker target and upload/load the test supervisor:

```sh
$PY retail-stack/tools/rs_jb_wake.py --host "$CONSOLE_IP" stage-test --load
$PY retail-stack/tools/rs_jb_wake.py --host "$CONSOLE_IP" logs --lines 20
```

2. Confirm `target verified` and `ready waiting_for_sigcont` in
   `/data/rs_wake.log`. The marker log is absent or has no new line before
   wake.
3. Enter Rest Mode. Wait about 60 s. Wake the console.
4. Read logs:

```sh
$PY retail-stack/tools/rs_jb_wake.py --host "$CONSOLE_IP" logs --lines 20
```

Pass: exactly one `resume count=1` line, one
`test_target bypass_pldmgr_skip=1` line, one fresh marker line in
`/data/rs_wake_target.log`, and one
`RESULT PASS action=send force=test_target bytes=...` line. No duplicate
pldmgr. No panic, reboot, hang, or storage repair.

Stop on any failure. Power-cycle and inspect logs. Do not retry in the same
boot. The supervisor exits after one wake action; confirm it is gone before
loading another one. A startup duplicate or startup scan failure logs `exit=6`
and does not arm; a wake-time pldmgr scan failure logs `exit=5`.

### Step C — default autoload target (production supervisor)

Only after Step A and Step B pass:

1. Confirm both autoload paths still match.
2. Load the production supervisor:

```sh
$PY retail-stack/tools/rs_jb_wake.py --host "$CONSOLE_IP" stage-supervisor --load
```

3. Enter Rest Mode briefly, wake, and read logs with
   `rs_jb_wake.py --host "$CONSOLE_IP" logs --lines 20`. Check the parsed
   result with `rs_jb_wake.py --host "$CONSOLE_IP" status --require-pass`.
4. Pass: no panic, reboot, hang, or storage repair, and no duplicate pldmgr.
   For the default send path, the log must show
   `RESULT PASS action=send bytes=<n> target=/data/rs/payloads/autoload.elf exit=0`.
   Only that line verifies the production send path.
   If the log shows `action=skip skip=pldmgr_alive` or
   `skip=pldmgr_process_alive`, that only repeats the skip behavior. Record
   the default send path as NOT VERIFIED. A normal Rest Mode wake where
   pldmgr survives does not test that send path.

Limits to record:

- The supervisor is one-shot and is not automatically re-armed by pldmgr.
- When pldmgr is alive, the supervisor checks kstuff, ShadowMountPlus, and
  ftpsrv with a read-only process scan and logs present/missing for each. A
  missing service or failed scan exits `7` with `RESULT FAIL`. It does not
  relaunch or repair them. pldmgr wake resets autoload status and restarts
  HTTP, but it does not rerun the autoload list.
- If pldmgr process exists but HTTP is not ready, the production supervisor
  exits `4` and does not launch a duplicate. If the pldmgr process scan
  fails, it exits `5` and does not send. A startup duplicate or startup scan
  failure exits `6` before arming.
- Never stack two kstuff builds. The rest-safe kstuff-ng v1.06 build
  (`4774ca67…`) is a separate console test.

## Rollback

Restore the pldmgr config and `/data/pldmgr/autoload.txt` from the backup:

```sh
$PY retail-stack/tools/rs_jb_stage.py --host "$CONSOLE_IP" rollback
```

This does not remove the `ELNA00001` tile or the staged autoloader file. To
remove the tile, use PS5 Settings -> Storage and delete the app. The old
`/data/elnino_autoloader/` path is untouched. `rs_jb_tile.py` does not
uninstall the app. `elnino_autostart.py` is the older upstream v1.0.7 setup
tool and is not used for the new tile install.

Rollback preflights pldmgr version, no running game, and FTP only. It does
not require kstuff, ShadowMountPlus, or the three autoload slots, so it
remains usable to recover an incomplete stack.

## Offline test commands

All tests are host-only. They do not contact the console.

```sh
cd /path/to/ps5-webkit-recon
bash retail-stack/tests/run_all.sh
```

Or run specific suites:

```sh
bash retail-stack/tests/jailbreak_page/run_tests.sh
bash retail-stack/tests/jailbreak_build/run_tests.sh
bash retail-stack/tests/rs_jb_stage/run_tests.sh
bash retail-stack/tests/rs_jb_bench/run_tests.sh
bash retail-stack/tests/rs_jb_serve/run_tests.sh
bash retail-stack/tests/rs_jb_tile/run_tests.sh
bash retail-stack/tests/rs_jb_wake/run_tests.sh
bash retail-stack/tests/rs_wake_supervisor/run_tests.sh
bash retail-stack/tests/rs_jb_autoloader/run_tests.sh
bash retail-stack/tests/c0_bundle/run_tests.sh
bash retail-stack/tests/kdump_verify/run_tests.sh
bash retail-stack/tests/rs_capabilities_v2/run_tests.sh
bash chains/fontranges-1442/tests/run_tests.sh
```

## Session checklist

- [ ] Session 1: baseline, staging, autoload config, and backup — NOT YET RUN
- [ ] Session 2: fresh-boot El Nino baseline and timing row — NOT YET RUN
- [ ] Session 3: LAN wrapper page test and stack verification — NOT YET RUN
- [ ] Session 4: offline tile install, 20 cached files, marker, both autoload
      paths, one-tap test — NOT YET RUN
- [ ] Session 5: full-stack production skip PASS, then harmless
      test-supervisor marker test, then production default target; minimal-stack
      run must fail closed with exit 7 — NOT YET RUN
- [ ] Fresh-boot comparison rows pass before any release claim — NOT YET RUN
