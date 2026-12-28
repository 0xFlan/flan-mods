# Decisions — 27 Dec 2026 (user direction)

This note records the user's direction of 27 Dec 2026 and how it amends the
design of record
(`../../docs/xom-research-2026-12-26/audit-retail-stack-2026-12-27/debate/30-rebuttal-final-design.md`)
and `docs/SAFETY.md`. Where it conflicts with older approval wording, this
note wins.

## User direction

- "There are no restrictions as long as we can get it to work."
- The one hard rule: **any code we write that writes to the kernel must not
  result in a kernel panic.**
- End goal: a working debug/cheat menu for **retail GTA VI (PPSA01547
  01.003.001, PS5 FW 14.42)**, plus a mod loader for the retail game with
  mods running on it.
- The Mac has only about 41 GiB free. **Do not extract the 223 GB
  `app.pkg`.** Read selected small game files from the console while the
  title runs (the mounted PFS view) instead.

## What is relaxed or replaced

- **Per-step approvals:** the design's "every console step needs separate
  explicit approval" is replaced by blanket permission for this project's
  console work. Record the exact payload SHA-256 and slot before a load;
  stop on a mismatch.
- **Gate I0 copy flow:** the two-approval listing/plan copy flow is
  superseded as the input route. Step 1 was run on 27 Dec 2026 and found
  only `app.pkg` plus metadata (container-only; NO-GO as originally
  written). The new input route is a read-only runtime read from the
  running title's mounted PFS path through ftpsrv, with allowlists and
  size caps; no 223 GB copy.
- **"No new kernel work":** kernel-adjacent work proceeds where it is
  needed for the goal (loader, T2 lab, PAID/A0 if pursued), subject to the
  panic-safety rules below.
- **Design defaults that were gated on user choice:** kstuff build,
  ShadowMount+/AMPR and autoload use are the user's choice. The console
  already runs its own payload set (observed 27 Dec 2026: pldmgr 0.6.6,
  elfldr on port 9021, ftpsrv on port 2121, kstuff, ShadowMount+
  1.17beta13b, El Nino). One menu / one slot owner at a time still holds.
- **Real-byte work:** the I0 NO-GO stop on archive, PAID and native work
  is lifted for files read through the approved runtime route.

## What stays binding (panic safety)

- **No kernel panic and no crash chain.**
- Kernel-writing code must be panic-safe: validated address ranges and
  canonical checks, audited primitives, readback, fail-closed on any
  mismatch, stop on the first mismatch, and no retry in the same boot.
- Never call an unverified kernel function pointer; `nptxo` stays
  never-called (A1 research only).
- Never DMAP-read or patch live XO game `.text` on 14.42 (the game's
  `.text` is execute-only; a DMAP read causes a kernel panic). Use
  data-slot/vtable hooks only.
- Fresh save backup and a separate manual save before any test that
  starts GTA VI; story mode only; never GTA Online.
- Record the payload SHA-256 and slot; write logs and `fsync`'d stage
  markers where the design calls for them.
- RAM-only changes; no on-disk stock-file edits; no on-disk `eboot.bin`
  patch.
- No game bytes, keys, saves or extracted text in the repo, reports or
  packs. `inputs/` and `local-keys/` stay gitignored; keys are mode 0600.
- Recovery: on panic/hang/crash, power-cycle, re-run El Nino, verify
  kstuff, reload pldmgr + ftpsrv, collect logs, restore saves if needed,
  stop and analyze. Do not retry the failed step in the same boot.

## Console facts observed (read-only recon, 27 Dec 2026)

- `/user/app/PPSA01547`: only `app.pkg` (223,146,672,128 bytes),
  `app.crc`, `app.json`, `app.pbm`, `app.pbm.backup`, `app.xml`. No loose
  `eboot.bin`, RPF or `data/` tree.
- `/mnt/pfs` is empty and `/mnt/sandbox` has only system sandboxes while
  GTA VI is not running. A running title is expected to expose its
  mounted PFS view under `/mnt/sandbox/pfsmnt/PPSA01547-app0` (to be
  confirmed while the title runs).
- `/data/kstuff-dump/kernel_data.bin` (14.42 kernel data dump, about
  52 MB) and `/data/kstuff-dump/info.txt` are on the console; a GTA VI
  save snapshot exists under `/data/save_files/gta6_snapshots`.
- `gtm-1003-1442.elf` is installed and its loader log shows GTM.elf was
  sent to port 9021; earlier analysis says GTM needs `.text` read/write
  and is blocked by XO on retail 14.42, so it is not treated as a working
  menu.
- The MIT OpenLeonidaMenu/LeonidaPro PR #8 tree (`/tmp/leonida-pr8-read`)
  builds offline with the pinned `sdk-nxg` recipe; the upstream
  LeonidaPro releases are MIT data-only menus aimed at 14.42 /
  01.003.001. The vendored base is being set up for E2a.

## Current status and next steps

1. **Runtime read:** confirm the mounted PFS path while GTA VI runs in
   story mode; read selected small files read-only through ftpsrv (at most
   4 MiB each) into `inputs/`. **Never fetch `eboot.bin` or other large
   files over the live mount:** a 194 MB `eboot.bin` RETR on 27 Dec 2026
   (Wave 3) timed out and the console then kernel panicked
   (`inputs/console-panic-2026-12-27.md`). `tools/runtime_read.py fetch`
   now refuses `eboot.bin` and caps every fetched file at 4 MiB. Do not
   bulk-copy the 223 GB package.
2. **E2a / E2b:** vendor the MIT `vendor/olbase` loader base, harden the
   kernel-write paths (DMAP base canonical/range/alignment checks, slot
   page VMA checks, lock/room re-checks, stage markers), add host mocks
   and a static audit, build; then load the check-only build, then the
   menu, on the console in GTA VI story mode (elfldr port 9021).
3. **Host, menu and mod loader:** integrate the RS host, RS Menu and
   `.rsmod` mod loading on the loader base; first-party trainer/debug
   features; P-A text/scalar recipes; Luau only if the fit gate passes.
4. **A0 / PAID:** blocked, not failed; the 5-day timebox has not started.
   Own `eboot.bin` is still needed, but it is not fetched over the live
   mount (see the 27 Dec kernel panic above). The 14.42 kernel proof
   source for A0 items 3–4 is still missing. Do not write PAID without A0
   proof.
