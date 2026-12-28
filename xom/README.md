# `xom/` — console payload sources (GPL-3.0-or-later)

This tree holds RetailStack console payload sources. Files here are built or
linked with the GPL-3.0 PS5 payload SDK (see `lab/README.md` and
`../vendor/olbase/README.md` for the exact build recipes), so the tree is
**GPL-3.0-or-later**. See `LICENSE` (GPL-3.0 text) and `../LICENSE-MATRIX.md`.

**Status: T2 gate PASSED on the console with the flow-redesign build
(171,512 bytes, SHA-256 `3a810d65…`): all six stages (`copyin`, `mmap`,
`dmap`, `mprotect`, `stub`, `flow`) passed one stage per boot on 2026-12-28,
no panic. Final `flow`: PASS exit 0 steps=16, own payload pid 111, GTA VI
pid 87 untouched (`../inputs/t2-flow-new-2026-12-28/`). The earlier fixed
build (171,448 bytes, SHA-256 `f16fcb74…`) passed `copyin`, `mmap` and
`dmap` (2026-12-28T02:11:44Z, 02:45:33Z and 03:48:44Z; slot
`local/rs_t2_lab`, own processes pid 102 and pid 95, paddr rc=0, DMAP alias
preflight rc=0, 16 KiB readback match, `dmap` DMAP fill/readback match
len=0x4000, exit 0, no panic). The earlier 2026-12-28 run failed closed at
the paddr preflight before any kernel write. The `flow` stage was redesigned
offline for 16 KiB pages (32 KiB region: 16 KiB code page + 16 KiB data
page) and a new build was made (171,512 bytes, SHA-256 `3a810d65…`;
`make check`: 83 mutation tests rejected, 248 host plan checks, zero
warnings); it was uploaded once (`mode=replace`) and ran `copyin`
(2026-12-28: PASS exit 0 steps=8, own payload pid 106, GTA VI pid 87
untouched), `mmap` after a reboot (PASS exit 0 steps=5, own payload pid 99,
GTA VI pid 88 untouched), `dmap` after a reboot (PASS exit 0 steps=8, own
payload pid 112, GTA VI pid 88 untouched), `mprotect` after a reboot (PASS
exit 0 steps=8, own payload pid 109, GTA VI pid 87 untouched), `stub` after
a reboot (PASS exit 0 steps=11, own payload pid 110, GTA VI pid 87
untouched) and `flow` after a reboot (PASS exit 0 steps=16, own payload pid
111, GTA VI pid 87 untouched); no panic. Gate T2 is PASS on this build.
E2a closure is recorded in `../docs/E2A.md`; E2b check-only passed on 28 Dec
(GO) and the release menu ELF loaded once (stage `loaded`, session `ready`;
`../inputs/loader-check-e2b-2026-12-28/`, `../inputs/menu-e2b-2026-12-28/`);
on-screen open and clean exit pending.** Nothing else here is loaded on the
console yet. The
console already runs its own payload set (pldmgr, elfldr, ftpsrv, kstuff,
ShadowMount+). The user gave blanket permission for console work on
27 Dec 2026; any code here that writes to the kernel must be panic-safe
(`../docs/DECISIONS-2026-12-27.md`, `../docs/SAFETY.md`).

## What exists now

- `lab/` — expanded T2 controlled-lab payload source (`rs_t2_lab.elf`;
  earlier fixed build SHA-256 `f16fcb74…` ran `copyin` once on 2026-12-28T02:11Z:
  PASS exit 0, paddr/DMAP alias/16 KiB readback all OK, no panic;
  `mmap` once on 2026-12-28T02:45Z: PASS exit 0 steps=5, VMA observed=3,
  no panic; `dmap` once on 2026-12-28T03:48Z: PASS exit 0 steps=8, paddr
  rc=0 first_paddr=0x17924000, DMAP alias preflight rc=0, DMAP
  fill/readback match len=0x4000, VMA observed=3, no panic; the earlier
  build failed at the paddr preflight before any kernel write. `flow` was
  redesigned for 16 KiB pages and rebuilt (171,512 bytes, SHA-256
  `3a810d65…`); this build ran `copyin` (2026-12-28: PASS exit 0 steps=8,
  own pid 106, GTA VI pid 87 untouched), `mmap` after a reboot (PASS exit 0
  steps=5, own pid 99, GTA VI pid 88 untouched), `dmap` after a reboot
  (PASS exit 0 steps=8, own pid 112, GTA VI pid 88 untouched) and
  `mprotect` after a reboot (PASS exit 0 steps=8, own pid 109, GTA VI pid
  87 untouched), `stub` after a reboot (PASS exit 0 steps=11, own pid 110,
  GTA VI pid 87 untouched) and `flow` after a reboot (PASS exit 0 steps=16,
  own pid 111, GTA VI pid 87 untouched); no panic. All six T2 stages PASS on
  this build; gate T2 PASS).
  Runs in its own payload
  process only; never targets GTA VI.
  Source: `lab/t2_lab.c`, `lab/t2_sys.c`, `lab/t2_plan.c` (+ headers, Makefile,
  README). Host tests: `../tests/t2_host/` (source audit + 248 checks).
- `NOTES-paid.md` — A0 offline proof-or-kill notes for the PAID fallback-list
  route. No values or inputs here.
- `NOTES-nptxo.md` — A1 offline-only `nptxo` study notes. Never called.
- `LICENSE` — GPL-3.0 text (copied from the SDK license, license text only).

`rs_probe.elf` (read-only S1 probe) and `rs_paid.elf` (PAID writer) are later
work packages. They are not written in this wave.

## Gate position (from `30-rebuttal-final-design.md` §2.5, amended 27 Dec 2026)

Order:
`runtime read -> A0/A1 offline tracks -> T2 expanded -> E2a audit + E2b loader
smoke (MIT olbase; Lane A, independent of PAID) -> S1 -> S2-P (only if A0) ->
S3a/S3b/S4 -> S5 -> U gates`.
The optional MIT/LeonidaPro E2-ref reference run is not a dependency. The
user's 27 Dec 2026 direction replaces per-step approvals with blanket
permission (`../docs/DECISIONS-2026-12-27.md`); hash/slot records and
panic-safety checks stay.

T2 is the **first console write test** and a hard precondition for E2b, S1 and
PAID. It needs:

1. offline source audit and host tests (`cd lab && make check`);
2. a recorded payload hash and documented build recipe;
3. one stage per boot, recorded hash and slot, clean chain on the console
   (pldmgr, elfldr, ftpsrv, kstuff as it runs);
4. stop on any mismatch, reboot, verify kstuff, no retry in the same
   boot, never run GTA tests after a T2 failure.

T2 is **kernel-adjacent** and labelled **kernel panic possible** (bad VMA
protection, DMAP leaf or helper bug). Host tests prove only portable logic.
No console step is zero-risk; only PC-side/offline tools are.

## Never in this tree

- No `nptxo` call, sysctl registration or unverified kernel function pointer.
- No live or remote `mprotect` on game `.text`, no `mprotect` on kstuff, no
  DMAP reads of still-XO game text, no runtime reads of kernel `.text`.
- No patched/rebuilt kstuff without a dedicated safety review; no on-disk
  stock-file edits or `eboot.bin` patch; no two menus or two slot owners.
  ShadowMount+ and autoload use are the user's choice.
- No game bytes, keys, saves or extracted text.

Design of record:
`../../docs/xom-research-2026-12-26/audit-retail-stack-2026-12-27/debate/30-rebuttal-final-design.md`.
Safety rules: `../docs/SAFETY.md`.
