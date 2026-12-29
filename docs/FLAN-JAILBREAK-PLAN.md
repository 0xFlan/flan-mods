# Flan's Jailbreak — ownership and build plan (PS5 14.42)

Date: 2026-12-28 (status updated 2026-12-29). Status: planning record plus the
custom C0.1 entry bundle. The current one-tap boot is an interim El Nino +
eymenhuda baseline; it is not Flan's Jailbreak and carries no Flanito branding.
The Flanito custom-hybrid UI now lives on the entry-only bundle at
`chains/flan-1442/entry/c0.1/index.html`; it credits the Galberik entry layer
and states clearly that the bridge, kernel, full chain, payload runner, and
offline tile are not built yet.

## 0. Goal and bar

Build our own 14.42 jailbreak and offline tile that are genuinely ours,
distinct from El Nino and eymenhuda, and measurably better in quality and
reliability. Borrowed pieces are allowed only when credited, kept under their
licenses, and limited to the smallest useful part. Every “better” claim needs
console evidence on this console.

## 1. Current stack provenance (interim baseline)

| Component | Current source | License / credit | Status in plan |
| --- | --- | --- | --- |
| WebKit + kernel exploit engine (`xom/jailbreak-1442/el_nino/`) | BreadJS/elnino `c8f63be…`, modified wrapper | GPL-3.0; notices, source offer, `VENDOR.md`; keep `LICENSE` | Borrowed third-party. Temporary. Replace with own chain. |
| Offline tile installer + app (`xom/jailbreak-1442/autoloader/`) | eymenhuda/elnino-autoloader v1.0.7 fork `1.0.7-rs1`; app `ELNA00001`, title `ElNino eymenhuda's Fork v1.0.7` | GPL-3.0; libmicrohttpd 1.0.1 statically linked (LGPL-2.1-or-later) is a release blocker | Modified third-party. Temporary. Replace with own tile/installer. |
| Bootstrap `/data/rs/payloads/autoload.elf` and `/data/elnino_autoloader/autoload.elf` | eymenhuda/itsPLK unified autoloader v0.1.8 with embedded pldmgr 0.6.6 | GPL-3.0; pinned size/SHA-256 | Borrowed. Temporary. Replace with own boot runner. |
| Payload Manager 0.6.6 | itsPLK/ps5-payload-manager | GPL-3.0; SHA-256 `a8034055…` | Borrowed. Temporary on the boot path; host tools use its HTTP API today. |
| elfldr v0.28 | ps5-payload-dev/elfldr, commit `8e1af353…` | GPL-3.0-or-later; SHA-256 `64f883bd…` | External runtime dependency. Keep while needed; own loader at K5. |
| kstuff (`kstuff-1442.elf`), ShadowMountPlus `1.17beta13b`, ftpsrv 14.42 | Third-party payloads | Pinned size/SHA-256 in `AUTOSTART.md`; exact upstream source/license still must be recorded in notices before release | External runtime dependencies. Keep pinned; never auto-repair or stack kstuff builds. |
| Wrapper handoff and page changes (`rs_handoff.js`, wrapper edits) | Original RetailStack code inside the GPL-3.0 `el_nino/` tree | GPL-3.0-compatible; notices kept | Ours. Keep as the handoff layer. |
| Host tools (`rs_jb_stage.py`, `rs_jb_bench.py`, `rs_jb_serve.py`, `rs_jb_tile.py`, `rs_jb_wake.py`, `rs_jb_health.py`, `elnino_autostart.py`, `kdump_verify.py`, `kdump_k2_verify.py`, `rs_capabilities_v2.py`, `c0_bundle_check.py`) | Original RetailStack code | MIT; no GPL console code | Ours. Keep and extend. |
| Wake supervisor (`xom/jailbreak-1442/wake-supervisor/`) | Original RetailStack code | GPL-3.0-or-later | Ours. Offline-verified only; no console Rest Mode test yet. |
| T2 lab (`retail-stack/xom/lab/`) | Original RetailStack console payload | GPL-3.0-or-later (SDK build) | Ours. All six stages passed one per boot on build 171,512 B, SHA-256 `3a810d65…` (2026-12-28). Own lab evidence, not entry/bridge/loader proof. |
| `chains/fontranges-1442/` host model and C0 bundle | Original code adapted from Galberik 2.0 commit `094e262…` | MIT plus credit/link clause; `LICENSE` and `NOTICE.md` kept | Ours above the entry. Host tests pass. 14.42 offsets are inherited from 14.40, not own calibration. C0 approval is still `TEMPLATE_NOT_APPROVED`. |

Out of scope for this plan: the GTA VI mod/menu/runtime trees
(`vendor/olbase/`, `menu/`, `host/`, and related GTA work).

## 2. Target architecture for Flan's Jailbreak

1. **Own exploit chain (entry -> bridge -> kernel -> loader).**
   - Entry: attributed Galberik Userland 2.0 14.42 path (MIT plus credit/link
     clause, commit `094e262…`) in our own runtime layout with per-file
     headers, notices, and own 14.42 calibration replacing inherited 14.40
     offsets. Clean-room FontRanges entry stays the fallback if ownership
     requires it or the entry/bridge fails.
   - Bridge: own repeated range-write redirect (read plus constrained
     userland write), then own 28-qword read/write/call4 ROP chains. No
     6-argument claim until SROP or a separately calibrated gadget set exists.
   - Kernel: locked order T3 GPU/DMA gate -> K1a fd reclaim/leak -> K2
     read-only identity -> K1b fake pipe -> K3 own 16 KiB page -> K4 own
     `ucred` -> K4b own sandbox check -> K5 own loader with fresh nonce, hash,
     and payload-start marker. `security_flags` is record-only; no `nptxo`.
   - Loader: own loader; rejects wrong hashes; negative wrong-hash test before
     any positive proof; fixed delay, bare port connect, or stale marker is
     not success.

2. **Own boot runner.** A small own payload/runner that starts pinned payloads
   (hash-verified) in order through elfldr or the own loader. It uses readiness
   conditions instead of blind waits, writes its own error codes and evidence
   log, and does not auto-repair. It replaces pldmgr and the unified autoloader
   on the boot path after migration. Host tools currently depend on pldmgr's
   HTTP API, so migration and compatibility must be planned, not assumed.

3. **Own offline tile.** Own title ID (verify it is unused), own name
   (“Flan's Jailbreak” working title), icon, installer ELF, page cache,
   update/rollback rules, and verification markers. It must not use
   eymenhuda's app ID, title, page, or installer code. The page hosts our
   wrapper first and the own chain later. Avoid static libmicrohttpd or meet
   the LGPL source/relinking duty before any distribution.

4. **Own evidence and reliability.** Measured boot rows, timing rows, a
   20-fresh-boot sheet, Rest Mode supervisor runs, and a separate GPL El Nino
   benchmark lane measured on the same sheet. The current one-tap result is the
   interim baseline, not proof of the own chain.

What makes it different and better (each item needs evidence): own chain code
and own 14.42 calibration; readiness/hash/nonce checks instead of fixed waits;
own tile identity, installer, and logs; measured reliability and timing against
the interim baseline. No “better than El Nino” claim before M5 passes.

## 3. Honest status today

- The interim one-tap cold boot works on the El Nino engine with the eymenhuda
  tile. On 2026-12-28 the autoload list `ftpsrv, kstuff, !10000,
  shadowmountplus` completed with `outcomes=sss`, pldmgr 0.6.6, and all
  required services present. One baseline row exists; tap-to-ready timings
  were not measured because the host check started after the stack was ready.
- Own chain: no own 14.42 entry calibration has been run and there are zero
  own 14.42 WebKit evidence rows. The own 14.40 full-chain work stops at Stage 5
  (`arw-no-found iter-cap`). There is no own ARW, R3, kernel, or loader proof.
- The own T2 lab passed all six stages (copyin, mmap, dmap, mprotect, stub,
  flow) one per boot on build 171,512 B, SHA-256 `3a810d65…`. That is
  kernel-adjacent lab evidence only; T2 stays an optional reference, not an
  entry/bridge gate or a `required_by` capability.
- `chains/fontranges-1442/` host models pass host tests. The C0 bundle is
  `9ef1bc1c…`; `C0-APPROVAL.json` is still `TEMPLATE_NOT_APPROVED` with
  `run_authorized=false`. The wake supervisor is offline-verified only.
- No claim is made for own-chain completion, “better than El Nino”, 6-argument
  native calls, zero-tap cold boot, hypervisor/XOM/PAID/`nptxo`, or Rest Mode
  auto-rearm.

## 4. Phased backlog M0–M5

These phase names are this plan's labels; they are not the same as the M1/M2/M3
labels used in wave6.

**M0 — Provenance and own host model (mostly done, offline).**
- T0.1: Create the clean own runtime copy of the Galberik 14.x entry files
  when M1 starts (proposed new tree `xom/jailbreak-1442/flan-chain/`), with
  MIT+credit headers and notices. Exclude the audit clone's `.git`, `certs/`,
  `payloads/`, and 13.60 `userland/`/`kernel/` files. Owner: `flan-chain` +
  notice updates.
- T0.2: Prepare the C0 approval record from observed console data only.
  Never pre-fill or fake `operator`, time, boot counter, or console state.
  Owner: `chains/fontranges-1442/c0/` plus the operator.
- T0.3: Record exact upstream source, version, hash, and license for kstuff,
  ShadowMountPlus, and ftpsrv. Resolve the LGPL static-link duty for the
  interim installer before distributing it. Owner: notices/license matrix.
- Gate: host tests pass; no console contact.

**M1 — Own 14.42 entry calibration (C0, first console step).**
- One fresh full power-off boot; open the C0 page bundle; one tap; no retry;
  unmodified entry-only chain; no range-write, ARW, R3, kernel, or loader.
- Gate: `entry_ok=1`, vtable/module base shape and alignment correct, clean
  return and console health, one fresh evidence row with the pinned hash, no
  crash or reboot. Stop on failure and power-cycle.

**M2 — Own bridge (C1; one fresh boot per subtest).**
- Bridge-2a redirect read; Bridge-2b pair write/readback; Bridge-2c one-shot
  ROP read; Bridge-2d one-shot ROP write; then 4-argument native call
  (`getpid`, `gettimeofday`, own `mmap`/`munmap` readback).
- Gate: each subtest passes on a fresh boot with an own evidence row and a
  restore/health check. Stop on mismatch, OOM, or crash. No kernel target.
- Keep range-write tests and final-ROP tests in separate boots.

**M3 — Own kernel stage and loader (K order locked).**
- T3 GPU/DMA gate -> K1a fd reclaim/leak -> K2 read-only identity with two
  agreeing anchors and build string -> K1b fake pipe -> K3 own 16 KiB page ->
  K4 own `ucred` -> K4b own sandbox check -> K5 own loader.
- K5 gate: negative wrong-hash test first, then pinned hash + fresh 128-bit
  nonce + payload-start marker in the own evidence log. Bare port, fixed
  delay, or stale marker fails.
- Gate per stage as locked in `wave6/08-debate-judge.md` §3.1. No stage skips;
  no kernel, GPU, fd, or credential write before its prerequisites pass.

**M4 — Own delivery: boot runner and offline tile.**
- Boot runner: measures readiness with hash-pinned payloads, own error codes
  and log; host tests first; console test after M1/M2. Replace pldmgr and the
  unified autoloader on the boot path after host tools are migrated.
- Tile: own title ID/name/icon/installer/page cache/update/rollback; verify the
  title ID is unused; no eymenhuda app or code; page hosts the wrapper first,
  then the own chain.
- Gate: one-tap offline cold boot with PC, DNS, and network off; no El Nino or
  eymenhuda tile/code loaded; own evidence log; install, update, and remove
  tests; two reproducible builds.

**M5 — Reliability, Rest Mode, comparison, release.**
- 20 fresh full power-off boots, one tap each, thresholds from wave6/04:
  final success >=18/20, first-attempt success >=16/20, zero restore failures,
  zero crashes/panics/reboots. Any restore failure or crash restarts the sheet
  at boot 1 with a new hash.
- Rest Mode supervisor tests in RUNBOOK order (skip, marker target, default
  target) with no game/FPKG open; record pass/fail honestly.
- Separate GPL El Nino benchmark lane on the same sheet, comparing like stages
  only. Public release only with credits, notices, and evidence.
- Gate: all above pass; only then may we say “better than El Nino”.

## 5. Safety and license non-negotiables

- No panic or crash chain; no runtime kernel `.text` reads; no live XO DMAP
  reads; no remote `mprotect(7/5)` on live XO text or kstuff; never call
  `nptxo`; no unproven offsets; no same-boot retry after a chain failure or a
  post-forge mismatch; no kstuff/ShadowMountPlus auto-repair.
- Stock kstuff stays unmodified; never stack two kstuff builds. Keep games and
  FPKGs closed for kernel, GPU, fd, credential, and Rest Mode tests.
- GPL code stays GPL with source/notice compliance. The Galberik entry keeps
  the full MIT plus credit/link license and visible credit when published.
  Never import El Nino code, offsets, syscall numbers, or payload bytes into
  our runtime. Never ship the audit clone or its private key.
- Each borrowed piece is named with upstream, version, hash, license, and
  credit in the notices before release. Our own console code is
  GPL-3.0-or-later; our host tools stay MIT.
- Report only observed results; mark facts as verified, author-reported,
  inferred, or unknown.

## 6. Immediate next actions

1. Prepare the C0 approval record and the operator steps for one fresh boot
   (read-only entry calibration). No console run starts without an approval
   record.
2. Build the clean own runtime copy of the attributed Galberik entry with
   headers and notices; keep the audit clone out of the runtime.
3. After C0 evidence exists, build the Bridge-2a page/bundle and host test.
4. Draft the own tile identity, title ID check, and installer design; resolve
   the LGPL static-link duty before any distribution.
5. Draft the own boot runner spec with readiness checks, hash pins, and error
   codes, with host tests.
6. Keep the interim El Nino baseline working and clearly labelled interim
   while these workstreams run.
