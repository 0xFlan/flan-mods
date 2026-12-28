# RetailStack safety rules (binding summary)

The only hard rule is **no kernel panic and no crash chain**. This file
summarizes the binding rules from
`../../docs/xom-research-2026-12-26/audit-retail-stack-2026-12-27/09-panic-safety-review.md`
and the design of record
`../../docs/xom-research-2026-12-26/audit-retail-stack-2026-12-27/debate/30-rebuttal-final-design.md`
(§2, §7), as amended by the user's direction of 27 Dec 2026
(`docs/DECISIONS-2026-12-27.md`).

The user gave blanket permission for this project's console work on
27 Dec 2026 ("no restrictions as long as we can get it to work"). Per-step
approval requests are therefore not required. What stays binding is that
any code that writes to the kernel must be panic-safe: validated ranges and
addresses, audited primitives, readback, fail-closed, stop on first
mismatch, and no retry in the same boot. Record the exact payload SHA-256
and slot before each load. `xom/lab/` and the vendored loader sources are
kept to that standard. If this summary and the design of record differ on
kernel safety, the design wins; on approvals and input route, this summary
and `docs/DECISIONS-2026-12-27.md` win.

## 1. Gate order (as amended 27 Dec 2026)

```
runtime read (mounted PFS while GTA runs; replaces the I0 copy route)
  -> A0/A1 offline proof tracks (blocked on a 14.42 kernel proof source)
  -> T2 expanded controlled lab (own payload process, never GTA)
  -> E2a static audit + E2b our loader smoke (MIT olbase; Lane A, independent of PAID)
  -> S1 read-only probe (GTA story, no menu)
  -> S2-P PAID (only if A0 proved)
  -> S3a own-page test in GTA -> S3b one cold text-tail byte
  -> S4 readable text + own-page exec
  -> S5 host handoff (log-only data slot, RS Menu, hello Luau)
  -> U gates
```

No gate is skipped where its safety check still applies; no retry after a
failed step in the same boot. The optional MIT/LeonidaPro reference run
(gate **E2-ref**) is not a dependency of E2b or Lane A. Any GTA-specific
step that cannot be reproduced outside the game stays a first GTA step
with the same safety checks.

## 2. Gate details that matter now

- **I0 / runtime input read (route superseded 27 Dec 2026).** Historical:
  the approved step 1 listing of `/user/app/PPSA01547` on 27 Dec 2026
  found only `app.pkg` (a 223 GB container) plus metadata, with no
  `eboot.bin` or archives; under the original gate I0 was NO-GO and no
  file was copied. New route: read selected small files from the running
  title's mounted PFS view (expected under
  `/mnt/sandbox/pfsmnt/PPSA01547-app0`) through ftpsrv read-only while GTA
  VI runs in story mode. Do not copy the 223 GB package to the Mac (about
  41 GiB free). Use a read-only FTP client with allowlists, size caps and
  a SHA-256 manifest; no write verbs. Record sizes and SHA-256; keys stay
  in `local-keys/` (0600). Back up saves first; **never fetch `eboot.bin`
  or large files over the live mount while the game runs**: a 194 MB
  `eboot.bin` FTP fetch on 27 Dec 2026 was followed by a console kernel
  panic (`inputs/console-panic-2026-12-27.md`). The read tool refuses
  `eboot.bin` and caps each file at 4 MiB. If only encrypted files are
  reachable, stop and reassess. Details: `docs/I0.md` §10.
- **A0 — PAID proof (offline, 5-day timebox, proof-or-kill).** Parse the
  user's own SELF (own `eboot.bin` is still needed; it is not fetched over
  the live mount), confirm the XO-eligible header word, verify the fallback list,
  prove from 14.42 code/authoritative decomp that signed retail SELF
  consults the list and the plaintext-pager path accepts our SELF, and
  prove boot-window/lock stability. The SAMU/lock premise is
  `[unverified premise]`. The timebox has not started; no 14.42 kernel
  proof source is available locally yet. If the timebox closes without
  proof, A0 fails and PAID closes permanently with **no live trial**.
  Lane A survives. Do not write PAID before A0 proof.
- **A1 — `nptxo` offline study only.** No runtime call in this program;
  never a product gate. Handler bodies are unknown.
- **T2 — expanded controlled lab (own payload process, never GTA).**
  SDK `kernel_copyin`/`kernel_copyout` on an own mapped page through its
  DMAP alias; fresh anonymous `SYS_mmap` with final prot; a read-only
  alias preflight reads back an own-page pattern with `kernel_copyout` and
  aborts before any kernel write on mismatch; DMAP fill and readback; VMA and
  paddr checks; `kernel_mprotect` on an own RW page
  (RW->RWX->RW) with VMA readback; execute a tiny stub from the own RWX
  page on an own thread, then zero/restore; full own-thread
  `mmap(RW) -> fill-with-address -> SYS_mprotect(RO) -> kernel_mprotect(RX)`
  with pattern, VMA and paddr checks. GO: patterns match, no panic/hang,
  VMA/paddr sane. PTE readback is **not** implemented in the T2 lab; it
  remains a separate prerequisite before any later code-write gate. NO-GO:
  reboot, stop, fix/audit; never make GTA the first target. T2 is a hard
  precondition for E2b, S1 and PAID. Build the current source with its
  documented SDK recipe, record the ELF SHA-256, and run one stage per
  boot (never in GTA).
- **E2a — offline loader static audit (PASS, 2026-12-28; `docs/E2A.md`).** Vendored MIT
  `vendor/olbase` (exact compile/link manifest + `LICENSE-MATRIX.md` +
  notices), panic-safety hardening of the kernel-write paths (DMAP base
  canonical/range/alignment checks, slot page VMA checks, lock/room
  re-checks, stage markers), invariant list, wrapper diff, host mocks for
  plan/slot checks/rollback, and payload hash. GO: build/link clean,
  independent audit clean, tests pass. Status 2026-12-28: PASS; evidence
  in `docs/E2A.md` §3–§9 (offset-seed deferral acknowledged by the user
  on 2026-12-28, limited to the E2b check-only and first menu smoke).
- **E2b — our loader smoke (GTA VI story mode).** Preconditions: T2 pass,
  E2a pass, fresh save backup, recorded payload SHA-256 and slot. Run the
  check-only build first. No PAID dependency, no mods, no Luau, minimal
  first-party page. GO: profile validates, host maps, log starts, RS Menu
  opens with L1+R3, game stable, clean exit. NO-GO: stop, collect logs,
  reboot, fix or drop Phase A; no blind retry. Status 2026-12-28:
  check-only GO (stage `check-done`, `DONE BY DATA, list right, story mode
  found`, no state folder, game stable; `inputs/loader-check-e2b-2026-12-28/`);
  release menu loaded once (stage `loaded`, session `ready`, hooks in
  place, core/UI ready; `inputs/menu-e2b-2026-12-28/`); user confirmed the
  menu opens with L1+R3 on 28 Dec 2026; clean exit pending (user will exit
  GTA VI). A redesigned menu (name `Flan Mods`, Interaction Menu style in
  the upper-left corner below the GTA VI health/armor/focus bars, fixed top
  360 px at 4K, `github.com/0xFlan` credit at the bottom with
  `Based on Open Leonida` under it). Old menu clean exit PASS on 28 Dec
  (`game exited`, stage `done`, session `stage=clean active=0 clean=1`;
  `inputs/menu-e2b-2026-12-28/clean-exit/`). Redesign check-only `60abaf9a…`
  GO (`inputs/flan-check-e2b-2026-12-28/`); redesign menu `54a00d19…` sent
  once and loaded (stage `loaded`, session `ready`, loader pid 154, GTA VI
  pid 130; `inputs/flan-menu-redesign-2026-12-28/menu-send/`); pending
  user visual check with L1+R3 and clean exit.
- **S1..S5, U gates:** read-only first; one variable per boot; per-page
  readability proof before any code write; PTEs stay RX; no hot code
  writes; fail closed.

## 3. Failure domains and labels

| Layer | Realistic worst failure | Label | Gate |
| --- | --- | --- | --- |
| Host tools, validators, packers, simulators, menu mock | none on console (bad pack refused later) | **host only (zero console risk)** | unit/golden tests |
| T2 lab, S1 read-only probe | kernel panic/low if bad kernel VA or read range; else error | **kernel panic possible (low)** | T2/S1 with validated ranges |
| Loader injection, PAID append, DMAP code writes, own-page mapping | kernel panic / SoC reset possible; launch failure; game crash | **kernel panic possible** | A0, runtime read, T2, E2, S1–S5, per-page checks |
| Data-slot hooks, inline catalog hooks, RS Menu, `rs_assets` handlers | game crash/hang; kernel panic only via write path | **game crash possible** | old-value checks, log-only, fail-open, S5/U gates |
| Luau mods, mod loader/validator | game crash/hang; VM/binding bug; save change | **game crash possible** | sandbox, typed API, budgets, safe mode |
| `rs-archive`, `.rspack` content | bad archive -> game crash/hang/refusal; host tool itself safe | **game crash possible** | dual validators, P0 first, stock fallback |
| Saves | loss from gameplay/data changes | backup required | fresh backup + separate manual save; no save API |

Only host-only/offline steps may be called zero-risk. Phase A is **not**
kernel-free: the loader makes a 0x100-byte zero data tail RWX with
`kernel_mprotect` for one stub, then restores it. If `kernel_mprotect` is
refused, the tail is not zero/at least 0x100 bytes, or the mapping does
not end at `base+mapsize`, the loader aborts with no writes and Lane A does
not run.

## 4. Never-run list (summary; full list in `30` §7.3)

1. Never call an unverified kernel function pointer (`nptxo` handlers or
   any other); never register/link `nptxo` sysctl nodes; never hand-build
   `sysctl_req`; never add an un-audited kernel hook for the auth lock.
2. Never run remote `mprotect(7/5)` on live XO `.text`; no remote
   `mprotect` on stock kstuff.
3. Never DMAP-read still-XO game text; never use a DMAP read as a
   readability test; never runtime-read hypervisor-enforced XO kernel
   pages or kernel `.text`.
4. Never assume a guest-PTE bit-58 clear fixes NPT-XO; no custom TLB/IPI,
   hypervisor work or `dipsw` patching.
5. Never load a patched or modified kstuff build from an untrusted source,
   and never rebuild/change kstuff in this program without a dedicated
   safety review. The kstuff build on the console is the user's choice;
   record its hash.
6. Never write kernel memory without KASLR/range validation, a named
   audited primitive, proof gate and readback; never make GTA VI the first
   target for a kernel primitive.
7. Never append PAID without A0 proof, the own-eboot runtime read, T2 and
   S1 checks; if A0 fails, close PAID with no live test; never append
   while GTA is running.
8. Never write hot/multi-word `.text`; no aligned-8-byte atomic as a
   thread-safety substitute; no RWX game `.text`; no code write without
   per-page readability proof and full VA->phys/PTE/DMAP checks.
9. Never swap a data-slot hook without runtime base + writable VMA/RELRO
   check + old-value match + readback; never restore/free while a hook may
   be called.
10. Never expose generic native-call, raw memory or pointer APIs to Luau;
    never ship third-party native ELF mods; signing is not a sandbox.
11. Never enable L2/L3 or signature bypass without an approved early-mount
    design, proven userland check, log-only pass and active bypass; never
    rebuild/new rows without Dense handling.
12. Never edit stock files on disk or patch `eboot.bin` on disk; never run
    two menus or two slot owners at once. ShadowMount+/AMPR, autoload and
    kstuff choices are the user's; if used, record hashes. No hot-swap
    archives.
13. Never ship keys, game bytes, archives, extracted text, save data or
    names databases in the repo, logs or packs; never expose a save-write
    API.
14. Never bundle risky steps or promise console outcomes before their
    gates; never retry a failed step in the same boot; never call only
    host tools "zero risk" for console work.

## 5. Recovery

All kernel effects are RAM-only. Before/after each console gate write an
`fsync`'d marker and keep a host-visible progress signal; a missing next
marker or a dropped connection is a failure, not a timeout to retry. On
panic/hang/crash: power-cycle, re-run El Nino, verify the kstuff build and
hash, load only pldmgr + ftpsrv, collect logs/klog, restore saves if
needed, stop and analyze. Record hashes during recovery too; do not retry
the failed step in the same boot. A failed launch after PAID is cleared by
reboot.
Safe mode handles unclean GTA exits. Back up saves before every console
test that starts GTA and use a separate manual save.
