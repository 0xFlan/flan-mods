# T2 controlled lab (`rs_t2_lab.elf`)

**Status: `copyin` (2026-12-28T02:11:44Z), `mmap` (2026-12-28T02:45:33Z) and `dmap` (2026-12-28T03:48:44Z) stages PASSED on the console with the earlier fixed build (171,448 bytes, SHA-256 `f16fcb74…`, slot `local/rs_t2_lab`, own processes pid 102 and pid 95, GTA VI pid 87 untouched on all runs). `copyin`: fault-in rc=0, paddr rc=0 (`first_paddr=0x433240000`, `first_plen=0x1000`), DMAP alias preflight rc=0, `kernel_copyin`/`copyout` readback match len=0x4000, VMA observed=3, exit 0. `mmap`: mmap rc=0 addr=0x200adc000 len=0x4000, VMA observed=3, exit 0, steps=5. `dmap`: mmap rc=0 addr=0x2004c0000 len=0x4000, own-page probe fill rc=0, paddr rc=0 (`first_paddr=0x17924000`, `first_plen=0x1000`), DMAP alias preflight rc=0, DMAP fill/readback match len=0x4000, VMA observed=3, exit 0, steps=8. No panic on any run; console healthy. The new flow-redesign build (171,512 bytes, SHA-256 `3a810d65…`, after the 28 Dec offline review/simplification) was uploaded once with mode=replace and ran `copyin` (2026-12-28: PASS exit 0 steps=8, own payload pid 106, GTA VI pid 87 untouched), `mmap` after a reboot (2026-12-28: PASS exit 0 steps=5, own payload pid 99, GTA VI pid 88 untouched), `dmap` after a reboot (2026-12-28: PASS exit 0 steps=8, own payload pid 112, GTA VI pid 88 untouched), `mprotect` after a reboot (2026-12-28: PASS exit 0 steps=8, own payload pid 109, GTA VI pid 87 untouched), `stub` after a reboot (2026-12-28: PASS exit 0 steps=11, own payload pid 110, GTA VI pid 87 untouched) and `flow` after a reboot (2026-12-28: PASS exit 0 steps=16, own payload pid 111, GTA VI pid 87 untouched); no panic (`../../inputs/t2-copyin-new-2026-12-28/`, `../../inputs/t2-mmap-new-2026-12-28/`, `../../inputs/t2-dmap-new-2026-12-28/`, `../../inputs/t2-mprotect-new-2026-12-28/`, `../../inputs/t2-stub-new-2026-12-28/`, `../../inputs/t2-flow-new-2026-12-28/`). The slot holds this build (`3a810d65…`). All six T2 stages PASS on this build (one per boot); gate T2 is PASS on the console. `flow` uses a 32 KiB region (16 KiB code page + 16 KiB data page) so `SYS_mprotect(74)` PROT_READ splits it at the 16 KiB page boundary; `t2_sys_mmap_rw`/`t2_region_addr_ok` accept 32 KiB for `flow` only. The earlier fixed-build passes below remain on `f16fcb74…`. The exact upload, hash-check and one-stage-per-boot run plan is `../../inputs/t2-next-console-plan-2026-12-28.md`. The new source passes `make check` (source audit, 83 audit-bypass mutation tests rejected, 248 host plan checks), zero warnings. The earlier 2026-12-28 `copyin` run failed closed at the paddr preflight because a fresh anonymous mapping has no present PTEs until written; the fix faults in the own region with the probe word before `t2_sys_paddr` in `copyin` and `dmap`. Gate T2 is PASS on this flow-redesign build; each stage ran once per boot and no failed stage was retried in the same boot. The user's 27 Dec 2026 direction replaces per-step approval with blanket permission — kernel-writing code must be panic-safe; one stage per boot on the console only.**

This is the expanded T2 lab from the RetailStack design of record
(`../../../docs/xom-research-2026-12-26/audit-retail-stack-2026-12-27/debate/30-rebuttal-final-design.md`
§2.4 row 2, §2.5 T2, §7.2–7.4). It exercises kernel-adjacent primitives **in
its own payload process only**. It never targets GTA VI, never reads or
writes game memory, and never calls an unlisted kernel helper.

Gate T2 is a hard precondition for E2b (loader smoke), S1 and PAID. A pass
here does not make GTA VI safe by itself. Before a console run: current
source audit, a recorded payload hash and slot, and the panic-safety rules
(`../../docs/SAFETY.md`).

## Stages (one per boot, required argument)

`rs_t2_lab.elf <copyin|mmap|dmap|mprotect|stub|flow>`

There is no default stage. Missing, unknown or extra arguments exit 2 before
any syscall. If the launcher cannot pass an argument, do not load it.

On the console elfldr (port 9021), raw ELF bytes give `argc=1`. Use a
`file:` URI line with the stage in `args` instead, after uploading and
hash-verifying the ELF (slot `local/rs_t2_lab`):
`file:/data/pldmgr/payloads/local/rs_t2_lab/rs_t2_lab.elf?args=copyin`.
Keep the socket open and read the payload stdout; stop on any non-zero exit.

| Stage | What it does on an own fresh mapping (16 KiB; `flow`: 32 KiB) | Kernel-adjacent actions |
| --- | --- | --- |
| `copyin` | mmap RW; VMA check; fault in own page with probe word; paddr preflight; verify the probe word read-only through the DMAP alias; write a known pattern through `kernel_copyin`; read back through both `kernel_copyout` and userland; check; VMA check; zero | SYS_mmap(477), kernel_proc_getpaddr, kernel_copyin/copyout, kernel_get_vmem_protection |
| `mmap` | fresh anonymous RW `SYS_mmap`; alignment and range checks; VMA RW check; userland fill/check; zero | SYS_mmap(477), kernel_get_vmem_protection |
| `dmap` | mmap RW; VMA check; fault in own page with probe word; paddr preflight; verify the probe word read-only through the DMAP alias; fill through DMAP; read back through `kernel_copyout` and userland; VMA check; zero | SYS_mmap(477), kernel_proc_getpaddr, kernel_copyin/copyout, kernel_get_vmem_protection |
| `mprotect` | mmap RW; VMA RW; `kernel_mprotect` own page RW→RWX; VMA RWX; `kernel_mprotect` RWX→RW; VMA RW; zero | SYS_mmap(477), kernel_mprotect, kernel_get_vmem_protection |
| `stub` | mmap RW; write 8-byte return stub; `kernel_mprotect` RW→RWX; VMA RWX; run stub on an own pthread; expect 0x2a; zero; `kernel_mprotect` RWX→RW; VMA RW | SYS_mmap(477), kernel_mprotect, kernel_get_vmem_protection, pthread_create/join |
| `flow` | own thread: `SYS_mmap` RW on a 32 KiB region → fill every qword with the region address → `SYS_mprotect(74)` PROT_READ on the 16 KiB code page prefix. Main: pattern check, VMA (16 KiB prefix RO, 16 KiB remainder RW), paddr preflight (32 KiB), read-only DMAP alias preflight of the prefix pattern, DMAP write/readback of the stub at the prefix start, `kernel_mprotect` prefix RX (16 KiB), VMA RX/RW, own-thread stub call, `kernel_mprotect` prefix RW restore, VMA RW, zero (32 KiB) | SYS_mmap(477), SYS_mprotect(74), kernel_proc_getpaddr, kernel_copyin/copyout, kernel_mprotect, kernel_get_vmem_protection, pthread_create/join |

The 8-byte stub is `b8 2a 00 00 00 c3 90 90` (`mov eax, 0x2a; ret; nop; nop`).
`flow` uses a 32 KiB region: a 16 KiB code page (`T2_FLOW_CODE_PREFIX =
T2_PAGE_SIZE`) followed by a 16 KiB data page. `SYS_mprotect(74)` PROT_READ
on the page-aligned code page splits the mapping at the 16 KiB page
boundary, then `kernel_mprotect` makes the code page RX. If VMA readback does
not show the expected split/protection, `flow` stops before any DMAP write or
code call.

## Exact SDK primitives used

Only calls verified in local SDK sources (`/tmp/sdk-src/crt/kernel.h`,
`crt/kernel.c`, `crt/syscall.h`; `/tmp/ps5-sdk-1440` crt1.o symbols):

- `SYS_mmap(477)`: anonymous, private, `PROT_READ|PROT_WRITE`, addr 0, fd -1.
- `SYS_mprotect(74)`: only in the `flow` worker thread, on the own fresh
  region's 16 KiB code page prefix, `PROT_READ`.
- `kernel_proc_getpaddr(getpid(), own address, &phys, &plen)` and
  `KERNEL_ADDRESS_DMAP_BASE` to form the DMAP alias after offset/length checks.
- `kernel_copyin` / `kernel_copyout`: only on that validated DMAP alias of the
  own fresh page. Never used as a readability test for game or kernel code.
- `kernel_mprotect(getpid(), own address, len, prot)`: RW, RWX or RX on an
  own tracked region only.
- `kernel_get_vmem_protection(getpid(), own address, len)`: VMA readback.
- `pthread_create` / `pthread_join` for the own-thread steps.
- `klog_printf` and `printf` for logs.

Absent from the source: any `nptxo` helper or sysctl call, `mdbg_*`,
`kernel_proc_copyin/copyout`, remote `mprotect` on another process, kernel
`.text` reads, writes to game data or `.text`, patched kstuff, autoload
changes, file writes, and any GTA VI lookup.

## Guards and failure policy

- `t2_sys_init()` stores `getpid()` and the SDK's `KERNEL_ADDRESS_DMAP_BASE`.
  It refuses a non-positive pid, a zero/low/unaligned DMAP base, or any base
  outside canonical kernel space (`>= 0xffff800000000000`).
- `t2_sys_mmap_rw()` accepts only 16 KiB mappings and the 32 KiB flow
  mapping, validates the returned
  address (16 KiB aligned, at or above 0x10000, wholly below the canonical
  user limit `0x0000800000000000`, no overflow) and records the region
  (maximum 4).
- **Every** kernel helper in `t2_sys.c` requires `pid == g_self_pid` implicitly
  (the argument is never exposed) and a range wholly inside a recorded region.
  Every DMAP chunk must stay inside one 4 KiB page: matching low 12 bits
  with `offset + length <= 0x1000`; the DMAP base and alias must be canonical
  kernel addresses with no wrap.
- Before the first DMAP write in `copyin`, `dmap` and `flow`, the lab puts a
  distinct own-page pattern in user memory (or uses the existing
  fill-with-address pattern in `flow`) and reads it through the alias with
  read-only `kernel_copyout`; a call error or mismatch aborts before any
  `kernel_copyin` write.
- `t2_lab.c` contains no direct kernel helper calls and no address arguments.
- VMA protection must match exactly: RW=3, RWX=7, RX=5, R=1.
- If `pthread_join` fails, the payload calls `_exit(6)` and does not return
  or unwind its stack. The target must confirm that `_exit` ends the whole
  payload process (see Known unknowns); if it does not, this fail-stop must
  be redesigned before a console run.
- Each stage runs once. There are no retry loops. If a failure occurs
  before the planned restore call after RWX/RX was granted, the lab makes
  one cleanup attempt: `mprotect`/`stub` restore and zero the full 16 KiB
  page; `flow` restores and zeroes only the 16 KiB code page prefix after a
  VMA readback confirms RW. A failed restore or VMA mismatch skips zeroing; a
  failed restore exits and relies on process teardown, with no second
  restore call. A final VMA mismatch after the planned restore also exits
  without another kernel call or zeroing.
- Exit codes: 0 pass, 2 usage/refused, 3 setup/precondition failure,
  4 verification mismatch, 5 kernel call failure, 6 thread join failure
  (immediate fail-stop process exit).

## Build and offline checks

C host tests use only `t2_plan.c` (no SDK, no console); the runner also
runs `audit.py` and its mutation tests:

```sh
make host-test        # source audit + audit tests + 248 C checks
make check            # audit.py + host tests
```

PS5 compile-only check (needs a full SDK checkout with `bin/prospero-clang`,
`toolchain/prospero.mk` and `target/lib`; `/tmp/sdk-src` alone is not enough):

```sh
make PS5_PAYLOAD_SDK=/tmp/ps5-sdk-1440 \
     LLVM_CONFIG=/opt/homebrew/opt/llvm/bin/llvm-config all
```

Built from the current source on 2026-12-28 (after the flow 16 KiB-page redesign) with:

```sh
make -C xom/lab all PS5_PAYLOAD_SDK=/tmp/ps5-sdk-1440 \
     LLVM_CONFIG=/opt/homebrew/opt/llvm/bin/llvm-config
```

Results:

- `make check` (flow-redesign build): `OK source audit ...`; `PASS audit
  mutation tests (83 bypass attempts rejected)`; `T2 host plan tests: 248
  checks, 0 failed`.
- `rs_t2_lab.elf` (flow-redesign build, 2026-12-28): 171,512 bytes, SHA-256
  `3a810d65aafe95d4a569a87009909ba46b016f9759673da0d7efc1c08ec3e0bb`,
  built with `-O2 -g -Wall -Wextra -Werror -std=gnu11` (zero warnings).
  **Uploaded once to slot `local/rs_t2_lab` on 2026-12-28 (mode=replace,
  reply OK; FTP size/hash matched before each send) and ran `copyin`
  (PASS exit 0 steps=8, own pid 106, GTA VI pid 87 untouched), `mmap` after
  a reboot (PASS exit 0 steps=5, own pid 99, GTA VI pid 88 untouched) and
  `dmap` after a reboot (PASS exit 0 steps=8, own pid 112, GTA VI pid 88
  untouched), `mprotect` after a reboot (PASS exit 0 steps=8, own pid 109,
  GTA VI pid 87 untouched), `stub` after a reboot (PASS exit 0 steps=11, own
  pid 110, GTA VI pid 87 untouched) and `flow` after a reboot (PASS exit 0
  steps=16, own pid 111, GTA VI pid 87 untouched); no panic. Gate T2 is PASS
  on this ELF (all six stages, one per boot).**
  `flow` uses a
  32 KiB region (16 KiB code page + 16 KiB data page); `SYS_mprotect(74)`
  PROT_READ on the page-aligned code page splits it at the 16 KiB boundary;
  `t2_sys_mmap_rw()` and `t2_region_addr_ok()` accept the 32 KiB flow size
  in addition to 16 KiB. Offline review/simplification: `cleanup_exec_mapping`
  takes one length (restore and zero lengths were always equal), `flow_ctx`
  keeps only runtime results (constants are used directly), and
  `t2_flow_split_ok()` is the exact audited split check. Source hashes:
  `t2_lab.c` `47b8aceb…`, `t2_sys.c` `e79b2a44…`, `t2_plan.c` `ffe925b9…`,
  `t2_plan.h` `798b50b0…`, `t2_sys.h` `96882b86…`, `audit.py` `9b4bc11c…`.
  The older `copyin`/`mmap`/`dmap` passes below ran on the earlier 171,448-byte
  fixed build; all six T2 stages have run on this build and gate T2 is PASS.
  Exact
  console plan:
  `../../inputs/t2-next-console-plan-2026-12-28.md`.
- One console run on 2026-12-28 used the flow-redesign build (slot
  `local/rs_t2_lab`, uploaded with mode=replace, FTP size/hash re-read before
  the send: 171,512 bytes, SHA-256 `3a810d65…`; own payload process pid 106;
  GTA VI pid 87 was running and was not touched): `copyin` via elfldr `file:`
  URI with `args=copyin`. Result: PASS, exit 0, steps=8. Log:
  `../../inputs/t2-copyin-new-2026-12-28/stdout.log` (1,330 bytes, SHA-256
  `41bacf52d1230f0558e18167ffeb22782f66dc0ceb65eb1d81590afc5f642c68`).
  No other stage was sent in that boot. `mmap`, `dmap`, `mprotect`, `stub` and
  `flow` passed later (next bullets); T2 is PASS on this build.
- One console run on 2026-12-28 after a reboot used the flow-redesign build
  (slot `local/rs_t2_lab` hash re-read over FTP before the send: 171,512
  bytes, SHA-256 `3a810d65…`; no upload needed; own payload process pid 99;
  GTA VI pid 88 was running and was not touched): `mmap` via elfldr `file:`
  URI with `args=mmap`. Result: PASS, exit 0, steps=5. Log:
  `../../inputs/t2-mmap-new-2026-12-28/stdout.log` (573 bytes, SHA-256
  `52a8d91e46c47770f6516e4807a48045e3d0e68012889792600f87b85b1eccbc`).
  No other stage was sent in that boot. `dmap`, `mprotect`, `stub` and `flow`
  passed later (next bullets); T2 is PASS on this build.
- One console run on 2026-12-28 after a reboot used the flow-redesign build
  (slot `local/rs_t2_lab` hash re-read over FTP before the send: 171,512
  bytes, SHA-256 `3a810d65…`; no upload needed; own payload process pid 112;
  GTA VI pid 88 was running and was not touched): `dmap` via elfldr `file:`
  URI with `args=dmap`. Result: PASS, exit 0, steps=8. Log:
  `../../inputs/t2-dmap-new-2026-12-28/stdout.log` (1,071 bytes, SHA-256
  `0c732296804a87ce9c115bb79ad906c0aacbbe9cdb50688418d930a78da83182`).
  No other stage was sent. `mprotect`, `stub` and `flow` passed later (next
  bullets); T2 is PASS on this build.
- One console run on 2026-12-28 after a reboot used the flow-redesign build
  (slot `local/rs_t2_lab` hash re-read over FTP before the send: 171,512
  bytes, SHA-256 `3a810d65…`; no upload needed; own payload process pid 109;
  GTA VI pid 87 was running and was not touched): `mprotect` via elfldr
  `file:` URI with `args=mprotect`. Result: PASS, exit 0, steps=8. Log:
  `../../inputs/t2-mprotect-new-2026-12-28/stdout.log` (1,035 bytes, SHA-256
  `cd0535d4ac62a2be02c48d459ee045413070ab2fa5f6ce3b840d8ec85bad4990`).
  No other stage was sent. `stub` and `flow` passed later (next bullets); T2
  is PASS on this build.
- One console run on 2026-12-28 after a reboot used the flow-redesign build
  (slot `local/rs_t2_lab` hash re-read over FTP before the send: 171,512
  bytes, SHA-256 `3a810d65…`; no upload needed; own payload process pid 110;
  GTA VI pid 87 was running and was not touched): `stub` via elfldr `file:`
  URI with `args=stub`. Result: PASS, exit 0, steps=11. Log:
  `../../inputs/t2-stub-new-2026-12-28/stdout.log` (1,100 bytes, SHA-256
  `95be101e93351c1bd5f56afd07908fff7e2658cdb872de5b35381497fcfa702e`).
  No other stage was sent. `flow` passed later (next bullet); T2 is PASS on
  this build.
- One console run on 2026-12-28 after a reboot used the flow-redesign build
  (slot `local/rs_t2_lab` hash re-read over FTP before the send: 171,512
  bytes, SHA-256 `3a810d65…`; no upload needed; own payload process pid 111;
  GTA VI pid 87 was running and was not touched): `flow` via elfldr `file:`
  URI with `args=flow`. Result: PASS, exit 0, steps=16. Log:
  `../../inputs/t2-flow-new-2026-12-28/stdout.log` (2,277 bytes, SHA-256
  `921568a3c78c0b7cc769d94fbb53730ea3f811f9e0b23c38f31aa210f903388a`).
  No other stage was sent. All six T2 stages passed on this build one stage
  per boot: gate T2 is PASS on this build. E2a closure is recorded in
  `../../docs/E2A.md`; E2b check-only passed on 28 Dec and the release menu
  ELF loaded once (`../../inputs/loader-check-e2b-2026-12-28/`,
  `../../inputs/menu-e2b-2026-12-28/`); on-screen open and clean exit pending.
- `make check` (earlier fixed build): `OK source audit ...`; `PASS audit
  mutation tests (80 bypass attempts rejected)`; `T2 host plan tests: 221
  checks, 0 failed`.
- `rs_t2_lab.elf` (fixed): 171,448 bytes, SHA-256
  `f16fcb74586fd7a24fea413d8d2374b817a6d05be7fe50b68f7c156342868b33`,
  built with `-O2 -g -Wall -Wextra -Werror -std=gnu11` (zero warnings).
  **Sent once to the console on 2026-12-28; see the fixed-build run bullet
  below.**
- One console run on 2026-12-28T02:11:44Z used the fixed build (slot
  `local/rs_t2_lab`, own payload process pid 102; GTA VI pid 87 was
  running and was not touched): `copyin` via elfldr `file:` URI with
  `args=copyin`. Result: PASS, exit 0, steps=8. Log:
  `../../inputs/t2-copyin-fixed-2026-12-28/stdout.log` (1,330 bytes,
  SHA-256 `4f27f23c9d40339fb49e1bbb27ea24b70db445dbceea1df4d9f9ecdd7bb25dec`).
  No other stage was run. The `copyin` stage passed; `mmap` and `dmap`
  passed later (next bullets); `mprotect`, `stub`, `flow` are not run
  yet; each needs a reboot and one run.
- One console run on 2026-12-28T02:45:33Z used the fixed build (slot
  `local/rs_t2_lab` hash re-read over FTP before the send; own payload
  process pid 95; GTA VI pid 87 was running and was not touched): `mmap`
  via elfldr `file:` URI with `args=mmap`. Result: PASS, exit 0, steps=5.
  Log: `../../inputs/t2-mmap-2026-12-28/stdout.log` (573 bytes, SHA-256
  `ffb90dc30efc4d0c2cde00a88033bd1b053ab5a67825af607bcda7727a17cdac`).
  No other stage was run. `dmap` passed later (next bullet); the
  remaining T2 stages (`mprotect`, `stub`, `flow`) are not run yet;
  each needs a reboot and one run.
- One console run on 2026-12-28T03:48:44Z used the fixed build (slot
  `local/rs_t2_lab` hash re-read over FTP before the send; own payload
  process pid 95; GTA VI pid 87 was running and was not touched): `dmap`
  via elfldr `file:` URI with `args=dmap`. Result: PASS, exit 0, steps=8.
  Log: `../../inputs/t2-dmap-2026-12-28/stdout.log` (1,070 bytes, SHA-256
  `2e30ed5bf703fecbde3d0d34b926d88f510d7f13a2403f818b646a81e18646de`).
  The first check after the reboot found GTA VI not running; no payload
  was sent then. No other stage was run. The remaining T2 stages
  (`mprotect`, `stub`, `flow`) are not run yet; each needs a reboot and
  one run.
- One console run on 2026-12-28 used the earlier build (171,320 bytes,
  SHA-256 `536bcbd945477e50f16950fdc67754ad518a08f74bba1a1d120700194d397a69`):
  `copyin` via elfldr `file:` URI with `args=copyin`, slot
  `local/rs_t2_lab` (own payload process pid 107; GTA VI pid 89 was
  running and was not touched). It failed closed at the paddr preflight:
  `kernel_proc_getpaddr()` returned non-zero, `rc=-2`, exit 3, before the
  DMAP alias preflight and before any `kernel_copyin` write. No panic;
  console stayed up. Log:
  `../../inputs/t2-copyin-2026-12-28/stdout.log` (614 bytes, SHA-256
  `26e225f92de94d03f8639f2c455fe77f4e33ac6724ee587cec394458f8213338`).
  No other stage was run. Gate T2 is NO-GO: stop, reboot, fix/audit the
  paddr step; no retry in the same boot.

The earlier compile-only check on 2026-12-27 (168,288 bytes, SHA-256
`4613499261da2305d7e60256ed94a214a00bb5e6315a01484bad040fc4fd37db`)
was for the **pre-audit source and is stale**. No ELF is committed.
`xom/LICENSE` is GPL-3.0; the whole lab is GPL-3.0-or-later.

## 14.42 paddr failure and offline fix (2026-12-28)

The first console `copyin` run failed before any kernel write: VMA readback
showed RW (`observed=3`), then `t2_sys_paddr()` returned -2 because
`kernel_proc_getpaddr()` returned non-zero. Offline review of the SDK
source (`/tmp/sdk-src/crt/kernel_procio.c`, `kernel.c`) gives the cause:

- The 14.42 firmware table (`0x14420000` class) sets
  `KERNEL_OFFSET_VMSPACE_VM_PMAP = 0x2e8`. `kernel_find_dmap_base()` read
  the same pmap fields successfully (log: `dmap_base=0xffffdce700000000`).
- The VMA check succeeded, so `kernel_get_proc(pid)`, the proc→vmspace
  read, and the VMA walk all work.
- `kernel_proc_getpaddr()` walks the page-table levels and returns -1 on
  `!(pte & X86_PG_V)`. `SYS_mmap(477)` creates only a VM map entry; a fresh
  untouched anonymous mapping has no present PTE. The old `copyin`/`dmap`
  order called `t2_sys_paddr()` before the region was written.
- **Fix:** `run_copyin()` and `run_dmap()` now call
  `t2_sys_user_fill(region, T2_REGION_SIZE, T2_PROBE_WORD)` before
  `t2_sys_paddr()`. This writes all 16 KiB (4 × 4 KiB pages) from userland,
  populating the PTEs before the walk. The paddr preflight, read-only DMAP
  alias check and every check before the first `kernel_copyin` write stay.
  `flow` already fills every page in its worker before main's paddr call.
- **Audit:** `audit.py` repins `t2_lab.c`, `run_copyin` and `run_dmap`, and
  requires the exact normalized sequence
  `log_line(...region)` →
  `rc = t2_sys_user_fill(region, T2_REGION_SIZE, T2_PROBE_WORD);` → log →
  `if (rc != 0) { return fail(...); }` → `trace(T2_STEP_PADDR);` →
  `rc = t2_sys_paddr(region, T2_REGION_SIZE, &paddr, &plen);` at function
  top level (brace depth 1), with exactly one `t2_sys_user_fill(` and one
  `t2_sys_paddr(` call in each of `run_copyin` and `run_dmap`. A removed,
  moved, guarded, dead-branch or duplicate fill/paddr call is rejected.
  `tests/t2_host/test_audit.py` adds bypass mutations for removal in both
  stages, fill in a dead branch, the whole sequence in a dead branch, a
  no-brace fill guard, paddr moved before the fill, and a duplicate paddr
  call (80 rejected at the paddr fix; 82 after the flow redesign).
  `make check` passes.
- **Console check (2026-12-28T02:11:44Z):** the fixed build ran `copyin`
  once after the reboot. Fill rc=0, paddr rc=0 with
  `first_paddr=0x433240000`, `first_plen=0x1000`, DMAP alias preflight
  rc=0, readback match len=0x4000, VMA after=3, PASS exit=0. No panic.
- **Remaining unknown:** whether the other stages (`mprotect`, `stub`,
  `flow`) pass on 14.42. `copyin` covers only the own-page fill, paddr,
  read-only alias check, 16 KiB `kernel_copyin`/`copyout` readback and
  VMA readback. `mmap` covers only a fresh anonymous RW `SYS_mmap`, its
  alignment/range checks, VMA readback (`observed=3`) and the userland
  fill/check. `dmap` (2026-12-28T03:48:44Z) passed: mmap rc=0
  addr=0x2004c0000, own-page probe fill rc=0, paddr rc=0
  (`first_paddr=0x17924000`, `first_plen=0x1000`), DMAP alias preflight
  rc=0, DMAP fill/readback match len=0x4000, VMA observed=3, exit 0,
  steps=8, no panic. No other stage was run or sent.

## Offline pre-run review of `mprotect`, `stub`, `flow` (2026-12-28, before next reboot)

- **Console re-check after `dmap`:** `/processes_list` (87 entries) has no
  pid 95 and no `rs_t2`/lab process; pldmgr.elf pid 82, elfldr.elf pid 81,
  ftpsrv.elf pid 84 and GTA VI `eboot.bin` pid 87 still run. The `dmap` run
  record (pid 95 gone) is correct; no correction was needed.
- **SDK behavior on 14.42:** in `/tmp/ps5-sdk-1440/target/lib/crt1.o`
  (`kernel_mprotect` symbol) and `/tmp/sdk-src/crt/kernel.c`,
  `kernel_mprotect` is a direct alias of `kernel_set_vmem_protection`. It
  walks the own process VMA tree and writes only the 1-byte protection at
  `vm_entry + 0x64` for entries in range; it does not change page tables or
  the TLB. The same VMA walk and offsets already passed the
  `kernel_get_vmem_protection` reads in `copyin`, `mmap` and `dmap`.
  `machine/param.h` sets `PAGE_SHIFT` to 14 under `__SCE__` (16 KiB page).
  Syscall 74 uses the FreeBSD 11.4 `trunc_page`/`round_page` length
  arithmetic and enforces `prot` within `max_prot` (user maps have no EXEC
  in `max_prot`; W^X). The lab's syscall use is only `PROT_READ`; EXEC is
  added only through `kernel_mprotect` (VMA byte).
- **`mprotect` stage:** low panic risk. RW->RWX->RW is one 1-byte write in
  the lab's own VMA entry per direction, with VMA readback (7 then 3) after
  each call. Only the tracked own 16 KiB region is passed; no bad-address or
  overflow path was found. A failed call returns non-zero and the stage
  exits.
- **`stub` stage:** low panic risk; behavior unknown. After the RWX byte is
  read back, the 8-byte stub runs on a new pthread. If the hardware PTE does
  not gain execute from the VMA-byte write, the stub call faults in the lab
  process (user-mode fault, no kernel panic expected). `pthread_create`
  failure runs the cleanup (restore RW, zero, exit); `pthread_join` failure
  uses `_exit(6)` (whole-process vs thread-only is still unknown). The stub
  has no `endbr64`, same as the upstream olbase trampolines; if CET IBT were
  enforced, that would be a user-mode #CP, not a kernel panic.
- **`flow` stage (old design):** no kernel panic path found, but it would
  have failed closed before any kernel write or code call. PS5 memory pages
  are 16 KiB, so `SYS_mprotect(74)` on the 0x1000 prefix of a 0x4000-aligned
  0x4000 region rounded the length up to 0x4000 and made the whole mapping
  RO; the stage would have failed `flow_data_after_ro` (expected RW=3,
  observed 1) and exited 4 before paddr, DMAP or `kernel_mprotect` RX.
  Upstream olbase PR #8's `memoryStub` uses `image::writableStart` (0x138000,
  a 16 KiB multiple), not a 4 KiB prefix. **Redesign applied:** the new build
  (`3a810d65…`) uses a 32 KiB region (`T2_FLOW_REGION_SIZE = 0x8000`, one
  16 KiB code page prefix + one 16 KiB data page); the 16 KiB-aligned
  `SYS_mprotect(74)` PROT_READ must split it at the page boundary. Cleanup
  restores and zeroes only that 16 KiB prefix; a failed restore skips zeroing
  and exits without another kernel call.
- **Review of the redesign (2026-12-28):** the 32 KiB split is two 16 KiB
  pages; `t2_region_size_ok()` accepts only 16 KiB or 32 KiB, and
  `t2_region_addr_ok()` requires 16 KiB alignment and whole-region user
  bounds. The owned-region check uses the recorded 32 KiB length. The only
  cleanup after RX is one `kernel_mprotect_rw` on the 16 KiB prefix, a VMA
  check for RW, then zeroing that prefix. Host tests cover 32 KiB size,
  address bounds, range checks for both pages, and split rejects; audit
  mutation tests now include a repinned mmap size-guard change (83 total).
  The flow stage is still untested on the console.
- The VMA-byte write does not update page tables/TLB, so `mprotect` passing
  proves only the metadata byte; actual execution is tested by `stub`.

## Independent audit checklist before any T2 run

1. Confirm every kernel call is inside `t2_sys.c` and limited to the listed
   APIs; confirm no `nptxo`, `mdbg`, remote copy, remote mprotect or kernel
   text read.
2. Confirm every src argument comes from `t2_sys_mmap_rw` and every helper
   checks `t2_sys_region_owned`; confirm pid is always `getpid()`.
3. Confirm the exact fill → log/fail check → `trace(T2_STEP_PADDR)` →
   paddr sequence in `run_copyin` and `run_dmap`, at function top level
   with one fill and one paddr call; the audit enforces this sequence.
4. Confirm stage argument is required and single; no default, no loop, no
   retry.
5. Confirm VMA readback is required after each protection change and before
   code execution; confirm `flow` stops if the RO/RW split is wrong.
6. Confirm stub bytes and expected return; confirm zeroing/restore ordering.
7. Run `make check` (source audit + host checks) and record the ELF hash.
8. Then, separately: one stage per boot, serial log, recorded hash and slot,
   clean chain on the console (pldmgr, elfldr, ftpsrv, kstuff as it runs).
   Any mismatch: stop, reboot, fix, no blind retry.

## Known unknowns (must be answered by the console run, not assumed)

- Real 14.42 VMA protection byte readback for own fresh mappings: RW
  `observed=3` before and after the `copyin` work on 2026-12-28. The
  redesigned `flow` stage expects `SYS_mprotect(74)` PROT_READ on a 16 KiB
  code page prefix of a 32 KiB region to split the VMA into a 16 KiB RO
  prefix and a 16 KiB RW remainder; that split is not tested on the console
  yet.
- DMAP alias availability and `kernel_proc_getpaddr` length/offset behavior
  for an own faulted-in payload mapping: `copyin` and `dmap` passed on
  2026-12-28 after the own-page fill (`copyin` first chunk paddr
  `0x433240000`; `dmap` `first_paddr=0x17924000`; both plen `0x1000`,
  readback match 16 KiB). The `flow` code-page alias is still unconfirmed
  on the console; a wrong canonical alias can still fault, so kernel panic
  remains possible.
- `pthread_create`/`pthread_join` behavior in a payload process on 14.42
  (used by this lab's `stub` and `flow` stages). Confirm `_exit(6)` ends the
  whole payload process on target; if it ends only the calling thread, the
  join-failure fail-stop must be redesigned before a console run.
- Whether `kernel_mprotect` accepts an own-page RW→RWX→RW cycle on 14.42
  (the SDK function only writes the VMA protection byte at `vm_entry+0x64`;
  it does not change page tables or the TLB).
- T2 is a console step with **kernel panic possible** (bad leaf/protection or
  helper bug). Passing host tests proves only the portable logic.

## Files

- `t2_plan.h`, `t2_plan.c` — pure stage/step order, alignment, own-address
  pattern, stub bytes, VMA/DMAP predicates (host-testable, no SDK).
- `audit.py` — offline source audit (run with Python isolated mode `-I`):
  pins all five source/header SHA-256 hashes, every function body and
  top-level skeleton SHA-256 in the C/header files, exact macro values,
  and the Makefile SHA-256; requires exact approved
  wrapper call expressions and guard/ownership expressions; restricts
  kernel/syscall/thread-process calls to the exact approved wrapper
  functions, call counts, and fail-stop body; and rejects forbidden calls,
  computed kernel addresses, direct mappings/syscalls, macro aliases and
  function-like macros, preprocessor conditionals, attributes/pragmas,
  extra or nested files, and game-target leaks. Any source change still
  needs human diff review and hash updates in `audit.py`; the pins are not
  proof against an editor who changes both `audit.py` and the sources.
- `../../tests/t2_host/test_audit.py` — mutation tests that prove the audit
  rejects common bypass attempts.
- `t2_sys.h`, `t2_sys.c` — guarded wrappers (PS5 target only).
- `t2_lab.c` — stage runners, input, logs, pass/fail exit codes.
- `Makefile` — payload build, host tests, offline source audit.
- `../../tests/t2_host/` — host unit tests and runner.
