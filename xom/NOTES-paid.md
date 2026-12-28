# A0 — PAID fallback-list route: offline proof-or-kill notes

**Status: offline notes only. No console action, no inputs copied, no values
assumed. PAID is not a product gate until A0 closes. Under the 27 Dec 2026
direction (`../docs/DECISIONS-2026-12-27.md`) per-step approvals are
superseded, but PAID still needs A0's offline proof; the timebox has not
started.**

Design of record: `30-rebuttal-final-design.md` §2.1, §2.3, §2.5 (S2-P).
Target: retail GTA VI **PPSA01547 01.003.001**, PS5 FW **14.42**.

## Route under proof

At boot only (GTA closed), append the game's PAID to the XO fallback list in
kernel data at `kdata + 0x20a4690` (the same list kstuff uses for FSELF). The
list was observed at dump time with count 10. If the route is real for a
signed retail SELF, the game may start with ordinary readable text and no
NPT-XO pin. This is **not yet proven**; A0 must close all four items below.

## A0 proof items (all four required)

1. **Own eboot.** With the user's own 01.003.001 `eboot.bin` read
   read-only from the running title's mounted PFS path (runtime read; the
   original I0 copy route was container-only NO-GO), parse its SELF header. Extract the PAID under kstuff's
   `fself_p3_deny_xo` rule (`paid_at = align16(elf + 64 + 56 * phnum)`,
   16-aligned end of program headers). Confirm the XO-eligible header word:
   `((w >> 8) & 0xf) + ((w >> 20) & 0xf00)` in `{0x101, 0x102}`. Record size
   and SHA-256 of the input. Do not hard-code a PAID from another build.
2. **Fallback list model.** Confirm at `kdata + 0x20a4690`: count is 10, the
   ten known `0x44/0x45...` entries match, the next slot is zero, count < 200,
   and the runtime kernel data-base/KASLR derivation we will use is valid.
3. **Signed-retail-SELF path.** Prove from 14.42 code that
   `sceSblAuthMgrIsPS5Title` (or its 14.42 equivalent) consults this list for
   a **signed retail SELF**, and that the plaintext-pager route accepts our
   SELF's segments and verification context. Sources to try, in order:
   (a) an obtained 14.42 kernel `.text` image or authoritative 14.42
   decompilation (offline analysis only, never a runtime read); (b) public
   14.00–14.23 kernel decompilation/research matched to 14.42 strings and
   offsets; (c) another public 14.42 kernel analysis. A "harmless title" live
   experiment is **not** offline proof and is not attempted before the write
   gate.
4. **Lock and refresh safety.** The claim that SAMU command `0x700` refresh
   uses the same `auth sm sx` lock as kstuff's own append is an
   **[unverified premise]** from a kstuff comment on the FSELF path. It is
   not verified 14.42 auth/SAMU code. Our boot payload would not hold that
   lock. A0 must show from code that the list cannot be rewritten or refreshed
   between payload exit and the game's SELF check, or define a read-only
   sampling test that proves the entry persists across that window.

## Decision rule and limits

- Timebox: **5 working days** once inputs/research access exist.
- If all four items do not close within the timebox, **A0 fails and PAID is
  closed permanently**: no live PAID write, no "try it anyway". The product
  remains Lane A only.
- If no 14.42 kernel text, authoritative 14.42 decompilation, or equivalent
  proof source can be obtained offline, A0 fails.
- **Writer (named for later, not implemented here):** standalone
  `rs_paid.elf` / `xom/xolist`, boot only, GTA closed, no persistence, no
  autoload edit. Uses the PS5 payload SDK `kernel_copyin` / `kernel_copyout`
  with runtime `KERNEL_ADDRESS_DATA_BASE`, validated against the 14.42
  calibration/KASLR model. No new lock-taking kernel hook. No `nptxo` call.
- **Later write sequence (only after A0 proof + runtime read + T2 + S1):**
  pre-check data base/range, count/entries/zero slot (two reads), PAID not
  already present; two-phase write: (1) PAID into the zero slot at index
  `count`, count unchanged, read back; (2) only if equal, write `count + 1`,
  read back; log; exit. Never lower count, never touch entries past the next
  slot. Then launch GTA into story mode with no menu and run the read-only
  sentinel (S2-P).
- **Lock caveat:** if A0 cannot prove boot-window stability without the
  `auth sm sx` lock, S2-P is cancelled. No custom auth-lock kernel hook in
  this program.
- **No live trial before A0 closes.** Reboot clears RAM. Any PAID failure is
  a stop/reboot/inspect event; no retry in the same boot and no fallback chain
  to another technique.

## Open items

- I0: step 1 read-only listing (27 Dec 2026) found only `app.pkg` plus
  metadata; the copy route is superseded by the runtime read from the
  running title's mounted PFS view (`docs/I0.md` §10). No file has been
  read yet.
- A0 proof source for item 3 and lock/refresh evidence for item 4 — not yet
  found locally. The 14.42 kernel data dump on the console
  (`/data/kstuff-dump/kernel_data.bin`) may help item 2; the 5-day timebox
  has not started.
- No values are asserted here beyond facts already recorded in the design of
  record; all build-specific values must come from our own files.
