# A1 — `nptxo` offline study notes (research only, never called)

**Status: offline study track only. NOT a product gate. Never called from the
loader, the T2 lab, PAID or any RetailStack payload.**

Design of record: `30-rebuttal-final-design.md` §2.1 (A1), §7.2–7.3.
Target: PS5 FW **14.42** kernel, retail GTA VI not involved.

## What is known (from prior offline audit)

- The 14.42 kernel **data** dump contains five helper entries with descriptions
  "Clear XO attribute of the user process text segment" and "Access XO text
  area in user process":
  `clear_xotext`, `clear_xotext_force`, `xotext_access`,
  `clear_xotext_access`, `clear_xotext_access_force`.
- Handler stubs were recorded at `kernel_text + 0x265cb8 .. 0x265cd8`
  (dump-time addresses `0xffffffff9dec5cb8 .. 0xffffffff9dec5cd8`); the node
  records were recorded at kernel data offsets `+0xdcb0b8 .. +0xdcb298`.
- The nodes could not be reached through normal sysctl name lookup; they appear
  unlinked. Their handler bodies and calling convention are **not known**.
- Round 1/2 audit corrected the earlier assumption: these helpers are **not
  reachable by sysctl**, and no runtime call to them is permitted by this
  program. A sysctl walk, node relink, or hand-built `sysctl_req` is forbidden.

Facts above are inputs to A1, not permission to call anything. Re-verify them
from the dump before relying on them.

## What A1 must recover (offline only)

For each of the five helpers, document with exact evidence:

1. Exact signature and argument layout (PID, VA, length, flags, return code).
2. Lock/SMR context required by the caller.
3. Target semantics: current thread's process by default, or an explicit
   PID/VA.
4. Effect on guest page tables, nested page tables (NPT-XO), and TLB; whether
   it is sticky or restorable, and by what call.
5. The meaning of the `_force` variants.
6. Why the nodes are unlinked/unreachable by sysctl name lookup.

## Sources to try (in the 5-working-day timebox)

1. Public 14.00–14.23 kernel decompilation/research (for example ZigZagBoi1,
   MotoSquid) covering the `nptxo` helpers.
2. 14.22 kernel metadata and thunk targets `0xffffffff8028ab60 .. ae60`,
   matched against 14.42 data strings/offsets.
3. An offline 14.42 kernel image or authoritative 14.42 decompilation.
4. Never read kernel `.text` at runtime; never DMAP-read XO text; never probe
   helper addresses by calling them.

## Outcome rules

- Output: exact signatures, arguments, lock/context, target, NPT/TLB effect,
  sticky/restore behavior, `_force` meaning, and the reason for unlinking,
  with citations to the recovered code/metadata.
- If the bodies cannot be obtained in the timebox: record that, leave the
  route closed, and stop.
- If the bodies are found **and PAID is closed**: a **separate future research
  program** may propose a controlled-target test with new approvals. It is
  never scheduled in v0.1–v1.0 and never called from the loader or any
  RetailStack payload.
- No `nptxo` call, no sysctl registration, no unverified function-pointer
  call, no custom TLB/IPI, hypervisor or `dipsw` work in this product.

## Current status

No handler bodies have been recovered; no call is designed, scheduled or
approved. Files here are notes only. No console action, input copy, upload or
payload load was performed for A1.
