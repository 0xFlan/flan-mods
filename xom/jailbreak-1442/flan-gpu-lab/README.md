# flan-gpu-lab — T3 own GPU/DMA lab payload (offline, unproven)

This is the own GPL-3.0-or-later C lab payload for the T3 gate of Flan's
Jailbreak v1 (hybrid build, PS5 14.42 only). It implements the fixed
`rs-t3-abi/1` phase machine from the master specification:

`OPEN -> MAP -> PRE -> SUBMIT -> WAIT -> VERIFY -> RESTORE -> REPORT`

The payload owns one 32 KiB 16 KiB-aligned region (16 KiB code page plus
16 KiB data page) with 4 KiB guard pages before and after, sends one
fixtureOnly 14-dword PM4/DMA packet that copies `marker_a` to `marker_b`
inside the own data page, verifies CPU readbacks and guard/own-page
sentinels, restores the leaf snapshot, gives exactly one TLB invalidation,
zeros both pages, closes and unmaps, and emits a 128-byte
`rs-t3-report/1` record.

## Honest boundary

- T3 has **not** run on a console. No verified true-14.42 `gc_abi` record
  exists; `/dev/gc` ioctl numbers, struct layouts, PM4 hardware semantics,
  the own `vmid` rule and TLB invalidation are **[U]**.
- The default build (`rs_t3_lab.elf`) is **preflight/dry-run only** and
  fails closed with `ABI_INVALID` for `--run`. It never opens `/dev/gc`,
  maps pages, submits PM4, or writes `/data/rs/evidence.log`.
- A hardware build requires a separate verified file passed through
  `tools/gen_gc_abi_header.py` and an approved console gate. Do not use
  the fixture in `fixtures/` for that; the generator refuses it.
- Fixture values are host-model **[U]** inputs only. T2 "PASSED all six
  lab stages" is lab-evidence reference only, never T3/own R4 proof.
- No console contact or hardware claim is made here. No El Nino code or
  inherited 14.40 offsets are used.

## Modes

- `--preflight` (default with no arguments): validates the built-in
  fixtureOnly gc_abi/inputs, PM4 encode/decode and 128-byte report
  codec. No hardware or filesystem access.
- `--dry-run`: runs the stateful in-process mock through all fixed
  phases and prints the report hex. No `/dev/gc`, no hardware, no
  evidence write.
- `--run --base ... --marker-a ... --marker-b ... --guard ... --leaf ...
  [--write-report]`: hardware mode. In the default build this fails
  closed with `ABI_INVALID`; with a verified generated gc_abi build, it
  uses raw numeric syscalls and only `--write-report` appends the fixed
  record to `/data/rs/evidence.log`.

## Verified gc_abi record and hardware boundary

A hardware build needs a separate `rs-t3-gc-abi/1` record passed to
`tools/gen_gc_abi_header.py`. The generator is a structural fail-closed
gate, not proof that a console run happened. A real record must be filled by
the operator from private evidence and must include:

- `gc_abi_id` (safe 1..16 character identifier), the verified integer ABI
  fields (including `ioctl_health` and `ioctl_read_tlb`), `verified: true`,
  `verified_14_42: true`, `fixtureOnly: false`, and safe ASCII `provenance`
  identifying the true 14.42 console/ELF source.
- a `verification` object with `method` (`console-lab-verified` or
  `true-14.42-elf-byte-verified`), `verified_by`, `evidence_id`,
  `console_run_id`, `evidence_sha256`, `verified_utc`,
  `true_14_42_elf_sha256`, `health_observation`, and `tlb_observation`.

Quotes, backslashes, control characters, newlines, semicolons, placeholder
words, fixture records, and synthetic/mock/test/host/not-from-console
provenance are refused. All emitted header strings are restricted to a
C-safe charset.

Hardware health and TLB results are observed, never assumed: the payload
calls `RS_T3_GC_IOCTL_HEALTH` after restore and requires an observed
`health_ok=1, panic=0` result, and it reads the device TLB counter through
`RS_T3_GC_IOCTL_READ_TLB` after the single invalidation instead of counting
payload-side calls. If either health observation or TLB readback is missing
or fails, the run fails closed (`HEALTH_FAILED` or `TLB_FAILED`) and cannot
report PASS flags. The committed runner compile-checks this hardware branch
with a test-only generated header; it never runs hardware mode.

## Build and test

```sh
# offline host tests (no SDK needed for the C core checks; SDK build runs if present)
bash retail-stack/tests/flan_gpu_lab/run_tests.sh

# reproducible SDK build (output under retail-stack/build/jailbreak-1442/flan-gpu-lab/)
cd retail-stack/xom/jailbreak-1442/flan-gpu-lab
make repro
```

Requires `PS5_PAYLOAD_SDK` (default `/tmp/ps5-sdk-nxg-build`). The build
uses `SOURCE_DATE_EPOCH`, `-Wl,--build-id=none`, `prospero-strip`, a
SHA-256 sidecar and a two-build byte-equality check.

Gate: `T3`, prerequisite `G2`, approval extras `gc_abi_id`,
`marker_a_hex`, `marker_b_hex`, `guard_hex`, `packet_count`,
`leaf_snapshot`. No gate approval is complete; all templates remain
`TEMPLATE_NOT_APPROVED`.
