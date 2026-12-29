# Notice — flan-gpu-lab (T3 own GPU/DMA lab payload)

License: GNU General Public License, version 3.0 or later
(`GPL-3.0-or-later`). The full license text is in `LICENSE` in this
directory (copied from `retail-stack/xom/LICENSE`). This payload is
userland-only source under `retail-stack/xom/`, which is GPL-3.0-or-later.
It is kept physically separate from the MIT host tools and the MIT
`chains/flan-1442/` model tree.

Provenance: own code written by RetailStack for Flan's Jailbreak v1 (hybrid
build). No third-party exploit code, El Nino code, or inherited 14.40
offsets were copied. Method facts come from the repo's read-only 14.42
kernel dump and the Wave 7/8/9 plans; the T2 lab is reference only and is
not T3 proof. The 14.42 sysent numbers used by the hardware-gated wrapper
are listed in `include/rs_t3_abi.h`; unconfirmed names stay numeric-only
until G1 calibration verifies them on the true 14.42 ELF.

Hardware boundary: the default build is preflight/dry-run only. No
verified true-14.42 `gc_abi` record exists in the repo. `/dev/gc` ioctl
numbers, struct layouts, PM4 hardware semantics, the own `vmid` rule and
TLB invalidation remain **[U]** until a separate verified record and an
approved console T3 run exist. Fixture values in `fixtures/` and the
built-in dry-run fixture are host-model **[U]** data only and must not be
used for a hardware build; `tools/gen_gc_abi_header.py` refuses them.

A generated hardware build requires a standalone `verification` evidence
record (method, verifier, evidence id/hash, console run id, UTC time,
true-14.42 ELF hash, and health/TLB observation statements) on top of the
integer ABI fields. The generator rejects unsafe C characters, fixture-only
records, placeholder words, and synthetic/mock/test/host/not-from-console
provenance. Hardware health and TLB results are observed through the
generated health and read-TLB ioctls; missing or failed health observation
or TLB readback fails closed and cannot set PASS flags. The committed host
tests compile-check that branch with a test-only generated header and never
run hardware mode or contact a console.

No console contact, console payload run, or hardware claim is made by this
tree or its offline tests. T2 is lab evidence only and never own R4/T3
proof. The public label remains "Flan's Jailbreak v1 — hybrid build".

Source offer: the complete corresponding source for this payload is in
this directory. If redistributed as an ELF, keep this notice, the local
`LICENSE` file, and the source alongside it.
