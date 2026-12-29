# flan-loader — own GPL loader tree, K3 PIC stub and K5 handshake core

This GPL-3.0-or-later tree holds the own console-side artifacts for Flan's
Jailbreak v1 (hybrid build, PS5 14.42 only). Wave 3 added the own K3 PIC
stub; Wave 4 adds the host-testable K5 loader handshake core. Both remain
fixture-only and have not run on a console.

## K5 loader handshake core

- `include/rs_k5_core.h` and `src/rs_k5_core.c` — own C11 loader core with
  own SHA-256, loopback-only request/origin/action checks, manifest id/path/
  size/hash verification, loader-entropy 128-bit server token, one pending
  token state machine, atomic consume before launch, one-launch cap, replay
  refusal, numeric launch contract (`exit 1/1`, `fork 2/0`, `execve 59/3`,
  `wait4 7/4`; names/getrandom-class number remain [U] until G1), JSONL log
  rows and `rs-k5-result/1` HTML result page.
- `Makefile` and `tools/build_k5_core.sh` — host build/syntax checks and a
  reproducible host-object equality/size-budget check (code+rodata and
  data/bss each under 16384 B). Host artifacts go only under
  `retail-stack/build/jailbreak-1442/flan-loader/k5_core/`.
- `retail-stack/tests/flan_loader/run_tests.sh` — offline host tests; no
  sockets, no console contact, no real launch.

## Contents

- `stub/k3_pic_stub.S` — own x86-64 PIC stub. ABI: `uint64_t rs_k3_stub(const
  uint64_t *data_page)`; it loads the 64-bit nonce from `[rdi]` and returns
  it in `rax`. It is 8 bytes, has no relocations, and stays below the
  256-byte limit.
- `stub/k3_stub.hex` — reproducible flat `.text` bytes (`f30f1efa488b07c3`).
- `stub/k3_stub.sha256` — SHA-256 of those exact bytes.
- `stub/build_k3_stub.sh` — offline host build check. It builds the stub
  twice, compares the builds byte for byte, checks the size/hex/hash
  fixture, and can write the artifact under
  `retail-stack/build/jailbreak-1442/flan-loader/stub/`.

## Honest boundary

- The stub and K5 core are fixture-only and have not run on a console. No
  console contact, console action, hardware execution, or T2/T3 flow claim
  is made. The host core object is not a console ELF blob.
- K3 model tests use these exact stub bytes and hash, and reject any
  replacement or zeroed bytes even if a new hash is supplied.
- No El Nino code or inherited 14.40 offsets are used.
- The public label remains "Flan's Jailbreak v1 — hybrid build".
