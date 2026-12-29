# K3 own PIC stub (fixture-only, GPL-3.0-or-later)

`k3_pic_stub.S` is the own x86-64 PIC stub for the K3 own-code-page host
model. It defines one symbol, `rs_k3_stub`, with ABI:

```c
uint64_t rs_k3_stub(const uint64_t *data_page);
```

The stub executes `endbr64; mov rax, qword ptr [rdi]; ret`. It reads the
64-bit per-boot nonce at offset 0 of the own data page passed in RDI and
returns it in RAX. It has no relocations, no external symbols, and no
absolute addresses. Size is 8 bytes, below the 256-byte limit.

- `k3_stub.hex` is the flat `.text` byte fixture.
- `k3_stub.sha256` is its SHA-256.
- `build_k3_stub.sh` rebuilds offline, requires two builds to match, checks
  the hex/hash fixture, and emits an optional artifact under
  `retail-stack/build/jailbreak-1442/flan-loader/stub/`.

This stub has not run on a console. It is fixture-only and makes no
hardware or T2 flow claim.
