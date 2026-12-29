# Notice — flan-loader

License: GNU General Public License, version 3.0 or later
(`GPL-3.0-or-later`). The full license text is in `LICENSE` in this
directory (copied from `retail-stack/xom/LICENSE`). This payload is
userland-only source under `retail-stack/xom/`, which is GPL-3.0-or-later.
It is kept physically separate from the MIT host tools and the MIT
`chains/flan-1442/` model tree.

Provenance: own code written by RetailStack for Flan's Jailbreak v1
(hybrid build). No third-party exploit code, El Nino code, or inherited
14.40 offsets were copied. The `stub/k3_pic_stub.S` source is our own
small x86-64 position-independent stub for the K3 own-code-page execution
model. It loads the 64-bit nonce from the data page pointer received in
RDI and returns it in RAX. It is 8 bytes, has no relocations or external
symbols, and is bound by the SHA-256 fixture in `stub/k3_stub.sha256`.

K5 loader core: `include/rs_k5_core.h`, `src/rs_k5_core.c`, `Makefile` and
`tools/build_k5_core.sh` are own GPL-3.0-or-later C11 code for the K5
Begin/Commit handshake: loopback-only checks, own SHA-256, manifest
path/size/hash verification, loader-entropy 128-bit token and start marker,
atomic token consume, one-launch cap, replay refusal, numeric launch
contract and `rs-k5-result/1` HTML result page. The core is host-testable
and fixture-only; the host object is not a console ELF blob. The K5 console
loader blob, socket/file runtime and syscall names/getrandom-class number
remain unverified [U] until G1 and an approved console run.

Hardware boundary: the stub and K5 core are fixture-only design artifacts.
They have not run on a console. No console contact, console payload run,
real launch, or hardware claim is made by this tree or its offline tests.

Source offer: the complete corresponding source for this payload is in
this directory. If redistributed as an ELF or binary, keep this notice,
the local `LICENSE` file, and the source alongside it.
