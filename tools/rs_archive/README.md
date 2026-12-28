# rs-archive — RPF9 host-tool skeleton (v0.1 Foundation)

Host-only Python 3.11 package for the RetailStack archive reader and **P0
same-size patched copy** planner/verifier. It is part of Phase 0 offline
work (gate **E4 / host skeleton**). This package never connects to the
console, never uploads or loads anything, and never writes to stock game
files.

> **Real PS5 white-box TOC crypto is NOT implemented.** Real archive reads
> refuse with `CipherUnsupported` until the user's own `PPSA01547 01.003.001`
> files are obtained (runtime read from the running title's mounted PFS path;
> the original I0 copy gate is NO-GO) and a reviewed cipher/keyring
> implementation is added. Every test uses a synthetic, clearly test-only
> fixture.

## Commands

```sh
cd ps5-webkit-recon/retail-stack/tools/rs_archive
PY=python3.11

# Bounded SELF/ELF eboot summary (needs the own eboot; runtime read)
$PY -m rs_archive self info /path/to/eboot.bin

# Key-shape scan of a parsed ELF (offsets/counts only; never prints key bytes)
$PY -m rs_archive keys scan /path/to/unwrapped-eboot.elf

# Synthetic test fixture only (ALL rpf9 reads require --fixture):
$PY -m rs_archive rpf9 info fixture.rpf --fixture
$PY -m rs_archive rpf9 verify fixture.rpf --fixture
$PY -m rs_archive rpf9 plan-patch --fixture --source fixture.rpf \
    --entry data/text/hello.txt --with new_payload.bin
$PY -m rs_archive rpf9 patch --fixture --source fixture.rpf \
    --entry data/text/hello.txt --with new_payload.bin --out patched.rpf
```

Exit codes: `0` ok, `2` usage/I/O, `3` clean refusal (with a machine code
such as `SIZE_CEILING`, `ALIGN_4K`, `LAYOUT_256K`, `ENCRYPTED_ROW`,
`BODY_BOUNDS`, `BAD_BODY`, `DECODED_SIZE_CHANGED`, `RESOURCE_SIZE`,
`OUTPUT_EXISTS`, `PLAN_STALE`), `4` cipher/keyring not implemented or
unsupported, `5` format/verification failure. Refusals write no output.

Tests:

```sh
./run_tests.sh
```

## What is real, what is skeleton

| Area | State |
| --- | --- |
| SELF/ELF header parse + bounds checks (`eboot/self2elf.py`) | Bounded skeleton based on local fwdump/kstuff facts (32-byte SELF header, 32-byte entries, embedded ELF, PAID at `align16(elf + 64 + 56*phnum)`, XO header word rule). **Not yet run on a real GTA VI eboot.** Only plaintext, uncompressed SELF can be unwrapped; encrypted/compressed entries are refused. Section headers are not rebuilt; version-segment extraction follows the fwdump SELF offset rule and may refuse. |
| Key-shape scan (`eboot/keyfind.py`) | Heuristic skeleton: `R_X86_64_RELATIVE` relocations → key records (`low u32 0x02000000`, `len 0x10F4`, at least two consecutive), 16×256-byte bijective white-box block candidates, root-IV instruction pattern (`C5 F8 10 05` + `C7 05 ... 0x10000005`). Reports offsets/counts/hypotheses only; never returns key/IV bytes. Real 01.003.001 results are unproven until real inputs are read. |
| Keyring (`eboot/keyring.py`) | Local `rs-keyring/1` JSON container bound to `PPSA01547 01.003.001` + eboot SHA-256. Writes mode 0600. **Refuses** any repo path inside RetailStack outside `local-keys/`; refuses symlinks and passphrase mode (TODO). No real keys in tests. |
| RPF9 header (`rpf9/header.py`) | 0x40 header parse/emit with bounds checks; absolute `s0`/`s1`, primary TOC `[0x40,s1)`, Dense `[s1,s0)`, root hint, index width/cipher checks. Constants follow report 04 (01.002.001 measured; 01.003.001 assumed). |
| TOC/root (`rpf9/toc.py`) | **Fixture-only column store** (`RSCOLS1`) with File/Res/Name/Joaat/Sig/Dense/Enc columns, strict descriptors/strides/counts/overlap/bounds checks and unknown-column refusal. Root node `RSROOT1` is fixture-only. The real PS5 root/content parser (white-box CBC, sparse/dense index rows, real column layout) is **not** implemented. |
| Cipher boundary (`rpf9/cipher.py`) | `UnsupportedTocCipher` always refuses real data. `FixtureCipher` is a deterministic XOR stream and fixture signature stand-in for tests only — **not** the game cipher, **not** RSA. |
| Storage (`rpf9/chunks.py`) | 16-zero lead, stored / raw-DEFLATE (wbits −15) encode/decode, strict decoded-size checks, fixed row ceiling builder (raw-DEFLATE shorter bodies zero-padded). Unsupported codecs refused. |
| Layout (`rpf9/layout.py`) | Entry order (joaat; no-joaat rows first by name hash), unique names, 4 KiB placement rule, 256 KiB resource block rule, preserved-alignment helper (`min(offset & -offset, 0x40000)`). |
| P0 planner/verifier (`rpf9/patch.py`, `verify.py`) | Header, primary TOC (root+content), Dense, names/columns and signature stay byte-identical; only one row's stored body changes; same stored/decoded size; 16-zero lead; resource virt/phys unchanged; encrypted rows, size ceiling, alignment, 256 KiB rule, body bounds, bad body, unknown columns/codec, plan staleness refused. Reopens and verifies the output before returning bytes; **no output on refusal**. P0 is a host validator/donor for L1 diffs — it is not mounted in game. |
| CLI (`cli.py`) | `self info`, `keys scan`, `rpf9 info/plan-patch/patch/verify`. All `rpf9` archive reads require explicit `--fixture`; without it the CLI refuses with exit 4. |

## P0 patch rules (frozen for this skeleton)

- Input and output have the same file length.
- Bytes `[0, s0)` (header, root, content, Dense) stay byte-identical.
- Only `[data_offset, data_offset + stored_size)` of the chosen row changes.
- 16-zero lead stays; decoded size stays; resource `virt_size`/`phys_size`
  stay; raw-DEFLATE stream must fit the original `stored_size` ceiling.
- Encrypted rows are refused (`ENCRYPTED_ROW`; entry CTR writer not built).
- Layout rules (4 KiB, 256 KiB for resource rows) must already hold.
- Every refusal has a named code and before/after verification is strict.

## Fixture vs. real 01.003.001

`rs_archive/testing.py` builds synthetic archives with the test-only
`FixtureCipher`, a simplified column store and placeholder 64-bit hashes.
It is for unit tests only. It does **not** prove any real PS5 archive
layout, crypto, RSA signature, column encoding or file name. Real work
starts when the user's own files are read read-only from the console
(runtime read from the running title's mounted PFS path; the original I0
copy gate is NO-GO): verify the SELF is plaintext/uncompressed, run the key
shape scan, decrypt a stock TOC and verify RSA, measure the 01.003.001
layout, and then add the reviewed white-box cipher and real TOC parser
here.

## Key and game-data hygiene

- Keys go only in `retail-stack/local-keys/` (mode 0600, gitignored), never
  in reports, packs, logs, tests or chat.
- Keyring writes inside the RetailStack tree are refused outside
  `local-keys/`.
- No game bytes, archives, extracted text or names databases are stored in
  this folder. Tests create fixtures in temporary directories.

## Limitations / next steps

- Real white-box TOC decrypt/encrypt and RSA-2048 verification are TODO.
- Real root/content node parser (chunk 5 key/IV, sparse index rows, Dense
  permutation, sizes) is TODO; the fixture layout is not the real one.
- Entry CTR encryption writer is TODO (P0 refuses encrypted rows).
- SELF unwrap is a plaintext-only skeleton; section headers and the real
  version segment layout need validation on the own eboot.
- P1a/P1b rebuild and P2 encoders are out of scope for this skeleton.
