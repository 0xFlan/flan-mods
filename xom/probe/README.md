# `xom/probe` — header-only `eboot.bin` probe (`rs_eboot_probe.elf`)

Small PS5 **userland** payload that reads the first 64 KiB of the mounted
GTA VI (`PPSA01547`) `eboot.bin` and writes what the SELF header, the SELF
entries and the embedded ELF header say. It makes **no kernel calls**, does
not touch any other process, and never reads or copies the whole file
(the live `eboot.bin` is ~194 MB; a full FTP `RETR` of it caused a kernel
panic `CE-118528-5` on 27 Dec 2026).

Status: built, host-checked against synthetic fixtures, and **run on the
console on 2026-12-27** while GTA VI was running. Result below.

## What it does

1. Tries these paths in order and uses the first one that opens:
   - `/mnt/sandbox/pfsmnt/PPSA01547-app0/eboot.bin`
   - `/mnt/sandbox/pfsmnt/PPSA01547-app0-patch0-union/eboot.bin`
   - `/mnt/sandbox/pfsmnt/PPSA01547-patch0-union/eboot.bin`
2. Reads **at most 65536 bytes** with `open`/`read`/`close` and notes the
   real file size from `lseek(SEEK_END)`.
3. If the magic is `0xEEF51454` (PS5 SELF), parses the 32-byte header
   (`<IBBBBIHHQHHI`), the 32-byte entries (`<QQQQ`) up to 64 entries
   shown (512 cap), `xo_eligible_word` by the kstuff rule, the embedded
   ELF header at `0x20 + 32 * num_entries`, its program headers (up to 64
   shown, 512 cap), and the PAID value at the 16-byte aligned end of the
   program headers (when it is inside the prefix). A plain ELF file is
   parsed as ELF with offset 0.
4. Writes JSON to `/data/rs/eboot-probe.json` (through a `.tmp` file and
   `rename`; `mkdir /data/rs` first), appends the same facts as text to
   `/data/rs_eboot_probe.log`, and prints them to stdout.
5. Ends with a `RESULT PASS|FAIL exit=N` line.

Exit codes: 0 header parsed and JSON written, 1 no candidate readable or
not an ELF/PS5 SELF, 3 JSON could not be written.

Useful JSON fields: `self.word8`, `self.xo_eligible_word`, `self.file_size`,
`self.num_entries`, `self.entries[]` (`is_encrypted`, `is_compressed`,
`has_blocks`, `segment_index`, `offset`, `enc_size`, `dec_size`),
`elf_offset`, `elf.type`, `elf.machine`, `elf.entry`, `elf.phnum`,
`elf.phdrs[]`, `elf.paid`.

Layout facts and key names follow
`tools/rs_archive/rs_archive/eboot/self2elf.py` (header, entries, ELF
header, program header, PAID offset).

## Build (offline)

Uses the sdk-nxg snapshot pinned for the vendored MIT loader base
(commit `9633e3d991c6862b1ce15e39fa52d152cd5ec266`):

```sh
cd /path/to/retail-stack
make -C xom/probe host-check   # host syntax check only
make -C xom/probe all PS5_PAYLOAD_SDK=/tmp/ps5-sdk-nxg-build
make -C xom/probe sha256
```

Output (not committed; `build/` is gitignored):
`build/probe/rs_eboot_probe.elf`

- Size: **112,856** bytes
- SHA-256: `c31ebf86c78c9027e5a43a75f0f8bfe6c1fb759023464e828cb296c011208ce4`
- ELF64 PIE, x86-64 FreeBSD, dynamically linked
- Undefined symbols: libc stdio/string only (`open`, `read`, `close`,
  `lseek`, `mkdir`, `fopen`, `fprintf`, `rename`, ...). **No kernel
  helpers** and no raw syscalls.

## Use (console step)

Preconditions: GTA VI is running and the PFS mount is visible, jails are
healthy, and only small files are fetched over FTP.

```sh
python3.11 tools/ps5_send.py build/probe/rs_eboot_probe.elf --dry-run
python3.11 tools/ps5_send.py build/probe/rs_eboot_probe.elf
```

Then fetch only the small JSON file and log over FTP (never `eboot.bin`):

- `/data/rs/eboot-probe.json` (a few KiB)
- `/data/rs_eboot_probe.log`

`tools/runtime_read.py fetch` refuses `eboot.bin` and files over 4 MiB;
the probe JSON qualifies.

## Console result (2026-12-27)

`rs_launch.elf` started GTA VI (`sceLncUtilLaunchApp` rc `0x18`, PASS), the
PFS mount appeared, and `rs_eboot_probe.elf` ran through elfldr. It read
65,536 bytes from `/mnt/sandbox/pfsmnt/PPSA01547-app0/eboot.bin` (never the
whole file) and exited 0:

- `actual_size` 194,873,806 bytes (`lseek`); SELF `file_size` 194,863,508;
  the FTP `LIST` line showed 194,531,816.
- SELF: magic `0xeef51454`, version 16, mode 1, endian 1, attrs 68,
  `word8=0x1000d201`, `xo_eligible=true`, header_size 1376, meta_size 1584,
  num_entries 12, flags 82, pad 0.
- All 12 entries: `encrypted=1`, `signed=1`, `compressed=0`; entries
  1, 3, 5, 7, 9, 11 have `has_blocks=1`; all `segment_index` values are 0.
- Embedded ELF at offset 416: class 2, data 1, type `0xfe10`, machine
  `0x3e`, entry `0x421af60`, phoff 64, phnum 14, shoff 683336176, shnum 50,
  shstrndx 48.
- PAID at offset 1264: `0x4400001084c2060b`.

Fetched small files are saved in `inputs/eboot-probe-2026-12-27/`
(`eboot-probe.json` 6,283 bytes, SHA-256
`6dbd6665d55a9503901851d88a294a88ce1d7ad10a1b12d91e09fed5c9d97772`;
`rs_eboot_probe.log` 3,817 bytes). No loader or menu ELF was sent.

Host validation before the console run: the payload source compiled on the
host with `-DRS_PROBE_*` path overrides matched `self2elf.parse_self()` on a
synthetic encrypted SELF (header, entry flags, ELF header, phdrs,
PAID) and parsed synthetic plain-ELF and bad-magic fixtures correctly.
