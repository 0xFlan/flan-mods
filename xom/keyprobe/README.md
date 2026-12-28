# `xom/keyprobe` — read-only key-shape probe (`rs_keyprobe.elf`)

Small PS5 **userland** payload. It reads the mounted GTA VI
`PPSA01547` `eboot.bin` in bounded chunks and reports only key-material
shapes and addresses in JSON: key-blob marker hits, white-box table
candidates, registry record groups and root-IV instruction candidates.
It never prints or writes key, table or IV bytes, never changes any file
or process memory, and makes no kernel calls.

It is a host-only preparation step for a possible `01.003.001` car-mod
key snapshot. Do not send it while a menu is active. It reads the full
mounted file locally (no FTP `RETR`), writes a small JSON file and a log.

Outputs:

- `/data/rs/key-shapes.json`
- `/data/rs_keyprobe.log` (append)
- stdout

Build:

```sh
make -C xom/keyprobe host-check
make -C xom/keyprobe all PS5_PAYLOAD_SDK=/tmp/ps5-sdk-nxg-build
make -C xom/keyprobe sha256
```

Send (only when GTA VI is in story mode and no menu is loaded):

```sh
python3.11 tools/ps5_send.py build/keyprobe/rs_keyprobe.elf --dry-run
python3.11 tools/ps5_send.py build/keyprobe/rs_keyprobe.elf
```

Then fetch only the small JSON and log over FTP.
