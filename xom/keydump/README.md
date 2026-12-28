# `xom/keydump` — GTA VI key snapshot builder (`rs_keydump.elf`)

Small PS5 **userland** payload. It reads addresses named in
`/data/rs/key-plan.txt` from the mounted GTA VI `PPSA01547` `eboot.bin`
and writes the plaintext `ORGTAVIK` snapshot that openrage expects.

- Read-only on `eboot.bin`; no kernel calls; no process memory access.
- Output snapshot: `/data/rs/ORGTAVIK-PPSA01547-01003001.bin` (mode 0600).
- Prints and logs only lengths, counts and SHA-256 digests. Key, table and
  IV bytes are never printed.
- Result JSON: `/data/rs/keydump-result.json`; log: `/data/rs_keydump.log`.

Plan file keys (little-endian values, numeric values accept `0x`):

```ini
bootstrap_iv_va=0x...
index_tables_va=0x...
content_tables_va=0x...
string_tables_va=0x...
string_iv_va=0x...
registry_va=0x...
registry_blobs_va=0x...
records=24
bootstrap_registry_id=0x1000000502000000
out_path=/data/rs/ORGTAVIK-PPSA01547-01003001.bin
```

Build:

```sh
make -C xom/keydump host-check
make -C xom/keydump all PS5_PAYLOAD_SDK=/tmp/ps5-sdk-nxg-build
make -C xom/keydump sha256
```

After the snapshot file is fetched over FTP into `local-keys/` on the
host (mode 0600), the console-side snapshot can be removed. Never print
the snapshot or copy it anywhere else.
