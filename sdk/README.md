# RetailStack SDK (host headers and mod declarations)

Status: frozen v1.0 contracts. MIT.

- `include/rs_api.h` — the public, pure-C, append-only, typed mod ABI.
  Host fills an `rs_api` table; mods and first-party pages call only typed
  functions. No generic native calls, raw memory, pointers, files,
  network, saves or kernel helpers.
- `luau/rs.d.luau` — typed declarations for the host-provided read-only
  `rs` global in Luau mods. Third-party mods use this surface only;
  native ELF mods are not part of v1.0.

## Versioning

`abi_major` must match (`1`). Minor versions are append-only: new fields
go at the end of `rs_api`, existing offsets and meanings never change.
A mod calls `rs_api_check(api)` and uses `RS_API_HAS(api, field)` before
touching a field from a newer minor. The full contract, field table,
capability bits and limits are in `../docs/contracts/API.md` and
`../schemas/limits.json`.

## Compile check

```sh
printf '#include "rs_api.h"\nint main(void){return RS_API_MAGIC?0:1;}\n' >/tmp/rs_api_tu.c
clang -std=c11 -Wall -Wextra -Werror -I sdk/include -fsyntax-only /tmp/rs_api_tu.c
clang++ -x c++ -std=c++17 -Wall -Wextra -Werror -I sdk/include -fsyntax-only /tmp/rs_api_tu.c
```

The header needs LP64 (`sizeof(void*) == 8`), which matches PS5 x86-64
and the Mac host.

## Mod policy

Mods never hard-code RVAs, slot addresses, native addresses or patch
bytes. They use typed host functions and IDs. The host validates every
argument, length and range. Signing (Ed25519) proves authorship; it is not
a sandbox. Scripts run in a sandboxed Luau state with per-callback
budgets; errors disable only that mod. A VM/host fault can still crash
GTA and triggers safe mode on the next launch.
