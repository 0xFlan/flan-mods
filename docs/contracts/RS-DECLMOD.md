# `rs-mod-decl/1` — declarative RetailStack mods

Status: implemented offline (loader parser, core validation/executor, dynamic
Mods menu page, validator tool, host tests). Not yet tested on the console.

One JSON file per mod at `/data/rs/mods/<id>.json`. The file name must equal
`<id>.json`. The loader process is the only process with file access; it
parses and validates each file strictly, then builds one 64 KiB-capped
`RsModsBlock` in the mapped core region. The core validates the block again
and only calls the typed `rs_api` table. A bad file is skipped as a whole and
logged; it never partly loads.

Limits: file ≤ 8192 bytes, ≤ 8 mods, ≤ 16 config keys, ≤ 32 items, ≤ 8 actions
per item, ≤ 64 actions and ≤ 128 args per mod, block ≤ 65536 bytes.

## Document

Strict UTF-8 JSON (no BOM, no duplicate keys, no unknown fields, no comments):

```json
{
  "format": "rs-mod-decl/1",
  "id": "demo_trainer",
  "name": "Demo Trainer",
  "version": "1.0.0",
  "author": "RetailStack",
  "capabilities": ["player", "vehicle", "world", "config"],
  "config": [
    {"key": "heal", "type": "int", "default": 25, "min": 0, "max": 100, "step": 5}
  ],
  "page": {
    "title": "Demo Trainer",
    "items": [
      {"type": "action", "id": "heal", "label": "Heal player",
       "actions": [{"call": "player.heal", "args": [{"config": "heal"}]}]}
    ]
  }
}
```

- `id`: `^[a-z0-9][a-z0-9_.-]{1,31}$` and equals the file stem.
- `name` ≤ 64 B, `version` ≤ 32 B, `author` ≤ 64 B (all non-empty UTF-8).
- `capabilities`: unique subset of `player`, `vehicle`, `world`, `ui`,
  `config`. Every action call must have its capability declared.
- `config` (optional, 0–16 entries): `bool`, `int` (32-bit), `float`, or
  `choice` (2–16 unique strings ≤ 64 B). `int`/`float` accept optional
  `min`, `max`, `step`; default must lie inside the range and `step > 0`.
  Choice default must be one of its choices. Config values live only for the
  session (no persistence in v0).
- `page`: `title` ≤ 64 B and `items` (0–32 entries). Item `id` uses the mod
  id rule and is unique on the page; `label` ≤ 64 B.
  - `toggle` / `number` / `choice`: require `config` of the matching type;
    optional `actions`.
  - `action`: no `config`, 1–8 `actions`.
  - `info`: `text` ≤ 512 B, no `config` or `actions`.
- Each action is `{"call": "<name>", "args": [...]}`. Args are JSON literals,
  `"$value"` (toggle/number items only), or `{"config": "<key>"}`.

## Allowed calls

| Call | Capability | Args | Range / notes |
| --- | --- | --- | --- |
| `player.heal` | `player` | int | 0..10000 |
| `player.set_wanted` | `player` | int | 0..5 |
| `player.set_invincible` | `player` | bool | |
| `vehicle.repair` | `vehicle` | none | current vehicle |
| `vehicle.set_god` | `vehicle` | bool | current vehicle |
| `vehicle.boost` | `vehicle` | none | current vehicle |
| `vehicle.remove` | `vehicle` | none | current vehicle |
| `world.set_weather` | `world` | int | loader 0..63; runtime checks weather table |
| `world.set_time` | `world` | int hour, int minute | 0..23, 0..59 |
| `world.freeze_time` | `world` | bool | |
| `world.notify` | `world` | string ≤ 512 B | on-screen help text |

Calls run through the frozen `rs_api` v1.0 table; a missing native or safe
mode returns an error and the menu shows the failure. No mod gets addresses,
offsets, raw memory, files, network, saves or kernel helpers.

## Block layout

`host/rs/rs_mods_block.h`: 24-byte `RsModsBlock` header, 8 fixed 56-byte
`RsDeclModRecord` slots, then per-mod arrays of config (56 B), item (32 B),
action (16 B) and arg (16 B) records plus NUL-terminated strings. All offsets
are block-relative, record arrays are 8-byte aligned, capacities are checked
by the loader and again by `rs_decl_validate_block()` in the core.

## Tooling

```sh
python3 tools/rsmod/rs-declvalidate examples/mods/demo_trainer.json
```

Copy a valid file to `/data/rs/mods/<id>.json` on the console and restart or
resend the payload. The mod appears under **Mods** in the menu.
