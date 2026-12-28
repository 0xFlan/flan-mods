# rs_api v1.0 — frozen contract

Status: **FROZEN** (2026-12-27). Source of truth: `sdk/include/rs_api.h`,
`schemas/limits.json` (`api` block), and this document. Design of record:
`../../../docs/xom-research-2026-12-26/audit-retail-stack-2026-12-27/debate/30-rebuttal-final-design.md`
§4.1 and §4.3. Any change needs a new `abi_minor` and an added test.

`rs_api` is RetailStack's own pure-C, append-only, mod-facing ABI. It gives
mods **typed, capability-gated** operations only. It does **not** expose
generic native resolve/call, raw memory read/write, pointers, file or
network access, save writes, or kernel calls. First-party compile-time C++
pages use the same operations through a private host header; they never
receive more power than their reviewed code needs.

## 1. Table header and layout

LP64 (PS5 x86-64 and the Mac host). Byte offsets are frozen for ABI 1.x:

| Offset | Field | Type | Notes |
| ---: | --- | --- | --- |
| 0 | `magic` | `uint32` | `0x52534150` (`RS_API_MAGIC`, "RSAP") |
| 4 | `size` | `uint32` | host sets `sizeof(rs_api)`; a 1.0 host = 264 |
| 8 | `abi_major` | `uint16` | must be `1` |
| 10 | `abi_minor` | `uint16` | `0` at freeze; append-only bumps |
| 12 | `host_flags` | `uint32` | `RS_HOST_FLAG_*` |
| 16 | `host` | `void *` | host-owned opaque; mods never dereference it |
| 24 | `log` | fn ptr | core |
| 32 | `build_string` | fn ptr | core |
| 40 | `phase` | fn ptr | core |
| 48 | `player_heal` | fn ptr | player |
| 56 | `player_set_wanted` | fn ptr | player |
| 64 | `player_set_invincible` | fn ptr | player |
| 72 | `player_get_position` | fn ptr | player |
| 80 | `vehicle_repair` | fn ptr | vehicle |
| 88 | `vehicle_set_god` | fn ptr | vehicle |
| 96 | `vehicle_boost` | fn ptr | vehicle |
| 104 | `vehicle_remove` | fn ptr | vehicle |
| 112 | `vehicle_spawn_stock` | fn ptr | vehicle |
| 120 | `world_set_weather` | fn ptr | world |
| 128 | `world_set_time` | fn ptr | world |
| 136 | `world_freeze_time` | fn ptr | world |
| 144 | `world_notify` | fn ptr | world |
| 152 | `movement_teleport_to_waypoint` | fn ptr | movement |
| 160 | `ui_register_page` | fn ptr | ui |
| 168 | `ui_open_page` | fn ptr | ui |
| 176 | `config_get` | fn ptr | config |
| 184 | `config_set` | fn ptr | config |
| 192 | `event_subscribe` | fn ptr | events |
| 200 | `event_unsubscribe` | fn ptr | events |
| 208 | `timer_after` | fn ptr | events |
| 216 | `timer_every` | fn ptr | events |
| 224 | `timer_cancel` | fn ptr | events |
| 232 | `assets_pack_active` | fn ptr | assets |
| 240 | `assets_pack_info` | fn ptr | assets |
| 248 | `hooks_subscribe` | fn ptr | hooks |
| 256 | `hooks_unsubscribe` | fn ptr | hooks |

`sizeof(rs_api)` = **264 bytes**. All function pointers are non-NULL in a
valid v1.0 host. New fields in a future 1.x minor go **only at the end**;
existing fields never move, change type, or change meaning. A mod checks
fields it uses with `RS_API_HAS(api, field)`.

Every mod calls `rs_api_check(api)` first. It returns `RS_OK` only when
`magic` matches, `abi_major == 1`, and `size >= RS_API_V1_0_SIZE` (264).
A 1.0 mod works on any 1.x host that keeps those rules.

### Host flags

| Bit | Name | Meaning |
| ---: | --- | --- |
| 0 | `RS_HOST_FLAG_PHASE_B` | Phase B code access is proven this boot |
| 1 | `RS_HOST_FLAG_PAID_APPLIED` | PAID list write was applied this boot (RAM-only) |
| 2 | `RS_HOST_FLAG_SAFE_MODE` | last exit was unclean; mods/overrides are off |

## 2. Status codes and rules

| Value | Name | Meaning |
| ---: | --- | --- |
| 0 | `RS_OK` | success |
| -1 | `RS_E_INVAL` | bad pointer, length, range or enum value |
| -2 | `RS_E_NOMEM` | host arena or pack quota exhausted |
| -3 | `RS_E_UNSUPPORTED` | feature not available in this phase/build |
| -4 | `RS_E_NOTFOUND` | no such target, page, pack, key or handle |
| -5 | `RS_E_DENIED` | capability is not declared by this mod |
| -6 | `RS_E_ABI` | bad magic, major mismatch, or short table |
| -7 | `RS_E_BUDGET` | instruction/time/byte budget exceeded |
| -8 | `RS_E_STATE` | wrong thread, phase, or lifecycle state |
| -9 | `RS_E_FAULT` | internal host fault; the host disables the mod |

Check order in every host function: **header -> capability -> phase/native
availability -> argument validation -> state -> action**. Missing
capability returns `RS_E_DENIED`; a declared capability whose native or
phase is not available returns `RS_E_UNSUPPORTED`; bad arguments return
`RS_E_INVAL`. Errors disable only that mod's current callback. A host/VM
fault can crash GTA; the next launch enters safe mode. There is no claim
of per-mod fault containment for native code, because no third-party native
mods are shipped.

`host_flags`, `phase`, `build_string` and `log` need no capability. All
other groups need their capability bit in the manifest (`player`,
`vehicle`, `world`, `movement`, `ui`, `config`, `events`, `assets`,
`hooks`). Capability bits: `RS_CAP_*` = bit 0..8 in that same order.

## 3. Threading and lifetime

- All calls and all callbacks run on the **game script tick** (host tick
  from the pad hook) only. `log()` may also be called from any script-thread
  callback.
- The render hook only draws. It never calls mods, natives, logs, allocates
  or locks. Image hook only resolves host images. No mod code runs there.
- No blocking, sleeping, file I/O, network or threads in mods. v1.0 has no
  worker threads for mods. Timers are scheduled by the host tick.
- Callbacks: event handlers run before mod ticks for that tick; timer
  callbacks run at their due tick. A callback that errors is caught; it
  disables that callback/mod for the session (logged). Timeouts use the
  per-callback instruction/time budget (`RS_E_BUDGET`).
- No hot reload. Changing a mod, pack, loadout or config requires a GTA
  restart and reload of the loader. Unsubscribe/cancel exist for the mod's
  own use, not for swapping packs.
- Unloading a mod/overrides leaves the session only through the host's
  safe-mode/restart path. Handles are opaque 64-bit ids; stale or forged
  handles return `RS_E_NOTFOUND`. A handle is never a pointer.
- Strings are UTF-8, length-capped, and need not be NUL-terminated except
  `rs_value.str` (which is NUL-terminated). The host copies every string,
  descriptor and callback registration into its own arena.

## 4. Typed function semantics

### Core

- `log(host, level, msg)` — `level` is `RS_LOG_INFO/WARN/ERROR`; `msg` is
  capped/truncated at `RS_MAX_TEXT_BYTES` (512 bytes). No printf-style
  formatting; the host never logs game bytes or keys.
- `build_string(host)` — stable ASCII string, e.g. `"01.003.001"`.
- `phase(host)` — `RS_PHASE_A` (Lane A; no readable/writable `.text`) or
  `RS_PHASE_B` (code access proven this boot). `host_flags & PHASE_B` must
  agree with it.

### player (`player`)

| Function | Valid input | Notes |
| --- | --- | --- |
| `player_heal(host, amount)` | `0 <= amount <= 10000` | `NOTFOUND` if no player; uses the verified health native |
| `player_set_wanted(host, level)` | `0 <= level <= 5` | uses verified wanted native |
| `player_set_invincible(host, enabled)` | bool | verified native only |
| `player_get_position(host, out)` | `out != NULL` | fills `rs_vec3`; `INVAL` if NULL |

### vehicle (`vehicle`)

All require a current player vehicle unless noted; `NOTFOUND` otherwise.

| Function | Valid input | Notes |
| --- | --- | --- |
| `vehicle_repair(host)` | — | verified native only |
| `vehicle_set_god(host, enabled)` | bool | verified native only |
| `vehicle_boost(host)` | — | verified native only |
| `vehicle_remove(host)` | — | removes the current vehicle; `NOTFOUND` if none |
| `vehicle_spawn_stock(host, model_hash)` | nonzero stock model hash | `UNSUPPORTED` until the spawn path is proven from our own eboot; never accepts an arbitrary address |

### world (`world`)

| Function | Valid input | Notes |
| --- | --- | --- |
| `world_set_weather(host, weather_id)` | id present in the profile weather table | `INVAL` if id is not in the table; `UNSUPPORTED` if table not proven |
| `world_set_time(host, hour, minute)` | `hour <= 23`, `minute <= 59` | verified native only |
| `world_freeze_time(host, frozen)` | bool | verified native only |
| `world_notify(host, text)` | UTF-8, `<= RS_MAX_TEXT_BYTES` | on-screen game notification; text only |

### movement (`movement`)

- `movement_teleport_to_waypoint(host)` — `UNSUPPORTED` until the waypoint
  native is proven from our own eboot; `NOTFOUND` if there is no waypoint
  or player. Mods cannot pass coordinates or addresses.

### ui (`ui`)

Descriptors are declared in `rs_api.h` (`rs_ui_page`, `rs_ui_item`). They
are plain data: **the C descriptors have no callback fields and no user
pointer, and v1.0 has no C UI-callback registration call.** UI callbacks
exist only in the Luau binding layer (see "Luau UI callbacks" below).

- `size` must equal `sizeof(...)`; `flags` must be 0; `items` non-NULL when
  `item_count > 0`; at most `RS_MAX_UI_PAGES` pages, `RS_MAX_UI_ITEMS`
  items per page and `RS_MAX_UI_CHOICES` choices per item.
- Page id and item ids: `^[a-z0-9][a-z0-9_.-]{0,31}$`, unique per mod (page
  ids) and per page (item ids). Titles `<= 64` bytes; labels `<= 64`;
  help optional `<= 512`; choice labels `<= 64` and 2..16 choices.
- `NUMBER`: finite `min_value <= max_value`, finite `step > 0`.
- `CHOICE`: `choices != NULL`, `choice_count` 2..16.
- `SUBMENU`: `submenu_id != NULL`, must name a page registered by the same
  mod by the time it is opened (`NOTFOUND` otherwise).
- `value_key` (TOGGLE/NUMBER/CHOICE): optional local config key; must be
  in the manifest `config_schema` to persist. The host loads/saves the
  value. When the user changes the value in the menu, the host calls the
  mod's Luau `onChange(value)` closure if one was given; C callers get no
  callback. NULL means session-only value.
- `ui_register_page(host, page, out)`: host deep-copies the graph; the
  caller's memory need only be valid during the call. `out` gets a page
  handle. Duplicate page id -> `INVAL`.
- `ui_open_page(host, page_id)`: opens a page owned by the calling mod;
  `NOTFOUND` if unknown. The host owns navigation, input and drawing; mods
  cannot draw, supply textures or alter input handling.
- Menu open/close is host-owned (default combo **L1 + R3**). Closing the
  menu never alters game input. `RS_EVENT_MENU_OPEN/CLOSE` fire on the tick
  after the change.
- **Luau UI callbacks:** `rs.ui.registerPage(page)` accepts optional Luau
  closures stored beside the descriptor, keyed by page/item id in the
  mod's Luau state. They are not C descriptor fields and never cross
  `rs_api`:
  - `onChange(value)` on `TOGGLE`, `NUMBER`, or `CHOICE`; `value` is a
    boolean, number, or string respectively. It runs on a game script tick
    after a valid user change is applied and saved.
  - `onActivate()` on `ACTION`; it runs on a game script tick when the item
    is activated.
  - A non-function callback value, `onChange` on another item kind, or
    `onActivate` on another item kind returns `"invalid"` (`RS_E_INVAL`). A closure that
    errors follows the normal callback rule (caught; disables the mod for
    the session). The binding layer passes callback-free descriptors to
    the host UI registry (`ui_register_page`).

### config (`config`)

- Key: `^[a-z0-9][a-z0-9_.-]{0,63}$`, local to the mod. Stored as
  `mod.<id>.<key>` in the host settings file. Max 16 keys per mod (manifest
  `config_schema`).
- `rs_value.type` must match the key's declared type (`bool`, `int`,
  `float`, `string`; manifest `choice` is a string restricted by the
  schema). A key not declared in `config_schema` returns `NOTFOUND`.
- `config_get`: fills `out`. Missing value returns the schema default when
  present, otherwise `NOTFOUND`. String output: NUL-terminated, `str_len`
  is bytes written (excluding NUL), capped at 256.
- `config_set`: validates type, range (`min/max/step`), choice membership
  and `max_len`; string must be NUL-terminated at `str_len <= 256` and be
  valid UTF-8. Writes are bounded and persisted; no save-game writes.
- There is no API for files, network or arbitrary paths.

### events and timers (`events`)

Fixed allow-list (`rs_event_id`): `play_started`, `player_died`,
`vehicle_entered`, `vehicle_exited`, `wanted_changed`, `menu_open`,
`menu_close`. No custom events in v1.0.

- `event_subscribe(host, event, cb, user, out)`: `event` must be a valid
  enum below `RS_EVENT_COUNT`; `cb != NULL`; max `RS_MAX_EVENT_SUBS` (32)
  subscriptions per mod. Returns handle. The callback receives the mod/user
  pointer and event id; it gets no game pointers or raw registers.
- `event_unsubscribe(host, sub)`: unknown/stale handle -> `NOTFOUND`.
- `timer_after(host, delay_ms, cb, user, out)`: `50 <= delay_ms <=
  86400000`; fires once on the first tick at/after the delay.
- `timer_every(host, interval_ms, cb, user, out)`: same range; reschedules
  itself. Max `RS_MAX_TIMERS` (16) live timers per mod. A slow callback
  cannot run twice concurrently: ticks are serial.
- `timer_cancel(host, timer)`: unknown handle -> `NOTFOUND`. All timers and
  subscriptions are canceled when the mod is disabled or the session ends.

### assets (`assets`)

Pack IDs only. No file handles, offsets, archive pointers or raw bytes are
exposed to mods.

- `assets_pack_active(host, pack_id, out_active)` — pack id regex
  `^[a-z0-9][a-z0-9_.-]{1,31}$`; `out_active != NULL`; `NOTFOUND` if no
  such known pack; `INVAL` for bad id.
- `assets_pack_info(host, pack_id, out)` — `out->size` must equal
  `sizeof(rs_pack_info)`; fills id/name/version, active flag, mode and
  override count. `RS_PACK_REBUILD/NEW` packs are inactive/unavailable in
  v1.0 (research only). Overrides apply fail-open to stock assets.

### hooks (`hooks`)

- `hooks_subscribe(host, catalog_id, cb, user, out)` — `catalog_id` regex
  `^[a-z0-9][a-z0-9_.-]{0,63}$`; `cb != NULL`; max `RS_MAX_HOOK_SUBS` (32).
- **Always `UNSUPPORTED` in Phase A.** In Phase B only a host-owned,
  per-build hook catalog can enable it. No mod supplies addresses, bytes,
  registers or patch sites, and the callback receives only the catalog id.
  There is no code-write capability in `rs_api` v1.0. If no catalog is
  proven, the group stays unavailable and keeps returning `UNSUPPORTED`.

## 5. Luau bindings (v1.0)

Third-party mods ship as **precompiled Luau bytecode** with typed bindings
only. The host injects one read-only global `rs`; `sdk/luau/rs.d.luau` has
the typed declarations. Mapping:

| C field/group | Luau |
| --- | --- |
| `log` / `build_string` / `phase` | `rs.log(level, msg)`, `rs.build()`, `rs.phase()`; `rs.isPaidApplied()` reads `host_flags` bit 1 |
| `player_*` | `rs.player.heal/setWanted/setInvincible/getPosition` |
| `vehicle_*` | `rs.vehicle.repair/setGod/boost/remove/spawnStock` |
| `world_*` | `rs.world.setWeather/setTime/freezeTime/notify` |
| `movement_*` | `rs.movement.teleportToWaypoint` |
| `ui_*` | `rs.ui.registerPage(page)`, `rs.ui.openPage(id)`; tables mirror `rs_ui_page`/`rs_ui_item`, plus optional Luau-only `onChange`/`onActivate` closures kept by the binding layer |
| `config_*` | `rs.config.get(key, default?)`, `rs.config.set(key, value)` |
| `event_*` | `rs.events.on(name, fn)`, `rs.events.off(handle)` |
| `timer_*` | `rs.timers.after(ms, fn)`, `rs.timers.every(ms, fn)`, `rs.timers.cancel(handle)` |
| `assets_*` | `rs.assets.activePack(id)`, `rs.assets.packInfo(id)` |
| `hooks_*` | `rs.hooks.subscribe(catalogId, fn)`, `rs.hooks.unsubscribe(handle)` (Phase B only) |

UI callbacks are a Luau binding-layer feature only. The C
`ui_register_page` call receives callback-free `rs_ui_page`/`rs_ui_item`
descriptors. The binding layer keys the optional `onChange`/`onActivate`
closures by page and item id and invokes them on script ticks. This adds
no fields to `rs_api` and changes no offsets; `sizeof(rs_api)` stays 264
bytes.

Action functions return a `Status` string (`"ok"`, `"invalid"`,
`"no_memory"`, `"unsupported"`, `"not_found"`, `"denied"`, `"abi"`,
`"budget"`, `"state"`, `"fault"`). Functions that produce a value return
`(value?, Status)`; on a non-`ok` status the value is `nil`.

Sandbox rules: only safe Luau libraries needed by the host (base, table,
string, math, coroutine/bit32 as needed) plus the read-only `rs` table.
No `loadstring`/`require`/`io`/`os.execute`/`debug` raw access/FFI. The
host reads only precompiled bytecode; the compiler runs on the PC packer.
Each mod gets its own arena, memory category cap, per-callback instruction
and wall-time budget, and protected calls. Script errors or timeouts
disable the mod; they do not crash the game by design, but a VM/host bug
can crash GTA and will trigger safe mode next launch. Signing proves
authorship, not safety; it is not a sandbox. Third-party native ELF mods
are not part of v1.0.

## 6. Limits (must equal `schemas/limits.json` → `api` and `rs_api.h`)

| Limit | Value |
| --- | ---: |
| `RS_MAX_TEXT_BYTES` | 512 |
| `RS_MAX_PAGE_ID_BYTES` | 32 |
| `RS_MAX_PAGE_TITLE_BYTES` | 64 |
| `RS_MAX_ITEM_ID_BYTES` | 32 |
| `RS_MAX_ITEM_LABEL_BYTES` | 64 |
| `RS_MAX_CHOICE_LABEL_BYTES` | 64 |
| `RS_MAX_UI_PAGES` | 16 |
| `RS_MAX_UI_ITEMS` | 64 |
| `RS_MAX_UI_CHOICES` | 16 |
| `RS_MAX_CONFIG_KEY_BYTES` | 64 |
| `RS_MAX_CONFIG_STRING_BYTES` | 256 |
| `RS_MAX_TIMERS` | 16 |
| `RS_MAX_EVENT_SUBS` | 32 |
| `RS_MAX_HOOK_SUBS` | 32 |
| `RS_MAX_PACK_ID_BYTES` | 32 |
| `RS_MAX_PACK_NAME_BYTES` | 64 |
| `RS_MAX_PACK_VERSION_BYTES` | 32 |

## 7. Freeze and versioning rules

1. ABI major changes only for a breaking redesign; `abi_major` must match
   exactly or the mod is refused (`RS_E_ABI`).
2. Minor changes are append-only: add fields at the end of `rs_api`, bump
   `RS_API_ABI_MINOR`, update `RS_API_V1_0_SIZE`-style size macros, tests
   and docs. Existing offsets and meanings never change.
3. `rs_ui_page`, `rs_ui_item`, `rs_value`, `rs_pack_info` carry a leading
   `size` (except `rs_value`) or fixed layouts; any future change gets a
   new struct/field at the end, never a reuse. `rs_ui_item.flags`,
   `rs_ui_page.flags`, and `RS_HOST_FLAG_VALID_MASK` unused bits are
   reserved 0.
4. The public header is MIT. GPL-3.0-or-later code must never be copied
   into it. The header includes only `<stdbool.h>`, `<stddef.h>`,
   `<stdint.h>`.
5. No change to this contract may add generic native calls, raw memory,
   pointers, file/network/save APIs, or kernel helpers. That is a product
   safety rule, not a versioning choice.
