# host/modhost — RetailStack mod host simulator (MIT)

A host-only C11 simulator of the RetailStack `rs_api` v1.0 contract
(`sdk/include/rs_api.h`, `docs/contracts/API.md`). It builds with Apple clang
and has no third-party dependencies. It is a test/demo harness, **not** the
in-game host.

## Build and run

```sh
make                 # builds build/rs-sim
make test            # builds and runs tests/test_rs_sim.c
make scenarios       # runs selftest + deterministic demo scenarios
./run_tests.sh       # tests + CLI checks (used by the top-level test runner)
```

`rs-sim` modes:

```text
rs-sim selftest
rs-sim scenario denied|page-mod|timers-events|safe-mode|phase-a-vs-b
```

## What is simulated

- The full 264-byte `rs_api` table; every function pointer is non-NULL.
- Mock mod context (`id`, declared capability mask), `host_flags`
  (Phase B, PAID applied, safe mode), and a deterministic mock PAL (player,
  current vehicle, weather/time, notifications).
- Check order in every typed function: host/header -> capability ->
  phase/native availability -> argument validation -> state -> action.
  A valid call in safe mode returns `RS_E_STATE`; bad arguments still return
  `RS_E_INVAL` first. Missing capability returns `RS_E_DENIED` even when the
  arguments are bad. Unproven targets (`vehicle_spawn_stock`,
  `movement_teleport_to_waypoint`) and hooks before an enabled Phase B
  catalog return `RS_E_UNSUPPORTED`.
- **UI descriptors:** `ui_register_page` deep-copies the whole page/item
  graph into the host arena after full validation (sizes, flags, ids, UTF-8
  byte lengths, duplicate ids, choices, number ranges, submenu target shape,
  `value_key` must be a declared config key). Registering more than 16 pages
  returns `RS_E_NOMEM`. Source strings may be changed right after the call;
  the host copy is independent.
- **Config:** schema helpers (`rs_sim_add_config_bool/int/float/string/choice`)
  enforce the `rs.mod/1` config rules (defaults, min/max/step, choices,
  `max_len` UTF-8 bytes); values are stored and read with `rs_value` type
  matching. Keys are namespaced as `mod.<mod_id>.<key>`
  (`rs_sim_config_full_key`). Persistence to a settings file is not part of
  the simulator.
- **Events and timers:** fixed allow-list events, max 32 subscriptions, max
  16 live timers, timers in the range 50..86400000 ms. `rs_sim_tick(ms)`
  advances the mock clock and fires due timers in `(due_ms, handle)` order
  (one-shot timers are removed before the callback; repeating timers move
  their due time by `interval_ms`). Callbacks run synchronously on the
  caller thread, which models the single script tick. A big tick can fire a
  repeating timer more than once (at most 1024 callbacks per call).
  `rs_sim_emit_event`/`rs_sim_emit_hook` are simulator-only triggers; they
  pass no game pointers, registers, addresses or bytes.
- **Assets:** pack registry with ID, name, version, mode, override count and
  active flag. `RS_PACK_REBUILD`/`RS_PACK_NEW` are research-only and are
  forced inactive. Only metadata is exposed.
- **Hooks:** Phase A always returns `RS_E_UNSUPPORTED`. Phase B works only
  after `hooks_catalog_enabled = true` and a catalog id added with
  `rs_sim_add_hook_catalog`; otherwise `RS_E_UNSUPPORTED`. Unknown catalog ids
  return `RS_E_NOTFOUND`. There are no addresses, patch bytes or registers.
- **Log ring:** 32 retained lines, each truncated to `RS_MAX_TEXT_BYTES`
  (512) bytes. `rs_sim_log_count`/`rs_sim_log_line` read oldest-first.

## What is NOT here

- No Luau compiler, VM, bytecode loader or sandbox. This simulator tests the
  host-side C logic behind those bindings, not script execution.
- No real game process, game memory, native call, data-slot hook, kernel
  helper, console, network or file persistence.
- No real native availability: the mock PAL succeeds for verified-by-design
  typed calls; the in-game host must wire each typed call to a verified
  native row from the user's own `01.003.001` profile or return
  `RS_E_UNSUPPORTED`.

## Files

- `rs_sim.h`, `rs_sim.c` — simulator API and implementation
- `rs_sim_main.c` — `rs-sim` CLI
- `tests/test_rs_sim.c` — unit tests
- `Makefile`, `run_tests.sh`
