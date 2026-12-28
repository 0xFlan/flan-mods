# RetailStack (RS) — product contract

Status: Phase 0 → Phase 1 transition (27 Dec 2026). Working name
**RetailStack (RS)**. Target: retail GTA VI **PPSA01547 01.003.001**, PS5
firmware **14.42**, jailbroken with pldmgr, elfldr, ftpsrv and kstuff. The
user gave blanket permission for this project's console work on
27 Dec 2026; the binding rule is that any kernel-writing code must not risk
a kernel panic (`docs/DECISIONS-2026-12-27.md`, `docs/SAFETY.md`).

Design of record:
`../../docs/xom-research-2026-12-26/audit-retail-stack-2026-12-27/debate/30-rebuttal-final-design.md`
(§1, §2, §4–§7). Safety summary: `docs/SAFETY.md`. Frozen contracts:
`docs/contracts/API.md`, `docs/contracts/FORMATS.md`.

## 1. What we build

RetailStack is our own combined menu, mod loader, asset loader and archive
writer. We borrow small, licensed pieces where they reduce risk (the MIT
loader mechanism, Luau), and write everything user-facing and everything
retail-specific ourselves.

| Layer | Name / artifact | Owner in repo |
| --- | --- | --- |
| Product | **RetailStack (RS)** (working name) | `README.md`, `LICENSE-MATRIX.md` |
| Boot probes (planned, not written) | `rs_probe.elf`, `rs_paid.elf` | `xom/` (GPL-3.0-or-later payloads) |
| In-game loader/supervisor (in progress; not yet in repo) | `rs_loader.elf` | `loader/rs/` (GPL-3.0-or-later) |
| Vendored loader mechanism | `vendor/olbase/` (MIT, attributed; E2a record `docs/E2A.md`) | `vendor/olbase/` |
| In-game host + menu | `rs_host`, **RS Menu** (in progress; MIT olbase base) | `host/`, `menu/` (MIT) |
| Mod ABI / runtime | **`rs_api`**, `.rsmod` | `host/modhost/`, `sdk/` (MIT) |
| Mod tools | `rs-modpack`, `rs-modvalidate`, `rs-modsign` | `tools/rsmod/` (MIT) |
| Script VM | Luau (pinned MIT; pin pending) | `vendor/luau/` + `host/vm/` |
| Asset loader | **`rs_assets`** core + loader service | `assets/` (MIT) |
| Asset pack | **`.rspack`** (`rs-asset-pack/1`) | `tools/rspack/`, `assets/` |
| Archive writer | **`rs-archive`** (`rs_archive` Python package) | `tools/rs_archive/` (MIT) |
| Profile | `profiles/01.003.001/*.json` (JSON only, no keys/bytes) | `profiles/` |
| Local inputs | `inputs/` (gitignored); keys `local-keys/` (0600) | never committed/sent |

Everything user-facing is ours: RS Menu renderer/UI, `rs_api`, mod runtime,
`rs_assets`, `rs-archive`, `.rsmod`/`.rspack`, profile schema and UX. RS
RVA/slot/native/hook/signature values come from the planned `profilegen`
tool on the user's own 01.003.001 `eboot.bin` (now reachable through the
runtime read from the running title's mounted PFS path); `profilegen` is not
in this repo yet and no RS profile data is present. The vendored MIT olbase
base carries MIT-licensed seed tables (LeonidaX) for the first loader test;
record that use and treat it as a seed until `profilegen` replaces it.
01.002.001 values are comparison anchors only. No closed-project offsets,
data or code are copied.

## 2. User workflow (visible and repeatable)

1. **Prepare (read-only).** The original I0 copy gate is NO-GO (the title
   is one 223 GB `app.pkg` container). Read selected small game files
   read-only from the running title's mounted PFS path through ftpsrv
   into `inputs/` instead of copying the package (`docs/I0.md` §10). Run
   `rs-archive` locally; `profilegen` is planned and not in this repo.
   Never modify stock files; keys stay in `local-keys/` (mode 0600).
2. **Build packs (PC).** Build Luau mods with the SDK and `rs-modpack`;
   build asset packs with `rs-archive` (`rs-pack` is planned and not in
   this repo).
3. **Prepare console.** Fresh save backup + separate manual save; record
   the exact payload SHA-256 and slot; story mode only; online off. The
   console runs pldmgr, elfldr (port 9021), ftpsrv (port 2121), kstuff
   and ShadowMount+; the user's 27 Dec 2026 direction replaces per-step
   approval requests (`docs/DECISIONS-2026-12-27.md`).
4. **Per-boot code access (FUTURE — `rs_paid.elf` is not written in this
   repo; do not attempt).** Only if A0 proves the route and the runtime
   read, T2 and S1 checks pass (S2-P). With GTA closed,
   `rs_paid.elf` would add the game's
   PAID to the XO fallback list at boot and exit. This is RAM-only and
   must be repeated after every reboot unless the user later chooses an
   optional autoload arrangement.
5. **Load RS (IN PROGRESS — `rs_loader.elf` is not yet in this repo; do not
   attempt).** Requires T2, E2a and E2b, a recorded payload SHA-256 and
   slot, and a fresh save backup. It would load from a pldmgr slot or
   elfldr (port 9021), validate profile, game fingerprint, loadout and
   packs, wait for story mode, inject once and install the data-slot
   hooks; RS Menu opens with **L1 + R3**. The Status tab shows **Phase A**
   or **Phase B** and whether PAID was applied this boot.
6. **Use (target behavior — loader not written yet).** `rs_loader` will
   read `/data/rs/` files; mods/packs are enabled in the menu. A restart is
   required to apply changes (no hot reload). Unknown asset cases pass
   through to stock. The Assets tab shows **L2/L3 unavailable in this
   session** unless that research gate passed.
7. **Recover (target behavior — loader not written yet).** On crash/hang or unclean exit, the next start enters
   **safe mode**: mods and asset overrides off, hooks log-only, menu
   available with the last incident log. The user disables the last
   mod/pack or returns to stock. Profile mismatch -> loader exits with no
   writes.

## 3. Loader lifecycle, supervision and safe mode

**Target design only: `rs_loader.elf` is not written yet; none of these
actions exists in this repo.**

- **Start:** `rs_loader.elf` runs as its own payload process. It reads
  `/data/rs/config.json`, `loadout.json`, pack headers and
  `profiles/01.003.001/`. It validates schema, hashes, sizes, quotas and
  capability lists **before any game access**.
- **Game binding:** resolves title/version/FW class, game pid, boot id,
  live ASLR base and image size through `kernel_dynlib_obj` + mapbase +
  VMA shape; verifies `.text` prot/size class and profile fingerprint.
  Any mismatch -> exit, no writes, log.
- **Session markers:** writes `state/session.json` with `stage=prepare`,
  `active=1`, game pid, boot id, base, payload hashes, profile hash, then
  `fsync`. After injection and hook install: `stage=ready`. On clean
  teardown: `clean=1`, `active=0`.
- **Residency:** loader stays resident as supervisor (SharedBlock log
  ring/settings/heartbeat; host-visible dead-man signal). It never injects
  twice into the same pid. If GTA restarts or the pid changes, the loader
  stops and requires the user to reload it (no automatic re-injection);
  after a console boot, a stale `active=1` enters safe mode on the next
  launch.
- **Safe mode:** `active=1` with no `clean=1` flag -> mods and overrides
  off, log-only hooks, menu shows the incident and flags the last
  added/changed mod/pack. Nothing is auto-deleted; the user can disable
  and retry on a later boot.
- **Profile mismatch / unknown build:** refuse, exit code, no writes.
- **Logs:** `/data/rs/logs/` (rotating, bounded) + SharedBlock ring.
- **No hot unload:** hooks are session-owned; restore only when no hook
  can be called (clean teardown) or let the process die.
- **Claims:** Phase A is **not** kernel-free (the loader briefly makes a
  0x100-byte data tail executable with `kernel_mprotect`). No console
  step is called zero-risk; only PC-side/offline tools are zero-risk.

## 4. Release scope

| Version | Content | Code access | Gated by |
| --- | --- | --- | --- |
| **v0.1 Foundation** | Repo, license matrix, frozen contracts, `rs-archive` reader/key-scan skeleton + P0 planner/verifier, `.rsmod`/`.rspack` validators, `rs_api` headers + simulator, Luau size/sandbox spike, A0/A1 offline notes, T2 lab source/tests (not loaded) | None | PC only (zero console risk) |
| **v0.2 Lane A menu** | Own loader wrapper (vendor MIT mechanism), RS Menu, one verified built-in trainer feature, one text/scalar overlay, safe mode/logs/diagnostics; one Luau page mod only if the Luau fit gate passes (otherwise compile-time pages only) | No `.text` R/W | T2 expanded, E2a audit + E2b loader smoke, E4 menu gate |
| **v0.3 Code access + L1** | PAID gate if A0 passes; DMAP code writes; catalog log-only; L1 lazy-stream diff; P0 host; one catalog hook | PAID -> DMAP | A0, runtime read, S1, S2-P, S3, S4, S5, U1/U2 log-only |
| **v1.0 Platform** | Complete RS Menu/`rs_api`, Luau SDK + examples, full native table from own eboot, L1 for proven classes (text/data/same-size 2D texture/donor model), P1a only with active signature bypass | Same | U3/U4/sig-bypass gates; L2/L3/P2 stay research |

## 5. Explicit non-goals (v0.1–v1.0)

- PC `.asi`/DLL/Luau binaries unchanged; GTA Online; GPU/VRAM editing;
  compiled game-script recompile; on-disk `eboot.bin` edits; FPKG/decrypted
  copy as target.
- Third-party native ELF mods (stock kstuff makes in-process containment
  impossible; Luau typed bindings + first-party compile-time pages only).
- ShadowMount+/AMPR and autoload changes by default (user choice); save-write
  API.
- Live-XO `mprotect(7/5)`, DMAP reads while XO is active, patched kstuff,
  runtime reads of hypervisor-enforced XO kernel pages.
- Direct new cars/maps/new archives edits (L2/L3, P1b, P2) stay research
  only. Real Vehicles Pack and PC mods use the VIModLoader backend route in
  `docs/ALL-MODS-SUPPORT.md`; other generic archive mods remain research.
- Any claim of zero panic risk for kernel-adjacent console steps.

## 6. Vertical slice that defines "it works" for v0.2/v0.3

- v0.2 (Lane A): on our exact console, after T2 and E2a/E2b, the loader
  maps the host, RS Menu opens with L1+R3 in story mode, one first-party
  trainer feature and one text/scalar overlay work, safe mode triggers on
  a stale marker, and the log is clean across starts.
- v0.3 (only if A0 proves PAID): PAID applies at boot, game runs, own-page
  test passes, one cold zero-tail byte write/read-back works, readable
  text is proven, and one log-only catalog hook plus one L1 diff is
  exercised with stock fallback.
