# Listing Flan Mods in Payload Manager

Date: 2026-12-28. Status: research only; nothing was uploaded, submitted or
changed on the console or on Payload Manager.

## What Payload Manager is

- Upstream: `itsPLK/ps5-payload-manager` (GPL-3.0), version 0.6.6
  (<https://github.com/itsPLK/ps5-payload-manager/releases/tag/v0.6.6>).
- The PS5 daemon serves the web UI and HTTP API on `:8084`. Mutating calls
  need the header `X-PLDMGR-Request: 1`; there is no login.
- The browser area is the **Get Payloads** tab in the web UI
  (`http://<PS5-IP>:8084/`). It shows a card grid, search, source filter and
  install status. The console daemon downloads catalogs and files; the
  browser does not need CORS for the catalog.
- It is a **payload (ELF/BIN) repository**, not a full app store and not a
  `.pkg` store.

## How listings are sourced

| Item | Value |
| --- | --- |
| Official catalog | `https://itsplk.github.io/ps5-payloads-mirror/payloads_v2.json` from `itsPLK/ps5-payloads-mirror` |
| Catalog limit | 16 MiB, at most 4096 entries |
| Payload limit | 512 MiB |
| Cache | `/data/pldmgr/repository_cache.json`, refresh about every 3 hours |
| Custom sources | `/data/pldmgr/sources.json`, up to 50, added in Settings > Manage Sources |
| Listing API | `GET /repository_payloads`, `POST /repository_refresh`, `POST /repository_install?id=...&source_url=...` |
| Payload API | `/api/v1/status`, `/api/v1/update`, `/api/v1/launch` (pldmgr 0.6.5+) |

The official mirror is curated. A maintainer adds an entry with
`add_payload.py`; `update_payloads.py` then tracks new releases of that
source repo and mirrors the matching asset.

## Path A: official catalog (all users see it)

1. Publish a stable, non-prerelease tag on `0xFlan/flan-mods` with one clear
   ELF/BIN release asset built from source. The repo has no releases yet;
   built ELFs are local and gitignored.
2. Check the mirror contribution rules
   (<https://github.com/itsPLK/ps5-payloads-mirror/blob/main/CONTRIBUTING.md>):
   no piracy, no package downloading, no account changes, not a payload
   manager or autoloader, no background downloads or persistent system edits,
   and never write `/data/pldmgr/` directly (use `/api/v1/`).
3. Open an issue at
   <https://github.com/itsPLK/ps5-payloads-mirror/issues/new> with the
   releases page, the exact release asset, a one-line description, a category
   such as `Loaders` or `Utilities & Tools`, requirements, conflicts and an
   optional icon URL.
4. Acceptance is not guaranteed. After acceptance, new releases update
   automatically. The mod loader can later use `/api/v1/status` and
   `/api/v1/update` for self-update.

## Path B: self-hosted custom repository (available now to any 0.6.x user)

1. Write a `payloads.json` with top-level `name`, optional `icons_url`, and
   `payloads[]`. Each entry needs `name`, `filename`, `url`; recommended
   fields are stable `id`, `version`, `last_update`, `description`,
   `category`, `checksum` (64-hex SHA-256, verified on every download),
   `author`, `details_url`, `release_notes` and `source`. See
   <https://github.com/itsPLK/ps5-payload-manager/blob/main/CUSTOM_REPOSITORIES.md>.
2. Host the JSON and the ELF on reachable HTTPS, for example GitHub Pages for
   the JSON and a GitHub release asset for the ELF.
3. Users open **Settings > Manage Sources > Add Source**, paste the catalog
   URL and select **Add**. It then appears in **Get Payloads** as a separate
   source.
4. Caveats: the id `pldmgr` is reserved; ids must be unique in the catalog;
   custom installs are `repo` kind and update from the same source.

Immediate no-catalog option: upload the ELF in the UI or call
`POST /manage:upload?filename=...&mode=new`. It lands under
`/data/pldmgr/payloads/local/` and does not auto-update.

## Our next steps

1. Commit and push the latest source (done in this change).
2. Build the release menu ELF with the pinned SDK on the host, verify the
   check-only ELF first, then create a stable GitHub release with the ELF and
   SHA-256.
3. Add a custom repository catalog (Path B) first. Request official mirror
   inclusion (Path A) only after a console-tested stable release exists.

Our own `tools/rs_jb_tile.py` checks slots stay under
`/data/pldmgr/payloads/`. Keep the existing rule in `docs/FLAN-TILE-DESIGN.md`:
no remote URLs, DNS or GitHub fetches from the tile installer.
