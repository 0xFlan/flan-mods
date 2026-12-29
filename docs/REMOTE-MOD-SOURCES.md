# Remote mod sources

Date: 2026-12-28. Status: host tool built and tested; the console itself has
no network code yet.

`tools/modbrowser/rs-modbrowser-remote` browses public mod listings over
HTTPS and imports verified catalogs in the same `rs-modbrowser-catalog/2`
schema that `rs-modbrowser` and the console catalog loader use. It never
downloads mod files, never executes mod code, never scrapes a site, and never
invents a download URL or SHA-256 value.

## Source config

Schema: `rs-modbrowser-sources/1`. See
`tools/modbrowser/sources.example.json`.

```json
{
  "schema": "rs-modbrowser-sources/1",
  "sources": [
    {
      "id": "nexus",
      "type": "nexus",
      "enabled": true,
      "game": "gta6",
      "api_base": "https://api.nexusmods.com"
    },
    {
      "id": "github-gtavi",
      "type": "github_topic",
      "enabled": true,
      "topics": ["gtavi-mods", "viper-mods"],
      "api_base": "https://api.github.com",
      "per_page": 30
    },
    {
      "id": "community-catalog",
      "type": "catalog_feed",
      "enabled": false,
      "url": "https://example.com/flan/mods.json"
    }
  ]
}
```

Rules: 1..64 unique source ids; unknown fields are rejected; every URL and
`api_base` must be HTTPS with no userinfo or fragment; `api_base` must be an
origin (no path or query). One failing source goes into the `errors` list and
does not stop the other sources.

## CLI

```sh
# Discover mods (built-in sources: Nexus gta6 + GitHub topics)
python3.11 tools/modbrowser/rs-modbrowser-remote browse

# Use a config and print JSON
python3.11 tools/modbrowser/rs-modbrowser-remote browse --config sources.json --json

# Import one strict catalog feed
python3.11 tools/modbrowser/rs-modbrowser-remote import-feed \
    https://example.com/mods.json --out catalog/community.json

# Discover and write one merged install catalog
python3.11 tools/modbrowser/rs-modbrowser-remote collect \
    --config sources.json --out catalog/remote.json --json
```

`browse` records show `installable: true` only when the source gives a direct
HTTPS asset URL, exact size and SHA-256. Other records are discovery-only and
include a `reason`.

`collect` writes only installable records into a validated
`rs-modbrowser-catalog/2` document. `import-feed` and `collect` validate the
whole document before an atomic write (temp file mode 0600, then `0644`).
Validate the result again with:

```sh
python3.11 tools/modbrowser/rs-modbrowser validate catalog/remote.json
```

## Source types

### Nexus Mods (`type: "nexus"`)

- Public browse uses
  `GET https://api.nexusmods.com/v3/games/<game>/trending-mods`.
  Anonymous access works. On 2026-12-28 the `gta6` hub is "coming soon" and
  this endpoint returns an empty list; the adapter is ready for mods when
  they appear.
- Set `NEXUS_API_KEY` in the environment only if a higher rate limit or
  authenticated call is needed. The tool sends it as the `apikey` header with
  `Application-Name` / `Application-Version`; it never stores or prints the
  key, and errors are redacted.
- Nexus entries stay discovery-only with a link to
  `https://www.nexusmods.com/<game>/mods/<id>`. Nexus does not give a normal
  free account a direct download link through the API. The user must use the
  Nexus site / `.nxm` flow. Do not bypass that flow or scrape Nexus.
- Rate limits: respect `Retry-After`; the tool reports HTTP 429 clearly.
  Nexus API rules: register a public app for wide use, use per-user SSO for
  a public app, and keep personal keys out of shipped tools.

### GitHub topics (`type: "github_topic"`)

- Public search uses
  `GET https://api.github.com/search/repositories?q=topic:<topic>&per_page=<n>&page=1`
  with `Accept: application/vnd.github+json` and
  `User-Agent: rs-modbrowser-remote/1.0`. Set `GITHUB_TOKEN` for the higher
  authenticated rate limit; it is sent as a Bearer token and never logged.
- For each repository, the tool reads
  `/repos/<owner>/<repo>/releases/latest` (404 means no release).
- A release asset becomes an installable `vimod` / `vimodloader` catalog
  entry only when its name ends in `.zip`, its `size` is valid, and its
  `digest` field is `sha256:<64 hex>`. The SHA-256 is stored lowercase.
  Assets without a digest, without a zip, or with no release stay
  discovery-only with a reason.
- Useful topics checked on 2026-12-27/28: `gtavi-mods` (about 21 repos) and
  `viper-mods` (about 57 repos). Broad `gta6` search is noisy.
- Respect each repository's licence. No licence means no redistribution;
  the tool links to the release URL and does not mirror files.

### Catalog feeds (`type: "catalog_feed"`)

- URL points to a strict `rs-modbrowser-catalog/2` JSON document (same format
  as `catalog/mods.json`: schema, allowed_origins, limits, mods with exact
  size and SHA-256).
- The feed is fetched over HTTPS, capped at 512 KiB, validated with
  `modbrowser.parse_catalog_bytes`, and rejected if any field is invalid.
  Redirects are allowed only to the same HTTPS host.
- Feed entries are copied into `collect` output with their original file
  lists (for example `vehicle_pack`) preserved. Local ids drop the
  `<source>:` prefix and are sanitized to valid catalog ids.

## Security and legal notes

- HTTPS only, no proxies, no userinfo in URLs, timeout 20 s, response cap
  512 KiB, same-host HTTPS redirects only, max 3 redirects.
- API keys and GitHub tokens live in the environment only; error messages
  and JSON output are redacted.
- Do not scrape Nexus or rehost its files. Do not use Nexus data beyond
  normal personal modding use. Do not index leaked game executables or
  pirated builds.
- GTA VI has no official PC version. Most PC mods target the unofficial
  Xbox `1.0.2.1` build under a PC layer. Treat everything from a remote
  source as untrusted data.

## How this reaches the console browser

The console has no network code yet. The loader reads local catalog JSON
files (copied to `/data/rs/catalog/`), lists every mod kind and stages
mailbox requests. Host workflow:

1. `rs-modbrowser-remote collect --out catalog/remote.json`
2. `rs-modbrowser validate catalog/remote.json`
3. Copy `remote.json` to `/data/rs/catalog/` with the existing LAN/FTP tools.
4. Open **Flan Mod Menu → Mods → Browse mods** on the console and stage an
   entry. The loader writes `/data/rs/mailbox/<id>.stage` (safe mode blocks
   it).
5. On the host, run the background FTP worker (or use the offline
   `mailbox` command with a local mailbox folder):

   ```sh
   python3.11 tools/modbrowser/rs-modbrowser watch catalog/remote.json \
       --host 192.168.4.103 --target ./staging --interval 2
   ```

   The worker downloads, verifies and uploads each mod to the console, writes
   `/data/rs/staged/<id>.installed`, and removes the marker only after
   success; failures stay pending for retry. The loader refreshes the mapped
   catalog states and the open menu changes `QUEUED` to `INSTALLED`. The
   console has no network code.

## Files and tests

- `tools/modbrowser/remote.py` — source config, adapters, catalog build/merge
- `tools/modbrowser/rs-modbrowser-remote` — CLI wrapper
- `tools/modbrowser/sources.example.json` — example config
- `tools/modbrowser/tests/test_remote.py` — 14 tests with a local HTTPS
  fixture server (no real network needed; live Nexus browse verified empty
  on 2026-12-28)
- Run all host browser tests: 54 tests pass (`25` existing + `14` remote +
  `2` mailbox workflow + `13` FTP worker/tree tests). Console menu/core
  tests: 144 pass.
