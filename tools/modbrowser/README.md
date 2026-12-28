# rs-modbrowser

Host-side mod catalog validator and installer for the mod browser. It runs on
the computer only, uses the Python 3.11 standard library, and never executes
downloaded mod code.

It reads one strict JSON catalog, downloads a listed file over HTTPS from an
allowlisted origin with redirects disabled, checks the exact size and SHA-256,
runs the offline format validator, and atomically installs one flat file into
a local staging folder.

## Files

| Path | Purpose |
| --- | --- |
| `rs-modbrowser` | CLI entry point: `validate`, `list`, `install`. |
| `modbrowser.py` | Catalog parser, HTTPS downloader, verifier and installer. |
| `catalog.example.json` | Valid example catalog. |
| `run_tests.sh` | Runs the unittest suite. |
| `tests/test_modbrowser.py` | Unit tests with a local HTTPS test server. |
| `tests/fixtures/` | Test-only self-signed certificate and key. |

## Catalog format (`rs-modbrowser-catalog/1`)

```json
{
  "schema": "rs-modbrowser-catalog/1",
  "allowed_origins": ["https://example.com"],
  "limits": {
    "max_download_bytes": 536870912,
    "timeout_seconds": 60,
    "max_entries": 64
  },
  "mods": [
    {
      "id": "demo_trainer",
      "name": "Demo Trainer",
      "version": "1.0.0",
      "author": "RetailStack",
      "summary": "Example declarative mod entry.",
      "kind": "decl",
      "url": "https://example.com/mods/demo_trainer.json",
      "size": 1766,
      "sha256": "c4e40ce9b1c3d309eb4b1c37f20579b9b77899a6fbedd30610afeea54b1291bc",
      "source_page": "https://example.com/mods/demo_trainer"
    }
  ]
}
```

Rules enforced by `validate`:

- UTF-8 JSON object, at most 512 KiB, duplicate keys and `NaN`/`Infinity`
  rejected, unknown fields rejected everywhere.
- `allowed_origins`: 1..16 HTTPS origins with no path, query, userinfo or
  duplicate. A trailing `/` and port `443` normalize away.
- `limits`: `max_download_bytes` (1..4 GiB), `timeout_seconds` (1..300), and
  optional `max_entries` (1..256, default 64).
- Each mod needs `id`, `name`, `version`, `author`, `summary`, `kind`
  (`decl`, `pcm` or `rsmod`), `url`, `size` and `sha256`. Optional fields are
  `signature` and `source_page`.
- `id` is 2..32 lowercase letters, digits, `.`, `_` or `-`, starts with a
  letter or digit, is not a reserved device name, and is unique.
- `url` must be HTTPS, have no userinfo or fragment, and its origin must be in
  `allowed_origins`. `size` must fit `max_download_bytes`. `sha256` is 64
  lowercase hex digits. `source_page` is HTTPS and informational only.
- `signature`, when present, is 128 lowercase hex digits. This version checks
  the catalog field format only; it does not verify a detached signature
  because the catalog has no pinned public-key field. Trust comes from the
  catalog itself and its pinned SHA-256 values.

## Commands

```sh
# Check one catalog
./tools/modbrowser/rs-modbrowser validate catalog.json

# List entries, optionally with installed state for a local staging folder
./tools/modbrowser/rs-modbrowser list catalog.json
./tools/modbrowser/rs-modbrowser list catalog.json --target ./staging

# Download, verify, validate and install one mod
./tools/modbrowser/rs-modbrowser install catalog.json demo_trainer --target ./staging
```

Add `--json` to `validate`, `list` or `install` for one JSON object. Errors
use `error CODE: message` on stderr, or
`{"ok":false,"error":{"code":...,"message":...}}` on stdout with `--json`.

Exit codes: `0` success, `1` usage error, `2` catalog, download or validation
failure, `4` local file I/O failure.

## Install behavior

1. Re-validate the catalog and find the requested id.
2. Create a hidden temporary folder inside the target folder and use the real
   install name there (for example `<id>.json`), so validators that inspect
   the base name work correctly.
3. Download with `urllib` using a fresh TLS context, environment proxies
   disabled, and an opener that rejects HTTP 300/301/302/303/307/308
   redirects. Read at most the catalog size; reject a missing or mismatched
   `Content-Length`, an over-size body, timeout, or wrong origin.
4. Check exact byte size and SHA-256.
5. Run the offline validator:
   - `decl`: `tools/rsmod/rs-declvalidate <temp>/<id>.json`
   - `pcm`: `tools/pcmod/rs-pcmod verify <temp>/<id>.pcm`
   - `rsmod`: `tools/rsmod/rs-modvalidate --allow-unsigned <temp>/<id>.rsmod`
     (structure check; signature policy is not enforced here)
6. `chmod 0644` and replace the final file atomically with `os.replace`.
   Remove the temporary file and folder on success or failure.

Installed names are flat and generated from the id and kind:
`<id>.json` for `decl`, `<id>.pcm` for `pcm`, `<id>.rsmod` for `rsmod`.
Existing files with the same name are replaced atomically.

## Tests

```sh
./tools/modbrowser/run_tests.sh
```

The tests start a local HTTPS server with the test-only self-signed
certificate, generate a valid `rs-pcmod/1` fixture, and cover strict catalog
validation, origin rules, HTTPS redirect rejection, size/hash checks,
oversize and timeout handling, validator rejection, atomic replace, CLI
output and exit codes. No mod code is executed.

## Connecting to the loader and console later

This tool only stages verified files on the computer. It does not touch the
console, the FTP server, Payload Manager or the menu.

For the current declarative loader, the staged `<id>.json` files match the
existing `/data/rs/mods/<id>.json` input path. A later step can upload the
verified file with the existing host LAN/FTP tools in `tools/` (for example
the FTP helpers used by `tools/elnino_autostart.py`) after checking the remote
SHA-256. `.pcm` and `.rsmod` entries need the loader and menu index work
described in `docs/MOD-BROWSER-PLAN.md` before they can be installed or run on
the console. Keep the console offline default; do not add network or file I/O
to the menu core.
