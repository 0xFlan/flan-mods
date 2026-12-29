#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if [ -n "${BUN:-}" ] && [ -x "$BUN" ]; then
  :
elif command -v bun >/dev/null 2>&1; then
  BUN="$(command -v bun)"
else
  echo "Bun is required to run the flanito_custom tests" >&2
  exit 127
fi

"$BUN" test ./test_flanito_custom.js
