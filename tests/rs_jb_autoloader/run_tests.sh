#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RETAIL_STACK="$(cd "$HERE/../.." && pwd)"
PY="${PYTHON:-python3}"
if ! command -v "$PY" >/dev/null 2>&1; then
  echo "$PY not found" >&2
  exit 2
fi
cd "$RETAIL_STACK"
exec "$PY" -m unittest discover -s tests/rs_jb_autoloader -p 'test_*.py' -v
