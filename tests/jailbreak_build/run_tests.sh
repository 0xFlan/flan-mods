#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."

if command -v python3.11 >/dev/null 2>&1; then
  PY="$(command -v python3.11)"
else
  PY="$(command -v python3)"
fi

exec "$PY" -m unittest discover -s tests/jailbreak_build -p 'test_*.py' -v
