#!/bin/sh
# Run the rs-modbrowser host tests (no console, no mod code executed).
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$HERE"
if command -v python3.11 >/dev/null 2>&1; then
    PY=python3.11
else
    PY=python3
fi
exec "$PY" -m unittest discover -s tests -p 'test_*.py' -v
