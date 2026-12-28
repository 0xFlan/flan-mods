#!/bin/sh
# Run the rs-pcmod converter unit tests on the computer (no console, no game).
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PY=${PYTHON:-}
if [ -z "$PY" ]; then
    if command -v python3.11 >/dev/null 2>&1; then PY=python3.11; else PY=python3; fi
fi
cd "$HERE"
exec "$PY" -m unittest discover -s tests -p 'test_*.py' -v
