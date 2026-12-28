#!/bin/sh
# Run the rs_archive test suite with the local Python 3.11 interpreter.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if command -v python3.11 >/dev/null 2>&1; then
    PY=python3.11
else
    PY=python3
fi
PYTHONPATH="$HERE${PYTHONPATH:+:$PYTHONPATH}" \
    "$PY" -m unittest discover -s "$HERE/tests" -t "$HERE" -p 'test_*.py' -v
