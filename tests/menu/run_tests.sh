#!/bin/sh
# RS Menu host mock tests and preview render. Offline; host-only.
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)

if command -v python3.11 >/dev/null 2>&1; then
    PY=python3.11
else
    PY=python3
fi

cd "$ROOT"
"$PY" -m unittest discover -s tests/menu -p 'test_*.py' -v
"$PY" menu/rs_menu_mock.py --scenario demo --png build/menu_mock/rs_menu_mock.png >/dev/null
echo "PASS menu mock (tests + preview PNG build/menu_mock/rs_menu_mock.png)"
