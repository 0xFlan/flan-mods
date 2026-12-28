#!/bin/sh
# Run the offline source audit, audit mutation tests and t2_plan.c host tests.
# Offline only; no SDK, console or network.
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
CC=/usr/bin/clang
if command -v python3.11 >/dev/null 2>&1; then
    PY=python3.11
else
    echo "python3.11 not found" >&2
    exit 2
fi

TMP=$(mktemp -d "${TMPDIR:-/tmp}/rs-t2-host.XXXXXX")
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

"$PY" -I "$ROOT/xom/lab/audit.py"
"$PY" -I "$HERE/test_audit.py"
"$CC" -std=c11 -O2 -Wall -Wextra -Werror -I "$ROOT/xom/lab" \
    "$ROOT/xom/lab/t2_plan.c" "$HERE/test_t2_plan.c" -o "$TMP/t2_plan_host"
"$TMP/t2_plan_host"
echo "PASS t2_host (source audit + audit mutation tests + t2_plan.c host tests)"
