#!/bin/sh
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$HERE"
make test
make scenarios >/dev/null
# Deterministic CLI checks
BIN="./build/rs-sim"
"$BIN" selftest >/dev/null
"$BIN" scenario denied >/dev/null
"$BIN" scenario page-mod >/dev/null
"$BIN" scenario timers-events >/dev/null
"$BIN" scenario safe-mode >/dev/null
"$BIN" scenario phase-a-vs-b >/dev/null
if "$BIN" >/dev/null 2>&1; then
    echo "rs-sim accepted missing args" >&2
    exit 1
fi
if "$BIN" scenario nope >/dev/null 2>&1; then
    echo "rs-sim accepted unknown scenario" >&2
    exit 1
fi
echo "rs-sim CLI scenarios OK"
