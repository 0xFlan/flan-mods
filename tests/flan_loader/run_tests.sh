#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Offline host tests for the own GPL K5 loader handshake core.
# No console contact, no sockets, no real launch; fixtureOnly simulation only.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
REPO="$(cd "$ROOT/.." && pwd)"
LOADER="$ROOT/xom/jailbreak-1442/flan-loader"
CC="${HOST_CC:-clang}"
PY="$(command -v python3.11 || command -v python3)"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/flan-loader-k5.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

echo "== K5 core host tests (fixtureOnly, no console)"
"$CC" -std=c11 -Os -Wall -Wextra -Werror -I"$LOADER/include" \
    "$HERE/k5_core_host_test.c" "$LOADER/src/rs_k5_core.c" \
    -o "$TMP/k5_core_host_test"
mkdir -p "$TMP/out"
"$TMP/k5_core_host_test" "$TMP/out"

echo "== K5 host verify-k5 on generated refusal/launch/payload/replay rows"
"$PY" "$ROOT/tools/rs_stage_evidence.py" verify-k5 \
    --log "$TMP/out/k5.log" --result-page "$TMP/out/k5-result.html" \
    > "$TMP/verify.json"
grep -q '"ok": true' "$TMP/verify.json"
echo "PASS K5 host verify-k5: refused wrong-hash first, token/launch/payload/replay match, result page marked replay_refused"

echo "== K5 core reproducible host build and 16 KiB budget"
BUILD_DIR="${K5_BUILD_DIR:-$ROOT/build/jailbreak-1442/flan-loader/k5_core}"
bash "$LOADER/tools/build_k5_core.sh" "$BUILD_DIR"
test -s "$BUILD_DIR/rs_k5_core_host.o"
test -s "$BUILD_DIR/rs_k5_core_host.o.sha256"
test -s "$BUILD_DIR/rs_k5_core_host.o.build.txt"
grep -q 'two_build_equal=true' "$BUILD_DIR/rs_k5_core_host.o.build.txt"
grep -q 'host_core_only=true' "$BUILD_DIR/rs_k5_core_host.o.build.txt"
grep -q 'console_blob=false' "$BUILD_DIR/rs_k5_core_host.o.build.txt"
grep -q 'budget_ok=true' "$BUILD_DIR/rs_k5_core_host.o.build.txt"

echo "PASS flan_loader K5 core host tests (fixtureOnly; no console contact or hardware claim)"
