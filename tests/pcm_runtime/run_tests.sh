#!/bin/sh
# Build and run the pcm runtime host tests (no console, no game, no execution
# of converted code).
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
CXX=${CXX:-clang++}
if command -v python3.11 >/dev/null 2>&1; then
    PY=python3.11
else
    PY=python3
fi
TMP=$(mktemp -d "${TMPDIR:-/tmp}/pcm-runtime-tests.XXXXXX")
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

CXXFLAGS="-std=c++17 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all"

"$CXX" $CXXFLAGS -I"$ROOT/pcm/runtime" \
    "$ROOT/pcm/runtime/pcm_status.cpp" \
    "$ROOT/pcm/runtime/pcm_crc32.cpp" \
    "$ROOT/pcm/runtime/pcm_sha256.cpp" \
    "$ROOT/pcm/runtime/pcm_json.cpp" \
    "$ROOT/tests/pcm_runtime/test_support.cpp" \
    -o "$TMP/test_support"

"$TMP/test_support"

"$PY" "$ROOT/tests/pcm_runtime/gen_fixture_pkg.py" "$TMP/fixtures" >/dev/null

"$CXX" $CXXFLAGS -I"$ROOT/pcm/runtime" \
    "$ROOT/pcm/runtime/pcm_status.cpp" \
    "$ROOT/pcm/runtime/pcm_crc32.cpp" \
    "$ROOT/pcm/runtime/pcm_sha256.cpp" \
    "$ROOT/pcm/runtime/pcm_json.cpp" \
    "$ROOT/pcm/runtime/pcm_package.cpp" \
    "$ROOT/pcm/runtime/pcm_loader.cpp" \
    "$ROOT/tests/pcm_runtime/test_pcm_runtime.cpp" \
    -o "$TMP/test_pcm_runtime"

"$TMP/test_pcm_runtime" "$TMP/fixtures"

"$CXX" $CXXFLAGS -I"$ROOT/pcm/runtime" \
    "$ROOT/pcm/runtime/pcm_status.cpp" \
    "$ROOT/pcm/runtime/pcm_crc32.cpp" \
    "$ROOT/pcm/runtime/pcm_sha256.cpp" \
    "$ROOT/pcm/runtime/pcm_json.cpp" \
    "$ROOT/pcm/runtime/pcm_package.cpp" \
    "$ROOT/pcm/runtime/pcm_loader.cpp" \
    "$ROOT/tests/pcm_runtime/test_fuzz.cpp" \
    -o "$TMP/test_fuzz"

"$TMP/test_fuzz" "$TMP/fixtures"
