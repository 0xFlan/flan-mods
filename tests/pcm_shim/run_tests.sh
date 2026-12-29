#!/bin/sh
# Build and run the pcm shim host tests (no console, no game, no execution of
# converted mod code). The shim table is also checked against compat_db.json.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
CXX=${CXX:-clang++}
if command -v python3.11 >/dev/null 2>&1; then
    PY=python3.11
else
    PY=python3
fi
TMP=$(mktemp -d "${TMPDIR:-/tmp}/pcm-shim-tests.XXXXXX")
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

CXXFLAGS="-std=c++17 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all"

"$PY" "$ROOT/tests/pcm_runtime/gen_fixture_pkg.py" "$TMP/fixtures" >/dev/null
"$PY" "$ROOT/tests/pcm_shim/gen_shim_fixture.py" "$TMP/fixtures" >/dev/null

"$CXX" $CXXFLAGS -I"$ROOT/pcm/runtime" -I"$ROOT/pcm/shim" \
    "$ROOT/pcm/runtime/pcm_status.cpp" \
    "$ROOT/pcm/runtime/pcm_crc32.cpp" \
    "$ROOT/pcm/runtime/pcm_sha256.cpp" \
    "$ROOT/pcm/runtime/pcm_json.cpp" \
    "$ROOT/pcm/runtime/pcm_package.cpp" \
    "$ROOT/pcm/runtime/pcm_layout.cpp" \
    "$ROOT/pcm/runtime/pcm_image_checks.cpp" \
    "$ROOT/pcm/runtime/pcm_loader.cpp" \
    "$ROOT/pcm/shim/pcm_shim.cpp" \
    "$ROOT/pcm/shim/pcm_shim_crt.cpp" \
    "$ROOT/pcm/shim/pcm_shim_win32.cpp" \
    "$ROOT/pcm/shim/pcm_shim_win32_ext.cpp" \
    "$ROOT/pcm/shim/pcm_shim_file.cpp" \
    "$ROOT/pcm/shim/pcm_shim_gdiplus.cpp" \
    "$ROOT/pcm/shim/pcm_shim_vicehook.cpp" \
    "$ROOT/tests/pcm_shim/test_pcm_shim.cpp" \
    -o "$TMP/test_pcm_shim"

"$TMP/test_pcm_shim" "$TMP/fixtures"

"$CXX" $CXXFLAGS -I"$ROOT/pcm/runtime" -I"$ROOT/pcm/shim" \
    "$ROOT/pcm/runtime/pcm_status.cpp" \
    "$ROOT/pcm/runtime/pcm_crc32.cpp" \
    "$ROOT/pcm/runtime/pcm_sha256.cpp" \
    "$ROOT/pcm/runtime/pcm_json.cpp" \
    "$ROOT/pcm/runtime/pcm_package.cpp" \
    "$ROOT/pcm/runtime/pcm_layout.cpp" \
    "$ROOT/pcm/runtime/pcm_image_checks.cpp" \
    "$ROOT/pcm/runtime/pcm_loader.cpp" \
    "$ROOT/pcm/shim/pcm_shim.cpp" \
    "$ROOT/pcm/shim/pcm_shim_crt.cpp" \
    "$ROOT/pcm/shim/pcm_shim_win32.cpp" \
    "$ROOT/pcm/shim/pcm_shim_win32_ext.cpp" \
    "$ROOT/pcm/shim/pcm_shim_file.cpp" \
    "$ROOT/pcm/shim/pcm_shim_gdiplus.cpp" \
    "$ROOT/pcm/shim/pcm_shim_vicehook.cpp" \
    "$ROOT/tests/pcm_shim/test_pcm_shim_fs.cpp" \
    -o "$TMP/test_pcm_shim_fs"

"$TMP/test_pcm_shim_fs" "$TMP/fixtures"

"$TMP/test_pcm_shim" --list-keys > "$TMP/keys.txt"
"$PY" "$ROOT/tests/pcm_shim/check_keys.py" \
    "$ROOT/tools/pcmod/pcmod/compat_db.json" "$TMP/keys.txt"
