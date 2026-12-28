#!/bin/sh
# Build and run the rs_host + rs-mod-decl tests on the computer (no console, no game).
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
CXX=${CXX:-clang++}
TMP=$(mktemp -d "${TMPDIR:-/tmp}/rs-host-tests.XXXXXX")
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

"$CXX" -std=c++20 -Wall -Wextra -Werror -O1 -g \
    -fsanitize=address,undefined -fno-sanitize-recover=all \
    -I"$ROOT/sdk/include" -I"$ROOT/host/rs" -I"$ROOT/loader" \
    "$ROOT/host/rs/rs_host.cpp" "$ROOT/host/rs/rs_decl.cpp" \
    "$ROOT/loader/rs/rs_decl_parse.cpp" \
    "$ROOT/tests/rs_host/test_rs_host.cpp" \
    -o "$TMP/test_rs_host"

"$CXX" -std=c++20 -Wall -Wextra -Werror -O1 -g \
    -fsanitize=address,undefined -fno-sanitize-recover=all \
    -I"$ROOT/sdk/include" -I"$ROOT/host/rs" -I"$ROOT/loader" \
    "$ROOT/host/rs/rs_host.cpp" "$ROOT/host/rs/rs_decl.cpp" \
    "$ROOT/loader/rs/rs_decl_parse.cpp" \
    "$ROOT/tests/rs_host/test_rs_decl.cpp" \
    -o "$TMP/test_rs_decl"

"$TMP/test_rs_host"
"$TMP/test_rs_decl"
