#!/bin/sh
# Build and run the loader-side tests on the computer:
# session markers (rs_session), mod discovery/block builder (rs_mod_loader), and
# the panic-safety guard helpers (DMAP place, slot page, room fill/clear, slot restore/rollback).
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
CXX=${CXX:-clang++}
TMP=$(mktemp -d "${TMPDIR:-/tmp}/rs-loader-build.XXXXXX")
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

"$CXX" -std=c++20 -Wall -Wextra -Werror -O1 -g \
    -fsanitize=address,undefined -fno-sanitize-recover=all \
    -I"$ROOT/sdk/include" -I"$ROOT/host/rs" -I"$ROOT/loader" \
    "$ROOT/loader/rs/rs_session.cpp" "$ROOT/loader/rs/rs_mod_loader.cpp" \
    "$ROOT/loader/rs/rs_decl_parse.cpp" "$ROOT/host/rs/rs_decl.cpp" \
    "$ROOT/host/rs/rs_host.cpp" \
    "$ROOT/tests/loader_host/test_loader_host.cpp" \
    -o "$TMP/test_loader_host"

"$CXX" -std=c++20 -Wall -Wextra -Werror -O1 -g \
    -fsanitize=address,undefined -fno-sanitize-recover=all \
    -I"$ROOT/loader" \
    "$ROOT/tests/loader_host/test_loader_guard.cpp" \
    -o "$TMP/test_loader_guard"

"$CXX" -std=c++20 -Wall -Wextra -Werror -O1 -g \
    -fsanitize=address,undefined -fno-sanitize-recover=all \
    -I"$ROOT/sdk/include" -I"$ROOT/host/rs" -I"$ROOT/loader" \
    "$ROOT/loader/rs/rs_catalog_loader.cpp" "$ROOT/loader/rs/rs_mailbox.cpp" \
    "$ROOT/loader/rs/rs_decl_parse.cpp" "$ROOT/host/rs/rs_decl.cpp" \
    "$ROOT/host/rs/rs_host.cpp" \
    "$ROOT/tests/loader_host/test_catalog_host.cpp" \
    -o "$TMP/test_catalog_host"

"$TMP/test_loader_host"
"$TMP/test_loader_guard"
"$TMP/test_catalog_host"
