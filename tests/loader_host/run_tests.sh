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

"$CXX" -std=c++20 -Wall -Wextra -Werror -O1 -g \
    -fsanitize=address,undefined -fno-sanitize-recover=all \
    -I"$ROOT/host/rs" -I"$ROOT/loader" \
    "$ROOT/loader/rs/rs_pcmod_plan.cpp" \
    "$ROOT/tests/loader_host/test_pcmods.cpp" \
    -o "$TMP/test_pcmods"

PCM_RUNTIME_SRC="
    $ROOT/pcm/runtime/pcm_status.cpp
    $ROOT/pcm/runtime/pcm_crc32.cpp
    $ROOT/pcm/runtime/pcm_sha256.cpp
    $ROOT/pcm/runtime/pcm_json.cpp
    $ROOT/pcm/runtime/pcm_package.cpp
    $ROOT/pcm/runtime/pcm_image_checks.cpp
    $ROOT/pcm/runtime/pcm_loader.cpp
    $ROOT/pcm/runtime/pcm_layout.cpp
"

# shellcheck disable=SC2086
"$CXX" -std=c++20 -Wall -Wextra -Werror -O1 -g \
    -fsanitize=address,undefined -fno-sanitize-recover=all \
    -I"$ROOT/host/rs" -I"$ROOT/loader" -I"$ROOT/pcm/runtime" -I"$ROOT/pcm/guest" \
    -I"$ROOT/vendor/olbase/base/loader/include" \
    "$ROOT/loader/rs/rs_pcmod_install.cpp" \
    $PCM_RUNTIME_SRC \
    "$ROOT/vendor/olbase/base/loader/src/stub.cpp" \
    "$ROOT/tests/loader_host/test_pcmod_install.cpp" \
    -o "$TMP/test_pcmod_install"

# shellcheck disable=SC2086
"$CXX" -std=c++20 -Wall -Wextra -Werror -O1 -g \
    -fsanitize=address,undefined -fno-sanitize-recover=all \
    -I"$ROOT/host/rs" -I"$ROOT/loader" -I"$ROOT/pcm/runtime" -I"$ROOT/pcm/guest" \
    -I"$ROOT/vendor/olbase/base/loader/include" \
    "$ROOT/loader/rs/rs_pcmod_install.cpp" \
    "$ROOT/loader/rs/rs_pcmod_plan.cpp" \
    $PCM_RUNTIME_SRC \
    "$ROOT/pcm/guest/pcm_guest.cpp" \
    "$ROOT/tests/loader_host/test_pcmod_e2e.cpp" \
    -o "$TMP/test_pcmod_e2e"

mkdir -p "$TMP/e2e"

"$TMP/test_loader_host"
"$TMP/test_loader_guard"
"$TMP/test_catalog_host"
"$TMP/test_pcmods"
"$TMP/test_pcmod_install"
"$TMP/test_pcmod_e2e" "$TMP/e2e"
