#!/bin/sh
# Build and run the minimal freestanding guest runtime tests. No console,
# network, game, or converted Windows code is used.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
HOST_CXX=${CXX:-clang++}
CROSS_CXX=${CROSS_CXX:-}
if [ -z "$CROSS_CXX" ]; then
    if [ -x /opt/homebrew/opt/llvm/bin/clang++ ]; then
        CROSS_CXX=/opt/homebrew/opt/llvm/bin/clang++
    else
        CROSS_CXX=$HOST_CXX
    fi
fi
TMP=$(mktemp -d "${TMPDIR:-/tmp}/pcm-guest-tests.XXXXXX")
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

GUEST_SRC="$ROOT/pcm/guest/pcm_guest.cpp"
GUEST_INC="-I$ROOT/pcm/guest -I$ROOT/host/rs"

# 1. Compile the exact guest source with the core's freestanding x86_64 flags.
#    This catches STL, exception, RTTI, TLS and global-constructor use. The
#    core-target object is not linked into this macOS host test binary.
CORE_TARGET_FLAGS="--target=x86_64-unknown-none-elf -ffreestanding -nostdinc++ -fno-builtin -fno-math-errno
    -fno-stack-protector -fno-jump-tables -fno-exceptions -fno-rtti -fno-threadsafe-statics
    -Wglobal-constructors -fPIE -fvisibility=hidden -ffunction-sections -fdata-sections -Os
    -std=c++20 -fconstexpr-steps=8000000 -Wall -Wextra -Wno-missing-field-initializers -Werror"

# shellcheck disable=SC2086
"$CROSS_CXX" $CORE_TARGET_FLAGS $GUEST_INC -c "$GUEST_SRC" -o "$TMP/pcm_guest.core.o"

# 2. Compile the same source for the host with the same freestanding language
#    restrictions and sanitizers, then link the normal host harness.
HOST_CXXFLAGS="-std=c++20 -ffreestanding -nostdinc++ -fno-exceptions -fno-rtti
    -fno-threadsafe-statics -Wglobal-constructors -Wall -Wextra -Wno-missing-field-initializers
    -Werror -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all"

# shellcheck disable=SC2086
"$HOST_CXX" $HOST_CXXFLAGS $GUEST_INC -c "$GUEST_SRC" -o "$TMP/pcm_guest.host.o"
"$HOST_CXX" -std=c++20 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined \
    -fno-sanitize-recover=all $GUEST_INC "$ROOT/tests/pcm_guest/pcm_guest_test.cpp" \
    "$TMP/pcm_guest.host.o" -o "$TMP/test_pcm_guest"

"$TMP/test_pcm_guest"
