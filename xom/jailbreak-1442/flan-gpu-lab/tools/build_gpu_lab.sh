#!/usr/bin/env bash
# Reproducible SDK build for the T3 own GPU/DMA lab payload (preflight/dry-run
# only; no verified 14.42 gc_abi record is present).
set -euo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
SDK="${PS5_PAYLOAD_SDK:-/tmp/ps5-sdk-nxg-build}"
LLVM_CONFIG="${LLVM_CONFIG:-/opt/homebrew/opt/llvm/bin/llvm-config}"
EPOCH="${SOURCE_DATE_EPOCH:-1798502400}"
OUT_DIR="${BUILD_DIR:-$ROOT/build/jailbreak-1442/flan-gpu-lab}"
MAX_BYTES="${RS_T3_MAX_ELF_BYTES:-131072}"

if [ ! -x "$SDK/bin/prospero-clang" ] || [ ! -f "$SDK/toolchain/prospero.mk" ]; then
    echo "SKIP flan-gpu-lab SDK build: PS5 payload SDK not usable at $SDK" >&2
    exit 77
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/flangpulab.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

build_once() {
    local out="$1"
    local llvm_bin
    llvm_bin="$("$LLVM_CONFIG" --bindir 2>/dev/null || true)"
    TZ=UTC LC_ALL=C SOURCE_DATE_EPOCH="$EPOCH" \
    PATH="$llvm_bin:$PATH" LLVM_CONFIG="$LLVM_CONFIG" \
        "$SDK/bin/prospero-clang" -O2 -Wall -Wextra -Werror \
        -std=gnu11 -I"$HERE/include" -Wl,--build-id=none \
        -ffile-prefix-map="$HERE=." -fdebug-prefix-map="$HERE=." \
        -o "$out" \
        "$HERE/src/rs_t3_core.c" \
        "$HERE/src/rs_t3_mock.c" \
        "$HERE/src/rs_t3_fixture.c" \
        "$HERE/src/rs_t3_lab.c" \
        "$HERE/src/rs_t3_hw.c"
    "$SDK/bin/prospero-strip" --strip-all "$out"
}

mkdir -p "$TMP/build-a" "$TMP/build-b"
build_once "$TMP/build-a/rs_t3_lab.elf"
build_once "$TMP/build-b/rs_t3_lab.elf"
if ! cmp -s "$TMP/build-a/rs_t3_lab.elf" "$TMP/build-b/rs_t3_lab.elf"; then
    echo "FAIL flan-gpu-lab: two SDK builds differ" >&2
    exit 1
fi

size="$(wc -c < "$TMP/build-a/rs_t3_lab.elf" | tr -d ' ')"
if [ "$size" -gt "$MAX_BYTES" ]; then
    echo "FAIL flan-gpu-lab: ELF size $size exceeds budget $MAX_BYTES" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"
cp "$TMP/build-a/rs_t3_lab.elf" "$OUT_DIR/rs_t3_lab.elf"
(
    cd "$OUT_DIR"
    shasum -a 256 rs_t3_lab.elf > rs_t3_lab.elf.sha256
    {
        echo "size_bytes=$size"
        echo "source_date_epoch=$EPOCH"
        echo "hardware_mode=disabled-no-verified-14.42-gc-abi"
        echo "two_build_equal=true"
        echo "sha256=$(shasum -a 256 rs_t3_lab.elf | awk '{print $1}')"
    } > rs_t3_lab.elf.build.txt
)
echo "PASS flan-gpu-lab reproducible build: $OUT_DIR/rs_t3_lab.elf size=$size"
cat "$OUT_DIR/rs_t3_lab.elf.sha256"
