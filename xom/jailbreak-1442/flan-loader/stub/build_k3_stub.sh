#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Offline build check for the own K3 PIC stub (no console, no hardware).
# Builds twice, requires byte-identical .text, checks size <= 256 bytes and
# matches k3_stub.hex / k3_stub.sha256. Optional argument: output .bin path.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../../../.." && pwd)"
SRC="$HERE/k3_pic_stub.S"
HEX_FILE="$HERE/k3_stub.hex"
SHA_FILE="$HERE/k3_stub.sha256"
OUT="${1:-$ROOT/retail-stack/build/jailbreak-1442/flan-loader/stub/k3_stub.bin}"

find_tool() {
  local env_name="$1"; shift
  if [ -n "${!env_name:-}" ] && [ -x "${!env_name}" ]; then
    printf '%s\n' "${!env_name}"
    return 0
  fi
  local candidate
  for candidate in "$@"; do
    if [ -x "$candidate" ]; then
      printf '%s\n' "$candidate"
      return 0
    fi
    if command -v "$candidate" >/dev/null 2>&1; then
      command -v "$candidate"
      return 0
    fi
  done
  return 1
}

CLANG="$(find_tool LLVM_CLANG /opt/homebrew/opt/llvm/bin/clang /tmp/ps5-sdk-nxg-build/bin/clang clang || true)"
OBJCOPY="$(find_tool LLVM_OBJCOPY /opt/homebrew/opt/llvm/bin/llvm-objcopy /tmp/ps5-sdk-nxg-build/bin/llvm-objcopy llvm-objcopy || true)"
if [ -z "$CLANG" ] || [ -z "$OBJCOPY" ]; then
  echo "SKIP k3 stub build: clang or llvm-objcopy not found" >&2
  exit 77
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/flan-k3-stub.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

build_once() {
  local tag="$1"
  "$CLANG" --target=x86_64-unknown-none-elf -c "$SRC" -o "$TMP/$tag.o"
  "$OBJCOPY" -O binary --only-section=.text "$TMP/$tag.o" "$TMP/$tag.bin"
}

build_once a
build_once b
cmp -s "$TMP/a.bin" "$TMP/b.bin" || { echo "FAIL: k3 stub builds differ" >&2; exit 1; }

SIZE="$(wc -c < "$TMP/a.bin" | tr -d ' ')"
if [ "$SIZE" -lt 1 ] || [ "$SIZE" -gt 256 ]; then
  echo "FAIL: k3 stub size $SIZE is outside 1..256 bytes" >&2
  exit 1
fi

ACTUAL_HEX="$(od -An -tx1 -v "$TMP/a.bin" | tr -d ' \n')"
EXPECTED_HEX="$(tr -d ' \r\n' < "$HEX_FILE")"
if [ "$ACTUAL_HEX" != "$EXPECTED_HEX" ]; then
  echo "FAIL: k3 stub bytes differ from k3_stub.hex" >&2
  echo "actual:   $ACTUAL_HEX" >&2
  echo "expected: $EXPECTED_HEX" >&2
  exit 1
fi

if command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "$TMP/a.bin" | awk '{print $1}')"
else
  ACTUAL_SHA="$(sha256sum "$TMP/a.bin" | awk '{print $1}')"
fi
EXPECTED_SHA="$(tr -d ' \r\n' < "$SHA_FILE")"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  echo "FAIL: k3 stub sha256 differs from k3_stub.sha256" >&2
  exit 1
fi

if [ -n "${1:-}" ]; then
  mkdir -p "$(dirname "$OUT")"
  cp "$TMP/a.bin" "$OUT"
fi

echo "PASS k3 stub reproducible build: size=$SIZE sha256=$ACTUAL_SHA hex=$ACTUAL_HEX"
