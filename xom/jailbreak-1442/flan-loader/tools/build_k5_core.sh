#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Reproducible host build/size check for the own K5 loader handshake core.
# No console contact and no console blob claim: this builds a host C11 object
# to prove source/build equality and the two-page source budget.  Optional
# argument: output directory under retail-stack/build/jailbreak-1442/flan-loader/.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
BASE="$(cd "$HERE/.." && pwd)"
OUT_DIR="${1:-}"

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

CC="$(find_tool HOST_CC /opt/homebrew/opt/llvm/bin/clang clang || true)"
if [ -z "$CC" ]; then
  echo "SKIP K5 core build: clang not found" >&2
  exit 77
fi
PY="$(command -v python3.11 || command -v python3 || true)"
if [ -z "$PY" ]; then
  echo "FAIL: python3 is required for section-size measurement" >&2
  exit 1
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/flan-k5-core.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

CFLAGS=(-std=c11 -Os -fno-asynchronous-unwind-tables -fno-unwind-tables
        -ffunction-sections -fdata-sections -Wall -Wextra -Werror
        -I"$BASE/include")

"$CC" "${CFLAGS[@]}" -c "$BASE/src/rs_k5_core.c" -o "$TMP/a.o"
"$CC" "${CFLAGS[@]}" -c "$BASE/src/rs_k5_core.c" -o "$TMP/b.o"
if ! cmp -s "$TMP/a.o" "$TMP/b.o"; then
  echo "FAIL: K5 core host builds differ" >&2
  exit 1
fi

SIZE_REPORT="$("$PY" - "$TMP/a.o" <<'PY'
import re, subprocess, sys
obj = sys.argv[1]
code = data = 0
mode = ""
out = ""
for cmd in (["size", "-m", obj], ["/opt/homebrew/opt/llvm/bin/llvm-objdump", "-h", obj],
            ["llvm-objdump", "-h", obj]):
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True)
    except Exception:
        continue
    sections = re.findall(r"Section\s+\(([^)]+)\):\s*(\d+)", out)
    if sections:
        for name, size in sections:
            n = int(size)
            if "__TEXT" in name:
                code += n
            elif "__DATA" in name:
                data += n
        mode = "size-m"
        break
    rows = []
    for line in out.splitlines():
        m = re.match(r"^\s*\d+\s+(\S+)\s+([0-9a-fA-F]+)\s+", line)
        if m:
            rows.append((m.group(1), int(m.group(2), 16)))
    if rows:
        for name, n in rows:
            if (name.startswith(".text") or name.startswith(".rodata") or
                    "TEXT" in name):
                code += n
            elif (name.startswith(".data") or name.startswith(".bss") or
                  "DATA" in name):
                data += n
        mode = "objdump"
        break
if not mode:
    print("error=no_section_tool")
    sys.exit(2)
budget_ok = code <= 16384 and data <= 16384
print(f"section_tool={mode}")
print(f"code_rodata_bytes={code}")
print(f"data_bss_bytes={data}")
print("budget_code_rodata=16384")
print("budget_data_bss=16384")
print(f"budget_ok={'true' if budget_ok else 'false'}")
PY
)" || { echo "FAIL: could not measure K5 core sections" >&2; exit 1; }

echo "$SIZE_REPORT"
if ! printf '%s\n' "$SIZE_REPORT" | grep -q '^budget_ok=true$'; then
  echo "FAIL: K5 core exceeds the 16 KiB code+rodata or data budget" >&2
  exit 1
fi

if command -v shasum >/dev/null 2>&1; then
  SHA="$(shasum -a 256 "$TMP/a.o" | awk '{print $1}')"
else
  SHA="$(sha256sum "$TMP/a.o" | awk '{print $1}')"
fi
OBJ_SIZE="$(wc -c < "$TMP/a.o" | tr -d ' ')"
echo "PASS K5 core reproducible host build: size=$OBJ_SIZE sha256=$SHA"

if [ -n "$OUT_DIR" ]; then
  mkdir -p "$OUT_DIR"
  cp "$TMP/a.o" "$OUT_DIR/rs_k5_core_host.o"
  printf '%s  %s\n' "$SHA" "rs_k5_core_host.o" > "$OUT_DIR/rs_k5_core_host.o.sha256"
  {
    echo "source=src/rs_k5_core.c"
    echo "header=include/rs_k5_core.h"
    echo "host_core_only=true"
    echo "console_blob=false"
    echo "two_build_equal=true"
    echo "$SIZE_REPORT"
    echo "sha256=$SHA"
    echo "size=$OBJ_SIZE"
  } > "$OUT_DIR/rs_k5_core_host.o.build.txt"
fi
