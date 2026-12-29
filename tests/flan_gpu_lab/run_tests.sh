#!/usr/bin/env bash
# Offline T3 GPU/DMA lab payload tests: source audit, host C core, report
# validation, CLI dry-run/preflight, and reproducible SDK build when present.
# No console contact and no hardware access.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
LAB="$ROOT/xom/jailbreak-1442/flan-gpu-lab"
PY="$(command -v python3.11 || command -v python3)"
CC="${HOST_CC:-clang}"
SDK="${PS5_PAYLOAD_SDK:-/tmp/ps5-sdk-nxg-build}"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/flan-gpu-lab.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

echo "== T3 source audit"
"$PY" "$HERE/check_source.py" "$ROOT"

echo "== T3 host core tests"
"$CC" -std=gnu11 -O2 -Wall -Wextra -Werror -I"$LAB/include" \
    "$LAB/src/rs_t3_core.c" "$LAB/src/rs_t3_mock.c" "$LAB/src/rs_t3_fixture.c" \
    "$HERE/t3_host_test.c" -o "$TMP/t3_host_test"
"$TMP/t3_host_test" "$TMP"

echo "== T3 report schema validation"
"$PY" "$ROOT/tools/rs_report_check.py" \
    --schema "$ROOT/schemas/rs-t3-report.schema.json" \
    --record "$TMP/pass.hex" --format hex
"$PY" "$ROOT/tools/rs_report_check.py" \
    --schema "$ROOT/schemas/rs-t3-report.schema.json" \
    --record "$TMP/fail.hex" --format hex

echo "== T3 CLI preflight/dry-run (host build)"
"$CC" -std=gnu11 -O2 -Wall -Wextra -Werror -I"$LAB/include" \
    "$LAB/src/rs_t3_core.c" "$LAB/src/rs_t3_mock.c" "$LAB/src/rs_t3_fixture.c" \
    "$LAB/src/rs_t3_hw.c" "$LAB/src/rs_t3_lab.c" -o "$TMP/t3_lab_host"
"$TMP/t3_lab_host" --preflight | tee "$TMP/preflight.log"
grep -q "hardware_mode: DISABLED" "$TMP/preflight.log"
"$TMP/t3_lab_host" > "$TMP/default.log"
grep -q "preflight: OK" "$TMP/default.log"
"$TMP/t3_lab_host" --dry-run > "$TMP/dryrun.log"
cat "$TMP/dryrun.log"
grep -q "dry-run: PASS" "$TMP/dryrun.log"
grep -q "no /dev/gc" "$TMP/dryrun.log"
sed -n 's/^report_hex=//p' "$TMP/dryrun.log" > "$TMP/dryrun.hex"
"$PY" "$ROOT/tools/rs_report_check.py" \
    --schema "$ROOT/schemas/rs-t3-report.schema.json" \
    --record "$TMP/dryrun.hex" --format hex
set +e
"$TMP/t3_lab_host" --run > "$TMP/run_denied.log" 2>&1
rc=$?
set -e
if [ "$rc" -ne 10 ]; then
    echo "FAIL: default --run exit=$rc, expected ABI_INVALID (10)" >&2
    cat "$TMP/run_denied.log" >&2
    exit 1
fi
grep -q "ABI_INVALID" "$TMP/run_denied.log"
grep -q "hardware mode disabled" "$TMP/run_denied.log"

echo "== T3 hardware-branch compile check (test-only generated header)"
"$PY" "$HERE/make_test_record.py" "$TMP/t3_gc_abi.json"
"$PY" "$LAB/tools/gen_gc_abi_header.py" \
    --record "$TMP/t3_gc_abi.json" --out "$TMP/hw_include/rs_t3_gc_abi_generated.h"
grep -q "RS_T3_HAVE_HEALTH_OBSERVATION 1" "$TMP/hw_include/rs_t3_gc_abi_generated.h"
grep -q "RS_T3_HAVE_TLB_READBACK 1" "$TMP/hw_include/rs_t3_gc_abi_generated.h"
grep -q "RS_T3_GC_IOCTL_HEALTH 9" "$TMP/hw_include/rs_t3_gc_abi_generated.h"
grep -q "RS_T3_GC_IOCTL_READ_TLB 10" "$TMP/hw_include/rs_t3_gc_abi_generated.h"
"$CC" -std=gnu11 -O2 -Wall -Wextra -Werror -fsyntax-only -x c \
    "$TMP/hw_include/rs_t3_gc_abi_generated.h"
"$CC" -std=gnu11 -O2 -Wall -Wextra -Werror -Wno-deprecated-declarations \
    -I"$TMP/hw_include" -I"$LAB/include" -c "$LAB/src/rs_t3_hw.c" \
    -o "$TMP/rs_t3_hw_hw.o"
test -s "$TMP/rs_t3_hw_hw.o"

echo "== T3 reproducible SDK build"
if [ -x "$SDK/bin/prospero-clang" ] && [ -f "$SDK/toolchain/prospero.mk" ]; then
    bash "$LAB/tools/build_gpu_lab.sh"
    BUILD_DIR="$ROOT/build/jailbreak-1442/flan-gpu-lab"
    test -s "$BUILD_DIR/rs_t3_lab.elf"
    test -s "$BUILD_DIR/rs_t3_lab.elf.sha256"
    test -s "$BUILD_DIR/rs_t3_lab.elf.build.txt"
    grep -q "two_build_equal=true" "$BUILD_DIR/rs_t3_lab.elf.build.txt"
    grep -q "hardware_mode=disabled-no-verified-14.42-gc-abi" "$BUILD_DIR/rs_t3_lab.elf.build.txt"
    (cd "$BUILD_DIR" && shasum -a 256 -c rs_t3_lab.elf.sha256)
    size="$(wc -c < "$BUILD_DIR/rs_t3_lab.elf" | tr -d ' ')"
    if [ "$size" -gt 131072 ]; then
        echo "FAIL: ELF size $size exceeds 128 KiB budget" >&2
        exit 1
    fi
    if file "$BUILD_DIR/rs_t3_lab.elf" | grep -qi "mach-o"; then
        echo "FAIL: SDK output is Mach-O, not a PS5 ELF" >&2
        exit 1
    fi
else
    echo "SKIP flan-gpu-lab SDK build: SDK not present at $SDK"
fi

echo "PASS flan_gpu_lab"
