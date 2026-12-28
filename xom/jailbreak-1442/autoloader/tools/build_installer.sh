#!/usr/bin/env bash
# Build the RS offline autoloader installer with out-of-tree outputs.
# The cached wrapper page is read from ../el_nino at build time.
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
# One fixed timestamp for every generator invocation in this build unless the
# caller pins SOURCE_DATE_EPOCH explicitly. The fixed default keeps clean
# rebuilds byte-identical.
DEFAULT_SOURCE_DATE_EPOCH=1798443798
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$DEFAULT_SOURCE_DATE_EPOCH}"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
JAILBREAK_DIR="$(cd "$ROOT/.." && pwd)"
RETAIL_STACK="$(cd "$ROOT/../../.." && pwd)"
PYTHON="${PYTHON:-python3}"
SDK="${PS5_PAYLOAD_SDK:-/tmp/ps5-sdk-nxg-build}"
FRONTEND="${FRONTEND_DIR:-$JAILBREAK_DIR/el_nino}"
BUILD_ROOT="${BUILD_OUT:-$RETAIL_STACK/build/jailbreak-1442/autoloader}"
MHD_PREFIX="${MHD_PREFIX:-}"
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: build_installer.sh [options]

  --frontend DIR    wrapper page directory (default ../el_nino)
  --sdk DIR         PS5 payload SDK (default PS5_PAYLOAD_SDK or /tmp/ps5-sdk-nxg-build)
  --build-root DIR  out-of-tree build output directory
  --mhd-prefix DIR  prefix with lib/libmicrohttpd.a and include/microhttpd.h
  --python PATH     Python interpreter (default python3)
  --dry-run         print the resolved build plan and exit
  -h, --help        show this help
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --frontend) FRONTEND="$2"; shift 2 ;;
    --frontend=*) FRONTEND="${1#*=}"; shift ;;
    --sdk) SDK="$2"; shift 2 ;;
    --sdk=*) SDK="${1#*=}"; shift ;;
    --build-root) BUILD_ROOT="$2"; shift 2 ;;
    --build-root=*) BUILD_ROOT="${1#*=}"; shift ;;
    --mhd-prefix) MHD_PREFIX="$2"; shift 2 ;;
    --mhd-prefix=*) MHD_PREFIX="${1#*=}"; shift ;;
    --python) PYTHON="$2"; shift 2 ;;
    --python=*) PYTHON="${1#*=}"; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

FRONTEND="$(cd "$FRONTEND" 2>/dev/null && pwd || true)"
if [ -z "$FRONTEND" ] || [ ! -d "$FRONTEND" ]; then
  echo "Wrapper frontend directory not found." >&2
  exit 2
fi

BUILD_ROOT="$(mkdir -p "$BUILD_ROOT" && cd "$BUILD_ROOT" && pwd)"
WORK="$BUILD_ROOT/src"
OUT="$BUILD_ROOT/rs-elnino-autoloader.elf"

if [ -z "$MHD_PREFIX" ]; then
  if [ -f "$SDK/target/lib/libmicrohttpd.a" ] && [ -f "$SDK/target/include/microhttpd.h" ]; then
    MHD_PREFIX="$SDK/target"
  elif [ -f "$RETAIL_STACK/build/jailbreak-1442/deps/microhttpd/lib/libmicrohttpd.a" ]; then
    MHD_PREFIX="$RETAIL_STACK/build/jailbreak-1442/deps/microhttpd"
  else
    MHD_PREFIX="$RETAIL_STACK/build/jailbreak-1442/deps/microhttpd"
  fi
fi

echo "Wrapper frontend: $FRONTEND"
if ! "$PYTHON" "$ROOT/tools/build_elnino_page.py" --frontend-dir "$FRONTEND" --check; then
  echo "Wrapper page is not ready for the offline installer." >&2
  exit 1
fi
echo "PS5 SDK:         $SDK"
echo "libmicrohttpd:   $MHD_PREFIX"
echo "Build root:      $BUILD_ROOT"
echo "Output ELF:      $OUT"
echo "Staged workdir:  $WORK"

MAKE_CMD=(make -C "$WORK" clean all
  "PYTHON=$PYTHON" "SDK=$SDK" "MHD_PREFIX=$MHD_PREFIX"
  "FRONTEND_DIR=$FRONTEND" "BUILD_TYPE=${BUILD_TYPE:-stable}")

if [ "$DRY_RUN" -eq 1 ]; then
  printf 'Plan: '
  printf '%q ' "${MAKE_CMD[@]}"
  printf '\n'
  exit 0
fi

if [ ! -x "$SDK/bin/prospero-clang" ] || [ ! -x "$SDK/bin/prospero-strip" ]; then
  echo "PS5 SDK is not usable at $SDK (need bin/prospero-clang and bin/prospero-strip)." >&2
  exit 2
fi
if [ ! -f "$MHD_PREFIX/lib/libmicrohttpd.a" ] || [ ! -f "$MHD_PREFIX/include/microhttpd.h" ]; then
  echo "libmicrohttpd is missing under $MHD_PREFIX." >&2
  echo "Run: PYTHON=$PYTHON MHD_PREFIX=$MHD_PREFIX $ROOT/tools/build_microhttpd.sh" >&2
  exit 2
fi

rm -rf "$WORK"
mkdir -p "$WORK"
(
  cd "$ROOT"
  tar cf - \
    --exclude='./build' \
    --exclude='./installer.elf' \
    --exclude='./frontend/dist' \
    --exclude='./include/file_registry.h' \
    --exclude='./include/file_registry.c' \
    --exclude='./include/embedded_autoload.h' \
    --exclude='./include/embedded_autoload.c' \
    --exclude='./include/wkali_version.h' \
    --exclude='./assets/param.json' \
    --exclude='__pycache__' \
    --exclude='*.pyc' \
    .
) | ( cd "$WORK" && tar xf - )

"${MAKE_CMD[@]}" > "$BUILD_ROOT/build.log" 2>&1 || {
  tail -80 "$BUILD_ROOT/build.log" >&2
  echo "Build failed; full log: $BUILD_ROOT/build.log" >&2
  exit 1
}

if [ ! -f "$WORK/installer.elf" ]; then
  echo "Build finished without $WORK/installer.elf" >&2
  exit 1
fi

cp "$WORK/installer.elf" "$OUT"
(
  cd "$BUILD_ROOT"
  shasum -a 256 "$(basename "$OUT")" > "$(basename "$OUT").sha256"
)
(
  cd "$WORK/build/autoloader"
  find . -type f -print0 | sort -z | xargs -0 shasum -a 256
) > "$BUILD_ROOT/frontend-staged-sha256.txt"
{
  echo "frontend=$FRONTEND"
  echo "sdk=$SDK"
  echo "mhd_prefix=$MHD_PREFIX"
  echo "source_date_epoch=$SOURCE_DATE_EPOCH"
  echo "staged_files=$(find "$WORK/build/autoloader" -type f | wc -l | tr -d ' ')"
  grep -E '#define WKAL_(BASE_VERSION|FULL_VERSION|BUILD_TYPE)' "$WORK/include/wkali_version.h" || true
} > "$BUILD_ROOT/build-info.txt"

echo "Built: $OUT"
ls -l "$OUT"
shasum -a 256 "$OUT"
