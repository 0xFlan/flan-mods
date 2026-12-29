#!/usr/bin/env bash
# Custom Flan's Jailbreak chain host-model test entry point.
set -euo pipefail

TEST_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$TEST_DIR/../../.." && pwd)"

if [ -n "${BUN:-}" ] && [ -x "$BUN" ]; then
  JS="$BUN"
elif command -v bun >/dev/null 2>&1; then
  JS="$(command -v bun)"
elif command -v node >/dev/null 2>&1; then
  JS="$(command -v node)"
else
  echo "No JavaScript runtime found (need bun or node)" >&2
  exit 127
fi

if command -v python3.11 >/dev/null 2>&1; then
  PY="python3.11"
elif command -v python3 >/dev/null 2>&1; then
  PY="python3"
else
  echo "python3 is required for the custom chain checker" >&2
  exit 127
fi

cd "$ROOT"

echo "== Flan custom chain checker"
"$PY" "$TEST_DIR/check_custom_models.py" "$ROOT"

echo "== Flan custom K3 own PIC stub reproducible build"
STUB_SCRIPT="$ROOT/retail-stack/xom/jailbreak-1442/flan-loader/stub/build_k3_stub.sh"
STUB_OUT="$ROOT/retail-stack/build/jailbreak-1442/flan-loader/stub/k3_stub.bin"
if bash "$STUB_SCRIPT" "$STUB_OUT"; then
  test -s "$STUB_OUT"
else
  stub_rc=$?
  if [ "$stub_rc" -ne 77 ]; then
    exit "$stub_rc"
  fi
  echo "SKIP K3 stub build: clang or llvm-objcopy not found"
fi

case "$JS" in
  *node)
    NODE_FLAGS=(--experimental-default-type=module)
    ;;
  *)
    NODE_FLAGS=()
    ;;
esac

run_model() {
  if [ "${#NODE_FLAGS[@]}" -gt 0 ]; then
    "$JS" "${NODE_FLAGS[@]}" "$1"
  else
    "$JS" "$1"
  fi
}

echo "== Flan custom bridge model"
run_model "$ROOT/chains/flan-1442/tests/bridge-model.test.js"

echo "== Flan custom kernel model"
run_model "$ROOT/chains/flan-1442/tests/kernel-model.test.js"

run_required_suite() {
  local label="$1"
  local suite="$ROOT/chains/flan-1442/tests/$2"
  if [ ! -f "$suite" ]; then
    echo "Missing required custom chain suite: $suite" >&2
    exit 1
  fi
  echo "== Flan custom $label kernel model"
  run_model "$suite"
}

run_required_suite "K1a/K2" "k1a-k2-model.test.js"
run_required_suite "K1b/K3" "k1b-k3-model.test.js"
run_required_suite "K4/K4b" "k4-k4b-model.test.js"
run_required_suite "K5" "k5-model.test.js"

echo "PASS flan_chain host models"
