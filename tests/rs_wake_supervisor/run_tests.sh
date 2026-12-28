#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."

if command -v python3.11 >/dev/null 2>&1; then
  PY="$(command -v python3.11)"
else
  PY="$(command -v python3)"
fi

HOST_CC="${HOST_CC:-clang}"
TMPDIR_LOCAL="$(mktemp -d "${TMPDIR:-/tmp}/rs-wake-test.XXXXXX")"
trap 'rm -rf "$TMPDIR_LOCAL"' EXIT

make -C xom/jailbreak-1442/wake-supervisor all test-supervisor sha256

"$HOST_CC" -std=gnu11 -O2 -Wall -Wextra -Werror -Wno-unused-function \
  tests/rs_wake_supervisor/test_sha256.c -o "$TMPDIR_LOCAL/test_sha256"
"$TMPDIR_LOCAL/test_sha256"

"$HOST_CC" -std=gnu11 -O2 -Wall -Wextra -Werror -Wno-unused-function \
  tests/rs_wake_supervisor/test_service_health.c -o "$TMPDIR_LOCAL/test_service_health"
"$TMPDIR_LOCAL/test_service_health"

"$PY" -m unittest discover -s tests/rs_wake_supervisor -p 'test_*.py' -v
