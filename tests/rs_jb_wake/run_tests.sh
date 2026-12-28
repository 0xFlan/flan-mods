#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
PY="${PYTHON:-$(command -v python3.11 || command -v python3)}"
exec "$PY" -m unittest discover -s tests/rs_jb_wake -p 'test_*.py' -v
