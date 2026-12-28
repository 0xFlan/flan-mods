#!/bin/sh
# RetailStack test entry point.
# Runs frozen-contract checks, then every subsystem runner:
#   tools/*/run_tests.sh  host/*/run_tests.sh  tests/*/run_tests.sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

if command -v python3.11 >/dev/null 2>&1; then
    PY=python3.11
else
    PY=python3
fi

TMP=$(mktemp -d "${TMPDIR:-/tmp}/rs-tests.XXXXXX")
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

# 1. Frozen contract checks: JSON parses, schema identity, frozen RS_API_*
#    identity macros, rs_api.h RS_MAX_* == limits.json "api", and exact
#    callback-free rs_ui_page/rs_ui_item declarations.
"$PY" - "$ROOT" <<'PY'
import json
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])

def load(rel):
    with (root / rel).open("r", encoding="utf-8") as fh:
        return json.load(fh)

rsmod = load("schemas/rsmod-1.schema.json")
rspack = load("schemas/rspack-1.schema.json")
limits = load("schemas/limits.json")

for schema, fmt in ((rsmod, "rs-mod/1"), (rspack, "rs-asset-pack/1")):
    assert schema.get("$schema") == "https://json-schema.org/draft/2020-12/schema", schema.get("$id")
    assert schema["properties"]["format"]["const"] == fmt, fmt

for key in ("rsmod", "rspack", "api"):
    assert key in limits, key

header = (root / "sdk/include/rs_api.h").read_text(encoding="utf-8")

def header_macro(name):
    match = re.search(r"^#define\s+" + re.escape(name) + r"\s+(0x[0-9A-Fa-f]+|\d+)u?\b", header, re.M)
    assert match, f"rs_api.h missing {name}"
    return int(match.group(1), 0)

assert header_macro("RS_API_MAGIC") == 0x52534150, "frozen RS_API_MAGIC changed"
assert header_macro("RS_API_ABI_MAJOR") == 1, "frozen RS_API_ABI_MAJOR changed"
assert header_macro("RS_API_ABI_MINOR") == 0, "frozen RS_API_ABI_MINOR changed"

ui_fields = {
    "rs_ui_page": [
        "uint32_t size", "uint32_t flags", "const char *id", "const char *title",
        "const rs_ui_item *items", "uint32_t item_count",
    ],
    "rs_ui_item": [
        "uint32_t size", "rs_ui_item_type type", "uint32_t flags", "const char *id",
        "const char *label", "const char *help", "const char *value_key",
        "const char *const *choices", "uint32_t choice_count", "double min_value",
        "double max_value", "double step", "const char *submenu_id",
    ],
}
for struct_name, expected_fields in ui_fields.items():
    match = re.search(r"typedef\s+struct\s+" + struct_name + r"\s*\{(.*?)\}\s*" + struct_name + r";",
                      header, re.S)
    assert match, f"rs_api.h missing struct {struct_name}"
    body = re.sub(r"/\*.*?\*/", "", match.group(1), flags=re.S)
    assert "(*" not in body, f"{struct_name} must stay callback-free"
    declarations = [" ".join(part.split()) for part in body.split(";") if part.strip()]
    assert declarations == expected_fields, f"{struct_name} layout changed: {declarations}"

macros = {
    name.lower(): int(value)
    for name, value in re.findall(r"^#define\s+RS_MAX_([A-Z0-9_]+)\s+(\d+)u?\b", header, re.M)
}
api_limits = limits["api"]
for name, value in macros.items():
    key = "max_" + name
    assert key in api_limits, f"limits.json api missing {key}"
    assert api_limits[key] == value, f"{key}: limits.json {api_limits[key]} != rs_api.h {value}"
for key, value in api_limits.items():
    assert key.startswith("max_"), key
    name = key[len("max_"):]
    assert name in macros, f"rs_api.h missing RS_MAX_{name.upper()} for limits.json {key}"
    assert macros[name] == value, f"{key}: rs_api.h {macros[name]} != limits.json {value}"

print("PASS contract checks (schemas parse; rs_api.h identity/limits; callback-free UI descriptors)")
PY

# 2. Header compile check as C11 and C++17.
cat > "$TMP/rs_api_tu.c" <<'EOF'
#include "rs_api.h"
int main(void) {
    return rs_api_check((const rs_api *)0) == RS_E_INVAL ? 0 : 1;
}
EOF
cp "$TMP/rs_api_tu.c" "$TMP/rs_api_tu.cpp"
if command -v clang >/dev/null 2>&1 && command -v clang++ >/dev/null 2>&1; then
    clang -std=c11 -Wall -Wextra -Werror -I "$ROOT/sdk/include" \
        -fsyntax-only "$TMP/rs_api_tu.c"
    clang++ -std=c++17 -Wall -Wextra -Werror -I "$ROOT/sdk/include" \
        -fsyntax-only "$TMP/rs_api_tu.cpp"
    echo "PASS header compile check (C11/C++17)"
else
    echo "SKIP header compile check (clang/clang++ not found)"
fi

# 3. Subsystem runners, in sorted glob order.
RAN=0
for runner in "$ROOT"/tools/*/run_tests.sh "$ROOT"/host/*/run_tests.sh "$ROOT"/tests/*/run_tests.sh; do
    [ -f "$runner" ] || continue
    if [ ! -x "$runner" ]; then
        echo "FAIL: runner is not executable: $runner" >&2
        exit 1
    fi
    echo "== RUN  $runner"
    "$runner"
    echo "== PASS $runner"
    RAN=$((RAN + 1))
done

echo "PASS all contract checks; $RAN subsystem runner(s) passed."
