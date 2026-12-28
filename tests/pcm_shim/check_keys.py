#!/usr/bin/env python3
"""Check that every shim table key is covered by compat_db.json.

Usage: check_keys.py COMPAT_DB KEY_LIST

KEY_LIST is the output of `test_pcm_shim --list-keys`: a first line
"count N" followed by N lower-case "dll!function" keys. Entries in
win32.absent groups count as not covered, the same rule the converter uses.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: check_keys.py COMPAT_DB KEY_LIST", file=sys.stderr)
        return 2
    db = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    lines = Path(argv[2]).read_text(encoding="utf-8").splitlines()
    if not lines or not lines[0].startswith("count "):
        print("FAIL key list has no count line", file=sys.stderr)
        return 1
    declared = int(lines[0].split()[1])
    keys = lines[1:]
    errors: list[str] = []
    if len(keys) != declared:
        errors.append(f"count line says {declared}, list has {len(keys)}")
    if len(set(keys)) != len(keys):
        errors.append("duplicate keys in shim table")

    covered: set[str] = set()
    for dll, funcs in db["dlls"].items():
        short = dll[:-4] if dll.endswith(".dll") else dll
        for fn, group in funcs.items():
            if group.endswith(".absent"):
                continue
            covered.add(f"{short}!{fn.lower()}")
    for fn in db["vicehook"]:
        covered.add(f"vicehook!{fn.lower()}")

    for key in keys:
        if key != key.lower():
            errors.append(f"key is not lower case: {key}")
        if "!" not in key:
            errors.append(f"key has no '!': {key}")
        if key not in covered:
            errors.append(f"key not covered by compat_db: {key}")

    if errors:
        for err in errors:
            print("FAIL", err, file=sys.stderr)
        return 1
    print(f"PASS shim keys ({len(keys)} keys all covered by compat_db)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
