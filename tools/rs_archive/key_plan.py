#!/usr/bin/env python3.11
"""Build the console key-plan from rs_keyprobe's key-shapes.json (host only).

Reads offsets and key ids only; never reads or prints key bytes. The output
plan file names the addresses `rs_keydump.elf` reads on the console to build
the plaintext ORGTAVIK snapshot.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

DEFAULT_BOOTSTRAP_ID = 0x1000000502000000


def die(message: str) -> None:
    print(f"key_plan: {message}", file=sys.stderr)
    raise SystemExit(2)


def parse_int(text: str) -> int:
    try:
        return int(text, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not an integer: {text!r}") from exc


def parse_hex_id(text: str) -> int:
    value = parse_int(text)
    if not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        raise argparse.ArgumentTypeError("registry id out of u64 range")
    return value


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("shapes", type=Path, help="key-shapes.json fetched from the console")
    ap.add_argument("--out", type=Path, required=True, help="plan file to write (mode 0600)")
    ap.add_argument("--bootstrap-id", type=parse_hex_id, default=DEFAULT_BOOTSTRAP_ID)
    ap.add_argument("--registry-va", type=parse_int)
    ap.add_argument("--registry-blobs-va", type=parse_int)
    ap.add_argument("--index-tables-va", type=parse_int)
    ap.add_argument("--content-tables-va", type=parse_int)
    ap.add_argument("--string-tables-va", type=parse_int)
    ap.add_argument("--bootstrap-iv-va", type=parse_int)
    ap.add_argument("--string-iv-va", type=parse_int)
    args = ap.parse_args()

    try:
        data = json.loads(args.shapes.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        die(f"cannot read shapes JSON: {exc}")
    if not data.get("ok"):
        die(f"shapes JSON is not ok: {data.get('error')}")
    if data.get("key_material_printed") is not False:
        die("shapes JSON does not declare key_material_printed=false")

    registries = [r for r in data.get("registries", []) if r.get("layout") == "ps5"]
    if args.registry_va is not None or args.registry_blobs_va is not None:
        if args.registry_va is None or args.registry_blobs_va is None:
            die("--registry-va and --registry-blobs-va must be given together")
        reg = {
            "va": args.registry_va,
            "blobs_va": args.registry_blobs_va,
            "count": None,
            "entries": [],
        }
        # Find the matching group in the JSON for its count and key ids.
        for cand in registries:
            if int(cand.get("va", "0"), 16) == args.registry_va:
                reg = cand
                break
        if args.registry_blobs_va != int(reg.get("blobs_va", "0"), 16) and reg.get("entries"):
            die("registry group at --registry-va does not use --registry-blobs-va")
        records = int(reg.get("count") or 0)
        reg_va = args.registry_va
        blobs_va = args.registry_blobs_va
        entries = reg.get("entries", [])
    else:
        if not registries:
            die("no PS5 registry candidate in shapes JSON")
        best = max(int(r.get("count", 0)) for r in registries)
        top = [r for r in registries if int(r.get("count", 0)) == best]
        if len(top) != 1:
            die(f"{len(top)} PS5 registry candidates tie at {best} records; pass --registry-va/--registry-blobs-va")
        reg = top[0]
        records = int(reg["count"])
        reg_va = int(reg["va"], 16)
        blobs_va = int(reg["blobs_va"], 16)
        entries = reg.get("entries", [])
    if records < 2:
        die("selected registry has fewer than 2 records")
    if reg_va == 0 or blobs_va == 0:
        die("selected registry VA or blob pointer VA is zero")

    kind_counts = {1: 0, 2: 0, 3: 0}
    index_ids: list[int] = []
    for entry in entries:
        kind = int(entry.get("blob_kind", 0))
        if kind in kind_counts:
            kind_counts[kind] += 1
        if kind == 1:
            index_ids.append(int(entry["key_id"], 16))
    if kind_counts[1] == 0 or kind_counts[2] == 0:
        die(f"registry entries lack index/content keys: counts={kind_counts}")
    if args.bootstrap_id not in index_ids:
        shown = ", ".join(f"0x{x:016x}" for x in index_ids)
        die(f"bootstrap id 0x{args.bootstrap_id:016x} is not an index key id ({shown}); pass --bootstrap-id")

    tables = [t for t in data.get("tables", []) if not t.get("in_blob")]
    tables_sorted = sorted(tables, key=lambda t: int(t["va"], 16))
    explicit_tables = [args.index_tables_va, args.content_tables_va, args.string_tables_va]
    if all(v is not None for v in explicit_tables):
        index_tables_va, content_tables_va, string_tables_va = explicit_tables
    elif any(v is not None for v in explicit_tables):
        die("give all three of --index-tables-va, --content-tables-va, --string-tables-va, or none")
    else:
        if len(tables_sorted) != 3:
            shown = "\n".join(
                f"  0x{int(t['va'], 16):x} (file {int(t['file_offset']):#x})" for t in tables_sorted[:32]
            )
            die(
                f"expected exactly 3 non-blob table candidates, found {len(tables_sorted)}; "
                f"pass the three table VAs explicitly:\n{shown}"
            )
        index_tables_va = int(tables_sorted[0]["va"], 16)
        content_tables_va = int(tables_sorted[1]["va"], 16)
        string_tables_va = int(tables_sorted[2]["va"], 16)

    if args.bootstrap_iv_va is not None:
        bootstrap_iv_va = args.bootstrap_iv_va
    else:
        roots = [r for r in data.get("root_ivs", []) if r.get("mapped")]
        ivs = sorted({int(r["iv_va"], 16) for r in roots})
        if len(ivs) != 1:
            shown = "\n".join(f"  0x{v:x}" for v in ivs[:32])
            die(f"expected exactly 1 mapped root IV candidate, found {len(ivs)}; pass --bootstrap-iv-va:\n{shown}")
        bootstrap_iv_va = ivs[0]

    if args.string_iv_va is not None:
        string_iv_va = args.string_iv_va
    else:
        refs = [
            r
            for r in data.get("table_ref_ivs", [])
            if int(r.get("table_va", "0"), 16) == string_tables_va
        ]
        ivs = sorted({int(r["iv_va"], 16) for r in refs} - {bootstrap_iv_va})
        if len(ivs) != 1:
            shown = "\n".join(f"  0x{v:x}" for v in ivs[:32])
            die(
                f"expected exactly 1 non-root IV near string tables, found {len(ivs)}; "
                f"pass --string-iv-va:\n{shown}"
            )
        string_iv_va = ivs[0]

    for name, value in (
        ("registry_va", reg_va),
        ("registry_blobs_va", blobs_va),
        ("index_tables_va", index_tables_va),
        ("content_tables_va", content_tables_va),
        ("string_tables_va", string_tables_va),
        ("bootstrap_iv_va", bootstrap_iv_va),
        ("string_iv_va", string_iv_va),
    ):
        if value == 0:
            die(f"selected {name} is zero")

    lines = [
        f"registry_va=0x{reg_va:x}",
        f"registry_blobs_va=0x{blobs_va:x}",
        f"records={records}",
        f"bootstrap_registry_id=0x{args.bootstrap_id:016x}",
        f"index_tables_va=0x{index_tables_va:x}",
        f"content_tables_va=0x{content_tables_va:x}",
        f"string_tables_va=0x{string_tables_va:x}",
        f"bootstrap_iv_va=0x{bootstrap_iv_va:x}",
        f"string_iv_va=0x{string_iv_va:x}",
    ]
    args.out.parent.mkdir(parents=True, exist_ok=True)
    tmp = args.out.with_name(args.out.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, args.out)
    finally:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass

    print(
        f"key_plan: wrote {args.out} records={records} kinds(index={kind_counts[1]}, "
        f"content={kind_counts[2]}, string={kind_counts[3]}) "
        f"tables=[0x{index_tables_va:x}, 0x{content_tables_va:x}, 0x{string_tables_va:x}] "
        f"bootstrap_iv=0x{bootstrap_iv_va:x} string_iv=0x{string_iv_va:x}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
