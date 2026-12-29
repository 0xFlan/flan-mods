#!/usr/bin/env python3.11
"""Offline validator for fixed 128-byte rs-t3-report/1 and rs-prek3-report/1 records.

The tool never contacts a console.  It validates a schema's byte layout
(contiguous, non-overlapping, exactly 128 bytes), then unpacks a raw
little-endian record and checks field constants/ranges/patterns, status codes,
pre-K3 leaf shape/count consistency, and PASS requirements.  Host fixtures and
tests use the library functions; the CLI returns 0 valid, 3 invalid, 2 usage.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

EXIT_OK, EXIT_USAGE, EXIT_INVALID = 0, 2, 3
FIXED_BYTES = 128
SUPPORTED_FORMATS = {"rs-t3-report/1", "rs-prek3-report/1"}
NUMERIC_SIZES = {"u8": 1, "u16": 2, "u32": 4, "u64": 8}
LEAF_SHAPE_LEAF_COUNT = {1: 8, 2: 2}


def _err(code: str, field: str, message: str) -> dict[str, str]:
    return {"code": code, "field": field, "message": message}


def load_schema(path: str | Path) -> dict[str, Any]:
    """Load a report schema JSON file; raise OSError/ValueError on failure."""
    schema_path = Path(path)
    text = schema_path.read_text(encoding="utf-8")
    schema = json.loads(text)
    if not isinstance(schema, dict):
        raise ValueError(f"{schema_path}: schema must be a JSON object")
    return schema


def validate_schema(schema: dict[str, Any]) -> list[dict[str, str]]:
    """Return schema layout/contract errors (empty when structurally valid)."""
    errors: list[dict[str, str]] = []
    if not isinstance(schema, dict):
        return [_err("SCHEMA_TYPE", "schema", "schema must be a JSON object")]
    fmt = schema.get("format")
    if fmt not in SUPPORTED_FORMATS:
        errors.append(_err("SCHEMA_FORMAT", "format", f"unsupported report format {fmt!r}"))
    fixed = schema.get("fixedBytes")
    if isinstance(fixed, bool) or not isinstance(fixed, int) or fixed != FIXED_BYTES:
        errors.append(_err("SCHEMA_FIXED_BYTES", "fixedBytes", "fixedBytes must be exactly 128"))
        fixed = FIXED_BYTES
    if schema.get("byteOrder") != "little-endian":
        errors.append(_err("SCHEMA_BYTE_ORDER", "byteOrder", "byteOrder must be little-endian"))
    if schema.get("additionalProperties") is not False:
        errors.append(
            _err("SCHEMA_ADDITIONAL_PROPERTIES", "additionalProperties", "must be false")
        )

    layout = schema.get("x-layout")
    if not isinstance(layout, list) or not layout:
        errors.append(_err("SCHEMA_LAYOUT", "x-layout", "x-layout must be a non-empty list"))
        return errors

    cursor = 0
    seen: set[str] = set()
    names: list[str] = []
    for index, entry in enumerate(layout):
        where = f"x-layout[{index}]"
        if not isinstance(entry, dict):
            errors.append(_err("SCHEMA_LAYOUT", where, "layout entry must be an object"))
            continue
        name = entry.get("name")
        offset = entry.get("offset")
        size = entry.get("size")
        kind = entry.get("type")
        if not isinstance(name, str) or not name:
            errors.append(_err("SCHEMA_LAYOUT_NAME", where, "layout entry needs a non-empty name"))
            continue
        if name in seen:
            errors.append(_err("SCHEMA_LAYOUT_NAME", f"x-layout.{name}", "duplicate layout name"))
        seen.add(name)
        names.append(name)
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            errors.append(_err("SCHEMA_LAYOUT_OFFSET", f"{where}.offset", "offset must be an integer >= 0"))
            continue
        if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
            errors.append(_err("SCHEMA_LAYOUT_SIZE", f"{where}.size", "size must be a positive integer"))
            continue
        if not isinstance(kind, str) or (kind not in NUMERIC_SIZES and kind != "bytes"):
            errors.append(_err("SCHEMA_TYPE", f"{where}.type", f"unknown layout type {kind!r}"))
            continue
        if kind in NUMERIC_SIZES and size != NUMERIC_SIZES[kind]:
            errors.append(
                _err(
                    "SCHEMA_TYPE_SIZE",
                    f"{where}.size",
                    f"type {kind} requires size {NUMERIC_SIZES[kind]}, got {size}",
                )
            )
            continue
        if offset < cursor:
            errors.append(
                _err("SCHEMA_LAYOUT_OVERLAP", f"x-layout.{name}", f"offset {offset} overlaps previous end {cursor}")
            )
        elif offset > cursor:
            errors.append(
                _err("SCHEMA_LAYOUT_GAP", f"x-layout.{name}", f"gap from {cursor} to offset {offset}")
            )
        end = offset + size
        cursor = max(cursor, end)
        if cursor > fixed:
            errors.append(
                _err("SCHEMA_LAYOUT_OVERFLOW", f"x-layout.{name}", f"layout ends at {cursor}, beyond {fixed}")
            )
    if cursor < fixed:
        errors.append(
            _err("SCHEMA_LAYOUT_TRUNCATED", "x-layout", f"layout covers {cursor} of {fixed} bytes")
        )

    properties = schema.get("properties")
    if not isinstance(properties, dict):
        errors.append(_err("SCHEMA_PROPERTIES", "properties", "properties must be an object"))
        properties = {}
    if set(properties.keys()) != set(names):
        errors.append(
            _err("SCHEMA_PROPERTIES_MISMATCH", "properties", "properties keys must match x-layout names")
        )
    required = schema.get("required")
    if not isinstance(required, list) or set(required) != set(names) or len(required) != len(names):
        errors.append(
            _err("SCHEMA_REQUIRED_MISMATCH", "required", "required must list every layout name exactly once")
        )

    status_codes = schema.get("x-status-codes")
    if status_codes is not None:
        if not isinstance(status_codes, dict) or not status_codes:
            errors.append(_err("SCHEMA_STATUS_CODES", "x-status-codes", "status codes must be an object"))
        elif "status_code" not in properties:
            errors.append(
                _err("SCHEMA_STATUS_CODES", "x-status-codes", "status codes need a status_code field")
            )
        else:
            try:
                codes = sorted(int(key) for key in status_codes)
            except (TypeError, ValueError):
                codes = []
                errors.append(
                    _err("SCHEMA_STATUS_CODES", "x-status-codes", "status code keys must be integers")
                )
            if codes and (codes != list(range(len(codes))) or codes[0] != 0):
                errors.append(
                    _err("SCHEMA_STATUS_CODES", "x-status-codes", "status codes must be contiguous from 0")
                )
            prop = properties.get("status_code", {})
            if isinstance(prop, dict) and codes:
                if prop.get("minimum") != codes[0] or prop.get("maximum") != codes[-1]:
                    errors.append(
                        _err("SCHEMA_STATUS_CODES", "properties.status_code", "min/max must match x-status-codes")
                    )
    phase_bits = schema.get("x-phase-bits")
    if phase_bits is not None:
        if not isinstance(phase_bits, dict) or not phase_bits:
            errors.append(_err("SCHEMA_PHASE_BITS", "x-phase-bits", "phase bits must be an object"))
        elif "phase_mask" in properties:
            try:
                indices = sorted(int(key) for key in phase_bits)
            except (TypeError, ValueError):
                indices = []
                errors.append(_err("SCHEMA_PHASE_BITS", "x-phase-bits", "phase bit keys must be integers"))
            if indices and indices != list(range(len(indices))):
                errors.append(
                    _err("SCHEMA_PHASE_BITS", "x-phase-bits", "phase bits must be contiguous from 0")
                )
            if indices:
                expected_max = (1 << len(indices)) - 1
                if properties["phase_mask"].get("maximum") != expected_max:
                    errors.append(
                        _err("SCHEMA_PHASE_BITS", "properties.phase_mask", f"maximum must be {expected_max}")
                    )
    flag_bits = schema.get("x-flag-bits")
    if flag_bits is not None and "flags" in properties:
        if not isinstance(flag_bits, dict) or not flag_bits:
            errors.append(_err("SCHEMA_FLAG_BITS", "x-flag-bits", "flag bits must be an object"))
        else:
            expected_max = (1 << len(flag_bits)) - 1
            maximum = properties["flags"].get("maximum")
            if isinstance(maximum, int) and maximum < expected_max:
                errors.append(
                    _err("SCHEMA_FLAG_BITS", "properties.flags", f"maximum {maximum} < flag mask {expected_max}")
                )
    return errors


def _ascii_nul(raw: bytes, field: str) -> tuple[str, list[dict[str, str]]]:
    errors: list[dict[str, str]] = []
    first_nul = raw.find(b"\x00")
    if first_nul < 0:
        text_bytes, tail = raw, b""
    else:
        text_bytes, tail = raw[:first_nul], raw[first_nul:]
    if any(tail):
        errors.append(_err("FIELD_TEXT", field, "bytes after the first NUL must be zero"))
    try:
        text = text_bytes.decode("ascii")
    except UnicodeDecodeError:
        errors.append(_err("FIELD_TEXT", field, "value must be ASCII"))
        return text_bytes.decode("ascii", errors="replace"), errors
    if any(ord(char) < 0x20 or ord(char) > 0x7E for char in text):
        errors.append(_err("FIELD_TEXT", field, "value must be printable ASCII"))
    return text, errors


def validate_report_record(schema: dict[str, Any], data: bytes) -> list[dict[str, str]]:
    """Validate *data* as one record of *schema*; return a list of error dicts."""
    schema_errors = validate_schema(schema)
    if schema_errors:
        return schema_errors
    if not isinstance(data, (bytes, bytearray, memoryview)):
        return [_err("RECORD_TYPE", "record", "record must be bytes")]
    data = bytes(data)
    fixed = schema["fixedBytes"]
    if len(data) != fixed:
        return [_err("RECORD_SIZE", "record", f"record is {len(data)} bytes, expected {fixed}")]

    errors: list[dict[str, str]] = []
    values: dict[str, Any] = {}
    raw_values: dict[str, bytes] = {}
    layout = {entry["name"]: entry for entry in schema["x-layout"]}
    properties = schema["properties"]
    for name, entry in layout.items():
        raw = data[entry["offset"] : entry["offset"] + entry["size"]]
        raw_values[name] = raw
        if entry["type"] == "bytes":
            values[name] = raw
        else:
            values[name] = int.from_bytes(raw, "little")

    normalized: dict[str, Any] = {}
    for name, entry in layout.items():
        prop = properties.get(name, {})
        if entry["type"] == "bytes":
            raw = raw_values[name]
            if entry.get("encoding") == "ascii-nul-padded":
                text, text_errors = _ascii_nul(raw, name)
                errors.extend(text_errors)
                normalized[name] = text
            else:
                normalized[name] = raw.hex()
        else:
            value = values[name]
            if prop.get("type") == "string":
                normalized[name] = f"{value:0{entry['size'] * 2}x}"
            else:
                normalized[name] = value

    for name, prop in properties.items():
        value = normalized.get(name)
        expected_type = prop.get("type")
        if expected_type == "integer":
            if isinstance(value, bool) or not isinstance(value, int):
                errors.append(_err("FIELD_TYPE", name, "value must be an integer"))
                continue
        elif expected_type == "string":
            if not isinstance(value, str):
                errors.append(_err("FIELD_TYPE", name, "value must be a string"))
                continue
        if "const" in prop and value != prop["const"]:
            errors.append(_err("FIELD_CONST", name, f"value must equal {prop['const']!r}"))
        enum = prop.get("enum")
        if isinstance(enum, list) and value not in enum:
            errors.append(_err("FIELD_ENUM", name, f"value must be one of {enum!r}"))
        if isinstance(value, int) and not isinstance(value, bool):
            minimum, maximum = prop.get("minimum"), prop.get("maximum")
            if isinstance(minimum, int) and value < minimum:
                errors.append(_err("FIELD_RANGE", name, f"value {value} < minimum {minimum}"))
            if isinstance(maximum, int) and value > maximum:
                errors.append(_err("FIELD_RANGE", name, f"value {value} > maximum {maximum}"))
        if isinstance(value, str):
            min_length, max_length = prop.get("minLength"), prop.get("maxLength")
            if isinstance(min_length, int) and len(value) < min_length:
                errors.append(_err("FIELD_LENGTH", name, f"length {len(value)} < {min_length}"))
            if isinstance(max_length, int) and len(value) > max_length:
                errors.append(_err("FIELD_LENGTH", name, f"length {len(value)} > {max_length}"))
            pattern = prop.get("pattern")
            if isinstance(pattern, str) and re.fullmatch(pattern, value) is None:
                errors.append(_err("FIELD_PATTERN", name, f"value {value!r} does not match {pattern!r}"))

    status_codes = schema.get("x-status-codes")
    if isinstance(status_codes, dict) and "status_code" in normalized:
        status = normalized["status_code"]
        if isinstance(status, int) and str(status) not in status_codes:
            errors.append(_err("FIELD_STATUS", "status_code", f"unknown status_code {status}"))

    if schema["format"] == "rs-prek3-report/1":
        shape = normalized.get("leaf_shape")
        count = normalized.get("leaf_count")
        if shape in LEAF_SHAPE_LEAF_COUNT and isinstance(count, int):
            expected = LEAF_SHAPE_LEAF_COUNT[shape]
            if count != expected:
                errors.append(
                    _err(
                        "FIELD_RELATION",
                        "leaf_count",
                        f"leaf_shape={shape} requires leaf_count={expected}, got {count}",
                    )
                )

    is_pass = normalized.get("status_code") == 0
    if is_pass:
        requirements = schema.get("x-pass-requirements")
        if isinstance(requirements, dict):
            for field_name in ("phase_mask", "exit_code"):
                expected = requirements.get(field_name)
                if isinstance(expected, int) and not isinstance(expected, bool):
                    if normalized.get(field_name) != expected:
                        errors.append(
                            _err(
                                "FIELD_PASS_REQUIREMENT",
                                field_name,
                                f"PASS requires {field_name}={expected}, got {normalized.get(field_name)!r}",
                            )
                        )
            flags_mask = requirements.get("flags_mask")
            flags = normalized.get("flags")
            if (
                isinstance(flags_mask, int)
                and not isinstance(flags_mask, bool)
                and isinstance(flags, int)
                and (flags & flags_mask) != flags_mask
            ):
                errors.append(
                    _err(
                        "FIELD_PASS_REQUIREMENT",
                        "flags",
                        f"PASS requires flag bits 0x{flags_mask:x} set, got 0x{flags:x}",
                    )
                )
            if requirements.get("marker_b_readback") == "equals marker_b":
                if normalized.get("marker_b_readback") != normalized.get("marker_b"):
                    errors.append(
                        _err("FIELD_RELATION", "marker_b_readback", "PASS requires marker_b_readback == marker_b")
                    )
            if requirements.get("nonce_returned") == "equals nonce":
                if normalized.get("nonce_returned") != normalized.get("nonce"):
                    errors.append(
                        _err("FIELD_RELATION", "nonce_returned", "PASS requires nonce_returned == nonce")
                    )
            if schema["format"] == "rs-prek3-report/1":
                shape = values.get("leaf_shape")
                code_paddr = values.get("code_paddr")
                data_paddr = values.get("data_paddr")
                if (
                    shape in LEAF_SHAPE_LEAF_COUNT
                    and isinstance(code_paddr, int)
                    and isinstance(data_paddr, int)
                ):
                    align = 0x4000 if shape == 2 else 0x1000
                    if code_paddr <= 0 or data_paddr <= 0:
                        errors.append(
                            _err("FIELD_RELATION", "code_paddr", "PASS requires nonzero code/data paddr")
                        )
                    elif code_paddr % align or data_paddr % align:
                        errors.append(
                            _err(
                                "FIELD_ALIGNMENT",
                                "code_paddr",
                                f"leaf_shape={shape} requires {align:#x}-aligned paddrs",
                            )
                        )
                    elif data_paddr != code_paddr + 0x4000:
                        errors.append(
                            _err(
                                "FIELD_RELATION",
                                "data_paddr",
                                "PASS requires data_paddr == code_paddr + 0x4000",
                            )
                        )
    return errors


def _decode_record(raw: bytes, fmt: str, fixed: int) -> tuple[bytes | None, dict[str, str] | None]:
    if fmt == "auto":
        if len(raw) == fixed:
            return raw, None
        try:
            text = raw.decode("ascii")
        except UnicodeDecodeError:
            return raw, None
        compact = "".join(text.split())
        if compact and len(compact) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact):
            return bytes.fromhex(compact), None
        return raw, None
    if fmt == "bin":
        return raw, None
    if fmt == "hex":
        try:
            text = raw.decode("ascii")
        except UnicodeDecodeError:
            return None, _err("RECORD_HEX", "record", "hex record file must be ASCII")
        compact = "".join(text.split())
        if not compact or len(compact) % 2 != 0 or re.fullmatch(r"[0-9a-fA-F]+", compact) is None:
            return None, _err("RECORD_HEX", "record", "hex record file must contain an even number of hex digits")
        return bytes.fromhex(compact), None
    return None, _err("RECORD_FORMAT", "format", f"unknown format {fmt!r}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate a fixed 128-byte T3/pre-K3 report record.")
    parser.add_argument("--schema", required=True, help="report schema JSON (rs-t3-report/1 or rs-prek3-report/1)")
    parser.add_argument("--record", required=True, help="raw binary or ASCII hex record file")
    parser.add_argument("--format", choices=("auto", "bin", "hex"), default="auto", help="record encoding")
    parser.add_argument("--json", action="store_true", help="print JSON result")
    args = parser.parse_args(argv)

    try:
        schema = load_schema(args.schema)
        raw = Path(args.record).read_bytes()
    except (OSError, ValueError) as exc:
        if args.json:
            print(json.dumps({"ok": False, "errors": [_err("IO_ERROR", "input", str(exc))]}, sort_keys=True))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_USAGE

    fixed = schema.get("fixedBytes", FIXED_BYTES) if isinstance(schema, dict) else FIXED_BYTES
    if isinstance(fixed, bool) or not isinstance(fixed, int):
        fixed = FIXED_BYTES
    data, decode_error = _decode_record(raw, args.format, fixed)
    errors = [decode_error] if decode_error is not None else validate_report_record(schema, data or b"")
    result = {
        "schema": args.schema,
        "format": schema.get("format") if isinstance(schema, dict) else None,
        "record_bytes": len(data) if data is not None else None,
        "ok": not errors,
        "errors": errors,
    }
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True) + "\n", end="")
    elif errors:
        for error in errors:
            print(f"INVALID {error['code']} {error['field']}: {error['message']}")
    else:
        print(f"OK {result['format']} {result['record_bytes']} bytes")
    return EXIT_OK if not errors else EXIT_INVALID


if __name__ == "__main__":
    sys.exit(main())
