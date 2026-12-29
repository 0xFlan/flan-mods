#!/usr/bin/env python3.11
"""K5 loader handshake evidence verification (HTML result page + JSONL log)."""

from __future__ import annotations

import html
import json
import re
from pathlib import Path
from typing import Any

from rs_evidence_registry import (
    EXIT_USAGE,
    SCHEMA_K5_LOG,
    SCHEMA_K5_RESULT,
    SCHEMA_K5_VERIFY,
    fail,
    parse_utc,
    require_nonempty_text,
    require_sha,
    require_token,
)

K5_REFUSAL_CODES = {
    "FL-K5-PATH",
    "FL-K5-HASH",
    "FL-K5-SIZE",
    "FL-K5-RNG",
    "FL-K5-CAP",
    "FL-K5-ORIGIN",
    "FL-K5-REQUEST",
}
K5_LOG_EVENTS = {"loader_refusal", "loader_launch", "payload_start", "loader_replay_refusal"}
K5_RESULT_RE = re.compile(
    r"<pre\b[^>]*\bid=[\"']k5-result[\"'][^>]*>(.*?)</pre>",
    re.IGNORECASE | re.DOTALL,
)


def validate_k5_log_row(row: Any, line_no: int) -> dict[str, Any]:
    where = f"k5 log line {line_no}"
    if not isinstance(row, dict):
        fail("K5_LOG_SCHEMA", f"{where} must be an object")
    if row.get("schema") != SCHEMA_K5_LOG:
        fail("K5_LOG_SCHEMA", f"{where} schema must be {SCHEMA_K5_LOG!r}")
    if "client_nonce" in row:
        fail("K5_CLIENT_NONCE", f"{where} carries a client_nonce; client nonce is removed")
    event = row.get("event")
    if event not in K5_LOG_EVENTS:
        fail("K5_LOG_SCHEMA", f"{where} has unknown event {event!r}")
    require_nonempty_text(row.get("utc"), f"{where}.utc", code="K5_LOG_SCHEMA")
    parse_utc(row.get("utc"), f"{where}.utc")
    if event == "loader_refusal":
        if row.get("code") not in K5_REFUSAL_CODES:
            fail("K5_REFUSAL_INVALID", f"{where} refusal code must be one of {sorted(K5_REFUSAL_CODES)}")
        require_nonempty_text(row.get("target"), f"{where}.target", code="K5_REFUSAL_INVALID")
        if row.get("launched") is not False or row.get("token_issued") is not False:
            fail("K5_REFUSAL_INVALID", f"{where} refusal must not issue a token or launch")
        if "path" in row:
            path = row["path"]
            if (
                not isinstance(path, str)
                or not path.startswith("/data/rs/")
                or ".." in path.split("/")
            ):
                fail("K5_PATH", f"{where}.path must be under /data/rs/")
    elif event in ("loader_launch", "payload_start"):
        require_token(row.get("token"), f"{where}.token")
        require_nonempty_text(row.get("target"), f"{where}.target", code="K5_LOG_SCHEMA")
        require_sha(row.get("sha256"), f"{where}.sha256")
        size = row.get("size")
        pid = row.get("pid")
        if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
            fail("K5_LOG_SCHEMA", f"{where}.size must be a positive integer")
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            fail("K5_LOG_SCHEMA", f"{where}.pid must be a positive integer")
        require_token(row.get("start_marker"), f"{where}.start_marker")
        path = row.get("path")
        if (
            not isinstance(path, str)
            or not path.startswith("/data/rs/")
            or ".." in path.split("/")
        ):
            fail("K5_PATH", f"{where}.path is required and must be under /data/rs/")
    elif event == "loader_replay_refusal":
        require_token(row.get("token"), f"{where}.token")
        if row.get("code") != "FL-K5-REPLAY":
            fail("K5_REPLAY_INVALID", f"{where} replay code must be FL-K5-REPLAY")
        if row.get("launched") is not False or row.get("replay_refused") is not True:
            fail("K5_REPLAY_INVALID", f"{where} must refuse replay without launching")
    return row


def read_jsonl(path: Path) -> list[Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        fail("IO_ERROR", f"cannot read {path}: {exc}", EXIT_USAGE)
    rows: list[Any] = []
    for line_no, raw in enumerate(text.splitlines(), start=1):
        if not raw.strip():
            continue
        try:
            rows.append(json.loads(raw))
        except ValueError as exc:
            fail("K5_LOG_SCHEMA", f"{path}:{line_no} is not valid JSON: {exc}")
    return rows


def parse_k5_result_page(path: Path) -> dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        fail("IO_ERROR", f"cannot read {path}: {exc}", EXIT_USAGE)
    match = K5_RESULT_RE.search(text)
    if match is None:
        fail(
            "K5_RESULT_MISSING",
            "result page must be HTML with <pre id=\"k5-result\"> JSON (raw JSON is not accepted)",
        )
    payload_text = html.unescape(match.group(1)).strip()
    try:
        payload = json.loads(payload_text)
    except ValueError as exc:
        fail("K5_RESULT_JSON", f"#k5-result is not valid JSON: {exc}")
    if not isinstance(payload, dict):
        fail("K5_RESULT_SCHEMA", "K5 result must be a JSON object")
    if "client_nonce" in payload:
        fail("K5_CLIENT_NONCE", "K5 result carries a client_nonce; client nonce is removed")
    if payload.get("schema") != SCHEMA_K5_RESULT:
        fail("K5_RESULT_SCHEMA", f"result schema must be {SCHEMA_K5_RESULT!r}")
    if payload.get("status") != "RS LOADER OK":
        fail("K5_RESULT_SCHEMA", "result status must be 'RS LOADER OK'")
    require_token(payload.get("token"), "result.token")
    require_nonempty_text(payload.get("target"), "result.target", code="K5_RESULT_SCHEMA")
    require_sha(payload.get("sha256"), "result.sha256")
    size = payload.get("size")
    pid = payload.get("pid")
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        fail("K5_RESULT_SCHEMA", "result.size must be a positive integer")
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        fail("K5_RESULT_SCHEMA", "result.pid must be a positive integer")
    require_token(payload.get("start_marker"), "result.start_marker")
    if payload.get("replay_refused") is not True:
        fail("K5_RESULT_MISMATCH", "result.replay_refused must be true")
    return payload


def verify_k5(log_path: Path, result_page_path: Path) -> dict[str, Any]:
    raw_rows = read_jsonl(log_path)
    rows = [validate_k5_log_row(row, index + 1) for index, row in enumerate(raw_rows)]
    if not rows:
        fail("K5_LOG_EMPTY", "K5 evidence log has no rows")
    result = parse_k5_result_page(result_page_path)

    first = rows[0]
    if first["event"] != "loader_refusal":
        if any(row["event"] == "loader_refusal" for row in rows):
            fail("K5_REFUSAL_NOT_FIRST", "loader_refusal must be the first K5 log row")
        fail("K5_REFUSAL_MISSING", "K5 evidence lacks the negative wrong-hash loader_refusal row")
    if first["code"] != "FL-K5-HASH":
        fail("K5_REFUSAL_INVALID", "the first loader_refusal must be the wrong-hash FL-K5-HASH row")

    previous = parse_utc(rows[0]["utc"], "k5 log line 1 utc")
    for index, row in enumerate(rows[1:], start=2):
        current = parse_utc(row["utc"], f"k5 log line {index} utc")
        if current < previous:
            fail("K5_ORDER", f"k5 log line {index} timestamp goes backwards")
        previous = current

    launches = [(idx, row) for idx, row in enumerate(rows) if row["event"] == "loader_launch"]
    payloads = [(idx, row) for idx, row in enumerate(rows) if row["event"] == "payload_start"]
    replays = [(idx, row) for idx, row in enumerate(rows) if row["event"] == "loader_replay_refusal"]
    if len(launches) != 1:
        fail("K5_LAUNCH_COUNT", f"expected exactly one loader_launch row, got {len(launches)}")
    if len(payloads) != 1:
        fail("K5_PAYLOAD_COUNT", f"expected exactly one payload_start row, got {len(payloads)}")
    if len(replays) != 1:
        fail("K5_REPLAY_COUNT", f"expected exactly one loader_replay_refusal row, got {len(replays)}")
    launch_idx, launch = launches[0]
    payload_idx, payload = payloads[0]
    replay_idx, replay = replays[0]
    if not (0 < launch_idx < payload_idx):
        fail("K5_ORDER", "order must be loader_refusal, loader_launch, payload_start")
    if replay_idx <= payload_idx:
        fail("K5_ORDER", "loader_replay_refusal must come after payload_start")
    if first["target"] == launch["target"]:
        fail("K5_REFUSAL_INVALID", "wrong-hash refusal target must differ from the launched target")
    if launch["path"] != payload["path"]:
        fail("K5_ROW_MISMATCH", "loader_launch.path != payload_start.path")

    fields = ("token", "target", "sha256", "size", "pid", "start_marker")
    for field in fields:
        if launch[field] != payload[field]:
            fail("K5_ROW_MISMATCH", f"loader_launch.{field} != payload_start.{field}")
        if launch[field] != result[field]:
            fail("K5_RESULT_MISMATCH", f"loader_launch.{field} != result.{field}")
    if replay["token"] != launch["token"]:
        fail("K5_REPLAY_MISMATCH", "replay refusal token differs from the launched token")
    if result["token"] != launch["token"]:
        fail("K5_RESULT_MISMATCH", "result token differs from the launched token")

    return {
        "schema": SCHEMA_K5_VERIFY,
        "ok": True,
        "log_path": str(log_path),
        "result_page": str(result_page_path),
        "refusal_code": first["code"],
        "token": launch["token"],
        "target": launch["target"],
        "sha256": launch["sha256"],
        "size": launch["size"],
        "pid": launch["pid"],
        "start_marker": launch["start_marker"],
        "replay_refused": True,
    }
