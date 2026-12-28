#!/usr/bin/env python3.11
"""Host-side baseline, timing, and evidence harness for the PS5 14.42 jailbreak.

No console action runs by itself: all commands are operator-invoked.  Tests use
mocked clients and temp files only.  The tool writes one compact JSONL row per
run so El Nino baseline runs and wrapper runs can be compared without approval
or manifest ceremony.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.request
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

DEFAULT_HOST = "192.168.4.103"
DEFAULT_PLDMGR_PORT = 8084
DEFAULT_LOADER_PORT = 9021
PLDMGR_VERSION = "0.6.6"
REQUIRED_PROCESSES = (
    "pldmgr.elf",
    "elfldr.elf",
    "kstuff.elf",
    "shadowmountplus.elf",
    "ftpsrv.elf",
)
UNEXPECTED_PROCESSES = ("eboot.bin",)
AUTOLOAD_OUTCOMES = "sss"
AUTOLOAD_PAYLOAD_COUNT = 3
AUTOLOAD_DELAY = 5
AUTOLOAD_LIST = "local/ftpsrv,local/kstuff,!10000,repo/shadowmountplus@e8cce5d1"
# pldmgr /autoload_status done/total count payload entries only; `!<ms>` waits
# are not counted in done/total (entry_index covers every list entry).
AUTOLOAD_SEQUENCE_LENGTH = sum(
    1 for part in AUTOLOAD_LIST.split(",") if part and not part.startswith("!")
)


def _autoload_min_sequence_seconds(list_value: str = AUTOLOAD_LIST) -> float:
    """Return the minimum wait: initial delay plus all `!<ms>` entries."""
    fixed_ms = 0
    for part in list_value.split(","):
        if part.startswith("!"):
            if not part[1:].isdigit():
                raise RuntimeError(f"invalid autoload delay entry: {part!r}")
            fixed_ms += int(part[1:])
    return float(AUTOLOAD_DELAY) + fixed_ms / 1000.0


MIN_AUTOLOAD_SEQUENCE_S = _autoload_min_sequence_seconds()
DEFAULT_WAIT_TIMEOUT_S = 180.0
if DEFAULT_WAIT_TIMEOUT_S < MIN_AUTOLOAD_SEQUENCE_S:
    raise RuntimeError(
        f"default wait timeout {DEFAULT_WAIT_TIMEOUT_S}s is below the "
        f"configured autoload minimum {MIN_AUTOLOAD_SEQUENCE_S}s"
    )
REQUIRED_SLOTS = (
    "local/kstuff",
    "repo/shadowmountplus@e8cce5d1",
    "local/ftpsrv",
)
CONFIG_KEYS = (
    "AUTOLOAD_ENABLED",
    "AUTO_BROWSER_OPEN",
    "AUTOLOAD_DELAY",
    "AUTOLOAD_LIST",
)
PROJECT_RETAIL_STACK = Path(__file__).resolve().parents[1]
DEFAULT_LOG = PROJECT_RETAIL_STACK / "console-state" / "rs-jb-runs.jsonl"
PLDMGR_HEADER = "X-PLDMGR-Request"
MAX_HTTP_BODY_BYTES = 1024 * 1024
MAX_HTTP_ERROR_BYTES = 4096
MIN_TIMESTAMP_MS = 0.0
MAX_TIMESTAMP_MS = 4102444800000.0  # 2100-01-01T00:00:00Z


class _RejectRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse every 3xx response instead of following it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, f"redirect refused: {msg}", headers, fp
        )


_HTTP_OPENER = urllib.request.build_opener(_RejectRedirectHandler())


def _open_url(req: urllib.request.Request, timeout: float):
    return _HTTP_OPENER.open(req, timeout=timeout)


class BenchError(Exception):
    def __init__(self, code: str, message: str, exit_code: int = 1):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.exit_code = exit_code


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _finite_timestamp_ms(value: Any, name: str = "timestamp") -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise BenchError("BAD_TIMESTAMP", f"{name} must be a number", 2)
    number = float(value)
    if not math.isfinite(number):
        raise BenchError("BAD_TIMESTAMP", f"{name} must be finite", 2)
    if number < MIN_TIMESTAMP_MS or number > MAX_TIMESTAMP_MS:
        raise BenchError(
            "BAD_TIMESTAMP",
            f"{name} is outside the supported range "
            f"({MIN_TIMESTAMP_MS:.0f}..{MAX_TIMESTAMP_MS:.0f} ms)",
            2,
        )
    return number


def ms_to_utc(epoch_ms: float) -> str:
    number = _finite_timestamp_ms(epoch_ms, "timestamp")
    try:
        parsed = datetime.fromtimestamp(number / 1000.0, timezone.utc)
    except (ValueError, OverflowError, OSError) as exc:
        raise BenchError(
            "BAD_TIMESTAMP", f"cannot convert timestamp {epoch_ms!r}: {exc}", 2
        ) from None
    return parsed.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_timestamp_text(text: str) -> float:
    """Parse an ISO-8601 UTC string or an epoch-millisecond number."""
    value = str(text).strip()
    if not value:
        raise BenchError("BAD_TIMESTAMP", "empty timestamp", 2)
    if re.fullmatch(r"-?\d+(?:\.\d+)?", value):
        try:
            number = float(value)
        except ValueError:
            raise BenchError("BAD_TIMESTAMP", f"invalid UTC timestamp: {text!r}", 2) from None
        return _finite_timestamp_ms(number, "timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, OverflowError):
        raise BenchError("BAD_TIMESTAMP", f"invalid UTC timestamp: {text!r}", 2) from None
    if parsed.tzinfo is None:
        raise BenchError("BAD_TIMESTAMP", "timestamp must include a UTC offset or Z", 2)
    try:
        epoch_ms = parsed.timestamp() * 1000.0
    except (ValueError, OverflowError, OSError) as exc:
        raise BenchError(
            "BAD_TIMESTAMP", f"invalid UTC timestamp: {text!r}: {exc}", 2
        ) from None
    return _finite_timestamp_ms(epoch_ms, "timestamp")


def read_start_file(path: Path) -> float:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise BenchError("START_FILE_ERROR", f"cannot read {path}: {exc}", 2) from None
    return parse_timestamp_text(text)


def resolve_start_ms(args: argparse.Namespace, now_ms: float) -> float:
    if getattr(args, "start_utc", None):
        return parse_timestamp_text(args.start_utc)
    if getattr(args, "start_epoch_ms", None) is not None:
        try:
            start_ms = float(args.start_epoch_ms)
        except (TypeError, ValueError):
            raise BenchError(
                "BAD_TIMESTAMP", "--start-epoch-ms must be a finite number", 2
            ) from None
        return _finite_timestamp_ms(start_ms, "--start-epoch-ms")
    if getattr(args, "start_file", None):
        return read_start_file(Path(args.start_file))
    return float(now_ms)


class PldmgrClient:
    def __init__(self, host: str, port: int = DEFAULT_PLDMGR_PORT, timeout: float = 3.0):
        self.host = host
        self.port = port
        self.timeout = timeout

    def _url(self, path: str) -> str:
        if not path.startswith("/"):
            path = "/" + path
        return f"http://{self.host}:{self.port}{path}"

    def _request(self, path: str, timeout: Optional[float] = None) -> bytes:
        effective_timeout = self.timeout if timeout is None else timeout
        if effective_timeout <= 0:
            raise BenchError("TIMEOUT", f"GET {path}: request deadline reached")
        req = urllib.request.Request(
            self._url(path), headers={PLDMGR_HEADER: "1"}, method="GET"
        )
        try:
            with _open_url(req, effective_timeout) as resp:
                body = resp.read(MAX_HTTP_BODY_BYTES + 1)
                if len(body) > MAX_HTTP_BODY_BYTES:
                    raise BenchError(
                        "HTTP_TOO_LARGE",
                        f"GET {path}: response exceeds {MAX_HTTP_BODY_BYTES} bytes",
                    )
                return body
        except urllib.error.HTTPError as exc:
            try:
                body = (
                    exc.read(MAX_HTTP_ERROR_BYTES + 1)
                    .decode("utf-8", "replace")
                    .strip()
                )
            finally:
                try:
                    exc.close()
                except Exception:
                    pass
            raise BenchError("HTTP_ERROR", f"GET {path} -> HTTP {exc.code}: {body[:160]}") from None
        except (urllib.error.URLError, OSError) as exc:
            raise BenchError(
                "UNREACHABLE", f"cannot reach pldmgr at {self.host}:{self.port} ({exc})"
            ) from None

    def get_text(self, path: str, timeout: Optional[float] = None) -> str:
        return self._request(path, timeout=timeout).decode("utf-8", "replace").strip()

    def get_json(self, path: str, timeout: Optional[float] = None) -> Any:
        body = self._request(path, timeout=timeout).decode("utf-8", "replace")
        try:
            return json.loads(body)
        except json.JSONDecodeError as exc:
            raise BenchError("BAD_JSON", f"GET {path} returned invalid JSON: {exc}") from None


def probe_tcp(host: str, port: int, timeout: float = 0.35) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _as_int(value: Any, default: int = -1) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return default
    return value


def fetch_probe(
    client: Any,
    loader_host: Optional[str] = None,
    loader_port: int = DEFAULT_LOADER_PORT,
    loader_timeout: float = 0.35,
    tcp_probe: Callable[[str, int, float], bool] = probe_tcp,
    deadline_monotonic: Optional[float] = None,
    clock_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Read pldmgr endpoints and return one compact status/probe object."""
    errors: list[str] = []

    def request_timeout() -> Optional[float]:
        if deadline_monotonic is None:
            return None
        remaining = deadline_monotonic - clock_fn()
        if remaining <= 0:
            raise BenchError("TIMEOUT", "probe deadline reached")
        base = getattr(client, "timeout", 3.0)
        try:
            base = float(base)
        except (TypeError, ValueError):
            base = 3.0
        if base <= 0:
            base = 3.0
        return max(0.001, min(base, remaining))

    def get_text(path: str) -> Optional[str]:
        try:
            timeout = request_timeout()
            if timeout is None:
                return client.get_text(path)
            return client.get_text(path, timeout=timeout)
        except BenchError as exc:
            errors.append(f"{path}: {exc.code}: {exc.message}")
            return None

    def get_json(path: str) -> Any:
        try:
            timeout = request_timeout()
            if timeout is None:
                return client.get_json(path)
            return client.get_json(path, timeout=timeout)
        except BenchError as exc:
            errors.append(f"{path}: {exc.code}: {exc.message}")
            return None

    version = get_text("/version")
    version_ok = version == PLDMGR_VERSION

    processes_raw = get_json("/processes_list")
    process_items: list[Any] = []
    if isinstance(processes_raw, dict) and isinstance(processes_raw.get("processes"), list):
        process_items = processes_raw["processes"]
    elif isinstance(processes_raw, list):
        process_items = processes_raw
    names: set[str] = set()
    for item in process_items:
        if isinstance(item, dict) and item.get("name"):
            names.add(str(item["name"]))
    missing_processes = [name for name in REQUIRED_PROCESSES if name not in names]
    unexpected_processes = [name for name in UNEXPECTED_PROCESSES if name in names]
    processes_ok = (
        processes_raw is not None
        and not missing_processes
        and not unexpected_processes
    )

    autoload_raw = get_json("/autoload_status")
    autoload_state = autoload_outcomes = None
    autoload_ok = False
    autoload_counts = {"successful": None, "failed": None, "skipped": None, "done": None, "total": None}
    if isinstance(autoload_raw, dict):
        autoload_state = autoload_raw.get("state")
        autoload_outcomes = autoload_raw.get("outcomes")
        autoload_counts = {
            "successful": autoload_raw.get("successful"),
            "failed": autoload_raw.get("failed"),
            "skipped": autoload_raw.get("skipped"),
            "done": autoload_raw.get("done"),
            "total": autoload_raw.get("total"),
        }
        done = _as_int(autoload_raw.get("done"))
        total = _as_int(autoload_raw.get("total"))
        autoload_ok = (
            autoload_state == "done"
            and autoload_outcomes == AUTOLOAD_OUTCOMES
            and _as_int(autoload_raw.get("successful")) == AUTOLOAD_PAYLOAD_COUNT
            and _as_int(autoload_raw.get("failed")) == 0
            and _as_int(autoload_raw.get("skipped")) == 0
            and done == total
            and total == AUTOLOAD_SEQUENCE_LENGTH
        )

    config_raw = get_json("/get_config")
    config: dict[str, Any] = {}
    config_ok = isinstance(config_raw, dict)
    if isinstance(config_raw, dict):
        config = {key: config_raw.get(key) for key in CONFIG_KEYS}
        config_ok = (
            config.get("AUTOLOAD_ENABLED") is True
            and config.get("AUTO_BROWSER_OPEN") is False
            and _as_int(config.get("AUTOLOAD_DELAY")) == AUTOLOAD_DELAY
            and config.get("AUTOLOAD_LIST") == AUTOLOAD_LIST
        )

    slots_raw = get_json("/list_payloads")
    slots: list[str] = []
    if isinstance(slots_raw, dict) and isinstance(slots_raw.get("items"), list):
        slots = [str(item.get("slot", "")) for item in slots_raw["items"] if isinstance(item, dict)]
    missing_slots = [slot for slot in REQUIRED_SLOTS if slot not in slots]
    slots_ok = (
        slots_raw is not None
        and isinstance(slots_raw, dict)
        and isinstance(slots_raw.get("items"), list)
        and not missing_slots
    )

    loader: dict[str, Any] = {
        "checked": False,
        "host": loader_host,
        "port": loader_port,
        "reachable": None,
        "note": "not checked (9021 is console loopback; host may not reach it)",
    }
    if loader_host:
        probe_timeout = loader_timeout
        deadline_note = ""
        if deadline_monotonic is not None:
            remaining = deadline_monotonic - clock_fn()
            if remaining <= 0:
                probe_timeout = 0.0
                deadline_note = "deadline reached before loader probe; "
            else:
                probe_timeout = max(0.001, min(loader_timeout, remaining))
        reachable = bool(probe_timeout > 0 and tcp_probe(loader_host, loader_port, probe_timeout))
        loader = {
            "checked": True,
            "host": loader_host,
            "port": loader_port,
            "reachable": reachable,
            "note": deadline_note + ("reachable" if reachable else "unreachable (console loopback 9021; not a failure)"),
        }

    ready = bool(version_ok and processes_ok and autoload_ok and config_ok and slots_ok)
    return {
        "schema": "rs-jb-probe/1",
        "ok": ready,
        "ready": ready,
        "probed_utc": utc_now(),
        "host": getattr(client, "host", None),
        "port": getattr(client, "port", None),
        "pldmgr": {"version": version, "version_ok": version_ok},
        "processes": {
            "ok": processes_ok,
            "present": sorted(names),
            "missing": missing_processes,
            "unexpected": unexpected_processes,
        },
        "autoload": {
            "ok": autoload_ok,
            "state": autoload_state,
            "outcomes": autoload_outcomes,
            **autoload_counts,
        },
        "config": config,
        "config_ok": config_ok,
        "slots": {
            "ok": slots_ok,
            "count": len(slots),
            "slots": slots,
            "missing": missing_slots,
        },
        "loader": loader,
        "errors": errors,
    }


def _finite_number(value: Optional[float], name: str) -> Optional[float]:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise BenchError("BAD_ARGS", f"{name} must be a finite number", 2)
    number = float(value)
    if not math.isfinite(number):
        raise BenchError("BAD_ARGS", f"{name} must be finite", 2)
    return number


def _timing(value: Optional[float]) -> Optional[float]:
    number = _finite_number(value, "timing")
    if number is None:
        return None
    return round(number, 1)


def wait_ready(
    client: Any,
    start_ms: float,
    timeout_s: float = DEFAULT_WAIT_TIMEOUT_S,
    interval_s: float = 0.25,
    now_fn: Callable[[], float] = time.time,
    sleep_fn: Callable[[float], None] = time.sleep,
    probe_fn: Optional[Callable[[Any], dict[str, Any]]] = None,
) -> dict[str, Any]:
    if timeout_s < 0:
        raise BenchError("BAD_ARGS", "--timeout must be >= 0", 2)
    if interval_s <= 0:
        raise BenchError("BAD_ARGS", "--interval must be > 0", 2)
    deadline = now_fn() + timeout_s
    attempts = 0
    first_ms: Optional[float] = None
    last: dict[str, Any] = {}
    finished_ms = start_ms

    while True:
        attempts += 1
        if probe_fn is not None:
            last = probe_fn(client)
        else:
            probe_now = now_fn()
            probe_deadline = deadline
            if probe_deadline - probe_now <= 0:
                # A zero or expired timeout still gets one short probe.
                probe_deadline = probe_now + 0.05
            last = fetch_probe(
                client,
                deadline_monotonic=probe_deadline,
                clock_fn=now_fn,
            )
        now_s = now_fn()
        finished_ms = now_s * 1000.0
        elapsed = max(0.0, finished_ms - start_ms)
        if first_ms is None and last["pldmgr"]["version_ok"]:
            first_ms = _timing(elapsed)
        if last["ready"]:
            return _wait_result(True, "ready", start_ms, finished_ms, attempts, first_ms, _timing(elapsed), last)
        if now_s >= deadline:
            break
        remaining = deadline - now_s
        sleep_for = min(interval_s, remaining)
        if sleep_for <= 0:
            break
        sleep_fn(sleep_for)

    return _wait_result(False, "timeout", start_ms, finished_ms, attempts, first_ms, None, last)


def _wait_result(
    ok: bool,
    state: str,
    start_ms: float,
    finished_ms: float,
    attempts: int,
    pldmgr_first_ms: Optional[float],
    stack_ready_ms: Optional[float],
    last: dict[str, Any],
) -> dict[str, Any]:
    missing: list[str] = []
    if not last.get("pldmgr", {}).get("version_ok"):
        missing.append("pldmgr.version")
    missing.extend(last.get("processes", {}).get("missing", []))
    unexpected = list(last.get("processes", {}).get("unexpected", []))
    if not last.get("autoload", {}).get("ok"):
        missing.append("autoload")
    if not last.get("config_ok"):
        missing.append("config")
    if not last.get("slots", {}).get("ok"):
        missing.append("slots")
    return {
        "schema": "rs-jb-wait/1",
        "ok": ok,
        "state": state,
        "start_utc": ms_to_utc(start_ms),
        "finished_utc": ms_to_utc(finished_ms),
        "attempts": attempts,
        "elapsed_ms": _timing(max(0.0, finished_ms - start_ms)),
        "pldmgr_first_ms": pldmgr_first_ms,
        "stack_ready_ms": stack_ready_ms,
        "pldmgr_version": last.get("pldmgr", {}).get("version"),
        "processes_ok": bool(last.get("processes", {}).get("ok")),
        "autoload_state": last.get("autoload", {}).get("state"),
        "autoload_outcomes": last.get("autoload", {}).get("outcomes"),
        "missing": missing,
        "unexpected": unexpected,
        "errors": list(last.get("errors", [])),
    }


def make_run_row(
    label: str,
    mode: str = "cold",
    result: str = "ready",
    start_utc: Optional[str] = None,
    boot_id: Optional[str] = None,
    attempts: Optional[int] = None,
    pldmgr_first_ms: Optional[float] = None,
    stack_ready_ms: Optional[float] = None,
    total_ms: Optional[float] = None,
    pldmgr_version: Optional[str] = None,
    processes_ok: Optional[bool] = None,
    autoload_state: Optional[str] = None,
    autoload_outcomes: Optional[str] = None,
    notes: Optional[str] = None,
    run_id: Optional[str] = None,
) -> dict[str, Any]:
    if not isinstance(label, str) or not label.strip():
        raise BenchError("BAD_ARGS", "label must be a non-empty string", 2)
    if not isinstance(mode, str) or not mode.strip():
        raise BenchError("BAD_ARGS", "mode must be a non-empty string", 2)
    if not isinstance(result, str) or not result.strip():
        raise BenchError("BAD_ARGS", "result must be a non-empty string", 2)
    if attempts is not None and (isinstance(attempts, bool) or not isinstance(attempts, int) or attempts < 0):
        raise BenchError("BAD_ARGS", "attempts must be a non-negative integer", 2)
    pldmgr_first_ms = _finite_number(pldmgr_first_ms, "pldmgr_first_ms")
    stack_ready_ms = _finite_number(stack_ready_ms, "stack_ready_ms")
    total_ms = _finite_number(total_ms, "total_ms")
    if start_utc is not None:
        start_utc = ms_to_utc(parse_timestamp_text(start_utc))
    if run_id is None:
        run_id = f"{int(time.time())}-{uuid.uuid4().hex[:8]}"
    return {
        "schema": "rs-jb-run/1",
        "run_id": str(run_id),
        "label": label.strip(),
        "mode": mode.strip(),
        "start_utc": start_utc or utc_now(),
        "recorded_utc": utc_now(),
        "boot_id": str(boot_id) if boot_id not in (None, "") else None,
        "attempts": attempts,
        "result": result.strip(),
        "pldmgr_first_ms": _timing(pldmgr_first_ms),
        "stack_ready_ms": _timing(stack_ready_ms),
        "total_ms": _timing(total_ms),
        "pldmgr_version": str(pldmgr_version) if pldmgr_version not in (None, "") else None,
        "processes_ok": processes_ok if isinstance(processes_ok, bool) else None,
        "autoload_state": str(autoload_state) if autoload_state not in (None, "") else None,
        "autoload_outcomes": str(autoload_outcomes) if autoload_outcomes not in (None, "") else None,
        "notes": str(notes) if notes not in (None, "") else None,
    }


def run_row_from_wait(
    wait: dict[str, Any],
    label: str,
    mode: str = "cold",
    boot_id: Optional[str] = None,
    run_id: Optional[str] = None,
    notes: Optional[str] = None,
) -> dict[str, Any]:
    note = notes
    if not note and wait.get("errors"):
        note = "; ".join(wait["errors"][:3])
    return make_run_row(
        label=label,
        mode=mode,
        result="ready" if wait.get("ok") else "timeout",
        start_utc=wait.get("start_utc"),
        boot_id=boot_id,
        attempts=wait.get("attempts"),
        pldmgr_first_ms=wait.get("pldmgr_first_ms"),
        stack_ready_ms=wait.get("stack_ready_ms"),
        total_ms=wait.get("elapsed_ms"),
        pldmgr_version=wait.get("pldmgr_version"),
        processes_ok=wait.get("processes_ok"),
        autoload_state=wait.get("autoload_state"),
        autoload_outcomes=wait.get("autoload_outcomes"),
        notes=note,
        run_id=run_id,
    )


def append_row(log_path: Path, row: dict[str, Any]) -> dict[str, Any]:
    path = Path(log_path).expanduser()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            line = json.dumps(
                row,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            )
        except ValueError as exc:
            raise BenchError("BAD_ARGS", f"row contains a non-finite number: {exc}", 2) from None
        with path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(line + "\n")
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as exc:
        raise BenchError("LOG_WRITE_ERROR", f"cannot append to {path}: {exc}", 2) from None
    return row


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant {token}")


def read_rows(log_path: Path) -> list[dict[str, Any]]:
    path = Path(log_path).expanduser()
    if not path.is_file():
        raise BenchError("LOG_MISSING", f"log file not found: {path}", 2)
    rows: list[dict[str, Any]] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise BenchError("LOG_READ_ERROR", f"cannot read {path}: {exc}", 2) from None
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line, parse_constant=_reject_json_constant)
        except (json.JSONDecodeError, ValueError) as exc:
            raise BenchError("BAD_LOG", f"{path}:{number}: invalid JSON: {exc}") from None
        if not isinstance(row, dict):
            raise BenchError("BAD_LOG", f"{path}:{number}: row is not an object") from None
        rows.append(row)
    return rows


def _stats(values: list[float]) -> dict[str, Any]:
    if not values:
        return {"n": 0, "best": None, "median": None, "worst": None}
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        median = ordered[middle]
    else:
        median = (ordered[middle - 1] + ordered[middle]) / 2.0
    return {
        "n": len(ordered),
        "best": round(ordered[0], 1),
        "median": round(median, 1),
        "worst": round(ordered[-1], 1),
    }


def summarize_rows(rows: list[dict[str, Any]], label: Optional[str] = None, mode: Optional[str] = None) -> dict[str, Any]:
    selected = []
    for row in rows:
        if label is not None and row.get("label") != label:
            continue
        if mode is not None and row.get("mode") != mode:
            continue
        selected.append(row)
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in selected:
        key = (str(row.get("label", "")), str(row.get("mode", "")))
        grouped.setdefault(key, []).append(row)
    groups: list[dict[str, Any]] = []
    for (group_label, group_mode), items in sorted(grouped.items()):
        results = Counter(str(item.get("result", "unknown")) for item in items)
        timings: dict[str, list[float]] = {"pldmgr_first_ms": [], "stack_ready_ms": [], "total_ms": []}
        for item in items:
            for key in timings:
                value = item.get(key)
                if isinstance(value, (int, float)) and not isinstance(value, bool):
                    timings[key].append(float(value))
        groups.append(
            {
                "label": group_label,
                "mode": group_mode,
                "runs": len(items),
                "ready": results.get("ready", 0),
                "timeout": results.get("timeout", 0),
                "other": len(items) - results.get("ready", 0) - results.get("timeout", 0),
                "results": dict(sorted(results.items())),
                "pldmgr_first_ms": _stats(timings["pldmgr_first_ms"]),
                "stack_ready_ms": _stats(timings["stack_ready_ms"]),
                "total_ms": _stats(timings["total_ms"]),
            }
        )
    return {
        "schema": "rs-jb-summary/1",
        "total_rows": len(selected),
        "groups": groups,
    }


def _human_probe(result: dict[str, Any]) -> str:
    pldmgr = result["pldmgr"]
    processes = result["processes"]
    autoload = result["autoload"]
    loader = result["loader"]
    lines = [
        f"ready: {'yes' if result['ready'] else 'no'}",
        f"pldmgr: {pldmgr.get('version') or '?'} ({'ok' if pldmgr.get('version_ok') else 'not ok'})",
        _human_processes(processes),
        f"autoload: state={autoload.get('state')} outcomes={autoload.get('outcomes')} "
        f"ok={autoload.get('ok')} successful={autoload.get('successful')} failed={autoload.get('failed')}",
        f"config: ok={result.get('config_ok')} autoload_enabled={result['config'].get('AUTOLOAD_ENABLED')} delay={result['config'].get('AUTOLOAD_DELAY')}",
        f"slots: {result['slots'].get('count')} ok={result['slots'].get('ok')} "
        f"missing={','.join(result['slots'].get('missing', [])) or 'none'}",
        f"loader 9021: {loader.get('note')}",
    ]
    if result.get("errors"):
        lines.append("errors: " + " | ".join(result["errors"]))
    return "\n".join(lines)


def _human_processes(processes: dict[str, Any]) -> str:
    if processes.get("ok"):
        return "processes: ok"
    parts = []
    if processes.get("missing"):
        parts.append("missing " + ",".join(processes["missing"]))
    if processes.get("unexpected"):
        parts.append("unexpected " + ",".join(processes["unexpected"]))
    return "processes: " + ("; ".join(parts) if parts else "not ok")


def _human_wait(wait: dict[str, Any]) -> str:
    return (
        f"state={wait['state']} attempts={wait['attempts']} "
        f"pldmgr_first_ms={wait['pldmgr_first_ms']} stack_ready_ms={wait['stack_ready_ms']} "
        f"elapsed_ms={wait['elapsed_ms']}"
        + (f" missing={','.join(wait['missing'])}" if wait.get("missing") else "")
        + (f" unexpected={','.join(wait['unexpected'])}" if wait.get("unexpected") else "")
    )


def _human_summary(summary: dict[str, Any]) -> str:
    lines = [f"rows: {summary['total_rows']}"]
    for group in summary["groups"]:
        lines.append(
            f"{group['label']} [{group['mode']}]: runs={group['runs']} ready={group['ready']} "
            f"timeout={group['timeout']} other={group['other']} "
            f"pldmgr_first_ms(med={group['pldmgr_first_ms']['median']}, worst={group['pldmgr_first_ms']['worst']}) "
            f"stack_ready_ms(med={group['stack_ready_ms']['median']}, worst={group['stack_ready_ms']['worst']})"
        )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Host-side PS5 14.42 jailbreak baseline/timing harness (operator-invoked)."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    conn = argparse.ArgumentParser(add_help=False)
    conn.add_argument("--host", default=DEFAULT_HOST, help=f"console IPv4 (default {DEFAULT_HOST})")
    conn.add_argument("--pldmgr-port", type=int, default=DEFAULT_PLDMGR_PORT)
    conn.add_argument("--io-timeout", type=float, default=3.0)

    probe = sub.add_parser("probe", aliases=["status"], parents=[conn], help="read pldmgr status")
    probe.add_argument("--loader-host", default=None, help="optional host to TCP-probe loader 9021")
    probe.add_argument("--loader-port", type=int, default=DEFAULT_LOADER_PORT)
    probe.add_argument("--loader-timeout", type=float, default=0.35)
    probe.add_argument("--json", action="store_true")
    probe.add_argument(
        "--require-ready",
        action="store_true",
        help=(
            "exit nonzero unless the full stack is ready and eboot.bin is absent "
            "(default: exit 0 if pldmgr 0.6.6 answers)"
        ),
    )
    probe.set_defaults(func=cmd_probe)

    wait = sub.add_parser("wait-ready", parents=[conn], help="poll until pldmgr and payload stack are ready")
    wait.add_argument("--timeout", type=float, default=DEFAULT_WAIT_TIMEOUT_S)
    wait.add_argument("--interval", type=float, default=0.25)
    starts = wait.add_mutually_exclusive_group()
    starts.add_argument("--start-utc", help="tap/start time as ISO UTC (for example 2026-12-28T12:00:00Z)")
    starts.add_argument("--start-epoch-ms", type=float, help="tap/start time as epoch milliseconds")
    starts.add_argument("--start-file", type=Path, help="file containing ISO UTC or epoch-ms start time")
    wait.add_argument("--label", default="our-wrapper")
    wait.add_argument("--mode", default="cold")
    wait.add_argument("--boot-id", default=None)
    wait.add_argument("--run-id", default=None)
    wait.add_argument("--notes", default=None)
    wait.add_argument("--log", type=Path, default=None, help="optional JSONL log to append a run row")
    wait.add_argument("--json", action="store_true")
    wait.set_defaults(func=cmd_wait_ready)

    row = sub.add_parser("row", aliases=["record"], help="append one run row to the JSONL log")
    row.add_argument("--log", type=Path, default=DEFAULT_LOG)
    row.add_argument("--label", required=True)
    row.add_argument("--mode", default="cold")
    row.add_argument("--result", default="ready")
    row.add_argument("--run-id", default=None)
    row.add_argument("--start-utc", default=None)
    row.add_argument("--boot-id", default=None)
    row.add_argument("--attempts", type=int, default=None)
    row.add_argument("--pldmgr-first-ms", type=float, default=None)
    row.add_argument("--stack-ready-ms", type=float, default=None)
    row.add_argument("--total-ms", type=float, default=None)
    row.add_argument("--pldmgr-version", default=None)
    row.add_argument("--processes-ok", choices=("yes", "no", "unknown"), default="unknown")
    row.add_argument("--autoload-state", default=None)
    row.add_argument("--autoload-outcomes", default=None)
    row.add_argument("--notes", default=None)
    row.add_argument("--json", action="store_true")
    row.set_defaults(func=cmd_row)

    summary = sub.add_parser("summary", help="summarize JSONL timing rows")
    summary.add_argument("--log", type=Path, default=DEFAULT_LOG)
    summary.add_argument("--label", default=None)
    summary.add_argument("--mode", default=None)
    summary.add_argument("--json", action="store_true")
    summary.set_defaults(func=cmd_summary)
    return parser


def _check_conn(args: argparse.Namespace) -> None:
    if not (1 <= args.pldmgr_port <= 65535):
        raise BenchError("BAD_ARGS", "--pldmgr-port out of range", 2)
    if not (0 < args.io_timeout <= 120):
        raise BenchError("BAD_ARGS", "--io-timeout must be in (0, 120]", 2)


def cmd_probe(args: argparse.Namespace) -> int:
    _check_conn(args)
    if not (1 <= args.loader_port <= 65535):
        raise BenchError("BAD_ARGS", "--loader-port out of range", 2)
    if not (0 < args.loader_timeout <= 10):
        raise BenchError("BAD_ARGS", "--loader-timeout must be in (0, 10]", 2)
    client = PldmgrClient(args.host, args.pldmgr_port, args.io_timeout)
    # Plain probe stays a reachability check (exit 0 when pldmgr answers).
    # --require-ready is the strict gate and also rejects a running eboot.bin.
    deadline = time.monotonic() + args.io_timeout
    result = fetch_probe(
        client,
        args.loader_host,
        args.loader_port,
        args.loader_timeout,
        deadline_monotonic=deadline,
        clock_fn=time.monotonic,
    )
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(_human_probe(result))
    if args.require_ready:
        return 0 if result["ready"] else 1
    return 0 if result["pldmgr"]["version_ok"] else 1


def cmd_wait_ready(args: argparse.Namespace) -> int:
    _check_conn(args)
    if not (0 <= args.timeout <= 3600):
        raise BenchError("BAD_ARGS", "--timeout must be in [0, 3600]", 2)
    if not (0 < args.interval <= 60):
        raise BenchError("BAD_ARGS", "--interval must be in (0, 60]", 2)
    start_ms = resolve_start_ms(args, time.time() * 1000.0)
    client = PldmgrClient(args.host, args.pldmgr_port, args.io_timeout)
    wait = wait_ready(client, start_ms, args.timeout, args.interval)
    if args.log:
        append_row(
            args.log,
            run_row_from_wait(wait, args.label, args.mode, args.boot_id, args.run_id, args.notes),
        )
    if args.json:
        print(json.dumps(wait, indent=2, sort_keys=True))
    else:
        print(_human_wait(wait))
    return 0 if wait["ok"] else 1


def cmd_row(args: argparse.Namespace) -> int:
    processes_ok = {"yes": True, "no": False, "unknown": None}[args.processes_ok]
    row = make_run_row(
        label=args.label,
        mode=args.mode,
        result=args.result,
        start_utc=args.start_utc,
        boot_id=args.boot_id,
        attempts=args.attempts,
        pldmgr_first_ms=args.pldmgr_first_ms,
        stack_ready_ms=args.stack_ready_ms,
        total_ms=args.total_ms,
        pldmgr_version=args.pldmgr_version,
        processes_ok=processes_ok,
        autoload_state=args.autoload_state,
        autoload_outcomes=args.autoload_outcomes,
        notes=args.notes,
        run_id=args.run_id,
    )
    append_row(args.log, row)
    if args.json:
        print(json.dumps(row, indent=2, sort_keys=True, allow_nan=False))
    else:
        print(f"wrote {args.log}: {row['run_id']} {row['label']} {row['result']}")
    return 0


def cmd_summary(args: argparse.Namespace) -> int:
    rows = read_rows(args.log)
    summary = summarize_rows(rows, args.label, args.mode)
    if args.json:
        try:
            text = json.dumps(summary, indent=2, sort_keys=True, allow_nan=False)
        except ValueError as exc:
            raise BenchError(
                "BAD_LOG", f"summary contains a non-finite number: {exc}", 2
            ) from None
        print(text)
    else:
        print(_human_summary(summary))
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except BenchError as exc:
        print(f"ERROR: {exc.code}: {exc.message}", file=sys.stderr)
        return exc.exit_code
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
