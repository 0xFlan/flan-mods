#!/usr/bin/env python3.11
"""Unit tests for the offline rs_jb_bench host harness (no console/network)."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import threading
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from copy import deepcopy
from datetime import datetime
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[2] / "tools"
TOOL = TOOLS / "rs_jb_bench.py"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import elnino_autostart as ea  # noqa: E402


def load_tool():
    spec = importlib.util.spec_from_file_location("rs_jb_bench", TOOL)
    module = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(module)
    return module


rs = load_tool()


class FakeClient:
    host = "192.0.2.10"
    port = 8084
    timeout = 3.0

    def __init__(self, responses):
        self.responses = {
            key: (value if isinstance(value, BaseException) else deepcopy(value))
            for key, value in responses.items()
        }
        self.calls = []
        self.timeouts = []

    def _get(self, path, timeout=None):
        self.calls.append(path)
        self.timeouts.append((path, timeout))
        value = self.responses[path]
        if isinstance(value, Exception):
            raise value
        if callable(value):
            return value()
        return deepcopy(value)

    def get_text(self, path, timeout=None):
        return self._get(path, timeout)

    def get_json(self, path, timeout=None):
        return self._get(path, timeout)


def ready_responses():
    return {
        "/version": "0.6.6",
        "/processes_list": {
            "processes": [{"name": name, "pid": index + 1} for index, name in enumerate(rs.REQUIRED_PROCESSES)]
        },
        "/autoload_status": {
            "state": "done",
            "outcomes": "sss",
            "successful": 3,
            "failed": 0,
            "skipped": 0,
            "done": 5,
            "total": 5,
        },
        "/get_config": {
            "AUTOLOAD_ENABLED": True,
            "AUTO_BROWSER_OPEN": False,
            "AUTOLOAD_DELAY": 5,
            "AUTOLOAD_LIST": "local/kstuff,!65000,repo/shadowmountplus@e8cce5d1,!60000,local/ftpsrv",
            "OTHER": "ignored",
        },
        "/list_payloads": {
            "items": [
                {"slot": "local/kstuff"},
                {"slot": "repo/shadowmountplus@e8cce5d1"},
                {"slot": "local/ftpsrv"},
            ],
        },
    }


def probe_for(responses, **kwargs):
    return rs.fetch_probe(FakeClient(responses), **kwargs)


def run_cli(argv):
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = rs.main(argv)
    return code, out.getvalue(), err.getvalue()


class Response:
    def __init__(self, body):
        self.body = body
        self.read_args = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def read(self, amt=None):
        self.read_args.append(amt)
        if amt is None:
            return self.body
        return self.body[:amt]


class RsJbBenchTests(unittest.TestCase):
    def test_probe_ready_fields_and_endpoints(self):
        client = FakeClient(ready_responses())
        result = rs.fetch_probe(client)
        self.assertEqual(result["schema"], "rs-jb-probe/1")
        self.assertTrue(result["ok"])
        self.assertTrue(result["ready"])
        self.assertEqual(result["pldmgr"], {"version": "0.6.6", "version_ok": True})
        self.assertTrue(result["processes"]["ok"])
        self.assertEqual(result["processes"]["missing"], [])
        self.assertEqual(result["processes"]["unexpected"], [])
        self.assertEqual(set(result["processes"]["present"]), set(rs.REQUIRED_PROCESSES))
        self.assertTrue(result["autoload"]["ok"])
        self.assertEqual(result["autoload"]["state"], "done")
        self.assertEqual(result["autoload"]["outcomes"], "sss")
        self.assertEqual(result["autoload"]["successful"], 3)
        self.assertEqual(result["autoload"]["done"], 5)
        self.assertEqual(result["autoload"]["total"], 5)
        self.assertEqual(result["config"], {k: ready_responses()["/get_config"][k] for k in rs.CONFIG_KEYS})
        self.assertTrue(result["config_ok"])
        self.assertEqual(
            result["slots"],
            {
                "ok": True,
                "count": 3,
                "slots": ["local/kstuff", "repo/shadowmountplus@e8cce5d1", "local/ftpsrv"],
                "missing": [],
            },
        )
        self.assertFalse(result["loader"]["checked"])
        self.assertIsNone(result["loader"]["reachable"])
        self.assertEqual(result["errors"], [])
        self.assertEqual(
            client.calls,
            ["/version", "/processes_list", "/autoload_status", "/get_config", "/list_payloads"],
        )

    def test_probe_partial_failures_are_reported_not_ready(self):
        responses = ready_responses()
        responses["/version"] = "0.6.5"
        self.assertFalse(probe_for(responses)["ready"])

        responses = ready_responses()
        responses["/processes_list"] = {"processes": [{"name": "pldmgr.elf"}, {"name": "elfldr.elf"}]}
        result = probe_for(responses)
        self.assertFalse(result["ready"])
        self.assertEqual(result["processes"]["missing"], ["kstuff.elf", "shadowmountplus.elf", "ftpsrv.elf"])

        responses = ready_responses()
        responses["/autoload_status"] = {
            "state": "done", "outcomes": "ssf", "successful": 2, "failed": 1, "skipped": 0,
        }
        result = probe_for(responses)
        self.assertFalse(result["ready"])
        self.assertFalse(result["autoload"]["ok"])

        responses = ready_responses()
        responses["/autoload_status"] = {
            "state": "done", "outcomes": "sss", "successful": 3, "failed": 0, "skipped": 0,
            "done": 5, "total": 5,
        }
        self.assertTrue(probe_for(responses)["ready"])

        responses = ready_responses()
        responses["/autoload_status"] = {
            "state": "done", "outcomes": "sss", "successful": 3, "failed": 0, "skipped": 0,
        }
        self.assertFalse(probe_for(responses)["ready"])

        responses = ready_responses()
        responses["/autoload_status"] = {
            "state": "done", "outcomes": "sss", "successful": 3, "failed": 0, "skipped": 0,
            "done": 4, "total": 5,
        }
        self.assertFalse(probe_for(responses)["ready"])

        responses = ready_responses()
        responses["/get_config"] = rs.BenchError("UNREACHABLE", "down")
        responses["/list_payloads"] = rs.BenchError("HTTP_ERROR", "bad")
        result = probe_for(responses)
        self.assertFalse(result["ready"])
        self.assertEqual(result["config"], {})
        self.assertFalse(result["config_ok"])
        self.assertFalse(result["slots"]["ok"])
        self.assertEqual(len(result["errors"]), 2)
        self.assertIn("/get_config: UNREACHABLE", result["errors"][0])

        responses = ready_responses()
        responses["/get_config"]["AUTOLOAD_ENABLED"] = False
        result = probe_for(responses)
        self.assertFalse(result["ready"])
        self.assertFalse(result["config_ok"])

        responses = ready_responses()
        responses["/list_payloads"]["items"] = [{"slot": "local/kstuff"}, {"slot": "local/ftpsrv"}]
        result = probe_for(responses)
        self.assertFalse(result["ready"])
        self.assertEqual(result["slots"]["missing"], ["repo/shadowmountplus@e8cce5d1"])

        responses = ready_responses()
        responses["/processes_list"]["processes"].append({"name": "eboot.bin", "pid": 99})
        result = probe_for(responses)
        self.assertFalse(result["ok"])
        self.assertFalse(result["ready"])
        self.assertFalse(result["processes"]["ok"])
        self.assertEqual(result["processes"]["missing"], [])
        self.assertEqual(result["processes"]["unexpected"], ["eboot.bin"])
        self.assertIn("eboot.bin", result["processes"]["present"])

    def test_loader_probe_is_optional_and_not_a_failure(self):
        result = rs.fetch_probe(
            FakeClient(ready_responses()),
            loader_host="192.0.2.10",
            loader_port=9021,
            tcp_probe=lambda host, port, timeout: False,
        )
        self.assertTrue(result["ready"])
        self.assertTrue(result["loader"]["checked"])
        self.assertFalse(result["loader"]["reachable"])
        self.assertIn("not a failure", result["loader"]["note"])
        result2 = rs.fetch_probe(
            FakeClient(ready_responses()),
            loader_host="192.0.2.10",
            tcp_probe=lambda host, port, timeout: True,
        )
        self.assertTrue(result2["loader"]["reachable"])
        self.assertEqual(result2["loader"]["note"], "reachable")

    def test_pldmgr_client_sets_header_and_maps_errors(self):
        client = rs.PldmgrClient("192.0.2.10", 8084, 1.25)
        response = Response(b"0.6.6\n")
        with mock.patch.object(rs, "_open_url", return_value=response) as open_url:
            self.assertEqual(client.get_text("/version"), "0.6.6")
            request = open_url.call_args.args[0]
            headers = {key.lower(): value for key, value in request.header_items()}
            self.assertEqual(headers.get("x-pldmgr-request"), "1")
            self.assertEqual(request.full_url, "http://192.0.2.10:8084/version")
            self.assertEqual(open_url.call_args.args[1], 1.25)
            self.assertEqual(response.read_args, [rs.MAX_HTTP_BODY_BYTES + 1])

        with mock.patch.object(rs, "_open_url", return_value=Response(b'{"ok": true}')):
            self.assertEqual(client.get_json("/get_config"), {"ok": True})

        with mock.patch.object(rs, "_open_url", return_value=Response(b"not json")):
            with self.assertRaises(rs.BenchError) as cm:
                client.get_json("/get_config")
            self.assertEqual(cm.exception.code, "BAD_JSON")

        http_error = urllib.error.HTTPError("http://x/", 404, "Not Found", {}, io.BytesIO(b"missing"))
        with mock.patch.object(rs, "_open_url", side_effect=http_error):
            with self.assertRaises(rs.BenchError) as cm:
                client.get_text("/version")
            self.assertEqual(cm.exception.code, "HTTP_ERROR")

        with mock.patch.object(rs, "_open_url", side_effect=urllib.error.URLError("down")):
            with self.assertRaises(rs.BenchError) as cm:
                client.get_text("/version")
            self.assertEqual(cm.exception.code, "UNREACHABLE")

    def test_http_clients_reject_redirects_cap_bodies_and_keep_headers(self):
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return None

            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                seen.append(
                    (self.command, self.path, self.headers.get("X-PLDMGR-Request"))
                )
                if self.path in ("/version", "/set_config"):
                    self.send_response(302)
                    self.send_header("Location", "/second")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.path == "/second":
                    body = b"redirect-followed"
                else:
                    body = b"0.6.6\n"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = _handle
            do_POST = _handle

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            bench = rs.PldmgrClient("127.0.0.1", port, 2.0)
            with self.assertRaises(rs.BenchError) as cm:
                bench.get_text("/version")
            self.assertEqual(cm.exception.code, "HTTP_ERROR")
            self.assertIn("302", cm.exception.message)

            console = ea.Console("127.0.0.1", port, 2121, 2.0)
            with self.assertRaises(ea.ConsoleError) as cm2:
                console.post_bytes("/set_config", b"{}", "application/json")
            self.assertEqual(cm2.exception.code, "HTTP_ERROR")
            self.assertNotIn("/second", [path for _method, path, _header in seen])
            self.assertEqual(seen[-1], ("POST", "/set_config", "1"))

            # Normal requests still work after redirects were refused.
            self.assertEqual(bench.get_text("/ok"), "0.6.6")
            self.assertEqual(console.get_text("/ok"), "0.6.6")
            self.assertEqual(seen[-1], ("GET", "/ok", "1"))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

        big_response = Response(b"x" * (rs.MAX_HTTP_BODY_BYTES + 1))
        with mock.patch.object(rs, "_open_url", return_value=big_response):
            with self.assertRaises(rs.BenchError) as cm:
                rs.PldmgrClient("192.0.2.10").get_text("/big")
        self.assertEqual(cm.exception.code, "HTTP_TOO_LARGE")
        self.assertEqual(big_response.read_args, [rs.MAX_HTTP_BODY_BYTES + 1])

        ea_big = Response(b"x" * (ea.MAX_HTTP_BODY_BYTES + 1))
        with mock.patch.object(ea, "_open_url", return_value=ea_big):
            with self.assertRaises(ea.ConsoleError) as cm:
                ea.Console("192.0.2.10", 8084, 2121, 1.0).get_text("/big")
        self.assertEqual(cm.exception.code, "HTTP_TOO_LARGE")
        self.assertEqual(ea_big.read_args, [ea.MAX_HTTP_BODY_BYTES + 1])

    def test_http_error_body_reads_are_capped(self):
        class RecordingBytesIO(io.BytesIO):
            def __init__(self, data):
                super().__init__(data)
                self.read_args = []

            def read(self, size=-1):
                self.read_args.append(size)
                return super().read(size)

        bench_fp = RecordingBytesIO(b"e" * (rs.MAX_HTTP_ERROR_BYTES + 100))
        bench_error = urllib.error.HTTPError(
            "http://x/err", 500, "err", {}, bench_fp
        )
        with mock.patch.object(rs, "_open_url", side_effect=bench_error):
            with self.assertRaises(rs.BenchError) as cm:
                rs.PldmgrClient("192.0.2.10").get_text("/err")
        self.assertEqual(cm.exception.code, "HTTP_ERROR")
        self.assertEqual(bench_fp.read_args, [rs.MAX_HTTP_ERROR_BYTES + 1])
        self.assertLess(len(cm.exception.message), 400)

        ea_fp = RecordingBytesIO(b"e" * (ea.MAX_HTTP_ERROR_BYTES + 100))
        ea_error = urllib.error.HTTPError("http://x/err", 500, "err", {}, ea_fp)
        with mock.patch.object(ea, "_open_url", side_effect=ea_error):
            with self.assertRaises(ea.ConsoleError) as cm:
                ea.Console("192.0.2.10", 8084, 2121, 1.0).get_text("/err")
        self.assertEqual(cm.exception.code, "HTTP_ERROR")
        self.assertEqual(ea_fp.read_args, [ea.MAX_HTTP_ERROR_BYTES + 1])
        self.assertLess(len(cm.exception.message), 480)

    def test_wait_ready_polls_and_records_first_and_stack_times(self):
        responses_unreachable = {
            "/version": rs.BenchError("UNREACHABLE", "not up"),
            "/processes_list": rs.BenchError("UNREACHABLE", "not up"),
            "/autoload_status": rs.BenchError("UNREACHABLE", "not up"),
            "/get_config": rs.BenchError("UNREACHABLE", "not up"),
            "/list_payloads": rs.BenchError("UNREACHABLE", "not up"),
        }
        partial = ready_responses()
        partial["/processes_list"] = {"processes": [{"name": "pldmgr.elf"}]}
        ready = ready_responses()
        probes = [
            {"pldmgr": {"version": None, "version_ok": False}, "processes": {"ok": False, "missing": list(rs.REQUIRED_PROCESSES)}, "autoload": {"ok": False, "state": None, "outcomes": None}, "ready": False, "errors": ["UNREACHABLE"]},
            {"pldmgr": {"version": "0.6.6", "version_ok": True}, "processes": {"ok": False, "missing": ["kstuff.elf", "shadowmountplus.elf", "ftpsrv.elf", "elfldr.elf"]}, "autoload": {"ok": False, "state": None, "outcomes": None}, "ready": False, "errors": []},
            {
                "pldmgr": {"version": "0.6.6", "version_ok": True},
                "processes": {"ok": True, "missing": []},
                "autoload": {"ok": True, "state": "done", "outcomes": "sss"},
                "config_ok": True,
                "slots": {"ok": True, "missing": []},
                "ready": True,
                "errors": [],
            },
        ]
        for index, item in enumerate(probes):
            if index == 0:
                self.assertFalse(item["ready"])
        clock = {"t": 1000.0}
        sequence = list(probes)

        def sleep_fn(seconds):
            clock["t"] += seconds

        result = rs.wait_ready(
            None,
            start_ms=1000.0 * 1000.0,
            timeout_s=5.0,
            interval_s=0.5,
            now_fn=lambda: clock["t"],
            sleep_fn=sleep_fn,
            probe_fn=lambda client: sequence.pop(0),
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["state"], "ready")
        self.assertEqual(result["attempts"], 3)
        self.assertEqual(result["pldmgr_first_ms"], 500.0)
        self.assertEqual(result["stack_ready_ms"], 1000.0)
        self.assertEqual(result["elapsed_ms"], 1000.0)
        self.assertEqual(result["missing"], [])
        self.assertEqual(result["unexpected"], [])
        self.assertEqual(clock["t"], 1001.0)
        # Ensure the partial probe fixture was actually partial.
        self.assertFalse(probe_for(partial)["ready"])
        self.assertTrue(probe_for(ready)["ready"])

    def test_wait_ready_timeout_and_missing_list(self):
        failure_probe = {
            "pldmgr": {"version": None, "version_ok": False},
            "processes": {"ok": False, "missing": list(rs.REQUIRED_PROCESSES)},
            "autoload": {"ok": False, "state": None, "outcomes": None},
            "config_ok": False,
            "slots": {"ok": False, "missing": list(rs.REQUIRED_SLOTS)},
            "ready": False,
            "errors": ["UNREACHABLE"],
        }
        clock = {"t": 0.0}

        def sleep_fn(seconds):
            clock["t"] += seconds

        result = rs.wait_ready(
            None,
            start_ms=0.0,
            timeout_s=1.0,
            interval_s=0.25,
            now_fn=lambda: clock["t"],
            sleep_fn=sleep_fn,
            probe_fn=lambda client: failure_probe,
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["state"], "timeout")
        self.assertEqual(result["attempts"], 5)
        self.assertIsNone(result["pldmgr_first_ms"])
        self.assertIsNone(result["stack_ready_ms"])
        self.assertEqual(result["elapsed_ms"], 1000.0)
        self.assertIn("pldmgr.version", result["missing"])
        self.assertIn("autoload", result["missing"])
        self.assertIn("config", result["missing"])
        self.assertIn("slots", result["missing"])
        self.assertIn("ftpsrv.elf", result["missing"])
        self.assertEqual(result["unexpected"], [])
        self.assertEqual(result["errors"], ["UNREACHABLE"])

    def test_wait_ready_reports_unexpected_process_separately(self):
        probe = {
            "pldmgr": {"version": "0.6.6", "version_ok": True},
            "processes": {
                "ok": False,
                "missing": [],
                "unexpected": ["eboot.bin"],
            },
            "autoload": {"ok": True, "state": "done", "outcomes": "sss"},
            "config_ok": True,
            "slots": {"ok": True, "missing": []},
            "ready": False,
            "errors": [],
        }
        result = rs.wait_ready(
            None,
            start_ms=0.0,
            timeout_s=0.0,
            interval_s=0.25,
            now_fn=lambda: 0.0,
            sleep_fn=lambda _seconds: None,
            probe_fn=lambda _client: probe,
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["state"], "timeout")
        self.assertEqual(result["missing"], [])
        self.assertEqual(result["unexpected"], ["eboot.bin"])
        self.assertIn("unexpected=eboot.bin", rs._human_wait(result))

    def test_default_wait_timeout_covers_configured_sequence(self):
        self.assertEqual(rs.MIN_AUTOLOAD_SEQUENCE_S, 130.0)
        self.assertGreaterEqual(rs.DEFAULT_WAIT_TIMEOUT_S, rs.MIN_AUTOLOAD_SEQUENCE_S)
        self.assertEqual(rs.DEFAULT_WAIT_TIMEOUT_S, 180.0)
        args = rs.build_parser().parse_args(["wait-ready"])
        self.assertEqual(args.timeout, rs.DEFAULT_WAIT_TIMEOUT_S)

    def test_cmd_probe_whole_run_deadline_bounds_requests(self):
        clock = {"t": 0.0}

        class AdvancingClient(FakeClient):
            def _get(self, path, timeout=None):
                self.calls.append(path)
                self.timeouts.append((path, timeout))
                clock["t"] += 0.75
                return deepcopy(self.responses[path])

        client = AdvancingClient(ready_responses())
        with mock.patch.object(rs.time, "monotonic", side_effect=lambda: clock["t"]), \
                mock.patch.object(rs, "PldmgrClient", return_value=client):
            code, out, err = run_cli(["probe", "--json", "--io-timeout", "2"])
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertFalse(payload["ready"])
        self.assertEqual(
            client.calls,
            ["/version", "/processes_list", "/autoload_status"],
        )
        got_timeouts = [timeout for _path, timeout in client.timeouts]
        for got, expected in zip(got_timeouts, (2.0, 1.25, 0.5)):
            self.assertAlmostEqual(got, expected, places=3)
        self.assertTrue(any("/get_config: TIMEOUT" in item for item in payload["errors"]))
        self.assertTrue(any("/list_payloads: TIMEOUT" in item for item in payload["errors"]))

    def test_cli_probe_eboot_requires_ready_gate(self):
        responses = ready_responses()
        responses["/processes_list"]["processes"].append({"name": "eboot.bin", "pid": 99})
        client = FakeClient(responses)
        with mock.patch.object(rs, "PldmgrClient", return_value=client):
            code, out, err = run_cli(["probe", "--json"])
            self.assertEqual(code, 0, err)
            payload = json.loads(out)
            self.assertFalse(payload["ready"])
            self.assertEqual(payload["processes"]["unexpected"], ["eboot.bin"])

            code, out, err = run_cli(["probe", "--json", "--require-ready"])
            self.assertEqual(code, 1, err)
            payload = json.loads(out)
            self.assertFalse(payload["ready"])
            self.assertEqual(payload["processes"]["unexpected"], ["eboot.bin"])

    def test_probe_deadline_budget_caps_requests_and_skips_after_deadline(self):
        clock = {"t": 0.0}
        responses = ready_responses()

        class AdvancingClient(FakeClient):
            def _get(self, path, timeout=None):
                self.calls.append(path)
                self.timeouts.append((path, timeout))
                clock["t"] += 3.0
                value = self.responses[path]
                return deepcopy(value)

        client = AdvancingClient(responses)
        result = rs.fetch_probe(
            client,
            deadline_monotonic=10.0,
            clock_fn=lambda: clock["t"],
        )
        self.assertFalse(result["ready"])
        self.assertEqual(
            client.calls,
            ["/version", "/processes_list", "/autoload_status", "/get_config"],
        )
        got_timeouts = [timeout for _path, timeout in client.timeouts]
        for got, expected in zip(got_timeouts, (3.0, 3.0, 3.0, 1.0)):
            self.assertAlmostEqual(got, expected, places=3)
        self.assertTrue(any("/list_payloads: TIMEOUT" in item for item in result["errors"]))

    def test_wait_ready_bounds_slow_probe_to_remaining_time(self):
        clock = {"t": 0.0}

        class SlowClient(FakeClient):
            def _get(self, path, timeout=None):
                self.calls.append(path)
                self.timeouts.append((path, timeout))
                clock["t"] += float(timeout or 0.0)
                if path == "/version":
                    return "0.6.6"
                return deepcopy(ready_responses()[path])

        client = SlowClient(ready_responses())
        result = rs.wait_ready(
            client,
            start_ms=0.0,
            timeout_s=1.0,
            interval_s=0.25,
            now_fn=lambda: clock["t"],
            sleep_fn=lambda seconds: clock.__setitem__("t", clock["t"] + seconds),
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["state"], "timeout")
        self.assertEqual(result["attempts"], 1)
        self.assertAlmostEqual(result["elapsed_ms"], 1000.0, places=1)
        self.assertEqual(client.calls, ["/version"])
        self.assertAlmostEqual(client.timeouts[0][1], 1.0, places=3)

    def test_timestamp_parsing_and_start_resolution(self):
        iso = "2026-12-28T12:00:00Z"
        expected = datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp() * 1000.0
        self.assertEqual(rs.parse_timestamp_text(iso), expected)
        self.assertEqual(rs.parse_timestamp_text("1798372800000"), 1798372800000.0)
        for bad in (
            "", "not-a-time", "2026-12-28T12:00:00",
            "nan", "inf", "-inf", "1e309", "999999999999999999",
            "1969-12-31T23:59:59Z", "2100-01-01T00:00:00.001Z",
            "9999-12-31T23:59:59Z",
        ):
            with self.subTest(parse=bad):
                with self.assertRaises(rs.BenchError) as cm:
                    rs.parse_timestamp_text(bad)
                self.assertEqual(cm.exception.code, "BAD_TIMESTAMP")

        for bad in (
            float("nan"), float("inf"), float("-inf"),
            -1.0, 4102444800001.0, 1e300,
        ):
            with self.subTest(ms_to_utc=bad):
                with self.assertRaises(rs.BenchError) as cm:
                    rs.ms_to_utc(bad)
                self.assertEqual(cm.exception.code, "BAD_TIMESTAMP")
        self.assertEqual(rs.ms_to_utc(0.0), "1970-01-01T00:00:00Z")

        for bad in ("nan", "inf", "-inf", "1e309", "-1", "4102444800001"):
            args = rs.build_parser().parse_args(["wait-ready", f"--start-epoch-ms={bad}"])
            with self.subTest(start_epoch_ms=bad):
                with self.assertRaises(rs.BenchError) as cm:
                    rs.resolve_start_ms(args, 1.0)
                self.assertEqual(cm.exception.code, "BAD_TIMESTAMP")
        args = rs.build_parser().parse_args(
            ["wait-ready", "--start-epoch-ms", "1798372800000"]
        )
        self.assertEqual(rs.resolve_start_ms(args, 1.0), 1798372800000.0)

        with tempfile.TemporaryDirectory() as tmp:
            start_file = Path(tmp) / "start.txt"
            start_file.write_text(iso + "\n", encoding="utf-8")
            args = rs.build_parser().parse_args(["wait-ready", "--start-file", str(start_file)])
            self.assertEqual(rs.resolve_start_ms(args, 1.0), expected)
            for bad_text in ("bad", "nan", "inf", "999999999999999999"):
                start_file.write_text(bad_text, encoding="utf-8")
                args = rs.build_parser().parse_args(["wait-ready", "--start-file", str(start_file)])
                with self.subTest(start_file=bad_text):
                    with self.assertRaises(rs.BenchError) as cm:
                        rs.resolve_start_ms(args, 1.0)
                    self.assertEqual(cm.exception.code, "BAD_TIMESTAMP")
            args = rs.build_parser().parse_args(["wait-ready"])
            self.assertEqual(rs.resolve_start_ms(args, 1234.5), 1234.5)

    def test_row_schema_append_and_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "nested" / "runs.jsonl"
            row = rs.make_run_row(
                label="our-wrapper",
                mode="cold",
                result="ready",
                start_utc="2026-12-28T12:00:00Z",
                boot_id="boot-1",
                attempts=1,
                pldmgr_first_ms=1150.25,
                stack_ready_ms=65000.04,
                total_ms=65100,
                pldmgr_version="0.6.6",
                processes_ok=True,
                autoload_state="done",
                autoload_outcomes="sss",
                notes="ok",
                run_id="run-1",
            )
            rs.append_row(log, row)
            rs.append_row(log, rs.make_run_row(label="elnino-baseline", run_id="run-2"))
            text = log.read_text(encoding="utf-8")
            self.assertTrue(text.endswith("\n"))
            self.assertEqual(len(text.splitlines()), 2)
            rows = rs.read_rows(log)
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["schema"], "rs-jb-run/1")
            self.assertEqual(rows[0]["run_id"], "run-1")
            self.assertEqual(rows[0]["label"], "our-wrapper")
            self.assertEqual(rows[0]["start_utc"], "2026-12-28T12:00:00Z")
            self.assertEqual(rows[0]["pldmgr_first_ms"], 1150.2)
            self.assertEqual(rows[0]["stack_ready_ms"], 65000.0)
            self.assertTrue(rows[0]["processes_ok"])
            self.assertEqual(rows[0]["autoload_outcomes"], "sss")
            self.assertIn("recorded_utc", rows[0])
            self.assertEqual(rows[1]["label"], "elnino-baseline")

            with self.assertRaises(rs.BenchError) as cm:
                rs.make_run_row(label="x", attempts=-1)
            self.assertEqual(cm.exception.code, "BAD_ARGS")
            with self.assertRaises(rs.BenchError) as cm:
                rs.make_run_row(label="")
            self.assertEqual(cm.exception.code, "BAD_ARGS")

            for field in ("pldmgr_first_ms", "stack_ready_ms", "total_ms"):
                for bad in (float("nan"), float("inf"), float("-inf")):
                    with self.subTest(field=field, value=bad):
                        with self.assertRaises(rs.BenchError) as cm:
                            rs.make_run_row(label="x", **{field: bad})
                        self.assertEqual(cm.exception.code, "BAD_ARGS")

            bad_log = Path(tmp) / "bad.jsonl"
            bad_log.write_text("not json\n", encoding="utf-8")
            with self.assertRaises(rs.BenchError) as cm:
                rs.read_rows(bad_log)
            self.assertEqual(cm.exception.code, "BAD_LOG")
            for token in ("NaN", "Infinity", "-Infinity"):
                nonfinite_log = Path(tmp) / "nonfinite.jsonl"
                nonfinite_log.write_text(
                    '{"schema":"rs-jb-run/1","total_ms":%s}\n' % token,
                    encoding="utf-8",
                )
                with self.subTest(token=token):
                    with self.assertRaises(rs.BenchError) as cm:
                        rs.read_rows(nonfinite_log)
                    self.assertEqual(cm.exception.code, "BAD_LOG")
            with self.assertRaises(rs.BenchError) as cm:
                rs.read_rows(Path(tmp) / "missing.jsonl")
            self.assertEqual(cm.exception.code, "LOG_MISSING")

    def test_summary_counts_medians_worst_and_filters(self):
        rows = [
            rs.make_run_row(label="elnino-baseline", mode="cold", result="ready", pldmgr_first_ms=100, stack_ready_ms=900, run_id="b1"),
            rs.make_run_row(label="elnino-baseline", mode="cold", result="ready", pldmgr_first_ms=200, stack_ready_ms=1200, run_id="b2"),
            rs.make_run_row(label="elnino-baseline", mode="cold", result="timeout", stack_ready_ms=None, run_id="b3"),
            rs.make_run_row(label="our-wrapper", mode="cold", result="ready", pldmgr_first_ms=80, stack_ready_ms=500, run_id="w1"),
            rs.make_run_row(label="our-wrapper", mode="cold", result="ready", pldmgr_first_ms=100, stack_ready_ms=700, run_id="w2"),
            rs.make_run_row(label="our-wrapper", mode="cold", result="other", pldmgr_first_ms=300, run_id="w3"),
            rs.make_run_row(label="our-wrapper", mode="rest", result="ready", pldmgr_first_ms=50, stack_ready_ms=100, run_id="w4"),
        ]
        summary = rs.summarize_rows(rows)
        self.assertEqual(summary["schema"], "rs-jb-summary/1")
        self.assertEqual(summary["total_rows"], 7)
        self.assertEqual(len(summary["groups"]), 3)
        baseline = next(g for g in summary["groups"] if g["label"] == "elnino-baseline")
        self.assertEqual(baseline["runs"], 3)
        self.assertEqual(baseline["ready"], 2)
        self.assertEqual(baseline["timeout"], 1)
        self.assertEqual(baseline["other"], 0)
        self.assertEqual(baseline["pldmgr_first_ms"]["median"], 150.0)
        self.assertEqual(baseline["pldmgr_first_ms"]["worst"], 200.0)
        self.assertEqual(baseline["stack_ready_ms"]["median"], 1050.0)
        self.assertEqual(baseline["stack_ready_ms"]["worst"], 1200.0)
        wrapper_cold = next(g for g in summary["groups"] if g["label"] == "our-wrapper" and g["mode"] == "cold")
        self.assertEqual(wrapper_cold["runs"], 3)
        self.assertEqual(wrapper_cold["ready"], 2)
        self.assertEqual(wrapper_cold["other"], 1)
        self.assertEqual(wrapper_cold["pldmgr_first_ms"]["median"], 100.0)
        self.assertEqual(wrapper_cold["stack_ready_ms"]["median"], 600.0)
        filtered = rs.summarize_rows(rows, label="our-wrapper", mode="rest")
        self.assertEqual(filtered["total_rows"], 1)
        self.assertEqual(filtered["groups"][0]["label"], "our-wrapper")
        self.assertEqual(filtered["groups"][0]["mode"], "rest")
        empty = rs.summarize_rows(rows, label="nope")
        self.assertEqual(empty["total_rows"], 0)
        self.assertEqual(empty["groups"], [])

    def test_run_row_from_wait(self):
        wait = {
            "ok": False,
            "state": "timeout",
            "start_utc": "2026-12-28T12:00:00Z",
            "attempts": 4,
            "pldmgr_first_ms": None,
            "stack_ready_ms": None,
            "elapsed_ms": 400.0,
            "pldmgr_version": None,
            "processes_ok": False,
            "autoload_state": None,
            "autoload_outcomes": None,
            "errors": ["UNREACHABLE", "second"],
        }
        row = rs.run_row_from_wait(wait, "our-wrapper", "cold", boot_id="b1", run_id="r1")
        self.assertEqual(row["result"], "timeout")
        self.assertEqual(row["attempts"], 4)
        self.assertEqual(row["total_ms"], 400.0)
        self.assertIn("UNREACHABLE", row["notes"])
        self.assertEqual(row["boot_id"], "b1")

    def test_cli_row_summary_wait_and_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "runs.jsonl"
            code, out, err = run_cli(
                [
                    "row", "--log", str(log), "--label", "elnino-baseline", "--mode", "cold",
                    "--result", "ready", "--attempts", "1", "--pldmgr-first-ms", "1200.4",
                    "--stack-ready-ms", "65000", "--pldmgr-version", "0.6.6", "--processes-ok", "yes",
                    "--autoload-state", "done", "--autoload-outcomes", "sss", "--start-utc",
                    "2026-12-28T12:00:00Z", "--json",
                ]
            )
            self.assertEqual(code, 0, err)
            row = json.loads(out)
            self.assertEqual(row["label"], "elnino-baseline")
            self.assertEqual(row["pldmgr_first_ms"], 1200.4)
            self.assertEqual(row["processes_ok"], True)
            self.assertEqual(row["start_utc"], "2026-12-28T12:00:00Z")
            raw_line = log.read_text(encoding="utf-8").splitlines()[0]

            def reject_json_constant(token):
                raise ValueError(f"unexpected JSON constant: {token}")

            strict_row = json.loads(raw_line, parse_constant=reject_json_constant)
            self.assertEqual(strict_row["label"], "elnino-baseline")

            code, out, err = run_cli(["summary", "--log", str(log), "--json"])
            self.assertEqual(code, 0, err)
            summary = json.loads(out)
            self.assertEqual(summary["total_rows"], 1)
            self.assertEqual(summary["groups"][0]["ready"], 1)

            code, out, err = run_cli(["summary", "--log", str(log)])
            self.assertEqual(code, 0, err)
            self.assertIn("elnino-baseline", out)

            code, _, err = run_cli(["summary", "--log", str(Path(tmp) / "missing.jsonl")])
            self.assertEqual(code, 2)
            self.assertIn("LOG_MISSING", err)

            for bad_start in ("bad", "9999-12-31T23:59:59Z", "1969-12-31T23:59:59Z"):
                code, _, err = run_cli(
                    ["row", "--log", str(log), "--label", "x", "--start-utc", bad_start]
                )
                self.assertEqual(code, 2, bad_start)
                self.assertIn("BAD_TIMESTAMP", err)

            for value in ("nan", "inf", "-inf", "1e309"):
                code, _, err = run_cli(["wait-ready", f"--start-epoch-ms={value}"])
                self.assertEqual(code, 2, value)
                self.assertIn("BAD_TIMESTAMP", err)

            weird = Path(tmp) / "weird.jsonl"
            with mock.patch.object(
                rs,
                "read_rows",
                return_value=[{
                    "label": "x",
                    "mode": "cold",
                    "result": "ready",
                    "total_ms": float("nan"),
                }],
            ):
                code, _, err = run_cli(["summary", "--log", str(weird), "--json"])
            self.assertEqual(code, 2)
            self.assertIn("BAD_LOG", err)

            for flag in ("--pldmgr-first-ms", "--stack-ready-ms", "--total-ms"):
                for value in ("nan", "inf", "-inf"):
                    bad_timing_log = Path(tmp) / "bad-timing.jsonl"
                    if bad_timing_log.exists():
                        bad_timing_log.unlink()
                    code, _, err = run_cli(
                        ["row", "--log", str(bad_timing_log), "--label", "x", f"{flag}={value}"]
                    )
                    self.assertEqual(code, 2, f"{flag}={value}")
                    self.assertIn("BAD_ARGS", err)
                    self.assertFalse(
                        bad_timing_log.exists(), f"{flag}={value} wrote a JSONL row"
                    )

            code, _, err = run_cli(["probe", "--pldmgr-port", "0"])
            self.assertEqual(code, 2)
            self.assertIn("BAD_ARGS", err)

            # Mock the console client so probe/wait-ready CLI paths do not touch the network.
            ready_client = FakeClient(ready_responses())
            with mock.patch.object(rs, "PldmgrClient", return_value=ready_client):
                code, out, err = run_cli(["probe", "--json"])
                self.assertEqual(code, 0, err)
                payload = json.loads(out)
                self.assertTrue(payload["ready"])
                self.assertEqual(payload["pldmgr"]["version"], "0.6.6")

                partial = ready_responses()
                partial["/processes_list"] = {"processes": [{"name": "pldmgr.elf"}]}
                partial_client = FakeClient(partial)
                with mock.patch.object(rs, "PldmgrClient", return_value=partial_client):
                    code, out, err = run_cli(["probe", "--json"])
                    self.assertEqual(code, 0, err)
                    self.assertFalse(json.loads(out)["ready"])
                    code, out, err = run_cli(["probe", "--json", "--require-ready"])
                    self.assertEqual(code, 1, err)
                    self.assertFalse(json.loads(out)["ready"])

                code, out, err = run_cli(["status"])
                self.assertEqual(code, 0, err)
                self.assertIn("ready: yes", out)

                wait_log = Path(tmp) / "wait.jsonl"
                code, out, err = run_cli(
                    [
                        "wait-ready", "--timeout", "0", "--start-utc", "2026-12-28T12:00:00Z",
                        "--label", "our-wrapper", "--mode", "cold", "--log", str(wait_log), "--json",
                    ]
                )
                self.assertEqual(code, 0, err)
                wait = json.loads(out)
                self.assertTrue(wait["ok"])
                self.assertEqual(wait["attempts"], 1)
                self.assertEqual(len(rs.read_rows(wait_log)), 1)
                self.assertEqual(rs.read_rows(wait_log)[0]["result"], "ready")


if __name__ == "__main__":
    unittest.main()
