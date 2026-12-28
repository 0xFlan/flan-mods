#!/usr/bin/env python3
"""Host checks for the RS 14.42 offline tile installer fork.

No console, network, SDK, or wrapper edit is needed. Tests cover source pins,
licenses, wrapper allow-list staging, firmware gate syntax/behavior, and
out-of-tree build script shape.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
AUTO = ROOT / "xom" / "jailbreak-1442" / "autoloader"
BUILD_PAGE = AUTO / "tools" / "build_elnino_page.py"
REQUIRED_FILES = (
    "index.html",
    "styles.css",
    "project-logo.png",
    "elfldr.elf",
    "src/main.js",
    "src/core.js",
    "src/rs_handoff.js",
    "src/firmware/supported.js",
    "src/firmware/impl.js",
    "src/firmware/offsets/14.42.js",
    "src/firmware/calibration/14.42.js",
    "src/webkit/arw.js",
    "src/webkit/fontranges-entry.js",
    "src/native/boot.fast.js",
    "src/native/boot.original.js",
    "src/poc/payload.js",
    "src/native/rop.js",
    "src/native/call.js",
    "src/native/arena.js",
    "src/userland.js",
)
AUTOLOAD_SIZE = 2961104
AUTOLOAD_SHA256 = "33a76cb08647876d16524e0bae8253b90e507b45f159bb41dd7e894885851529"
UA_RE = r"(?:^|[^0-9A-Za-z_])PlayStation 5\/14\.42(?![0-9A-Za-z_]|\.\d)"


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def make_fake_frontend(base: Path) -> Path:
    frontend = base / "wrapper"
    for relative in REQUIRED_FILES:
        target = frontend / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if relative == "index.html":
            target.write_text("<!doctype html><title>Fake Wrapper</title><p>ok</p>", encoding="utf-8")
        elif relative == "elfldr.elf":
            target.write_bytes(b"\x7fELF" + b"\x00" * 28)
        elif relative == "project-logo.png":
            target.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 8)
        else:
            target.write_text(f"// fixture {relative}\n", encoding="utf-8")
    # Files that must never enter the cached AppCache page.
    for relative in (
        "VENDOR.md",
        "NOTICE.md",
        "payloads/pldmgr_v0.6.6.elf",
        "src/native/boot.js",
        "src/firmware/offsets/14.40.js",
        "src/firmware/calibration/14.40.js",
    ):
        target = frontend / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("not staged\n", encoding="utf-8")
    return frontend


def extract_c_function(text: str, signature: str) -> str:
    """Extract one C function by brace matching for host behavioral tests."""
    start = text.index(signature)
    brace = text.index("{", start)
    depth = 0
    for index in range(brace, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[start:index + 1]
    raise AssertionError(f"unterminated C function: {signature}")


def host_cc() -> str | None:
    for candidate in (shutil.which("cc"), shutil.which("clang"), "/usr/bin/cc"):
        if candidate and Path(candidate).is_file():
            return candidate
    return None


def find_bun() -> str | None:
    for candidate in (
        os.environ.get("BUN"),
        shutil.which("bun"),
        "/opt/homebrew/bin/bun",
    ):
        if candidate and Path(candidate).is_file():
            return candidate
    return None


class AutoloaderSourceTests(unittest.TestCase):
    def test_payload_pin_and_elf_magic(self):
        payload = AUTO / "payloads" / "autoload.elf"
        data = payload.read_bytes()
        self.assertEqual(len(data), AUTOLOAD_SIZE)
        self.assertEqual(hashlib.sha256(data).hexdigest(), AUTOLOAD_SHA256)
        self.assertEqual(data[:4], b"\x7fELF")

    def test_licenses_notices_and_no_secrets(self):
        for relative in (
            "LICENSE",
            "NOTICE.md",
            "VENDOR.md",
            "third_party/ps5-webkit-remote-loader/LICENSE",
            "third_party/ps5-webkit-remote-loader/installer/LICENSE",
            "third_party/ps5-webkit-remote-loader/installer/common/inflate.h",
        ):
            self.assertTrue((AUTO / relative).is_file(), relative)
        self.assertIn("GNU GENERAL PUBLIC LICENSE", read(AUTO / "LICENSE"))
        self.assertIn("fed5eaa54d8d05d6d1c15aa203e8e21173b6a219", read(AUTO / "VENDOR.md"))
        self.assertIn(AUTOLOAD_SHA256, read(AUTO / "NOTICE.md"))
        names = [p.name for p in AUTO.rglob("*")]
        forbidden = (".git", "localhost.pem", "id_rsa", "id_ed25519", "evidence")
        for name in names:
            self.assertNotIn(name, forbidden, name)
        self.assertFalse((AUTO / "frontend" / "elnino").exists())
        self.assertFalse((AUTO / "build").exists())

    def test_staging_script_uses_sibling_wrapper_and_allowlist(self):
        text = read(BUILD_PAGE)
        self.assertIn('os.path.join(REPO_ROOT, "..", "el_nino")', text)
        self.assertIn('"src/rs_handoff.js"', text)
        self.assertIn('"src/firmware/offsets/14.42.js"', text)
        self.assertIn('"src/firmware/calibration/14.42.js"', text)
        self.assertIn('"src/native/boot.fast.js"', text)
        self.assertIn('"src/native/boot.original.js"', text)
        self.assertIn('"src/poc/payload.js"', text)
        self.assertIn('"src/native/rop.js"', text)
        self.assertIn('"src/native/call.js"', text)
        self.assertIn('"src/native/arena.js"', text)
        self.assertIn('"src/userland.js"', text)
        required_block = text.split("REQUIRED_FILES = (", 1)[1].split(")\n", 1)[0]
        for forbidden in (
            "src/native/boot.fast.min.js",
            "src/native/boot.js",
            "frontend",
            "payloads/pldmgr_v0.6.6.elf",
        ):
            self.assertNotIn(f'"{forbidden}"', required_block)

    def test_makefile_uses_wrapper_and_sdk_override(self):
        text = read(AUTO / "Makefile")
        self.assertIn("FRONTEND_DIR ?= $(abspath $(CURDIR)/../el_nino)", text)
        self.assertIn('--frontend-dir "$(FRONTEND_DIR)"', text)
        self.assertIn("SDK ?= /tmp/ps5-sdk-nxg-build", text)
        self.assertIn("MHD_PREFIX ?=", text)
        self.assertIn("BUILD_TYPE=$(BUILD_TYPE) $(PYTHON) tools/gen_version.py --print", text)
        self.assertIn("-Wl,--build-id=none", text)
        self.assertIn("SOURCE_DATE_EPOCH ?= 1798443798", text)
        self.assertNotIn("/opt/ps5-payload-sdk", text)
        self.assertNotIn("frontend/elnino", text)

    def test_firmware_version_is_bumped_for_appcache(self):
        text = read(AUTO / "include" / "wkali.h")
        self.assertIn('#define WKAL_VERSION "1.0.7-rs1"', text)
        self.assertIn('#define WKAL_TITLE_ID "ELNA00001"', text)
        self.assertIn("#define WKALI_PORT 18183", text)
        param = read(AUTO / "assets" / "param.json.template")
        self.assertIn('"titleName": "ElNino eymenhuda\'s Fork v1.0.7"', param)
        self.assertIn('"deeplinkUri": "http://127.0.0.1:18183/app/index.html"', param)

    def test_embedded_autoload_writes_both_paths(self):
        text = read(AUTO / "src" / "main.c")
        for needle in (
            '"/data"',
            '"/data/elnino_autoloader"',
            '"/data/elnino_autoloader/autoload.elf"',
            '"/data/rs"',
            '"/data/rs/payloads"',
            '"/data/rs/payloads/autoload.elf"',
            '"/data/rs/payloads/tile-version"',
            "ensure_dir(data_dir)",
            "ensure_dir(legacy_dir)",
            "ensure_dir(rs_dir)",
            "ensure_dir(rs_payloads_dir)",
            "write_atomic_file(legacy_path, data, size)",
            "write_atomic_file(rs_path, data, size)",
            "write_atomic_file(tile_marker_path",
            "tile_marker_text[] = \"1.0.7-rs1\\n\"",
        ):
            self.assertIn(needle, text, needle)
        # Embedded write path must remain userland-only and must not call kernel helpers.
        for forbidden in (
            "kernel_copyin",
            "kernel_copyout",
            "kernel_mprotect",
            "kernel_set_ucred",
            "kernel_get_proc",
            "mprotect(",
            "mdbg_",
            "nptxo",
        ):
            self.assertNotIn(forbidden, text, forbidden)

    def test_embedded_write_is_checked_hardened_and_marker_after_install(self):
        main_text = read(AUTO / "src" / "main.c")
        server_text = read(AUTO / "src" / "http_server.c")
        self.assertNotIn("(void)write_embedded_autoload();", main_text)
        self.assertIn("if (write_embedded_autoload() != 0)", main_text)
        self.assertIn("return EXIT_FAILURE;", main_text)
        for needle in (
            "lstat(path, &st)",
            "S_ISDIR(st.st_mode)",
            "O_NOFOLLOW",
            "O_EXCL",
            "fsync(fd)",
            "verify_file(tmp, data, size)",
            "rename(tmp, path)",
            "verify_file(path, data, size)",
            "(void)unlink(tile_marker_path);",
        ):
            self.assertIn(needle, main_text, needle)
        # Startup removes any stale marker but must not write a new one.
        startup_start = main_text.index("static int write_embedded_autoload(void)")
        startup_end = main_text.index("static pid_t find_pid", startup_start)
        startup_body = main_text[startup_start:startup_end]
        self.assertIn("(void)unlink(tile_marker_path);", startup_body)
        self.assertNotIn("write_atomic_file(tile_marker_path", startup_body)
        # The marker helper writes the exact bytes with the safe atomic helper.
        helper_start = main_text.index("int installer_write_tile_marker(void)")
        helper_body = main_text[helper_start:startup_start]
        self.assertIn("write_atomic_file(tile_marker_path", helper_body)
        self.assertIn("sizeof(tile_marker_text) - 1", helper_body)
        self.assertIn('tile_marker_text[] = "1.0.7-rs1\\n"', main_text)
        # /install must install the app first, then write the marker; only both
        # success set completion/running flags. A marker failure keeps the server up.
        install_start = server_text.index("if (strcmp(url, ROUTE_INSTALL) == 0)")
        install_end = server_text.index("} else if (strcmp(url, ROUTE_EXIT) == 0)", install_start)
        install_block = server_text[install_start:install_end]
        app_call = install_block.index("installer_install_app_if_needed()")
        marker_call = install_block.index("installer_write_tile_marker()")
        self.assertLess(app_call, marker_call)
        self.assertIn("if (install_err == 0)", install_block)
        self.assertIn("install_err == 0 && marker_err == 0", install_block)
        success_start = install_block.index("if (install_err == 0 && marker_err == 0)")
        success_end = install_block.index("else {", success_start)
        success_block = install_block[success_start:success_end]
        self.assertIn("atomic_store(&install_completed, 1);", success_block)
        self.assertIn("atomic_store(&http_keep_running, 0);", success_block)
        failure_block = install_block[success_end:]
        self.assertNotIn("atomic_store(&install_completed, 1);", failure_block)
        self.assertIn("MHD_HTTP_INTERNAL_SERVER_ERROR", failure_block)
        self.assertIn("Staying up", failure_block)

    def test_registration_marker_and_install_retry_behavior(self):
        config = read(AUTO / "include" / "installer_config.h")
        app = read(AUTO / "third_party" / "ps5-webkit-remote-loader" / "installer" / "common" / "app_installer.c")
        page = read(AUTO / "frontend" / "installer-page" / "index.html")
        self.assertIn('INSTALLER_REGISTERED_MARKER "/data/rs/payloads/app-registered"', config)
        for needle in (
            "marker_file_matches",
            "registered_marker_ok",
            "invalidate_registered_marker",
            "registered_marker_tmp_seq",
            "atomic_fetch_add(&registered_marker_tmp_seq, 1u)",
            "app_registration_needed(update_needed, marker_valid)",
            "write_registered_marker()",
            "if (write_registered_marker() != 0)",
        ):
            self.assertIn(needle, app, needle)
        self.assertNotIn("if (!update_needed)", app)
        marker_check = app.index("int marker_valid = registered_marker_ok();")
        early_return = app.index("return 0; /* Installed, registered, and up to date */")
        init_call = app.index("if ((err = sceAppInstUtilInitialize()))")
        invalidate_call = app.index("if (update_needed && invalidate_registered_marker() != 0)")
        param_write = app.index("if (install_file(param_path")
        install_call = app.index("if ((err = install_app(title_id")
        marker_write = app.index("if (write_registered_marker() != 0)")
        self.assertLess(marker_check, early_return)
        self.assertLess(init_call, invalidate_call)
        self.assertLess(invalidate_call, param_write, "old marker must be removed before app files change")
        self.assertLess(invalidate_call, install_call)
        self.assertLess(install_call, marker_write, "registration marker must follow install_app success")
        writer_start = app.index("static int write_registered_marker(void)")
        invalidate_start = app.index("static int invalidate_registered_marker(void)", writer_start)
        writer_block = app[writer_start:invalidate_start]
        open_pos = writer_block.index("open(tmp")
        self.assertNotIn("unlink(tmp)", writer_block[:open_pos])
        self.assertIn("marker_file_matches(INSTALLER_REGISTERED_MARKER)", writer_block)
        self.assertIn("fail(error.message, false)", page)

        cc = host_cc()
        if not cc:
            self.skipTest("host C compiler not available")
        helper = extract_c_function(app, "static int app_registration_needed(")
        harness = f"""
#include <stdio.h>
{helper}
int main(void) {{
    if (app_registration_needed(0, 0) != 1) return 1; /* files match, marker missing: retry */
    if (app_registration_needed(1, 0) != 1) return 2;
    if (app_registration_needed(1, 1) != 1) return 3;
    if (app_registration_needed(0, 1) != 0) return 4;
    puts("registration retry cases ok");
    return 0;
}}
"""
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "retry_test.c"
            binary = Path(tmp) / "retry_test"
            source.write_text(harness, encoding="utf-8")
            run = subprocess.run(
                [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", str(source), "-o", str(binary)],
                capture_output=True, text=True,
            )
            self.assertEqual(run.returncode, 0, run.stderr)
            run = subprocess.run([str(binary)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
            self.assertIn("registration retry cases ok", run.stdout)

    def test_failed_update_invalidates_marker_and_forces_retry(self):
        app = read(AUTO / "third_party" / "ps5-webkit-remote-loader" / "installer" / "common" / "app_installer.c")
        cc = host_cc()
        if not cc:
            self.skipTest("host C compiler not available")
        with tempfile.TemporaryDirectory() as tmp:
            marker_path = (Path(tmp) / "app-registered").as_posix()
            functions = "\n\n".join(
                extract_c_function(app, signature)
                for signature in (
                    "static int marker_parent_dir(",
                    "static int marker_file_matches(",
                    "static int write_registered_marker(void)",
                    "static int invalidate_registered_marker(void)",
                    "static int app_registration_needed(",
                )
            )
            harness = f"""
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#define INSTALLER_TITLE_ID "ELNA00001"
#define INSTALLER_LOG_PREFIX "[test]"
#define INSTALLER_REGISTERED_MARKER "{marker_path}"
static const char registered_marker_text[] = INSTALLER_TITLE_ID "\\n";
static atomic_uint registered_marker_tmp_seq = 0;
static void installer_log(const char *fmt, ...) {{ (void)fmt; }}
static int mkdir_p(const char *path, mode_t mode) {{ (void)path; (void)mode; return 0; }}
{functions}
int main(void) {{
    /* A previous successful install left a valid registration marker. */
    if (write_registered_marker() != 0) return 10;
    if (!marker_file_matches(INSTALLER_REGISTERED_MARKER)) return 11;
    /* Update is needed, but install_app() fails after files change. The old
     * marker must be invalidated before that attempt, so a retry with now
     * matching files cannot skip install_app(). */
    if (invalidate_registered_marker() != 0) return 12;
    if (marker_file_matches(INSTALLER_REGISTERED_MARKER)) return 13;
    if (!app_registration_needed(0, marker_file_matches(INSTALLER_REGISTERED_MARKER))) return 14;
    /* Successful retry writes the marker again. */
    if (write_registered_marker() != 0) return 15;
    if (!marker_file_matches(INSTALLER_REGISTERED_MARKER)) return 16;
    if (app_registration_needed(0, marker_file_matches(INSTALLER_REGISTERED_MARKER))) return 17;
    puts("failed-update retry marker behavior ok");
    return 0;
}}
"""
            source = Path(tmp) / "failed_update_test.c"
            binary = Path(tmp) / "failed_update_test"
            source.write_text(harness, encoding="utf-8")
            run = subprocess.run(
                [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", str(source), "-o", str(binary)],
                capture_output=True, text=True,
            )
            self.assertEqual(run.returncode, 0, run.stderr)
            run = subprocess.run([str(binary)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
            self.assertIn("failed-update retry marker behavior ok", run.stdout)

    def test_loopback_bind_unique_temps_and_install_serialization(self):
        main_text = read(AUTO / "src" / "main.c")
        server = read(AUTO / "src" / "http_server.c")
        for needle in (
            "#include <arpa/inet.h>",
            "MHD_OPTION_SOCK_ADDR_LEN",
            "INADDR_LOOPBACK",
            "(socklen_t)sizeof(loopback_addr)",
            "loopback_addr.sin_len = (uint8_t)sizeof(loopback_addr);",
            "static atomic_uint tmp_seq = 0;",
            "atomic_fetch_add(&tmp_seq, 1u)",
            '"%s.tmp.%ld.%u"',
        ):
            self.assertIn(needle, main_text, needle)
        self.assertLess(
            main_text.index("loopback_addr.sin_len = (uint8_t)sizeof(loopback_addr);"),
            main_text.index("daemon = MHD_start_daemon"),
            "sin_len must be set before MHD_start_daemon",
        )
        self.assertNotIn("INADDR_ANY", main_text)
        self.assertNotIn("0.0.0.0", main_text)
        writer_start = main_text.index("static int write_atomic_file")
        open_pos = main_text.index("open(tmp", writer_start)
        self.assertNotIn("unlink(tmp)", main_text[writer_start:open_pos])
        for needle in (
            "atomic_exchange(&install_in_progress, 1)",
            "atomic_store(&install_in_progress, 0)",
            "MHD_HTTP_CONFLICT",
            "409 Install already in progress",
        ):
            self.assertIn(needle, server, needle)

    def test_find_pid_is_bounds_checked(self):
        text = read(AUTO / "src" / "main.c")
        for needle in (
            "comm_offset = 447u",
            "comm_bytes = 20u",
            "min_struct_size = comm_offset + comm_bytes",
            "offset + min_struct_size <= buf_size",
            "(size_t)ki_structsize > buf_size - offset",
            "strnlen(ki_comm, comm_bytes)",
            "name_len < comm_bytes",
        ):
            self.assertIn(needle, text, needle)
        self.assertNotIn("ki_tdname", text)
        self.assertNotIn("tdname_offset", text)

    def test_http_mutations_require_post_action_and_same_origin(self):
        server = read(AUTO / "src" / "http_server.c")
        page = read(AUTO / "frontend" / "installer-page" / "index.html")
        self.assertNotIn("Access-Control-Allow-Origin", server)
        self.assertNotIn("CORS_ORIGIN", server)
        self.assertNotIn("add_cors_headers", server)
        for needle in (
            "action_request_allowed",
            'strcmp(method, "POST") != 0',
            '"X-WKAL-Action"',
            "ACTION_HEADER_VALUE",
            "INSTALLER_ORIGIN",
            "INSTALLER_REFERER_PREFIX",
            "MHD_HTTP_METHOD_NOT_ALLOWED",
            "is_action_route(url)",
        ):
            self.assertIn(needle, server, needle)
        for route in ("/install", "/clear-webkit-data", "/exit"):
            self.assertIn(
                f"fetch('{route}', {{ method: 'POST', headers: {{ 'X-WKAL-Action': '1' }} }})",
                page,
                route,
            )
            self.assertNotIn(f"fetch('{route}')", page, route)
        self.assertNotIn("actionSuffix", page)
        self.assertNotIn("previewOk", page)


class AutoloaderStagingTests(unittest.TestCase):
    def test_check_reports_ok_and_missing_handoff(self):
        with tempfile.TemporaryDirectory() as tmp:
            frontend = make_fake_frontend(Path(tmp))
            run = subprocess.run(
                [sys.executable, str(BUILD_PAGE), "--frontend-dir", str(frontend), "--check"],
                cwd=AUTO, capture_output=True, text=True,
            )
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn("OK: 20 wrapper files", run.stdout)

            (frontend / "src" / "rs_handoff.js").unlink()
            run = subprocess.run(
                [sys.executable, str(BUILD_PAGE), "--frontend-dir", str(frontend), "--check"],
                cwd=AUTO, capture_output=True, text=True,
            )
            self.assertNotEqual(run.returncode, 0)
            self.assertIn("src/rs_handoff.js", run.stderr)

    def test_stage_copies_only_allowlist_byte_identical(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            frontend = make_fake_frontend(base)
            output = base / "stage" / "autoloader"
            run = subprocess.run(
                [
                    sys.executable, str(BUILD_PAGE),
                    "--frontend-dir", str(frontend),
                    "--output-dir", str(output),
                    "--version", "1.0.7-rs1",
                    "--build-time", "2026-12-28 00:00:00 UTC",
                ],
                cwd=AUTO, capture_output=True, text=True,
            )
            self.assertEqual(run.returncode, 0, run.stderr)
            staged = sorted(
                str(path.relative_to(output)).replace(os.sep, "/")
                for path in output.rglob("*") if path.is_file()
            )
            self.assertEqual(staged, sorted(REQUIRED_FILES))
            self.assertEqual(len(staged), 20)
            for relative in REQUIRED_FILES:
                self.assertEqual(
                    (output / relative).read_bytes(),
                    (frontend / relative).read_bytes(),
                    relative,
                )
            # Source wrapper must not be modified.
            self.assertEqual(
                read(frontend / "index.html"),
                "<!doctype html><title>Fake Wrapper</title><p>ok</p>",
            )


class AutoloaderLiveBuildTests(unittest.TestCase):
    """Checks for the local out-of-tree installer build when it exists."""

    BUILD_DIR = ROOT / "build" / "jailbreak-1442" / "autoloader"
    ELF = BUILD_DIR / "rs-elnino-autoloader.elf"
    STAGED = BUILD_DIR / "src" / "build" / "autoloader"
    FRONTEND = ROOT / "xom" / "jailbreak-1442" / "el_nino"

    def setUp(self):
        if not self.ELF.is_file():
            self.skipTest("local installer build output is absent")

    def test_live_build_staged_hashes_match_current_wrapper(self):
        lines = read(self.BUILD_DIR / "frontend-staged-sha256.txt").splitlines()
        recorded = {}
        for line in lines:
            digest, rel = line.split(None, 1)
            rel = rel.strip()
            self.assertTrue(rel.startswith("./"), rel)
            recorded[rel[2:]] = digest
        self.assertEqual(sorted(recorded), sorted(REQUIRED_FILES))
        self.assertEqual(len(recorded), 20)
        for relative in REQUIRED_FILES:
            source = self.FRONTEND / relative
            staged = self.STAGED / relative
            self.assertTrue(staged.is_file(), relative)
            self.assertEqual(staged.read_bytes(), source.read_bytes(), relative)
            self.assertEqual(
                hashlib.sha256(source.read_bytes()).hexdigest(),
                recorded[relative],
                relative,
            )
            self.assertEqual(
                hashlib.sha256(staged.read_bytes()).hexdigest(),
                recorded[relative],
                relative,
            )
        info = read(self.BUILD_DIR / "build-info.txt")
        self.assertIn("staged_files=20", info)

    def test_live_build_elf_and_no_plaintext_telemetry(self):
        data = self.ELF.read_bytes()
        self.assertEqual(data[:4], b"\x7fELF")
        digest = hashlib.sha256(data).hexdigest()
        sidecar = read(self.BUILD_DIR / "rs-elnino-autoloader.elf.sha256").split()
        self.assertEqual(sidecar[0], digest)
        self.assertIn(digest, read(AUTO / "VENDOR.md"))
        for needle in (b"breadjs.github.io", b"raw.githubusercontent.com", b"/beacon/", b"sendBeacon"):
            self.assertNotIn(needle, data, needle.decode("ascii"))
        for relative in REQUIRED_FILES:
            if relative.endswith((".html", ".js", ".css")):
                text = (self.FRONTEND / relative).read_text(encoding="utf-8")
                for needle in ("breadjs.github.io", "raw.githubusercontent.com", "/beacon/", "sendBeacon"):
                    self.assertNotIn(needle, text, f"{relative}: {needle}")


class AutoloaderFirmwareGateTests(unittest.TestCase):
    def test_static_exact_1442_gates(self):
        installer = read(AUTO / "frontend" / "installer-page" / "index.html")
        pointer = read(AUTO / "frontend" / "pointer" / "index.html")
        server = read(AUTO / "src" / "http_server.c")
        self.assertIn(UA_RE, installer)
        self.assertIn(UA_RE, pointer)
        self.assertIn("var unsupported = !uaExact;", installer)
        self.assertNotIn("fw >= 14.00", installer)
        self.assertNotIn("fw <= 14.42", installer)
        self.assertIn("if (!uaExact)", pointer)
        self.assertNotIn("previewOk", installer)
        self.assertNotIn("previewOk", pointer)
        self.assertNotIn("fwArg", installer)
        self.assertNotIn("fwArg", pointer)
        self.assertNotIn("?fw=", installer)
        self.assertNotIn("?fw=", pointer)
        self.assertIn("exact_ps5_1442_token", server)
        self.assertNotIn("firmware_values_supported", server)
        self.assertNotIn("?fw=", server)
        self.assertNotIn("fw_arg", server)
        self.assertNotIn("MHD_GET_ARGUMENT_KIND, \"fw\"", server)
        self.assertIn("return strcmp(url, ROUTE_EXIT) == 0;", server)
        self.assertNotIn("fw >= 14.00f", server)
        self.assertNotIn("fw <= 14.42f", server)
        for needle in (
            "int action_route = is_action_route(url);",
            "int firmware_ok = firmware_supported(conn);",
            "route_firmware_allowed(url, firmware_ok)",
            "if (action_route && !route_firmware_allowed(url, firmware_ok))",
            "if (!firmware_ok && !entry_page && entry != NULL)",
            "MHD_HTTP_FORBIDDEN",
        ):
            self.assertIn(needle, server, needle)

    def test_firmware_gate_behavior_with_host_c(self):
        server = read(AUTO / "src" / "http_server.c")
        cc = host_cc()
        if not cc:
            self.skipTest("host C compiler not available")
        token_fn = extract_c_function(server, "static int exact_ps5_1442_token(")
        route_fn = extract_c_function(server, "static int route_firmware_allowed(")
        harness = f"""
#include <ctype.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#define ROUTE_INSTALL "/install"
#define ROUTE_CLEAR_WEBKIT_DATA "/clear-webkit-data"
#define ROUTE_EXIT "/exit"
{token_fn}
{route_fn}
static int check(const char *ua, int want, int code) {{
    if (exact_ps5_1442_token(ua) != want) {{
        fprintf(stderr, "case failed: %d (ua=%s)\\n", code, ua ? ua : "<null>");
        return code;
    }}
    return 0;
}}
int main(void) {{
    int rc = 0;
    rc |= check("PlayStation 5/14.42", 1, 1);
    rc |= check("Mozilla/5.0 (PlayStation 5/14.42)", 1, 2);
    rc |= check("PlayStation 5/14.420", 0, 3);
    rc |= check("PlayStation 5/14.42.1", 0, 4);
    rc |= check("PlayStation 5/14.40", 0, 5);
    rc |= check("XPlayStation 5/14.42", 0, 6);
    rc |= check("PlayStation 5/14.42beta", 0, 7);
    rc |= check("Mozilla/5.0 (X11; Linux x86_64)", 0, 8);
    rc |= check(NULL, 0, 9);
    rc |= check("", 0, 10);
    if (route_firmware_allowed(ROUTE_INSTALL, 1) != 1) return 20;
    if (route_firmware_allowed(ROUTE_EXIT, 1) != 1) return 21;
    if (route_firmware_allowed("/cache.appcache", 1) != 1) return 22;
    if (route_firmware_allowed(ROUTE_EXIT, 0) != 1) return 23;
    if (route_firmware_allowed(ROUTE_INSTALL, 0) != 0) return 24;
    if (route_firmware_allowed(ROUTE_CLEAR_WEBKIT_DATA, 0) != 0) return 25;
    if (route_firmware_allowed("/cache.appcache", 0) != 0) return 26;
    if (!rc) puts("firmware gate cases ok");
    return rc;
}}
"""
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "gate_test.c"
            binary = Path(tmp) / "gate_test"
            source.write_text(harness, encoding="utf-8")
            run = subprocess.run(
                [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", str(source), "-o", str(binary)],
                capture_output=True, text=True,
            )
            self.assertEqual(run.returncode, 0, run.stderr)
            run = subprocess.run([str(binary)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
            self.assertIn("firmware gate cases ok", run.stdout)

    def test_ua_regex_behavior(self):
        bun = find_bun()
        if not bun:
            self.skipTest("Bun not available for JS regex test")
        script = f"""
const re = /{UA_RE}/;
const cases = [
  ["PlayStation 5/14.42", true],
  ["Mozilla/5.0 (PlayStation 5/14.42)", true],
  ["PlayStation 5/14.42.", true],
  ["PlayStation 5/14.420", false],
  ["PlayStation 5/14.42.1", false],
  ["XPlayStation 5/14.42", false],
  ["_PlayStation 5/14.42", false],
  ["PlayStation 5/14.42beta", false],
  ["PlayStation 5/14.40", false],
];
for (const [ua, expected] of cases) {{
  if (re.test(ua) !== expected) {{
    console.error("UA mismatch", ua, re.test(ua), expected);
    process.exit(1);
  }}
}}
console.log("UA cases ok");
"""
        run = subprocess.run([bun, "-e", script], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
        self.assertIn("UA cases ok", run.stdout)


class AutoloaderBuildScriptTests(unittest.TestCase):
    def test_scripts_have_valid_bash_syntax(self):
        for relative in ("tools/build_installer.sh", "tools/build_microhttpd.sh"):
            run = subprocess.run(
                ["bash", "-n", str(AUTO / relative)],
                capture_output=True, text=True,
            )
            self.assertEqual(run.returncode, 0, run.stderr)

    def test_microhttpd_script_pins_version_and_sha(self):
        text = read(AUTO / "tools" / "build_microhttpd.sh")
        self.assertIn("libmicrohttpd-${VERSION}.tar.gz", text)
        self.assertIn('VERSION="1.0.1"', text)
        self.assertIn("a89e09fc9b4de34dde19f4fcb4faaa1ce10299b9908db1132bbfa1de47882b94", text)
        self.assertIn("--disable-shared --enable-static", text)

    def test_build_time_is_pinnable_with_source_date_epoch(self):
        installer = read(AUTO / "tools" / "build_installer.sh")
        version_py = read(AUTO / "tools" / "gen_version.py")
        self.assertIn("DEFAULT_SOURCE_DATE_EPOCH=1798443798", installer)
        self.assertIn('export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$DEFAULT_SOURCE_DATE_EPOCH}"', installer)
        self.assertIn("source_date_epoch=$SOURCE_DATE_EPOCH", installer)
        self.assertIn("def build_time_utc()", version_py)
        self.assertIn('os.environ.get("SOURCE_DATE_EPOCH"', version_py)
        env = dict(os.environ, SOURCE_DATE_EPOCH="0", BUILD_TYPE="stable")
        run = subprocess.run(
            [sys.executable, str(AUTO / "tools" / "gen_version.py"), "--build-time"],
            cwd=AUTO, capture_output=True, text=True, env=env,
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.strip(), "1970-01-01 00:00:00 UTC")

    def test_installer_script_dry_run_with_fixture(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            frontend = make_fake_frontend(base)
            build_root = base / "out"
            run = subprocess.run(
                [
                    str(AUTO / "tools" / "build_installer.sh"),
                    "--frontend", str(frontend),
                    "--build-root", str(build_root),
                    "--dry-run",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn("Wrapper frontend:", run.stdout)
            self.assertIn("Plan: make -C", run.stdout)
            self.assertIn("clean all", run.stdout)
            self.assertIn(f"FRONTEND_DIR={frontend}", run.stdout)
            self.assertIn("rs-elnino-autoloader.elf", run.stdout)

    def test_installer_script_rejects_missing_handoff(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            frontend = make_fake_frontend(base)
            (frontend / "src" / "rs_handoff.js").unlink()
            run = subprocess.run(
                [
                    str(AUTO / "tools" / "build_installer.sh"),
                    "--frontend", str(frontend),
                    "--build-root", str(base / "out"),
                    "--dry-run",
                ],
                capture_output=True, text=True,
            )
            self.assertNotEqual(run.returncode, 0)
            self.assertIn("rs_handoff.js", run.stderr)

    def test_installer_script_defaults(self):
        text = read(AUTO / "tools" / "build_installer.sh")
        self.assertIn('FRONTEND="${FRONTEND_DIR:-$JAILBREAK_DIR/el_nino}"', text)
        self.assertIn('$RETAIL_STACK/build/jailbreak-1442/autoloader', text)
        self.assertIn("rs-elnino-autoloader.elf", text)
        self.assertIn("build_microhttpd.sh", text)
        self.assertNotIn("0.0.0.0", text)

    def test_two_clean_temp_builds_are_byte_identical(self):
        sdk = Path(os.environ.get("PS5_PAYLOAD_SDK", "/tmp/ps5-sdk-nxg-build"))
        mhd = ROOT / "build" / "jailbreak-1442" / "deps" / "microhttpd"
        if not (sdk / "bin" / "prospero-clang").is_file():
            self.skipTest("PS5 SDK not available")
        if not (mhd / "lib" / "libmicrohttpd.a").is_file():
            self.skipTest("libmicrohttpd prefix not available")
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            frontend = make_fake_frontend(base)
            hashes = []
            env = dict(os.environ)
            env.pop("SOURCE_DATE_EPOCH", None)
            env["BUILD_TYPE"] = "stable"
            for name in ("a", "b"):
                build_root = base / name
                run = subprocess.run(
                    [
                        "bash", str(AUTO / "tools" / "build_installer.sh"),
                        "--frontend", str(frontend),
                        "--build-root", str(build_root),
                        "--sdk", str(sdk),
                        "--mhd-prefix", str(mhd),
                        "--python", sys.executable,
                    ],
                    cwd=AUTO, capture_output=True, text=True, env=env,
                )
                self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
                elf = build_root / "rs-elnino-autoloader.elf"
                self.assertTrue(elf.is_file(), elf)
                hashes.append(hashlib.sha256(elf.read_bytes()).hexdigest())
                info = read(build_root / "build-info.txt")
                self.assertIn("source_date_epoch=1798443798", info)
                self.assertIn("staged_files=20", info)
            self.assertEqual(hashes[0], hashes[1], "two clean builds must be byte-identical")


if __name__ == "__main__":
    unittest.main(verbosity=2)
