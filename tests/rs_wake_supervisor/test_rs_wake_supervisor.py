#!/usr/bin/env python3.11
"""Static/host checks for the Rest Mode wake supervisor build.

No console contact. The runner builds the ELFs first, then these tests check
pins, forbidden symbols, and embedded paths.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import unittest
from pathlib import Path

RETAIL = Path(__file__).resolve().parents[2]
SUP_DIR = RETAIL / "xom" / "jailbreak-1442" / "wake-supervisor"
BUILD = RETAIL / "build" / "jailbreak-1442" / "wake"
EL_NINO = RETAIL / "xom" / "jailbreak-1442" / "el_nino"
AUTOLOAD = EL_NINO / "payloads" / "autoload.elf"

AUTOLOAD_SIZE = 2961104
AUTOLOAD_SHA = "33a76cb08647876d16524e0bae8253b90e507b45f159bb41dd7e894885851529"
TEST_TARGET_PATH = "/data/rs_wake_target.elf"
DEFAULT_TARGET_PATH = "/data/rs/payloads/autoload.elf"
FORBIDDEN = ("kernel_", "mdbg_", "nptxo", "sceKernel", "mprotect(")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_nm(path: Path) -> str:
    nm = "/opt/homebrew/opt/llvm/bin/llvm-nm"
    if not Path(nm).is_file():
        nm = shutil.which("llvm-nm") or shutil.which("nm") or ""
    if not nm:
        return ""
    out = subprocess.run([nm, "-u", str(path)], capture_output=True, text=True)
    return out.stdout


class WakeSupervisorTests(unittest.TestCase):
    def test_source_has_no_kernel_or_mprotect_calls(self):
        for name in ("rs_wake_supervisor.c", "rs_wake_target.c"):
            text = (SUP_DIR / name).read_text(encoding="utf-8")
            for needle in FORBIDDEN:
                self.assertNotIn(needle, text, f"{name} contains forbidden {needle!r}")

    def test_default_pins_match_source_and_asset(self):
        source = (SUP_DIR / "rs_wake_supervisor.c").read_text(encoding="utf-8")
        self.assertIn(DEFAULT_TARGET_PATH, source)
        self.assertIn(AUTOLOAD_SHA, source)
        self.assertRegex(source, r"RS_WAKE_TARGET_SIZE\s+2961104")
        self.assertTrue(AUTOLOAD.is_file(), f"missing vendored asset {AUTOLOAD}")
        self.assertEqual(AUTOLOAD.stat().st_size, AUTOLOAD_SIZE)
        self.assertEqual(sha256_file(AUTOLOAD), AUTOLOAD_SHA)

    def test_test_target_is_compile_time_isolated(self):
        source = (SUP_DIR / "rs_wake_supervisor.c").read_text(encoding="utf-8")
        self.assertIn("RS_WAKE_TEST_TARGET", source)
        self.assertIn(f'strcmp(path, "{TEST_TARGET_PATH}") == 0', source)
        # The test path must not be reachable in the default build branch.
        default_branch = source.split("#ifdef RS_WAKE_TEST_TARGET", 1)[1]
        default_branch = default_branch.split("#else", 1)[1].split("#endif", 1)[0]
        self.assertNotIn("rs_wake_target.elf", default_branch)

    def test_default_build_outputs(self):
        sup = BUILD / "rs_wake_supervisor.elf"
        target = BUILD / "rs_wake_target.elf"
        test_sup = BUILD / "rs_wake_supervisor_test.elf"
        for path in (sup, target, test_sup):
            self.assertTrue(path.is_file(), f"missing build output {path}")
            self.assertGreater(path.stat().st_size, 0)
            self.assertEqual(path.read_bytes()[:4], b"\x7fELF")
        self.assertIn(DEFAULT_TARGET_PATH, sup.read_bytes().decode("latin-1"))
        self.assertIn(AUTOLOAD_SHA, sup.read_bytes().decode("latin-1"))
        self.assertIn("/data/rs_wake_target.log", target.read_bytes().decode("latin-1"))

    def test_test_supervisor_is_pinned_to_test_target(self):
        test_sup = BUILD / "rs_wake_supervisor_test.elf"
        target = BUILD / "rs_wake_target.elf"
        blob = test_sup.read_bytes().decode("latin-1")
        self.assertIn(TEST_TARGET_PATH, blob)
        self.assertNotIn(DEFAULT_TARGET_PATH, blob)
        self.assertIn(sha256_file(target), blob)
        self.assertNotIn(AUTOLOAD_SHA, blob)

    def test_undefined_symbols_have_no_kernel_helpers(self):
        nm = "/opt/homebrew/opt/llvm/bin/llvm-nm"
        if not Path(nm).is_file() and not shutil.which("llvm-nm"):
            self.skipTest("llvm-nm not available")
        for name in (
            "rs_wake_supervisor.elf",
            "rs_wake_supervisor_test.elf",
            "rs_wake_target.elf",
        ):
            symbols = run_nm(BUILD / name)
            for needle in FORBIDDEN:
                self.assertNotIn(needle, symbols, f"{name} imports {needle!r}")
            for needle in ("sendBeacon", "sceSystemService", "sceLncUtil"):
                self.assertNotIn(needle, symbols, f"{name} imports {needle!r}")

    def test_makefile_uses_expected_build_dir(self):
        text = (SUP_DIR / "Makefile").read_text(encoding="utf-8")
        self.assertIn("../../../build/jailbreak-1442/wake", text)
        self.assertIn("prospero-clang", text)
        self.assertIn("test-supervisor", text)
        self.assertIn(".sha256", text)
        self.assertGreaterEqual(text.count("-Wl,--build-id=none"), 2)

    def test_log_open_and_trim_safety(self):
        supervisor = (SUP_DIR / "rs_wake_supervisor.c").read_text(encoding="utf-8")
        target = (SUP_DIR / "rs_wake_target.c").read_text(encoding="utf-8")
        self.assertIn("open_log_safe(RS_WAKE_LOG_PATH)", supervisor)
        self.assertIn("O_NOFOLLOW", supervisor)
        self.assertIn("fstat(fd, &st)", supervisor)
        self.assertIn("S_ISREG(st.st_mode)", supervisor)
        self.assertIn("RS_WAKE_LOG_TRIM_BYTES", supervisor)
        self.assertIn("ftruncate(g_log_fd, 0)", supervisor)
        self.assertIn("ftruncate(fd, 0)", target)
        self.assertIn("S_ISREG(st.st_mode)", target)
        self.assertIn("O_NOFOLLOW", target)

    def test_send_pass_log_format_matches_docs(self):
        source = (SUP_DIR / "rs_wake_supervisor.c").read_text(encoding="utf-8")
        readme = (SUP_DIR / "README.md").read_text(encoding="utf-8")
        self.assertIn("RESULT PASS action=send bytes=%zu target=%s exit=0", source)
        self.assertIn(
            "RESULT PASS action=send bytes=<n> target=/data/rs/payloads/autoload.elf exit=0",
            readme,
        )

    def test_skip_path_requires_elfldr_and_exact_http(self):
        source = (SUP_DIR / "rs_wake_supervisor.c").read_text(encoding="utf-8")
        self.assertIn("X-PLDMGR-Request: 1", source)
        self.assertIn('#define RS_WAKE_PLDMGR_BODY "0.6.6"', source)
        self.assertIn("pldmgr_status_is_200", source)
        self.assertIn("strcmp(body, RS_WAKE_PLDMGR_BODY) == 0", source)
        self.assertNotIn("RS_WAKE_PLDMGR_NEEDLE", source)
        self.assertIn(
            "RESULT PASS action=skip skip=pldmgr_alive pldmgr=0.6.6 elfldr=ready "
            "kstuff=present shadowmountplus=present ftpsrv=present exit=0",
            source,
        )
        self.assertIn("RESULT FAIL action=skip skip=pldmgr_alive error=elfldr_not_ready", source)
        self.assertIn("pldmgr_process_alive", source)
        self.assertIn("skip=pldmgr_process_alive error=pldmgr_http_not_ready", source)
        self.assertIn("struct_size < 467", source)
        self.assertIn('process_name_scan("pldmgr.elf"', source)
        self.assertIn("memcpy(&pid, ptr + 72, sizeof(pid))", source)
        self.assertIn("memcmp(ptr + 447, name, name_len)", source)
        self.assertIn("ki_comm[20] at offset 447", source)
        self.assertIn("exit=4", source)
        self.assertIn("PROCESS_SCAN_ERROR", source)
        self.assertIn("skip=pldmgr_scan error=pldmgr_scan_failed", source)
        self.assertIn("exit=5", source)

    def test_skip_path_reports_stack_service_health(self):
        source = (SUP_DIR / "rs_wake_supervisor.c").read_text(encoding="utf-8")
        self.assertIn('process_name_scan("kstuff.elf", NULL, 1)', source)
        self.assertIn('process_name_scan("shadowmountplus.elf", NULL, 1)', source)
        self.assertIn('process_name_scan("ftpsrv.elf", NULL, 1)', source)
        self.assertIn("error=service_missing", source)
        self.assertIn("error=service_scan_failed", source)
        self.assertIn("kstuff=%s shadowmountplus=%s ftpsrv=%s exit=7", source)
        self.assertIn('return "present";', source)
        self.assertIn('return "missing";', source)
        self.assertIn('return "scan_error";', source)
        self.assertNotIn("relaunch", source.split("process_scan_label", 1)[1].split("pldmgr_status_is_200", 1)[0])

    def test_skip_service_failure_exits_seven(self):
        source = (SUP_DIR / "rs_wake_supervisor.c").read_text(encoding="utf-8")
        skip_block = source.split("if (pldmgr_alive_wait(RS_WAKE_PLDMGR_POLL_MS))", 1)[1]
        skip_block = skip_block.split("do_send = 0;", 1)[0]
        self.assertIn("exit_code = report_skip_service_health();", skip_block)
        helper = source.split("static int report_skip_service_health(void)", 1)[1]
        helper = helper.split("/* Find pldmgr.elf", 1)[0]
        self.assertEqual(helper.count("return 7;"), 2)
        self.assertIn("return 0;", helper)
        self.assertNotIn("exit_code = 0;", helper)
        self.assertLess(helper.index("error=service_scan_failed"), helper.index("RESULT PASS action=skip"))
        self.assertLess(helper.index("error=service_missing"), helper.index("RESULT PASS action=skip"))

    def test_host_service_health_behavior_is_wired(self):
        runner = (RETAIL / "tests" / "rs_wake_supervisor" / "run_tests.sh").read_text(encoding="utf-8")
        self.assertIn("test_service_health.c", runner)
        self.assertTrue((RETAIL / "tests" / "rs_wake_supervisor" / "test_service_health.c").is_file())

    def test_supervisor_sets_process_names_and_blocks_duplicates(self):
        source = (SUP_DIR / "rs_wake_supervisor.c").read_text(encoding="utf-8")
        self.assertIn('#define RS_WAKE_PROCESS_NAME_SUPERVISOR "rs_wake_super.elf"', source)
        self.assertIn('#define RS_WAKE_PROCESS_NAME_TEST "rs_wake_test.elf"', source)
        self.assertIn("syscall(SYS_thr_set_name, -1, RS_WAKE_PROCESS_NAME)", source)
        self.assertIn("set_process_name();", source)
        self.assertIn("error=supervisor_already_running", source)
        self.assertIn("error=supervisor_scan_failed", source)
        self.assertLess(len("rs_wake_super.elf"), 20)
        self.assertLess(len("rs_wake_test.elf"), 20)
        default_blob = (BUILD / "rs_wake_supervisor.elf").read_bytes().decode("latin-1")
        test_blob = (BUILD / "rs_wake_supervisor_test.elf").read_bytes().decode("latin-1")
        self.assertIn("rs_wake_super.elf", default_blob)
        self.assertIn("rs_wake_test.elf", test_blob)
        self.assertIn("rs_wake_test.elf", default_blob)
        self.assertIn("rs_wake_super.elf", test_blob)

    def test_post_probe_connect_failure_uses_exit_3(self):
        source = (SUP_DIR / "rs_wake_supervisor.c").read_text(encoding="utf-8")
        self.assertIn("error=elfldr_connect errno=%d exit=3", source)
        self.assertNotIn("error=elfldr_connect errno=%d exit=2", source)

    def test_test_build_bypasses_pldmgr_skip(self):
        source = (SUP_DIR / "rs_wake_supervisor.c").read_text(encoding="utf-8")
        self.assertIn("test_target bypass_pldmgr_skip=1", source)
        self.assertIn("RESULT PASS action=send force=test_target", source)
        default_blob = (BUILD / "rs_wake_supervisor.elf").read_bytes().decode("latin-1")
        test_blob = (BUILD / "rs_wake_supervisor_test.elf").read_bytes().decode("latin-1")
        self.assertNotIn("bypass_pldmgr_skip=1", default_blob)
        self.assertNotIn("force=test_target", default_blob)
        self.assertIn("bypass_pldmgr_skip=1", test_blob)
        self.assertIn("force=test_target", test_blob)

    def test_monotonic_clock_and_safe_target_open(self):
        source = (SUP_DIR / "rs_wake_supervisor.c").read_text(encoding="utf-8")
        self.assertIn("clock_gettime(CLOCK_MONOTONIC", source)
        self.assertNotIn("gettimeofday", source)
        self.assertIn("open(path, O_RDONLY | O_NOFOLLOW)", source)
        self.assertIn("fstat(fd, &st)", source)
        self.assertNotIn("lstat(", source)
        self.assertIn("pldmgr_alive_until", source)
        self.assertIn("RS_WAKE_PLDMGR_ATTEMPT_MS", source)

    def test_license_copy_and_one_shot_docs(self):
        local_license = SUP_DIR / "LICENSE"
        self.assertTrue(local_license.is_file())
        self.assertEqual(
            local_license.read_bytes(),
            (RETAIL / "xom" / "LICENSE").read_bytes(),
        )
        notice = (SUP_DIR / "NOTICE.md").read_text(encoding="utf-8")
        self.assertIn("`LICENSE`", notice)
        readme = (SUP_DIR / "README.md").read_text(encoding="utf-8")
        self.assertIn("one-shot", readme)
        self.assertIn("not automatically re-armed", readme)
        self.assertIn("Skip-path test first", readme)
        self.assertIn("rs_wake_supervisor_test.elf", readme)
        self.assertIn("does **not**\n  relaunch or repair", readme)
        self.assertIn("error=service_missing", readme)
        self.assertIn("exit 7", readme)
        self.assertIn("stock kstuff", readme)

    def test_sha256_sidecars(self):
        for name in (
            "rs_wake_supervisor.elf",
            "rs_wake_supervisor_test.elf",
            "rs_wake_target.elf",
        ):
            sidecar = BUILD / (name + ".sha256")
            self.assertTrue(sidecar.is_file(), f"missing sidecar {sidecar}")
            parts = sidecar.read_text(encoding="utf-8").split()
            self.assertGreaterEqual(len(parts), 2, sidecar)
            self.assertEqual(parts[0], sha256_file(BUILD / name), sidecar)
            self.assertEqual(parts[1].lstrip("*"), name, sidecar)


if __name__ == "__main__":
    unittest.main()
