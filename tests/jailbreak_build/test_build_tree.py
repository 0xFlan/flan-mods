"""Full-tree build verification for the PS5 14.42 jailbreak build.

Host-only checks: file pins, build outputs, wrapper/autoloader sync, telemetry
absence, license separation, wake-supervisor safety, and syntax checks.  No
console access and no network access.
"""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

RETAIL = Path(__file__).resolve().parents[2]
REPO = RETAIL.parent
JB = RETAIL / "xom" / "jailbreak-1442"
ELNINO = JB / "el_nino"
AUTOLOADER = JB / "autoloader"
WAKE = JB / "wake-supervisor"
GPU_LAB = JB / "flan-gpu-lab"
LOADER = JB / "flan-loader"
LOADER_REQUIRED_FILES = ("LICENSE", "NOTICE.md", "README.md", "Makefile")
LOADER_TOP_DIRS = {"stub", "include", "src", "tools"}
LOADER_STUB_FILES = {
    "k3_pic_stub.S",
    "k3_stub.hex",
    "k3_stub.sha256",
    "build_k3_stub.sh",
    "README.md",
}
LOADER_DIR_FILES = {
    "include": {"rs_k5_core.h"},
    "src": {"rs_k5_core.c"},
    "tools": {"build_k5_core.sh"},
}
GPU_LAB_REQUIRED_FILES = ("LICENSE", "NOTICE.md", "README.md", "Makefile")
GPU_LAB_TOP_DIRS = {"fixtures", "include", "src", "tools"}
GPU_LAB_DIR_SUFFIXES = {
    "fixtures": {".json"},
    "include": {".c", ".h"},
    "src": {".c", ".h"},
    "tools": {".py", ".sh"},
}
BUILD = RETAIL / "build" / "jailbreak-1442"
TOOLS = RETAIL / "tools"
TESTS = RETAIL / "tests"
CHAINS = REPO / "chains" / "fontranges-1442"

AUTOLOAD_SIZE = 2961104
AUTOLOAD_SHA256 = "33a76cb08647876d16524e0bae8253b90e507b45f159bb41dd7e894885851529"
ELFLDR_SIZE = 394480
ELFLDR_SHA256 = "64f883bd4270f5d265df0761913db550dbe9e8910169e2e637033ed954bebea5"
PLDMGR_SIZE = 2845144
PLDMGR_SHA256 = "a8034055d6f9beaf4dffa4601d6505172579ab0c5f16874966f3bae89efce39f"
BUILD_INSTALLER_SIZE = 2770176
BUILD_INSTALLER_SHA256 = "5e40715d30efc5e209e3cf086262ee26c82a312a745db4dda06f57eaaaec8aa8"
WAKE_HASHES = {
    "rs_wake_supervisor.elf": "ac3323823811f55bbea49fe3d54efa3c4db7551177b7ab33e4d692b8125a82f8",
    "rs_wake_supervisor_test.elf": "a310c4387f9c43e1b72638d687e7b3fcc551b7784074b06006b2f924c2d80c06",
    "rs_wake_target.elf": "e507a280386b8a915fee637cee3261e9eff9d21bf527130999c83b960ad85699",
}
TILE_VERSION_PATH = "/data/rs/payloads/tile-version"
TILE_VERSION_TEXT = "1.0.7-rs1"

REQUIRED_STAGED_FILES = {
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
    "src/native/rop.js",
    "src/native/call.js",
    "src/native/arena.js",
    "src/poc/payload.js",
    "src/userland.js",
}

BINARY_SUFFIXES = {
    ".elf", ".png", ".ico", ".jpg", ".jpeg", ".gif", ".webp", ".zip",
    ".gz", ".tgz", ".tar", ".woff", ".woff2", ".ttf", ".so", ".a", ".o",
    ".bin", ".pyc",
}
SECRET_FILENAMES = {"localhost.pem"}
SECRET_SUFFIXES = {".pem", ".key", ".p12", ".der", ".jks"}
PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"
)
FORBIDDEN_WEB_STRINGS = (
    "breadjs.github.io",
    "raw.githubusercontent.com",
    "sendbeacon",
    "/beacon/",
    "probe_send",
)


def sha256_file(path: Path) -> str:
    import hashlib

    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def is_text_file(path: Path) -> bool:
    if path.suffix.lower() in BINARY_SUFFIXES:
        return False
    try:
        head = path.read_bytes()[:4096]
    except OSError:
        return False
    if b"\x00" in head:
        return False
    return True


def find_bun() -> str | None:
    candidates = [
        os.environ.get("BUN"),
        shutil.which("bun"),
    ]
    for candidate in candidates:
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def find_llvm_nm() -> str | None:
    candidates = [
        os.environ.get("LLVM_NM"),
        shutil.which("llvm-nm"),
        "/opt/homebrew/opt/llvm/bin/llvm-nm",
    ]
    for candidate in candidates:
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


class BuildTreeTests(unittest.TestCase):
    def assert_elf(self, path: Path) -> None:
        self.assertTrue(path.is_file(), f"missing ELF: {path}")
        self.assertGreaterEqual(path.stat().st_size, 4, f"tiny ELF: {path}")
        self.assertEqual(path.read_bytes()[:4], b"\x7fELF", f"not ELF: {path}")

    def test_pinned_payloads_and_loader(self) -> None:
        pins = (
            (ELNINO / "payloads" / "autoload.elf", AUTOLOAD_SIZE, AUTOLOAD_SHA256),
            (AUTOLOADER / "payloads" / "autoload.elf", AUTOLOAD_SIZE, AUTOLOAD_SHA256),
            (ELNINO / "elfldr.elf", ELFLDR_SIZE, ELFLDR_SHA256),
            (ELNINO / "payloads" / "pldmgr_v0.6.6.elf", PLDMGR_SIZE, PLDMGR_SHA256),
        )
        for path, size, digest in pins:
            with self.subTest(path=path.name):
                self.assertTrue(path.is_file(), f"missing pinned asset: {path}")
                self.assertEqual(path.stat().st_size, size, f"size mismatch: {path}")
                self.assertEqual(sha256_file(path), digest, f"SHA-256 mismatch: {path}")
                self.assert_elf(path)

    def test_build_outputs_and_sidecars(self) -> None:
        installer = BUILD / "autoloader" / "rs-elnino-autoloader.elf"
        if not installer.is_file() or not (BUILD / "wake").is_dir():
            self.skipTest("local build outputs are not present (build/ is gitignored)")
        self.assert_elf(installer)
        self.assertEqual(
            installer.stat().st_size, BUILD_INSTALLER_SIZE,
            "offline installer size does not match the pinned build",
        )
        self.assertEqual(
            sha256_file(installer), BUILD_INSTALLER_SHA256,
            "offline installer SHA-256 does not match the pinned build",
        )
        sidecar = installer.with_name(installer.name + ".sha256")
        self.assertTrue(sidecar.is_file(), f"missing sidecar: {sidecar}")
        parts = sidecar.read_text(encoding="utf-8").strip().split()
        self.assertGreaterEqual(len(parts), 2, f"bad sidecar format: {sidecar}")
        self.assertEqual(parts[0], BUILD_INSTALLER_SHA256, "installer sidecar hash mismatch")
        self.assertEqual(parts[1].lstrip("*"), installer.name, "installer sidecar filename mismatch")

        for name, expected_hash in WAKE_HASHES.items():
            path = BUILD / "wake" / name
            with self.subTest(name=name):
                self.assert_elf(path)
                self.assertEqual(sha256_file(path), expected_hash, f"wake ELF hash mismatch: {name}")
                side = path.with_name(name + ".sha256")
                self.assertTrue(side.is_file(), f"missing wake sidecar: {side}")
                side_parts = side.read_text(encoding="utf-8").strip().split()
                self.assertGreaterEqual(len(side_parts), 2, f"bad wake sidecar: {side}")
                self.assertEqual(side_parts[0], expected_hash, f"wake sidecar hash mismatch: {name}")
                self.assertEqual(
                    side_parts[1].lstrip("*"), name,
                    f"wake sidecar filename mismatch: {name}",
                )

    def test_no_secrets_or_junk_in_build_tree(self) -> None:
        for root in (JB, BUILD):
            for dirpath, dirnames, filenames in os.walk(root):
                current = Path(dirpath)
                rel_parts = current.relative_to(root).parts
                # BUILD/deps is an unpacked upstream libmicrohttpd tarball with
                # its own test certificates; it is not part of our source tree.
                if root == BUILD and rel_parts and rel_parts[0] == "deps":
                    dirnames[:] = []
                    continue
                for dirname in dirnames:
                    self.assertNotEqual(dirname, ".git", f"git metadata found: {current / dirname}")
                    if root == JB:
                        self.assertNotEqual(dirname, "certs", f"certs dir found: {current / dirname}")
                for filename in filenames:
                    path = current / filename
                    self.assertNotEqual(filename, ".DS_Store", f"junk file found: {path}")
                    self.assertFalse(
                        filename.lower().endswith(".pyc"), f"bytecode junk found: {path}"
                    )
                    self.assertNotIn(filename, SECRET_FILENAMES, f"excluded secret found: {path}")
                    self.assertNotIn(
                        path.suffix.lower(), SECRET_SUFFIXES, f"secret-like file found: {path}"
                    )
                    if is_text_file(path):
                        text = path.read_text(encoding="utf-8", errors="ignore")
                        self.assertIsNone(
                            PRIVATE_KEY_RE.search(text),
                            f"private key marker found in {path}",
                        )

    def test_no_remote_fallback_or_telemetry_in_wrapper(self) -> None:
        files = [ELNINO / "index.html"] + sorted((ELNINO / "src").rglob("*.js"))
        for path in files:
            text = path.read_text(encoding="utf-8", errors="ignore").lower()
            for banned in FORBIDDEN_WEB_STRINGS:
                self.assertNotIn(banned, text, f"{banned!r} found in {path}")

        xhr_files: dict[str, int] = {}
        for path in sorted((ELNINO / "src").rglob("*.js")):
            count = len(re.findall(r"\bXMLHttpRequest\b", path.read_text(encoding="utf-8", errors="ignore")))
            if count:
                xhr_files[path.relative_to(ELNINO / "src").as_posix()] = count
        self.assertEqual(
            xhr_files,
            {"native/boot.fast.js": 1, "native/boot.original.js": 1},
            "XMLHttpRequest must only be the known elfldr fetch in the two boot scripts",
        )

        index = (ELNINO / "index.html").read_text(encoding="utf-8")
        self.assertIsNone(
            re.search(r"<script[^>]+src\s*=\s*['\"]https?://", index, re.IGNORECASE),
            "remote script tag found in wrapper index.html",
        )
        self.assertNotIn("http://", index.lower())
        self.assertNotIn("https://", index.lower())

        installer = BUILD / "autoloader" / "rs-elnino-autoloader.elf"
        if not installer.is_file():
            self.skipTest("local autoloader build output is not present (build/ is gitignored)")
        raw = installer.read_bytes()
        for banned in (b"sendBeacon", b"/beacon/", b"breadjs.github.io", b"raw.githubusercontent.com"):
            self.assertNotIn(banned, raw, f"forbidden string in installer: {banned!r}")

    def test_wrapper_contract_and_gate_behavior(self) -> None:
        handoff_path = ELNINO / "src" / "rs_handoff.js"
        handoff = handoff_path.read_text(encoding="utf-8")
        index = (ELNINO / "index.html").read_text(encoding="utf-8")
        self.assertIn("file:/data/rs/payloads/autoload.elf", handoff)
        self.assertIn("UA_TOKEN_RE", handoff)
        self.assertIn("checkFirmwareGate", handoff)
        self.assertEqual(
            len(re.findall(r"id\s*=\s*['\"]rs-result['\"]", index)), 1,
            "index.html must have exactly one #rs-result row",
        )
        helper_pos = index.find("load('src/rs_handoff.js'")
        main_pos = index.find("load('src/main.js')")
        self.assertGreaterEqual(helper_pos, 0, "index.html must load src/rs_handoff.js")
        self.assertGreater(main_pos, helper_pos, "rs_handoff.js must load before main.js")

        bun = find_bun()
        if not bun:
            self.skipTest("Bun not available for wrapper gate behavior test")
        script = (
            "import fs from 'node:fs';\n"
            f"const src = fs.readFileSync({json.dumps(str(handoff_path))}, 'utf8');\n"
            "const win = {};\n"
            "new Function('window', 'globalThis', src)(win, win);\n"
            "const api = win.RSHandoff;\n"
            "const base = {console: 5, fwVersion: '14.42', supportedFirmwares: ['14.42']};\n"
            "const valid = api.checkFirmwareGate({...base, userAgent: 'Mozilla/5.0 (PlayStation 5/14.42)'});\n"
            "const suffix = api.checkFirmwareGate({...base, userAgent: 'PlayStation 5/14.420'});\n"
            "const prefix = api.checkFirmwareGate({...base, userAgent: 'XPlayStation 5/14.42'});\n"
            "const chosen = api.choosePayloadUri('');\n"
            "if (!valid.ok || suffix.ok || prefix.ok || chosen.uri !== 'file:/data/rs/payloads/autoload.elf') process.exit(1);\n"
            "console.log(JSON.stringify({valid, suffix, prefix, uri: chosen.uri}));\n"
        )
        with tempfile.TemporaryDirectory(prefix="rs-build-gate-") as tmp:
            script_path = Path(tmp) / "gate.mjs"
            script_path.write_text(script, encoding="utf-8")
            result = subprocess.run(
                [bun, str(script_path)],
                capture_output=True,
                text=True,
                timeout=15,
            )
        self.assertEqual(result.returncode, 0, f"wrapper gate check failed: {result.stderr}")
        payload = json.loads(result.stdout.strip().splitlines()[-1])
        self.assertEqual(payload["uri"], "file:/data/rs/payloads/autoload.elf")
        self.assertTrue(payload["valid"]["ok"])
        self.assertFalse(payload["suffix"]["ok"])
        self.assertFalse(payload["prefix"]["ok"])

    def test_wrapper_appcache_script_urls(self) -> None:
        index = (ELNINO / "index.html").read_text(encoding="utf-8")
        main = (ELNINO / "src" / "main.js").read_text(encoding="utf-8")
        handoff = (ELNINO / "src" / "rs_handoff.js").read_text(encoding="utf-8")
        boot_original = (ELNINO / "src" / "native" / "boot.original.js").read_text(
            encoding="utf-8"
        )
        for label, text in (
            ("index.html", index),
            ("src/main.js", main),
            ("src/rs_handoff.js", handoff),
            ("src/native/boot.original.js", boot_original),
        ):
            self.assertNotIn("?v=", text, f"cache-busting query string found in {label}")
            self.assertNotIn("CACHE_TAG", text, f"CACHE_TAG found in {label}")
            self.assertNotIn("cacheBust", text, f"cacheBust found in {label}")
            for match in re.finditer(r"script\.src\s*=\s*([^;]+);", text):
                expr = match.group(1)
                self.assertNotIn("?", expr, f"query string in script.src in {label}: {expr!r}")
                self.assertNotIn("Date.now", expr, f"timestamp in script.src in {label}: {expr!r}")
                self.assertNotIn("CACHE_TAG", expr, f"cache tag in script.src in {label}: {expr!r}")
        self.assertRegex(index, r"script\.src\s*=\s*src\s*;")
        self.assertRegex(main, r"script\.src\s*=\s*src\s*;")
        self.assertIn("load('src/rs_handoff.js'", index)
        self.assertIn("load('src/main.js')", index)
        self.assertIn("await load_script('src/poc/payload.js');", boot_original)
        self.assertNotIn("payload.js?v", boot_original)
        for rel in ("src/poc/payload.js", "src/native/boot.original.js"):
            self.assertIn(rel, REQUIRED_STAGED_FILES)

        cache_path = BUILD / "autoloader" / "src" / "frontend" / "dist" / "cache.appcache"
        if cache_path.is_file():
            cache = cache_path.read_text(encoding="utf-8")
            self.assertNotIn("?", cache, "query string found in AppCache manifest")
            entries = {
                line.strip() for line in cache.splitlines()
                if line.strip().startswith("/")
            }
            for rel in sorted(REQUIRED_STAGED_FILES):
                self.assertIn(
                    f"/app/1.0.7-rs1/{rel}", entries,
                    f"AppCache manifest missing exact wrapper URL for {rel}",
                )

    def test_wrapper_probe_fallback_and_early_pmurl_gate(self) -> None:
        handoff = (ELNINO / "src" / "rs_handoff.js").read_text(encoding="utf-8")
        main = (ELNINO / "src" / "main.js").read_text(encoding="utf-8")
        self.assertIn("DEFAULT_PROBE_FALLBACK_MS = 500", handoff)
        self.assertRegex(handoff, r"fallback:\s*true")
        self.assertRegex(handoff, r"probe_ok:\s*false")
        self.assertIn("error: null", handoff)
        self.assertIn("renderUncaught", handoff)
        self.assertIn("rs_report_uncaught", main)
        self.assertIn("if (!fetchImpl)", handoff)
        choose_pos = main.find("RSHandoff.choosePayloadUri")
        offset_pos = main.find("src/firmware/offsets/${FW_VERSION}.js")
        self.assertGreaterEqual(choose_pos, 0, "main.js must validate ?pmurl= early")
        self.assertGreater(offset_pos, 0, "main.js offset loader not found")
        self.assertLess(
            choose_pos, offset_pos,
            "?pmurl= validation must run before chain files are loaded",
        )

    def test_autoloader_installer_marker_and_hardening(self) -> None:
        main_src = (AUTOLOADER / "src" / "main.c").read_text(encoding="utf-8")
        http_src = (AUTOLOADER / "src" / "http_server.c").read_text(encoding="utf-8")
        vendor = (AUTOLOADER / "VENDOR.md").read_text(encoding="utf-8")
        notice = (AUTOLOADER / "NOTICE.md").read_text(encoding="utf-8")

        self.assertIn('static const char tile_marker_path[] = "/data/rs/payloads/tile-version";', main_src)
        self.assertIn('static const char tile_marker_text[] = "1.0.7-rs1\\n";', main_src)
        self.assertIn('static const char legacy_path[] = "/data/elnino_autoloader/autoload.elf";', main_src)
        self.assertIn('static const char rs_path[] = "/data/rs/payloads/autoload.elf";', main_src)

        start = main_src.index("static int write_embedded_autoload(void)")
        end = main_src.index("static pid_t find_pid", start)
        startup = main_src[start:end]
        self.assertIn("unlink(tile_marker_path)", startup, "startup must remove a stale marker")
        self.assertNotIn("write_atomic_file(tile_marker_path", startup, "startup must not write the success marker")
        self.assertNotIn("installer_write_tile_marker", startup, "startup must not write the success marker")
        self.assertIn("write_atomic_file(legacy_path, data, size)", startup)
        self.assertIn("write_atomic_file(rs_path, data, size)", startup)
        self.assertIn("if (write_embedded_autoload() != 0)", main_src)
        self.assertIn("O_NOFOLLOW", main_src)
        self.assertIn("fsync(fd)", main_src)
        self.assertIn("rename(tmp, path)", main_src)

        install_start = http_src.index('if (strcmp(url, ROUTE_INSTALL) == 0)')
        install_end = http_src.index('} else if (strcmp(url, ROUTE_EXIT) == 0)', install_start)
        install_block = http_src[install_start:install_end]
        app_pos = install_block.index("installer_install_app_if_needed()")
        marker_pos = install_block.index("installer_write_tile_marker()")
        self.assertLess(app_pos, marker_pos, "marker must be written after app install")
        self.assertIn("install_err == 0 && marker_err == 0", install_block)
        self.assertIn("atomic_store(&install_completed, 1)", install_block)
        self.assertIn("HTTP_INTERNAL_SERVER_ERROR", install_block)

        self.assertIsNone(
            re.search(r"Access-Control-Allow-Origin[^\n]*\*", http_src),
            "wildcard CORS must not be exported by the installer server",
        )
        self.assertIn("X-WKAL-Action", http_src)
        self.assertIn('strcmp(method, "POST")', http_src)

        self.assertIn(BUILD_INSTALLER_SHA256, vendor)
        self.assertIn("20 staged files", vendor)
        self.assertIn(TILE_VERSION_PATH, vendor)
        self.assertIn("/install", vendor)
        self.assertIn(TILE_VERSION_PATH, notice)
        self.assertIn("/install", notice)
        self.assertIn("/data/rs/payloads/autoload.elf", notice)

    def test_host_tool_safety_contracts(self) -> None:
        tile_src = (TOOLS / "rs_jb_tile.py").read_text(encoding="utf-8")
        self.assertIn(BUILD_INSTALLER_SHA256, tile_src, "tile tool must pin the final installer hash")
        self.assertRegex(tile_src, rf"\b{BUILD_INSTALLER_SIZE}\b", "tile tool must pin the final installer size")
        self.assertIn(TILE_VERSION_PATH, tile_src)
        self.assertIn(TILE_VERSION_TEXT, tile_src)
        self.assertIn("elna.elf", tile_src)
        self.assertIn("ftp_delete", tile_src)
        self.assertTrue(
            "INSTALLER_RUNNING" in tile_src or "already running" in tile_src.lower(),
            "tile tool must reject an already running installer process",
        )

        serve_src = (TOOLS / "rs_jb_serve.py").read_text(encoding="utf-8")
        serve_test = (TESTS / "rs_jb_serve" / "test_rs_jb_serve.py").read_text(encoding="utf-8")
        self.assertIn("resolved_relative", serve_src)
        self.assertIn("payloads", serve_src)
        self.assertIn("close_connection = True", serve_src)
        self.assertIn('"0000"', serve_test)
        self.assertIn('\"/payloads/autoload.elf\"', serve_test)

        stage_src = (TOOLS / "rs_jb_stage.py").read_text(encoding="utf-8")
        self.assertIn("BAD_DEST", stage_src)
        self.assertIn("/data/rs/payloads/", stage_src)
        stage_block = stage_src[stage_src.index("def cmd_stage"):stage_src.index("def backup_path_for")]
        self.assertIn("require_version()", stage_block)
        self.assertIn("require_no_game", stage_block)
        rollback_block = stage_src[stage_src.index("def cmd_rollback"):stage_src.index("def build_parser")]
        self.assertIn("b64decode", rollback_block)
        self.assertIn("set_config", rollback_block)
        self.assertLess(
            rollback_block.index("b64decode"), rollback_block.index("set_config"),
            "rollback must validate backup data before mutating pldmgr",
        )

    def test_el_nino_vendor_manifest(self) -> None:
        manifest = ELNINO / "VENDOR-MANIFEST.sha256"
        self.assertTrue(manifest.is_file(), "missing el_nino vendor manifest")
        listed: dict[str, str] = {}
        for line in manifest.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            match = re.match(r"^([0-9a-fA-F]{64})\s+\./(.+)$", line)
            self.assertIsNotNone(match, f"bad manifest line: {line!r}")
            assert match is not None
            digest, rel = match.groups()
            self.assertNotIn(rel, listed, f"duplicate manifest entry: {rel}")
            listed[rel] = digest.lower()
        actual = {
            path.relative_to(ELNINO).as_posix()
            for path in ELNINO.rglob("*")
            if path.is_file() and path != manifest
        }
        self.assertEqual(set(listed), actual, "vendor manifest does not cover exactly the current el_nino tree")
        for rel, digest in sorted(listed.items()):
            self.assertEqual(sha256_file(ELNINO / rel), digest, f"vendor manifest mismatch: {rel}")
        self.assertEqual(len(listed), 38, "expected 38 el_nino files in the vendor manifest")

    def test_autoloader_allowlist_is_1442_only(self) -> None:
        page_script = AUTOLOADER / "tools" / "build_elnino_page.py"
        tree = ast.parse(page_script.read_text(encoding="utf-8"), filename=str(page_script))
        allow: list[str] | None = None
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == "REQUIRED_FILES":
                        allow = list(ast.literal_eval(node.value))
        self.assertIsNotNone(allow, "REQUIRED_FILES not found in build_elnino_page.py")
        allow_set = set(allow or [])
        self.assertEqual(len(REQUIRED_STAGED_FILES), 20, "expected 20 cached wrapper files")
        self.assertEqual(
            allow_set, REQUIRED_STAGED_FILES,
            "autoloader allow-list must match the 20-file offline wrapper allow-list",
        )
        self.assertEqual(
            {p for p in allow_set if p.startswith("src/firmware/offsets/")},
            {"src/firmware/offsets/14.42.js"},
            "autoloader allow-list must include only 14.42 offsets",
        )
        self.assertEqual(
            {p for p in allow_set if p.startswith("src/firmware/calibration/")},
            {"src/firmware/calibration/14.42.js"},
            "autoloader allow-list must include only 14.42 calibration",
        )
        for required in (
            "index.html", "styles.css", "src/main.js", "src/rs_handoff.js",
            "src/native/boot.fast.js", "src/native/boot.original.js",
            "src/poc/payload.js", "elfldr.elf",
        ):
            self.assertIn(required, allow_set)

    def test_autoloader_frontend_sync(self) -> None:
        staged_file = BUILD / "autoloader" / "frontend-staged-sha256.txt"
        if not staged_file.is_file():
            self.skipTest("local autoloader build output is not present (build/ is gitignored)")
        staged: dict[str, str] = {}
        for line in staged_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            match = re.match(r"^([0-9a-fA-F]{64})\s+\./(.+)$", line)
            self.assertIsNotNone(match, f"unexpected staged manifest line: {line!r}")
            assert match is not None
            digest, rel = match.groups()
            self.assertNotIn(rel, staged, f"duplicate staged manifest entry: {rel}")
            staged[rel] = digest.lower()

        self.assertEqual(
            set(staged), REQUIRED_STAGED_FILES,
            "staged manifest must contain exactly the 20-file wrapper allow-list; "
            f"missing={sorted(REQUIRED_STAGED_FILES - set(staged))} "
            f"extra={sorted(set(staged) - REQUIRED_STAGED_FILES)}",
        )
        for rel in staged:
            self.assertNotIn(rel, {"src/native/boot.js"}, f"duplicate boot.js staged: {rel}")
            self.assertFalse(rel.endswith((".md", ".pem", ".key")), f"non-runtime file staged: {rel}")
            self.assertNotIn("payloads/", rel, f"payload binary staged in AppCache list: {rel}")
            self.assertIsNone(
                re.search(r"src/firmware/(?:offsets|calibration)/(?!14\.42\.js$)", rel),
                f"non-14.42 firmware file staged: {rel}",
            )

        for rel, digest in sorted(staged.items()):
            wrapper_file = ELNINO / rel
            self.assertTrue(wrapper_file.is_file(), f"staged file missing from wrapper: {rel}")
            self.assertEqual(
                sha256_file(wrapper_file), digest,
                f"staged manifest hash is stale vs current wrapper: {rel}",
            )

        stage_tree = BUILD / "autoloader" / "src" / "build" / "autoloader"
        if stage_tree.is_dir():
            actual_files = {
                path.relative_to(stage_tree).as_posix()
                for path in stage_tree.rglob("*")
                if path.is_file()
            }
            self.assertEqual(actual_files, set(staged), "staged build tree does not match manifest")
            for rel, digest in sorted(staged.items()):
                self.assertEqual(
                    sha256_file(stage_tree / rel), digest,
                    f"staged build file hash mismatch: {rel}",
                )

        build_info = (BUILD / "autoloader" / "build-info.txt").read_text(encoding="utf-8")
        match = re.search(r"^staged_files=(\d+)$", build_info, re.MULTILINE)
        self.assertIsNotNone(match, "build-info.txt has no staged_files count")
        assert match is not None
        self.assertEqual(int(match.group(1)), len(staged), "build-info staged count mismatch")
        self.assertIn('WKAL_FULL_VERSION "1.0.7-rs', build_info)

    def test_licenses_notices_and_tree_separation(self) -> None:
        for path in (ELNINO / "LICENSE", AUTOLOADER / "LICENSE"):
            self.assertTrue(path.is_file(), f"missing license: {path}")
            text = path.read_text(encoding="utf-8", errors="ignore")
            self.assertIn("GNU GENERAL PUBLIC LICENSE", text)
            self.assertIn("Version 3", text)

        self.assertTrue((WAKE / "NOTICE.md").is_file(), "missing wake-supervisor NOTICE.md")
        wake_notice = (WAKE / "NOTICE.md").read_text(encoding="utf-8")
        self.assertIn("GPL-3.0", wake_notice)
        wake_license = WAKE / "LICENSE"
        self.assertTrue(wake_license.is_file(), "wake-supervisor must keep a local GPL-3.0-or-later LICENSE copy")
        wake_license_text = wake_license.read_text(encoding="utf-8", errors="ignore")
        self.assertIn("GNU GENERAL PUBLIC LICENSE", wake_license_text)
        self.assertIn("Version 3", wake_license_text)

        elnino_docs = (
            (ELNINO / "NOTICE.md").read_text(encoding="utf-8")
            + (ELNINO / "VENDOR.md").read_text(encoding="utf-8")
        )
        self.assertIn("GPL-3.0", elnino_docs)
        self.assertIn("c8f63be06bd127b2af18460a9482a6ba1ca77199", elnino_docs)
        self.assertIn("fed5eaa54d8d05d6d1c15aa203e8e21173b6a219", elnino_docs)
        elnino_notice = (ELNINO / "NOTICE.md").read_text(encoding="utf-8")
        self.assertIn("ps5-payload-dev/elfldr", elnino_notice)
        self.assertIn("8e1af353821ab7147ac0cbe298453135b0b7d350", elnino_notice)
        self.assertIn("GPL-3.0-or-later", elnino_notice)

        notices_text = (RETAIL / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
        matrix_text = (RETAIL / "LICENSE-MATRIX.md").read_text(encoding="utf-8")
        for label, text in (
            ("THIRD_PARTY_NOTICES.md", notices_text),
            ("LICENSE-MATRIX.md", matrix_text),
        ):
            self.assertIn("BreadJS/elnino", text, f"{label} must name vendored El Nino")
            self.assertIn("eymenhuda/elnino-autoloader", text, f"{label} must name eymenhuda autoloader")
            self.assertIn("libmicrohttpd", text, f"{label} must record libmicrohttpd")
            self.assertRegex(text, r"LGPL[- ]2\.1", f"{label} must record LGPL-2.1 static-link obligation")
            self.assertIn("rs_jb_tile.py", text, f"{label} must list rs_jb_tile.py")
            self.assertIn("rs_jb_wake.py", text, f"{label} must list rs_jb_wake.py")
            self.assertIn("rs_jb_stage.py", text, f"{label} must list rs_jb_stage.py")
        self.assertIn("xom/jailbreak-1442/el_nino/", matrix_text)
        self.assertIn("xom/jailbreak-1442/autoloader/", matrix_text)
        self.assertIn("c8f63be06bd127b2af18460a9482a6ba1ca77199", notices_text)
        self.assertIn("8e1af353821ab7147ac0cbe298453135b0b7d350", notices_text)
        reference_only_line = next(
            (line for line in matrix_text.splitlines() if line.startswith("| Reference-only GPL projects:")),
            "",
        )
        self.assertNotIn(
            "ElNino", reference_only_line,
            "LICENSE-MATRIX.md still lists vendored El Nino as reference-only",
        )

        autoloader_docs = (
            (AUTOLOADER / "NOTICE.md").read_text(encoding="utf-8")
            + (AUTOLOADER / "VENDOR.md").read_text(encoding="utf-8")
        )
        self.assertIn("GPL-3.0", autoloader_docs)
        self.assertIn("fed5eaa54d8d05d6d1c15aa203e8e21173b6a219", autoloader_docs)

        for name in (
            "rs_jb_stage.py", "rs_jb_bench.py", "rs_jb_serve.py",
            "rs_jb_tile.py", "rs_jb_wake.py",
        ):
            tool = TOOLS / name
            self.assertTrue(tool.is_file(), f"missing host tool: {tool}")
            text = tool.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("#!/usr/bin/env python3"), f"not a Python host tool: {name}")
            compile(text, str(tool), "exec")
            self.assertIsNone(re.search(r"^\s*#\s*include\b", text, re.MULTILINE),
                              f"C include copied into host tool: {name}")
            self.assertNotIn("GNU GENERAL PUBLIC LICENSE", text, f"GPL text in host tool: {name}")

        # The C0 tree is a local-only sibling checkout. Check it when present.
        chains_paths = sorted(CHAINS.rglob("*")) if CHAINS.is_dir() else []
        elnino_names = {
            "main.js", "rs_handoff.js", "boot.fast.js", "boot.original.js",
            "arw.js", "elfldr.elf", "autoload.elf", "pldmgr_v0.6.6.elf",
        }
        for path in chains_paths:
            if not path.is_file():
                continue
            with self.subTest(path=path):
                self.assertNotIn(path.name, elnino_names, f"El Nino file copied into C0 tree: {path}")
                if path.suffix.lower() in {".js", ".html", ".json", ".md"}:
                    text = path.read_text(encoding="utf-8", errors="ignore")
                    self.assertNotIn("BreadJS/elnino", text)
                    self.assertNotIn("c8f63be06bd127b2af18460a9482a6ba1ca77199", text)
                    self.assertNotIn("RSHandoff", text)

        top_dirs = {p.name for p in JB.iterdir() if p.is_dir()}
        required_top_dirs = {"el_nino", "autoloader", "wake-supervisor", "flan-gpu-lab", "flan-loader"}
        self.assertTrue(
            required_top_dirs <= top_dirs,
            f"missing required jailbreak tree dirs: {sorted(required_top_dirs - top_dirs)}",
        )
        for dirname in sorted(top_dirs - required_top_dirs - {"docs", "doc"}):
            self.assertIn(dirname, {"docs", "doc"}, f"unexpected top-level dir: {dirname}")
        for entry in JB.iterdir():
            if entry.is_file():
                self.assertIn(
                    entry.suffix.lower(), {".md", ".txt", ".sha256"},
                    f"unexpected top-level file in jailbreak tree: {entry.name}",
                )

    def test_flan_gpu_lab_gpl_tree(self) -> None:
        """Own GPL T3 lab tree stays separate, complete, and free of binaries."""
        self.assertTrue(GPU_LAB.is_dir(), f"missing GPL tree: {GPU_LAB}")

        entries = sorted(GPU_LAB.iterdir())
        self.assertFalse(
            [p.name for p in entries if p.is_symlink()],
            "flan-gpu-lab must not contain symlinks",
        )
        top_files = {p.name for p in entries if p.is_file()}
        top_dirs = {p.name for p in entries if p.is_dir()}
        self.assertEqual(
            top_files, set(GPU_LAB_REQUIRED_FILES),
            f"unexpected/missing flan-gpu-lab top-level files: {sorted(top_files)}",
        )
        self.assertEqual(
            top_dirs, GPU_LAB_TOP_DIRS,
            f"unexpected/missing flan-gpu-lab directories: {sorted(top_dirs)}",
        )

        seen_suffixes: set[str] = set()
        for dirname, allowed_suffixes in GPU_LAB_DIR_SUFFIXES.items():
            directory = GPU_LAB / dirname
            self.assertTrue(directory.is_dir(), f"missing flan-gpu-lab/{dirname}")
            files = sorted(directory.iterdir())
            self.assertTrue(files, f"flan-gpu-lab/{dirname} is empty")
            for path in files:
                with self.subTest(path=path):
                    self.assertFalse(path.is_symlink(), f"symlink in flan-gpu-lab: {path}")
                    self.assertTrue(path.is_file(), f"unexpected non-file in flan-gpu-lab: {path}")
                    self.assertIn(
                        path.suffix.lower(), allowed_suffixes,
                        f"unexpected file type in flan-gpu-lab/{dirname}: {path.name}",
                    )
                    seen_suffixes.add(path.suffix.lower())
        self.assertTrue({".c", ".h"} <= seen_suffixes, "flan-gpu-lab needs C source and header files")

        license_path = GPU_LAB / "LICENSE"
        self.assertTrue(license_path.is_file(), f"missing license: {license_path}")
        license_text = license_path.read_text(encoding="utf-8", errors="ignore")
        self.assertIn("GNU GENERAL PUBLIC LICENSE", license_text)
        self.assertIn("Version 3", license_text)
        notice = (GPU_LAB / "NOTICE.md").read_text(encoding="utf-8")
        notice_lower = notice.lower()
        for needle in ("gpl-3.0-or-later", "own code", "no console contact", "t3"):
            self.assertIn(needle, notice_lower, f"flan-gpu-lab/NOTICE.md must mention {needle!r}")
        readme = (GPU_LAB / "README.md").read_text(encoding="utf-8").lower()
        for needle in ("[u]", "preflight", "dry-run"):
            self.assertIn(needle, readme, f"flan-gpu-lab/README.md must mention {needle!r}")
        self.assertTrue(
            (GPU_LAB / "Makefile").is_file(), "missing flan-gpu-lab/Makefile"
        )

        for path in sorted(GPU_LAB.rglob("*")):
            if not path.is_file():
                continue
            with self.subTest(path=path):
                self.assertNotIn(
                    path.suffix.lower(), BINARY_SUFFIXES,
                    f"binary artifact in GPL source tree: {path}",
                )
                if path.suffix.lower() in {".c", ".h"}:
                    head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:4])
                    self.assertIn(
                        "SPDX-License-Identifier: GPL-3.0-or-later", head,
                        f"missing SPDX GPL header: {path}",
                    )

    def test_flan_loader_gpl_tree(self) -> None:
        """Own GPL K3 loader tree stays separate, complete, and free of binaries."""
        self.assertTrue(LOADER.is_dir(), f"missing GPL tree: {LOADER}")
        entries = sorted(LOADER.iterdir())
        self.assertFalse(
            [p.name for p in entries if p.is_symlink()],
            "flan-loader must not contain symlinks",
        )
        top_files = {p.name for p in entries if p.is_file()}
        top_dirs = {p.name for p in entries if p.is_dir()}
        self.assertEqual(
            top_files, set(LOADER_REQUIRED_FILES),
            f"unexpected/missing flan-loader top-level files: {sorted(top_files)}",
        )
        self.assertEqual(
            top_dirs, LOADER_TOP_DIRS,
            f"unexpected/missing flan-loader directories: {sorted(top_dirs)}",
        )
        stub_dir = LOADER / "stub"
        self.assertTrue(stub_dir.is_dir(), f"missing flan-loader/stub")
        stub_files = {p.name for p in stub_dir.iterdir()}
        self.assertEqual(
            stub_files, LOADER_STUB_FILES,
            f"unexpected/missing flan-loader/stub files: {sorted(stub_files)}",
        )
        for path in sorted(LOADER.rglob("*")):
            if not path.is_file():
                continue
            with self.subTest(path=path):
                self.assertFalse(path.is_symlink(), f"symlink in flan-loader: {path}")
                self.assertNotIn(
                    path.suffix.lower(), BINARY_SUFFIXES,
                    f"binary artifact in GPL source tree: {path}",
                )
        license_path = LOADER / "LICENSE"
        license_text = license_path.read_text(encoding="utf-8", errors="ignore")
        self.assertIn("GNU GENERAL PUBLIC LICENSE", license_text)
        self.assertIn("Version 3", license_text)
        notice = (LOADER / "NOTICE.md").read_text(encoding="utf-8").lower()
        for needle in ("gpl-3.0-or-later", "own code", "no console", "fixture-only", "k5", "handshake"):
            self.assertIn(needle, notice, f"flan-loader/NOTICE.md must mention {needle!r}")
        readme = (LOADER / "README.md").read_text(encoding="utf-8").lower()
        for needle in ("k3", "stub", "k5", "handshake", "fixture-only", "no console", "hybrid build"):
            self.assertIn(needle, readme, f"flan-loader/README.md must mention {needle!r}")
        for dirname, expected_files in LOADER_DIR_FILES.items():
            directory = LOADER / dirname
            self.assertTrue(directory.is_dir(), f"missing flan-loader/{dirname}")
            actual_files = {p.name for p in directory.iterdir()}
            self.assertEqual(
                actual_files, expected_files,
                f"unexpected/missing flan-loader/{dirname} files: {sorted(actual_files)}",
            )
        for path in sorted(LOADER.rglob("*")):
            if path.is_file() and path.suffix.lower() in {".c", ".h"}:
                head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:4])
                self.assertIn(
                    "SPDX-License-Identifier: GPL-3.0-or-later", head,
                    f"missing SPDX GPL header: {path}",
                )
        k5_build = LOADER / "tools" / "build_k5_core.sh"
        self.assertTrue(os.access(k5_build, os.X_OK), "K5 core build script is not executable")
        k5_build_text = k5_build.read_text(encoding="utf-8")
        for needle in ("SPDX-License-Identifier: GPL-3.0-or-later", "two_build_equal", "budget_ok", "console_blob=false"):
            self.assertIn(needle, k5_build_text, f"K5 core build script lacks {needle!r}")
        makefile = LOADER / "Makefile"
        self.assertTrue(makefile.is_file(), "missing flan-loader/Makefile")
        self.assertIn("SPDX-License-Identifier: GPL-3.0-or-later", makefile.read_text(encoding="utf-8"))
        stub_src = (stub_dir / "k3_pic_stub.S").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: GPL-3.0-or-later", "\n".join(stub_src.splitlines()[:4]))
        for needle in ("rs_k3_stub", "endbr64", "mov rax, qword ptr [rdi]", "ret"):
            self.assertIn(needle, stub_src)
        build_script = stub_dir / "build_k3_stub.sh"
        self.assertTrue(os.access(build_script, os.X_OK), "k3 stub build script is not executable")
        build_text = build_script.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: GPL-3.0-or-later", build_text)
        self.assertIn("--target=x86_64-unknown-none-elf", build_text)
        self.assertIn("cmp -s", build_text)
        self.assertGreaterEqual(build_text.count("build_once"), 3)
        hex_text = (stub_dir / "k3_stub.hex").read_text(encoding="utf-8").strip()
        sha_text = (stub_dir / "k3_stub.sha256").read_text(encoding="utf-8").strip().split()[0]
        import hashlib
        self.assertEqual(hex_text, "f30f1efa488b07c3")
        self.assertEqual(len(bytes.fromhex(hex_text)), 8)
        self.assertEqual(hashlib.sha256(bytes.fromhex(hex_text)).hexdigest(), sha_text)
        self.assertEqual(sha_text, "03750c8d0867089415393b36e76e438be507323e6dd3e273be1f52bff642fc9b")

    def test_wake_supervisor_safety_and_pins(self) -> None:
        wake_dir = BUILD / "wake"
        if not all((wake_dir / name).is_file() for name in WAKE_HASHES):
            self.skipTest("local wake build outputs are not present (build/ is gitignored)")
        sources = sorted(WAKE.glob("*.c")) + sorted(WAKE.glob("*.h"))
        self.assertTrue(sources, "no wake-supervisor C sources found")
        for path in sources:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("kernel_", text, f"kernel helper reference in {path}")
            self.assertNotIn("mdbg_", text, f"mdbg reference in {path}")
            self.assertNotIn("nptxo", text.lower(), f"nptxo reference in {path}")
            self.assertIsNone(re.search(r"\bmprotect\s*\(", text), f"mprotect call in {path}")

        supervisor_src = (WAKE / "rs_wake_supervisor.c").read_text(encoding="utf-8")
        for needle in (
            "/data/rs/payloads/autoload.elf",
            "/data/rs_wake_target.elf",
            "2961104",
            AUTOLOAD_SHA256,
            "RS_WAKE_TEST_TARGET",
            "bypass_pldmgr_skip=1",
            "force=test_target",
            "RS_WAKE_PLDMGR_BODY",
            "X-PLDMGR-Request: 1",
            "pldmgr_status_is_200",
            "elfldr_not_ready",
            "skip=pldmgr_alive",
            "pldmgr_process_alive",
            "pldmgr_scan_failed",
            "supervisor_already_running",
            "thr_set_name",
            "CLOCK_MONOTONIC",
            "O_NOFOLLOW",
            "fstat(fd",
        ):
            self.assertIn(needle, supervisor_src, f"missing wake safety/behavior marker: {needle}")
        self.assertIn('RS_WAKE_PLDMGR_BODY "0.6.6"', supervisor_src)
        self.assertIn("#ifndef RS_WAKE_TEST_TARGET", supervisor_src)
        self.assertIn("#ifdef RS_WAKE_TEST_TARGET", supervisor_src)
        self.assertIn("RESULT FAIL action=skip skip=pldmgr_alive error=elfldr_not_ready", supervisor_src)

        for name, expected_hash in WAKE_HASHES.items():
            path = BUILD / "wake" / name
            with self.subTest(wake_hash=name):
                self.assertEqual(sha256_file(path), expected_hash, f"wake hash mismatch: {name}")
                side = path.with_name(name + ".sha256")
                self.assertTrue(side.is_file(), f"missing wake sidecar: {side}")
                side_text = side.read_text(encoding="utf-8").strip().split()
                self.assertGreaterEqual(len(side_text), 2, f"bad wake sidecar: {side}")
                self.assertEqual(side_text[0], expected_hash)
                self.assertEqual(side_text[1].lstrip("*"), name)

        default_elf = BUILD / "wake" / "rs_wake_supervisor.elf"
        test_elf = BUILD / "wake" / "rs_wake_supervisor_test.elf"
        default_raw = default_elf.read_bytes()
        test_raw = test_elf.read_bytes()
        self.assertIn(b"/data/rs/payloads/autoload.elf", default_raw)
        self.assertIn(AUTOLOAD_SHA256.encode("ascii"), default_raw)
        self.assertIn(b"/data/rs_wake_target.elf", test_raw)

        llvm_nm = find_llvm_nm()
        if not llvm_nm:
            self.skipTest("llvm-nm not available for undefined-symbol check")
        banned_symbols = re.compile(r"(kernel_|mdbg_|nptxo|mprotect|sceKernel)", re.IGNORECASE)
        for elf in sorted((BUILD / "wake").glob("*.elf")):
            result = subprocess.run(
                [llvm_nm, "-u", str(elf)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(result.returncode, 0, f"llvm-nm failed for {elf}: {result.stderr}")
            for line in result.stdout.splitlines():
                parts = line.strip().split()
                if not parts:
                    continue
                symbol = parts[-1]
                self.assertIsNone(
                    banned_symbols.search(symbol),
                    f"forbidden undefined symbol {symbol!r} in {elf.name}",
                )

    def test_host_scripts_syntax(self) -> None:
        python_files = [
            TOOLS / "rs_jb_stage.py",
            TOOLS / "rs_jb_bench.py",
            TOOLS / "rs_jb_serve.py",
            TOOLS / "rs_jb_tile.py",
            TOOLS / "rs_jb_wake.py",
        ]
        for test_dir in (
            "rs_jb_stage", "rs_jb_bench", "rs_jb_serve", "rs_jb_tile",
            "rs_jb_wake", "rs_wake_supervisor", "rs_jb_autoloader",
            "jailbreak_build",
        ):
            python_files.extend(sorted((TESTS / test_dir).glob("*.py")))
        python_files.extend(sorted((GPU_LAB / "tools").glob("*.py")))
        for path in python_files:
            with self.subTest(path=path):
                text = path.read_text(encoding="utf-8")
                compile(text, str(path), "exec")

        shell_files = [
            TESTS / "run_all.sh",
            TESTS / "jailbreak_build" / "run_tests.sh",
            TESTS / "jailbreak_page" / "run_tests.sh",
            TESTS / "rs_jb_stage" / "run_tests.sh",
            TESTS / "rs_jb_bench" / "run_tests.sh",
            TESTS / "rs_jb_serve" / "run_tests.sh",
            TESTS / "rs_jb_tile" / "run_tests.sh",
            TESTS / "rs_jb_wake" / "run_tests.sh",
            TESTS / "rs_wake_supervisor" / "run_tests.sh",
            TESTS / "rs_jb_autoloader" / "run_tests.sh",
        ]
        shell_files.extend(sorted((AUTOLOADER / "tools").glob("*.sh")))
        shell_files.extend(sorted((GPU_LAB / "tools").glob("*.sh")))
        shell_files.append(LOADER / "stub" / "build_k3_stub.sh")
        shell_files.append(LOADER / "tools" / "build_k5_core.sh")
        shell_files.append(TESTS / "flan_loader" / "run_tests.sh")
        for path in shell_files:
            with self.subTest(path=path):
                self.assertTrue(path.is_file(), f"missing shell script: {path}")
                shell = "bash" if path.suffix == ".sh" else "sh"
                result = subprocess.run(
                    [shell, "-n", str(path)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(result.returncode, 0, f"syntax error in {path}: {result.stderr}")

        for runner in (
            TESTS / "jailbreak_build" / "run_tests.sh",
            TESTS / "jailbreak_page" / "run_tests.sh",
            TESTS / "rs_jb_stage" / "run_tests.sh",
            TESTS / "rs_jb_bench" / "run_tests.sh",
            TESTS / "rs_jb_serve" / "run_tests.sh",
            TESTS / "rs_jb_tile" / "run_tests.sh",
            TESTS / "rs_jb_wake" / "run_tests.sh",
            TESTS / "rs_wake_supervisor" / "run_tests.sh",
            TESTS / "rs_jb_autoloader" / "run_tests.sh",
            TESTS / "flan_chain" / "run_tests.sh",
            TESTS / "flan_gpu_lab" / "run_tests.sh",
            TESTS / "flan_loader" / "run_tests.sh",
        ):
            self.assertTrue(os.access(runner, os.X_OK), f"runner is not executable: {runner}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
