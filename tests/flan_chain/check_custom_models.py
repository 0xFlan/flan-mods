#!/usr/bin/env python3.11
"""Static checks for the custom Flan chain host models (waves 1-3)."""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[3]
CHAIN = ROOT / "chains" / "flan-1442"
BRIDGE = CHAIN / "bridge"
KERNEL = CHAIN / "kernel"
TESTS = CHAIN / "tests"
LEDGER = ROOT / "BORROWED-LINES.md"
NOTICE = CHAIN / "NOTICE.md"

ERRORS: list[str] = []


def fail(message: str) -> None:
    ERRORS.append(message)


def read(path: Path) -> str:
    if not path.is_file():
        fail(f"missing file: {path.relative_to(ROOT)}")
        return ""
    return path.read_text(encoding="utf-8")


def strip_js_comments(source: str) -> str:
    """Remove // and /* */ comments before checking executable text."""
    out: list[str] = []
    i = 0
    n = len(source)
    state = "code"
    quote = ""
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if state == "code":
            if ch == "/" and nxt == "/":
                state = "line"
                i += 2
                continue
            if ch == "/" and nxt == "*":
                state = "block"
                i += 2
                continue
            if ch in "'\"`":
                state = "string"
                quote = ch
            out.append(ch)
            i += 1
        elif state == "line":
            if ch == "\n":
                state = "code"
                out.append(ch)
            i += 1
        elif state == "block":
            if ch == "*" and nxt == "/":
                state = "code"
                i += 2
                continue
            if ch == "\n":
                out.append(ch)
            i += 1
        else:
            out.append(ch)
            if ch == "\\":
                if i + 1 < n:
                    out.append(source[i + 1])
                    i += 2
                    continue
            elif ch == quote:
                state = "code"
            i += 1
    return "".join(out)


def require_contains(label: str, text: str, needles: list[str]) -> None:
    for needle in needles:
        if needle not in text:
            fail(f"{label} lacks {needle!r}")


def strip_c_comments(source: str) -> str:
    """Remove C comments before checking executable text."""
    out: list[str] = []
    i = 0
    n = len(source)
    state = "code"
    quote = ""
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if state == "code":
            if ch == "/" and nxt == "/":
                state = "line"
                i += 2
                continue
            if ch == "/" and nxt == "*":
                state = "block"
                i += 2
                continue
            if ch in "'\"":
                state = "string"
                quote = ch
            out.append(ch)
            i += 1
        elif state == "line":
            if ch == "\n":
                state = "code"
                out.append(ch)
            i += 1
        elif state == "block":
            if ch == "*" and nxt == "/":
                state = "code"
                i += 2
                continue
            if ch == "\n":
                out.append(ch)
            i += 1
        else:
            out.append(ch)
            if ch == "\\":
                if i + 1 < n:
                    out.append(source[i + 1])
                    i += 2
                    continue
            elif ch == quote:
                state = "code"
            i += 1
    return "".join(out)


def main() -> int:
    bridge_test = TESTS / "bridge-model.test.js"
    kernel_test = TESTS / "kernel-model.test.js"
    k1a_k2_test = TESTS / "k1a-k2-model.test.js"
    k1b_k3_test = TESTS / "k1b-k3-model.test.js"
    k4_k4b_test = TESTS / "k4-k4b-model.test.js"
    k5_test = TESTS / "k5-model.test.js"
    required_tests = (bridge_test, kernel_test, k1a_k2_test, k1b_k3_test, k4_k4b_test, k5_test)
    for path in required_tests:
        if not path.is_file():
            fail(f"missing test file: {path.relative_to(ROOT)}")
    for path in required_tests:
        if path.is_file():
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:6])
            if "SPDX-License-Identifier: MIT" not in head:
                fail(f"{path.name} lacks an SPDX MIT header")

    adapted_header = [
        "SPDX-License-Identifier: MIT",
        "Adapted from Galberik Userland 2.0",
        "https://github.com/Andrew-dll/galberik-userland-2.0",
        "Copyright (c) 2026 Andriushka.exe (Andrew-dll)",
        "094e2620b6a391f2913b04ed925384de585657e6",
    ]
    for name in ("range.js", "rop.js"):
        source = read(BRIDGE / name)
        if source:
            require_contains(f"bridge/{name}", source, adapted_header)

    # The custom model tree must not import or default to the audit chain or
    # El Nino.  Comments may mention that they do not use them.
    code_files = sorted(
        p
        for p in list(BRIDGE.glob("*.js")) + list(KERNEL.glob("*.js"))
        if p.is_file()
    )
    bad_import = re.compile(
        r"""(?:from|import)\s*\(?\s*['"][^'"]*(?:fontranges-1442|el_nino)[^'"]*['"]"""
    )
    inherited_default = re.compile(r"\bOFFSETS_14_42\s*=")
    fixture_only_literal = re.compile(r"\bfixtureOnly\s*:\s*true\b")
    for path in code_files:
        rel = path.relative_to(ROOT).as_posix()
        text = strip_js_comments(path.read_text(encoding="utf-8"))
        if bad_import.search(text):
            fail(f"{rel} imports from fontranges-1442/el_nino")
        if inherited_default.search(text):
            fail(f"{rel} defines an inherited OFFSETS_14_42 default")
        if "fixtureOnly: true" in text:
            fail(f"{rel} embeds a fixtureOnly:true offsets object in production code")
        if fixture_only_literal.search(text):
            fail(f"{rel} sets fixtureOnly:true in production code")

    # Wave 2-3 kernel models: official gate names, SPDX headers, and no
    # invented 128-byte report contract for stages that have no fixed schema.
    model_gates = (
        ("k1a_model.js", "K1a", False),
        ("k2_model.js", "K2", False),
        ("k1b_model.js", "K1b", True),
        ("k3_model.js", "K3", True),
        ("k4_model.js", "K4", True),
        ("k4b_model.js", "K4b", True),
        ("k5_model.js", "K5", True),
    )
    for name, gate, no_fake_report in model_gates:
        path = KERNEL / name
        source = read(path)
        if source:
            rel = path.relative_to(ROOT).as_posix()
            head = "\n".join(source.splitlines()[:6])
            if "SPDX-License-Identifier: MIT" not in head:
                fail(f"{rel} lacks an SPDX MIT header")
            if gate not in source:
                fail(f"{rel} does not name official gate {gate}")
            if no_fake_report:
                stripped = strip_js_comments(source)
                if re.search(r"REPORT_BYTES\s*=\s*128\b", stripped) or re.search(
                    r"rs-[a-z0-9-]+-report/1", stripped
                ):
                    fail(f"{rel} invents a 128-byte report contract not defined for {gate}")

    # Fixture-only markers belong in test fixtures, not production sources.
    fixtures = sorted(path for path in (KERNEL / "fixtures").glob("*") if path.is_file())
    if len(fixtures) < 8:
        fail("kernel/fixtures lacks Wave 2-3 K1a/K2/K1b/K3/K4/K4b fixtures")
    fixture_names = [path.name for path in fixtures]
    for prefix in ("k1b_", "k3_", "k4_", "k4b_", "k5_"):
        if not any(name.startswith(prefix) for name in fixture_names):
            fail(f"kernel/fixtures lacks a {prefix}* fixture")
    for path in fixtures:
        rel = path.relative_to(ROOT).as_posix()
        if "fixtureOnly" not in path.read_text(encoding="utf-8"):
            fail(f"{rel} is not marked fixtureOnly")
    runner = read(Path(__file__).resolve().parent / "run_tests.sh")
    require_contains(
        "retail-stack/tests/flan_chain/run_tests.sh",
        runner,
        ["k1a-k2-model.test.js", "k1b-k3-model.test.js", "k4-k4b-model.test.js", "k5-model.test.js"],
    )
    check_test_fixture_only = read(bridge_test)
    if "fixtureOnly" not in check_test_fixture_only:
        fail("bridge-model.test.js does not cover fixtureOnly offsets")

    # Wave 2 T3 GPL lab payload and host tests: physical GPL tree, separate
    # from the MIT chain and host tools.
    gpu_lab = ROOT / "retail-stack" / "xom" / "jailbreak-1442" / "flan-gpu-lab"
    gpu_tests = ROOT / "retail-stack" / "tests" / "flan_gpu_lab"
    if not gpu_lab.is_dir():
        fail("missing GPL tree: retail-stack/xom/jailbreak-1442/flan-gpu-lab")
    else:
        for name in ("LICENSE", "NOTICE.md", "README.md", "Makefile"):
            if not (gpu_lab / name).is_file():
                fail(f"missing flan-gpu-lab/{name}")
        license_text = (gpu_lab / "LICENSE").read_text(encoding="utf-8") if (gpu_lab / "LICENSE").is_file() else ""
        if "GNU GENERAL PUBLIC LICENSE" not in license_text or "Version 3" not in license_text:
            fail("flan-gpu-lab/LICENSE is not the GPLv3 text")
        gpu_sources = sorted(
            path
            for path in gpu_lab.rglob("*")
            if path.is_file() and path.suffix.lower() in {".c", ".h"}
        )
        if not gpu_sources:
            fail("flan-gpu-lab has no C source/header files")
        for path in gpu_sources:
            rel = path.relative_to(ROOT).as_posix()
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:4])
            if "SPDX-License-Identifier: GPL-3.0-or-later" not in head:
                fail(f"{rel} lacks an SPDX GPL-3.0-or-later header")
            code = strip_c_comments(path.read_text(encoding="utf-8"))
            if re.search(r"microhttpd\.h|eymenhuda|ELNA00001|el_nino", code, re.IGNORECASE):
                fail(f"{rel} references forbidden El Nino/microhttpd/eymenhuda code")
        binaries = [
            path.relative_to(ROOT).as_posix()
            for path in gpu_lab.rglob("*")
            if path.is_file() and path.suffix.lower() in {".elf", ".pup", ".bin", ".sprx", ".o"}
        ]
        if binaries:
            fail(f"flan-gpu-lab contains binary artifacts: {', '.join(binaries[:4])}")
        gpu_notice = read(gpu_lab / "NOTICE.md").lower()
        for needle in ("gpl-3.0-or-later", "own code", "no console", "t3"):
            if needle not in gpu_notice:
                fail(f"flan-gpu-lab/NOTICE.md lacks {needle!r}")
        gpu_readme = read(gpu_lab / "README.md").lower()
        for needle in ("[u]", "preflight"):
            if needle not in gpu_readme:
                fail(f"flan-gpu-lab/README.md lacks {needle!r}")
        if "dry-run" not in gpu_readme and "dry run" not in gpu_readme:
            fail("flan-gpu-lab/README.md lacks dry-run documentation")
    gpu_test_script = gpu_tests / "run_tests.sh"
    if not gpu_test_script.is_file():
        fail("missing retail-stack/tests/flan_gpu_lab/run_tests.sh")
    elif not (gpu_test_script.stat().st_mode & 0o111):
        fail("retail-stack/tests/flan_gpu_lab/run_tests.sh is not executable")

    # Wave 3 own GPL K3 loader tree: physically separate from the MIT chain.
    loader = ROOT / "retail-stack" / "xom" / "jailbreak-1442" / "flan-loader"
    if not loader.is_dir():
        fail("missing GPL tree: retail-stack/xom/jailbreak-1442/flan-loader")
    else:
        for name in ("LICENSE", "NOTICE.md", "README.md", "Makefile"):
            if not (loader / name).is_file():
                fail(f"missing flan-loader/{name}")
        loader_license = (loader / "LICENSE").read_text(encoding="utf-8") if (loader / "LICENSE").is_file() else ""
        if "GNU GENERAL PUBLIC LICENSE" not in loader_license or "Version 3" not in loader_license:
            fail("flan-loader/LICENSE is not the GPLv3 text")
        for rel in (
            "stub/k3_pic_stub.S",
            "stub/k3_stub.hex",
            "stub/k3_stub.sha256",
            "stub/build_k3_stub.sh",
            "stub/README.md",
            "include/rs_k5_core.h",
            "src/rs_k5_core.c",
            "tools/build_k5_core.sh",
        ):
            if not (loader / rel).is_file():
                fail(f"missing flan-loader/{rel}")
        k5_sources = [
            path for path in loader.rglob("*") if path.is_file() and path.suffix.lower() in {".c", ".h"}
        ]
        if not k5_sources:
            fail("flan-loader has no K5 C source/header files")
        for path in k5_sources:
            rel = path.relative_to(ROOT).as_posix()
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:4])
            if "SPDX-License-Identifier: GPL-3.0-or-later" not in head:
                fail(f"{rel} lacks an SPDX GPL-3.0-or-later header")
            code = strip_c_comments(path.read_text(encoding="utf-8"))
            if re.search(r"microhttpd\.h|eymenhuda|ELNA00001|el_nino", code, re.IGNORECASE):
                fail(f"{rel} references forbidden El Nino/microhttpd/eymenhuda code")
        k5_core = read(loader / "src" / "rs_k5_core.c") + "\n" + read(loader / "include" / "rs_k5_core.h")
        for needle in (
            "FL-K5-HASH",
            "FL-K5-CAP",
            "FL-K5-RNG",
            "rs-k5-result/1",
            "loader_launch",
            "payload_start",
            "loader_replay_refusal",
            "127.0.0.1",
            "18443",
        ):
            if needle not in k5_core:
                fail(f"flan-loader K5 core lacks {needle!r}")
        k5_tool = loader / "tools" / "build_k5_core.sh"
        if not k5_tool.is_file():
            fail("missing flan-loader/tools/build_k5_core.sh")
        else:
            if not k5_tool.stat().st_mode & 0o111:
                fail("flan-loader K5 core build script is not executable")
            k5_tool_text = read(k5_tool)
            if "SPDX-License-Identifier: GPL-3.0-or-later" not in k5_tool_text:
                fail("flan-loader K5 core build script lacks SPDX GPL header")
            for needle in ("two_build_equal", "budget_ok", "console_blob=false", "16384"):
                if needle not in k5_tool_text:
                    fail(f"flan-loader K5 core build script lacks {needle!r}")
        k5_test_runner = ROOT / "retail-stack" / "tests" / "flan_loader" / "run_tests.sh"
        if not k5_test_runner.is_file():
            fail("missing retail-stack/tests/flan_loader/run_tests.sh")
        elif not k5_test_runner.stat().st_mode & 0o111:
            fail("retail-stack/tests/flan_loader/run_tests.sh is not executable")
        stub_src = read(loader / "stub" / "k3_pic_stub.S")
        if stub_src:
            head = "\n".join(stub_src.splitlines()[:4])
            if "SPDX-License-Identifier: GPL-3.0-or-later" not in head:
                fail("flan-loader/stub/k3_pic_stub.S lacks an SPDX GPL header")
            for needle in ("rs_k3_stub", "endbr64", "mov rax, qword ptr [rdi]", "ret"):
                if needle not in stub_src:
                    fail(f"flan-loader stub source lacks {needle!r}")
            if re.search(r"el_nino|eymenhuda|ELNA00001", stub_src, re.IGNORECASE):
                fail("flan-loader stub source mentions forbidden El Nino/eymenhuda code")
        build_script = read(loader / "stub" / "build_k3_stub.sh")
        if build_script:
            if not (loader / "stub" / "build_k3_stub.sh").stat().st_mode & 0o111:
                fail("flan-loader stub build script is not executable")
            for needle in ("--target=x86_64-unknown-none-elf", "cmp -s", "sha256", "GPL-3.0-or-later"):
                if needle not in build_script:
                    fail(f"flan-loader build script lacks {needle!r}")
            if build_script.count("build_once") < 3:
                fail("flan-loader build script does not build twice and compare for equality")
        hex_text = read(loader / "stub" / "k3_stub.hex").strip()
        sha_text = read(loader / "stub" / "k3_stub.sha256").strip().split()[0] if read(loader / "stub" / "k3_stub.sha256").strip() else ""
        if hex_text != "f30f1efa488b07c3":
            fail("flan-loader stub hex fixture changed unexpectedly")
        if len(hex_text) != 16:
            fail("flan-loader stub hex fixture is not 8 bytes")
        try:
            actual_sha = hashlib.sha256(bytes.fromhex(hex_text)).hexdigest()
        except ValueError:
            actual_sha = ""
            fail("flan-loader stub hex fixture is not valid hex")
        if actual_sha != sha_text:
            fail("flan-loader stub sha256 fixture does not match hex bytes")
        if sha_text != "03750c8d0867089415393b36e76e438be507323e6dd3e273be1f52bff642fc9b":
            fail("flan-loader stub sha256 does not match the reviewed stub digest")
        k3_fixture = read(KERNEL / "fixtures" / "k3_execution.json")
        if k3_fixture:
            if f'"bytesHex": "{hex_text}"' not in k3_fixture:
                fail("K3 fixture stub bytes do not match flan-loader stub hex")
            if f'"sha256": "{sha_text}"' not in k3_fixture:
                fail("K3 fixture stub sha256 does not match flan-loader stub sha256")
        loader_notice = read(loader / "NOTICE.md").lower()
        for needle in ("gpl-3.0-or-later", "own code", "no console", "fixture-only", "k5", "handshake"):
            if needle not in loader_notice:
                fail(f"flan-loader/NOTICE.md lacks {needle!r}")
        loader_readme = read(loader / "README.md").lower()
        for needle in ("k3", "stub", "k5", "handshake", "fixture-only", "no console", "hybrid build"):
            if needle not in loader_readme:
                fail(f"flan-loader/README.md lacks {needle!r}")
        loader_binaries = [
            path.relative_to(ROOT).as_posix()
            for path in loader.rglob("*")
            if path.is_file() and path.suffix.lower() in {".elf", ".pup", ".bin", ".sprx", ".o"}
        ]
        if loader_binaries:
            fail(f"flan-loader contains binary artifacts: {', '.join(loader_binaries[:4])}")

    ledger = read(LEDGER)
    require_contains(
        "BORROWED-LINES.md",
        ledger,
        [
            "chains/flan-1442/bridge/range.js",
            "chains/flan-1442/bridge/rop.js",
            "chains/flan-1442/bridge/bridge.js",
            "chains/flan-1442/kernel/",
            "chains/flan-1442/kernel/k1a_model.js",
            "chains/flan-1442/kernel/k2_model.js",
            "chains/flan-1442/kernel/k1b_model.js",
            "chains/flan-1442/kernel/k3_model.js",
            "chains/flan-1442/kernel/k4_model.js",
            "chains/flan-1442/kernel/k4b_model.js",
            "chains/flan-1442/kernel/k5_model.js",
            "chains/flan-1442/tests/k1b-k3-model.test.js",
            "chains/flan-1442/tests/k4-k4b-model.test.js",
            "chains/flan-1442/tests/k5-model.test.js",
            "retail-stack/xom/jailbreak-1442/flan-gpu-lab/",
            "retail-stack/xom/jailbreak-1442/flan-loader/",
            "retail-stack/tests/flan_gpu_lab",
            "retail-stack/tests/flan_loader",
            "Galberik Userland 2.0",
            "MIT plus credit/link",
        ],
    )
    for line in ledger.splitlines():
        if "chains/flan-1442/bridge/range.js" in line or "chains/flan-1442/bridge/rop.js" in line:
            if "094e2620b6a391f2913b04ed925384de585657e6" not in line:
                fail("ledger adapted bridge row lacks the Galberik pinned commit")

    notice = read(NOTICE)
    require_contains(
        "chains/flan-1442/NOTICE.md",
        notice,
        [
            "Bridge host models",
            "Kernel host models",
            "K1a",
            "K2",
            "K1b",
            "K3",
            "K4",
            "K4b",
            "K5",
            "handshake",
            "host-model-not-evidence-row",
            "own process",
            "rootvnode",
            "flan-gpu-lab",
            "flan-loader",
            "rs-stage-run/1",
            "rs_stage_evidence.py",
            "Evidence boundary",
            "GPL-3.0-or-later",
            "Galberik Userland 2.0",
            "MIT",
            "fixtureOnly",
            "no El Nino",
        ],
    )

    if ERRORS:
        for error in ERRORS:
            print(f"FAIL: {error}", file=sys.stderr)
        print(f"FAIL: {len(ERRORS)} custom chain static check(s) failed", file=sys.stderr)
        return 1
    print(
        f"OK: {len(code_files)} custom model source(s), {len(required_tests)} test suites, "
        "Wave 3 models/fixtures, T3/loader GPL trees, ledger and notice checks passed"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
