#!/usr/bin/env python3
"""Generate a synthetic fixture package for the shim map test.

Usage: gen_shim_fixture.py OUT_DIR

The package imports file APIs, a gap API and a GDI+ gap API. Nothing is
executed; map_image only relocates and binds the IAT through pcm_shim_resolve.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL_DIR = ROOT / "tools" / "pcmod"
for entry in (str(TOOL_DIR), str(TOOL_DIR / "tests")):
    if entry not in sys.path:
        sys.path.insert(0, entry)

from pe_builder import build_pe  # noqa: E402
from pcmod.convert import convert_mod  # noqa: E402


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: gen_shim_fixture.py OUT_DIR", file=sys.stderr)
        return 2
    out_dir = Path(argv[1])
    out_dir.mkdir(parents=True, exist_ok=True)
    mod = out_dir / "work" / "filegap"
    (mod / "data").mkdir(parents=True, exist_ok=True)
    pe = build_pe(
        imports=[
            (
                "kernel32.dll",
                ["CreateFileW", "ReadFile", "WriteFile", "FindFirstFileW",
                 "WriteConsoleW", "FormatMessageW"],
            ),
            ("api-ms-win-crt-math-l1-1-0.dll", ["exp2f"]),
            ("gdiplus.dll", ["GdipSaveImageToFile"]),
        ],
        dll=True,
    )
    (mod / "filegap.asi").write_bytes(pe)
    (mod / "data" / "a.bin").write_bytes(b"hi")
    result = convert_mod(mod, out_dir / "filegap.pcm", mod_id="filegap",
                         mod_name="File Gap Mod")
    if result.exit_code != 0:
        raise RuntimeError(f"filegap fixture exit {result.exit_code}: {result.report}")
    print("filegap fixture written to", out_dir / "filegap.pcm")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
