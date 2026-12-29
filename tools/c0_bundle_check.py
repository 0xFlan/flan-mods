#!/usr/bin/env python3.11
"""Offline hashing and static checks for the C0/C0.1 entry-only bundles.

The tool reads only local files.  It never starts a browser, contacts a
console, sends a payload, or opens a network socket.  A bundle-only pass does
not authorize a console run: the approval record stays blocked while it is
the unfilled template.

Focused modules:
- ``rs_c0_common``: constants, pins, profile descriptors, shared errors/helpers
- ``rs_c0_static``: JS lexer and entry/index static audit
- ``rs_c0_bundle_lib``: approval validation, bundle audit, manifest writers
- ``rs_c0_contract``: shared C0.1 schema/approval/row/bundle validators
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

_TOOLS_DIR = str(Path(__file__).resolve().parent)
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)

from rs_c0_common import *  # noqa: E402,F401,F403
from rs_c0_static import *  # noqa: E402,F401,F403
from rs_c0_bundle_lib import *  # noqa: E402,F401,F403


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline C0 bundle hashing and static checks.")
    parser.add_argument("--bundle-dir", default=str(DEFAULT_BUNDLE_DIR), help="C0 bundle directory")
    parser.add_argument("--project-root", default=str(PROJECT_ROOT), help="root for pinned local files")
    parser.add_argument("--write-manifest", action="store_true", help="write bundle-manifest.json from current bundle files")
    parser.add_argument("--write-approval", action="store_true", help="write an unfilled C0-APPROVAL.json template for the current manifest")
    parser.add_argument("--bundle-only", action="store_true", help="allow the incomplete approval template; never authorizes a run")
    args = parser.parse_args(argv)
    try:
        bundle_dir = Path(args.bundle_dir)
        if args.write_manifest or args.write_approval:
            results: dict[str, Any] = {}
            if args.write_manifest:
                results["manifest"] = write_manifest(bundle_dir)
            if args.write_approval:
                results["approval"] = write_approval_template(bundle_dir)
            if len(results) == 1:
                print(json.dumps(next(iter(results.values())), indent=2, sort_keys=True) + "\n", end="")
            else:
                print(json.dumps(results, indent=2, sort_keys=True) + "\n", end="")
            return EXIT_OK
        result = audit_bundle(bundle_dir, Path(args.project_root))
        if args.bundle_only:
            print(json.dumps(result, indent=2, sort_keys=True) + "\n", end="")
            return EXIT_OK
        if not result["run_ready"]:
            raise C0CheckError(
                "APPROVAL_INCOMPLETE",
                "C0 console run is blocked: approval record is incomplete (missing: "
                + ", ".join(result["missing_approval_fields"])
                + ")",
            )
        print(json.dumps(result, indent=2, sort_keys=True) + "\n", end="")
        return EXIT_OK
    except C0CheckError as exc:
        error = {
            "schema": "rs-c0-check-error/1",
            "ok": False,
            "error": {"code": exc.code, "message": exc.message},
        }
        if exc.details is not None:
            error["error"]["details"] = exc.details
        print(json.dumps(error, sort_keys=True), file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    sys.exit(main())
