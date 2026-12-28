#!/usr/bin/env python3
"""Stage the RS 14.42 wrapper page for the offline autoloader installer.

This fork reads the wrapper page from ``../el_nino`` at build time instead of
keeping a second copy in this tree. Only the files the wrapper actually loads
are copied into the installer's AppCache registry. Docs, provenance files,
unused payload binaries and older firmware offsets are not cached.

Files are copied byte-for-byte into the staged AppCache tree so the staged
hashes can be checked directly against the source wrapper. The wrapper tree is
never modified.
"""

import argparse
import os
import shutil
import sys

from gen_version import get_version_info

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
DEFAULT_FRONTEND_DIR = os.path.normpath(os.path.join(REPO_ROOT, "..", "el_nino"))

# Exact allow-list for the RS 14.42 wrapper. Every file the wrapper loads
# offline is listed here; anything else in ../el_nino is intentionally omitted.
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


def missing_files(frontend_dir):
    return [rel for rel in REQUIRED_FILES if not os.path.isfile(os.path.join(frontend_dir, rel))]


def main():
    parser = argparse.ArgumentParser(description="Stage the RS 14.42 wrapper page for the installer")
    parser.add_argument("--output-dir", help="Destination directory (e.g. build/autoloader)")
    parser.add_argument("--frontend-dir", default=DEFAULT_FRONTEND_DIR,
                        help=f"wrapper source directory (default {DEFAULT_FRONTEND_DIR})")
    parser.add_argument("--title", default=None, help="Unused; kept for Makefile compatibility")
    parser.add_argument("--version", default=None, help="Full version string")
    parser.add_argument("--build-time", default=None, help="Build time string")
    parser.add_argument("--check", action="store_true",
                        help="Only verify that every required wrapper file exists")
    args = parser.parse_args()

    frontend_dir = os.path.abspath(os.path.expanduser(args.frontend_dir))
    if not os.path.isdir(frontend_dir):
        raise SystemExit(f"wrapper frontend not found: {frontend_dir}")

    missing = missing_files(frontend_dir)
    if missing:
        raise SystemExit(
            "wrapper frontend is missing required files: " + ", ".join(missing)
        )
    if args.check:
        print(f"OK: {len(REQUIRED_FILES)} wrapper files available in {frontend_dir}")
        return 0

    if not args.output_dir:
        raise SystemExit("--output-dir is required unless --check is used")
    output_dir = os.path.abspath(os.path.expanduser(args.output_dir))

    version_info = get_version_info()
    version = args.version or version_info["full"]
    build_time = args.build_time or version_info["build_time"]

    if os.path.isdir(output_dir):
        shutil.rmtree(output_dir)
    os.makedirs(output_dir)

    for relative in REQUIRED_FILES:
        source = os.path.join(frontend_dir, relative)
        destination = os.path.join(output_dir, relative)
        os.makedirs(os.path.dirname(destination), exist_ok=True)
        shutil.copy2(source, destination)

    count = 0
    total = 0
    for root, _dirs, names in os.walk(output_dir):
        for name in names:
            full = os.path.join(root, name)
            count += 1
            total += os.path.getsize(full)
    print(f"Staged RS 14.42 wrapper page into {output_dir}")
    print(f"  files: {count} ({total} bytes)")
    print(f"  version: {version}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
