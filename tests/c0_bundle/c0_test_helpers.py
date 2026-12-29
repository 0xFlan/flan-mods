#!/usr/bin/env python3.11
"""Small shared helpers for the C0/C0.1 bundle checker tests."""

from __future__ import annotations

import importlib.util
import os
import shutil
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
TOOL = REPO / "tools" / "c0_bundle_check.py"


def load_checker(module_name: str):
    spec = importlib.util.spec_from_file_location(module_name, TOOL)
    module = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(module)
    return module


def find_bun() -> str | None:
    for candidate in (
        os.environ.get("BUN"),
        "/opt/homebrew/bin/bun",
        shutil.which("bun"),
    ):
        if candidate and Path(candidate).is_file():
            return candidate
    return None


def copy_bundle_files(source: Path, bundle_dir: Path, rels: list[str]) -> Path:
    if bundle_dir.exists():
        shutil.rmtree(bundle_dir)
    bundle_dir.mkdir(parents=True)
    for rel in rels:
        shutil.copyfile(source / rel, bundle_dir / rel)
    return bundle_dir
