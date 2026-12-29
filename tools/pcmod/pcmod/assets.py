"""Mod folder scanning for rs-pcmod (see docs/contracts/RS-PCMOD.md 5.1, 5.3).

The scanner never reads file contents and never follows symlinks. It returns
regular files classified as PE module inputs or data assets, plus warnings
for skipped entries. All path and limit checks are fail-closed.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .errors import PcmodError
from .limits import MAX_FILES, MAX_IMAGES, MAX_INPUT_FILES, MAX_PATH_BYTES

_INSTALLER_NAMES = frozenset(
    {"install.bat", "install.cmd", "vicehook.dll", "xinput1_4.dll"}
)
_INSTALLER_EXTS = frozenset({".exe", ".ps1"})
_MODULE_EXTS = frozenset({".asi", ".dll"})
_SCRIPT_EXTS = frozenset({".luau", ".lua"})
_PLUGIN_DIRS = frozenset({"plugins", "scripts"})
_PACK_PART_RE = re.compile(r"levels\.o6tail\.part[0-9]+")
_VEHICLE_PACK_PREFIX = "real vehicles pack/"


@dataclass
class ModuleInput:
    """A top-level PE module candidate (.asi or .dll)."""

    name: str
    path: Path
    size: int


@dataclass
class AssetFile:
    """A regular data file to pack with a classified role."""

    path: str
    source: Path
    role: str
    size: int


@dataclass
class ScanResult:
    """Result of scanning one mod directory."""

    modules: list[ModuleInput] = field(default_factory=list)
    files: list[AssetFile] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _ascii_lower(text: str) -> str:
    return "".join(chr(ord(ch) + 32) if "A" <= ch <= "Z" else ch for ch in text)


def _validate_relpath(rel: str) -> str:
    """Validate a relative POSIX path and return it unchanged."""

    if not rel or rel.startswith("/"):
        raise PcmodError("INPUT_PATH", f"invalid relative path: {rel!r}")
    try:
        encoded = rel.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise PcmodError("INPUT_PATH", f"path is not valid UTF-8: {rel!r}") from exc
    if len(encoded) > MAX_PATH_BYTES:
        raise PcmodError(
            "INPUT_PATH", f"path exceeds {MAX_PATH_BYTES} bytes: {rel!r}"
        )
    if "\\" in rel or ":" in rel or "\x00" in rel:
        raise PcmodError("INPUT_PATH", f"path has a forbidden character: {rel!r}")
    parts = rel.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            raise PcmodError("INPUT_PATH", f"invalid path component: {rel!r}")
    return rel


def _split_ext(base: str) -> str:
    """Return the lowercase extension of a base name, including the dot."""

    dot = base.rfind(".")
    if dot <= 0:
        return ""
    return base[dot:].lower()


def _is_installer(base: str, ext: str) -> bool:
    low = base.lower()
    return low in _INSTALLER_NAMES or ext in _INSTALLER_EXTS


def classify_role(rel: str, base: str, ext: str) -> str:
    """Classify a non-module packed file per contract section 5.1."""

    low_path = rel.lower()
    low_base = base.lower()
    parts = low_path.split("/")

    if (
        low_path.startswith(_VEHICLE_PACK_PREFIX)
        or _PACK_PART_RE.fullmatch(low_base) is not None
        or low_base == "pack-extras.zip"
    ):
        return "vehicle_pack"
    if ext in _SCRIPT_EXTS or low_base == "vise.mod.json":
        return "script"
    dirs = parts[:-1]
    if any(d in _PLUGIN_DIRS for d in dirs) or (dirs and dirs[0] == "vise"):
        return "plugin"
    return "data"


# Backwards-compatible internal alias used by scan_mod_dir.
_classify_role = classify_role

def scan_mod_dir(mod_dir: str | Path) -> ScanResult:
    """Scan a mod directory without reading file contents or following links."""

    root = Path(mod_dir)
    if not root.exists():
        raise PcmodError("INPUT_NOT_FOUND", f"input path does not exist: {root}")
    if not root.is_dir():
        raise PcmodError("INPUT_NOT_DIR", f"input path is not a directory: {root}")
    root = root.resolve()

    result = ScanResult()
    warnings = result.warnings
    visited = 0
    path_keys: set[str] = set()
    image_keys: set[str] = set()
    module_count = 0
    file_count = 0

    # Iterative depth-first walk. Sorting entries and pushing directories in
    # reverse keeps warnings deterministic across file systems.
    stack: list[tuple[Path, str]] = [(root, "")]
    while stack:
        directory, prefix = stack.pop()
        try:
            with os.scandir(directory) as it:
                entries = list(it)
        except OSError as exc:
            raise PcmodError(
                "INPUT_NOT_FOUND", f"cannot read directory: {directory}: {exc}"
            ) from exc
        entries.sort(key=lambda entry: entry.name)

        subdirs: list[tuple[Path, str]] = []
        for entry in entries:
            visited += 1
            if visited > MAX_INPUT_FILES:
                raise PcmodError(
                    "INPUT_TOO_MANY",
                    f"input has more than {MAX_INPUT_FILES} directory entries",
                )
            name = entry.name
            rel = f"{prefix}/{name}" if prefix else name

            try:
                is_link = entry.is_symlink()
            except OSError:
                is_link = True
            if is_link:
                warnings.append(f"SKIP_SYMLINK: {rel}")
                continue

            _validate_relpath(rel)

            try:
                is_dir = entry.is_dir(follow_symlinks=False)
                is_file = entry.is_file(follow_symlinks=False)
            except OSError:
                warnings.append(f"SKIP_SPECIAL: {rel}")
                continue

            if is_dir:
                subdirs.append((Path(entry.path), rel))
                continue
            if not is_file:
                warnings.append(f"SKIP_SPECIAL: {rel}")
                continue

            try:
                size = entry.stat(follow_symlinks=False).st_size
            except OSError:
                warnings.append(f"SKIP_SPECIAL: {rel}")
                continue

            ext = _split_ext(name)
            base = name
            if _is_installer(base, ext):
                warnings.append(f"SKIP_INSTALLER: {rel}")
                continue

            top_level = "/" not in rel
            if top_level and ext in _MODULE_EXTS:
                image_key = _ascii_lower(name)
                if image_key in image_keys:
                    raise PcmodError(
                        "INPUT_DUPLICATE_IMAGE",
                        f"duplicate image name (case-insensitive): {rel}",
                    )
                path_key = _ascii_lower(rel)
                if path_key in path_keys:
                    raise PcmodError(
                        "INPUT_DUPLICATE_PATH",
                        f"duplicate path (case-insensitive): {rel}",
                    )
                module_count += 1
                if module_count > MAX_IMAGES:
                    raise PcmodError(
                        "INPUT_IMAGE_LIMIT",
                        f"input has more than {MAX_IMAGES} modules",
                    )
                image_keys.add(image_key)
                path_keys.add(path_key)
                result.modules.append(
                    ModuleInput(name=name, path=Path(entry.path), size=size)
                )
                continue

            path_key = _ascii_lower(rel)
            if path_key in path_keys:
                raise PcmodError(
                    "INPUT_DUPLICATE_PATH",
                    f"duplicate path (case-insensitive): {rel}",
                )
            file_count += 1
            if file_count > MAX_FILES:
                raise PcmodError(
                    "INPUT_LIMIT", f"input has more than {MAX_FILES} files"
                )
            path_keys.add(path_key)
            result.files.append(
                AssetFile(
                    path=rel,
                    source=Path(entry.path),
                    role=_classify_role(rel, base, ext),
                    size=size,
                )
            )

        for subdir in reversed(subdirs):
            stack.append(subdir)

    if not result.modules and not result.files:
        warnings.append("EMPTY_MOD: no modules or files found")

    result.modules.sort(key=lambda item: item.name.encode("utf-8"))
    result.files.sort(key=lambda item: item.path.encode("utf-8"))
    return result
