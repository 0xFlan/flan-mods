# SPDX-License-Identifier: MIT
"""Convert verified VIModLoader downloads into rs-pcmod/1 packages.

Host-only adapter around tools/pcmod.  The caller has already verified the
downloaded ZIP size and SHA-256.  This module extracts the selected files with
the existing console.build_vimod_tree() layout rules, converts the tree, and
validates the resulting package before upload.  It never executes mod code.

VISE-dependent entries/packages and vehicle packs are rejected here for the
first PC-mod runtime version.  The stage marker stays in place and no stamp
is written when these errors are raised.
"""

from __future__ import annotations

import hashlib
import re
import sys
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import modbrowser as mb

_REPO_ROOT = Path(__file__).resolve().parents[2]
_PCMOD_DIR = _REPO_ROOT / "tools" / "pcmod"
if str(_PCMOD_DIR) not in sys.path:
    sys.path.insert(0, str(_PCMOD_DIR))

from pcmod.container import read_package  # noqa: E402
from pcmod.convert import convert_mod  # noqa: E402
from pcmod.errors import PcmodError  # noqa: E402

MAX_PACKAGE_NAME_BYTES = 64
HASH_CHUNK = 1024 * 1024


class PcConvertError(mb.VerificationError):
    """A conversion failure with a stable error code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class VimodPackage:
    package_path: Path
    size: int
    sha256: str
    files: int
    images: int
    manifest: dict[str, Any]


_VISE_RE = re.compile(r"(?<![a-z0-9])vise(?![a-z])")
_VEHICLE_PART_RE = re.compile(r"^levels\.o6tail\.part[0-9]+$")


def _is_vise_requirement(token: str) -> bool:
    # Catch names such as vise, vise-luau, vise.luau, vise1, VISE 1.1.0 and
    # vise>=1.1 without matching unrelated words that merely contain "vise".
    return bool(_VISE_RE.search(token.lower()))


def gate_entry(entry: mb.ModEntry) -> None:
    """Reject catalog entries the current PC-mod runtime cannot run."""
    if entry.kind == "vehicle_pack":
        raise PcConvertError(
            "UNSUPPORTED_VEHICLE_PACK",
            f"{entry.id}: vehicle packs need a converter that is not available yet",
        )
    if any(_is_vise_requirement(token) for token in entry.requires):
        raise PcConvertError(
            "NEEDS_VISE",
            f"{entry.id}: VISE-dependent mods are not supported yet",
        )


def _package_name(entry: mb.ModEntry) -> str:
    text = entry.name.strip() or entry.id
    encoded = text.encode("utf-8")
    if len(encoded) <= MAX_PACKAGE_NAME_BYTES:
        return text
    cut = encoded[:MAX_PACKAGE_NAME_BYTES]
    while cut:
        try:
            shortened = cut.decode("utf-8", "strict").rstrip()
            return shortened or entry.id
        except UnicodeDecodeError:
            # The cut landed inside a multi-byte code point. Remove one byte
            # and try again so the result is always valid UTF-8.
            cut = cut[:-1]
    return entry.id


def _has_vise_path(rel_path: str) -> bool:
    parts = [part for part in rel_path.replace("\\", "/").lower().split("/") if part]
    if not parts:
        return False
    if parts[-1] == "vise.mod.json" or "vise" in parts:
        return True
    return any(part in ("plugins", "scripts") for part in parts[:-1])


def _has_vehicle_pack_path(rel_path: str) -> bool:
    parts = [part for part in rel_path.replace("\\", "/").lower().split("/") if part]
    if not parts:
        return False
    if parts[0] == "real vehicles pack":
        return True
    base = parts[-1]
    return base == "pack-extras.zip" or bool(_VEHICLE_PART_RE.fullmatch(base))


def _scan_archive_for_vehicle_pack(archive_path: Path) -> None:
    """Reject a vimod archive that carries a vehicle-pack layout."""
    try:
        with zipfile.ZipFile(archive_path) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                rel = info.filename.replace("\\", "/")
                if _has_vehicle_pack_path(rel):
                    raise PcConvertError(
                        "UNSUPPORTED_VEHICLE_PACK",
                        f"vehicle-pack files are not supported yet ({rel})",
                    )
    except (zipfile.BadZipFile, OSError):
        # The tree builder reports malformed or unreadable archives.
        return


def _scan_tree_for_vise(root: Path) -> None:
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise PcConvertError("VERIFY", f"symlink in converted tree: {path.name}")
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        lowered = rel.lower()
        if _has_vise_path(rel) or lowered.endswith((".lua", ".luau")):
            raise PcConvertError(
                "NEEDS_VISE",
                f"VISE or Luau files are not supported yet: {rel}",
            )


def check_package_manifest(manifest: dict[str, Any], mod_id: str) -> None:
    """Validate the converted manifest against the supported runtime subset."""
    if not isinstance(manifest, dict) or manifest.get("format") != "rs-pcmod/1":
        raise PcConvertError("VERIFY", "converted package is not rs-pcmod/1")
    if manifest.get("id") != mod_id:
        raise PcConvertError("VERIFY", "converted package id does not match catalog id")
    images = manifest.get("images")
    if not isinstance(images, list) or not images:
        raise PcConvertError("NO_IMAGE", f"{mod_id}: package has no loadable image")
    files = manifest.get("files")
    if not isinstance(files, list):
        raise PcConvertError("VERIFY", "converted package has no file list")
    for item in files:
        if not isinstance(item, dict):
            raise PcConvertError("VERIFY", "converted package file entry is invalid")
        role = str(item.get("role", ""))
        rel = str(item.get("path", ""))
        if role == "vehicle_pack" or _has_vehicle_pack_path(rel):
            raise PcConvertError(
                "UNSUPPORTED_VEHICLE_PACK",
                f"{mod_id}: vehicle-pack files are not supported yet ({rel or role})",
            )
        if role in ("script", "plugin"):
            raise PcConvertError(
                "NEEDS_VISE",
                f"{mod_id}: VISE script/plugin files are not supported yet ({rel or role})",
            )
        if _has_vise_path(rel):
            raise PcConvertError(
                "NEEDS_VISE",
                f"{mod_id}: VISE path is not supported yet ({rel})",
            )
    for image in images:
        if not isinstance(image, dict):
            raise PcConvertError("VERIFY", "converted package image entry is invalid")
        flags = image.get("flags")
        if not isinstance(flags, dict) or not flags.get("loadable"):
            raise PcConvertError("NOT_LOADABLE", f"{mod_id}: package image is not loadable")
        for imp in image.get("imports", []):
            if not isinstance(imp, dict):
                raise PcConvertError("VERIFY", "converted package import entry is invalid")
            key = str(imp.get("key", "")).lower()
            group = str(imp.get("group", "")).lower()
            if key.startswith("vise!") or group.startswith("vise."):
                raise PcConvertError(
                    "NEEDS_VISE",
                    f"{mod_id}: VISE import is not supported yet ({imp.get('key', '')})",
                )


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(HASH_CHUNK), b""):
                if not chunk:
                    break
                digest.update(chunk)
    except OSError as exc:
        raise PcConvertError("IO", f"cannot hash converted package: {exc}") from None
    return digest.hexdigest()


def _wrap_pcmod_error(entry: mb.ModEntry, exc: PcmodError) -> PcConvertError:
    code = "IO" if exc.code == "IO_ERROR" else exc.code
    return PcConvertError(code, f"{entry.id}: {exc.message}")


def convert_vimod(
    entry: mb.ModEntry,
    archive_path: Path,
    out_pcm: Path,
    *,
    tree_builder: Callable[[mb.ModEntry, Path, Path], list[str]] | None = None,
) -> VimodPackage:
    """Extract ENTRY's VIModLoader tree, convert it, and verify the package."""
    gate_entry(entry)
    if tree_builder is None:
        from console import build_vimod_tree as tree_builder  # type: ignore[no-redef]

    out_pcm = Path(out_pcm)
    try:
        out_pcm.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise PcConvertError("IO", f"{entry.id}: cannot create output folder: {exc}") from None

    _scan_archive_for_vehicle_pack(Path(archive_path))
    with tempfile.TemporaryDirectory(prefix=".rs-vimod-tree-", dir=str(out_pcm.parent)) as temp:
        tree = Path(temp) / "tree"
        try:
            tree_builder(entry, Path(archive_path), tree)
        except mb.ModBrowserError:
            raise
        except Exception as exc:
            raise PcConvertError("VERIFY", f"{entry.id}: cannot build mod tree: {exc}") from None
        _scan_tree_for_vise(tree)
        try:
            convert_mod(
                tree,
                out_pcm,
                mod_id=entry.id,
                mod_name=_package_name(entry),
                strict=True,
                force=True,
            )
        except PcmodError as exc:
            raise _wrap_pcmod_error(entry, exc) from None
        except OSError as exc:
            raise PcConvertError("IO", f"{entry.id}: conversion failed: {exc}") from None

    try:
        raw = out_pcm.read_bytes()
    except OSError as exc:
        raise PcConvertError("IO", f"{entry.id}: cannot read converted package: {exc}") from None
    try:
        package = read_package(raw, verify_hashes=True)
    except PcmodError as exc:
        raise _wrap_pcmod_error(entry, exc) from None
    check_package_manifest(package.manifest, entry.id)
    try:
        size = out_pcm.stat().st_size
    except OSError as exc:
        raise PcConvertError("IO", f"{entry.id}: cannot stat converted package: {exc}") from None
    return VimodPackage(
        package_path=out_pcm,
        size=size,
        sha256=_sha256_file(out_pcm),
        files=len(package.manifest.get("files", [])),
        images=len(package.manifest.get("images", [])),
        manifest=package.manifest,
    )
