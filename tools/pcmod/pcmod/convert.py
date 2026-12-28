"""Orchestrate conversion of a PC mod directory into an rs-pcmod/1 package."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import __version__, limits
from .assets import scan_mod_dir
from .container import BlobSource, write_package
from .errors import PcmodError
from .image import convert_pe_image
from .report import build_report

_ID_BAD = re.compile(r"[^a-z0-9_.-]+")
_HASH_CHUNK = 1024 * 1024


@dataclass
class ConvertResult:
    package_path: Path
    manifest: dict[str, Any]
    report: dict[str, Any]
    exit_code: int


def default_id(out_path: str | Path) -> str:
    """Derive a valid package id from the output file name."""

    stem = Path(str(out_path)).stem.lower()
    mapped = _ID_BAD.sub("_", stem)
    mapped = re.sub(r"_+", "_", mapped)
    mapped = mapped.strip("_.-")
    mapped = mapped[:32].rstrip("_.-")
    if len(mapped) >= 2 and limits.ID_RE.match(mapped):
        return mapped
    candidate = ("mod_" + mapped)[:32].rstrip("_.-")
    if not limits.ID_RE.match(candidate):
        return "mod"
    return candidate


def _validate_id(mod_id: str) -> None:
    if not isinstance(mod_id, str) or not limits.ID_RE.match(mod_id):
        raise PcmodError(
            "USAGE",
            "package id must match ^[a-z0-9][a-z0-9_.-]{1,31}$",
        )


def _validate_name(name: str) -> None:
    if not isinstance(name, str) or not name:
        raise PcmodError("USAGE", "package name must be a non-empty string")
    try:
        encoded = name.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise PcmodError("USAGE", "package name must be valid UTF-8") from exc
    if len(encoded) > limits.MAX_PACKAGE_NAME_BYTES:
        raise PcmodError(
            "USAGE",
            f"package name must be at most {limits.MAX_PACKAGE_NAME_BYTES} UTF-8 bytes",
        )


def _read_module(path: Path, name: str) -> bytes:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise PcmodError("IO_ERROR", f"cannot stat module {name}: {exc}") from exc
    if size > limits.MAX_PE_FILE_BYTES:
        raise PcmodError(
            "PE_TOO_LARGE",
            f"module {name} is {size} bytes; limit is {limits.MAX_PE_FILE_BYTES}",
        )
    try:
        with open(path, "rb") as fh:
            data = fh.read(limits.MAX_PE_FILE_BYTES + 1)
    except OSError as exc:
        raise PcmodError("IO_ERROR", f"cannot read module {name}: {exc}") from exc
    if len(data) > limits.MAX_PE_FILE_BYTES:
        raise PcmodError(
            "PE_TOO_LARGE",
            f"module {name} exceeds {limits.MAX_PE_FILE_BYTES} bytes",
        )
    return data


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(_HASH_CHUNK)
                if not chunk:
                    break
                digest.update(chunk)
    except OSError as exc:
        raise PcmodError("IO_ERROR", f"cannot hash output package: {exc}") from exc
    return digest.hexdigest()


def _image_loadable(image: Any) -> bool:
    """Read flags.loadable from a ConvertedImage (via manifest() or attribute)."""

    meta: Any = None
    manifest_fn = getattr(image, "manifest", None)
    if callable(manifest_fn):
        meta = manifest_fn()
    flags: Any = None
    if isinstance(meta, dict):
        flags = meta.get("flags")
    if flags is None:
        flags = getattr(image, "flags", None)
    if isinstance(flags, dict):
        return bool(flags.get("loadable", False))
    if isinstance(flags, bool):
        return flags
    return False


def convert_mod(
    mod_dir: str | Path,
    out_path: str | Path,
    *,
    mod_id: str | None = None,
    mod_name: str | None = None,
    strict: bool = False,
    force: bool = False,
) -> ConvertResult:
    """Convert one PC mod directory into one rs-pcmod/1 package file.

    Structural failures raise PcmodError and write no package. With strict,
    any image with loadable == false raises NOT_LOADABLE and writes no
    package. Without strict, gaps produce a package and exit_code 3.
    """

    mod_dir = Path(mod_dir)
    out_path = Path(out_path)

    if mod_id is None:
        mod_id = default_id(out_path)
    if mod_name is None:
        mod_name = mod_id
    _validate_id(mod_id)
    _validate_name(mod_name)

    try:
        exists = out_path.exists()
    except OSError as exc:
        raise PcmodError("IO_ERROR", f"cannot check output path: {exc}") from exc
    if exists and not force:
        raise PcmodError("OUTPUT_EXISTS", f"output already exists: {out_path}")
    if exists and out_path.is_dir():
        raise PcmodError("OUTPUT_EXISTS", f"output path is a directory: {out_path}")

    scan = scan_mod_dir(mod_dir)
    scan_warnings = [str(w) for w in getattr(scan, "warnings", [])]

    images: list[tuple[dict[str, Any], bytes]] = []
    image_warnings: dict[str, list[str]] = {}
    not_loadable: list[str] = []

    for module in getattr(scan, "modules", []):
        name = str(module.name)
        data = _read_module(Path(module.path), name)
        converted = convert_pe_image(name, data)
        meta = converted.manifest()
        images.append((meta, converted.blob))
        image_warnings[name] = list(getattr(converted, "warnings", []))
        if not _image_loadable(converted):
            not_loadable.append(name)

    if strict and not_loadable:
        raise PcmodError(
            "NOT_LOADABLE",
            "conversion has compatibility gaps in image(s): " + ", ".join(not_loadable),
            detail={"not_loadable": not_loadable},
        )

    files: list[tuple[dict[str, Any], BlobSource]] = []
    for asset in getattr(scan, "files", []):
        source = Path(asset.source)
        if not source.is_file():
            raise PcmodError("IO_ERROR", f"asset vanished before packing: {asset.path}")
        files.append(
            (
                {"path": str(asset.path), "role": str(asset.role)},
                BlobSource.from_path(source),
            )
        )

    try:
        manifest = write_package(
            out_path,
            mod_id=mod_id,
            name=mod_name,
            images=images,
            files=files,
            generator=f"rs-pcmod {__version__}",
        )
    except PcmodError:
        raise
    except OSError as exc:
        raise PcmodError("IO_ERROR", f"cannot write package: {exc}") from exc

    try:
        package_size = out_path.stat().st_size
    except OSError as exc:
        raise PcmodError("IO_ERROR", f"cannot stat written package: {exc}") from exc
    package_sha256 = _hash_file(out_path)

    all_loadable = not not_loadable
    exit_code = 0 if all_loadable else 3
    report = build_report(
        manifest,
        package_path=str(out_path),
        package_bytes=package_size,
        package_sha256=package_sha256,
        scan_warnings=scan_warnings,
        exit_code=exit_code,
        image_warnings=image_warnings,
    )
    return ConvertResult(
        package_path=out_path,
        manifest=manifest,
        report=report,
        exit_code=exit_code,
    )
