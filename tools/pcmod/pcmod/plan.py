"""Host-only preflight planner for PC mods (rs-pcmod-plan/1).

SPDX-License-Identifier: MIT

Reads one local mod folder, one local rs-pcmod/1 package, or a local copy of
the VIModLoader mod directory layout. It never contacts a console, opens a
socket, executes mod code, or writes files. The CLI is responsible for any
--out write.

The plan is deterministic: no absolute paths, timestamps, usernames or
host-specific values are stored in the JSON object.
"""

from __future__ import annotations

import errno
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import limits
from .assets import AssetFile, ModuleInput, scan_mod_dir
from .container import read_package_metadata
from .convert import default_id
from .errors import PcmodError
from .image import ConvertedImage, convert_pe_image

_PAGE_ESTIMATE = limits.GAME_PAGE_SIZE
_LIBRARY_MARKER_DIRS = frozenset({"real vehicles pack", "supergta", "vi-emotes", "vise"})
_VISE_MARKER_DIR = "vise"


@dataclass
class PlanResult:
    """A built preflight plan and its command exit code."""

    data: dict[str, Any]
    exit_code: int
    input_path: str


def _ascii_lower(text: str) -> str:
    return "".join(chr(ord(ch) + 32) if "A" <= ch <= "Z" else ch for ch in text)


def _name_key(text: str) -> str:
    """Case-insensitive key for matching a module stem to its companion folder."""

    low = _ascii_lower(text)
    return "".join(ch for ch in low if ch.isalnum())


def _unique_sorted(items: Any) -> list[str]:
    return sorted({str(item) for item in items if str(item)})


def _round_page(size: int) -> int:
    if size <= 0:
        return 0
    return (size + _PAGE_ESTIMATE - 1) // _PAGE_ESTIMATE * _PAGE_ESTIMATE


def _stat_input(path: Path) -> os.stat_result:
    try:
        st = path.lstat()
    except FileNotFoundError as exc:
        raise PcmodError("INPUT_NOT_FOUND", f"input path does not exist: {path}") from exc
    except OSError as exc:
        raise PcmodError("IO_ERROR", f"cannot stat {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise PcmodError("INPUT_PATH", f"input path must not be a symlink: {path}")
    return st


def _open_regular(path: Path, what: str) -> tuple[int, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError as exc:
        raise PcmodError("INPUT_NOT_FOUND", f"{what} not found: {path}") from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PcmodError(
                "INPUT_NOT_FOUND", f"{what} must not be a symlink: {path}"
            ) from exc
        raise PcmodError("IO_ERROR", f"cannot open {what} {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PcmodError("INPUT_NOT_FOUND", f"{what} is not a regular file: {path}")
        return fd, st
    except BaseException:
        os.close(fd)
        raise


def _read_regular_limited(path: Path, limit: int, limit_code: str, what: str) -> bytes:
    fd, st = _open_regular(path, what)
    try:
        if st.st_size > limit:
            raise PcmodError(
                limit_code,
                f"{what} is {st.st_size} bytes; limit is {limit}",
            )
        chunks: list[bytes] = []
        total = 0
        while total <= limit:
            try:
                chunk = os.read(fd, min(1024 * 1024, limit + 1 - total))
            except OSError as exc:
                raise PcmodError("IO_ERROR", f"cannot read {what}: {exc}") from exc
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > limit:
            raise PcmodError(limit_code, f"{what} exceeds the limit of {limit} bytes")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _read_module(module: ModuleInput) -> bytes:
    return _read_regular_limited(
        module.path,
        limits.MAX_PE_FILE_BYTES,
        "PE_TOO_LARGE",
        f"module {module.name}",
    )


def _is_vise_import(item: dict[str, Any]) -> bool:
    key = str(item.get("key", "")).lower()
    group = str(item.get("group", "")).lower()
    return key.startswith("vise!") or group.startswith("vise.")


def _is_vehicle_pack_path(path: str) -> bool:
    """Classify vehicle-pack paths even when the manifest role says data."""

    low = _ascii_lower(path)
    if low.startswith("real vehicles pack/"):
        return True
    base = low.rsplit("/", 1)[-1]
    if base == "pack-extras.zip":
        return True
    prefix = "levels.o6tail.part"
    if base.startswith(prefix) and len(base) > len(prefix):
        suffix = base[len(prefix) :]
        return all("0" <= ch <= "9" for ch in suffix)
    return False


def _is_vise_path(path: str) -> bool:
    """Classify VISE/script/plugin paths even when the role says data."""

    low = _ascii_lower(path)
    if low == "vise" or low.startswith("vise/"):
        return True
    if low.startswith("plugins/") or low.startswith("scripts/"):
        return True
    if "/plugins/" in low or "/scripts/" in low:
        return True
    base = low.rsplit("/", 1)[-1]
    if base == "vise.mod.json":
        return True
    return low.endswith(".lua") or low.endswith(".luau")


def _image_entry_from_converted(converted: ConvertedImage) -> dict[str, Any]:
    imports = list(converted.imports)
    covered = sum(1 for item in imports if bool(item.get("covered")))
    unknown = _unique_sorted(
        item.get("key", "") for item in imports if not bool(item.get("covered"))
    )
    return {
        "name": converted.name,
        "image_size": int(converted.image_size),
        "loadable": bool(converted.flags.get("loadable")),
        "imports": {
            "total": len(imports),
            "covered": covered,
            "unknown": unknown,
        },
        "relocs": len(converted.relocs),
        "tls_callbacks": len(converted.tls_callbacks),
    }


def _image_entry_from_manifest(image: dict[str, Any]) -> dict[str, Any]:
    imports = [item for item in image.get("imports", []) if isinstance(item, dict)]
    covered = sum(1 for item in imports if bool(item.get("covered")))
    unknown = _unique_sorted(
        item.get("key", "") for item in imports if not bool(item.get("covered"))
    )
    flags = image.get("flags", {})
    return {
        "name": str(image.get("name", "")),
        "image_size": int(image.get("image_size", 0)),
        "loadable": bool(flags.get("loadable", False)) if isinstance(flags, dict) else False,
        "imports": {
            "total": len(imports),
            "covered": covered,
            "unknown": unknown,
        },
        "relocs": len(image.get("relocs", [])),
        "tls_callbacks": len(image.get("tls_callbacks", [])),
    }


def _files_summary(files: list[dict[str, Any]]) -> dict[str, Any]:
    by_role: dict[str, int] = {role: 0 for role in limits.FILE_ROLES}
    total_bytes = 0
    for entry in files:
        role = str(entry.get("role", "data"))
        by_role[role] = by_role.get(role, 0) + 1
        size = entry.get("size", 0)
        if isinstance(size, int) and size > 0:
            total_bytes += size
    return {"count": len(files), "bytes": total_bytes, "by_role": by_role}


def _build_mod(
    *,
    mod_id: str,
    name: str,
    source_kind: str,
    source_path: str,
    package_sha256: str | None,
    images: list[dict[str, Any]],
    raw_imports: list[dict[str, Any]],
    files: list[dict[str, Any]],
    warnings: list[str],
    invalid_details: list[str],
) -> dict[str, Any]:
    blockers: set[tuple[str, str]] = set()

    for detail in invalid_details:
        blockers.add(("INVALID_INPUT", detail))

    if not images and not invalid_details:
        blockers.add(("NO_IMAGE", "no .asi/.dll modules"))

    vehicle_set: set[str] = set()
    vise_set: set[str] = set()
    for entry in files:
        path = str(entry.get("path", ""))
        if not path:
            continue
        if entry.get("role") == "vehicle_pack" or _is_vehicle_pack_path(path):
            vehicle_set.add(path)
        if entry.get("role") in ("script", "plugin") or _is_vise_path(path):
            vise_set.add(path)
    vehicle_paths = sorted(vehicle_set)
    if vehicle_paths:
        blockers.add(("VEHICLE_PACK", f"{len(vehicle_paths)} vehicle_pack file(s)"))

    vise_files = sorted(vise_set)
    vise_keys = _unique_sorted(item.get("key", "") for item in raw_imports if _is_vise_import(item))
    if vise_files or vise_keys:
        parts: list[str] = []
        if vise_files:
            parts.append(f"{len(vise_files)} script/plugin file(s)")
        if vise_keys:
            shown = vise_keys[:4]
            extra = len(vise_keys) - len(shown)
            text = ", ".join(shown)
            if extra > 0:
                text += f", +{extra} more"
            parts.append(f"VISE imports: {text}")
        blockers.add(("NEEDS_VISE", "; ".join(parts)))

    unknown_keys = _unique_sorted(
        item.get("key", "") for item in raw_imports if not bool(item.get("covered"))
    )
    for key in unknown_keys:
        blockers.add(("UNKNOWN_IMPORT", key))

    not_loadable = sorted(
        {str(image.get("name", "")) for image in images if not bool(image.get("loadable"))}
    )
    if not_loadable:
        blockers.add(("NOT_LOADABLE", ", ".join(not_loadable)))

    file_summary = _files_summary(files)
    image_bytes = sum(int(image.get("image_size", 0)) for image in images)
    image_mapped_bytes = sum(
        _round_page(int(image.get("image_size", 0))) for image in images
    )

    blockers_list = [
        {"code": code, "detail": detail} for code, detail in sorted(blockers)
    ]
    return {
        "id": mod_id,
        "name": name,
        "source_kind": source_kind,
        "source_path": source_path,
        "package_sha256": package_sha256,
        "status": "ready" if not blockers_list else "blocked",
        "blockers": blockers_list,
        "warnings": _unique_sorted(warnings),
        "images": sorted(images, key=lambda item: str(item.get("name", "")).encode("utf-8")),
        "dependencies": {
            "vise": bool(vise_files or vise_keys),
            "vehicle_pack": bool(vehicle_paths),
        },
        "files": file_summary,
        "memory": {
            "image_bytes": image_bytes,
            "image_mapped_bytes": image_mapped_bytes,
            "file_bytes": int(file_summary["bytes"]),
        },
    }


def _blocked_blob_package(path: Path, detail: str) -> dict[str, Any]:
    """Build a blocked plan entry when a package fails blob hash checks."""

    display = path.stem or "mod"
    mod_id = default_id(display)
    file_summary = _files_summary([])
    return {
        "id": mod_id,
        "name": display,
        "source_kind": "package",
        "source_path": ".",
        "package_sha256": None,
        "status": "blocked",
        "blockers": [{"code": "BAD_BLOB_HASH", "detail": detail}],
        "warnings": [],
        "images": [],
        "dependencies": {"vise": False, "vehicle_pack": False},
        "files": file_summary,
        "memory": {
            "image_bytes": 0,
            "image_mapped_bytes": 0,
            "file_bytes": int(file_summary["bytes"]),
        },
    }


def _plan_package(path: Path) -> tuple[dict[str, Any], list[str]]:
    meta = read_package_metadata(path)
    manifest = meta.manifest
    sha256 = meta.sha256

    images: list[dict[str, Any]] = []
    raw_imports: list[dict[str, Any]] = []
    for image in manifest.get("images", []):
        if not isinstance(image, dict):
            continue
        images.append(_image_entry_from_manifest(image))
        for item in image.get("imports", []):
            if isinstance(item, dict):
                raw_imports.append(item)

    files: list[dict[str, Any]] = []
    for entry in manifest.get("files", []):
        if not isinstance(entry, dict):
            continue
        files.append(
            {
                "path": str(entry.get("path", "")),
                "role": str(entry.get("role", "data")),
                "size": int(entry.get("size", 0)),
            }
        )

    mod = _build_mod(
        mod_id=str(manifest.get("id", "mod")),
        name=str(manifest.get("name", "")),
        source_kind="package",
        source_path=".",
        package_sha256=sha256,
        images=images,
        raw_imports=raw_imports,
        files=files,
        warnings=[],
        invalid_details=[],
    )
    return mod, []


def _assets_to_files(assets: list[AssetFile]) -> list[dict[str, Any]]:
    return [
        {
            "path": str(asset.path),
            "role": str(asset.role),
            "size": int(asset.size),
        }
        for asset in assets
    ]


def _plan_single_mod(root: Path) -> tuple[list[dict[str, Any]], list[str]]:
    scan = scan_mod_dir(root)
    images: list[dict[str, Any]] = []
    raw_imports: list[dict[str, Any]] = []
    warnings: list[str] = list(scan.warnings)

    for module in scan.modules:
        data = _read_module(module)
        converted = convert_pe_image(module.name, data)
        images.append(_image_entry_from_converted(converted))
        raw_imports.extend(converted.imports)
        warnings.extend(converted.warnings)

    if len(scan.modules) == 1:
        mod_id = default_id(scan.modules[0].name)
        display_name = Path(scan.modules[0].name).stem
    else:
        fallback = root.name or "mod"
        mod_id = default_id(fallback)
        display_name = fallback

    mod = _build_mod(
        mod_id=mod_id,
        name=display_name,
        source_kind="mod",
        source_path=".",
        package_sha256=None,
        images=images,
        raw_imports=raw_imports,
        files=_assets_to_files(scan.files),
        warnings=warnings,
        invalid_details=[],
    )
    return [mod], _unique_sorted(warnings)


def _root_markers(root: Path) -> set[str]:
    markers: set[str] = set()
    try:
        with os.scandir(root) as it:
            entries = list(it)
    except OSError as exc:
        raise PcmodError("INPUT_NOT_FOUND", f"cannot read directory: {root}: {exc}") from exc
    for entry in entries:
        try:
            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                continue
        except OSError:
            continue
        low = _ascii_lower(entry.name)
        if low in _LIBRARY_MARKER_DIRS:
            markers.add(low)
    return markers


def _plan_library(root: Path) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    scan = scan_mod_dir(root)
    top_warnings: list[str] = list(scan.warnings)
    unowned: list[str] = []

    # Collect packed files by their top-level folder. `scan_mod_dir` already
    # applied symlink, installer and path safety rules.
    folder_files: dict[str, list[AssetFile]] = {}
    root_files: list[AssetFile] = []
    for asset in scan.files:
        path = str(asset.path)
        if "/" in path:
            top = path.split("/", 1)[0]
            folder_files.setdefault(top, []).append(asset)
        else:
            root_files.append(asset)

    modules_by_key: dict[str, list[ModuleInput]] = {}
    for module in scan.modules:
        stem = Path(module.name).stem
        key = _name_key(stem)
        modules_by_key.setdefault(key, []).append(module)

    skipped_folders: set[str] = set()
    folders_by_key: dict[str, list[str]] = {}
    for folder in sorted(folder_files):
        low = _ascii_lower(folder)
        if low == _VISE_MARKER_DIR:
            skipped_folders.add(folder)
            top_warnings.append(f"VISE_MARKER: {folder}")
            continue
        folders_by_key.setdefault(_name_key(folder), []).append(folder)

    attached_by_module: dict[str, list[str]] = {}
    attached_folders: set[str] = set()
    for key in sorted(set(modules_by_key) & set(folders_by_key)):
        modules = modules_by_key[key]
        folders = folders_by_key[key]
        if len(modules) == 1 and len(folders) == 1:
            attached_by_module.setdefault(modules[0].name, []).append(folders[0])
            attached_folders.add(folders[0])
        else:
            for folder in folders:
                top_warnings.append(f"AMBIGUOUS_COMPANION: {folder}")

    candidate_count = len(scan.modules) + sum(
        1
        for folder in folder_files
        if folder not in attached_folders and folder not in skipped_folders
    )
    if candidate_count > limits.MAX_PLAN_CANDIDATES:
        raise PcmodError(
            "BAD_LIMIT",
            f"library has more than {limits.MAX_PLAN_CANDIDATES} candidate mods",
        )

    mods: list[dict[str, Any]] = []
    all_warnings: list[str] = list(top_warnings)

    # Module candidates, with matching companion folders attached.
    for module in scan.modules:
        companion_assets: list[AssetFile] = []
        for folder in attached_by_module.get(module.name, []):
            companion_assets.extend(folder_files.get(folder, []))
        companion_assets.sort(key=lambda asset: str(asset.path).encode("utf-8"))

        images: list[dict[str, Any]] = []
        raw_imports: list[dict[str, Any]] = []
        mod_warnings: list[str] = []
        invalid_details: list[str] = []
        try:
            data = _read_module(module)
            converted = convert_pe_image(module.name, data)
            images.append(_image_entry_from_converted(converted))
            raw_imports.extend(converted.imports)
            mod_warnings.extend(converted.warnings)
        except PcmodError as exc:
            invalid_details.append(f"{module.name}: {exc.code}: {exc.message}")
            mod_warnings.append(f"{module.name}: {exc.code}")

        mod = _build_mod(
            mod_id=default_id(module.name),
            name=Path(module.name).stem,
            source_kind="library",
            source_path=module.name,
            package_sha256=None,
            images=images,
            raw_imports=raw_imports,
            files=_assets_to_files(companion_assets),
            warnings=mod_warnings,
            invalid_details=invalid_details,
        )
        mods.append(mod)
        all_warnings.extend(mod_warnings)

    # Standalone folders that are not companion folders or the VISE marker.
    for folder in sorted(folder_files):
        if folder in attached_folders or folder in skipped_folders:
            continue
        assets = folder_files.get(folder, [])
        mod = _build_mod(
            mod_id=default_id(folder),
            name=folder,
            source_kind="library",
            source_path=folder,
            package_sha256=None,
            images=[],
            raw_imports=[],
            files=_assets_to_files(assets),
            warnings=[],
            invalid_details=[],
        )
        mods.append(mod)

    # Root-level loose files belong to no mod.
    for asset in sorted(root_files, key=lambda item: str(item.path).encode("utf-8")):
        path = str(asset.path)
        unowned.append(path)
        top_warnings.append(f"UNOWNED_FILE: {path}")
        all_warnings.append(f"UNOWNED_FILE: {path}")

    mods.sort(key=lambda item: (str(item["id"]), str(item["source_path"])))
    return mods, _unique_sorted(unowned), _unique_sorted(all_warnings)


def _summary(mods: list[dict[str, Any]]) -> dict[str, int]:
    def count_blocker(code: str) -> int:
        return sum(
            1
            for mod in mods
            if any(blocker.get("code") == code for blocker in mod.get("blockers", []))
        )

    return {
        "mods": len(mods),
        "ready": sum(1 for mod in mods if mod.get("status") == "ready"),
        "blocked": sum(1 for mod in mods if mod.get("status") == "blocked"),
        "needs_vise": count_blocker("NEEDS_VISE"),
        "vehicle_pack": count_blocker("VEHICLE_PACK"),
        "invalid": count_blocker("INVALID_INPUT"),
    }


def build_plan(path: str | os.PathLike[str], *, layout: str = "auto") -> PlanResult:
    """Build a deterministic rs-pcmod-plan/1 preflight plan from local input."""

    if layout not in ("auto", "mod", "library"):
        raise PcmodError("USAGE", "layout must be auto, mod or library")
    input_path = Path(path)
    st = _stat_input(input_path)

    mods: list[dict[str, Any]] = []
    unowned: list[str] = []
    warnings: list[str] = []

    if stat.S_ISDIR(st.st_mode):
        effective_layout = layout
        if effective_layout == "auto":
            effective_layout = "library" if _root_markers(input_path) else "mod"
        if effective_layout == "mod":
            kind = "mod"
            mods, warnings = _plan_single_mod(input_path)
        else:
            kind = "library"
            mods, unowned, warnings = _plan_library(input_path)
    elif stat.S_ISREG(st.st_mode):
        if layout != "auto":
            raise PcmodError("USAGE", "--layout applies to directory inputs only")
        if input_path.suffix.lower() != ".pcm":
            fd, _ = _open_regular(input_path, "input")
            try:
                try:
                    magic = os.read(fd, len(limits.MAGIC))
                except OSError as exc:
                    raise PcmodError("IO_ERROR", f"cannot read {input_path}: {exc}") from exc
            finally:
                os.close(fd)
            if magic != limits.MAGIC:
                raise PcmodError(
                    "INPUT_NOT_DIR",
                    "plan expects a mod directory or an rs-pcmod/1 .pcm package",
                )
        kind = "package"
        try:
            mod, warnings = _plan_package(input_path)
        except PcmodError as exc:
            if exc.code != "BAD_BLOB_HASH":
                raise
            mod = _blocked_blob_package(input_path, exc.message)
            warnings = []
        mods = [mod]
    else:
        raise PcmodError("INPUT_NOT_FOUND", f"not a file or directory: {input_path}")

    mods.sort(key=lambda item: (str(item["id"]), str(item["source_path"])))
    summary = _summary(mods)
    top_blockers: list[dict[str, str]] = []
    if kind == "library" and not mods:
        top_blockers.append(
            {
                "code": "NO_MODS",
                "detail": "library contains no candidate mods",
            }
        )
    exit_code = 0 if summary["blocked"] == 0 and not top_blockers else 3
    data = {
        "ok": True,
        "format": limits.PLAN_FORMAT,
        "kind": kind,
        "summary": summary,
        "blockers": top_blockers,
        "mods": mods,
        "unowned": unowned,
        "warnings": _unique_sorted(warnings),
    }
    return PlanResult(data=data, exit_code=exit_code, input_path=str(input_path))


def format_plan_text(result: PlanResult) -> str:
    """Format a preflight plan as a short human-readable summary."""

    data = result.data
    summary = data.get("summary", {})
    lines: list[str] = [
        "rs-pcmod plan",
        f"kind: {data.get('kind', '-')}",
        (
            "mods: {mods} ready={ready} blocked={blocked} needs_vise={needs_vise} "
            "vehicle_pack={vehicle_pack} invalid={invalid}"
        ).format(
            mods=summary.get("mods", 0),
            ready=summary.get("ready", 0),
            blocked=summary.get("blocked", 0),
            needs_vise=summary.get("needs_vise", 0),
            vehicle_pack=summary.get("vehicle_pack", 0),
            invalid=summary.get("invalid", 0),
        ),
    ]
    for blocker in data.get("blockers", []):
        lines.append(
            f"  blocker {blocker.get('code', '?')}: {blocker.get('detail', '')}"
        )
    for mod in data.get("mods", []):
        memory = mod.get("memory", {})
        lines.append(
            "  {id}: {status} images={images} memory={mapped} bytes".format(
                id=mod.get("id", "?"),
                status=mod.get("status", "?"),
                images=len(mod.get("images", [])),
                mapped=memory.get("image_mapped_bytes", 0),
            )
        )
        for blocker in mod.get("blockers", []):
            lines.append(
                f"    blocker {blocker.get('code', '?')}: {blocker.get('detail', '')}"
            )
        for warning in mod.get("warnings", []):
            lines.append(f"    warning: {warning}")
    unowned = data.get("unowned", [])
    if unowned:
        lines.append("unowned: " + ", ".join(str(item) for item in unowned))
    warnings = data.get("warnings", [])
    if warnings:
        lines.append(f"warnings ({len(warnings)}):")
        for warning in warnings:
            lines.append(f"  - {warning}")
    code = int(result.exit_code)
    lines.append(f"result: {'READY' if code == 0 else 'BLOCKED'} (exit {code})")
    return "\n".join(lines) + "\n"
