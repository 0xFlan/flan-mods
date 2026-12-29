"""Command-line interface for rs-pcmod (see docs/contracts/RS-PCMOD.md).

SPDX-License-Identifier: MIT

Commands: inspect, convert, verify, report, plan. All output is deterministic for
the same inputs and options. The tool never executes input and never follows
symlinks inside a mod folder. `plan` is host-only and has no network or
console options.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any, NoReturn

from . import __version__, limits
from .assets import scan_mod_dir
from .container import Package, read_package
from .convert import convert_mod
from .errors import PcmodError
from .image import convert_pe_image
from .pe import parse_pe
from .plan import build_plan, format_plan_text
from .report import build_report, format_report_text

_DESCRIPTION = (
    "Universal PC mod converter for GTA VI mods. Converts .asi/.dll modules "
    "and data files into one rs-pcmod/1 package without executing them."
)
_EPILOG = (
    "Exit codes: 0 ok/ready, 1 usage error, 2 invalid input/package, "
    "3 package written with gaps or plan has blocked mods, 4 I/O error."
)


class _Parser(argparse.ArgumentParser):
    """ArgumentParser that reports bad usage as a named PcmodError."""

    def error(self, message: str) -> NoReturn:
        raise PcmodError("USAGE", message)


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _emit_json(obj: Any) -> None:
    sys.stdout.write(_canonical_json(obj) + "\n")


def _emit_text(text: str) -> None:
    sys.stdout.write(text if text.endswith("\n") else text + "\n")


def _emit_error(exc: PcmodError, want_json: bool) -> None:
    if want_json:
        _emit_json({"ok": False, "error": {"code": exc.code, "message": exc.message}})
    else:
        sys.stderr.write(f"error {exc.code}: {exc.message}\n")


def _exit_code_for(exc: PcmodError) -> int:
    if exc.code == "USAGE":
        return 1
    if exc.code == "IO_ERROR":
        return 4
    return 2


def _unique(items: Any) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        text = str(item)
        if text not in seen:
            seen.add(text)
            out.append(text)
    return out


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _stat_path(path: Path) -> Any:
    try:
        return path.stat()
    except FileNotFoundError as exc:
        raise PcmodError("INPUT_NOT_FOUND", f"path not found: {path}") from exc
    except OSError as exc:
        raise PcmodError("IO_ERROR", f"cannot stat {path}: {exc}") from exc


def _read_limited(path: Path, limit: int, limit_code: str) -> bytes:
    st = _stat_path(path)
    if not stat.S_ISREG(st.st_mode):
        raise PcmodError("INPUT_NOT_FOUND", f"not a regular file: {path}")
    if st.st_size > limit:
        raise PcmodError(
            limit_code,
            f"{path} is {st.st_size} bytes; limit is {limit}",
        )
    try:
        with open(path, "rb") as fh:
            data = fh.read(limit + 1)
    except OSError as exc:
        raise PcmodError("IO_ERROR", f"cannot read {path}: {exc}") from exc
    except MemoryError as exc:
        raise PcmodError("OUT_OF_MEMORY", f"out of memory reading {path}") from exc
    if len(data) > limit:
        raise PcmodError(
            limit_code,
            f"{path} exceeds the limit of {limit} bytes",
        )
    return data


def _read_package_file(path: Path) -> tuple[bytes, Package]:
    data = _read_limited(path, limits.MAX_PACKAGE_BYTES, "BAD_LIMIT")
    pkg = read_package(data, verify_hashes=True)
    return data, pkg


def _manifest_loadable(manifest: dict[str, Any]) -> bool:
    images = manifest.get("images", [])
    if not isinstance(images, list):
        return False
    for image in images:
        if not isinstance(image, dict):
            return False
        flags = image.get("flags", {})
        if not isinstance(flags, dict) or flags.get("loadable") is not True:
            return False
    return True


def _report_for_package(
    pkg: Package,
    path: Path,
    data: bytes,
    sha256_hex: str,
) -> dict[str, Any]:
    loadable = _manifest_loadable(pkg.manifest)
    return build_report(
        pkg.manifest,
        package_path=str(path),
        package_bytes=len(data),
        package_sha256=sha256_hex,
        exit_code=0 if loadable else 3,
    )


# ---------------------------------------------------------------------------
# inspect


def _inspect_package(path: Path, as_json: bool) -> int:
    data, pkg = _read_package_file(path)
    sha = _sha256_hex(data)
    rep = _report_for_package(pkg, path, data, sha)
    summary = {
        "ok": True,
        "kind": "package",
        "id": pkg.manifest["id"],
        "name": pkg.manifest["name"],
        "format": pkg.manifest["format"],
        "size": len(data),
        "sha256": sha,
        "loadable": rep["loadable"],
        "images": rep["images"],
        "files": rep["files"],
        "warnings": rep["warnings"],
        "unknown_imports": rep["unknown_imports"],
        "totals": rep["totals"],
    }
    if as_json:
        _emit_json(summary)
        return 0

    lines: list[str] = [
        f"package: {path}",
        f"id: {summary['id']}",
        f"name: {summary['name']}",
        f"format: {summary['format']}",
        f"size: {summary['size']}",
        f"sha256: {summary['sha256']}",
        f"loadable: {'yes' if summary['loadable'] else 'no'}",
    ]
    images = summary["images"]
    lines.append(f"images ({len(images)}):")
    for img in images:
        imp = img["imports"]
        lines.append(
            f"  {img['name']}: size={img['image_size']} "
            f"loadable={'yes' if img['loadable'] else 'no'} "
            f"imports={imp['covered']}/{imp['total']} "
            f"relocs={img['relocs']} sections={img['sections']} "
            f"exports={img['exports']}"
        )
        for key in imp["unknown"]:
            lines.append(f"    unknown import: {key}")
    files = summary["files"]
    roles = files["by_role"]
    lines.append(
        f"files: count={files['count']} bytes={files['bytes']} "
        f"data={roles.get('data', 0)} script={roles.get('script', 0)} "
        f"plugin={roles.get('plugin', 0)} vehicle_pack={roles.get('vehicle_pack', 0)}"
    )
    warnings = summary["warnings"]
    lines.append(f"warnings ({len(warnings)}):" if warnings else "warnings: none")
    for warning in warnings:
        lines.append(f"  {warning}")
    _emit_text("\n".join(lines))
    return 0


def _inspect_mod_dir(path: Path, as_json: bool) -> int:
    scan = scan_mod_dir(path)
    images: list[dict[str, Any]] = []
    warnings: list[str] = list(scan.warnings)
    unknown_all: list[str] = []
    all_loadable = True

    for module in scan.modules:
        data = _read_limited(module.path, limits.MAX_PE_FILE_BYTES, "PE_TOO_LARGE")
        converted = convert_pe_image(module.name, data)
        imports = converted.imports
        covered = sum(1 for item in imports if item.get("covered"))
        unknown = _unique(
            item.get("key") for item in imports if not item.get("covered") and item.get("key")
        )
        unknown_all.extend(unknown)
        image_warnings = list(converted.warnings)
        warnings.extend(image_warnings)
        loadable = bool(converted.flags.get("loadable"))
        all_loadable = all_loadable and loadable
        images.append(
            {
                "name": converted.name,
                "image_size": converted.image_size,
                "preferred_base": converted.preferred_base,
                "entry_rva": converted.entry_rva,
                "loadable": loadable,
                "flags": dict(converted.flags),
                "sections": len(converted.sections),
                "relocs": len(converted.relocs),
                "exports": len(converted.exports),
                "tls_callbacks": len(converted.tls_callbacks),
                "imports": {
                    "total": len(imports),
                    "covered": covered,
                    "unknown": unknown,
                },
                "warnings": image_warnings,
            }
        )

    by_role = {role: 0 for role in limits.FILE_ROLES}
    file_bytes = 0
    for asset in scan.files:
        by_role[asset.role] = by_role.get(asset.role, 0) + 1
        if asset.size > 0:
            file_bytes += asset.size
    files = {"count": len(scan.files), "bytes": file_bytes, "by_role": by_role}
    warnings_unique = _unique(warnings)
    unknown_unique = _unique(unknown_all)

    summary = {
        "ok": True,
        "kind": "mod_dir",
        "path": str(path),
        "loadable": all_loadable,
        "images": images,
        "files": files,
        "warnings": warnings_unique,
        "unknown_imports": unknown_unique,
        "totals": {
            "images": len(images),
            "files": len(scan.files),
            "relocs": sum(img["relocs"] for img in images),
            "imports": sum(img["imports"]["total"] for img in images),
            "exports": sum(img["exports"] for img in images),
        },
    }
    if as_json:
        _emit_json(summary)
        return 0

    lines: list[str] = [
        f"mod directory: {path}",
        f"loadable: {'yes' if all_loadable else 'no'}",
    ]
    lines.append(f"images ({len(images)}):")
    for img in images:
        imp = img["imports"]
        lines.append(
            f"  {img['name']}: size={img['image_size']} "
            f"loadable={'yes' if img['loadable'] else 'no'} "
            f"imports={imp['covered']}/{imp['total']} "
            f"relocs={img['relocs']} sections={img['sections']} "
            f"exports={img['exports']}"
        )
        for key in imp["unknown"]:
            lines.append(f"    unknown import: {key}")
        for warning in img["warnings"]:
            lines.append(f"    warning: {warning}")
    roles = files["by_role"]
    lines.append(
        f"files: count={files['count']} bytes={files['bytes']} "
        f"data={roles.get('data', 0)} script={roles.get('script', 0)} "
        f"plugin={roles.get('plugin', 0)} vehicle_pack={roles.get('vehicle_pack', 0)}"
    )
    lines.append(
        f"warnings ({len(warnings_unique)}):" if warnings_unique else "warnings: none"
    )
    for warning in warnings_unique:
        lines.append(f"  {warning}")
    _emit_text("\n".join(lines))
    return 0


def _inspect_pe(path: Path, as_json: bool) -> int:
    data = _read_limited(path, limits.MAX_PE_FILE_BYTES, "PE_TOO_LARGE")
    pe = parse_pe(data)
    converted = convert_pe_image(path.name, data)
    loadable = bool(converted.flags.get("loadable"))
    sections = [
        {
            "name": section.name,
            "rva": section.virtual_address,
            "vsize": section.virtual_size,
            "raw_offset": section.raw_offset,
            "raw_size": section.raw_size,
            "characteristics": section.characteristics,
        }
        for section in pe.sections
    ]
    data_dirs = [
        {"index": index, "rva": entry.rva, "size": entry.size}
        for index, entry in enumerate(pe.data_dirs)
    ]
    warnings = list(converted.warnings)
    summary = {
        "ok": True,
        "kind": "pe",
        "name": path.name,
        "machine": pe.machine,
        "characteristics": pe.characteristics,
        "image_base": pe.image_base,
        "size_of_image": pe.size_of_image,
        "entry_rva": pe.entry_rva,
        "is_dll": pe.is_dll,
        "section_alignment": pe.section_alignment,
        "file_alignment": pe.file_alignment,
        "sections": sections,
        "data_dirs": data_dirs,
        "imports": len(converted.imports),
        "exports": len(converted.exports),
        "relocs": len(converted.relocs),
        "tls_callbacks": len(converted.tls_callbacks),
        "flags": dict(converted.flags),
        "loadable": loadable,
        "warnings": warnings,
    }
    if as_json:
        _emit_json(summary)
        return 0

    lines: list[str] = [
        f"pe: {path}",
        f"machine: 0x{pe.machine:04x}",
        f"image_base: 0x{pe.image_base:x}",
        f"size_of_image: {pe.size_of_image}",
        f"entry_rva: 0x{pe.entry_rva:x}",
        f"dll: {'yes' if pe.is_dll else 'no'}",
        f"sections ({len(sections)}):",
    ]
    for section in sections:
        lines.append(
            f"  {section['name']}: rva=0x{section['rva']:x} "
            f"vsize=0x{section['vsize']:x} raw=0x{section['raw_size']:x}"
        )
    lines.append(f"imports: {len(converted.imports)}")
    lines.append(f"exports: {len(converted.exports)}")
    lines.append(f"relocs: {len(converted.relocs)}")
    lines.append(f"tls_callbacks: {len(converted.tls_callbacks)}")
    lines.append(f"loadable: {'yes' if loadable else 'no'}")
    lines.append(f"warnings ({len(warnings)}):" if warnings else "warnings: none")
    for warning in warnings:
        lines.append(f"  {warning}")
    _emit_text("\n".join(lines))
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    path = Path(args.path)
    st = _stat_path(path)
    if stat.S_ISDIR(st.st_mode):
        return _inspect_mod_dir(path, bool(args.json))
    if not stat.S_ISREG(st.st_mode):
        raise PcmodError("INPUT_NOT_FOUND", f"not a file or directory: {path}")
    try:
        with open(path, "rb") as fh:
            head = fh.read(8)
    except OSError as exc:
        raise PcmodError("IO_ERROR", f"cannot read {path}: {exc}") from exc
    if path.suffix.lower() == ".pcm" or head == limits.MAGIC:
        return _inspect_package(path, bool(args.json))
    return _inspect_pe(path, bool(args.json))


# ---------------------------------------------------------------------------
# convert / verify / report


def _cmd_convert(args: argparse.Namespace) -> int:
    result = convert_mod(
        args.mod_dir,
        args.out,
        mod_id=args.id,
        mod_name=args.name,
        strict=bool(args.strict),
        force=bool(args.force),
    )
    if args.json:
        _emit_json(result.report)
    else:
        _emit_text(format_report_text(result.report))
    return int(result.exit_code)


def _cmd_verify(args: argparse.Namespace) -> int:
    path = Path(args.path)
    data, pkg = _read_package_file(path)
    sha = _sha256_hex(data)
    if args.json:
        _emit_json(
            {
                "ok": True,
                "kind": "package",
                "id": pkg.manifest["id"],
                "name": pkg.manifest["name"],
                "format": pkg.manifest["format"],
                "size": len(data),
                "sha256": sha,
                "images": len(pkg.images),
                "files": len(pkg.files),
            }
        )
    else:
        _emit_text("ok")
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    path = Path(args.path)
    data, pkg = _read_package_file(path)
    sha = _sha256_hex(data)
    rep = _report_for_package(pkg, path, data, sha)
    if args.json:
        _emit_json(rep)
    else:
        _emit_text(format_report_text(rep))
    return 0


def _lstat_or_none(path: Path) -> os.stat_result | None:
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise PcmodError("IO_ERROR", f"cannot check output path: {exc}") from exc


def _check_plan_output(input_path: str, out: Path, force: bool) -> bool:
    """Validate OUT; return True when it names an existing regular file."""

    try:
        input_st = os.lstat(input_path)
    except OSError as exc:
        raise PcmodError("IO_ERROR", f"cannot stat input path: {exc}") from exc
    st = _lstat_or_none(out)
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise PcmodError("OUTPUT_EXISTS", f"output path must not be a symlink: {out}")
        if not stat.S_ISREG(st.st_mode):
            raise PcmodError("OUTPUT_EXISTS", f"output path is not a regular file: {out}")
        if stat.S_ISREG(input_st.st_mode) and os.path.samestat(input_st, st):
            raise PcmodError("OUTPUT_EXISTS", f"output path is the input file: {out}")
        if not force:
            raise PcmodError("OUTPUT_EXISTS", f"output already exists: {out}")
        return True
    if stat.S_ISREG(input_st.st_mode) and os.path.abspath(out) == os.path.abspath(input_path):
        raise PcmodError("OUTPUT_EXISTS", f"output path is the input file: {out}")
    return False


def _write_plan_output(result: Any, out: Path, force: bool) -> None:
    data = (_canonical_json(result.data) + "\n").encode("ascii")
    parent = out.parent if str(out.parent) else Path(".")
    _check_plan_output(result.input_path, out, force)
    fd = -1
    tmp_name: str | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            prefix=out.name + ".", suffix=".tmp", dir=str(parent)
        )
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        # Re-check just before the atomic rename. This refuses a symlink or
        # another file that appeared while the plan was being built.
        _check_plan_output(result.input_path, out, force)
        if force:
            os.replace(tmp_name, out)
            tmp_name = None
        else:
            try:
                os.link(tmp_name, out)
            except FileExistsError:
                raise PcmodError("OUTPUT_EXISTS", f"output already exists: {out}") from None
            except OSError as exc:
                if os.path.lexists(out):
                    raise PcmodError("OUTPUT_EXISTS", f"output already exists: {out}") from None
                raise PcmodError("IO_ERROR", f"cannot write output: {exc}") from exc
            else:
                os.unlink(tmp_name)
                tmp_name = None
    except PcmodError:
        raise
    except OSError as exc:
        raise PcmodError("IO_ERROR", f"cannot write output: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _cmd_plan(args: argparse.Namespace) -> int:
    result = build_plan(args.path, layout=args.layout)
    if args.out:
        _write_plan_output(result, Path(args.out), bool(args.force))
    if args.json:
        _emit_json(result.data)
    else:
        _emit_text(format_plan_text(result))
    return int(result.exit_code)


# ---------------------------------------------------------------------------
# Parser and entry point


def _build_parser() -> _Parser:
    parser = _Parser(
        prog="rs-pcmod",
        description=_DESCRIPTION,
        epilog=_EPILOG,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"rs-pcmod {__version__}",
    )
    sub = parser.add_subparsers(dest="command", required=True, parser_class=_Parser)

    p_inspect = sub.add_parser(
        "inspect",
        help="inspect a .pcm package, mod directory or PE file",
    )
    p_inspect.add_argument("path")
    p_inspect.add_argument("--json", action="store_true", help="emit JSON")
    p_inspect.set_defaults(func=_cmd_inspect)

    p_convert = sub.add_parser(
        "convert",
        help="convert a mod directory into an rs-pcmod/1 package",
    )
    p_convert.add_argument("mod_dir")
    p_convert.add_argument("--out", required=True, help="output .pcm file")
    p_convert.add_argument("--id", default=None, help="package id")
    p_convert.add_argument("--name", default=None, help="display name")
    p_convert.add_argument(
        "--strict",
        action="store_true",
        help="fail with exit 2 and write nothing when any image is not loadable",
    )
    p_convert.add_argument("--force", action="store_true", help="overwrite output")
    p_convert.add_argument("--json", action="store_true", help="emit JSON report")
    p_convert.set_defaults(func=_cmd_convert)

    p_verify = sub.add_parser("verify", help="verify a package structure and hashes")
    p_verify.add_argument("path")
    p_verify.add_argument("--json", action="store_true", help="emit JSON")
    p_verify.set_defaults(func=_cmd_verify)

    p_report = sub.add_parser("report", help="print the compatibility report")
    p_report.add_argument("path")
    p_report.add_argument("--json", action="store_true", help="emit JSON")
    p_report.set_defaults(func=_cmd_report)

    p_plan = sub.add_parser(
        "plan",
        help="host-only preflight plan for a mod folder, library or .pcm package",
    )
    p_plan.add_argument("path")
    p_plan.add_argument("--json", action="store_true", help="emit JSON")
    p_plan.add_argument("--out", default=None, help="write canonical JSON to this file")
    p_plan.add_argument("--force", action="store_true", help="overwrite --out")
    p_plan.add_argument(
        "--layout",
        choices=("auto", "mod", "library"),
        default="auto",
        help="directory layout (default: auto; library needs --layout or root markers)",
    )
    p_plan.set_defaults(func=_cmd_plan)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the CLI. Returns the process exit code (never raises PcmodError)."""

    args_list = list(sys.argv[1:] if argv is None else argv)
    want_json = "--json" in args_list
    parser = _build_parser()
    try:
        args = parser.parse_args(args_list)
        want_json = bool(getattr(args, "json", want_json))
        return int(args.func(args))
    except PcmodError as exc:
        _emit_error(exc, want_json)
        return _exit_code_for(exc)
    except SystemExit as exc:
        # --help / --version exit 0; argparse errors were converted above.
        code = exc.code
        if code in (0, None):
            return 0
        return 1
    except KeyboardInterrupt:
        return 130
    except OSError as exc:
        _emit_error(PcmodError("IO_ERROR", str(exc)), want_json)
        return 4
    except Exception as exc:  # never show a traceback
        _emit_error(PcmodError("INTERNAL", f"{type(exc).__name__}: {exc}"), want_json)
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
