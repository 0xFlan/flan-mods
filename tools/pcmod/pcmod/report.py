"""Compatibility report builder and text formatter for rs-pcmod.

The report is a plain JSON-serializable dict derived from a package manifest
(see docs/contracts/RS-PCMOD.md). It never executes code and never changes
the manifest.
"""

from __future__ import annotations

from typing import Any, Iterable

from . import limits

_IMAGE_WARNING_CODES = ("WX_SECTION", "UNKNOWN_IMPORT", "PE_FORWARDED_EXPORT",
                        "DELAY_IMPORT_UNPARSED", "PE_NO_RELOCS")

_ROLE_ORDER = ("data", "script", "plugin", "vehicle_pack")


def _unique(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        text = str(item)
        if text not in seen:
            seen.add(text)
            out.append(text)
    return out


def _as_list(value: Any) -> list[Any]:
    return list(value) if isinstance(value, (list, tuple)) else []


def _as_dict(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, dict) else {}


def _image_flags(image: dict[str, Any]) -> dict[str, bool]:
    raw = _as_dict(image.get("flags"))
    return {
        "has_entry": bool(raw.get("has_entry", False)),
        "has_tls": bool(raw.get("has_tls", False)),
        "has_exceptions": bool(raw.get("has_exceptions", False)),
        "loadable": bool(raw.get("loadable", False)),
    }


def _wx_sections(image: dict[str, Any]) -> list[int]:
    """Return RVAs of sections that request both write and execute."""

    out: list[int] = []
    for section in _as_list(image.get("sections")):
        if not isinstance(section, dict):
            continue
        flags = section.get("flags", 0)
        if isinstance(flags, int) and (flags & 2) and (flags & 4):
            rva = section.get("rva", 0)
            if isinstance(rva, int):
                out.append(rva)
    return out


def _manifest_warnings(manifest: dict[str, Any]) -> list[str]:
    warnings: list[str] = []
    for image in _as_list(manifest.get("images")):
        if not isinstance(image, dict):
            continue
        name = str(image.get("name", "?"))
        for rva in _wx_sections(image):
            warnings.append(f"WX_SECTION: {name} rva=0x{rva:x}")
        seen_unknown: set[str] = set()
        for imp in _as_list(image.get("imports")):
            if not isinstance(imp, dict) or imp.get("covered"):
                continue
            key = str(imp.get("key", ""))
            if key and key not in seen_unknown:
                seen_unknown.add(key)
                warnings.append(f"UNKNOWN_IMPORT: {name} {key}")
    return warnings


def build_report(
    manifest: dict[str, Any],
    *,
    package_path: str | None = None,
    package_bytes: int | None = None,
    package_sha256: str | None = None,
    scan_warnings: list[str] | None = None,
    exit_code: int = 0,
    image_warnings: dict[str, list[str]] | None = None,
) -> dict[str, Any]:
    """Build a JSON-serializable compatibility report from a manifest."""

    manifest = manifest if isinstance(manifest, dict) else {}
    extra_image_warnings = image_warnings or {}

    images_out: list[dict[str, Any]] = []
    unknown_all: list[str] = []
    loadable = True
    total_relocs = 0
    total_imports = 0
    total_exports = 0
    derived_image_warnings: dict[str, list[str]] = {}

    for image in _as_list(manifest.get("images")):
        if not isinstance(image, dict):
            continue
        name = str(image.get("name", ""))
        flags = _image_flags(image)
        imports = [i for i in _as_list(image.get("imports")) if isinstance(i, dict)]
        covered = sum(1 for i in imports if bool(i.get("covered")))
        unknown = _unique(
            str(i.get("key", "")) for i in imports if not bool(i.get("covered")) and i.get("key")
        )
        unknown_all.extend(unknown)
        relocs = _as_list(image.get("relocs"))
        exports = _as_list(image.get("exports"))
        sections = _as_list(image.get("sections"))
        tls_callbacks = _as_list(image.get("tls_callbacks"))

        warnings: list[str] = []
        warnings.extend(str(w) for w in _as_list(extra_image_warnings.get(name)))
        warnings.extend(str(w) for w in _as_list(derived_image_warnings.get(name)))
        for rva in _wx_sections(image):
            warnings.append(f"WX_SECTION: rva=0x{rva:x}")
        for key in unknown:
            warnings.append(f"UNKNOWN_IMPORT: {key}")
        warnings = _unique(warnings)
        derived_image_warnings[name] = warnings

        image_loadable = flags["loadable"]
        loadable = loadable and image_loadable
        total_relocs += len(relocs)
        total_imports += len(imports)
        total_exports += len(exports)

        size = image.get("image_size", 0)
        images_out.append(
            {
                "name": name,
                "image_size": size if isinstance(size, int) else 0,
                "preferred_base": image.get("preferred_base", 0),
                "entry_rva": image.get("entry_rva", 0),
                "loadable": image_loadable,
                "flags": flags,
                "sections": len(sections),
                "relocs": len(relocs),
                "exports": len(exports),
                "tls_callbacks": len(tls_callbacks),
                "imports": {
                    "total": len(imports),
                    "covered": covered,
                    "unknown": unknown,
                },
                "warnings": warnings,
            }
        )

    files = [f for f in _as_list(manifest.get("files")) if isinstance(f, dict)]
    by_role = {role: 0 for role in _ROLE_ORDER}
    file_bytes = 0
    for entry in files:
        role = entry.get("role", "data")
        if role not in by_role:
            by_role[str(role)] = 0
        by_role[str(role)] += 1
        size = entry.get("size", 0)
        if isinstance(size, int) and size > 0:
            file_bytes += size

    warnings = list(scan_warnings or [])
    warnings.extend(_manifest_warnings(manifest))
    for name in sorted(derived_image_warnings):
        warnings.extend(derived_image_warnings[name])
    warnings = _unique(warnings)

    unknown_imports = _unique(unknown_all)
    package = {
        "path": package_path,
        "id": manifest.get("id"),
        "name": manifest.get("name"),
        "format": manifest.get("format", limits.FORMAT),
        "size": package_bytes,
        "sha256": package_sha256,
    }

    return {
        "ok": exit_code in (0, 3),
        "exit_code": exit_code,
        "package": package,
        "loadable": loadable,
        "images": images_out,
        "files": {
            "count": len(files),
            "bytes": file_bytes,
            "by_role": by_role,
        },
        "warnings": warnings,
        "unknown_imports": unknown_imports,
        "totals": {
            "images": len(images_out),
            "files": len(files),
            "relocs": total_relocs,
            "imports": total_imports,
            "exports": total_exports,
        },
    }


def report_from_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    """Build a report for an existing package manifest.

    exit_code is 0 when every image is loadable, else 3 (compatibility gaps).
    The `report` CLI command prints the report and exits 0 either way.
    """

    loadable = True
    for image in _as_list((manifest or {}).get("images")):
        if not isinstance(image, dict) or not _image_flags(image)["loadable"]:
            loadable = False
            break
    return build_report(manifest, exit_code=0 if loadable else 3)


def format_report_text(report: dict[str, Any]) -> str:
    """Format a report dict as stable, readable text."""

    lines: list[str] = []
    pkg = _as_dict(report.get("package"))
    lines.append("rs-pcmod report")
    pkg_line = "package: "
    pkg_line += str(pkg.get("path")) if pkg.get("path") else "-"
    pkg_line += f" id={pkg.get('id') or '-'} name={pkg.get('name') or '-'}"
    pkg_line += f" format={pkg.get('format') or limits.FORMAT}"
    size = pkg.get("size")
    pkg_line += f" size={size if isinstance(size, int) else '-'}"
    pkg_line += f" sha256={pkg.get('sha256') or '-'}"
    lines.append(pkg_line)
    lines.append(f"loadable: {'yes' if report.get('loadable') else 'no'}")

    images = _as_list(report.get("images"))
    lines.append(f"images ({len(images)}):")
    for image in images:
        if not isinstance(image, dict):
            continue
        imports = _as_dict(image.get("imports"))
        lines.append(
            "  {name}: size={size} loadable={loadable} imports={covered}/{total} "
            "relocs={relocs} sections={sections} exports={exports}".format(
                name=image.get("name", "?"),
                size=image.get("image_size", 0),
                loadable="yes" if image.get("loadable") else "no",
                covered=imports.get("covered", 0),
                total=imports.get("total", 0),
                relocs=image.get("relocs", 0),
                sections=image.get("sections", 0),
                exports=image.get("exports", 0),
            )
        )
        unknown = _as_list(imports.get("unknown"))
        if unknown:
            lines.append("    unknown imports: " + ", ".join(str(k) for k in unknown))
        for warning in _as_list(image.get("warnings")):
            lines.append(f"    warning: {warning}")

    files = _as_dict(report.get("files"))
    by_role = _as_dict(files.get("by_role"))
    role_text = " ".join(
        f"{role}={by_role.get(role, 0)}"
        for role in list(_ROLE_ORDER) + sorted(set(by_role) - set(_ROLE_ORDER))
    )
    lines.append(
        f"files: count={files.get('count', 0)} bytes={files.get('bytes', 0)} {role_text}".rstrip()
    )

    warnings = _as_list(report.get("warnings"))
    lines.append(f"warnings ({len(warnings)}):")
    for warning in warnings:
        lines.append(f"  - {warning}")

    if report.get("ok") and report.get("loadable"):
        result = "OK"
    elif report.get("ok"):
        result = "GAPS"
    else:
        result = "NOT WRITTEN"
    lines.append(f"result: {result} (exit {report.get('exit_code', 0)})")
    return "\n".join(lines) + "\n"
