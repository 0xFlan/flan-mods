"""Command line interface for rs_archive (host-only, offline).

Exit codes:
  0  success
  2  usage / bad arguments / I/O
  3  clean refusal (patch refused, entry not found, output exists, keyring path)
  4  cipher / keyring not implemented or unsupported
  5  format / verification failure
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
from pathlib import Path
from typing import Optional

from . import __version__
from .eboot.keyfind import scan_key_shapes
from .eboot.self2elf import load_eboot, require_plaintext_elf
from .errors import (
    CipherUnsupported,
    FormatError,
    KeyScanRefused,
    KeyringError,
    RsArchiveError,
    RefusalError,
    SelfExtractRefused,
    SelfFormatError,
    SelfUnsupportedError,
    SignatureError,
    UsageError,
)
from .rpf9.archive import Archive, open_fixture
from .rpf9.patch import apply_same_size_patch, plan_same_size_patch
from .rpf9.verify import verify_archive

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_REFUSED = 3
EXIT_UNSUPPORTED = 4
EXIT_FORMAT = 5

MAX_INPUT_BYTES = 1 << 30  # 1 GiB host cap


def _dump(obj) -> None:
    print(json.dumps(obj, indent=2, sort_keys=True))


def _err(kind: str, message: str, extra: Optional[dict] = None) -> None:
    obj = {"error": kind, "message": message}
    if extra:
        obj.update(extra)
    print(json.dumps(obj, sort_keys=True), file=sys.stderr)


def _read_file(path: str, *, max_bytes: int = MAX_INPUT_BYTES) -> bytes:
    p = Path(path)
    if p.is_symlink() and not p.exists():
        raise UsageError(f"input is a broken symlink: {path}")
    try:
        st = p.stat()
    except OSError as exc:
        raise UsageError(f"cannot read {path}: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise UsageError(f"not a regular file: {path}")
    if st.st_size > max_bytes:
        raise UsageError(f"input larger than cap {max_bytes}: {path}")
    try:
        return p.read_bytes()
    except OSError as exc:
        raise UsageError(f"cannot read {path}: {exc}") from exc


def _open_fixture_or_refuse(path: str, fixture_flag: bool) -> Archive:
    if not fixture_flag:
        raise CipherUnsupported(
            "real PS5 RPF9 white-box TOC cipher is NOT implemented; "
            "pass --fixture for synthetic test fixtures only "
            "(real reads wait for gate I0 and a reviewed cipher/keyring)"
        )
    data = _read_file(path)
    return open_fixture(data, name=str(path))


def _cmd_self_info(args) -> int:
    data = _read_file(args.file)
    eb = load_eboot(data)
    out = eb.to_dict()
    out["note"] = (
        "bounded parser skeleton; not yet verified on a real GTA VI eboot (gate I0)"
    )
    _dump(out)
    return EXIT_OK


def _cmd_keys_scan(args) -> int:
    data = _read_file(args.file)
    eb = load_eboot(data)
    if not eb.plaintext or eb.elf_info is None:
        raise CipherUnsupported(
            "keys scan needs a plaintext SELF or ELF; encrypted/compressed SELF is refused "
            "(no decrypt in this skeleton)"
        )
    if args.elf_only and eb.source_kind != "elf":
        raise KeyScanRefused("--elf-only requires a plain ELF input")
    require_plaintext_elf(eb)
    if not eb.elf_bytes:
        raise KeyScanRefused("no unwrapped ELF bytes available")
    result = scan_key_shapes(eb.elf_bytes)
    out = result.to_dict()
    out["note"] = (
        "shape hypotheses only; no key/IV bytes read or printed; verify on own I0 eboot"
    )
    _dump(out)
    return EXIT_OK


def _cmd_rpf9_info(args) -> int:
    arc = _open_fixture_or_refuse(args.source, args.fixture)
    report = verify_archive(arc)
    out = {"archive": arc.to_dict(), "verify": report.to_dict()}
    _dump(out)
    return EXIT_OK if report.ok else EXIT_FORMAT


def _cmd_rpf9_plan(args) -> int:
    arc = _open_fixture_or_refuse(args.source, args.fixture)
    payload = _read_file(args.with_file)
    plan = plan_same_size_patch(arc, args.entry, payload)
    _dump({"plan": plan.to_dict(), "applied": False})
    return EXIT_OK


def _atomic_write_new(path: Path, data: bytes) -> None:
    if path.exists() or path.is_symlink():
        raise RefusalError("OUTPUT_EXISTS", f"refusing to overwrite existing path {path}")
    parent = path.parent if str(path.parent) else Path(".")
    if not parent.exists():
        parent.mkdir(parents=True, exist_ok=True)
    tmp = parent / (path.name + ".rs_archive.tmp")
    if tmp.exists() or tmp.is_symlink():
        raise RefusalError("OUTPUT_EXISTS", f"temp output exists: {tmp}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        os.write(fd, data)
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    os.close(fd)
    os.replace(tmp, path)
    try:
        dir_fd = os.open(parent, os.O_RDONLY)
    except OSError:
        dir_fd = None
    if dir_fd is not None:
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
        finally:
            os.close(dir_fd)


def _cmd_rpf9_patch(args) -> int:
    arc = _open_fixture_or_refuse(args.source, args.fixture)
    payload = _read_file(args.with_file)
    plan = plan_same_size_patch(arc, args.entry, payload)
    out_path = Path(args.out)
    if out_path.exists() or out_path.is_symlink():
        raise RefusalError("OUTPUT_EXISTS", f"refusing to overwrite existing path {out_path}")
    result = apply_same_size_patch(arc, plan)
    _atomic_write_new(out_path, result)
    _dump({
        "plan": plan.to_dict(),
        "applied": True,
        "output": {
            "path": str(out_path),
            "size": len(result),
            "sha256": hashlib.sha256(result).hexdigest(),
        },
    })
    return EXIT_OK


def _cmd_rpf9_verify(args) -> int:
    arc = _open_fixture_or_refuse(args.source, args.fixture)
    report = verify_archive(arc)
    _dump(report.to_dict())
    return EXIT_OK if report.ok else EXIT_FORMAT


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rs_archive",
        description="RetailStack host archive skeleton (offline; no console access).",
    )
    p.add_argument("--version", action="version", version=f"rs_archive {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s_self = sub.add_parser("self", help="PS5 SELF/ELF eboot header tools")
    self_sub = s_self.add_subparsers(dest="self_command", required=True)
    si = self_sub.add_parser("info", help="bounded SELF/ELF header summary")
    si.add_argument("file")
    si.set_defaults(func=_cmd_self_info)

    s_keys = sub.add_parser("keys", help="key-shape scan (no key material printed)")
    keys_sub = s_keys.add_subparsers(dest="keys_command", required=True)
    ks = keys_sub.add_parser("scan", help="scan parsed ELF for key-table shapes")
    ks.add_argument("file")
    ks.add_argument("--elf-only", action="store_true", help="refuse SELF input")
    ks.set_defaults(func=_cmd_keys_scan)

    s_rpf = sub.add_parser("rpf9", help="RPF9 fixture reader and P0 same-size patcher")
    rpf_sub = s_rpf.add_subparsers(dest="rpf9_command", required=True)

    ri = rpf_sub.add_parser("info", help="show fixture archive info and invariants")
    ri.add_argument("source")
    ri.add_argument("--fixture", action="store_true", help="use the TEST-ONLY fixture cipher")
    ri.set_defaults(func=_cmd_rpf9_info)

    rp = rpf_sub.add_parser("plan-patch", help="plan a P0 same-size patch")
    rp.add_argument("--source", required=True)
    rp.add_argument("--entry", required=True)
    rp.add_argument("--with", dest="with_file", required=True, help="replacement payload file")
    rp.add_argument("--fixture", action="store_true", help="use the TEST-ONLY fixture cipher")
    rp.set_defaults(func=_cmd_rpf9_plan)

    ra = rpf_sub.add_parser("patch", help="apply a P0 same-size patch to a new copy")
    ra.add_argument("--source", required=True)
    ra.add_argument("--entry", required=True)
    ra.add_argument("--with", dest="with_file", required=True, help="replacement payload file")
    ra.add_argument("--out", required=True, help="new output file (must not exist)")
    ra.add_argument("--fixture", action="store_true", help="use the TEST-ONLY fixture cipher")
    ra.set_defaults(func=_cmd_rpf9_patch)

    rv = rpf_sub.add_parser("verify", help="verify fixture archive invariants")
    rv.add_argument("source")
    rv.add_argument("--fixture", action="store_true", help="use the TEST-ONLY fixture cipher")
    rv.set_defaults(func=_cmd_rpf9_verify)

    return p


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except RefusalError as exc:
        _err("refused", str(exc), exc.to_dict())
        return EXIT_REFUSED
    except (CipherUnsupported, KeyScanRefused, KeyringError) as exc:
        _err("unsupported", str(exc))
        return EXIT_UNSUPPORTED
    except (SelfFormatError, SelfExtractRefused, SelfUnsupportedError, FormatError, SignatureError) as exc:
        _err("format", str(exc))
        return EXIT_FORMAT
    except UsageError as exc:
        _err("usage", str(exc))
        return EXIT_USAGE
    except RsArchiveError as exc:
        _err("refused", str(exc))
        return EXIT_REFUSED


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
