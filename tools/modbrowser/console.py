# SPDX-License-Identifier: MIT
"""Host-side background mailbox worker for the console mod browser.

This tool runs on the computer only.  It watches `/data/rs/mailbox` on the
console over anonymous FTP, downloads and verifies each requested mod with
the same HTTPS, size, SHA-256 and format checks as `rs-modbrowser`, uploads
the installed files to the console, writes a small installed stamp, and
removes the stage marker only after everything succeeded.

The console menu does no file or network I/O.  The resident loader writes
one `<id>.stage` marker when the user accepts a mod.  This worker can keep
running while the menu is closed; when the loader sees the marker gone and
the installed stamp present, it updates the catalog state so the menu shows
INSTALLED.
"""

from __future__ import annotations

import fcntl
import ftplib
import hashlib
import io
import os
import posixpath
import re
import signal
import stat
import tempfile
import threading
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import modbrowser as mb
import pc_convert

MAILBOX_DIR = "/data/rs/mailbox"
MODS_DIR = "/data/rs/mods"
STAGED_DIR = "/data/rs/staged"
INSTALLED_SCHEMA = "rs-installed/1"
_PCM_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_STAGE_BYTES = 128
MAX_STAMP_BYTES = 512
MAX_REMOTE_PATH = 512
FTP_BLOCKSIZE = 256 * 1024
REMOTE_HASH_LIMIT = 2 * 1024 * 1024
MAX_VIMOD_FILES = 20000
MAX_VIMOD_BYTES = 8 * 1024 * 1024 * 1024
MAX_NESTED_ZIP_BYTES = 128 * 1024 * 1024
IGNORED_VIMOD_FILES = frozenset({"vicehook.dll", "xinput1_4.dll"})
IGNORED_VIMOD_EXTS = (".bat", ".cmd", ".ps1", ".exe", ".sh")

_LIST_UNIX_RE = re.compile(
    r"^([\-dlbcps])\S*\s+\d+\s+\S+\s+\S+\s+(\d+)\s+(\S+)\s+(\d+)\s+(\S+)\s+(.*)$"
)
_LIST_DOS_RE = re.compile(
    r"^(\d{2}-\d{2}-\d{2,4})\s+(\d{2}:\d{2}[AP]M)\s+(<DIR>|\d+)\s+(.*)$"
)
_SAFE_FOLDER_RE = re.compile(r"[^A-Za-z0-9 ._-]+")


class ConsoleError(mb.ModBrowserError):
    code = "CONSOLE"
    exit_code = 4


def _remote_path(path: str) -> str:
    if not isinstance(path, str) or not path.startswith("/"):
        raise ConsoleError("remote path must be absolute")
    if not path or len(path) > MAX_REMOTE_PATH:
        raise ConsoleError("remote path is empty or too long")
    if any(ch in path for ch in ("\x00", "\r", "\n", "\\")):
        raise ConsoleError("remote path has a bad character")
    if any(part in (".", "..") for part in path.split("/")):
        raise ConsoleError("remote path must not contain . or ..")
    return posixpath.normpath(path)


def _validate_list_name(name: str) -> str:
    if not name or name in (".", ".."):
        raise ConsoleError("bad remote listing name")
    if any(ch in name for ch in ("/", "\x00", "\r", "\n", "\\")):
        raise ConsoleError("bad remote listing name")
    return name


def _parse_list_lines(lines: list[str]) -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    for line in lines:
        if not line.strip() or line.startswith("total "):
            continue
        match = _LIST_UNIX_RE.match(line)
        if match:
            perm, rest = match.group(1), match.group(6)
            if perm == "l" and " -> " in rest:
                rest = rest.split(" -> ", 1)[0]
            typ = {"d": "dir", "-": "file"}.get(perm, "other")
            items.append((rest, typ))
            continue
        match = _LIST_DOS_RE.match(line)
        if match:
            token, rest = match.group(3), match.group(4)
            typ = "dir" if token.upper() == "<DIR>" else "file"
            items.append((rest, typ))
            continue
        raise ConsoleError(f"unrecognized remote LIST line: {line[:120]!r}")
    return items


class FtpConsole:
    """Small anonymous, passive FTP client for the console filesystem."""

    def __init__(self, host: str, port: int = 2121, timeout: float = 15.0):
        if (
            not isinstance(host, str)
            or not host
            or any(ch in host for ch in ("/", "@", "\x00", "\r", "\n", " "))
        ):
            raise ConsoleError("invalid console host")
        if not isinstance(port, int) or not (1 <= port <= 65535):
            raise ConsoleError("invalid FTP port")
        if not isinstance(timeout, (int, float)) or not (1.0 <= timeout <= 300.0):
            raise ConsoleError("invalid FTP timeout")
        self.host = host
        self.port = port
        self.timeout = float(timeout)
        self._ftp: ftplib.FTP | None = None
        self._known_dirs: set[str] = set()

    def close(self) -> None:
        ftp = self._ftp
        self._ftp = None
        self._known_dirs.clear()
        if ftp is None:
            return
        try:
            ftp.quit()
        except Exception:
            pass
        try:
            ftp.close()
        except Exception:
            pass

    def _drop(self) -> None:
        ftp = self._ftp
        self._ftp = None
        self._known_dirs.clear()
        if ftp is not None:
            try:
                ftp.close()
            except Exception:
                pass

    def _connect(self) -> ftplib.FTP:
        ftp = ftplib.FTP()
        try:
            ftp.connect(self.host, self.port, timeout=self.timeout)
            ftp.login()
            ftp.set_pasv(True)
        except Exception as exc:
            try:
                ftp.close()
            except Exception:
                pass
            raise ConsoleError(f"console FTP connect failed: {exc}") from None
        self._known_dirs.clear()
        return ftp

    def _ensure(self) -> ftplib.FTP:
        if self._ftp is None:
            self._ftp = self._connect()
        return self._ftp

    def _call(self, action: Callable[[ftplib.FTP], Any]) -> Any:
        last: Exception | None = None
        for attempt in range(2):
            ftp = self._ensure()
            try:
                return action(ftp)
            except ftplib.error_perm:
                raise
            except (OSError, EOFError, ftplib.Error, UnicodeDecodeError) as exc:
                last = exc
                self._drop()
        raise ConsoleError(f"console FTP error: {last}") from None

    def list_files(self, remote_dir: str) -> list[str]:
        remote_dir = _remote_path(remote_dir)

        def action(ftp: ftplib.FTP) -> list[tuple[str, str]]:
            lines: list[str] = []
            ftp.retrlines("LIST " + remote_dir, lines.append)
            return _parse_list_lines(lines)

        try:
            items = self._call(action)
        except ftplib.error_perm as exc:
            if str(exc).startswith("550"):
                return []
            raise ConsoleError(f"LIST {remote_dir}: {exc}") from None
        names: list[str] = []
        for name, typ in items:
            if name in (".", ".."):
                continue
            if typ != "file":
                continue
            names.append(_validate_list_name(name))
        return sorted(names)

    def read_file(self, remote_path: str, max_bytes: int) -> bytes | None:
        remote_path = _remote_path(remote_path)
        if max_bytes < 0:
            raise ConsoleError("bad read limit")

        def action(ftp: ftplib.FTP) -> bytes:
            data = bytearray()

            def collect(chunk: bytes) -> None:
                if len(data) + len(chunk) > max_bytes:
                    raise ConsoleError("remote file is larger than the limit")
                data.extend(chunk)

            ftp.retrbinary("RETR " + remote_path, collect)
            return bytes(data)

        try:
            return self._call(action)
        except ftplib.error_perm as exc:
            if str(exc).startswith("550"):
                return None
            raise ConsoleError(f"RETR {remote_path}: {exc}") from None

    def size(self, remote_path: str) -> int | None:
        remote_path = _remote_path(remote_path)

        def action(ftp: ftplib.FTP) -> int:
            return ftp.size(remote_path)

        try:
            return int(self._call(action))
        except ftplib.error_perm as exc:
            if str(exc).startswith("550"):
                return None
            raise ConsoleError(f"SIZE {remote_path}: {exc}") from None

    def ensure_dir(self, remote_dir: str) -> None:
        remote_dir = _remote_path(remote_dir)
        if remote_dir == "/":
            return
        current = ""
        for part in remote_dir.split("/"):
            if not part:
                continue
            current += "/" + part
            if current in self._known_dirs:
                continue

            def action(ftp: ftplib.FTP, path: str = current) -> None:
                ftp.mkd(path)

            try:
                self._call(action)
            except ftplib.error_perm as exc:
                if "exist" not in str(exc).lower():
                    raise ConsoleError(f"MKD {current}: {exc}") from None
            self._known_dirs.add(current)

    def _delete_best_effort(self, remote_path: str) -> None:
        try:
            self._call(lambda ftp: ftp.delete(remote_path))
        except (ftplib.error_perm, ConsoleError):
            pass

    def put_file(
        self,
        remote_path: str,
        *,
        local_path: Path | None = None,
        data: bytes | None = None,
        expected_size: int | None = None,
        verify_hash: bool = False,
    ) -> None:
        remote_path = _remote_path(remote_path)
        if (local_path is None) == (data is None):
            raise ConsoleError("put_file needs one of local_path or data")
        if local_path is not None:
            try:
                size = local_path.stat().st_size
                if not local_path.is_file() or local_path.is_symlink():
                    raise ConsoleError(f"not a regular local file: {local_path}")
            except OSError as exc:
                raise ConsoleError(f"cannot stat local file {local_path}: {exc}") from None
            source_hash: str | None = None
            if verify_hash:
                source_hash = _sha256_file(local_path)
        else:
            assert data is not None
            size = len(data)
            source_hash = hashlib.sha256(data).hexdigest() if verify_hash else None
        if expected_size is not None and size != expected_size:
            raise ConsoleError(
                f"local size {size} != expected size {expected_size}: {remote_path}"
            )
        if size > MAX_VIMOD_BYTES:
            raise ConsoleError("file is too large for the console uploader")
        parent = posixpath.dirname(remote_path)
        if parent != "/":
            self.ensure_dir(parent)
        temp_path = remote_path + ".part"

        def upload(ftp: ftplib.FTP) -> None:
            if local_path is not None:
                with local_path.open("rb") as handle:
                    ftp.storbinary("STOR " + temp_path, handle, blocksize=FTP_BLOCKSIZE)
            else:
                assert data is not None
                ftp.storbinary(
                    "STOR " + temp_path, io.BytesIO(data), blocksize=FTP_BLOCKSIZE
                )

        try:
            self._call(upload)
        except ftplib.error_perm as exc:
            raise ConsoleError(f"STOR {temp_path}: {exc}") from None
        temp_size = self.size(temp_path)
        if temp_size != size:
            self._delete_best_effort(temp_path)
            raise ConsoleError(
                f"uploaded size {temp_size} != local size {size}: {remote_path}"
            )

        if verify_hash and source_hash is not None and size <= REMOTE_HASH_LIMIT:
            remote_bytes = self.read_file(temp_path, size + 1)
            if remote_bytes is None or len(remote_bytes) != size:
                self._delete_best_effort(temp_path)
                raise ConsoleError(f"uploaded file could not be read back: {remote_path}")
            if hashlib.sha256(remote_bytes).hexdigest() != source_hash:
                self._delete_best_effort(temp_path)
                raise ConsoleError(f"uploaded file hash differs: {remote_path}")

        def publish(ftp: ftplib.FTP) -> None:
            try:
                ftp.rename(temp_path, remote_path)
            except ftplib.error_perm:
                # Some servers refuse to replace an existing target.
                try:
                    ftp.delete(remote_path)
                except ftplib.error_perm:
                    pass
                ftp.rename(temp_path, remote_path)

        try:
            self._call(publish)
        except ftplib.error_perm as exc:
            self._delete_best_effort(temp_path)
            raise ConsoleError(f"rename {remote_path}: {exc}") from None
        final_size = self.size(remote_path)
        if final_size != size:
            raise ConsoleError(
                f"final remote size {final_size} != local size {size}: {remote_path}"
            )

    def remove_file(self, remote_path: str) -> bool:
        remote_path = _remote_path(remote_path)

        def action(ftp: ftplib.FTP) -> str:
            return ftp.delete(remote_path)

        try:
            self._call(action)
            return True
        except ftplib.error_perm as exc:
            if str(exc).startswith("550"):
                return False
            raise ConsoleError(f"DELE {remote_path}: {exc}") from None


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        raise ConsoleError(f"cannot hash {path}: {exc}") from None
    return digest.hexdigest()


_STAMP_BASE_KEYS = frozenset({"schema", "id", "version", "kind", "sha256"})
_STAMP_VIMOD_EXTRA_KEYS = frozenset({"pcm_sha256", "pcm_size"})


def installed_stamp(
    entry: mb.ModEntry,
    *,
    pcm_sha256: str | None = None,
    pcm_size: int | None = None,
) -> bytes:
    sha = entry.sha256 if entry.sha256 else "-"
    lines = [
        f"schema={INSTALLED_SCHEMA}",
        f"id={entry.id}",
        f"version={entry.version}",
        f"kind={entry.kind}",
        f"sha256={sha}",
    ]
    if pcm_sha256 is not None or pcm_size is not None:
        if entry.kind != "vimod":
            raise ConsoleError("only vimod stamps may record a converted package")
        if not isinstance(pcm_sha256, str) or not _PCM_SHA_RE.fullmatch(pcm_sha256):
            raise ConsoleError("vimod stamp needs a 64-hex pcm_sha256")
        if isinstance(pcm_size, bool) or not isinstance(pcm_size, int) or pcm_size <= 0:
            raise ConsoleError("vimod stamp needs a positive pcm_size")
        lines.append(f"pcm_sha256={pcm_sha256}")
        lines.append(f"pcm_size={pcm_size}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def _parse_stamp(data: bytes | None) -> dict[str, str] | None:
    if data is None or len(data) > MAX_STAMP_BYTES:
        return None
    try:
        text = data.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return None
    fields: dict[str, str] = {}
    for line in text.splitlines():
        if "=" not in line:
            return None
        key, value = line.split("=", 1)
        if key in fields:
            return None
        fields[key] = value
    return fields


def stamp_matches(data: bytes | None, entry: mb.ModEntry) -> bool:
    fields = _parse_stamp(data)
    if fields is None or not _STAMP_BASE_KEYS.issubset(fields):
        return False
    extra = set(fields) - _STAMP_BASE_KEYS
    if extra and (entry.kind != "vimod" or not extra.issubset(_STAMP_VIMOD_EXTRA_KEYS)):
        return False
    if not (
        fields.get("schema") == INSTALLED_SCHEMA
        and fields.get("id") == entry.id
        and fields.get("version") == entry.version
        and fields.get("kind") == entry.kind
        and fields.get("sha256") == (entry.sha256 if entry.sha256 else "-")
    ):
        return False
    if "pcm_sha256" in fields and not _PCM_SHA_RE.fullmatch(fields["pcm_sha256"]):
        return False
    if "pcm_size" in fields:
        size_text = fields["pcm_size"]
        if not size_text.isdigit() or int(size_text) <= 0:
            return False
    return True


def _stamp_path(entry_id: str) -> str:
    return f"{STAGED_DIR}/{entry_id}.installed"


def _single_remote_path(entry: mb.ModEntry) -> str:
    if entry.kind == "decl":
        return f"{MODS_DIR}/{entry.id}.json"
    if entry.kind == "pcm":
        return f"{STAGED_DIR}/{entry.id}.pcm"
    if entry.kind == "rsmod":
        return f"{STAGED_DIR}/{entry.id}.rsmod"
    raise ConsoleError(f"unknown single-file kind: {entry.kind}")


def _local_entry_path(entry: mb.ModEntry, target: Path) -> Path:
    if entry.kind in mb.DIRECTORY_KINDS:
        return target / entry.id
    return target / entry.filename


def _ensure_local(
    catalog: mb.Catalog,
    entry: mb.ModEntry,
    target: Path,
    ssl_context: Any,
) -> tuple[mb.InstallResult, bool]:
    """Return the verified local package and whether it was already cached."""
    if mb._installed_state(entry, target):
        return (
            mb.InstallResult(
                entry=entry,
                path=_local_entry_path(entry, target),
                validated_with="cached",
            ),
            True,
        )
    return mb.install_entry(catalog, entry, target, ssl_context), False


# ---------------------------------------------------------------------------
# VIModLoader tree mapping
# ---------------------------------------------------------------------------


def _safe_zip_name(name: str) -> str | None:
    """Normalize a ZIP member name, or return None when it is unsafe."""
    if not isinstance(name, str) or not name or "\x00" in name:
        return None
    name = name.replace("\\", "/")
    if name.startswith("/") or ":" in name:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name):
        return None
    parts: list[str] = []
    for part in name.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            return None
        parts.append(part)
    if not parts:
        return None
    return "/".join(parts)


def _zip_files(zf: zipfile.ZipFile, label: str) -> dict[str, zipfile.ZipInfo]:
    files: dict[str, zipfile.ZipInfo] = {}
    for info in zf.infolist():
        if info.is_dir():
            continue
        safe = _safe_zip_name(info.filename)
        if safe is None:
            raise mb.VerificationError(f"{label}: unsafe ZIP member name")
        mode = (info.external_attr >> 16) & 0xFFFF
        if stat.S_ISLNK(mode):
            raise mb.VerificationError(f"{label}: symlink in ZIP is not allowed")
        folded = safe.lower()
        if folded in {key.lower() for key in files}:
            raise mb.VerificationError(f"{label}: duplicate ZIP member {safe}")
        files[safe] = info
    if not files:
        raise mb.VerificationError(f"{label}: ZIP has no files")
    return files


def _skip_vimod_member(rel: str) -> bool:
    lowered = rel.lower()
    base = lowered.rsplit("/", 1)[-1]
    if base in IGNORED_VIMOD_FILES:
        return True
    return lowered.endswith(IGNORED_VIMOD_EXTS)


def _folder_name(entry: mb.ModEntry) -> str:
    name = _SAFE_FOLDER_RE.sub("_", entry.name).strip(" .")
    return name or entry.id


def _has_mod_payload(files: dict[str, zipfile.ZipInfo]) -> bool:
    for name in files:
        lowered = name.lower()
        base = lowered.rsplit("/", 1)[-1]
        if base.endswith((".asi", ".dll")) and base not in IGNORED_VIMOD_FILES:
            return True
    return False


def _read_member(zf: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes:
    if info.file_size > limit:
        raise mb.VerificationError("ZIP member is too large")
    try:
        with zf.open(info, "r") as handle:
            data = handle.read(limit + 1)
    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        raise mb.VerificationError(f"cannot read ZIP member: {exc}") from None
    if len(data) > limit:
        raise mb.VerificationError("ZIP member is too large")
    return data


def _select_inner_zip(
    zf: zipfile.ZipFile, files: dict[str, zipfile.ZipInfo], label: str
) -> tuple[str, zipfile.ZipInfo] | None:
    zips = [
        (name, info)
        for name, info in sorted(files.items())
        if name.lower().endswith(".zip")
    ]
    if not zips:
        return None
    vodka = [(name, info) for name, info in zips if "vodka" in name.lower()]
    if vodka:
        return vodka[0]
    if len(zips) == 1:
        return zips[0]
    for name, info in zips:
        if info.file_size <= MAX_NESTED_ZIP_BYTES:
            try:
                inner_bytes = _read_member(zf, info, MAX_NESTED_ZIP_BYTES)
                with zipfile.ZipFile(io.BytesIO(inner_bytes)) as inner:
                    inner_files = _zip_files(inner, f"{label}!{name}")
                if _has_mod_payload(inner_files):
                    return name, info
            except (zipfile.BadZipFile, mb.VerificationError, OSError):
                continue
    return zips[0]


def _mods_payload(files: dict[str, zipfile.ZipInfo]) -> dict[str, zipfile.ZipInfo] | None:
    """Return MODS/ contents when that is where the mod payload lives."""
    top_payload = any(
        "/" not in name
        and name.lower().endswith((".asi", ".dll"))
        and name.lower() not in IGNORED_VIMOD_FILES
        for name in files
    )
    if top_payload:
        return None
    under = {
        name.split("/", 1)[1]: info
        for name, info in files.items()
        if name.lower().startswith("mods/") and "/" in name
    }
    if under and _has_mod_payload(under):
        return under
    return None


def _flatten_common_root(
    files: dict[str, zipfile.ZipInfo]
) -> dict[str, zipfile.ZipInfo]:
    tops = {name.split("/", 1)[0] for name in files if "/" in name}
    root_files = [name for name in files if "/" not in name]
    if len(tops) == 1 and not root_files:
        prefix = next(iter(tops)) + "/"
        return {name[len(prefix) :]: info for name, info in files.items()}
    return files


@dataclass
class _ZipPlan:
    zf: zipfile.ZipFile
    mapping: dict[str, zipfile.ZipInfo]
    close: bool = False


def _generic_plan(
    zf: zipfile.ZipFile, files: dict[str, zipfile.ZipInfo], entry: mb.ModEntry
) -> _ZipPlan:
    working = _flatten_common_root(files)
    stripped = _mods_payload(working)
    if stripped is not None:
        working = _flatten_common_root(stripped)
    # A nested variant ZIP (for example Fight Club's VODKA archive).
    if working and all(name.lower().endswith(".zip") for name in working):
        inner = _select_inner_zip(zf, working, entry.id)
        if inner is None:
            raise mb.VerificationError(f"{entry.id}: no VIMod files found in ZIP")
        name, info = inner
        data = _read_member(zf, info, MAX_NESTED_ZIP_BYTES)
        try:
            nested = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile as exc:
            raise mb.VerificationError(f"{entry.id}: bad nested ZIP: {exc}") from None
        try:
            inner_files = _zip_files(nested, f"{entry.id}!{name}")
            plan = _generic_plan(nested, inner_files, entry)
        except Exception:
            nested.close()
            raise
        if plan.zf is not nested:
            nested.close()
        else:
            plan.close = True
        return plan

    mapping: dict[str, zipfile.ZipInfo] = {}
    top_dirs = sorted({n.split("/", 1)[0] for n in working if "/" in n})
    lower_dirs = {part.lower() for part in top_dirs}
    for name, info in sorted(working.items()):
        base = name.rsplit("/", 1)[-1].lower()
        if (
            "/" not in name
            and base.endswith((".asi", ".dll"))
            and base not in IGNORED_VIMOD_FILES
        ):
            mapping[name] = info
            stem = base.rsplit(".", 1)[0]
            if stem in lower_dirs:
                folder = next(part for part in top_dirs if part.lower() == stem)
                prefix = folder + "/"
                for child, child_info in working.items():
                    if child.startswith(prefix) and not _skip_vimod_member(
                        child[len(prefix) :]
                    ):
                        mapping[child] = child_info
    if not mapping:
        special_dirs = [
            part
            for part in top_dirs
            if part.lower() in ("plugins", "scripts", "packages", "mods")
        ]
        if special_dirs:
            folder = _folder_name(entry)
            for name, info in sorted(working.items()):
                top = name.split("/", 1)[0]
                if top in special_dirs and not _skip_vimod_member(name):
                    mapping[f"{folder}/{name}"] = info
    return _ZipPlan(zf=zf, mapping=mapping)


def _extract_mapping(
    zf: zipfile.ZipFile,
    mapping: dict[str, zipfile.ZipInfo],
    out_dir: Path,
    owner: str,
) -> set[str]:
    if not mapping:
        raise mb.VerificationError(f"{owner}: no VIModLoader files found in ZIP")
    if len(mapping) > MAX_VIMOD_FILES:
        raise mb.VerificationError(f"{owner}: too many files for VIModLoader")
    declared = 0
    seen: set[str] = set()
    outputs: set[str] = set()
    for src, info in sorted(mapping.items()):
        dest_rel = _safe_zip_name(src)
        if dest_rel is None or _skip_vimod_member(dest_rel):
            continue
        folded = dest_rel.lower()
        if folded in seen:
            raise mb.VerificationError(f"{owner}: duplicate output file {dest_rel}")
        seen.add(folded)
        outputs.add(dest_rel)
        declared += info.file_size
        if declared > MAX_VIMOD_BYTES:
            raise mb.VerificationError(f"{owner}: unpacked mod is too large")
    written = 0
    for src, info in sorted(mapping.items()):
        dest_rel = _safe_zip_name(src)
        if dest_rel is None or _skip_vimod_member(dest_rel):
            continue
        dest = out_dir.joinpath(*dest_rel.split("/"))
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as source, dest.open("wb") as target:
                while True:
                    chunk = source.read(1024 * 1024)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > MAX_VIMOD_BYTES:
                        raise mb.VerificationError(f"{owner}: unpacked mod is too large")
                    target.write(chunk)
        except mb.ModBrowserError:
            raise
        except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
            raise mb.VerificationError(f"{owner}: cannot extract {src}: {exc}") from None
    if not outputs:
        raise mb.VerificationError(f"{owner}: no VIModLoader files found in ZIP")
    return outputs


def _known_plan(
    zf: zipfile.ZipFile,
    files: dict[str, zipfile.ZipInfo],
    entry: mb.ModEntry,
) -> _ZipPlan | None:
    working = _flatten_common_root(files)
    if entry.id == "kerosene":
        stripped = _mods_payload(working)
        if stripped is None:
            return None
        return _ZipPlan(zf=zf, mapping=stripped)
    if entry.id == "homestead":
        chosen = {
            name: info
            for name, info in sorted(working.items())
            if name.lower() == "homestead.dll"
            or name.lower().startswith("homestead/")
        }
        return _ZipPlan(zf=zf, mapping=chosen) if chosen else None
    if entry.id == "supergta":
        mapping = {}
        for name, info in sorted(working.items()):
            lowered = name.lower()
            if lowered.startswith("mods/") or lowered.startswith("packages/"):
                mapping["SuperGTA/" + name] = info
        return _ZipPlan(zf=zf, mapping=mapping) if mapping else None
    if entry.id == "vi-emotes":
        mapping = {}
        for name, info in sorted(working.items()):
            lowered = name.lower()
            if lowered.startswith("plugins/") or lowered.startswith("scripts/"):
                mapping["VI-Emotes/" + name] = info
        return _ZipPlan(zf=zf, mapping=mapping) if mapping else None
    return None


def _plan_vimod(
    zf: zipfile.ZipFile, files: dict[str, zipfile.ZipInfo], entry: mb.ModEntry
) -> _ZipPlan:
    if entry.id == "fight-club-vi":
        inner = _select_inner_zip(zf, files, entry.id)
        if inner is not None:
            name, info = inner
            data = _read_member(zf, info, MAX_NESTED_ZIP_BYTES)
            try:
                nested = zipfile.ZipFile(io.BytesIO(data))
            except zipfile.BadZipFile as exc:
                raise mb.VerificationError(
                    f"{entry.id}: bad nested ZIP {name}: {exc}"
                ) from None
            try:
                inner_files = _zip_files(nested, f"{entry.id}!{name}")
                selected = {
                    member: inner_info
                    for member, inner_info in sorted(inner_files.items())
                    if member.lower() == "fight_club.dll"
                    or member.lower().startswith("fightclub/")
                }
                if not selected:
                    raise mb.VerificationError(
                        f"{entry.id}: nested ZIP has no Fight Club files"
                    )
                return _ZipPlan(zf=nested, mapping=selected, close=True)
            except Exception:
                nested.close()
                raise
    plan = _known_plan(zf, files, entry)
    if plan is not None:
        return plan
    return _generic_plan(zf, files, entry)


def build_vimod_tree(
    entry: mb.ModEntry, archive_path: Path, out_dir: Path
) -> list[str]:
    """Extract the VIModLoader files for ENTRY into OUT_DIR.

    Returns relative output paths.  The original archive is never modified.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        with zipfile.ZipFile(archive_path, "r") as zf:
            files = _zip_files(zf, entry.id)
            plan = _plan_vimod(zf, files, entry)
            try:
                written = _extract_mapping(plan.zf, plan.mapping, out_dir, entry.id)
            finally:
                if plan.close and plan.zf is not zf:
                    plan.zf.close()
            return sorted(written)
    except zipfile.BadZipFile as exc:
        raise mb.VerificationError(f"{entry.id}: bad ZIP: {exc}") from None


def _stamp_is_current(console: Any, entry: mb.ModEntry, stamp_data: bytes | None) -> bool:
    fields = _parse_stamp(stamp_data)
    if fields is None or not stamp_matches(stamp_data, entry):
        return False
    if entry.kind == "vimod":
        # A converted install needs both the package size and its recorded
        # hash. Older raw VIModLoader stamps have neither and must reconvert.
        expected_sha = fields.get("pcm_sha256")
        expected_size_text = fields.get("pcm_size")
        if expected_sha is None or expected_size_text is None:
            return False
        expected_size = int(expected_size_text)
        remote = f"{STAGED_DIR}/{entry.id}.pcm"
        remote_size = console.size(remote)
        if remote_size != expected_size:
            return False
        if expected_size <= REMOTE_HASH_LIMIT:
            remote_bytes = console.read_file(remote, expected_size + 1)
            if remote_bytes is None or len(remote_bytes) != expected_size:
                return False
            if hashlib.sha256(remote_bytes).hexdigest() != expected_sha:
                return False
        # FTP remote hashing is not used above REMOTE_HASH_LIMIT. For larger
        # packages the recorded conversion hash and a matching remote size
        # are checked here; the loader verifies the package before loading.
    return True


def _upload_vimod(
    console: FtpConsole, entry: mb.ModEntry, archive_path: Path, target: Path
) -> tuple[int, int, pc_convert.VimodPackage]:
    with tempfile.TemporaryDirectory(prefix=".rs-convert-", dir=str(target)) as temp:
        out_pcm = Path(temp) / f"{entry.id}.pcm"
        converted = pc_convert.convert_vimod(
            entry, archive_path, out_pcm, tree_builder=build_vimod_tree
        )
        remote = f"{STAGED_DIR}/{entry.id}.pcm"
        console.ensure_dir(STAGED_DIR)
        console.put_file(
            remote,
            local_path=out_pcm,
            expected_size=converted.size,
            verify_hash=converted.size <= REMOTE_HASH_LIMIT,
        )
        return 1, converted.size, converted


# ---------------------------------------------------------------------------
# Mailbox watch
# ---------------------------------------------------------------------------


@dataclass
class WatchSummary:
    ok: bool = True
    installed: list[dict[str, Any]] = None  # type: ignore[assignment]
    pending: list[str] = None  # type: ignore[assignment]
    errors: list[dict[str, Any]] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.installed is None:
            self.installed = []
        if self.pending is None:
            self.pending = []
        if self.errors is None:
            self.errors = []

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "installed": self.installed,
            "pending": self.pending,
            "errors": self.errors,
        }


def _stage_marker_bytes(mod_id: str) -> bytes:
    return f"action=stage\nid={mod_id}\n".encode("utf-8")


def _valid_stage_name(name: str) -> str | None:
    if not name.endswith(".stage"):
        return None
    mod_id = name[: -len(".stage")]
    if not mb.ID_RE.fullmatch(mod_id):
        return None
    return mod_id


def _process_entry(
    catalog: mb.Catalog,
    entry: mb.ModEntry,
    target: Path,
    console: Any,
    ssl_context: Any,
    log: Callable[[str], None],
) -> dict[str, Any]:
    pc_convert.gate_entry(entry)
    stamp = _stamp_path(entry.id)
    stamp_data = console.read_file(stamp, MAX_STAMP_BYTES + 1)
    if _stamp_is_current(console, entry, stamp_data):
        return {"id": entry.id, "kind": entry.kind, "already": True, "files": 0, "bytes": 0}

    result, cached = _ensure_local(catalog, entry, target, ssl_context)
    if not cached:
        log(f"downloaded {entry.id} ({entry.total_size} bytes, {result.validated_with})")

    files = 0
    uploaded = 0
    if entry.kind in ("decl", "pcm", "rsmod"):
        remote = _single_remote_path(entry)
        console.put_file(
            remote,
            local_path=result.path,
            expected_size=entry.size,
            verify_hash=entry.size <= REMOTE_HASH_LIMIT,
        )
        files = 1
        uploaded = entry.size
    elif entry.kind == "vimod":
        archive = target / entry.id / f"{entry.id}.zip"
        files, uploaded, converted = _upload_vimod(console, entry, archive, target)
        stamp_bytes = installed_stamp(
            entry, pcm_sha256=converted.sha256, pcm_size=converted.size
        )
    else:
        raise mb.VerificationError(f"unsupported mod kind: {entry.kind}")

    if entry.kind != "vimod":
        stamp_bytes = installed_stamp(entry)
    console.ensure_dir(STAGED_DIR)
    console.put_file(
        stamp,
        data=stamp_bytes,
        expected_size=len(stamp_bytes),
        verify_hash=True,
    )
    readback = console.read_file(stamp, MAX_STAMP_BYTES + 1)
    if readback != stamp_bytes or not stamp_matches(readback, entry):
        raise ConsoleError(f"installed stamp check failed: {entry.id}")
    return {
        "id": entry.id,
        "kind": entry.kind,
        "name": entry.name,
        "version": entry.version,
        "already": False,
        "cached": cached,
        "files": files,
        "bytes": uploaded,
    }


def watch_cycle(
    catalog: mb.Catalog,
    target: str | Path,
    console: Any,
    ssl_context: Any = None,
    log: Callable[[str], None] | None = None,
) -> WatchSummary:
    """Process every pending stage marker once."""
    target_path = Path(target)
    target_path.mkdir(parents=True, exist_ok=True)
    if log is None:
        log = lambda _text: None
    summary = WatchSummary()
    try:
        names = console.list_files(MAILBOX_DIR)
    except mb.ModBrowserError as exc:
        summary.ok = False
        summary.errors.append(
            {"id": "", "code": exc.code, "message": exc.message}
        )
        return summary

    requests: list[tuple[str, str]] = []
    for name in sorted(names):
        if not name.endswith(".stage"):
            continue
        mod_id = _valid_stage_name(name)
        marker = f"{MAILBOX_DIR}/{name}"
        if mod_id is None:
            summary.ok = False
            summary.errors.append(
                {
                    "id": "",
                    "code": "MAILBOX",
                    "message": f"bad stage marker name: {name}",
                }
            )
            continue
        try:
            data = console.read_file(marker, MAX_STAGE_BYTES + 1)
        except mb.ModBrowserError as exc:
            summary.ok = False
            summary.errors.append(
                {"id": mod_id, "code": exc.code, "message": exc.message}
            )
            summary.pending.append(mod_id)
            continue
        if data != _stage_marker_bytes(mod_id):
            summary.ok = False
            summary.errors.append(
                {
                    "id": mod_id,
                    "code": "MAILBOX",
                    "message": f"bad stage marker content: {name}",
                }
            )
            continue
        requests.append((mod_id, marker))

    for mod_id, marker in requests:
        try:
            entry = catalog.find(mod_id)
            log(f"start {mod_id}")
            outcome = _process_entry(
                catalog, entry, target_path, console, ssl_context, log
            )
            removed = console.remove_file(marker)
            if not removed and console.read_file(marker, MAX_STAGE_BYTES + 1) is not None:
                raise ConsoleError(f"could not remove stage marker: {marker}")
            if outcome.get("already"):
                log(f"already installed {mod_id}; removed old request")
            else:
                log(
                    f"installed {mod_id}: {outcome['files']} file(s), "
                    f"{outcome['bytes']} bytes"
                )
            summary.installed.append(outcome)
        except mb.ModBrowserError as exc:
            summary.ok = False
            summary.pending.append(mod_id)
            summary.errors.append(
                {"id": mod_id, "code": exc.code, "message": exc.message}
            )
            log(f"error {mod_id} [{exc.code}]: {exc.message}")
    return summary


def _summary_exit_code(summary: WatchSummary) -> int:
    if summary.ok:
        return 0
    for error in summary.errors:
        code = error.get("code")
        if code == "CONSOLE":
            return 4
        if code == "IO":
            return 4
    return 2


def run_watch(
    catalog: mb.Catalog,
    host: str,
    target: str | Path,
    *,
    port: int = 2121,
    interval: float = 2.0,
    once: bool = False,
    as_json: bool = False,
    timeout: float = 15.0,
    ssl_context: Any = None,
    console: Any = None,
    stop_event: threading.Event | None = None,
) -> int:
    """Watch the console mailbox and install requests in the background."""
    if not isinstance(interval, (int, float)) or not (0.2 <= float(interval) <= 3600.0):
        raise mb.UsageError("interval must be between 0.2 and 3600 seconds")
    target_path = Path(target)
    try:
        target_path.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise mb.LocalIoError(f"cannot create target folder: {exc}") from None
    lock_path = target_path / ".rs-modbrowser-watch.lock"
    try:
        lock_handle = lock_path.open("a+")
        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        raise mb.UsageError(
            f"another rs-modbrowser watch already uses {target_path}: {exc}"
        ) from None

    own_console = console is None
    if console is None:
        console = FtpConsole(host, port, timeout)

    def emit(text: str) -> None:
        print(text, flush=True)

    stop = stop_event if stop_event is not None else threading.Event()
    previous_term: Any = None
    previous_int: Any = None
    if threading.current_thread() is threading.main_thread():
        previous_term = signal.getsignal(signal.SIGTERM)
        previous_int = signal.getsignal(signal.SIGINT)

        def handle_signal(_signum: int, _frame: Any) -> None:
            stop.set()

        signal.signal(signal.SIGTERM, handle_signal)
        signal.signal(signal.SIGINT, handle_signal)

    last_signature: tuple[Any, ...] | None = None
    try:
        while not stop.is_set():
            summary = watch_cycle(catalog, target_path, console, ssl_context, log=emit)
            if as_json:
                emit(_json_dump(summary.as_dict()))
            elif once:
                if summary.ok and not summary.installed and not summary.errors:
                    emit("OK: no stage requests")
                else:
                    for error in summary.errors:
                        ident = f" {error['id']}" if error.get("id") else ""
                        emit(
                            f"error{ident} {error['code']}: {error['message']}"
                        )
            else:
                signature = (
                    tuple(
                        (row.get("id"), row.get("already"), row.get("files"), row.get("bytes"))
                        for row in summary.installed
                    ),
                    tuple((e.get("id"), e.get("code"), e.get("message")) for e in summary.errors),
                    tuple(summary.pending),
                )
                if signature != last_signature:
                    last_signature = signature
                    for error in summary.errors:
                        ident = f" {error['id']}" if error.get("id") else ""
                        emit(f"error{ident} {error['code']}: {error['message']}")
            if once:
                return _summary_exit_code(summary)
            if stop.wait(float(interval)):
                break
        return 0
    finally:
        if own_console and hasattr(console, "close"):
            console.close()
        try:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            lock_handle.close()
        except OSError:
            pass
        if previous_term is not None and threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGTERM, previous_term)
            signal.signal(signal.SIGINT, previous_int)


def _json_dump(value: Any) -> str:
    import json

    return json.dumps(value)
