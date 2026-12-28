"""Local keyring container interface for rs-archive (host only).

Keys never belong in the repository, reports, logs, packs or chat. A keyring
is bound to the title id, game version and eboot SHA-256 it came from. The
default path guard refuses any location inside the RetailStack tree except
``local-keys/``. Files are created with mode 0600. Passphrase encryption is
not implemented yet (TODO) and is refused with a clear error.
"""

from __future__ import annotations

import base64
import datetime as _dt
import json
import os
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from ..errors import KeyringError, KeyringPathError

TITLE_ID = "PPSA01547"
GAME_VERSION = "01.003.001"
MAX_RECORDS = 512
MAX_BLOB_BYTES = 0x4000


def _default_project_root() -> Path:
    # rs_archive/eboot/keyring.py -> rs_archive -> tools -> retail-stack
    return Path(__file__).resolve().parents[3]


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def validate_keyring_path(path: os.PathLike | str, project_root: Optional[Path] = None) -> Path:
    """Refuse keyring paths inside the repo but outside local-keys/."""
    p = Path(path).expanduser()
    if p.is_symlink():
        raise KeyringPathError("refusing symlink keyring path")
    root = (project_root or _default_project_root()).resolve()
    # Resolve without requiring the file to exist.
    try:
        resolved = p.resolve(strict=False)
    except OSError as exc:
        raise KeyringPathError(f"bad keyring path: {exc}") from exc
    allowed = root / "local-keys"
    if _is_relative_to(resolved, root) and not _is_relative_to(resolved, allowed):
        raise KeyringPathError(
            "refusing to write key material inside the project tree outside local-keys/"
        )
    if resolved == root or resolved == allowed:
        raise KeyringPathError("keyring path must name a file under local-keys/")
    return resolved


@dataclass
class Keyring:
    title_id: str
    game_version: str
    eboot_sha256: str
    created_utc: str = ""
    records: dict[int, bytes] = field(default_factory=dict)
    root_key: Optional[bytes] = None
    root_iv: Optional[bytes] = None

    def __post_init__(self) -> None:
        if not self.created_utc:
            self.created_utc = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self._validate_binding()

    def __repr__(self) -> str:  # never show key material
        return (
            f"Keyring(title_id={self.title_id!r}, game_version={self.game_version!r}, "
            f"eboot_sha256={self.eboot_sha256!r}, records={len(self.records)}, "
            "contents=<hidden>)"
        )

    def _validate_binding(self) -> None:
        if len(self.eboot_sha256) != 64:
            raise KeyringError("eboot_sha256 must be 64 hex characters")
        try:
            bytes.fromhex(self.eboot_sha256)
        except ValueError as exc:
            raise KeyringError("eboot_sha256 must be hex") from exc
        if self.title_id != TITLE_ID or self.game_version != GAME_VERSION:
            raise KeyringError(
                f"keyring binding must be {TITLE_ID} {GAME_VERSION}; "
                f"got {self.title_id!r} {self.game_version!r}"
            )

    def check_binding(self, eboot_sha256: str, title_id: str = TITLE_ID, game_version: str = GAME_VERSION) -> None:
        if self.title_id != title_id or self.game_version != game_version:
            raise KeyringError("keyring build/title mismatch")
        if self.eboot_sha256.lower() != eboot_sha256.lower():
            raise KeyringError("keyring eboot SHA-256 mismatch; wrong eboot or build")

    def add_record(self, key_id: int, blob: bytes) -> None:
        if len(self.records) >= MAX_RECORDS and key_id not in self.records:
            raise KeyringError("too many key records")
        if len(blob) > MAX_BLOB_BYTES:
            raise KeyringError("key blob is larger than the container cap")
        if not 0 <= key_id <= 0xFFFFFFFFFFFFFFFF:
            raise KeyringError("key_id out of range")
        self.records[int(key_id)] = bytes(blob)

    def to_json_bytes(self) -> bytes:
        obj = {
            "format": "rs-keyring/1",
            "title_id": self.title_id,
            "game_version": self.game_version,
            "eboot_sha256": self.eboot_sha256.lower(),
            "created_utc": self.created_utc,
            "encrypted": False,
            "root_key": base64.b64encode(self.root_key).decode("ascii") if self.root_key is not None else None,
            "root_iv": base64.b64encode(self.root_iv).decode("ascii") if self.root_iv is not None else None,
            "records": [
                {"key_id": f"0x{k:016x}", "blob_b64": base64.b64encode(v).decode("ascii")}
                for k, v in sorted(self.records.items())
            ],
        }
        return json.dumps(obj, indent=2, sort_keys=True).encode("utf-8")

    @classmethod
    def from_json_bytes(cls, data: bytes, *, expected_eboot_sha256: Optional[str] = None) -> "Keyring":
        try:
            obj = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise KeyringError("keyring is not valid JSON") from exc
        if not isinstance(obj, dict) or obj.get("format") != "rs-keyring/1":
            raise KeyringError("unknown keyring format")
        if obj.get("encrypted"):
            raise KeyringError("passphrase-encrypted keyrings are not supported by this skeleton")
        try:
            kr = cls(
                title_id=str(obj["title_id"]),
                game_version=str(obj["game_version"]),
                eboot_sha256=str(obj["eboot_sha256"]),
                created_utc=str(obj.get("created_utc") or ""),
                root_key=base64.b64decode(obj["root_key"], validate=True) if obj.get("root_key") else None,
                root_iv=base64.b64decode(obj["root_iv"], validate=True) if obj.get("root_iv") else None,
            )
            recs = obj.get("records", [])
            if not isinstance(recs, list) or len(recs) > MAX_RECORDS:
                raise KeyringError("bad records list")
            for item in recs:
                key_id = int(str(item["key_id"]), 0)
                blob = base64.b64decode(item["blob_b64"], validate=True)
                kr.add_record(key_id, blob)
        except (KeyError, TypeError, ValueError) as exc:
            raise KeyringError(f"bad keyring field: {exc}") from exc
        if expected_eboot_sha256 is not None:
            kr.check_binding(expected_eboot_sha256)
        return kr

    def save(
        self,
        path: os.PathLike | str,
        project_root: Optional[Path] = None,
        passphrase: Optional[str] = None,
    ) -> Path:
        if passphrase:
            raise KeyringError("passphrase encryption is not implemented (TODO); refusing to write plaintext under a passphrase")
        target = validate_keyring_path(path, project_root)
        if target.exists() and target.is_dir():
            raise KeyringPathError("keyring path is a directory")
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(target.parent, 0o700)
        except OSError:
            pass
        payload = self.to_json_bytes()
        try:
            fd, tmp_name = tempfile.mkstemp(
                prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent)
            )
        except OSError as exc:
            raise KeyringError(f"cannot create temporary keyring file: {exc}") from exc
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, target)
        except OSError as exc:
            raise KeyringError(f"cannot write keyring: {exc}") from exc
        finally:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
        return target

    @classmethod
    def load(
        cls,
        path: os.PathLike | str,
        *,
        expected_eboot_sha256: Optional[str] = None,
    ) -> "Keyring":
        p = Path(path).expanduser()
        if p.is_symlink():
            raise KeyringPathError("refusing symlink keyring path")
        try:
            st = p.stat()
        except OSError as exc:
            raise KeyringError(f"keyring not readable: {exc}") from exc
        if not stat.S_ISREG(st.st_mode):
            raise KeyringError("keyring is not a regular file")
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise KeyringError("keyring file permissions are too open; require 0600")
        return cls.from_json_bytes(p.read_bytes(), expected_eboot_sha256=expected_eboot_sha256)
