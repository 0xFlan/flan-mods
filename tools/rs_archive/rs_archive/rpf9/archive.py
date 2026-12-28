"""High-level archive read API for the fixture/skeleton pipeline.

Real archives cannot be opened yet: the real PS5 white-box TOC cipher and
the real root/content column parser are not implemented. Callers must pass a
test-only ``FixtureCipher`` explicitly; there is no auto-detection.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Callable, Optional

from ..errors import (
    CipherUnsupported,
    FormatError,
    RefusalError,
    SignatureError,
)
from . import chunks, layout
from .cipher import FixtureCipher, TocCipher
from .header import PS5_TOC_CIPHER, RpfHeader, parse_header
from .toc import (
    ROOT_OFFSET,
    ROOT_SIZE,
    Entry,
    RootNode,
    decode_content,
    decode_dense,
    parse_root,
)

SignatureVerifier = Callable[[bytes, bytes, bytes, bytes], bool]


@dataclass
class Archive:
    data: bytes
    name: str
    header: RpfHeader
    cipher: FixtureCipher
    root: RootNode
    entries: tuple[Entry, ...]
    content_plain: bytes
    content_cipher: bytes
    dense_plain: bytes
    dense_cipher: bytes
    root_cipher: bytes
    signature_verified: bool = True
    resource_archive: bool = True
    _by_name: dict[str, Entry] = field(init=False, repr=False, default_factory=dict)

    def __post_init__(self) -> None:
        self._by_name = {e.name: e for e in self.entries}

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    @property
    def body_region_start(self) -> int:
        return self.header.s0

    @property
    def primary_toc_cipher(self) -> bytes:
        return self.data[ROOT_OFFSET : self.header.s1]

    @property
    def dense_cipher_bytes(self) -> bytes:
        return self.data[self.header.s1 : self.header.s0]

    def get_entry(self, name: str) -> Entry:
        try:
            return self._by_name[name]
        except KeyError as exc:
            raise RefusalError("ENTRY_NOT_FOUND", f"no entry named {name!r}") from exc

    def entry_body(self, entry: Entry) -> bytes:
        if entry.data_offset < self.header.s0:
            raise FormatError(f"entry {entry.name!r} overlaps the TOC")
        end = entry.data_offset + entry.stored_size
        if end > len(self.data) or end <= entry.data_offset:
            raise FormatError(f"entry {entry.name!r} body is out of bounds")
        return self.data[entry.data_offset : end]

    def entry_payload(self, entry: Entry) -> bytes:
        if entry.encrypted:
            raise FormatError(
                f"entry {entry.name!r} is encrypted; entry CTR reader is not implemented"
            )
        body = self.entry_body(entry)
        payload = chunks.decode_body(body, entry.codec, entry.decoded_size)
        if entry.kind == "resource" and len(payload) != entry.virt_size + entry.phys_size:
            raise FormatError(
                f"resource {entry.name!r} payload {len(payload)} != virt+phys "
                f"{entry.virt_size + entry.phys_size}"
            )
        return payload

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "sha256": self.sha256,
            "header": self.header.to_dict(),
            "resource_archive": self.resource_archive,
            "signature_verified": self.signature_verified,
            "entry_count": len(self.entries),
            "entries": [e.to_dict(include_enc=True) for e in self.entries],
            "toc": {
                "root_offset": ROOT_OFFSET,
                "root_size": ROOT_SIZE,
                "content_offset": self.root.content_offset,
                "content_size": self.root.content_len,
                "dense_offset": self.header.s1,
                "dense_size": self.header.s0 - self.header.s1,
            },
            "cipher": self.cipher.name,
        }


def open_archive(
    data: bytes,
    *,
    cipher: Optional[TocCipher] = None,
    keyring=None,
    name: str = "<memory>",
    signature_verifier: Optional[SignatureVerifier] = None,
    resource_archive: bool = True,
) -> Archive:
    """Open a fixture-cipher archive. Real archives are refused.

    ``keyring`` is accepted for the future real-cipher path; it must provide
    root_key/root_iv if passed. No real cipher exists in this skeleton.
    """
    data = bytes(data)
    if cipher is None:
        raise CipherUnsupported(
            "real PS5 RPF9 white-box TOC cipher is NOT implemented in this skeleton; "
            "pass FixtureCipher only for synthetic fixtures (gate I0 + reviewed cipher required)"
        )
    if not getattr(cipher, "is_fixture", False) or not isinstance(cipher, FixtureCipher):
        raise CipherUnsupported(
            "only the test-only FixtureCipher is implemented; real white-box cipher is absent"
        )
    if keyring is not None:
        rk = getattr(keyring, "root_key", None)
        ri = getattr(keyring, "root_iv", None)
        if rk is None or ri is None:
            raise CipherUnsupported("keyring has no root key/IV; real cipher path is not implemented")
        cipher = FixtureCipher(root_key=rk, root_iv=ri)

    header = parse_header(data)
    if header.toc_cipher != PS5_TOC_CIPHER:
        raise CipherUnsupported(
            f"unsupported TOC cipher descriptor {header.toc_cipher}; this skeleton targets PS5 descriptor 7"
        )
    if header.s1 < ROOT_OFFSET + ROOT_SIZE:
        raise FormatError("primary TOC is smaller than the fixture root node")
    if header.entry_count > 65535:
        raise FormatError("entry_count out of range")

    root_cipher = data[ROOT_OFFSET : ROOT_OFFSET + ROOT_SIZE]
    try:
        root_plain = cipher.decrypt(
            root_cipher, key=cipher.root_key, iv=cipher.root_iv, tag=b"root"
        )
    except Exception as exc:
        raise FormatError(f"fixture root decrypt failed: {exc}") from exc
    root = parse_root(root_plain)
    if root.content_offset != ROOT_OFFSET + ROOT_SIZE:
        raise FormatError(
            f"fixture content_offset {root.content_offset:#x} must be {ROOT_OFFSET + ROOT_SIZE:#x}"
        )
    if root.content_offset + root.content_len != header.s1:
        raise FormatError(
            "fixture primary TOC bounds must be root + content only "
            f"(content ends {root.content_offset + root.content_len:#x}, s1 {header.s1:#x})"
        )
    content_cipher = data[root.content_offset : root.content_offset + root.content_len]
    if len(content_cipher) != root.content_len:
        raise FormatError("content node runs past the file")
    dense_cipher = data[header.s1 : header.s0]
    if not dense_cipher and header.entry_count:
        raise FormatError("Dense region is empty for a non-empty archive")

    try:
        content_plain = cipher.decrypt(
            content_cipher, key=root.content_key, iv=root.content_iv, tag=b"content"
        )
        dense_plain = cipher.decrypt(
            dense_cipher, key=root.content_key, iv=root.content_iv, tag=b"dense"
        )
    except Exception as exc:
        raise FormatError(f"fixture content/dense decrypt failed: {exc}") from exc

    entries = decode_content(content_plain, expected_count=header.entry_count)
    dense = decode_dense(dense_plain, len(entries))
    for e, h in zip(entries, dense):
        if e.content_hash != h:
            raise FormatError(f"Dense hash mismatch for entry {e.name!r} at row {e.index}")
    layout.check_order(entries)

    # Every row must at least lie after the TOC and inside the file.
    file_len = len(data)
    for e in entries:
        if e.stored_size <= 0:
            raise FormatError(f"entry {e.name!r} has zero stored size")
        if e.data_offset < header.s0:
            raise FormatError(f"entry {e.name!r} overlaps the TOC region")
        if e.data_offset + e.stored_size > file_len:
            raise FormatError(f"entry {e.name!r} body runs past the file end")

    if signature_verifier is not None:
        sig_ok = bool(signature_verifier(header.raw, content_cipher, dense_cipher, root.fixture_sig))
    else:
        sig_ok = FixtureCipher.verify_signature(
            header.raw, content_cipher, dense_cipher, root.fixture_sig
        )
    if not sig_ok:
        raise SignatureError("fixture signature check failed")
    return Archive(
        data=data,
        name=name,
        header=header,
        cipher=cipher,
        root=root,
        entries=tuple(entries),
        content_plain=content_plain,
        content_cipher=content_cipher,
        dense_plain=dense_plain,
        dense_cipher=dense_cipher,
        root_cipher=root_cipher,
        signature_verified=True,
        resource_archive=resource_archive,
    )


def open_fixture(data: bytes, **kwargs) -> Archive:
    """Open synthetic fixture bytes with the test-only fixture cipher."""
    kwargs.pop("cipher", None)
    return open_archive(bytes(data), cipher=FixtureCipher(), **kwargs)
