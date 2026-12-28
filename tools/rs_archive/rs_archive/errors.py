"""Exception hierarchy for rs-archive. A refusal always has a machine code."""

from __future__ import annotations


class RsArchiveError(Exception):
    """Base class for all clean refusals/errors of this package."""


class UsageError(RsArchiveError):
    """Bad arguments or missing inputs."""


class SelfFormatError(RsArchiveError):
    """The byte stream is not a well-formed SELF/ELF for our bounded parser."""


class SelfUnsupportedError(SelfFormatError):
    """A SELF variant that this skeleton does not handle (for example PS4 SELF)."""


class SelfExtractRefused(RsArchiveError):
    """The SELF cannot be unwrapped safely (encrypted/compressed/missing entry)."""


class KeyScanRefused(RsArchiveError):
    """Key shape scan refused (for example input is not a parsed ELF)."""


class KeyringError(RsArchiveError):
    """Keyring container or path guard refusal."""


class KeyringPathError(KeyringError):
    """Refused keyring output path (inside the repo but outside local-keys/)."""


class FormatError(RsArchiveError):
    """Malformed archive structure or out-of-bounds field."""


class CipherUnsupported(RsArchiveError):
    """The real PS5 white-box TOC cipher is not implemented in this skeleton."""


class SignatureError(RsArchiveError):
    """Archive signature verification failed or is unavailable."""


class RefusalError(RsArchiveError):
    """A planned write or archive operation was refused before any output."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message

    def to_dict(self) -> dict:
        return {"refused": True, "code": self.code, "message": self.message}
