"""Typed errors for rs-pcmod and the rs-pcmod/1 package format."""

from typing import Any


class PcmodError(Exception):
    """A stable, named failure.

    code is one of the uppercase names from docs/contracts/RS-PCMOD.md.
    detail carries optional structured context for reports or tests.
    """

    def __init__(self, code: str, message: str, *, detail: Any = None) -> None:
        if not isinstance(code, str) or not code:
            raise ValueError("error code must be a non-empty string")
        self.code = code
        self.message = str(message)
        self.detail = detail
        super().__init__(f"{self.code}: {self.message}")

    def __str__(self) -> str:
        return f"{self.code}: {self.message}"


def raise_error(code: str, message: str, *, detail: Any = None) -> None:
    """Raise PcmodError with the given code."""
    raise PcmodError(code, message, detail=detail)
