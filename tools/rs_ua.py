#!/usr/bin/env python3.11
"""Shared PlayStation 5 14.42 UA token check.

One rule for every tool: the exact token ``PlayStation 5/14.42`` must not be
adjacent to an ASCII letter, digit, underscore, or dot on either side.  This
rejects ``14.420``, ``14.42.1``, ``14.42beta``, ``14.42_extra``, ``14.42.``
and prefixed tokens, while allowing the token inside punctuation such as
``(...)``, ``,`` or ``;``.
"""

from __future__ import annotations

import re

UA_EXACT = "PlayStation 5/14.42"
UA_RE = re.compile(r"(?<![0-9A-Za-z_.])PlayStation 5/14\.42(?![0-9A-Za-z_.])")


def has_exact_ua(text: object) -> bool:
    """Return True only when *text* contains the exact 14.42 UA token."""
    return isinstance(text, str) and UA_RE.search(text) is not None
