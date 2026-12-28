#!/usr/bin/env python3.11
# SPDX-License-Identifier: MIT
"""RS Menu host mock for RetailStack (RetailStack menu skeleton).

This is an OFFLINE, host-only mock. It is not the console menu, and it
does not call the game, GFx, natives, the loader or any kernel helper.
It models the frozen RS Menu shell from the design of record (30 §3.5):

  * tabs in frozen order: Mods, Assets, Trainer, Settings, Status/Logs
  * item types: submenu, toggle, number, choice, action, info
  * input model: closed menu passes game input through unchanged; the
    open menu consumes input; only the L1+R3 combo opens/closes it
  * a 960x540 immediate-mode renderer to an RGB framebuffer using only
    original primitives and an original 5x7 bitmap font
  * a deterministic draw-call list and stdlib PNG output

Everything here is original code (MIT). No upstream UI code, assets or
fonts were copied.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

# ---------------------------------------------------------------------------
# Frozen shell constants
# ---------------------------------------------------------------------------

WIDTH = 960
HEIGHT = 540

TAB_NAMES: tuple[str, ...] = ("Mods", "Assets", "Trainer", "Settings", "Status/Logs")

ITEM_KINDS: tuple[str, ...] = ("submenu", "toggle", "number", "choice", "action", "info")

# Canonical input names. ACCEPT is Cross, BACK is Circle on the gamepad.
BTN_UP = "UP"
BTN_DOWN = "DOWN"
BTN_LEFT = "LEFT"
BTN_RIGHT = "RIGHT"
BTN_ACCEPT = "ACCEPT"
BTN_BACK = "BACK"
BTN_L1 = "L1"
BTN_R1 = "R1"
BTN_R3 = "R3"

KNOWN_BUTTONS = frozenset(
    {BTN_UP, BTN_DOWN, BTN_LEFT, BTN_RIGHT, BTN_ACCEPT, BTN_BACK, BTN_L1, BTN_R1, BTN_R3}
)
TOGGLE_COMBO = frozenset({BTN_L1, BTN_R3})

DEFAULT_OPEN_COMBO_TEXT = "L1 + R3"
L2_L3_UNAVAILABLE_TEXT = "L2/L3 unavailable in this session"
SAFE_MODE_BANNER_TEXT = "SAFE MODE - mods and overrides off; menu stays available"

# Palette (original choices; no upstream theme data copied).
C_BG = "#0B1020"
C_PANEL = "#111A2E"
C_PANEL_DEEP = "#0D1526"
C_BORDER = "#2B3A55"
C_TEXT = "#F1F5F9"
C_MUTED = "#94A3B8"
C_DIM = "#64748B"
C_ACCENT = "#3B82F6"
C_ACCENT_LIGHT = "#93C5FD"
C_SELECT = "#1E3A8A"
C_SELECT_BORDER = "#60A5FA"
C_TAB_OFF = "#16213A"
C_TAB_ON = "#2563EB"
C_PHASE_A = "#B45309"
C_PHASE_B = "#15803D"
C_PAID_OFF = "#334155"
C_SAFE_BG = "#7F1D1D"
C_SAFE_BORDER = "#EF4444"
C_ROW_ALT = "#0F1A30"
C_ON = "#22C55E"
C_OFF = "#94A3B8"
C_ACTION = "#F59E0B"
C_VALUE = "#E2E8F0"

BROWSER_FILTERS: tuple[str, ...] = ("ALL", "INSTALLED", "AVAILABLE", "UPDATES")
BROWSER_STATES: tuple[str, ...] = ("available", "installed", "update")
BROWSER_MODE_LIST = "list"
BROWSER_MODE_DETAIL = "detail"

# ---------------------------------------------------------------------------
# Original 5x7 bitmap font (ASCII; lowercase maps to uppercase)
# ---------------------------------------------------------------------------
# Each glyph has 7 rows of 5 bits, top row first. This is an original
# uppercase 5x7 display font made for this mock; it is not copied from
# any other project or font file.

_GLYPH_SRC: dict[str, str] = {
    " ": "00000/00000/00000/00000/00000/00000/00000",
    "!": "00100/00100/00100/00100/00100/00000/00100",
    '"': "01010/01010/01010/00000/00000/00000/00000",
    "#": "01010/01010/11111/01010/11111/01010/01010",
    "$": "00100/01111/10100/01110/00101/11110/00100",
    "%": "11001/11010/00010/00100/01000/01011/10011",
    "&": "01100/10010/10100/01000/10101/10010/01101",
    "'": "00100/00100/01000/00000/00000/00000/00000",
    "(": "00010/00100/01000/01000/01000/00100/00010",
    ")": "01000/00100/00010/00010/00010/00100/01000",
    "*": "00000/00100/10101/01110/10101/00100/00000",
    "+": "00000/00100/00100/11111/00100/00100/00000",
    ",": "00000/00000/00000/00000/00110/00100/01000",
    "-": "00000/00000/00000/11111/00000/00000/00000",
    ".": "00000/00000/00000/00000/00000/00110/00110",
    "/": "00001/00001/00010/00100/01000/10000/10000",
    "0": "01110/10001/10011/10101/11001/10001/01110",
    "1": "00100/01100/00100/00100/00100/00100/01110",
    "2": "01110/10001/00001/00010/00100/01000/11111",
    "3": "11110/00001/00001/01110/00001/00001/11110",
    "4": "00010/00110/01010/10010/11111/00010/00010",
    "5": "11111/10000/11110/00001/00001/10001/01110",
    "6": "00110/01000/10000/11110/10001/10001/01110",
    "7": "11111/00001/00010/00100/01000/01000/01000",
    "8": "01110/10001/10001/01110/10001/10001/01110",
    "9": "01110/10001/10001/01111/00001/00010/01100",
    ":": "00000/00110/00110/00000/00110/00110/00000",
    ";": "00000/00110/00110/00000/00110/00100/01000",
    "<": "00010/00100/01000/10000/01000/00100/00010",
    "=": "00000/00000/11111/00000/11111/00000/00000",
    ">": "01000/00100/00010/00001/00010/00100/01000",
    "?": "01110/10001/00001/00010/00100/00000/00100",
    "@": "01110/10001/10111/10101/10111/10000/01110",
    "A": "01110/10001/10001/11111/10001/10001/10001",
    "B": "11110/10001/10001/11110/10001/10001/11110",
    "C": "01110/10001/10000/10000/10000/10001/01110",
    "D": "11100/10010/10001/10001/10001/10010/11100",
    "E": "11111/10000/10000/11110/10000/10000/11111",
    "F": "11111/10000/10000/11110/10000/10000/10000",
    "G": "01110/10001/10000/10111/10001/10001/01111",
    "H": "10001/10001/10001/11111/10001/10001/10001",
    "I": "01110/00100/00100/00100/00100/00100/01110",
    "J": "00111/00010/00010/00010/00010/10010/01100",
    "K": "10001/10010/10100/11000/10100/10010/10001",
    "L": "10000/10000/10000/10000/10000/10000/11111",
    "M": "10001/11011/10101/10101/10001/10001/10001",
    "N": "10001/10001/11001/10101/10011/10001/10001",
    "O": "01110/10001/10001/10001/10001/10001/01110",
    "P": "11110/10001/10001/11110/10000/10000/10000",
    "Q": "01110/10001/10001/10001/10101/10010/01101",
    "R": "11110/10001/10001/11110/10100/10010/10001",
    "S": "01111/10000/10000/01110/00001/00001/11110",
    "T": "11111/00100/00100/00100/00100/00100/00100",
    "U": "10001/10001/10001/10001/10001/10001/01110",
    "V": "10001/10001/10001/10001/10001/01010/00100",
    "W": "10001/10001/10001/10101/10101/10101/01010",
    "X": "10001/10001/01010/00100/01010/10001/10001",
    "Y": "10001/10001/01010/00100/00100/00100/00100",
    "Z": "11111/00001/00010/00100/01000/10000/11111",
    "[": "01110/01000/01000/01000/01000/01000/01110",
    "\\": "10000/10000/01000/00100/00010/00001/00001",
    "]": "01110/00010/00010/00010/00010/00010/01110",
    "^": "00100/01010/10001/00000/00000/00000/00000",
    "_": "00000/00000/00000/00000/00000/00000/11111",
    "`": "01000/00100/00010/00000/00000/00000/00000",
    "{": "00010/00100/00100/01000/00100/00100/00010",
    "|": "00100/00100/00100/00100/00100/00100/00100",
    "}": "01000/00100/00100/00010/00100/00100/01000",
    "~": "00000/00000/01000/10101/00010/00000/00000",
}


def _parse_glyph(spec: str) -> tuple[int, ...]:
    rows = spec.split("/")
    if len(rows) != 7 or any(len(r) != 5 or set(r) - {"0", "1"} for r in rows):
        raise ValueError(f"bad glyph pattern: {spec!r}")
    return tuple(int(r, 2) for r in rows)


FONT: dict[str, tuple[int, ...]] = {ch: _parse_glyph(spec) for ch, spec in _GLYPH_SRC.items()}
_FALLBACK_GLYPH = FONT["?"]


def glyph_rows(ch: str) -> tuple[int, ...]:
    """Return the 7 five-bit rows for one character (ASCII only)."""
    if len(ch) != 1:
        raise ValueError("glyph_rows takes one character")
    if "a" <= ch <= "z":
        ch = ch.upper()
    return FONT.get(ch, _FALLBACK_GLYPH)


def _hex_to_rgb(color: str) -> tuple[int, int, int]:
    if len(color) != 7 or not color.startswith("#"):
        raise ValueError(f"bad color {color!r}; expected #RRGGBB")
    return int(color[1:3], 16), int(color[3:5], 16), int(color[5:7], 16)


# ---------------------------------------------------------------------------
# Input and state
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class InputFrame:
    """One frame of buttons. Use canonical names from KNOWN_BUTTONS."""

    buttons: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        bad = set(self.buttons) - KNOWN_BUTTONS
        if bad:
            raise ValueError(f"unknown button(s): {sorted(bad)}; valid: {sorted(KNOWN_BUTTONS)}")

    @classmethod
    def of(cls, *buttons: str) -> "InputFrame":
        return cls(frozenset(buttons))

    @classmethod
    def from_any(cls, value: "InputFrame | Iterable[str]") -> "InputFrame":
        if isinstance(value, InputFrame):
            return value
        if isinstance(value, str):
            return cls.of(value)
        return cls(frozenset(value))


@dataclass
class MenuState:
    """Host state shown by the menu. All fields are display/input state only."""

    phase: str = "A"  # "A" or "B"
    paid_applied: bool = False
    safe_mode: bool = False
    profile_build: str = "01.003.001"
    loaded_mods: list[str] = field(default_factory=list)
    active_packs: list[str] = field(default_factory=list)
    hook_state: str = "data-slot hooks not installed (log-only pending)"
    last_incident: str = "none"
    l2_l3_enabled: bool = False  # future flag only; v1 default is False
    # Action results are recorded here by the mock when an action item runs.
    last_action_result: str = "none"
    last_action_item: str = ""
    action_log: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.phase not in ("A", "B"):
            raise ValueError("phase must be 'A' or 'B'")


@dataclass(frozen=True)
class HandleResult:
    """What one input frame did."""

    passthrough: bool
    consumed: bool
    changed: bool
    events: tuple[str, ...] = ()
    passthrough_buttons: tuple[str, ...] = ()


# ---------------------------------------------------------------------------
# Menu model: pages and items
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DisplayRow:
    index: int
    id: str
    kind: str
    label: str
    value_text: str
    selected: bool
    help: str


@dataclass
class MenuItem:
    id: str
    kind: str
    label: str = ""
    help: str = ""
    value: Any = None
    min_value: float | None = None
    max_value: float | None = None
    step: float | None = None
    choices: list[str] = field(default_factory=list)
    page: "MenuPage | None" = None
    action_result: str | None = None
    dynamic_label: Callable[[MenuState], str] | None = None

    def __post_init__(self) -> None:
        if self.kind not in ITEM_KINDS:
            raise ValueError(f"unknown item kind: {self.kind!r}")
        if self.kind == "toggle" and not isinstance(self.value, bool):
            raise ValueError(f"toggle {self.id} needs a bool value")
        if self.kind == "number":
            if self.min_value is None or self.max_value is None or self.step is None:
                raise ValueError(f"number {self.id} needs min_value, max_value and step")
            if self.step <= 0 or self.min_value > self.max_value:
                raise ValueError(f"number {self.id} has a bad range")
            if self.value is None:
                self.value = self.min_value
            self.value = self._clamp_number(self.value)
        if self.kind == "choice":
            if len(self.choices) < 2:
                raise ValueError(f"choice {self.id} needs at least two choices")
            if not isinstance(self.value, int) or not (0 <= self.value < len(self.choices)):
                raise ValueError(f"choice {self.id} needs an index value")
        if self.kind == "submenu" and self.page is None:
            raise ValueError(f"submenu {self.id} needs a page")
        if self.kind == "action" and not self.action_result:
            raise ValueError(f"action {self.id} needs an action_result")
        if not self.dynamic_label and not self.label:
            raise ValueError(f"item {self.id} needs a label or dynamic_label")

    def _clamp_number(self, raw: float) -> float:
        assert self.min_value is not None and self.max_value is not None
        v = max(self.min_value, min(self.max_value, float(raw)))
        if float(v).is_integer():
            return int(v)
        return round(v, 6)

    def step_number(self, direction: int) -> bool:
        if self.kind != "number":
            return False
        assert self.step is not None
        before = self.value
        self.value = self._clamp_number(float(self.value) + direction * float(self.step))
        return self.value != before

    def cycle_choice(self, direction: int) -> bool:
        if self.kind != "choice":
            return False
        before = self.value
        self.value = (int(self.value) + direction) % len(self.choices)
        return self.value != before

    def display_label(self, state: MenuState) -> str:
        if self.dynamic_label is not None:
            return self.dynamic_label(state)
        return self.label

    def display_value(self, state: MenuState) -> str:
        del state
        if self.kind == "toggle":
            return "ON" if self.value else "OFF"
        if self.kind == "number":
            v = self.value
            if isinstance(v, float):
                return f"{v:g}"
            return str(v)
        if self.kind == "choice":
            return f"< {self.choices[int(self.value)]} >"
        if self.kind == "submenu":
            return ">"
        if self.kind == "action":
            return "RUN"
        return ""


@dataclass
class MenuPage:
    id: str
    title: str
    items: list[MenuItem]


# ---------------------------------------------------------------------------
# Default menu content (RS identity and frozen tab names; all original)
# ---------------------------------------------------------------------------


def _mods_summary(state: MenuState) -> str:
    if state.safe_mode:
        return "Mods: off (safe mode)"
    if not state.loaded_mods:
        return "Loaded mods: none"
    return f"Loaded mods: {len(state.loaded_mods)}"


def _assets_l2l3(state: MenuState) -> str:
    if state.l2_l3_enabled:
        return "L2/L3 research mode enabled (outside v1.0)"
    return L2_L3_UNAVAILABLE_TEXT


def _assets_override_state(state: MenuState) -> str:
    if state.safe_mode:
        return "Asset overrides: off (safe mode)"
    return "Asset overrides: on (fail-open to stock)"


def _pack_slot(index: int) -> Callable[[MenuState], str]:
    def line(state: MenuState) -> str:
        if index < len(state.active_packs):
            return f"Pack {index + 1}: {state.active_packs[index]}"
        return "No more active packs" if index == 0 else "-"

    return line


def _status_phase(state: MenuState) -> str:
    if state.phase == "A":
        return "Phase A - Lane A only; no game .text R/W"
    return "Phase B - code access proven; PAID path"


def _status_paid(state: MenuState) -> str:
    return f"PAID applied this boot: {'yes' if state.paid_applied else 'no'}"


def _status_build(state: MenuState) -> str:
    return f"Build: {state.profile_build}"


def _status_mods(state: MenuState) -> str:
    if state.safe_mode:
        return "Loaded mods: off (safe mode)"
    if not state.loaded_mods:
        return "Loaded mods: none"
    return "Loaded mods: " + ", ".join(state.loaded_mods)


def _status_packs(state: MenuState) -> str:
    if state.safe_mode:
        return "Active packs: off (safe mode)"
    if not state.active_packs:
        return "Active packs: none"
    return "Active packs: " + ", ".join(state.active_packs)


def _status_hooks(state: MenuState) -> str:
    return f"Hook state: {state.hook_state}"


def _status_incident(state: MenuState) -> str:
    return f"Last incident: {state.last_incident}"


def _status_unsaved(state: MenuState) -> str:
    if state.last_action_result and state.last_action_result != "none":
        return f"Last action: {state.last_action_result}"
    return "No menu action in this session yet"


def _status_safe(state: MenuState) -> str:
    return f"safe mode: {'yes' if state.safe_mode else 'no'}"


def default_pages() -> list[MenuPage]:
    """Build the five frozen tab pages with one page of each item kind."""

    mod_settings = MenuPage(
        id="p-mod-settings",
        title="Mod settings",
        items=[
            MenuItem(id="mod-example-enabled", kind="toggle", label="Example Mod Enabled", value=True,
                     help="Toggle enabled state for the example mod"),
            MenuItem(id="mod-walk-speed", kind="number", label="Walk speed bonus", value=20,
                     min_value=0, max_value=100, step=5, help="Left/Right change; range 0 to 100"),
            MenuItem(id="mod-difficulty", kind="choice", label="Difficulty",
                     choices=["Easy", "Normal", "Hard"], value=1, help="Left/Right or Accept cycles choices"),
            MenuItem(id="mod-reload", kind="action", label="Reload mods",
                     action_result="Restart GTA to apply changes", help="Accept runs this action"),
            MenuItem(id="mod-api-note", kind="info", label="Mods run in Luau with typed actions only",
                     help="rs_api v1.0 exposes typed functions only"),
        ],
    )
    pack_page = MenuPage(
        id="p-asset-packs",
        title="Active packs",
        items=[
            MenuItem(id="asset-pack-0", kind="info", dynamic_label=_pack_slot(0),
                     help="Pack IDs only; no file or archive pointers"),
            MenuItem(id="asset-pack-1", kind="info", dynamic_label=_pack_slot(1),
                     help="Pack IDs only; no file or archive pointers"),
        ],
    )
    logs_page = MenuPage(
        id="p-status-logs",
        title="Logs",
        items=[
            MenuItem(id="log-loader", kind="info", label="loader: profile validated (host mock)"),
            MenuItem(id="log-host", kind="info", label="host: no game process attached (host mock)"),
            MenuItem(id="log-safe", kind="info", dynamic_label=_status_safe),
        ],
    )

    pages = [
        MenuPage(
            id="p-mods",
            title="Mods",
            items=[
                MenuItem(id="mods-summary", kind="info", dynamic_label=_mods_summary,
                         help="Loaded mods and effective state"),
                MenuItem(id="mod-settings", kind="submenu", label="Mod settings", page=mod_settings,
                         help="Accept opens the example mod page"),
                MenuItem(id="mod-auto-disable", kind="toggle", label="Auto-disable last mod", value=True,
                         help="Safe mode flags the last changed mod or pack"),
                MenuItem(id="mod-hot-reload", kind="info", label="Hot reload: off (restart GTA to change mods)",
                         help="Mods change only after a restart"),
                MenuItem(id="mods-browse", kind="action", label="Browse mods",
                         action_result="Browse mods",
                         help="Accept opens the full-screen mod browser"),
            ],
        ),
        MenuPage(
            id="p-assets",
            title="Assets",
            items=[
                MenuItem(id="assets-l2l3", kind="info", dynamic_label=_assets_l2l3,
                         help="L2 archives and L3 packs: research only"),
                MenuItem(id="assets-override-state", kind="info", dynamic_label=_assets_override_state,
                         help="Fail open to stock assets on unknown cases"),
                MenuItem(id="assets-enable", kind="toggle", label="Enable asset overrides", value=True,
                         help="Toggle P-A and L1 overrides for this session"),
                MenuItem(id="assets-priority", kind="choice", label="Override priority",
                         choices=["Earlier wins", "Later wins"], value=0,
                         help="Left/Right or Accept cycles choices"),
                MenuItem(id="assets-packs", kind="submenu", label="Active packs", page=pack_page,
                         help="Accept opens the active pack list"),
                MenuItem(id="assets-patch-note", kind="info", label="Patch packs are donor sources only (not mounted)",
                         help="P0 packs feed L1 diffs; not mounted directly"),
            ],
        ),
        MenuPage(
            id="p-trainer",
            title="Trainer",
            items=[
                MenuItem(id="trainer-god", kind="toggle", label="God mode", value=False,
                         help="First-party trainer; verified native rows only"),
                MenuItem(id="trainer-never-wanted", kind="toggle", label="Never wanted", value=False,
                         help="First-party trainer; verified native rows only"),
                MenuItem(id="trainer-wanted", kind="number", label="Wanted level", value=0,
                         min_value=0, max_value=5, step=1, help="Left/Right change; range 0 to 5"),
                MenuItem(id="trainer-weather", kind="choice", label="Weather",
                         choices=["Clear", "Rain", "Fog", "Storm"], value=0,
                         help="Left/Right or Accept cycles choices"),
                MenuItem(id="trainer-heal", kind="action", label="Heal player", action_result="Heal requested: 100",
                         help="Accept records the requested action"),
                MenuItem(id="trainer-teleport", kind="action", label="Teleport to waypoint",
                         action_result="Unavailable: waypoint native not verified",
                         help="Disabled until verified from our own eboot"),
                MenuItem(id="trainer-note", kind="info", label="Trainer uses verified native rows only",
                         help="Unsupported native calls stay unavailable"),
            ],
        ),
        MenuPage(
            id="p-settings",
            title="Settings",
            items=[
                MenuItem(id="settings-sounds", kind="toggle", label="Menu sounds", value=True,
                         help="Toggle host menu sounds"),
                MenuItem(id="settings-scale", kind="number", label="Scale", value=100,
                         min_value=80, max_value=120, step=5, help="Left/Right change; range 80 to 120"),
                MenuItem(id="settings-theme", kind="choice", label="Theme", choices=["Dark", "Light"], value=0,
                         help="Left/Right or Accept cycles choices"),
                MenuItem(id="settings-unsigned", kind="toggle", label="Dev unsigned mods", value=False,
                         help="Unsigned local mods are for development only"),
                MenuItem(id="settings-combo", kind="info", label="Open combo: L1 + R3 (host-owned)",
                         help="Open and close use the host combo only"),
                MenuItem(id="settings-restart", kind="info", label="Changes apply after restart",
                         help="No hot reload or hot unload"),
            ],
        ),
        MenuPage(
            id="p-status",
            title="Status/Logs",
            items=[
                MenuItem(id="status-phase", kind="info", dynamic_label=_status_phase,
                         help="Status shows Phase A/B and PAID applied this boot"),
                MenuItem(id="status-paid", kind="info", dynamic_label=_status_paid,
                         help="PAID is RAM-only; re-apply after every reboot"),
                MenuItem(id="status-build", kind="info", dynamic_label=_status_build,
                         help="Profile build used by this session"),
                MenuItem(id="status-mods", kind="info", dynamic_label=_status_mods,
                         help="Mods are off in safe mode"),
                MenuItem(id="status-packs", kind="info", dynamic_label=_status_packs,
                         help="Overrides are off in safe mode"),
                MenuItem(id="status-hooks", kind="info", dynamic_label=_status_hooks,
                         help="Log-only hooks come before content hooks"),
                MenuItem(id="status-incident", kind="info", dynamic_label=_status_incident,
                         help="Last incident log is kept for safe mode"),
                MenuItem(id="status-unsaved", kind="info", dynamic_label=_status_unsaved,
                         help="Last action recorded by the menu"),
                MenuItem(id="status-logs", kind="submenu", label="Logs", page=logs_page,
                         help="Accept opens recent log lines"),
            ],
        ),
    ]
    assert tuple(p.title for p in pages) == TAB_NAMES
    return pages


# ---------------------------------------------------------------------------
# Mod browser catalog model (host mock; no network access)
# ---------------------------------------------------------------------------


@dataclass
class ModCatalogEntry:
    id: str
    name: str
    author: str
    version: str
    kind: str
    size_bytes: int
    state: str = "available"
    summary: str = ""
    source: str = ""
    installed_version: str = ""
    runtime: str = "rs-loader"
    requires: str = ""

    def __post_init__(self) -> None:
        if not self.id or not self.name or not self.kind:
            raise ValueError("catalog entry needs id, name and kind")
        if self.state not in BROWSER_STATES:
            raise ValueError(f"unknown catalog state: {self.state!r}")
        if self.size_bytes < 0:
            raise ValueError("catalog size_bytes must be >= 0")
        if not self.runtime:
            raise ValueError("catalog runtime must not be empty")

    @property
    def state_label(self) -> str:
        return {
            "available": "AVAILABLE",
            "installed": "INSTALLED",
            "update": "UPDATE",
        }[self.state]

    @property
    def action_label(self) -> str:
        return {
            "available": "INSTALL",
            "installed": "REMOVE",
            "update": "UPDATE",
        }[self.state]


def format_size(size_bytes: int) -> str:
    if size_bytes >= 1 << 30:
        return f"{size_bytes / (1 << 30):.2f} GB"
    if size_bytes >= 1 << 20:
        return f"{size_bytes / (1 << 20):.1f} MB"
    if size_bytes >= 1 << 10:
        return f"{size_bytes / (1 << 10):.0f} KB"
    return f"{size_bytes} B"


def default_mod_catalog() -> list[ModCatalogEntry]:
    """Small local sample catalog; matches tests/menu/mod_catalog_sample.json."""
    return [
        ModCatalogEntry(
            id="kerosene", name="Kerosene", author="ACDevkit",
            version="0.15.0-alpha", kind="vimod", size_bytes=11064710,
            state="available", runtime="vimodloader",
            summary="MIT. PC menu mod; runs on the VIModLoader runtime (upstream tested 0.14.5-alpha).",
            source="github:ACDevkit/Kerosene",
        ),
        ModCatalogEntry(
            id="homestead", name="Homestead", author="seven", version="0.5.3",
            kind="vimod", size_bytes=99134086, state="available",
            runtime="vimodloader",
            summary="Link-only licence. PC home mod; runs on the VIModLoader runtime.",
            source="gtahub:seven/homestead",
        ),
        ModCatalogEntry(
            id="real-vehicles-pack", name="Real Vehicles Pack", author="Politohh",
            version="1.0.0-wip", kind="vehicle_pack", size_bytes=3710220096,
            state="available", runtime="vimodloader",
            summary="No licence. Auto-converted by VIModLoader on PS5.",
            source="github:Politohh/gta6-real-vehicles-pack",
        ),
        ModCatalogEntry(
            id="demo-trainer", name="Demo Trainer", author="Flan", version="1.0.0",
            kind="decl", size_bytes=2048, state="installed", runtime="rs-loader",
            installed_version="1.0.0", summary="Declarative JSON mod sample.",
            source="local:examples/mods/demo_trainer.json",
        ),
        ModCatalogEntry(
            id="sample-decl-patch", name="Sample Decl Patch", author="Community",
            version="1.1.0", kind="decl", size_bytes=4096, state="update",
            runtime="rs-loader", installed_version="1.0.0",
            summary="Sample update entry for the mock browser.",
            source="sample://decl-patch",
        ),
    ]


def load_mod_catalog(path: str | Path) -> list[ModCatalogEntry]:
    """Load and validate a local catalog JSON fixture (no network)."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    raw = data.get("mods") if isinstance(data, dict) else data
    if not isinstance(raw, list):
        raise ValueError("catalog must be a list or an object with a mods list")
    entries: list[ModCatalogEntry] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("catalog entry must be an object")
        for key in ("id", "name", "author", "version", "kind", "size_bytes"):
            if key not in item:
                raise ValueError(f"catalog entry missing {key!r}")
        size = item["size_bytes"]
        if isinstance(size, bool) or not isinstance(size, int):
            raise ValueError("catalog size_bytes must be an integer")
        entries.append(
            ModCatalogEntry(
                id=str(item["id"]), name=str(item["name"]),
                author=str(item["author"]), version=str(item["version"]),
                kind=str(item["kind"]), size_bytes=size,
                state=str(item.get("state", "available")),
                summary=str(item.get("summary", "")),
                source=str(item.get("source", "")),
                installed_version=str(item.get("installed_version", "")),
                runtime=str(item.get("runtime", "rs-loader")),
                requires=str(item.get("requires", "")),
            )
        )
    if len({e.id for e in entries}) != len(entries):
        raise ValueError("catalog entries must have unique ids")
    return entries


@dataclass
class ModBrowserState:
    open: bool = False
    mode: str = BROWSER_MODE_LIST
    filter_name: str = "ALL"
    selected: int = 0
    catalog: list[ModCatalogEntry] = field(default_factory=default_mod_catalog)
    progress: float | None = None
    status: str = ""
    error: str = ""

    def __post_init__(self) -> None:
        if self.mode not in (BROWSER_MODE_LIST, BROWSER_MODE_DETAIL):
            raise ValueError(f"unknown browser mode: {self.mode!r}")
        if self.filter_name not in BROWSER_FILTERS:
            raise ValueError(f"unknown browser filter: {self.filter_name!r}")


# ---------------------------------------------------------------------------
# Host mock: input, navigation, item behavior
# ---------------------------------------------------------------------------


class RSMenuMock:
    """Immediate-mode model for the RS Menu shell.

    Invariants:
      * is_open changes only on a frame that contains the L1+R3 combo.
      * While closed, every input frame passes through untouched.
      * While open, every input frame is consumed (passthrough is False).
      * BACK pops a submenu; at a root page it does nothing and never closes.
    """

    def __init__(
        self,
        state: MenuState | None = None,
        pages: Sequence[MenuPage] | None = None,
        catalog: Sequence[ModCatalogEntry] | None = None,
    ) -> None:
        self.state = state if state is not None else MenuState()
        self.pages: list[MenuPage] = list(pages) if pages is not None else default_pages()
        if tuple(p.title for p in self.pages) != TAB_NAMES:
            raise ValueError("pages must match the frozen tab order")
        self.is_open: bool = False
        self.tab_index: int = 0
        self.focus_area: str = "items"  # "tabs" or "items"
        self._page_stack: list[MenuPage] = [self.pages[self.tab_index]]
        self._index_stack: list[int] = [0]
        catalog_entries = list(catalog) if catalog is not None else default_mod_catalog()
        self.browser = ModBrowserState(catalog=catalog_entries)

    # --- mod browser helpers ----------------------------------------------

    def browser_filtered_catalog(self) -> list[ModCatalogEntry]:
        entries = self.browser.catalog
        name = self.browser.filter_name
        if name == "ALL":
            return list(entries)
        if name == "INSTALLED":
            return [e for e in entries if e.state in ("installed", "update")]
        if name == "AVAILABLE":
            return [e for e in entries if e.state == "available"]
        return [e for e in entries if e.state == "update"]

    def browser_selected_entry(self) -> ModCatalogEntry | None:
        entries = self.browser_filtered_catalog()
        if not entries:
            return None
        idx = max(0, min(self.browser.selected, len(entries) - 1))
        return entries[idx]

    def _browser_cycle_filter(self, direction: int) -> bool:
        old = self.browser.filter_name
        idx = BROWSER_FILTERS.index(old)
        self.browser.filter_name = BROWSER_FILTERS[(idx + direction) % len(BROWSER_FILTERS)]
        self.browser.selected = 0
        self.browser.mode = BROWSER_MODE_LIST
        self.browser.progress = None
        self.browser.status = ""
        self.browser.error = ""
        return self.browser.filter_name != old

    def _browser_run_action(self) -> tuple[bool, str]:
        entry = self.browser_selected_entry()
        if entry is None:
            self.browser.error = "No mod selected"
            self.browser.progress = None
            return True, "browser:empty:noop"
        if self.state.safe_mode:
            self.browser.error = "Safe mode: installs are off"
            self.browser.progress = None
            self.browser.status = ""
            return True, "browser:blocked:safe-mode"
        if entry.state == "available":
            entry.state = "installed"
            entry.installed_version = entry.version
            message = f"Installed {entry.name} {entry.version}"
            event = f"browser:install:{entry.id}"
        elif entry.state == "update":
            old_version = entry.installed_version or "old"
            entry.state = "installed"
            entry.installed_version = entry.version
            message = f"Updated {entry.name} {old_version} -> {entry.version}"
            event = f"browser:update:{entry.id}"
        else:
            entry.state = "available"
            entry.installed_version = ""
            message = f"Removed {entry.name}"
            event = f"browser:remove:{entry.id}"
        self.browser.error = ""
        self.browser.status = message
        self.browser.progress = 1.0
        self.state.last_action_result = message
        self.state.last_action_item = f"browser:{entry.id}"
        self.state.action_log.append(f"browser:{entry.id}: {message}")
        return True, event

    def _handle_browser(self, buttons: InputFrame) -> HandleResult:
        events: list[str] = []
        changed = False
        entries = self.browser_filtered_catalog()
        if entries:
            self.browser.selected = max(0, min(self.browser.selected, len(entries) - 1))
        else:
            self.browser.selected = 0

        for button in (BTN_UP, BTN_DOWN, BTN_LEFT, BTN_RIGHT, BTN_L1, BTN_R1,
                       BTN_ACCEPT, BTN_BACK):
            if button not in buttons.buttons:
                continue
            if self.browser.mode == BROWSER_MODE_LIST:
                if button == BTN_UP or button == BTN_DOWN:
                    if entries:
                        step = -1 if button == BTN_UP else 1
                        nxt = (self.browser.selected + step) % len(entries)
                        if nxt != self.browser.selected:
                            self.browser.selected = nxt
                            changed = True
                        events.append("browser:move:up" if step < 0 else "browser:move:down")
                    else:
                        events.append("browser:empty:noop")
                elif button in (BTN_LEFT, BTN_L1):
                    if self._browser_cycle_filter(-1):
                        changed = True
                    events.append(f"browser:filter:{self.browser.filter_name}")
                    entries = self.browser_filtered_catalog()
                elif button in (BTN_RIGHT, BTN_R1):
                    if self._browser_cycle_filter(1):
                        changed = True
                    events.append(f"browser:filter:{self.browser.filter_name}")
                    entries = self.browser_filtered_catalog()
                elif button == BTN_ACCEPT:
                    entry = self.browser_selected_entry()
                    if entry is not None:
                        self.browser.mode = BROWSER_MODE_DETAIL
                        self.browser.error = ""
                        changed = True
                        events.append(f"browser:detail:{entry.id}")
                    else:
                        events.append("browser:empty:noop")
                elif button == BTN_BACK:
                    self.browser.open = False
                    self.browser.mode = BROWSER_MODE_LIST
                    self.browser.error = ""
                    self.browser.progress = None
                    changed = True
                    events.append("browser:close")
            else:
                if button == BTN_ACCEPT:
                    did, event = self._browser_run_action()
                    changed = changed or did
                    events.append(event)
                elif button == BTN_BACK:
                    self.browser.mode = BROWSER_MODE_LIST
                    self.browser.error = ""
                    changed = True
                    events.append("browser:back:list")
        return HandleResult(False, True, changed, tuple(events))

    # --- read-only views ---------------------------------------------------

    @property
    def tabs(self) -> tuple[str, ...]:
        return tuple(p.title for p in self.pages)

    @property
    def current_page(self) -> MenuPage:
        return self._page_stack[-1]

    @property
    def current_tab_name(self) -> str:
        return self.pages[self.tab_index].title

    @property
    def item_index(self) -> int:
        return self._index_stack[-1]

    @property
    def submenu_depth(self) -> int:
        return len(self._page_stack) - 1

    @property
    def selected_item(self) -> MenuItem | None:
        items = self.current_page.items
        if not items:
            return None
        idx = max(0, min(self.item_index, len(items) - 1))
        return items[idx]

    @property
    def breadcrumb(self) -> str:
        return " > ".join(page.title for page in self._page_stack)

    def display_rows(self) -> list[DisplayRow]:
        items = self.current_page.items
        rows: list[DisplayRow] = []
        for idx, item in enumerate(items):
            rows.append(
                DisplayRow(
                    index=idx,
                    id=item.id,
                    kind=item.kind,
                    label=item.display_label(self.state),
                    value_text=item.display_value(self.state),
                    selected=(self.focus_area == "items" and idx == self.item_index),
                    help=item.help,
                )
            )
        return rows

    # --- navigation helpers ------------------------------------------------

    def _ensure_index(self) -> None:
        count = len(self.current_page.items)
        if count == 0:
            self._index_stack[-1] = 0
            self.focus_area = "tabs"
        else:
            self._index_stack[-1] = max(0, min(self._index_stack[-1], count - 1))

    def _set_tab(self, index: int) -> bool:
        index %= len(self.pages)
        if index == self.tab_index:
            return False
        self.tab_index = index
        self._page_stack = [self.pages[index]]
        self._index_stack = [0]
        self._ensure_index()
        return True

    def _tab_event(self) -> str:
        return f"tab:{self.current_tab_name}"

    def _handle_combo(self, combo_open: bool) -> HandleResult:
        self.is_open = combo_open
        if combo_open:
            self.focus_area = "items"
            self._ensure_index()
            return HandleResult(False, True, True, ("menu_opened",))
        self.browser.open = False
        self.browser.mode = BROWSER_MODE_LIST
        self.browser.error = ""
        self.browser.progress = None
        return HandleResult(False, True, True, ("menu_closed",))

    # --- public input entry ------------------------------------------------

    def handle(self, frame: InputFrame | Iterable[str] | str) -> HandleResult:
        buttons = InputFrame.from_any(frame)

        # The toggle combo is checked first and consumes the whole frame.
        if TOGGLE_COMBO.issubset(buttons.buttons):
            return self._handle_combo(not self.is_open)

        # Closed menu: game input passes through unchanged, no state change.
        if not self.is_open:
            return HandleResult(
                passthrough=True,
                consumed=False,
                changed=False,
                passthrough_buttons=tuple(sorted(buttons.buttons)),
            )

        # The full-screen mod browser consumes all input while it is open
        # (the L1+R3 close combo above still applies).
        if self.browser.open:
            return self._handle_browser(buttons)

        events: list[str] = []
        changed = False

        # Shoulder keys switch tabs from anywhere while open (wrap).
        if BTN_L1 in buttons.buttons:
            if self._set_tab(self.tab_index - 1):
                changed = True
                events.append(self._tab_event())
            elif not events:
                events.append("tab:unchanged")
        if BTN_R1 in buttons.buttons:
            if self._set_tab(self.tab_index + 1):
                changed = True
                events.append(self._tab_event())
            elif not events:
                events.append("tab:unchanged")

        if self.focus_area == "tabs":
            if BTN_LEFT in buttons.buttons:
                if self._set_tab(self.tab_index - 1):
                    changed = True
                events.append(self._tab_event())
            if BTN_RIGHT in buttons.buttons:
                if self._set_tab(self.tab_index + 1):
                    changed = True
                events.append(self._tab_event())
            if BTN_DOWN in buttons.buttons:
                if self.current_page.items:
                    self.focus_area = "items"
                    self._ensure_index()
                    changed = True
                    events.append("focus:items")
            # UP, ACCEPT and BACK do nothing on the tab bar (BACK never closes).
            return HandleResult(False, True, changed, tuple(events))

        items = self.current_page.items
        if not items:
            self.focus_area = "tabs"
            return HandleResult(False, True, True, tuple(events))

        for button in (BTN_UP, BTN_DOWN, BTN_LEFT, BTN_RIGHT, BTN_ACCEPT, BTN_BACK):
            if button not in buttons.buttons:
                continue
            if button == BTN_UP:
                if self.item_index > 0:
                    self._index_stack[-1] = self.item_index - 1
                    changed = True
                    events.append("move:up")
                elif self.submenu_depth == 0:
                    self.focus_area = "tabs"
                    changed = True
                    events.append("focus:tabs")
                else:
                    self._index_stack[-1] = len(items) - 1
                    changed = True
                    events.append("move:up")
            elif button == BTN_DOWN:
                nxt = (self.item_index + 1) % len(items)
                if nxt != self.item_index:
                    self._index_stack[-1] = nxt
                    changed = True
                events.append("move:down")
            elif button == BTN_LEFT:
                item = items[self.item_index]
                if item.kind in ("number", "choice"):
                    if item.kind == "number":
                        did = item.step_number(-1)
                        events.append(f"number:{item.id}:{item.value}")
                    else:
                        did = item.cycle_choice(-1)
                        events.append(f"choice:{item.id}:{item.choices[int(item.value)]}")
                    changed = changed or did
            elif button == BTN_RIGHT:
                item = items[self.item_index]
                if item.kind in ("number", "choice"):
                    if item.kind == "number":
                        did = item.step_number(+1)
                        events.append(f"number:{item.id}:{item.value}")
                    else:
                        did = item.cycle_choice(+1)
                        events.append(f"choice:{item.id}:{item.choices[int(item.value)]}")
                    changed = changed or did
            elif button == BTN_ACCEPT:
                did, ev = self._activate(items[self.item_index])
                changed = changed or did
                if ev:
                    events.append(ev)
            elif button == BTN_BACK:
                if self.submenu_depth > 0:
                    popped = self._page_stack.pop()
                    self._index_stack.pop()
                    self.focus_area = "items"
                    self._ensure_index()
                    changed = True
                    events.append(f"back:{popped.id}")
                else:
                    events.append("back:root_noop")

        return HandleResult(False, True, changed, tuple(events))

    def _activate(self, item: MenuItem) -> tuple[bool, str]:
        if item.id == "mods-browse":
            self.browser.open = True
            self.browser.mode = BROWSER_MODE_LIST
            self.browser.filter_name = "ALL"
            self.browser.selected = 0
            self.browser.progress = None
            self.browser.status = ""
            self.browser.error = ""
            return True, "browser:open"
        if item.kind == "toggle":
            item.value = not bool(item.value)
            return True, f"toggle:{item.id}:{'on' if item.value else 'off'}"
        if item.kind == "choice":
            item.cycle_choice(+1)
            return True, f"choice:{item.id}:{item.choices[int(item.value)]}"
        if item.kind == "action":
            result = item.action_result or "action recorded"
            self.state.last_action_result = result
            self.state.last_action_item = item.id
            self.state.action_log.append(f"{item.id}: {result}")
            return True, f"action:{item.id}:{result}"
        if item.kind == "submenu":
            assert item.page is not None
            self._page_stack.append(item.page)
            self._index_stack.append(0)
            self.focus_area = "items"
            return True, f"open:{item.page.id}"
        if item.kind == "info":
            return False, "info:noop"
        if item.kind == "number":
            return False, "number:noop"
        return False, "noop"

    def select_tab_for_scenario(self, name: str) -> None:
        """Scenario helper only: move the open menu to a tab using R1 input."""
        if name not in TAB_NAMES:
            raise ValueError(f"unknown tab: {name!r}")
        target = TAB_NAMES.index(name)
        guard = 0
        while self.tab_index != target and guard < len(TAB_NAMES) + 1:
            result = self.handle(InputFrame.of(BTN_R1))
            if not result.consumed:
                raise RuntimeError("menu must be open to select a tab")
            guard += 1
        if self.tab_index != target:
            raise RuntimeError(f"could not reach tab {name!r}")


# ---------------------------------------------------------------------------
# Framebuffer canvas, primitives and PNG writer
# ---------------------------------------------------------------------------

_BLOCK_CACHE: dict[tuple[str, int, str], tuple[bytes, ...]] = {}


def glyph_block(ch: str, scale: int, color: str) -> tuple[bytes, ...]:
    """Return rows (7*scale) of glyph pixels as RGB bytes (5*scale*3 per row)."""
    key = (ch, scale, color)
    cached = _BLOCK_CACHE.get(key)
    if cached is not None:
        return cached
    rgb = bytes(_hex_to_rgb(color))
    rows = glyph_rows(ch)
    out: list[bytes] = []
    for row_mask in rows:
        pixels = bytearray()
        for col in range(5):
            on = (row_mask >> (4 - col)) & 1
            pixels.extend((rgb if on else b"\x00\x00\x00") * scale)
        row_bytes = bytes(pixels)
        out.extend([row_bytes] * scale)
    block = tuple(out)
    _BLOCK_CACHE[key] = block
    return block


def text_width(text: str, scale: int = 2) -> int:
    if not text:
        return 0
    return len(text) * 6 * scale - scale


def fit_text(text: str, scale: int, max_width: int | None) -> str:
    if max_width is None or text_width(text, scale) <= max_width:
        return text
    if max_width < text_width("..", scale):
        return ""
    keep = len(text)
    while keep > 0 and text_width(text[:keep] + "..", scale) > max_width:
        keep -= 1
    return text[:keep] + ".."


class Canvas:
    """RGB framebuffer with a deterministic draw-command log."""

    def __init__(self, width: int = WIDTH, height: int = HEIGHT, background: str = C_BG) -> None:
        self.width = width
        self.height = height
        self.fb = bytearray(width * height * 3)
        self.commands: list[tuple[Any, ...]] = []
        self.fill_rect(0, 0, width, height, background)

    # --- raster helpers (no logging) --------------------------------------

    def _fill_raw(self, x: int, y: int, w: int, h: int, color: str) -> None:
        if w <= 0 or h <= 0:
            return
        x0 = max(0, x)
        y0 = max(0, y)
        x1 = min(self.width, x + w)
        y1 = min(self.height, y + h)
        if x0 >= x1 or y0 >= y1:
            return
        rgb = bytes(_hex_to_rgb(color))
        row = rgb * (x1 - x0)
        span = (x1 - x0) * 3
        for yy in range(y0, y1):
            start = (yy * self.width + x0) * 3
            self.fb[start:start + span] = row

    # --- logged primitives ------------------------------------------------

    def fill_rect(self, x: float, y: float, w: float, h: float, color: str) -> None:
        xi, yi, wi, hi = int(round(x)), int(round(y)), int(round(w)), int(round(h))
        self.commands.append(("fill_rect", xi, yi, wi, hi, color))
        self._fill_raw(xi, yi, wi, hi, color)

    def outline_rect(self, x: float, y: float, w: float, h: float, thickness: int, color: str) -> None:
        xi, yi, wi, hi = int(round(x)), int(round(y)), int(round(w)), int(round(h))
        t = max(1, int(thickness))
        self.commands.append(("outline_rect", xi, yi, wi, hi, t, color))
        if wi <= 0 or hi <= 0:
            return
        self._fill_raw(xi, yi, wi, t, color)
        self._fill_raw(xi, yi + hi - t, wi, t, color)
        self._fill_raw(xi, yi + t, t, hi - 2 * t, color)
        self._fill_raw(xi + wi - t, yi + t, t, hi - 2 * t, color)

    def line(self, x0: float, y0: float, x1: float, y1: float, thickness: int, color: str) -> None:
        ax, ay, bx, by = int(round(x0)), int(round(y0)), int(round(x1)), int(round(y1))
        t = max(1, int(thickness))
        self.commands.append(("line", ax, ay, bx, by, t, color))
        if ay == by:
            self._fill_raw(min(ax, bx), ay, abs(bx - ax) + 1, t, color)
            return
        if ax == bx:
            self._fill_raw(ax, min(ay, by), t, abs(by - ay) + 1, color)
            return
        dx = abs(bx - ax)
        dy = -abs(by - ay)
        sx = 1 if ax < bx else -1
        sy = 1 if ay < by else -1
        err = dx + dy
        x, y = ax, ay
        while True:
            self._fill_raw(x, y, t, t, color)
            if x == bx and y == by:
                break
            e2 = 2 * err
            if e2 >= dy:
                err += dy
                x += sx
            if e2 <= dx:
                err += dx
                y += sy

    def text(
        self,
        x: float,
        y: float,
        text: str,
        color: str,
        scale: int = 2,
        align: str = "left",
        max_width: int | None = None,
    ) -> int:
        """Draw one line of text. x is left, center or right edge by align."""
        if scale not in (1, 2, 3):
            raise ValueError("scale must be 1, 2 or 3")
        clipped = fit_text(text, scale, max_width)
        w = text_width(clipped, scale)
        if align == "left":
            fx = int(round(x))
        elif align == "center":
            fx = int(round(x - w / 2))
        elif align == "right":
            fx = int(round(x - w))
        else:
            raise ValueError(f"bad align {align!r}")
        fy = int(round(y))
        self.commands.append(("text", fx, fy, clipped, color, scale))
        if not clipped:
            return w
        gw = 5 * scale
        gh = 7 * scale
        if fy + gh <= 0 or fy >= self.height:
            return w
        cx = fx
        for ch in clipped:
            block = glyph_block(ch, scale, color)
            if cx + gw > 0 and cx < self.width:
                x0 = max(0, cx)
                x1 = min(self.width, cx + gw)
                src_off = (x0 - cx) * 3
                span = (x1 - x0) * 3
                for r, row in enumerate(block):
                    yy = fy + r
                    if 0 <= yy < self.height:
                        dst = (yy * self.width + x0) * 3
                        self.fb[dst:dst + span] = row[src_off:src_off + span]
            cx += 6 * scale
        return w

    # --- outputs -----------------------------------------------------------

    def rgb_bytes(self) -> bytes:
        return bytes(self.fb)

    def frame_sha256(self) -> str:
        return hashlib.sha256(self.fb).hexdigest()

    def commands_sha256(self) -> str:
        payload = json.dumps(self.commands, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        return hashlib.sha256(payload).hexdigest()

    def texts(self) -> list[str]:
        return [str(cmd[3]) for cmd in self.commands if cmd[0] == "text"]

    def png_bytes(self) -> bytes:
        return encode_png(self.width, self.height, self.fb)


def _png_chunk(tag: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)


def encode_png(width: int, height: int, rgb: bytes | bytearray) -> bytes:
    """Encode a top-down RGB buffer as a PNG file using only the stdlib."""
    if len(rgb) != width * height * 3:
        raise ValueError("RGB buffer has the wrong length")
    raw = bytearray()
    stride = width * 3
    for y in range(height):
        raw.append(0)  # filter type 0 (None)
        raw.extend(rgb[y * stride:(y + 1) * stride])
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)  # 8-bit truecolor RGB
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", zlib.compress(bytes(raw), 9))
        + _png_chunk(b"IEND", b"")
    )


def write_png(path: str | Path, width: int, height: int, rgb: bytes | bytearray) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(encode_png(width, height, rgb))


# ---------------------------------------------------------------------------
# Menu renderer (immediate mode; rebuilds every call; deterministic)
# ---------------------------------------------------------------------------


def render_menu(mock: RSMenuMock) -> Canvas:
    """Render the current open menu state into a 960x540 Canvas.

    The mock assumes the menu is open; callers that render a closed menu
    simply get the state view (RS host only draws while open). The draw
    list is rebuilt from scratch on every call, like the game's GFX
    display list (which the game clears every frame).
    """
    if mock.browser.open:
        return render_mod_browser(mock)

    cv = Canvas(WIDTH, HEIGHT, C_BG)
    state = mock.state

    # --- header -----------------------------------------------------------
    cv.fill_rect(24, 18, 912, 54, C_PANEL)
    cv.outline_rect(24, 18, 912, 54, 2, C_BORDER)
    cv.fill_rect(24, 18, 6, 54, C_ACCENT)
    cv.text(44, 32, "RS Menu", C_TEXT, 3)

    # PAID badge (neutral/muted unless applied).
    paid_text = "PAID: YES" if state.paid_applied else "PAID: NO"
    paid_badge_w = 126
    paid_x = 936 - 16 - 110 - 8 - paid_badge_w
    cv.fill_rect(paid_x, 30, paid_badge_w, 30, C_PHASE_B if state.paid_applied else C_PAID_OFF)
    cv.text(paid_x + paid_badge_w / 2, 38, paid_text, C_TEXT, 2, align="center")

    # Phase badge.
    phase_text = "PHASE B" if state.phase == "B" else "PHASE A"
    phase_x = 936 - 16 - 110
    cv.fill_rect(phase_x, 30, 110, 30, C_PHASE_B if state.phase == "B" else C_PHASE_A)
    cv.text(phase_x + 55, 38, phase_text, C_TEXT, 2, align="center")

    # --- safe-mode banner -------------------------------------------------
    safe = state.safe_mode
    if safe:
        cv.fill_rect(24, 80, 912, 34, C_SAFE_BG)
        cv.outline_rect(24, 80, 912, 34, 2, C_SAFE_BORDER)
        cv.text(40, 90, SAFE_MODE_BANNER_TEXT, C_TEXT, 2)

    # --- tabs -------------------------------------------------------------
    tab_y = 122 if safe else 84
    tab_h = 42
    gap = 8
    tab_w = (912 - gap * (len(mock.pages) - 1)) // len(mock.pages)
    for i, page in enumerate(mock.pages):
        tx = 24 + i * (tab_w + gap)
        active = i == mock.tab_index
        cv.fill_rect(tx, tab_y, tab_w, tab_h, C_TAB_ON if active else C_TAB_OFF)
        cv.outline_rect(tx, tab_y, tab_w, tab_h, 2, C_SELECT_BORDER if (active and mock.focus_area == "tabs") else C_BORDER)
        cv.text(tx + tab_w / 2, tab_y + 14, page.title, C_TEXT if active else C_MUTED, 2, align="center")

    # --- content panel ----------------------------------------------------
    content_y = tab_y + tab_h + 10
    content_x = 24
    content_w = 912
    content_bottom = 476
    content_h = content_bottom - content_y
    cv.fill_rect(content_x, content_y, content_w, content_h, C_PANEL_DEEP)
    cv.outline_rect(content_x, content_y, content_w, content_h, 2, C_BORDER)

    cv.text(44, content_y + 12, mock.breadcrumb, C_TEXT, 2, max_width=820)
    cv.line(44, content_y + 34, 916, content_y + 34, 2, C_BORDER)

    rows = mock.display_rows()
    row_h = 30
    rows_top = content_y + 42
    rows_bottom = content_bottom - 6
    max_rows = max(1, (rows_bottom - rows_top) // row_h)
    if not rows:
        cv.text(56, rows_top + 8, "No items on this page", C_MUTED, 2)
    else:
        # Scroll window only when a page has more rows than fit.
        start = 0
        if len(rows) > max_rows:
            sel = max(0, min(mock.item_index, len(rows) - 1))
            start = max(0, min(sel - max_rows // 2, len(rows) - max_rows))
        visible = rows[start:start + max_rows]
        for n, row in enumerate(visible):
            ry = rows_top + n * row_h
            if row.selected:
                cv.fill_rect(36, ry, 888, row_h - 2, C_SELECT)
                cv.outline_rect(36, ry, 888, row_h - 2, 2, C_SELECT_BORDER)
            elif n % 2 == 1:
                cv.fill_rect(36, ry, 888, row_h - 2, C_ROW_ALT)

            # Small type marker composed from rectangles (original icon style).
            marker_color = {
                "submenu": C_ACCENT_LIGHT,
                "toggle": C_ON,
                "number": C_ACTION,
                "choice": C_ACCENT_LIGHT,
                "action": C_ACTION,
                "info": C_DIM,
            }[row.kind]
            my = ry + 11
            mx = 48
            if row.kind == "submenu":
                cv.fill_rect(mx, my, 8, 2, marker_color)
                cv.fill_rect(mx + 3, my + 2, 5, 2, marker_color)
                cv.fill_rect(mx + 3, my - 2, 5, 2, marker_color)
            elif row.kind == "toggle":
                cv.fill_rect(mx, my - 2, 10, 8, marker_color)
                cv.fill_rect(mx + (6 if row.value_text == "ON" else 0), my, 4, 4, C_BG)
            elif row.kind == "number":
                cv.fill_rect(mx, my, 2, 4, marker_color)
                cv.fill_rect(mx + 3, my, 2, 4, marker_color)
                cv.fill_rect(mx + 6, my, 2, 4, marker_color)
            elif row.kind == "choice":
                cv.fill_rect(mx, my - 1, 4, 4, marker_color)
                cv.fill_rect(mx + 5, my - 1, 4, 4, marker_color)
            elif row.kind == "action":
                cv.fill_rect(mx, my - 2, 8, 8, marker_color)
                cv.fill_rect(mx + 2, my, 1, 4, C_BG)
                cv.fill_rect(mx + 5, my, 1, 4, C_BG)
            else:
                cv.fill_rect(mx + 2, my, 4, 4, marker_color)

            label_x = 64
            label_max = 912 - label_x
            if row.value_text:
                value_max = 290
                value_w = text_width(fit_text(row.value_text, 2, value_max), 2)
                label_max = 912 - label_x - value_w - 24
                value_color = C_MUTED
                if row.kind == "toggle":
                    value_color = C_ON if row.value_text == "ON" else C_OFF
                elif row.kind == "action":
                    value_color = C_ACTION
                elif row.kind == "submenu":
                    value_color = C_ACCENT_LIGHT
                else:
                    value_color = C_VALUE
                cv.text(912, ry + 7, row.value_text, value_color, 2, align="right", max_width=value_max)
            label_color = C_TEXT if row.selected else (C_MUTED if row.kind == "info" else C_TEXT)
            if row.kind == "info":
                # Info lines are full sentences: keep a calmer tone unless selected.
                label_color = C_TEXT if row.selected else C_VALUE
            cv.text(label_x, ry + 7, row.label, label_color, 2, max_width=label_max)

    # --- footer -----------------------------------------------------------
    footer_y = 484
    cv.fill_rect(24, footer_y, 912, 40, C_PANEL)
    cv.outline_rect(24, footer_y, 912, 40, 2, C_BORDER)

    right_hint = "L1/R1 tab  L1+R3 close" if mock.focus_area == "items" else "L1+R3 close"
    cv.text(920, footer_y + 13, right_hint, C_ACCENT_LIGHT, 2, align="right")
    right_w = text_width(right_hint, 2)
    left_max = 912 - right_w - 48
    if mock.focus_area == "tabs":
        left_hint = "LEFT/RIGHT select tab  DOWN open item list"
    elif mock.selected_item is not None and mock.selected_item.help:
        left_hint = mock.selected_item.help
    else:
        left_hint = "UP/DOWN move  LEFT/RIGHT change  ACCEPT select  BACK back"
    cv.text(40, footer_y + 13, left_hint, C_MUTED, 2, max_width=left_max)

    return cv


def _wrap_text(text: str, scale: int, max_width: int, max_lines: int) -> list[str]:
    words = text.split()
    if not words or max_lines <= 0:
        return []
    lines: list[str] = []
    current = ""
    for word in words:
        trial = word if not current else current + " " + word
        if not current or text_width(trial, scale) <= max_width:
            current = trial
        else:
            lines.append(current)
            current = word
        if len(lines) >= max_lines:
            break
    if len(lines) < max_lines and current:
        lines.append(current)
    if len(lines) == max_lines and text_width(lines[-1], scale) > max_width:
        lines[-1] = fit_text(lines[-1], scale, max_width)
    return lines[:max_lines]


def _browser_state_color(state: str) -> str:
    return {
        "available": C_ACCENT_LIGHT,
        "installed": C_ON,
        "update": C_ACTION,
    }.get(state, C_MUTED)


def render_mod_browser(mock: RSMenuMock) -> Canvas:
    """Render the full-size (960x540) mod browser screen."""
    cv = Canvas(WIDTH, HEIGHT, C_BG)
    browser = mock.browser
    all_entries = browser.catalog
    entries = mock.browser_filtered_catalog()
    selected_index = -1
    selected: ModCatalogEntry | None = None
    if entries:
        selected_index = max(0, min(browser.selected, len(entries) - 1))
        selected = entries[selected_index]

    # --- full-width header ------------------------------------------------
    cv.fill_rect(0, 0, WIDTH, 64, C_PANEL)
    cv.fill_rect(0, 0, 8, 64, C_ACCENT)
    cv.outline_rect(0, 0, WIDTH, 64, 2, C_BORDER)
    cv.text(28, 20, "RS MOD BROWSER", C_TEXT, 3)
    if mock.state.safe_mode:
        cv.fill_rect(748, 20, 184, 26, C_SAFE_BG)
        cv.outline_rect(748, 20, 184, 26, 2, C_SAFE_BORDER)
        cv.text(840, 27, "SAFE MODE", C_TEXT, 2, align="center")
    elif mock.state.paid_applied:
        cv.text(932, 28, "PAID: YES", C_ACCENT_LIGHT, 2, align="right")

    # --- filter bar -------------------------------------------------------
    cv.fill_rect(16, 74, 928, 38, C_PANEL_DEEP)
    cv.outline_rect(16, 74, 928, 38, 2, C_BORDER)
    cv.text(30, 86, f"FILTER: {browser.filter_name}", C_ACCENT_LIGHT, 2)
    cv.text(
        930, 86, "LEFT/RIGHT OR L1/R1 CHANGE FILTER  MODS "
        f"{len(entries)}/{len(all_entries)}",
        C_MUTED, 2, align="right", max_width=640,
    )

    # --- catalog list panel (left) ---------------------------------------
    list_x, list_y, list_w, list_h = 16, 122, 520, 326
    cv.fill_rect(list_x, list_y, list_w, list_h, C_PANEL_DEEP)
    cv.outline_rect(list_x, list_y, list_w, list_h, 2, C_BORDER)
    cv.text(list_x + 14, list_y + 10, "CATALOG", C_MUTED, 2)
    cv.line(list_x + 12, list_y + 34, list_x + list_w - 12, list_y + 34, 2, C_BORDER)
    list_right = list_x + list_w - 14
    rows_top = list_y + 38
    rows_bottom = list_y + list_h - 8
    row_h = 64
    visible_rows = max(1, (rows_bottom - rows_top) // row_h)
    start = 0
    if len(entries) > visible_rows:
        start = selected_index - visible_rows // 2
        start = max(0, min(start, len(entries) - visible_rows))
    if not entries:
        cv.text(list_x + list_w // 2, list_y + 128, "NO MODS MATCH FILTER", C_MUTED, 2, align="center")
        cv.text(list_x + list_w // 2, list_y + 158, "CHANGE FILTER OR CATALOG", C_DIM, 2, align="center")
    else:
        for n, entry in enumerate(entries[start:start + visible_rows]):
            idx = start + n
            ry = rows_top + n * row_h
            is_selected = idx == selected_index
            if is_selected:
                cv.fill_rect(list_x + 8, ry, list_w - 16, row_h - 4, C_SELECT)
                cv.outline_rect(list_x + 8, ry, list_w - 16, row_h - 4, 2, C_SELECT_BORDER)
            elif n % 2 == 1:
                cv.fill_rect(list_x + 8, ry, list_w - 16, row_h - 4, C_ROW_ALT)
            state_color = _browser_state_color(entry.state)
            cv.fill_rect(list_x + 12, ry + 10, 5, row_h - 24, state_color)
            cv.text(list_x + 30, ry + 8, entry.name, C_TEXT, 2, max_width=310)
            cv.text(
                list_right, ry + 8, entry.state_label, state_color, 2,
                align="right", max_width=140,
            )
            meta = (
                f"{entry.author}  V{entry.version}  {entry.kind}  "
                f"{format_size(entry.size_bytes)}"
            )
            cv.text(list_x + 30, ry + 33, meta, C_MUTED, 1, max_width=list_w - 54)
        if len(entries) > visible_rows:
            track_x = list_x + list_w - 12
            track_y = rows_top
            track_h = rows_bottom - rows_top
            thumb_h = max(24, track_h * visible_rows // len(entries))
            thumb_y = track_y + (track_h - thumb_h) * start // max(1, len(entries) - visible_rows)
            cv.fill_rect(track_x, track_y, 5, track_h, C_PAID_OFF)
            cv.fill_rect(track_x, thumb_y, 5, thumb_h, C_ACCENT_LIGHT)

    # --- detail panel (right) --------------------------------------------
    detail_x, detail_y, detail_w, detail_h = 548, 122, 396, 326
    cv.fill_rect(detail_x, detail_y, detail_w, detail_h, C_PANEL_DEEP)
    detail_border = C_SELECT_BORDER if browser.mode == BROWSER_MODE_DETAIL else C_BORDER
    cv.outline_rect(detail_x, detail_y, detail_w, detail_h, 2, detail_border)
    cv.text(detail_x + 14, detail_y + 10, "MOD DETAIL", C_MUTED, 2)
    cv.line(detail_x + 12, detail_y + 34, detail_x + detail_w - 12, detail_y + 34, 2, C_BORDER)
    if selected is None:
        cv.text(detail_x + detail_w // 2, detail_y + 130, "NO SELECTION", C_MUTED, 2, align="center")
    else:
        inner_x = detail_x + 14
        inner_w = detail_w - 28
        cv.text(inner_x, detail_y + 42, selected.name, C_TEXT, 2, max_width=inner_w)
        version_line = f"VERSION: {selected.version}"
        if selected.installed_version:
            version_line += f" (INSTALLED {selected.installed_version})"
        field_lines = [
            f"AUTHOR: {selected.author}",
            version_line,
            f"KIND: {selected.kind}",
            f"SIZE: {format_size(selected.size_bytes)}",
            f"STATE: {selected.state_label}",
            f"RUNTIME: {selected.runtime}",
        ]
        if selected.requires:
            field_lines.append(f"NEEDS: {selected.requires}")
        field_lines.append(f"SOURCE: {selected.source or 'LOCAL'}")
        button_x, button_y, button_w, button_h = detail_x + 14, detail_y + detail_h - 46, detail_w - 28, 34
        fy = detail_y + 68
        for line in field_lines:
            cv.text(inner_x, fy, line, C_VALUE, 2, max_width=inner_w)
            fy += 18
        if selected.summary:
            sy = fy + 2
            max_summary_lines = max(1, min(3, (button_y - 4 - sy) // 18))
            for line in _wrap_text(selected.summary, 2, inner_w, max_summary_lines):
                cv.text(inner_x, sy, line, C_MUTED, 2, max_width=inner_w)
                sy += 18
        if selected.state == "available":
            action_color, text_color = C_TAB_ON, C_TEXT
        elif selected.state == "update":
            action_color, text_color = C_ACTION, C_BG
        else:
            action_color, text_color = C_PHASE_A, C_TEXT
        cv.fill_rect(button_x, button_y, button_w, button_h, action_color)
        cv.outline_rect(button_x, button_y, button_w, button_h, 2, C_SELECT_BORDER if browser.mode == BROWSER_MODE_DETAIL else C_BORDER)
        button_text = (
            f"ACCEPT: {selected.action_label}"
            if browser.mode == BROWSER_MODE_DETAIL
            else "ACCEPT: OPEN DETAILS"
        )
        cv.text(detail_x + detail_w // 2, button_y + 10, button_text, text_color, 2, align="center", max_width=button_w - 16)

    # --- status / progress / error strip ---------------------------------
    cv.fill_rect(16, 456, 928, 30, C_PANEL)
    cv.outline_rect(16, 456, 928, 30, 2, C_BORDER)
    if browser.error:
        cv.fill_rect(18, 458, 924, 26, C_SAFE_BG)
        cv.text(28, 465, f"ERROR: {browser.error}", C_TEXT, 2, max_width=900)
    elif browser.progress is not None:
        progress = max(0.0, min(1.0, float(browser.progress)))
        label = f"{int(progress * 100)}%  {browser.status or 'WORKING'}"
        cv.text(28, 465, label, C_ACCENT_LIGHT, 2, max_width=430)
        bar_x, bar_y, bar_w, bar_h = 470, 467, 458, 8
        cv.fill_rect(bar_x, bar_y, bar_w, bar_h, C_PAID_OFF)
        cv.fill_rect(bar_x, bar_y, int(bar_w * progress), bar_h, C_ON)
    else:
        status_text = browser.status or "READY - SELECT A MOD IN THE CATALOG"
        cv.text(28, 465, status_text, C_MUTED, 2, max_width=900)

    # --- footer -----------------------------------------------------------
    cv.fill_rect(16, 494, 928, 36, C_PANEL)
    cv.outline_rect(16, 494, 928, 36, 2, C_BORDER)
    if browser.mode == BROWSER_MODE_DETAIL and selected is not None:
        left_hint = f"ACCEPT {selected.action_label}  BACK LIST"
    else:
        left_hint = "UP/DOWN MOVE  LEFT/RIGHT FILTER  ACCEPT OPEN  BACK CLOSE"
    right_hint = "L1+R3 CLOSE MENU"
    cv.text(930, 505, right_hint, C_ACCENT_LIGHT, 2, align="right")
    right_w = text_width(right_hint, 2)
    cv.text(28, 505, left_hint, C_MUTED, 2, max_width=928 - right_w - 40)
    return cv


# ---------------------------------------------------------------------------
# Scenarios and CLI
# ---------------------------------------------------------------------------


def _open_menu_on(mock: RSMenuMock, tab_name: str) -> None:
    if not mock.is_open:
        mock.handle(InputFrame.of(BTN_L1, BTN_R3))
    mock.select_tab_for_scenario(tab_name)


def build_scenario(name: str) -> RSMenuMock:
    """Build one of the named demo scenarios (open menu with demo state)."""
    if name == "demo":
        state = MenuState(
            phase="B",
            paid_applied=True,
            profile_build="01.003.001",
            loaded_mods=["hello-page 1.0", "trainer-lite 1.0"],
            active_packs=["text-overlay 1.0"],
            hook_state="data-slot hooks not installed (log-only pending)",
            last_incident="none",
        )
        mock = RSMenuMock(state)
        _open_menu_on(mock, "Status/Logs")
        return mock
    if name == "safe-mode":
        state = MenuState(
            phase="A",
            paid_applied=False,
            safe_mode=True,
            loaded_mods=["hello-page 1.0", "trainer-lite 1.0"],
            active_packs=["text-overlay 1.0"],
            hook_state="log-only (safe mode)",
            last_incident="unclean exit: host heartbeat lost 04:12",
        )
        mock = RSMenuMock(state)
        _open_menu_on(mock, "Mods")
        return mock
    if name == "assets":
        state = MenuState(
            phase="A",
            paid_applied=False,
            active_packs=["text-overlay 1.0"],
        )
        mock = RSMenuMock(state)
        _open_menu_on(mock, "Assets")
        return mock
    if name == "trainer":
        state = MenuState(phase="A", paid_applied=False)
        mock = RSMenuMock(state)
        _open_menu_on(mock, "Trainer")
        return mock
    if name == "browser":
        state = MenuState(
            phase="B",
            paid_applied=True,
            profile_build="01.003.001",
            loaded_mods=["Demo Trainer 1.0.0"],
            hook_state="data-slot hooks not installed (log-only pending)",
        )
        mock = RSMenuMock(state)
        _open_menu_on(mock, "Mods")
        for _ in range(len(mock.current_page.items) + 1):
            if mock.focus_area == "tabs":
                mock.handle(InputFrame.of(BTN_DOWN))
            item = mock.selected_item
            if item is not None and item.id == "mods-browse":
                break
            mock.handle(InputFrame.of(BTN_DOWN))
        mock.handle(InputFrame.of(BTN_ACCEPT))
        return mock
    raise ValueError(f"unknown scenario: {name!r}")


SCENARIOS: tuple[str, ...] = ("demo", "safe-mode", "assets", "trainer", "browser")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RS Menu host mock (offline, host-only)")
    parser.add_argument("--scenario", choices=SCENARIOS, default="demo", help="demo state to render")
    parser.add_argument("--png", help="write a 960x540 RGB PNG to this path")
    args = parser.parse_args(argv)

    mock = build_scenario(args.scenario)
    canvas = render_menu(mock)
    summary: dict[str, Any] = {
        "scenario": args.scenario,
        "open": mock.is_open,
        "tab": mock.current_tab_name,
        "breadcrumb": mock.breadcrumb,
        "phase": mock.state.phase,
        "paid_applied": mock.state.paid_applied,
        "safe_mode": mock.state.safe_mode,
        "width": WIDTH,
        "height": HEIGHT,
        "commands": len(canvas.commands),
        "commands_sha256": canvas.commands_sha256(),
        "frame_sha256": canvas.frame_sha256(),
    }
    if mock.browser.open:
        summary["browser"] = {
            "open": True,
            "mode": mock.browser.mode,
            "filter": mock.browser.filter_name,
            "selected": mock.browser.selected,
        }
    if args.png:
        write_png(args.png, WIDTH, HEIGHT, canvas.fb)
        summary["png"] = str(args.png)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
