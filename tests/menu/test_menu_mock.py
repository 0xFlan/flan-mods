#!/usr/bin/env python3.11
# SPDX-License-Identifier: MIT
"""Host tests for the RS Menu mock (offline only; no console or game access)."""

from __future__ import annotations

import json
import pathlib
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "menu"))

import rs_menu_mock as mm  # noqa: E402


def make_mock(state: mm.MenuState | None = None) -> mm.RSMenuMock:
    return mm.RSMenuMock(state if state is not None else mm.MenuState())


def open_on(tab: str = "Mods", state: mm.MenuState | None = None) -> mm.RSMenuMock:
    mock = make_mock(state)
    result = mock.handle(mm.InputFrame.of("L1", "R3"))
    assert result.consumed and not result.passthrough and mock.is_open
    switch_tab(mock, tab)
    return mock


def switch_tab(mock: mm.RSMenuMock, tab: str) -> None:
    target = mm.TAB_NAMES.index(tab)
    guard = 0
    while mock.tab_index != target and guard < 12:
        result = mock.handle(mm.InputFrame.of("R1"))
        assert result.consumed and not result.passthrough
        guard += 1
    assert mock.current_tab_name == tab, mock.current_tab_name


def select_in_page(mock: mm.RSMenuMock, item_id: str) -> mm.MenuItem:
    if mock.focus_area != "items":
        mock.handle(mm.InputFrame.of("DOWN"))
    count = len(mock.current_page.items)
    for _ in range(count + 1):
        item = mock.selected_item
        if item is not None and item.id == item_id:
            return item
        mock.handle(mm.InputFrame.of("DOWN"))
    raise AssertionError(f"item {item_id!r} not found on page {mock.current_page.id}")


def open_browser(state: mm.MenuState | None = None) -> mm.RSMenuMock:
    mock = open_on("Mods", state)
    select_in_page(mock, "mods-browse")
    result = mock.handle(mm.InputFrame.of("ACCEPT"))
    assert result.changed and mock.browser.open
    assert "browser:open" in result.events
    return mock


def texts_of(mock: mm.RSMenuMock) -> list[str]:
    return mm.render_menu(mock).texts()


def collect_kinds(page: mm.MenuPage) -> set[str]:
    kinds: set[str] = set()
    for item in page.items:
        kinds.add(item.kind)
        if item.page is not None:
            kinds |= collect_kinds(item.page)
    return kinds


class ContractAndInputTests(unittest.TestCase):
    def test_frozen_tab_order_and_item_kinds(self) -> None:
        mock = make_mock()
        self.assertEqual(mock.tabs, ("Mods", "Assets", "Trainer", "Settings", "Status/Logs"))
        kinds: set[str] = set()
        for page in mock.pages:
            kinds |= collect_kinds(page)
        self.assertEqual(kinds, set(mm.ITEM_KINDS))
        self.assertEqual(set(mm.ITEM_KINDS), {"submenu", "toggle", "number", "choice", "action", "info"})

    def test_closed_menu_passes_input_through(self) -> None:
        mock = make_mock()
        for button in ("UP", "DOWN", "LEFT", "RIGHT", "ACCEPT", "BACK", "L1", "R1", "R3"):
            before = (mock.is_open, mock.tab_index, mock.item_index, mock.focus_area)
            result = mock.handle(mm.InputFrame.of(button))
            self.assertFalse(mock.is_open)
            self.assertTrue(result.passthrough, button)
            self.assertFalse(result.consumed, button)
            self.assertFalse(result.changed, button)
            self.assertEqual(result.passthrough_buttons, (button,))
            self.assertEqual((mock.is_open, mock.tab_index, mock.item_index, mock.focus_area), before)
        # A multi-button game frame passes through unchanged and sorted.
        result = mock.handle(mm.InputFrame.of("DOWN", "ACCEPT", "RIGHT"))
        self.assertTrue(result.passthrough)
        self.assertEqual(result.passthrough_buttons, ("ACCEPT", "DOWN", "RIGHT"))

    def test_combo_is_the_only_open_close_control(self) -> None:
        mock = make_mock()
        # Ordered presses never open the menu; only both buttons in one frame do.
        mock.handle(mm.InputFrame.of("L1"))
        self.assertFalse(mock.is_open)
        mock.handle(mm.InputFrame.of("R3"))
        self.assertFalse(mock.is_open)
        mock.handle(mm.InputFrame.of("ACCEPT"))
        self.assertFalse(mock.is_open)

        result = mock.handle(mm.InputFrame.of("L1", "R3", "UP", "ACCEPT"))
        self.assertTrue(mock.is_open)
        self.assertTrue(result.consumed)
        self.assertFalse(result.passthrough)
        self.assertEqual(result.events, ("menu_opened",))
        # Other buttons in the combo frame are not applied.
        self.assertEqual((mock.tab_index, mock.item_index, mock.item_index, mock.focus_area), (0, 0, 0, "items"))

        # Open menu consumes ordinary input.
        result = mock.handle(mm.InputFrame.of("DOWN"))
        self.assertTrue(result.consumed)
        self.assertFalse(result.passthrough)
        self.assertEqual(mock.item_index, 1)

        # BACK at a root page does nothing and does not close the menu.
        result = mock.handle(mm.InputFrame.of("BACK"))
        self.assertTrue(result.consumed)
        self.assertFalse(result.passthrough)
        self.assertTrue(mock.is_open)
        self.assertIn("back:root_noop", result.events)

        # Only the combo closes it.
        for button in ("ACCEPT", "BACK", "L1", "R1", "UP", "R3"):
            mock.handle(mm.InputFrame.of(button))
            self.assertTrue(mock.is_open, button)
        result = mock.handle(mm.InputFrame.of("R3", "L1"))
        self.assertFalse(mock.is_open)
        self.assertTrue(result.consumed)
        self.assertFalse(result.passthrough)
        self.assertEqual(result.events, ("menu_closed",))
        # After closing, input passes through again.
        result = mock.handle(mm.InputFrame.of("ACCEPT"))
        self.assertTrue(result.passthrough)
        self.assertFalse(result.consumed)

    def test_shoulder_and_tab_bar_switch_tabs(self) -> None:
        mock = open_on("Mods")
        for expected in ("Assets", "Trainer", "Settings", "Status/Logs", "Mods"):
            mock.handle(mm.InputFrame.of("R1"))
            self.assertEqual(mock.current_tab_name, expected)
        mock.handle(mm.InputFrame.of("L1"))
        self.assertEqual(mock.current_tab_name, "Status/Logs")  # wraps backwards
        mock.handle(mm.InputFrame.of("L1"))
        self.assertEqual(mock.current_tab_name, "Settings")

        # UP from the first row moves focus to the tab bar.
        switch_tab(mock, "Mods")
        self.assertEqual(mock.item_index, 0)
        result = mock.handle(mm.InputFrame.of("UP"))
        self.assertTrue(result.changed)
        self.assertEqual(mock.focus_area, "tabs")
        # LEFT/RIGHT on the tab bar switch tabs (wrap both ways) and stay there.
        mock.handle(mm.InputFrame.of("RIGHT"))
        self.assertEqual((mock.current_tab_name, mock.focus_area), ("Assets", "tabs"))
        mock.handle(mm.InputFrame.of("LEFT"))
        self.assertEqual((mock.current_tab_name, mock.focus_area), ("Mods", "tabs"))
        mock.handle(mm.InputFrame.of("LEFT"))
        self.assertEqual((mock.current_tab_name, mock.focus_area), ("Status/Logs", "tabs"))
        mock.handle(mm.InputFrame.of("RIGHT"))
        self.assertEqual((mock.current_tab_name, mock.focus_area), ("Mods", "tabs"))
        # DOWN returns to the first item.
        result = mock.handle(mm.InputFrame.of("DOWN"))
        self.assertTrue(result.changed)
        self.assertEqual((mock.focus_area, mock.item_index), ("items", 0))
        # Switching tabs resets the submenu stack and selection.
        mock.handle(mm.InputFrame.of("R1"))
        self.assertEqual((mock.current_tab_name, mock.submenu_depth, mock.item_index), ("Assets", 0, 0))

    def test_navigation_across_every_tab_and_item(self) -> None:
        mock = open_on("Mods")
        for tab in mm.TAB_NAMES:
            switch_tab(mock, tab)
            items = mock.current_page.items
            self.assertTrue(items, tab)
            if mock.focus_area != "items":
                mock.handle(mm.InputFrame.of("DOWN"))
            seen: list[str] = []
            for _ in range(len(items)):
                item = mock.selected_item
                self.assertIsNotNone(item)
                assert item is not None
                seen.append(item.id)
                rows = mock.display_rows()
                self.assertTrue(rows[mock.item_index].selected)
                mock.handle(mm.InputFrame.of("DOWN"))
            self.assertEqual(len(seen), len(set(seen)), tab)
            self.assertEqual(mock.item_index, 0, tab)  # DOWN wraps
            # UP from item 0 at a root returns focus to the tab bar.
            mock.handle(mm.InputFrame.of("UP"))
            self.assertEqual(mock.focus_area, "tabs", tab)
            mock.handle(mm.InputFrame.of("DOWN"))
            canvas = mm.render_menu(mock)
            self.assertTrue(canvas.texts())
            for line in canvas.texts():
                self.assertTrue(line.isascii(), line)
            ops = {cmd[0] for cmd in canvas.commands}
            self.assertTrue({"fill_rect", "outline_rect", "line", "text"} <= ops, ops)

    def test_toggle_flip(self) -> None:
        mock = open_on("Trainer")
        item = select_in_page(mock, "trainer-god")
        self.assertIs(item.value, False)
        result = mock.handle(mm.InputFrame.of("ACCEPT"))
        self.assertTrue(result.changed and result.consumed and not result.passthrough)
        self.assertIs(item.value, True)
        self.assertIn("ON", [row.value_text for row in mock.display_rows() if row.id == "trainer-god"])
        result = mock.handle(mm.InputFrame.of("ACCEPT"))
        self.assertIs(item.value, False)
        self.assertIn("OFF", [row.value_text for row in mock.display_rows() if row.id == "trainer-god"])
        self.assertTrue(result.changed)

    def test_number_step_and_limits(self) -> None:
        mock = open_on("Trainer")
        wanted = select_in_page(mock, "trainer-wanted")
        self.assertEqual(wanted.value, 0)
        for _ in range(12):
            mock.handle(mm.InputFrame.of("RIGHT"))
        self.assertEqual(wanted.value, 5)
        result = mock.handle(mm.InputFrame.of("RIGHT"))
        self.assertFalse(result.changed)
        self.assertEqual(wanted.value, 5)
        for _ in range(12):
            mock.handle(mm.InputFrame.of("LEFT"))
        self.assertEqual(wanted.value, 0)
        result = mock.handle(mm.InputFrame.of("LEFT"))
        self.assertFalse(result.changed)
        self.assertEqual(wanted.value, 0)

        # A second number item uses its own step (5) and range.
        switch_tab(mock, "Settings")
        scale = select_in_page(mock, "settings-scale")
        self.assertEqual(scale.value, 100)
        mock.handle(mm.InputFrame.of("LEFT"))
        self.assertEqual(scale.value, 95)
        mock.handle(mm.InputFrame.of("RIGHT"))
        mock.handle(mm.InputFrame.of("RIGHT"))
        self.assertEqual(scale.value, 105)
        for _ in range(10):
            mock.handle(mm.InputFrame.of("RIGHT"))
        self.assertEqual(scale.value, 120)

    def test_choice_cycles(self) -> None:
        mock = open_on("Trainer")
        weather = select_in_page(mock, "trainer-weather")
        self.assertEqual(weather.choices[int(weather.value)], "Clear")
        order = ["Rain", "Fog", "Storm", "Clear"]  # ACCEPT cycles forward and wraps
        for expected in order:
            result = mock.handle(mm.InputFrame.of("ACCEPT"))
            self.assertTrue(result.changed)
            self.assertEqual(weather.choices[int(weather.value)], expected)
        mock.handle(mm.InputFrame.of("LEFT"))
        self.assertEqual(weather.choices[int(weather.value)], "Storm")  # wraps backwards
        mock.handle(mm.InputFrame.of("RIGHT"))
        self.assertEqual(weather.choices[int(weather.value)], "Clear")
        mock.handle(mm.InputFrame.of("RIGHT"))
        self.assertEqual(weather.choices[int(weather.value)], "Rain")

    def test_action_records_result_and_info_is_inert(self) -> None:
        mock = open_on("Trainer")
        heal = select_in_page(mock, "trainer-heal")
        self.assertEqual(mock.state.last_action_result, "none")
        result = mock.handle(mm.InputFrame.of("ACCEPT"))
        self.assertTrue(result.changed and result.consumed)
        self.assertIn("action:trainer-heal:Heal requested: 100", result.events)
        self.assertEqual(mock.state.last_action_result, "Heal requested: 100")
        self.assertEqual(mock.state.last_action_item, heal.id)
        self.assertEqual(mock.state.action_log, ["trainer-heal: Heal requested: 100"])
        # The action result is visible in the Status tab.
        switch_tab(mock, "Status/Logs")
        self.assertIn("Last action: Heal requested: 100", texts_of(mock))

        # Info items accept input (consumed) but do not change state or record an action.
        switch_tab(mock, "Trainer")
        select_in_page(mock, "trainer-note")
        before = (mock.state.last_action_result, mock.state.last_action_item, len(mock.state.action_log))
        result = mock.handle(mm.InputFrame.of("ACCEPT"))
        self.assertTrue(result.consumed)
        self.assertFalse(result.passthrough)
        self.assertFalse(result.changed)
        self.assertEqual(result.events, ("info:noop",))
        self.assertEqual(
            (mock.state.last_action_result, mock.state.last_action_item, len(mock.state.action_log)), before
        )

    def test_submenu_push_and_back(self) -> None:
        mock = open_on("Mods")
        parent = select_in_page(mock, "mod-settings")
        self.assertEqual(mock.submenu_depth, 0)
        result = mock.handle(mm.InputFrame.of("ACCEPT"))
        self.assertTrue(result.changed)
        self.assertIn("open:p-mod-settings", result.events)
        self.assertEqual(mock.submenu_depth, 1)
        self.assertEqual(mock.current_page.id, "p-mod-settings")
        self.assertEqual(mock.breadcrumb, "Mods > Mod settings")
        self.assertEqual(mock.item_index, 0)

        # Nested values work and keep state.
        speed = select_in_page(mock, "mod-walk-speed")
        self.assertEqual(speed.value, 20)
        mock.handle(mm.InputFrame.of("RIGHT"))
        mock.handle(mm.InputFrame.of("RIGHT"))
        self.assertEqual(speed.value, 30)
        difficulty = select_in_page(mock, "mod-difficulty")
        mock.handle(mm.InputFrame.of("ACCEPT"))
        self.assertEqual(difficulty.choices[int(difficulty.value)], "Hard")
        nested = select_in_page(mock, "mod-api-note")
        before = mock.state.last_action_result
        result = mock.handle(mm.InputFrame.of("ACCEPT"))
        self.assertFalse(result.changed)
        self.assertEqual(mock.state.last_action_result, before)

        # BACK pops the submenu, restores the parent selection, and keeps the menu open.
        result = mock.handle(mm.InputFrame.of("BACK"))
        self.assertTrue(result.changed and result.consumed)
        self.assertIn("back:p-mod-settings", result.events)
        self.assertEqual(mock.submenu_depth, 0)
        self.assertEqual(mock.current_page.id, "p-mods")
        self.assertIs(mock.selected_item, parent)
        self.assertEqual(mock.item_index, 1)
        self.assertTrue(mock.is_open)
        # Values persist on re-entry.
        mock.handle(mm.InputFrame.of("ACCEPT"))
        self.assertEqual(select_in_page(mock, "mod-walk-speed").value, 30)
        # Root BACK does not close.
        mock.handle(mm.InputFrame.of("BACK"))
        mock.handle(mm.InputFrame.of("BACK"))
        self.assertTrue(mock.is_open)
        # Switching tabs from a submenu resets the stack.
        mock.handle(mm.InputFrame.of("ACCEPT"))
        self.assertEqual(mock.submenu_depth, 1)
        mock.handle(mm.InputFrame.of("R1"))
        self.assertEqual((mock.current_tab_name, mock.submenu_depth, mock.item_index), ("Assets", 0, 0))


class StateAndTextTests(unittest.TestCase):
    def test_safe_mode_banner_and_off_state(self) -> None:
        mock = mm.build_scenario("safe-mode")
        self.assertTrue(mock.is_open and mock.state.safe_mode)
        canvas = mm.render_menu(mock)
        texts = canvas.texts()
        self.assertIn(mm.SAFE_MODE_BANNER_TEXT, texts)
        self.assertIn("SAFE MODE - mods and overrides off", SAFE_LINE := " ".join(texts))
        self.assertIn("Mods: off (safe mode)", texts)
        self.assertIn("PHASE A", texts)
        self.assertFalse(any("hello-page 1.0" in t for t in texts))

        switch_tab(mock, "Assets")
        texts = texts_of(mock)
        self.assertIn("Asset overrides: off (safe mode)", texts)
        self.assertIn(mm.L2_L3_UNAVAILABLE_TEXT, texts)

        switch_tab(mock, "Status/Logs")
        texts = texts_of(mock)
        self.assertIn("Loaded mods: off (safe mode)", texts)
        self.assertIn("Active packs: off (safe mode)", texts)
        self.assertIn("Hook state: log-only (safe mode)", texts)
        self.assertIn("Last incident: unclean exit: host heartbeat lost 04:12", texts)
        # The menu is still usable in safe mode (host UI mock).
        switch_tab(mock, "Trainer")
        god = select_in_page(mock, "trainer-god")
        mock.handle(mm.InputFrame.of("ACCEPT"))
        self.assertIs(god.value, True)

    def test_assets_l2_l3_default_and_future_flag(self) -> None:
        mock = open_on("Assets", mm.MenuState(active_packs=["pack-a 1.0"]))
        self.assertFalse(mock.state.l2_l3_enabled)
        texts = texts_of(mock)
        self.assertIn(mm.L2_L3_UNAVAILABLE_TEXT, texts)
        self.assertIn("Asset overrides: on (fail-open to stock)", texts)
        # Pack IDs appear only after opening the Active packs submenu.
        select_in_page(mock, "assets-packs")
        mock.handle(mm.InputFrame.of("ACCEPT"))
        self.assertEqual(mock.breadcrumb, "Assets > Active packs")
        self.assertIn("Pack 1: pack-a 1.0", texts_of(mock))

        # A future explicit flag removes the v1 unavailable line.
        future_state = mm.MenuState(l2_l3_enabled=True)
        mock2 = open_on("Assets", future_state)
        texts2 = texts_of(mock2)
        self.assertNotIn(mm.L2_L3_UNAVAILABLE_TEXT, texts2)
        self.assertTrue(any("L2/L3 research mode enabled" in t for t in texts2))

    def test_status_shows_phase_paid_build_mods_packs_hooks_incident(self) -> None:
        state_a = mm.MenuState(
            phase="A",
            paid_applied=False,
            profile_build="01.003.001",
            loaded_mods=["mod-a 1.0"],
            active_packs=["pack-a 1.0"],
            hook_state="log-only",
            last_incident="none",
        )
        mock = open_on("Status/Logs", state_a)
        texts = texts_of(mock)
        self.assertIn("Phase A - Lane A only; no game .text R/W", texts)
        self.assertIn("PAID applied this boot: no", texts)
        self.assertIn("PAID: NO", texts)
        self.assertIn("PHASE A", texts)
        self.assertIn("Build: 01.003.001", texts)
        self.assertIn("Loaded mods: mod-a 1.0", texts)
        self.assertIn("Active packs: pack-a 1.0", texts)
        self.assertIn("Hook state: log-only", texts)
        self.assertIn("Last incident: none", texts)

        state_b = mm.MenuState(
            phase="B",
            paid_applied=True,
            loaded_mods=["mod-b 2.0"],
            active_packs=["pack-b 2.0"],
            hook_state="data-slot: installed",
            last_incident="crash 2026-12-26; safe mode recovered",
        )
        mock_b = open_on("Status/Logs", state_b)
        texts_b = texts_of(mock_b)
        self.assertIn("Phase B - code access proven; PAID path", texts_b)
        self.assertIn("PAID applied this boot: yes", texts_b)
        self.assertIn("PAID: YES", texts_b)
        self.assertIn("PHASE B", texts_b)
        self.assertIn("Loaded mods: mod-b 2.0", texts_b)
        self.assertIn("Active packs: pack-b 2.0", texts_b)
        self.assertIn("Hook state: data-slot: installed", texts_b)
        self.assertIn("Last incident: crash 2026-12-26; safe mode recovered", texts_b)

    def test_scenarios_render_expected_text(self) -> None:
        expected = {
            "demo": ("Status/Logs", ["Flan Mod Menu", "PHASE B", "PAID: YES", "PAID applied this boot: yes",
                                     "Phase B - code access proven; PAID path"]),
            "safe-mode": ("Mods", [mm.SAFE_MODE_BANNER_TEXT, "Mods: off (safe mode)", "PHASE A"]),
            "assets": ("Assets", ["L2/L3 unavailable in this session", "Assets", "Enable asset overrides"]),
            "trainer": ("Trainer", ["Trainer", "God mode", "Never wanted", "Wanted level", "Heal player", "RUN"]),
        }
        for name, (tab, tokens) in expected.items():
            mock = mm.build_scenario(name)
            self.assertTrue(mock.is_open, name)
            self.assertEqual(mock.current_tab_name, tab, name)
            texts = texts_of(mock)
            for token in tokens:
                self.assertIn(token, texts, (name, token))

    def test_all_info_and_status_pages_scroll_in_safe_mode(self) -> None:
        # Status/Logs has 9 rows; the safe-mode banner leaves room for 8, so the
        # renderer must window rows around the selection without crashing.
        mock = open_on("Status/Logs", mm.MenuState(safe_mode=True, loaded_mods=["m"], active_packs=["p"]))
        self.assertEqual(len(mock.current_page.items), 9)
        first = mm.render_menu(mock)
        self.assertNotIn("Logs", first.texts())  # the Logs row is below the window
        # Move to the last row (Logs); the window scrolls and the last row appears.
        for _ in range(8):
            mock.handle(mm.InputFrame.of("DOWN"))
        self.assertEqual(mock.selected_item.id, "status-logs")
        last = mm.render_menu(mock)
        self.assertNotIn("Phase A - Lane A only; no game .text R/W", last.texts())
        self.assertIn("Logs", last.texts())


class ModBrowserTests(unittest.TestCase):
    def test_browser_opens_from_mods_and_renders_full_screen(self) -> None:
        mock = open_on("Mods")
        browse = select_in_page(mock, "mods-browse")
        self.assertEqual(browse.kind, "action")
        self.assertEqual(browse.label, "Browse mods")
        self.assertFalse(mock.browser.open)
        result = mock.handle(mm.InputFrame.of("ACCEPT"))
        self.assertTrue(result.changed and result.consumed and not result.passthrough)
        self.assertEqual(result.events, ("browser:open",))
        self.assertTrue(mock.browser.open)
        self.assertEqual((mock.browser.mode, mock.browser.filter_name, mock.browser.selected),
                         ("list", "ALL", 0))
        self.assertTrue(mock.is_open)
        self.assertEqual(mock.current_page.id, "p-mods")

        canvas = mm.render_menu(mock)
        texts = canvas.texts()
        for token in (
            "FLAN MOD MENU", "CATALOG", "FILTER: ALL", "MOD DETAIL",
            "Kerosene", "Homestead", "Real Vehicles Pack", "Demo Trainer",
            "ACCEPT: OPEN DETAILS", "L1+R3 CLOSE MENU",
        ):
            self.assertIn(token, texts)
        self.assertNotIn("Flan Mod Menu", texts)
        self.assertTrue(all(t.isascii() for t in texts))
        ops = {cmd[0] for cmd in canvas.commands}
        self.assertTrue({"fill_rect", "outline_rect", "line", "text"} <= ops, ops)
        # The browser consumes shoulder keys as filter changes, not tab changes.
        result = mock.handle(mm.InputFrame.of("R1"))
        self.assertEqual(mock.browser.filter_name, "INSTALLED")
        self.assertEqual(mock.tab_index, 0)
        self.assertIn("browser:filter:INSTALLED", result.events)
        # BACK closes the browser to the Mods page and keeps the menu open.
        result = mock.handle(mm.InputFrame.of("BACK"))
        self.assertTrue(result.changed)
        self.assertEqual(result.events, ("browser:close",))
        self.assertFalse(mock.browser.open)
        self.assertTrue(mock.is_open)
        self.assertEqual(mock.current_tab_name, "Mods")
        self.assertIn("Flan Mod Menu", texts_of(mock))
        # Opening again and pressing the menu combo closes the menu and browser.
        self.assertIn("browser:open", mock.handle(mm.InputFrame.of("ACCEPT")).events)
        result = mock.handle(mm.InputFrame.of("L1", "R3"))
        self.assertEqual(result.events, ("menu_closed",))
        self.assertFalse(mock.is_open)
        self.assertFalse(mock.browser.open)

    def test_browser_scroll_filter_detail_and_back(self) -> None:
        mock = open_browser()
        # Only four rows fit in the list panel; the fifth starts below the window.
        texts = texts_of(mock)
        self.assertIn("Kerosene", texts)
        self.assertIn("Demo Trainer", texts)
        self.assertNotIn("Sample Decl Patch", texts)
        for _ in range(4):
            mock.handle(mm.InputFrame.of("DOWN"))
        self.assertEqual(mock.browser.selected, 4)
        texts = texts_of(mock)
        self.assertIn("Sample Decl Patch", texts)
        self.assertNotIn("Kerosene", texts)

        result = mock.handle(mm.InputFrame.of("RIGHT"))
        self.assertEqual(mock.browser.filter_name, "INSTALLED")
        self.assertEqual(mock.browser.selected, 0)
        self.assertIn("browser:filter:INSTALLED", result.events)
        texts = texts_of(mock)
        self.assertIn("Demo Trainer", texts)
        self.assertIn("Sample Decl Patch", texts)
        self.assertNotIn("Kerosene", texts)

        mock.handle(mm.InputFrame.of("R1"))  # AVAILABLE
        self.assertEqual(mock.browser.filter_name, "AVAILABLE")
        texts = texts_of(mock)
        self.assertIn("Kerosene", texts)
        self.assertIn("Homestead", texts)
        self.assertIn("Real Vehicles Pack", texts)
        self.assertNotIn("Demo Trainer", texts)

        mock.handle(mm.InputFrame.of("RIGHT"))  # UPDATES
        self.assertEqual(mock.browser.filter_name, "UPDATES")
        texts = texts_of(mock)
        self.assertIn("Sample Decl Patch", texts)
        self.assertNotIn("Demo Trainer", texts)
        self.assertNotIn("Kerosene", texts)
        mock.handle(mm.InputFrame.of("LEFT"))  # AVAILABLE again
        self.assertEqual(mock.browser.filter_name, "AVAILABLE")

        result = mock.handle(mm.InputFrame.of("ACCEPT"))
        self.assertTrue(result.changed)
        self.assertEqual(result.events, ("browser:detail:kerosene",))
        self.assertEqual(mock.browser.mode, "detail")
        texts = texts_of(mock)
        for token in (
            "MOD DETAIL", "ACCEPT: INSTALL", "AUTHOR: ACDevkit", "KIND: vimod",
            "STATE: AVAILABLE", "VERSION: 0.15.0-alpha", "RUNTIME: vimodloader",
        ):
            self.assertIn(token, texts)
        self.assertTrue(any(t.startswith("SOURCE:") for t in texts))
        self.assertTrue(any("VIModLoader runtime" in t for t in texts))
        self.assertFalse(any(t.startswith("NEEDS:") for t in texts))
        self.assertTrue(all(t.isascii() for t in texts))

        result = mock.handle(mm.InputFrame.of("BACK"))
        self.assertEqual(result.events, ("browser:back:list",))
        self.assertEqual(mock.browser.mode, "list")
        self.assertTrue(mock.browser.open)
        result = mock.handle(mm.InputFrame.of("BACK"))
        self.assertEqual(result.events, ("browser:close",))
        self.assertFalse(mock.browser.open)
        self.assertTrue(mock.is_open)

    def test_browser_actions_progress_error_empty_and_safe_mode(self) -> None:
        mock = open_browser()
        mock.handle(mm.InputFrame.of("ACCEPT"))  # open Kerosene details
        result = mock.handle(mm.InputFrame.of("ACCEPT"))  # install
        self.assertIn("browser:install:kerosene", result.events)
        kerosene = mock.browser_selected_entry()
        assert kerosene is not None
        self.assertEqual((kerosene.state, kerosene.installed_version), ("installed", "0.15.0-alpha"))
        self.assertEqual(mock.browser.progress, 1.0)
        self.assertEqual(mock.browser.status, "Installed Kerosene 0.15.0-alpha")
        self.assertEqual(mock.state.last_action_result, "Installed Kerosene 0.15.0-alpha")
        self.assertEqual(mock.state.last_action_item, "browser:kerosene")
        self.assertIn("browser:kerosene: Installed Kerosene 0.15.0-alpha", mock.state.action_log[-1])
        texts = texts_of(mock)
        self.assertTrue(any(t.startswith("100%  Installed Kerosene 0.15.0") for t in texts))
        self.assertIn("ACCEPT: REMOVE", texts)

        # Intermediate progress is rendered with a percentage and label.
        mock.browser.progress = 0.5
        mock.browser.status = "Downloading Kerosene"
        texts = texts_of(mock)
        self.assertIn("50%  Downloading Kerosene", texts)

        # Installed entries can be removed.
        result = mock.handle(mm.InputFrame.of("ACCEPT"))
        self.assertIn("browser:remove:kerosene", result.events)
        self.assertEqual((kerosene.state, kerosene.installed_version), ("available", ""))
        self.assertEqual(mock.browser.status, "Removed Kerosene")
        self.assertIn("ACCEPT: INSTALL", texts_of(mock))

        # Updates run from the INSTALLED filter and keep the new version.
        mock.handle(mm.InputFrame.of("BACK"))  # list
        mock.handle(mm.InputFrame.of("RIGHT"))  # INSTALLED filter
        self.assertEqual(mock.browser.filter_name, "INSTALLED")
        mock.handle(mm.InputFrame.of("DOWN"))  # Sample Decl Patch
        mock.handle(mm.InputFrame.of("ACCEPT"))  # details
        result = mock.handle(mm.InputFrame.of("ACCEPT"))  # update
        self.assertIn("browser:update:sample-decl-patch", result.events)
        patch = mock.browser_selected_entry()
        assert patch is not None
        self.assertEqual((patch.state, patch.installed_version), ("installed", "1.1.0"))
        self.assertEqual(mock.browser.status, "Updated Sample Decl Patch 1.0.0 -> 1.1.0")

        # The Real Vehicles Pack installs like every other catalog entry.
        mock.handle(mm.InputFrame.of("BACK"))  # list (INSTALLED filter)
        mock.handle(mm.InputFrame.of("LEFT"))  # ALL filter
        self.assertEqual(mock.browser.filter_name, "ALL")
        mock.handle(mm.InputFrame.of("DOWN"))  # Homestead
        mock.handle(mm.InputFrame.of("DOWN"))  # Real Vehicles Pack
        self.assertEqual(mock.browser.selected, 2)
        result = mock.handle(mm.InputFrame.of("ACCEPT"))  # details
        self.assertEqual(result.events, ("browser:detail:real-vehicles-pack",))
        texts = texts_of(mock)
        for token in (
            "AUTHOR: Politohh", "KIND: vehicle_pack", "STATE: AVAILABLE",
            "VERSION: 1.0.0-wip", "RUNTIME: vimodloader", "ACCEPT: INSTALL",
        ):
            self.assertIn(token, texts)
        self.assertTrue(any("Auto-converted" in t for t in texts))
        result = mock.handle(mm.InputFrame.of("ACCEPT"))  # install
        self.assertIn("browser:install:real-vehicles-pack", result.events)
        vehicles = mock.browser_selected_entry()
        assert vehicles is not None
        self.assertEqual(vehicles.id, "real-vehicles-pack")
        self.assertEqual((vehicles.state, vehicles.installed_version),
                         ("installed", "1.0.0-wip"))
        self.assertEqual(mock.browser.status, "Installed Real Vehicles Pack 1.0.0-wip")
        self.assertEqual(mock.browser.progress, 1.0)
        self.assertEqual(mock.browser.error, "")
        texts = texts_of(mock)
        self.assertTrue(any(t.startswith("100%  Installed Real Vehicles Pack") for t in texts))
        self.assertIn("ACCEPT: REMOVE", texts)

        # Empty catalog and empty filter result render clear empty states.
        mock.browser.catalog.clear()
        mock.browser.filter_name = "ALL"
        mock.browser.mode = "list"
        mock.browser.error = ""
        mock.browser.progress = None
        mock.browser.status = ""
        mock.browser.selected = 0
        texts = texts_of(mock)
        self.assertIn("NO MODS MATCH FILTER", texts)
        self.assertIn("NO SELECTION", texts)
        result = mock.handle(mm.InputFrame.of("ACCEPT"))
        self.assertEqual(result.events, ("browser:empty:noop",))
        self.assertEqual(mock.browser.mode, "list")
        self.assertIn("browser:empty:noop", mock.handle(mm.InputFrame.of("DOWN")).events)

        # Safe mode blocks installs and shows the safe-mode badge.
        safe = open_browser(mm.MenuState(safe_mode=True, loaded_mods=["x"], active_packs=["p"]))
        texts = texts_of(safe)
        self.assertIn("SAFE MODE", texts)
        self.assertIn("FLAN MOD MENU", texts)
        safe.handle(mm.InputFrame.of("ACCEPT"))  # details
        result = safe.handle(mm.InputFrame.of("ACCEPT"))  # blocked
        self.assertIn("browser:blocked:safe-mode", result.events)
        self.assertEqual(safe.browser.error, "Safe mode: installs are off")
        self.assertEqual(safe.browser_selected_entry().state, "available")
        self.assertIn("ERROR: Safe mode: installs are off", texts_of(safe))

    def test_browser_fixture_and_catalog_validation(self) -> None:
        fixture = ROOT / "tests" / "menu" / "mod_catalog_sample.json"
        entries = mm.load_mod_catalog(fixture)
        self.assertEqual(entries, mm.default_mod_catalog())
        self.assertEqual([e.state for e in entries],
                         ["available", "available", "available", "installed", "update"])
        self.assertEqual([e.runtime for e in entries],
                         ["vimodloader", "vimodloader", "vimodloader", "rs-loader", "rs-loader"])
        self.assertTrue(all(e.requires == "" for e in entries))
        self.assertEqual([e.kind for e in entries],
                         ["vimod", "vimod", "vehicle_pack", "decl", "decl"])
        mock = mm.RSMenuMock(mm.MenuState(), catalog=entries)
        mock.handle(mm.InputFrame.of("L1", "R3"))
        select_in_page(mock, "mods-browse")
        mock.handle(mm.InputFrame.of("ACCEPT"))
        self.assertTrue(mock.browser.open)
        self.assertIn("Kerosene", texts_of(mock))
        self.assertEqual(mm.format_size(12251134), "11.7 MB")
        self.assertEqual(mm.format_size(99134086), "94.5 MB")
        self.assertEqual(mm.format_size(3710220096), "3.46 GB")
        self.assertEqual(mm.format_size(2048), "2 KB")
        self.assertEqual(mm.format_size(12), "12 B")
        defaulted = mm.ModCatalogEntry(id="x", name="X", author="A", version="1",
                                       kind="decl", size_bytes=1)
        self.assertEqual((defaulted.runtime, defaulted.requires), ("rs-loader", ""))
        with self.assertRaises(ValueError):
            mm.ModCatalogEntry(id="x", name="X", author="A", version="1",
                               kind="decl", size_bytes=1, state="bogus")
        with self.assertRaises(ValueError):
            mm.ModCatalogEntry(id="x", name="X", author="A", version="1",
                               kind="decl", size_bytes=1, runtime="")
        with tempfile.TemporaryDirectory() as tmp:
            bad = pathlib.Path(tmp) / "bad.json"
            bad.write_text(json.dumps({"mods": [{"id": "x", "name": "X", "author": "A",
                                                  "version": "1", "kind": "decl", "size_bytes": 1,
                                                  "state": "bogus"}]}), encoding="utf-8")
            with self.assertRaises(ValueError):
                mm.load_mod_catalog(bad)
            bad.write_text("{\"mods\": \"not-a-list\"}", encoding="utf-8")
            with self.assertRaises(ValueError):
                mm.load_mod_catalog(bad)
            empty = pathlib.Path(tmp) / "empty.json"
            empty.write_text("[]", encoding="utf-8")
            self.assertEqual(mm.load_mod_catalog(empty), [])
            needs = pathlib.Path(tmp) / "needs.json"
            needs.write_text(json.dumps({"mods": [{
                "id": "vi-emotes", "name": "VI Emotes", "author": "skicarver522",
                "version": "2.0.1", "kind": "vimod", "size_bytes": 4096,
                "state": "available", "runtime": "vimodloader", "requires": "VISE 1.1.0",
                "summary": "Luau and native emote package that needs the VISE runtime installed too.",
                "source": "github:skicarver522/VI-Emotes",
            }]}), encoding="utf-8")
            loaded = mm.load_mod_catalog(needs)
            self.assertEqual((loaded[0].runtime, loaded[0].requires),
                             ("vimodloader", "VISE 1.1.0"))
        # NEEDS is shown when set; detail text stays above the action button.
        entry = mm.ModCatalogEntry(
            id="vi-emotes", name="VI Emotes", author="skicarver522",
            version="2.0.1", kind="vimod", size_bytes=4096, state="available",
            runtime="vimodloader", requires="VISE 1.1.0",
            summary="Luau and native emote package that needs the VISE runtime installed too.",
            source="github:skicarver522/VI-Emotes",
        )
        need_mock = mm.RSMenuMock(mm.MenuState(), catalog=[entry])
        need_mock.handle(mm.InputFrame.of("L1", "R3"))
        select_in_page(need_mock, "mods-browse")
        need_mock.handle(mm.InputFrame.of("ACCEPT"))
        need_mock.handle(mm.InputFrame.of("ACCEPT"))  # details
        texts = texts_of(need_mock)
        for token in ("RUNTIME: vimodloader", "NEEDS: VISE 1.1.0", "ACCEPT: INSTALL"):
            self.assertIn(token, texts)
        self.assertTrue(any("Luau and native emote" in t for t in texts))
        canvas = mm.render_menu(need_mock)
        detail_text_y = [cmd[2] for cmd in canvas.commands
                         if cmd[0] == "text" and cmd[1] == 562 and cmd[2] < 402]
        self.assertTrue(detail_text_y)
        self.assertLessEqual(max(detail_text_y) + 14, 402)

    def test_browser_cli_preview_png(self) -> None:
        script = ROOT / "menu" / "rs_menu_mock.py"
        preview = ROOT / "build" / "menu_mock" / "rs_mod_browser.png"
        proc = subprocess.run(
            [sys.executable, str(script), "--scenario", "browser", "--png", str(preview)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        summary = json.loads(proc.stdout)
        self.assertEqual(summary["scenario"], "browser")
        self.assertEqual(summary["tab"], "Mods")
        self.assertEqual(summary["breadcrumb"], "Mods")
        self.assertEqual(summary["browser"],
                         {"open": True, "mode": "list", "filter": "ALL", "selected": 0})
        self.assertEqual((summary["width"], summary["height"]), (960, 540))
        self.assertEqual(len(summary["frame_sha256"]), 64)
        self.assertEqual(summary["png"], str(preview))
        self.assertTrue(preview.exists())
        data = preview.read_bytes()
        self.assertEqual(data[:8], b"\x89PNG\r\n\x1a\n")
        self.assertEqual(struct.unpack(">II", data[16:24]), (960, 540))
        self.assertGreater(len(data), 2000)


class RenderAndCliTests(unittest.TestCase):
    def test_draw_list_and_frame_are_deterministic(self) -> None:
        mock = mm.build_scenario("demo")
        c1 = mm.render_menu(mock)
        c2 = mm.render_menu(mock)
        self.assertEqual(c1.commands, c2.commands)
        self.assertEqual(c1.frame_sha256(), c2.frame_sha256())
        self.assertEqual(c1.commands_sha256(), c2.commands_sha256())
        self.assertEqual(c1.png_bytes(), c2.png_bytes())
        # A fresh model with the same state produces identical output.
        c3 = mm.render_menu(mm.build_scenario("demo"))
        self.assertEqual(c1.commands, c3.commands)
        self.assertEqual(c1.frame_sha256(), c3.frame_sha256())
        # A different tab produces a different frame and draw list.
        mock2 = mm.build_scenario("demo")
        mock2.handle(mm.InputFrame.of("L1"))  # Status/Logs -> Settings
        c4 = mm.render_menu(mock2)
        self.assertNotEqual(c4.frame_sha256(), c1.frame_sha256())
        self.assertNotEqual(c4.commands, c1.commands)
        # The frame list contains only JSON-safe primitives.
        for cmd in c1.commands:
            self.assertIn(cmd[0], {"fill_rect", "outline_rect", "line", "text"})
            if cmd[0] == "text":
                self.assertTrue(cmd[3].isascii())
                self.assertIn(cmd[5], (1, 2, 3))

    def test_png_structure_and_pixels(self) -> None:
        canvas = mm.render_menu(mm.build_scenario("trainer"))
        png = canvas.png_bytes()
        self.assertEqual(png[:8], b"\x89PNG\r\n\x1a\n")
        pos = 8
        chunks: list[tuple[bytes, bytes]] = []
        while pos < len(png):
            length = struct.unpack(">I", png[pos:pos + 4])[0]
            tag = png[pos + 4:pos + 8]
            data = png[pos + 8:pos + 8 + length]
            crc = struct.unpack(">I", png[pos + 8 + length:pos + 12 + length])[0]
            self.assertEqual(crc, zlib.crc32(tag + data) & 0xFFFFFFFF)
            chunks.append((tag, data))
            pos += 12 + length
        self.assertEqual(pos, len(png))
        self.assertEqual(chunks[0][0], b"IHDR")
        self.assertEqual(chunks[-1][0], b"IEND")
        width, height, depth, color_type, comp, filt, interlace = struct.unpack(">IIBBBBB", chunks[0][1])
        self.assertEqual((width, height, depth, color_type, comp, filt, interlace), (960, 540, 8, 2, 0, 0, 0))
        idat = b"".join(data for tag, data in chunks if tag == b"IDAT")
        raw = zlib.decompress(idat)
        stride = width * 3
        self.assertEqual(len(raw), height * (stride + 1))
        self.assertEqual(set(raw[::stride + 1]), {0})  # all rows use filter 0
        rgb = canvas.rgb_bytes()
        self.assertEqual(len(rgb), width * height * 3)
        for y in (0, 1, 100, 270, 539):
            row = raw[y * (stride + 1) + 1:(y + 1) * (stride + 1)]
            self.assertEqual(row, rgb[y * stride:(y + 1) * stride], y)
        # The PNG is non-trivial (many colors, not a blank frame).
        self.assertGreater(len(set(canvas.rgb_bytes())), 8)

    def test_font_covers_printable_ascii(self) -> None:
        for code in range(32, 127):
            ch = chr(code)
            rows = mm.glyph_rows(ch)
            self.assertEqual(len(rows), 7, ch)
            for row in rows:
                self.assertGreaterEqual(row, 0, ch)
                self.assertLess(row, 32, ch)
        self.assertEqual(mm.glyph_rows("a"), mm.glyph_rows("A"))
        self.assertEqual(mm.glyph_rows("z"), mm.glyph_rows("Z"))
        block = mm.glyph_block("A", 2, "#FFFFFF")
        self.assertEqual(len(block), 14)
        self.assertTrue(all(len(row) == 10 * 3 for row in block))
        self.assertEqual(mm.text_width("", 2), 0)
        self.assertEqual(mm.text_width("AB", 2), 22)
        self.assertEqual(mm.text_width("A", 3), 15)
        self.assertEqual(mm.fit_text("SHORT", 2, 300), "SHORT")
        clipped = mm.fit_text("A VERY LONG LABEL THAT DOES NOT FIT", 2, 100)
        self.assertTrue(clipped.endswith(".."))
        self.assertLessEqual(mm.text_width(clipped, 2), 100)

    def test_cli_scenarios_write_valid_png(self) -> None:
        script = ROOT / "menu" / "rs_menu_mock.py"
        expected = {"demo": "Status/Logs", "safe-mode": "Mods", "assets": "Assets", "trainer": "Trainer"}
        for scenario, tab in expected.items():
            with tempfile.TemporaryDirectory() as tmp:
                png = pathlib.Path(tmp) / "frames" / f"{scenario}.png"
                proc = subprocess.run(
                    [sys.executable, str(script), "--scenario", scenario, "--png", str(png)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, (scenario, proc.stderr))
                summary = json.loads(proc.stdout)
                self.assertEqual(summary["scenario"], scenario)
                self.assertEqual(summary["tab"], tab)
                self.assertEqual((summary["width"], summary["height"]), (960, 540))
                self.assertEqual(summary["open"], True)
                self.assertEqual(len(summary["frame_sha256"]), 64)
                self.assertEqual(summary["png"], str(png))
                self.assertTrue(png.exists())
                data = png.read_bytes()
                self.assertEqual(data[:8], b"\x89PNG\r\n\x1a\n")
                self.assertEqual(struct.unpack(">II", data[16:24]), (960, 540))

    def test_cli_rejects_unknown_scenario(self) -> None:
        script = ROOT / "menu" / "rs_menu_mock.py"
        proc = subprocess.run(
            [sys.executable, str(script), "--scenario", "not-a-scenario"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("invalid choice", proc.stderr)


if __name__ == "__main__":
    unittest.main()
