#include "game.hpp"

#include "fake_gfx.hpp"
#include "fake_natives.hpp"

#include "core/play.hpp"
#include "core/view.hpp"
#include "ol/feature.hpp"
#include "ol/game.hpp"

#include <cstring>
#include <string>

namespace ol::test {

State game;

namespace {

SharedBlock shared;

uint64_t readClock() {
    return game.clock;
}

void showHelpBox(void *manager, const char *text) {
    if (manager == game.helpManager) {
        game.help = text;
        game.helpCalls++;
    }
    if (game.onHelp) {
        game.onHelp();
    }
}

/* Whether the cursor is on the row with this label. */
bool isSelected(const char *label) {
    static View view;
    if (!copyView(view) || !view.menuOpen) {
        return false;
    }
    for (int32_t i = 0; i < view.rowCount; i++) {
        if (view.rows[i].selected) {
            return std::strcmp(view.rows[i].label, label) == 0;
        }
    }
    return false;
}

void putOffsets() {
    for (uint64_t &offset : game.host.offsets) {
        offset = unknownOffset;
    }
    put(natives::playerHandle, fake::playerHandle);
    put(natives::entityPosition, fake::entityPosition);
    put(addresses::entityObject, fake::entityObject);
    put(values::entityKind, fake::kindField);
    put(values::entityForward, fake::forwardField);
    put(natives::textureLoaded, fake::textureLoaded);
    put(natives::drawTexture, fake::drawTexture);
    put(addresses::textureRequest, fake::requestTexture);
    put(addresses::textureRelease, fake::releaseTexture);
    put(
        natives::frameCount,
        +[](NativeContext *context) { context->result[0].u = static_cast<uint32_t>(game.frameIndex); });
    put(addresses::frameIndex, &game.frameIndex);
    put(addresses::frameDrawn, &game.frameIndex);
    put(addresses::drawLists, fake::drawLists);
    put(addresses::playerPed, &game.player);
    put(addresses::loading, &game.loading);
    put(addresses::focus, &game.focus);
    put(addresses::warp, &game.warp);
    put(addresses::showHelp, showHelpBox);
    put(addresses::helpManager, &game.helpManager);
    put(addresses::helpEnabled, &game.helpEnabled);
    put(addresses::blurRequests, &game.blurRequests);
    put(addresses::blurSize, game.blurSize);
    put(addresses::pausedA, &game.pauseSigns[0]);
    put(addresses::pausedB, &game.pauseSigns[1]);
    put(addresses::pausedC, &game.pauseSigns[2]);
    put(addresses::pausedD, &game.pauseSigns[3]);
    put(addresses::pausedE, &game.pauseSigns[4]);
    put(addresses::inventoryLock, &game.lockDepth);
    put(
        addresses::lockEnter, +[](uintptr_t lock) {
            game.isLockWrong = game.isLockWrong || lock != reinterpret_cast<uintptr_t>(&game.lockDepth);
            game.lockDepth++;
            game.locks++;
        });
    put(
        addresses::lockLeave, +[](uintptr_t lock) {
            game.isLockWrong = game.isLockWrong || lock != reinterpret_cast<uintptr_t>(&game.lockDepth) || game.lockDepth <= 0;
            game.lockDepth--;
        });
}

} // namespace

void putRest(const OffsetId *needs) {
    for (; needs->index != 0; needs++) {
        if (!needs->isKnown()) {
            put(*needs, +[](NativeContext * /*context*/) {});
        }
    }
}

void startWithoutHud(const char *settings) {
    delete game.hud;
    game = {};
    game.player = &game;
    game.helpManager = &game;
    fake::reset();
    shared = {};
    shared.magic = SharedBlock::expectedMagic;

#ifdef OL_BASE_TEST
    /* The base tests check the base layouts. The console menu tests check the new default Interaction Menu. */
    std::string baseSettings = "menu_style=0\n";
    if (settings) {
        baseSettings += settings;
    }
    settings = baseSettings.c_str();
#endif

    Host &host = game.host;
    putOffsets();
    host.clock = readClock;
    host.gameVersion = "01.003.001";
    host.gameTitle = "PPSA01547";
    host.settings = settings;
    host.settingsLength = settings ? std::strlen(settings) : 0;
    host.shared = &shared;
    installFakeGfx(host);

    startCore(&host);
    while (!isInPlay()) {
        updatePlay();
    }
}

void start(const char *settings) {
    startWithoutHud(settings);
    game.hud = new FakeMovie(FakeMovie::hudPath, 10);
    game.isHudVisible = true;
    game.hud->render(FakeMovie::readyRenders);
}

uint32_t frame(uint32_t buttons) {
    const uint32_t saves = shared.settingsSequence;
    const PadAnswer answer = ol_core_pad(buttons, 0, 0, game.rightStick.x, game.rightStick.y);
    game.seenStick = {
        .x = static_cast<int8_t>(answer.rightX - 128),
        .y = static_cast<int8_t>(answer.rightY - 128),
    };
    game.frameIndex++;
    shared.cpuTemperature = game.cpuTemperature;
    shared.chipTemperature = game.chipTemperature;
    shared.fanSpeed = game.fanSpeed;
    fake::drawList().count = 0;
    ol_core_tick();
    if (game.isHudVisible) {
        game.hud->render(1);
    }
    if (shared.settingsSequence != saves) {
        game.saved.assign(shared.settings, shared.settingsLength);
        game.saves++;
    }
    return answer.flipped;
}

uint32_t frame(uint32_t buttons, const Stick &rightStick) {
    const Stick before = game.rightStick;
    game.rightStick = rightStick;
    const uint32_t hidden = frame(buttons);
    game.rightStick = before;
    return hidden;
}

void frames(int32_t count) {
    for (int32_t i = 0; i < count; i++) {
        frame();
    }
}

void press(uint32_t buttons) {
    frame(buttons);
    frame();
}

void openMenu() {
    frame();
    press(openCombo);
}

namespace {

/* Whether the menu is open and shows the page with this title. */
bool isAtTitle(const char *title) {
    static View view;
    return copyView(view) && view.menuOpen && std::strcmp(view.title, title) == 0;
}

bool isMenuShown() {
    static View view;
    return copyView(view) && view.menuOpen;
}

/* Presses Circle until the first page shows. Never presses Circle on the first page. */
void backToFirstPage() {
    for (int32_t i = 0; i < 16 && isMenuShown() && !isAtTitle(menuDefinition.firstPage.title); i++) {
        press(buttons::circle);
    }
}

} // namespace

bool atFirstPage() {
    return isAtTitle(menuDefinition.firstPage.title);
}

bool select(const char *label) {
    constexpr int32_t mostRowsOnAPage = 500;
    for (int32_t i = 0; i < mostRowsOnAPage; i++) {
        if (isSelected(label)) {
            return true;
        }
        press(buttons::padDown);
    }
    return false;
}

/* Chooses a row on the current page. When the row is not there, goes back to the first page and
 * looks in the RetailStack tabs (Trainer, Settings), so the upstream tests keep working after
 * the upstream pages moved under those tabs. */
bool choose(const char *label) {
    if (!isMenuShown()) {
        return false;
    }
    if (select(label)) {
        press(buttons::cross);
        return true;
    }
    backToFirstPage();
    if (!atFirstPage()) {
        return false;
    }
    if (select(label)) {
        press(buttons::cross);
        return true;
    }
    const char *wanted = label;
    if (std::strcmp(label, "Misc Menu") == 0) {
        wanted = "Misc"; /* row label under Trainer; the page title stays "Misc Menu" */
    } else if (std::strcmp(label, "Settings Menu") == 0) {
        wanted = "Settings"; /* row under the Settings tab; the page title stays "Settings Menu" */
    }
    for (const char *tab : {"Trainer", "Settings"}) {
        if (!select(tab)) {
            continue;
        }
        press(buttons::cross);
        if (select(wanted)) {
            press(buttons::cross);
            return true;
        }
        press(buttons::circle);
        if (!atFirstPage()) {
            return false;
        }
    }
    return false;
}

bool shows(const char *text) {
    return fakeGfx.text.find(text) != std::string::npos;
}

} // namespace ol::test
