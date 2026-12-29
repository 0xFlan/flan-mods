/*
 * RetailStack (RS) console menu definition.
 *
 * This file replaces the upstream menu/main.cpp as the single ol::menuDefinition
 * in the core image. Upstream pages and features stay compiled and are linked
 * under the Trainer tab. Ours (MIT), built into rs_loader.elf (GPL-3.0 as a whole).
 */

#include "about/about.hpp"
#include "camera/camera.hpp"
#include "chaos/chaos.hpp"
#include "clothes/clothes.hpp"
#include "common/common.hpp"
#include "fitness/fitness.hpp"
#include "items/items.hpp"
#include "misc/frame_rate.hpp"
#include "misc/misc.hpp"
#include "money/money.hpp"
#include "people/people.hpp"
#include "player/criminal.hpp"
#include "player/moves.hpp"
#include "player/player.hpp"
#include "radio/radio_page.hpp"
#include "settings/settings.hpp"
#include "teleport/teleport.hpp"
#include "teleport/unlock.hpp"
#include "vehicle/garage.hpp"
#include "vehicle/vehicle.hpp"
#include "weapons/recoil.hpp"
#include "weapons/weapons.hpp"
#include "world/secrets.hpp"
#include "world/snow.hpp"
#include "world/world.hpp"

#include "ol/ol.hpp"
#include "ol_build.hpp"

#include "core/host.hpp"
#include "rs_api.h"
#include "rs_mods_block.h"
#include "rs_mods_page.hpp"
#include "rs_pcmods_page.hpp"

using namespace ol;

namespace {

/* The upstream features that hold switches, used by "Turn everything off". */
const Feature *const switches[] = {
    &playerFeature, &weaponsFeature, &vehicleFeature, &worldFeature, &chaosFeature, &fitnessFeature,
    &movesFeature,  &secretsFeature,  &aimbotFeature,  &recoilFeature, &snowFeature, &playerCameraFeature,
    &crashCameraFeature, &frameRateFeature, &criminalFeature,
};

void turnAllOff() {
    for (const Feature *const feature : switches) {
        turnOff(*feature);
    }
    stopFlying();
    moves::stop();
    resetCamera();
    snowfall = 0;
    showHelp("Flan Mod Menu: everything is off.");
}

const Host *rsHost() { return ol::host(); }

uint32_t rsModCount() {
    const Host *host = rsHost();
    return host ? host->rsModCount : 0;
}

bool rsSafeMode() {
    const Host *host = rsHost();
    return host != nullptr && (host->rsHostFlags & RS_HOST_FLAG_SAFE_MODE) != 0;
}

void writeModsStatus(TextWriter &out) {
    if (rsSafeMode()) {
        out.append("safe mode - mods off");
        return;
    }
    const uint32_t count = rsModCount();
    out.append(count, count == 1 ? " mod" : " mods");
}

void writeLogPath(TextWriter &out) { out.append(ol::files::log); }

constexpr Item assetsItems[] = {
    Info("L2/L3 archives", [](TextWriter &out) { out.append("unavailable in this session"); }).icon(icons::chest),
    Info("P-A recipes", [](TextWriter &out) { out.append("not loaded"); }),
    Info("Patch packs", [](TextWriter &out) { out.append("donor sources only"); }),
};
constexpr Page assetsPage = {.title = "Assets", .items = assetsItems};

constexpr Item trainerItems[] = {
    Section("Cheats and debug"),
    Submenu("Player", playerPage).icon(icons::person),
    Submenu("Fitness and relationship", fitnessPage).icon(icons::heart),
    Submenu("Weapons", weaponsPage).icon(icons::gun),
    Submenu("Items", itemsPage).icon(icons::backpack),
    Submenu("Clothes and looks", clothesPage).icon(icons::hanger),
    Submenu("Vehicles", vehiclePage).icon(icons::car),
    Submenu("Teleport", teleportPage).icon(icons::pin),
    Submenu("Money", moneyPage).icon(icons::moneyBox),
    Submenu("People", peoplePage).icon(icons::people),
    Submenu("World", worldPage).icon(icons::umbrella),
    Submenu("Camera", cameraMenuPage).icon(icons::cctv),
    Submenu("Chaos", chaosPage).icon(icons::bomb),
    Submenu("Quick wheel", quickWheelPage).icon(icons::joystick).about("Triangle on a row puts it on the wheel."),
    Submenu("Misc", miscPage).icon(icons::chest),
    Section("Actions"),
    Action("Turn everything off", turnAllOff).icon(icons::cross),
};
constexpr Page trainerPage = {.title = "Trainer", .items = trainerItems};

constexpr Item settingsItems[] = {
    Submenu("Settings", settingsPage).icon(icons::toolbox),
    Submenu("Layout", layoutPage).icon(icons::laptop),
    Submenu("About", aboutPage).icon(icons::starWrench),
};
constexpr Page rsSettingsPage = {.title = "Settings", .items = settingsItems};

constexpr Item statusItems[] = {
    Info("Menu", [](TextWriter &out) { out.append(version::menuName, " ", version::menu); }).icon(icons::star),
    Info("Build", [](TextWriter &out) { out.append(version::build); }),
    Info("Game", [](TextWriter &out) { out.append(gameVersion(), " / ", gameTitle()); }),
    Info("Phase", [](TextWriter &out) { out.append("A (data-slot hooks, no code writes)"); }),
    Info("Mods", writeModsStatus),
    Info("PC mods", writePcModsStatus).icon(icons::backpack),
    Info("Safe mode", [](TextWriter &out) { out.append(rsSafeMode() ? "on" : "off"); }),
    Info("Menu open", [](TextWriter &out) { out.append("L1 + R3"); }),
    Info("Log", writeLogPath),
    Section("Session"),
    Info("Hooks", [](TextWriter &out) { out.append("pad, render, image, sound (data slots)"); }),
};
constexpr Page statusPage = {.title = "Status / Logs", .items = statusItems};

constexpr Item rootItems[] = {
    Submenu("Mods", modsPage).icon(icons::backpack),
    Submenu("Assets", assetsPage).icon(icons::chest),
    Submenu("Trainer", trainerPage).icon(icons::crosshair),
    Submenu("Settings", rsSettingsPage).icon(icons::toolbox),
    Submenu("Status / Logs", statusPage).icon(icons::laptop),
};
constexpr Page rootPage = {.title = "Flan Mod Menu", .items = rootItems};

/* Every upstream feature stays registered so the existing pages keep working. */
const Feature *const features[] = {
    &playerFeature, &weaponsFeature, &vehicleFeature, &teleportFeature,   &moneyFeature,
    &peopleFeature, &worldFeature,   &chaosFeature,   &quickWheelFeature, &overlayFeature,
    &fitnessFeature, &itemsFeature,  &movesFeature,   &secretsFeature,
    &unlockFeature, &garageFeature, &radioFeature, &aimbotFeature, &recoilFeature, &snowFeature,
    &cameraFeature, &playerCameraFeature, &crashCameraFeature, &shakeFeature, &frameRateFeature,
    &criminalFeature,
};

} // namespace

const MenuDefinition ol::menuDefinition = {.firstPage = rootPage, .features = features};
