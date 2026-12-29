#include "check.hpp"
#include "fake_natives.hpp"
#include "game.hpp"
#include "recorded.hpp"

#include "weapons/weapons.hpp"

#include "ol/ol.hpp"

#include <cstring>
#include <vector>

using namespace ol;

namespace {

using Shooting = test::Recorded<menu::natives::pedShooting>;
using PedExplosion = test::Recorded<natives::pedExplosion>;

struct Blast {
    uint32_t frame;
    Vec3 position;
    uint32_t kind;
};

std::vector<Blast> blasts;
Vec3 hitPosition;
Vec3 cameraForward;

void rayResult(NativeContext *context) {
    int32_t hit = 1;
    std::memcpy(context->args[1].p, &hit, sizeof hit);
    std::memcpy(context->args[2].p, &hitPosition, sizeof(Vec3));
    context->result[0].u = 2; /* the ray is done */
}

void blast(NativeContext *context) {
    Blast record = {.frame = static_cast<uint32_t>(test::game.frameIndex), .position = {}, .kind = 0};
    std::memcpy(&record.position, context->args, sizeof(Vec3));
    record.kind = static_cast<uint32_t>(context->args[2].u);
    blasts.push_back(record);
}

void begin(const char *settings = nullptr, bool registerNatives = true) {
    blasts.clear();
    hitPosition = fake::playerPosition + Vec3{.y = 20.0F};
    cameraForward = {.y = 1.0F};
    test::start(settings);
    test::putRest(needs<shotNeeds, cameraRayNeeds, menu::natives::pedShooting, natives::explosion>);
    if (!registerNatives) {
        test::remove(menu::natives::pedShooting);
        return;
    }
    Shooting::use();
    Shooting::result = 0;
    PedExplosion::use();
    test::put(
        natives::cameraPosition,
        +[](NativeContext *context) { std::memcpy(context->result, &fake::playerPosition, sizeof(Vec3)); });
    test::put(addresses::cameraForward, &cameraForward);
    test::put(natives::rayResult, rayResult);
    test::put(natives::explosion, blast);
}

void openWeapons(const char *settings = nullptr, bool registerNatives = true) {
    begin(settings, registerNatives);
    test::openMenu();
    CHECK(test::choose("Weapons"));
}

void chooseExplosiveShots() {
    CHECK(test::select("Explosive shots"));
    test::press(buttons::padRight);
    CHECK(test::shows("Grenade"));
}

void fire(int32_t frames) {
    for (int32_t i = 0; i < frames; i++) {
        test::frame(buttons::r2);
    }
}

} // namespace

TEST(explosiveShotsKeepFiringWithAnAutomaticGun) {
    openWeapons();
    chooseExplosiveShots();
    Shooting::result = 1;
    test::frames(10);
    CHECK_EQUAL(blasts.size(), 0U); /* not while the menu is open */

    test::press(test::openCombo);
    blasts.clear();
    fire(12);
    CHECK(blasts.size() >= 2U); /* not only the first press of the trigger */
    for (size_t i = 1; i < blasts.size(); i++) {
        CHECK(blasts[i].frame - blasts[i - 1].frame >= 5U);
    }
    for (const Blast &record : blasts) {
        CHECK_EQUAL(record.kind, 0U); /* Grenade */
        CHECK(record.position.y > fake::playerPosition.y + 8.0F);
    }
    CHECK_EQUAL(PedExplosion::count, 0); /* caused by nobody */
}

TEST(explosiveShotsStopWhenTheShootingStops) {
    openWeapons();
    chooseExplosiveShots();
    test::press(test::openCombo);
    blasts.clear();
    Shooting::result = 1;
    fire(12);
    const size_t afterFire = blasts.size();
    CHECK(afterFire >= 1U);

    Shooting::result = 0;
    fire(12);
    CHECK_EQUAL(blasts.size(), afterFire);

    Shooting::result = 1;
    fire(12);
    CHECK(blasts.size() > afterFire);
}

TEST(explosiveShotsStayAwayFromThePlayer) {
    openWeapons();
    chooseExplosiveShots();
    test::press(test::openCombo);
    blasts.clear();
    hitPosition = fake::playerPosition + Vec3{.y = 3.0F};
    Shooting::result = 1;
    fire(12);
    CHECK_EQUAL(blasts.size(), 0U);
}

TEST(explosiveShotsIgnoreAnUnknownChoice) {
    openWeapons("weapon_explosion=999\n");
    CHECK(test::shows("Off"));
    test::press(test::openCombo);
    blasts.clear();
    Shooting::result = 1;
    fire(12);
    CHECK_EQUAL(blasts.size(), 0U);
    CHECK_EQUAL(static_cast<int32_t>(chosenExplosion(999)), static_cast<int32_t>(ExplosionKind::Grenade));
}

TEST(explosiveShotsGoAwayWithoutTheShootingNative) {
    openWeapons(nullptr, false);
    CHECK(test::shows(">Unavailable<"));
    test::press(test::openCombo);
    fire(12);
    CHECK_EQUAL(blasts.size(), 0U);
}
