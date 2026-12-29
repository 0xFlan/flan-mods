#include "check.hpp"
#include "game.hpp"

#include "ol/ol.hpp"

#include <string>

using namespace ol;

namespace {

constexpr uint32_t jasonKey = 0x257e5bacu;

struct Criminal {
    float jasonScore = -26.0F;
    float luciaScore = -56.0F;
    int32_t jasonCondition = 0;
    int32_t luciaCondition = 0;
};

Criminal criminal;

float &scoreOf(uint32_t key) {
    return key == jasonKey ? criminal.jasonScore : criminal.luciaScore;
}

int32_t &conditionOf(uint32_t key) {
    return key == jasonKey ? criminal.jasonCondition : criminal.luciaCondition;
}

int32_t levelFor(float score) {
    if (score > -11.0F) {
        return 7;
    }
    if (score > -41.0F) {
        return 5;
    }
    if (score > -71.0F) {
        return 4;
    }
    return 2;
}

void useNatives() {
    test::put(
        menu::natives::temperamentGetScore,
        +[](NativeContext *context) { context->result[0].f = scoreOf(static_cast<uint32_t>(context->args[0].u)); });
    test::put(
        menu::natives::temperamentSetScore, +[](NativeContext *context) {
            scoreOf(static_cast<uint32_t>(context->args[0].u)) = context->args[1].f;
        });
    test::put(
        menu::natives::temperamentGetCondition,
        +[](NativeContext *context) { context->result[0].i = conditionOf(static_cast<uint32_t>(context->args[0].u)); });
    test::put(
        menu::natives::temperamentSetCondition, +[](NativeContext *context) {
            conditionOf(static_cast<uint32_t>(context->args[0].u)) = static_cast<int32_t>(context->args[1].i);
        });
    test::put(
        menu::natives::temperamentGetProfile, +[](NativeContext *context) {
            context->result[0].i = levelFor(scoreOf(static_cast<uint32_t>(context->args[0].u)));
        });
}

void begin(const char *settings = nullptr, bool registerNatives = true) {
    criminal = {};
    test::start(settings);
    if (registerNatives) {
        useNatives();
    }
}

void openCriminal(const char *settings = nullptr, bool registerNatives = true) {
    begin(settings, registerNatives);
    test::openMenu();
    CHECK(test::choose("Player"));
    CHECK(test::choose("Criminal profile"));
}

} // namespace

TEST(changesTheCriminalProfile) {
    openCriminal();
    CHECK(test::shows(">Hardened<"));
    CHECK(test::shows(">-26<"));
    CHECK(test::shows(">Violent<"));
    CHECK(test::shows(">-56<"));

    CHECK(test::select("Set Jason profile"));
    test::press(buttons::padLeft); /* Hardened -> Professional */
    test::press(buttons::cross);
    CHECK_EQUAL(criminal.jasonScore, 0.0F);
    CHECK_EQUAL(criminal.jasonCondition, 0);
    CHECK(test::shows(">Professional<"));

    CHECK(test::select("Set Lucia profile"));
    test::press(buttons::padRight); /* Violent -> Psycho */
    test::press(buttons::padRight); /* Psycho -> Irredeemable */
    test::press(buttons::cross);
    CHECK_EQUAL(criminal.luciaCondition, 3);
    CHECK(test::shows(">Irredeemable<"));

    CHECK(test::select("Set Lucia profile"));
    test::press(buttons::padLeft); /* Irredeemable -> Psycho */
    test::press(buttons::cross);
    CHECK_EQUAL(criminal.luciaCondition, 0);
    CHECK_EQUAL(criminal.luciaScore, -85.0F);
}

TEST(changesTheCriminalScore) {
    openCriminal();
    CHECK(test::select("Set Jason score"));
    test::press(buttons::padRight); /* -26 -> -25 */
    test::press(buttons::cross);
    CHECK_EQUAL(criminal.jasonScore, -25.0F);
    CHECK_EQUAL(criminal.jasonCondition, 0);
    CHECK(test::shows(">-25<"));

    criminal.luciaCondition = 3; /* Irredeemable becomes a normal profile again */
    CHECK(test::select("Set Lucia score"));
    test::press(buttons::padLeft); /* -56 -> -57 */
    test::press(buttons::cross);
    CHECK_EQUAL(criminal.luciaCondition, 0);
    CHECK_EQUAL(criminal.luciaScore, -57.0F);
}

TEST(keepsTheCriminalProfile) {
    openCriminal("player_keep_jason_profile=1\n");
    test::press(test::openCombo);
    test::frames(35);
    criminal.jasonScore = -56.0F; /* the story lowers it */
    test::frames(35);
    CHECK_EQUAL(criminal.jasonScore, -26.0F);
    CHECK_EQUAL(criminal.jasonCondition, 0);

    criminal.jasonCondition = 3; /* the story makes him Irredeemable */
    test::frames(35);
    CHECK_EQUAL(criminal.jasonCondition, 0);
    CHECK_EQUAL(criminal.jasonScore, -26.0F);

    criminal.luciaScore = 0.0F; /* not locked */
    test::frames(35);
    CHECK_EQUAL(criminal.luciaScore, 0.0F);
}

TEST(aLockFromTheMenuIsSavedAndKeepsTheProfile) {
    openCriminal();
    CHECK(test::choose("Keep Lucia profile"));
    test::press(test::openCombo);
    const std::string saved = test::game.saved;
    CHECK(saved.find("player_keep_lucia_profile=1") != std::string::npos);

    test::frames(35);
    criminal.luciaScore = -85.0F;
    test::frames(35);
    CHECK_EQUAL(criminal.luciaScore, -56.0F);

    begin(saved.c_str()); /* the game starts again */
    test::frames(70);
    criminal.jasonScore = -85.0F; /* Jason is not kept */
    criminal.luciaScore = -85.0F;
    test::frames(35);
    CHECK_EQUAL(criminal.jasonScore, -85.0F);
    CHECK_EQUAL(criminal.luciaScore, -56.0F);
}

TEST(applyingAProfileUpdatesTheLock) {
    openCriminal("player_keep_jason_profile=1\n");
    CHECK(test::select("Set Jason profile"));
    test::press(buttons::padRight); /* Hardened -> Violent */
    test::press(buttons::padRight); /* Violent -> Psycho */
    test::press(buttons::cross);
    CHECK_EQUAL(criminal.jasonScore, -85.0F);
    test::press(test::openCombo);
    test::frames(35);
    criminal.jasonScore = -26.0F;
    test::frames(35);
    CHECK_EQUAL(criminal.jasonScore, -85.0F);

    test::openMenu();
    CHECK(test::choose("Player"));
    CHECK(test::choose("Criminal profile"));
    CHECK(test::select("Set Jason profile"));
    test::press(buttons::padRight); /* Psycho -> Irredeemable */
    test::press(buttons::cross);
    CHECK_EQUAL(criminal.jasonCondition, 3);
    test::press(test::openCombo);
    test::frames(35);
    criminal.jasonCondition = 0;
    criminal.jasonScore = 0.0F;
    test::frames(35);
    CHECK_EQUAL(criminal.jasonCondition, 3);
}

TEST(withoutTheNativesTheCriminalPageIsUnavailable) {
    openCriminal(nullptr, false);
    CHECK(test::select("Set Jason profile"));
    CHECK(test::shows("Unavailable"));
    test::press(buttons::cross);
    CHECK_EQUAL(criminal.jasonScore, -26.0F);
}
