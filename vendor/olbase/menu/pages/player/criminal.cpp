#include "player/criminal.hpp"

#include "common/common.hpp"

using namespace ol;

namespace {

constexpr int32_t people = 2;
constexpr uint32_t keys[people] = {0x257e5bacu, 0x2fe5af54u}; /* Jason, Lucia */
constexpr const char *whoNames[people] = {"Jason", "Lucia"};
constexpr const char *profileNames[] = {"Professional", "Hardened", "Violent", "Psycho", "Irredeemable", nullptr};
constexpr int32_t normalTiers = 4;
constexpr int32_t irredeemable = 4;
constexpr int32_t irredeemableCondition = 3;
constexpr float tierScores[normalTiers] = {0.0F, -26.0F, -56.0F, -85.0F};
constexpr int32_t tierLevels[normalTiers] = {7, 5, 4, 2};
constexpr float minScore = -100.0F;
constexpr float maxScore = 10.0F;
constexpr float lockSlack = 0.5F;

constexpr FloatRange scoreRange = {.min = minScore, .max = maxScore, .step = 1.0F, .initial = 0.0F, .decimals = 0};

bool keepsJason;
bool keepsLucia;
bool holding[people];
float heldScores[people];
int32_t heldConditions[people];
int32_t picks[people];
float scoreValues[people];

constexpr auto criminalNeeds = listOf<menu::natives::temperamentGetScore, menu::natives::temperamentSetScore,
                                     menu::natives::temperamentGetProfile, menu::natives::temperamentGetCondition,
                                     menu::natives::temperamentSetCondition>;

bool &keepOf(int32_t who) {
    return who == 0 ? keepsJason : keepsLucia;
}

/* NaN fails both of these comparisons. */
bool isUsableScore(float score) {
    return score >= -1000.0F && score <= 1000.0F;
}

int32_t tierFrom(float score, int32_t condition, int32_t profile) {
    if (condition == irredeemableCondition) {
        return irredeemable;
    }
    switch (profile) {
    case tierLevels[0]:
        return 0;
    case tierLevels[1]:
        return 1;
    case tierLevels[2]:
        return 2;
    case tierLevels[3]:
        return 3;
    default:
        break;
    }
    if (score > -11.0F) {
        return 0;
    }
    if (score > -41.0F) {
        return 1;
    }
    if (score > -71.0F) {
        return 2;
    }
    return 3;
}

int32_t tierForScore(float score) {
    if (score > -11.0F) {
        return 0;
    }
    if (score > -41.0F) {
        return 1;
    }
    if (score > -71.0F) {
        return 2;
    }
    return 3;
}

struct Live {
    bool valid = false;
    float score = 0.0F;
    int32_t condition = 0;
    int32_t tier = 0;
};

Live read(int32_t who) {
    if (!areKnown(needs<criminalNeeds>)) {
        return {};
    }
    const float score = menu::natives::temperamentGetScore.call<float>(keys[who]);
    const int32_t condition = menu::natives::temperamentGetCondition.call<int32_t>(keys[who]);
    const int32_t profile = menu::natives::temperamentGetProfile.call<int32_t>(keys[who]);
    if (!isUsableScore(score)) {
        return {};
    }
    return {.valid = true, .score = score, .condition = condition, .tier = tierFrom(score, condition, profile)};
}

template <int32_t who> void writeProfile(TextWriter &out) {
    const Live live = read(who);
    if (!live.valid) {
        out.append("-");
        return;
    }
    out.append(profileNames[live.tier]);
}

template <int32_t who> void writeScore(TextWriter &out) {
    const Live live = read(who);
    if (!live.valid) {
        out.append("-");
        return;
    }
    out.appendFixed(live.score, 0);
}

void rememberLocked(int32_t who, float score, int32_t condition) {
    if (!keepOf(who)) {
        return;
    }
    holding[who] = true;
    heldScores[who] = clamp(score, minScore, maxScore);
    heldConditions[who] = condition == irredeemableCondition ? irredeemableCondition : 0;
}

/* What the game has now, for the rows that pick a value. */
void look() {
    for (int32_t who = 0; who < people; who++) {
        const Live live = read(who);
        if (!live.valid) {
            picks[who] = 0;
            scoreValues[who] = 0.0F;
            continue;
        }
        picks[who] = live.tier;
        scoreValues[who] = clamp(live.score, minScore, maxScore);
    }
}

void open(const Page & /*page*/) {
    look();
}

template <int32_t who> void profileChanged() {
    if (!areKnown(needs<criminalNeeds>)) {
        showHelp("This game does not have the criminal profile.");
        return;
    }
    const int32_t pick = clamp(picks[who], 0, irredeemable);
    static char text[80];
    if (pick == irredeemable) {
        menu::natives::temperamentSetCondition.call(keys[who], irredeemableCondition);
        rememberLocked(who, minScore, irredeemableCondition);
        TextWriter(text).append(whoNames[who], " is Irredeemable now.");
    } else {
        menu::natives::temperamentSetCondition.call(keys[who], 0);
        menu::natives::temperamentSetScore.call(keys[who], tierScores[pick]);
        rememberLocked(who, tierScores[pick], 0);
        TextWriter(text).append(whoNames[who], " is ", profileNames[pick], " now.");
    }
    showHelp(text);
    look();
}

template <int32_t who> void scoreChanged() {
    if (!areKnown(needs<criminalNeeds>)) {
        showHelp("This game does not have the criminal profile.");
        return;
    }
    float wanted = scoreValues[who];
    if (!(wanted >= minScore)) {
        wanted = minScore;
    }
    if (wanted > maxScore) {
        wanted = maxScore;
    }
    menu::natives::temperamentSetCondition.call(keys[who], 0);
    menu::natives::temperamentSetScore.call(keys[who], wanted);
    rememberLocked(who, wanted, 0);
    static char text[80];
    TextWriter(text).append(whoNames[who], " score is ").appendFixed(wanted, 0).append(" now.");
    showHelp(text);
    look();
}

template <int32_t who> void lockChanged() {
    holding[who] = false;
}

/* Puts the profile and score back when the story lowers them. */
void frame() {
    constexpr uint32_t often = 30; /* frames */
    if (!isEvery(often) || !areKnown(needs<criminalNeeds>)) {
        return;
    }
    for (int32_t who = 0; who < people; who++) {
        if (!keepOf(who)) {
            holding[who] = false;
            continue;
        }
        const Live live = read(who);
        if (!live.valid) {
            continue;
        }
        if (!holding[who]) {
            holding[who] = true;
            heldScores[who] = clamp(live.score, minScore, maxScore);
            heldConditions[who] = live.condition == irredeemableCondition ? irredeemableCondition : 0;
            continue;
        }
        if (heldConditions[who] == irredeemableCondition) {
            if (live.condition != irredeemableCondition) {
                menu::natives::temperamentSetCondition.call(keys[who], irredeemableCondition);
            }
            continue;
        }
        const float difference = live.score - heldScores[who];
        const bool drifted = difference >= lockSlack || difference <= -lockSlack;
        const bool wrongCondition = live.condition != 0;
        if (wrongCondition || drifted || live.tier != tierForScore(heldScores[who])) {
            if (wrongCondition) {
                menu::natives::temperamentSetCondition.call(keys[who], 0);
            }
            menu::natives::temperamentSetScore.call(keys[who], heldScores[who]);
        }
    }
}

constexpr Setting settings[] = {
    {"player_keep_jason_profile", keepsJason, false},
    {"player_keep_lucia_profile", keepsLucia, false},
};

constexpr Item items[] = {
    Section("Jason"),
    Info("Jason profile", writeProfile<0>).icon(icons::skull).needs(needs<criminalNeeds>),
    Info("Jason score", writeScore<0>).needs(needs<criminalNeeds>),
    Choice("Set Jason profile", picks[0], profileNames)
        .about("Press Cross to use it. Irredeemable is below Psycho.")
        .onConfirm(profileChanged<0>)
        .needs(needs<criminalNeeds>),
    Number("Set Jason score", scoreValues[0], scoreRange)
        .about("Press Cross to use it. From -100 to 10.")
        .onConfirm(scoreChanged<0>)
        .needs(needs<criminalNeeds>),
    Toggle("Keep Jason profile", keepsJason)
        .about("Sets the profile and score back when the story lowers them.")
        .onChange(lockChanged<0>)
        .needs(needs<criminalNeeds>),
    Section("Lucia"),
    Info("Lucia profile", writeProfile<1>).icon(icons::skull).needs(needs<criminalNeeds>),
    Info("Lucia score", writeScore<1>).needs(needs<criminalNeeds>),
    Choice("Set Lucia profile", picks[1], profileNames)
        .about("Press Cross to use it. Irredeemable is below Psycho.")
        .onConfirm(profileChanged<1>)
        .needs(needs<criminalNeeds>),
    Number("Set Lucia score", scoreValues[1], scoreRange)
        .about("Press Cross to use it. From -100 to 10.")
        .onConfirm(scoreChanged<1>)
        .needs(needs<criminalNeeds>),
    Toggle("Keep Lucia profile", keepsLucia)
        .about("Sets the profile and score back when the story lowers them.")
        .onChange(lockChanged<1>)
        .needs(needs<criminalNeeds>),
};

} // namespace

const Feature criminalFeature = {.settings = settings, .frame = frame};

const Page criminalPage = {.title = "Criminal profile", .items = items, .opened = open, .hasFixedRows = true};
