/* SPDX-License-Identifier: MIT */
/*
 * RetailStack (RS) — olbase PAL for rs_host.
 *
 * Every typed action goes through an existing olbase wrapper (Player,
 * Vehicle, World, showHelp).  Each action first checks that the wrapper's
 * offsets/natives are known for the running build; otherwise it returns
 * RS_E_UNSUPPORTED.  The PAL never takes an address, offset or pointer from
 * a mod and never adds a kernel or raw-memory primitive.
 */
#include "rs_pal.h"

#include "ol/ol.hpp"

using namespace ol;

namespace {

bool have(const OffsetId *list) {
    return areKnown(list);
}

bool valid_player(Player &player) {
    return static_cast<bool>(player);
}

rs_status player_heal_impl(int32_t amount) {
    constexpr auto required = needs<natives::playerHandle, Person::healthNeeds>;
    if (!have(required)) {
        return RS_E_UNSUPPORTED;
    }
    Player player = Player::current();
    if (!valid_player(player)) {
        return RS_E_NOTFOUND;
    }
    const int32_t health = player.health();
    const int32_t most = player.maxHealth();
    if (health <= 0 || most <= 0) {
        return RS_E_STATE;
    }
    int64_t next = static_cast<int64_t>(health) + static_cast<int64_t>(amount);
    if (next > most) {
        next = most;
    }
    player.setHealth(static_cast<int32_t>(next));
    return RS_OK;
}

rs_status player_set_wanted_impl(uint32_t level) {
    constexpr auto required = needs<natives::playerHandle, Player::wantedNeeds>;
    if (!have(required)) {
        return RS_E_UNSUPPORTED;
    }
    Player player = Player::current();
    if (!valid_player(player)) {
        return RS_E_NOTFOUND;
    }
    player.setWantedLevel(static_cast<int32_t>(level));
    return RS_OK;
}

rs_status player_set_invincible_impl(bool enabled) {
    constexpr auto required =
        needs<natives::playerHandle, Entity::invincibleNeeds, addresses::entityObject, values::entityKind>;
    if (!have(required)) {
        return RS_E_UNSUPPORTED;
    }
    Player player = Player::current();
    if (!valid_player(player)) {
        return RS_E_NOTFOUND;
    }
    player.setInvincible(enabled);
    return RS_OK;
}

rs_status player_get_position_impl(rs_vec3 *out) {
    constexpr auto required =
        needs<natives::playerHandle, natives::entityPosition, addresses::entityObject>;
    if (!have(required)) {
        return RS_E_UNSUPPORTED;
    }
    if (!out) {
        return RS_E_INVAL;
    }
    Player player = Player::current();
    if (!valid_player(player)) {
        return RS_E_NOTFOUND;
    }
    const Vec3 position = player.position();
    out->x = position.x;
    out->y = position.y;
    out->z = position.z;
    return RS_OK;
}

constexpr auto vehicleLookupNeeds =
    listOf<natives::playerHandle, natives::pedVehicle, addresses::entityObject>;

bool current_vehicle(Vehicle &vehicle) {
    Player player = Player::current();
    if (!valid_player(player)) {
        return false;
    }
    vehicle = player.lastVehicle();
    return static_cast<bool>(vehicle);
}

rs_status vehicle_repair_impl() {
    constexpr auto required = needs<vehicleLookupNeeds, Vehicle::repairNeeds>;
    if (!have(required)) {
        return RS_E_UNSUPPORTED;
    }
    Vehicle vehicle;
    if (!current_vehicle(vehicle)) {
        return RS_E_NOTFOUND;
    }
    vehicle.repair();
    return RS_OK;
}

rs_status vehicle_set_god_impl(bool enabled) {
    constexpr auto required =
        needs<vehicleLookupNeeds, Entity::invincibleNeeds, values::entityKind>;
    if (!have(required)) {
        return RS_E_UNSUPPORTED;
    }
    Vehicle vehicle;
    if (!current_vehicle(vehicle)) {
        return RS_E_NOTFOUND;
    }
    vehicle.setInvincible(enabled);
    return RS_OK;
}

rs_status vehicle_boost_impl() {
    constexpr auto required =
        needs<vehicleLookupNeeds, Entity::velocityNeeds, values::entityForward, values::entityRight>;
    if (!have(required)) {
        return RS_E_UNSUPPORTED;
    }
    Vehicle vehicle;
    if (!current_vehicle(vehicle)) {
        return RS_E_NOTFOUND;
    }
    constexpr float boost = 15.0F; /* metres per second, added along the nose */
    vehicle.setVelocity(vehicle.velocity() + (vehicle.forward() * boost));
    return RS_OK;
}

rs_status vehicle_remove_impl() {
    constexpr auto required = needs<vehicleLookupNeeds, Entity::removeNeeds>;
    if (!have(required)) {
        return RS_E_UNSUPPORTED;
    }
    Vehicle vehicle;
    if (!current_vehicle(vehicle)) {
        return RS_E_NOTFOUND;
    }
    return vehicle.remove() ? RS_OK : RS_E_STATE;
}

/* The game's weather table, in the same order as the World page. */
const Weather weathers[] = {
    Weather::Sunny,     Weather::Clear,        Weather::Clouds,    Weather::Overcast,
    Weather::DarkOvercast, Weather::Misty,     Weather::Fog,       Weather::Drizzle,
    Weather::Shower,    Weather::Rain,         Weather::Thunder,   Weather::Thunderstorm,
    Weather::Hurricane, Weather::Sandstorm,
};

rs_status world_set_weather_impl(uint32_t weather_id) {
    constexpr auto required = needs<World::weatherNeeds>;
    if (!have(required)) {
        return RS_E_UNSUPPORTED;
    }
    if (weather_id >= static_cast<uint32_t>(sizeof(weathers) / sizeof(weathers[0]))) {
        return RS_E_INVAL;
    }
    World::setWeather(weathers[weather_id], true);
    return RS_OK;
}

rs_status world_set_time_impl(uint32_t hour, uint32_t minute) {
    constexpr auto required = needs<World::timeNeeds>;
    if (!have(required)) {
        return RS_E_UNSUPPORTED;
    }
    World::setTime(TimeOfDay{.hour = static_cast<int32_t>(hour),
                             .minute = static_cast<int32_t>(minute)});
    return RS_OK;
}

rs_status world_freeze_time_impl(bool frozen) {
    constexpr auto required = needs<World::minuteNeeds>;
    if (!have(required)) {
        return RS_E_UNSUPPORTED;
    }
    World::setMinuteLength(frozen ? World::endlessMinute : World::normalMinute);
    return RS_OK;
}

rs_status world_notify_impl(const char *text) {
    constexpr auto required = needs<addresses::showHelp, addresses::helpManager, addresses::helpEnabled>;
    if (!have(required)) {
        return RS_E_UNSUPPORTED;
    }
    return showHelp(text) ? RS_OK : RS_E_STATE;
}

const RsPal olPal = {
    .player_heal = player_heal_impl,
    .player_set_wanted = player_set_wanted_impl,
    .player_set_invincible = player_set_invincible_impl,
    .player_get_position = player_get_position_impl,
    .vehicle_repair = vehicle_repair_impl,
    .vehicle_set_god = vehicle_set_god_impl,
    .vehicle_boost = vehicle_boost_impl,
    .vehicle_remove = vehicle_remove_impl,
    .world_set_weather = world_set_weather_impl,
    .world_set_time = world_set_time_impl,
    .world_freeze_time = world_freeze_time_impl,
    .world_notify = world_notify_impl,
    .weather_count = static_cast<uint32_t>(sizeof(weathers) / sizeof(weathers[0])),
};

} // namespace

extern "C" const RsPal *rs_pal_ol(void) {
    return &olPal;
}
