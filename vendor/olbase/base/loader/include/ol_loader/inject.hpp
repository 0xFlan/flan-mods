#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "ol_loader/game.hpp"

/* Puts the core into the game. */

namespace ol::loader {

enum class LoadResult : uint8_t {
    Loaded,
    NotTried,    /* the log says why; nothing was changed */
    Failed,      /* the log says where; everything is as before */
    LeftOver, /* some of it is still in the game */
};

struct LoadedMenu {
    LoadResult result = LoadResult::NotTried;
    uint64_t shared = 0; /* the SharedBlock */
    uint64_t catalog = 0; /* RsCatalogBlock in the core region */
    uint32_t catalogSize = 0;
    uint32_t catalogCount = 0;
    std::vector<uint8_t> catalogBlock; /* local copy for state refreshes */
    std::vector<std::string> catalogIds; /* accepted browser catalog ids */
};

/* While the game runs, and without attaching to it: lets the game's own thread ask for memory, copies the core there with
 * its host table and images, makes only its code executable, and points the game's controller, render and image slots at
 * it. The game's own code is not changed. If a step fails, the slots are as before; the new memory may stay. */
/* safeMode also skips every mod and marks the mods block with RS_MODS_FLAG_SAFE_MODE. */
LoadedMenu loadMenu(const Game &game, bool safeMode = false);

} // namespace ol::loader
