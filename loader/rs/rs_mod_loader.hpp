/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * RetailStack loader-side mod discovery and block builder.
 *
 * The loader is the only process with file access.  It scans
 * /data/rs/mods/<id>.json, strictly validates each rs-mod-decl/1 document
 * and appends it to one bounded RsModsBlock byte image for the mapped core
 * region.  A bad mod is skipped as a whole and logged; the block contains
 * only validated mods.
 *
 * Pure C++/POSIX/STL, no olbase dependency, so host tests can run it.
 */
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace rs {

struct ModsLoad {
    std::vector<uint8_t> block; /* valid RsModsBlock header, 472 bytes minimum */
    uint32_t loaded = 0;        /* mods present in the block */
    uint32_t skipped = 0;       /* candidate files not loaded */
    uint32_t found = 0;         /* candidate *.json files seen */
    uint32_t flags = 0;         /* RS_MODS_FLAG_* in the block header */
    std::vector<std::string> notes; /* short reasons, bounded */
};

/* A valid empty block: header + RS_MODS_MAX reserved mod record slots. */
std::vector<uint8_t> emptyModsBlock(bool safeMode);

/* Scans `dir` (without trailing slash) and returns the block plus counts.
 * Never throws; a missing directory is an empty result with a note.
 * With safeMode, the block carries RS_MODS_FLAG_SAFE_MODE and nothing loads. */
ModsLoad loadMods(const std::string &dir, bool safeMode);

} // namespace rs
