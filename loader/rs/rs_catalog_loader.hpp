/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * RetailStack loader-side browser catalog discovery and block builder.
 *
 * The loader is the only process with file access.  It reads catalog JSON
 * files in catalog_dir (rs-modbrowser-catalog/2), detects installed and
 * queued state for every mod kind, and builds one bounded RsCatalogBlock
 * byte image for the mapped core region.  It never executes or modifies mods.
 *
 * Pure C++/POSIX/STL, no olbase dependency, so host tests can run it.
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace rs {

struct CatalogLoad {
    std::vector<uint8_t> block;     /* valid RsCatalogBlock header, 2072 bytes min */
    uint32_t entries = 0;           /* entries present in the block */
    uint32_t skipped = 0;           /* invalid or duplicate entries skipped */
    uint32_t catalogs = 0;          /* valid catalog files read */
    std::vector<std::string> ids;   /* accepted entry ids, in block order */
    std::vector<std::string> notes; /* short reasons, bounded */
};

/* One queued entry whose state the loader can update in the mapped block. */
struct CatalogStateChange {
    uint32_t index = 0;
    uint32_t previous_state = 0;
    uint32_t state = 0;
};

/* A valid empty block: header + RS_CATALOG_MAX reserved entry slots. */
std::vector<uint8_t> emptyCatalogBlock(bool safeMode);

/* Reads *.json catalog files in `catalog_dir` (sorted, max 16 files, each
 * max 512 KiB), detects state against `staged_dir`, `mods_dir` and
 * `mailbox_dir`, and returns the block.  Missing directories are not errors.
 * Never throws. */
CatalogLoad loadCatalog(const std::string &catalog_dir, const std::string &staged_dir,
                        const std::string &mods_dir, const std::string &mailbox_dir,
                        bool safeMode);

/* Rechecks queued entries in a built catalog block against the files on the
 * console.  Appends state changes without modifying `block`: a queued entry
 * becomes INSTALLED/UPDATE when its files or installed stamp exist, or
 * AVAILABLE when its stage marker is gone.  Returns the number of changes. */
uint32_t checkQueuedCatalogUpdates(const uint8_t *block, size_t size,
                                   const std::string &staged_dir,
                                   const std::string &mods_dir,
                                   const std::string &mailbox_dir,
                                   std::vector<CatalogStateChange> &changes);

/* Updates one entry state inside a built catalog block copy. */
bool setCatalogEntryState(std::vector<uint8_t> &block, uint32_t index, uint32_t state);

/* Finds an entry by id and updates its state inside a built catalog block copy. */
bool setCatalogEntryStateById(std::vector<uint8_t> &block, const std::string &id, uint32_t state,
                              uint32_t &index);

} // namespace rs
