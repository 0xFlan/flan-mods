/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Loader-side helpers for installing converted rs-pcmod/1 images into the
 * game and describing them to the freestanding guest.
 *
 * The scanner and validation helpers are pure C++ so the host tests exercise
 * the same code as the loader. Nothing here writes to a process or executes
 * image code.
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "pcm_layout.hpp"
#include "rs_pcmod_plan.hpp"
#include "rs_pcmods_guest_block.h"

namespace rs {

constexpr uint64_t kPcModsGuestMaxImageBytes = 256ull * 1024ull * 1024ull;

/* One canonical guest import, with its function RVA inside the core image. */
struct PcModGuestImport {
    std::string key;
    uint64_t rva = 0;
};

/* Bounded copy of the guest import descriptor table. `valid` is true only
 * after a complete, unique and well-formed table was read. */
struct PcModGuestImportTable {
    bool valid = false;
    uint32_t count = 0;
    PcModGuestImport entries[RS_PCMODS_GUEST_MAX_IMPORTS];
};

/* Finds the unique RsPcModsGuestImports table in a core image relocated at
 * address 0 and checks every entry. Fails closed on a missing table, a
 * malformed table, duplicate keys (including kernel32/kernelbase aliases), or
 * more than one magic match. */
bool parsePcModGuestImports(std::span<const uint8_t> core_image, PcModGuestImportTable &out);

/* Resolves a "dll!function" key with the same ASCII case rules and
 * kernel32/kernelbase alias as the guest. */
bool pcModGuestImportLookup(const PcModGuestImportTable &table, const char *key, uint64_t *rva);
bool pcModGuestImportSupported(const PcModGuestImportTable &table, const char *key);

/* Builds "<staged_dir>/<id>.pcm" after checking the id with the same rules
 * as the planner (2..32 chars, lowercase letter/digit first, then lowercase
 * letter/digit/underscore/dot/dash). No path component can escape. */
bool pcModsStagedPackagePath(const std::string &staged_dir, const std::string &id, std::string &out);

/* Rounds image.image_size up to page_size and checks the per-image and 32-bit
 * layout bounds. Returns false for an invalid image size or page size. */
bool pcModsImageAllocationSize(const pcm::PcmImage &image, uint32_t page_size, uint64_t max_bytes,
                               uint64_t *out_size);

/* Checks that protection runs start at 0, are contiguous, cover exactly the
 * allocation, are page aligned, and are read-only, read-write, or
 * read-execute. Write+execute and execute-only are refused. */
bool pcModsValidProtectionRuns(const std::vector<pcm::PcmProtectionRun> &runs, uint64_t allocation_size,
                               uint64_t image_size, uint32_t page_size);

/* Initializes a valid empty guest block. */
bool pcModsGuestBlockInit(RsPcModsGuestBlock &block);

/* Adds one image descriptor after bounds, alignment and overlap checks. */
bool pcModsGuestBlockAddImage(RsPcModsGuestBlock &block, uint32_t mod_index, uint64_t base, uint64_t size,
                              uint32_t entry_rva, bool run_entry);

/* Copies the guest block into its mapped-region byte form. */
bool pcModsGuestBlockBytes(const RsPcModsGuestBlock &block, std::vector<uint8_t> &out);

/* ---- Installer ----------------------------------------------------------- */

/* Game-memory, package and protection operations used by the installer. The
 * loader supplies the real game implementations; host tests supply fakes.
 * `allocate` must set `room_clean` false when the temporary code room or pad
 * slot was not fully restored. `is_taken` is true when game pages may exist
 * even though `base` is zero; such pages still count against the cap. */
struct PcModInstallOps {
    void *ctx = nullptr;
    bool (*read_package)(void *ctx, const std::string &id, std::vector<uint8_t> &out,
                         std::string &error) = nullptr;
    bool (*allocate)(void *ctx, uint64_t size, uint64_t *base, bool *room_clean,
                     bool *is_taken) = nullptr;
    bool (*write)(void *ctx, uint64_t base, std::span<const uint8_t> bytes) = nullptr;
    bool (*protect)(void *ctx, uint64_t base, uint64_t size, uint32_t protection) = nullptr;
    void (*log)(void *ctx, const char *text) = nullptr;
};

enum PcModInstallOutcomeState : uint32_t {
    PcModInstallOutcomeNotAttempted = 0, /* plan state was not READY */
    PcModInstallOutcomeInstalled = 1,
    PcModInstallOutcomeFailed = 2,
};

/* One plan mod's real install outcome.  `reason` is non-empty for failures. */
struct PcModInstallOutcome {
    uint32_t state = PcModInstallOutcomeNotAttempted;
    uint32_t installed_images = 0;
    std::string reason;
};

struct PcModInstallResult {
    uint64_t allocated_bytes = 0; /* all allocations, including failed packages */
    uint32_t installed_mods = 0;
    uint32_t installed_images = 0;
    bool fatal = false; /* room or pad slot was not clean; stop before fills */
    std::vector<PcModInstallOutcome> outcomes; /* one per pcPlan.mods entry, aligned by index */
};

/* Installs every READY mod in `pcPlan` into simulation memory through `ops`.
 * Every successful allocation counts against the memory cap, even when a
 * later image or descriptor in the same package fails. A dirty room or pad
 * slot stops immediately with fatal=true and return false, so the caller can
 * return before fillMemory or setSlots. Failed packages stay out of `block`.
 * Returns false on invalid arguments or a fatal memory-room state. */
bool installPcModImages(const PcModPlan &pcPlan, uint64_t coreRegion,
                        const PcModGuestImportTable &guestImports, RsPcModsGuestBlock &block,
                        const PcModInstallOps &ops, PcModInstallResult &result);

/* Builds the block that the menu reads after install.  It uses the plan's
 * metadata and the real install outcomes: READY mods become INSTALLED or
 * INSTALL_FAILED, and plan-blocked mods keep their non-READY blocked state.
 * Returns an empty vector when outcomes do not align with the plan or the
 * result block is not valid. */
std::vector<uint8_t> buildPcModsResultBlock(const PcModPlan &pcPlan, const PcModInstallResult &result);

} // namespace rs
