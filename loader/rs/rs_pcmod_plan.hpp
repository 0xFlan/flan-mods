/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * RetailStack loader-side PC-mod discovery, planning and hook-ownership
 * checks.
 *
 * This file is pure C++/POSIX/STL with no olbase, socket or game-memory
 * dependency, so host tests can exercise the exact decision code.  The
 * loader process scans installed .pcm package metadata, an optional loadout
 * file and the raw VIModLoader folder in read-only mode.  It never executes
 * mod code, converts raw files or writes to the game.
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "rs_pcmods_block.h"

namespace rs {

constexpr size_t kPcModsLoadoutMaxBytes = 4096;
constexpr size_t kPcModsMaxLoadoutEntries = 64;
constexpr size_t kPcModsMaxNotes = 32;
constexpr size_t kPcModsMaxRawEntries = 64;
constexpr uint64_t kPcModsPageSize = 16384ull;
constexpr uint64_t kPcModsDefaultMemoryCap = 256ull * 1024ull * 1024ull;
constexpr uint64_t kPcModsMaxPackageBytes = 8ull * 1024ull * 1024ull * 1024ull;

/* ---- Package metadata (read-only header + manifest subset) -------------- */

struct PcModImportInfo {
    std::string key;
    std::string group;
    bool covered = false;
};

struct PcModImageInfo {
    std::string name;
    uint32_t image_size = 0;
    bool loadable = false;
    std::vector<PcModImportInfo> imports;
};

struct PcModPackageInfo {
    std::string id;
    std::string name;
    std::vector<PcModImageInfo> images;
    uint32_t file_count = 0;
    bool has_vehicle_pack = false;
    bool has_script_or_plugin = false;
};

/* Reads a regular local .pcm file's header, bounded manifest and every image/
 * file blob.  It checks header fields, manifest CRC-32/SHA-256, JSON syntax,
 * the metadata this planner needs and streams every blob's SHA-256 in bounded
 * chunks.  Symlinks are refused.  A corrupt or truncated blob fails.  Never
 * throws. */
bool readPcModPackageMeta(const std::string &path, PcModPackageInfo &out, std::string &error);

/* ---- Loadout ------------------------------------------------------------- */

struct PcModLoadoutEntry {
    std::string id;
    bool on = false;
};

struct PcModLoadout {
    bool present = false; /* true when a loadout file exists and is used */
    std::vector<PcModLoadoutEntry> entries;
    std::vector<std::string> notes;
};

/* Parses `<id> on|off` lines (blank and '#' comment lines allowed, max
 * 4096 bytes).  `present` is set true by the parser.  Bad lines become
 * notes; duplicate ids keep the first value and add a note. */
PcModLoadout parsePcModsLoadout(const std::string &text);

/* Finds an id in the loadout.  Returns false when it is not listed. */
bool pcModLoadoutFind(const PcModLoadout &loadout, const std::string &id, bool *on);

/* ---- Raw VIModLoader folder detection (read-only) ------------------------ */

enum class PcModRawKind {
    Module,      /* .asi/.dll file or folder that contains one */
    VehiclePack, /* Real Vehicles Pack folder */
    Vise         /* VISE dependency folder */
};

struct PcModRawEntry {
    std::string name;
    PcModRawKind kind = PcModRawKind::Module;
};

const char *pcModRawKindName(PcModRawKind kind);

/* ---- Plan ---------------------------------------------------------------- */

struct PcModImportSupport {
    void *ctx = nullptr;
    bool (*is_supported)(void *ctx, const char *key) = nullptr;
};

struct PcModPlanOptions {
    std::string staged_dir;   /* local copy of /data/rs/staged */
    std::string loadout_path; /* local copy of /data/rs/pcmods/loadout.txt */
    std::string raw_dir;      /* local copy of /data/GTAVI-MODS */
    bool safe_mode = false;
    uint64_t memory_cap_bytes = kPcModsDefaultMemoryCap;
    PcModImportSupport imports;
};

struct PcModPlanMod {
    std::string id;
    std::string name;
    std::string version; /* from <id>.installed, empty when absent/invalid */
    uint32_t state = RS_PCMODS_STATE_READY;
    std::string reason;
    uint64_t memory_bytes = 0; /* page-rounded sum of image sizes */
    uint64_t package_bytes = 0;
    uint32_t image_count = 0;
    uint32_t file_count = 0;
};

struct PcModPlan {
    std::vector<PcModPlanMod> mods; /* sorted by id, deterministic */
    std::vector<PcModRawEntry> raw; /* sorted by name */
    PcModLoadout loadout;
    std::vector<std::string> notes;
    bool safe_mode = false;
    bool raw_files_found = false;
    uint64_t memory_cap_bytes = 0;
    uint64_t ready_memory_bytes = 0;
};

/* Scans options.staged_dir for *.pcm (sorted, max 16), parses metadata,
 * applies options.loadout_path, the import-support callback and the memory
 * cap, then scans options.raw_dir read-only.  Missing directories are not
 * errors.  A missing loadout means every valid package is on; a present
 * loadout must list an id as `on` to load it.  Import support defaults to
 * unsupported (fail closed).  Never throws. */
PcModPlan buildPcModPlan(const PcModPlanOptions &options);

/* Builds a deterministic RsPcModsBlock byte image (1048..32768 bytes). */
std::vector<uint8_t> buildPcModsBlock(const PcModPlan &plan);

/* ---- Single-owner hook checks ------------------------------------------- */

enum class HookCheckResult {
    Ok,
    InvalidInput,
    VimodloaderRunning,
    PadSlotMismatch,
    RenderSlotMismatch,
    ImageSlotMismatch
};

struct HookSnapshot {
    uint64_t pad_slot = 0;
    uint64_t pad_expected = 0;
    uint64_t render_slot = 0;
    uint64_t render_expected = 0;
    uint64_t image_slot = 0;
    uint64_t image_expected = 0;
    bool vimodloader_port_busy = false;
};

/* Fail closed: a busy VIModLoader port is refused first, then zero/missing
 * values, then any slot that does not hold its expected routine. */
HookCheckResult checkHookOwnership(const HookSnapshot &snapshot);
const char *hookCheckReason(HookCheckResult result);
inline bool hookCheckOk(HookCheckResult result) { return result == HookCheckResult::Ok; }

} // namespace rs
