/*
 * RetailStack (RS) PC Mods page.
 *
 * Reads only the loader-built RsPcModsBlock through Host. After install, the
 * loader rebuilds the block with real install states and
 * RS_PCMODS_FLAG_INSTALL_RESULT. The page rejects a plan-only block and never
 * shows READY. No file I/O, no allocation, no raw game memory and no new host
 * calls.
 */
#include "rs_pcmods_page.hpp"

#include "core/host.hpp"
#include "ol/ol.hpp"
#include "rs_api.h"
#include "rs_pcmods_block.h"

using namespace ol;

namespace {

constexpr uint32_t kSummaryRows = 5u;
constexpr uint32_t kMaxItems = kSummaryRows + RS_PCMODS_MAX + 2u;

Item page_items[kMaxItems];
const RsPcModsBlock *page_block = nullptr;
uint32_t page_count = 0;
uint32_t page_flags = 0;
bool page_valid = false;

const Host *pcHost() { return ol::host(); }

bool hostSafeMode() {
    const Host *host = pcHost();
    return host != nullptr && (host->rsHostFlags & RS_HOST_FLAG_SAFE_MODE) != 0u;
}

bool planSafeMode() {
    return page_valid && (page_flags & RS_PCMODS_FLAG_SAFE_MODE) != 0u;
}

bool safeMode() { return hostSafeMode() || planSafeMode(); }

bool readBlock(const Host *host, const RsPcModsBlock *&block, uint32_t &count, uint32_t &flags) {
    block = nullptr;
    count = 0;
    flags = 0;
    if (!host || !host->rsPcMods) {
        return false;
    }
    if (host->rsPcModsSize < RS_PCMODS_BLOCK_MIN_BYTES ||
        host->rsPcModsSize > RS_PCMODS_BLOCK_MAX_BYTES || host->rsPcModsCount > RS_PCMODS_MAX) {
        return false;
    }
    const auto *candidate = static_cast<const RsPcModsBlock *>(host->rsPcMods);
    const uint32_t size = static_cast<uint32_t>(host->rsPcModsSize);
    if (!rs_pcmods_result_valid(candidate, size) || candidate->mod_count != host->rsPcModsCount) {
        return false;
    }
    block = candidate;
    count = candidate->mod_count;
    flags = candidate->flags;
    return true;
}

const char *stateText(uint32_t state) {
    switch (state) {
    case RS_PCMODS_STATE_READY:
        return "install status unavailable";
    case RS_PCMODS_STATE_OFF:
        return "not installed - off";
    case RS_PCMODS_STATE_SAFE_MODE:
        return "not installed - safe mode";
    case RS_PCMODS_STATE_NOT_IN_LOADOUT:
        return "not installed - not in loadout";
    case RS_PCMODS_STATE_VEHICLE_PACK_UNSUPPORTED:
        return "not installed - vehicle pack not supported";
    case RS_PCMODS_STATE_NEEDS_VISE:
        return "not installed - needs VISE";
    case RS_PCMODS_STATE_IMPORT_UNSUPPORTED:
        return "not installed - needs unsupported import";
    case RS_PCMODS_STATE_OVER_MEMORY:
        return "not installed - over memory limit";
    case RS_PCMODS_STATE_NOT_LOADABLE:
        return "not installed - not loadable";
    case RS_PCMODS_STATE_NO_IMAGE:
        return "not installed - no image";
    case RS_PCMODS_STATE_MALFORMED:
        return "not installed - invalid package";
    case RS_PCMODS_STATE_INSTALLED:
        return "installed";
    case RS_PCMODS_STATE_INSTALL_FAILED:
        return "install failed";
    default:
        return "unknown state";
    }
}

void appendSizeMb(TextWriter &out, uint64_t bytes) {
    constexpr uint64_t mib = 1ULL << 20;
    uint64_t whole = bytes / mib;
    const uint64_t rest = bytes % mib;
    uint64_t tenth = (rest * 10ULL + (mib / 2ULL)) / mib;
    if (tenth >= 10ULL) {
        whole += 1ULL;
        tenth = 0;
    }
    out.append(whole).append('.').append(static_cast<uint32_t>(tenth)).append(" MB");
}

void writeInvalidBlock(TextWriter &out) { out.append("install status unavailable (invalid block)"); }
void writeNoMods(TextWriter &out) { out.append("No PC mods installed"); }
void writeRawNote(TextWriter &out) { out.append("Raw PC files need host conversion"); }
void writeSource(TextWriter &out) { out.append("/data/rs/staged"); }

void writeAutoLoad(TextWriter &out) {
    if (safeMode()) {
        out.append("off - safe mode");
        return;
    }
    out.append("on");
}

void writeSafeMode(TextWriter &out) {
    out.append("host ", hostSafeMode() ? "on" : "off", ", plan ", planSafeMode() ? "on" : "off");
}

void writeRawFiles(TextWriter &out) {
    out.append(page_valid && (page_flags & RS_PCMODS_FLAG_RAW_FILES) != 0u ? "need host conversion" : "none");
}

struct PcModCounts {
    uint32_t installed = 0;
    uint32_t failed = 0;
    uint32_t notInstalled = 0;
};

PcModCounts countMods(const RsPcModsBlock *block, uint32_t count) {
    PcModCounts counts;
    if (block == nullptr) {
        return counts;
    }
    for (uint32_t i = 0; i < count; i++) {
        const RsPcModsRecord *rec = rs_pcmods_record(block, i);
        if (!rec) {
            continue;
        }
        if (rec->state == RS_PCMODS_STATE_INSTALLED) {
            counts.installed++;
        } else if (rec->state == RS_PCMODS_STATE_INSTALL_FAILED) {
            counts.failed++;
        } else {
            counts.notInstalled++;
        }
    }
    return counts;
}

void writeInstallState(TextWriter &out) {
    if (!page_valid) {
        out.append("unavailable");
        return;
    }
    if (page_count == 0u) {
        out.append("no mods");
        return;
    }
    const PcModCounts counts = countMods(page_block, page_count);
    out.append(counts.installed, " installed");
    if (counts.failed > 0u) {
        out.append(", ", counts.failed, " failed");
    }
    if (counts.notInstalled > 0u) {
        out.append(", ", counts.notInstalled, " not installed");
    }
}

template <uint32_t I> void writeModAt(TextWriter &out) {
    if (!page_valid || I >= page_count) {
        return;
    }
    const RsPcModsRecord *rec = rs_pcmods_record(page_block, I);
    if (!rec) {
        return;
    }
    const char *version = rs_pcmods_string(page_block, rec->version_off);
    const char *reason = rs_pcmods_string(page_block, rec->reason_off);
    bool wrote = false;
    if (version[0] != '\0') {
        out.append('v', version);
        wrote = true;
    }
    if (wrote) {
        out.append(" - ");
    }
    out.append(stateText(rec->state), " - ");
    appendSizeMb(out, rec->image_bytes);
    if (reason[0] != '\0') {
        out.append(" - ", reason);
    }
}

Item::WriteText modWriter(uint32_t index) {
    switch (index) {
#define RS_PCMOD_CASE(N) \
    case N:              \
        return &writeModAt<N>;
        RS_PCMOD_CASE(0) RS_PCMOD_CASE(1) RS_PCMOD_CASE(2) RS_PCMOD_CASE(3)
        RS_PCMOD_CASE(4) RS_PCMOD_CASE(5) RS_PCMOD_CASE(6) RS_PCMOD_CASE(7)
        RS_PCMOD_CASE(8) RS_PCMOD_CASE(9) RS_PCMOD_CASE(10) RS_PCMOD_CASE(11)
        RS_PCMOD_CASE(12) RS_PCMOD_CASE(13) RS_PCMOD_CASE(14) RS_PCMOD_CASE(15)
#undef RS_PCMOD_CASE
    default:
        return nullptr;
    }
}

void openPcMods(const Page & /*page*/) {
    page_valid = false;
    page_block = nullptr;
    page_count = 0;
    page_flags = 0;

    const RsPcModsBlock *block = nullptr;
    uint32_t count = 0;
    uint32_t flags = 0;
    if (!readBlock(pcHost(), block, count, flags)) {
        page_items[0] = Info("PC mods", writeInvalidBlock);
        pcModsPage.items = {page_items, 1};
        return;
    }

    page_valid = true;
    page_block = block;
    page_count = count;
    page_flags = flags;

    uint32_t row = 0;
    page_items[row++] = Info("Auto-load", writeAutoLoad).icon(icons::backpack);
    page_items[row++] = Info("Safe mode", writeSafeMode);
    page_items[row++] = Info("Raw PC files", writeRawFiles);
    page_items[row++] = Info("Install", writeInstallState);
    page_items[row++] = Info("Source", writeSource);

    for (uint32_t i = 0; i < count && row < kMaxItems; i++) {
        const RsPcModsRecord *rec = rs_pcmods_record(block, i);
        if (!rec) {
            continue;
        }
        const char *id = rs_pcmods_string(block, rec->id_off);
        const char *name = rs_pcmods_string(block, rec->name_off);
        const char *label = name[0] != '\0' ? name : (id[0] != '\0' ? id : "PC mod");
        page_items[row++] = Info(label, modWriter(i)).icon(icons::backpack);
    }

    if (count == 0u) {
        page_items[row++] = Info("Mods", writeNoMods);
        if ((flags & RS_PCMODS_FLAG_RAW_FILES) != 0u && row < kMaxItems) {
            page_items[row++] = Info("Raw files", writeRawNote);
        }
    }
    pcModsPage.items = {page_items, static_cast<int32_t>(row)};
}

} // namespace

void writePcModsStatus(TextWriter &out) {
    const RsPcModsBlock *block = nullptr;
    uint32_t count = 0;
    uint32_t flags = 0;
    if (!readBlock(pcHost(), block, count, flags)) {
        out.append("install status unavailable");
        return;
    }
    if (hostSafeMode() || (flags & RS_PCMODS_FLAG_SAFE_MODE) != 0u) {
        out.append("safe mode - off");
        return;
    }
    if (count == 0u) {
        out.append("no PC mods");
        return;
    }
    const PcModCounts counts = countMods(block, count);
    out.append(counts.installed, " installed / ", count, count == 1u ? " mod" : " mods");
    if (counts.failed > 0u) {
        out.append(", ", counts.failed, " failed");
    }
}

Page pcModsPage = {.title = "PC mods", .items = page_items, .opened = openPcMods};
