/*
 * RetailStack (RS) dynamic Mods pages for rs-mod-decl/1.
 *
 * Reads only the validated block shared by the loader and the typed rs_api
 * table.  No file I/O, no raw game memory, no new kernel calls.
 */
#include "rs_mods_page.hpp"

#include "rs_pcmods_page.hpp"

#include "core/host.hpp"
#include "ol/ol.hpp"
#include "rs_api.h"
#include "rs_decl.h"
#include "rs_browser.h"
#include "rs_host.h"
#include "rs_mods_block.h"

using namespace ol;

namespace {

constexpr uint32_t kMaxMods = RS_MODS_MAX;
constexpr uint32_t kMaxItems = RS_DECL_MAX_ITEMS;
constexpr uint32_t kMaxConfigs = RS_DECL_MAX_CONFIGS;
constexpr uint32_t kMaxChoices = RS_DECL_MAX_CHOICES;

struct RowContext {
    uint32_t mod = 0;
    uint32_t item = 0;
};

struct ModState {
    Item items[kMaxItems];
    RowContext rows[kMaxItems];
    bool toggle_value[kMaxItems] = {};
    int32_t int_value[kMaxItems] = {};
    float float_value[kMaxItems] = {};
    int32_t choice_value[kMaxItems] = {};
    IntRange int_range[kMaxItems] = {};
    FloatRange float_range[kMaxItems] = {};
    RsDeclConfigValue configs[kMaxConfigs] = {};
    const char *choice_names[kMaxConfigs][kMaxChoices + 1u] = {};
};

ModState states[kMaxMods];
Page mod_pages[kMaxMods];
char about_text[kMaxMods][112];
uint32_t active_page_mod = 0;
const RsModsBlock *state_block = nullptr;
bool state_ready = false;

Item top_items[kMaxMods + 10u];
Item mod_items_empty[1];

const Host *rsHost() { return ol::host(); }

uint32_t rsModCount() {
    const Host *host = rsHost();
    return host ? host->rsModCount : 0;
}

bool rsSafeMode() {
    const Host *host = rsHost();
    return host != nullptr && (host->rsHostFlags & RS_HOST_FLAG_SAFE_MODE) != 0;
}

void writeModsStatus(TextWriter &out) {
    if (rsSafeMode()) {
        out.append("safe mode - mods off");
        return;
    }
    const uint32_t count = rsModCount();
    out.append(count, count == 1 ? " mod" : " mods");
}

void writeSafeMode(TextWriter &out) { out.append(rsSafeMode() ? "on" : "off"); }
void writeLocation(TextWriter &out) { out.append("/data/rs/mods"); }
void writeFormat(TextWriter &out) { out.append("rs-mod-decl/1 JSON"); }
void writeScriptMods(TextWriter &out) { out.append("Luau/.rsmod not enabled in this build"); }
void writeNoMods(TextWriter &out) { out.append("No mods loaded"); }
void writeNoItems(TextWriter &out) { out.append("No items"); }

const char *str_at(const RsModsBlock *block, uint32_t off) {
    if (!block || off == 0u || off >= block->total_bytes) {
        return "";
    }
    const char *s = reinterpret_cast<const char *>(block) + off;
    /* The loader and the core both validated the NUL inside the block. */
    return s;
}

const RsDeclConfigRecord *config_at(const RsModsBlock *block, const RsDeclModRecord *mod,
                                    uint32_t index) {
    if (!block || !mod || index >= mod->config_count) {
        return nullptr;
    }
    const auto *base = reinterpret_cast<const uint8_t *>(block);
    return reinterpret_cast<const RsDeclConfigRecord *>(base + mod->config_off +
                                                        index * sizeof(RsDeclConfigRecord));
}

const RsDeclItemRecord *item_at(const RsModsBlock *block, const RsDeclModRecord *mod,
                                 uint32_t index) {
    if (!block || !mod || index >= mod->item_count) {
        return nullptr;
    }
    const auto *base = reinterpret_cast<const uint8_t *>(block);
    return reinterpret_cast<const RsDeclItemRecord *>(base + mod->item_off +
                                                      index * sizeof(RsDeclItemRecord));
}

void reset_state(const RsModsBlock *block) {
    state_block = block;
    state_ready = true;
    for (uint32_t m = 0; m < kMaxMods; m++) {
        states[m] = ModState{};
        mod_pages[m] = Page{};
        about_text[m][0] = '\0';
    }
    if (!block) {
        return;
    }
    for (uint32_t m = 0; m < block->mod_count && m < kMaxMods; m++) {
        const RsDeclModRecord *mod = rs_mods_mod_record(block, m);
        for (uint32_t c = 0; c < mod->config_count && c < kMaxConfigs; c++) {
            const RsDeclConfigRecord *cfg = config_at(block, mod, c);
            rs_decl_config_default(cfg, &states[m].configs[c]);
            if (cfg->type == RS_DECL_CFG_CHOICE) {
                for (uint32_t k = 0; k < cfg->choice_count && k < kMaxChoices; k++) {
                    const auto *base = reinterpret_cast<const uint8_t *>(block);
                    uint32_t off = 0;
                    for (uint32_t b = 0; b < 4; b++) {
                        off |= static_cast<uint32_t>(base[cfg->choices_off + k * 4u + b]) << (8u * b);
                    }
                    states[m].choice_names[c][k] = str_at(block, off);
                }
                states[m].choice_names[c][cfg->choice_count < kMaxChoices ? cfg->choice_count
                                                                          : kMaxChoices] = nullptr;
            }
        }
        for (uint32_t it = 0; it < mod->item_count && it < kMaxItems; it++) {
            states[m].rows[it] = {.mod = m, .item = it};
        }
        const char *author = str_at(block, mod->author_off);
        const char *version = str_at(block, mod->version_off);
        TextWriter(about_text[m], sizeof(about_text[m]))
            .append("by ", author, "  v", version);
    }
}

void ensure_state() {
    const RsModsBlock *block = rs_host_mods_block();
    if (!state_ready || block != state_block) {
        reset_state(block);
    }
}

void load_bound_values(uint32_t m, const RsDeclModRecord *mod) {
    for (uint32_t it = 0; it < mod->item_count && it < kMaxItems; it++) {
        const RsDeclItemRecord *item = item_at(rs_host_mods_block(), mod, it);
        if (!item || item->config_index >= mod->config_count) {
            continue;
        }
        const RsDeclConfigRecord *cfg = config_at(rs_host_mods_block(), mod, item->config_index);
        const RsDeclConfigValue &cv = states[m].configs[item->config_index];
        if (!cfg) {
            continue;
        }
        if (item->type == RS_DECL_ITEM_TOGGLE) {
            states[m].toggle_value[it] = cv.b;
        } else if (item->type == RS_DECL_ITEM_NUMBER) {
            if (cfg->type == RS_DECL_CFG_FLOAT) {
                states[m].float_value[it] = cv.f;
                FloatRange r = {};
                r.min = (cfg->flags & RS_DECL_CFG_FLAG_HAS_MIN) ? static_cast<float>(cfg->minv) : -100.0F;
                r.max = (cfg->flags & RS_DECL_CFG_FLAG_HAS_MAX) ? static_cast<float>(cfg->maxv) : 100.0F;
                r.step = (cfg->flags & RS_DECL_CFG_FLAG_HAS_STEP) ? static_cast<float>(cfg->step) : 0.5F;
                if (!(r.step > 0.0F)) {
                    r.step = 0.5F;
                }
                r.initial = static_cast<float>(cfg->def);
                r.decimals = 2;
                if (r.min > r.max) {
                    r.max = r.min;
                }
                states[m].float_range[it] = r;
            } else {
                states[m].int_value[it] = cv.i;
                IntRange r = {};
                r.min = (cfg->flags & RS_DECL_CFG_FLAG_HAS_MIN) ? static_cast<int32_t>(cfg->minv) : 0;
                r.max = (cfg->flags & RS_DECL_CFG_FLAG_HAS_MAX) ? static_cast<int32_t>(cfg->maxv) : 100;
                r.step = (cfg->flags & RS_DECL_CFG_FLAG_HAS_STEP) ? static_cast<int32_t>(cfg->step) : 1;
                if (r.step < 1) {
                    r.step = 1;
                }
                r.initial = static_cast<int32_t>(cfg->def);
                if (r.min > r.max) {
                    r.max = r.min;
                }
                states[m].int_range[it] = r;
            }
        } else if (item->type == RS_DECL_ITEM_CHOICE) {
            states[m].choice_value[it] = static_cast<int32_t>(cv.choice);
        }
    }
}

void sync_config_from_item(uint32_t m, uint32_t it) {
    const RsModsBlock *block = rs_host_mods_block();
    if (!block || m >= block->mod_count) {
        return;
    }
    const RsDeclModRecord *mod = rs_mods_mod_record(block, m);
    const RsDeclItemRecord *item = item_at(block, mod, it);
    const RsDeclConfigRecord *cfg = item ? config_at(block, mod, item->config_index) : nullptr;
    if (!item || !cfg) {
        return;
    }
    RsDeclConfigValue &cv = states[m].configs[item->config_index];
    cv.type = cfg->type;
    if (cfg->type == RS_DECL_CFG_BOOL) {
        cv.b = states[m].toggle_value[it];
    } else if (cfg->type == RS_DECL_CFG_INT) {
        cv.i = states[m].int_value[it];
    } else if (cfg->type == RS_DECL_CFG_FLOAT) {
        cv.f = states[m].float_value[it];
    } else if (cfg->type == RS_DECL_CFG_CHOICE) {
        const int32_t v = states[m].choice_value[it];
        cv.choice = v < 0 ? 0u : static_cast<uint32_t>(v);
    }
}

void run_item(uint32_t m, uint32_t it, bool has_value) {
    const RsModsBlock *block = rs_host_mods_block();
    if (!block || m >= block->mod_count) {
        return;
    }
    const RsDeclModRecord *mod = rs_mods_mod_record(block, m);
    const RsDeclItemRecord *item = item_at(block, mod, it);
    if (!item) {
        return;
    }
    RsDeclValue value = {};
    if (has_value) {
        if (item->type == RS_DECL_ITEM_TOGGLE) {
            value.type = 0u;
            value.b = states[m].toggle_value[it];
        } else if (item->type == RS_DECL_ITEM_NUMBER) {
            const RsDeclConfigRecord *cfg = config_at(block, mod, item->config_index);
            if (cfg && cfg->type == RS_DECL_CFG_FLOAT) {
                value.type = 2u;
                value.f = states[m].float_value[it];
            } else {
                value.type = 1u;
                value.i = states[m].int_value[it];
            }
        }
    }
    char error[48] = {};
    if (!rs_decl_exec_item(block, m, it, has_value, &value, states[m].configs,
                           mod->config_count, error, sizeof(error))) {
        showHelp(error[0] ? error : "Mod action failed.");
    }
}

void on_item_changed(const Item &item) {
    const RowContext &row = item.context<RowContext>();
    sync_config_from_item(row.mod, row.item);
    const RsModsBlock *block = rs_host_mods_block();
    const RsDeclModRecord *mod = block ? rs_mods_mod_record(block, row.mod) : nullptr;
    const RsDeclItemRecord *rec = item_at(block, mod, row.item);
    if (rec && rec->action_count > 0u) {
        const bool has_value = rec->type == RS_DECL_ITEM_TOGGLE || rec->type == RS_DECL_ITEM_NUMBER;
        run_item(row.mod, row.item, has_value);
    }
}

void on_action(const Item &item) {
    const RowContext &row = item.context<RowContext>();
    run_item(row.mod, row.item, false);
}

template <uint32_t I> void write_info_at(TextWriter &out) {
    const RsModsBlock *block = rs_host_mods_block();
    if (!block || active_page_mod >= block->mod_count) {
        return;
    }
    const RsDeclModRecord *mod = rs_mods_mod_record(block, active_page_mod);
    const RsDeclItemRecord *item = item_at(block, mod, I);
    if (item && item->type == RS_DECL_ITEM_INFO) {
        out.append(str_at(block, item->text_off));
    }
}

Item::WriteText info_writer(uint32_t i) {
    switch (i) {
#define RS_INFO_CASE(N) \
    case N:             \
        return &write_info_at<N>;
        RS_INFO_CASE(0) RS_INFO_CASE(1) RS_INFO_CASE(2) RS_INFO_CASE(3)
        RS_INFO_CASE(4) RS_INFO_CASE(5) RS_INFO_CASE(6) RS_INFO_CASE(7)
        RS_INFO_CASE(8) RS_INFO_CASE(9) RS_INFO_CASE(10) RS_INFO_CASE(11)
        RS_INFO_CASE(12) RS_INFO_CASE(13) RS_INFO_CASE(14) RS_INFO_CASE(15)
        RS_INFO_CASE(16) RS_INFO_CASE(17) RS_INFO_CASE(18) RS_INFO_CASE(19)
        RS_INFO_CASE(20) RS_INFO_CASE(21) RS_INFO_CASE(22) RS_INFO_CASE(23)
        RS_INFO_CASE(24) RS_INFO_CASE(25) RS_INFO_CASE(26) RS_INFO_CASE(27)
        RS_INFO_CASE(28) RS_INFO_CASE(29) RS_INFO_CASE(30) RS_INFO_CASE(31)
#undef RS_INFO_CASE
    default:
        return nullptr;
    }
}

void build_mod_page(const Page &opened_page) {
    const uint32_t m = static_cast<uint32_t>(&opened_page - mod_pages);
    if (m >= kMaxMods) {
        return;
    }
    Page &page = mod_pages[m];
    active_page_mod = m;
    ensure_state();
    const RsModsBlock *block = rs_host_mods_block();
    if (!block || m >= block->mod_count) {
        page.items = {};
        return;
    }
    const RsDeclModRecord *mod = rs_mods_mod_record(block, m);
    load_bound_values(m, mod);
    uint32_t row = 0;
    for (uint32_t it = 0; it < mod->item_count && it < kMaxItems && row < kMaxItems; it++) {
        const RsDeclItemRecord *rec = item_at(block, mod, it);
        if (!rec) {
            continue;
        }
        const char *label = str_at(block, rec->label_off);
        const RowContext *ctx = &states[m].rows[it];
        switch (rec->type) {
        case RS_DECL_ITEM_TOGGLE:
            states[m].items[row] =
                Toggle(label, states[m].toggle_value[it]).onChange(on_item_changed).with(ctx);
            break;
        case RS_DECL_ITEM_NUMBER: {
            const RsDeclConfigRecord *cfg = config_at(block, mod, rec->config_index);
            if (cfg && cfg->type == RS_DECL_CFG_FLOAT) {
                states[m].items[row] = Number(label, states[m].float_value[it],
                                              states[m].float_range[it])
                                           .onChange(on_item_changed)
                                           .with(ctx);
            } else {
                states[m].items[row] = Number(label, states[m].int_value[it],
                                              states[m].int_range[it])
                                           .onChange(on_item_changed)
                                           .with(ctx);
            }
            break;
        }
        case RS_DECL_ITEM_CHOICE: {
            const int32_t ci = static_cast<int32_t>(rec->config_index);
            states[m].items[row] =
                Choice(label, states[m].choice_value[it],
                       Names(states[m].choice_names[ci]))
                    .onChange(on_item_changed)
                    .with(ctx);
            break;
        }
        case RS_DECL_ITEM_ACTION:
            states[m].items[row] =
                Action(label, on_action).icon(icons::cross).with(ctx);
            break;
        case RS_DECL_ITEM_INFO:
            states[m].items[row] = Info(label, info_writer(it));
            break;
        default:
            break;
        }
        row++;
    }
    if (row == 0u) {
        mod_items_empty[0] = Info("Mod", writeNoItems);
        page.items = {mod_items_empty, 1};
    } else {
        page.items = {states[m].items, static_cast<int32_t>(row)};
    }
}

void openBrowser() { rsBrowserOpen(); }

void open_mods(const Page & /*page*/) {
    uint32_t row = 0;
    top_items[row++] = Action("Browse mods", openBrowser)
                           .icon(icons::backpack)
                           .about("Open the full-screen mod browser.");
    top_items[row++] = Submenu("PC mods", pcModsPage).icon(icons::backpack);
    top_items[row++] = Info("Loaded", writeModsStatus).icon(icons::backpack);
    top_items[row++] = Info("Safe mode", writeSafeMode);
    top_items[row++] = Info("Location", writeLocation);
    top_items[row++] = Info("Format", writeFormat);
    top_items[row++] = Info("Script mods", writeScriptMods);
    active_page_mod = 0;
    const RsModsBlock *block = rs_host_mods_block();
    const uint32_t count = (block && !rsSafeMode()) ? block->mod_count : 0u;
    for (uint32_t m = 0; m < count && m < kMaxMods && row + 1u < sizeof(top_items) / sizeof(top_items[0]);
         m++) {
        const RsDeclModRecord *mod = rs_mods_mod_record(block, m);
        if (!mod) {
            continue;
        }
        mod_pages[m].title = str_at(block, mod->name_off);
        mod_pages[m].opened = build_mod_page;
        top_items[row++] = Submenu(str_at(block, mod->name_off), mod_pages[m])
                               .icon(icons::backpack)
                               .about(about_text[m]);
    }
    if (count == 0u && !rsSafeMode()) {
        top_items[row++] = Info("Mods", writeNoMods);
    }
    modsPage.items = {top_items, static_cast<int32_t>(row)};
}

} // namespace

Page modsPage = {.title = "Mods", .items = top_items, .opened = open_mods};
