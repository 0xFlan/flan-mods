/* SPDX-License-Identifier: MIT */
/*
 * RetailStack in-core rs_host (rs_api v1.0).
 *
 * Fixed static arena: no heap, no STL, no file I/O, no kernel calls.  The
 * validation rules match host/modhost/rs_sim.c (the host simulator) so the
 * same tests apply.  Typed game actions call the PAL; the PAL is the only
 * code that reaches the game, through olbase wrappers.
 */
#include "rs_host.h"

#include "rs_decl.h"

namespace {

/* ------------------------------------------------------------------------- */
/* Limits and stored types                                                   */
/* ------------------------------------------------------------------------- */

constexpr uint32_t kMaxConfigKeys = 16u;
constexpr uint32_t kMaxPages = RS_MAX_UI_PAGES;
constexpr uint32_t kMaxItems = RS_MAX_UI_ITEMS;
constexpr uint32_t kMaxChoices = RS_MAX_UI_CHOICES;
constexpr uint32_t kMaxEventSubs = RS_MAX_EVENT_SUBS;
constexpr uint32_t kMaxTimers = RS_MAX_TIMERS;
constexpr uint32_t kMaxHookSubs = RS_MAX_HOOK_SUBS;
constexpr uint32_t kMaxPacks = 8u;
constexpr uint32_t kMaxHookCatalog = 8u;
constexpr uint32_t kLogCapacity = 32u;
constexpr uint32_t kChoiceBytes = 64u;
constexpr uint32_t kUiArenaBytes = 131072u; /* host-owned copy of pages */
constexpr size_t kMaxConfigFullKey = 128u;

enum CfgType : uint8_t {
    CfgBool = 0,
    CfgInt = 1,
    CfgFloat = 2,
    CfgString = 3,
    CfgChoice = 4
};

struct ConfigSlot {
    bool used;
    char key[RS_MAX_CONFIG_KEY_BYTES + 1u];
    char full_key[kMaxConfigFullKey];
    uint8_t type;
    bool has_default;
    rs_value def;
    bool has_current;
    rs_value current;
    bool has_min;
    bool has_max;
    bool has_step;
    double minv;
    double maxv;
    double stepv;
    uint32_t max_len;
    uint32_t choice_count;
    char choices[kMaxChoices][kChoiceBytes + 1u];
};

struct EventSub {
    rs_handle handle;
    rs_event_id event;
    rs_event_cb cb;
    void *user;
};

struct TimerSlot {
    rs_handle handle;
    rs_timer_cb cb;
    void *user;
    bool repeating;
    uint64_t due_ms;
    uint64_t interval_ms;
};

struct HookSub {
    rs_handle handle;
    char catalog_id[RS_MAX_CONFIG_KEY_BYTES + 1u];
    rs_hook_cb cb;
    void *user;
};

struct PackSlot {
    char id[RS_MAX_PACK_ID_BYTES + 1u];
    char name[RS_MAX_PACK_NAME_BYTES + 1u];
    char version[RS_MAX_PACK_VERSION_BYTES + 1u];
    rs_pack_mode mode;
    uint32_t override_count;
    bool active;
};

struct LogEntry {
    rs_log_level level;
    char msg[RS_MAX_TEXT_BYTES + 1u];
};

/* Pages and items live in one byte arena so the core image stays small. */
struct UiPageHeader {
    uint32_t id_off;
    uint32_t title_off;
    uint32_t items_off;
    uint32_t item_count;
};

struct UiItem {
    uint8_t type;
    uint32_t id_off;
    uint32_t label_off;
    uint32_t help_off;
    uint32_t value_key_off;
    uint32_t submenu_off;
    uint32_t choices_off; /* choice_count slots of kChoiceBytes + 1 */
    uint32_t choice_count;
    double min_value;
    double max_value;
    double step;
};

struct PageRef {
    uint32_t offset;
    rs_handle handle;
};

struct HostState {
    const RsPal *pal;
    rs_api api;
    char mod_id[RS_MAX_PACK_ID_BYTES + 1u];
    uint32_t capabilities;
    uint32_t host_flags;
    rs_phase phase;
    char build[32];
    uint64_t clock_ms;
    uint64_t next_handle;
    const RsModsBlock *mods;
    uint32_t mod_count;
    uint32_t weather_table_count;
    ConfigSlot config[kMaxConfigKeys];
    uint32_t config_count;
    PageRef pages[kMaxPages];
    uint32_t page_count;
    int32_t active_page;
    EventSub event_subs[kMaxEventSubs];
    uint32_t event_sub_count;
    TimerSlot timers[kMaxTimers];
    uint32_t timer_count;
    HookSub hook_subs[kMaxHookSubs];
    uint32_t hook_sub_count;
    char hook_catalog[kMaxHookCatalog][RS_MAX_CONFIG_KEY_BYTES + 1u];
    uint32_t hook_catalog_count;
    PackSlot packs[kMaxPacks];
    uint32_t pack_count;
    LogEntry logs[kLogCapacity];
    uint32_t log_total;
    uint32_t log_retained;
    uint32_t log_start;
};

HostState g_host;
alignas(8) uint8_t g_ui_arena[kUiArenaBytes];
uint32_t g_ui_used;

/* ------------------------------------------------------------------------- */
/* Small helpers (no libc string functions in the core)                      */
/* ------------------------------------------------------------------------- */

uint32_t text_len(const char *s) {
    uint32_t n = 0;
    if (s) {
        while (s[n] != '\0') {
            n++;
        }
    }
    return n;
}

bool text_equal(const char *a, const char *b) {
    if (!a || !b) {
        return false;
    }
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

void copy_bytes(void *out, const void *in, uint32_t size) {
    auto *to = static_cast<uint8_t *>(out);
    const auto *from = static_cast<const uint8_t *>(in);
    for (uint32_t i = 0; i < size; i++) {
        to[i] = from[i];
    }
}

void zero_bytes(void *out, uint32_t size) {
    auto *to = static_cast<uint8_t *>(out);
    for (uint32_t i = 0; i < size; i++) {
        to[i] = 0;
    }
}

/* Reads an enum parameter's raw 32-bit storage.  C callers may pass any
 * value; loading an out-of-range value as the enum type is undefined in C++. */
template <typename E> uint32_t enum_raw(const E *value) {
    static_assert(sizeof(E) == sizeof(uint32_t), "enums in rs_api.h are 32 bits");
    uint32_t raw = 0;
    copy_bytes(&raw, value, sizeof(raw));
    return raw;
}

bool is_safe(const HostState &h) {
    return (h.host_flags & RS_HOST_FLAG_SAFE_MODE) != 0u;
}

bool is_alnum_lower(char c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

/* Length check: true and *out_len set when a NUL exists at index <= max_len. */
bool bounded_len(const char *s, size_t max_len, size_t *out_len) {
    if (!s) {
        return false;
    }
    size_t n = 0;
    while (n <= max_len && s[n] != '\0') {
        n++;
    }
    if (n > max_len) {
        return false;
    }
    *out_len = n;
    return true;
}

/* Lower-case id regex: first char alnum, rest [a-z0-9_.-], length min..max. */
bool valid_id(const char *s, size_t min_len, size_t max_len) {
    size_t n = 0;
    if (!bounded_len(s, max_len, &n) || n < min_len) {
        return false;
    }
    if (!is_alnum_lower(s[0])) {
        return false;
    }
    for (size_t i = 1; i < n; i++) {
        const char c = s[i];
        if (!is_alnum_lower(c) && c != '_' && c != '.' && c != '-') {
            return false;
        }
    }
    return true;
}

bool utf8_valid(const char *s, size_t n) {
    const auto *p = reinterpret_cast<const unsigned char *>(s);
    size_t i = 0;
    while (i < n) {
        const unsigned int c = p[i];
        if (c < 0x80u) {
            i += 1;
            continue;
        }
        if (c >= 0xC2u && c <= 0xDFu) {
            if (i + 1u >= n || (p[i + 1u] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 2;
            continue;
        }
        if (c >= 0xE0u && c <= 0xEFu) {
            if (i + 2u >= n) {
                return false;
            }
            const unsigned int c1 = p[i + 1u];
            const unsigned int c2 = p[i + 2u];
            if ((c1 & 0xC0u) != 0x80u || (c2 & 0xC0u) != 0x80u) {
                return false;
            }
            if (c == 0xE0u && c1 < 0xA0u) {
                return false;
            }
            if (c == 0xEDu && c1 >= 0xA0u) {
                return false;
            }
            i += 3;
            continue;
        }
        if (c >= 0xF0u && c <= 0xF4u) {
            if (i + 3u >= n) {
                return false;
            }
            const unsigned int c1 = p[i + 1u];
            const unsigned int c2 = p[i + 2u];
            const unsigned int c3 = p[i + 3u];
            if ((c1 & 0xC0u) != 0x80u || (c2 & 0xC0u) != 0x80u || (c3 & 0xC0u) != 0x80u) {
                return false;
            }
            if (c == 0xF0u && c1 < 0x90u) {
                return false;
            }
            if (c == 0xF4u && c1 >= 0x90u) {
                return false;
            }
            i += 4;
            continue;
        }
        return false;
    }
    return true;
}

/* Optional copy: NULL src is allowed only when required==false (leaves dst empty). */
bool copy_checked(char *dst, size_t cap, const char *src, size_t min_len, size_t max_len,
                  bool required) {
    if (!src) {
        if (required) {
            return false;
        }
        dst[0] = '\0';
        return true;
    }
    size_t n = 0;
    if (!bounded_len(src, max_len, &n) || n < min_len) {
        return false;
    }
    if (!utf8_valid(src, n)) {
        return false;
    }
    if (n + 1u > cap) {
        return false;
    }
    copy_bytes(dst, src, static_cast<uint32_t>(n));
    dst[n] = '\0';
    return true;
}

bool text_ok(const char *s, size_t min_len, size_t max_len) {
    size_t n = 0;
    if (!s || !bounded_len(s, max_len, &n) || n < min_len) {
        return false;
    }
    return utf8_valid(s, n);
}

void log_push(rs_log_level level, const char *msg) {
    HostState &h = g_host;
    if (static_cast<int>(level) < static_cast<int>(RS_LOG_INFO) ||
        static_cast<int>(level) > static_cast<int>(RS_LOG_ERROR)) {
        level = RS_LOG_INFO;
    }
    if (!msg) {
        msg = "(null)";
    }
    uint32_t n = 0;
    while (n < RS_MAX_TEXT_BYTES && msg[n] != '\0') {
        n++;
    }
    uint32_t pos;
    if (h.log_retained < kLogCapacity) {
        pos = (h.log_start + h.log_retained) % kLogCapacity;
        h.log_retained++;
    } else {
        pos = h.log_start;
        h.log_start = (h.log_start + 1u) % kLogCapacity;
    }
    h.logs[pos].level = level;
    copy_bytes(h.logs[pos].msg, msg, n);
    h.logs[pos].msg[n] = '\0';
    h.log_total++;
}

rs_handle alloc_handle() {
    g_host.next_handle++;
    if (g_host.next_handle == 0u) {
        g_host.next_handle = 1u;
    }
    return g_host.next_handle;
}

/* ------------------------------------------------------------------------- */
/* Config schema and values                                                  */
/* ------------------------------------------------------------------------- */

bool finite_double(double x) {
    /* NaN fails x == x; +/-infinity fails inf - inf == 0. */
    return (x == x) && ((x - x) == 0.0);
}

double abs_double(double x) {
    return x < 0.0 ? -x : x;
}

double round_double(double x) {
    if (!finite_double(x) || abs_double(x) > 9007199254740992.0) {
        return x;
    }
    return x >= 0.0 ? static_cast<double>(static_cast<int64_t>(x + 0.5))
                    : -static_cast<double>(static_cast<int64_t>(-x + 0.5));
}

bool step_aligned(double value, bool has_min, double minv, double stepv) {
    const double origin = has_min ? minv : 0.0;
    const double q = (value - origin) / stepv;
    const double aq = abs_double(q);
    const double tol = 1e-9 * (aq > 1.0 ? aq : 1.0);
    return abs_double(q - round_double(q)) <= tol;
}

ConfigSlot *find_config(const char *key) {
    if (!key) {
        return nullptr;
    }
    for (uint32_t i = 0; i < g_host.config_count; i++) {
        if (g_host.config[i].used && text_equal(g_host.config[i].key, key)) {
            return &g_host.config[i];
        }
    }
    return nullptr;
}

bool validate_value_for_slot(const ConfigSlot &slot, const rs_value *v) {
    if (!v) {
        return false;
    }
    switch (slot.type) {
    case CfgBool:
        return v->type == RS_VALUE_BOOL;
    case CfgInt:
        if (v->type != RS_VALUE_INT) {
            return false;
        }
        if (slot.has_min && static_cast<double>(v->as.i) < slot.minv) {
            return false;
        }
        if (slot.has_max && static_cast<double>(v->as.i) > slot.maxv) {
            return false;
        }
        if (slot.has_step && !step_aligned(static_cast<double>(v->as.i), slot.has_min, slot.minv, slot.stepv)) {
            return false;
        }
        return true;
    case CfgFloat:
        if (v->type != RS_VALUE_FLOAT || !finite_double(v->as.f)) {
            return false;
        }
        if (slot.has_min && v->as.f < slot.minv) {
            return false;
        }
        if (slot.has_max && v->as.f > slot.maxv) {
            return false;
        }
        if (slot.has_step && !step_aligned(v->as.f, slot.has_min, slot.minv, slot.stepv)) {
            return false;
        }
        return true;
    case CfgString:
    case CfgChoice: {
        if (v->type != RS_VALUE_STRING) {
            return false;
        }
        if (v->str_len > RS_MAX_CONFIG_STRING_BYTES) {
            return false;
        }
        for (uint32_t i = 0; i < v->str_len; i++) {
            if (v->str[i] == '\0') {
                return false;
            }
        }
        if (v->str[v->str_len] != '\0') {
            return false;
        }
        if (!utf8_valid(v->str, v->str_len)) {
            return false;
        }
        if (slot.type == CfgString) {
            const uint32_t limit = slot.max_len ? slot.max_len : RS_MAX_CONFIG_STRING_BYTES;
            return v->str_len <= limit;
        }
        if (v->str_len > kChoiceBytes) {
            return false;
        }
        for (uint32_t i = 0; i < slot.choice_count; i++) {
            if (text_equal(v->str, slot.choices[i])) {
                return true;
            }
        }
        return false;
    }
    default:
        return false;
    }
}

bool make_string_value(rs_value *v, const char *s, size_t max_len) {
    zero_bytes(v, static_cast<uint32_t>(sizeof(*v)));
    size_t n = 0;
    if (!s || !bounded_len(s, max_len, &n) || n > RS_MAX_CONFIG_STRING_BYTES) {
        return false;
    }
    if (!utf8_valid(s, n)) {
        return false;
    }
    v->type = RS_VALUE_STRING;
    v->str_len = static_cast<uint32_t>(n);
    copy_bytes(v->str, s, v->str_len);
    v->str[n] = '\0';
    return true;
}

ConfigSlot *config_prepare(const char *key, rs_status *status) {
    *status = RS_E_INVAL;
    if (!key || !valid_id(key, 1, RS_MAX_CONFIG_KEY_BYTES) || find_config(key) != nullptr) {
        return nullptr;
    }
    if (g_host.config_count >= kMaxConfigKeys) {
        *status = RS_E_NOMEM;
        return nullptr;
    }
    ConfigSlot *slot = &g_host.config[g_host.config_count];
    zero_bytes(slot, static_cast<uint32_t>(sizeof(*slot)));
    if (!copy_checked(slot->key, sizeof(slot->key), key, 1, RS_MAX_CONFIG_KEY_BYTES, true)) {
        return nullptr;
    }
    /* "mod.<mod_id>.<key>" */
    const char prefix[] = "mod.";
    const uint32_t mod_len = text_len(g_host.mod_id);
    const uint32_t key_len = text_len(slot->key);
    const uint32_t total = 4u + mod_len + 1u + key_len;
    if (total + 1u > sizeof(slot->full_key)) {
        return nullptr;
    }
    copy_bytes(slot->full_key, prefix, 4u);
    copy_bytes(slot->full_key + 4u, g_host.mod_id, mod_len);
    slot->full_key[4u + mod_len] = '.';
    copy_bytes(slot->full_key + 4u + mod_len + 1u, slot->key, key_len);
    slot->full_key[total] = '\0';
    *status = RS_OK;
    return slot;
}

rs_status config_finish(ConfigSlot *slot) {
    if (slot->has_default && !validate_value_for_slot(*slot, &slot->def)) {
        zero_bytes(slot, static_cast<uint32_t>(sizeof(*slot)));
        return RS_E_INVAL;
    }
    slot->used = true;
    g_host.config_count++;
    return RS_OK;
}

/* ------------------------------------------------------------------------- */
/* UI descriptor storage                                                     */
/* ------------------------------------------------------------------------- */

uint32_t align8(uint32_t value) {
    return (value + 7u) & ~7u;
}

UiPageHeader *page_header(uint32_t index) {
    if (index >= g_host.page_count) {
        return nullptr;
    }
    return reinterpret_cast<UiPageHeader *>(g_ui_arena + g_host.pages[index].offset);
}

UiItem *page_item(uint32_t page_index, uint32_t item_index) {
    UiPageHeader *hdr = page_header(page_index);
    if (!hdr || item_index >= hdr->item_count) {
        return nullptr;
    }
    return reinterpret_cast<UiItem *>(g_ui_arena + hdr->items_off) + item_index;
}

const char *arena_str(uint32_t off) {
    return off == 0u ? "" : reinterpret_cast<const char *>(g_ui_arena + off);
}

/* Validates the descriptor and returns the bytes it needs in the arena. */
bool measure_page(const rs_ui_page *page, uint32_t *out_bytes) {
    if (!page || page->size != static_cast<uint32_t>(sizeof(rs_ui_page)) || page->flags != 0u) {
        return false;
    }
    if (!valid_id(page->id, 1, RS_MAX_PAGE_ID_BYTES)) {
        return false;
    }
    if (!text_ok(page->title, 1, RS_MAX_PAGE_TITLE_BYTES)) {
        return false;
    }
    if (page->item_count > kMaxItems) {
        return false;
    }
    if (page->item_count > 0u && !page->items) {
        return false;
    }
    uint64_t bytes = sizeof(UiPageHeader) + sizeof(UiItem) * page->item_count;
    bytes += text_len(page->id) + 1u;
    bytes += text_len(page->title) + 1u;
    for (uint32_t i = 0; i < page->item_count; i++) {
        const rs_ui_item *it = &page->items[i];
        if (it->size != static_cast<uint32_t>(sizeof(rs_ui_item)) || it->flags != 0u) {
            return false;
        }
        /* Read the raw enum storage: a C caller may pass any 32-bit value, and
         * loading an out-of-range enum value is undefined in C++. */
        static_assert(sizeof(it->type) == sizeof(uint32_t), "rs_ui_item_type must be 32 bits");
        uint32_t raw_type = 0;
        copy_bytes(&raw_type, &it->type, sizeof(raw_type));
        const int typ = static_cast<int>(raw_type);
        if (typ < static_cast<int>(RS_UI_ITEM_SUBMENU) || typ > static_cast<int>(RS_UI_ITEM_INFO)) {
            return false;
        }
        if (!valid_id(it->id, 1, RS_MAX_ITEM_ID_BYTES)) {
            return false;
        }
        for (uint32_t j = 0; j < i; j++) {
            if (text_equal(page->items[j].id, it->id)) {
                return false;
            }
        }
        if (!text_ok(it->label, 1, RS_MAX_ITEM_LABEL_BYTES)) {
            return false;
        }
        if (it->help != nullptr && !text_ok(it->help, 0, RS_MAX_TEXT_BYTES)) {
            return false;
        }
        bytes += text_len(it->id) + 1u;
        bytes += text_len(it->label) + 1u;
        if (it->help != nullptr) {
            bytes += text_len(it->help) + 1u;
        }
        switch (typ) {
        case RS_UI_ITEM_SUBMENU:
            if (!it->submenu_id || !valid_id(it->submenu_id, 1, RS_MAX_PAGE_ID_BYTES) ||
                it->choices != nullptr || it->choice_count != 0u || it->value_key != nullptr) {
                return false;
            }
            bytes += text_len(it->submenu_id) + 1u;
            break;
        case RS_UI_ITEM_TOGGLE:
            if (it->submenu_id != nullptr || it->choices != nullptr || it->choice_count != 0u) {
                return false;
            }
            if (it->value_key != nullptr) {
                if (!valid_id(it->value_key, 1, RS_MAX_CONFIG_KEY_BYTES) ||
                    find_config(it->value_key) == nullptr) {
                    return false;
                }
                bytes += text_len(it->value_key) + 1u;
            }
            break;
        case RS_UI_ITEM_NUMBER:
            if (it->submenu_id != nullptr || it->choices != nullptr || it->choice_count != 0u) {
                return false;
            }
            if (!finite_double(it->min_value) || !finite_double(it->max_value) ||
                !finite_double(it->step) || it->min_value > it->max_value || it->step <= 0.0) {
                return false;
            }
            if (it->value_key != nullptr) {
                if (!valid_id(it->value_key, 1, RS_MAX_CONFIG_KEY_BYTES) ||
                    find_config(it->value_key) == nullptr) {
                    return false;
                }
                bytes += text_len(it->value_key) + 1u;
            }
            break;
        case RS_UI_ITEM_CHOICE:
            if (it->submenu_id != nullptr || !it->choices || it->choice_count < 2u ||
                it->choice_count > kMaxChoices) {
                return false;
            }
            if (it->value_key != nullptr) {
                if (!valid_id(it->value_key, 1, RS_MAX_CONFIG_KEY_BYTES) ||
                    find_config(it->value_key) == nullptr) {
                    return false;
                }
                bytes += text_len(it->value_key) + 1u;
            }
            for (uint32_t j = 0; j < it->choice_count; j++) {
                if (!text_ok(it->choices[j], 1, RS_MAX_CHOICE_LABEL_BYTES)) {
                    return false;
                }
                for (uint32_t k = 0; k < j; k++) {
                    if (text_equal(it->choices[j], it->choices[k])) {
                        return false;
                    }
                }
            }
            bytes += static_cast<uint64_t>(it->choice_count) * (kChoiceBytes + 1u);
            break;
        case RS_UI_ITEM_ACTION:
        case RS_UI_ITEM_INFO:
            if (it->submenu_id != nullptr || it->choices != nullptr || it->choice_count != 0u ||
                it->value_key != nullptr) {
                return false;
            }
            break;
        default:
            return false;
        }
        if (bytes > kUiArenaBytes) {
            return false;
        }
    }
    if (bytes > kUiArenaBytes) {
        return false;
    }
    *out_bytes = static_cast<uint32_t>(bytes);
    return true;
}

/* Copies a validated string into the arena and returns its offset. */
uint32_t arena_put(const char *s, uint32_t *cursor) {
    if (!s) {
        return 0u;
    }
    const uint32_t off = *cursor;
    const uint32_t n = text_len(s);
    copy_bytes(g_ui_arena + off, s, n + 1u);
    *cursor = off + n + 1u;
    return off;
}

void write_page(const rs_ui_page *page, uint32_t base) {
    uint32_t cursor = base + static_cast<uint32_t>(sizeof(UiPageHeader) +
                                                   sizeof(UiItem) * page->item_count);
    auto *hdr = reinterpret_cast<UiPageHeader *>(g_ui_arena + base);
    hdr->item_count = page->item_count;
    hdr->items_off = base + static_cast<uint32_t>(sizeof(UiPageHeader));
    hdr->id_off = arena_put(page->id, &cursor);
    hdr->title_off = arena_put(page->title, &cursor);
    auto *items = reinterpret_cast<UiItem *>(g_ui_arena + hdr->items_off);
    for (uint32_t i = 0; i < page->item_count; i++) {
        const rs_ui_item *src = &page->items[i];
        UiItem *dst = &items[i];
        zero_bytes(dst, static_cast<uint32_t>(sizeof(*dst)));
        dst->type = static_cast<uint8_t>(src->type);
        dst->id_off = arena_put(src->id, &cursor);
        dst->label_off = arena_put(src->label, &cursor);
        dst->help_off = arena_put(src->help, &cursor);
        dst->value_key_off = arena_put(src->value_key, &cursor);
        dst->submenu_off = arena_put(src->submenu_id, &cursor);
        if (src->type == RS_UI_ITEM_NUMBER) {
            dst->min_value = src->min_value;
            dst->max_value = src->max_value;
            dst->step = src->step;
        }
        if (src->type == RS_UI_ITEM_CHOICE) {
            dst->choice_count = src->choice_count;
            dst->choices_off = cursor;
            for (uint32_t j = 0; j < src->choice_count; j++) {
                char *slot = reinterpret_cast<char *>(g_ui_arena + cursor);
                const uint32_t n = text_len(src->choices[j]);
                copy_bytes(slot, src->choices[j], n);
                slot[n] = '\0';
                cursor += kChoiceBytes + 1u;
            }
        }
    }
    g_ui_used = cursor;
}

/* ------------------------------------------------------------------------- */
/* rs_api implementation                                                     */
/* ------------------------------------------------------------------------- */

HostState *ctx(void *host) {
    return static_cast<HostState *>(host);
}

void api_log(void *host, rs_log_level level, const char *msg) {
    if (!ctx(host)) {
        return;
    }
    const uint32_t raw = enum_raw(&level);
    if (raw < static_cast<uint32_t>(RS_LOG_INFO) || raw > static_cast<uint32_t>(RS_LOG_ERROR)) {
        level = RS_LOG_INFO;
    }
    log_push(level, msg);
}

const char *api_build_string(void *host) {
    return ctx(host) ? ctx(host)->build : "01.003.001";
}

rs_phase api_phase(void *host) {
    return ctx(host) ? ctx(host)->phase : RS_PHASE_A;
}

#define REQUIRE_HOST(h)                \
    do {                               \
        if (!(h)) {                    \
            return RS_E_INVAL;         \
        }                              \
    } while (0)

#define REQUIRE_CAP(h, cap)                              \
    do {                                                 \
        if (((h)->capabilities & (uint32_t)(cap)) == 0u) { \
            return RS_E_DENIED;                          \
        }                                                \
    } while (0)

#define REQUIRE_NOT_SAFE(h)            \
    do {                               \
        if (is_safe(*(h))) {           \
            return RS_E_STATE;         \
        }                              \
    } while (0)

rs_status api_player_heal(void *host, int32_t amount) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_PLAYER);
    if (amount < 0 || amount > 10000) {
        return RS_E_INVAL;
    }
    REQUIRE_NOT_SAFE(h);
    if (!h->pal || !h->pal->player_heal) {
        return RS_E_UNSUPPORTED;
    }
    return h->pal->player_heal(amount);
}

rs_status api_player_set_wanted(void *host, uint32_t level) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_PLAYER);
    if (level > 5u) {
        return RS_E_INVAL;
    }
    REQUIRE_NOT_SAFE(h);
    if (!h->pal || !h->pal->player_set_wanted) {
        return RS_E_UNSUPPORTED;
    }
    return h->pal->player_set_wanted(level);
}

rs_status api_player_set_invincible(void *host, bool enabled) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_PLAYER);
    REQUIRE_NOT_SAFE(h);
    if (!h->pal || !h->pal->player_set_invincible) {
        return RS_E_UNSUPPORTED;
    }
    return h->pal->player_set_invincible(enabled);
}

rs_status api_player_get_position(void *host, rs_vec3 *out) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_PLAYER);
    if (!out) {
        return RS_E_INVAL;
    }
    REQUIRE_NOT_SAFE(h);
    if (!h->pal || !h->pal->player_get_position) {
        return RS_E_UNSUPPORTED;
    }
    return h->pal->player_get_position(out);
}

rs_status api_vehicle_repair(void *host) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_VEHICLE);
    REQUIRE_NOT_SAFE(h);
    if (!h->pal || !h->pal->vehicle_repair) {
        return RS_E_UNSUPPORTED;
    }
    return h->pal->vehicle_repair();
}

rs_status api_vehicle_set_god(void *host, bool enabled) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_VEHICLE);
    REQUIRE_NOT_SAFE(h);
    if (!h->pal || !h->pal->vehicle_set_god) {
        return RS_E_UNSUPPORTED;
    }
    return h->pal->vehicle_set_god(enabled);
}

rs_status api_vehicle_boost(void *host) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_VEHICLE);
    REQUIRE_NOT_SAFE(h);
    if (!h->pal || !h->pal->vehicle_boost) {
        return RS_E_UNSUPPORTED;
    }
    return h->pal->vehicle_boost();
}

rs_status api_vehicle_remove(void *host) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_VEHICLE);
    REQUIRE_NOT_SAFE(h);
    if (!h->pal || !h->pal->vehicle_remove) {
        return RS_E_UNSUPPORTED;
    }
    return h->pal->vehicle_remove();
}

rs_status api_vehicle_spawn_stock(void *host, uint32_t model_hash) {
    HostState *h = ctx(host);
    (void)model_hash;
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_VEHICLE);
    /* Availability precedes argument/state validation: spawn is not proven yet. */
    return RS_E_UNSUPPORTED;
}

rs_status api_world_set_weather(void *host, uint32_t weather_id) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_WORLD);
    if (h->weather_table_count == 0u) {
        return RS_E_UNSUPPORTED;
    }
    if (weather_id >= h->weather_table_count) {
        return RS_E_INVAL;
    }
    REQUIRE_NOT_SAFE(h);
    if (!h->pal || !h->pal->world_set_weather) {
        return RS_E_UNSUPPORTED;
    }
    return h->pal->world_set_weather(weather_id);
}

rs_status api_world_set_time(void *host, uint32_t hour, uint32_t minute) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_WORLD);
    if (hour > 23u || minute > 59u) {
        return RS_E_INVAL;
    }
    REQUIRE_NOT_SAFE(h);
    if (!h->pal || !h->pal->world_set_time) {
        return RS_E_UNSUPPORTED;
    }
    return h->pal->world_set_time(hour, minute);
}

rs_status api_world_freeze_time(void *host, bool frozen) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_WORLD);
    REQUIRE_NOT_SAFE(h);
    if (!h->pal || !h->pal->world_freeze_time) {
        return RS_E_UNSUPPORTED;
    }
    return h->pal->world_freeze_time(frozen);
}

rs_status api_world_notify(void *host, const char *text) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_WORLD);
    size_t n = 0;
    if (!text || !bounded_len(text, RS_MAX_TEXT_BYTES, &n) || !utf8_valid(text, n)) {
        return RS_E_INVAL;
    }
    REQUIRE_NOT_SAFE(h);
    if (!h->pal || !h->pal->world_notify) {
        return RS_E_UNSUPPORTED;
    }
    return h->pal->world_notify(text);
}

rs_status api_movement_teleport_to_waypoint(void *host) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_MOVEMENT);
    return RS_E_UNSUPPORTED;
}

rs_status api_ui_register_page(void *host, const rs_ui_page *page, rs_handle *out_page) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_UI);
    if (!page || !out_page) {
        return RS_E_INVAL;
    }
    uint32_t bytes = 0;
    if (!measure_page(page, &bytes)) {
        return RS_E_INVAL;
    }
    for (uint32_t i = 0; i < h->page_count; i++) {
        if (text_equal(rs_host_page_id(i), page->id)) {
            return RS_E_INVAL;
        }
    }
    if (is_safe(*h)) {
        return RS_E_STATE;
    }
    if (h->page_count >= kMaxPages) {
        return RS_E_NOMEM;
    }
    const uint32_t base = align8(g_ui_used);
    if (base > kUiArenaBytes || bytes > kUiArenaBytes - base) {
        return RS_E_NOMEM;
    }
    write_page(page, base);
    const rs_handle handle = alloc_handle();
    h->pages[h->page_count].offset = base;
    h->pages[h->page_count].handle = handle;
    h->page_count++;
    *out_page = handle;
    return RS_OK;
}

rs_status api_ui_open_page(void *host, const char *page_id) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_UI);
    if (!page_id || !valid_id(page_id, 1, RS_MAX_PAGE_ID_BYTES)) {
        return RS_E_INVAL;
    }
    REQUIRE_NOT_SAFE(h);
    for (uint32_t i = 0; i < h->page_count; i++) {
        if (text_equal(rs_host_page_id(i), page_id)) {
            h->active_page = static_cast<int32_t>(i);
            return RS_OK;
        }
    }
    return RS_E_NOTFOUND;
}

rs_status api_config_get(void *host, const char *key, rs_value *out) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_CONFIG);
    if (!key || !valid_id(key, 1, RS_MAX_CONFIG_KEY_BYTES) || !out) {
        return RS_E_INVAL;
    }
    ConfigSlot *slot = find_config(key);
    if (!slot) {
        return RS_E_NOTFOUND;
    }
    REQUIRE_NOT_SAFE(h);
    if (slot->has_current) {
        *out = slot->current;
        return RS_OK;
    }
    if (slot->has_default) {
        *out = slot->def;
        return RS_OK;
    }
    return RS_E_NOTFOUND;
}

rs_status api_config_set(void *host, const char *key, const rs_value *value) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_CONFIG);
    if (!key || !valid_id(key, 1, RS_MAX_CONFIG_KEY_BYTES) || !value) {
        return RS_E_INVAL;
    }
    ConfigSlot *slot = find_config(key);
    if (!slot) {
        return RS_E_NOTFOUND;
    }
    if (!validate_value_for_slot(*slot, value)) {
        return RS_E_INVAL;
    }
    REQUIRE_NOT_SAFE(h);
    slot->current = *value;
    slot->has_current = true;
    return RS_OK;
}

rs_status api_event_subscribe(void *host, rs_event_id event, rs_event_cb cb, void *user,
                              rs_handle *out_sub) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_EVENTS);
    const uint32_t raw = enum_raw(&event);
    if (raw >= static_cast<uint32_t>(RS_EVENT_COUNT) || !cb || !out_sub) {
        return RS_E_INVAL;
    }
    REQUIRE_NOT_SAFE(h);
    if (h->event_sub_count >= kMaxEventSubs) {
        return RS_E_NOMEM;
    }
    EventSub *sub = &h->event_subs[h->event_sub_count++];
    sub->handle = alloc_handle();
    sub->event = static_cast<rs_event_id>(raw);
    sub->cb = cb;
    sub->user = user;
    *out_sub = sub->handle;
    return RS_OK;
}

int event_find_idx(rs_handle handle) {
    for (uint32_t i = 0; i < g_host.event_sub_count; i++) {
        if (g_host.event_subs[i].handle == handle) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

rs_status api_event_unsubscribe(void *host, rs_handle sub) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_EVENTS);
    REQUIRE_NOT_SAFE(h);
    const int idx = event_find_idx(sub);
    if (idx < 0) {
        return RS_E_NOTFOUND;
    }
    for (uint32_t i = static_cast<uint32_t>(idx); i + 1u < h->event_sub_count; i++) {
        h->event_subs[i] = h->event_subs[i + 1u];
    }
    h->event_sub_count--;
    zero_bytes(&h->event_subs[h->event_sub_count], static_cast<uint32_t>(sizeof(EventSub)));
    return RS_OK;
}

rs_status timer_add(uint32_t interval_ms, rs_timer_cb cb, void *user, bool repeating,
                    rs_handle *out_timer) {
    if (interval_ms < 50u || interval_ms > 86400000u || !cb || !out_timer) {
        return RS_E_INVAL;
    }
    if (is_safe(g_host)) {
        return RS_E_STATE;
    }
    if (g_host.timer_count >= kMaxTimers) {
        return RS_E_NOMEM;
    }
    TimerSlot *t = &g_host.timers[g_host.timer_count++];
    t->handle = alloc_handle();
    t->cb = cb;
    t->user = user;
    t->repeating = repeating;
    t->interval_ms = interval_ms;
    t->due_ms = g_host.clock_ms + static_cast<uint64_t>(interval_ms);
    *out_timer = t->handle;
    return RS_OK;
}

rs_status api_timer_after(void *host, uint32_t delay_ms, rs_timer_cb cb, void *user,
                          rs_handle *out_timer) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_EVENTS);
    return timer_add(delay_ms, cb, user, false, out_timer);
}

rs_status api_timer_every(void *host, uint32_t interval_ms, rs_timer_cb cb, void *user,
                          rs_handle *out_timer) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_EVENTS);
    return timer_add(interval_ms, cb, user, true, out_timer);
}

rs_status api_timer_cancel(void *host, rs_handle timer) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_EVENTS);
    REQUIRE_NOT_SAFE(h);
    int idx = -1;
    for (uint32_t i = 0; i < h->timer_count; i++) {
        if (h->timers[i].handle == timer) {
            idx = static_cast<int>(i);
            break;
        }
    }
    if (idx < 0) {
        return RS_E_NOTFOUND;
    }
    for (uint32_t i = static_cast<uint32_t>(idx); i + 1u < h->timer_count; i++) {
        h->timers[i] = h->timers[i + 1u];
    }
    h->timer_count--;
    zero_bytes(&h->timers[h->timer_count], static_cast<uint32_t>(sizeof(TimerSlot)));
    return RS_OK;
}

const PackSlot *find_pack(const char *pack_id) {
    for (uint32_t i = 0; i < g_host.pack_count; i++) {
        if (text_equal(g_host.packs[i].id, pack_id)) {
            return &g_host.packs[i];
        }
    }
    return nullptr;
}

rs_status api_assets_pack_active(void *host, const char *pack_id, bool *out_active) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_ASSETS);
    if (!pack_id || !valid_id(pack_id, 2, RS_MAX_PACK_ID_BYTES) || !out_active) {
        return RS_E_INVAL;
    }
    REQUIRE_NOT_SAFE(h);
    const PackSlot *pack = find_pack(pack_id);
    if (!pack) {
        return RS_E_NOTFOUND;
    }
    *out_active = pack->active;
    return RS_OK;
}

rs_status api_assets_pack_info(void *host, const char *pack_id, rs_pack_info *out) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_ASSETS);
    if (!pack_id || !valid_id(pack_id, 2, RS_MAX_PACK_ID_BYTES) || !out ||
        out->size != static_cast<uint32_t>(sizeof(rs_pack_info))) {
        return RS_E_INVAL;
    }
    REQUIRE_NOT_SAFE(h);
    const PackSlot *p = find_pack(pack_id);
    if (!p) {
        return RS_E_NOTFOUND;
    }
    zero_bytes(out, static_cast<uint32_t>(sizeof(*out)));
    out->size = static_cast<uint32_t>(sizeof(rs_pack_info));
    out->active = p->active ? 1u : 0u;
    out->mode = p->mode;
    out->override_count = p->override_count;
    copy_bytes(out->id, p->id, text_len(p->id) + 1u);
    copy_bytes(out->name, p->name, text_len(p->name) + 1u);
    copy_bytes(out->version, p->version, text_len(p->version) + 1u);
    return RS_OK;
}

const char *hook_catalog_find(const char *catalog_id) {
    if (!catalog_id) {
        return nullptr;
    }
    for (uint32_t i = 0; i < g_host.hook_catalog_count; i++) {
        if (text_equal(g_host.hook_catalog[i], catalog_id)) {
            return g_host.hook_catalog[i];
        }
    }
    return nullptr;
}

/* Phase B requires the flag; a registered catalog enables hook delivery. */
bool hooks_available() {
    return g_host.phase == RS_PHASE_B && (g_host.host_flags & RS_HOST_FLAG_PHASE_B) != 0u &&
           g_host.hook_catalog_count > 0u;
}

rs_status api_hooks_subscribe(void *host, const char *catalog_id, rs_hook_cb cb, void *user,
                              rs_handle *out_sub) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_HOOKS);
    if (!hooks_available()) {
        return RS_E_UNSUPPORTED;
    }
    if (!catalog_id || !valid_id(catalog_id, 1, RS_MAX_CONFIG_KEY_BYTES) || !cb || !out_sub) {
        return RS_E_INVAL;
    }
    REQUIRE_NOT_SAFE(h);
    if (hook_catalog_find(catalog_id) == nullptr) {
        return RS_E_NOTFOUND;
    }
    if (h->hook_sub_count >= kMaxHookSubs) {
        return RS_E_NOMEM;
    }
    HookSub *sub = &h->hook_subs[h->hook_sub_count++];
    sub->handle = alloc_handle();
    sub->cb = cb;
    sub->user = user;
    copy_bytes(sub->catalog_id, catalog_id, text_len(catalog_id) + 1u);
    *out_sub = sub->handle;
    return RS_OK;
}

rs_status api_hooks_unsubscribe(void *host, rs_handle sub) {
    HostState *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_HOOKS);
    if (!hooks_available()) {
        return RS_E_UNSUPPORTED;
    }
    REQUIRE_NOT_SAFE(h);
    int idx = -1;
    for (uint32_t i = 0; i < h->hook_sub_count; i++) {
        if (h->hook_subs[i].handle == sub) {
            idx = static_cast<int>(i);
            break;
        }
    }
    if (idx < 0) {
        return RS_E_NOTFOUND;
    }
    for (uint32_t i = static_cast<uint32_t>(idx); i + 1u < h->hook_sub_count; i++) {
        h->hook_subs[i] = h->hook_subs[i + 1u];
    }
    h->hook_sub_count--;
    zero_bytes(&h->hook_subs[h->hook_sub_count], static_cast<uint32_t>(sizeof(HookSub)));
    return RS_OK;
}

#undef REQUIRE_HOST
#undef REQUIRE_CAP
#undef REQUIRE_NOT_SAFE

} // namespace

/* ------------------------------------------------------------------------- */
/* Public host API                                                           */
/* ------------------------------------------------------------------------- */

extern "C" {

void rs_host_init(const RsPal *pal) {
    zero_bytes(&g_host, static_cast<uint32_t>(sizeof(g_host)));
    g_ui_used = 1u;
    g_ui_arena[0] = 0;
    HostState &h = g_host;
    h.pal = pal;
    h.capabilities = RS_CAP_ALL_V1_0;
    h.host_flags = 0;
    h.phase = RS_PHASE_A;
    const char id[] = "builtin";
    copy_bytes(h.mod_id, id, sizeof(id));
    const char build[] = "01.003.001";
    copy_bytes(h.build, build, sizeof(build));
    h.active_page = -1;
    h.weather_table_count = pal ? pal->weather_count : 0u;
    h.next_handle = 0;

    rs_api *a = &h.api;
    a->magic = RS_API_MAGIC;
    a->size = static_cast<uint32_t>(sizeof(rs_api));
    a->abi_major = RS_API_ABI_MAJOR;
    a->abi_minor = RS_API_ABI_MINOR;
    a->host_flags = 0;
    a->host = &h;
    a->log = api_log;
    a->build_string = api_build_string;
    a->phase = api_phase;
    a->player_heal = api_player_heal;
    a->player_set_wanted = api_player_set_wanted;
    a->player_set_invincible = api_player_set_invincible;
    a->player_get_position = api_player_get_position;
    a->vehicle_repair = api_vehicle_repair;
    a->vehicle_set_god = api_vehicle_set_god;
    a->vehicle_boost = api_vehicle_boost;
    a->vehicle_remove = api_vehicle_remove;
    a->vehicle_spawn_stock = api_vehicle_spawn_stock;
    a->world_set_weather = api_world_set_weather;
    a->world_set_time = api_world_set_time;
    a->world_freeze_time = api_world_freeze_time;
    a->world_notify = api_world_notify;
    a->movement_teleport_to_waypoint = api_movement_teleport_to_waypoint;
    a->ui_register_page = api_ui_register_page;
    a->ui_open_page = api_ui_open_page;
    a->config_get = api_config_get;
    a->config_set = api_config_set;
    a->event_subscribe = api_event_subscribe;
    a->event_unsubscribe = api_event_unsubscribe;
    a->timer_after = api_timer_after;
    a->timer_every = api_timer_every;
    a->timer_cancel = api_timer_cancel;
    a->assets_pack_active = api_assets_pack_active;
    a->assets_pack_info = api_assets_pack_info;
    a->hooks_subscribe = api_hooks_subscribe;
    a->hooks_unsubscribe = api_hooks_unsubscribe;
}

const rs_api *rs_host_api(void) {
    return &g_host.api;
}

void rs_host_set_build(const char *build) {
    if (!build) {
        return;
    }
    uint32_t n = 0;
    while (n < sizeof(g_host.build) - 1u && build[n] != '\0') {
        n++;
    }
    copy_bytes(g_host.build, build, n);
    g_host.build[n] = '\0';
}

rs_status rs_host_set_mod_identity(const char *mod_id, uint32_t capabilities) {
    if (!mod_id || !valid_id(mod_id, 2, RS_MAX_PACK_ID_BYTES)) {
        return RS_E_INVAL;
    }
    const uint32_t n = text_len(mod_id);
    copy_bytes(g_host.mod_id, mod_id, n + 1u);
    g_host.capabilities = capabilities & RS_CAP_ALL_V1_0;
    return RS_OK;
}

void rs_host_set_mods(const RsModsBlock *block, uint32_t host_flags) {
    HostState &h = g_host;
    /* host_flags carries RS_HOST_FLAG_* bits only.  The block's own
     * RS_MODS_FLAG_SAFE_MODE bit is the safe-mode signal from the loader. */
    uint32_t flags = host_flags & RS_HOST_FLAG_VALID_MASK;
    const bool block_ok = block && rs_decl_validate_block(block);
    if (block_ok && (block->flags & RS_MODS_FLAG_SAFE_MODE) != 0u) {
        flags |= RS_HOST_FLAG_SAFE_MODE;
    }
    h.host_flags = flags;
    h.api.host_flags = flags;
    h.phase = (flags & RS_HOST_FLAG_PHASE_B) != 0u ? RS_PHASE_B : RS_PHASE_A;
    if (block_ok) {
        h.mods = block;
        h.mod_count = (flags & RS_HOST_FLAG_SAFE_MODE) != 0u ? 0u : block->mod_count;
    } else {
        h.mods = nullptr;
        h.mod_count = 0u;
    }
}

uint32_t rs_host_host_flags(void) {
    return g_host.host_flags;
}

const RsModsBlock *rs_host_mods_block(void) {
    return g_host.mods;
}

uint32_t rs_host_mod_count(void) {
    return g_host.mod_count;
}

void rs_host_set_weather_count(uint32_t count) {
    g_host.weather_table_count = count;
}

uint32_t rs_host_tick(uint64_t now_ms) {
    HostState &h = g_host;
    h.clock_ms = now_ms;
    if (is_safe(h)) {
        return 0u;
    }
    uint32_t fired = 0;
    const uint32_t max_steps = 1024u;
    for (uint32_t step = 0; step < max_steps; step++) {
        int best = -1;
        uint64_t best_due = UINT64_MAX;
        for (uint32_t i = 0; i < h.timer_count; i++) {
            const TimerSlot &t = h.timers[i];
            if (t.due_ms <= h.clock_ms) {
                if (best < 0 || t.due_ms < best_due ||
                    (t.due_ms == best_due && t.handle < h.timers[best].handle)) {
                    best = static_cast<int>(i);
                    best_due = t.due_ms;
                }
            }
        }
        if (best < 0) {
            break;
        }
        const TimerSlot fire = h.timers[best];
        if (fire.repeating) {
            h.timers[best].due_ms += fire.interval_ms;
        } else {
            for (uint32_t i = static_cast<uint32_t>(best); i + 1u < h.timer_count; i++) {
                h.timers[i] = h.timers[i + 1u];
            }
            h.timer_count--;
            zero_bytes(&h.timers[h.timer_count], static_cast<uint32_t>(sizeof(TimerSlot)));
        }
        fire.cb(fire.user);
        fired++;
        if (is_safe(h)) {
            break;
        }
    }
    return fired;
}

uint32_t rs_host_emit_event(rs_event_id event) {
    HostState &h = g_host;
    if (is_safe(h)) {
        return 0u;
    }
    const uint32_t raw = enum_raw(&event);
    if (raw >= static_cast<uint32_t>(RS_EVENT_COUNT)) {
        return 0u;
    }
    const rs_event_id wanted = static_cast<rs_event_id>(raw);
    const rs_handle max_handle = static_cast<rs_handle>(h.next_handle);
    rs_handle after = 0;
    uint32_t fired = 0;
    for (;;) {
        int best = -1;
        rs_handle best_handle = UINT64_MAX;
        for (uint32_t i = 0; i < h.event_sub_count; i++) {
            const EventSub *sub = &h.event_subs[i];
            if (sub->event == wanted && sub->handle > after && sub->handle <= max_handle &&
                sub->handle < best_handle) {
                best = static_cast<int>(i);
                best_handle = sub->handle;
            }
        }
        if (best < 0) {
            break;
        }
        const EventSub fire = h.event_subs[best];
        after = best_handle;
        fire.cb(fire.user, wanted);
        fired++;
    }
    return fired;
}

uint32_t rs_host_emit_hook(const char *catalog_id) {
    HostState &h = g_host;
    if (is_safe(h) || !hooks_available() || !catalog_id) {
        return 0u;
    }
    if (hook_catalog_find(catalog_id) == nullptr) {
        return 0u;
    }
    const rs_handle max_handle = static_cast<rs_handle>(h.next_handle);
    rs_handle after = 0;
    uint32_t fired = 0;
    for (;;) {
        int best = -1;
        rs_handle best_handle = UINT64_MAX;
        for (uint32_t i = 0; i < h.hook_sub_count; i++) {
            const HookSub *sub = &h.hook_subs[i];
            if (text_equal(sub->catalog_id, catalog_id) && sub->handle > after &&
                sub->handle <= max_handle && sub->handle < best_handle) {
                best = static_cast<int>(i);
                best_handle = sub->handle;
            }
        }
        if (best < 0) {
            break;
        }
        const HookSub fire = h.hook_subs[best];
        char cid[RS_MAX_CONFIG_KEY_BYTES + 1u];
        copy_bytes(cid, fire.catalog_id, sizeof(cid));
        after = best_handle;
        fire.cb(fire.user, cid);
        fired++;
    }
    return fired;
}

rs_status rs_host_add_config_bool(const char *key, bool has_default, bool def) {
    rs_status st = RS_E_INVAL;
    ConfigSlot *slot = config_prepare(key, &st);
    if (!slot) {
        return st;
    }
    slot->type = CfgBool;
    slot->has_default = has_default;
    if (has_default) {
        slot->def.type = RS_VALUE_BOOL;
        slot->def.as.b = def;
    }
    return config_finish(slot);
}

rs_status rs_host_add_config_int(const char *key, bool has_default, int64_t def, bool has_min,
                                 int64_t min, bool has_max, int64_t max, bool has_step,
                                 uint32_t step) {
    if (has_step && step == 0u) {
        return RS_E_INVAL;
    }
    if (has_min && has_max && min > max) {
        return RS_E_INVAL;
    }
    rs_status st = RS_E_INVAL;
    ConfigSlot *slot = config_prepare(key, &st);
    if (!slot) {
        return st;
    }
    slot->type = CfgInt;
    slot->has_min = has_min;
    slot->minv = static_cast<double>(min);
    slot->has_max = has_max;
    slot->maxv = static_cast<double>(max);
    slot->has_step = has_step;
    slot->stepv = static_cast<double>(step);
    slot->has_default = has_default;
    if (has_default) {
        slot->def.type = RS_VALUE_INT;
        slot->def.as.i = def;
    }
    return config_finish(slot);
}

rs_status rs_host_add_config_float(const char *key, bool has_default, double def, bool has_min,
                                   double min, bool has_max, double max, bool has_step,
                                   double step) {
    if (has_min && !finite_double(min)) {
        return RS_E_INVAL;
    }
    if (has_max && !finite_double(max)) {
        return RS_E_INVAL;
    }
    if (has_step && (!finite_double(step) || step <= 0.0)) {
        return RS_E_INVAL;
    }
    if (has_min && has_max && min > max) {
        return RS_E_INVAL;
    }
    if (has_default && !finite_double(def)) {
        return RS_E_INVAL;
    }
    rs_status st = RS_E_INVAL;
    ConfigSlot *slot = config_prepare(key, &st);
    if (!slot) {
        return st;
    }
    slot->type = CfgFloat;
    slot->has_min = has_min;
    slot->minv = min;
    slot->has_max = has_max;
    slot->maxv = max;
    slot->has_step = has_step;
    slot->stepv = step;
    slot->has_default = has_default;
    if (has_default) {
        slot->def.type = RS_VALUE_FLOAT;
        slot->def.as.f = def;
    }
    return config_finish(slot);
}

rs_status rs_host_add_config_string(const char *key, bool has_default, const char *def,
                                    uint32_t max_len) {
    if (max_len < 1u || max_len > RS_MAX_CONFIG_STRING_BYTES) {
        return RS_E_INVAL;
    }
    if (has_default && !def) {
        return RS_E_INVAL;
    }
    rs_status st = RS_E_INVAL;
    ConfigSlot *slot = config_prepare(key, &st);
    if (!slot) {
        return st;
    }
    slot->type = CfgString;
    slot->max_len = max_len;
    slot->has_default = has_default;
    if (has_default && !make_string_value(&slot->def, def, max_len)) {
        zero_bytes(slot, static_cast<uint32_t>(sizeof(*slot)));
        return RS_E_INVAL;
    }
    return config_finish(slot);
}

rs_status rs_host_add_config_choice(const char *key, const char *const *choices, uint32_t count,
                                    const char *def) {
    if (!choices || count < 2u || count > kMaxChoices) {
        return RS_E_INVAL;
    }
    char local[kMaxChoices][kChoiceBytes + 1u];
    for (uint32_t i = 0; i < kMaxChoices; i++) {
        local[i][0] = '\0';
    }
    for (uint32_t i = 0; i < count; i++) {
        if (!copy_checked(local[i], sizeof(local[i]), choices[i], 1, kChoiceBytes, true)) {
            return RS_E_INVAL;
        }
        for (uint32_t j = 0; j < i; j++) {
            if (text_equal(local[i], local[j])) {
                return RS_E_INVAL;
            }
        }
    }
    if (def != nullptr) {
        size_t n = 0;
        if (!bounded_len(def, kChoiceBytes, &n)) {
            return RS_E_INVAL;
        }
    }
    rs_status st = RS_E_INVAL;
    ConfigSlot *slot = config_prepare(key, &st);
    if (!slot) {
        return st;
    }
    slot->type = CfgChoice;
    slot->choice_count = count;
    for (uint32_t i = 0; i < count; i++) {
        const uint32_t n = text_len(local[i]);
        copy_bytes(slot->choices[i], local[i], n + 1u);
    }
    slot->has_default = def != nullptr;
    if (def != nullptr && !make_string_value(&slot->def, def, kChoiceBytes)) {
        zero_bytes(slot, static_cast<uint32_t>(sizeof(*slot)));
        return RS_E_INVAL;
    }
    return config_finish(slot);
}

rs_status rs_host_add_pack(const char *id, const char *name, const char *version,
                           rs_pack_mode mode, uint32_t override_count, bool active) {
    HostState &h = g_host;
    size_t n = 0;
    size_t vn = 0;
    if (!id || !valid_id(id, 2, RS_MAX_PACK_ID_BYTES)) {
        return RS_E_INVAL;
    }
    if (!name || !bounded_len(name, RS_MAX_PACK_NAME_BYTES, &n) || n < 1u ||
        !utf8_valid(name, n)) {
        return RS_E_INVAL;
    }
    if (!version || !bounded_len(version, RS_MAX_PACK_VERSION_BYTES, &vn) || vn < 1u ||
        !utf8_valid(version, vn)) {
        return RS_E_INVAL;
    }
    const uint32_t raw_mode = enum_raw(&mode);
    if (raw_mode < static_cast<uint32_t>(RS_PACK_OVERLAY) ||
        raw_mode > static_cast<uint32_t>(RS_PACK_NEW)) {
        return RS_E_INVAL;
    }
    const rs_pack_mode pack_mode = static_cast<rs_pack_mode>(raw_mode);
    if (h.pack_count >= kMaxPacks) {
        return RS_E_NOMEM;
    }
    if (find_pack(id) != nullptr) {
        return RS_E_INVAL;
    }
    PackSlot *p = &h.packs[h.pack_count];
    zero_bytes(p, static_cast<uint32_t>(sizeof(*p)));
    copy_bytes(p->id, id, text_len(id) + 1u);
    copy_bytes(p->name, name, static_cast<uint32_t>(n) + 1u);
    copy_bytes(p->version, version, static_cast<uint32_t>(vn) + 1u);
    p->mode = pack_mode;
    p->override_count = override_count;
    /* rebuild/new are research-only and never active in v1.0. */
    p->active = active && (pack_mode == RS_PACK_OVERLAY || pack_mode == RS_PACK_PATCH);
    h.pack_count++;
    return RS_OK;
}

rs_status rs_host_add_hook_catalog(const char *catalog_id) {
    if (!catalog_id || !valid_id(catalog_id, 1, RS_MAX_CONFIG_KEY_BYTES)) {
        return RS_E_INVAL;
    }
    if (hook_catalog_find(catalog_id) != nullptr) {
        return RS_E_INVAL;
    }
    if (g_host.hook_catalog_count >= kMaxHookCatalog) {
        return RS_E_NOMEM;
    }
    char *dst = g_host.hook_catalog[g_host.hook_catalog_count];
    if (!copy_checked(dst, RS_MAX_CONFIG_KEY_BYTES + 1u, catalog_id, 1, RS_MAX_CONFIG_KEY_BYTES,
                      true)) {
        return RS_E_INVAL;
    }
    g_host.hook_catalog_count++;
    return RS_OK;
}

uint32_t rs_host_log_count(void) {
    return g_host.log_retained;
}

uint32_t rs_host_log_total(void) {
    return g_host.log_total;
}

uint32_t rs_host_config_count(void) {
    return g_host.config_count;
}

uint32_t rs_host_timer_count(void) {
    return g_host.timer_count;
}

int32_t rs_host_active_page(void) {
    return g_host.active_page;
}

const char *rs_host_log_line(uint32_t index, rs_log_level *out_level) {
    if (index >= g_host.log_retained) {
        return nullptr;
    }
    const uint32_t pos = (g_host.log_start + index) % kLogCapacity;
    if (out_level) {
        *out_level = g_host.logs[pos].level;
    }
    return g_host.logs[pos].msg;
}

const char *rs_host_config_full_key(const char *key) {
    const ConfigSlot *slot = find_config(key);
    return slot ? slot->full_key : nullptr;
}

uint32_t rs_host_page_count(void) {
    return g_host.page_count;
}

const char *rs_host_page_id(uint32_t page_index) {
    const UiPageHeader *hdr = page_header(page_index);
    return hdr ? arena_str(hdr->id_off) : nullptr;
}

const char *rs_host_page_title(uint32_t page_index) {
    const UiPageHeader *hdr = page_header(page_index);
    return hdr ? arena_str(hdr->title_off) : nullptr;
}

uint32_t rs_host_page_item_count(uint32_t page_index) {
    const UiPageHeader *hdr = page_header(page_index);
    return hdr ? hdr->item_count : 0u;
}

uint32_t rs_host_page_item_type(uint32_t page_index, uint32_t item_index) {
    const UiItem *item = page_item(page_index, item_index);
    return item ? item->type : 0xffffffffu;
}

const char *rs_host_page_item_id(uint32_t page_index, uint32_t item_index) {
    const UiItem *item = page_item(page_index, item_index);
    return item ? arena_str(item->id_off) : nullptr;
}

const char *rs_host_page_item_label(uint32_t page_index, uint32_t item_index) {
    const UiItem *item = page_item(page_index, item_index);
    return item ? arena_str(item->label_off) : nullptr;
}

const char *rs_host_page_item_help(uint32_t page_index, uint32_t item_index) {
    const UiItem *item = page_item(page_index, item_index);
    return item ? arena_str(item->help_off) : nullptr;
}

const char *rs_host_page_item_value_key(uint32_t page_index, uint32_t item_index) {
    const UiItem *item = page_item(page_index, item_index);
    return item ? arena_str(item->value_key_off) : nullptr;
}

const char *rs_host_page_item_submenu(uint32_t page_index, uint32_t item_index) {
    const UiItem *item = page_item(page_index, item_index);
    return item ? arena_str(item->submenu_off) : nullptr;
}

uint32_t rs_host_page_item_choice_count(uint32_t page_index, uint32_t item_index) {
    const UiItem *item = page_item(page_index, item_index);
    return item ? item->choice_count : 0u;
}

const char *rs_host_page_item_choice(uint32_t page_index, uint32_t item_index,
                                     uint32_t choice_index) {
    const UiItem *item = page_item(page_index, item_index);
    if (!item || choice_index >= item->choice_count) {
        return nullptr;
    }
    return reinterpret_cast<const char *>(g_ui_arena + item->choices_off +
                                          choice_index * (kChoiceBytes + 1u));
}

bool rs_host_page_item_number(uint32_t page_index, uint32_t item_index, double *min_out,
                              double *max_out, double *step_out) {
    const UiItem *item = page_item(page_index, item_index);
    if (!item || item->type != RS_UI_ITEM_NUMBER) {
        return false;
    }
    if (min_out) {
        *min_out = item->min_value;
    }
    if (max_out) {
        *max_out = item->max_value;
    }
    if (step_out) {
        *step_out = item->step;
    }
    return true;
}

} // extern "C"
