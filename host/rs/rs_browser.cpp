/* SPDX-License-Identifier: MIT */
/*
 * RetailStack full-screen mod browser state (freestanding, no file I/O).
 *
 * Product state lives in static storage.  The catalog block was validated by
 * the loader; the core validates every bound again and only reads it.
 */
#include "rs_browser.h"

#include "core/host.hpp"
#include "core/shared.hpp"
#include "core/view.hpp"
#include "ol/input.hpp"
#include "ol/text.hpp"
#include "rs_api.h"
#include "rs_catalog_block.h"

namespace ol {

namespace {

constexpr int32_t kListRows = 5;
constexpr uint64_t kMaxBytes = 4294967296ULL; /* 4 GiB */

struct BrowserState {
    bool open;
    bool detail;
    bool error;
    uint8_t filter; /* 0 ALL, 1 INSTALLED, 2 AVAILABLE, 3 UPDATES */
    int32_t selected;
    int32_t scroll;
    uint32_t pendingSequence;
    uint32_t pendingEntry;
    char message[96];
    uint8_t state[RS_CATALOG_MAX]; /* local overlay; copied from the block on reset */
};

BrowserState browser;
const RsCatalogBlock *catalog;
uint32_t catalogCount;

const char *const kFilterNames[] = {"ALL", "INSTALLED", "AVAILABLE", "UPDATES"};

void copy_text(char *out, uint32_t capacity, const char *text) {
    if (!out || capacity == 0u) {
        return;
    }
    uint32_t i = 0;
    if (text) {
        while (i + 1u < capacity && text[i] != '\0') {
            out[i] = text[i];
            i++;
        }
    }
    out[i] = '\0';
}

uint32_t text_length(const char *text) {
    uint32_t n = 0;
    if (text) {
        while (text[n] != '\0') {
            n++;
        }
    }
    return n;
}

bool string_ok(const RsCatalogBlock *block, uint32_t off, uint32_t max_len, bool required) {
    if (off == 0u) {
        return !required;
    }
    const uint8_t *base = reinterpret_cast<const uint8_t *>(block);
    uint32_t n = 0;
    while (off + n < block->total_bytes && base[off + n] != 0u) {
        n++;
        if (n > max_len) {
            return false;
        }
    }
    if (off + n >= block->total_bytes) {
        return false;
    }
    return n > 0u || !required;
}

bool catalog_valid(const RsCatalogBlock *block, uint32_t size) {
    if (!block || size < RS_CATALOG_BLOCK_MIN_BYTES) {
        return false;
    }
    if (block->magic != RS_CATALOG_BLOCK_MAGIC || block->version != RS_CATALOG_BLOCK_VERSION ||
        block->reserved != 0u || (block->flags != 0u && block->flags != RS_CATALOG_FLAG_SAFE_MODE)) {
        return false;
    }
    if (block->total_bytes < RS_CATALOG_BLOCK_MIN_BYTES || block->total_bytes > size ||
        block->total_bytes > RS_CATALOG_BLOCK_MAX_BYTES || block->entry_count > RS_CATALOG_MAX) {
        return false;
    }
    for (uint32_t i = 0; i < block->entry_count; i++) {
        const RsCatalogEntryRecord *e = rs_catalog_entry(block, i);
        if (!e || e->kind > RS_CATALOG_KIND_VEHICLE_PACK || e->state > RS_CATALOG_STATE_UPDATE ||
            e->reserved != 0u || e->reserved2 != 0u || e->size == 0u || e->size > kMaxBytes) {
            return false;
        }
        if (!string_ok(block, e->id_off, 32u, true) || !string_ok(block, e->name_off, 80u, true) ||
            !string_ok(block, e->author_off, 64u, true) || !string_ok(block, e->version_off, 32u, true) ||
            !string_ok(block, e->kind_off, 32u, true) || !string_ok(block, e->runtime_off, 32u, true) ||
            !string_ok(block, e->summary_off, 240u, false) || !string_ok(block, e->requires_off, 80u, false) ||
            !string_ok(block, e->source_off, 240u, false) ||
            !string_ok(block, e->installed_version_off, 32u, false)) {
            return false;
        }
    }
    return true;
}

const char *str_at(const RsCatalogBlock *block, uint32_t off) {
    if (!block || off == 0u || off >= block->total_bytes) {
        return "";
    }
    return reinterpret_cast<const char *>(reinterpret_cast<const uint8_t *>(block) + off);
}

bool safe_mode() {
    const Host *h = host();
    return (catalog && (catalog->flags & RS_CATALOG_FLAG_SAFE_MODE) != 0u) ||
           (h != nullptr && (h->rsHostFlags & RS_HOST_FLAG_SAFE_MODE) != 0u);
}

const char *state_label(uint8_t state) {
    switch (state) {
    case RS_CATALOG_STATE_QUEUED:
        return "QUEUED";
    case RS_CATALOG_STATE_INSTALLED:
        return "INSTALLED";
    case RS_CATALOG_STATE_UPDATE:
        return "UPDATE";
    default:
        return "AVAILABLE";
    }
}

const char *action_label(uint8_t state) {
    switch (state) {
    case RS_CATALOG_STATE_QUEUED:
        return "QUEUED";
    case RS_CATALOG_STATE_INSTALLED:
        return "INSTALLED";
    case RS_CATALOG_STATE_UPDATE:
        return "STAGE UPDATE";
    default:
        return "STAGE";
    }
}

bool matches_filter(uint8_t state, uint8_t filter) {
    switch (filter) {
    case 1u:
        return state == RS_CATALOG_STATE_INSTALLED || state == RS_CATALOG_STATE_UPDATE;
    case 2u:
        return state == RS_CATALOG_STATE_AVAILABLE || state == RS_CATALOG_STATE_QUEUED;
    case 3u:
        return state == RS_CATALOG_STATE_UPDATE;
    default:
        return true;
    }
}

uint32_t filtered_count() {
    uint32_t count = 0;
    for (uint32_t i = 0; i < catalogCount; i++) {
        if (matches_filter(browser.state[i], browser.filter)) {
            count++;
        }
    }
    return count;
}

int32_t entry_for_visible(uint32_t position) {
    uint32_t seen = 0;
    for (uint32_t i = 0; i < catalogCount; i++) {
        if (!matches_filter(browser.state[i], browser.filter)) {
            continue;
        }
        if (seen == position) {
            return static_cast<int32_t>(i);
        }
        seen++;
    }
    return -1;
}

void clamp_selection() {
    const uint32_t count = filtered_count();
    if (count == 0u) {
        browser.selected = 0;
        browser.scroll = 0;
        return;
    }
    if (browser.selected < 0) {
        browser.selected = static_cast<int32_t>(count) - 1;
    } else if (static_cast<uint32_t>(browser.selected) >= count) {
        browser.selected = 0;
    }
    const int32_t most_start = static_cast<int32_t>(count) - kListRows;
    int32_t start = browser.selected - (kListRows / 2);
    if (start > most_start) {
        start = most_start;
    }
    if (start < 0) {
        start = 0;
    }
    browser.scroll = start;
}

void clear_message() {
    browser.message[0] = '\0';
    browser.error = false;
}

void set_message(const char *text, bool is_error) {
    copy_text(browser.message, sizeof browser.message, text);
    browser.error = is_error;
}

uint8_t block_entry_state(uint32_t index) {
    if (!catalog || index >= catalogCount) {
        return RS_CATALOG_STATE_AVAILABLE;
    }
    const RsCatalogEntryRecord *entry = rs_catalog_entry(catalog, index);
    if (!entry) {
        return RS_CATALOG_STATE_AVAILABLE;
    }
    const uint32_t value = __atomic_load_n(
        reinterpret_cast<const volatile uint32_t *>(&entry->state), __ATOMIC_ACQUIRE);
    return value <= RS_CATALOG_STATE_UPDATE ? static_cast<uint8_t>(value) : RS_CATALOG_STATE_AVAILABLE;
}

/* The loader updates the mapped catalog block when the host worker finishes. */
void sync_states(bool announce) {
    bool changed = false;
    for (uint32_t i = 0; i < catalogCount; i++) {
        const uint8_t next = block_entry_state(i);
        const uint8_t previous = browser.state[i];
        if (next == previous) {
            continue;
        }
        browser.state[i] = next;
        changed = true;
        if (announce && browser.open && previous == RS_CATALOG_STATE_QUEUED) {
            const RsCatalogEntryRecord *entry = rs_catalog_entry(catalog, i);
            const char *name = entry ? str_at(catalog, entry->name_off) : "";
            if (next == RS_CATALOG_STATE_INSTALLED || next == RS_CATALOG_STATE_UPDATE) {
                char text[96];
                TextWriter writer(text);
                writer.append("Installed ", name);
                set_message(text, false);
            } else if (next == RS_CATALOG_STATE_AVAILABLE) {
                set_message("Request removed", true);
            }
        }
    }
    if (changed) {
        clamp_selection();
    }
}

void cycle_filter(int32_t direction) {
    int32_t next = static_cast<int32_t>(browser.filter) + direction;
    if (next < 0) {
        next = 3;
    } else if (next > 3) {
        next = 0;
    }
    browser.filter = static_cast<uint8_t>(next);
    browser.selected = 0;
    browser.scroll = 0;
    browser.detail = false;
    /* Changing the filter never clears a queued message or a stage request. */
}

void format_size(uint64_t size, char *out, uint32_t capacity) {
    TextWriter writer(out, capacity);
    constexpr uint64_t gib = 1ULL << 30;
    constexpr uint64_t mib = 1ULL << 20;
    constexpr uint64_t kib = 1ULL << 10;
    if (size >= gib) {
        const uint64_t hundredths = (size * 100ULL + (gib / 2ULL)) / gib;
        writer.append(hundredths / 100ULL).append('.').append(static_cast<uint32_t>(hundredths % 100ULL))
            .append(" GB");
    } else if (size >= mib) {
        const uint64_t tenths = (size * 10ULL + (mib / 2ULL)) / mib;
        writer.append(tenths / 10ULL).append('.').append(static_cast<uint32_t>(tenths % 10ULL)).append(" MB");
    } else if (size >= kib) {
        writer.append(static_cast<uint64_t>((size + (kib / 2ULL)) / kib)).append(" KB");
    } else {
        writer.append(size).append(" B");
    }
    if (capacity > 0u && writer.length() == 0u) {
        out[0] = '\0';
    }
}

uint32_t current_entry_index() {
    if (filtered_count() == 0u) {
        return RS_CATALOG_MAX;
    }
    const int32_t idx = entry_for_visible(static_cast<uint32_t>(browser.selected));
    return idx < 0 ? RS_CATALOG_MAX : static_cast<uint32_t>(idx);
}

void stage_current() {
    const uint32_t index = current_entry_index();
    if (index >= catalogCount) {
        set_message("No mod selected", true);
        return;
    }
    const uint8_t state = browser.state[index];
    const RsCatalogEntryRecord *entry = rs_catalog_entry(catalog, index);
    const char *name = entry ? str_at(catalog, entry->name_off) : "";
    if (state == RS_CATALOG_STATE_INSTALLED) {
        set_message("Already installed", false);
        return;
    }
    if (state == RS_CATALOG_STATE_QUEUED) {
        set_message("Already queued", false);
        return;
    }
    if (safe_mode()) {
        set_message("Safe mode: staging is off", true);
        return;
    }
    const Host *h = host();
    if (!h || !h->shared || h->shared->magic != SharedBlock::expectedMagic) {
        set_message("Loader mailbox unavailable", true);
        return;
    }
    SharedBlock *shared = h->shared;
    const uint32_t id_len = text_length(entry ? str_at(catalog, entry->id_off) : "");
    if (!entry || id_len < 2u || id_len >= SharedBlock::browserIdCapacity) {
        set_message("Mod id is not valid", true);
        return;
    }
    uint32_t sequence = __atomic_load_n(&shared->browserRequestSequence, __ATOMIC_RELAXED);
    const uint32_t odd = (sequence + 1u) | 1u;
    __atomic_store_n(&shared->browserRequestSequence, odd, __ATOMIC_SEQ_CST);
    __atomic_store_n(&shared->browserRequestAction, SharedBlock::browserActionStage, __ATOMIC_RELAXED);
    __builtin_memset(shared->browserRequestId, 0, sizeof shared->browserRequestId);
    const char *id = str_at(catalog, entry->id_off);
    for (uint32_t i = 0; i < id_len; i++) {
        shared->browserRequestId[i] = id[i];
    }
    browser.pendingSequence = odd + 1u;
    browser.pendingEntry = index;
    __atomic_store_n(&shared->browserRequestSequence, browser.pendingSequence, __ATOMIC_RELEASE);
    char text[96];
    TextWriter writer(text);
    writer.append("Queueing ", name, "...");
    set_message(text, false);
}

} // namespace

void rsBrowserReset() {
    __builtin_memset(&browser, 0, sizeof browser);
    catalog = nullptr;
    catalogCount = 0;
    const Host *h = host();
    if (!h || !h->rsCatalog) {
        return;
    }
    const auto *block = static_cast<const RsCatalogBlock *>(h->rsCatalog);
    const uint32_t size = static_cast<uint32_t>(h->rsCatalogSize);
    if (!catalog_valid(block, size)) {
        return;
    }
    catalog = block;
    catalogCount = block->entry_count;
    if (h->rsCatalogCount < catalogCount) {
        catalogCount = h->rsCatalogCount;
    }
    for (uint32_t i = 0; i < catalogCount; i++) {
        const RsCatalogEntryRecord *entry = rs_catalog_entry(block, i);
        browser.state[i] = entry ? static_cast<uint8_t>(entry->state) : RS_CATALOG_STATE_AVAILABLE;
    }
}

bool rsBrowserIsOpen() {
    return browser.open;
}

void rsBrowserOpen() {
    browser.open = true;
    browser.detail = false;
    browser.filter = 0;
    browser.selected = 0;
    browser.scroll = 0;
    clear_message();
    sync_states(false);
}

void rsBrowserClose() {
    browser.open = false;
    browser.detail = false;
    clear_message();
}

uint32_t rsBrowserUsedButtons() {
    return browser.open ? (buttons::l1 | buttons::r1) : 0u;
}

void rsBrowserHandleInput(const Input &input) {
    if (!browser.open) {
        return;
    }
    const bool left_shoulder = input.isPressed(buttons::l1);
    const bool right_shoulder = input.isPressed(buttons::r1);
    if (left_shoulder != right_shoulder) {
        cycle_filter(right_shoulder ? 1 : -1);
        return;
    }
    const bool left = input.isPressed(buttons::padLeft);
    const bool right = input.isPressed(buttons::padRight);
    if (left != right) {
        cycle_filter(right ? 1 : -1);
        return;
    }
    const uint32_t count = filtered_count();
    if (input.isPressed(buttons::padUp)) {
        if (!browser.detail && count > 0u) {
            browser.selected--;
        }
        clamp_selection();
        return;
    }
    if (input.isPressed(buttons::padDown)) {
        if (!browser.detail && count > 0u) {
            browser.selected++;
        }
        clamp_selection();
        return;
    }
    if (input.isPressed(buttons::cross)) {
        if (!browser.detail) {
            if (count > 0u) {
                browser.detail = true;
            } else {
                set_message("No mods match filter", true);
            }
        } else {
            stage_current();
        }
        return;
    }
    if (input.isPressed(buttons::circle)) {
        if (browser.detail) {
            browser.detail = false;
        } else {
            rsBrowserClose();
        }
    }
}

void rsBrowserPoll() {
    sync_states(browser.open);
    if (browser.pendingSequence == 0u) {
        return;
    }
    const Host *h = host();
    if (!h || !h->shared) {
        return;
    }
    SharedBlock *shared = h->shared;
    const uint32_t ack = __atomic_load_n(&shared->browserAckSequence, __ATOMIC_ACQUIRE);
    if (ack != browser.pendingSequence) {
        return;
    }
    const uint32_t status = __atomic_load_n(&shared->browserAckStatus, __ATOMIC_ACQUIRE);
    const uint32_t index = browser.pendingEntry;
    browser.pendingSequence = 0;
    browser.pendingEntry = 0;
    const RsCatalogEntryRecord *entry = index < catalogCount ? rs_catalog_entry(catalog, index) : nullptr;
    const char *name = entry ? str_at(catalog, entry->name_off) : "";
    if (status == SharedBlock::browserStatusOk) {
        if (index < catalogCount && browser.state[index] != RS_CATALOG_STATE_INSTALLED) {
            browser.state[index] = RS_CATALOG_STATE_QUEUED;
            clamp_selection();
        }
        if (browser.open) {
            char text[96];
            TextWriter writer(text);
            writer.append("Queued ", name);
            set_message(text, false);
        }
        return;
    }
    if (!browser.open) {
        return;
    }
    if (status == SharedBlock::browserStatusDenied) {
        set_message(safe_mode() ? "Safe mode: staging is off" : "Request denied", true);
    } else if (status == SharedBlock::browserStatusUnknown) {
        set_message("Mod not in loader catalog", true);
    } else {
        set_message("Mailbox write failed", true);
    }
}

void rsBrowserFillView(View &view) {
    if (!browser.open) {
        return;
    }
    BrowserView &b = view.browser;
    __builtin_memset(&b, 0, sizeof b);
    b.open = true;
    b.detail = browser.detail;
    b.safeMode = safe_mode();
    b.error = browser.error;
    b.filter = browser.filter;
    copy_text(b.title, sizeof b.title, "FLAN MOD MENU");
    copy_text(b.filterName, sizeof b.filterName, kFilterNames[browser.filter < 4u ? browser.filter : 0u]);
    copy_text(b.message, sizeof b.message, browser.message);
    const uint32_t count = filtered_count();
    b.total = static_cast<int32_t>(catalogCount);
    b.shown = static_cast<int32_t>(count);
    b.selected = browser.selected;
    b.hasSelection = count > 0u;
    copy_text(b.actionLabel, sizeof b.actionLabel, browser.detail ? "STAGE" : "OPEN DETAILS");
    const int32_t visible = static_cast<int32_t>(count);
    b.rowCount = visible - browser.scroll;
    if (b.rowCount < 0) {
        b.rowCount = 0;
    }
    if (b.rowCount > kListRows) {
        b.rowCount = kListRows;
    }
    for (int32_t row = 0; row < b.rowCount; row++) {
        const int32_t idx = entry_for_visible(static_cast<uint32_t>(browser.scroll + row));
        if (idx < 0) {
            continue;
        }
        const RsCatalogEntryRecord *e = rs_catalog_entry(catalog, static_cast<uint32_t>(idx));
        if (!e) {
            continue;
        }
        BrowserRowView &r = b.rows[row];
        r.selected = (browser.scroll + row) == browser.selected;
        copy_text(r.name, sizeof r.name, str_at(catalog, e->name_off));
        copy_text(r.state, sizeof r.state, state_label(browser.state[idx]));
        char size[24];
        format_size(e->size, size, sizeof size);
        TextWriter meta(r.meta);
        meta.append(str_at(catalog, e->author_off), "  V", str_at(catalog, e->version_off), "  ",
                    str_at(catalog, e->kind_off), "  ", size);
    }
    if (count == 0u) {
        return;
    }
    const uint32_t index = current_entry_index();
    if (index >= catalogCount) {
        return;
    }
    const RsCatalogEntryRecord *e = rs_catalog_entry(catalog, index);
    if (!e) {
        return;
    }
    b.hasSelection = true;
    copy_text(b.name, sizeof b.name, str_at(catalog, e->name_off));
    copy_text(b.version, sizeof b.version, str_at(catalog, e->version_off));
    copy_text(b.installedVersion, sizeof b.installedVersion, str_at(catalog, e->installed_version_off));
    copy_text(b.author, sizeof b.author, str_at(catalog, e->author_off));
    copy_text(b.kind, sizeof b.kind, str_at(catalog, e->kind_off));
    copy_text(b.state, sizeof b.state, state_label(browser.state[index]));
    format_size(e->size, b.size, sizeof b.size);
    copy_text(b.runtime, sizeof b.runtime, str_at(catalog, e->runtime_off));
    copy_text(b.needs, sizeof b.needs, str_at(catalog, e->requires_off));
    copy_text(b.source, sizeof b.source, str_at(catalog, e->source_off));
    copy_text(b.summary, sizeof b.summary, str_at(catalog, e->summary_off));
    copy_text(b.actionLabel, sizeof b.actionLabel,
              browser.detail ? action_label(browser.state[index]) : "OPEN DETAILS");
}

} // namespace ol
