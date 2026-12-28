/* SPDX-License-Identifier: MIT */
/*
 * RetailStack mod host simulator implementation.  Host-only test harness;
 * no kernel calls, no game process, no Luau VM, no native calls.
 */
#include "rs_sim.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------------- */
/* Small safe-string helpers                                                 */
/* ------------------------------------------------------------------------- */

static rs_sim_host *ctx(void *host) {
    return (rs_sim_host *)host;
}

static bool is_safe(const rs_sim_host *h) {
    return (h->host_flags & RS_HOST_FLAG_SAFE_MODE) != 0u;
}

static bool is_alnum_lower(char c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

/* Length check: true and *out_len set when a NUL exists at index <= max_len. */
static bool bounded_len(const char *s, size_t max_len, size_t *out_len) {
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
static bool valid_id_kind(const char *s, size_t min_len, size_t max_len) {
    size_t n = 0;
    if (!bounded_len(s, max_len, &n) || n < min_len) {
        return false;
    }
    if (!is_alnum_lower(s[0])) {
        return false;
    }
    for (size_t i = 1; i < n; i++) {
        char c = s[i];
        if (!is_alnum_lower(c) && c != '_' && c != '.' && c != '-') {
            return false;
        }
    }
    return true;
}

static bool utf8_valid(const char *s, size_t n) {
    const unsigned char *p = (const unsigned char *)s;
    size_t i = 0;
    while (i < n) {
        unsigned int c = p[i];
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
            unsigned int c1 = p[i + 1u];
            unsigned int c2 = p[i + 2u];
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
            unsigned int c1 = p[i + 1u];
            unsigned int c2 = p[i + 2u];
            unsigned int c3 = p[i + 3u];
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
static bool copy_checked(char *dst, size_t cap, const char *src, size_t min_len, size_t max_len,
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
    memcpy(dst, src, n);
    dst[n] = '\0';
    return true;
}

static void log_push(rs_sim_host *h, rs_log_level level, const char *msg) {
    if (!h) {
        return;
    }
    if ((int)level < (int)RS_LOG_INFO || (int)level > (int)RS_LOG_ERROR) {
        level = RS_LOG_INFO;
    }
    if (!msg) {
        msg = "(null)";
    }
    size_t n = 0;
    while (n < RS_MAX_TEXT_BYTES && msg[n] != '\0') {
        n++;
    }
    uint32_t pos;
    if (h->log_retained < RS_SIM_LOG_CAPACITY) {
        pos = (h->log_start + h->log_retained) % RS_SIM_LOG_CAPACITY;
        h->log_retained++;
    } else {
        pos = h->log_start;
        h->log_start = (h->log_start + 1u) % RS_SIM_LOG_CAPACITY;
    }
    h->logs[pos].level = level;
    memcpy(h->logs[pos].msg, msg, n);
    h->logs[pos].msg[n] = '\0';
    h->log_total++;
}

static rs_handle alloc_handle(rs_sim_host *h) {
    h->next_handle++;
    if (h->next_handle == 0u) {
        h->next_handle = 1u;
    }
    return (rs_handle)h->next_handle;
}

/* ------------------------------------------------------------------------- */
/* Config schema/values                                                      */
/* ------------------------------------------------------------------------- */

static rs_sim_config_slot *find_config(rs_sim_host *h, const char *key) {
    if (!h || !key) {
        return NULL;
    }
    for (uint32_t i = 0; i < h->config_count; i++) {
        if (h->config[i].used && strcmp(h->config[i].key, key) == 0) {
            return &h->config[i];
        }
    }
    return NULL;
}

static const rs_sim_config_slot *find_config_c(const rs_sim_host *h, const char *key) {
    if (!h || !key) {
        return NULL;
    }
    for (uint32_t i = 0; i < h->config_count; i++) {
        if (h->config[i].used && strcmp(h->config[i].key, key) == 0) {
            return &h->config[i];
        }
    }
    return NULL;
}

static bool step_aligned(double value, bool has_min, double minv, double stepv) {
    double origin = has_min ? minv : 0.0;
    double q = (value - origin) / stepv;
    double tol = 1e-9 * (fabs(q) > 1.0 ? fabs(q) : 1.0);
    return fabs(q - round(q)) <= tol;
}

static bool validate_value_for_slot(const rs_sim_config_slot *slot, const rs_value *v) {
    if (!slot || !v) {
        return false;
    }
    switch (slot->type) {
        case RS_CFG_BOOL:
            return v->type == RS_VALUE_BOOL;
        case RS_CFG_INT:
            if (v->type != RS_VALUE_INT) {
                return false;
            }
            if (slot->has_min && (double)v->as.i < slot->minv) {
                return false;
            }
            if (slot->has_max && (double)v->as.i > slot->maxv) {
                return false;
            }
            if (slot->has_step && !step_aligned((double)v->as.i, slot->has_min, slot->minv, slot->stepv)) {
                return false;
            }
            return true;
        case RS_CFG_FLOAT:
            if (v->type != RS_VALUE_FLOAT || !isfinite(v->as.f)) {
                return false;
            }
            if (slot->has_min && v->as.f < slot->minv) {
                return false;
            }
            if (slot->has_max && v->as.f > slot->maxv) {
                return false;
            }
            if (slot->has_step && !step_aligned(v->as.f, slot->has_min, slot->minv, slot->stepv)) {
                return false;
            }
            return true;
        case RS_CFG_STRING:
        case RS_CFG_CHOICE: {
            if (v->type != RS_VALUE_STRING) {
                return false;
            }
            if (v->str_len > RS_MAX_CONFIG_STRING_BYTES) {
                return false;
            }
            if (memchr(v->str, '\0', v->str_len) != NULL) {
                return false;
            }
            if (v->str[v->str_len] != '\0') {
                return false;
            }
            if (!utf8_valid(v->str, v->str_len)) {
                return false;
            }
            if (slot->type == RS_CFG_STRING) {
                uint32_t limit = slot->max_len ? slot->max_len : RS_MAX_CONFIG_STRING_BYTES;
                return v->str_len <= limit;
            }
            if (v->str_len > RS_SIM_CHOICE_BYTES) {
                return false;
            }
            for (uint32_t i = 0; i < slot->choice_count; i++) {
                if (strcmp(v->str, slot->choices[i]) == 0) {
                    return true;
                }
            }
            return false;
        }
        default:
            return false;
    }
}

static bool make_string_value(rs_value *v, const char *s, size_t max_len) {
    memset(v, 0, sizeof(*v));
    size_t n = 0;
    if (!s || !bounded_len(s, max_len, &n) || n > RS_MAX_CONFIG_STRING_BYTES) {
        return false;
    }
    if (!utf8_valid(s, n)) {
        return false;
    }
    v->type = RS_VALUE_STRING;
    v->str_len = (uint32_t)n;
    memcpy(v->str, s, n);
    v->str[n] = '\0';
    return true;
}

/* Reserves the next config slot in place (count not incremented until success). */
static rs_sim_config_slot *config_prepare(rs_sim_host *h, const char *key, rs_status *status) {
    *status = RS_E_INVAL;
    if (!h || !key || !valid_id_kind(key, 1, RS_MAX_CONFIG_KEY_BYTES)) {
        return NULL;
    }
    if (find_config(h, key) != NULL) {
        return NULL;
    }
    if (h->config_count >= RS_SIM_MAX_CONFIG_KEYS) {
        *status = RS_E_NOMEM;
        return NULL;
    }
    rs_sim_config_slot *slot = &h->config[h->config_count];
    memset(slot, 0, sizeof(*slot));
    if (!copy_checked(slot->key, sizeof(slot->key), key, 1, RS_MAX_CONFIG_KEY_BYTES, true)) {
        return NULL;
    }
    int n = snprintf(slot->full_key, sizeof(slot->full_key), "mod.%s.%s", h->mod_id, slot->key);
    if (n < 0 || (size_t)n >= sizeof(slot->full_key)) {
        return NULL;
    }
    *status = RS_OK;
    return slot;
}

static rs_status config_finish(rs_sim_host *h, rs_sim_config_slot *slot) {
    if (slot->has_default && !validate_value_for_slot(slot, &slot->def)) {
        memset(slot, 0, sizeof(*slot));
        return RS_E_INVAL;
    }
    slot->used = true;
    h->config_count++;
    return RS_OK;
}

rs_status rs_sim_add_config_bool(rs_sim_host *h, const char *key, bool has_default, bool def) {
    rs_status st = RS_E_INVAL;
    rs_sim_config_slot *slot = config_prepare(h, key, &st);
    if (!slot) {
        return st;
    }
    slot->type = RS_CFG_BOOL;
    slot->has_default = has_default;
    if (has_default) {
        slot->def.type = RS_VALUE_BOOL;
        slot->def.as.b = def;
    }
    return config_finish(h, slot);
}

rs_status rs_sim_add_config_int(rs_sim_host *h, const char *key, bool has_default, int64_t def,
                                bool has_min, int64_t min, bool has_max, int64_t max,
                                bool has_step, uint32_t step) {
    if (has_step && step == 0u) {
        return RS_E_INVAL;
    }
    if (has_min && has_max && min > max) {
        return RS_E_INVAL;
    }
    rs_status st = RS_E_INVAL;
    rs_sim_config_slot *slot = config_prepare(h, key, &st);
    if (!slot) {
        return st;
    }
    slot->type = RS_CFG_INT;
    slot->has_min = has_min;
    slot->minv = (double)min;
    slot->has_max = has_max;
    slot->maxv = (double)max;
    slot->has_step = has_step;
    slot->stepv = (double)step;
    slot->has_default = has_default;
    if (has_default) {
        slot->def.type = RS_VALUE_INT;
        slot->def.as.i = def;
    }
    return config_finish(h, slot);
}

rs_status rs_sim_add_config_float(rs_sim_host *h, const char *key, bool has_default, double def,
                                  bool has_min, double min, bool has_max, double max,
                                  bool has_step, double step) {
    if (has_min && !isfinite(min)) {
        return RS_E_INVAL;
    }
    if (has_max && !isfinite(max)) {
        return RS_E_INVAL;
    }
    if (has_step && (!isfinite(step) || step <= 0.0)) {
        return RS_E_INVAL;
    }
    if (has_min && has_max && min > max) {
        return RS_E_INVAL;
    }
    if (has_default && !isfinite(def)) {
        return RS_E_INVAL;
    }
    rs_status st = RS_E_INVAL;
    rs_sim_config_slot *slot = config_prepare(h, key, &st);
    if (!slot) {
        return st;
    }
    slot->type = RS_CFG_FLOAT;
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
    return config_finish(h, slot);
}

rs_status rs_sim_add_config_string(rs_sim_host *h, const char *key, bool has_default, const char *def,
                                   uint32_t max_len) {
    if (max_len < 1u || max_len > RS_MAX_CONFIG_STRING_BYTES) {
        return RS_E_INVAL;
    }
    if (has_default && !def) {
        return RS_E_INVAL;
    }
    rs_status st = RS_E_INVAL;
    rs_sim_config_slot *slot = config_prepare(h, key, &st);
    if (!slot) {
        return st;
    }
    slot->type = RS_CFG_STRING;
    slot->max_len = max_len;
    slot->has_default = has_default;
    if (has_default && !make_string_value(&slot->def, def, max_len)) {
        memset(slot, 0, sizeof(*slot));
        return RS_E_INVAL;
    }
    return config_finish(h, slot);
}

rs_status rs_sim_add_config_choice(rs_sim_host *h, const char *key, const char *const *choices,
                                   uint32_t count, const char *def) {
    if (!choices || count < 2u || count > RS_SIM_MAX_CHOICES) {
        return RS_E_INVAL;
    }
    char local[RS_SIM_MAX_CHOICES][RS_SIM_CHOICE_BYTES + 1u];
    memset(local, 0, sizeof(local));
    for (uint32_t i = 0; i < count; i++) {
        if (!copy_checked(local[i], sizeof(local[i]), choices[i], 1, RS_SIM_CHOICE_BYTES, true)) {
            return RS_E_INVAL;
        }
        for (uint32_t j = 0; j < i; j++) {
            if (strcmp(local[i], local[j]) == 0) {
                return RS_E_INVAL;
            }
        }
    }
    if (def != NULL && !bounded_len(def, RS_SIM_CHOICE_BYTES, &(size_t){0})) {
        return RS_E_INVAL;
    }
    rs_status st = RS_E_INVAL;
    rs_sim_config_slot *slot = config_prepare(h, key, &st);
    if (!slot) {
        return st;
    }
    slot->type = RS_CFG_CHOICE;
    slot->choice_count = count;
    for (uint32_t i = 0; i < count; i++) {
        memcpy(slot->choices[i], local[i], RS_SIM_CHOICE_BYTES + 1u);
    }
    slot->has_default = def != NULL;
    if (def != NULL && !make_string_value(&slot->def, def, RS_SIM_CHOICE_BYTES)) {
        memset(slot, 0, sizeof(*slot));
        return RS_E_INVAL;
    }
    return config_finish(h, slot);
}

/* ------------------------------------------------------------------------- */
/* UI descriptor validation                                                  */
/* ------------------------------------------------------------------------- */

static bool parse_value_key(const rs_sim_host *h, const char *key, char *dst, size_t cap) {
    if (!key) {
        dst[0] = '\0';
        return true;
    }
    if (!valid_id_kind(key, 1, RS_MAX_CONFIG_KEY_BYTES)) {
        return false;
    }
    if (find_config_c(h, key) == NULL) {
        return false;
    }
    return copy_checked(dst, cap, key, 1, RS_MAX_CONFIG_KEY_BYTES, true);
}

static rs_status validate_page_descriptor(const rs_sim_host *h, const rs_ui_page *page,
                                          rs_sim_ui_page *out) {
    if (!page || page->size != (uint32_t)sizeof(rs_ui_page) || page->flags != 0u) {
        return RS_E_INVAL;
    }
    if (!page->id || !valid_id_kind(page->id, 1, RS_MAX_PAGE_ID_BYTES)) {
        return RS_E_INVAL;
    }
    if (!copy_checked(out->id, sizeof(out->id), page->id, 1, RS_MAX_PAGE_ID_BYTES, true)) {
        return RS_E_INVAL;
    }
    if (!copy_checked(out->title, sizeof(out->title), page->title, 1, RS_MAX_PAGE_TITLE_BYTES, true)) {
        return RS_E_INVAL;
    }
    if (page->item_count > RS_MAX_UI_ITEMS) {
        return RS_E_INVAL;
    }
    if (page->item_count > 0u && !page->items) {
        return RS_E_INVAL;
    }
    for (uint32_t i = 0; i < page->item_count; i++) {
        const rs_ui_item *it = &page->items[i];
        rs_sim_ui_item *dst = &out->items[i];
        if (it->size != (uint32_t)sizeof(rs_ui_item) || it->flags != 0u) {
            return RS_E_INVAL;
        }
        int typ = (int)it->type;
        if (typ < (int)RS_UI_ITEM_SUBMENU || typ > (int)RS_UI_ITEM_INFO) {
            return RS_E_INVAL;
        }
        dst->type = it->type;
        if (!it->id || !valid_id_kind(it->id, 1, RS_MAX_ITEM_ID_BYTES)) {
            return RS_E_INVAL;
        }
        for (uint32_t j = 0; j < i; j++) {
            if (strcmp(out->items[j].id, it->id) == 0) {
                return RS_E_INVAL;
            }
        }
        if (!copy_checked(dst->id, sizeof(dst->id), it->id, 1, RS_MAX_ITEM_ID_BYTES, true)) {
            return RS_E_INVAL;
        }
        if (!copy_checked(dst->label, sizeof(dst->label), it->label, 1, RS_MAX_ITEM_LABEL_BYTES, true)) {
            return RS_E_INVAL;
        }
        if (it->help != NULL &&
            !copy_checked(dst->help, sizeof(dst->help), it->help, 0, RS_MAX_TEXT_BYTES, false)) {
            return RS_E_INVAL;
        }
        switch (typ) {
            case RS_UI_ITEM_SUBMENU:
                if (!it->submenu_id || !valid_id_kind(it->submenu_id, 1, RS_MAX_PAGE_ID_BYTES) ||
                    it->choices != NULL || it->choice_count != 0u || it->value_key != NULL) {
                    return RS_E_INVAL;
                }
                if (!copy_checked(dst->submenu_id, sizeof(dst->submenu_id), it->submenu_id, 1,
                                  RS_MAX_PAGE_ID_BYTES, true)) {
                    return RS_E_INVAL;
                }
                break;
            case RS_UI_ITEM_TOGGLE:
                if (it->submenu_id != NULL || it->choices != NULL || it->choice_count != 0u) {
                    return RS_E_INVAL;
                }
                if (!parse_value_key(h, it->value_key, dst->value_key, sizeof(dst->value_key))) {
                    return RS_E_INVAL;
                }
                break;
            case RS_UI_ITEM_NUMBER:
                if (it->submenu_id != NULL || it->choices != NULL || it->choice_count != 0u) {
                    return RS_E_INVAL;
                }
                if (!isfinite(it->min_value) || !isfinite(it->max_value) || !isfinite(it->step) ||
                    it->min_value > it->max_value || it->step <= 0.0) {
                    return RS_E_INVAL;
                }
                if (!parse_value_key(h, it->value_key, dst->value_key, sizeof(dst->value_key))) {
                    return RS_E_INVAL;
                }
                dst->min_value = it->min_value;
                dst->max_value = it->max_value;
                dst->step = it->step;
                break;
            case RS_UI_ITEM_CHOICE:
                if (it->submenu_id != NULL || !it->choices || it->choice_count < 2u ||
                    it->choice_count > RS_MAX_UI_CHOICES) {
                    return RS_E_INVAL;
                }
                if (!parse_value_key(h, it->value_key, dst->value_key, sizeof(dst->value_key))) {
                    return RS_E_INVAL;
                }
                for (uint32_t j = 0; j < it->choice_count; j++) {
                    if (!copy_checked(dst->choices[j], sizeof(dst->choices[j]), it->choices[j], 1,
                                      RS_MAX_CHOICE_LABEL_BYTES, true)) {
                        return RS_E_INVAL;
                    }
                    for (uint32_t k = 0; k < j; k++) {
                        if (strcmp(dst->choices[j], dst->choices[k]) == 0) {
                            return RS_E_INVAL;
                        }
                    }
                }
                dst->choice_count = it->choice_count;
                break;
            case RS_UI_ITEM_ACTION:
            case RS_UI_ITEM_INFO:
                if (it->submenu_id != NULL || it->choices != NULL || it->choice_count != 0u ||
                    it->value_key != NULL) {
                    return RS_E_INVAL;
                }
                break;
            default:
                return RS_E_INVAL;
        }
    }
    out->item_count = page->item_count;
    return RS_OK;
}

/* ------------------------------------------------------------------------- */
/* rs_api implementation                                                     */
/* ------------------------------------------------------------------------- */

#define REQUIRE_HOST(h)  \
    do {                 \
        if (!(h)) {      \
            return RS_E_INVAL; \
        }                \
    } while (0)

#define REQUIRE_CAP(h, cap)                              \
    do {                                                 \
        if (((h)->capabilities & (uint32_t)(cap)) == 0u) { \
            return RS_E_DENIED;                          \
        }                                                \
    } while (0)

#define REQUIRE_NOT_SAFE(h)                  \
    do {                                     \
        if (is_safe(h)) {                    \
            return RS_E_STATE;               \
        }                                    \
    } while (0)

static void api_log(void *host, rs_log_level level, const char *msg) {
    rs_sim_host *h = ctx(host);
    if (!h) {
        return;
    }
    log_push(h, level, msg);
}

static const char *api_build_string(void *host) {
    rs_sim_host *h = ctx(host);
    if (!h) {
        return "01.003.001";
    }
    return h->build;
}

static rs_phase api_phase(void *host) {
    rs_sim_host *h = ctx(host);
    if (!h) {
        return RS_PHASE_A;
    }
    return h->phase;
}

static rs_status api_player_heal(void *host, int32_t amount) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_PLAYER);
    if (amount < 0 || amount > 10000) {
        return RS_E_INVAL;
    }
    REQUIRE_NOT_SAFE(h);
    if (!h->pal.player_exists) {
        return RS_E_NOTFOUND;
    }
    int32_t next = h->pal.health + amount;
    if (next > 100) {
        next = 100;
    }
    h->pal.health = next;
    return RS_OK;
}

static rs_status api_player_set_wanted(void *host, uint32_t level) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_PLAYER);
    if (level > 5u) {
        return RS_E_INVAL;
    }
    REQUIRE_NOT_SAFE(h);
    if (!h->pal.player_exists) {
        return RS_E_NOTFOUND;
    }
    h->pal.wanted = level;
    return RS_OK;
}

static rs_status api_player_set_invincible(void *host, bool enabled) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_PLAYER);
    REQUIRE_NOT_SAFE(h);
    if (!h->pal.player_exists) {
        return RS_E_NOTFOUND;
    }
    h->pal.invincible = enabled;
    return RS_OK;
}

static rs_status api_player_get_position(void *host, rs_vec3 *out) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_PLAYER);
    if (!out) {
        return RS_E_INVAL;
    }
    REQUIRE_NOT_SAFE(h);
    if (!h->pal.player_exists) {
        return RS_E_NOTFOUND;
    }
    *out = h->pal.pos;
    return RS_OK;
}

static rs_status api_vehicle_repair(void *host) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_VEHICLE);
    REQUIRE_NOT_SAFE(h);
    if (!h->pal.has_vehicle) {
        return RS_E_NOTFOUND;
    }
    h->pal.vehicle_repairs++;
    return RS_OK;
}

static rs_status api_vehicle_set_god(void *host, bool enabled) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_VEHICLE);
    REQUIRE_NOT_SAFE(h);
    if (!h->pal.has_vehicle) {
        return RS_E_NOTFOUND;
    }
    h->pal.vehicle_god = enabled;
    return RS_OK;
}

static rs_status api_vehicle_boost(void *host) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_VEHICLE);
    REQUIRE_NOT_SAFE(h);
    if (!h->pal.has_vehicle) {
        return RS_E_NOTFOUND;
    }
    h->pal.vehicle_boosts++;
    return RS_OK;
}

static rs_status api_vehicle_remove(void *host) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_VEHICLE);
    REQUIRE_NOT_SAFE(h);
    if (!h->pal.has_vehicle) {
        return RS_E_NOTFOUND;
    }
    h->pal.has_vehicle = false;
    h->pal.vehicle_god = false;
    return RS_OK;
}

static rs_status api_vehicle_spawn_stock(void *host, uint32_t model_hash) {
    rs_sim_host *h = ctx(host);
    (void)model_hash;
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_VEHICLE);
    /* Availability precedes argument/state validation: spawn is not proven yet. */
    return RS_E_UNSUPPORTED;
}

static rs_status api_world_set_weather(void *host, uint32_t weather_id) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_WORLD);
    if (h->weather_table_count == 0u) {
        return RS_E_UNSUPPORTED;
    }
    if (weather_id >= h->weather_table_count) {
        return RS_E_INVAL;
    }
    REQUIRE_NOT_SAFE(h);
    h->pal.weather_id = weather_id;
    return RS_OK;
}

static rs_status api_world_set_time(void *host, uint32_t hour, uint32_t minute) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_WORLD);
    if (hour > 23u || minute > 59u) {
        return RS_E_INVAL;
    }
    REQUIRE_NOT_SAFE(h);
    h->pal.hour = hour;
    h->pal.minute = minute;
    return RS_OK;
}

static rs_status api_world_freeze_time(void *host, bool frozen) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_WORLD);
    REQUIRE_NOT_SAFE(h);
    h->pal.time_frozen = frozen;
    return RS_OK;
}

static rs_status api_world_notify(void *host, const char *text) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_WORLD);
    size_t n = 0;
    if (!text || !bounded_len(text, RS_MAX_TEXT_BYTES, &n) || !utf8_valid(text, n)) {
        return RS_E_INVAL;
    }
    REQUIRE_NOT_SAFE(h);
    memcpy(h->pal.last_notify, text, n);
    h->pal.last_notify[n] = '\0';
    h->pal.notify_set = true;
    return RS_OK;
}

static rs_status api_movement_teleport_to_waypoint(void *host) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_MOVEMENT);
    return RS_E_UNSUPPORTED;
}

static rs_status api_ui_register_page(void *host, const rs_ui_page *page, rs_handle *out_page) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_UI);
    if (!page || !out_page) {
        return RS_E_INVAL;
    }
    rs_sim_ui_page *tmp = (rs_sim_ui_page *)calloc(1, sizeof(*tmp));
    if (!tmp) {
        return RS_E_NOMEM;
    }
    rs_status st = validate_page_descriptor(h, page, tmp);
    if (st != RS_OK) {
        free(tmp);
        return st;
    }
    for (uint32_t i = 0; i < h->page_count; i++) {
        if (strcmp(h->pages[i].id, tmp->id) == 0) {
            free(tmp);
            return RS_E_INVAL;
        }
    }
    if (is_safe(h)) {
        free(tmp);
        return RS_E_STATE;
    }
    if (h->page_count >= RS_SIM_MAX_PAGES) {
        free(tmp);
        return RS_E_NOMEM;
    }
    tmp->handle = alloc_handle(h);
    h->pages[h->page_count] = *tmp;
    *out_page = tmp->handle;
    h->page_count++;
    free(tmp);
    return RS_OK;
}

static rs_status api_ui_open_page(void *host, const char *page_id) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_UI);
    if (!page_id || !valid_id_kind(page_id, 1, RS_MAX_PAGE_ID_BYTES)) {
        return RS_E_INVAL;
    }
    REQUIRE_NOT_SAFE(h);
    for (uint32_t i = 0; i < h->page_count; i++) {
        if (strcmp(h->pages[i].id, page_id) == 0) {
            h->active_page = (int32_t)i;
            return RS_OK;
        }
    }
    return RS_E_NOTFOUND;
}

static rs_status api_config_get(void *host, const char *key, rs_value *out) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_CONFIG);
    if (!key || !valid_id_kind(key, 1, RS_MAX_CONFIG_KEY_BYTES) || !out) {
        return RS_E_INVAL;
    }
    rs_sim_config_slot *slot = find_config(h, key);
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

static rs_status api_config_set(void *host, const char *key, const rs_value *value) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_CONFIG);
    if (!key || !valid_id_kind(key, 1, RS_MAX_CONFIG_KEY_BYTES) || !value) {
        return RS_E_INVAL;
    }
    rs_sim_config_slot *slot = find_config(h, key);
    if (!slot) {
        return RS_E_NOTFOUND;
    }
    if (!validate_value_for_slot(slot, value)) {
        return RS_E_INVAL;
    }
    REQUIRE_NOT_SAFE(h);
    slot->current = *value;
    slot->has_current = true;
    return RS_OK;
}

static rs_status api_event_subscribe(void *host, rs_event_id event, rs_event_cb cb, void *user,
                                     rs_handle *out_sub) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_EVENTS);
    int ev = (int)event;
    if (ev < 0 || ev >= (int)RS_EVENT_COUNT || !cb || !out_sub) {
        return RS_E_INVAL;
    }
    REQUIRE_NOT_SAFE(h);
    if (h->event_sub_count >= RS_SIM_MAX_EVENT_SUBS) {
        return RS_E_NOMEM;
    }
    rs_sim_event_sub *sub = &h->event_subs[h->event_sub_count++];
    sub->handle = alloc_handle(h);
    sub->event = event;
    sub->cb = cb;
    sub->user = user;
    *out_sub = sub->handle;
    return RS_OK;
}

static int event_find_idx(const rs_sim_host *h, rs_handle handle) {
    for (uint32_t i = 0; i < h->event_sub_count; i++) {
        if (h->event_subs[i].handle == handle) {
            return (int)i;
        }
    }
    return -1;
}

static rs_status api_event_unsubscribe(void *host, rs_handle sub) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_EVENTS);
    REQUIRE_NOT_SAFE(h);
    int idx = event_find_idx(h, sub);
    if (idx < 0) {
        return RS_E_NOTFOUND;
    }
    for (uint32_t i = (uint32_t)idx; i + 1u < h->event_sub_count; i++) {
        h->event_subs[i] = h->event_subs[i + 1u];
    }
    h->event_sub_count--;
    memset(&h->event_subs[h->event_sub_count], 0, sizeof(rs_sim_event_sub));
    return RS_OK;
}

static rs_status timer_add(rs_sim_host *h, uint32_t interval_ms, rs_timer_cb cb, void *user,
                           bool repeating, rs_handle *out_timer) {
    if (interval_ms < 50u || interval_ms > 86400000u || !cb || !out_timer) {
        return RS_E_INVAL;
    }
    REQUIRE_NOT_SAFE(h);
    if (h->timer_count >= RS_SIM_MAX_TIMERS) {
        return RS_E_NOMEM;
    }
    rs_sim_timer *t = &h->timers[h->timer_count++];
    t->handle = alloc_handle(h);
    t->cb = cb;
    t->user = user;
    t->repeating = repeating;
    t->interval_ms = interval_ms;
    t->due_ms = h->clock_ms + (uint64_t)interval_ms;
    *out_timer = t->handle;
    return RS_OK;
}

static rs_status api_timer_after(void *host, uint32_t delay_ms, rs_timer_cb cb, void *user,
                                 rs_handle *out_timer) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_EVENTS);
    return timer_add(h, delay_ms, cb, user, false, out_timer);
}

static rs_status api_timer_every(void *host, uint32_t interval_ms, rs_timer_cb cb, void *user,
                                 rs_handle *out_timer) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_EVENTS);
    return timer_add(h, interval_ms, cb, user, true, out_timer);
}

static rs_status api_timer_cancel(void *host, rs_handle timer) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_EVENTS);
    REQUIRE_NOT_SAFE(h);
    int idx = -1;
    for (uint32_t i = 0; i < h->timer_count; i++) {
        if (h->timers[i].handle == timer) {
            idx = (int)i;
            break;
        }
    }
    if (idx < 0) {
        return RS_E_NOTFOUND;
    }
    for (uint32_t i = (uint32_t)idx; i + 1u < h->timer_count; i++) {
        h->timers[i] = h->timers[i + 1u];
    }
    h->timer_count--;
    memset(&h->timers[h->timer_count], 0, sizeof(rs_sim_timer));
    return RS_OK;
}

static rs_status api_assets_pack_active(void *host, const char *pack_id, bool *out_active) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_ASSETS);
    if (!pack_id || !valid_id_kind(pack_id, 2, RS_MAX_PACK_ID_BYTES) || !out_active) {
        return RS_E_INVAL;
    }
    REQUIRE_NOT_SAFE(h);
    for (uint32_t i = 0; i < h->pack_count; i++) {
        if (strcmp(h->packs[i].id, pack_id) == 0) {
            *out_active = h->packs[i].active;
            return RS_OK;
        }
    }
    return RS_E_NOTFOUND;
}

static rs_status api_assets_pack_info(void *host, const char *pack_id, rs_pack_info *out) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_ASSETS);
    if (!pack_id || !valid_id_kind(pack_id, 2, RS_MAX_PACK_ID_BYTES) || !out ||
        out->size != (uint32_t)sizeof(rs_pack_info)) {
        return RS_E_INVAL;
    }
    REQUIRE_NOT_SAFE(h);
    for (uint32_t i = 0; i < h->pack_count; i++) {
        if (strcmp(h->packs[i].id, pack_id) == 0) {
            const rs_sim_pack *p = &h->packs[i];
            memset(out, 0, sizeof(*out));
            out->size = (uint32_t)sizeof(rs_pack_info);
            out->active = p->active ? 1u : 0u;
            out->mode = p->mode;
            out->override_count = p->override_count;
            (void)snprintf(out->id, sizeof(out->id), "%s", p->id);
            (void)snprintf(out->name, sizeof(out->name), "%s", p->name);
            (void)snprintf(out->version, sizeof(out->version), "%s", p->version);
            return RS_OK;
        }
    }
    return RS_E_NOTFOUND;
}

static bool hooks_available(const rs_sim_host *h) {
    return h->phase == RS_PHASE_B && (h->host_flags & RS_HOST_FLAG_PHASE_B) != 0u &&
           h->hooks_catalog_enabled;
}

static const char *hook_catalog_find(const rs_sim_host *h, const char *catalog_id) {
    for (uint32_t i = 0; i < h->hook_catalog_count; i++) {
        if (strcmp(h->hook_catalog[i], catalog_id) == 0) {
            return h->hook_catalog[i];
        }
    }
    return NULL;
}

static rs_status api_hooks_subscribe(void *host, const char *catalog_id, rs_hook_cb cb, void *user,
                                     rs_handle *out_sub) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_HOOKS);
    if (!hooks_available(h)) {
        return RS_E_UNSUPPORTED;
    }
    if (!catalog_id || !valid_id_kind(catalog_id, 1, RS_MAX_CONFIG_KEY_BYTES) || !cb || !out_sub) {
        return RS_E_INVAL;
    }
    REQUIRE_NOT_SAFE(h);
    if (hook_catalog_find(h, catalog_id) == NULL) {
        return RS_E_NOTFOUND;
    }
    if (h->hook_sub_count >= RS_SIM_MAX_HOOK_SUBS) {
        return RS_E_NOMEM;
    }
    rs_sim_hook_sub *sub = &h->hook_subs[h->hook_sub_count++];
    sub->handle = alloc_handle(h);
    sub->cb = cb;
    sub->user = user;
    (void)snprintf(sub->catalog_id, sizeof(sub->catalog_id), "%s", catalog_id);
    *out_sub = sub->handle;
    return RS_OK;
}

static rs_status api_hooks_unsubscribe(void *host, rs_handle sub) {
    rs_sim_host *h = ctx(host);
    REQUIRE_HOST(h);
    REQUIRE_CAP(h, RS_CAP_HOOKS);
    if (!hooks_available(h)) {
        return RS_E_UNSUPPORTED;
    }
    REQUIRE_NOT_SAFE(h);
    int idx = -1;
    for (uint32_t i = 0; i < h->hook_sub_count; i++) {
        if (h->hook_subs[i].handle == sub) {
            idx = (int)i;
            break;
        }
    }
    if (idx < 0) {
        return RS_E_NOTFOUND;
    }
    for (uint32_t i = (uint32_t)idx; i + 1u < h->hook_sub_count; i++) {
        h->hook_subs[i] = h->hook_subs[i + 1u];
    }
    h->hook_sub_count--;
    memset(&h->hook_subs[h->hook_sub_count], 0, sizeof(rs_sim_hook_sub));
    return RS_OK;
}

/* ------------------------------------------------------------------------- */
/* Setup helpers                                                             */
/* ------------------------------------------------------------------------- */

rs_status rs_sim_create(rs_sim_host **out, const char *mod_id, uint32_t capabilities, uint32_t host_flags) {
    if (!out) {
        return RS_E_INVAL;
    }
    *out = NULL;
    if (!mod_id || !valid_id_kind(mod_id, 2, RS_MAX_PACK_ID_BYTES)) {
        return RS_E_INVAL;
    }
    rs_sim_host *h = (rs_sim_host *)calloc(1, sizeof(*h));
    if (!h) {
        return RS_E_NOMEM;
    }
    size_t n = 0;
    (void)bounded_len(mod_id, RS_MAX_PACK_ID_BYTES, &n);
    memcpy(h->mod_id, mod_id, n + 1u);
    h->capabilities = capabilities & RS_CAP_ALL_V1_0;
    h->host_flags = host_flags & RS_HOST_FLAG_VALID_MASK;
    h->phase = (h->host_flags & RS_HOST_FLAG_PHASE_B) != 0u ? RS_PHASE_B : RS_PHASE_A;
    (void)snprintf(h->build, sizeof(h->build), "01.003.001");
    h->active_page = -1;
    h->weather_table_count = 16u;
    h->pal.player_exists = true;
    h->pal.health = 100;
    h->pal.wanted = 0;
    h->pal.invincible = false;
    h->pal.pos = (rs_vec3){0.0f, 0.0f, 0.0f};
    h->pal.has_vehicle = true;
    h->pal.vehicle_god = false;
    h->pal.weather_id = 0u;
    h->pal.hour = 12u;
    h->pal.minute = 0u;
    h->pal.time_frozen = false;

    rs_api *a = &h->api;
    memset(a, 0, sizeof(*a));
    a->magic = RS_API_MAGIC;
    a->size = (uint32_t)sizeof(rs_api);
    a->abi_major = RS_API_ABI_MAJOR;
    a->abi_minor = RS_API_ABI_MINOR;
    a->host_flags = h->host_flags;
    a->host = h;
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
    *out = h;
    return RS_OK;
}

void rs_sim_destroy(rs_sim_host *h) {
    free(h);
}

rs_status rs_sim_add_pack(rs_sim_host *h, const char *id, const char *name, const char *version,
                          rs_pack_mode mode, uint32_t override_count, bool active) {
    if (!h) {
        return RS_E_INVAL;
    }
    size_t n = 0, vn = 0;
    if (!id || !valid_id_kind(id, 2, RS_MAX_PACK_ID_BYTES)) {
        return RS_E_INVAL;
    }
    if (!name || !bounded_len(name, RS_MAX_PACK_NAME_BYTES, &n) || n < 1u || !utf8_valid(name, n)) {
        return RS_E_INVAL;
    }
    if (!version || !bounded_len(version, RS_MAX_PACK_VERSION_BYTES, &vn) || vn < 1u ||
        !utf8_valid(version, vn)) {
        return RS_E_INVAL;
    }
    int m = (int)mode;
    if (m < (int)RS_PACK_OVERLAY || m > (int)RS_PACK_NEW) {
        return RS_E_INVAL;
    }
    if (h->pack_count >= RS_SIM_MAX_PACKS) {
        return RS_E_NOMEM;
    }
    for (uint32_t i = 0; i < h->pack_count; i++) {
        if (strcmp(h->packs[i].id, id) == 0) {
            return RS_E_INVAL;
        }
    }
    rs_sim_pack *p = &h->packs[h->pack_count];
    memset(p, 0, sizeof(*p));
    memcpy(p->id, id, strlen(id) + 1u);
    memcpy(p->name, name, n + 1u);
    memcpy(p->version, version, vn + 1u);
    p->mode = mode;
    p->override_count = override_count;
    /* rebuild/new are research-only and never active in v1.0. */
    p->active = active && (mode == RS_PACK_OVERLAY || mode == RS_PACK_PATCH);
    h->pack_count++;
    return RS_OK;
}

rs_status rs_sim_add_hook_catalog(rs_sim_host *h, const char *catalog_id) {
    if (!h || !catalog_id || !valid_id_kind(catalog_id, 1, RS_MAX_CONFIG_KEY_BYTES)) {
        return RS_E_INVAL;
    }
    if (hook_catalog_find(h, catalog_id) != NULL) {
        return RS_E_INVAL;
    }
    if (h->hook_catalog_count >= RS_SIM_MAX_HOOK_CATALOG) {
        return RS_E_NOMEM;
    }
    char *dst = h->hook_catalog[h->hook_catalog_count];
    if (!copy_checked(dst, RS_MAX_CONFIG_KEY_BYTES + 1u, catalog_id, 1, RS_MAX_CONFIG_KEY_BYTES, true)) {
        return RS_E_INVAL;
    }
    h->hook_catalog_count++;
    return RS_OK;
}

const char *rs_sim_config_full_key(const rs_sim_host *h, const char *key) {
    const rs_sim_config_slot *slot = find_config_c(h, key);
    return slot ? slot->full_key : NULL;
}

/* ------------------------------------------------------------------------- */
/* Events, hooks, timers, logs                                               */
/* ------------------------------------------------------------------------- */

uint32_t rs_sim_emit_event(rs_sim_host *h, rs_event_id event) {
    if (!h || is_safe(h)) {
        return 0u;
    }
    int ev = (int)event;
    if (ev < 0 || ev >= (int)RS_EVENT_COUNT) {
        return 0u;
    }
    const rs_handle max_handle = (rs_handle)h->next_handle;
    rs_handle after = 0;
    uint32_t fired = 0;
    for (;;) {
        int best = -1;
        rs_handle best_handle = UINT64_MAX;
        for (uint32_t i = 0; i < h->event_sub_count; i++) {
            const rs_sim_event_sub *sub = &h->event_subs[i];
            if (sub->event == event && sub->handle > after && sub->handle <= max_handle &&
                sub->handle < best_handle) {
                best = (int)i;
                best_handle = sub->handle;
            }
        }
        if (best < 0) {
            break;
        }
        rs_event_cb cb = h->event_subs[best].cb;
        void *user = h->event_subs[best].user;
        after = best_handle;
        cb(user, event);
        fired++;
    }
    return fired;
}

uint32_t rs_sim_emit_hook(rs_sim_host *h, const char *catalog_id) {
    if (!h || is_safe(h) || !hooks_available(h) || !catalog_id) {
        return 0u;
    }
    if (hook_catalog_find(h, catalog_id) == NULL) {
        return 0u;
    }
    const rs_handle max_handle = (rs_handle)h->next_handle;
    rs_handle after = 0;
    uint32_t fired = 0;
    for (;;) {
        int best = -1;
        rs_handle best_handle = UINT64_MAX;
        for (uint32_t i = 0; i < h->hook_sub_count; i++) {
            const rs_sim_hook_sub *sub = &h->hook_subs[i];
            if (strcmp(sub->catalog_id, catalog_id) == 0 && sub->handle > after &&
                sub->handle <= max_handle && sub->handle < best_handle) {
                best = (int)i;
                best_handle = sub->handle;
            }
        }
        if (best < 0) {
            break;
        }
        rs_hook_cb cb = h->hook_subs[best].cb;
        void *user = h->hook_subs[best].user;
        char cid[RS_MAX_CONFIG_KEY_BYTES + 1u];
        memcpy(cid, h->hook_subs[best].catalog_id, sizeof(cid));
        after = best_handle;
        cb(user, cid);
        fired++;
    }
    return fired;
}

uint32_t rs_sim_tick(rs_sim_host *h, uint32_t delta_ms) {
    if (!h || is_safe(h)) {
        return 0u;
    }
    h->clock_ms += (uint64_t)delta_ms;
    h->tick_count++;
    uint32_t fired = 0;
    const uint32_t max_steps = 1024u;
    for (uint32_t step = 0; step < max_steps; step++) {
        int best = -1;
        uint64_t best_due = UINT64_MAX;
        for (uint32_t i = 0; i < h->timer_count; i++) {
            const rs_sim_timer *t = &h->timers[i];
            if (t->due_ms <= h->clock_ms) {
                if (best < 0 || t->due_ms < best_due ||
                    (t->due_ms == best_due && t->handle < h->timers[best].handle)) {
                    best = (int)i;
                    best_due = t->due_ms;
                }
            }
        }
        if (best < 0) {
            break;
        }
        rs_sim_timer fire = h->timers[best];
        if (fire.repeating) {
            h->timers[best].due_ms += fire.interval_ms;
        } else {
            for (uint32_t i = (uint32_t)best; i + 1u < h->timer_count; i++) {
                h->timers[i] = h->timers[i + 1u];
            }
            h->timer_count--;
            memset(&h->timers[h->timer_count], 0, sizeof(rs_sim_timer));
        }
        fire.cb(fire.user);
        fired++;
        if (is_safe(h)) {
            break;
        }
    }
    return fired;
}

uint32_t rs_sim_log_count(const rs_sim_host *h) {
    return h ? h->log_retained : 0u;
}

const char *rs_sim_log_line(const rs_sim_host *h, uint32_t index, rs_log_level *out_level) {
    if (!h || index >= h->log_retained) {
        return NULL;
    }
    uint32_t pos = (h->log_start + index) % RS_SIM_LOG_CAPACITY;
    if (out_level) {
        *out_level = h->logs[pos].level;
    }
    return h->logs[pos].msg;
}
