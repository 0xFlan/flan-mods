/* SPDX-License-Identifier: MIT */
/*
 * RetailStack declarative mods (rs-mod-decl/1): validation and execution.
 * Freestanding C++: no heap, no STL, no file I/O, no kernel calls.
 */
#include "rs_decl.h"

#include "rs_decl_calls.h"
#include "rs_host.h"

namespace {

constexpr double kMaxFloatMagnitude = 1.0e9;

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

uint32_t get_u32(const uint8_t *p, uint32_t off) {
    return static_cast<uint32_t>(p[off]) | (static_cast<uint32_t>(p[off + 1]) << 8) |
           (static_cast<uint32_t>(p[off + 2]) << 16) | (static_cast<uint32_t>(p[off + 3]) << 24);
}

void copy_error(char *error, uint32_t error_size, const char *text) {
    if (!error || error_size == 0u) {
        return;
    }
    uint32_t i = 0;
    if (text) {
        while (i + 1u < error_size && text[i] != '\0') {
            error[i] = text[i];
            i++;
        }
    }
    error[i] = '\0';
}

bool is_alnum_lower(char c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

bool valid_id(const char *s, uint32_t min_len, uint32_t max_len) {
    if (!s) {
        return false;
    }
    const uint32_t n = text_len(s);
    if (n < min_len || n > max_len || !is_alnum_lower(s[0])) {
        return false;
    }
    for (uint32_t i = 1; i < n; i++) {
        const char c = s[i];
        if (!is_alnum_lower(c) && c != '_' && c != '.' && c != '-') {
            return false;
        }
    }
    return true;
}

bool utf8_valid(const char *s, uint32_t n) {
    const auto *p = reinterpret_cast<const uint8_t *>(s);
    uint32_t i = 0;
    while (i < n) {
        const uint32_t c = p[i];
        if (c < 0x80u) {
            if (c == 0u) {
                return false;
            }
            i += 1u;
            continue;
        }
        uint32_t need = 0;
        uint32_t cp = 0;
        if ((c & 0xE0u) == 0xC0u) {
            need = 2;
            cp = c & 0x1Fu;
        } else if ((c & 0xF0u) == 0xE0u) {
            need = 3;
            cp = c & 0x0Fu;
        } else if ((c & 0xF8u) == 0xF0u) {
            need = 4;
            cp = c & 0x07u;
        } else {
            return false;
        }
        if (i + need > n) {
            return false;
        }
        for (uint32_t k = 1; k < need; k++) {
            if ((p[i + k] & 0xC0u) != 0x80u) {
                return false;
            }
            cp = (cp << 6) | (p[i + k] & 0x3Fu);
        }
        if (need == 2 && cp < 0x80u) {
            return false;
        }
        if (need == 3 && cp < 0x800u) {
            return false;
        }
        if (need == 4 && cp < 0x10000u) {
            return false;
        }
        if (cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu)) {
            return false;
        }
        i += need;
    }
    return true;
}

bool in_block(const RsModsBlock *block, uint32_t off, uint32_t bytes, uint32_t align) {
    if (!block || off > block->total_bytes || bytes > block->total_bytes - off) {
        return false;
    }
    return align == 0u || (off % align) == 0u;
}

/* NUL-terminated string at block offset `off`. */
bool get_string(const RsModsBlock *block, uint32_t off, uint32_t max_len, bool allow_empty,
                const char **out) {
    if (!block || off >= block->total_bytes || off == 0u) {
        return false;
    }
    const auto *p = reinterpret_cast<const uint8_t *>(block);
    uint32_t n = 0;
    while (off + n < block->total_bytes && p[off + n] != 0u) {
        n++;
        if (n > max_len) {
            return false;
        }
    }
    if (off + n >= block->total_bytes) {
        return false;
    }
    if (!allow_empty && n == 0u) {
        return false;
    }
    const char *s = reinterpret_cast<const char *>(p + off);
    if (!utf8_valid(s, n)) {
        return false;
    }
    if (out) {
        *out = s;
    }
    return true;
}

bool option(const RsModsBlock *block, uint32_t off, uint32_t bytes, uint32_t align) {
    if (off == 0u) {
        return bytes == 0u;
    }
    return in_block(block, off, bytes, align);
}

bool finite(double v) {
    return v == v && v <= kMaxFloatMagnitude && v >= -kMaxFloatMagnitude;
}

bool is_integral_range(double v, double minv, double maxv) {
    if (!(v >= minv && v <= maxv)) {
        return false;
    }
    const double rounded = static_cast<double>(static_cast<int64_t>(v));
    return rounded == v;
}

bool check_double_bounds(const RsDeclConfigRecord *cfg) {
    if ((cfg->flags & RS_DECL_CFG_FLAG_HAS_MIN) != 0u &&
        (cfg->flags & RS_DECL_CFG_FLAG_HAS_MAX) != 0u && cfg->minv > cfg->maxv) {
        return false;
    }
    if ((cfg->flags & RS_DECL_CFG_FLAG_HAS_MIN) != 0u && cfg->def < cfg->minv) {
        return false;
    }
    if ((cfg->flags & RS_DECL_CFG_FLAG_HAS_MAX) != 0u && cfg->def > cfg->maxv) {
        return false;
    }
    return true;
}

bool validate_config(const RsModsBlock *block, const RsDeclConfigRecord *cfg, uint32_t mod_cap) {
    (void)mod_cap;
    if (!cfg || cfg->reserved != 0u) {
        return false;
    }
    const char *key = nullptr;
    if (!get_string(block, cfg->key_off, 32u, false, &key) || !valid_id(key, 2u, 32u)) {
        return false;
    }
    if ((cfg->flags & ~RS_DECL_CFG_FLAG_MASK) != 0u) {
        return false;
    }
    switch (cfg->type) {
    case RS_DECL_CFG_BOOL:
        return cfg->flags == 0u && cfg->choice_count == 0u && cfg->choices_off == 0u &&
               (cfg->def == 0.0 || cfg->def == 1.0);
    case RS_DECL_CFG_INT: {
        if (cfg->choice_count != 0u || cfg->choices_off != 0u) {
            return false;
        }
        const double lo = static_cast<double>(-2147483647 - 1);
        const double hi = 2147483647.0;
        if (!is_integral_range(cfg->def, lo, hi)) {
            return false;
        }
        if ((cfg->flags & RS_DECL_CFG_FLAG_HAS_MIN) != 0u &&
            !is_integral_range(cfg->minv, lo, hi)) {
            return false;
        }
        if ((cfg->flags & RS_DECL_CFG_FLAG_HAS_MAX) != 0u &&
            !is_integral_range(cfg->maxv, lo, hi)) {
            return false;
        }
        if ((cfg->flags & RS_DECL_CFG_FLAG_HAS_STEP) != 0u &&
            !is_integral_range(cfg->step, 1.0, hi)) {
            return false;
        }
        return check_double_bounds(cfg);
    }
    case RS_DECL_CFG_FLOAT: {
        if (cfg->choice_count != 0u || cfg->choices_off != 0u) {
            return false;
        }
        if (!finite(cfg->def) || !finite(cfg->minv) || !finite(cfg->maxv) || !finite(cfg->step)) {
            return false;
        }
        if ((cfg->flags & RS_DECL_CFG_FLAG_HAS_STEP) != 0u && !(cfg->step > 0.0)) {
            return false;
        }
        return check_double_bounds(cfg);
    }
    case RS_DECL_CFG_CHOICE: {
        if (cfg->flags != 0u || cfg->choice_count < 2u ||
            cfg->choice_count > RS_DECL_MAX_CHOICES) {
            return false;
        }
        if (!in_block(block, cfg->choices_off, cfg->choice_count * 4u, 4u)) {
            return false;
        }
        for (uint32_t i = 0; i < cfg->choice_count; i++) {
            const uint32_t off = get_u32(reinterpret_cast<const uint8_t *>(block),
                                         cfg->choices_off + i * 4u);
            const char *choice = nullptr;
            if (!get_string(block, off, 64u, false, &choice)) {
                return false;
            }
            for (uint32_t j = 0; j < i; j++) {
                const uint32_t prev_off = get_u32(reinterpret_cast<const uint8_t *>(block),
                                                  cfg->choices_off + j * 4u);
                const char *prev = nullptr;
                if (get_string(block, prev_off, 64u, false, &prev) && text_equal(prev, choice)) {
                    return false;
                }
            }
        }
        return is_integral_range(cfg->def, 0.0, static_cast<double>(cfg->choice_count - 1u));
    }
    default:
        return false;
    }
}

bool find_config_key(const RsModsBlock *block, const RsDeclModRecord *mod, const char *key,
                     uint32_t *out_index) {
    const auto *base = reinterpret_cast<const uint8_t *>(block);
    for (uint32_t i = 0; i < mod->config_count; i++) {
        const auto *cfg = reinterpret_cast<const RsDeclConfigRecord *>(
            base + mod->config_off + i * sizeof(RsDeclConfigRecord));
        const char *other = nullptr;
        if (get_string(block, cfg->key_off, 32u, false, &other) && text_equal(other, key)) {
            if (out_index) {
                *out_index = i;
            }
            return true;
        }
    }
    return false;
}

const char *choice_string(const RsModsBlock *block, const RsDeclConfigRecord *cfg,
                          uint32_t index) {
    if (!block || !cfg || cfg->type != RS_DECL_CFG_CHOICE || index >= cfg->choice_count) {
        return nullptr;
    }
    const auto *base = reinterpret_cast<const uint8_t *>(block);
    const uint32_t off = get_u32(base, cfg->choices_off + index * 4u);
    const char *s = nullptr;
    return get_string(block, off, 64u, false, &s) ? s : nullptr;
}

bool arg_type_matches_config(uint32_t target, uint32_t cfg_type) {
    if (target == RS_DECL_TYPE_BOOL) {
        return cfg_type == RS_DECL_CFG_BOOL;
    }
    if (target == RS_DECL_TYPE_INT) {
        return cfg_type == RS_DECL_CFG_INT || cfg_type == RS_DECL_CFG_CHOICE;
    }
    if (target == RS_DECL_TYPE_FLOAT) {
        return cfg_type == RS_DECL_CFG_INT || cfg_type == RS_DECL_CFG_FLOAT;
    }
    if (target == RS_DECL_TYPE_STRING) {
        return cfg_type == RS_DECL_CFG_CHOICE;
    }
    return false;
}

bool range_ok(const RsDeclCallSpec *spec, uint32_t arg, double value) {
    if (spec->has_min[arg] != 0u && value < spec->minv[arg]) {
        return false;
    }
    if (spec->has_max[arg] != 0u && value > spec->maxv[arg]) {
        return false;
    }
    return true;
}

} // namespace

bool rs_decl_validate_block(const RsModsBlock *block) {
    if (!block) {
        return false;
    }
    if (block->magic != RS_MODS_BLOCK_MAGIC || block->version != RS_MODS_BLOCK_VERSION ||
        block->total_bytes < RS_MODS_BLOCK_MIN_BYTES ||
        block->total_bytes > RS_MODS_BLOCK_MAX_BYTES || block->mod_count > RS_MODS_MAX ||
        block->reserved != 0u || (block->flags & ~RS_MODS_FLAG_SAFE_MODE) != 0u) {
        return false;
    }
    const auto *base = reinterpret_cast<const uint8_t *>(block);
    for (uint32_t m = 0; m < block->mod_count; m++) {
        const RsDeclModRecord *mod = rs_mods_mod_record(block, m);
        if (!mod || mod->reserved != 0u) {
            return false;
        }
        const char *id = nullptr;
        const char *name = nullptr;
        const char *version = nullptr;
        const char *author = nullptr;
        if (!get_string(block, mod->id_off, 32u, false, &id) || !valid_id(id, 2u, 32u) ||
            !get_string(block, mod->name_off, 64u, false, &name) ||
            !get_string(block, mod->version_off, 32u, false, &version) ||
            !get_string(block, mod->author_off, 64u, false, &author)) {
            return false;
        }
        (void)name;
        (void)version;
        (void)author;
        if ((mod->capabilities & ~RS_DECL_CAP_MASK) != 0u) {
            return false;
        }
        if (mod->config_count > RS_DECL_MAX_CONFIGS || mod->item_count > RS_DECL_MAX_ITEMS ||
            mod->action_count > RS_DECL_MAX_ACTIONS || mod->arg_count > RS_DECL_MAX_ARGS) {
            return false;
        }
        if (!option(block, mod->config_off, mod->config_count * 56u, 8u) ||
            !option(block, mod->item_off, mod->item_count * 32u, 4u) ||
            !option(block, mod->action_off, mod->action_count * 16u, 4u) ||
            !option(block, mod->arg_off, mod->arg_count * 16u, 8u)) {
            return false;
        }
        const RsDeclConfigRecord *configs =
            mod->config_count ? reinterpret_cast<const RsDeclConfigRecord *>(base + mod->config_off)
                              : nullptr;
        for (uint32_t c = 0; c < mod->config_count; c++) {
            if (!validate_config(block, &configs[c], mod->capabilities)) {
                return false;
            }
        }
        for (uint32_t i = 0; i < mod->config_count; i++) {
            const char *key = nullptr;
            get_string(block, configs[i].key_off, 32u, false, &key);
            for (uint32_t j = 0; j < i; j++) {
                const char *prev = nullptr;
                get_string(block, configs[j].key_off, 32u, false, &prev);
                if (text_equal(key, prev)) {
                    return false;
                }
            }
        }
        const RsDeclItemRecord *items =
            mod->item_count ? reinterpret_cast<const RsDeclItemRecord *>(base + mod->item_off)
                            : nullptr;
        const RsDeclActionRecord *actions =
            mod->action_count ? reinterpret_cast<const RsDeclActionRecord *>(base + mod->action_off)
                              : nullptr;
        const RsDeclArgRecord *args =
            mod->arg_count ? reinterpret_cast<const RsDeclArgRecord *>(base + mod->arg_off)
                           : nullptr;
        for (uint32_t a = 0; a < mod->action_count; a++) {
            const RsDeclActionRecord &action = actions[a];
            const RsDeclCallSpec *spec = rs_decl_call_spec(action.call_id);
            if (!spec) {
                return false;
            }
            const char *call = nullptr;
            if (!get_string(block, action.call_off, 64u, false, &call) ||
                !text_equal(call, spec->name)) {
                return false;
            }
            if ((mod->capabilities & spec->capability) == 0u) {
                return false;
            }
            if (action.arg_count != spec->arg_count || action.arg_count > mod->arg_count ||
                action.arg_index > mod->arg_count - action.arg_count) {
                return false;
            }
        }
        for (uint32_t a = 0; a < mod->arg_count; a++) {
            const RsDeclArgRecord &arg = args[a];
            if (arg.kind > RS_DECL_ARG_STRING) {
                return false;
            }
            if (arg.kind == RS_DECL_ARG_CONFIG) {
                const char *key = nullptr;
                if (!get_string(block, arg.off, 32u, false, &key) || !valid_id(key, 2u, 32u)) {
                    return false;
                }
            } else if (arg.kind == RS_DECL_ARG_STRING) {
                const char *s = nullptr;
                if (!get_string(block, arg.off, 512u, true, &s)) {
                    return false;
                }
            } else if (arg.kind == RS_DECL_ARG_BOOL) {
                if (arg.num != 0.0 && arg.num != 1.0) {
                    return false;
                }
            } else if (arg.kind == RS_DECL_ARG_INT) {
                if (!is_integral_range(arg.num, -2147483648.0, 2147483647.0)) {
                    return false;
                }
            } else if (arg.kind == RS_DECL_ARG_FLOAT) {
                if (!finite(arg.num)) {
                    return false;
                }
            } else if (arg.num != 0.0 || arg.off != 0u) {
                return false;
            }
        }
        for (uint32_t it = 0; it < mod->item_count; it++) {
            const RsDeclItemRecord &item = items[it];
            if (item.reserved != 0u || item.type > RS_DECL_ITEM_CHOICE) {
                return false;
            }
            const char *item_id = nullptr;
            const char *label = nullptr;
            if (!get_string(block, item.id_off, 32u, false, &item_id) ||
                !valid_id(item_id, 2u, 32u) ||
                !get_string(block, item.label_off, 64u, false, &label)) {
                return false;
            }
            for (uint32_t prev = 0; prev < it; prev++) {
                const char *other = nullptr;
                get_string(block, items[prev].id_off, 32u, false, &other);
                if (text_equal(item_id, other)) {
                    return false;
                }
            }
            if (item.action_count > mod->action_count ||
                item.action_index > mod->action_count - item.action_count) {
                return false;
            }
            if (item.action_count > 8u) {
                return false;
            }
            switch (item.type) {
            case RS_DECL_ITEM_TOGGLE:
            case RS_DECL_ITEM_NUMBER:
            case RS_DECL_ITEM_CHOICE: {
                if (item.text_off != 0u || item.config_index >= mod->config_count) {
                    return false;
                }
                const uint32_t want = item.type == RS_DECL_ITEM_TOGGLE  ? RS_DECL_CFG_BOOL
                                      : item.type == RS_DECL_ITEM_NUMBER ? RS_DECL_CFG_INT
                                                                         : RS_DECL_CFG_CHOICE;
                if (configs[item.config_index].type == RS_DECL_CFG_FLOAT &&
                    item.type == RS_DECL_ITEM_NUMBER) {
                    /* float config allowed for number items */
                } else if (configs[item.config_index].type != want) {
                    return false;
                }
                break;
            }
            case RS_DECL_ITEM_ACTION:
                if (item.config_index != RS_DECL_NO_INDEX || item.text_off != 0u ||
                    item.action_count == 0u || item.action_count > 8u) {
                    return false;
                }
                break;
            case RS_DECL_ITEM_INFO: {
                const char *text = nullptr;
                if (item.config_index != RS_DECL_NO_INDEX || item.action_count != 0u ||
                    !get_string(block, item.text_off, 512u, true, &text)) {
                    return false;
                }
                break;
            }
            default:
                return false;
            }
            for (uint32_t ai = 0; ai < item.action_count; ai++) {
                const RsDeclActionRecord &action = actions[item.action_index + ai];
                const RsDeclCallSpec *spec = rs_decl_call_spec(action.call_id);
                if (!spec) {
                    return false;
                }
                for (uint32_t k = 0; k < action.arg_count; k++) {
                    const RsDeclArgRecord &arg = args[action.arg_index + k];
                    const uint32_t target = spec->arg_types[k];
                    if (arg.kind == RS_DECL_ARG_VALUE) {
                        if (item.type == RS_DECL_ITEM_TOGGLE) {
                            if (target != RS_DECL_TYPE_BOOL) {
                                return false;
                            }
                        } else if (item.type == RS_DECL_ITEM_NUMBER) {
                            const uint32_t cfg_type = configs[item.config_index].type;
                            if ((cfg_type == RS_DECL_CFG_INT && target != RS_DECL_TYPE_INT) ||
                                (cfg_type == RS_DECL_CFG_FLOAT && target != RS_DECL_TYPE_FLOAT)) {
                                return false;
                            }
                        } else {
                            return false;
                        }
                    } else if (arg.kind == RS_DECL_ARG_CONFIG) {
                        const char *key = nullptr;
                        get_string(block, arg.off, 32u, false, &key);
                        uint32_t ci = 0;
                        if (!find_config_key(block, mod, key, &ci) ||
                            !arg_type_matches_config(target, configs[ci].type)) {
                            return false;
                        }
                    } else if (arg.kind == RS_DECL_ARG_BOOL) {
                        if (target != RS_DECL_TYPE_BOOL) {
                            return false;
                        }
                    } else if (arg.kind == RS_DECL_ARG_INT) {
                        if (target != RS_DECL_TYPE_INT && target != RS_DECL_TYPE_FLOAT) {
                            return false;
                        }
                        if (!range_ok(spec, k, arg.num)) {
                            return false;
                        }
                    } else if (arg.kind == RS_DECL_ARG_FLOAT) {
                        if (target != RS_DECL_TYPE_FLOAT || !range_ok(spec, k, arg.num)) {
                            return false;
                        }
                    } else if (arg.kind == RS_DECL_ARG_STRING) {
                        if (target != RS_DECL_TYPE_STRING) {
                            return false;
                        }
                    } else {
                        return false;
                    }
                }
            }
        }
    }
    return true;
}

void rs_decl_config_default(const RsDeclConfigRecord *config, RsDeclConfigValue *out) {
    if (!config || !out) {
        return;
    }
    *out = RsDeclConfigValue{};
    out->type = config->type;
    switch (config->type) {
    case RS_DECL_CFG_BOOL:
        out->b = config->def != 0.0;
        break;
    case RS_DECL_CFG_INT:
        out->i = static_cast<int32_t>(config->def);
        break;
    case RS_DECL_CFG_FLOAT:
        out->f = static_cast<float>(config->def);
        break;
    case RS_DECL_CFG_CHOICE:
        out->choice = static_cast<uint32_t>(config->def);
        break;
    default:
        break;
    }
}

bool rs_decl_config_set(const RsDeclConfigRecord *config, const RsDeclValue *value,
                        RsDeclConfigValue *out) {
    if (!config || !value || !out) {
        return false;
    }
    RsDeclConfigValue next = {};
    next.type = config->type;
    switch (config->type) {
    case RS_DECL_CFG_BOOL:
        if (value->type != 0u) {
            return false;
        }
        next.b = value->b;
        break;
    case RS_DECL_CFG_INT: {
        if (value->type != 1u) {
            return false;
        }
        const double v = value->i;
        if ((config->flags & RS_DECL_CFG_FLAG_HAS_MIN) != 0u && v < config->minv) {
            return false;
        }
        if ((config->flags & RS_DECL_CFG_FLAG_HAS_MAX) != 0u && v > config->maxv) {
            return false;
        }
        next.i = value->i;
        break;
    }
    case RS_DECL_CFG_FLOAT: {
        if (value->type != 1u && value->type != 2u) {
            return false;
        }
        const double v = value->type == 1u ? static_cast<double>(value->i)
                                           : static_cast<double>(value->f);
        if ((config->flags & RS_DECL_CFG_FLAG_HAS_MIN) != 0u && v < config->minv) {
            return false;
        }
        if ((config->flags & RS_DECL_CFG_FLAG_HAS_MAX) != 0u && v > config->maxv) {
            return false;
        }
        next.f = static_cast<float>(v);
        break;
    }
    case RS_DECL_CFG_CHOICE:
        if (value->type != 1u || value->i < 0 ||
            static_cast<uint32_t>(value->i) >= config->choice_count) {
            return false;
        }
        next.choice = static_cast<uint32_t>(value->i);
        break;
    default:
        return false;
    }
    *out = next;
    return true;
}

bool rs_decl_exec_item(const RsModsBlock *block, uint32_t mod_index, uint32_t item_index,
                       bool has_value, const RsDeclValue *value,
                       const RsDeclConfigValue *configs, uint32_t config_count,
                       char *error, uint32_t error_size) {
    copy_error(error, error_size, "");
    if (!rs_decl_validate_block(block) || mod_index >= block->mod_count) {
        copy_error(error, error_size, "bad mods block");
        return false;
    }
    const RsDeclModRecord *mod = rs_mods_mod_record(block, mod_index);
    const auto *base = reinterpret_cast<const uint8_t *>(block);
    const RsDeclConfigRecord *cfg_records =
        mod->config_count ? reinterpret_cast<const RsDeclConfigRecord *>(base + mod->config_off)
                          : nullptr;
    const RsDeclItemRecord *items =
        mod->item_count ? reinterpret_cast<const RsDeclItemRecord *>(base + mod->item_off)
                        : nullptr;
    const RsDeclActionRecord *actions =
        mod->action_count ? reinterpret_cast<const RsDeclActionRecord *>(base + mod->action_off)
                          : nullptr;
    const RsDeclArgRecord *args =
        mod->arg_count ? reinterpret_cast<const RsDeclArgRecord *>(base + mod->arg_off) : nullptr;
    if (item_index >= mod->item_count) {
        copy_error(error, error_size, "bad item index");
        return false;
    }
    const RsDeclItemRecord &item = items[item_index];
    const char *mod_id = nullptr;
    get_string(block, mod->id_off, 32u, false, &mod_id);
    if (config_count < mod->config_count || (mod->config_count && !configs)) {
        copy_error(error, error_size, "config values missing");
        return false;
    }
    const rs_api *api = rs_host_api();
    for (uint32_t ai = 0; ai < item.action_count; ai++) {
        const RsDeclActionRecord &action = actions[item.action_index + ai];
        const RsDeclCallSpec *spec = rs_decl_call_spec(action.call_id);
        if (!spec || action.call_id >= RS_DECL_CALL_COUNT) {
            copy_error(error, error_size, "unknown call");
            return false;
        }
        bool av_b[RS_DECL_MAX_CALL_ARGS] = {};
        int32_t av_i[RS_DECL_MAX_CALL_ARGS] = {};
        float av_f[RS_DECL_MAX_CALL_ARGS] = {};
        const char *av_s[RS_DECL_MAX_CALL_ARGS] = {};
        for (uint32_t k = 0; k < action.arg_count; k++) {
            const RsDeclArgRecord &arg = args[action.arg_index + k];
            const uint32_t target = spec->arg_types[k];
            if (arg.kind == RS_DECL_ARG_VALUE) {
                if (!has_value || !value) {
                    copy_error(error, error_size, "missing item value");
                    return false;
                }
                if (target == RS_DECL_TYPE_BOOL) {
                    if (value->type != 0u) {
                        copy_error(error, error_size, "value type");
                        return false;
                    }
                    av_b[k] = value->b;
                } else if (target == RS_DECL_TYPE_INT) {
                    if (value->type != 1u ||
                        (spec->has_min[k] && value->i < spec->minv[k]) ||
                        (spec->has_max[k] && value->i > spec->maxv[k])) {
                        copy_error(error, error_size, "value range");
                        return false;
                    }
                    av_i[k] = value->i;
                } else if (target == RS_DECL_TYPE_FLOAT) {
                    double v = 0.0;
                    if (value->type == 1u) {
                        v = value->i;
                    } else if (value->type == 2u) {
                        v = value->f;
                    } else {
                        copy_error(error, error_size, "value type");
                        return false;
                    }
                    if (!range_ok(spec, k, v)) {
                        copy_error(error, error_size, "value range");
                        return false;
                    }
                    av_f[k] = static_cast<float>(v);
                } else {
                    copy_error(error, error_size, "value type");
                    return false;
                }
            } else if (arg.kind == RS_DECL_ARG_CONFIG) {
                const char *key = nullptr;
                get_string(block, arg.off, 32u, false, &key);
                uint32_t ci = 0;
                if (!find_config_key(block, mod, key, &ci) || ci >= config_count) {
                    copy_error(error, error_size, "config key");
                    return false;
                }
                const RsDeclConfigRecord &cfg = cfg_records[ci];
                const RsDeclConfigValue &cv = configs[ci];
                if (target == RS_DECL_TYPE_BOOL) {
                    if (cfg.type != RS_DECL_CFG_BOOL) {
                        copy_error(error, error_size, "config type");
                        return false;
                    }
                    av_b[k] = cv.b;
                } else if (target == RS_DECL_TYPE_INT) {
                    int32_t v = 0;
                    if (cfg.type == RS_DECL_CFG_INT) {
                        v = cv.i;
                    } else if (cfg.type == RS_DECL_CFG_CHOICE) {
                        v = static_cast<int32_t>(cv.choice);
                    } else {
                        copy_error(error, error_size, "config type");
                        return false;
                    }
                    if ((spec->has_min[k] && v < spec->minv[k]) ||
                        (spec->has_max[k] && v > spec->maxv[k])) {
                        copy_error(error, error_size, "config range");
                        return false;
                    }
                    av_i[k] = v;
                } else if (target == RS_DECL_TYPE_FLOAT) {
                    double v = 0.0;
                    if (cfg.type == RS_DECL_CFG_INT) {
                        v = cv.i;
                    } else if (cfg.type == RS_DECL_CFG_FLOAT) {
                        v = cv.f;
                    } else {
                        copy_error(error, error_size, "config type");
                        return false;
                    }
                    if (!range_ok(spec, k, v)) {
                        copy_error(error, error_size, "config range");
                        return false;
                    }
                    av_f[k] = static_cast<float>(v);
                } else if (target == RS_DECL_TYPE_STRING) {
                    if (cfg.type != RS_DECL_CFG_CHOICE) {
                        copy_error(error, error_size, "config type");
                        return false;
                    }
                    const char *s = choice_string(block, &cfg, cv.choice);
                    if (!s) {
                        copy_error(error, error_size, "config choice");
                        return false;
                    }
                    av_s[k] = s;
                }
            } else if (arg.kind == RS_DECL_ARG_BOOL) {
                if (target != RS_DECL_TYPE_BOOL) {
                    copy_error(error, error_size, "arg type");
                    return false;
                }
                av_b[k] = arg.num != 0.0;
            } else if (arg.kind == RS_DECL_ARG_INT) {
                if (target == RS_DECL_TYPE_INT) {
                    if (!range_ok(spec, k, arg.num)) {
                        copy_error(error, error_size, "arg range");
                        return false;
                    }
                    av_i[k] = static_cast<int32_t>(arg.num);
                } else if (target == RS_DECL_TYPE_FLOAT) {
                    if (!range_ok(spec, k, arg.num)) {
                        copy_error(error, error_size, "arg range");
                        return false;
                    }
                    av_f[k] = static_cast<float>(arg.num);
                } else {
                    copy_error(error, error_size, "arg type");
                    return false;
                }
            } else if (arg.kind == RS_DECL_ARG_FLOAT) {
                if (target != RS_DECL_TYPE_FLOAT || !range_ok(spec, k, arg.num)) {
                    copy_error(error, error_size, "arg type");
                    return false;
                }
                av_f[k] = static_cast<float>(arg.num);
            } else if (arg.kind == RS_DECL_ARG_STRING) {
                const char *s = nullptr;
                if (target != RS_DECL_TYPE_STRING ||
                    !get_string(block, arg.off, 512u, true, &s)) {
                    copy_error(error, error_size, "arg type");
                    return false;
                }
                av_s[k] = s;
            } else {
                copy_error(error, error_size, "arg kind");
                return false;
            }
        }
        if (rs_host_set_mod_identity(mod_id, mod->capabilities) != RS_OK) {
            copy_error(error, error_size, "mod identity");
            return false;
        }
        rs_status status = RS_E_UNSUPPORTED;
        switch (action.call_id) {
        case RS_DECL_CALL_PLAYER_HEAL:
            status = api->player_heal(api->host, av_i[0]);
            break;
        case RS_DECL_CALL_PLAYER_SET_WANTED:
            status = api->player_set_wanted(api->host, static_cast<uint32_t>(av_i[0]));
            break;
        case RS_DECL_CALL_PLAYER_SET_INVINCIBLE:
            status = api->player_set_invincible(api->host, av_b[0]);
            break;
        case RS_DECL_CALL_VEHICLE_REPAIR:
            status = api->vehicle_repair(api->host);
            break;
        case RS_DECL_CALL_VEHICLE_SET_GOD:
            status = api->vehicle_set_god(api->host, av_b[0]);
            break;
        case RS_DECL_CALL_VEHICLE_BOOST:
            status = api->vehicle_boost(api->host);
            break;
        case RS_DECL_CALL_VEHICLE_REMOVE:
            status = api->vehicle_remove(api->host);
            break;
        case RS_DECL_CALL_WORLD_SET_WEATHER:
            status = api->world_set_weather(api->host, static_cast<uint32_t>(av_i[0]));
            break;
        case RS_DECL_CALL_WORLD_SET_TIME:
            status = api->world_set_time(api->host, static_cast<uint32_t>(av_i[0]),
                                         static_cast<uint32_t>(av_i[1]));
            break;
        case RS_DECL_CALL_WORLD_FREEZE_TIME:
            status = api->world_freeze_time(api->host, av_b[0]);
            break;
        case RS_DECL_CALL_WORLD_NOTIFY:
            status = api->world_notify(api->host, av_s[0] ? av_s[0] : "");
            break;
        default:
            status = RS_E_UNSUPPORTED;
            break;
        }
        rs_host_set_mod_identity("builtin", RS_CAP_ALL_V1_0);
        if (status != RS_OK) {
            copy_error(error, error_size, "call failed");
            return false;
        }
    }
    return true;
}
