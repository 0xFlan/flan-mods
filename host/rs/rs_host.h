/* SPDX-License-Identifier: MIT */
/*
 * RetailStack (RS) — in-core rs_host (rs_api v1.0).
 *
 * Runs inside the mapped core image (game script tick only).  It implements
 * the frozen mod-facing table in sdk/include/rs_api.h over a fixed static
 * arena: no heap, no iostream, no STL containers, no file I/O, no kernel
 * calls, no game addresses.  Typed game actions go through the PAL.
 *
 * Typical core use:
 *   rs_host_init(rs_pal_ol());              // once in startCore()
 *   rs_host_set_mods(host->rsMods, host->rsHostFlags);
 *   ... rs_host_tick(ntime_ms) each script tick ...
 *
 * The loader writes the declarative mods block into the mapped core region
 * and validates it; this host only checks the block header and bounds.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "rs_api.h"
#include "rs_mods_block.h"
#include "rs_pal.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Initialize (or reset) the host and fill the rs_api v1.0 table.
 * pal may be NULL: every typed game action returns RS_E_UNSUPPORTED.
 * Defaults: mod id "builtin", capabilities RS_CAP_ALL_V1_0, build
 * "01.003.001", ring buffer empty, no pages/config/packs. */
void rs_host_init(const RsPal *pal);

/* The frozen table. api->host points at the host state; mods only pass it
 * back to the table functions and never dereference it. */
const rs_api *rs_host_api(void);

/* Set the build string returned by build_string() (max 31 ASCII bytes). */
void rs_host_set_build(const char *build);

/* Set the current mod identity and declared capabilities (masked with
 * RS_CAP_ALL_V1_0). Used for tests and for per-mod calls; it does not clear
 * config, pages, events or timers. */
rs_status rs_host_set_mod_identity(const char *mod_id, uint32_t capabilities);

/* Share the loader-built declarative mods block and host flags with the
 * core. host_flags accepts RS_HOST_FLAG_* bits and is masked with
 * RS_HOST_FLAG_VALID_MASK. The block's RS_MODS_FLAG_SAFE_MODE bit is ORed
 * into RS_HOST_FLAG_SAFE_MODE. A block with a bad header is ignored
 * (mods NULL, count 0). The block must remain readable for the session (it
 * points into the mapped core region). */
void rs_host_set_mods(const RsModsBlock *block, uint32_t host_flags);

uint32_t rs_host_host_flags(void);

/* NULL when no valid block was given. */
const RsModsBlock *rs_host_mods_block(void);

/* Mods available this session: 0 when no valid block is set, or when safe
 * mode is active (mods are skipped). */
uint32_t rs_host_mod_count(void);

/* Weather table length used by world_set_weather (0 = unavailable). */
void rs_host_set_weather_count(uint32_t count);

/* Run one script tick at absolute time now_ms (milliseconds since boot).
 * Fires due timers in (due_ms, handle) order, up to 1024 callbacks per call.
 * Returns the number of timer callbacks that ran. */
uint32_t rs_host_tick(uint64_t now_ms);

/* Fire all subscribers of a fixed event in subscription (handle) order.
 * Returns the number of callbacks called; 0 for an invalid event or safe
 * mode. */
uint32_t rs_host_emit_event(rs_event_id event);

/* Fire all subscribers of a hook catalog id (Phase B + enabled catalog
 * only). Returns the number of callbacks called. */
uint32_t rs_host_emit_hook(const char *catalog_id);

/* Setup helpers, callable before a mod runs. They mirror the simulator's
 * setup helpers and enforce the same schemas. */
rs_status rs_host_add_config_bool(const char *key, bool has_default, bool def);
rs_status rs_host_add_config_int(const char *key, bool has_default, int64_t def, bool has_min,
                                 int64_t min, bool has_max, int64_t max, bool has_step,
                                 uint32_t step);
rs_status rs_host_add_config_float(const char *key, bool has_default, double def, bool has_min,
                                   double min, bool has_max, double max, bool has_step,
                                   double step);
rs_status rs_host_add_config_string(const char *key, bool has_default, const char *def,
                                    uint32_t max_len);
rs_status rs_host_add_config_choice(const char *key, const char *const *choices, uint32_t count,
                                    const char *def);
rs_status rs_host_add_pack(const char *id, const char *name, const char *version,
                           rs_pack_mode mode, uint32_t override_count, bool active);
rs_status rs_host_add_hook_catalog(const char *catalog_id);

/* Read helpers for tests and the menu. */
uint32_t rs_host_log_count(void);
uint32_t rs_host_log_total(void);
const char *rs_host_log_line(uint32_t index, rs_log_level *out_level);
const char *rs_host_config_full_key(const char *key);
uint32_t rs_host_config_count(void);
uint32_t rs_host_timer_count(void);
int32_t rs_host_active_page(void);
uint32_t rs_host_page_count(void);

/* Read-only views into the host-owned copy of a registered page. All return
 * NULL/0/false when the page or item index is out of range. */
const char *rs_host_page_id(uint32_t page_index);
const char *rs_host_page_title(uint32_t page_index);
uint32_t rs_host_page_item_count(uint32_t page_index);
uint32_t rs_host_page_item_type(uint32_t page_index, uint32_t item_index);
const char *rs_host_page_item_id(uint32_t page_index, uint32_t item_index);
const char *rs_host_page_item_label(uint32_t page_index, uint32_t item_index);
const char *rs_host_page_item_help(uint32_t page_index, uint32_t item_index);
const char *rs_host_page_item_value_key(uint32_t page_index, uint32_t item_index);
const char *rs_host_page_item_submenu(uint32_t page_index, uint32_t item_index);
uint32_t rs_host_page_item_choice_count(uint32_t page_index, uint32_t item_index);
const char *rs_host_page_item_choice(uint32_t page_index, uint32_t item_index,
                                     uint32_t choice_index);
bool rs_host_page_item_number(uint32_t page_index, uint32_t item_index, double *min_out,
                              double *max_out, double *step_out);

#ifdef __cplusplus
}
#endif
