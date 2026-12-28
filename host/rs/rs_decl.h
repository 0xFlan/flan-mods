/* SPDX-License-Identifier: MIT */
/*
 * RetailStack declarative mods (rs-mod-decl/1): block validation, config
 * defaults and typed action execution through rs_api.
 *
 * Runs inside the mapped core image (script tick).  No heap, no STL, no
 * file I/O, no kernel calls.  Action calls only use the typed rs_api table.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "rs_mods_block.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct RsDeclValue {
    uint32_t type; /* 0 bool, 1 int, 2 float, 3 string */
    bool b;
    int32_t i;
    float f;
    const char *s;
} RsDeclValue;

typedef struct RsDeclConfigValue {
    uint32_t type; /* RsDeclConfigType */
    bool b;
    int32_t i;
    float f;
    uint32_t choice;
} RsDeclConfigValue;

/* Full structural validation of the loader-built block.  Does not read the
 * game or touch state. */
bool rs_decl_validate_block(const RsModsBlock *block);

/* Initialize one config value from a validated config record. */
void rs_decl_config_default(const RsDeclConfigRecord *config, RsDeclConfigValue *out);

/* Validate and set one config value from an item's UI value. */
bool rs_decl_config_set(const RsDeclConfigRecord *config, const RsDeclValue *value,
                        RsDeclConfigValue *out);

/* Execute all actions of one item of one mod.  `has_value` carries the new
 * item value for toggle/number `$value` arguments.  Returns true when every
 * call succeeded; on false a short reason is written to `error`. */
bool rs_decl_exec_item(const RsModsBlock *block, uint32_t mod_index, uint32_t item_index,
                       bool has_value, const RsDeclValue *value,
                       const RsDeclConfigValue *configs, uint32_t config_count,
                       char *error, uint32_t error_size);

#ifdef __cplusplus
}
#endif
