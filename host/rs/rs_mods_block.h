#pragma once

#include <stdint.h>

/*
 * RetailStack declarative mod block (rs-mod-decl/1).
 *
 * The loader reads and validates JSON mod files in its own process and
 * copies one plain-old-data block into the mapped core region.  The core
 * validates every offset and range again and only reads it.
 *
 * No pointers, little-endian, fixed-size records.  All offsets are byte
 * offsets from the start of the block.  Strings are NUL-terminated UTF-8.
 *
 * Layout (v1):
 *   RsModsBlock header (24 bytes, frozen)
 *   RS_MODS_MAX fixed RsDeclModRecord slots (56 bytes each)
 *   per-mod record arrays and strings appended by the loader, 8-byte aligned
 */

#define RS_MODS_BLOCK_MAGIC        0x31534452u /* "RDS1" little-endian */
#define RS_MODS_BLOCK_VERSION      1u
#define RS_MODS_MAX                8u
#define RS_MODS_BLOCK_MAX_BYTES    65536u
#define RS_MODS_FLAG_SAFE_MODE     1u

#define RS_DECL_MAX_CONFIGS        16u
#define RS_DECL_MAX_ITEMS          32u
#define RS_DECL_MAX_ACTIONS        64u
#define RS_DECL_MAX_ARGS           128u
#define RS_DECL_MAX_CHOICES        16u

/* Capability bits allowed in a declarative mod manifest (rs_api bits). */
#define RS_DECL_CAP_MASK                                                        \
    ((uint32_t)(1u << 0) | (uint32_t)(1u << 1) | (uint32_t)(1u << 2) |         \
     (uint32_t)(1u << 4) | (uint32_t)(1u << 5)) /* player, vehicle, world, ui, config */

enum RsDeclConfigType {
    RS_DECL_CFG_BOOL = 0,
    RS_DECL_CFG_INT = 1,
    RS_DECL_CFG_FLOAT = 2,
    RS_DECL_CFG_CHOICE = 3
};

#define RS_DECL_CFG_FLAG_HAS_MIN  1u
#define RS_DECL_CFG_FLAG_HAS_MAX  2u
#define RS_DECL_CFG_FLAG_HAS_STEP 4u
#define RS_DECL_CFG_FLAG_MASK     7u

enum RsDeclItemType {
    RS_DECL_ITEM_TOGGLE = 0,
    RS_DECL_ITEM_ACTION = 1,
    RS_DECL_ITEM_INFO = 2,
    RS_DECL_ITEM_NUMBER = 3,
    RS_DECL_ITEM_CHOICE = 4
};

enum RsDeclArgKind {
    RS_DECL_ARG_VALUE = 0,  /* "$value": the item's new value */
    RS_DECL_ARG_CONFIG = 1, /* {"config": "<key>"} */
    RS_DECL_ARG_BOOL = 2,
    RS_DECL_ARG_INT = 3,
    RS_DECL_ARG_FLOAT = 4,
    RS_DECL_ARG_STRING = 5
};

#ifdef __cplusplus
extern "C" {
#endif

typedef struct RsModsBlock {
    uint32_t magic;        /* RS_MODS_BLOCK_MAGIC */
    uint32_t version;      /* RS_MODS_BLOCK_VERSION */
    uint32_t total_bytes;  /* whole block size, <= RS_MODS_BLOCK_MAX_BYTES */
    uint32_t mod_count;    /* 0..RS_MODS_MAX */
    uint32_t flags;        /* RS_MODS_FLAG_* */
    uint32_t reserved;     /* must be 0 */
} RsModsBlock;             /* 24 bytes */

typedef struct RsDeclModRecord {
    uint32_t id_off;
    uint32_t name_off;
    uint32_t version_off;
    uint32_t author_off;
    uint32_t capabilities;
    uint32_t config_off;
    uint32_t config_count;
    uint32_t item_off;
    uint32_t item_count;
    uint32_t action_off;
    uint32_t action_count;
    uint32_t arg_off;
    uint32_t arg_count;
    uint32_t reserved;
} RsDeclModRecord;         /* 56 bytes */

typedef struct RsDeclConfigRecord {
    uint32_t key_off;
    uint32_t type;
    uint32_t flags;        /* RS_DECL_CFG_FLAG_* */
    uint32_t choice_count;
    uint32_t choices_off;  /* uint32_t[choice_count] block offsets */
    uint32_t reserved;
    double def;            /* bool 0/1, number value, choice default index */
    double minv;
    double maxv;
    double step;
} RsDeclConfigRecord;      /* 56 bytes */

typedef struct RsDeclItemRecord {
    uint32_t type;
    uint32_t id_off;
    uint32_t label_off;
    uint32_t config_index; /* index into mod configs, or 0xFFFFFFFF */
    uint32_t text_off;     /* info text, or 0 */
    uint32_t action_index; /* index into mod actions */
    uint32_t action_count;
    uint32_t reserved;
} RsDeclItemRecord;        /* 32 bytes */

typedef struct RsDeclActionRecord {
    uint32_t call_id;      /* RsDeclCallId */
    uint32_t call_off;
    uint32_t arg_index;    /* index into mod args */
    uint32_t arg_count;
} RsDeclActionRecord;      /* 16 bytes */

typedef struct RsDeclArgRecord {
    uint32_t kind;         /* RsDeclArgKind */
    uint32_t off;          /* config key or string literal block offset, else 0 */
    double num;            /* bool 0/1, int or float literal */
} RsDeclArgRecord;         /* 16 bytes */

#define RS_DECL_NO_INDEX 0xFFFFFFFFu

#define RS_MODS_RECORDS_OFF     24u
#define RS_MODS_MOD_RECORD_SIZE 56u
#define RS_MODS_BLOCK_MIN_BYTES (RS_MODS_RECORDS_OFF + RS_MODS_MAX * RS_MODS_MOD_RECORD_SIZE)

/* Returns the n-th mod record (n < RS_MODS_MAX), or NULL for a bad block. */
static inline const RsDeclModRecord *rs_mods_mod_record(const RsModsBlock *block, uint32_t index) {
    if (!block || index >= RS_MODS_MAX) {
        return 0;
    }
    const uint8_t *base = (const uint8_t *)block;
    return (const RsDeclModRecord *)(const void *)(base + RS_MODS_RECORDS_OFF +
                                                   index * RS_MODS_MOD_RECORD_SIZE);
}

#ifdef __cplusplus
}
static_assert(sizeof(RsModsBlock) == 24, "RsModsBlock header is frozen at 24 bytes");
static_assert(sizeof(RsDeclModRecord) == 56, "RsDeclModRecord must stay 56 bytes");
static_assert(sizeof(RsDeclConfigRecord) == 56, "RsDeclConfigRecord must stay 56 bytes");
static_assert(sizeof(RsDeclItemRecord) == 32, "RsDeclItemRecord must stay 32 bytes");
static_assert(sizeof(RsDeclActionRecord) == 16, "RsDeclActionRecord must stay 16 bytes");
static_assert(sizeof(RsDeclArgRecord) == 16, "RsDeclArgRecord must stay 16 bytes");
static_assert(RS_MODS_BLOCK_MIN_BYTES == 472, "minimal declarative block is 472 bytes");
#else
_Static_assert(sizeof(RsModsBlock) == 24, "RsModsBlock header is frozen at 24 bytes");
_Static_assert(sizeof(RsDeclModRecord) == 56, "RsDeclModRecord must stay 56 bytes");
_Static_assert(sizeof(RsDeclConfigRecord) == 56, "RsDeclConfigRecord must stay 56 bytes");
_Static_assert(sizeof(RsDeclItemRecord) == 32, "RsDeclItemRecord must stay 32 bytes");
_Static_assert(sizeof(RsDeclActionRecord) == 16, "RsDeclActionRecord must stay 16 bytes");
_Static_assert(sizeof(RsDeclArgRecord) == 16, "RsDeclArgRecord must stay 16 bytes");
_Static_assert(RS_MODS_BLOCK_MIN_BYTES == 472, "minimal declarative block is 472 bytes");
#endif
