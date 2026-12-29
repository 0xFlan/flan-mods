/* SPDX-License-Identifier: MIT */
/*
 * RetailStack PC-mod summary block (rs-pcmods-plan/1).
 *
 * The loader reads and checks installed rs-pcmod/1 package metadata in its
 * own process.  Before install the block carries plan states.  After image
 * install the loader rebuilds the same block with
 * RS_PCMODS_FLAG_INSTALL_RESULT and the real per-mod result: INSTALLED,
 * INSTALL_FAILED, or a plan-blocked state.  A result block must not contain
 * READY.  The core validates every offset and range again and only reads it.
 *
 * No pointers, little-endian, fixed-size records.  All offsets are byte
 * offsets from the start of the block.  Strings are NUL-terminated UTF-8.
 *
 * Layout (v1):
 *   RsPcModsBlock header (24 bytes, frozen)
 *   RS_PCMODS_MAX fixed RsPcModsRecord slots (64 bytes each)
 *   strings appended by the loader, in any order
 */
#ifndef RS_PCMODS_BLOCK_H
#define RS_PCMODS_BLOCK_H

#include <stddef.h>
#include <stdint.h>

#define RS_PCMODS_BLOCK_MAGIC       0x4D505352u /* "RSPM" little-endian */
#define RS_PCMODS_BLOCK_VERSION     1u
#define RS_PCMODS_MAX               16u
#define RS_PCMODS_BLOCK_MAX_BYTES   32768u
#define RS_PCMODS_FLAG_SAFE_MODE    1u
#define RS_PCMODS_FLAG_RAW_FILES    2u
#define RS_PCMODS_FLAG_PLAN_COMPLETE 4u
#define RS_PCMODS_FLAG_INSTALL_RESULT 8u
#define RS_PCMODS_FLAG_MASK         15u

#define RS_PCMODS_RECORDS_OFF       24u
#define RS_PCMODS_RECORD_SIZE       64u
#define RS_PCMODS_BLOCK_MIN_BYTES   (RS_PCMODS_RECORDS_OFF + RS_PCMODS_MAX * RS_PCMODS_RECORD_SIZE)

#define RS_PCMODS_MAX_ID_BYTES      32u
#define RS_PCMODS_MAX_NAME_BYTES    64u
#define RS_PCMODS_MAX_VERSION_BYTES 32u
#define RS_PCMODS_MAX_REASON_BYTES  160u
#define RS_PCMODS_MAX_IMAGES        16u

enum RsPcModsState {
    RS_PCMODS_STATE_READY = 0,
    RS_PCMODS_STATE_OFF = 1,
    RS_PCMODS_STATE_SAFE_MODE = 2,
    RS_PCMODS_STATE_NOT_IN_LOADOUT = 3,
    RS_PCMODS_STATE_VEHICLE_PACK_UNSUPPORTED = 4,
    RS_PCMODS_STATE_NEEDS_VISE = 5,
    RS_PCMODS_STATE_IMPORT_UNSUPPORTED = 6,
    RS_PCMODS_STATE_OVER_MEMORY = 7,
    RS_PCMODS_STATE_NOT_LOADABLE = 8,
    RS_PCMODS_STATE_NO_IMAGE = 9,
    RS_PCMODS_STATE_MALFORMED = 10,
    RS_PCMODS_STATE_INSTALLED = 11,
    RS_PCMODS_STATE_INSTALL_FAILED = 12,
    RS_PCMODS_STATE_MAX = RS_PCMODS_STATE_INSTALL_FAILED
};

#ifdef __cplusplus
extern "C" {
#endif

typedef struct RsPcModsBlock {
    uint32_t magic;       /* RS_PCMODS_BLOCK_MAGIC */
    uint32_t version;     /* RS_PCMODS_BLOCK_VERSION */
    uint32_t total_bytes; /* whole block size, <= RS_PCMODS_BLOCK_MAX_BYTES */
    uint32_t mod_count;   /* 0..RS_PCMODS_MAX */
    uint32_t flags;       /* RS_PCMODS_FLAG_* */
    uint32_t reserved;    /* must be 0 */
} RsPcModsBlock;          /* 24 bytes */

typedef struct RsPcModsRecord {
    uint32_t id_off;       /* required, RS_PCMODS_MAX_ID_BYTES */
    uint32_t name_off;     /* required, RS_PCMODS_MAX_NAME_BYTES */
    uint32_t version_off;  /* optional (0 = empty), RS_PCMODS_MAX_VERSION_BYTES */
    uint32_t reason_off;   /* optional (0 = empty), RS_PCMODS_MAX_REASON_BYTES */
    uint32_t state;        /* RsPcModsState */
    uint32_t flags;        /* must be 0 in v1 */
    uint32_t image_count;  /* 0..RS_PCMODS_MAX_IMAGES */
    uint32_t file_count;
    uint64_t image_bytes;  /* page-rounded image memory estimate */
    uint64_t package_bytes;
    uint32_t reserved0;    /* must be 0 */
    uint32_t reserved1;    /* must be 0 */
    uint32_t reserved2;    /* must be 0 */
    uint32_t reserved3;    /* must be 0 */
} RsPcModsRecord;         /* 64 bytes */

/* Returns the n-th record (n < RS_PCMODS_MAX), or NULL for bad bounds. */
static inline const RsPcModsRecord *rs_pcmods_record(const RsPcModsBlock *block, uint32_t index) {
    if (!block || index >= RS_PCMODS_MAX) {
        return NULL;
    }
    const uint8_t *base = (const uint8_t *)block;
    return (const RsPcModsRecord *)(const void *)(base + RS_PCMODS_RECORDS_OFF +
                                                  (size_t)index * RS_PCMODS_RECORD_SIZE);
}

/* True when OFF is 0 (allowed only when not required) or points to a NUL
 * inside the string area of a block with sane total size, within max_len. */
static inline int rs_pcmods_string_ok(const RsPcModsBlock *block, uint32_t off, uint32_t max_len,
                                      int required) {
    if (!block) {
        return 0;
    }
    if (off == 0u) {
        return !required;
    }
    if (block->total_bytes < RS_PCMODS_BLOCK_MIN_BYTES ||
        block->total_bytes > RS_PCMODS_BLOCK_MAX_BYTES || off < RS_PCMODS_BLOCK_MIN_BYTES ||
        off >= block->total_bytes) {
        return 0;
    }
    const uint8_t *base = (const uint8_t *)block;
    uint32_t n = 0;
    while (off + n < block->total_bytes) {
        if (base[off + n] == 0u) {
            return required ? n > 0u : 1;
        }
        if (n >= max_len) {
            return 0;
        }
        n++;
    }
    return 0;
}

/* String pointer for a valid block and offset; "" when empty or out of range. */
static inline const char *rs_pcmods_string(const RsPcModsBlock *block, uint32_t off) {
    if (!block || block->total_bytes < RS_PCMODS_BLOCK_MIN_BYTES ||
        block->total_bytes > RS_PCMODS_BLOCK_MAX_BYTES || off < RS_PCMODS_BLOCK_MIN_BYTES ||
        off >= block->total_bytes) {
        return "";
    }
    return (const char *)((const uint8_t *)block + off);
}

/* Validates the header, flags, counts and every string offset. */
static inline int rs_pcmods_valid(const RsPcModsBlock *block, uint32_t size) {
    if (!block || size < RS_PCMODS_BLOCK_MIN_BYTES) {
        return 0;
    }
    if (block->magic != RS_PCMODS_BLOCK_MAGIC || block->version != RS_PCMODS_BLOCK_VERSION ||
        block->reserved != 0u || (block->flags & ~RS_PCMODS_FLAG_MASK) != 0u) {
        return 0;
    }
    if (block->total_bytes < RS_PCMODS_BLOCK_MIN_BYTES || block->total_bytes > size ||
        block->total_bytes > RS_PCMODS_BLOCK_MAX_BYTES || block->mod_count > RS_PCMODS_MAX) {
        return 0;
    }
    const int isResult = (block->flags & RS_PCMODS_FLAG_INSTALL_RESULT) != 0u;
    for (uint32_t i = 0; i < block->mod_count; i++) {
        const RsPcModsRecord *rec = rs_pcmods_record(block, i);
        if (!rec || rec->state > RS_PCMODS_STATE_MAX || rec->flags != 0u ||
            rec->image_count > RS_PCMODS_MAX_IMAGES || rec->reserved0 != 0u ||
            rec->reserved1 != 0u || rec->reserved2 != 0u || rec->reserved3 != 0u) {
            return 0;
        }
        /* Install states belong only to a result block, and a result block
         * must not carry a plan-ready state. */
        if (rec->state >= RS_PCMODS_STATE_INSTALLED && !isResult) {
            return 0;
        }
        if (rec->state == RS_PCMODS_STATE_READY && isResult) {
            return 0;
        }
        if (!rs_pcmods_string_ok(block, rec->id_off, RS_PCMODS_MAX_ID_BYTES, 1) ||
            !rs_pcmods_string_ok(block, rec->name_off, RS_PCMODS_MAX_NAME_BYTES, 1) ||
            !rs_pcmods_string_ok(block, rec->version_off, RS_PCMODS_MAX_VERSION_BYTES, 0) ||
            !rs_pcmods_string_ok(block, rec->reason_off, RS_PCMODS_MAX_REASON_BYTES, 0)) {
            return 0;
        }
    }
    return 1;
}

/* Validates a block that the loader rebuilt after install.  It must carry
 * RS_PCMODS_FLAG_INSTALL_RESULT and must not show any mod as plan-ready. */
static inline int rs_pcmods_result_valid(const RsPcModsBlock *block, uint32_t size) {
    return rs_pcmods_valid(block, size) && (block->flags & RS_PCMODS_FLAG_INSTALL_RESULT) != 0u;
}

#ifdef __cplusplus
}
static_assert(sizeof(RsPcModsBlock) == 24, "RsPcModsBlock header is frozen at 24 bytes");
static_assert(sizeof(RsPcModsRecord) == 64, "RsPcModsRecord must stay 64 bytes");
static_assert(RS_PCMODS_BLOCK_MIN_BYTES == 1048, "minimal PC-mod block is 1048 bytes");
static_assert(RS_PCMODS_BLOCK_MAX_BYTES <= 32768, "PC-mod block stays small");
#else
_Static_assert(sizeof(RsPcModsBlock) == 24, "RsPcModsBlock header is frozen at 24 bytes");
_Static_assert(sizeof(RsPcModsRecord) == 64, "RsPcModsRecord must stay 64 bytes");
_Static_assert(RS_PCMODS_BLOCK_MIN_BYTES == 1048, "minimal PC-mod block is 1048 bytes");
_Static_assert(RS_PCMODS_BLOCK_MAX_BYTES <= 32768, "PC-mod block stays small");
#endif

#endif /* RS_PCMODS_BLOCK_H */
