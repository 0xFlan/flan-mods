/* SPDX-License-Identifier: MIT */
/*
 * RetailStack mod catalog block (rs-modbrowser-catalog/2 summary).
 *
 * The loader reads and validates catalog JSON files in its own process and
 * copies one plain-old-data block into the mapped core region.  The core
 * validates every offset and range again and only reads it.
 *
 * No pointers, little-endian, fixed-size records.  All offsets are byte
 * offsets from the start of the block.  Strings are NUL-terminated UTF-8.
 *
 * Layout (v1):
 *   RsCatalogBlock header (24 bytes, frozen)
 *   RS_CATALOG_MAX fixed RsCatalogEntryRecord slots (64 bytes each)
 *   strings appended by the loader, in any order
 */
#ifndef RS_CATALOG_BLOCK_H
#define RS_CATALOG_BLOCK_H

#include <stddef.h>
#include <stdint.h>

#define RS_CATALOG_BLOCK_MAGIC     0x31435352u /* "RSC1" little-endian */
#define RS_CATALOG_BLOCK_VERSION   1u
#define RS_CATALOG_MAX             32u
#define RS_CATALOG_BLOCK_MAX_BYTES 65536u
#define RS_CATALOG_FLAG_SAFE_MODE  1u

#define RS_CATALOG_RECORDS_OFF     24u
#define RS_CATALOG_ENTRY_SIZE      64u
#define RS_CATALOG_BLOCK_MIN_BYTES (RS_CATALOG_RECORDS_OFF + RS_CATALOG_MAX * RS_CATALOG_ENTRY_SIZE)

enum RsCatalogKind {
    RS_CATALOG_KIND_DECL = 0,
    RS_CATALOG_KIND_PCM = 1,
    RS_CATALOG_KIND_RSMOD = 2,
    RS_CATALOG_KIND_VIMOD = 3,
    RS_CATALOG_KIND_VEHICLE_PACK = 4
};

enum RsCatalogState {
    RS_CATALOG_STATE_AVAILABLE = 0,
    RS_CATALOG_STATE_QUEUED = 1,
    RS_CATALOG_STATE_INSTALLED = 2,
    RS_CATALOG_STATE_UPDATE = 3
};

#ifdef __cplusplus
extern "C" {
#endif

typedef struct RsCatalogBlock {
    uint32_t magic;       /* RS_CATALOG_BLOCK_MAGIC */
    uint32_t version;     /* RS_CATALOG_BLOCK_VERSION */
    uint32_t total_bytes; /* whole block size, <= RS_CATALOG_BLOCK_MAX_BYTES */
    uint32_t entry_count; /* 0..RS_CATALOG_MAX */
    uint32_t flags;       /* RS_CATALOG_FLAG_* */
    uint32_t reserved;    /* must be 0 */
} RsCatalogBlock;         /* 24 bytes */

typedef struct RsCatalogEntryRecord {
    uint32_t id_off;
    uint32_t name_off;
    uint32_t author_off;
    uint32_t version_off;
    uint32_t summary_off;           /* 0 means empty */
    uint32_t kind_off;
    uint32_t runtime_off;
    uint32_t requires_off;          /* 0 means empty */
    uint32_t source_off;            /* 0 means empty */
    uint32_t installed_version_off; /* 0 means empty */
    uint32_t kind;                  /* RsCatalogKind */
    uint32_t state;                 /* RsCatalogState */
    uint32_t reserved;              /* must be 0 */
    uint32_t reserved2;             /* must be 0 */
    uint64_t size;                  /* package size in bytes */
} RsCatalogEntryRecord;             /* 64 bytes */

/* Returns the n-th entry record (n < RS_CATALOG_MAX), or NULL for bad bounds. */
static inline const RsCatalogEntryRecord *rs_catalog_entry(const RsCatalogBlock *block, uint32_t index) {
    if (!block || index >= RS_CATALOG_MAX) {
        return NULL;
    }
    const uint8_t *base = (const uint8_t *)block;
    return (const RsCatalogEntryRecord *)(const void *)(base + RS_CATALOG_RECORDS_OFF +
                                                        (size_t)index * RS_CATALOG_ENTRY_SIZE);
}

#ifdef __cplusplus
}
static_assert(sizeof(RsCatalogBlock) == 24, "RsCatalogBlock header is frozen at 24 bytes");
static_assert(sizeof(RsCatalogEntryRecord) == 64, "RsCatalogEntryRecord must stay 64 bytes");
static_assert(RS_CATALOG_BLOCK_MIN_BYTES == 2072, "minimal catalog block is 2072 bytes");
#else
_Static_assert(sizeof(RsCatalogBlock) == 24, "RsCatalogBlock header is frozen at 24 bytes");
_Static_assert(sizeof(RsCatalogEntryRecord) == 64, "RsCatalogEntryRecord must stay 64 bytes");
_Static_assert(RS_CATALOG_BLOCK_MIN_BYTES == 2072, "minimal catalog block is 2072 bytes");
#endif

#endif /* RS_CATALOG_BLOCK_H */
