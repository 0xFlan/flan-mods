/* SPDX-License-Identifier: MIT */
/*
 * Shared POD contracts between the loader-side PC-mod installer and the
 * in-game freestanding guest. No pointers are stored as host addresses:
 * image fields are absolute game addresses; import table slots are pointers
 * inside the relocated core image (loader subtracts the core base to get
 * RVAs).
 */
#ifndef RS_PCMODS_GUEST_BLOCK_H
#define RS_PCMODS_GUEST_BLOCK_H

#include <stddef.h>
#include <stdint.h>

#define RS_PCMODS_GUEST_BLOCK_MAGIC   0x54534750u /* "PGST" little-endian */
#define RS_PCMODS_GUEST_BLOCK_VERSION 1u
#define RS_PCMODS_GUEST_MAX_IMAGES    16u
#define RS_PCMODS_GUEST_FLAG_MASK     0u
#define RS_PCMODS_GUEST_IMAGE_FLAG_RUN_ENTRY 1u
#define RS_PCMODS_GUEST_IMAGE_FLAG_MASK      1u
#define RS_PCMODS_GUEST_PAGE_SIZE     16384ull
#define RS_PCMODS_GUEST_MAX_MODS      16u

#define RS_PCMODS_GUEST_IMPORTS_MAGIC   0x54524F504D494750ull /* "PGIMPORT" */
#define RS_PCMODS_GUEST_IMPORTS_VERSION 1u
#define RS_PCMODS_GUEST_MAX_IMPORTS     32u

typedef struct RsPcModsGuestImage {
    uint32_t mod_index; /* 0..RS_PCMODS_GUEST_MAX_MODS-1 */
    uint32_t flags;     /* RS_PCMODS_GUEST_IMAGE_FLAG_* */
    uint64_t base;      /* absolute game address, 16 KiB aligned, non-zero */
    uint64_t size;      /* allocation size, 16 KiB multiple */
    uint32_t entry_rva; /* < size; 0 allowed when entry is not run */
    uint32_t reserved;  /* must be 0 */
} RsPcModsGuestImage;   /* 32 bytes */

typedef struct RsPcModsGuestBlock {
    uint32_t magic;       /* RS_PCMODS_GUEST_BLOCK_MAGIC */
    uint32_t version;     /* RS_PCMODS_GUEST_BLOCK_VERSION */
    uint32_t image_count; /* 0..RS_PCMODS_GUEST_MAX_IMAGES */
    uint32_t flags;       /* must be 0 in v1 */
    RsPcModsGuestImage images[RS_PCMODS_GUEST_MAX_IMAGES];
} RsPcModsGuestBlock;     /* 528 bytes */

typedef struct RsPcModsGuestImportEntry {
    uint64_t key;      /* pointer to NUL-terminated key string in core image */
    uint64_t function; /* pointer to guest shim function in core image */
} RsPcModsGuestImportEntry; /* 16 bytes */

typedef struct RsPcModsGuestImports {
    uint64_t magic;   /* RS_PCMODS_GUEST_IMPORTS_MAGIC */
    uint32_t version; /* RS_PCMODS_GUEST_IMPORTS_VERSION */
    uint32_t count;   /* 1..RS_PCMODS_GUEST_MAX_IMPORTS */
    RsPcModsGuestImportEntry entries[RS_PCMODS_GUEST_MAX_IMPORTS];
    uint64_t reserved; /* must be 0 */
} RsPcModsGuestImports; /* 536 bytes */

#ifdef __cplusplus
static_assert(sizeof(RsPcModsGuestImage) == 32, "guest image descriptor is frozen at 32 bytes");
static_assert(sizeof(RsPcModsGuestBlock) == 528, "guest block is frozen at 528 bytes");
static_assert(sizeof(RsPcModsGuestImportEntry) == 16, "guest import entry is frozen at 16 bytes");
static_assert(sizeof(RsPcModsGuestImports) == 536, "guest import table is frozen at 536 bytes");
#else
_Static_assert(sizeof(RsPcModsGuestImage) == 32, "guest image descriptor is frozen at 32 bytes");
_Static_assert(sizeof(RsPcModsGuestBlock) == 528, "guest block is frozen at 528 bytes");
_Static_assert(sizeof(RsPcModsGuestImportEntry) == 16, "guest import entry is frozen at 16 bytes");
_Static_assert(sizeof(RsPcModsGuestImports) == 536, "guest import table is frozen at 536 bytes");
#endif

#endif /* RS_PCMODS_GUEST_BLOCK_H */
