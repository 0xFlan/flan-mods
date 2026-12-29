/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Minimal freestanding PC-mod guest runtime for the in-game core.
 *
 * This is a fixed-size POD runtime with no STL, exceptions, RTTI, threads,
 * TLS or global constructors. The loader supplies mapped image descriptors;
 * the guest validates them, calls each enabled image entry once on the first
 * tick, and dispatches registered bounded scripts from the game script thread.
 * It exposes a small set of compiled-in guest shim imports.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rs_pcmods_guest_block.h"

#if defined(_MSC_VER)
#define PCM_GUEST_ABI
#elif defined(__x86_64__) || defined(_M_X64)
#define PCM_GUEST_ABI __attribute__((ms_abi))
#else
#define PCM_GUEST_ABI
#endif

namespace pcm::guest {

inline constexpr uint32_t kBlockMagic = RS_PCMODS_GUEST_BLOCK_MAGIC;
inline constexpr uint32_t kBlockVersion = RS_PCMODS_GUEST_BLOCK_VERSION;
inline constexpr uint32_t kMaxScripts = 32u;
inline constexpr uint32_t kMaxImages = RS_PCMODS_GUEST_MAX_IMAGES;
inline constexpr uint32_t kMaxScriptsPerTick = 4u;
inline constexpr uint32_t kMaxTextBytes = 512u;
inline constexpr uint64_t kPageSize = RS_PCMODS_GUEST_PAGE_SIZE;
inline constexpr uint64_t kMaxImageBytes = 256ull * 1024ull * 1024ull;
inline constexpr uint32_t kMaxMods = RS_PCMODS_GUEST_MAX_MODS;
inline constexpr uint32_t kImageFlagRunEntry = RS_PCMODS_GUEST_IMAGE_FLAG_RUN_ENTRY;
inline constexpr uint32_t kImageFlagMask = RS_PCMODS_GUEST_IMAGE_FLAG_MASK;

/* A ViceHook-style script entry point. */
using ScriptMain = void (PCM_GUEST_ABI *)(void);

/* A generic import target. Cast to the typed function pointer at the call. */
using ImportFunction = void (PCM_GUEST_ABI *)(void);

/* Callbacks supplied by the core. All are optional and may be null. */
struct Host {
    void *ctx;
    uint64_t (*ticks_ms)(void *ctx);
    void (*log)(void *ctx, const char *text);
    void (*show_notification)(void *ctx, const char *utf8);
};

/* Shared POD descriptors filled by the loader after it maps an image. */
using ImageDesc = RsPcModsGuestImage;
using Block = RsPcModsGuestBlock;

struct Stats {
    uint32_t ticks;
    uint32_t images;
    uint32_t scripts_registered;
    uint32_t scripts_completed;
    uint32_t scripts_rejected;
    uint32_t scripts_removed;
    uint32_t notifications;
    uint32_t logs;
    uint32_t invalid_calls;
    uint32_t entries_run;
    uint32_t entry_failed;
};

/* Initializes the guest with optional core callbacks and an optional image
 * descriptor block. A null block with size 0 means an empty image list. An
 * invalid block or size fails closed: the guest is reset to empty and false is
 * returned. */
bool init(const Host *host, const Block *block, size_t block_size);

/* Calls each enabled image entry once on the first tick, then runs up to
 * kMaxScriptsPerTick pending scripts. Never throws or allocates. */
void tick(uint64_t now_ms);

/* Resolves a "dll!function" key (ASCII case-insensitive, kernel32 and
 * kernelbase aliases) to a compiled-in guest shim function. Unknown keys fail
 * closed. */
bool resolveImport(const char *key, ImportFunction *out_fn);
uint32_t importCount();
const char *importKey(uint32_t index);
ImportFunction importFunction(uint32_t index);

/* The retained import descriptor table in the core image. The loader scans
 * for it by magic and converts the pointers to RVAs. */
const void *importTable();

/* True when a block has the right header and bounded image descriptors. */
bool validBlock(const Block *block);

/* Copies the current counters; a null pointer is ignored. */
void getStats(Stats *out);

} // namespace pcm::guest
