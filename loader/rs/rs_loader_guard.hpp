/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * RetailStack loader guard helpers.
 *
 * The panic-safety rules of the console loader are small, pure decisions:
 * DMAP alias validation, slot page VMA checks, room fill/clear ordering,
 * slot restore and rollback.  They live here so the loader uses the exact
 * code that the host tests exercise with fake pages, fake slots and fake
 * kernel callbacks.  No olbase or console dependency.
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

#include <sys/mman.h>

namespace rs {

/* ---- DMAP place validation (direct_memory.cpp) --------------------------- */

/* Validates one DMAP alias for `address` with the given small page size and
 * DMAP base.  The base and alias must be canonical, aligned kernel addresses;
 * the physical address must be non-zero and have the same page offset as the
 * virtual address; `size` must stay inside the one small page; no sum may
 * wrap.  A wrong alias can fault in kernel_copyin/kernel_copyout and panic
 * the console, so anything unexpected is refused. */
inline bool makeDmapPlace(uint64_t page, uint64_t dmapBase, uint64_t address, uint64_t physical,
                          uint64_t length, size_t size, uint64_t *place) {
    constexpr uint64_t kernelAddressMin = 0xffff800000000000ULL;
    constexpr uint64_t lowestUserAddress = 0x10000;
    if (place == nullptr || size == 0 || page == 0 || (page & (page - 1)) != 0 || address < lowestUserAddress) {
        return false;
    }
    const uint64_t offset = address % page;
    const uint64_t rest = page - offset;
    if (size > rest || address > UINT64_MAX - rest) {
        return false;
    }
    if (physical == 0 || (physical % page) != offset || length < rest) {
        return false;
    }
    if (physical > UINT64_MAX - rest) {
        return false;
    }
    if (dmapBase < kernelAddressMin || (dmapBase % page) != 0) {
        return false;
    }
    if (physical > UINT64_MAX - dmapBase) {
        return false;
    }
    const uint64_t alias = dmapBase + physical;
    if (alias < kernelAddressMin || (alias % page) != offset) {
        return false;
    }
    if (alias > UINT64_MAX - rest) {
        return false;
    }
    *place = alias;
    return true;
}

/* ---- Slot page check (map.cpp) ------------------------------------------- */

struct PageRange {
    uint64_t start;
    uint64_t end;
    int32_t protection;
};

enum class SlotPage {
    Ok,          /* mapped, readable and not executable */
    Zero,        /* address is zero */
    NotMapped,   /* no mapping holds the address */
    NotReadable, /* mapping is write-only or executable */
};

struct SlotPageCheck {
    SlotPage result;
    int32_t protection; /* protection of the matching mapping, 0 if none */
};

/* A slot must lie on a mapped, readable and non-executable page before the
 * loader reads or changes it through the DMAP alias.  A slot in code
 * (execute-only on 14.42) or an unmapped address is refused. */
inline SlotPageCheck checkSlotPage(std::span<const PageRange> pages, uint64_t address) {
    if (address == 0) {
        return {SlotPage::Zero, 0};
    }
    for (const PageRange &page : pages) {
        if (address >= page.start && address < page.end) {
            if ((page.protection & PROT_READ) == 0 || (page.protection & PROT_EXEC) != 0) {
                return {SlotPage::NotReadable, page.protection};
            }
            return {SlotPage::Ok, page.protection};
        }
    }
    return {SlotPage::NotMapped, 0};
}

/* ---- Room tail fill/clear ordering (map.cpp) ----------------------------- */

/* Fill: size must fit, the tail must still be zero right before the write,
 * the write must succeed, then protection is raised.  Any failure stops
 * before the next kernel call. */
template <typename FitsFn, typename IsEmptyFn, typename WriteFn, typename ProtectFn>
inline bool fillRoom(FitsFn fits, IsEmptyFn isEmpty, WriteFn write, ProtectFn protect) {
    if (!fits()) {
        return false;
    }
    if (!isEmpty()) {
        return false;
    }
    if (!write()) {
        return false;
    }
    return protect();
}

/* Clear: restore protection first.  If that fails, fail closed: no zeroing
 * and no further kernel call.  If the tail is already zero (or became zero
 * without our write), no write is needed. */
template <typename ProtectFn, typename IsEmptyFn, typename ZeroFn>
inline bool clearRoom(ProtectFn protect, IsEmptyFn isEmpty, ZeroFn zero) {
    if (!protect()) {
        return false;
    }
    if (isEmpty()) {
        return true;
    }
    if (!zero()) {
        return false;
    }
    return isEmpty();
}

/* ---- Slot restore and rollback (map.cpp) --------------------------------- */

/* Whether the slot no longer leads to `trampoline`; if it still does, try
 * the reverse replace, at most five times.  Success means the slot does not
 * lead to `trampoline` (another owner restored it) or holds `routine` again. */
template <typename ReadFn, typename ReplaceFn>
inline bool restoreSlot(uint64_t trampoline, uint64_t routine, ReadFn read, ReplaceFn replace) {
    constexpr int32_t mostTries = 5;
    for (int32_t i = 0; i < mostTries; i++) {
        const auto now = read();
        if (now && *now != trampoline) {
            return true;
        }
        replace(trampoline, routine);
    }
    return read() == routine;
}

/* Roll back every slot that has a trampoline.  All of them are visited even
 * after a failure; the result is false if any restore failed. */
template <typename Slots, typename ResetFn>
inline bool rollbackSlots(const Slots &slots, ResetFn reset) {
    bool ok = true;
    for (const auto *slot : slots) {
        if (slot->trampoline == 0) {
            continue;
        }
        const bool isReset = reset(*slot);
        ok = isReset && ok;
    }
    return ok;
}

} // namespace rs
