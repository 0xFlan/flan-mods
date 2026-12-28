/* Not in the test builds. */
#ifndef OL_CHECK_ONLY

#include "ol_loader/direct_memory.hpp"

#include <algorithm>
#include <array>
#include <optional>

#include <ps5/kernel.h>

#include "rs/rs_loader_guard.hpp"

namespace ol::loader {

namespace {

using Page = std::array<uint8_t, Process::pageSize>;

/* Validates one DMAP alias for `address`. Same class of checks as the T2 lab (xom/lab/t2_plan.c): the DMAP base and
 * the alias must be canonical, aligned kernel addresses; the physical address must be non-zero and have the same page
 * offset as the virtual address; `size` must stay inside the one small page; no sum may wrap. A wrong alias would
 * fault inside kernel_copyin/kernel_copyout and can panic the console, so anything unexpected is refused. The pure
 * decision lives in loader/rs/rs_loader_guard.hpp so host tests exercise the same code. */
bool makePlace(uint64_t address, uint64_t physical, uint64_t length, size_t size, uint64_t *place) {
    return rs::makeDmapPlace(Process::pageSize, static_cast<uint64_t>(KERNEL_ADDRESS_DMAP_BASE), address, physical,
                             length, size, place);
}

/* Where the kernel sees the bytes of `address` up to the end of its small page, if `size` bytes fit in it. */
std::optional<uint64_t> placeOf(const Process &process, uint64_t address, size_t size) {
    unsigned long physical = 0;
    unsigned long length = 0;
    if (process.id() <= 0 || size == 0 || kernel_proc_getpaddr(process.id(), address, &physical, &length) != 0) {
        return std::nullopt;
    }
    uint64_t place = 0;
    if (!makePlace(address, static_cast<uint64_t>(physical), static_cast<uint64_t>(length), size, &place)) {
        return std::nullopt;
    }
    return place;
}

/* A part of one page. The game may change it between the two looks, so there is more than one try. */
bool looksSame(const Process &process, uint64_t address, size_t size) {
    constexpr int32_t mostTries = 4;
    const std::optional<uint64_t> place = placeOf(process, address, size);
    if (!place) {
        return false;
    }
    Page direct;
    Page shown;
    for (int32_t i = 0; i < mostTries; i++) {
        if (kernel_copyout(*place, direct.data(), size) != 0 || !process.readBytes(address, {shown.data(), size})) {
            return false;
        }
        if (std::equal(direct.begin(), direct.begin() + static_cast<ptrdiff_t>(size), shown.begin())) {
            return true;
        }
    }
    return false;
}

bool writePart(const Process &process, uint64_t address, std::span<const uint8_t> part) {
    const std::optional<uint64_t> place = placeOf(process, address, part.size());
    Page readBack;
    return place && looksSame(process, address, part.size()) &&
           kernel_copyin(part.data(), *place, part.size()) == 0 &&
           process.readBytes(address, {readBack.data(), part.size()}) &&
           std::equal(part.begin(), part.end(), readBack.begin());
}

} // namespace

bool isPlaceRight(const Process &process, uint64_t address) {
    const uint64_t start = address - (address % Process::pageSize);
    Page page;
    return placeOf(process, start, page.size()).has_value() && looksSame(process, start, page.size()) &&
           process.readBytes(start, page) && std::ranges::any_of(page, [](uint8_t byte) { return byte != 0; });
}

bool writeDirectly(const Process &process, uint64_t address, std::span<const uint8_t> bytes) {
    while (!bytes.empty()) {
        const size_t size = std::min<size_t>(bytes.size(), Process::pageSize - (address % Process::pageSize));
        if (!writePart(process, address, bytes.first(size))) {
            return false;
        }
        address += size;
        bytes = bytes.subspan(size);
    }
    return true;
}

bool replaceDirectly(const Process &process, uint64_t address, uint64_t before, uint64_t after) {
    return address % sizeof after == 0 && process.read<uint64_t>(address) == before &&
           writeDirectly(process, address, bytesOf(after));
}

} // namespace ol::loader

#endif
