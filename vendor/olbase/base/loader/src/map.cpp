/* Not in the test builds. */
#ifndef OL_CHECK_ONLY

#include "ol_loader/inject.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include <sys/mman.h>
#include <unistd.h>

#include <ps5/kernel.h>

#include "core/host.hpp"
#include "core_image.hpp"
#include "ol_loader/direct_memory.hpp"
#include "ol_loader/files.hpp"
#include "ol_loader/log.hpp"
#include "ol_loader/relocations.hpp"
#include "ol_loader/stub.hpp"
#include "ol_loader/system_memory.hpp"
#include "ol_loader/verify.hpp"
#include "ol_version.hpp"
#include "ui_images.hpp"

#include "rs/rs_catalog_loader.hpp"
#include "rs/rs_loader_guard.hpp"
#include "rs/rs_mod_loader.hpp"
#include "rs_api.h"
#include "rs_catalog_block.h"
#include "rs_mods_block.h"

namespace ol::loader {

namespace {

/* The game has 3.4 to 4 MB left for this, depending on its version. Some of it stays free, for the settings file and
 * for the game. */
constexpr size_t mostMemory = 0x350000;
static_assert(image::memorySize + sizeof(Host) + sizeof(SharedBlock) + sizeof artwork::headerData +
                      sizeof artwork::footerData + RS_MODS_BLOCK_MAX_BYTES + RS_CATALOG_BLOCK_MAX_BYTES <
                  mostMemory,
              "the menu needs more memory than the game has: make its arrays or images smaller");

/* Gives out parts of the region one after the other. */
class RegionPlan {
  public:
    explicit constexpr RegionPlan(size_t used) : size_(used) {}

    constexpr size_t reserve(size_t size) {
        constexpr size_t alignment = 16;
        const size_t start = (size_ + alignment - 1) / alignment * alignment;
        size_ = start + size;
        return start;
    }

    [[nodiscard]] constexpr size_t pages() const {
        return (size_ + pageSize - 1) / pageSize * pageSize;
    }

  private:
    size_t size_;
};

/* Where each part goes in the region, after the core itself. */
struct Layout {
    size_t host;
    size_t version;
    size_t title;
    size_t settings;
    size_t shared;
    size_t header;
    size_t footer;
    size_t mods;
    size_t catalog;
    size_t size;

    static Layout of(const Game &game, size_t settingsSize, size_t modsSize, size_t catalogSize) {
        RegionPlan plan(image::memorySize);
        Layout at = {};
        at.host = plan.reserve(sizeof(Host));
        at.version = plan.reserve(std::strlen(game.build->version) + 1);
        at.title = plan.reserve(game.title.size() + 1);
        at.settings = plan.reserve(settingsSize);
        at.shared = plan.reserve(sizeof(SharedBlock));
        at.header = plan.reserve(sizeof artwork::headerData);
        at.footer = plan.reserve(sizeof artwork::footerData);
        at.mods = plan.reserve(modsSize);
        at.catalog = plan.reserve(catalogSize);
        at.size = plan.pages();
        return at;
    }
};

/* The routines that the menu's hooks lead to first, and the slots that get their addresses. */
struct Slot {
    const char *name;
    uint64_t address;
    uint64_t routine; /* in it before */
    uint64_t trampoline = 0;
};

struct Slots {
    Slot pad;
    Slot render;
    Slot image;
};

/* Everything that needs no look at the game while it stands still. */
struct Plan {
    Layout at;
    Slots slots;
    std::string settings;
    uint64_t clock;
    std::vector<uint8_t> mods; /* RsModsBlock image for the region */
    uint32_t modCount = 0;
    uint32_t modFlags = 0;
    std::vector<uint8_t> catalog; /* RsCatalogBlock image for the region */
    uint32_t catalogCount = 0;
};

/* Whether a slot address lies on a mapped, readable and non-executable page of the game. The loader writes slots
 * through the DMAP alias; a slot in code (execute-only on 14.42) or an unmapped address must be refused before any
 * write. */
bool isSlotPageOk(const Process &process, uint64_t address, const char *name) {
    const std::vector<Mapping> mappings = mappingsOf(process.id());
    std::vector<rs::PageRange> pages;
    pages.reserve(mappings.size());
    for (const Mapping &mapping : mappings) {
        pages.push_back(rs::PageRange{mapping.start, mapping.end, mapping.protection});
    }
    const rs::SlotPageCheck check = rs::checkSlotPage(pages, address);
    switch (check.result) {
    case rs::SlotPage::Ok:
        return true;
    case rs::SlotPage::Zero:
        log("hooks: the ", name, " slot address is zero");
        return false;
    case rs::SlotPage::NotMapped:
        log("hooks: the ", name, " slot page is not mapped");
        return false;
    case rs::SlotPage::NotReadable:
        log("hooks: the ", name, " slot page protection ", check.protection, " is not readable data");
        return false;
    }
    return false;
}

std::optional<Slots> readSlots(const Game &game) {
    const auto read = [&game](const char *name, AddressId place) {
        const uint64_t address = game.address(place);
        return Slot{.name = name, .address = address, .routine = game.process.readPointer(address)};
    };
    const Slots slots = {.pad = read("controller", addresses::padSlot),
                         .render = read("render", addresses::acquireSlot),
                         .image = read("image", addresses::imageSlot)};
    if (!isSlotPageOk(game.process, slots.pad.address, "controller") ||
        !isSlotPageOk(game.process, slots.render.address, "render") ||
        !isSlotPageOk(game.process, slots.image.address, "image")) {
        return std::nullopt;
    }
    /* An own routine that is left from an earlier start would run the menu twice. */
    if (slots.render.routine != game.address(addresses::acquireRoutine) ||
        slots.image.routine != game.address(addresses::imageRoutine)) {
        log("hooks: the render slot holds ", Hex{slots.render.routine}, " and the image slot ", Hex{slots.image.routine},
            ": a menu is in the game already. Restart the game");
        return std::nullopt;
    }
    if (isInImage(game.base, slots.pad.routine) ||
        !isImportLoaded(slots.pad.routine, game.base, game.address(addresses::padStub))) {
        log("hooks: the controller slot holds ", Hex{slots.pad.routine}, ", which is not a routine of the system");
        return std::nullopt;
    }
    return slots;
}

/* Puts trampolines one after the other in the room that the core has for them. */
class TrampolineWriter {
  public:
    TrampolineWriter(std::span<uint8_t> core, uint64_t region) : core_(core), region_(region) {}

    void add(Slot &slot, const MachineCode &trampoline) {
        constexpr size_t alignment = 16;
        slot.trampoline = region_ + next_;
        isFull_ = isFull_ || next_ + trampoline.size() > image::writableStart;
        if (!isFull_) {
            std::ranges::copy(trampoline, core_.begin() + static_cast<ptrdiff_t>(next_));
        }
        next_ = (next_ + trampoline.size() + alignment - 1) / alignment * alignment;
    }

    [[nodiscard]] bool isFull() const { return isFull_; }

  private:
    std::span<uint8_t> core_;
    uint64_t region_;
    size_t next_ = image::trampolines;
    bool isFull_ = false;
};

template <typename T> void put(std::vector<uint8_t> &region, size_t place, const T &value) {
    const Bytes bytes = bytesOf(value);
    std::ranges::copy(bytes, region.begin() + static_cast<ptrdiff_t>(place));
}

void put(std::vector<uint8_t> &region, size_t place, const std::string &text) {
    std::ranges::copy(text, region.begin() + static_cast<ptrdiff_t>(place)); /* zeros follow */
}

/* The core is linked at 0. This is a copy for the region that it goes to. */
std::vector<uint8_t> coreFor(uint64_t region, size_t size) {
    std::vector<uint8_t> core(size);
    std::ranges::copy(image::bytes, core.begin());
    std::vector<uint64_t> places((image::relocationsEnd - image::relocationsStart) / sizeof(uint64_t));
    std::memcpy(places.data(), image::bytes + image::relocationsStart, places.size() * sizeof(uint64_t));
    moveAddresses(core, places, region);
    return core;
}

/* The table that starts the core, with addresses in the game. */
std::unique_ptr<Host> hostFor(const Game &game, const Plan &plan, uint64_t region) {
    const Layout &at = plan.at;
    auto host = std::make_unique<Host>();
    for (uint32_t i = 0; i < offsetCount; i++) {
        const bool isNative = offsetEntries[static_cast<int32_t>(i)].kind == OffsetKind::Native;
        const uint64_t native = isNative && i < game.natives.size() ? game.natives[i] : 0;
        host->offsets[i] = isNative ? (native != 0 ? native : unknownOffset) : game.build->entry(i, game.base);
    }
    host->imageBase = game.base;
    host->clock = reinterpret_cast<uint64_t (*)()>(plan.clock);
    host->header = artwork::header;
    host->header.data = reinterpret_cast<const uint8_t *>(region + at.header);
    host->footer = artwork::footer;
    host->footer.data = reinterpret_cast<const uint8_t *>(region + at.footer);
    host->gameVersion = reinterpret_cast<const char *>(region + at.version);
    host->gameTitle = reinterpret_cast<const char *>(region + at.title);
    host->shared = reinterpret_cast<SharedBlock *>(region + at.shared);
    if (!plan.settings.empty()) {
        host->settings = reinterpret_cast<const char *>(region + at.settings);
        host->settingsLength = plan.settings.size();
    }
    if (!plan.mods.empty()) {
        host->rsMods = reinterpret_cast<const void *>(region + at.mods);
        host->rsModsSize = plan.mods.size();
    }
    host->rsModCount = plan.modCount;
    host->rsHostFlags = plan.modFlags;
    if (!plan.catalog.empty()) {
        host->rsCatalog = reinterpret_cast<const void *>(region + at.catalog);
        host->rsCatalogSize = plan.catalog.size();
    }
    host->rsCatalogCount = plan.catalogCount;
    return host;
}

/* The whole new memory as it has to be, and the trampolines of the slots. Empty when they do not fit. */
std::vector<uint8_t> regionFor(const Game &game, Plan &plan, uint64_t region) {
    const Layout &at = plan.at;
    std::vector<uint8_t> bytes = coreFor(region, at.size);
    TrampolineWriter trampolines(bytes, region);
    trampolines.add(plan.slots.pad, padTrampoline(plan.slots.pad.routine, region + image::controller));
    trampolines.add(plan.slots.render, renderTrampoline(plan.slots.render.routine, region + image::render));
    trampolines.add(plan.slots.image, imageTrampoline(plan.slots.image.routine, region + image::image));
    if (trampolines.isFull()) {
        return {};
    }
    const auto shared = std::make_unique<SharedBlock>();
    shared->magic = SharedBlock::expectedMagic;
    put(bytes, at.host, *hostFor(game, plan, region));
    put(bytes, at.version, std::string(game.build->version));
    put(bytes, at.title, game.title);
    put(bytes, at.settings, plan.settings);
    if (!plan.mods.empty()) {
        std::ranges::copy(plan.mods, bytes.begin() + static_cast<ptrdiff_t>(at.mods));
    }
    if (!plan.catalog.empty()) {
        std::ranges::copy(plan.catalog, bytes.begin() + static_cast<ptrdiff_t>(at.catalog));
    }
    put(bytes, at.shared, *shared);
    put(bytes, at.header, artwork::headerData);
    put(bytes, at.footer, artwork::footerData);
    put(bytes, image::bootHost, region + at.host); /* with this, the core starts on the first call */
    return bytes;
}

/* Changes them one by one while the game runs. The controller slot is last, as the menu does nothing without it. */
bool setSlots(const Game &game, const std::array<const Slot *, 3> &slots) {
    return std::ranges::all_of(slots, [&](const Slot *slot) {
        const bool isPageOk = isSlotPageOk(game.process, slot->address, slot->name);
        const bool isSet = isPageOk && replaceDirectly(game.process, slot->address, slot->routine, slot->trampoline);
        if (!isSet) {
            log("hooks: the ", slot->name, " slot could not be changed");
        }
        return isSet;
    });
}

/* Whether the slot does not lead to `trampoline` any more. */
bool resetSlot(const Game &game, const Slot &slot, uint64_t trampoline) {
    if (!isSlotPageOk(game.process, slot.address, slot.name)) {
        return false;
    }
    return rs::restoreSlot(trampoline, slot.routine,
                           [&] { return game.process.read<uint64_t>(slot.address); },
                           [&](uint64_t before, uint64_t after) {
                               static_cast<void>(replaceDirectly(game.process, slot.address, before, after));
                           });
}

/* The unused end of the game's data, which holds a small routine for a moment. */
class Room {
  public:
    static constexpr size_t size = 0x100;
    static constexpr size_t requestPlace = size - 0x20;
    static_assert(requestPlace + sizeof(MemoryRequest) <= size);

    explicit Room(const Game &game) : game_(game) {}

    /* Looks for two seconds whether the room is there and unused. */
    [[nodiscard]] bool find() {
        constexpr int32_t looks = 5;
        constexpr useconds_t pause = 400'000;
        dynlib_obj_t program = {};
        if (kernel_dynlib_obj(game_.process.id(), 0, &program) != 0 || uint64_t(program.mapbase) != game_.base) {
            log("room: no record of the program");
            return false;
        }
        const uint64_t end = game_.base + uint64_t(program.mapsize);
        const std::vector<Mapping> mappings = mappingsOf(game_.process.id());
        const auto last = std::ranges::find(mappings, end, &Mapping::end);
        if (last == mappings.end() || last->start <= game_.base || end - last->start < size ||
            last->protection != (PROT_READ | PROT_WRITE)) {
            log("room: the end of the program is not plain data here");
            return false;
        }
        mapping_ = *last;
        address_ = end - size;
        for (int32_t i = 0; i < looks; i++) {
            if (!isEmpty()) {
                log("room: ", Hex{address_}, " is in use");
                return false;
            }
            usleep(pause);
        }
        return true;
    }

    /* Nothing leads to the routine yet. The room is looked at once more right before the stub is written. */
    [[nodiscard]] bool fill(const MachineCode &routine) const {
        const bool isFilled = rs::fillRoom(
            [&] { return routine.size() <= requestPlace; },
            [&] {
                if (isEmpty()) {
                    return true;
                }
                log("room: ", Hex{address_}, " is in use again; the stub is not written");
                return false;
            },
            [&] {
                const bool isWritten = writeDirectly(game_.process, address_, routine);
                if (isWritten) {
                    stage("stub-written");
                }
                return isWritten;
            },
            [&] { return protect(PROT_READ | PROT_WRITE | PROT_EXEC); });
        if (isFilled) {
            stage("room-rwx");
        }
        return isFilled;
    }

    /* As it was before. If the protection cannot be restored, fail closed: no zeroing and no further kernel call. */
    [[nodiscard]] bool clear() const {
        constexpr std::array<uint8_t, size> zeros = {};
        return rs::clearRoom(
            [&] {
                if (protect(PROT_READ | PROT_WRITE)) {
                    return true;
                }
                log("room: the protection could not be restored; not zeroing");
                return false;
            },
            [&] { return isEmpty(); },
            [&] { return writeDirectly(game_.process, address_, zeros); });
    }

    [[nodiscard]] uint64_t address() const { return address_; }
    [[nodiscard]] uint64_t requestAddress() const { return address_ + requestPlace; }
    [[nodiscard]] std::optional<MemoryRequest> request() const { return game_.process.read<MemoryRequest>(requestAddress()); }

  private:
    [[nodiscard]] bool isEmpty() const {
        const auto bytes = game_.process.read<std::array<uint8_t, size>>(address_);
        return bytes && std::ranges::all_of(*bytes, [](uint8_t byte) { return byte == 0; });
    }

    /* This is for the whole entry of the system's list. */
    [[nodiscard]] bool protect(int32_t protection) const {
        const pid_t id = game_.process.id();
        return kernel_mprotect(id, address_, size, protection) == 0 &&
               isOwnEntry(id, mapping_.start, mapping_.end - mapping_.start, protection);
    }

    const Game &game_;
    Mapping mapping_ = {};
    uint64_t address_ = 0;
};

/* What the game's own thread got from the system. */
struct Memory {
    uint64_t region = 0;
    bool isTaken = false;    /* the game has it, also when it is of no use */
    bool isRoomClean = true;
};

/* Waits until the routine is done, or for five seconds. */
MemoryRequest waitForMemory(const Game &game, const Room &room) {
    constexpr int32_t mostTries = 1'000;
    constexpr useconds_t pause = 5'000;
    MemoryRequest request = {};
    for (int32_t i = 0; i < mostTries && request.stage != MemoryRequest::Done && !game.process.isGone(); i++) {
        usleep(pause);
        request = room.request().value_or(request);
    }
    return request;
}

/* Whether no thread is in the routine any more, which nothing leads to now. */
bool waitUntilLeft(const Room &room) {
    constexpr int32_t mostTries = 100;
    constexpr int32_t enough = 10; /* looks in a row, as a call is not counted in its first and last instructions */
    constexpr useconds_t pause = 20'000;
    int32_t quiet = 0;
    for (int32_t i = 0; i < mostTries && quiet < enough; i++) {
        usleep(pause);
        const std::optional<MemoryRequest> request = room.request();
        quiet = request && request->inside == 0 ? quiet + 1 : 0;
    }
    return quiet == enough;
}

/* Lets the game ask for its new memory itself, the next time that it reads the controller. */
Memory takeMemory(const Game &game, Room &room, const Slot &pad, uint64_t systemCall, size_t size) {
    Memory memory;
    const MachineCode routine = memoryStub(pad.routine, room.requestAddress(), systemCall, size, image::writableStart);
    log("memory: about to put a routine of ", routine.size(), " bytes at ", Hex{room.address()});
    if (!room.fill(routine)) {
        log("memory: the routine could not be placed");
        memory.isRoomClean = room.clear();
        return memory;
    }
    log("memory: about to let the game run it");
    const bool isHooked = replaceDirectly(game.process, pad.address, pad.routine, room.address());
    const MemoryRequest request = isHooked ? waitForMemory(game, room) : MemoryRequest{};
    const bool isUnhooked = resetSlot(game, pad, room.address());
    if (game.process.isGone()) {
        log("memory: the game ended at stage ", request.stage);
        memory.isRoomClean = false;
        return memory;
    }
    const bool isLeft = isUnhooked && waitUntilLeft(room);
    const MemoryRequest last = room.request().value_or(request); /* it may have come late */
    memory.isTaken = last.stage >= MemoryRequest::Fills && last.region % pageSize == 0;
    memory.isRoomClean = isLeft && room.clear();
    if (memory.isRoomClean) {
        stage("room-clean");
    }
    log("memory: hooked ", isHooked ? "yes" : "NO", ", stage ", last.stage, ", region ", Hex{last.region}, ", protection ", last.protectResult,
        ", unhooked ", isUnhooked ? "yes" : "NO", ", left ", isLeft ? "yes" : "NO", ", room clean ", memory.isRoomClean ? "yes" : "NO");
    if (last.stage == MemoryRequest::Done && last.region != 0 && last.region % pageSize == 0 && last.protectResult == 0) {
        memory.region = last.region;
    }
    return memory;
}

/* Puts the whole menu into the new memory and makes its code executable. Returns what went wrong, or nullptr. */
const char *fillMemory(const Game &game, Plan &plan, uint64_t region) {
    const pid_t id = game.process.id();
    if (!isOwnEntry(id, region, image::writableStart, PROT_READ)) {
        return "the new code has no entry of its own";
    }
    const std::vector<uint8_t> bytes = regionFor(game, plan, region);
    log("map: about to write ", Hex{plan.at.size}, " bytes, ", Hex{image::writableStart}, " of them code");
    /* Nothing uses this memory, so each word of it still has to hold its address. */
    std::vector<uint64_t> now(plan.at.size / sizeof(uint64_t));
    if (bytes.empty() || !game.process.readBytes(region, {reinterpret_cast<uint8_t *>(now.data()), plan.at.size}) ||
        !std::ranges::all_of(now, [region](uint64_t word) { return word == region; })) {
        return "the new memory is not as the routine left it";
    }
    if (!writeDirectly(game.process, region, bytes)) {
        return "the menu could not be written";
    }
    log("map: about to make the code executable");
    if (kernel_mprotect(id, region, image::writableStart, PROT_READ | PROT_EXEC) != 0 ||
        !isOwnEntry(id, region, image::writableStart, PROT_READ | PROT_EXEC)) {
        return "the new code could not be made executable";
    }
    stage("region-rx");
    return nullptr;
}

} // namespace

LoadedMenu loadMenu(const Game &game, bool safeMode) {
    static_assert(image::trampolines % 16 == 0 && image::writableStart % pageSize == 0 && image::bootHost >= image::writableStart);
    static_assert(RS_MODS_BLOCK_MAX_BYTES == 0x10000 && RS_MODS_BLOCK_MAX_BYTES <= mostMemory);
    const uint64_t systemCall = findSystemCall(game);
    const std::optional<Slots> slots = readSlots(game);
    if (systemCall == 0 || !doesReturnAfter(game, systemCall) || !slots) {
        log("map: something the loader needs is missing; nothing was changed");
        return {.result = LoadResult::NotTried};
    }
    Plan plan = {.at = {}, .slots = *slots, .settings = readFile(files::settings).value_or(""),
                 .clock = game.process.systemFunction("sceKernelGetProcessTime")};
    rs::ModsLoad mods = rs::loadMods("/data/rs/mods", safeMode);
    log("mods: loaded ", mods.loaded, " (skipped ", mods.skipped, ")");
    for (const std::string &note : mods.notes) {
        log("mods: ", note);
    }
    plan.mods = std::move(mods.block);
    plan.modCount = mods.loaded;
    /* Host flags use the RS_HOST_FLAG_* space; block flags use RS_MODS_FLAG_*. */
    plan.modFlags = (mods.flags & RS_MODS_FLAG_SAFE_MODE) != 0u ? RS_HOST_FLAG_SAFE_MODE : 0u;
    rs::CatalogLoad catalog = rs::loadCatalog("/data/rs/catalog", "/data/rs/staged", "/data/rs/mods",
                                              "/data/rs/mailbox", safeMode);
    log("catalog: ", catalog.entries, " entries from ", catalog.catalogs, " catalog(s), skipped ", catalog.skipped);
    for (const std::string &note : catalog.notes) {
        log("catalog: ", note);
    }
    plan.catalog = std::move(catalog.block);
    plan.catalogCount = catalog.entries;
    plan.settings.resize(std::min(plan.settings.size(), size_t{SharedBlock::settingsCapacity}));
    plan.at = Layout::of(game, plan.settings.size() + 1, plan.mods.size(), plan.catalog.size());
    if (plan.clock == 0) {
        log("map: sceKernelGetProcessTime not found, and without a clock the menu cannot tell a pause");
        return {.result = LoadResult::NotTried};
    }
    const std::array<const Slot *, 3> all = {&plan.slots.image, &plan.slots.render, &plan.slots.pad};
    log("map: about to look up the pages of the slots");
    if (!std::ranges::all_of(all, [&](const Slot *slot) { return isPlaceRight(game.process, slot->address); })) {
        log("map: the page tables of the game are not as expected; nothing was changed");
        return {.result = LoadResult::NotTried};
    }
    Room room(game);
    if (!room.find()) {
        return {.result = LoadResult::NotTried};
    }
    stage("room-zero");

    const Memory memory = takeMemory(game, room, plan.slots.pad, systemCall, plan.at.size);
    if (memory.region == 0 || !memory.isRoomClean) {
        return {.result = memory.isTaken || !memory.isRoomClean ? LoadResult::LeftOver : LoadResult::Failed};
    }
    const char *problem = fillMemory(game, plan, memory.region);
    if (!problem) {
        log("hooks: about to change the slots");
        problem = setSlots(game, all) ? nullptr : "the hooks could not be placed";
        if (!problem) {
            stage("slots-installed");
        }
    }
    if (problem) {
        const bool isReset = rs::rollbackSlots(all, [&](const Slot &slot) {
            return resetSlot(game, slot, slot.trampoline);
        });
        log("map: ", problem, ". Hooks gone ", isReset ? "yes" : "NO", "; its memory stays until the game ends");
        return {.result = LoadResult::LeftOver};
    }
    log("map: core at ", Hex{memory.region}, ", settings ", plan.settings.size(), ", catalog ", plan.catalogCount,
        " bytes; controller, render and image hooks in place");
    LoadedMenu loaded;
    loaded.result = LoadResult::Loaded;
    loaded.shared = memory.region + plan.at.shared;
    loaded.catalogIds = std::move(catalog.ids);
    return loaded;
}

} // namespace ol::loader

#endif
