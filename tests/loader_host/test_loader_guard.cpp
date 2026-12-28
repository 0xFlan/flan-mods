/* SPDX-License-Identifier: MIT */
/* Host tests for the loader panic-safety guard helpers (loader/rs/rs_loader_guard.hpp):
 * DMAP place checks, slot page checks, room fill/clear ordering, slot restore and rollback.
 * These use fake pages, fake slots and fake kernel callbacks; no console code runs. */
#include "rs/rs_loader_guard.hpp"

#include <cstdint>
#include <cstdio>
#include <optional>
#include <string>
#include <vector>

#include <sys/mman.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond)                                                                   \
    do {                                                                              \
        g_checks++;                                                                   \
        if (!(cond)) {                                                                \
            g_fails++;                                                                \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);               \
        }                                                                             \
    } while (0)

#define CHECK_INT(actual, expected)                                                   \
    do {                                                                              \
        const long long a_ = static_cast<long long>(actual);                          \
        const long long e_ = static_cast<long long>(expected);                        \
        g_checks++;                                                                   \
        if (a_ != e_) {                                                               \
            g_fails++;                                                                \
            std::printf("FAIL %s:%d: %s = %lld, want %lld\n", __FILE__, __LINE__,     \
                        #actual, a_, e_);                                             \
        }                                                                             \
    } while (0)

/* ---- DMAP place validation ------------------------------------------------ */

static constexpr uint64_t kPage = 0x1000;
static constexpr uint64_t kBase = 0xffff800000000000ULL;

static bool place(uint64_t address, uint64_t physical, uint64_t length, size_t size, uint64_t *out) {
    return rs::makeDmapPlace(kPage, kBase, address, physical, length, size, out);
}

static void test_dmap_place(void) {
    uint64_t at = 0;

    /* a full page at offset zero */
    CHECK(place(0x10000, 0x20000, 0x1000, 0x1000, &at));
    CHECK(at == kBase + 0x20000);
    CHECK(at >= 0xffff800000000000ULL && at % kPage == 0);

    /* a part at a non-zero page offset, exactly up to the page end */
    at = 0;
    CHECK(place(0x12340, 0x567340, 0xcc0, 0xcc0, &at));
    CHECK(at == kBase + 0x567340);
    CHECK(at % kPage == 0x340);
    CHECK(place(0x12340, 0x567340, 0xcc0, 1, &at));

    /* the first allowed user address */
    at = 0;
    CHECK(place(0x10000, 0x1000, 0x1000, 1, &at));
    CHECK(at == kBase + 0x1000);

    /* null output and zero size */
    CHECK(!rs::makeDmapPlace(kPage, kBase, 0x10000, 0x20000, 0x1000, 0x1000, nullptr));
    at = 0xdeadbeefULL;
    CHECK(!place(0x10000, 0x20000, 0x1000, 0, &at));
    CHECK(at == 0xdeadbeefULL);

    /* bad page size: zero or not a power of two */
    CHECK(!rs::makeDmapPlace(0, kBase, 0x10000, 0x20000, 0x1000, 1, &at));
    CHECK(!rs::makeDmapPlace(0x1001, kBase, 0x10000, 0x20000, 0x1000, 1, &at));

    /* address below the lowest user address */
    at = 0xdeadbeefULL;
    CHECK(!place(0, 0x1000, 0x1000, 1, &at));
    CHECK(!place(0xffff, 0x1000, 0x1000, 1, &at));
    CHECK(at == 0xdeadbeefULL);

    /* size crosses the small page end */
    CHECK(!place(0x10020, 0x20020, 0xfe0, 0xfe1, &at));
    /* length shorter than the rest of the page */
    CHECK(!place(0x10020, 0x20020, 0xfdf, 0x10, &at));
    /* length exactly the rest of the page is fine */
    CHECK(place(0x10020, 0x20020, 0xfe0, 0x10, &at));

    /* virtual address would wrap past the top of the address space */
    CHECK(!place(UINT64_MAX, 0x1001, 0x1000, 1, &at));

    /* physical address is zero, or has a different page offset */
    CHECK(!place(0x10000, 0, 0x1000, 1, &at));
    CHECK(!place(0x10020, 0x20000, 0x1000, 1, &at));
    CHECK(!place(0x10000, 0x20020, 0x1000, 1, &at));

    /* physical address would wrap past the top of the address space */
    CHECK(!place(0x10001, 0xfffffffffffff001ULL, 0xfff, 1, &at));

    /* DMAP base below kernel space or not page aligned */
    CHECK(!rs::makeDmapPlace(kPage, 0x1000, 0x10000, 0x1000, 0x1000, 1, &at));
    CHECK(!rs::makeDmapPlace(kPage, 0x7ffffffff000ULL, 0x10000, 0x1000, 0x1000, 1, &at));
    CHECK(!rs::makeDmapPlace(kPage, kBase + 1, 0x10000, 0x1000, 0x1000, 1, &at));

    /* physical address would wrap when added to the DMAP base */
    CHECK(!rs::makeDmapPlace(kPage, kBase, 0x10000, 0x800000000000ULL, 0x1000, 1, &at));

    /* alias near the top of the address space cannot hold the rest of the page */
    CHECK(!rs::makeDmapPlace(kPage, 0xffffffffffffe000ULL, 0x10000, 0x1000, 0x1000, 1, &at));

    /* a mismatch leaves the output alone */
    at = 0xdeadbeefULL;
    CHECK(!place(0x10020, 0x20000, 0x1000, 1, &at));
    CHECK(at == 0xdeadbeefULL);
}

/* ---- slot page checks ----------------------------------------------------- */

static void test_slot_page(void) {
    const std::vector<rs::PageRange> pages = {
        {0x10000, 0x14000, PROT_READ},
        {0x20000, 0x24000, PROT_READ | PROT_WRITE},
        {0x30000, 0x34000, PROT_READ | PROT_EXEC},
        {0x40000, 0x44000, PROT_READ | PROT_WRITE | PROT_EXEC},
        {0x50000, 0x54000, PROT_WRITE},
        {0x60000, 0x64000, PROT_NONE},
        {0x70000, 0x74000, PROT_EXEC},
    };

    /* zero address is always refused, with or without mappings */
    rs::SlotPageCheck check = rs::checkSlotPage(pages, 0);
    CHECK(check.result == rs::SlotPage::Zero);
    CHECK_INT(check.protection, 0);
    CHECK(rs::checkSlotPage({}, 0).result == rs::SlotPage::Zero);

    /* readable data pages: read-only and read-write */
    check = rs::checkSlotPage(pages, 0x10000);
    CHECK(check.result == rs::SlotPage::Ok);
    CHECK_INT(check.protection, PROT_READ);
    CHECK(rs::checkSlotPage(pages, 0x13fff).result == rs::SlotPage::Ok);
    check = rs::checkSlotPage(pages, 0x20040);
    CHECK(check.result == rs::SlotPage::Ok);
    CHECK_INT(check.protection, PROT_READ | PROT_WRITE);

    /* mapping end is outside; gaps and unknown pages are not mapped */
    check = rs::checkSlotPage(pages, 0x14000);
    CHECK(check.result == rs::SlotPage::NotMapped);
    CHECK_INT(check.protection, 0);
    CHECK(rs::checkSlotPage(pages, 0x2ffff).result == rs::SlotPage::NotMapped);
    CHECK(rs::checkSlotPage(pages, 0x80000).result == rs::SlotPage::NotMapped);
    CHECK(rs::checkSlotPage({}, 0x10000).result == rs::SlotPage::NotMapped);

    /* executable or non-readable pages are refused, with the page's protection reported */
    check = rs::checkSlotPage(pages, 0x30000);
    CHECK(check.result == rs::SlotPage::NotReadable);
    CHECK_INT(check.protection, PROT_READ | PROT_EXEC);
    check = rs::checkSlotPage(pages, 0x40000);
    CHECK(check.result == rs::SlotPage::NotReadable);
    CHECK_INT(check.protection, PROT_READ | PROT_WRITE | PROT_EXEC);
    check = rs::checkSlotPage(pages, 0x50000);
    CHECK(check.result == rs::SlotPage::NotReadable);
    CHECK_INT(check.protection, PROT_WRITE);
    check = rs::checkSlotPage(pages, 0x60000);
    CHECK(check.result == rs::SlotPage::NotReadable);
    CHECK_INT(check.protection, PROT_NONE);
    check = rs::checkSlotPage(pages, 0x70000);
    CHECK(check.result == rs::SlotPage::NotReadable);
    CHECK_INT(check.protection, PROT_EXEC);
}

/* ---- room fill/clear ordering -------------------------------------------- */

static void test_room_fill(void) {
    struct Calls {
        std::vector<char> order;
        bool fits = true;
        bool empty = true;
        bool write = true;
        bool protect = true;
    };

    auto run = [](Calls &c) {
        return rs::fillRoom(
            [&] {
                c.order.push_back('s');
                return c.fits;
            },
            [&] {
                c.order.push_back('e');
                return c.empty;
            },
            [&] {
                c.order.push_back('w');
                return c.write;
            },
            [&] {
                c.order.push_back('p');
                return c.protect;
            });
    };

    /* routine does not fit: no further call */
    Calls c;
    c.fits = false;
    CHECK(!run(c));
    CHECK(c.order == std::vector<char>({'s'}));

    /* routine fits but the room is in use again: no write, no protect */
    c = Calls{};
    c.empty = false;
    CHECK(!run(c));
    CHECK(c.order == std::vector<char>({'s', 'e'}));

    /* write fails: no protect */
    c = Calls{};
    c.write = false;
    CHECK(!run(c));
    CHECK(c.order == std::vector<char>({'s', 'e', 'w'}));

    /* protect fails: false after write */
    c = Calls{};
    c.protect = false;
    CHECK(!run(c));
    CHECK(c.order == std::vector<char>({'s', 'e', 'w', 'p'}));

    /* all succeed in the safe order */
    c = Calls{};
    CHECK(run(c));
    CHECK(c.order == std::vector<char>({'s', 'e', 'w', 'p'}));
}

static void test_room_clear(void) {
    struct Calls {
        std::vector<char> order;
        bool protect = true;
        int emptyLeft = 0; /* number of IsEmpty calls that return false */
        bool zero = true;
    };

    auto run = [](Calls &c) {
        return rs::clearRoom(
            [&] {
                c.order.push_back('p');
                return c.protect;
            },
            [&] {
                c.order.push_back('e');
                if (c.emptyLeft > 0) {
                    c.emptyLeft--;
                    return false;
                }
                return true;
            },
            [&] {
                c.order.push_back('z');
                return c.zero;
            });
    };

    /* protection cannot be restored: fail closed, no zero and no further call */
    Calls c;
    c.protect = false;
    CHECK(!run(c));
    CHECK(c.order == std::vector<char>({'p'}));

    /* already zero: no zero write */
    c = Calls{};
    CHECK(run(c));
    CHECK(c.order == std::vector<char>({'p', 'e'}));

    /* zero write fails: false, no final check */
    c = Calls{};
    c.emptyLeft = 1;
    c.zero = false;
    CHECK(!run(c));
    CHECK(c.order == std::vector<char>({'p', 'e', 'z'}));

    /* zero write succeeds but the tail is not zero afterwards: false */
    c = Calls{};
    c.emptyLeft = 2;
    CHECK(!run(c));
    CHECK(c.order == std::vector<char>({'p', 'e', 'z', 'e'}));

    /* all good: protect, see not empty, zero, see empty */
    c = Calls{};
    c.emptyLeft = 1;
    CHECK(run(c));
    CHECK(c.order == std::vector<char>({'p', 'e', 'z', 'e'}));
}

/* ---- slot restore/rollback mocks ----------------------------------------- */

static void test_restore_slot(void) {
    constexpr uint64_t trampoline = 0x200000000ULL;
    constexpr uint64_t routine = 0x100000000ULL;
    constexpr uint64_t other = 0x300000000ULL;

    /* fake slot memory and replace behaviour */
    struct Fake {
        std::optional<uint64_t> value = 0x200000000ULL;
        int readCalls = 0;
        int replaceCalls = 0;
        int succeedAt = 1; /* replace attempt that takes effect; <= 0 never, > 5 after limit */
        bool lastBeforeOk = false;
        bool lastAfterOk = false;
    };

    auto run = [&](Fake &f) {
        return rs::restoreSlot(
            trampoline, routine,
            [&]() -> std::optional<uint64_t> {
                f.readCalls++;
                return f.value;
            },
            [&](uint64_t before, uint64_t after) {
                f.replaceCalls++;
                f.lastBeforeOk = f.lastBeforeOk || before == trampoline;
                f.lastAfterOk = f.lastAfterOk || after == routine;
                if (f.succeedAt > 0 && f.replaceCalls == f.succeedAt && f.value && *f.value == before) {
                    f.value = after;
                }
            });
    };

    /* another owner already restored it: success without any replace */
    Fake f;
    f.value = other;
    CHECK(run(f));
    CHECK_INT(f.replaceCalls, 0);
    CHECK_INT(f.readCalls, 1);

    /* first replace works; next read stops the loop */
    f = Fake{};
    f.value = trampoline;
    CHECK(run(f));
    CHECK_INT(f.replaceCalls, 1);
    CHECK_INT(f.readCalls, 2);
    CHECK(f.value == routine);

    /* second replace works */
    f = Fake{};
    f.value = trampoline;
    f.succeedAt = 2;
    CHECK(run(f));
    CHECK_INT(f.replaceCalls, 2);
    CHECK_INT(f.readCalls, 3);
    CHECK(f.value == routine);

    /* fifth (last) replace works: accepted by the final read */
    f = Fake{};
    f.value = trampoline;
    f.succeedAt = 5;
    CHECK(run(f));
    CHECK_INT(f.replaceCalls, 5);
    CHECK_INT(f.readCalls, 6);

    /* replaces never take effect: five tries, final read is still the trampoline */
    f = Fake{};
    f.value = trampoline;
    f.succeedAt = 0;
    CHECK(!run(f));
    CHECK_INT(f.replaceCalls, 5);
    CHECK_INT(f.readCalls, 6);
    CHECK(f.value == trampoline);
    CHECK(f.lastBeforeOk && f.lastAfterOk);

    /* an unreadable slot cannot be restored */
    f = Fake{};
    f.value = std::nullopt;
    CHECK(!run(f));
    CHECK_INT(f.replaceCalls, 5);
    CHECK_INT(f.readCalls, 6);
}

static void test_rollback_slots(void) {
    struct Slot {
        const char *name;
        uint64_t address;
        uint64_t current;
        uint64_t routine;
        uint64_t trampoline;
    };
    using SlotPtr = const Slot *;

    /* no slot was changed: no reset call, rollback is clean */
    {
        const Slot a{"image", 0x20000, 0, 1, 0};
        const Slot b{"render", 0x20100, 0, 2, 0};
        const Slot c{"controller", 0x20200, 0, 3, 0};
        const std::vector<SlotPtr> slots = {&a, &b, &c};
        int calls = 0;
        const bool ok = rs::rollbackSlots(slots, [&](const Slot &) {
            calls++;
            return true;
        });
        CHECK(ok);
        CHECK_INT(calls, 0);
    }

    /* all slots changed: every slot is reset in the given order */
    {
        Slot a{"image", 0x20000, 0x1000, 1, 0x1000};
        Slot b{"render", 0x20100, 0x2000, 2, 0x2000};
        Slot c{"controller", 0x20200, 0x3000, 3, 0x3000};
        const std::vector<SlotPtr> slots = {&a, &b, &c};
        std::vector<const char *> order;
        const bool ok = rs::rollbackSlots(slots, [&](const Slot &slot) {
            order.push_back(slot.name);
            return true;
        });
        CHECK(ok);
        const std::vector<std::string> names(order.begin(), order.end());
        CHECK(names == std::vector<std::string>({"image", "render", "controller"}));
    }

    /* one failure: all slots are still visited and the result is false */
    {
        Slot a{"image", 0x20000, 0x1000, 1, 0x1000};
        Slot b{"render", 0x20100, 0x2000, 2, 0x2000};
        Slot c{"controller", 0x20200, 0x3000, 3, 0x3000};
        const std::vector<SlotPtr> slots = {&a, &b, &c};
        std::vector<const char *> order;
        const bool ok = rs::rollbackSlots(slots, [&](const Slot &slot) {
            order.push_back(slot.name);
            return std::string(slot.name) != "render";
        });
        CHECK(!ok);
        const std::vector<std::string> names(order.begin(), order.end());
        CHECK(names == std::vector<std::string>({"image", "render", "controller"}));
    }

    /* every slot fails: still all visited, result false */
    {
        Slot a{"image", 0x20000, 0x1000, 1, 0x1000};
        Slot b{"render", 0x20100, 0x2000, 2, 0x2000};
        Slot c{"controller", 0x20200, 0x3000, 3, 0x3000};
        const std::vector<SlotPtr> slots = {&a, &b, &c};
        int calls = 0;
        const bool ok = rs::rollbackSlots(slots, [&](const Slot &) {
            calls++;
            return false;
        });
        CHECK(!ok);
        CHECK_INT(calls, 3);
    }

    /* integrated mock: slot page check + restore + rollback on fake VMA/memory.
     * render sits on an RX page (must not be written); image and controller are
     * RW data and must both be restored even after render fails. */
    {
        const std::vector<rs::PageRange> pages = {
            {0x20000, 0x24000, PROT_READ | PROT_WRITE},
            {0x30000, 0x34000, PROT_READ | PROT_EXEC},
        };
        struct MemSlot {
            const char *name;
            uint64_t address;
            uint64_t current;
            uint64_t routine;
            uint64_t trampoline;
        };
        std::vector<MemSlot> storage = {
            {"image", 0x20100, 0xaaaa, 0x1111, 0xaaaa},
            {"render", 0x30000, 0xbbbb, 0x2222, 0xbbbb},
            {"controller", 0x20200, 0xcccc, 0x3333, 0},
        };
        std::vector<const MemSlot *> slots;
        for (const MemSlot &slot : storage) {
            slots.push_back(&slot);
        }
        int renderRefused = 0;
        const bool ok = rs::rollbackSlots(slots, [&](const MemSlot &slot) {
            MemSlot *live = nullptr;
            for (MemSlot &candidate : storage) {
                if (&candidate == &slot) {
                    live = &candidate;
                }
            }
            if (!live) {
                return false;
            }
            if (rs::checkSlotPage(pages, slot.address).result != rs::SlotPage::Ok) {
                if (std::string(slot.name) == "render") {
                    renderRefused++;
                }
                return false;
            }
            return rs::restoreSlot(
                slot.trampoline, slot.routine, [&]() -> std::optional<uint64_t> { return live->current; },
                [&](uint64_t before, uint64_t after) {
                    if (live->current == before) {
                        live->current = after;
                    }
                });
        });
        CHECK(!ok);
        CHECK_INT(renderRefused, 1);
        CHECK_INT(storage[0].current, 0x1111);
        CHECK_INT(storage[1].current, 0xbbbb);
        CHECK_INT(storage[2].current, 0xcccc);
    }
}

int main() {
    test_dmap_place();
    test_slot_page();
    test_room_fill();
    test_room_clear();
    test_restore_slot();
    test_rollback_slots();

    std::printf("loader guard host tests: %d checks, %d failed\n", g_checks, g_fails);
    return g_fails == 0 ? 0 : 1;
}
