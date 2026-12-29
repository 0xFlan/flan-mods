/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "pcm_guest.hpp"

namespace pcm::guest {

namespace {

struct PendingScript {
    void *module;
    ScriptMain main;
};

struct State {
    bool initialized;
    bool entries_attempted;
    Host host;
    uint64_t now_ms;
    uint32_t image_count;
    ImageDesc images[kMaxImages];
    uint32_t script_count;
    PendingScript scripts[kMaxScripts];
    Stats stats;
};

/* Zero-initialized POD, so no global constructor is emitted. */
State g_state;

enum class ImportId : uint8_t {
    GetTickCount64,
    ScriptRegister,
    ScriptRegisterAdditionalThread,
    ScriptUnregister,
    ShowNotification,
    LogLine
};

struct ImportEntry {
    const char *key;
    ImportId id;
};

/* Keys follow the pcm/shim naming style. The table is constant-initialized. */
const ImportEntry kImports[] = {
    {"kernel32!GetTickCount64", ImportId::GetTickCount64},
    {"vicehook!scriptRegister", ImportId::ScriptRegister},
    {"vicehook!scriptRegisterAdditionalThread", ImportId::ScriptRegisterAdditionalThread},
    {"vicehook!scriptUnregister", ImportId::ScriptUnregister},
    {"vicehook!showNotification", ImportId::ShowNotification},
    {"vicehook!logLine", ImportId::LogLine},
};

constexpr uint32_t kImportCount = sizeof(kImports) / sizeof(kImports[0]);
static_assert(kImportCount <= RS_PCMODS_GUEST_MAX_IMPORTS, "too many guest imports for the loader table");

PCM_GUEST_ABI uint64_t shimGetTickCount64();
PCM_GUEST_ABI void shimScriptRegister(void *module, ScriptMain main);
PCM_GUEST_ABI void shimScriptRegisterAdditionalThread(void *module, ScriptMain main);
PCM_GUEST_ABI void shimScriptUnregister(void *module);
PCM_GUEST_ABI void shimShowNotification(const char *utf8);
PCM_GUEST_ABI void shimLogLine(const char *text);

struct GuestImportTableEntry {
    const char *key;
    ImportFunction function;
};

struct GuestImportTable {
    uint64_t magic;
    uint32_t version;
    uint32_t count;
    GuestImportTableEntry entries[RS_PCMODS_GUEST_MAX_IMPORTS];
    uint64_t reserved;
};

static_assert(sizeof(GuestImportTableEntry) == sizeof(RsPcModsGuestImportEntry), "import entry layout changed");
static_assert(sizeof(GuestImportTable) == sizeof(RsPcModsGuestImports), "import table layout changed");
static_assert(offsetof(GuestImportTable, magic) == offsetof(RsPcModsGuestImports, magic), "import magic offset changed");
static_assert(offsetof(GuestImportTable, version) == offsetof(RsPcModsGuestImports, version), "import version offset changed");
static_assert(offsetof(GuestImportTable, count) == offsetof(RsPcModsGuestImports, count), "import count offset changed");
static_assert(offsetof(GuestImportTable, entries) == offsetof(RsPcModsGuestImports, entries), "import entries offset changed");
static_assert(offsetof(GuestImportTable, reserved) == offsetof(RsPcModsGuestImports, reserved), "import reserved offset changed");

/* The loader scans the relocated core image for this magic and turns the
 * pointers into RVAs. Keep it referenced from init so linker GC keeps it. */
__attribute__((used, aligned(16))) const GuestImportTable g_import_table = {
    RS_PCMODS_GUEST_IMPORTS_MAGIC,
    RS_PCMODS_GUEST_IMPORTS_VERSION,
    kImportCount,
    {
        {"kernel32!GetTickCount64", reinterpret_cast<ImportFunction>(&shimGetTickCount64)},
        {"vicehook!scriptRegister", reinterpret_cast<ImportFunction>(&shimScriptRegister)},
        {"vicehook!scriptRegisterAdditionalThread",
         reinterpret_cast<ImportFunction>(&shimScriptRegisterAdditionalThread)},
        {"vicehook!scriptUnregister", reinterpret_cast<ImportFunction>(&shimScriptUnregister)},
        {"vicehook!showNotification", reinterpret_cast<ImportFunction>(&shimShowNotification)},
        {"vicehook!logLine", reinterpret_cast<ImportFunction>(&shimLogLine)},
    },
    0,
};

static_assert(sizeof(ImageDesc) == 32, "guest image descriptor is frozen at 32 bytes");
static_assert(sizeof(Block) == 16 + kMaxImages * sizeof(ImageDesc), "guest block size changed");

void resetState() {
    g_state.initialized = false;
    g_state.entries_attempted = false;
    g_state.host = Host{};
    g_state.now_ms = 0;
    g_state.image_count = 0;
    for (uint32_t i = 0; i < kMaxImages; i++) {
        g_state.images[i] = ImageDesc{};
    }
    g_state.script_count = 0;
    for (uint32_t i = 0; i < kMaxScripts; i++) {
        g_state.scripts[i] = PendingScript{};
    }
    g_state.stats = Stats{};
}

void invalidCall() {
    if (g_state.stats.invalid_calls != UINT32_MAX) {
        g_state.stats.invalid_calls++;
    }
}

void increment(uint32_t &value) {
    if (value != UINT32_MAX) {
        value++;
    }
}

uint32_t textLengthBounded(const char *text) {
    if (text == nullptr) {
        return 0;
    }
    uint32_t n = 0;
    while (n < kMaxTextBytes && text[n] != '\0') {
        n++;
    }
    return n;
}

void copyTextBounded(char *out, const char *text) {
    const uint32_t n = textLengthBounded(text);
    for (uint32_t i = 0; i < n; i++) {
        out[i] = text[i];
    }
    out[n] = '\0';
}

char asciiLower(char c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool segmentEquals(const char *a, uint32_t a_len, const char *b, uint32_t b_len) {
    if (a_len != b_len) {
        return false;
    }
    for (uint32_t i = 0; i < a_len; i++) {
        if (asciiLower(a[i]) != asciiLower(b[i])) {
            return false;
        }
    }
    return true;
}

bool kernelDll(const char *dll, uint32_t len) {
    return segmentEquals(dll, len, "kernel32", 8) || segmentEquals(dll, len, "kernelbase", 10);
}

bool splitKey(const char *key, const char *&dll, uint32_t &dll_len, const char *&func, uint32_t &func_len) {
    if (key == nullptr) {
        return false;
    }
    uint32_t at = 0;
    uint32_t n = 0;
    while (key[n] != '\0' && key[n] != '!') {
        if (n >= 64) {
            return false;
        }
        n++;
    }
    if (n == 0 || key[n] != '!') {
        return false;
    }
    dll = key;
    dll_len = n;
    at = n + 1;
    n = 0;
    while (key[at + n] != '\0') {
        if (n >= 255) {
            return false;
        }
        n++;
    }
    if (n == 0) {
        return false;
    }
    func = key + at;
    func_len = n;
    return true;
}

bool keyMatches(const char *input, const char *canonical) {
    const char *in_dll = nullptr;
    const char *in_func = nullptr;
    uint32_t in_dll_len = 0;
    uint32_t in_func_len = 0;
    if (!splitKey(input, in_dll, in_dll_len, in_func, in_func_len)) {
        return false;
    }
    const char *can_dll = nullptr;
    const char *can_func = nullptr;
    uint32_t can_dll_len = 0;
    uint32_t can_func_len = 0;
    if (!splitKey(canonical, can_dll, can_dll_len, can_func, can_func_len)) {
        return false;
    }
    const bool dll_ok =
        segmentEquals(in_dll, in_dll_len, can_dll, can_dll_len) ||
        (kernelDll(in_dll, in_dll_len) && kernelDll(can_dll, can_dll_len));
    return dll_ok && segmentEquals(in_func, in_func_len, can_func, can_func_len);
}

PCM_GUEST_ABI uint64_t shimGetTickCount64() {
    if (g_state.host.ticks_ms != nullptr) {
        return g_state.host.ticks_ms(g_state.host.ctx);
    }
    return g_state.now_ms;
}

bool pointerInImages(const void *pointer) {
    if (pointer == nullptr) {
        return false;
    }
    const uint64_t address = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(pointer));
    for (uint32_t i = 0; i < g_state.image_count; i++) {
        const ImageDesc &image = g_state.images[i];
        if (address >= image.base && address - image.base < image.size) {
            return true;
        }
    }
    return false;
}

void guestScriptRegister(void *module, ScriptMain main) {
    if (module == nullptr || main == nullptr || !pointerInImages(reinterpret_cast<const void *>(main))) {
        invalidCall();
        return;
    }
    if (g_state.script_count >= kMaxScripts) {
        increment(g_state.stats.scripts_rejected);
        return;
    }
    g_state.scripts[g_state.script_count].module = module;
    g_state.scripts[g_state.script_count].main = main;
    g_state.script_count++;
    increment(g_state.stats.scripts_registered);
}

PCM_GUEST_ABI void shimScriptRegister(void *module, ScriptMain main) {
    guestScriptRegister(module, main);
}

PCM_GUEST_ABI void shimScriptRegisterAdditionalThread(void *module, ScriptMain main) {
    guestScriptRegister(module, main);
}

PCM_GUEST_ABI void shimScriptUnregister(void *module) {
    uint32_t out = 0;
    for (uint32_t i = 0; i < g_state.script_count; i++) {
        if (g_state.scripts[i].module == module) {
            increment(g_state.stats.scripts_removed);
            continue;
        }
        g_state.scripts[out] = g_state.scripts[i];
        out++;
    }
    g_state.script_count = out;
}

PCM_GUEST_ABI void shimShowNotification(const char *utf8) {
    if (utf8 == nullptr) {
        invalidCall();
        return;
    }
    if (g_state.host.show_notification == nullptr) {
        invalidCall();
        return;
    }
    char text[kMaxTextBytes + 1];
    copyTextBounded(text, utf8);
    g_state.host.show_notification(g_state.host.ctx, text);
    increment(g_state.stats.notifications);
}

PCM_GUEST_ABI void shimLogLine(const char *text) {
    if (text == nullptr) {
        invalidCall();
        return;
    }
    if (g_state.host.log == nullptr) {
        invalidCall();
        return;
    }
    char line[kMaxTextBytes + 1];
    copyTextBounded(line, text);
    g_state.host.log(g_state.host.ctx, line);
    increment(g_state.stats.logs);
}

ImportFunction functionFor(ImportId id) {
    switch (id) {
    case ImportId::GetTickCount64:
        return reinterpret_cast<ImportFunction>(&shimGetTickCount64);
    case ImportId::ScriptRegister:
        return reinterpret_cast<ImportFunction>(&shimScriptRegister);
    case ImportId::ScriptRegisterAdditionalThread:
        return reinterpret_cast<ImportFunction>(&shimScriptRegisterAdditionalThread);
    case ImportId::ScriptUnregister:
        return reinterpret_cast<ImportFunction>(&shimScriptUnregister);
    case ImportId::ShowNotification:
        return reinterpret_cast<ImportFunction>(&shimShowNotification);
    case ImportId::LogLine:
        return reinterpret_cast<ImportFunction>(&shimLogLine);
    }
    return nullptr;
}

} // namespace

bool validBlock(const Block *block) {
    if (block == nullptr || block->magic != kBlockMagic || block->version != kBlockVersion ||
        block->flags != 0 || block->image_count > kMaxImages) {
        return false;
    }
    for (uint32_t i = 0; i < block->image_count; i++) {
        const ImageDesc &image = block->images[i];
        if (image.mod_index >= kMaxMods || (image.flags & ~kImageFlagMask) != 0 || image.reserved != 0) {
            return false;
        }
        if (image.base == 0 || image.base % kPageSize != 0 || image.size == 0 || image.size % kPageSize != 0 ||
            image.size > kMaxImageBytes || image.base > UINT64_MAX - image.size) {
            return false;
        }
        if (static_cast<uint64_t>(image.entry_rva) >= image.size) {
            return false;
        }
        const uint64_t end = image.base + image.size;
        for (uint32_t j = 0; j < i; j++) {
            const ImageDesc &other = block->images[j];
            const uint64_t other_end = other.base + other.size;
            if (image.base < other_end && other.base < end) {
                return false;
            }
        }
    }
    return true;
}

bool init(const Host *host, const Block *block, size_t block_size) {
    resetState();
    if (block == nullptr) {
        if (block_size != 0) {
            invalidCall();
            return false;
        }
    } else {
        if (block_size != sizeof(Block) || !validBlock(block)) {
            invalidCall();
            return false;
        }
        g_state.image_count = block->image_count;
        for (uint32_t i = 0; i < block->image_count; i++) {
            g_state.images[i] = block->images[i];
        }
    }
    /* Volatile reads keep a real reference to the table so linker GC keeps it
     * even when the compiler can fold the constants. */
    const volatile GuestImportTable &table = g_import_table;
    if (table.magic != RS_PCMODS_GUEST_IMPORTS_MAGIC ||
        table.version != RS_PCMODS_GUEST_IMPORTS_VERSION || table.count != kImportCount ||
        table.reserved != 0) {
        resetState();
        invalidCall();
        return false;
    }
    if (host != nullptr) {
        g_state.host = *host;
    }
    g_state.stats.images = g_state.image_count;
    g_state.initialized = true;
    return true;
}

void tick(uint64_t now_ms) {
    if (!g_state.initialized) {
        invalidCall();
        return;
    }
    g_state.now_ms = now_ms;
    increment(g_state.stats.ticks);
    if (!g_state.entries_attempted) {
        g_state.entries_attempted = true;
        using EntryFunction = uint32_t(PCM_GUEST_ABI *)(void *module, uint32_t reason, void *reserved);
        for (uint32_t i = 0; i < g_state.image_count; i++) {
            const ImageDesc &image = g_state.images[i];
            if ((image.flags & kImageFlagRunEntry) == 0 || image.entry_rva == 0) {
                continue;
            }
            increment(g_state.stats.entries_run);
            const EntryFunction entry = reinterpret_cast<EntryFunction>(
                static_cast<uintptr_t>(image.base) + static_cast<uintptr_t>(image.entry_rva));
            if (entry(reinterpret_cast<void *>(static_cast<uintptr_t>(image.base)), 1u, nullptr) == 0u) {
                increment(g_state.stats.entry_failed);
            }
        }
    }
    const uint32_t budget = g_state.script_count < kMaxScriptsPerTick ? g_state.script_count : kMaxScriptsPerTick;
    for (uint32_t n = 0; n < budget && g_state.script_count > 0; n++) {
        const PendingScript next = g_state.scripts[0];
        for (uint32_t i = 1; i < g_state.script_count; i++) {
            g_state.scripts[i - 1] = g_state.scripts[i];
        }
        g_state.script_count--;
        next.main();
        increment(g_state.stats.scripts_completed);
    }
}

bool resolveImport(const char *key, ImportFunction *out_fn) {
    if (out_fn != nullptr) {
        *out_fn = nullptr;
    }
    if (key == nullptr || out_fn == nullptr) {
        return false;
    }
    for (uint32_t i = 0; i < kImportCount; i++) {
        if (keyMatches(key, kImports[i].key)) {
            *out_fn = functionFor(kImports[i].id);
            return *out_fn != nullptr;
        }
    }
    return false;
}

uint32_t importCount() {
    return kImportCount;
}

const char *importKey(uint32_t index) {
    return index < kImportCount ? kImports[index].key : nullptr;
}

ImportFunction importFunction(uint32_t index) {
    return index < kImportCount ? functionFor(kImports[index].id) : nullptr;
}

const void *importTable() {
    return &g_import_table;
}

void getStats(Stats *out) {
    if (out != nullptr) {
        *out = g_state.stats;
    }
}

} // namespace pcm::guest
