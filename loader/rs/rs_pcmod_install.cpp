/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "rs/rs_pcmod_install.hpp"

#include "rs_pcmods_block_builder.hpp"

#include <algorithm>
#include <cstring>
#include <limits>
#include <string>
#include <utility>

#include "pcm_package.hpp"

namespace rs {

namespace {

uint32_t readU32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t readU64(const uint8_t *p) {
    return static_cast<uint64_t>(readU32(p)) | (static_cast<uint64_t>(readU32(p + 4)) << 32);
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

/* Mirrors the guest's splitKey bounds: dll <= 64 bytes, function <= 255. */
bool splitKey(const char *key, const char *&dll, uint32_t &dll_len, const char *&func, uint32_t &func_len) {
    if (key == nullptr) {
        return false;
    }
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
    const uint32_t at = n + 1;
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

bool validKeyChars(const std::string &key) {
    if (key.empty() || key.size() > 255) {
        return false;
    }
    for (char c : key) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (u < 0x21u || u > 0x7eu) {
            return false;
        }
    }
    return true;
}

/* Reads a NUL-terminated key at an RVA inside the image, bounded to 255 bytes. */
bool readKeyAt(std::span<const uint8_t> image, uint64_t rva, std::string &out) {
    out.clear();
    if (rva == 0 || rva >= image.size()) {
        return false;
    }
    const size_t start = static_cast<size_t>(rva);
    const size_t most = image.size() - start;
    for (size_t n = 0; n < most && n <= 255; n++) {
        const uint8_t byte = image[start + n];
        if (byte == 0) {
            if (!validKeyChars(out)) {
                return false;
            }
            const char *dll = nullptr;
            const char *func = nullptr;
            uint32_t dll_len = 0;
            uint32_t func_len = 0;
            return splitKey(out.c_str(), dll, dll_len, func, func_len);
        }
        out.push_back(static_cast<char>(byte));
    }
    return false;
}

bool validId(const std::string &id) {
    if (id.size() < 2 || id.size() > 32) {
        return false;
    }
    const auto alnum = [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); };
    if (!alnum(id[0])) {
        return false;
    }
    for (size_t i = 1; i < id.size(); i++) {
        const char c = id[i];
        if (!alnum(c) && c != '_' && c != '.' && c != '-') {
            return false;
        }
    }
    return true;
}

} // namespace

bool parsePcModGuestImports(std::span<const uint8_t> core_image, PcModGuestImportTable &out) {
    out = PcModGuestImportTable{};
    if (core_image.size() < sizeof(RsPcModsGuestImports)) {
        return false;
    }
    bool found = false;
    PcModGuestImportTable parsed;
    for (size_t at = 0; at + 8 <= core_image.size(); at += 8) {
        if (readU64(core_image.data() + at) != RS_PCMODS_GUEST_IMPORTS_MAGIC) {
            continue;
        }
        if (found || at + sizeof(RsPcModsGuestImports) > core_image.size()) {
            return false;
        }
        found = true;
        const uint8_t *base = core_image.data() + at;
        const uint32_t version = readU32(base + 8);
        const uint32_t count = readU32(base + 12);
        const uint64_t reserved = readU64(base + sizeof(RsPcModsGuestImports) - 8);
        if (version != RS_PCMODS_GUEST_IMPORTS_VERSION || count == 0 ||
            count > RS_PCMODS_GUEST_MAX_IMPORTS || reserved != 0) {
            return false;
        }
        PcModGuestImportTable candidate;
        candidate.valid = true;
        candidate.count = count;
        for (uint32_t i = 0; i < count; i++) {
            const uint8_t *entry = base + 16 + static_cast<size_t>(i) * 16;
            const uint64_t key_ref = readU64(entry);
            const uint64_t fn_ref = readU64(entry + 8);
            if (key_ref == 0 || fn_ref == 0 || key_ref >= core_image.size() || fn_ref >= core_image.size()) {
                return false;
            }
            std::string key;
            if (!readKeyAt(core_image, key_ref, key)) {
                return false;
            }
            const char *dll = nullptr;
            const char *func = nullptr;
            uint32_t dll_len = 0;
            uint32_t func_len = 0;
            if (!splitKey(key.c_str(), dll, dll_len, func, func_len)) {
                return false;
            }
            for (uint32_t j = 0; j < i; j++) {
                if (keyMatches(key.c_str(), candidate.entries[j].key.c_str())) {
                    return false;
                }
            }
            candidate.entries[i].key = std::move(key);
            candidate.entries[i].rva = fn_ref;
        }
        parsed = std::move(candidate);
    }
    if (!found) {
        return false;
    }
    out = std::move(parsed);
    return true;
}

bool pcModGuestImportLookup(const PcModGuestImportTable &table, const char *key, uint64_t *rva) {
    if (rva != nullptr) {
        *rva = 0;
    }
    if (!table.valid || rva == nullptr || key == nullptr) {
        return false;
    }
    for (uint32_t i = 0; i < table.count && i < RS_PCMODS_GUEST_MAX_IMPORTS; i++) {
        if (keyMatches(key, table.entries[i].key.c_str())) {
            *rva = table.entries[i].rva;
            return table.entries[i].rva != 0;
        }
    }
    return false;
}

bool pcModGuestImportSupported(const PcModGuestImportTable &table, const char *key) {
    uint64_t rva = 0;
    return pcModGuestImportLookup(table, key, &rva);
}

bool pcModsStagedPackagePath(const std::string &staged_dir, const std::string &id, std::string &out) {
    out.clear();
    if (staged_dir.empty() || staged_dir.size() > 1024 || staged_dir.find('\0') != std::string::npos ||
        !validId(id)) {
        return false;
    }
    out = staged_dir;
    if (out.back() != '/') {
        out.push_back('/');
    }
    out += id;
    out += ".pcm";
    return true;
}

bool pcModsImageAllocationSize(const pcm::PcmImage &image, uint32_t page_size, uint64_t max_bytes,
                               uint64_t *out_size) {
    if (out_size == nullptr) {
        return false;
    }
    *out_size = 0;
    if (image.image_size == 0 || page_size < 4096 || (page_size & (page_size - 1)) != 0 ||
        image.image_size > max_bytes || image.image_size > std::numeric_limits<uint32_t>::max()) {
        return false;
    }
    const uint64_t rounded = (static_cast<uint64_t>(image.image_size) + page_size - 1) / page_size * page_size;
    if (rounded < image.image_size || rounded > max_bytes || rounded > std::numeric_limits<uint32_t>::max()) {
        return false;
    }
    *out_size = rounded;
    return true;
}

bool pcModsValidProtectionRuns(const std::vector<pcm::PcmProtectionRun> &runs, uint64_t allocation_size,
                               uint64_t image_size, uint32_t page_size) {
    if (runs.empty() || page_size < 4096 || (page_size & (page_size - 1)) != 0 || allocation_size == 0 ||
        allocation_size % page_size != 0 || image_size == 0 || image_size > allocation_size) {
        return false;
    }
    uint64_t expect = 0;
    for (const pcm::PcmProtectionRun &run : runs) {
        if (run.offset != expect || run.size == 0 || run.size % page_size != 0) {
            return false;
        }
        /* 1 = read, 3 = read+write, 5 = read+execute. Never write+execute. */
        if (run.protection != 1u && run.protection != 3u && run.protection != 5u) {
            return false;
        }
        const uint64_t end = static_cast<uint64_t>(run.offset) + static_cast<uint64_t>(run.size);
        if (end < run.offset || end > allocation_size) {
            return false;
        }
        expect = end;
    }
    return expect == allocation_size;
}

bool pcModsGuestBlockInit(RsPcModsGuestBlock &block) {
    std::memset(&block, 0, sizeof(block));
    block.magic = RS_PCMODS_GUEST_BLOCK_MAGIC;
    block.version = RS_PCMODS_GUEST_BLOCK_VERSION;
    block.image_count = 0;
    block.flags = 0;
    return true;
}

bool pcModsGuestBlockAddImage(RsPcModsGuestBlock &block, uint32_t mod_index, uint64_t base, uint64_t size,
                              uint32_t entry_rva, bool run_entry) {
    if (block.magic != RS_PCMODS_GUEST_BLOCK_MAGIC || block.version != RS_PCMODS_GUEST_BLOCK_VERSION ||
        block.flags != 0 || block.image_count >= RS_PCMODS_GUEST_MAX_IMAGES ||
        mod_index >= RS_PCMODS_GUEST_MAX_MODS || base == 0 || base % RS_PCMODS_GUEST_PAGE_SIZE != 0 ||
        size == 0 || size % RS_PCMODS_GUEST_PAGE_SIZE != 0 || size > kPcModsGuestMaxImageBytes ||
        base > std::numeric_limits<uint64_t>::max() - size || static_cast<uint64_t>(entry_rva) >= size) {
        return false;
    }
    const uint64_t end = base + size;
    for (uint32_t i = 0; i < block.image_count; i++) {
        const RsPcModsGuestImage &other = block.images[i];
        const uint64_t other_end = other.base + other.size;
        if (base < other_end && other.base < end) {
            return false;
        }
    }
    RsPcModsGuestImage &image = block.images[block.image_count];
    image.mod_index = mod_index;
    image.flags = run_entry ? RS_PCMODS_GUEST_IMAGE_FLAG_RUN_ENTRY : 0u;
    image.base = base;
    image.size = size;
    image.entry_rva = entry_rva;
    image.reserved = 0;
    block.image_count++;
    return true;
}

bool pcModsGuestBlockBytes(const RsPcModsGuestBlock &block, std::vector<uint8_t> &out) {
    out.resize(sizeof(block));
    std::memcpy(out.data(), &block, sizeof(block));
    return out.size() == sizeof(block);
}

namespace {

struct PendingGuestImage {
    uint64_t base;
    uint64_t size;
    uint32_t entry_rva;
    bool run_entry;
};

struct GuestResolverContext {
    const PcModGuestImportTable *imports;
    uint64_t core_region;
};

pcm::PcmStatus resolveGuestImport(void *ctx, const char *key, uint64_t *out_address) {
    if (ctx == nullptr || key == nullptr || out_address == nullptr) {
        return pcm::PcmStatus::NullArgument;
    }
    *out_address = 0;
    const GuestResolverContext &context = *static_cast<const GuestResolverContext *>(ctx);
    uint64_t rva = 0;
    if (!pcModGuestImportLookup(*context.imports, key, &rva)) {
        return pcm::PcmStatus::UnknownImport;
    }
    if (rva > std::numeric_limits<uint64_t>::max() - context.core_region) {
        return pcm::PcmStatus::ResolverFailed;
    }
    *out_address = context.core_region + rva;
    return pcm::PcmStatus::Ok;
}

void logInstall(const PcModInstallOps &ops, const std::string &text) {
    if (ops.log != nullptr) {
        ops.log(ops.ctx, text.c_str());
    }
}

} // namespace

bool installPcModImages(const PcModPlan &pcPlan, uint64_t coreRegion,
                        const PcModGuestImportTable &guestImports, RsPcModsGuestBlock &block,
                        const PcModInstallOps &ops, PcModInstallResult &result) {
    result = PcModInstallResult{};
    if (ops.read_package == nullptr || ops.allocate == nullptr || ops.write == nullptr ||
        ops.protect == nullptr) {
        return false;
    }
    if (block.magic != RS_PCMODS_GUEST_BLOCK_MAGIC || block.version != RS_PCMODS_GUEST_BLOCK_VERSION ||
        block.flags != 0 || block.image_count > RS_PCMODS_GUEST_MAX_IMAGES) {
        return false;
    }

    const uint64_t page = RS_PCMODS_GUEST_PAGE_SIZE;
    const uint64_t cap = pcPlan.memory_cap_bytes;
    result.outcomes.assign(pcPlan.mods.size(), PcModInstallOutcome{});

    for (size_t modIndex = 0; modIndex < pcPlan.mods.size(); modIndex++) {
        const PcModPlanMod &mod = pcPlan.mods[modIndex];
        PcModInstallOutcome &outcome = result.outcomes[modIndex];
        if (mod.state != RS_PCMODS_STATE_READY) {
            continue;
        }
        if (modIndex >= RS_PCMODS_GUEST_MAX_MODS) {
            outcome.state = PcModInstallOutcomeFailed;
            outcome.reason = "too many mods for the guest block";
            logInstall(ops, "pcmods: " + mod.id + " skipped: " + outcome.reason);
            continue;
        }

        std::vector<uint8_t> file;
        std::string error;
        if (!ops.read_package(ops.ctx, mod.id, file, error)) {
            outcome.state = PcModInstallOutcomeFailed;
            outcome.reason = error.empty() ? "package refused" : "package refused: " + error;
            logInstall(ops, "pcmods: " + mod.id + " " + outcome.reason);
            continue;
        }
        pcm::PcmPackage pkg;
        pcm::PcmStatus status = pcm::parse_package(file.data(), file.size(), pkg, &error);
        if (status != pcm::PcmStatus::Ok) {
            outcome.state = PcModInstallOutcomeFailed;
            outcome.reason = "package parse failed: " + std::string(pcm::pcm_status_name(status));
            if (!error.empty()) {
                outcome.reason += " " + error;
            }
            logInstall(ops, "pcmods: " + mod.id + " " + outcome.reason);
            continue;
        }
        status = pcm::verify_package(file.data(), file.size(), pkg, &error);
        if (status != pcm::PcmStatus::Ok) {
            outcome.state = PcModInstallOutcomeFailed;
            outcome.reason = "package verify failed: " + std::string(pcm::pcm_status_name(status));
            if (!error.empty()) {
                outcome.reason += " " + error;
            }
            logInstall(ops, "pcmods: " + mod.id + " " + outcome.reason);
            continue;
        }
        if (pkg.id != mod.id) {
            outcome.state = PcModInstallOutcomeFailed;
            outcome.reason = "package id mismatch";
            logInstall(ops, "pcmods: " + mod.id + " " + outcome.reason);
            continue;
        }
        if (pkg.images.empty() ||
            static_cast<uint64_t>(block.image_count) + pkg.images.size() > RS_PCMODS_GUEST_MAX_IMAGES) {
            outcome.state = PcModInstallOutcomeFailed;
            outcome.reason = "image count does not fit the guest block";
            logInstall(ops, "pcmods: " + mod.id + " skipped: " + outcome.reason);
            continue;
        }

        uint64_t packageBytes = 0;
        bool sizesOk = true;
        for (const pcm::PcmImage &image : pkg.images) {
            uint64_t allocation = 0;
            if (!pcModsImageAllocationSize(image, static_cast<uint32_t>(page),
                                           kPcModsGuestMaxImageBytes, &allocation) ||
                packageBytes > cap || allocation > cap - packageBytes) {
                sizesOk = false;
                break;
            }
            packageBytes += allocation;
        }
        if (!sizesOk || result.allocated_bytes > cap || packageBytes > cap - result.allocated_bytes) {
            outcome.state = PcModInstallOutcomeFailed;
            outcome.reason = "image sizes exceed the memory cap";
            logInstall(ops, "pcmods: " + mod.id + " skipped: " + outcome.reason);
            continue;
        }

        std::vector<PendingGuestImage> pending;
        pending.reserve(pkg.images.size());
        bool packageFailed = false;
        std::string failureReason;
        for (size_t imageIndex = 0; imageIndex < pkg.images.size(); imageIndex++) {
            const pcm::PcmImage &image = pkg.images[imageIndex];
            uint64_t allocation = 0;
            if (!pcModsImageAllocationSize(image, static_cast<uint32_t>(page),
                                           kPcModsGuestMaxImageBytes, &allocation)) {
                failureReason = "image size is invalid";
                packageFailed = true;
                break;
            }
            if (result.allocated_bytes > cap || allocation > cap - result.allocated_bytes) {
                failureReason = "memory cap reached";
                logInstall(ops, "pcmods: " + mod.id + " image " + image.name +
                                    " skipped: " + failureReason);
                packageFailed = true;
                break;
            }
            uint64_t base = 0;
            bool roomClean = false;
            bool isTaken = false;
            const bool got = ops.allocate(ops.ctx, allocation, &base, &roomClean, &isTaken);
            if (isTaken || base != 0) {
                if (result.allocated_bytes > std::numeric_limits<uint64_t>::max() - allocation) {
                    result.allocated_bytes = std::numeric_limits<uint64_t>::max();
                } else {
                    result.allocated_bytes += allocation;
                }
            }
            if (!roomClean) {
                result.fatal = true;
                outcome.state = PcModInstallOutcomeFailed;
                outcome.reason = "memory room or pad slot is not clean";
                logInstall(ops, "pcmods: " + mod.id + " image " + image.name +
                                    " stopped: " + outcome.reason);
                return false;
            }
            if (!got || base == 0 || base % page != 0) {
                failureReason = "could not get usable memory";
                logInstall(ops, "pcmods: " + mod.id + " image " + image.name + " " + failureReason);
                packageFailed = true;
                break;
            }

            GuestResolverContext resolveContext{&guestImports, coreRegion};
            pcm::PcmPreparedImage prepared;
            std::string layoutError;
            status = pcm::layout_image(pkg, imageIndex, base, static_cast<uint32_t>(page),
                                       &resolveGuestImport, &resolveContext, prepared, &layoutError);
            if (status != pcm::PcmStatus::Ok) {
                failureReason = "layout failed: " + std::string(pcm::pcm_status_name(status));
                if (!layoutError.empty()) {
                    failureReason += " " + layoutError;
                }
                logInstall(ops, "pcmods: " + mod.id + " image " + image.name + " " + failureReason);
                packageFailed = true;
                break;
            }
            if (prepared.target_base != base || prepared.bytes.size() != image.image_size ||
                prepared.bytes.empty() || prepared.bytes.size() > allocation ||
                !pcModsValidProtectionRuns(prepared.protections, allocation, prepared.bytes.size(),
                                           static_cast<uint32_t>(page))) {
                failureReason = "layout result is not safe";
                logInstall(ops, "pcmods: " + mod.id + " image " + image.name + " " + failureReason);
                packageFailed = true;
                break;
            }
            if (!ops.write(ops.ctx, base, prepared.bytes)) {
                failureReason = "could not write or read back";
                logInstall(ops, "pcmods: " + mod.id + " image " + image.name + " " + failureReason);
                packageFailed = true;
                break;
            }
            bool protectOk = true;
            for (const pcm::PcmProtectionRun &run : prepared.protections) {
                if (!ops.protect(ops.ctx, base + run.offset, run.size, run.protection)) {
                    protectOk = false;
                    break;
                }
            }
            if (!protectOk) {
                failureReason = "could not protect as planned";
                logInstall(ops, "pcmods: " + mod.id + " image " + image.name + " " + failureReason);
                packageFailed = true;
                break;
            }
            pending.push_back({base, allocation, prepared.entry_rva,
                               prepared.has_entry && prepared.entry_rva != 0});
        }
        if (packageFailed) {
            outcome.state = PcModInstallOutcomeFailed;
            outcome.reason = failureReason.empty() ? "image failed" : failureReason;
            logInstall(ops, "pcmods: " + mod.id + " skipped after an image failed: " + outcome.reason);
            continue;
        }

        const uint32_t before = block.image_count;
        bool added = true;
        for (const PendingGuestImage &image : pending) {
            if (!pcModsGuestBlockAddImage(block, static_cast<uint32_t>(modIndex), image.base, image.size,
                                          image.entry_rva, image.run_entry)) {
                added = false;
                break;
            }
        }
        if (!added) {
            block.image_count = before;
            outcome.state = PcModInstallOutcomeFailed;
            outcome.reason = "guest descriptor rejected";
            logInstall(ops, "pcmods: " + mod.id + " skipped: " + outcome.reason);
            continue;
        }
        outcome.state = PcModInstallOutcomeInstalled;
        outcome.installed_images = static_cast<uint32_t>(pending.size());
        outcome.reason.clear();
        result.installed_mods++;
        result.installed_images += static_cast<uint32_t>(pending.size());
        logInstall(ops, "pcmods: " + mod.id + " installed " + std::to_string(pending.size()) +
                            " image(s), " + std::to_string(packageBytes) + " bytes");
    }
    return true;
}

std::vector<uint8_t> buildPcModsResultBlock(const PcModPlan &pcPlan, const PcModInstallResult &result) {
    if (result.outcomes.size() != pcPlan.mods.size()) {
        return {};
    }
    const size_t count = std::min(pcPlan.mods.size(), static_cast<size_t>(RS_PCMODS_MAX));
    std::vector<RsPcModsBlockItem> items;
    std::vector<std::string> reasons(count);
    items.reserve(count);
    for (size_t i = 0; i < count; i++) {
        const PcModPlanMod &mod = pcPlan.mods[i];
        const PcModInstallOutcome &outcome = result.outcomes[i];
        uint32_t state = RS_PCMODS_STATE_INSTALL_FAILED;
        uint32_t images = std::min(mod.image_count, RS_PCMODS_MAX_IMAGES);
        if (mod.state != RS_PCMODS_STATE_READY) {
            state = (mod.state <= RS_PCMODS_STATE_MALFORMED && mod.state != RS_PCMODS_STATE_READY)
                        ? mod.state
                        : RS_PCMODS_STATE_MALFORMED;
            reasons[i] = outcome.reason.empty() ? mod.reason : outcome.reason;
        } else if (outcome.state == PcModInstallOutcomeInstalled) {
            state = RS_PCMODS_STATE_INSTALLED;
            images = std::min(outcome.installed_images, RS_PCMODS_MAX_IMAGES);
        } else {
            state = RS_PCMODS_STATE_INSTALL_FAILED;
            reasons[i] = outcome.reason.empty() ? "install result missing" : outcome.reason;
        }
        RsPcModsBlockItem item;
        item.id = mod.id.c_str();
        item.name = mod.name.c_str();
        item.version = mod.version.c_str();
        item.reason = reasons[i].c_str();
        item.state = state;
        item.image_count = images;
        item.file_count = mod.file_count;
        item.image_bytes = mod.memory_bytes;
        item.package_bytes = mod.package_bytes;
        items.push_back(item);
    }
    uint32_t flags = RS_PCMODS_FLAG_INSTALL_RESULT | RS_PCMODS_FLAG_PLAN_COMPLETE;
    if (pcPlan.safe_mode) {
        flags |= RS_PCMODS_FLAG_SAFE_MODE;
    }
    if (pcPlan.raw_files_found || !pcPlan.raw.empty()) {
        flags |= RS_PCMODS_FLAG_RAW_FILES;
    }
    std::vector<uint8_t> block =
        rs_pcmods_build_block(items.data(), static_cast<uint32_t>(count), flags);
    if (block.empty() ||
        !rs_pcmods_result_valid(reinterpret_cast<const RsPcModsBlock *>(block.data()),
                                static_cast<uint32_t>(block.size()))) {
        return {};
    }
    return block;
}

} // namespace rs
