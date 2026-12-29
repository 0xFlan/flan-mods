/* SPDX-License-Identifier: MIT */
/*
 * Shared serializer for the loader's PC-mod summary block.
 *
 * The loader writes the plan block and later rebuilds it with install results.
 * Keeping one header-only writer and UTF-8 bound helper ensures both forms use
 * the same record layout and string rules. The caller supplies the block flags
 * and final states, then validates the result with the checker for that form.
 */
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include "rs_pcmods_block.h"

/* String pointers must stay valid until rs_pcmods_build_block returns. */
struct RsPcModsBlockItem {
    const char *id = nullptr;
    const char *name = nullptr;
    const char *version = nullptr;
    const char *reason = nullptr;
    uint32_t state = 0;
    uint32_t image_count = 0;
    uint32_t file_count = 0;
    uint64_t image_bytes = 0;
    uint64_t package_bytes = 0;
};

namespace rs_pcmods_builder_detail {

inline void writeU32(std::vector<uint8_t> &block, size_t at, uint32_t value) {
    for (size_t i = 0; i < 4; i++) {
        block[at + i] = static_cast<uint8_t>(value >> (8 * i));
    }
}

inline void writeU64(std::vector<uint8_t> &block, size_t at, uint64_t value) {
    for (size_t i = 0; i < 8; i++) {
        block[at + i] = static_cast<uint8_t>(value >> (8 * i));
    }
}

/* Appends at most maxBytes bytes of a NUL-terminated string, without cutting
 * a UTF-8 code point. Returns 0 for an empty string. */
inline uint32_t appendString(std::vector<uint8_t> &block, const char *text, size_t maxBytes) {
    if (text == nullptr || text[0] == '\0') {
        return 0;
    }
    const size_t size = std::strlen(text);
    size_t cut = std::min(size, maxBytes);
    if (cut < size) {
        while (cut > 0 && (static_cast<unsigned char>(text[cut]) & 0xc0u) == 0x80u) {
            cut--;
        }
    }
    if (cut == 0) {
        return 0;
    }
    const uint32_t off = static_cast<uint32_t>(block.size());
    block.insert(block.end(), text, text + cut);
    block.push_back(0);
    return off;
}

} // namespace rs_pcmods_builder_detail

inline std::vector<uint8_t> rs_pcmods_build_block(const RsPcModsBlockItem *items, uint32_t count,
                                                  uint32_t flags) {
    if (count > RS_PCMODS_MAX || (count > 0u && items == nullptr)) {
        return {};
    }
    std::vector<uint8_t> block(RS_PCMODS_BLOCK_MIN_BYTES, 0);
    rs_pcmods_builder_detail::writeU32(block, 0, RS_PCMODS_BLOCK_MAGIC);
    rs_pcmods_builder_detail::writeU32(block, 4, RS_PCMODS_BLOCK_VERSION);
    rs_pcmods_builder_detail::writeU32(block, 16, flags);
    rs_pcmods_builder_detail::writeU32(block, 20, 0);
    for (uint32_t i = 0; i < count; i++) {
        const RsPcModsBlockItem &item = items[i];
        const char *id = item.id != nullptr && item.id[0] != '\0' ? item.id : "mod";
        const char *name = item.name != nullptr && item.name[0] != '\0' ? item.name : id;
        const uint32_t state = item.state <= RS_PCMODS_STATE_MAX ? item.state : RS_PCMODS_STATE_MALFORMED;
        const uint32_t id_off =
            rs_pcmods_builder_detail::appendString(block, id, RS_PCMODS_MAX_ID_BYTES);
        const uint32_t name_off =
            rs_pcmods_builder_detail::appendString(block, name, RS_PCMODS_MAX_NAME_BYTES);
        const uint32_t version_off =
            rs_pcmods_builder_detail::appendString(block, item.version, RS_PCMODS_MAX_VERSION_BYTES);
        const uint32_t reason_off =
            rs_pcmods_builder_detail::appendString(block, item.reason, RS_PCMODS_MAX_REASON_BYTES);
        if (block.size() > RS_PCMODS_BLOCK_MAX_BYTES) {
            return {};
        }
        const size_t rec = RS_PCMODS_RECORDS_OFF + static_cast<size_t>(i) * RS_PCMODS_RECORD_SIZE;
        rs_pcmods_builder_detail::writeU32(block, rec + 0, id_off);
        rs_pcmods_builder_detail::writeU32(block, rec + 4, name_off);
        rs_pcmods_builder_detail::writeU32(block, rec + 8, version_off);
        rs_pcmods_builder_detail::writeU32(block, rec + 12, reason_off);
        rs_pcmods_builder_detail::writeU32(block, rec + 16, state);
        rs_pcmods_builder_detail::writeU32(block, rec + 20, 0);
        rs_pcmods_builder_detail::writeU32(block, rec + 24,
                                           std::min(item.image_count, RS_PCMODS_MAX_IMAGES));
        rs_pcmods_builder_detail::writeU32(block, rec + 28, item.file_count);
        rs_pcmods_builder_detail::writeU64(block, rec + 32, item.image_bytes);
        rs_pcmods_builder_detail::writeU64(block, rec + 40, item.package_bytes);
        rs_pcmods_builder_detail::writeU32(block, rec + 48, 0);
        rs_pcmods_builder_detail::writeU32(block, rec + 52, 0);
        rs_pcmods_builder_detail::writeU32(block, rec + 56, 0);
        rs_pcmods_builder_detail::writeU32(block, rec + 60, 0);
    }
    rs_pcmods_builder_detail::writeU32(block, 8, static_cast<uint32_t>(block.size()));
    rs_pcmods_builder_detail::writeU32(block, 12, count);
    return block;
}
