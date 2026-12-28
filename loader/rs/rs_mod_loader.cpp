/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "rs/rs_mod_loader.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "rs/rs_decl_parse.hpp"
#include "rs_mods_block.h"

namespace rs {

namespace {

constexpr size_t kMaxModFileBytes = 8192;
constexpr size_t kMaxCandidates = 64;
constexpr size_t kMaxNotes = 8;

bool ends_with(const std::string &text, const char *suffix) {
    const size_t n = std::strlen(suffix);
    return text.size() >= n && text.compare(text.size() - n, n, suffix) == 0;
}

/* basename must be <id>.json with id = ^[a-z0-9][a-z0-9_.-]{1,31}$ */
bool valid_mod_filename(const std::string &name, std::string &id_out) {
    if (!ends_with(name, ".json") || name.size() <= 5) {
        return false;
    }
    const std::string id = name.substr(0, name.size() - 5);
    if (id.size() < 2 || id.size() > 32) {
        return false;
    }
    for (size_t i = 0; i < id.size(); i++) {
        const char c = id[i];
        const bool alnum = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
        if (i == 0) {
            if (!alnum) {
                return false;
            }
        } else if (!alnum && c != '_' && c != '.' && c != '-') {
            return false;
        }
    }
    id_out = id;
    return true;
}

bool read_small_file(const std::string &path, std::string &out) {
    const int fd = open(path.c_str(), O_RDONLY);
    if (fd < 0) {
        return false;
    }
    struct stat st = {};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        static_cast<unsigned long long>(st.st_size) > kMaxModFileBytes) {
        close(fd);
        return false;
    }
    out.clear();
    char buffer[1024];
    for (;;) {
        const ssize_t n = read(fd, buffer, sizeof(buffer));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return false;
        }
        if (n == 0) {
            break;
        }
        out.append(buffer, static_cast<size_t>(n));
        if (out.size() > kMaxModFileBytes) {
            close(fd);
            return false;
        }
    }
    close(fd);
    return !out.empty();
}

void add_note(ModsLoad &result, const std::string &name, const std::string &reason) {
    if (result.notes.size() < kMaxNotes) {
        result.notes.push_back(name + ": " + reason + " (skipped)");
    }
}

} // namespace

std::vector<uint8_t> emptyModsBlock(bool safeMode) {
    std::vector<uint8_t> block;
    initModsBlock(block, safeMode);
    return block;
}

ModsLoad loadMods(const std::string &dir, bool safeMode) {
    ModsLoad result;
    result.block = emptyModsBlock(safeMode);
    result.flags = safeMode ? RS_MODS_FLAG_SAFE_MODE : 0u;
    result.loaded = 0;

    DIR *handle = opendir(dir.c_str());
    if (!handle) {
        result.notes.push_back("mods dir not found: " + dir);
        return result;
    }
    std::vector<std::string> names;
    while (const struct dirent *entry = readdir(handle)) {
        const std::string name = entry->d_name;
        if (name.empty() || name[0] == '.' || !ends_with(name, ".json")) {
            continue;
        }
        names.push_back(name);
        if (names.size() >= kMaxCandidates) {
            break;
        }
    }
    closedir(handle);
    std::sort(names.begin(), names.end());

    std::vector<std::string> loaded_ids;
    for (const std::string &name : names) {
        result.found++;
        if (safeMode) {
            result.skipped++;
            add_note(result, name, "safe mode");
            continue;
        }
        std::string file_id;
        if (!valid_mod_filename(name, file_id)) {
            result.skipped++;
            add_note(result, name, "bad file name");
            continue;
        }
        std::string data;
        if (!read_small_file(dir + "/" + name, data)) {
            result.skipped++;
            add_note(result, name, "not a regular file of 1..8192 bytes");
            continue;
        }
        DeclMod mod;
        std::string parse_error;
        if (!parseDeclMod(data, mod, parse_error)) {
            result.skipped++;
            add_note(result, name, "invalid rs-mod-decl/1: " + parse_error);
            continue;
        }
        if (mod.id != file_id) {
            result.skipped++;
            add_note(result, name, "mod id does not match file name");
            continue;
        }
        if (std::find(loaded_ids.begin(), loaded_ids.end(), mod.id) != loaded_ids.end()) {
            result.skipped++;
            add_note(result, name, "duplicate mod id");
            continue;
        }
        if (result.loaded >= RS_MODS_MAX) {
            result.skipped++;
            add_note(result, name, "mod limit reached");
            continue;
        }
        std::string build_error;
        if (!appendDeclModToBlock(result.block, mod, result.loaded, build_error)) {
            result.skipped++;
            add_note(result, name, build_error.empty() ? "block build failed" : build_error);
            continue;
        }
        loaded_ids.push_back(mod.id);
        result.loaded++;
    }
    if (result.found > names.size()) {
        result.found = static_cast<uint32_t>(names.size());
    }
    return result;
}

} // namespace rs
