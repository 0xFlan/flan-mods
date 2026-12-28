/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * RetailStack loader-side rs-mod-decl/1 parser and block builder.
 *
 * Pure C++/POSIX/STL, no olbase dependency.  The loader is the only process
 * with file access; it validates one JSON mod file at a time and appends it
 * to one bounded RsModsBlock image.  A bad mod is rejected as a whole and
 * never partly written.
 */
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "rs_mods_block.h"

namespace rs {

struct DeclConfig {
    std::string key;
    uint32_t type = RS_DECL_CFG_BOOL;
    uint32_t flags = 0;
    bool b = false;
    int32_t i = 0;
    float f = 0.0F;
    uint32_t choice = 0;
    double def = 0.0;
    double minv = 0.0;
    double maxv = 0.0;
    double step = 0.0;
    std::vector<std::string> choices;
};

struct DeclArg {
    uint32_t kind = RS_DECL_ARG_VALUE;
    std::string text; /* config key or string literal */
    double num = 0.0;
};

struct DeclAction {
    uint32_t call_id = 0;
    std::string call;
    std::vector<DeclArg> args;
};

struct DeclItem {
    uint32_t type = RS_DECL_ITEM_TOGGLE;
    std::string id;
    std::string label;
    std::string config;
    std::string text;
    std::vector<DeclAction> actions;
};

struct DeclMod {
    std::string id;
    std::string name;
    std::string version;
    std::string author;
    uint32_t capabilities = 0;
    std::vector<DeclConfig> configs;
    std::vector<DeclItem> items;
};

/* Strict parser/validator for one rs-mod-decl/1 JSON document. */
bool parseDeclMod(const std::string &data, DeclMod &out, std::string &error);

/* Start an empty block with the frozen header and RS_MODS_MAX record slots. */
void initModsBlock(std::vector<uint8_t> &block, bool safeMode);

/* Append one validated mod as record `index` (0..RS_MODS_MAX-1).  Returns
 * false and leaves the block unchanged when it does not fit. */
bool appendDeclModToBlock(std::vector<uint8_t> &block, const DeclMod &mod, uint32_t index,
                          std::string &error);

} // namespace rs
