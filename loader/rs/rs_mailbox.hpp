/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * RetailStack loader mailbox markers for browser stage requests.
 *
 * The menu core has no file I/O.  When the user stages a catalog entry, the
 * loader writes one small marker file in /data/rs/mailbox/<id>.stage.  A host
 * tool reads the markers later, downloads and verifies the mod, and copies
 * the staged result to the console.  Writes are atomic (temp file, fsync,
 * rename) and never follow symlinks for the final marker.
 */
#pragma once

#include <string>

namespace rs {

/* <id> = ^[a-z0-9][a-z0-9_.-]{1,31}$ */
bool validStageId(const std::string &id);

/* Creates `dir` and its parents. Returns true when it is a directory. */
bool ensureMailboxDir(const std::string &dir);

/* Writes <dir>/<id>.stage atomically. An existing regular marker is OK
 * (idempotent true). Returns false and sets `error` on a bad id or I/O error. */
bool writeStageRequest(const std::string &dir, const std::string &id, std::string &error);

/* True when <dir>/<id>.stage is a regular file (symlinks are refused). */
bool hasStageRequest(const std::string &dir, const std::string &id);

/* Removes <dir>/<id>.stage when it is a regular file. */
bool clearStageRequest(const std::string &dir, const std::string &id);

} // namespace rs
