/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * RetailStack loader session markers.
 *
 * One small text file under /data/rs/state/session records the loader
 * session: stage, active flag, clean flag and a payload token.  It is
 * written before the loader maps anything and fsync'd, so a crash or panic
 * leaves active=1 with clean=0.  The next loader start sees that stale
 * marker and turns on safe mode (mods skipped, menu still available).
 *
 * Pure POSIX/C++ file code, no olbase dependency, so host tests can run it.
 */
#pragma once

#include <string>

namespace rs {

struct SessionInfo {
    std::string stage;   /* prepare | ready | clean | load-failed */
    bool active = false; /* loader owns the game right now */
    bool clean = false;  /* last session ended with nothing left behind */
    std::string payload; /* payload token, e.g. "fnv1a64:0123456789abcdef" */
};

enum class SessionRead {
    Missing, /* no marker yet: a fresh start */
    Ok,      /* parsed */
    Invalid  /* present but malformed: fail closed (safe mode) */
};

/* Reads <dir>/session.  `out` is only changed on SessionRead::Ok. */
SessionRead readSession(const std::string &dir, SessionInfo *out);

/* Missing => false, Ok => active && !clean, Invalid => true. */
bool isStaleSession(const std::string &dir);

/* Creates `dir` (and its parents) and writes <dir>/session with fsync and
 * an atomic rename.  Returns false on any I/O error. */
bool writeSession(const std::string &dir, const SessionInfo &info);

/* Convenience writers for the loader lifecycle. */
bool beginSession(const std::string &dir, const std::string &payload);
bool markSessionReady(const std::string &dir, const std::string &payload);
bool markSessionFailed(const std::string &dir, const std::string &payload);
bool endSession(const std::string &dir, const std::string &payload);

} // namespace rs
