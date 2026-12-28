/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "rs/rs_session.hpp"

#include <cerrno>
#include <cstring>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace rs {

namespace {

constexpr size_t kMaxSessionBytes = 512;
constexpr size_t kMaxStageBytes = 32;
constexpr size_t kMaxPayloadBytes = 64;

bool valid_stage(const std::string &stage) {
    if (stage.empty() || stage.size() > kMaxStageBytes) {
        return false;
    }
    for (const char c : stage) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
        if (!ok) {
            return false;
        }
    }
    return true;
}

bool valid_payload(const std::string &payload) {
    if (payload.empty() || payload.size() > kMaxPayloadBytes) {
        return false;
    }
    for (const char c : payload) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == ':';
        if (!ok) {
            return false;
        }
    }
    return true;
}

bool is_directory(const std::string &path) {
    struct stat st = {};
    return stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

/* mkdir -p for absolute or relative paths; ignores existing directories. */
bool ensure_dir(const std::string &dir) {
    if (dir.empty()) {
        return false;
    }
    std::string current;
    size_t pos = 0;
    if (dir[0] == '/') {
        current = "/";
        pos = 1;
    }
    while (pos <= dir.size()) {
        const size_t slash = dir.find('/', pos);
        const size_t end = slash == std::string::npos ? dir.size() : slash;
        if (end > pos) {
            if (!current.empty() && current.back() != '/') {
                current += '/';
            }
            current += dir.substr(pos, end - pos);
            if (mkdir(current.c_str(), 0777) != 0 && errno != EEXIST) {
                return false;
            }
            if (!is_directory(current)) {
                return false;
            }
        }
        if (slash == std::string::npos) {
            break;
        }
        pos = slash + 1;
    }
    return !current.empty() && is_directory(current);
}

bool write_all(int fd, const std::string &text) {
    size_t done = 0;
    while (done < text.size()) {
        const ssize_t n = write(fd, text.data() + done, text.size() - done);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        done += static_cast<size_t>(n);
    }
    return true;
}

std::string make_text(const SessionInfo &info) {
    std::string text;
    text += "stage=" + info.stage + "\n";
    text += info.active ? "active=1\n" : "active=0\n";
    text += info.clean ? "clean=1\n" : "clean=0\n";
    text += "payload=" + info.payload + "\n";
    return text;
}

} // namespace

SessionRead readSession(const std::string &dir, SessionInfo *out) {
    const std::string path = dir + "/session";
    const int fd = open(path.c_str(), O_RDONLY);
    if (fd < 0) {
        return errno == ENOENT ? SessionRead::Missing : SessionRead::Invalid;
    }
    char buffer[kMaxSessionBytes + 1];
    size_t size = 0;
    bool ok = true;
    for (;;) {
        const ssize_t n = read(fd, buffer + size, kMaxSessionBytes + 1 - size);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            ok = false;
            break;
        }
        if (n == 0) {
            break;
        }
        size += static_cast<size_t>(n);
        if (size > kMaxSessionBytes) {
            ok = false;
            break;
        }
    }
    close(fd);
    if (!ok) {
        return SessionRead::Invalid;
    }
    const std::string text(buffer, size);
    SessionInfo parsed;
    bool has_stage = false;
    bool has_active = false;
    bool has_clean = false;
    bool has_payload = false;
    size_t pos = 0;
    while (pos < text.size()) {
        const size_t end = text.find('\n', pos);
        if (end == std::string::npos) {
            return SessionRead::Invalid; /* every line ends with a newline */
        }
        const std::string line = text.substr(pos, end - pos);
        pos = end + 1;
        if (line.empty()) {
            continue;
        }
        const size_t eq = line.find('=');
        if (eq == std::string::npos) {
            return SessionRead::Invalid;
        }
        const std::string key = line.substr(0, eq);
        const std::string value = line.substr(eq + 1);
        if (key == "stage" && !has_stage) {
            parsed.stage = value;
            has_stage = true;
        } else if (key == "active" && !has_active) {
            if (value != "0" && value != "1") {
                return SessionRead::Invalid;
            }
            parsed.active = value == "1";
            has_active = true;
        } else if (key == "clean" && !has_clean) {
            if (value != "0" && value != "1") {
                return SessionRead::Invalid;
            }
            parsed.clean = value == "1";
            has_clean = true;
        } else if (key == "payload" && !has_payload) {
            parsed.payload = value;
            has_payload = true;
        } else {
            return SessionRead::Invalid;
        }
    }
    if (!has_stage || !has_active || !has_clean || !has_payload || !valid_stage(parsed.stage) ||
        !valid_payload(parsed.payload)) {
        return SessionRead::Invalid;
    }
    if (out) {
        *out = parsed;
    }
    return SessionRead::Ok;
}

bool isStaleSession(const std::string &dir) {
    SessionInfo info;
    switch (readSession(dir, &info)) {
    case SessionRead::Missing:
        return false;
    case SessionRead::Ok:
        return info.active && !info.clean;
    case SessionRead::Invalid:
        break;
    }
    return true; /* fail closed */
}

bool writeSession(const std::string &dir, const SessionInfo &info) {
    if (!valid_stage(info.stage) || !valid_payload(info.payload)) {
        return false;
    }
    if (!ensure_dir(dir)) {
        return false;
    }
    const std::string tmp = dir + "/session.tmp";
    const std::string dst = dir + "/session";
    const std::string text = make_text(info);
    const int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        return false;
    }
    bool ok = write_all(fd, text);
    if (ok && fsync(fd) != 0) {
        ok = false;
    }
    if (close(fd) != 0) {
        ok = false;
    }
    if (!ok) {
        (void)unlink(tmp.c_str());
        return false;
    }
    if (rename(tmp.c_str(), dst.c_str()) != 0) {
        (void)unlink(tmp.c_str());
        return false;
    }
    /* Make the rename durable.  Some host filesystems do not support fsync
     * on a directory; the marker file itself is already fsync'd. */
    const int dir_fd = open(dir.c_str(), O_RDONLY);
    if (dir_fd >= 0) {
        (void)fsync(dir_fd);
        close(dir_fd);
    }
    return true;
}

bool beginSession(const std::string &dir, const std::string &payload) {
    return writeSession(dir, SessionInfo{.stage = "prepare", .active = true, .clean = false,
                                         .payload = payload});
}

bool markSessionReady(const std::string &dir, const std::string &payload) {
    return writeSession(dir, SessionInfo{.stage = "ready", .active = true, .clean = false,
                                         .payload = payload});
}

bool markSessionFailed(const std::string &dir, const std::string &payload) {
    return writeSession(dir, SessionInfo{.stage = "load-failed", .active = true, .clean = false,
                                         .payload = payload});
}

bool endSession(const std::string &dir, const std::string &payload) {
    return writeSession(dir, SessionInfo{.stage = "clean", .active = false, .clean = true,
                                         .payload = payload});
}

} // namespace rs
