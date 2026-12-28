/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "rs/rs_mailbox.hpp"

#include <cerrno>
#include <cstdio>
#include <cstring>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace rs {

namespace {

bool is_directory(const std::string &path) {
    struct stat st = {};
    return stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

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

bool marker_path(const std::string &dir, const std::string &id, std::string &out) {
    if (!validStageId(id)) {
        return false;
    }
    out = dir + "/" + id + ".stage";
    return true;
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

bool synced_dir(const std::string &dir) {
    const int fd = open(dir.c_str(), O_RDONLY);
    if (fd < 0) {
        return false;
    }
    const bool ok = fsync(fd) == 0;
    close(fd);
    return ok;
}

} // namespace

bool validStageId(const std::string &id) {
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

bool ensureMailboxDir(const std::string &dir) {
    return ensure_dir(dir);
}

bool hasStageRequest(const std::string &dir, const std::string &id) {
    std::string path;
    if (!marker_path(dir, id, path)) {
        return false;
    }
    struct stat st = {};
    return lstat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode);
}

bool writeStageRequest(const std::string &dir, const std::string &id, std::string &error) {
    error.clear();
    std::string final_path;
    if (!marker_path(dir, id, final_path)) {
        error = "bad stage id";
        return false;
    }
    struct stat existing = {};
    if (lstat(final_path.c_str(), &existing) == 0) {
        if (S_ISREG(existing.st_mode)) {
            return true;
        }
        error = "stage marker path is not a regular file";
        return false;
    } else if (errno != ENOENT) {
        error = "cannot inspect stage marker";
        return false;
    }
    if (!ensureMailboxDir(dir)) {
        error = "cannot create mailbox folder";
        return false;
    }
    char pid_text[32];
    std::snprintf(pid_text, sizeof pid_text, "%lld", static_cast<long long>(getpid()));
    const std::string tmp = dir + "/." + id + ".tmp-" + pid_text;
    (void)unlink(tmp.c_str());
    const int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd < 0) {
        error = "cannot create stage marker";
        return false;
    }
    const std::string text = "action=stage\nid=" + id + "\n";
    bool ok = write_all(fd, text);
    if (ok && fsync(fd) != 0) {
        ok = false;
    }
    if (close(fd) != 0) {
        ok = false;
    }
    if (!ok) {
        (void)unlink(tmp.c_str());
        error = "cannot write stage marker";
        return false;
    }
    /* Do not replace a path that appeared as a symlink or directory. */
    if (lstat(final_path.c_str(), &existing) == 0) {
        (void)unlink(tmp.c_str());
        if (S_ISREG(existing.st_mode)) {
            return true;
        }
        error = "stage marker path is not a regular file";
        return false;
    }
    if (rename(tmp.c_str(), final_path.c_str()) != 0) {
        (void)unlink(tmp.c_str());
        error = "cannot publish stage marker";
        return false;
    }
    if (!synced_dir(dir)) {
        error = "cannot sync mailbox folder";
        return false;
    }
    return true;
}

bool clearStageRequest(const std::string &dir, const std::string &id) {
    std::string path;
    if (!marker_path(dir, id, path)) {
        return false;
    }
    struct stat st = {};
    if (lstat(path.c_str(), &st) != 0) {
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        return false;
    }
    if (unlink(path.c_str()) != 0) {
        return false;
    }
    (void)synced_dir(dir);
    return true;
}

} // namespace rs
