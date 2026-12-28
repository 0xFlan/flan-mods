/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 RetailStack contributors
 *
 * rs_wake_target.elf — harmless Rest Mode test target.
 *
 * Writes one timestamped marker line to /data/rs_wake_target.log and exits.
 * No kernel calls, no game launch, no network access.  It is only used to
 * prove that the wake supervisor sent exactly one payload after SIGCONT.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

#define RS_WAKE_TARGET_LOG "/data/rs_wake_target.log"
#define RS_WAKE_TARGET_LOG_TRIM_BYTES (128LL * 1024LL)

static int write_all(int fd, const char *buf, size_t len)
{
    size_t off = 0;

    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        return -1;
    }
    return 0;
}

int main(void)
{
    char line[160];
    int n;
    int fd;
    int rc = 0;
    struct stat st;

    fd = open(RS_WAKE_TARGET_LOG,
              O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0644);
    if (fd < 0) {
        fprintf(stderr, "rs_wake_target: open %s failed errno=%d\n",
                RS_WAKE_TARGET_LOG, errno);
        return 1;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        fprintf(stderr, "rs_wake_target: %s is not a regular file errno=%d\n",
                RS_WAKE_TARGET_LOG, errno);
        close(fd);
        return 1;
    }
    if ((long long)st.st_size > RS_WAKE_TARGET_LOG_TRIM_BYTES) {
        if (ftruncate(fd, 0) != 0) {
            fprintf(stderr, "rs_wake_target: ftruncate failed errno=%d\n", errno);
            close(fd);
            return 1;
        }
    }
    n = snprintf(line, sizeof(line), "rs_wake_target marker pid=%ld time=%ld\n",
                 (long)getpid(), (long)time(NULL));
    if (n < 0) {
        rc = 1;
    } else {
        size_t len = (size_t)n;
        if (len >= sizeof(line)) {
            len = sizeof(line) - 1;
        }
        if (write_all(fd, line, len) != 0) {
            rc = 1;
        }
        if (fsync(fd) != 0 && rc == 0) {
            rc = 1;
        }
        (void)write_all(STDOUT_FILENO, line, len);
    }
    close(fd);
    return rc;
}
