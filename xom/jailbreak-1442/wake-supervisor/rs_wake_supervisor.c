/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 RetailStack contributors
 *
 * rs_wake_supervisor.elf — userland-only Rest Mode wake re-arm supervisor.
 *
 * This payload is a resident userland process.  It does not touch kernel
 * memory, does not call kernel helpers, and does not call mprotect.  On a
 * SIGCONT edge (Rest Mode resume) it makes at most one bounded attempt to
 * re-arm the pinned autoload payload through the resident elfldr on
 * 127.0.0.1:9021.  If Payload Manager is already alive on 127.0.0.1:8084 it
 * skips the launch to avoid a duplicate instance.
 *
 * It cannot survive a cold boot, power-off, reboot, panic, or storage repair.
 * A one-tap entry is still required after each cold boot.
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <time.h>
#include <unistd.h>

#ifdef __PROSPERO__
#include <sys/syscall.h>
#endif

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

/* Pinned default target: unified autoloader v0.1.8 + Payload Manager 0.6.6. */
#define RS_WAKE_PROCESS_NAME_SUPERVISOR "rs_wake_super.elf"
#define RS_WAKE_PROCESS_NAME_TEST "rs_wake_test.elf"

#ifdef RS_WAKE_TEST_TARGET
#define RS_WAKE_PROCESS_NAME RS_WAKE_PROCESS_NAME_TEST
#ifndef RS_WAKE_TARGET_PATH
#define RS_WAKE_TARGET_PATH "/data/rs_wake_target.elf"
#endif
#ifndef RS_WAKE_TARGET_SIZE
#error "RS_WAKE_TARGET_SIZE is required for the test-target build"
#endif
#ifndef RS_WAKE_TARGET_SHA256
#error "RS_WAKE_TARGET_SHA256 is required for the test-target build"
#endif
#else
#define RS_WAKE_PROCESS_NAME RS_WAKE_PROCESS_NAME_SUPERVISOR
#ifndef RS_WAKE_TARGET_PATH
#define RS_WAKE_TARGET_PATH "/data/rs/payloads/autoload.elf"
#endif
#ifndef RS_WAKE_TARGET_SIZE
#define RS_WAKE_TARGET_SIZE 2961104LL
#endif
#ifndef RS_WAKE_TARGET_SHA256
#define RS_WAKE_TARGET_SHA256 "33a76cb08647876d16524e0bae8253b90e507b45f159bb41dd7e894885851529"
#endif
#endif

#define RS_WAKE_LOG_PATH "/data/rs_wake.log"
#define RS_WAKE_LOG_TRIM_BYTES (128LL * 1024LL)
#define RS_WAKE_MAX_SIZE (8LL * 1024LL * 1024LL)
#define RS_WAKE_PLDMGR_PORT 8084
#define RS_WAKE_ELFLDR_PORT 9021
#define RS_WAKE_ELFLDR_WAIT_MS 5000
#define RS_WAKE_PLDMGR_WAIT_MS 1500
#define RS_WAKE_PLDMGR_POLL_MS 3000
#define RS_WAKE_PLDMGR_ATTEMPT_MS 750
#define RS_WAKE_SEND_TIMEOUT_MS 15000
#define RS_WAKE_SLEEP_MS 100
#define RS_WAKE_PLDMGR_BODY "0.6.6"

static int g_log_fd = -1;
static volatile sig_atomic_t g_resume_flag = 0;

static void set_process_name(void)
{
#ifdef __PROSPERO__
    /* Raw elfldr payloads otherwise share the name payload.elf.  Both names
     * fit ki_comm[20] (COMMLEN=19 plus NUL). */
    (void)syscall(SYS_thr_set_name, -1, RS_WAKE_PROCESS_NAME);
#endif
}

/* ------------------------------------------------------------------------- */
/* Small self-contained SHA-256 (FIPS 180-4).  No external crypto library.   */
/* ------------------------------------------------------------------------- */

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    unsigned char data[64];
    size_t datalen;
} sha256_ctx;

static const uint32_t sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static uint32_t rotr32(uint32_t x, uint32_t n)
{
    return (x >> n) | (x << (32u - n));
}

static void sha256_transform(sha256_ctx *ctx, const unsigned char data[64])
{
    uint32_t m[64];
    uint32_t a, b, c, d, e, f, g, h;
    int i;

    for (i = 0; i < 16; i++) {
        m[i] = ((uint32_t)data[i * 4] << 24) |
               ((uint32_t)data[i * 4 + 1] << 16) |
               ((uint32_t)data[i * 4 + 2] << 8) |
               (uint32_t)data[i * 4 + 3];
    }
    for (i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(m[i - 15], 7) ^ rotr32(m[i - 15], 18) ^
                      (m[i - 15] >> 3);
        uint32_t s1 = rotr32(m[i - 2], 17) ^ rotr32(m[i - 2], 19) ^
                      (m[i - 2] >> 10);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }

    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    f = ctx->state[5];
    g = ctx->state[6];
    h = ctx->state[7];

    for (i = 0; i < 64; i++) {
        uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + s1 + ch + sha256_k[i] + m[i];
        uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = s0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static void sha256_init(sha256_ctx *ctx)
{
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
}

static void sha256_update(sha256_ctx *ctx, const unsigned char *data, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static void sha256_final(sha256_ctx *ctx, unsigned char hash[32])
{
    size_t i = ctx->datalen;

    if (i < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56) {
            ctx->data[i++] = 0x00;
        }
    } else {
        ctx->data[i++] = 0x80;
        while (i < 64) {
            ctx->data[i++] = 0x00;
        }
        sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }

    ctx->bitlen += (uint64_t)ctx->datalen * 8u;
    ctx->data[63] = (unsigned char)(ctx->bitlen);
    ctx->data[62] = (unsigned char)(ctx->bitlen >> 8);
    ctx->data[61] = (unsigned char)(ctx->bitlen >> 16);
    ctx->data[60] = (unsigned char)(ctx->bitlen >> 24);
    ctx->data[59] = (unsigned char)(ctx->bitlen >> 32);
    ctx->data[58] = (unsigned char)(ctx->bitlen >> 40);
    ctx->data[57] = (unsigned char)(ctx->bitlen >> 48);
    ctx->data[56] = (unsigned char)(ctx->bitlen >> 56);
    sha256_transform(ctx, ctx->data);

    for (i = 0; i < 4; i++) {
        hash[i] = (unsigned char)(ctx->state[0] >> (24 - i * 8));
        hash[i + 4] = (unsigned char)(ctx->state[1] >> (24 - i * 8));
        hash[i + 8] = (unsigned char)(ctx->state[2] >> (24 - i * 8));
        hash[i + 12] = (unsigned char)(ctx->state[3] >> (24 - i * 8));
        hash[i + 16] = (unsigned char)(ctx->state[4] >> (24 - i * 8));
        hash[i + 20] = (unsigned char)(ctx->state[5] >> (24 - i * 8));
        hash[i + 24] = (unsigned char)(ctx->state[6] >> (24 - i * 8));
        hash[i + 28] = (unsigned char)(ctx->state[7] >> (24 - i * 8));
    }
}

static void sha256_hex(const unsigned char hash[32], char out[65])
{
    static const char hex[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < 32; i++) {
        out[i * 2] = hex[(hash[i] >> 4) & 0x0fu];
        out[i * 2 + 1] = hex[hash[i] & 0x0fu];
    }
    out[64] = '\0';
}

/* ------------------------------------------------------------------------- */
/* Logging                                                                   */
/* ------------------------------------------------------------------------- */

static int write_all_fd(int fd, const char *buf, size_t len)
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

static int open_log_safe(const char *path)
{
    int fd;
    struct stat st;

    fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0644);
    if (fd < 0) {
        return -1;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        int saved = errno ? errno : EINVAL;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

static void log_line(const char *fmt, ...)
{
    char buf[1400];
    va_list ap;
    int n;
    size_t len;

    va_start(ap, fmt);
    n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n < 0) {
        return;
    }
    len = (size_t)n;
    if (len >= sizeof(buf) - 2) {
        len = sizeof(buf) - 2;
    }
    if (len == 0 || buf[len - 1] != '\n') {
        buf[len++] = '\n';
    }
    buf[len] = '\0';

    if (g_log_fd >= 0) {
        (void)write_all_fd(g_log_fd, buf, len);
        (void)fsync(g_log_fd);
    }
    (void)write_all_fd(STDOUT_FILENO, buf, len);
}

static void trim_log_at_startup(void)
{
    struct stat st;

    if (g_log_fd < 0) {
        return;
    }
    if (fstat(g_log_fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        return;
    }
    if ((long long)st.st_size > RS_WAKE_LOG_TRIM_BYTES) {
        long long old_size = (long long)st.st_size;

        if (ftruncate(g_log_fd, 0) == 0) {
            (void)fsync(g_log_fd);
            log_line("log trimmed old_bytes=%lld limit=%lld",
                     old_size, RS_WAKE_LOG_TRIM_BYTES);
        }
    }
}

/* ------------------------------------------------------------------------- */
/* Target validation                                                         */
/* ------------------------------------------------------------------------- */

static int target_path_allowed(const char *path)
{
#ifdef RS_WAKE_TEST_TARGET
    return strcmp(path, "/data/rs_wake_target.elf") == 0;
#else
    static const char prefix[] = "/data/rs/payloads/";

    if (strncmp(path, prefix, sizeof(prefix) - 1) != 0) {
        return 0;
    }
    if (path[sizeof(prefix) - 1] == '\0') {
        return 0;
    }
    if (strstr(path, "..") != NULL || strstr(path, "//") != NULL) {
        return 0;
    }
    return 1;
#endif
}

/* Read the target into memory, verify exact size and SHA-256, keep buffer. */
static int load_verified_target(const char *path, unsigned char **out_buf,
                                size_t *out_len)
{
    struct stat st;
    unsigned char *buf = NULL;
    sha256_ctx ctx;
    unsigned char digest[32];
    char got_hex[65];
    int fd = -1;
    size_t size;
    size_t off = 0;
    int rc = -1;

    *out_buf = NULL;
    *out_len = 0;

    if (!target_path_allowed(path)) {
        log_line("ERROR target path rejected path=%s", path);
        return -1;
    }
    /* Open first, then fstat the same descriptor.  This avoids a path
     * stat/reopen race and rejects symlinks via O_NOFOLLOW. */
    fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        log_line("ERROR target open failed path=%s errno=%d", path, errno);
        return -1;
    }
    if (fstat(fd, &st) != 0) {
        log_line("ERROR target fstat failed path=%s errno=%d", path, errno);
        goto out;
    }
    if (!S_ISREG(st.st_mode)) {
        log_line("ERROR target is not a regular file path=%s mode=0%o",
                 path, (unsigned)st.st_mode);
        goto out;
    }
    if ((long long)st.st_size <= 0 ||
        (long long)st.st_size > RS_WAKE_MAX_SIZE) {
        log_line("ERROR target size out of range path=%s size=%lld max=%lld",
                 path, (long long)st.st_size, RS_WAKE_MAX_SIZE);
        goto out;
    }
    if ((long long)st.st_size != RS_WAKE_TARGET_SIZE) {
        log_line("ERROR target size mismatch path=%s size=%lld expected=%lld",
                 path, (long long)st.st_size, RS_WAKE_TARGET_SIZE);
        goto out;
    }

    size = (size_t)st.st_size;
    buf = (unsigned char *)malloc(size);
    if (buf == NULL) {
        log_line("ERROR target allocation failed size=%zu", size);
        goto out;
    }
    while (off < size) {
        ssize_t n = read(fd, buf + off, size - off);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        log_line("ERROR target read failed path=%s off=%zu errno=%d",
                 path, off, errno);
        goto out;
    }
    {
        unsigned char extra;
        ssize_t n = read(fd, &extra, 1);
        if (n != 0) {
            log_line("ERROR target size changed path=%s extra=%zd", path, n);
            goto out;
        }
    }

    sha256_init(&ctx);
    sha256_update(&ctx, buf, size);
    sha256_final(&ctx, digest);
    sha256_hex(digest, got_hex);
    if (strcmp(got_hex, RS_WAKE_TARGET_SHA256) != 0) {
        log_line("ERROR target sha256 mismatch path=%s got=%s expected=%s",
                 path, got_hex, RS_WAKE_TARGET_SHA256);
        goto out;
    }

    *out_buf = buf;
    *out_len = size;
    buf = NULL;
    rc = 0;
    log_line("target verified path=%s size=%zu sha256=%s", path, size, got_hex);

out:
    if (fd >= 0) {
        close(fd);
    }
    free(buf);
    return rc;
}

/* ------------------------------------------------------------------------- */
/* Loopback socket helpers                                                   */
/* ------------------------------------------------------------------------- */

static long long now_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (long long)ts.tv_sec * 1000LL + (long long)(ts.tv_nsec / 1000000L);
}

static void sleep_ms(int ms)
{
    struct timespec ts;

    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    (void)nanosleep(&ts, NULL);
}

/* Wait until fd is readable/writable or the monotonic-ish deadline passes. */
static int wait_fd(int fd, int for_write, long long end_ms)
{
    for (;;) {
        long long now = now_ms();
        long long rem;
        struct timeval tv;
        fd_set set;
        int rc;

        if (now >= end_ms) {
            errno = ETIMEDOUT;
            return -1;
        }
        rem = end_ms - now;
        tv.tv_sec = (time_t)(rem / 1000);
        tv.tv_usec = (int)((rem % 1000) * 1000);
        FD_ZERO(&set);
        FD_SET(fd, &set);
        rc = select(fd + 1, for_write ? NULL : &set,
                    for_write ? &set : NULL, NULL, &tv);
        if (rc > 0) {
            return 0;
        }
        if (rc == 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        if (errno != EINTR) {
            return -1;
        }
    }
}

static int connect_loopback_until(int port, long long end_ms)
{
    int fd;
    int flags;
    int one = 1;
    int rc;
    struct sockaddr_in sa;

    if (now_ms() >= end_ms) {
        errno = ETIMEDOUT;
        return -1;
    }
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
#ifdef SO_NOSIGPIPE
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }

    memset(&sa, 0, sizeof(sa));
#if defined(__FreeBSD__) || defined(__APPLE__)
    sa.sin_len = (uint8_t)sizeof(sa);
#endif
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    if (rc < 0) {
        int err = errno;

        if (err != EINPROGRESS && err != EWOULDBLOCK) {
            close(fd);
            errno = err;
            return -1;
        }
        if (wait_fd(fd, 1, end_ms) != 0) {
            close(fd);
            return -1;
        }
        {
            int soerr = 0;
            socklen_t len = sizeof(soerr);

            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &len) != 0) {
                close(fd);
                return -1;
            }
            if (soerr != 0) {
                close(fd);
                errno = soerr;
                return -1;
            }
        }
    }
    return fd;
}

static int connect_loopback(int port, int timeout_ms)
{
    return connect_loopback_until(port, now_ms() + timeout_ms);
}

static int send_all_until(int fd, const unsigned char *buf, size_t len,
                          long long end_ms)
{
    size_t off = 0;

    while (off < len) {
        ssize_t n = send(fd, buf + off, len - off, 0);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (wait_fd(fd, 1, end_ms) != 0) {
                return -1;
            }
            continue;
        }
        if (n == 0) {
            errno = EPIPE;
        }
        return -1;
    }
    return 0;
}

static int send_all_deadline(int fd, const unsigned char *buf, size_t len,
                             int timeout_ms)
{
    return send_all_until(fd, buf, len, now_ms() + timeout_ms);
}

static int wait_elfldr(int timeout_ms)
{
    long long end_ms = now_ms() + timeout_ms;

    for (;;) {
        long long now = now_ms();
        long long attempt_end;
        int fd;

        if (now >= end_ms) {
            return -1;
        }
        attempt_end = now + 300;
        if (attempt_end > end_ms) {
            attempt_end = end_ms;
        }
        fd = connect_loopback_until(RS_WAKE_ELFLDR_PORT, attempt_end);
        if (fd >= 0) {
            close(fd);
            return 0;
        }
        if (now_ms() >= end_ms) {
            return -1;
        }
        sleep_ms(RS_WAKE_SLEEP_MS);
    }
}

enum {
    PROCESS_SCAN_ERROR = -1,
    PROCESS_SCAN_ABSENT = 0,
    PROCESS_SCAN_FOUND = 1
};

/* Scan KERN_PROC_ALL for an exact ki_comm name.  On PS5 the kinfo_proc
 * layout has ki_pid at offset 72, ki_comm[20] at offset 447, and a minimum
 * record size of 467 bytes (SDK sys/user.h).  Any sysctl, allocation, or
 * malformed-record failure returns PROCESS_SCAN_ERROR so callers fail
 * closed instead of assuming the process is absent. */
static int process_name_scan(const char *name, pid_t *out_pid, int exclude_self)
{
    int mib[4];
    size_t buf_size = 0;
    unsigned char *buf = NULL;
    unsigned char *ptr;
    unsigned char *end;
    size_t name_len;
    pid_t mypid = getpid();
    int found = 0;
    int scan_error = 0;

    if (out_pid != NULL) {
        *out_pid = -1;
    }
    if (name == NULL || name[0] == '\0' || strlen(name) >= 20u) {
        return PROCESS_SCAN_ERROR;
    }
    name_len = strlen(name);

    mib[0] = CTL_KERN;
    mib[1] = KERN_PROC;
    mib[2] = KERN_PROC_ALL;
    mib[3] = 0;
    if (sysctl(mib, 4, NULL, &buf_size, NULL, 0) != 0) {
        return PROCESS_SCAN_ERROR;
    }
    if (buf_size == 0 || buf_size > 32u * 1024u * 1024u) {
        return PROCESS_SCAN_ERROR;
    }
    buf = (unsigned char *)malloc(buf_size);
    if (buf == NULL) {
        return PROCESS_SCAN_ERROR;
    }
    if (sysctl(mib, 4, buf, &buf_size, NULL, 0) != 0) {
        free(buf);
        return PROCESS_SCAN_ERROR;
    }
    if (buf_size == 0 || buf_size > 32u * 1024u * 1024u) {
        free(buf);
        return PROCESS_SCAN_ERROR;
    }

    ptr = buf;
    end = buf + buf_size;
    while (ptr < end) {
        int struct_size = 0;

        if ((size_t)(end - ptr) < 4u) {
            scan_error = 1;
            break;
        }
        memcpy(&struct_size, ptr, sizeof(struct_size));
        if (struct_size < 467) {
            scan_error = 1;
            break;
        }
        if ((size_t)(end - ptr) < (size_t)struct_size) {
            scan_error = 1;
            break;
        }
        if (memcmp(ptr + 447, name, name_len) == 0 &&
            ptr[447 + name_len] == '\0') {
            pid_t pid = -1;

            memcpy(&pid, ptr + 72, sizeof(pid));
            if (!exclude_self || pid != mypid) {
                if (out_pid != NULL) {
                    *out_pid = pid;
                }
                found = 1;
                break;
            }
        }
        ptr += (size_t)struct_size;
    }
    free(buf);
    if (scan_error) {
        return PROCESS_SCAN_ERROR;
    }
    return found ? PROCESS_SCAN_FOUND : PROCESS_SCAN_ABSENT;
}

#ifndef RS_WAKE_TEST_TARGET
static const char *process_scan_label(int scan)
{
    if (scan == PROCESS_SCAN_FOUND) {
        return "present";
    }
    if (scan == PROCESS_SCAN_ABSENT) {
        return "missing";
    }
    return "scan_error";
}

/* Read-only service health gate for the pldmgr-alive skip path.
 * Returns 0 only when all three services are present; a missing service or
 * a failed scan logs RESULT FAIL and returns the expected exit code 7. */
static int report_skip_service_health(void)
{
    int kstuff_scan = process_name_scan("kstuff.elf", NULL, 1);
    int shadow_scan = process_name_scan("shadowmountplus.elf", NULL, 1);
    int ftpsrv_scan = process_name_scan("ftpsrv.elf", NULL, 1);

    if (kstuff_scan == PROCESS_SCAN_ERROR ||
        shadow_scan == PROCESS_SCAN_ERROR ||
        ftpsrv_scan == PROCESS_SCAN_ERROR) {
        log_line("RESULT FAIL action=skip skip=pldmgr_alive pldmgr=0.6.6 elfldr=ready error=service_scan_failed kstuff=%s shadowmountplus=%s ftpsrv=%s exit=7",
                 process_scan_label(kstuff_scan),
                 process_scan_label(shadow_scan),
                 process_scan_label(ftpsrv_scan));
        return 7;
    }
    if (kstuff_scan == PROCESS_SCAN_ABSENT ||
        shadow_scan == PROCESS_SCAN_ABSENT ||
        ftpsrv_scan == PROCESS_SCAN_ABSENT) {
        log_line("RESULT FAIL action=skip skip=pldmgr_alive pldmgr=0.6.6 elfldr=ready error=service_missing kstuff=%s shadowmountplus=%s ftpsrv=%s exit=7",
                 process_scan_label(kstuff_scan),
                 process_scan_label(shadow_scan),
                 process_scan_label(ftpsrv_scan));
        return 7;
    }
    log_line("RESULT PASS action=skip skip=pldmgr_alive pldmgr=0.6.6 elfldr=ready kstuff=present shadowmountplus=present ftpsrv=present exit=0");
    return 0;
}

/* Find pldmgr.elf in KERN_PROC_ALL.  The return value is tri-state:
 * PROCESS_SCAN_FOUND, PROCESS_SCAN_ABSENT, or PROCESS_SCAN_ERROR. */
__attribute__((unused))
static int pldmgr_process_alive(void)
{
    return process_name_scan("pldmgr.elf", NULL, 1);
}

static int pldmgr_status_is_200(const char *response)
{
    const char *p;

    if (strncmp(response, "HTTP/1.0 ", 9) == 0 ||
        strncmp(response, "HTTP/1.1 ", 9) == 0) {
        p = response + 9;
    } else {
        return 0;
    }
    if (strncmp(p, "200", 3) != 0) {
        return 0;
    }
    return p[3] == ' ' || p[3] == '\r' || p[3] == '\n' || p[3] == '\0';
}

/* One bounded GET /version attempt.  Require HTTP 200 and an exact trimmed
 * body of 0.6.6.  Any other body or status is not proof of pldmgr. */
__attribute__((unused))
static int pldmgr_alive_until(long long end_ms)
{
    static const char request[] =
        "GET /version HTTP/1.0\r\nHost: 127.0.0.1\r\nX-PLDMGR-Request: 1\r\nConnection: close\r\n\r\n";
    char response[512];
    size_t used = 0;
    int fd;
    int alive = 0;
    char *header_end;
    char *body;
    size_t body_len;

    if (now_ms() >= end_ms) {
        return 0;
    }
    fd = connect_loopback_until(RS_WAKE_PLDMGR_PORT, end_ms);
    if (fd < 0) {
        return 0;
    }
    if (send_all_until(fd, (const unsigned char *)request,
                       sizeof(request) - 1, end_ms) != 0) {
        close(fd);
        return 0;
    }

    response[0] = '\0';
    while (used < sizeof(response) - 1) {
        ssize_t n;
        long long now = now_ms();

        if (now >= end_ms) {
            break;
        }
        n = recv(fd, response + used, sizeof(response) - 1 - used, 0);
        if (n > 0) {
            used += (size_t)n;
            response[used] = '\0';
            continue;
        }
        if (n == 0) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (wait_fd(fd, 0, end_ms) != 0) {
                break;
            }
            continue;
        }
        break;
    }
    close(fd);

    header_end = strstr(response, "\r\n\r\n");
    if (header_end == NULL || !pldmgr_status_is_200(response)) {
        return 0;
    }
    body = header_end + 4;
    while (*body == ' ' || *body == '\t' || *body == '\r' || *body == '\n') {
        body++;
    }
    body_len = strlen(body);
    while (body_len > 0 &&
           (body[body_len - 1] == ' ' || body[body_len - 1] == '\t' ||
            body[body_len - 1] == '\r' || body[body_len - 1] == '\n')) {
        body[--body_len] = '\0';
    }
    if (strcmp(body, RS_WAKE_PLDMGR_BODY) == 0) {
        alive = 1;
    }
    return alive;
}

/* Bounded poll: pldmgr restarts its HTTP server about 1 s after SIGCONT.
 * Each attempt uses a short slice, all bounded by one total deadline. */
__attribute__((unused))
static int pldmgr_alive_wait(int timeout_ms)
{
    long long end_ms = now_ms() + timeout_ms;

    for (;;) {
        long long now = now_ms();
        long long attempt_end;

        if (now >= end_ms) {
            return 0;
        }
        attempt_end = now + RS_WAKE_PLDMGR_ATTEMPT_MS;
        if (attempt_end > end_ms) {
            attempt_end = end_ms;
        }
        if (pldmgr_alive_until(attempt_end)) {
            return 1;
        }
        if (now_ms() >= end_ms) {
            return 0;
        }
        sleep_ms(RS_WAKE_SLEEP_MS * 2);
    }
}
#endif

/* ------------------------------------------------------------------------- */
/* Wake handling                                                             */
/* ------------------------------------------------------------------------- */

static void on_sigcont(int signo)
{
    (void)signo;
    g_resume_flag = 1;
}

int main(void)
{
    unsigned char *target = NULL;
    size_t target_len = 0;
    int exit_code = 1;
    static const char *const supervisor_names[] = {
        RS_WAKE_PROCESS_NAME_SUPERVISOR,
        RS_WAKE_PROCESS_NAME_TEST,
    };
    size_t i;

    set_process_name();
    g_log_fd = open_log_safe(RS_WAKE_LOG_PATH);
    if (g_log_fd < 0) {
        fprintf(stderr, "rs_wake_supervisor: cannot open %s errno=%d\n",
                RS_WAKE_LOG_PATH, errno);
        return 1;
    }

    signal(SIGPIPE, SIG_IGN);

    /* Startup self-check: refuse a second resident supervisor.  The host
     * deployment tool checks too, but a manual pldmgr load can bypass it. */
    {
        int duplicate = 0;
        int scan_error = 0;
        pid_t existing_pid = -1;
        const char *existing_name = "";

        for (i = 0; i < sizeof(supervisor_names) / sizeof(supervisor_names[0]); i++) {
            pid_t pid = -1;
            int scan = process_name_scan(supervisor_names[i], &pid, 1);

            if (scan == PROCESS_SCAN_ERROR) {
                scan_error = 1;
                break;
            }
            if (scan == PROCESS_SCAN_FOUND) {
                duplicate = 1;
                existing_pid = pid;
                existing_name = supervisor_names[i];
                break;
            }
        }
        if (scan_error) {
            log_line("RESULT FAIL action=none error=supervisor_scan_failed exit=6");
            close(g_log_fd);
            return 6;
        }
        if (duplicate) {
            log_line("RESULT FAIL action=none error=supervisor_already_running pid=%ld name=%s exit=6",
                     (long)existing_pid, existing_name);
            close(g_log_fd);
            return 6;
        }
    }

    trim_log_at_startup();
    log_line("=== rs_wake_supervisor start pid=%ld name=%s target=%s expected_size=%lld userland_only=1 ===",
             (long)getpid(), RS_WAKE_PROCESS_NAME, RS_WAKE_TARGET_PATH,
             RS_WAKE_TARGET_SIZE);

    if (load_verified_target(RS_WAKE_TARGET_PATH, &target, &target_len) != 0) {
        log_line("RESULT FAIL action=none error=target_verify exit=1");
        close(g_log_fd);
        return 1;
    }

    if (signal(SIGCONT, on_sigcont) == SIG_ERR) {
        log_line("RESULT FAIL action=none error=sigcont_install errno=%d exit=1",
                 errno);
        free(target);
        close(g_log_fd);
        return 1;
    }

    log_line("ready waiting_for_sigcont sleep_ms=%d", RS_WAKE_SLEEP_MS);
    while (!g_resume_flag) {
        sleep_ms(RS_WAKE_SLEEP_MS);
    }

    g_resume_flag = 0;
    log_line("resume count=1 target=%s sha256_prefix=%.12s", RS_WAKE_TARGET_PATH,
             RS_WAKE_TARGET_SHA256);

    {
        int elfldr_ready = wait_elfldr(RS_WAKE_ELFLDR_WAIT_MS) == 0;
        int do_send = 1;

#ifndef RS_WAKE_TEST_TARGET
        /* Production build: never start a second pldmgr.  If HTTP does not
         * answer exactly 0.6.6 but the process exists, stop with an explicit
         * ambiguous-state failure instead of duplicating it. */
        if (pldmgr_alive_wait(RS_WAKE_PLDMGR_POLL_MS)) {
            if (elfldr_ready) {
                exit_code = report_skip_service_health();
            } else {
                log_line("RESULT FAIL action=skip skip=pldmgr_alive error=elfldr_not_ready pldmgr=0.6.6 exit=2");
                exit_code = 2;
            }
            do_send = 0;
        } else {
            int pldmgr_scan = pldmgr_process_alive();

            if (pldmgr_scan == PROCESS_SCAN_FOUND) {
                log_line("RESULT FAIL action=skip skip=pldmgr_process_alive error=pldmgr_http_not_ready elfldr=%s exit=4",
                         elfldr_ready ? "ready" : "not_ready");
                exit_code = 4;
                do_send = 0;
            } else if (pldmgr_scan == PROCESS_SCAN_ERROR) {
                log_line("RESULT FAIL action=skip skip=pldmgr_scan error=pldmgr_scan_failed elfldr=%s exit=5",
                         elfldr_ready ? "ready" : "not_ready");
                exit_code = 5;
                do_send = 0;
            }
        }
#else
        /* Test-target build: always exercise the send path once, even when
         * pldmgr survived Rest Mode.  This build must only load the harmless
         * /data/rs_wake_target.elf marker. */
        log_line("test_target bypass_pldmgr_skip=1");
#endif

        if (do_send) {
            if (!elfldr_ready) {
                log_line("RESULT FAIL action=send error=elfldr_not_ready exit=2");
                exit_code = 2;
            } else {
                int fd = connect_loopback(RS_WAKE_ELFLDR_PORT, 1000);

                if (fd < 0) {
                    log_line("RESULT FAIL action=send error=elfldr_connect errno=%d exit=3",
                             errno);
                    exit_code = 3;
                } else {
                    if (send_all_deadline(fd, target, target_len,
                                          RS_WAKE_SEND_TIMEOUT_MS) == 0) {
#ifdef RS_WAKE_TEST_TARGET
                        log_line("RESULT PASS action=send force=test_target bytes=%zu target=%s exit=0",
                                 target_len, RS_WAKE_TARGET_PATH);
#else
                        log_line("RESULT PASS action=send bytes=%zu target=%s exit=0",
                                 target_len, RS_WAKE_TARGET_PATH);
#endif
                        exit_code = 0;
                    } else {
                        log_line("RESULT FAIL action=send error=send_failed errno=%d bytes=%zu exit=3",
                                 errno, target_len);
                        exit_code = 3;
                    }
                    close(fd);
                }
            }
        }
    }

    free(target);
    close(g_log_fd);
    return exit_code;
}
