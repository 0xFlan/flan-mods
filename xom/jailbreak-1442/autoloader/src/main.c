/*
 * WebKit Autoloader Installer - Main Entry Point
 *
 * This is a native PS5 ELF that starts a temporary HTTP server, opens the
 * browser to cache a page (or set of pages), installs the homescreen shortcut
 * once the cache is complete (via the /install route), then exits. On
 * subsequent launches from the homescreen, the cached content loads offline.
 *
 * This file handles: process init, signal setup, MHD lifecycle, shutdown.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <microhttpd.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <unistd.h>

#include "wkali.h"
#include "http_server.h"
#include "ps5_launcher.h"
#include "inflate.h"
#include "embedded_autoload.h"

static int ensure_dir(const char *path) {
    struct stat st;
    if (mkdir(path, 0755) != 0) {
        if (errno != EEXIST) {
            installer_log("[WKALI] Could not create %s: errno=%d\n", path, errno);
            return -1;
        }
    }
    if (lstat(path, &st) != 0 || !S_ISDIR(st.st_mode)) {
        installer_log("[WKALI] Path %s is not a real directory\n", path);
        return -1;
    }
    return 0;
}

static int verify_file(const char *path, const unsigned char *data, size_t size) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        installer_log("[WKALI] Could not open %s for verification: errno=%d\n", path, errno);
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        (uint64_t)st.st_size != (uint64_t)size) {
        installer_log("[WKALI] Size/type verification failed for %s\n", path);
        close(fd);
        return -1;
    }
    unsigned char buf[4096];
    size_t offset = 0;
    while (offset < size) {
        size_t want = size - offset;
        if (want > sizeof(buf))
            want = sizeof(buf);
        ssize_t got = read(fd, buf, want);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0 || memcmp(buf, data + offset, (size_t)got) != 0) {
            installer_log("[WKALI] Content verification failed for %s\n", path);
            close(fd);
            return -1;
        }
        offset += (size_t)got;
    }
    if (close(fd) != 0) {
        installer_log("[WKALI] Close failed for %s: errno=%d\n", path, errno);
        return -1;
    }
    return 0;
}

static int write_atomic_file(const char *path, const unsigned char *data, size_t size) {
    static atomic_uint tmp_seq = 0;
    char tmp[256];
    int fd = -1;
    /* Each call gets its own temp name. Never unlink another caller's temp
     * file before open: concurrent HTTP workers share this process. */
    for (unsigned int attempt = 0; attempt < 64; attempt++) {
        unsigned int seq = atomic_fetch_add(&tmp_seq, 1u) + 1u;
        int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld.%u", path,
                         (long)getpid(), seq);
        if (n <= 0 || (size_t)n >= sizeof(tmp)) {
            installer_log("[WKALI] Temp path too long for %s\n", path);
            return -1;
        }
        fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0644);
        if (fd >= 0)
            break;
        if (errno != EEXIST) {
            installer_log("[WKALI] Could not create %s: errno=%d\n", tmp, errno);
            return -1;
        }
    }
    if (fd < 0) {
        installer_log("[WKALI] Could not create a unique temp file for %s: errno=%d\n",
                      path, errno);
        return -1;
    }
    size_t offset = 0;
    int failed = 0;
    while (offset < size) {
        ssize_t written = write(fd, data + offset, size - offset);
        if (written < 0 && errno == EINTR)
            continue;
        if (written <= 0) {
            failed = 1;
            break;
        }
        offset += (size_t)written;
    }
    if (fsync(fd) != 0) {
        installer_log("[WKALI] fsync failed for %s: errno=%d\n", tmp, errno);
        failed = 1;
    }
    if (close(fd) != 0)
        failed = 1;
    if (failed || offset != size) {
        installer_log("[WKALI] Failed writing %s (%zu/%zu bytes)\n", tmp, offset, size);
        (void)unlink(tmp);
        return -1;
    }
    if (verify_file(tmp, data, size) != 0) {
        (void)unlink(tmp);
        return -1;
    }
    if (rename(tmp, path) != 0) {
        installer_log("[WKALI] Could not replace %s: errno=%d\n", path, errno);
        (void)unlink(tmp);
        return -1;
    }
    if (verify_file(path, data, size) != 0)
        return -1;
    return 0;
}

/* Tile success marker path/text. It is written only after the browser has
 * cached the page and /install has successfully installed the app. */
static const char tile_marker_path[] = "/data/rs/payloads/tile-version";
static const char tile_marker_text[] = "1.0.7-rs1\n";

/* Called by the /install route after installer_install_app_if_needed()
 * succeeds. Writes the marker with the same atomic verify/rename helper. */
int installer_write_tile_marker(void) {
    if (ensure_dir("/data/rs") != 0 || ensure_dir("/data/rs/payloads") != 0)
        return -1;
    if (write_atomic_file(tile_marker_path,
                          (const unsigned char *)tile_marker_text,
                          sizeof(tile_marker_text) - 1) != 0) {
        installer_log("[WKALI] Failed to write tile marker: %s\n", tile_marker_path);
        return -1;
    }
    installer_log("[WKALI] Wrote tile marker after install: %s\n", tile_marker_path);
    return 0;
}

/* Install the bundled unified autoloader (with Payload Manager NG embedded)
 * under /data so the cached ElNino page can pass elfldr a local file:/ URI
 * and never needs raw.githubusercontent.com at handoff time. Write the legacy
 * autoloader path and our default /data/rs/payloads/autoload.elf path so a
 * fresh offline tile install works without a separate PC staging pass. The
 * success marker is NOT written here: it is written only by /install after the
 * app install succeeds, so a startup-only run cannot look installed. */
static int write_embedded_autoload(void) {
    static const char data_dir[] = "/data";
    static const char legacy_dir[] = "/data/elnino_autoloader";
    static const char legacy_path[] = "/data/elnino_autoloader/autoload.elf";
    static const char rs_dir[] = "/data/rs";
    static const char rs_payloads_dir[] = "/data/rs/payloads";
    static const char rs_path[] = "/data/rs/payloads/autoload.elf";
    unsigned char *inflated = NULL;
    const unsigned char *data = embedded_autoload_data;
    size_t size = embedded_autoload_orig_size;

    if (ensure_dir(data_dir) != 0 || ensure_dir(legacy_dir) != 0 ||
        ensure_dir(rs_dir) != 0 || ensure_dir(rs_payloads_dir) != 0)
        return -1;
    /* Remove any stale success marker at startup. Do not write a new marker
     * here; only a successful /install may do that. */
    (void)unlink(tile_marker_path);
    if (embedded_autoload_compressed) {
        inflated = malloc(embedded_autoload_orig_size);
        if (!inflated) {
            installer_log("[WKALI] Out of memory inflating autoload payload\n");
            return -1;
        }
        unsigned long destlen = embedded_autoload_orig_size;
        unsigned long sourcelen = embedded_autoload_size;
        int err = puff(inflated, &destlen, embedded_autoload_data, &sourcelen);
        if (err != 0 || destlen != embedded_autoload_orig_size) {
            installer_log("[WKALI] Embedded autoload inflate failed (%d, %lu/%u)\n",
                          err, destlen, embedded_autoload_orig_size);
            free(inflated);
            return -1;
        }
        data = inflated;
    }

    int failed = 0;
    if (write_atomic_file(legacy_path, data, size) != 0)
        failed = 1;
    if (write_atomic_file(rs_path, data, size) != 0)
        failed = 1;
    free(inflated);
    if (failed) {
        installer_log("[WKALI] Embedded autoloader setup failed; aborting\n");
        return -1;
    }
    installer_log("[WKALI] Installed offline autoload payload: %s (%zu bytes)\n",
                  legacy_path, size);
    installer_log("[WKALI] Installed offline autoload payload: %s (%zu bytes)\n",
                  rs_path, size);
    return 0;
}

static pid_t find_pid(const char *name) {
    int mib[4] = {1, 14, 8, 0};
    pid_t mypid = getpid();
    pid_t pid = -1;
    size_t buf_size;
    uint8_t *buf;

    if (sysctl(mib, 4, 0, &buf_size, 0, 0)) {
        installer_log("[WKALI] sysctl failed\n");
        return -1;
    }

    if (!(buf = malloc(buf_size))) {
        installer_log("[WKALI] malloc failed\n");
        return -1;
    }

    if (sysctl(mib, 4, buf, &buf_size, 0, 0)) {
        installer_log("[WKALI] sysctl failed\n");
        free(buf);
        return -1;
    }

    /* KERN_PROC_ALL scan — raw offsets into FreeBSD 12's struct kinfo_proc
     * as exposed by the PS5 kernel: ki_pid at offset 72, ki_comm[20] at 447,
     * and minimum record size 467 (matches the SDK sys/user.h and the wake
     * supervisor). These are ABI-specific; re-check if the kernel struct ever
     * changes. */
    const size_t comm_offset = 447u;
    const size_t comm_bytes = 20u; /* ki_comm[20] */
    const size_t min_struct_size = comm_offset + comm_bytes; /* 467 */
    size_t offset = 0;
    while (offset + min_struct_size <= buf_size) {
        int ki_structsize = 0;
        memcpy(&ki_structsize, buf + offset, sizeof(ki_structsize));
        if (ki_structsize < (int)min_struct_size ||
            (size_t)ki_structsize > buf_size - offset)
            break;
        pid_t ki_pid = -1;
        memcpy(&ki_pid, buf + offset + 72, sizeof(ki_pid));
        const char *ki_comm = (const char *)(buf + offset + comm_offset);
        size_t name_len = strnlen(ki_comm, comm_bytes);
        if (name_len < comm_bytes && strcmp(name, ki_comm) == 0 &&
            ki_pid != mypid) {
            pid = ki_pid;
        }
        offset += (size_t)ki_structsize;
    }

    free(buf);
    return pid;
}

/* PS5 System Calls (Internal) */
extern int sceNetCtlInit();
extern int sceUserServiceInitialize(void *);
extern int sceUserServiceGetForegroundUser(int *);

__attribute__((used)) volatile const char wkali_version_sig[] =
    "WKALI_VER:" WKAL_FULL_VERSION;

int main(void) {
    struct MHD_Daemon *daemon;
    pid_t pid;

    syscall(SYS_thr_set_name, -1, WKALI_THREAD_NAME);

    /* Kill previous installer instances */
    while ((pid = find_pid(WKALI_THREAD_NAME)) > 0) {
        if (kill(pid, SIGKILL)) {
            installer_log("[WKALI] kill failed\n");
            return EXIT_FAILURE;
        }
        sleep(1);
    }

    installer_log("[WKALI] WebKit Autoloader Installer v%s by PLK (built %s) starting on port %d...\n",
                   WKAL_FULL_VERSION, WKAL_BUILD_TIME, WKALI_PORT);

    /* Initialize PS5 System Services */
    int err;
    if ((err = sceNetCtlInit()) == 0) {
        installer_log("[WKALI] Network Controller initialized.\n");
    } else {
        installer_log("[WKALI] sceNetCtlInit failed: 0x%08X\n", err);
    }

    int user_prio = 256;
    if ((err = sceUserServiceInitialize(&user_prio)) == 0) {
        installer_log("[WKALI] User Service initialized.\n");
    } else {
        installer_log("[WKALI] sceUserServiceInitialize failed: 0x%08X\n", err);
    }

    /* Place the bundled autoloader/payload-manager ELF on internal storage
     * before the browser caches the page that references it. Failure must
     * stop startup so a tile is never installed against a missing payload. */
    if (write_embedded_autoload() != 0) {
        installer_log("[WKALI] Fatal: embedded autoloader setup failed; aborting before cache/install\n");
        installer_notify("WebKit Autoloader Installer: Error\nOffline payload setup failed");
        return EXIT_FAILURE;
    }

    /* The homescreen app is installed/updated only AFTER the browser has
     * finished caching (via the /install route), so a shortcut is never
     * created for a partial cache. Nothing app-related happens at startup. */
    signal(SIGPIPE, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    signal(SIGTERM, SIG_IGN);

    /* Bind only IPv4 loopback. Never expose the installer, its mutation
     * routes, or its WebKit cleanup route to the LAN. */
    struct sockaddr_in loopback_addr;
    memset(&loopback_addr, 0, sizeof(loopback_addr));
    loopback_addr.sin_len = (uint8_t)sizeof(loopback_addr);
    loopback_addr.sin_family = AF_INET;
    loopback_addr.sin_port = htons(WKALI_PORT);
    loopback_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    /* Start the MHD daemon using a thread pool to handle concurrent AppCache requests. */
    daemon = MHD_start_daemon(MHD_USE_INTERNAL_POLLING_THREAD | MHD_USE_DEBUG,
                              WKALI_PORT, NULL, NULL, &http_on_request,
                              NULL,
                              MHD_OPTION_THREAD_POOL_SIZE, (unsigned int)8,
                              MHD_OPTION_SOCK_ADDR_LEN,
                              (socklen_t)sizeof(loopback_addr),
                              (const struct sockaddr *)&loopback_addr,
                              MHD_OPTION_END);

    if (NULL == daemon) {
        installer_log("[WKALI] Failed to start HTTP daemon!\n");
        installer_notify("WebKit Autoloader Installer: Error\nHTTP server failed to start");
        return 1;
    }

    installer_log("[WKALI] Server running. Waiting for the browser to cache content...\n");

    /* Query foreground user ID to pass to the frontend URL so the UI can
     * display the exact /user/home/<userid>/webkit/shell/ path in prompts. */
    int uid = -1;
    char uid_param[32] = "";
    if (sceUserServiceGetForegroundUser(&uid) == 0 && uid > 0) {
        snprintf(uid_param, sizeof(uid_param), "&uid=%08x", (unsigned int)uid);
    }

    /* Launch the browser at a versioned URL so the old AppCache master entry
     * for "/" is never served from the previous install. */
    char browser_url[256];
    snprintf(browser_url, sizeof(browser_url),
             "http://127.0.0.1:%d/?v=%s%s", WKALI_PORT, WKAL_FULL_VERSION, uid_param);
    ps5_launch_browser(browser_url);

    /* Main loop — runs until /install succeeds (which also installs the
     * homescreen app) and sets http_keep_running to 0 */
    int webkit_clear_attempts = 0;

    while (atomic_load(&http_keep_running)) {
        /* Check if the frontend requested a WebKit data clear */
        if (atomic_load(&webkit_data_cleared)) {
            atomic_store(&webkit_data_cleared, 0);
            webkit_clear_attempts++;

            if (webkit_clear_attempts <= 1) {
                /* Give the HTTP response time to flush before re-launching */
                usleep(500000);
                installer_log("[WKALI] Re-launching browser after WebKit data clear (attempt %d)...\n",
                          webkit_clear_attempts);
                char retry_url[256];
                snprintf(retry_url, sizeof(retry_url),
                         "http://127.0.0.1:%d/?v=%s%s&retry=1",
                         WKALI_PORT, WKAL_FULL_VERSION, uid_param);
                ps5_launch_browser(retry_url);
            } else {
                installer_log("[WKALI] WebKit clear already attempted %d time(s), not re-launching.\n",
                          webkit_clear_attempts);
            }
        }
        usleep(100000); /* 100ms sleep */
    }

    if (atomic_load(&install_completed)) {
        installer_notify("WebKit Autoloader v%s cached successfully!", WKAL_FULL_VERSION);
    }
    installer_log_wakeup();

    /* Give the /logs thread half a second to wake up and flush the final logs 
     * over the network before we aggressively kill the MHD daemon and all sockets. */
    usleep(500000); 

    if (daemon)
        MHD_stop_daemon(daemon);

    sleep(1);

    return 0;
}
