/* SPDX-License-Identifier: GPL-3.0-or-later
 * Host-only behavioral test for the wake supervisor's read-only service-health
 * scan and exit-7 skip branches.  It never links or runs on the PS5.
 */
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <unistd.h>

#define TEST_RECORD_SIZE 467
#define TEST_MAX_RECORDS 6
#define TEST_BUF_SIZE (TEST_RECORD_SIZE * TEST_MAX_RECORDS)

typedef struct {
    const char *name;
    pid_t pid;
} test_proc_spec;

static test_proc_spec g_specs[TEST_MAX_RECORDS];
static size_t g_spec_count;
static int g_record_size = TEST_RECORD_SIZE;
static size_t g_trim_bytes = 0;
static int g_fail_on_call = 0;
static int g_call_count = 0;
static unsigned char g_proc_buf[TEST_BUF_SIZE];
static int g_failures = 0;

static size_t build_proc_buf(void)
{
    size_t i;
    size_t used = 0;

    memset(g_proc_buf, 0, sizeof(g_proc_buf));
    for (i = 0; i < g_spec_count; i++) {
        unsigned char *rec = g_proc_buf + used;
        int sz = g_record_size;
        pid_t pid = g_specs[i].pid;
        size_t name_len = strlen(g_specs[i].name);

        if (name_len >= 20u) {
            return 0;
        }
        memcpy(rec, &sz, sizeof(sz));
        memcpy(rec + 72, &pid, sizeof(pid));
        memcpy(rec + 447, g_specs[i].name, name_len + 1);
        used += TEST_RECORD_SIZE;
    }
    if (g_trim_bytes > used) {
        return 0;
    }
    return used - g_trim_bytes;
}

/* Mock sysctl for the PS5 KERN_PROC_ALL layout used by the supervisor. */
static int test_sysctl(int *mib, unsigned int namelen, void *oldp,
                       size_t *oldlenp, void *newp, size_t newlen)
{
    size_t total;

    (void)newp;
    (void)newlen;
    if (namelen != 4u || mib == NULL || mib[0] != CTL_KERN ||
        mib[1] != KERN_PROC || mib[2] != KERN_PROC_ALL || mib[3] != 0) {
        errno = EINVAL;
        return -1;
    }
    g_call_count++;
    if (g_fail_on_call > 0 && g_call_count == g_fail_on_call) {
        errno = EIO;
        return -1;
    }
    total = build_proc_buf();
    if (oldp == NULL) {
        if (oldlenp == NULL) {
            errno = EINVAL;
            return -1;
        }
        *oldlenp = total;
        return 0;
    }
    if (oldlenp == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (*oldlenp < total) {
        *oldlenp = total;
        errno = ENOMEM;
        return -1;
    }
    memcpy(oldp, g_proc_buf, total);
    *oldlenp = total;
    return 0;
}

#define sysctl test_sysctl
#define main rs_wake_supervisor_program_main
#include "../../xom/jailbreak-1442/wake-supervisor/rs_wake_supervisor.c"
#undef main
#undef sysctl

static void set_stack(int have_kstuff, int have_shadow, int have_ftpsrv)
{
    g_spec_count = 0;
    g_specs[g_spec_count].name = "pldmgr.elf";
    g_specs[g_spec_count].pid = 101;
    g_spec_count++;
    if (have_kstuff) {
        g_specs[g_spec_count].name = "kstuff.elf";
        g_specs[g_spec_count].pid = 102;
        g_spec_count++;
    }
    if (have_shadow) {
        g_specs[g_spec_count].name = "shadowmountplus.elf";
        g_specs[g_spec_count].pid = 103;
        g_spec_count++;
    }
    if (have_ftpsrv) {
        g_specs[g_spec_count].name = "ftpsrv.elf";
        g_specs[g_spec_count].pid = 104;
        g_spec_count++;
    }
}

static void reset_mock(void)
{
    g_record_size = TEST_RECORD_SIZE;
    g_trim_bytes = 0;
    g_fail_on_call = 0;
    g_call_count = 0;
}

/* Run the real skip-path health gate and capture only its log output. */
static int run_health_capture(int *out_rc, char *out_log, size_t out_size)
{
    char path[] = "/tmp/rs-wake-health.XXXXXX";
    int fd;
    int saved;
    int nullfd;
    ssize_t n;

    fd = mkstemp(path);
    if (fd < 0) {
        return -1;
    }
    (void)unlink(path);
    saved = dup(STDOUT_FILENO);
    nullfd = open("/dev/null", O_WRONLY);
    if (saved < 0 || nullfd < 0) {
        if (saved >= 0) {
            close(saved);
        }
        if (nullfd >= 0) {
            close(nullfd);
        }
        close(fd);
        return -1;
    }
    fflush(stdout);
    if (dup2(nullfd, STDOUT_FILENO) < 0) {
        close(saved);
        close(nullfd);
        close(fd);
        return -1;
    }
    close(nullfd);
    g_log_fd = fd;
    g_call_count = 0;
    *out_rc = report_skip_service_health();
    fflush(stdout);
    (void)dup2(saved, STDOUT_FILENO);
    close(saved);
    g_log_fd = -1;
    if (lseek(fd, 0, SEEK_SET) < 0) {
        close(fd);
        return -1;
    }
    n = read(fd, out_log, out_size - 1);
    if (n < 0) {
        n = 0;
    }
    out_log[n] = '\0';
    close(fd);
    return 0;
}

static void check_skip_case(const char *label, int have_kstuff, int have_shadow,
                            int have_ftpsrv, int fail_on_call, int want_rc,
                            const char *want_line)
{
    char log[2048];
    int rc = -1;

    set_stack(have_kstuff, have_shadow, have_ftpsrv);
    reset_mock();
    g_fail_on_call = fail_on_call;
    if (run_health_capture(&rc, log, sizeof(log)) != 0) {
        fprintf(stderr, "FAIL %s: could not capture log\n", label);
        g_failures++;
        return;
    }
    if (rc != want_rc) {
        fprintf(stderr, "FAIL %s: rc=%d want=%d log=%s\n", label, rc, want_rc, log);
        g_failures++;
    }
    if (strstr(log, want_line) == NULL) {
        fprintf(stderr, "FAIL %s: missing '%s' in '%s'\n", label, want_line, log);
        g_failures++;
    }
    if (want_rc == 7 && strstr(log, "RESULT PASS") != NULL) {
        fprintf(stderr, "FAIL %s: exit-7 case logged PASS: %s\n", label, log);
        g_failures++;
    }
    if (want_rc == 0 && strstr(log, "RESULT FAIL") != NULL) {
        fprintf(stderr, "FAIL %s: PASS case logged FAIL: %s\n", label, log);
        g_failures++;
    }
}

static void check_process_name_scan(void)
{
    pid_t pid = -1;

    set_stack(1, 1, 1);
    reset_mock();
    if (process_name_scan("kstuff.elf", NULL, 1) != PROCESS_SCAN_FOUND) {
        fprintf(stderr, "FAIL scan: present kstuff not found\n");
        g_failures++;
    }
    if (process_name_scan("ftpsrv.elf", &pid, 1) != PROCESS_SCAN_FOUND ||
        pid != 104) {
        fprintf(stderr, "FAIL scan: ftpsrv pid not parsed (got %ld)\n", (long)pid);
        g_failures++;
    }
    if (process_name_scan("missing.elf", NULL, 1) != PROCESS_SCAN_ABSENT) {
        fprintf(stderr, "FAIL scan: absent name not reported absent\n");
        g_failures++;
    }
    if (process_name_scan("", NULL, 1) != PROCESS_SCAN_ERROR ||
        process_name_scan("12345678901234567890", NULL, 1) != PROCESS_SCAN_ERROR) {
        fprintf(stderr, "FAIL scan: invalid names did not fail closed\n");
        g_failures++;
    }

    reset_mock();
    g_record_size = 466;
    if (process_name_scan("kstuff.elf", NULL, 1) != PROCESS_SCAN_ERROR) {
        fprintf(stderr, "FAIL scan: short record size did not fail closed\n");
        g_failures++;
    }
    set_stack(0, 0, 0);
    reset_mock();
    g_trim_bytes = 1;
    if (process_name_scan("kstuff.elf", NULL, 1) != PROCESS_SCAN_ERROR) {
        fprintf(stderr, "FAIL scan: truncated record did not fail closed\n");
        g_failures++;
    }
    reset_mock();
    g_fail_on_call = 1;
    if (process_name_scan("kstuff.elf", NULL, 1) != PROCESS_SCAN_ERROR) {
        fprintf(stderr, "FAIL scan: size sysctl failure did not fail closed\n");
        g_failures++;
    }
    reset_mock();
    g_fail_on_call = 2;
    if (process_name_scan("kstuff.elf", NULL, 1) != PROCESS_SCAN_ERROR) {
        fprintf(stderr, "FAIL scan: read sysctl failure did not fail closed\n");
        g_failures++;
    }
}

int main(void)
{
    check_process_name_scan();

    check_skip_case("all three services present", 1, 1, 1, 0, 0,
        "RESULT PASS action=skip skip=pldmgr_alive pldmgr=0.6.6 elfldr=ready "
        "kstuff=present shadowmountplus=present ftpsrv=present exit=0");
    check_skip_case("ftpsrv missing", 1, 1, 0, 0, 7,
        "RESULT FAIL action=skip skip=pldmgr_alive pldmgr=0.6.6 elfldr=ready "
        "error=service_missing kstuff=present shadowmountplus=present "
        "ftpsrv=missing exit=7");
    check_skip_case("kstuff and shadow missing", 0, 0, 1, 0, 7,
        "RESULT FAIL action=skip skip=pldmgr_alive pldmgr=0.6.6 elfldr=ready "
        "error=service_missing kstuff=missing shadowmountplus=missing "
        "ftpsrv=present exit=7");
    check_skip_case("all services missing", 0, 0, 0, 0, 7,
        "RESULT FAIL action=skip skip=pldmgr_alive pldmgr=0.6.6 elfldr=ready "
        "error=service_missing kstuff=missing shadowmountplus=missing "
        "ftpsrv=missing exit=7");
    check_skip_case("ftpsrv scan failure", 1, 1, 1, 6, 7,
        "RESULT FAIL action=skip skip=pldmgr_alive pldmgr=0.6.6 elfldr=ready "
        "error=service_scan_failed kstuff=present shadowmountplus=present "
        "ftpsrv=scan_error exit=7");
    check_skip_case("kstuff scan failure", 1, 1, 1, 2, 7,
        "RESULT FAIL action=skip skip=pldmgr_alive pldmgr=0.6.6 elfldr=ready "
        "error=service_scan_failed kstuff=scan_error shadowmountplus=present "
        "ftpsrv=present exit=7");

    if (g_failures != 0) {
        fprintf(stderr, "service health tests failed: %d\n", g_failures);
        return 1;
    }
    puts("service health scan OK");
    return 0;
}
