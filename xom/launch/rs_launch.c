/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 RetailStack contributors
 *
 * rs_launch.elf — tiny userland title launcher for GTA VI (PPSA01547).
 *
 * Userland only: it calls libSceSystemService and libSceUserService and
 * writes a log file.  It makes NO kernel calls (no kernel_copyin,
 * kernel_copyout, kernel_mprotect, kernel_set_ucred_authid, no syscalls,
 * no ptrace, no memory writes).
 *
 * Usage: rs_launch.elf [TITLE_ID]
 *   TITLE_ID defaults to PPSA01547 and must be PPSA/CUSA + 5 digits.
 *
 * Exit codes: 0 launch accepted (or the title is already running),
 *             2 usage / bad title id, 3 launch refused.
 *
 * Log: /data/rs_launch.log (append).  The same lines go to stdout.
 *
 * The 32-byte LncAppParam layout and the call order follow the public
 * ps5-payload-dev launcher pattern: sceUserServiceInitialize ->
 * sceUserServiceGetForegroundUser -> sceLncUtilInitialize ->
 * sceLncUtilLaunchApp, with a sceSystemServiceLaunchApp fallback.
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define RS_DEFAULT_TITLE_ID "PPSA01547"
#define RS_LOG_PATH "/data/rs_launch.log"

/* SCE_LNC_UTIL error codes used here (psdevwiki). */
#define SCE_LNC_UTIL_ERROR_ALREADY_RUNNING 0x8094000Cu
#define SCE_LNC_UTIL_ERROR_ALREADY_RUNNING_KILL_NEEDED 0x80940010u
#define SCE_USER_SERVICE_ERROR_ALREADY_INITIALIZED 0x80960003u

/* 32-byte parameter block used by sceLncUtilLaunchApp,
 * sceSystemServiceLaunchApp and related launch services. */
typedef struct {
    uint32_t size;         /* 0x00 */
    uint32_t user_id;      /* 0x04 */
    uint32_t app_opt;      /* 0x08 */
    uint64_t crash_report; /* 0x10 */
    uint32_t check_flag;   /* 0x18 */
} rs_lnc_app_param;

_Static_assert(sizeof(rs_lnc_app_param) == 32,
               "LncAppParam must be 32 bytes");
_Static_assert(offsetof(rs_lnc_app_param, size) == 0,
               "LncAppParam.size offset");
_Static_assert(offsetof(rs_lnc_app_param, user_id) == 4,
               "LncAppParam.user_id offset");
_Static_assert(offsetof(rs_lnc_app_param, app_opt) == 8,
               "LncAppParam.app_opt offset");
_Static_assert(offsetof(rs_lnc_app_param, crash_report) == 16,
               "LncAppParam.crash_report offset");
_Static_assert(offsetof(rs_lnc_app_param, check_flag) == 24,
               "LncAppParam.check_flag offset");

/* System service entry points (no SDK header exists for these). */
extern int sceUserServiceInitialize(const void *param);
extern int sceUserServiceGetForegroundUser(int32_t *user_id);
extern int sceLncUtilInitialize(void);
extern uint32_t sceLncUtilLaunchApp(const char *title_id,
                                    const char *argv[],
                                    rs_lnc_app_param *param);
extern int sceLncUtilSetAppFocus(uint32_t app_id, uint32_t flag);
extern uint32_t sceLncUtilGetAppIdOfRunningBigApp(void);
extern int sceSystemServiceLaunchApp(const char *title_id,
                                     const char *argv[],
                                     rs_lnc_app_param *param);

static FILE *g_log;

static void log_line(const char *fmt, ...)
{
    va_list ap;

    if (g_log != NULL) {
        va_start(ap, fmt);
        vfprintf(g_log, fmt, ap);
        va_end(ap);
        fputc('\n', g_log);
        fflush(g_log);
    }
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    fputc('\n', stdout);
    fflush(stdout);
}

static int title_id_valid(const char *id)
{
    size_t i;

    if (id == NULL || strlen(id) != 9) {
        return 0;
    }
    if (strncmp(id, "PPSA", 4) != 0 && strncmp(id, "CUSA", 4) != 0) {
        return 0;
    }
    for (i = 4; i < 9; i++) {
        if (id[i] < '0' || id[i] > '9') {
            return 0;
        }
    }
    return 1;
}

static int rc_is_error(uint32_t rc)
{
    return (rc & 0x80000000u) != 0u;
}

int main(int argc, char **argv)
{
    const char *title = RS_DEFAULT_TITLE_ID;
    rs_lnc_app_param param;
    int32_t user = -1;
    uint32_t running;
    uint32_t lnc_rc = 0;
    uint32_t svc_rc = 0;
    int user_init_rc;
    int user_rc;
    int lnc_init_rc;
    int svc_tried = 0;
    int focus_rc = -999;
    int launched = 0;
    int already_running = 0;
    int exit_code;

    if (argc > 1) {
        title = argv[1];
    }
    if (argc > 2 || !title_id_valid(title)) {
        fprintf(stderr,
                "rs_launch: usage: rs_launch.elf [TITLE_ID] "
                "(PPSA/CUSA + 5 digits, default %s)\n",
                RS_DEFAULT_TITLE_ID);
        return 2;
    }

    g_log = fopen(RS_LOG_PATH, "a");
    log_line("=== rs_launch start title=%s argc=%d userland_only=1 ===",
             title, argc);

    user_init_rc = sceUserServiceInitialize(NULL);
    if (user_init_rc != 0 &&
        (uint32_t)user_init_rc != SCE_USER_SERVICE_ERROR_ALREADY_INITIALIZED) {
        log_line("warn sceUserServiceInitialize rc=0x%08x",
                 (unsigned)user_init_rc);
    }
    user_rc = sceUserServiceGetForegroundUser(&user);
    lnc_init_rc = sceLncUtilInitialize();
    running = sceLncUtilGetAppIdOfRunningBigApp();
    log_line("user_init_rc=0x%08x user_rc=0x%08x user=0x%08x "
             "lnc_init_rc=0x%08x running_app=0x%08x",
             (unsigned)user_init_rc, (unsigned)user_rc, (unsigned)user,
             (unsigned)lnc_init_rc, (unsigned)running);

    memset(&param, 0, sizeof(param));
    param.size = (uint32_t)sizeof(param);
    if (user_rc == 0 && user >= 0) {
        param.user_id = (uint32_t)user;
    } else {
        param.user_id = 0xFFFFFFFFu;
    }

    /* Prefer the shell's own low-level launcher entry point. */
    lnc_rc = sceLncUtilLaunchApp(title, NULL, &param);
    log_line("sceLncUtilLaunchApp(%s) rc=0x%08x", title, (unsigned)lnc_rc);
    if (!rc_is_error(lnc_rc)) {
        launched = 1;
    } else if (lnc_rc == SCE_LNC_UTIL_ERROR_ALREADY_RUNNING) {
        launched = 1;
        already_running = 1;
    }

    /* Fallback: public system service launcher.  Logged either way. */
    if (!launched && lnc_rc != SCE_LNC_UTIL_ERROR_ALREADY_RUNNING_KILL_NEEDED) {
        svc_tried = 1;
        svc_rc = (uint32_t)sceSystemServiceLaunchApp(title, NULL, &param);
        log_line("sceSystemServiceLaunchApp(%s) rc=0x%08x",
                 title, (unsigned)svc_rc);
        if (!rc_is_error(svc_rc)) {
            launched = 1;
        } else if (svc_rc == SCE_LNC_UTIL_ERROR_ALREADY_RUNNING) {
            launched = 1;
            already_running = 1;
        }
    }

    /* If we got an app id back, ask the shell to focus it (best effort). */
    if (launched && !already_running && !rc_is_error(lnc_rc) && lnc_rc != 0u) {
        focus_rc = sceLncUtilSetAppFocus(lnc_rc, 0);
        log_line("sceLncUtilSetAppFocus(0x%08x) rc=0x%08x",
                 (unsigned)lnc_rc, (unsigned)focus_rc);
    }

    exit_code = launched ? 0 : 3;
    log_line("RESULT %s%s title=%s lnc_rc=0x%08x service_tried=%d "
             "service_rc=0x%08x focus_rc=%d exit=%d",
             launched ? "PASS" : "FAIL",
             already_running ? "_ALREADY_RUNNING" : "",
             title, (unsigned)lnc_rc, svc_tried, (unsigned)svc_rc,
             focus_rc, exit_code);
    if (g_log != NULL) {
        fclose(g_log);
        g_log = NULL;
    }
    return exit_code;
}
