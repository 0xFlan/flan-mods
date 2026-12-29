/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 RetailStack contributors
 *
 * Own K5 loader handshake core for Flan's Jailbreak v1 (PS5 14.42 hybrid
 * build).  This is a host-testable, fixtureOnly state machine and helper
 * layer.  It does not contact a console, does not bind a socket by itself,
 * and does not launch anything on real hardware.  All file, entropy, time,
 * launch and log actions go through caller callbacks; host tests supply
 * in-memory fixtures.  Console syscall names and the getrandom-class number
 * remain [U] until G1.
 *
 * Public label: "Flan's Jailbreak v1 — hybrid build".  This is own code; no
 * third-party exploit payload or server-library code is used.
 */
#ifndef RS_K5_CORE_H
#define RS_K5_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RS_K5_TOKEN_BYTES 16u
#define RS_K5_TOKEN_HEX_LEN 32u
#define RS_K5_START_MARKER_BYTES 16u
#define RS_K5_START_MARKER_HEX_LEN 32u
#define RS_K5_SHA256_HEX_LEN 64u
#define RS_K5_MAX_PATH 160u
#define RS_K5_MAX_TARGET 64u
#define RS_K5_MAX_MANIFEST_ENTRIES 8u
#define RS_K5_MAX_REQUEST_BYTES 1024u
#define RS_K5_MIN_RESPONSE_BYTES 2048u
#define RS_K5_MAX_RESPONSE_BYTES 8192u
#define RS_K5_TTL_MAX_MS 30000u
#define RS_K5_DEFAULT_TTL_MS 30000u

#define RS_K5_LOOPBACK_HOST "127.0.0.1"
#define RS_K5_LOOPBACK_PORT 18443u
#define RS_K5_LOOPBACK_BIND "127.0.0.1:18443"
#define RS_K5_TILE_ORIGIN "http://127.0.0.1:18442"
#define RS_K5_LOADER_ORIGIN "http://127.0.0.1:18443"
#define RS_K5_LOADER_BEGIN_REFERER_PREFIX "http://127.0.0.1:18443/k5/begin"
#define RS_K5_BEGIN_PATH "/k5/begin"
#define RS_K5_COMMIT_PATH "/k5/commit"

/* Raw numeric launch syscall contract from the 14.42 sysent table [V].
 * Names and the getrandom-class number are NOT wired here; they remain [U]
 * until verified from the true 14.42 ELF at G1.  No jitshm in v1. */
#define RS_K5_SYSCALL_EXIT 1
#define RS_K5_SYSCALL_EXIT_ARITY 1
#define RS_K5_SYSCALL_FORK 2
#define RS_K5_SYSCALL_FORK_ARITY 0
#define RS_K5_SYSCALL_EXECVE 59
#define RS_K5_SYSCALL_EXECVE_ARITY 3
#define RS_K5_SYSCALL_WAIT4 7
#define RS_K5_SYSCALL_WAIT4_ARITY 4

typedef enum rs_k5_code {
    RS_K5_OK = 0,
    RS_K5_ERR_REQUEST = 1,
    RS_K5_ERR_ORIGIN = 2,
    RS_K5_ERR_PATH = 3,
    RS_K5_ERR_SIZE = 4,
    RS_K5_ERR_HASH = 5,
    RS_K5_ERR_RNG = 6,
    RS_K5_ERR_REPLAY = 7,
    RS_K5_ERR_CAP = 8,
    RS_K5_ERR_ARG = 9,
    RS_K5_ERR_STATE = 10,
    RS_K5_ERR_LAUNCH = 11,
    RS_K5_ERR_LOG = 12
} rs_k5_code;

typedef enum rs_k5_launch_state {
    RS_K5_LAUNCH_IDLE = 0,
    RS_K5_LAUNCH_LAUNCHED = 1
} rs_k5_launch_state;

/* Host-test fixture entry.  Path safety, size and SHA-256 are re-checked on
 * Begin and again on Commit; init only enforces shape and unique ids. */
typedef struct rs_k5_manifest_entry {
    char id[RS_K5_MAX_TARGET];
    char path[RS_K5_MAX_PATH];
    uint32_t size;
    char sha256_hex[RS_K5_SHA256_HEX_LEN + 1u];
} rs_k5_manifest_entry;

/* File backend: returns a borrowed view of the file bytes at path.  Host
 * tests use an in-memory fixture map.  A real host/POSIX adapter may wrap
 * open/fstat/read, but must keep the path under /data/rs/. */
typedef bool (*rs_k5_file_cb)(void *user, const char *path,
                              const uint8_t **data, size_t *size);

/* Loader OS entropy: fill len bytes or return false.  On console this is the
 * getrandom-class syscall (number/name verified at G1 [U]); host tests use a
 * deterministic counter and explicit failure.  All-zero output is treated as
 * an RNG failure. */
typedef bool (*rs_k5_entropy_cb)(void *user, uint8_t *out, size_t len);

/* Launch callback.  It receives the verified target and start marker and
 * returns pid > 0 on success.  The numeric syscall contract is recorded for
 * the real launcher; this host core never invokes console syscalls. */
typedef struct rs_k5_launch_request {
    const char *path;
    const char *target;
    const char *sha256_hex;
    uint32_t size;
    const char *token;        /* 32 lowercase hex */
    const char *start_marker; /* 32 lowercase hex */
    int sys_exit;
    int sys_exit_arity;
    int sys_fork;
    int sys_fork_arity;
    int sys_execve;
    int sys_execve_arity;
    int sys_wait4;
    int sys_wait4_arity;
} rs_k5_launch_request;

typedef bool (*rs_k5_launch_cb)(void *user, const rs_k5_launch_request *req,
                                int32_t *pid_out);

/* Log callback: one JSONL row (no trailing newline) per call.  A false
 * return is treated as a log failure and stops the handshake. */
typedef bool (*rs_k5_log_cb)(void *user, const char *json_line);

/* UTC timestamp provider: writes e.g. "2026-12-29T00:00:00Z".  If absent or
 * false, a fixed valid UTC string is used. */
typedef bool (*rs_k5_utc_cb)(void *user, char *out, size_t out_cap);

typedef uint64_t (*rs_k5_now_ms_cb)(void *user);

typedef struct rs_k5_config {
    const rs_k5_manifest_entry *manifest;
    size_t manifest_count;

    void *file_user;
    rs_k5_file_cb file_cb;

    void *entropy_user;
    rs_k5_entropy_cb entropy_cb;

    void *launch_user;
    rs_k5_launch_cb launch_cb;

    void *log_user;
    rs_k5_log_cb log_cb;

    void *utc_user;
    rs_k5_utc_cb utc_cb;

    void *now_user;
    rs_k5_now_ms_cb now_ms_cb;

    /* 0 -> default 30000; larger values are clamped to 30000. */
    uint32_t token_ttl_ms;

    /* Caller's boot generation label.  A state instance is one boot; one
     * launch per boot is enforced by launch_count regardless of tokens. */
    uint32_t boot_generation;
} rs_k5_config;

typedef struct rs_k5_pending_token {
    bool valid;
    bool consumed;
    char token[RS_K5_TOKEN_HEX_LEN + 1u];
    char target[RS_K5_MAX_TARGET];
    char path[RS_K5_MAX_PATH];
    char sha256_hex[RS_K5_SHA256_HEX_LEN + 1u];
    uint32_t size;
    uint64_t issued_ms;
} rs_k5_pending_token;

typedef struct rs_k5_result_record {
    bool valid;
    char token[RS_K5_TOKEN_HEX_LEN + 1u];
    char target[RS_K5_MAX_TARGET];
    char path[RS_K5_MAX_PATH];
    char sha256_hex[RS_K5_SHA256_HEX_LEN + 1u];
    uint32_t size;
    int32_t pid;
    char start_marker[RS_K5_START_MARKER_HEX_LEN + 1u];
    bool replay_refused;
} rs_k5_result_record;

typedef struct rs_k5_state {
    bool initialized;
    rs_k5_config cfg;
    rs_k5_manifest_entry manifest[RS_K5_MAX_MANIFEST_ENTRIES];
    size_t manifest_count;
    uint32_t ttl_ms;
    uint32_t boot_generation;

    rs_k5_launch_state launch_state;
    uint32_t launch_count;
    bool boot_failed;
    bool replay_refused;

    rs_k5_pending_token pending;
    rs_k5_result_record result;

    char last_target[RS_K5_MAX_TARGET];
    char last_token[RS_K5_TOKEN_HEX_LEN + 1u];
} rs_k5_state;

/* Validate configuration and copy the manifest allowlist.  Returns RS_K5_OK
 * or RS_K5_ERR_ARG. */
rs_k5_code rs_k5_init(rs_k5_state *state, const rs_k5_config *cfg);

/* Handle one raw HTTP/1.1 request and write the complete raw HTTP response
 * (status line, headers, body) to response.  response_cap must be at least
 * RS_K5_MIN_RESPONSE_BYTES.  Returns RS_K5_OK only for a successful Commit
 * launch; all refusals return their FL-K5-* error enum and a 403 page. */
rs_k5_code rs_k5_handle_request(rs_k5_state *state, const char *request,
                                size_t request_len, char *response,
                                size_t response_cap, size_t *response_len);

/* Own compact SHA-256 (FIPS 180-4 constants, own implementation).  Returns
 * lowercase hex in out (65 bytes). */
bool rs_k5_sha256_hex(const uint8_t *data, size_t len,
                      char out[RS_K5_SHA256_HEX_LEN + 1u]);

/* FL-K5-* name for a result code (OK for success; safe FL-K5-REQUEST fallback
 * for internal errors). */
const char *rs_k5_code_name(rs_k5_code code);

const char *rs_k5_pending_token_hex(const rs_k5_state *state);
const char *rs_k5_last_token_hex(const rs_k5_state *state);
const char *rs_k5_last_target(const rs_k5_state *state);
const char *rs_k5_last_sha256_hex(const rs_k5_state *state);
const char *rs_k5_last_start_marker_hex(const rs_k5_state *state);
uint32_t rs_k5_last_size(const rs_k5_state *state);
int32_t rs_k5_last_pid(const rs_k5_state *state);
bool rs_k5_is_launched(const rs_k5_state *state);
bool rs_k5_replay_refused(const rs_k5_state *state);
uint32_t rs_k5_launch_count(const rs_k5_state *state);
uint32_t rs_k5_boot_generation(const rs_k5_state *state);

#ifdef __cplusplus
}
#endif

#endif /* RS_K5_CORE_H */
