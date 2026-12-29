/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 RetailStack contributors
 *
 * Host-only tests for the own K5 loader handshake core (flan-loader).  No
 * console contact, no sockets, no real launch.  FixtureOnly simulation only;
 * public label "Flan's Jailbreak v1 — hybrid build".
 */
#include "rs_k5_core.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static const char GOOD_PAYLOAD[] = "RS-K5-FIXTURE-PAYLOAD-0001";
static int g_pass;
static int g_fail;
static const char *g_out_dir;

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #cond);            \
        }                                                                      \
    } while (0)

#define CHECK_CONTAINS(hay, needle)                                            \
    CHECK((hay) != NULL && strstr((hay), (needle)) != NULL)

typedef struct file_view {
    char path[RS_K5_MAX_PATH];
    const uint8_t *data;
    size_t size;
} file_view;

typedef struct test_ctx {
    uint8_t payload[64];
    size_t payload_size;
    file_view files[6];
    size_t file_count;

    uint32_t entropy_calls;
    uint32_t entropy_fail_on_call;
    bool entropy_zero;

    int launch_calls;
    bool launch_fail;
    int32_t launch_pid;
    char launch_path[RS_K5_MAX_PATH];
    char launch_target[RS_K5_MAX_TARGET];
    char launch_sha[RS_K5_SHA256_HEX_LEN + 1];
    char launch_token[RS_K5_TOKEN_HEX_LEN + 1];
    char launch_marker[RS_K5_START_MARKER_HEX_LEN + 1];
    uint32_t launch_size;
    int launch_exit, launch_exit_arity;
    int launch_fork, launch_fork_arity;
    int launch_execve, launch_execve_arity;
    int launch_wait4, launch_wait4_arity;

    char log_lines[32][1024];
    int log_count;
    bool log_fail;

    uint64_t now_ms;
    char utc[32];

    rs_k5_manifest_entry manifest[5];
    size_t manifest_count;
    rs_k5_state state;
    char response[8192];
    size_t response_len;
} test_ctx;

static bool test_file_cb(void *user, const char *path, const uint8_t **data, size_t *size)
{
    test_ctx *ctx = (test_ctx *)user;
    for (size_t i = 0; i < ctx->file_count; i++) {
        if (strcmp(ctx->files[i].path, path) == 0) {
            *data = ctx->files[i].data;
            *size = ctx->files[i].size;
            return true;
        }
    }
    return false;
}

static bool test_entropy_cb(void *user, uint8_t *out, size_t len)
{
    test_ctx *ctx = (test_ctx *)user;
    if (len != 16) return false;
    ctx->entropy_calls++;
    if (ctx->entropy_fail_on_call > 0 && ctx->entropy_calls == ctx->entropy_fail_on_call) {
        return false;
    }
    if (ctx->entropy_zero) {
        memset(out, 0, len);
        return true;
    }
    uint8_t base = (uint8_t)(0x10u + (ctx->entropy_calls - 1u) * 0x10u);
    for (size_t i = 0; i < len; i++) out[i] = (uint8_t)(base + i);
    return true;
}

static bool test_launch_cb(void *user, const rs_k5_launch_request *req, int32_t *pid_out)
{
    test_ctx *ctx = (test_ctx *)user;
    ctx->launch_calls++;
    snprintf(ctx->launch_path, sizeof(ctx->launch_path), "%s", req->path);
    snprintf(ctx->launch_target, sizeof(ctx->launch_target), "%s", req->target);
    snprintf(ctx->launch_sha, sizeof(ctx->launch_sha), "%s", req->sha256_hex);
    snprintf(ctx->launch_token, sizeof(ctx->launch_token), "%s", req->token);
    snprintf(ctx->launch_marker, sizeof(ctx->launch_marker), "%s", req->start_marker);
    ctx->launch_size = req->size;
    ctx->launch_exit = req->sys_exit;
    ctx->launch_exit_arity = req->sys_exit_arity;
    ctx->launch_fork = req->sys_fork;
    ctx->launch_fork_arity = req->sys_fork_arity;
    ctx->launch_execve = req->sys_execve;
    ctx->launch_execve_arity = req->sys_execve_arity;
    ctx->launch_wait4 = req->sys_wait4;
    ctx->launch_wait4_arity = req->sys_wait4_arity;
    if (ctx->launch_fail) return false;
    *pid_out = ctx->launch_pid;
    return true;
}

static bool test_log_cb(void *user, const char *line)
{
    test_ctx *ctx = (test_ctx *)user;
    if (ctx->log_fail || ctx->log_count >= 32) return false;
    snprintf(ctx->log_lines[ctx->log_count], sizeof(ctx->log_lines[0]), "%s", line);
    ctx->log_count++;
    return true;
}

static bool test_utc_cb(void *user, char *out, size_t out_cap)
{
    test_ctx *ctx = (test_ctx *)user;
    if (out_cap < strlen(ctx->utc) + 1u) return false;
    snprintf(out, out_cap, "%s", ctx->utc);
    return true;
}

static void put_entry(test_ctx *ctx, size_t index, const char *id, const char *path,
                      uint32_t size, const char *sha)
{
    memset(&ctx->manifest[index], 0, sizeof(ctx->manifest[index]));
    snprintf(ctx->manifest[index].id, sizeof(ctx->manifest[index].id), "%s", id);
    snprintf(ctx->manifest[index].path, sizeof(ctx->manifest[index].path), "%s", path);
    ctx->manifest[index].size = size;
    snprintf(ctx->manifest[index].sha256_hex, sizeof(ctx->manifest[index].sha256_hex), "%s", sha);
}

static bool test_ctx_init(test_ctx *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    snprintf((char *)ctx->payload, sizeof(ctx->payload), "%s", GOOD_PAYLOAD);
    ctx->payload_size = strlen(GOOD_PAYLOAD);
    snprintf(ctx->utc, sizeof(ctx->utc), "2026-12-29T00:00:00Z");
    ctx->now_ms = 1000;
    ctx->launch_pid = 4321;

    char good_sha[RS_K5_SHA256_HEX_LEN + 1];
    if (!rs_k5_sha256_hex(ctx->payload, ctx->payload_size, good_sha)) return false;
    char zero_sha[RS_K5_SHA256_HEX_LEN + 1];
    memset(zero_sha, '0', RS_K5_SHA256_HEX_LEN);
    zero_sha[RS_K5_SHA256_HEX_LEN] = '\0';

    put_entry(ctx, 0, "bad", "/data/rs/bad.elf", (uint32_t)ctx->payload_size, zero_sha);
    put_entry(ctx, 1, "good", "/data/rs/good.elf", (uint32_t)ctx->payload_size, good_sha);
    put_entry(ctx, 2, "escape", "/data/rs/../secret.elf", (uint32_t)ctx->payload_size, good_sha);
    put_entry(ctx, 3, "size", "/data/rs/size.elf", (uint32_t)ctx->payload_size + 1u, good_sha);
    put_entry(ctx, 4, "missing", "/data/rs/missing.elf", (uint32_t)ctx->payload_size, good_sha);
    ctx->manifest_count = 5;

    ctx->file_count = 3;
    snprintf(ctx->files[0].path, sizeof(ctx->files[0].path), "/data/rs/good.elf");
    ctx->files[0].data = ctx->payload;
    ctx->files[0].size = ctx->payload_size;
    snprintf(ctx->files[1].path, sizeof(ctx->files[1].path), "/data/rs/bad.elf");
    ctx->files[1].data = ctx->payload;
    ctx->files[1].size = ctx->payload_size;
    snprintf(ctx->files[2].path, sizeof(ctx->files[2].path), "/data/rs/size.elf");
    ctx->files[2].data = ctx->payload;
    ctx->files[2].size = ctx->payload_size;

    rs_k5_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.manifest = ctx->manifest;
    cfg.manifest_count = ctx->manifest_count;
    cfg.file_user = ctx;
    cfg.file_cb = test_file_cb;
    cfg.entropy_user = ctx;
    cfg.entropy_cb = test_entropy_cb;
    cfg.launch_user = ctx;
    cfg.launch_cb = test_launch_cb;
    cfg.log_user = ctx;
    cfg.log_cb = test_log_cb;
    cfg.utc_user = ctx;
    cfg.utc_cb = test_utc_cb;
    cfg.now_user = ctx;
    cfg.now_ms_cb = NULL;
    /* Keep the test clock explicit instead of adding another callback. */
    cfg.token_ttl_ms = 0;
    cfg.boot_generation = 42u;
    rs_k5_code rc = rs_k5_init(&ctx->state, &cfg);
    ctx->state.cfg.now_user = ctx;
    return rc == RS_K5_OK;
}

/* The core calls now_ms_cb if present; tests advance ctx->now_ms through a
 * tiny wrapper configured below instead of reaching into state internals. */
static uint64_t test_now_cb(void *user)
{
    return ((test_ctx *)user)->now_ms;
}

static bool test_ctx_init_clock(test_ctx *ctx)
{
    bool ok = test_ctx_init(ctx);
    if (ok) {
        ctx->state.cfg.now_user = ctx;
        ctx->state.cfg.now_ms_cb = test_now_cb;
    }
    return ok;
}

static size_t make_request(char *out, size_t cap, const char *method, const char *target,
                           const char *host, const char *origin, const char *referer,
                           const char *fetch_site, const char *extra_header)
{
    size_t n = 0;
    int w = snprintf(out, cap, "%s %s HTTP/1.1\r\n", method, target);
    if (w < 0) return 0;
    n = (size_t)w;
    if (host) {
        w = snprintf(out + n, cap - n, "Host: %s\r\n", host);
        if (w < 0) return 0;
        n += (size_t)w;
    }
    if (origin) {
        w = snprintf(out + n, cap - n, "Origin: %s\r\n", origin);
        if (w < 0) return 0;
        n += (size_t)w;
    }
    if (referer) {
        w = snprintf(out + n, cap - n, "Referer: %s\r\n", referer);
        if (w < 0) return 0;
        n += (size_t)w;
    }
    if (fetch_site) {
        w = snprintf(out + n, cap - n, "Sec-Fetch-Site: %s\r\n", fetch_site);
        if (w < 0) return 0;
        n += (size_t)w;
    }
    if (extra_header) {
        w = snprintf(out + n, cap - n, "%s\r\n", extra_header);
        if (w < 0) return 0;
        n += (size_t)w;
    }
    w = snprintf(out + n, cap - n, "\r\n");
    if (w < 0) return 0;
    n += (size_t)w;
    return n;
}

static rs_k5_code handle(test_ctx *ctx, const char *req, size_t len)
{
    return rs_k5_handle_request(&ctx->state, req, len, ctx->response,
                                sizeof(ctx->response), &ctx->response_len);
}

static rs_k5_code begin_target(test_ctx *ctx, const char *method, const char *target,
                               const char *host, const char *origin,
                               const char *referer, const char *fetch_site)
{
    char req[1024];
    size_t n = make_request(req, sizeof(req), method, target, host, origin, referer,
                            fetch_site, NULL);
    return handle(ctx, req, n);
}

static rs_k5_code begin_good(test_ctx *ctx)
{
    return begin_target(ctx, "GET", "/k5/begin?action=load&target=good",
                        RS_K5_LOOPBACK_BIND, RS_K5_TILE_ORIGIN,
                        "http://127.0.0.1:18442/index.html", "same-site");
}

static rs_k5_code commit_token(test_ctx *ctx, const char *token)
{
    char target[128];
    snprintf(target, sizeof(target), "/k5/commit?action=commit&token=%s", token);
    return begin_target(ctx, "GET", target, RS_K5_LOOPBACK_BIND, NULL,
                        "http://127.0.0.1:18443/k5/begin?action=load&target=good",
                        "same-origin");
}

static bool log_has(const test_ctx *ctx, int idx, const char *needle)
{
    if (idx < 0 || idx >= ctx->log_count) return false;
    return strstr(ctx->log_lines[idx], needle) != NULL;
}

static void test_sha256(void)
{
    char out[RS_K5_SHA256_HEX_LEN + 1];
    CHECK(rs_k5_sha256_hex((const uint8_t *)"", 0, out));
    CHECK(strcmp(out, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);
    CHECK(rs_k5_sha256_hex((const uint8_t *)"abc", 3, out));
    CHECK(strcmp(out, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);
    const char *vec = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    CHECK(rs_k5_sha256_hex((const uint8_t *)vec, strlen(vec), out));
    CHECK(strcmp(out, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0);
    CHECK(!rs_k5_sha256_hex(NULL, 1, out));
    CHECK(!rs_k5_sha256_hex((const uint8_t *)"a", 1, NULL));
}

static void test_init_and_manifest(void)
{
    test_ctx ctx;
    CHECK(test_ctx_init(&ctx));
    CHECK(rs_k5_boot_generation(&ctx.state) == 42u);
    CHECK(rs_k5_init(NULL, NULL) == RS_K5_ERR_ARG);
    rs_k5_config badcfg;
    memset(&badcfg, 0, sizeof(badcfg));
    CHECK(rs_k5_init(&ctx.state, &badcfg) == RS_K5_ERR_ARG);

    test_ctx dup;
    CHECK(test_ctx_init(&dup));
    rs_k5_config cfg = dup.state.cfg;
    cfg.manifest = dup.manifest;
    cfg.manifest_count = dup.manifest_count;
    put_entry(&dup, 1, "bad", "/data/rs/dup.elf", (uint32_t)dup.payload_size,
              dup.manifest[1].sha256_hex);
    rs_k5_state fresh;
    CHECK(rs_k5_init(&fresh, &cfg) == RS_K5_ERR_ARG);

    test_ctx badid;
    CHECK(test_ctx_init(&badid));
    cfg = badid.state.cfg;
    cfg.manifest = badid.manifest;
    cfg.manifest_count = badid.manifest_count;
    snprintf(badid.manifest[0].id, sizeof(badid.manifest[0].id), "bad/id");
    CHECK(rs_k5_init(&fresh, &cfg) == RS_K5_ERR_ARG);

    test_ctx badsha;
    CHECK(test_ctx_init(&badsha));
    cfg = badsha.state.cfg;
    cfg.manifest = badsha.manifest;
    cfg.manifest_count = badsha.manifest_count;
    snprintf(badsha.manifest[0].sha256_hex, sizeof(badsha.manifest[0].sha256_hex), "zz");
    CHECK(rs_k5_init(&fresh, &cfg) == RS_K5_ERR_ARG);
}

static void test_begin_rejections(void)
{
    test_ctx ctx;
    CHECK(test_ctx_init(&ctx));
    CHECK(begin_target(&ctx, "POST", "/k5/begin?action=load&target=good",
                       RS_K5_LOOPBACK_BIND, RS_K5_TILE_ORIGIN,
                       "http://127.0.0.1:18442/", "same-site") == RS_K5_ERR_REQUEST);
    CHECK_CONTAINS(ctx.response, "FL-K5-REQUEST");
    CHECK(ctx.log_count == 1);
    CHECK(log_has(&ctx, 0, "\"event\":\"loader_refusal\""));
    CHECK(log_has(&ctx, 0, "\"code\":\"FL-K5-REQUEST\""));
    CHECK(log_has(&ctx, 0, "\"launched\":false"));
    CHECK(log_has(&ctx, 0, "\"token_issued\":false"));
    CHECK(ctx.launch_calls == 0);
    CHECK(strlen(rs_k5_pending_token_hex(&ctx.state)) == 0);

    CHECK(test_ctx_init(&ctx));
    CHECK(begin_target(&ctx, "GET", "/k5/load?action=load&target=good",
                       RS_K5_LOOPBACK_BIND, RS_K5_TILE_ORIGIN,
                       "http://127.0.0.1:18442/", "same-site") == RS_K5_ERR_REQUEST);

    CHECK(test_ctx_init(&ctx));
    CHECK(begin_target(&ctx, "GET", "/k5/begin?action=load&target=good",
                       "127.0.0.1:18442", RS_K5_TILE_ORIGIN,
                       "http://127.0.0.1:18442/", "same-site") == RS_K5_ERR_ORIGIN);
    CHECK_CONTAINS(ctx.response, "FL-K5-ORIGIN");
    CHECK(log_has(&ctx, 0, "\"code\":\"FL-K5-ORIGIN\""));

    CHECK(test_ctx_init(&ctx));
    CHECK(begin_target(&ctx, "GET", "/k5/begin?action=load&target=good",
                       RS_K5_LOOPBACK_BIND, "http://127.0.0.1:18442.evil",
                       "http://127.0.0.1:18442/", "same-site") == RS_K5_ERR_ORIGIN);
    CHECK(test_ctx_init(&ctx));
    CHECK(begin_target(&ctx, "GET", "/k5/begin?action=load&target=good",
                       RS_K5_LOOPBACK_BIND, RS_K5_TILE_ORIGIN,
                       "http://127.0.0.1:18442.evil/x", "same-site") == RS_K5_ERR_ORIGIN);
    CHECK(test_ctx_init(&ctx));
    CHECK(begin_target(&ctx, "GET", "/k5/begin?action=load&target=good",
                       RS_K5_LOOPBACK_BIND, RS_K5_TILE_ORIGIN,
                       "http://127.0.0.1:18442/", "same-origin") == RS_K5_ERR_ORIGIN);
    CHECK(test_ctx_init(&ctx));
    CHECK(begin_target(&ctx, "GET", "/k5/begin?action=load&target=good",
                       RS_K5_LOOPBACK_BIND, RS_K5_TILE_ORIGIN,
                       "http://127.0.0.1:18442/", NULL) == RS_K5_ERR_ORIGIN);
    CHECK(test_ctx_init(&ctx));
    CHECK(begin_target(&ctx, "GET", "/k5/begin?action=commit&target=good",
                       RS_K5_LOOPBACK_BIND, RS_K5_TILE_ORIGIN,
                       "http://127.0.0.1:18442/", "same-site") == RS_K5_ERR_REQUEST);

    CHECK(test_ctx_init(&ctx));
    CHECK(begin_target(&ctx, "GET",
                       "/k5/begin?action=load&target=good&client_nonce=deadbeef",
                       RS_K5_LOOPBACK_BIND, RS_K5_TILE_ORIGIN,
                       "http://127.0.0.1:18442/", "same-site") == RS_K5_ERR_REQUEST);
    CHECK(ctx.log_count == 1);
    CHECK(!log_has(&ctx, 0, "client_nonce"));
    CHECK(strlen(rs_k5_pending_token_hex(&ctx.state)) == 0);
}

static void test_manifest_and_file_refusals(void)
{
    test_ctx ctx;
    CHECK(test_ctx_init(&ctx));
    CHECK(begin_target(&ctx, "GET", "/k5/begin?action=load&target=bad",
                       RS_K5_LOOPBACK_BIND, RS_K5_TILE_ORIGIN,
                       "http://127.0.0.1:18442/", "same-site") == RS_K5_ERR_HASH);
    CHECK_CONTAINS(ctx.response, "FL-K5-HASH");
    CHECK(ctx.log_count == 1);
    CHECK(log_has(&ctx, 0, "\"event\":\"loader_refusal\""));
    CHECK(log_has(&ctx, 0, "\"code\":\"FL-K5-HASH\""));
    CHECK(log_has(&ctx, 0, "\"target\":\"bad\""));
    CHECK(log_has(&ctx, 0, "\"path\":\"/data/rs/bad.elf\""));
    CHECK(log_has(&ctx, 0, "\"launched\":false"));
    CHECK(log_has(&ctx, 0, "\"token_issued\":false"));
    CHECK(strlen(rs_k5_pending_token_hex(&ctx.state)) == 0);
    CHECK(ctx.launch_calls == 0);

    CHECK(test_ctx_init(&ctx));
    CHECK(begin_target(&ctx, "GET", "/k5/begin?action=load&target=nope",
                       RS_K5_LOOPBACK_BIND, RS_K5_TILE_ORIGIN,
                       "http://127.0.0.1:18442/", "same-site") == RS_K5_ERR_PATH);
    CHECK(log_has(&ctx, 0, "\"code\":\"FL-K5-PATH\""));

    CHECK(test_ctx_init(&ctx));
    CHECK(begin_target(&ctx, "GET", "/k5/begin?action=load&target=escape",
                       RS_K5_LOOPBACK_BIND, RS_K5_TILE_ORIGIN,
                       "http://127.0.0.1:18442/", "same-site") == RS_K5_ERR_PATH);
    CHECK(log_has(&ctx, 0, "\"code\":\"FL-K5-PATH\""));
    CHECK(!log_has(&ctx, 0, "\"path\""));

    CHECK(test_ctx_init(&ctx));
    CHECK(begin_target(&ctx, "GET", "/k5/begin?action=load&target=missing",
                       RS_K5_LOOPBACK_BIND, RS_K5_TILE_ORIGIN,
                       "http://127.0.0.1:18442/", "same-site") == RS_K5_ERR_PATH);
    CHECK(log_has(&ctx, 0, "\"code\":\"FL-K5-PATH\""));

    CHECK(test_ctx_init(&ctx));
    CHECK(begin_target(&ctx, "GET", "/k5/begin?action=load&target=size",
                       RS_K5_LOOPBACK_BIND, RS_K5_TILE_ORIGIN,
                       "http://127.0.0.1:18442/", "same-site") == RS_K5_ERR_SIZE);
    CHECK(log_has(&ctx, 0, "\"code\":\"FL-K5-SIZE\""));

    CHECK(test_ctx_init(&ctx));
    CHECK(begin_target(&ctx, "GET", "/k5/begin?action=load&target=../x",
                       RS_K5_LOOPBACK_BIND, RS_K5_TILE_ORIGIN,
                       "http://127.0.0.1:18442/", "same-site") == RS_K5_ERR_PATH);
    CHECK(log_has(&ctx, 0, "\"code\":\"FL-K5-PATH\""));

    CHECK(test_ctx_init(&ctx));
    ctx.entropy_fail_on_call = 1;
    CHECK(begin_good(&ctx) == RS_K5_ERR_RNG);
    CHECK(log_has(&ctx, 0, "\"code\":\"FL-K5-RNG\""));
    CHECK(log_has(&ctx, 0, "\"token_issued\":false"));
    CHECK(strlen(rs_k5_pending_token_hex(&ctx.state)) == 0);
    CHECK(ctx.launch_calls == 0);

    CHECK(test_ctx_init(&ctx));
    ctx.entropy_zero = true;
    CHECK(begin_good(&ctx) == RS_K5_ERR_RNG);
    CHECK(strlen(rs_k5_pending_token_hex(&ctx.state)) == 0);
}

static void test_commit_rejections_and_unknown_token(void)
{
    test_ctx ctx;
    CHECK(test_ctx_init(&ctx));
    CHECK(begin_good(&ctx) == RS_K5_OK);
    char token[RS_K5_TOKEN_HEX_LEN + 1];
    snprintf(token, sizeof(token), "%s", rs_k5_pending_token_hex(&ctx.state));
    CHECK(strlen(token) == 32);
    CHECK(strcmp(token, "101112131415161718191a1b1c1d1e1f") == 0);
    CHECK_CONTAINS(ctx.response, "id=\"k5-confirm\"");
    CHECK_CONTAINS(ctx.response, token);
    CHECK(ctx.log_count == 0);

    char target[128];
    snprintf(target, sizeof(target), "/k5/commit?action=commit&token=%s", token);
    /* wrong method */
    CHECK(begin_target(&ctx, "POST", target, RS_K5_LOOPBACK_BIND, NULL,
                       "http://127.0.0.1:18443/k5/begin?x=1",
                       "same-origin") == RS_K5_ERR_REQUEST);
    CHECK(ctx.launch_calls == 0);
    CHECK(ctx.log_count == 1);
    /* wrong Host */
    CHECK(begin_target(&ctx, "GET", target, "127.0.0.1:18442", NULL,
                       "http://127.0.0.1:18443/k5/begin?x=1",
                       "same-origin") == RS_K5_ERR_ORIGIN);
    /* wrong Referer */
    CHECK(begin_target(&ctx, "GET", target, RS_K5_LOOPBACK_BIND, NULL,
                       "http://127.0.0.1:18442/index.html",
                       "same-origin") == RS_K5_ERR_ORIGIN);
    /* lookalike Referer */
    CHECK(begin_target(&ctx, "GET", target, RS_K5_LOOPBACK_BIND, NULL,
                       "http://127.0.0.1:18443.evil/k5/begin",
                       "same-origin") == RS_K5_ERR_ORIGIN);
    /* wrong Sec-Fetch-Site */
    CHECK(begin_target(&ctx, "GET", target, RS_K5_LOOPBACK_BIND, NULL,
                       "http://127.0.0.1:18443/k5/begin?x=1",
                       "same-site") == RS_K5_ERR_ORIGIN);
    /* bad optional Origin */
    CHECK(begin_target(&ctx, "GET", target, RS_K5_LOOPBACK_BIND,
                       "http://127.0.0.1:18442",
                       "http://127.0.0.1:18443/k5/begin?x=1",
                       "same-origin") == RS_K5_ERR_ORIGIN);
    /* extra query parameter / client_nonce */
    char extra[256];
    snprintf(extra, sizeof(extra), "%s&client_nonce=deadbeef", target);
    CHECK(begin_target(&ctx, "GET", extra, RS_K5_LOOPBACK_BIND, NULL,
                       "http://127.0.0.1:18443/k5/begin?x=1",
                       "same-origin") == RS_K5_ERR_REQUEST);
    CHECK(ctx.launch_calls == 0);
    CHECK(strlen(rs_k5_pending_token_hex(&ctx.state)) == 32); /* still valid */

    /* missing token -> replay error path, no launch */
    CHECK(begin_target(&ctx, "GET", "/k5/commit?action=commit",
                       RS_K5_LOOPBACK_BIND, NULL,
                       "http://127.0.0.1:18443/k5/begin?x=1",
                       "same-origin") == RS_K5_ERR_REPLAY);
    /* malformed token -> replay error path, no launch */
    CHECK(commit_token(&ctx, "xyz") == RS_K5_ERR_REPLAY);
    /* valid-format unknown token -> loader_replay_refusal FL-K5-REPLAY */
    int before = ctx.log_count;
    CHECK(commit_token(&ctx, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == RS_K5_ERR_REPLAY);
    CHECK(ctx.log_count == before + 1);
    CHECK(log_has(&ctx, before, "\"event\":\"loader_replay_refusal\""));
    CHECK(log_has(&ctx, before, "\"code\":\"FL-K5-REPLAY\""));
    CHECK(log_has(&ctx, before, "\"token\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\""));
    CHECK(ctx.launch_calls == 0);
    CHECK(!rs_k5_is_launched(&ctx.state));

    /* original pending token remains usable after those refusals */
    CHECK(commit_token(&ctx, token) == RS_K5_OK);
    CHECK(rs_k5_is_launched(&ctx.state));
    CHECK(ctx.launch_calls == 1);
}

static bool write_out_file(const char *name, const char *data, size_t len)
{
    if (!g_out_dir) return true;
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", g_out_dir, name);
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    bool ok = fwrite(data, 1, len, f) == len;
    fclose(f);
    return ok;
}

static void dump_positive_artifacts(const test_ctx *ctx)
{
    if (!g_out_dir) return;
    char logbuf[32768];
    size_t pos = 0;
    for (int i = 0; i < ctx->log_count; i++) {
        int w = snprintf(logbuf + pos, sizeof(logbuf) - pos, "%s\n", ctx->log_lines[i]);
        if (w < 0 || (size_t)w >= sizeof(logbuf) - pos) break;
        pos += (size_t)w;
    }
    (void)write_out_file("k5.log", logbuf, pos);
    (void)write_out_file("k5-result.html", ctx->response, ctx->response_len);
}

static void test_positive_handshake_and_replay(void)
{
    test_ctx ctx;
    CHECK(test_ctx_init_clock(&ctx));

    /* Negative wrong-hash request runs first in the same boot/log. */
    CHECK(begin_target(&ctx, "GET", "/k5/begin?action=load&target=bad",
                       RS_K5_LOOPBACK_BIND, RS_K5_TILE_ORIGIN,
                       "http://127.0.0.1:18442/index.html", "same-site") == RS_K5_ERR_HASH);
    CHECK(ctx.log_count == 1);
    CHECK(log_has(&ctx, 0, "\"code\":\"FL-K5-HASH\""));
    CHECK(ctx.launch_calls == 0);

    CHECK(begin_good(&ctx) == RS_K5_OK);
    char token[RS_K5_TOKEN_HEX_LEN + 1];
    snprintf(token, sizeof(token), "%s", rs_k5_pending_token_hex(&ctx.state));
    CHECK(strlen(token) == 32);
    CHECK(strcmp(token, "101112131415161718191a1b1c1d1e1f") == 0);
    CHECK(ctx.entropy_calls == 1);
    CHECK(ctx.log_count == 1);
    CHECK_CONTAINS(ctx.response, "HTTP/1.1 200 OK");
    CHECK_CONTAINS(ctx.response, "k5-confirm");
    CHECK_CONTAINS(ctx.response, token);
    CHECK(!strstr(ctx.response, "client_nonce"));

    CHECK(commit_token(&ctx, token) == RS_K5_OK);
    CHECK(ctx.launch_calls == 1);
    CHECK(ctx.entropy_calls == 2);
    CHECK(rs_k5_is_launched(&ctx.state));
    CHECK(rs_k5_launch_count(&ctx.state) == 1);
    CHECK(rs_k5_last_pid(&ctx.state) == 4321);
    CHECK(strcmp(rs_k5_last_token_hex(&ctx.state), token) == 0);
    CHECK(strcmp(rs_k5_last_target(&ctx.state), "good") == 0);
    CHECK(strcmp(ctx.launch_token, token) == 0);
    CHECK(strcmp(ctx.launch_target, "good") == 0);
    CHECK(strcmp(ctx.launch_path, "/data/rs/good.elf") == 0);
    CHECK(strcmp(ctx.launch_marker, "202122232425262728292a2b2c2d2e2f") == 0);
    CHECK(ctx.launch_size == (uint32_t)ctx.payload_size);
    CHECK(strcmp(ctx.launch_sha, rs_k5_last_sha256_hex(&ctx.state)) == 0);
    CHECK(ctx.launch_exit == 1 && ctx.launch_exit_arity == 1);
    CHECK(ctx.launch_fork == 2 && ctx.launch_fork_arity == 0);
    CHECK(ctx.launch_execve == 59 && ctx.launch_execve_arity == 3);
    CHECK(ctx.launch_wait4 == 7 && ctx.launch_wait4_arity == 4);
    CHECK(ctx.log_count == 3);
    CHECK(log_has(&ctx, 1, "\"event\":\"loader_launch\""));
    CHECK(log_has(&ctx, 1, "\"token\":\"101112131415161718191a1b1c1d1e1f\""));
    CHECK(log_has(&ctx, 1, "\"target\":\"good\""));
    CHECK(log_has(&ctx, 1, "\"path\":\"/data/rs/good.elf\""));
    CHECK(log_has(&ctx, 1, "\"pid\":4321"));
    CHECK(log_has(&ctx, 1, "\"start_marker\":\"202122232425262728292a2b2c2d2e2f\""));
    CHECK(log_has(&ctx, 2, "\"event\":\"payload_start\""));
    CHECK(log_has(&ctx, 2, "\"token\":\"101112131415161718191a1b1c1d1e1f\""));
    CHECK(log_has(&ctx, 2, "\"pid\":4321"));
    CHECK_CONTAINS(ctx.response, "HTTP/1.1 200 OK");
    CHECK_CONTAINS(ctx.response, "<pre id=\"k5-result\">");
    CHECK_CONTAINS(ctx.response, "\"schema\":\"rs-k5-result/1\"");
    CHECK_CONTAINS(ctx.response, "\"status\":\"RS LOADER OK\"");
    CHECK_CONTAINS(ctx.response, token);
    CHECK_CONTAINS(ctx.response, "\"replay_refused\":false");
    CHECK(!strstr(ctx.response, "client_nonce"));

    /* Consumed token replay: refused, logged, result page marks replay. */
    CHECK(commit_token(&ctx, token) == RS_K5_ERR_REPLAY);
    CHECK(ctx.launch_calls == 1);
    CHECK(ctx.entropy_calls == 2);
    CHECK(rs_k5_launch_count(&ctx.state) == 1);
    CHECK(rs_k5_replay_refused(&ctx.state));
    CHECK(ctx.log_count == 4);
    CHECK(log_has(&ctx, 3, "\"event\":\"loader_replay_refusal\""));
    CHECK(log_has(&ctx, 3, "\"code\":\"FL-K5-REPLAY\""));
    CHECK(log_has(&ctx, 3, "\"token\":\"101112131415161718191a1b1c1d1e1f\""));
    CHECK(log_has(&ctx, 3, "\"launched\":false"));
    CHECK(log_has(&ctx, 3, "\"replay_refused\":true"));
    CHECK_CONTAINS(ctx.response, "HTTP/1.1 403 Forbidden");
    CHECK_CONTAINS(ctx.response, "<pre id=\"k5-result\">");
    CHECK_CONTAINS(ctx.response, "\"status\":\"RS LOADER OK\"");
    CHECK_CONTAINS(ctx.response, "\"replay_refused\":true");
    CHECK(!strstr(ctx.response, "client_nonce"));

    dump_positive_artifacts(&ctx);
}

static void test_cap_and_second_launch(void)
{
    test_ctx ctx;
    CHECK(test_ctx_init_clock(&ctx));
    CHECK(begin_good(&ctx) == RS_K5_OK);
    char token[RS_K5_TOKEN_HEX_LEN + 1];
    snprintf(token, sizeof(token), "%s", rs_k5_pending_token_hex(&ctx.state));
    CHECK(commit_token(&ctx, token) == RS_K5_OK);
    int logs = ctx.log_count;
    CHECK(logs == 2);
    /* Second Begin after launch is refused FL-K5-CAP: no second launch. */
    CHECK(begin_good(&ctx) == RS_K5_ERR_CAP);
    CHECK_CONTAINS(ctx.response, "FL-K5-CAP");
    CHECK(ctx.launch_calls == 1);
    CHECK(ctx.entropy_calls == 2);
    CHECK(ctx.log_count == logs + 1);
    CHECK(log_has(&ctx, logs, "\"event\":\"loader_refusal\""));
    CHECK(log_has(&ctx, logs, "\"code\":\"FL-K5-CAP\""));
    CHECK(log_has(&ctx, logs, "\"launched\":false"));
    CHECK(log_has(&ctx, logs, "\"token_issued\":false"));
    /* Commit with another valid-format token after launch -> CAP, no launch. */
    int logs2 = ctx.log_count;
    CHECK(commit_token(&ctx, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") == RS_K5_ERR_CAP);
    CHECK(ctx.launch_calls == 1);
    CHECK(ctx.log_count == logs2 + 1);
    CHECK(log_has(&ctx, logs2, "\"code\":\"FL-K5-CAP\""));
}

static void test_expired_token_and_file_changed(void)
{
    test_ctx ctx;
    CHECK(test_ctx_init_clock(&ctx));
    ctx.now_ms = 1000;
    CHECK(begin_good(&ctx) == RS_K5_OK);
    char token[RS_K5_TOKEN_HEX_LEN + 1];
    snprintf(token, sizeof(token), "%s", rs_k5_pending_token_hex(&ctx.state));
    ctx.now_ms = 1000 + RS_K5_TTL_MAX_MS + 1;
    CHECK(commit_token(&ctx, token) == RS_K5_ERR_REPLAY);
    CHECK(ctx.launch_calls == 0);
    CHECK(!rs_k5_is_launched(&ctx.state));
    CHECK(ctx.log_count == 1);
    CHECK(log_has(&ctx, 0, "\"event\":\"loader_replay_refusal\""));
    CHECK(log_has(&ctx, 0, "\"code\":\"FL-K5-REPLAY\""));
    CHECK(log_has(&ctx, 0, "\"launched\":false"));
    CHECK_CONTAINS(ctx.response, "FL-K5-REPLAY");

    /* File changes after Begin but before Commit: consumed, no launch. */
    CHECK(test_ctx_init_clock(&ctx));
    CHECK(begin_good(&ctx) == RS_K5_OK);
    snprintf(token, sizeof(token), "%s", rs_k5_pending_token_hex(&ctx.state));
    ctx.payload[0] = (uint8_t)'X';
    CHECK(commit_token(&ctx, token) == RS_K5_ERR_HASH);
    CHECK(ctx.launch_calls == 0);
    CHECK(!rs_k5_is_launched(&ctx.state));
    CHECK(ctx.log_count == 1);
    CHECK(log_has(&ctx, 0, "\"code\":\"FL-K5-HASH\""));
    CHECK(log_has(&ctx, 0, "\"launched\":false"));
    CHECK(log_has(&ctx, 0, "\"token_issued\":false"));
    /* No same-boot retry after a failure. */
    CHECK(begin_good(&ctx) == RS_K5_ERR_CAP);

    /* Size change after Begin -> FL-K5-SIZE. */
    CHECK(test_ctx_init_clock(&ctx));
    CHECK(begin_good(&ctx) == RS_K5_OK);
    snprintf(token, sizeof(token), "%s", rs_k5_pending_token_hex(&ctx.state));
    ctx.files[0].size = ctx.files[0].size - 1u;
    CHECK(commit_token(&ctx, token) == RS_K5_ERR_SIZE);
    CHECK(ctx.launch_calls == 0);
    CHECK(log_has(&ctx, 0, "\"code\":\"FL-K5-SIZE\""));
}

static void test_entropy_and_launch_failures(void)
{
    test_ctx ctx;
    /* Token RNG succeeds; start_marker RNG fails on second entropy call. */
    CHECK(test_ctx_init_clock(&ctx));
    CHECK(begin_good(&ctx) == RS_K5_OK);
    char token[RS_K5_TOKEN_HEX_LEN + 1];
    snprintf(token, sizeof(token), "%s", rs_k5_pending_token_hex(&ctx.state));
    ctx.entropy_fail_on_call = 2;
    CHECK(commit_token(&ctx, token) == RS_K5_ERR_RNG);
    CHECK(ctx.launch_calls == 0);
    CHECK(!rs_k5_is_launched(&ctx.state));
    CHECK(ctx.log_count == 1);
    CHECK(log_has(&ctx, 0, "\"code\":\"FL-K5-RNG\""));
    CHECK(log_has(&ctx, 0, "\"launched\":false"));
    CHECK(log_has(&ctx, 0, "\"token_issued\":false"));
    CHECK(begin_good(&ctx) == RS_K5_ERR_CAP);

    /* Launch callback failure: token consumed, no launch claim, locked. */
    CHECK(test_ctx_init_clock(&ctx));
    CHECK(begin_good(&ctx) == RS_K5_OK);
    snprintf(token, sizeof(token), "%s", rs_k5_pending_token_hex(&ctx.state));
    ctx.launch_fail = true;
    CHECK(commit_token(&ctx, token) == RS_K5_ERR_LAUNCH);
    CHECK(ctx.launch_calls == 1);
    CHECK(!rs_k5_is_launched(&ctx.state));
    CHECK(ctx.log_count == 0);
    CHECK(!strstr(ctx.response, "payload_start"));
    CHECK(begin_good(&ctx) == RS_K5_ERR_CAP);

    /* Log callback failure fails closed but still reports the launch happened. */
    CHECK(test_ctx_init_clock(&ctx));
    CHECK(begin_good(&ctx) == RS_K5_OK);
    snprintf(token, sizeof(token), "%s", rs_k5_pending_token_hex(&ctx.state));
    ctx.log_fail = true;
    CHECK(commit_token(&ctx, token) == RS_K5_ERR_LOG);
    CHECK(ctx.launch_calls == 1);
    CHECK(rs_k5_is_launched(&ctx.state));
}

static void test_argument_and_response_bounds(void)
{
    test_ctx ctx;
    CHECK(test_ctx_init_clock(&ctx));
    char req[256];
    size_t n = make_request(req, sizeof(req), "GET",
                            "/k5/begin?action=load&target=good", RS_K5_LOOPBACK_BIND,
                            RS_K5_TILE_ORIGIN, "http://127.0.0.1:18442/",
                            "same-site", NULL);
    char small[128];
    size_t out_len = 99;
    CHECK(rs_k5_handle_request(NULL, req, n, ctx.response, sizeof(ctx.response), &out_len) ==
          RS_K5_ERR_ARG);
    CHECK(rs_k5_handle_request(&ctx.state, req, n, small, sizeof(small), &out_len) ==
          RS_K5_ERR_ARG);
    CHECK(rs_k5_handle_request(&ctx.state, NULL, 0, ctx.response, sizeof(ctx.response),
                               &out_len) == RS_K5_ERR_ARG);
    CHECK(rs_k5_handle_request(&ctx.state, req, n, NULL, 4096, &out_len) ==
          RS_K5_ERR_ARG);
    CHECK(rs_k5_code_name(RS_K5_ERR_HASH) != NULL);
    CHECK(strcmp(rs_k5_code_name(RS_K5_ERR_HASH), "FL-K5-HASH") == 0);
    CHECK(strcmp(rs_k5_code_name(RS_K5_ERR_REPLAY), "FL-K5-REPLAY") == 0);
    CHECK(strcmp(rs_k5_code_name(RS_K5_ERR_ORIGIN), "FL-K5-ORIGIN") == 0);
    CHECK(strcmp(rs_k5_code_name(RS_K5_OK), "OK") == 0);
}

int main(int argc, char **argv)
{
    if (argc > 1) g_out_dir = argv[1];
    test_sha256();
    test_init_and_manifest();
    test_begin_rejections();
    test_manifest_and_file_refusals();
    test_commit_rejections_and_unknown_token();
    test_positive_handshake_and_replay();
    test_cap_and_second_launch();
    test_expired_token_and_file_changed();
    test_entropy_and_launch_failures();
    test_argument_and_response_bounds();
    printf("k5_core_host_test: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail != 0) return 1;
    printf("k5 core: fixtureOnly host simulation only; no console contact/launch; numeric syscall contract only, names/getrandom [U]\n");
    return 0;
}
