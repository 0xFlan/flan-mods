/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 RetailStack contributors
 *
 * Own K5 loader handshake core for Flan's Jailbreak v1 (PS5 14.42 hybrid
 * build).  Host-testable fixtureOnly state machine and helpers.  No console
 * contact, no sockets, no real launch, and no third-party exploit/server
 * library code.  See include/rs_k5_core.h for the boundary and the unverified
 * [U] console syscall-name/getrandom notes.
 */
#include "rs_k5_core.h"

#include <stdio.h>
#include <string.h>

/* ------------------------------------------------------------------------- */
/* Small local helpers (no dependency on libc locale/ctype beyond ASCII).     */
/* ------------------------------------------------------------------------- */

static size_t k5_strlen(const char *s)
{
    size_t n = 0;
    if (!s) return 0;
    while (s[n] != '\0') n++;
    return n;
}

static bool k5_copy(char *dst, size_t cap, const char *src, size_t len)
{
    if (!dst || cap == 0 || !src || len >= cap) return false;
    memcpy(dst, src, len);
    dst[len] = '\0';
    return true;
}

static bool k5_str_eq_n(const char *a, size_t alen, const char *b)
{
    size_t blen = k5_strlen(b);
    return alen == blen && (blen == 0 || memcmp(a, b, blen) == 0);
}

static bool k5_ci_eq_n(const char *a, size_t alen, const char *lit)
{
    size_t blen = k5_strlen(lit);
    if (alen != blen) return false;
    for (size_t i = 0; i < alen; i++) {
        char ca = a[i];
        char cb = lit[i];
        if (ca >= 'A' && ca <= 'Z') ca = (char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (char)(cb - 'A' + 'a');
        if (ca != cb) return false;
    }
    return true;
}

static int k5_hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool k5_is_hex_n(const char *s, size_t len)
{
    if (!s) return false;
    for (size_t i = 0; i < len; i++) {
        if (k5_hex_val(s[i]) < 0) return false;
    }
    return true;
}

static bool k5_has_nul(const char *s, size_t len)
{
    return s && memchr(s, '\0', len) != NULL;
}

static bool k5_is_safe_id(const char *s, size_t len)
{
    if (!s || len == 0 || len >= RS_K5_MAX_TARGET) return false;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) return false;
    }
    return true;
}

static void k5_sanitize_id(const char *src, size_t len, char dst[RS_K5_MAX_TARGET])
{
    size_t n = 0;
    if (!src || !dst) {
        if (dst) dst[0] = '\0';
        return;
    }
    if (len > RS_K5_MAX_TARGET - 1) len = RS_K5_MAX_TARGET - 1;
    for (size_t i = 0; i < len && n < RS_K5_MAX_TARGET - 1; i++) {
        char c = src[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        dst[n++] = ok ? c : '_';
    }
    if (n == 0 && RS_K5_MAX_TARGET > 1) dst[n++] = '-';
    dst[n] = '\0';
}

static bool k5_hex32_lower(const char *s, size_t len);

static bool k5_path_is_safe(const char *path)
{
    static const char prefix[] = "/data/rs/";
    size_t plen = k5_strlen(path);
    if (!path || plen <= (sizeof(prefix) - 1) || plen >= RS_K5_MAX_PATH) return false;
    if (memcmp(path, prefix, sizeof(prefix) - 1) != 0) return false;
    for (size_t i = 0; i < plen; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x21 || c > 0x7e) return false;
        if (c == '\\' || c == '"') return false;
    }
    /* Reject empty, "." and ".." path components (including //). */
    const char *p = path + (sizeof(prefix) - 1);
    while (*p != '\0') {
        const char *slash = strchr(p, '/');
        size_t seg = slash ? (size_t)(slash - p) : k5_strlen(p);
        if (seg == 0) return false;
        if (seg == 1 && p[0] == '.') return false;
        if (seg == 2 && p[0] == '.' && p[1] == '.') return false;
        if (!slash) break;
        p = slash + 1;
    }
    return true;
}

static bool k5_ref_is_tile(const char *v, size_t len)
{
    static const char origin[] = RS_K5_TILE_ORIGIN;
    size_t olen = sizeof(origin) - 1;
    if (!v || len < olen) return false;
    if (memcmp(v, origin, olen) != 0) return false;
    return len == olen || v[olen] == '/';
}

static bool k5_ref_is_loader_begin(const char *v, size_t len)
{
    static const char prefix[] = RS_K5_LOADER_BEGIN_REFERER_PREFIX;
    size_t plen = sizeof(prefix) - 1;
    if (!v || len < plen) return false;
    if (memcmp(v, prefix, plen) != 0) return false;
    if (len == plen) return true;
    return v[plen] == '?' || v[plen] == '/' || v[plen] == '#';
}

/* ------------------------------------------------------------------------- */
/* Own compact SHA-256 (FIPS 180-4 constants, independent implementation).    */
/* ------------------------------------------------------------------------- */

typedef struct k5_sha256_ctx {
    uint32_t h[8];
    uint64_t total_len;
    uint8_t buf[64];
    size_t buf_len;
} k5_sha256_ctx;

static uint32_t k5_rotr32(uint32_t x, uint32_t n)
{
    return (x >> n) | (x << (32u - n));
}

static const uint32_t k5_sha256_k[64] = {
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

static void k5_sha256_transform(k5_sha256_ctx *ctx, const uint8_t block[64])
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               (uint32_t)block[i * 4 + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = k5_rotr32(w[i - 15], 7) ^ k5_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = k5_rotr32(w[i - 2], 17) ^ k5_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = ctx->h[0], b = ctx->h[1], c = ctx->h[2], d = ctx->h[3];
    uint32_t e = ctx->h[4], f = ctx->h[5], g = ctx->h[6], h = ctx->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t s1 = k5_rotr32(e, 6) ^ k5_rotr32(e, 11) ^ k5_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + s1 + ch + k5_sha256_k[i] + w[i];
        uint32_t s0 = k5_rotr32(a, 2) ^ k5_rotr32(a, 13) ^ k5_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    ctx->h[0] += a;
    ctx->h[1] += b;
    ctx->h[2] += c;
    ctx->h[3] += d;
    ctx->h[4] += e;
    ctx->h[5] += f;
    ctx->h[6] += g;
    ctx->h[7] += h;
}

static void k5_sha256_init(k5_sha256_ctx *ctx)
{
    ctx->h[0] = 0x6a09e667u;
    ctx->h[1] = 0xbb67ae85u;
    ctx->h[2] = 0x3c6ef372u;
    ctx->h[3] = 0xa54ff53au;
    ctx->h[4] = 0x510e527fu;
    ctx->h[5] = 0x9b05688cu;
    ctx->h[6] = 0x1f83d9abu;
    ctx->h[7] = 0x5be0cd19u;
    ctx->total_len = 0;
    ctx->buf_len = 0;
}

static void k5_sha256_update(k5_sha256_ctx *ctx, const uint8_t *data, size_t len)
{
    if (!data || len == 0) return;
    ctx->total_len += (uint64_t)len;
    size_t off = 0;
    if (ctx->buf_len > 0) {
        size_t need = 64u - ctx->buf_len;
        size_t take = len < need ? len : need;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        off += take;
        if (ctx->buf_len == 64u) {
            k5_sha256_transform(ctx, ctx->buf);
            ctx->buf_len = 0;
        }
    }
    while (len - off >= 64u) {
        k5_sha256_transform(ctx, data + off);
        off += 64u;
    }
    if (off < len) {
        size_t rem = len - off;
        memcpy(ctx->buf, data + off, rem);
        ctx->buf_len = rem;
    }
}

static void k5_sha256_final(k5_sha256_ctx *ctx, uint8_t out[32])
{
    uint64_t bits = ctx->total_len * 8u;
    uint8_t pad = 0x80u;
    k5_sha256_update(ctx, &pad, 1);
    uint8_t zero = 0;
    while (ctx->buf_len != 56u) k5_sha256_update(ctx, &zero, 1);
    uint8_t len_be[8];
    for (int i = 0; i < 8; i++) len_be[7 - i] = (uint8_t)(bits >> (i * 8));
    /* update() changes total_len, but bits was captured before padding. */
    k5_sha256_update(ctx, len_be, 8);
    for (int i = 0; i < 8; i++) {
        out[i * 4] = (uint8_t)(ctx->h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(ctx->h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(ctx->h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)ctx->h[i];
    }
}

bool rs_k5_sha256_hex(const uint8_t *data, size_t len,
                      char out[RS_K5_SHA256_HEX_LEN + 1u])
{
    static const char hex[] = "0123456789abcdef";
    if (!out || (len > 0 && !data)) return false;
    k5_sha256_ctx ctx;
    uint8_t digest[32];
    k5_sha256_init(&ctx);
    k5_sha256_update(&ctx, data, len);
    k5_sha256_final(&ctx, digest);
    for (size_t i = 0; i < 32; i++) {
        out[i * 2] = hex[(digest[i] >> 4) & 0x0f];
        out[i * 2 + 1] = hex[digest[i] & 0x0f];
    }
    out[64] = '\0';
    return true;
}

/* ------------------------------------------------------------------------- */
/* Row formatting, logging, and HTTP responses.                               */
/* ------------------------------------------------------------------------- */

const char *rs_k5_code_name(rs_k5_code code)
{
    switch (code) {
    case RS_K5_OK: return "OK";
    case RS_K5_ERR_REQUEST: return "FL-K5-REQUEST";
    case RS_K5_ERR_ORIGIN: return "FL-K5-ORIGIN";
    case RS_K5_ERR_PATH: return "FL-K5-PATH";
    case RS_K5_ERR_SIZE: return "FL-K5-SIZE";
    case RS_K5_ERR_HASH: return "FL-K5-HASH";
    case RS_K5_ERR_RNG: return "FL-K5-RNG";
    case RS_K5_ERR_REPLAY: return "FL-K5-REPLAY";
    case RS_K5_ERR_CAP: return "FL-K5-CAP";
    default: return "FL-K5-REQUEST";
    }
}

static const char *k5_utc(rs_k5_state *st, char buf[32])
{
    static const char fallback[] = "2026-12-29T00:00:00Z";
    if (st->cfg.utc_cb && st->cfg.utc_cb(st->cfg.utc_user, buf, 32)) {
        bool ok = buf[0] != '\0';
        for (size_t i = 0; ok && buf[i] != '\0'; i++) {
            char c = buf[i];
            bool good = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
                        (c >= 'A' && c <= 'Z') || c == ':' || c == '-' ||
                        c == '+' || c == '.' || c == 'T' || c == 'Z';
            if (!good) ok = false;
        }
        if (ok) return buf;
    }
    (void)k5_copy(buf, 32, fallback, sizeof(fallback) - 1);
    return buf;
}

static uint64_t k5_now_ms(rs_k5_state *st)
{
    if (!st->cfg.now_ms_cb) return 0;
    return st->cfg.now_ms_cb(st->cfg.now_user);
}

static bool k5_emit_line(rs_k5_state *st, const char *line)
{
    if (!st->cfg.log_cb) return false;
    return st->cfg.log_cb(st->cfg.log_user, line);
}

static bool k5_emit_refusal(rs_k5_state *st, const char *code,
                            const char *target_raw, size_t target_len,
                            const char *path)
{
    char utc[32];
    char target[RS_K5_MAX_TARGET];
    char line[1024];
    k5_sanitize_id(target_raw, target_len, target);
    bool with_path = path && k5_path_is_safe(path);
    int n;
    if (with_path) {
        n = snprintf(line, sizeof(line),
                     "{\"schema\":\"rs-k5-log/1\",\"utc\":\"%s\",\"event\":\"loader_refusal\","
                     "\"code\":\"%s\",\"target\":\"%s\",\"launched\":false,"
                     "\"token_issued\":false,\"path\":\"%s\"}",
                     k5_utc(st, utc), code, target, path);
    } else {
        n = snprintf(line, sizeof(line),
                     "{\"schema\":\"rs-k5-log/1\",\"utc\":\"%s\",\"event\":\"loader_refusal\","
                     "\"code\":\"%s\",\"target\":\"%s\",\"launched\":false,"
                     "\"token_issued\":false}",
                     k5_utc(st, utc), code, target);
    }
    if (n < 0 || (size_t)n >= sizeof(line)) return false;
    return k5_emit_line(st, line);
}

static bool k5_emit_replay(rs_k5_state *st, const char *token,
                           const char *target_raw, size_t target_len)
{
    char utc[32];
    char target[RS_K5_MAX_TARGET];
    char line[768];
    k5_sanitize_id(target_raw, target_len, target);
    if (!token || !k5_hex32_lower(token, k5_strlen(token))) return false;
    int n = snprintf(line, sizeof(line),
                     "{\"schema\":\"rs-k5-log/1\",\"utc\":\"%s\","
                     "\"event\":\"loader_replay_refusal\",\"token\":\"%s\","
                     "\"code\":\"FL-K5-REPLAY\",\"target\":\"%s\","
                     "\"launched\":false,\"replay_refused\":true}",
                     k5_utc(st, utc), token, target);
    if (n < 0 || (size_t)n >= sizeof(line)) return false;
    return k5_emit_line(st, line);
}

static bool k5_emit_launch_row(rs_k5_state *st, const char *event,
                               const rs_k5_result_record *rec)
{
    char utc[32];
    char line[1024];
    int n = snprintf(line, sizeof(line),
                     "{\"schema\":\"rs-k5-log/1\",\"utc\":\"%s\",\"event\":\"%s\","
                     "\"token\":\"%s\",\"target\":\"%s\",\"sha256\":\"%s\","
                     "\"size\":%u,\"pid\":%d,\"start_marker\":\"%s\","
                     "\"path\":\"%s\"}",
                     k5_utc(st, utc), event, rec->token, rec->target,
                     rec->sha256_hex, (unsigned)rec->size, (int)rec->pid,
                     rec->start_marker, rec->path);
    if (n < 0 || (size_t)n >= sizeof(line)) return false;
    return k5_emit_line(st, line);
}

static bool k5_write_response(int status, const char *reason, const char *body,
                              const char *cache_control, char *response,
                              size_t response_cap, size_t *response_len)
{
    char head[256];
    int hn = snprintf(head, sizeof(head),
                      "HTTP/1.1 %d %s\r\n"
                      "Content-Type: text/html; charset=utf-8\r\n"
                      "Cache-Control: %s\r\n"
                      "X-Content-Type-Options: nosniff\r\n"
                      "Connection: close\r\n"
                      "Content-Length: %zu\r\n\r\n",
                      status, reason, cache_control, k5_strlen(body));
    if (hn < 0 || (size_t)hn >= sizeof(head)) return false;
    size_t total = (size_t)hn + k5_strlen(body);
    if (!response || total >= response_cap) return false;
    memcpy(response, head, (size_t)hn);
    memcpy(response + hn, body, k5_strlen(body));
    response[total] = '\0';
    if (response_len) *response_len = total;
    return true;
}

static bool k5_respond_error(rs_k5_code code, char *response,
                             size_t response_cap, size_t *response_len)
{
    char body[768];
    int n = snprintf(body, sizeof(body),
                     "<!doctype html><html><body><h1>K5 REFUSED</h1>"
                     "<pre id=\"k5-error\">{\"schema\":\"rs-k5-error/1\","
                     "\"ok\":false,\"code\":\"%s\"}</pre></body></html>",
                     rs_k5_code_name(code));
    if (n < 0 || (size_t)n >= sizeof(body)) return false;
    return k5_write_response(403, "Forbidden", body, "no-store", response,
                             response_cap, response_len);
}

static bool k5_respond_confirm(const rs_k5_pending_token *pend, char *response,
                               size_t response_cap, size_t *response_len)
{
    char body[1024];
    int n = snprintf(body, sizeof(body),
                     "<!doctype html><html><body><h1>K5 CONFIRM</h1>"
                     "<p>Verified manifest entry; confirm once.</p>"
                     "<pre id=\"k5-confirm-info\">target=%s sha256=%s size=%u</pre>"
                     "<a id=\"k5-confirm\" href=\"%s/k5/commit?action=commit&amp;token=%s\">"
                     "Confirm launch</a></body></html>",
                     pend->target, pend->sha256_hex, (unsigned)pend->size,
                     RS_K5_LOADER_ORIGIN, pend->token);
    if (n < 0 || (size_t)n >= sizeof(body)) return false;
    return k5_write_response(200, "OK", body, "no-store, max-age=0", response,
                             response_cap, response_len);
}

static bool k5_respond_result(const rs_k5_result_record *rec, bool replay_refused,
                              char *response, size_t response_cap,
                              size_t *response_len)
{
    char body[1280];
    const char *heading = replay_refused ? "RS LOADER REPLAY REFUSED" : "RS LOADER OK";
    int n = snprintf(body, sizeof(body),
                     "<!doctype html><html><body><h1>%s</h1>"
                     "<pre id=\"k5-result\">{\"schema\":\"rs-k5-result/1\","
                     "\"status\":\"RS LOADER OK\",\"token\":\"%s\","
                     "\"target\":\"%s\",\"path\":\"%s\",\"sha256\":\"%s\","
                     "\"size\":%u,\"pid\":%d,\"start_marker\":\"%s\","
                     "\"replay_refused\":%s}</pre></body></html>",
                     heading, rec->token, rec->target, rec->path, rec->sha256_hex,
                     (unsigned)rec->size, (int)rec->pid, rec->start_marker,
                     replay_refused ? "true" : "false");
    if (n < 0 || (size_t)n >= sizeof(body)) return false;
    if (replay_refused) {
        return k5_write_response(403, "Forbidden", body, "no-store", response,
                                 response_cap, response_len);
    }
    return k5_write_response(200, "OK", body, "no-store", response,
                             response_cap, response_len);
}

static rs_k5_code k5_refuse(rs_k5_state *st, rs_k5_code code,
                            const char *log_code, const char *target,
                            size_t target_len, const char *path,
                            char *response, size_t response_cap,
                            size_t *response_len)
{
    bool logged = k5_emit_refusal(st, log_code, target, target_len, path);
    if (!k5_respond_error(code, response, response_cap, response_len)) {
        return RS_K5_ERR_ARG;
    }
    return logged ? code : RS_K5_ERR_LOG;
}

/* ------------------------------------------------------------------------- */
/* Request parsing.                                                           */
/* ------------------------------------------------------------------------- */

typedef struct k5_header {
    const char *name;
    size_t name_len;
    const char *value;
    size_t value_len;
} k5_header;

typedef struct k5_parsed_request {
    char *buf;
    char method[8];
    char path[32];
    const char *query;
    size_t query_len;
    bool has_query;
    k5_header headers[24];
    size_t header_count;
} k5_parsed_request;

typedef struct k5_query {
    const char *key[6];
    size_t key_len[6];
    const char *val[6];
    size_t val_len[6];
    size_t count;
} k5_query;

static int k5_header_count(const k5_parsed_request *pr, const char *name)
{
    int count = 0;
    size_t nlen = k5_strlen(name);
    for (size_t i = 0; i < pr->header_count; i++) {
        if (pr->headers[i].name_len == nlen &&
            k5_ci_eq_n(pr->headers[i].name, pr->headers[i].name_len, name)) {
            count++;
        }
    }
    return count;
}

static const k5_header *k5_header_unique(const k5_parsed_request *pr, const char *name)
{
    const k5_header *found = NULL;
    size_t nlen = k5_strlen(name);
    for (size_t i = 0; i < pr->header_count; i++) {
        if (pr->headers[i].name_len == nlen &&
            k5_ci_eq_n(pr->headers[i].name, pr->headers[i].name_len, name)) {
            if (found) return NULL; /* duplicate: ambiguous */
            found = &pr->headers[i];
        }
    }
    return found;
}

static bool k5_parse_request(const char *request, size_t request_len,
                             char buf[RS_K5_MAX_REQUEST_BYTES + 1u],
                             k5_parsed_request *pr)
{
    if (!request || request_len == 0 || request_len > RS_K5_MAX_REQUEST_BYTES ||
        k5_has_nul(request, request_len)) {
        return false;
    }
    memcpy(buf, request, request_len);
    buf[request_len] = '\0';
    memset(pr, 0, sizeof(*pr));
    pr->buf = buf;

    size_t header_end = (size_t)-1;
    for (size_t i = 0; i + 3u < request_len; i++) {
        if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' &&
            buf[i + 3] == '\n') {
            header_end = i;
            break;
        }
    }
    if (header_end == (size_t)-1) return false;

    /* Request line: METHOD SP request-target SP HTTP/1.1 */
    const char *line_end = NULL;
    for (size_t i = 0; i + 1u < header_end + 2u; i++) {
        if (buf[i] == '\r' && buf[i + 1] == '\n') {
            line_end = buf + i;
            break;
        }
    }
    if (!line_end) return false;
    size_t line_len = (size_t)(line_end - buf);
    const char *sp1 = memchr(buf, ' ', line_len);
    if (!sp1) return false;
    size_t method_len = (size_t)(sp1 - buf);
    if (method_len == 0 || method_len >= sizeof(pr->method)) return false;
    memcpy(pr->method, buf, method_len);
    pr->method[method_len] = '\0';
    const char *target = sp1 + 1;
    const char *sp2 = memchr(target, ' ', (size_t)(line_end - target));
    if (!sp2) return false;
    size_t target_len = (size_t)(sp2 - target);
    if (target_len == 0) return false;
    const char *ver = sp2 + 1;
    size_t ver_len = (size_t)(line_end - ver);
    if (!k5_str_eq_n(ver, ver_len, "HTTP/1.1")) return false;
    if (memchr(target, ' ', target_len) != NULL) return false;

    const char *qmark = memchr(target, '?', target_len);
    size_t path_len = qmark ? (size_t)(qmark - target) : target_len;
    if (path_len == 0 || path_len >= sizeof(pr->path)) return false;
    memcpy(pr->path, target, path_len);
    pr->path[path_len] = '\0';
    if (qmark) {
        pr->has_query = true;
        pr->query = qmark + 1;
        pr->query_len = target_len - path_len - 1u;
    }

    /* Headers. */
    const char *p = line_end + 2;
    const char *limit = buf + header_end;
    while (p < limit) {
        const char *eol = p;
        while (eol < limit && !(eol[0] == '\r' && eol[1] == '\n')) eol++;
        size_t hlen = (size_t)(eol - p);
        if (hlen == 0) return false;
        const char *colon = memchr(p, ':', hlen);
        if (!colon || colon == p) return false;
        if (pr->header_count >= 24) return false;
        size_t nlen = (size_t)(colon - p);
        for (size_t i = 0; i < nlen; i++) {
            unsigned char c = (unsigned char)p[i];
            if (c <= 0x20 || c >= 0x7f || c == ':') return false;
        }
        const char *v = colon + 1;
        const char *vend = p + hlen;
        while (v < vend && (*v == ' ' || *v == '\t')) v++;
        while (vend > v && (vend[-1] == ' ' || vend[-1] == '\t')) vend--;
        pr->headers[pr->header_count].name = p;
        pr->headers[pr->header_count].name_len = nlen;
        pr->headers[pr->header_count].value = v;
        pr->headers[pr->header_count].value_len = (size_t)(vend - v);
        pr->header_count++;
        if (eol >= limit) break;
        p = eol + 2;
    }
    return true;
}

static bool k5_parse_query(const k5_parsed_request *pr, k5_query *q)
{
    memset(q, 0, sizeof(*q));
    if (!pr->has_query || pr->query_len == 0 ||
        pr->query_len > 512u) return false;
    const char *p = pr->query;
    const char *end = pr->query + pr->query_len;
    while (p < end) {
        const char *amp = memchr(p, '&', (size_t)(end - p));
        const char *seg_end = amp ? amp : end;
        size_t seg_len = (size_t)(seg_end - p);
        if (seg_len == 0) return false;
        const char *eq = memchr(p, '=', seg_len);
        if (!eq) return false;
        size_t klen = (size_t)(eq - p);
        size_t vlen = seg_len - klen - 1u;
        if (klen == 0) return false;
        for (size_t i = 0; i < seg_len; i++) {
            unsigned char c = (unsigned char)p[i];
            if (c <= 0x20 || c >= 0x7f) return false;
        }
        if (q->count >= 6u) return false;
        for (size_t i = 0; i < q->count; i++) {
            if (q->key_len[i] == klen && memcmp(q->key[i], p, klen) == 0) {
                return false; /* duplicate query key */
            }
        }
        q->key[q->count] = p;
        q->key_len[q->count] = klen;
        q->val[q->count] = eq + 1;
        q->val_len[q->count] = vlen;
        q->count++;
        if (!amp) break;
        p = amp + 1;
    }
    return q->count > 0;
}

static bool k5_query_get(const k5_query *q, const char *key,
                         const char **val, size_t *vlen)
{
    size_t klen = k5_strlen(key);
    for (size_t i = 0; i < q->count; i++) {
        if (q->key_len[i] == klen && memcmp(q->key[i], key, klen) == 0) {
            if (val) *val = q->val[i];
            if (vlen) *vlen = q->val_len[i];
            return true;
        }
    }
    return false;
}

/* ------------------------------------------------------------------------- */
/* Manifest/file verification and token/entropy helpers.                      */
/* ------------------------------------------------------------------------- */

static const rs_k5_manifest_entry *k5_find_entry(const rs_k5_state *st,
                                                 const char *target,
                                                 size_t target_len)
{
    if (!k5_is_safe_id(target, target_len)) return NULL;
    for (size_t i = 0; i < st->manifest_count; i++) {
        if (k5_str_eq_n(target, target_len, st->manifest[i].id)) {
            return &st->manifest[i];
        }
    }
    return NULL;
}

static rs_k5_code k5_verify_file(rs_k5_state *st,
                                 const rs_k5_manifest_entry *entry)
{
    if (!entry || !k5_path_is_safe(entry->path)) return RS_K5_ERR_PATH;
    if (entry->size == 0) return RS_K5_ERR_SIZE;
    if (!st->cfg.file_cb) return RS_K5_ERR_PATH;
    const uint8_t *data = NULL;
    size_t size = 0;
    if (!st->cfg.file_cb(st->cfg.file_user, entry->path, &data, &size) ||
        (size > 0 && !data)) {
        return RS_K5_ERR_PATH;
    }
    if (size != (size_t)entry->size) return RS_K5_ERR_SIZE;
    char actual[RS_K5_SHA256_HEX_LEN + 1u];
    if (!rs_k5_sha256_hex(data, size, actual)) return RS_K5_ERR_HASH;
    if (!k5_str_eq_n(actual, RS_K5_SHA256_HEX_LEN, entry->sha256_hex)) {
        return RS_K5_ERR_HASH;
    }
    return RS_K5_OK;
}

static bool k5_hex32_lower(const char *s, size_t len)
{
    if (!s || len != RS_K5_TOKEN_HEX_LEN) return false;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

static bool k5_fill_hex32(rs_k5_state *st, uint8_t bytes[16],
                          char hex[RS_K5_TOKEN_HEX_LEN + 1u])
{
    static const char digits[] = "0123456789abcdef";
    if (!st->cfg.entropy_cb) return false;
    memset(bytes, 0, 16);
    if (!st->cfg.entropy_cb(st->cfg.entropy_user, bytes, 16)) return false;
    bool nonzero = false;
    for (size_t i = 0; i < 16; i++) {
        if (bytes[i] != 0) nonzero = true;
        hex[i * 2] = digits[(bytes[i] >> 4) & 0x0f];
        hex[i * 2 + 1] = digits[bytes[i] & 0x0f];
    }
    hex[32] = '\0';
    return nonzero;
}

/* ------------------------------------------------------------------------- */
/* Begin and Commit handlers.                                                 */
/* ------------------------------------------------------------------------- */

static rs_k5_code k5_handle_begin(rs_k5_state *st, const k5_parsed_request *pr,
                                  const k5_query *q, char *response,
                                  size_t response_cap, size_t *response_len)
{
    const char *target = NULL;
    size_t target_len = 0;
    const char *action = NULL;
    size_t action_len = 0;
    if (!k5_query_get(q, "action", &action, &action_len) ||
        !k5_str_eq_n(action, action_len, "load") ||
        !k5_query_get(q, "target", &target, &target_len) || target_len == 0 ||
        q->count != 2u) {
        return k5_refuse(st, RS_K5_ERR_REQUEST, "FL-K5-REQUEST",
                         target ? target : "-", target ? target_len : 1u,
                         NULL, response, response_cap, response_len);
    }

    /* Begin origin: exact tile origin via Origin + Referer and same-site. */
    const k5_header *origin = k5_header_unique(pr, "Origin");
    const k5_header *referer = k5_header_unique(pr, "Referer");
    const k5_header *fetch_site = k5_header_unique(pr, "Sec-Fetch-Site");
    bool origin_ok = origin && k5_str_eq_n(origin->value, origin->value_len,
                                           RS_K5_TILE_ORIGIN);
    bool ref_ok = referer && k5_ref_is_tile(referer->value, referer->value_len);
    bool site_ok = fetch_site &&
                   k5_str_eq_n(fetch_site->value, fetch_site->value_len, "same-site");
    if (!origin_ok || !ref_ok || !site_ok) {
        return k5_refuse(st, RS_K5_ERR_ORIGIN, "FL-K5-ORIGIN", target,
                         target_len, NULL, response, response_cap, response_len);
    }

    if (st->launch_state != RS_K5_LAUNCH_IDLE || st->boot_failed ||
        st->launch_count != 0u) {
        return k5_refuse(st, RS_K5_ERR_CAP, "FL-K5-CAP", target, target_len,
                         NULL, response, response_cap, response_len);
    }

    const rs_k5_manifest_entry *entry = k5_find_entry(st, target, target_len);
    if (!entry) {
        return k5_refuse(st, RS_K5_ERR_PATH, "FL-K5-PATH", target, target_len,
                         NULL, response, response_cap, response_len);
    }
    rs_k5_code vc = k5_verify_file(st, entry);
    if (vc != RS_K5_OK) {
        return k5_refuse(st, vc, rs_k5_code_name(vc), target, target_len,
                         entry->path, response, response_cap, response_len);
    }

    /* Fresh 128-bit server token from loader OS entropy while IDLE. */
    uint8_t token_bytes[16];
    char token_hex[RS_K5_TOKEN_HEX_LEN + 1u];
    if (!k5_fill_hex32(st, token_bytes, token_hex)) {
        memset(&st->pending, 0, sizeof(st->pending));
        return k5_refuse(st, RS_K5_ERR_RNG, "FL-K5-RNG", target, target_len,
                         entry->path, response, response_cap, response_len);
    }
    memset(&st->pending, 0, sizeof(st->pending));
    st->pending.valid = true;
    st->pending.consumed = false;
    (void)k5_copy(st->pending.token, sizeof(st->pending.token), token_hex,
                  RS_K5_TOKEN_HEX_LEN);
    (void)k5_copy(st->pending.target, sizeof(st->pending.target), entry->id,
                  k5_strlen(entry->id));
    (void)k5_copy(st->pending.path, sizeof(st->pending.path), entry->path,
                  k5_strlen(entry->path));
    (void)k5_copy(st->pending.sha256_hex, sizeof(st->pending.sha256_hex),
                  entry->sha256_hex, RS_K5_SHA256_HEX_LEN);
    st->pending.size = entry->size;
    st->pending.issued_ms = k5_now_ms(st);
    (void)k5_copy(st->last_target, sizeof(st->last_target), entry->id,
                  k5_strlen(entry->id));
    (void)k5_copy(st->last_token, sizeof(st->last_token), token_hex,
                  RS_K5_TOKEN_HEX_LEN);

    if (!k5_respond_confirm(&st->pending, response, response_cap, response_len)) {
        return RS_K5_ERR_ARG;
    }
    return RS_K5_OK;
}

static rs_k5_code k5_handle_commit(rs_k5_state *st, const k5_parsed_request *pr,
                                   const k5_query *q, char *response,
                                   size_t response_cap, size_t *response_len)
{
    const char *action = NULL;
    size_t action_len = 0;
    const char *token = NULL;
    size_t token_len = 0;
    if (!k5_query_get(q, "action", &action, &action_len) ||
        !k5_str_eq_n(action, action_len, "commit") || q->count > 2u) {
        return k5_refuse(st, RS_K5_ERR_REQUEST, "FL-K5-REQUEST",
                         st->last_target, k5_strlen(st->last_target),
                         NULL, response, response_cap, response_len);
    }
    bool has_token = k5_query_get(q, "token", &token, &token_len);
    if (!has_token && q->count != 1u) {
        return k5_refuse(st, RS_K5_ERR_REQUEST, "FL-K5-REQUEST",
                         st->last_target, k5_strlen(st->last_target), NULL,
                         response, response_cap, response_len);
    }

    /* Commit origin: loader-begin Referer, same-origin; optional Origin must
     * equal the loader origin.  Check this before touching token state. */
    const k5_header *referer = k5_header_unique(pr, "Referer");
    const k5_header *fetch_site = k5_header_unique(pr, "Sec-Fetch-Site");
    int origin_count = k5_header_count(pr, "Origin");
    const k5_header *origin = k5_header_unique(pr, "Origin");
    bool ref_ok = referer &&
                  k5_ref_is_loader_begin(referer->value, referer->value_len);
    bool site_ok = fetch_site &&
                   k5_str_eq_n(fetch_site->value, fetch_site->value_len, "same-origin");
    bool origin_ok = true;
    if (origin_count > 1) {
        origin_ok = false;
    } else if (origin_count == 1) {
        origin_ok = origin &&
                    k5_str_eq_n(origin->value, origin->value_len, RS_K5_LOADER_ORIGIN);
    }
    if (!ref_ok || !site_ok || !origin_ok) {
        return k5_refuse(st, RS_K5_ERR_ORIGIN, "FL-K5-ORIGIN", st->last_target,
                         k5_strlen(st->last_target), NULL, response,
                         response_cap, response_len);
    }

    /* Missing or malformed token has no valid token string to log as a
     * replay row, so it is refused as a request; the return code still uses
     * the replay error path.  Unknown/expired/consumed 32-hex tokens are
     * logged as loader_replay_refusal FL-K5-REPLAY below. */
    if (!has_token || token_len != RS_K5_TOKEN_HEX_LEN) {
        (void)k5_emit_refusal(st, "FL-K5-REQUEST", st->last_target,
                              k5_strlen(st->last_target), NULL);
        (void)k5_respond_error(RS_K5_ERR_REPLAY, response, response_cap,
                               response_len);
        return RS_K5_ERR_REPLAY;
    }
    char token_buf[RS_K5_TOKEN_HEX_LEN + 1u];
    if (!k5_copy(token_buf, sizeof(token_buf), token, token_len) ||
        !k5_hex32_lower(token_buf, token_len)) {
        (void)k5_emit_refusal(st, "FL-K5-REQUEST", st->last_target,
                              k5_strlen(st->last_target), NULL);
        (void)k5_respond_error(RS_K5_ERR_REPLAY, response, response_cap,
                               response_len);
        return RS_K5_ERR_REPLAY;
    }

    /* Replay of the consumed launched token: refuse and record it; never
     * launch again.  This is checked before CAP so the replay row is logged. */
    if (st->result.valid &&
        k5_str_eq_n(token_buf, RS_K5_TOKEN_HEX_LEN, st->result.token)) {
        bool logged = k5_emit_replay(st, token_buf, st->result.target,
                                     k5_strlen(st->result.target));
        st->replay_refused = true;
        st->result.replay_refused = true;
        if (!k5_respond_result(&st->result, true, response, response_cap,
                               response_len)) {
            return RS_K5_ERR_ARG;
        }
        return logged ? RS_K5_ERR_REPLAY : RS_K5_ERR_LOG;
    }
    if (st->pending.valid && st->pending.consumed &&
        k5_str_eq_n(token_buf, RS_K5_TOKEN_HEX_LEN, st->pending.token)) {
        bool logged = k5_emit_replay(st, token_buf, st->pending.target,
                                     k5_strlen(st->pending.target));
        st->replay_refused = true;
        if (st->result.valid) st->result.replay_refused = true;
        (void)k5_respond_error(RS_K5_ERR_REPLAY, response, response_cap,
                               response_len);
        return logged ? RS_K5_ERR_REPLAY : RS_K5_ERR_LOG;
    }

    if (st->launch_state != RS_K5_LAUNCH_IDLE || st->boot_failed ||
        st->launch_count != 0u) {
        return k5_refuse(st, RS_K5_ERR_CAP, "FL-K5-CAP", st->last_target,
                         k5_strlen(st->last_target), NULL, response,
                         response_cap, response_len);
    }

    if (!st->pending.valid ||
        !k5_str_eq_n(token_buf, RS_K5_TOKEN_HEX_LEN, st->pending.token)) {
        bool logged = k5_emit_replay(st, token_buf, st->last_target,
                                     k5_strlen(st->last_target));
        (void)k5_respond_error(RS_K5_ERR_REPLAY, response, response_cap,
                               response_len);
        return logged ? RS_K5_ERR_REPLAY : RS_K5_ERR_LOG;
    }

    /* Expired pending token: refuse FL-K5-REPLAY (never launch). */
    uint64_t now = k5_now_ms(st);
    if (now < st->pending.issued_ms ||
        now - st->pending.issued_ms > (uint64_t)st->ttl_ms) {
        st->pending.consumed = true;
        bool logged = k5_emit_replay(st, token_buf, st->pending.target,
                                     k5_strlen(st->pending.target));
        (void)k5_respond_error(RS_K5_ERR_REPLAY, response, response_cap,
                               response_len);
        return logged ? RS_K5_ERR_REPLAY : RS_K5_ERR_LOG;
    }

    /* Atomically consume before any re-check/launch. */
    st->pending.consumed = true;
    (void)k5_copy(st->last_token, sizeof(st->last_token), token_buf,
                  RS_K5_TOKEN_HEX_LEN);
    (void)k5_copy(st->last_target, sizeof(st->last_target), st->pending.target,
                  k5_strlen(st->pending.target));

    const rs_k5_manifest_entry *entry =
        k5_find_entry(st, st->pending.target, k5_strlen(st->pending.target));
    if (!entry) {
        st->boot_failed = true;
        return k5_refuse(st, RS_K5_ERR_PATH, "FL-K5-PATH", st->pending.target,
                         k5_strlen(st->pending.target), NULL, response,
                         response_cap, response_len);
    }
    rs_k5_code vc = k5_verify_file(st, entry);
    if (vc != RS_K5_OK) {
        st->boot_failed = true;
        return k5_refuse(st, vc, rs_k5_code_name(vc), st->pending.target,
                         k5_strlen(st->pending.target), entry->path, response,
                         response_cap, response_len);
    }
    if (k5_strlen(entry->id) != k5_strlen(st->pending.target) ||
        !k5_str_eq_n(entry->id, k5_strlen(entry->id), st->pending.target) ||
        !k5_str_eq_n(entry->sha256_hex, RS_K5_SHA256_HEX_LEN,
                     st->pending.sha256_hex) ||
        entry->size != st->pending.size) {
        st->boot_failed = true;
        return k5_refuse(st, RS_K5_ERR_HASH, "FL-K5-HASH", st->pending.target,
                         k5_strlen(st->pending.target), entry->path, response,
                         response_cap, response_len);
    }

    uint8_t marker_bytes[16];
    char marker_hex[RS_K5_TOKEN_HEX_LEN + 1u];
    if (!k5_fill_hex32(st, marker_bytes, marker_hex)) {
        st->boot_failed = true;
        return k5_refuse(st, RS_K5_ERR_RNG, "FL-K5-RNG", st->pending.target,
                         k5_strlen(st->pending.target), entry->path, response,
                         response_cap, response_len);
    }

    rs_k5_result_record rec;
    memset(&rec, 0, sizeof(rec));
    rec.valid = true;
    (void)k5_copy(rec.token, sizeof(rec.token), st->pending.token,
                  RS_K5_TOKEN_HEX_LEN);
    (void)k5_copy(rec.target, sizeof(rec.target), entry->id, k5_strlen(entry->id));
    (void)k5_copy(rec.path, sizeof(rec.path), entry->path, k5_strlen(entry->path));
    (void)k5_copy(rec.sha256_hex, sizeof(rec.sha256_hex), entry->sha256_hex,
                  RS_K5_SHA256_HEX_LEN);
    rec.size = entry->size;
    (void)k5_copy(rec.start_marker, sizeof(rec.start_marker), marker_hex,
                  RS_K5_TOKEN_HEX_LEN);
    rec.replay_refused = false;
    rec.pid = 0;

    rs_k5_launch_request lr;
    memset(&lr, 0, sizeof(lr));
    lr.path = rec.path;
    lr.target = rec.target;
    lr.sha256_hex = rec.sha256_hex;
    lr.size = rec.size;
    lr.token = rec.token;
    lr.start_marker = rec.start_marker;
    lr.sys_exit = RS_K5_SYSCALL_EXIT;
    lr.sys_exit_arity = RS_K5_SYSCALL_EXIT_ARITY;
    lr.sys_fork = RS_K5_SYSCALL_FORK;
    lr.sys_fork_arity = RS_K5_SYSCALL_FORK_ARITY;
    lr.sys_execve = RS_K5_SYSCALL_EXECVE;
    lr.sys_execve_arity = RS_K5_SYSCALL_EXECVE_ARITY;
    lr.sys_wait4 = RS_K5_SYSCALL_WAIT4;
    lr.sys_wait4_arity = RS_K5_SYSCALL_WAIT4_ARITY;

    int32_t pid = 0;
    if (!st->cfg.launch_cb ||
        !st->cfg.launch_cb(st->cfg.launch_user, &lr, &pid) || pid <= 0) {
        st->boot_failed = true;
        (void)k5_respond_error(RS_K5_ERR_LAUNCH, response, response_cap,
                               response_len);
        return RS_K5_ERR_LAUNCH;
    }
    rec.pid = pid;
    st->result = rec;
    st->launch_state = RS_K5_LAUNCH_LAUNCHED;
    st->launch_count = 1u;

    bool logged = k5_emit_launch_row(st, "loader_launch", &st->result);
    if (logged) logged = k5_emit_launch_row(st, "payload_start", &st->result);
    if (!logged) {
        st->boot_failed = true;
    }
    if (!k5_respond_result(&st->result, false, response, response_cap,
                           response_len)) {
        st->boot_failed = true;
        return RS_K5_ERR_ARG;
    }
    return logged ? RS_K5_OK : RS_K5_ERR_LOG;
}

/* ------------------------------------------------------------------------- */
/* Init, public handler, and getters.                                         */
/* ------------------------------------------------------------------------- */

rs_k5_code rs_k5_init(rs_k5_state *state, const rs_k5_config *cfg)
{
    if (!state || !cfg) return RS_K5_ERR_ARG;
    memset(state, 0, sizeof(*state));
    if (!cfg->manifest || cfg->manifest_count == 0u ||
        cfg->manifest_count > RS_K5_MAX_MANIFEST_ENTRIES) {
        return RS_K5_ERR_ARG;
    }
    if (!cfg->file_cb || !cfg->entropy_cb || !cfg->launch_cb || !cfg->log_cb) {
        return RS_K5_ERR_ARG;
    }
    state->cfg = *cfg;
    state->manifest_count = cfg->manifest_count;
    for (size_t i = 0; i < cfg->manifest_count; i++) {
        const rs_k5_manifest_entry *src = &cfg->manifest[i];
        rs_k5_manifest_entry *dst = &state->manifest[i];
        size_t id_len = k5_strlen(src->id);
        size_t path_len = k5_strlen(src->path);
        size_t sha_len = k5_strlen(src->sha256_hex);
        if (!k5_is_safe_id(src->id, id_len)) return RS_K5_ERR_ARG;
        if (path_len == 0 || path_len >= sizeof(dst->path)) return RS_K5_ERR_ARG;
        if (sha_len != RS_K5_SHA256_HEX_LEN || !k5_is_hex_n(src->sha256_hex, sha_len)) {
            return RS_K5_ERR_ARG;
        }
        for (size_t j = 0; j < i; j++) {
            if (k5_str_eq_n(src->id, id_len, state->manifest[j].id)) {
                return RS_K5_ERR_ARG;
            }
        }
        (void)k5_copy(dst->id, sizeof(dst->id), src->id, id_len);
        (void)k5_copy(dst->path, sizeof(dst->path), src->path, path_len);
        dst->size = src->size;
        (void)k5_copy(dst->sha256_hex, sizeof(dst->sha256_hex), src->sha256_hex,
                      sha_len);
    }
    uint32_t ttl = cfg->token_ttl_ms;
    if (ttl == 0u) ttl = RS_K5_DEFAULT_TTL_MS;
    if (ttl > RS_K5_TTL_MAX_MS) ttl = RS_K5_TTL_MAX_MS;
    state->ttl_ms = ttl;
    state->boot_generation = cfg->boot_generation;
    state->launch_state = RS_K5_LAUNCH_IDLE;
    state->cfg.manifest = state->manifest;
    state->cfg.manifest_count = state->manifest_count;
    state->initialized = true;
    return RS_K5_OK;
}

rs_k5_code rs_k5_handle_request(rs_k5_state *state, const char *request,
                                size_t request_len, char *response,
                                size_t response_cap, size_t *response_len)
{
    if (response_len) *response_len = 0;
    if (!state || !state->initialized || !response ||
        response_cap < RS_K5_MIN_RESPONSE_BYTES) {
        return RS_K5_ERR_ARG;
    }
    response[0] = '\0';
    if (!request || response_cap == 0) return RS_K5_ERR_ARG;

    char req_buf[RS_K5_MAX_REQUEST_BYTES + 1u];
    k5_parsed_request pr;
    if (!k5_parse_request(request, request_len, req_buf, &pr)) {
        return k5_refuse(state, RS_K5_ERR_REQUEST, "FL-K5-REQUEST", "-", 1u,
                         NULL, response, response_cap, response_len);
    }

    k5_query q;
    bool query_ok = k5_parse_query(&pr, &q);
    const char *q_target = NULL;
    size_t q_target_len = 0;
    if (query_ok) {
        (void)k5_query_get(&q, "target", &q_target, &q_target_len);
    }
    const char *log_target = q_target ? q_target : state->last_target;
    size_t log_target_len = q_target ? q_target_len : k5_strlen(state->last_target);
    if (!log_target || log_target_len == 0) {
        log_target = "-";
        log_target_len = 1u;
    }

    if (!k5_str_eq_n(pr.method, k5_strlen(pr.method), "GET") ||
        !(k5_str_eq_n(pr.path, k5_strlen(pr.path), RS_K5_BEGIN_PATH) ||
          k5_str_eq_n(pr.path, k5_strlen(pr.path), RS_K5_COMMIT_PATH))) {
        return k5_refuse(state, RS_K5_ERR_REQUEST, "FL-K5-REQUEST", log_target,
                         log_target_len, NULL, response, response_cap,
                         response_len);
    }

    /* Loopback-only Host is mandatory and must be exact on both routes. */
    const k5_header *host = k5_header_unique(&pr, "Host");
    if (!host || !k5_str_eq_n(host->value, host->value_len, RS_K5_LOOPBACK_BIND)) {
        return k5_refuse(state, RS_K5_ERR_ORIGIN, "FL-K5-ORIGIN", log_target,
                         log_target_len, NULL, response, response_cap,
                         response_len);
    }

    if (!query_ok) {
        return k5_refuse(state, RS_K5_ERR_REQUEST, "FL-K5-REQUEST", log_target,
                         log_target_len, NULL, response, response_cap,
                         response_len);
    }

    bool is_begin = k5_str_eq_n(pr.path, k5_strlen(pr.path), RS_K5_BEGIN_PATH);
    if (is_begin) {
        return k5_handle_begin(state, &pr, &q, response, response_cap, response_len);
    }
    return k5_handle_commit(state, &pr, &q, response, response_cap, response_len);
}

const char *rs_k5_pending_token_hex(const rs_k5_state *state)
{
    if (!state || !state->pending.valid) return "";
    return state->pending.token;
}

const char *rs_k5_last_token_hex(const rs_k5_state *state)
{
    return state ? state->last_token : "";
}

const char *rs_k5_last_target(const rs_k5_state *state)
{
    return state ? state->last_target : "";
}

const char *rs_k5_last_sha256_hex(const rs_k5_state *state)
{
    return state && state->result.valid ? state->result.sha256_hex : "";
}

const char *rs_k5_last_start_marker_hex(const rs_k5_state *state)
{
    return state && state->result.valid ? state->result.start_marker : "";
}

uint32_t rs_k5_last_size(const rs_k5_state *state)
{
    return state && state->result.valid ? state->result.size : 0u;
}

int32_t rs_k5_last_pid(const rs_k5_state *state)
{
    return state && state->result.valid ? state->result.pid : 0;
}

bool rs_k5_is_launched(const rs_k5_state *state)
{
    return state && state->launch_state == RS_K5_LAUNCH_LAUNCHED;
}

bool rs_k5_replay_refused(const rs_k5_state *state)
{
    return state && state->replay_refused;
}

uint32_t rs_k5_launch_count(const rs_k5_state *state)
{
    return state ? state->launch_count : 0u;
}

uint32_t rs_k5_boot_generation(const rs_k5_state *state)
{
    return state ? state->boot_generation : 0u;
}
