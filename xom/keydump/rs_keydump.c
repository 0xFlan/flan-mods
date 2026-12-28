/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 RetailStack contributors
 *
 * rs_keydump.elf — build a plaintext ORGTAVIK key snapshot on the console from the
 * mounted GTA VI (PPSA01547) eboot.bin, using addresses listed in a small plan file.
 * Userland only, read-only on eboot.bin, no kernel calls, no process memory access.
 *
 * It writes the snapshot to a file (default mode 0600) and prints only lengths,
 * counts and SHA-256 digests.  Key, table and IV bytes are never printed.
 */
#include <fcntl.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef RS_KEYDUMP_STATE_DIR
#define RS_KEYDUMP_STATE_DIR "/data/rs"
#endif
#ifndef RS_KEYDUMP_PLAN_PATH
#define RS_KEYDUMP_PLAN_PATH RS_KEYDUMP_STATE_DIR "/key-plan.txt"
#endif
#ifndef RS_KEYDUMP_OUT_PATH
#define RS_KEYDUMP_OUT_PATH RS_KEYDUMP_STATE_DIR "/ORGTAVIK-PPSA01547-01003001.bin"
#endif
#ifndef RS_KEYDUMP_LOG_PATH
#define RS_KEYDUMP_LOG_PATH "/data/rs_keydump.log"
#endif
#ifndef RS_KEYDUMP_RESULT_PATH
#define RS_KEYDUMP_RESULT_PATH RS_KEYDUMP_STATE_DIR "/keydump-result.json"
#endif

#define RS_SELF_MAGIC 0xEEF51454u
#define RS_PREFIX_CAP 65536u
#define RS_CHUNK_CAP (256u * 1024u)
#define RS_BLOB_LEN 0x10F4u
#define RS_MAPS 16u
#define RS_MAP_LEN 256u
#define RS_INPUT_LEN (RS_MAPS * RS_MAP_LEN)
#define RS_ROUND_LEN (RS_MAPS * RS_MAP_LEN * 4u)
#define RS_TABLES_LEN (RS_INPUT_LEN + RS_ROUND_LEN)
#define RS_RECORD_LEN 24u
#define RS_MAX_RECORDS 64u
#define RS_MAX_KEYS 64u
#define RS_MAX_PHDRS 64u
#define RS_MAX_ENTRIES 64u
#define RS_STR_REGISTRY_ID 0x1000000E02000000ull
#define RS_MAGIC_INDEX 0x4E3B9B8Eu
#define RS_MAGIC_CONTENT 0x2718CE5Du
#define RS_MAGIC_STRING 0x5E864F50u
#define RS_SNAP_INDEX 0x4342u
#define RS_SNAP_CONTENT 0x5243u
#define RS_SNAP_STRING 0x5453u
#define RS_SNAP_BOOTSTRAP 0x4942u

typedef struct {
    int present;
    int is_self;
    int valid;
    uint64_t elf_off;
    uint16_t num_entries;
    uint64_t entry_props[RS_MAX_ENTRIES];
    uint64_t entry_off[RS_MAX_ENTRIES];
    uint64_t entry_stored[RS_MAX_ENTRIES];
    uint64_t entry_unpacked[RS_MAX_ENTRIES];
    uint16_t phnum;
    uint32_t ph_type[RS_MAX_PHDRS];
    uint64_t ph_vaddr[RS_MAX_PHDRS];
    uint64_t ph_filesz[RS_MAX_PHDRS];
    int64_t actual_size;
} rs_image;

typedef struct {
    char eboot_path[512];
    char out_path[512];
    uint64_t index_tables_va;
    uint64_t content_tables_va;
    uint64_t string_tables_va;
    uint64_t bootstrap_iv_va;
    uint64_t string_iv_va;
    uint64_t registry_va;
    uint64_t registry_blobs_va;
    uint64_t bootstrap_registry_id;
    uint32_t records;
} rs_plan;

typedef struct {
    uint64_t id;
    uint64_t va;
    uint8_t *blob;
} rs_key;

typedef struct {
    rs_key keys[RS_MAX_KEYS];
    uint32_t count;
} rs_key_list;

typedef struct {
    uint32_t h[8];
    uint64_t bits;
    uint8_t buf[64];
    size_t buf_len;
} sha256_ctx;

typedef struct {
    FILE *f;
    sha256_ctx sha;
    uint64_t bytes;
} snap_writer;

static FILE *g_log;
static rs_image g_img;

static const uint32_t SHA_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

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

static uint16_t rd16(const uint8_t *p)
{
    uint16_t v;

    memcpy(&v, p, sizeof v);
    return v;
}

static uint32_t rd32(const uint8_t *p)
{
    uint32_t v;

    memcpy(&v, p, sizeof v);
    return v;
}

static uint64_t rd64(const uint8_t *p)
{
    uint64_t v;

    memcpy(&v, p, sizeof v);
    return v;
}

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint32_t rotr(uint32_t x, uint32_t n)
{
    return (x >> n) | (x << (32u - n));
}

static void sha256_block(sha256_ctx *c, const uint8_t *p)
{
    uint32_t w[64];
    uint32_t a, b, cc, d, e, f, g, h;
    uint32_t i;

    for (i = 0; i < 16u; i++) {
        w[i] = be32(p + (size_t)i * 4u);
    }
    for (i = 16u; i < 64u; i++) {
        uint32_t s0 = rotr(w[i - 15u], 7u) ^ rotr(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
        uint32_t s1 = rotr(w[i - 2u], 17u) ^ rotr(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }
    a = c->h[0];
    b = c->h[1];
    cc = c->h[2];
    d = c->h[3];
    e = c->h[4];
    f = c->h[5];
    g = c->h[6];
    h = c->h[7];
    for (i = 0; i < 64u; i++) {
        uint32_t s1 = rotr(e, 6u) ^ rotr(e, 11u) ^ rotr(e, 25u);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + s1 + ch + SHA_K[i] + w[i];
        uint32_t s0 = rotr(a, 2u) ^ rotr(a, 13u) ^ rotr(a, 22u);
        uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2 = s0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = cc;
        cc = b;
        b = a;
        a = t1 + t2;
    }
    c->h[0] += a;
    c->h[1] += b;
    c->h[2] += cc;
    c->h[3] += d;
    c->h[4] += e;
    c->h[5] += f;
    c->h[6] += g;
    c->h[7] += h;
}

static void sha256_init(sha256_ctx *c)
{
    c->h[0] = 0x6a09e667u;
    c->h[1] = 0xbb67ae85u;
    c->h[2] = 0x3c6ef372u;
    c->h[3] = 0xa54ff53au;
    c->h[4] = 0x510e527fu;
    c->h[5] = 0x9b05688cu;
    c->h[6] = 0x1f83d9abu;
    c->h[7] = 0x5be0cd19u;
    c->bits = 0;
    c->buf_len = 0;
}

static void sha256_update(sha256_ctx *c, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;

    c->bits += (uint64_t)len * 8u;
    while (len > 0) {
        size_t take = 64u - c->buf_len;
        if (take > len) {
            take = len;
        }
        memcpy(c->buf + c->buf_len, p, take);
        c->buf_len += take;
        p += take;
        len -= take;
        if (c->buf_len == 64u) {
            sha256_block(c, c->buf);
            c->buf_len = 0;
        }
    }
}

static void sha256_final(sha256_ctx *c, uint8_t out[32])
{
    uint64_t bits = c->bits;
    uint32_t i;

    c->buf[c->buf_len++] = 0x80u;
    if (c->buf_len > 56u) {
        while (c->buf_len < 64u) {
            c->buf[c->buf_len++] = 0;
        }
        sha256_block(c, c->buf);
        c->buf_len = 0;
    }
    while (c->buf_len < 56u) {
        c->buf[c->buf_len++] = 0;
    }
    for (i = 0; i < 8u; i++) {
        c->buf[56u + (size_t)i] = (uint8_t)(bits >> (56u - i * 8u));
    }
    sha256_block(c, c->buf);
    for (i = 0; i < 8u; i++) {
        out[i * 4u + 0u] = (uint8_t)(c->h[i] >> 24);
        out[i * 4u + 1u] = (uint8_t)(c->h[i] >> 16);
        out[i * 4u + 2u] = (uint8_t)(c->h[i] >> 8);
        out[i * 4u + 3u] = (uint8_t)c->h[i];
    }
}

static void hex32(const uint8_t digest[32], char out[65])
{
    static const char hexd[] = "0123456789abcdef";
    uint32_t i;

    for (i = 0; i < 32u; i++) {
        out[i * 2u] = hexd[digest[i] >> 4];
        out[i * 2u + 1u] = hexd[digest[i] & 0x0Fu];
    }
    out[64] = 0;
}

static int read_at(int fd, uint64_t off, uint8_t *buf, size_t len)
{
    off_t got = lseek(fd, (off_t)off, SEEK_SET);
    size_t done = 0;

    if (got < 0 || (uint64_t)got != off) {
        return -1;
    }
    while (done < len) {
        ssize_t n = read(fd, buf + done, len - done);
        if (n < 0) {
            return -1;
        }
        if (n == 0) {
            break;
        }
        done += (size_t)n;
    }
    return done == len ? 0 : -1;
}

static int parse_image_header(const uint8_t *prefix, size_t got, int64_t actual)
{
    uint64_t elf;
    uint64_t phoff;
    uint16_t phentsize;
    uint16_t phnum;
    uint64_t ph_bytes;
    uint64_t i;

    memset(&g_img, 0, sizeof g_img);
    g_img.actual_size = actual;
    if (got < 32u || rd32(prefix) != RS_SELF_MAGIC) {
        return -1;
    }
    g_img.is_self = 1;
    g_img.num_entries = rd16(prefix + 24);
    if (g_img.num_entries == 0u || g_img.num_entries > RS_MAX_ENTRIES) {
        return -1;
    }
    elf = 32u + 32u * (uint64_t)g_img.num_entries;
    if (elf + 64u > got) {
        return -1;
    }
    if (memcmp(prefix + elf, "\x7f" "ELF", 4) != 0 || prefix[elf + 4u] != 2u || prefix[elf + 5u] != 1u) {
        return -1;
    }
    g_img.elf_off = elf;
    for (i = 0; i < g_img.num_entries; i++) {
        const uint8_t *e = prefix + 32u + (size_t)i * 32u;
        g_img.entry_props[i] = rd64(e);
        g_img.entry_off[i] = rd64(e + 8);
        g_img.entry_stored[i] = rd64(e + 16);
        g_img.entry_unpacked[i] = rd64(e + 24);
    }
    phoff = rd64(prefix + elf + 32u);
    phentsize = rd16(prefix + elf + 54u);
    phnum = rd16(prefix + elf + 56u);
    if (phentsize != 56u || phnum == 0u || phnum > RS_MAX_PHDRS) {
        return -1;
    }
    ph_bytes = phoff + (uint64_t)phnum * 56u;
    if (elf + ph_bytes > got) {
        return -1;
    }
    g_img.phnum = phnum;
    for (i = 0; i < phnum; i++) {
        const uint8_t *ph = prefix + elf + (size_t)phoff + (size_t)i * 56u;
        g_img.ph_type[i] = rd32(ph);
        g_img.ph_vaddr[i] = rd64(ph + 16);
        g_img.ph_filesz[i] = rd64(ph + 32);
    }
    g_img.valid = 1;
    return 0;
}

/* Strict self_map equivalent: the whole [va, va+len) must lie in one PT_LOAD segment
 * whose SELF entry is a payload entry, and the segment's file range must fit the file. */
static int read_va(int fd, uint64_t va, uint8_t *buf, size_t len)
{
    uint64_t end = va + (uint64_t)len;
    uint32_t i;

    if (!g_img.is_self || !g_img.valid || end < va) {
        return -2;
    }
    for (i = 0; i < g_img.num_entries; i++) {
        uint64_t props = g_img.entry_props[i];
        uint32_t idx;
        uint64_t vaddr, filesz;
        uint64_t off, stored, unpacked;

        if ((props & 0x30000u) != 0u) {
            continue;
        }
        idx = (uint32_t)((props >> 20) & 0xFFFu);
        if (idx >= g_img.phnum || g_img.ph_type[idx] != 1u) {
            continue;
        }
        vaddr = g_img.ph_vaddr[idx];
        filesz = g_img.ph_filesz[idx];
        off = g_img.entry_off[i];
        stored = g_img.entry_stored[i];
        unpacked = g_img.entry_unpacked[i];
        if (filesz != unpacked) {
            continue;
        }
        if (va < vaddr || end > vaddr + filesz || end < vaddr) {
            continue;
        }
        if (g_img.actual_size < 0 || off + stored > (uint64_t)g_img.actual_size) {
            continue;
        }
        if (va - vaddr > stored || (uint64_t)len > stored - (va - vaddr)) {
            continue;
        }
        if (read_at(fd, off + (va - vaddr), buf, len) != 0) {
            return -3;
        }
        return 0;
    }
    return -4;
}

static int parse_plan(const char *path, rs_plan *p)
{
    FILE *f = fopen(path, "rb");
    char line[768];

    if (f == NULL) {
        return -1;
    }
    memset(p, 0, sizeof *p);
    snprintf(p->out_path, sizeof p->out_path, "%s", RS_KEYDUMP_OUT_PATH);
    while (fgets(line, sizeof line, f) != NULL) {
        char *s = line;
        char *eq;
        while (*s == ' ' || *s == '\t') {
            s++;
        }
        if (*s == '#' || *s == '\n' || *s == '\r' || *s == 0) {
            continue;
        }
        eq = strchr(s, '=');
        if (eq == NULL) {
            continue;
        }
        *eq = 0;
        char *k = s;
        char *v = eq + 1;
        size_t kl = strlen(k);
        while (kl > 0 && (k[kl - 1] == ' ' || k[kl - 1] == '\t')) {
            k[--kl] = 0;
        }
        while (*v == ' ' || *v == '\t') {
            v++;
        }
        size_t vl = strlen(v);
        while (vl > 0 && (v[vl - 1] == '\n' || v[vl - 1] == '\r' || v[vl - 1] == ' ' || v[vl - 1] == '\t')) {
            v[--vl] = 0;
        }
        if (strcmp(k, "eboot_path") == 0) {
            snprintf(p->eboot_path, sizeof p->eboot_path, "%s", v);
        } else if (strcmp(k, "out_path") == 0) {
            snprintf(p->out_path, sizeof p->out_path, "%s", v);
        } else if (strcmp(k, "index_tables_va") == 0) {
            p->index_tables_va = strtoull(v, NULL, 0);
        } else if (strcmp(k, "content_tables_va") == 0) {
            p->content_tables_va = strtoull(v, NULL, 0);
        } else if (strcmp(k, "string_tables_va") == 0) {
            p->string_tables_va = strtoull(v, NULL, 0);
        } else if (strcmp(k, "bootstrap_iv_va") == 0) {
            p->bootstrap_iv_va = strtoull(v, NULL, 0);
        } else if (strcmp(k, "string_iv_va") == 0) {
            p->string_iv_va = strtoull(v, NULL, 0);
        } else if (strcmp(k, "registry_va") == 0) {
            p->registry_va = strtoull(v, NULL, 0);
        } else if (strcmp(k, "registry_blobs_va") == 0) {
            p->registry_blobs_va = strtoull(v, NULL, 0);
        } else if (strcmp(k, "bootstrap_registry_id") == 0) {
            p->bootstrap_registry_id = strtoull(v, NULL, 0);
        } else if (strcmp(k, "records") == 0) {
            p->records = (uint32_t)strtoul(v, NULL, 0);
        }
    }
    fclose(f);
    if (p->records == 0u || p->records > RS_MAX_RECORDS || p->registry_va == 0u ||
        p->index_tables_va == 0u || p->content_tables_va == 0u || p->string_tables_va == 0u ||
        p->bootstrap_iv_va == 0u || p->string_iv_va == 0u || p->bootstrap_registry_id == 0u) {
        return -2;
    }
    return 0;
}

static int is_bijection(const uint8_t *p)
{
    uint8_t seen[RS_MAP_LEN];
    uint32_t i;

    memset(seen, 0, sizeof seen);
    for (i = 0; i < RS_MAP_LEN; i++) {
        uint8_t b = p[i];
        if (seen[b]) {
            return 0;
        }
        seen[b] = 1u;
    }
    return 1;
}

static int read_tables(int fd, uint64_t va, uint8_t *out)
{
    uint32_t i;

    if (read_va(fd, va, out, RS_TABLES_LEN) != 0) {
        return -1;
    }
    for (i = 0; i < RS_MAPS; i++) {
        if (!is_bijection(out + (size_t)i * RS_MAP_LEN)) {
            return -2;
        }
    }
    return 0;
}

static int sw_write(snap_writer *w, const void *p, size_t n)
{
    if (fwrite(p, 1, n, w->f) != n) {
        return -1;
    }
    sha256_update(&w->sha, p, n);
    w->bytes += (uint64_t)n;
    return 0;
}

static int sw_u32(snap_writer *w, uint32_t v)
{
    uint8_t b[4];

    b[0] = (uint8_t)v;
    b[1] = (uint8_t)(v >> 8);
    b[2] = (uint8_t)(v >> 16);
    b[3] = (uint8_t)(v >> 24);
    return sw_write(w, b, 4);
}

static int sw_u64(snap_writer *w, uint64_t v)
{
    uint8_t b[8];
    uint32_t i;

    for (i = 0; i < 8u; i++) {
        b[i] = (uint8_t)(v >> (i * 8u));
    }
    return sw_write(w, b, 8);
}

static int sw_tables(snap_writer *w, const uint8_t *tables)
{
    if (sw_u32(w, RS_INPUT_LEN) != 0 || sw_write(w, tables, RS_INPUT_LEN) != 0) {
        return -1;
    }
    if (sw_u32(w, RS_ROUND_LEN) != 0 || sw_write(w, tables + RS_INPUT_LEN, RS_ROUND_LEN) != 0) {
        return -1;
    }
    return 0;
}

static int sw_blobs(snap_writer *w, const rs_key_list *list)
{
    uint32_t i;

    if (list->count == 0u || list->count > RS_MAX_KEYS || sw_u32(w, list->count) != 0) {
        return -1;
    }
    for (i = 0; i < list->count; i++) {
        const rs_key *k = &list->keys[i];
        if (sw_u64(w, k->id) != 0 || sw_u32(w, RS_BLOB_LEN) != 0 || sw_write(w, k->blob, RS_BLOB_LEN) != 0) {
            return -1;
        }
    }
    return 0;
}

static void free_rate_list(rs_key_list *list)
{
    uint32_t i;

    for (i = 0; i < list->count; i++) {
        free(list->keys[i].blob);
        list->keys[i].blob = NULL;
    }
    list->count = 0;
}

static int has_bijection_maps(const uint8_t *blob)
{
    uint32_t i;

    for (i = 0; i < RS_MAPS; i++) {
        if (!is_bijection(blob + 244u + (size_t)i * RS_MAP_LEN)) {
            return 0;
        }
    }
    return 1;
}

static void write_result(int ok, const char *error, const char *out_path, uint64_t bytes,
                         const char sha_exe[65], const char sha_snap[65], uint32_t index_n,
                         uint32_t content_n, uint32_t has_string)
{
    char tmp[512];
    FILE *f;

    snprintf(tmp, sizeof tmp, "%s.tmp", RS_KEYDUMP_RESULT_PATH);
    f = fopen(tmp, "wb");
    if (f == NULL) {
        return;
    }
    fprintf(f, "{\n  \"schema\": \"rs-keydump/1\",\n  \"ok\": %s,\n  \"error\": ", ok ? "true" : "false");
    if (error != NULL && error[0] != 0) {
        fprintf(f, "\"%s\",\n", error);
    } else {
        fprintf(f, "null,\n");
    }
    fprintf(f, "  \"out_path\": \"%s\",\n", out_path != NULL ? out_path : "");
    fprintf(f, "  \"snapshot_bytes\": %llu,\n", (unsigned long long)bytes);
    fprintf(f, "  \"exe_sha256\": \"%s\",\n", sha_exe);
    fprintf(f, "  \"snapshot_sha256\": \"%s\",\n", sha_snap);
    fprintf(f, "  \"index_keys\": %u,\n", (unsigned)index_n);
    fprintf(f, "  \"content_keys\": %u,\n", (unsigned)content_n);
    fprintf(f, "  \"string_key\": %s,\n", has_string ? "true" : "false");
    fprintf(f, "  \"key_material_printed\": false,\n  \"userland_only\": true\n}\n");
    if (fclose(f) == 0) {
        rename(tmp, RS_KEYDUMP_RESULT_PATH);
    } else {
        unlink(tmp);
    }
}

int main(int argc, char **argv)
{
    const char *plan_path = argc > 1 && argv[1] != NULL && argv[1][0] != 0 ? argv[1] : RS_KEYDUMP_PLAN_PATH;
    const char *eboot_candidates[] = {
        "/mnt/sandbox/pfsmnt/PPSA01547-app0/eboot.bin",
        "/mnt/sandbox/pfsmnt/PPSA01547-app0-patch0-union/eboot.bin",
        "/mnt/sandbox/pfsmnt/PPSA01547-patch0-union/eboot.bin",
    };
    rs_plan plan;
    rs_key_list index_keys;
    rs_key_list content_keys;
    rs_key_list string_keys;
    const char *src = NULL;
    int fd = -1;
    uint8_t *prefix = NULL;
    uint8_t *table_buf = NULL;
    uint8_t boot_iv[16];
    uint8_t string_iv[16];
    uint8_t exe_sha[32];
    uint8_t snap_sha[32];
    char exe_hex[65] = "";
    char snap_hex[65] = "";
    char error[160] = "";
    char tmp_path[600] = "";
    snap_writer w;
    uint32_t i;
    int64_t actual;
    int result = 1;

    memset(&index_keys, 0, sizeof index_keys);
    memset(&content_keys, 0, sizeof content_keys);
    memset(&string_keys, 0, sizeof string_keys);
    memset(&w, 0, sizeof w);
    mkdir(RS_KEYDUMP_STATE_DIR, 0700);
    g_log = fopen(RS_KEYDUMP_LOG_PATH, "a");
    log_line("=== rs_keydump start (userland only, snapshot builder) ===");
    if (parse_plan(plan_path, &plan) != 0) {
        snprintf(error, sizeof error, "plan missing or incomplete: %s", plan_path);
        log_line("RESULT FAIL: %s", error);
        write_result(0, error, "", 0, "", "", 0, 0, 0);
        return 1;
    }
    if (plan.eboot_path[0] != 0) {
        fd = open(plan.eboot_path, O_RDONLY);
        if (fd >= 0) {
            src = plan.eboot_path;
        }
    }
    for (i = 0; fd < 0 && i < (uint32_t)(sizeof eboot_candidates / sizeof eboot_candidates[0]); i++) {
        fd = open(eboot_candidates[i], O_RDONLY);
        if (fd >= 0) {
            src = eboot_candidates[i];
        }
    }
    if (fd < 0) {
        snprintf(error, sizeof error, "no eboot.bin candidate opened");
        log_line("RESULT FAIL: %s", error);
        write_result(0, error, "", 0, "", "", 0, 0, 0);
        return 1;
    }
    actual = (int64_t)lseek(fd, 0, SEEK_END);
    if (actual <= 0) {
        close(fd);
        snprintf(error, sizeof error, "cannot size eboot.bin");
        log_line("RESULT FAIL: %s", error);
        write_result(0, error, "", 0, "", "", 0, 0, 0);
        return 1;
    }
    if (lseek(fd, 0, SEEK_SET) < 0) {
        close(fd);
        snprintf(error, sizeof error, "cannot rewind eboot.bin");
        log_line("RESULT FAIL: %s", error);
        write_result(0, error, "", 0, "", "", 0, 0, 0);
        return 1;
    }
    prefix = malloc(RS_PREFIX_CAP);
    if (prefix == NULL) {
        close(fd);
        snprintf(error, sizeof error, "no memory for prefix");
        log_line("RESULT FAIL: %s", error);
        write_result(0, error, "", 0, "", "", 0, 0, 0);
        return 1;
    }
    {
        size_t got = 0;
        while (got < RS_PREFIX_CAP) {
            ssize_t n = read(fd, prefix + got, RS_PREFIX_CAP - got);
            if (n <= 0) {
                break;
            }
            got += (size_t)n;
        }
        if (parse_image_header(prefix, got, actual) != 0) {
            free(prefix);
            close(fd);
            snprintf(error, sizeof error, "eboot SELF/ELF header parse failed");
            log_line("RESULT FAIL: %s", error);
            write_result(0, error, "", 0, "", "", 0, 0, 0);
            return 1;
        }
    }
    free(prefix);
    log_line("eboot=%s size=%lld entries=%u phdrs=%u", src, (long long)actual, (unsigned)g_img.num_entries,
             (unsigned)g_img.phnum);

    /* SHA-256 of the complete eboot.bin, streamed. */
    {
        sha256_ctx sh;
        uint8_t *chunk = malloc(RS_CHUNK_CAP);
        uint64_t off = 0;
        if (chunk == NULL) {
            close(fd);
            snprintf(error, sizeof error, "no memory for hash chunk");
            log_line("RESULT FAIL: %s", error);
            write_result(0, error, "", 0, "", "", 0, 0, 0);
            return 1;
        }
        sha256_init(&sh);
        while (off < (uint64_t)actual) {
            size_t want = (size_t)(((uint64_t)actual - off) < RS_CHUNK_CAP ? ((uint64_t)actual - off) : RS_CHUNK_CAP);
            if (read_at(fd, off, chunk, want) != 0) {
                free(chunk);
                close(fd);
                snprintf(error, sizeof error, "read failed while hashing eboot");
                log_line("RESULT FAIL: %s", error);
                write_result(0, error, "", 0, "", "", 0, 0, 0);
                return 1;
            }
            sha256_update(&sh, chunk, want);
            off += want;
        }
        free(chunk);
        sha256_final(&sh, exe_sha);
        hex32(exe_sha, exe_hex);
        log_line("exe_sha256=%s", exe_hex);
    }

    /* Read registry records, mirroring openrage snapshot_from's PS5/PE split. */
    for (i = 0; i < plan.records; i++) {
        uint8_t rec[24];
        uint8_t ptr_buf[8];
        uint64_t id, size, blob_va;
        uint8_t magic_buf[4];
        int rc;
        rs_key_list *target = NULL;
        uint32_t magic;

        if (read_va(fd, plan.registry_va + (uint64_t)i * RS_RECORD_LEN, rec, 24) != 0) {
            snprintf(error, sizeof error, "registry record %u unreadable", (unsigned)i);
            goto done;
        }
        id = rd64(rec);
        size = rd64(rec + 16);
        if (plan.registry_blobs_va != 0u) {
            if (read_va(fd, plan.registry_blobs_va + (uint64_t)i * 8u, ptr_buf, 8) != 0) {
                snprintf(error, sizeof error, "registry blob pointer %u unreadable", (unsigned)i);
                goto done;
            }
            blob_va = rd64(ptr_buf);
        } else {
            blob_va = rd64(rec + 8);
        }
        if (size < 4u) {
            continue;
        }
        if (read_va(fd, blob_va, magic_buf, 4) != 0) {
            snprintf(error, sizeof error, "registry blob %u marker unreadable", (unsigned)i);
            goto done;
        }
        magic = rd32(magic_buf);
        if (magic == RS_MAGIC_INDEX) {
            target = &index_keys;
        } else if (magic == RS_MAGIC_CONTENT) {
            target = &content_keys;
        } else if (magic == RS_MAGIC_STRING && id == RS_STR_REGISTRY_ID) {
            target = &string_keys;
        } else {
            continue; /* foreign key representation, as openrage skips it */
        }
        if (size != RS_BLOB_LEN) {
            snprintf(error, sizeof error, "registry record %u states wrong blob size", (unsigned)i);
            goto done;
        }
        uint32_t max = target == &string_keys ? 1u : RS_MAX_KEYS;
        if (target->count >= max) {
            snprintf(error, sizeof error, "too many keys of one kind");
            goto done;
        }
        rs_key *k = &target->keys[target->count];
        k->blob = malloc(RS_BLOB_LEN);
        if (k->blob == NULL) {
            snprintf(error, sizeof error, "no memory for key blob");
            goto done;
        }
        rc = read_va(fd, blob_va, k->blob, RS_BLOB_LEN);
        if (rc != 0 || !has_bijection_maps(k->blob)) {
            snprintf(error, sizeof error, "registry blob %u invalid or wrong shape", (unsigned)i);
            goto done;
        }
        k->id = id;
        k->va = blob_va;
        target->count++;
    }
    if (index_keys.count == 0u || content_keys.count == 0u || string_keys.count == 0u) {
        snprintf(error, sizeof error, "registry lacks index, content or string key");
        goto done;
    }
    {
        int have_boot = 0;
        for (i = 0; i < index_keys.count; i++) {
            if (index_keys.keys[i].id == plan.bootstrap_registry_id) {
                have_boot = 1;
            }
        }
        if (!have_boot) {
            snprintf(error, sizeof error, "bootstrap registry id is not an index key");
            goto done;
        }
    }
    if (read_va(fd, plan.bootstrap_iv_va, boot_iv, 16) != 0 ||
        read_va(fd, plan.string_iv_va, string_iv, 16) != 0) {
        snprintf(error, sizeof error, "bootstrap or string IV unreadable");
        goto done;
    }
    table_buf = malloc(RS_TABLES_LEN);
    if (table_buf == NULL) {
        snprintf(error, sizeof error, "no memory for tables");
        goto done;
    }
    if (read_tables(fd, plan.index_tables_va, table_buf) != 0) {
        snprintf(error, sizeof error, "index tables unreadable or not byte tables");
        goto done;
    }

    snprintf(tmp_path, sizeof tmp_path, "%s.tmp", plan.out_path);
    w.f = fopen(tmp_path, "wb");
    if (w.f == NULL) {
        snprintf(error, sizeof error, "cannot create snapshot file");
        goto done;
    }
    fchmod(fileno(w.f), 0600);
    sha256_init(&w.sha);
    if (sw_write(&w, "ORGTAVIK", 8) != 0 || sw_u32(&w, 1u) != 0 || sw_u32(&w, RS_SNAP_INDEX) != 0 ||
        sw_write(&w, exe_sha, 32) != 0 || sw_write(&w, boot_iv, 16) != 0 ||
        sw_tables(&w, table_buf) != 0 || sw_blobs(&w, &index_keys) != 0) {
        snprintf(error, sizeof error, "snapshot write failed (index section)");
        goto done;
    }
    if (read_tables(fd, plan.content_tables_va, table_buf) != 0) {
        snprintf(error, sizeof error, "content tables unreadable or not byte tables");
        goto done;
    }
    if (sw_u32(&w, RS_SNAP_CONTENT) != 0 || sw_tables(&w, table_buf) != 0 || sw_blobs(&w, &content_keys) != 0) {
        snprintf(error, sizeof error, "snapshot write failed (content section)");
        goto done;
    }
    if (read_tables(fd, plan.string_tables_va, table_buf) != 0) {
        snprintf(error, sizeof error, "string tables unreadable or not byte tables");
        goto done;
    }
    if (sw_u32(&w, RS_SNAP_STRING) != 0 || sw_tables(&w, table_buf) != 0 || sw_write(&w, string_iv, 16) != 0 ||
        sw_u32(&w, RS_BLOB_LEN) != 0 || sw_write(&w, string_keys.keys[0].blob, RS_BLOB_LEN) != 0) {
        snprintf(error, sizeof error, "snapshot write failed (string section)");
        goto done;
    }
    if (sw_u32(&w, RS_SNAP_BOOTSTRAP) != 0 || sw_u64(&w, plan.bootstrap_registry_id) != 0) {
        snprintf(error, sizeof error, "snapshot write failed (bootstrap section)");
        goto done;
    }
    if (fclose(w.f) != 0) {
        w.f = NULL;
        snprintf(error, sizeof error, "snapshot close failed");
        goto done;
    }
    w.f = NULL;
    if (rename(tmp_path, plan.out_path) != 0) {
        unlink(tmp_path);
        snprintf(error, sizeof error, "snapshot rename failed");
        goto done;
    }
    chmod(plan.out_path, 0600);
    sha256_final(&w.sha, snap_sha);
    hex32(snap_sha, snap_hex);
    log_line("SNAPSHOT out=%s bytes=%llu index_keys=%u content_keys=%u string_key=1", plan.out_path,
             (unsigned long long)w.bytes, (unsigned)index_keys.count, (unsigned)content_keys.count);
    log_line("snapshot_sha256=%s", snap_hex);
    write_result(1, "", plan.out_path, w.bytes, exe_hex, snap_hex, index_keys.count, content_keys.count, 1);
    log_line("RESULT PASS");
    result = 0;

done:
    if (w.f != NULL) {
        fclose(w.f);
    }
    if (result != 0) {
        if (tmp_path[0] != 0) {
            unlink(tmp_path);
        }
        log_line("RESULT FAIL: %s", error);
        write_result(0, error, plan.out_path, 0, exe_hex, snap_hex, index_keys.count, content_keys.count, 0);
    }
    free(table_buf);
    free_rate_list(&index_keys);
    free_rate_list(&content_keys);
    free_rate_list(&string_keys);
    close(fd);
    return result;
}
