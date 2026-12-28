/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 RetailStack contributors
 *
 * rs_keyprobe.elf — read-only key-shape probe for the mounted GTA VI
 * (PPSA01547) eboot.bin.  It reads the file in bounded chunks, maps file
 * offsets to virtual addresses through the SELF segment table, and writes
 * only offsets, counts and shapes to JSON.  It never prints or writes key,
 * table or IV bytes, never changes any file or process memory, and makes no
 * kernel calls.
 *
 * Output:
 *   /data/rs/key-shapes.json    summary (offsets, counts, key ids only)
 *   /data/rs_keyprobe.log       same facts as plain text (append)
 *   stdout                      same lines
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

#ifndef RS_KEYPROBE_STATE_DIR
#define RS_KEYPROBE_STATE_DIR "/data/rs"
#endif
#ifndef RS_KEYPROBE_JSON_PATH
#define RS_KEYPROBE_JSON_PATH RS_KEYPROBE_STATE_DIR "/key-shapes.json"
#endif
#ifndef RS_KEYPROBE_LOG_PATH
#define RS_KEYPROBE_LOG_PATH "/data/rs_keyprobe.log"
#endif
#ifndef RS_KEYPROBE_CANDIDATES
#define RS_KEYPROBE_CANDIDATES                                                                                  \
    {                                                                                                           \
        "/mnt/sandbox/pfsmnt/PPSA01547-app0/eboot.bin",                                                         \
            "/mnt/sandbox/pfsmnt/PPSA01547-app0-patch0-union/eboot.bin",                                        \
            "/mnt/sandbox/pfsmnt/PPSA01547-patch0-union/eboot.bin",                                             \
    }
#endif

#define RS_SELF_MAGIC 0xEEF51454u
#define RS_PREFIX_CAP 65536u
#define RS_CHUNK_CAP (256u * 1024u)
#define RS_BLOB_MAGIC_INDEX 0x4E3B9B8Eu
#define RS_BLOB_MAGIC_CONTENT 0x2718CE5Du
#define RS_BLOB_MAGIC_STRING 0x5E864F50u
#define RS_BLOB_LEN 0x10F4u
#define RS_BLOB_WORDS_OFF 4u
#define RS_BLOB_MAPS_OFF 244u
#define RS_MAP_LEN 256u
#define RS_MAPS 16u
#define RS_TABLE_INPUT_LEN (RS_MAPS * RS_MAP_LEN)
#define RS_KEY_RECORD_LEN 24u
#define RS_KEY_RECORD_SIZE 0x10F4u
#define RS_MAX_SEGMENTS 32u
#define RS_MAX_BLOBS 512u
#define RS_MAX_TABLES 128u
#define RS_MAX_REG_CAND 8192u
#define RS_MAX_REG_GROUPS 32u
#define RS_MAX_ROOT_IVS 64u
#define RS_MAX_PHDRS 64u
#define RS_MAX_ENTRIES 64u
#define RS_READ_RETRY 4

typedef struct {
    int present;
    int is_self;
    int elf_valid;
    uint64_t elf_off;
    uint16_t num_entries;
    int entries_ok;
    uint64_t entry_props[RS_MAX_ENTRIES];
    uint64_t entry_off[RS_MAX_ENTRIES];
    uint64_t entry_stored[RS_MAX_ENTRIES];
    uint64_t entry_unpacked[RS_MAX_ENTRIES];
    uint16_t phnum;
    int phdrs_ok;
    uint32_t ph_type[RS_MAX_PHDRS];
    uint32_t ph_flags[RS_MAX_PHDRS];
    uint64_t ph_vaddr[RS_MAX_PHDRS];
    uint64_t ph_filesz[RS_MAX_PHDRS];
    int64_t actual_size;
} rs_meta;

typedef struct {
    uint64_t file_start;
    uint64_t file_end;
    uint64_t va_start;
    uint64_t size;
    uint64_t vaddr;
    uint32_t p_flags;
    uint32_t index; /* program header index */
} rs_segment;

typedef struct {
    uint32_t kind; /* 1 index, 2 content, 3 string */
    uint64_t file_offset;
    uint64_t va;
} rs_blob;

typedef struct {
    uint64_t file_offset;
    uint64_t va;
    uint64_t segment_va;
    uint32_t in_blob;
} rs_table;

typedef struct {
    uint64_t file_offset;
    uint64_t key_id;
    uint64_t field8;
} rs_reg_cand;

typedef struct {
    uint64_t file_offset;
    uint32_t blob_idx;
} rs_ptr_hit;

typedef struct {
    uint64_t file_offset;
    uint64_t va;
    uint32_t count;
    uint32_t blob_idx[64];
} rs_ptr_group;

typedef struct {
    uint64_t file_offset;
    uint64_t insn_va;
    uint64_t iv_va;
    uint64_t iv_file_offset;
    int iv_found;
} rs_root_iv;

typedef struct {
    uint64_t ref_field_va;
    uint64_t ref_target_va;
    uint64_t table_va;
    uint64_t iv_va;
    uint64_t iv_file_offset;
} rs_ref_iv;

typedef struct {
    uint64_t key_id;
    uint64_t blob_va;
    uint32_t blob_kind;
} rs_reg_entry;

typedef struct {
    uint64_t record_file_offset;
    uint64_t record_va;
    uint64_t blobs_file_offset;
    uint64_t blobs_va;
    uint32_t layout; /* 0 unknown, 1 PS5 parallel arrays, 2 PE interleaved */
    uint32_t count;
    rs_reg_entry entries[32];
} rs_reg_group;

static rs_meta g_meta;
static rs_segment g_segments[RS_MAX_SEGMENTS];
static uint32_t g_segment_count;
static rs_blob g_blobs[RS_MAX_BLOBS];
static uint32_t g_blob_count;
static uint64_t g_blob_counts[4];
static rs_table g_tables[RS_MAX_TABLES];
static uint32_t g_table_count;
static rs_reg_cand g_reg_cand[RS_MAX_REG_CAND];
static uint32_t g_reg_cand_count;
static rs_ptr_hit g_ptr_hits[4096];
static uint32_t g_ptr_hit_count;
static rs_ptr_group g_ptr_groups[64];
static uint32_t g_ptr_group_count;
static rs_reg_group g_reg_groups[RS_MAX_REG_GROUPS];
static uint32_t g_reg_group_count;
static rs_root_iv g_root_ivs[RS_MAX_ROOT_IVS];
static uint32_t g_root_iv_count;
static rs_ref_iv g_ref_ivs[128];
static uint32_t g_ref_iv_count;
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

static int read_at(int fd, uint64_t off, uint8_t *buf, size_t len)
{
    off_t got = lseek(fd, (off_t)off, SEEK_SET);

    if (got < 0 || (uint64_t)got != off) {
        return -1;
    }
    size_t done = 0;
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

static int parse_meta(uint8_t *prefix, size_t got, int64_t actual)
{
    uint32_t magic;
    uint64_t elf;
    uint64_t phoff;
    uint16_t phentsize;
    uint16_t phnum;
    uint64_t ph_bytes;
    uint64_t i;

    memset(&g_meta, 0, sizeof g_meta);
    g_meta.actual_size = actual;
    if (got < 4u) {
        return -1;
    }
    magic = rd32(prefix);
    if (magic == RS_SELF_MAGIC) {
        if (got < 32u) {
            return -1;
        }
        g_meta.is_self = 1;
        g_meta.num_entries = rd16(prefix + 24);
        if (g_meta.num_entries == 0u || g_meta.num_entries > RS_MAX_ENTRIES) {
            return -1;
        }
        elf = 32u + 32u * (uint64_t)g_meta.num_entries;
        if (elf + 64u > got) {
            return -1;
        }
        g_meta.elf_off = elf;
        for (i = 0; i < g_meta.num_entries; i++) {
            const uint8_t *e = prefix + 32u + (size_t)i * 32u;
            g_meta.entry_props[i] = rd64(e);
            g_meta.entry_off[i] = rd64(e + 8);
            g_meta.entry_stored[i] = rd64(e + 16);
            g_meta.entry_unpacked[i] = rd64(e + 24);
        }
        g_meta.entries_ok = 1;
    } else if (prefix[0] == 0x7Fu && prefix[1] == 'E' && prefix[2] == 'L' && prefix[3] == 'F') {
        g_meta.is_self = 0;
        g_meta.elf_off = 0;
    } else {
        return -1;
    }
    if (prefix[(size_t)g_meta.elf_off + 4u] != 2u || prefix[(size_t)g_meta.elf_off + 5u] != 1u) {
        return -1;
    }
    phoff = rd64(prefix + g_meta.elf_off + 32u);
    phentsize = rd16(prefix + g_meta.elf_off + 54u);
    phnum = rd16(prefix + g_meta.elf_off + 56u);
    if (phentsize != 56u || phnum == 0u || phnum > RS_MAX_PHDRS) {
        return -1;
    }
    ph_bytes = phoff + (uint64_t)phnum * 56u;
    if (g_meta.elf_off + ph_bytes > got) {
        return -1;
    }
    g_meta.phnum = phnum;
    for (i = 0; i < phnum; i++) {
        const uint8_t *ph = prefix + g_meta.elf_off + (size_t)phoff + (size_t)i * 56u;
        g_meta.ph_type[i] = rd32(ph);
        g_meta.ph_flags[i] = rd32(ph + 4);
        g_meta.ph_vaddr[i] = rd64(ph + 16);
        g_meta.ph_filesz[i] = rd64(ph + 32);
    }
    g_meta.phdrs_ok = 1;
    g_meta.elf_valid = 1;
    return 0;
}

static void build_segments(void)
{
    uint32_t i;

    g_segment_count = 0;
    if (!g_meta.is_self) {
        for (i = 0; i < g_meta.phnum && g_segment_count < RS_MAX_SEGMENTS; i++) {
            if (g_meta.ph_type[i] != 1u || g_meta.ph_filesz[i] == 0u) {
                continue;
            }
            rs_segment *s = &g_segments[g_segment_count++];
            s->file_start = 0;
            s->file_end = g_meta.ph_filesz[i];
            s->va_start = g_meta.ph_vaddr[i];
            s->size = g_meta.ph_filesz[i];
            s->vaddr = g_meta.ph_vaddr[i];
            s->p_flags = g_meta.ph_flags[i];
            s->index = i;
        }
        return;
    }
    for (i = 0; i < g_meta.num_entries && g_segment_count < RS_MAX_SEGMENTS; i++) {
        uint64_t props = g_meta.entry_props[i];
        uint32_t idx;
        uint64_t stored = g_meta.entry_stored[i];
        uint64_t unpacked = g_meta.entry_unpacked[i];

        if ((props & 0x30000u) != 0u) {
            continue;
        }
        idx = (uint32_t)((props >> 20) & 0xFFFu);
        if (idx >= g_meta.phnum || g_meta.ph_type[idx] != 1u || g_meta.ph_filesz[idx] != unpacked || stored == 0u) {
            continue;
        }
        if (g_meta.actual_size >= 0 && g_meta.entry_off[i] + stored > (uint64_t)g_meta.actual_size) {
            /* Still bounded by the real file; clamp only the end. */
            if (g_meta.entry_off[i] >= (uint64_t)g_meta.actual_size) {
                continue;
            }
            stored = (uint64_t)g_meta.actual_size - g_meta.entry_off[i];
        }
        rs_segment *s = &g_segments[g_segment_count++];
        s->file_start = g_meta.entry_off[i];
        s->file_end = g_meta.entry_off[i] + stored;
        s->va_start = g_meta.ph_vaddr[idx];
        s->size = stored;
        s->vaddr = g_meta.ph_vaddr[idx];
        s->p_flags = g_meta.ph_flags[idx];
        s->index = idx;
    }
}

static int file_to_va(uint64_t off, uint64_t *va)
{
    uint32_t i;

    for (i = 0; i < g_segment_count; i++) {
        const rs_segment *s = &g_segments[i];
        if (off >= s->file_start && off < s->file_end) {
            *va = s->va_start + (off - s->file_start);
            return 1;
        }
    }
    return 0;
}

static int va_to_file(uint64_t va, uint64_t *off)
{
    uint32_t i;

    for (i = 0; i < g_segment_count; i++) {
        const rs_segment *s = &g_segments[i];
        if (va >= s->va_start && va < s->va_start + s->size) {
            *off = s->file_start + (va - s->va_start);
            return 1;
        }
    }
    return 0;
}

static uint32_t blob_kind_of(uint32_t magic)
{
    if (magic == RS_BLOB_MAGIC_INDEX) {
        return 1u;
    }
    if (magic == RS_BLOB_MAGIC_CONTENT) {
        return 2u;
    }
    if (magic == RS_BLOB_MAGIC_STRING) {
        return 3u;
    }
    return 0u;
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

static int valid_blob(const uint8_t *p)
{
    uint32_t i;

    for (i = 0; i < RS_MAPS; i++) {
        if (!is_bijection(p + RS_BLOB_MAPS_OFF + (size_t)i * RS_MAP_LEN)) {
            return 0;
        }
    }
    return 1;
}

static int add_blob(uint32_t kind, uint64_t off, const uint8_t *p)
{
    uint64_t va = 0;

    if (!valid_blob(p) || !file_to_va(off, &va)) {
        return 0;
    }
    if (kind == 1u) {
        g_blob_counts[0]++;
    } else if (kind == 2u) {
        g_blob_counts[1]++;
    } else if (kind == 3u) {
        g_blob_counts[2]++;
    } else {
        g_blob_counts[3]++;
    }
    if (g_blob_count < RS_MAX_BLOBS) {
        g_blobs[g_blob_count].kind = kind;
        g_blobs[g_blob_count].file_offset = off;
        g_blobs[g_blob_count].va = va;
        log_line("blob[%u] kind=%u va=0x%llx file=0x%llx", (unsigned)g_blob_count, (unsigned)kind,
                 (unsigned long long)va, (unsigned long long)off);
        g_blob_count++;
    }
    return 1;
}

static void add_reg_candidate(uint64_t off, uint64_t key_id, uint64_t field8)
{
    if (g_reg_cand_count >= RS_MAX_REG_CAND) {
        return;
    }
    g_reg_cand[g_reg_cand_count].file_offset = off;
    g_reg_cand[g_reg_cand_count].key_id = key_id;
    g_reg_cand[g_reg_cand_count].field8 = field8;
    g_reg_cand_count++;
}

static void scan_stream(int fd, uint64_t file_size)
{
    uint8_t *buf = malloc(RS_CHUNK_CAP);
    uint64_t next_test = 0;
    uint64_t next_reg_test = 0;
    uint64_t base = 0;

    if (buf == NULL) {
        return;
    }
    while (base < file_size) {
        size_t want = (size_t)((file_size - base) < RS_CHUNK_CAP ? (file_size - base) : RS_CHUNK_CAP);
        if (read_at(fd, base, buf, want) != 0) {
            break;
        }
        size_t i;
        /* Blob magic scan, with validation. */
        for (i = 0; i + RS_BLOB_LEN <= want; i++) {
            uint64_t off = base + i;
            uint32_t kind;
            if (off < next_test) {
                continue;
            }
            kind = blob_kind_of(rd32(buf + i));
            if (kind != 0u && add_blob(kind, off, buf + i)) {
                i += RS_BLOB_LEN - 1u;
            }
        }
        next_test = base + want >= RS_BLOB_LEN ? base + want - RS_BLOB_LEN + 1u : 0;
        /* Registry record candidates: <u64 id, u64 field8, u64 len>.  PS5 SELF keeps the
         * blob addresses in a second parallel array, so field8 is normally zero there. */
        for (i = 0; i + RS_KEY_RECORD_LEN <= want; i += 8u) {
            uint64_t off = base + i;
            uint64_t id;
            uint64_t field8;
            uint64_t len;
            if (off < next_reg_test) {
                continue;
            }
            id = rd64(buf + i);
            field8 = rd64(buf + i + 8);
            len = rd64(buf + i + 16);
            if ((id & 0xFFFFFFFFu) == 0x02000000u && len == RS_KEY_RECORD_SIZE) {
                add_reg_candidate(off, id, field8);
            }
        }
        next_reg_test = base + want >= RS_KEY_RECORD_LEN ? base + want - RS_KEY_RECORD_LEN + 1u : 0u;
        if (base + want >= file_size) {
            break;
        }
        base += want - RS_BLOB_LEN; /* overlap so cross-boundary blobs/records are seen */
        if (base >= file_size) {
            break;
        }
        /* Keep the next blob-start test point exact. */
        next_test = next_test < base ? base : next_test;
    }
    free(buf);
}

static int scan_tables_in_segment(int fd, const rs_segment *seg)
{
    uint8_t *buf;
    uint64_t size = seg->size;
    uint64_t off;
    uint32_t found = 0;

    if (size < RS_TABLE_INPUT_LEN || size > (64u * 1024u * 1024u)) {
        return 0;
    }
    buf = malloc((size_t)size);
    if (buf == NULL) {
        return 0;
    }
    if (read_at(fd, seg->file_start, buf, (size_t)size) != 0) {
        free(buf);
        return 0;
    }
    for (off = 0; off + RS_TABLE_INPUT_LEN <= size; off += 16u) {
        uint32_t i;
        int ok = 1;
        for (i = 0; i < RS_MAPS; i++) {
            if (!is_bijection(buf + off + (size_t)i * RS_MAP_LEN)) {
                ok = 0;
                break;
            }
        }
        if (!ok) {
            continue;
        }
        if (g_table_count < RS_MAX_TABLES) {
            uint64_t file_off = seg->file_start + off;
            rs_table *t = &g_tables[g_table_count];
            t->file_offset = file_off;
            t->va = seg->va_start + off;
            t->segment_va = seg->va_start;
            t->in_blob = 0;
            uint32_t b;
            for (b = 0; b < g_blob_count; b++) {
                if (file_off >= g_blobs[b].file_offset + RS_BLOB_MAPS_OFF &&
                    file_off < g_blobs[b].file_offset + RS_BLOB_LEN) {
                    t->in_blob = 1u;
                    break;
                }
            }
            log_line("table[%u] va=0x%llx file=0x%llx in_blob=%u", (unsigned)g_table_count,
                     (unsigned long long)t->va, (unsigned long long)t->file_offset, (unsigned)t->in_blob);
            g_table_count++;
            found++;
        }
        off += RS_TABLE_INPUT_LEN - 16u;
    }
    free(buf);
    return (int)found;
}

static void scan_root_iv(int fd, const rs_segment *seg)
{
    const uint64_t chunk = 1024u * 1024u;
    const uint64_t overlap = 128u;
    uint8_t *buf;
    static const uint8_t pat_load[4] = {0xC5, 0xF8, 0x10, 0x05};
    static const uint8_t pat_store[2] = {0xC7, 0x05};
    uint64_t next_test = 0;
    uint64_t base = 0;

    if (seg->size == 0) {
        return;
    }
    buf = malloc((size_t)chunk);
    if (buf == NULL) {
        return;
    }
    while (base < seg->size && g_root_iv_count < RS_MAX_ROOT_IVS) {
        size_t want = (size_t)((seg->size - base) < chunk ? (seg->size - base) : chunk);
        if (read_at(fd, seg->file_start + base, buf, want) != 0) {
            break;
        }
        size_t i;
        for (i = 0; i + 8u <= want; i++) {
            uint64_t at = base + i;
            uint64_t insn_va;
            int32_t disp;
            uint64_t iv_va;
            uint64_t p;
            int has_key_id = 0;
            uint64_t iv_file = 0;
            int mapped;
            if (at < next_test || memcmp(buf + i, pat_load, 4) != 0) {
                continue;
            }
            if (i + 72u > want && base + want < seg->size) {
                break; /* near the end of a full chunk: read it in the next chunk with overlap */
            }
            disp = (int32_t)rd32(buf + i + 4);
            for (p = at + 8u; p + 10u <= at + 72u && p + 10u <= base + want; p++) {
                const uint8_t *q = buf + (p - base);
                if (q[0] == pat_store[0] && q[1] == pat_store[1]) {
                    uint32_t imm = rd32(q + 6);
                    if (imm == 0x10000005u) {
                        has_key_id = 1;
                        break;
                    }
                }
            }
            if (!has_key_id) {
                continue;
            }
            insn_va = seg->va_start + at;
            iv_va = insn_va + 8u + (uint64_t)(int64_t)disp;
            mapped = va_to_file(iv_va, &iv_file);
            g_root_ivs[g_root_iv_count].file_offset = seg->file_start + at;
            g_root_ivs[g_root_iv_count].insn_va = insn_va;
            g_root_ivs[g_root_iv_count].iv_va = iv_va;
            g_root_ivs[g_root_iv_count].iv_file_offset = iv_file;
            g_root_ivs[g_root_iv_count].iv_found = mapped;
            log_line("root_iv[%u] insn_va=0x%llx file=0x%llx iv_va=0x%llx iv_file=0x%llx mapped=%d",
                     (unsigned)g_root_iv_count, (unsigned long long)insn_va,
                     (unsigned long long)(seg->file_start + at), (unsigned long long)iv_va,
                     (unsigned long long)iv_file, mapped);
            g_root_iv_count++;
        }
        if (base + want >= seg->size) {
            break;
        }
        uint64_t old_end = base + want;
        uint64_t advance = want - overlap;
        base += advance;
        next_test = old_end > 71u ? old_end - 71u : 0u;
    }
    free(buf);
}

static int blob_index_by_va(uint64_t va)
{
    uint32_t i;

    for (i = 0; i < g_blob_count; i++) {
        if (g_blobs[i].va == va) {
            return (int)i;
        }
    }
    return -1;
}

/* Second bounded pass: find runs of contiguous u64 blob addresses.  On a PS5 SELF the
 * registry records hold {id, 0, size} and a parallel array holds the blob addresses. */
static void scan_blob_ptr_groups(int fd, uint64_t file_size)
{
    uint8_t *buf = malloc(RS_CHUNK_CAP);
    uint64_t base = 0;
    uint64_t next_test = 0;

    g_ptr_hit_count = 0;
    g_ptr_group_count = 0;
    if (buf == NULL || g_blob_count == 0) {
        free(buf);
        return;
    }
    while (base < file_size) {
        size_t want = (size_t)((file_size - base) < RS_CHUNK_CAP ? (file_size - base) : RS_CHUNK_CAP);
        size_t i;
        if (read_at(fd, base, buf, want) != 0) {
            break;
        }
        for (i = 0; i + 8u <= want; i += 8u) {
            uint64_t off = base + i;
            uint64_t v;
            int idx;
            if ((off & 7u) != 0u || off < next_test) {
                continue;
            }
            if (i + 8u == want && base + want < file_size) {
                break; /* qword crosses chunk end; next chunk overlaps and sees it */
            }
            v = rd64(buf + i);
            idx = blob_index_by_va(v);
            uint64_t holder_va = 0;
            if (idx >= 0 && g_ptr_hit_count < 4096u && file_to_va(off, &holder_va)) {
                g_ptr_hits[g_ptr_hit_count].file_offset = off;
                g_ptr_hits[g_ptr_hit_count].blob_idx = (uint32_t)idx;
                g_ptr_hit_count++;
            }
        }
        if (base + want >= file_size) {
            break;
        }
        next_test = base + want;
        base += want - 8u;
        if (next_test < base) {
            next_test = base;
        }
    }
    free(buf);
    /* Group hits into runs with an 8-byte stride. */
    uint32_t h = 0;
    while (h < g_ptr_hit_count && g_ptr_group_count < 64u) {
        uint64_t start = g_ptr_hits[h].file_offset;
        uint32_t n = 0;
        rs_ptr_group *pg = &g_ptr_groups[g_ptr_group_count];
        memset(pg, 0, sizeof *pg);
        while (h < g_ptr_hit_count && g_ptr_hits[h].file_offset == start + (uint64_t)n * 8u && n < 64u) {
            pg->blob_idx[n] = g_ptr_hits[h].blob_idx;
            n++;
            h++;
        }
        if (n < 2u) {
            continue;
        }
        pg->file_offset = start;
        pg->count = n;
        if (!file_to_va(start, &pg->va)) {
            pg->va = 0;
        }
        log_line("ptr_array[%u] file=0x%llx va=0x%llx count=%u", (unsigned)g_ptr_group_count,
                 (unsigned long long)pg->file_offset, (unsigned long long)pg->va, (unsigned)pg->count);
        g_ptr_group_count++;
    }
}

/* Whether the four bytes at buf[i..i+4) are the disp32 of a common RIP-relative
 * instruction (LEA/MOV/CMP with mod=00 rm=101). */
static int rip_ref_field(const uint8_t *buf, size_t i)
{
    uint8_t op;
    uint8_t modrm;

    if (i >= 3u && (buf[i - 3u] & 0xF0u) == 0x40u) {
        op = buf[i - 2u];
        modrm = buf[i - 1u];
        if ((op == 0x8Du || op == 0x8Bu || op == 0x89u || op == 0x8Au || op == 0x03u || op == 0x2Bu ||
             op == 0x33u || op == 0x3Bu) &&
            (modrm & 0xC7u) == 0x05u) {
            return 1;
        }
    }
    if (i >= 2u) {
        op = buf[i - 2u];
        modrm = buf[i - 1u];
        if ((op == 0x8Du || op == 0x8Bu || op == 0x89u || op == 0x8Au || op == 0x03u || op == 0x2Bu ||
             op == 0x33u || op == 0x3Bu) &&
            (modrm & 0xC7u) == 0x05u) {
            return 1;
        }
    }
    if (i >= 3u && buf[i - 3u] == 0x0Fu) {
        op = buf[i - 2u];
        modrm = buf[i - 1u];
        if ((op == 0x10u || op == 0x11u || op == 0x28u || op == 0x29u || op == 0x6Fu || op == 0x7Fu ||
             op == 0xB6u || op == 0xB7u || op == 0xBEu || op == 0xBFu) &&
            (modrm & 0xC7u) == 0x05u) {
            return 1;
        }
    }
    if (i >= 4u && (buf[i - 4u] & 0xF0u) == 0x40u && buf[i - 3u] == 0x0Fu) {
        op = buf[i - 2u];
        modrm = buf[i - 1u];
        if ((op == 0x10u || op == 0x11u || op == 0x28u || op == 0x29u || op == 0x6Fu || op == 0x7Fu ||
             op == 0xB6u || op == 0xB7u || op == 0xBEu || op == 0xBFu) &&
            (modrm & 0xC7u) == 0x05u) {
            return 1;
        }
    }
    return 0;
}

/* A 16-byte RIP-relative vector load at window[j]: returns its length (8 or 9) or 0. */
static size_t iv_load_len(const uint8_t *w, size_t j, size_t len)
{
    if (j + 8u <= len) {
        if (w[j] == 0xC5u && (w[j + 1u] & 0xFCu) == 0xF8u &&
            (w[j + 2u] == 0x10u || w[j + 2u] == 0x28u || w[j + 2u] == 0x6Fu) &&
            (w[j + 3u] & 0xC7u) == 0x05u) {
            return 8u;
        }
        if (w[j] == 0x0Fu && (w[j + 1u] == 0x10u || w[j + 1u] == 0x28u || w[j + 1u] == 0x6Fu) &&
            (w[j + 2u] & 0xC7u) == 0x05u) {
            return 8u;
        }
    }
    if (j + 9u <= len && (w[j] == 0xF3u || w[j] == 0xF2u || w[j] == 0x66u) && w[j + 1u] == 0x0Fu &&
        (w[j + 2u] == 0x10u || w[j + 2u] == 0x28u || w[j + 2u] == 0x6Fu) && (w[j + 3u] & 0xC7u) == 0x05u) {
        return 9u;
    }
    return 0u;
}

/* Find RIP-relative code references to a table candidate, then look in the
 * surrounding instruction window for a 16-byte RIP-relative vector load (an
 * IV candidate).  Only addresses are reported, never the loaded bytes. */
static void scan_table_refs_for_iv(int fd, const rs_segment *seg)
{
    const uint64_t chunk = 1024u * 1024u;
    uint8_t *buf = malloc((size_t)chunk);
    uint8_t window[2048];
    uint64_t base = 0;
    uint64_t next_test = 0;

    if (buf == NULL) {
        return;
    }
    while (base < seg->size && g_ref_iv_count < 128u) {
        size_t want = (size_t)((seg->size - base) < chunk ? (seg->size - base) : chunk);
        size_t i;
        if (read_at(fd, seg->file_start + base, buf, want) != 0) {
            break;
        }
        for (i = 0; i + 4u <= want; i++) {
            uint64_t field_off = seg->file_start + base + i;
            uint64_t field_va = seg->va_start + base + i;
            uint64_t target;
            int32_t disp;
            uint32_t t;
            int hit = 0;
            uint64_t table_va = 0;
            if (field_off < next_test || i < 4u) {
                continue;
            }
            if (i + 4u == want && base + want < seg->size) {
                break; /* disp32 crosses chunk end */
            }
            if (!rip_ref_field(buf, i)) {
                continue;
            }
            disp = (int32_t)rd32(buf + i);
            target = field_va + 4u + (uint64_t)(int64_t)disp;
            for (t = 0; t < g_table_count; t++) {
                if (g_tables[t].in_blob) {
                    continue;
                }
                if (target >= g_tables[t].va && target < g_tables[t].va + RS_TABLE_INPUT_LEN + 0x4000u) {
                    hit = 1;
                    table_va = g_tables[t].va;
                    break;
                }
            }
            if (!hit) {
                continue;
            }
            /* Read a bounded window around the candidate reference. */
            uint64_t wstart = field_off > 512u ? field_off - 512u : 0u;
            uint64_t wend = field_off + 512u;
            size_t wlen;
            size_t j;
            if (wend > seg->file_end) {
                wend = seg->file_end;
            }
            if (wstart < seg->file_start) {
                wstart = seg->file_start;
            }
            wlen = (size_t)(wend - wstart);
            if (wlen > sizeof window || wlen < 8u) {
                continue;
            }
            if (read_at(fd, wstart, window, wlen) != 0) {
                continue;
            }
            for (j = 0; j + 8u <= wlen; j++) {
                uint64_t load_file_off;
                uint64_t load_end_va;
                uint64_t iv_va;
                uint64_t iv_file = 0;
                uint32_t iv_seg;
                int dup = 0;
                size_t ilen = iv_load_len(window, j, wlen);
                if (ilen == 0u) {
                    continue;
                }
                load_file_off = wstart + j;
                load_end_va = seg->va_start + (load_file_off - seg->file_start) + ilen;
                iv_va = load_end_va + (uint64_t)(int64_t)(int32_t)rd32(window + j + 4u);
                if (!va_to_file(iv_va, &iv_file)) {
                    continue;
                }
                iv_seg = 0;
                for (uint32_t s = 0; s < g_segment_count; s++) {
                    if (iv_file >= g_segments[s].file_start && iv_file < g_segments[s].file_end) {
                        iv_seg = g_segments[s].p_flags;
                        break;
                    }
                }
                if ((iv_seg & 1u) != 0u) {
                    continue; /* code, not a constant */
                }
                for (uint32_t k = 0; k < g_ref_iv_count; k++) {
                    if (g_ref_ivs[k].iv_va == iv_va && g_ref_ivs[k].table_va == table_va) {
                        dup = 1;
                        break;
                    }
                }
                if (dup || g_ref_iv_count >= 128u) {
                    continue;
                }
                g_ref_ivs[g_ref_iv_count].ref_field_va = field_va;
                g_ref_ivs[g_ref_iv_count].ref_target_va = target;
                g_ref_ivs[g_ref_iv_count].table_va = table_va;
                g_ref_ivs[g_ref_iv_count].iv_va = iv_va;
                g_ref_ivs[g_ref_iv_count].iv_file_offset = iv_file;
                log_line("table_ref_iv[%u] ref_va=0x%llx target=0x%llx table=0x%llx iv_va=0x%llx iv_file=0x%llx",
                         (unsigned)g_ref_iv_count, (unsigned long long)field_va,
                         (unsigned long long)target, (unsigned long long)table_va,
                         (unsigned long long)iv_va, (unsigned long long)iv_file);
                g_ref_iv_count++;
            }
        }
        if (base + want >= seg->size) {
            break;
        }
        uint64_t old_end = base + want;
        base += want - 16u;
        next_test = old_end > 4u ? old_end - 4u : 0u;
    }
    free(buf);
}

static void correlate_registry(void)
{
    uint32_t i = 0;

    g_reg_group_count = 0;
    while (i < g_reg_cand_count && g_reg_group_count < RS_MAX_REG_GROUPS) {
        uint32_t start = i;
        uint32_t count = 1;
        while (i + count < g_reg_cand_count &&
               g_reg_cand[i + count].file_offset == g_reg_cand[start].file_offset + (uint64_t)count * 24u) {
            count++;
        }
        i += count;
        if (count < 2u) {
            continue;
        }
        rs_reg_group *g = &g_reg_groups[g_reg_group_count];
        memset(g, 0, sizeof *g);
        g->record_file_offset = g_reg_cand[start].file_offset;
        if (!file_to_va(g->record_file_offset, &g->record_va)) {
            g->record_va = 0;
        }
        /* Peak inline blob pointers (PE layout). */
        uint32_t inline_matches = 0;
        uint32_t k;
        for (k = 0; k < count && k < 32u; k++) {
            if (blob_index_by_va(g_reg_cand[start + k].field8) >= 0) {
                inline_matches++;
            }
        }
        if (inline_matches >= 2u) {
            g->layout = 2u;
            for (k = 0; k < count && k < 32u; k++) {
                int idx = blob_index_by_va(g_reg_cand[start + k].field8);
                g->entries[k].key_id = g_reg_cand[start + k].key_id;
                if (idx >= 0) {
                    g->entries[k].blob_va = g_blobs[idx].va;
                    g->entries[k].blob_kind = g_blobs[idx].kind;
                }
            }
            g->count = count;
            log_line("registry[%u] layout=pe file=0x%llx va=0x%llx records=%u matched=%u",
                     (unsigned)g_reg_group_count, (unsigned long long)g->record_file_offset,
                     (unsigned long long)g->record_va, (unsigned)count, (unsigned)inline_matches);
            g_reg_group_count++;
            continue;
        }
        /* PS5 layout: pair with a parallel pointer array of the same record count. */
        rs_ptr_group *pg = NULL;
        for (k = 0; k < g_ptr_group_count; k++) {
            if (g_ptr_groups[k].count == count && g_ptr_groups[k].va != 0u &&
                g_ptr_groups[k].file_offset != g->record_file_offset) {
                if (pg == NULL || g_ptr_groups[k].va < pg->va) {
                    pg = &g_ptr_groups[k];
                }
            }
        }
        if (pg == NULL) {
            log_line("registry_candidate file=0x%llx va=0x%llx records=%u (no matching ptr array)",
                     (unsigned long long)g->record_file_offset, (unsigned long long)g->record_va,
                     (unsigned)count);
            continue;
        }
        g->layout = 1u;
        g->blobs_file_offset = pg->file_offset;
        g->blobs_va = pg->va;
        g->count = count;
        for (k = 0; k < count && k < 32u; k++) {
            uint32_t bi = pg->blob_idx[k];
            g->entries[k].key_id = g_reg_cand[start + k].key_id;
            g->entries[k].blob_va = g_blobs[bi].va;
            g->entries[k].blob_kind = g_blobs[bi].kind;
        }
        log_line("registry[%u] layout=ps5 records_file=0x%llx records_va=0x%llx blobs_file=0x%llx "
                 "blobs_va=0x%llx records=%u",
                 (unsigned)g_reg_group_count, (unsigned long long)g->record_file_offset,
                 (unsigned long long)g->record_va, (unsigned long long)g->blobs_file_offset,
                 (unsigned long long)g->blobs_va, (unsigned)count);
        g_reg_group_count++;
    }
}

static void json_string(FILE *out, const char *text)
{
    const unsigned char *s = (const unsigned char *)text;

    fputc('"', out);
    for (; *s != 0; s++) {
        if (*s == '"' || *s == '\\') {
            fputc('\\', out);
            fputc((int)*s, out);
        } else if (*s < 0x20u) {
            fprintf(out, "\\u%04x", (unsigned)*s);
        } else {
            fputc((int)*s, out);
        }
    }
    fputc('"', out);
}

static int write_json(const char *path, const char *src, const char *error)
{
    char tmp[256];
    FILE *out;
    uint32_t i;
    int ok;

    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    out = fopen(tmp, "wb");
    if (out == NULL) {
        return -1;
    }
    fprintf(out, "{\n");
    fprintf(out, "  \"schema\": \"rs-key-shape-probe/1\",\n");
    fprintf(out, "  \"ok\": %s,\n", error[0] == 0 ? "true" : "false");
    fprintf(out, "  \"path\": ");
    json_string(out, src);
    fprintf(out, ",\n  \"error\": ");
    if (error[0] != 0) {
        json_string(out, error);
    } else {
        fprintf(out, "null");
    }
    fprintf(out, ",\n  \"file_size\": %llu,\n", (unsigned long long)g_meta.actual_size);
    fprintf(out, "  \"segments\": [");
    for (i = 0; i < g_segment_count; i++) {
        const rs_segment *s = &g_segments[i];
        fprintf(out, "%s\n    {\"index\": %u, \"va_start\": \"0x%llx\", \"size\": %llu, \"file_start\": %llu, "
                     "\"p_flags\": %u}",
                i == 0 ? "" : ",", (unsigned)s->index, (unsigned long long)s->va_start,
                (unsigned long long)s->size, (unsigned long long)s->file_start, (unsigned)s->p_flags);
    }
    fprintf(out, "%s],\n", g_segment_count != 0 ? "\n  " : "");
    fprintf(out, "  \"blob_counts\": {\"index\": %llu, \"content\": %llu, \"string\": %llu, \"other\": %llu},\n",
            (unsigned long long)g_blob_counts[0], (unsigned long long)g_blob_counts[1],
            (unsigned long long)g_blob_counts[2], (unsigned long long)g_blob_counts[3]);
    fprintf(out, "  \"blobs\": [");
    for (i = 0; i < g_blob_count; i++) {
        const rs_blob *b = &g_blobs[i];
        fprintf(out, "%s\n    {\"kind\": %u, \"va\": \"0x%llx\", \"file_offset\": %llu}",
                i == 0 ? "" : ",", (unsigned)b->kind, (unsigned long long)b->va,
                (unsigned long long)b->file_offset);
    }
    fprintf(out, "%s],\n", g_blob_count != 0 ? "\n  " : "");
    fprintf(out, "  \"blob_ptr_arrays\": [");
    for (i = 0; i < g_ptr_group_count; i++) {
        const rs_ptr_group *pg = &g_ptr_groups[i];
        fprintf(out, "%s\n    {\"file_offset\": %llu, \"va\": \"0x%llx\", \"count\": %u}",
                i == 0 ? "" : ",", (unsigned long long)pg->file_offset, (unsigned long long)pg->va,
                (unsigned)pg->count);
    }
    fprintf(out, "%s],\n", g_ptr_group_count != 0 ? "\n  " : "");
    fprintf(out, "  \"tables\": [");
    for (i = 0; i < g_table_count; i++) {
        const rs_table *t = &g_tables[i];
        fprintf(out, "%s\n    {\"va\": \"0x%llx\", \"file_offset\": %llu, \"in_blob\": %s}",
                i == 0 ? "" : ",", (unsigned long long)t->va, (unsigned long long)t->file_offset,
                t->in_blob ? "true" : "false");
    }
    fprintf(out, "%s],\n", g_table_count != 0 ? "\n  " : "");
    fprintf(out, "  \"registries\": [");
    for (i = 0; i < g_reg_group_count; i++) {
        const rs_reg_group *g = &g_reg_groups[i];
        uint32_t j;
        uint32_t shown = g->count < 32u ? g->count : 32u;
        fprintf(out, "%s\n    {\"layout\": \"%s\", \"file_offset\": %llu, \"va\": \"0x%llx\", "
                     "\"blobs_file_offset\": %llu, \"blobs_va\": \"0x%llx\", \"count\": %u, \"entries\": [",
                i == 0 ? "" : ",", g->layout == 1u ? "ps5" : (g->layout == 2u ? "pe" : "unknown"),
                (unsigned long long)g->record_file_offset, (unsigned long long)g->record_va,
                (unsigned long long)g->blobs_file_offset, (unsigned long long)g->blobs_va,
                (unsigned)g->count);
        for (j = 0; j < shown; j++) {
            fprintf(out, "%s{\"key_id\": \"0x%016llx\", \"blob_va\": \"0x%llx\", \"blob_kind\": %u}",
                    j == 0 ? "" : ", ", (unsigned long long)g->entries[j].key_id,
                    (unsigned long long)g->entries[j].blob_va, (unsigned)g->entries[j].blob_kind);
        }
        fprintf(out, "]}");
    }
    fprintf(out, "%s],\n", g_reg_group_count != 0 ? "\n  " : "");
    fprintf(out, "  \"root_ivs\": [");
    for (i = 0; i < g_root_iv_count; i++) {
        const rs_root_iv *r = &g_root_ivs[i];
        fprintf(out, "%s\n    {\"insn_va\": \"0x%llx\", \"insn_file_offset\": %llu, \"iv_va\": \"0x%llx\", "
                     "\"iv_file_offset\": %llu, \"mapped\": %s}",
                i == 0 ? "" : ",", (unsigned long long)r->insn_va, (unsigned long long)r->file_offset,
                (unsigned long long)r->iv_va, (unsigned long long)r->iv_file_offset,
                r->iv_found ? "true" : "false");
    }
    fprintf(out, "%s],\n", g_root_iv_count != 0 ? "\n  " : "");
    fprintf(out, "  \"table_ref_ivs\": [");
    for (i = 0; i < g_ref_iv_count; i++) {
        const rs_ref_iv *r = &g_ref_ivs[i];
        fprintf(out, "%s\n    {\"ref_field_va\": \"0x%llx\", \"ref_target_va\": \"0x%llx\", "
                     "\"table_va\": \"0x%llx\", \"iv_va\": \"0x%llx\", \"iv_file_offset\": %llu}",
                i == 0 ? "" : ",", (unsigned long long)r->ref_field_va,
                (unsigned long long)r->ref_target_va, (unsigned long long)r->table_va,
                (unsigned long long)r->iv_va, (unsigned long long)r->iv_file_offset);
    }
    fprintf(out, "%s],\n", g_ref_iv_count != 0 ? "\n  " : "");
    fprintf(out, "  \"key_material_printed\": false,\n");
    fprintf(out, "  \"userland_only\": true\n}\n");
    ok = fclose(out) == 0;
    if (!ok || rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *candidates[] = RS_KEYPROBE_CANDIDATES;
    int fd = -1;
    const char *src = NULL;
    uint8_t *prefix;
    size_t got = 0;
    int64_t actual = -1;
    char error[128] = "";
    uint32_t i;
    int result = 1;

    mkdir(RS_KEYPROBE_STATE_DIR, 0700);
    g_log = fopen(RS_KEYPROBE_LOG_PATH, "a");
    log_line("=== rs_keyprobe start (userland only, read-only shapes) ===");
    if (argc > 1 && argv[1] != NULL && argv[1][0] != 0) {
        fd = open(argv[1], O_RDONLY);
        if (fd >= 0) {
            src = argv[1];
        }
    }
    for (i = 0; fd < 0 && i < (uint32_t)(sizeof candidates / sizeof candidates[0]); i++) {
        fd = open(candidates[i], O_RDONLY);
        if (fd >= 0) {
            src = candidates[i];
        }
    }
    if (fd < 0) {
        snprintf(error, sizeof error, "no candidate eboot.bin opened");
        log_line("RESULT FAIL: %s", error);
        write_json(RS_KEYPROBE_JSON_PATH, "", error);
        return 1;
    }
    actual = (int64_t)lseek(fd, 0, SEEK_END);
    if (actual < 0) {
        actual = -1;
    }
    if (lseek(fd, 0, SEEK_SET) < 0) {
        close(fd);
        snprintf(error, sizeof error, "cannot seek eboot.bin");
        log_line("RESULT FAIL: %s", error);
        return 1;
    }
    prefix = malloc(RS_PREFIX_CAP);
    if (prefix == NULL) {
        close(fd);
        snprintf(error, sizeof error, "no memory");
        log_line("RESULT FAIL: %s", error);
        return 1;
    }
    while (got < RS_PREFIX_CAP) {
        ssize_t n = read(fd, prefix + got, RS_PREFIX_CAP - got);
        if (n < 0) {
            break;
        }
        if (n == 0) {
            break;
        }
        got += (size_t)n;
    }
    if (parse_meta(prefix, got, actual) != 0) {
        free(prefix);
        close(fd);
        snprintf(error, sizeof error, "SELF/ELF header parse failed");
        log_line("RESULT FAIL: %s", error);
        write_json(RS_KEYPROBE_JSON_PATH, src, error);
        return 1;
    }
    free(prefix);
    log_line("path=%s actual_size=%lld is_self=%d elf_valid=%d", src, (long long)actual, g_meta.is_self,
             g_meta.elf_valid);
    build_segments();
    log_line("segments=%u blobs=%u", (unsigned)g_segment_count, (unsigned)g_blob_count);
    for (i = 0; i < g_segment_count; i++) {
        const rs_segment *s = &g_segments[i];
        log_line("segment[%u] phdr=%u va=0x%llx size=0x%llx file=0x%llx flags=%u", (unsigned)i,
                 (unsigned)s->index, (unsigned long long)s->va_start, (unsigned long long)s->size,
                 (unsigned long long)s->file_start, (unsigned)s->p_flags);
    }
    uint64_t file_size = actual >= 0 ? (uint64_t)actual : (g_meta.is_self ? g_meta.entry_off[g_meta.num_entries - 1] +
                                                                                  g_meta.entry_stored[g_meta.num_entries - 1]
                                                                            : 0);
    scan_stream(fd, file_size);
    scan_blob_ptr_groups(fd, file_size);
    log_line("blob_counts index=%llu content=%llu string=%llu other=%llu kept=%u",
             (unsigned long long)g_blob_counts[0], (unsigned long long)g_blob_counts[1],
             (unsigned long long)g_blob_counts[2], (unsigned long long)g_blob_counts[3], (unsigned)g_blob_count);
    /* Scan readable non-executable segments for white-box table blocks. */
    for (i = 0; i < g_segment_count; i++) {
        const rs_segment *s = &g_segments[i];
        if ((s->p_flags & 1u) == 0u) {
            scan_tables_in_segment(fd, s);
        }
    }
    /* Scan the executable segment for table references and IV loads near them, then
     * for the root IV load + root key id store. */
    for (i = 0; i < g_segment_count; i++) {
        const rs_segment *s = &g_segments[i];
        if ((s->p_flags & 1u) != 0u) {
            scan_table_refs_for_iv(fd, s);
            scan_root_iv(fd, s);
        }
    }
    correlate_registry();
    if (write_json(RS_KEYPROBE_JSON_PATH, src, "") != 0) {
        snprintf(error, sizeof error, "could not write %s", RS_KEYPROBE_JSON_PATH);
        log_line("RESULT FAIL: %s", error);
        close(fd);
        return 3;
    }
    log_line("wrote %s", RS_KEYPROBE_JSON_PATH);
    log_line("RESULT PASS blobs=%u tables=%u registries=%u root_ivs=%u table_ref_ivs=%u",
             (unsigned)g_blob_count, (unsigned)g_table_count, (unsigned)g_reg_group_count,
             (unsigned)g_root_iv_count, (unsigned)g_ref_iv_count);
    close(fd);
    result = 0;
    return result;
}
