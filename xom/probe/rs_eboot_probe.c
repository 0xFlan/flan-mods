/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 RetailStack contributors
 *
 * rs_eboot_probe.elf — small userland payload that reads only the start of
 * the mounted GTA VI (PPSA01547) eboot.bin and writes its SELF header,
 * SELF entries, embedded ELF header and program headers as JSON.
 *
 * Userland only: it opens a file read-only, reads at most 64 KiB, writes a
 * log and a small JSON file under /data.  It makes NO kernel calls, no
 * memory writes into any other process, and it never copies or sends the
 * whole eboot.bin (the mounted file is ~194 MB; an FTP RETR of it caused a
 * kernel panic before).
 *
 * Output:
 *   /data/rs/eboot-probe.json   header/entries/ELF header as JSON
 *   /data/rs_eboot_probe.log    the same facts as plain text lines (append)
 *   stdout                      the same lines
 *
 * Exit codes: 0 header parsed and JSON written, 1 no candidate readable or
 * the file is not an ELF/PS5 SELF, 3 JSON could not be written.
 *
 * Layout facts follow tools/rs_archive/rs_archive/eboot/self2elf.py:
 *   SELF header 32 B: magic, version, mode, endian, attrs, word8,
 *                     header_size, meta_size, file_size, num_entries, flags, pad
 *   SELF entry  32 B: props, offset, enc_size, dec_size
 *   ELF header  at 0x20 + 32 * num_entries
 */
#include <fcntl.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef RS_PROBE_STATE_DIR
#define RS_PROBE_STATE_DIR "/data/rs"
#endif
#ifndef RS_PROBE_JSON_PATH
#define RS_PROBE_JSON_PATH RS_PROBE_STATE_DIR "/eboot-probe.json"
#endif
#ifndef RS_PROBE_LOG_PATH
#define RS_PROBE_LOG_PATH "/data/rs_eboot_probe.log"
#endif
#ifndef RS_PROBE_CANDIDATES
#define RS_PROBE_CANDIDATES                                                                                     \
    {                                                                                                           \
        "/mnt/sandbox/pfsmnt/PPSA01547-app0/eboot.bin",                                                         \
            "/mnt/sandbox/pfsmnt/PPSA01547-app0-patch0-union/eboot.bin",                                        \
            "/mnt/sandbox/pfsmnt/PPSA01547-patch0-union/eboot.bin",                                             \
    }
#endif

#define RS_PROBE_READ_CAP 65536u
#define RS_SELF_MAGIC 0xEEF51454u
#define RS_SELF_HEADER_SIZE 32u
#define RS_SELF_ENTRY_SIZE 32u
#define RS_ELF_HEADER_SIZE 64u
#define RS_ELF_PHDR_SIZE 56u
#define RS_MAX_SELF_ENTRIES 512u
#define RS_MAX_ELF_PHDRS 512u
#define RS_SHOW_CAP 64u

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint8_t mode;
    uint8_t endian;
    uint8_t attrs;
    uint32_t word8;
    uint16_t header_size;
    uint16_t meta_size;
    uint64_t file_size;
    uint16_t num_entries;
    uint16_t flags;
    uint32_t pad;
} rs_self_header;

typedef struct {
    uint64_t props;
    uint64_t offset;
    uint64_t enc_size;
    uint64_t dec_size;
} rs_self_entry;

typedef struct {
    int ok;
    char error[96];
    char path[160];
    size_t got;
    int64_t actual_size;

    int is_self;
    rs_self_header sh;
    int xo_eligible;
    uint32_t entries_shown;
    int entries_complete;
    uint64_t elf_off;

    int elf_valid;
    uint8_t ident[16];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
    uint32_t phdrs_shown;
    int phdrs_complete;
    int paid_valid;
    uint64_t paid_offset;
    uint64_t paid;
} rs_probe;

static uint8_t g_buf[RS_PROBE_READ_CAP];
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

    memcpy(&v, p, sizeof(v));
    return v;
}

static uint32_t rd32(const uint8_t *p)
{
    uint32_t v;

    memcpy(&v, p, sizeof(v));
    return v;
}

static uint64_t rd64(const uint8_t *p)
{
    uint64_t v;

    memcpy(&v, p, sizeof(v));
    return v;
}

static int is_xo_eligible_word(uint32_t word8)
{
    uint32_t v = ((word8 >> 8) & 0xFu) + ((word8 >> 20) & 0xF00u);

    return v == 0x101u || v == 0x102u;
}

static int read_prefix(const char *path, uint8_t *buf, size_t cap, size_t *got, int64_t *total, int *open_err)
{
    int fd;
    off_t end;

    *got = 0;
    *total = -1;
    *open_err = 0;
    fd = open(path, O_RDONLY);
    if (fd < 0) {
        *open_err = 1;
        return -1;
    }
    end = lseek(fd, 0, SEEK_END);
    if (end >= 0) {
        *total = (int64_t)end;
        if (lseek(fd, 0, SEEK_SET) < 0) {
            *total = -1;
        }
    }
    while (*got < cap) {
        ssize_t n = read(fd, buf + *got, cap - *got);

        if (n < 0) {
            close(fd);
            return -1;
        }
        if (n == 0) {
            break;
        }
        *got += (size_t)n;
    }
    close(fd);
    return 0;
}

/* Bounds of the embedded ELF view inside g_buf. */
static size_t elf_view_size(const rs_probe *p)
{
    uint64_t limit;
    size_t avail;

    if (!p->is_self) {
        return p->got;
    }
    if (p->elf_off >= (uint64_t)p->got) {
        return 0;
    }
    avail = p->got - (size_t)p->elf_off;
    limit = p->sh.file_size > p->elf_off ? p->sh.file_size - p->elf_off : 0;
    if (p->actual_size >= 0 && (uint64_t)p->actual_size > p->elf_off) {
        uint64_t real = (uint64_t)p->actual_size - p->elf_off;

        if (real < limit) {
            limit = real;
        }
    }
    if ((uint64_t)avail > limit) {
        avail = (size_t)limit;
    }
    return avail;
}

static void parse_elf_view(rs_probe *p)
{
    const uint8_t *view;
    size_t n;
    uint64_t ph_end;
    uint64_t rel_paid;
    uint32_t shown;

    view = g_buf + (p->is_self ? (size_t)p->elf_off : 0);
    n = elf_view_size(p);
    if (n < RS_ELF_HEADER_SIZE) {
        snprintf(p->error, sizeof(p->error), "%s ELF header is beyond the %u byte prefix",
                 p->is_self ? "embedded" : "file", RS_PROBE_READ_CAP);
        return;
    }
    memcpy(p->ident, view, 16);
    if (p->ident[0] != 0x7Fu || p->ident[1] != 'E' || p->ident[2] != 'L' || p->ident[3] != 'F') {
        snprintf(p->error, sizeof(p->error), "%s ELF magic missing", p->is_self ? "embedded" : "file");
        return;
    }
    if (p->ident[4] != 2u || p->ident[5] != 1u) {
        snprintf(p->error, sizeof(p->error), "%s ELF is not ELF64 little-endian",
                 p->is_self ? "embedded" : "file");
        return;
    }
    p->e_type = rd16(view + 16);
    p->e_machine = rd16(view + 18);
    p->e_version = rd32(view + 20);
    p->e_entry = rd64(view + 24);
    p->e_phoff = rd64(view + 32);
    p->e_shoff = rd64(view + 40);
    p->e_flags = rd32(view + 48);
    p->e_ehsize = rd16(view + 52);
    p->e_phentsize = rd16(view + 54);
    p->e_phnum = rd16(view + 56);
    p->e_shentsize = rd16(view + 58);
    p->e_shnum = rd16(view + 60);
    p->e_shstrndx = rd16(view + 62);
    if (p->e_phentsize != RS_ELF_PHDR_SIZE) {
        snprintf(p->error, sizeof(p->error), "unexpected ELF phentsize %u", (unsigned)p->e_phentsize);
        return;
    }
    if (p->e_phnum > RS_MAX_ELF_PHDRS) {
        snprintf(p->error, sizeof(p->error), "ELF phnum %u exceeds cap %u", (unsigned)p->e_phnum,
                 RS_MAX_ELF_PHDRS);
        return;
    }
    if (p->e_phoff < RS_ELF_HEADER_SIZE || p->e_phoff > (uint64_t)n ||
        (uint64_t)p->e_phnum > ((uint64_t)n - p->e_phoff) / RS_ELF_PHDR_SIZE) {
        snprintf(p->error, sizeof(p->error), "ELF program headers are beyond the %u byte prefix",
                 RS_PROBE_READ_CAP);
        return;
    }
    p->elf_valid = 1;
    ph_end = p->e_phoff + (uint64_t)p->e_phnum * RS_ELF_PHDR_SIZE;
    shown = p->e_phnum < RS_SHOW_CAP ? p->e_phnum : RS_SHOW_CAP;
    p->phdrs_shown = shown;
    p->phdrs_complete = shown == p->e_phnum;
    /* self2elf.py: PAID sits at the 16-byte aligned end of the program headers. */
    rel_paid = (ph_end + 15u) & ~(uint64_t)15u;
    p->paid_offset = (p->is_self ? p->elf_off : 0) + rel_paid;
    if (rel_paid + 8u <= (uint64_t)n) {
        p->paid_valid = 1;
        p->paid = rd64(view + (size_t)rel_paid);
    }
}

static void parse_probe(rs_probe *p)
{
    const uint8_t *b = g_buf;
    uint32_t magic;
    uint32_t entries_shown;
    uint64_t entries_end;

    if (p->got < 4u) {
        snprintf(p->error, sizeof(p->error), "read only %u bytes", (unsigned)p->got);
        return;
    }
    magic = rd32(b);
    if (magic == RS_SELF_MAGIC) {
        p->is_self = 1;
        if (p->got < RS_SELF_HEADER_SIZE) {
            snprintf(p->error, sizeof(p->error), "SELF header shorter than 32 bytes");
            return;
        }
        p->sh.magic = magic;
        p->sh.version = b[4];
        p->sh.mode = b[5];
        p->sh.endian = b[6];
        p->sh.attrs = b[7];
        p->sh.word8 = rd32(b + 8);
        p->sh.header_size = rd16(b + 12);
        p->sh.meta_size = rd16(b + 14);
        p->sh.file_size = rd64(b + 16);
        p->sh.num_entries = rd16(b + 24);
        p->sh.flags = rd16(b + 26);
        p->sh.pad = rd32(b + 28);
        p->xo_eligible = is_xo_eligible_word(p->sh.word8);
        if (p->sh.header_size < RS_SELF_HEADER_SIZE || p->sh.header_size > 0x1000u) {
            snprintf(p->error, sizeof(p->error), "SELF header_size %u is not supported",
                     (unsigned)p->sh.header_size);
            return;
        }
        if (p->sh.num_entries > RS_MAX_SELF_ENTRIES) {
            snprintf(p->error, sizeof(p->error), "SELF num_entries %u exceeds cap %u",
                     (unsigned)p->sh.num_entries, RS_MAX_SELF_ENTRIES);
            return;
        }
        entries_end = RS_SELF_HEADER_SIZE + (uint64_t)RS_SELF_ENTRY_SIZE * p->sh.num_entries;
        if (entries_end > (uint64_t)p->got) {
            snprintf(p->error, sizeof(p->error), "SELF entries are beyond the %u byte prefix",
                     RS_PROBE_READ_CAP);
            return;
        }
        entries_shown = p->sh.num_entries < RS_SHOW_CAP ? p->sh.num_entries : RS_SHOW_CAP;
        p->entries_shown = entries_shown;
        p->entries_complete = entries_shown == p->sh.num_entries;
        p->elf_off = entries_end;
        parse_elf_view(p);
        return;
    }
    if (b[0] == 0x7Fu && b[1] == 'E' && b[2] == 'L' && b[3] == 'F') {
        parse_elf_view(p);
        return;
    }
    snprintf(p->error, sizeof(p->error), "file is neither ELF nor PS5 SELF (magic 0x%08x)", (unsigned)magic);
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

static void write_json(FILE *out, const rs_probe *p)
{
    uint32_t i;

    fprintf(out, "{\n");
    fprintf(out, "  \"schema\": \"rs-eboot-probe/1\",\n");
    fprintf(out, "  \"ok\": %s,\n", p->ok ? "true" : "false");
    fprintf(out, "  \"path\": ");
    if (p->path[0] != 0) {
        json_string(out, p->path);
    } else {
        fprintf(out, "null");
    }
    fprintf(out, ",\n  \"error\": ");
    if (p->error[0] != 0) {
        json_string(out, p->error);
    } else {
        fprintf(out, "null");
    }
    fprintf(out, ",\n  \"read_bytes\": %u,\n", (unsigned)p->got);
    if (p->actual_size >= 0) {
        fprintf(out, "  \"actual_size\": %llu,\n", (unsigned long long)p->actual_size);
    } else {
        fprintf(out, "  \"actual_size\": null,\n");
    }
    fprintf(out, "  \"is_self\": %s,\n", p->is_self ? "true" : "false");
    fprintf(out, "  \"is_elf\": %s,\n", (!p->is_self && p->elf_valid) ? "true" : "false");
    fprintf(out, "  \"xo_eligible\": %s,\n", p->is_self ? (p->xo_eligible ? "true" : "false") : "null");

    if (p->is_self) {
        fprintf(out, "  \"self\": {\n");
        fprintf(out, "    \"magic\": \"0x%08x\",\n", (unsigned)p->sh.magic);
        fprintf(out, "    \"version\": %u,\n", (unsigned)p->sh.version);
        fprintf(out, "    \"mode\": %u,\n", (unsigned)p->sh.mode);
        fprintf(out, "    \"endian\": %u,\n", (unsigned)p->sh.endian);
        fprintf(out, "    \"attrs\": %u,\n", (unsigned)p->sh.attrs);
        fprintf(out, "    \"word8\": \"0x%08x\",\n", (unsigned)p->sh.word8);
        fprintf(out, "    \"xo_eligible_word\": %s,\n", p->xo_eligible ? "true" : "false");
        fprintf(out, "    \"header_size\": %u,\n", (unsigned)p->sh.header_size);
        fprintf(out, "    \"meta_size\": %u,\n", (unsigned)p->sh.meta_size);
        fprintf(out, "    \"file_size\": %llu,\n", (unsigned long long)p->sh.file_size);
        fprintf(out, "    \"num_entries\": %u,\n", (unsigned)p->sh.num_entries);
        fprintf(out, "    \"flags\": %u,\n", (unsigned)p->sh.flags);
        fprintf(out, "    \"pad\": %u,\n", (unsigned)p->sh.pad);
        fprintf(out, "    \"entries_complete\": %s,\n", p->entries_complete ? "true" : "false");
        fprintf(out, "    \"entries\": [");
        for (i = 0; i < p->entries_shown; i++) {
            const uint8_t *e = g_buf + RS_SELF_HEADER_SIZE + (size_t)i * RS_SELF_ENTRY_SIZE;
            uint64_t props = rd64(e);

            fprintf(out, "%s\n      {\"index\": %u, \"props\": \"0x%016llx\", \"offset\": %llu, "
                         "\"enc_size\": %llu, \"dec_size\": %llu, \"is_ordered\": %s, "
                         "\"is_encrypted\": %s, \"is_signed\": %s, \"is_compressed\": %s, "
                         "\"has_blocks\": %s, \"segment_index\": %u}",
                    i == 0 ? "" : ",", (unsigned)i, (unsigned long long)props,
                    (unsigned long long)rd64(e + 8), (unsigned long long)rd64(e + 16),
                    (unsigned long long)rd64(e + 24), (props & 1u) ? "true" : "false",
                    (props & 2u) ? "true" : "false", (props & 4u) ? "true" : "false",
                    (props & 8u) ? "true" : "false", ((props >> 11) & 1u) ? "true" : "false",
                    (unsigned)((props >> 24) & 0xFFFFu));
        }
        fprintf(out, "%s],\n", p->entries_shown != 0 ? "\n    " : "");
        fprintf(out, "    \"elf_offset\": %llu\n", (unsigned long long)p->elf_off);
        fprintf(out, "  },\n");
    }

    if (p->elf_valid) {
        const uint8_t *view = g_buf + (p->is_self ? (size_t)p->elf_off : 0);

        fprintf(out, "  \"elf\": {\n");
        fprintf(out, "    \"offset\": %llu,\n", (unsigned long long)(p->is_self ? p->elf_off : 0));
        fprintf(out, "    \"magic_ok\": true,\n");
        fprintf(out, "    \"class\": %u,\n", (unsigned)p->ident[4]);
        fprintf(out, "    \"data\": %u,\n", (unsigned)p->ident[5]);
        fprintf(out, "    \"ident_version\": %u,\n", (unsigned)p->ident[6]);
        fprintf(out, "    \"osabi\": %u,\n", (unsigned)p->ident[7]);
        fprintf(out, "    \"type\": \"0x%x\",\n", (unsigned)p->e_type);
        fprintf(out, "    \"machine\": \"0x%x\",\n", (unsigned)p->e_machine);
        fprintf(out, "    \"version\": %u,\n", (unsigned)p->e_version);
        fprintf(out, "    \"entry\": \"0x%llx\",\n", (unsigned long long)p->e_entry);
        fprintf(out, "    \"phoff\": %llu,\n", (unsigned long long)p->e_phoff);
        fprintf(out, "    \"shoff\": %llu,\n", (unsigned long long)p->e_shoff);
        fprintf(out, "    \"flags\": \"0x%x\",\n", (unsigned)p->e_flags);
        fprintf(out, "    \"ehsize\": %u,\n", (unsigned)p->e_ehsize);
        fprintf(out, "    \"phentsize\": %u,\n", (unsigned)p->e_phentsize);
        fprintf(out, "    \"phnum\": %u,\n", (unsigned)p->e_phnum);
        fprintf(out, "    \"shentsize\": %u,\n", (unsigned)p->e_shentsize);
        fprintf(out, "    \"shnum\": %u,\n", (unsigned)p->e_shnum);
        fprintf(out, "    \"shstrndx\": %u,\n", (unsigned)p->e_shstrndx);
        fprintf(out, "    \"phdrs_complete\": %s,\n", p->phdrs_complete ? "true" : "false");
        fprintf(out, "    \"phdrs\": [");
        for (i = 0; i < p->phdrs_shown; i++) {
            const uint8_t *ph = view + (size_t)p->e_phoff + (size_t)i * RS_ELF_PHDR_SIZE;

            fprintf(out, "%s\n      {\"index\": %u, \"p_type\": \"0x%x\", \"p_flags\": %u, \"offset\": %llu, "
                         "\"vaddr\": \"0x%llx\", \"paddr\": \"0x%llx\", \"filesz\": %llu, \"memsz\": %llu, "
                         "\"align\": %llu}",
                    i == 0 ? "" : ",", (unsigned)i, (unsigned)rd32(ph), (unsigned)rd32(ph + 4),
                    (unsigned long long)rd64(ph + 8), (unsigned long long)rd64(ph + 16),
                    (unsigned long long)rd64(ph + 24), (unsigned long long)rd64(ph + 32),
                    (unsigned long long)rd64(ph + 40), (unsigned long long)rd64(ph + 48));
        }
        fprintf(out, "%s],\n", p->phdrs_shown != 0 ? "\n    " : "");
        if (p->paid_valid) {
            fprintf(out, "    \"paid_offset\": %llu,\n", (unsigned long long)p->paid_offset);
            fprintf(out, "    \"paid\": \"0x%016llx\"\n", (unsigned long long)p->paid);
        } else {
            fprintf(out, "    \"paid_offset\": null,\n");
            fprintf(out, "    \"paid\": null\n");
        }
        fprintf(out, "  },\n");
    } else {
        fprintf(out, "  \"elf\": null,\n");
    }
    fprintf(out, "  \"probe\": {\"userland_only\": true, \"read_cap\": %u}\n", (unsigned)RS_PROBE_READ_CAP);
    fprintf(out, "}\n");
}

static void log_probe(const rs_probe *p)
{
    uint32_t i;

    if (p->path[0] != 0) {
        log_line("path=%s read_bytes=%u actual_size=%lld", p->path, (unsigned)p->got,
                 (long long)p->actual_size);
    }
    if (p->error[0] != 0) {
        log_line("error=%s", p->error);
    }
    if (p->is_self) {
        log_line("self magic=0x%08x version=%u mode=%u endian=%u attrs=%u word8=0x%08x xo_eligible=%d "
                 "header_size=%u meta_size=%u file_size=%llu num_entries=%u flags=%u pad=%u",
                 (unsigned)p->sh.magic, (unsigned)p->sh.version, (unsigned)p->sh.mode,
                 (unsigned)p->sh.endian, (unsigned)p->sh.attrs, (unsigned)p->sh.word8, p->xo_eligible,
                 (unsigned)p->sh.header_size, (unsigned)p->sh.meta_size,
                 (unsigned long long)p->sh.file_size, (unsigned)p->sh.num_entries,
                 (unsigned)p->sh.flags, (unsigned)p->sh.pad);
        for (i = 0; i < p->entries_shown; i++) {
            const uint8_t *e = g_buf + RS_SELF_HEADER_SIZE + (size_t)i * RS_SELF_ENTRY_SIZE;
            uint64_t props = rd64(e);

            log_line("entry[%u] props=0x%016llx offset=%llu enc_size=%llu dec_size=%llu ordered=%u "
                     "encrypted=%u signed=%u compressed=%u has_blocks=%u segment_index=%u",
                     (unsigned)i, (unsigned long long)props, (unsigned long long)rd64(e + 8),
                     (unsigned long long)rd64(e + 16), (unsigned long long)rd64(e + 24),
                     (unsigned)(props & 1u), (unsigned)((props >> 1) & 1u),
                     (unsigned)((props >> 2) & 1u), (unsigned)((props >> 3) & 1u),
                     (unsigned)((props >> 11) & 1u), (unsigned)((props >> 24) & 0xFFFFu));
        }
        if (!p->entries_complete) {
            log_line("entries shown=%u of %u", (unsigned)p->entries_shown, (unsigned)p->sh.num_entries);
        }
    }
    if (p->elf_valid) {
        const uint8_t *view = g_buf + (p->is_self ? (size_t)p->elf_off : 0);
        uint64_t offset = p->is_self ? p->elf_off : 0;

        log_line("elf offset=%llu class=%u data=%u type=0x%x machine=0x%x entry=0x%llx phoff=%llu "
                 "shoff=%llu flags=0x%x ehsize=%u phentsize=%u phnum=%u shentsize=%u shnum=%u shstrndx=%u",
                 (unsigned long long)offset, (unsigned)p->ident[4], (unsigned)p->ident[5],
                 (unsigned)p->e_type, (unsigned)p->e_machine, (unsigned long long)p->e_entry,
                 (unsigned long long)p->e_phoff, (unsigned long long)p->e_shoff, (unsigned)p->e_flags,
                 (unsigned)p->e_ehsize, (unsigned)p->e_phentsize, (unsigned)p->e_phnum,
                 (unsigned)p->e_shentsize, (unsigned)p->e_shnum, (unsigned)p->e_shstrndx);
        for (i = 0; i < p->phdrs_shown; i++) {
            const uint8_t *ph = view + (size_t)p->e_phoff + (size_t)i * RS_ELF_PHDR_SIZE;

            log_line("phdr[%u] type=0x%x flags=%u offset=%llu vaddr=0x%llx filesz=%llu memsz=%llu align=%llu",
                     (unsigned)i, (unsigned)rd32(ph), (unsigned)rd32(ph + 4),
                     (unsigned long long)rd64(ph + 8), (unsigned long long)rd64(ph + 16),
                     (unsigned long long)rd64(ph + 32), (unsigned long long)rd64(ph + 40),
                     (unsigned long long)rd64(ph + 48));
        }
        if (p->paid_valid) {
            log_line("paid offset=%llu value=0x%016llx", (unsigned long long)p->paid_offset,
                     (unsigned long long)p->paid);
        } else {
            log_line("paid absent within read prefix");
        }
    }
}

int main(void)
{
    static const char *const candidates[] = RS_PROBE_CANDIDATES;
    rs_probe probe;
    FILE *out;
    const char *tmp_json = RS_PROBE_JSON_PATH ".tmp";
    int rc = 1;
    size_t i;
    int opened = 0;

    memset(&probe, 0, sizeof(probe));
    probe.actual_size = -1;
    g_log = fopen(RS_PROBE_LOG_PATH, "a");
    log_line("=== rs_eboot_probe start (userland only, read cap %u) ===", (unsigned)RS_PROBE_READ_CAP);

    for (i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        int open_err = 0;
        size_t got = 0;
        int64_t total = -1;

        if (read_prefix(candidates[i], g_buf, sizeof(g_buf), &got, &total, &open_err) == 0) {
            snprintf(probe.path, sizeof(probe.path), "%s", candidates[i]);
            probe.got = got;
            probe.actual_size = total;
            opened = 1;
            log_line("opened %s", probe.path);
            break;
        }
        log_line("candidate %s: %s", candidates[i], open_err ? "open failed" : "read failed");
    }

    if (!opened) {
        snprintf(probe.error, sizeof(probe.error), "no mounted eboot.bin candidate could be opened");
    } else {
        parse_probe(&probe);
        probe.ok = probe.error[0] == 0 && (probe.elf_valid || probe.is_self);
        if (!probe.ok && probe.error[0] == 0) {
            snprintf(probe.error, sizeof(probe.error), "header could not be parsed");
        }
    }
    log_probe(&probe);

    (void)mkdir(RS_PROBE_STATE_DIR, 0777);
    out = fopen(tmp_json, "w");
    if (out != NULL) {
        write_json(out, &probe);
        if (fflush(out) != 0 || ferror(out)) {
            fclose(out);
            out = NULL;
        } else if (fclose(out) != 0) {
            out = NULL;
        }
    }
    if (out == NULL || rename(tmp_json, RS_PROBE_JSON_PATH) != 0) {
        log_line("json: could not write %s", RS_PROBE_JSON_PATH);
        rc = 3;
    } else {
        log_line("json: wrote %s", RS_PROBE_JSON_PATH);
        rc = probe.ok ? 0 : 1;
    }
    log_line("RESULT %s exit=%d", probe.ok ? "PASS" : "FAIL", rc);
    if (g_log != NULL) {
        fclose(g_log);
    }
    return rc;
}
