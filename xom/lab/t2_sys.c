/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 RetailStack contributors
 *
 * Guarded SDK wrappers for the T2 lab. See t2_sys.h.
 * No game or other-process target exists here: all kernel calls take
 * g_self_pid and only ranges inside regions mapped by t2_sys_mmap_rw().
 */
#include "t2_sys.h"
#include "t2_plan.h"

#include <pthread.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <ps5/kernel.h>

/* Public SDK headers omit these two symbols, but crt1.o defines them
 * (seen in /tmp/sdk-src/crt/kernel.h and crt/kernel.c). Signatures match. */
extern unsigned long KERNEL_ADDRESS_DMAP_BASE;
int kernel_proc_getpaddr(pid_t pid, unsigned long vaddr,
                         unsigned long *paddr, unsigned long *plen);
long __crt_syscall(long sysno, ...);

struct t2_owned_region {
    uint64_t addr;
    size_t len;
};

static struct t2_owned_region g_regions[T2_MAX_OWNED_REGIONS];
static int g_region_count;
static int g_ready;
static pid_t g_self_pid;
static uint64_t g_dmap_base;

int t2_sys_ready(void)
{
    return g_ready;
}

long t2_sys_self_pid(void)
{
    return (long)g_self_pid;
}

uint64_t t2_sys_dmap_base(void)
{
    return g_dmap_base;
}

int t2_sys_init(void)
{
    long pid;

    if (g_ready) {
        return 0;
    }
    pid = (long)getpid();
    if (!t2_self_pid_ok(pid)) {
        return -1;
    }
    g_self_pid = (pid_t)pid;
    g_dmap_base = (uint64_t)KERNEL_ADDRESS_DMAP_BASE;
    if (!t2_dmap_base_ok(g_dmap_base)) {
        g_dmap_base = 0;
        return -2;
    }
    g_region_count = 0;
    memset(g_regions, 0, sizeof(g_regions));
    g_ready = 1;
    return 0;
}

int t2_sys_region_owned(uint64_t addr, size_t len)
{
    if (!g_ready) {
        return 0;
    }
    for (int i = 0; i < g_region_count; i++) {
        if (t2_region_range_ok(g_regions[i].addr, g_regions[i].len, addr, len)) {
            return 1;
        }
    }
    return 0;
}

int t2_sys_mmap_rw(size_t len, void **out)
{
    long raw;
    uint64_t addr;

    if (!g_ready || out == NULL || !t2_region_size_ok(len) ||
        g_region_count >= T2_MAX_OWNED_REGIONS) {
        return -1;
    }
    *out = NULL;
    /* SYS_mmap(477): addr, len, prot, flags, fd, offset. */
    raw = __crt_syscall(SYS_mmap, (long)0, (long)len,
                        (long)(PROT_READ | PROT_WRITE),
                        (long)(MAP_PRIVATE | MAP_ANONYMOUS),
                        (long)-1, (long)0);
    if (raw < 0) {
        return -2;
    }
    addr = (uint64_t)raw;
    if (!t2_region_addr_ok(addr, len)) {
        return -3;
    }
    g_regions[g_region_count].addr = addr;
    g_regions[g_region_count].len = len;
    g_region_count++;
    *out = (void *)(uintptr_t)addr;
    return 0;
}

int t2_sys_vma_prot(uint64_t addr, size_t len)
{
    if (!g_ready || !t2_sys_region_owned(addr, len)) {
        return -1;
    }
    return kernel_get_vmem_protection(g_self_pid, (intptr_t)addr, len);
}

/* Size of the next DMAP chunk, bounded by the 4 KiB small page and len. */
static size_t chunk_at(uint64_t addr, size_t remaining)
{
    size_t to_small = T2_SMALL_PAGE_SIZE -
                      (size_t)(addr & (uint64_t)(T2_SMALL_PAGE_SIZE - 1));
    return to_small < remaining ? to_small : remaining;
}

/* Validates one chunk and returns its validated DMAP address. */
static int dmap_place(uint64_t addr, size_t chunk_len, uint64_t *place)
{
    unsigned long phys = 0;
    unsigned long plen = 0;
    uint64_t dmap = 0;
    int rc;

    if (!g_ready || place == NULL || chunk_len == 0 ||
        chunk_len > T2_SMALL_PAGE_SIZE ||
        !t2_sys_region_owned(addr, chunk_len)) {
        return -1;
    }
    rc = kernel_proc_getpaddr(g_self_pid, (unsigned long)addr, &phys, &plen);
    if (rc != 0) {
        return -2;
    }
    if (!t2_dmap_chunk_ok(addr, chunk_len, (uint64_t)phys, (uint64_t)plen)) {
        return -3;
    }
    if (!t2_dmap_addr_ok(g_dmap_base, (uint64_t)phys, addr, chunk_len, &dmap)) {
        return -4;
    }
    *place = dmap;
    return 0;
}

int t2_sys_paddr(uint64_t addr, size_t len, uint64_t *paddr, uint64_t *plen)
{
    size_t off = 0;
    int have_first = 0;
    uint64_t first_phys = 0;
    uint64_t first_len = 0;

    if (!g_ready || len == 0 || !t2_sys_region_owned(addr, len)) {
        return -1;
    }
    while (off < len) {
        size_t chunk = chunk_at(addr + off, len - off);
        unsigned long phys = 0;
        unsigned long pl = 0;
        uint64_t place = 0;
        if (kernel_proc_getpaddr(g_self_pid, (unsigned long)(addr + off),
                                 &phys, &pl) != 0) {
            return -2;
        }
        if (!t2_dmap_chunk_ok(addr + off, chunk, (uint64_t)phys, (uint64_t)pl)) {
            return -3;
        }
        if (!t2_dmap_addr_ok(g_dmap_base, (uint64_t)phys, addr + off, chunk, &place)) {
            return -4;
        }
        if (!have_first) {
            first_phys = (uint64_t)phys;
            first_len = (uint64_t)pl;
            have_first = 1;
        }
        off += chunk;
    }
    if (paddr != NULL) {
        *paddr = first_phys;
    }
    if (plen != NULL) {
        *plen = first_len;
    }
    return 0;
}

int t2_sys_dmap_write(uint64_t addr, const void *src, size_t len)
{
    size_t off = 0;

    if (!g_ready || src == NULL || len == 0 || !t2_sys_region_owned(addr, len)) {
        return -1;
    }
    while (off < len) {
        size_t chunk = chunk_at(addr + off, len - off);
        uint64_t place = 0;
        int rc = dmap_place(addr + off, chunk, &place);
        if (rc != 0) {
            return rc;
        }
        if (kernel_copyin((const uint8_t *)src + off, (intptr_t)place, chunk) != 0) {
            return -5;
        }
        off += chunk;
    }
    return 0;
}

int t2_sys_dmap_fill(uint64_t addr, uint64_t word, size_t len)
{
    uint8_t tmp[T2_SMALL_PAGE_SIZE];
    size_t off = 0;

    if (!g_ready || len == 0 || !t2_sys_region_owned(addr, len)) {
        return -1;
    }
    if (t2_fill_word(tmp, sizeof(tmp), word) != 0) {
        return -1;
    }
    while (off < len) {
        size_t chunk = chunk_at(addr + off, len - off);
        int rc = t2_sys_dmap_write(addr + off, tmp, chunk);
        if (rc != 0) {
            return rc;
        }
        off += chunk;
    }
    return 0;
}

int t2_sys_dmap_readback(uint64_t addr, void *dst, size_t len)
{
    size_t off = 0;

    if (!g_ready || dst == NULL || len == 0 || !t2_sys_region_owned(addr, len)) {
        return -1;
    }
    while (off < len) {
        size_t chunk = chunk_at(addr + off, len - off);
        uint64_t place = 0;
        int rc = dmap_place(addr + off, chunk, &place);
        if (rc != 0) {
            return rc;
        }
        if (kernel_copyout((intptr_t)place, (uint8_t *)dst + off, chunk) != 0) {
            return -5;
        }
        off += chunk;
    }
    return 0;
}

int t2_sys_dmap_check(uint64_t addr, size_t len, uint64_t word)
{
    uint8_t tmp[T2_SMALL_PAGE_SIZE];
    size_t off = 0;

    if (!g_ready || len == 0 || !t2_sys_region_owned(addr, len)) {
        return -1;
    }
    while (off < len) {
        size_t chunk = chunk_at(addr + off, len - off);
        uint64_t place = 0;
        int rc = dmap_place(addr + off, chunk, &place);
        if (rc != 0) {
            return rc;
        }
        memset(tmp, 0, sizeof(tmp));
        if (kernel_copyout((intptr_t)place, tmp, chunk) != 0) {
            return -5;
        }
        if (t2_check_word(tmp, chunk, word) != 0) {
            return -6;
        }
        off += chunk;
    }
    return 0;
}

static int mprotect_own(uint64_t addr, size_t len, int prot)
{
    if (!g_ready || len == 0 || !t2_sys_region_owned(addr, len)) {
        return -1;
    }
    if (kernel_mprotect(g_self_pid, (intptr_t)addr, len, prot) != 0) {
        return -2;
    }
    return 0;
}

int t2_sys_kernel_mprotect_rw(uint64_t addr, size_t len)
{
    return mprotect_own(addr, len, PROT_READ | PROT_WRITE);
}

int t2_sys_kernel_mprotect_rwx(uint64_t addr, size_t len)
{
    return mprotect_own(addr, len, PROT_READ | PROT_WRITE | PROT_EXEC);
}

int t2_sys_kernel_mprotect_rx(uint64_t addr, size_t len)
{
    return mprotect_own(addr, len, PROT_READ | PROT_EXEC);
}

int t2_sys_syscall_mprotect_ro(uint64_t addr, size_t len)
{
    long rc;

    if (!g_ready || len == 0 || !t2_sys_region_owned(addr, len)) {
        return -1;
    }
    rc = __crt_syscall(SYS_mprotect, (long)(uintptr_t)addr, (long)len,
                       (long)PROT_READ);
    return rc == 0 ? 0 : -2;
}

int t2_sys_user_write(uint64_t addr, const void *src, size_t len)
{
    volatile uint8_t *dst;

    if (!g_ready || src == NULL || len == 0 || !t2_sys_region_owned(addr, len)) {
        return -1;
    }
    dst = (volatile uint8_t *)(uintptr_t)addr;
    for (size_t i = 0; i < len; i++) {
        dst[i] = ((const uint8_t *)src)[i];
    }
    return 0;
}

int t2_sys_user_read(uint64_t addr, void *dst, size_t len)
{
    volatile const uint8_t *src;

    if (!g_ready || dst == NULL || len == 0 || !t2_sys_region_owned(addr, len)) {
        return -1;
    }
    src = (volatile const uint8_t *)(uintptr_t)addr;
    for (size_t i = 0; i < len; i++) {
        ((uint8_t *)dst)[i] = src[i];
    }
    return 0;
}

static int user_fill_words(uint64_t addr, size_t len, uint64_t word)
{
    volatile uint64_t *dst;

    if (!g_ready || len == 0 || (len % sizeof(uint64_t)) != 0 ||
        (addr % sizeof(uint64_t)) != 0 || !t2_sys_region_owned(addr, len)) {
        return -1;
    }
    dst = (volatile uint64_t *)(uintptr_t)addr;
    for (size_t off = 0; off < len; off += sizeof(uint64_t)) {
        dst[off / sizeof(uint64_t)] = word;
    }
    return 0;
}

static int user_check_words(uint64_t addr, size_t len, uint64_t word)
{
    volatile const uint64_t *src;

    if (!g_ready || len == 0 || (len % sizeof(uint64_t)) != 0 ||
        (addr % sizeof(uint64_t)) != 0 || !t2_sys_region_owned(addr, len)) {
        return -1;
    }
    src = (volatile const uint64_t *)(uintptr_t)addr;
    for (size_t off = 0; off < len; off += sizeof(uint64_t)) {
        if (src[off / sizeof(uint64_t)] != word) {
            return -2;
        }
    }
    return 0;
}

int t2_sys_user_fill(uint64_t addr, size_t len, uint64_t word)
{
    return user_fill_words(addr, len, word);
}

int t2_sys_user_check(uint64_t addr, size_t len, uint64_t word)
{
    return user_check_words(addr, len, word);
}

int t2_sys_user_fill_own(uint64_t addr, size_t len)
{
    return user_fill_words(addr, len, addr);
}

int t2_sys_user_check_own(uint64_t addr, size_t len)
{
    return user_check_words(addr, len, addr);
}

int t2_sys_user_zero(uint64_t addr, size_t len)
{
    volatile uint8_t *dst;

    if (!g_ready || len == 0 || !t2_sys_region_owned(addr, len)) {
        return -1;
    }
    dst = (volatile uint8_t *)(uintptr_t)addr;
    for (size_t i = 0; i < len; i++) {
        dst[i] = 0;
    }
    return 0;
}

int t2_sys_user_check_zero(uint64_t addr, size_t len)
{
    volatile const uint8_t *src;

    if (!g_ready || len == 0 || !t2_sys_region_owned(addr, len)) {
        return -1;
    }
    src = (volatile const uint8_t *)(uintptr_t)addr;
    for (size_t i = 0; i < len; i++) {
        if (src[i] != 0) {
            return -2;
        }
    }
    return 0;
}

struct t2_thread_call {
    int (*fn)(void *);
    void *arg;
    int result;
};

/* One thread at a time per payload process. Static storage keeps the worker
 * from ever pointing at a dead stack frame. */
static struct t2_thread_call g_thread_call;

static void *thread_entry(void *arg)
{
    struct t2_thread_call *call = (struct t2_thread_call *)arg;
    call->result = call->fn(call->arg);
    return NULL;
}

int t2_sys_thread_create_join(int (*fn)(void *), void *arg, int *fn_result)
{
    pthread_t thread;
    void *join_result = NULL;
    int rc;

    if (fn == NULL) {
        return -1;
    }
    g_thread_call.fn = fn;
    g_thread_call.arg = arg;
    g_thread_call.result = -9999;
    rc = pthread_create(&thread, NULL, thread_entry, &g_thread_call);
    if (rc != 0) {
        return -2;
    }
    rc = pthread_join(thread, &join_result);
    if (rc != 0) {
        /* The worker may still use the caller's stack arguments. Never
         * return from here; terminate this payload process immediately. */
        _exit(6);
        return -3;
    }
    if (fn_result != NULL) {
        *fn_result = g_thread_call.result;
    }
    return 0;
}
