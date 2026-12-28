/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 RetailStack contributors
 *
 * Thin, guarded wrappers around the only SDK primitives the T2 lab uses.
 * Compiled for the PS5 payload target only; never host tests.
 *
 * Every call is restricted to the payload's own pid and to regions that this
 * lab itself mapped through t2_sys_mmap_rw(). There is no way to name another
 * process, arbitrary kernel memory or any code page.
 */
#ifndef RS_T2_SYS_H
#define RS_T2_SYS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define T2_MAX_OWNED_REGIONS 4

/* Must run once before any other call. Checks own pid and that the SDK set
 * KERNEL_ADDRESS_DMAP_BASE. Returns 0, -1 (bad own pid) or -2 (no DMAP base). */
int t2_sys_init(void);
int t2_sys_ready(void);
long t2_sys_self_pid(void);
uint64_t t2_sys_dmap_base(void);

/* True only if [addr, addr+len) lies wholly inside a region mapped by this
 * lab and still tracked. All kernel helpers below enforce this. */
int t2_sys_region_owned(uint64_t addr, size_t len);

/* Fresh anonymous RW mapping via SYS_mmap(477): PROT_READ|PROT_WRITE,
 * MAP_PRIVATE|MAP_ANONYMOUS, addr=0, fd=-1, offset=0. Requires len == 16 KiB
 * (T2_REGION_SIZE) or 32 KiB (T2_FLOW_REGION_SIZE), returned address 16 KiB
 * aligned, and registers the region. */
int t2_sys_mmap_rw(size_t len, void **out);

/* VMA protection readback through kernel_get_vmem_protection (own pid only).
 * Returns the VMA prot (R=1,W=2,X=4) or -1 on error. */
int t2_sys_vma_prot(uint64_t addr, size_t len);

/* Preflight every 4 KiB chunk of the region: kernel_proc_getpaddr(own pid),
 * offsets, plen, DMAP alias. Outputs the first chunk's physical address/len. */
int t2_sys_paddr(uint64_t addr, size_t len, uint64_t *paddr, uint64_t *plen);

/* DMAP helpers: validate every chunk again immediately before use, then
 * kernel_copyin/kernel_copyout through KERNEL_ADDRESS_DMAP_BASE + paddr.
 * For this lab's own fresh page only; never a readability test for code. */
int t2_sys_dmap_write(uint64_t addr, const void *src, size_t len);
int t2_sys_dmap_fill(uint64_t addr, uint64_t word, size_t len);
int t2_sys_dmap_readback(uint64_t addr, void *dst, size_t len);
int t2_sys_dmap_check(uint64_t addr, size_t len, uint64_t word);

/* kernel_mprotect(own pid, own region, ...) only. Return 0 on success. */
int t2_sys_kernel_mprotect_rw(uint64_t addr, size_t len);
int t2_sys_kernel_mprotect_rwx(uint64_t addr, size_t len);
int t2_sys_kernel_mprotect_rx(uint64_t addr, size_t len);

/* SYS_mprotect(74) on an own fresh region, PROT_READ. Used only by the flow
 * stage's own thread to mirror the PR #8 sequence. */
int t2_sys_syscall_mprotect_ro(uint64_t addr, size_t len);

/* Guarded userland access to tracked own regions (volatile, own pid only). */
int t2_sys_user_write(uint64_t addr, const void *src, size_t len);
int t2_sys_user_read(uint64_t addr, void *dst, size_t len);
int t2_sys_user_fill(uint64_t addr, size_t len, uint64_t word);
int t2_sys_user_check(uint64_t addr, size_t len, uint64_t word);
int t2_sys_user_fill_own(uint64_t addr, size_t len);
int t2_sys_user_check_own(uint64_t addr, size_t len);
int t2_sys_user_zero(uint64_t addr, size_t len);
int t2_sys_user_check_zero(uint64_t addr, size_t len);

/* Run fn(arg) on one fresh own pthread and join it. Returns 0 if the thread
 * was created and joined; fn_result receives fn's return value. */
int t2_sys_thread_create_join(int (*fn)(void *), void *arg, int *fn_result);

#ifdef __cplusplus
}
#endif

#endif /* RS_T2_SYS_H */
