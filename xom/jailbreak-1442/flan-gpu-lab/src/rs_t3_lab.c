/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 RetailStack contributors
 *
 * rs_t3_lab.elf — T3 own GPU/DMA lab payload entry point.
 *
 * Default build: preflight and dry-run only.  No verified true-14.42 gc_abi
 * record exists yet, so no code path in the default build opens /dev/gc,
 * maps pages, submits PM4, or writes /data/rs/evidence.log.  Hardware mode
 * is compiled only behind RS_T3_HAVE_GC_ABI from a separate verified record
 * and requires an approved console run.
 */
#include "rs_t3_abi.h"
#include "rs_t3_fixture.h"
#include "rs_t3_hw.h"
#include "rs_t3_mock.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_hex(const char *label, const uint8_t *bytes, size_t len)
{
    printf("%s=", label);
    for (size_t i = 0; i < len; i++) {
        printf("%02x", bytes[i]);
    }
    printf("\n");
}

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int parse_hex16(const char *text, uint8_t out[RS_T3_MARKER_BYTES])
{
    if (text == NULL || strlen(text) != RS_T3_MARKER_BYTES * 2u) {
        return -1;
    }
    for (size_t i = 0; i < RS_T3_MARKER_BYTES; i++) {
        int hi = hex_value(text[i * 2u]);
        int lo = hex_value(text[i * 2u + 1u]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int parse_u64_hex(const char *text, uint64_t *out)
{
    char *end = NULL;
    unsigned long long value;
    if (text == NULL || out == NULL || text[0] == '\0') {
        return -1;
    }
    value = strtoull(text, &end, 0);
    if (end == text || *end != '\0') {
        return -1;
    }
    *out = (uint64_t)value;
    return 0;
}

static int run_preflight(void)
{
    rs_t3_gc_abi abi;
    rs_t3_region region;
    rs_t3_inputs inputs;
    uint32_t dwords[RS_T3_PM4_DWORDS];
    uint32_t opcode = 0;
    uint64_t src = 0;
    uint64_t dst = 0;
    uint32_t len = 0;
    uint8_t marker_a[RS_T3_MARKER_BYTES];
    uint8_t marker_b[RS_T3_MARKER_BYTES];
    rs_t3_report report;
    uint8_t bytes[RS_T3_REPORT_BYTES];
    rs_t3_report decoded;

    rs_t3_builtin_fixture(&abi, &region, &inputs);
    if (rs_t3_validate_gc_abi(&abi, 1) != RS_T3_PASS ||
        rs_t3_validate_inputs(&abi, &region, &inputs, 1) != RS_T3_PASS) {
        printf("preflight: FAIL fixture validation\n");
        return 1;
    }
    if (rs_t3_validate_gc_abi(&abi, 0) != RS_T3_ABI_INVALID) {
        printf("preflight: FAIL fixtureOnly ABI was not rejected for hardware mode\n");
        return 1;
    }
    if (rs_t3_pm4_encode(dwords, &abi, &region, &inputs) != 0 ||
        rs_t3_pm4_decode(dwords, RS_T3_PM4_DWORDS, &opcode, &src, &dst,
                         &len, marker_a, marker_b) != 0 ||
        opcode != abi.pm4_opcode || len != RS_T3_MARKER_BYTES ||
        src != region.base + RS_T3_DATA_PAGE_OFFSET + inputs.marker_a_offset ||
        dst != region.base + RS_T3_DATA_PAGE_OFFSET + inputs.marker_b_offset ||
        memcmp(marker_a, inputs.marker_a, RS_T3_MARKER_BYTES) != 0 ||
        memcmp(marker_b, inputs.marker_b, RS_T3_MARKER_BYTES) != 0) {
        printf("preflight: FAIL PM4 encode/decode\n");
        return 1;
    }
    memset(&report, 0, sizeof(report));
    report.magic = RS_T3_MAGIC;
    report.version = RS_T3_VERSION;
    report.report_bytes = RS_T3_REPORT_BYTES;
    report.status_code = RS_T3_PASS;
    report.phase_mask = RS_T3_PASS_PHASE_MASK;
    report.packet_count = RS_T3_PACKET_COUNT;
    report.vmid = abi.vmid;
    report.tlb_invalidations = RS_T3_TLB_INVALIDATIONS;
    report.exit_code = 0;
    report.flags = RS_T3_PASS_FLAGS;
    memcpy(report.gc_abi_id, abi.id, sizeof(report.gc_abi_id));
    memcpy(report.marker_a, inputs.marker_a, RS_T3_MARKER_BYTES);
    memcpy(report.marker_b, inputs.marker_b, RS_T3_MARKER_BYTES);
    memcpy(report.guard, inputs.guard, RS_T3_MARKER_BYTES);
    memcpy(report.marker_b_readback, inputs.marker_b, RS_T3_MARKER_BYTES);
    if (rs_t3_encode_report(bytes, &report) != 0 ||
        rs_t3_decode_report(bytes, &decoded) != 0 ||
        rs_t3_validate_report(&decoded, &abi, &inputs) != 0) {
        printf("preflight: FAIL report encode/decode\n");
        return 1;
    }
    printf("preflight: OK (fixtureOnly dry-run fixture; no verified 14.42 gc_abi loaded)\n");
    printf("hardware_mode: DISABLED (requires generated verified 14.42 gc_abi; no console access)\n");
    printf("gc_abi_id=%s vmid=%u packet_dwords=%u report_bytes=%u\n",
           abi.id, abi.vmid, RS_T3_PM4_DWORDS, RS_T3_REPORT_BYTES);
    (void)report;
    return 0;
}

static int run_dry_run(void)
{
    rs_t3_gc_abi abi;
    rs_t3_region region;
    rs_t3_inputs inputs;
    rs_t3_mock mock;
    rs_t3_ops ops;
    rs_t3_execution out;
    int rc;

    rs_t3_builtin_fixture(&abi, &region, &inputs);
    rs_t3_mock_init(&mock, region.base, inputs.leaf_snapshot, abi.vmid);
    rs_t3_mock_fill_ops(&ops, &mock);
    ops.emit_report = NULL; /* dry-run never writes evidence */
    rc = rs_t3_execute(&ops, &abi, &region, &inputs, 1, &out);
    printf("dry-run: %s status=%d(%s) phase_mask=0x%04x flags=0x%04x emit_called=%d\n",
           rc == 0 ? "PASS" : "FAIL", out.status_code,
           rs_t3_status_name(out.status_code), out.phase_mask,
           out.flags, out.emit_called);
    printf("dry-run: fixtureOnly [U] simulation only; no /dev/gc, no PM4 hardware, no evidence write\n");
    if (out.status_code != RS_T3_PASS || out.phase_mask != RS_T3_PASS_PHASE_MASK ||
        out.flags != RS_T3_PASS_FLAGS || out.emit_called != 0) {
        return 1;
    }
    print_hex("report_hex", out.report_bytes, RS_T3_REPORT_BYTES);
    return 0;
}

static int run_hardware_mode(int argc, char **argv)
{
    rs_t3_region region;
    rs_t3_inputs inputs;
    rs_t3_execution out;
    int write_report = 0;
    int have_base = 0;
    int have_a = 0;
    int have_b = 0;
    int have_guard = 0;
    int have_leaf = 0;
    int rc;

    memset(&region, 0, sizeof(region));
    memset(&inputs, 0, sizeof(inputs));
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--write-report") == 0) {
            write_report = 1;
        } else if (strcmp(argv[i], "--base") == 0 && i + 1 < argc) {
            have_base = parse_u64_hex(argv[++i], &region.base) == 0;
        } else if (strcmp(argv[i], "--marker-a") == 0 && i + 1 < argc) {
            have_a = parse_hex16(argv[++i], inputs.marker_a) == 0;
        } else if (strcmp(argv[i], "--marker-b") == 0 && i + 1 < argc) {
            have_b = parse_hex16(argv[++i], inputs.marker_b) == 0;
        } else if (strcmp(argv[i], "--guard") == 0 && i + 1 < argc) {
            have_guard = parse_hex16(argv[++i], inputs.guard) == 0;
        } else if (strcmp(argv[i], "--leaf") == 0 && i + 1 < argc) {
            have_leaf = parse_u64_hex(argv[++i], &inputs.leaf_snapshot) == 0;
        } else {
            printf("run: unknown or incomplete argument: %s\n", argv[i]);
            return 2;
        }
    }
    inputs.marker_a_offset = 0x100u;
    inputs.marker_b_offset = 0x200u;
    if (!rs_t3_hw_available()) {
        printf("run: FAIL ABI_INVALID: no verified true-14.42 gc_abi compiled into this payload\n");
        printf("run: hardware mode disabled by default; this build is preflight/dry-run only\n");
        return RS_T3_ABI_INVALID;
    }
    if (!have_base || !have_a || !have_b || !have_guard || !have_leaf) {
        printf("run: FAIL ABI_INVALID: --base --marker-a --marker-b --guard --leaf are required\n");
        return RS_T3_ABI_INVALID;
    }
    rc = rs_t3_hw_run(&region, &inputs, write_report, &out);
    printf("run: %s status=%d(%s) phase_mask=0x%04x flags=0x%04x\n",
           rc == 0 ? "PASS" : "FAIL", out.status_code,
           rs_t3_status_name(out.status_code), out.phase_mask, out.flags);
    return rc == 0 ? 0 : (out.status_code == 0 ? 1 : out.status_code);
}

static void usage(const char *argv0)
{
    printf("usage: %s [--preflight | --dry-run | --run [--base HEX] [--marker-a HEX32] "
           "[--marker-b HEX32] [--guard HEX32] [--leaf HEX] [--write-report]]\n",
           argv0);
    printf("default with no arguments: --preflight (no hardware access)\n");
}

int main(int argc, char **argv)
{
    if (argc == 1 || (argc == 2 && strcmp(argv[1], "--preflight") == 0)) {
        return run_preflight();
    }
    if (argc == 2 && strcmp(argv[1], "--help") == 0) {
        usage(argv[0]);
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "--dry-run") == 0) {
        return run_dry_run();
    }
    if (argc >= 2 && strcmp(argv[1], "--run") == 0) {
        return run_hardware_mode(argc, argv);
    }
    usage(argv[0]);
    return 2;
}
