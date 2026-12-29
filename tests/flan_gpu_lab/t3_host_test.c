/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 RetailStack contributors
 *
 * Offline host tests for the T3 lab payload core and stateful mock.
 */
#include "rs_t3_abi.h"
#include "rs_t3_fixture.h"
#include "rs_t3_mock.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        g_checks++;                                                          \
        if (!(cond)) {                                                       \
            g_fails++;                                                       \
            printf("FAIL %s:%d: %s\\n", __FILE__, __LINE__, #cond);         \
        }                                                                    \
    } while (0)

static void write_hex_file(const char *dir, const char *name,
                           const uint8_t *bytes, size_t len)
{
    char path[1024];
    FILE *fp;
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    fp = fopen(path, "w");
    if (fp == NULL) {
        printf("FAIL cannot open %s for write\n", path);
        g_fails++;
        return;
    }
    for (size_t i = 0; i < len; i++) {
        fprintf(fp, "%02x", bytes[i]);
    }
    fprintf(fp, "\n");
    fclose(fp);
}

static void fill_fixture(rs_t3_gc_abi *abi, rs_t3_region *region,
                         rs_t3_inputs *inputs)
{
    rs_t3_builtin_fixture(abi, region, inputs);
}

static void test_fixture_and_validation(void)
{
    rs_t3_gc_abi abi;
    rs_t3_region region;
    rs_t3_inputs inputs;
    fill_fixture(&abi, &region, &inputs);
    CHECK(rs_t3_validate_gc_abi(&abi, 1) == RS_T3_PASS);
    CHECK(rs_t3_validate_gc_abi(&abi, 0) == RS_T3_ABI_INVALID);
    CHECK(rs_t3_validate_inputs(&abi, &region, &inputs, 1) == RS_T3_PASS);
    CHECK(rs_t3_validate_inputs(&abi, &region, &inputs, 0) == RS_T3_ABI_INVALID);

    CHECK(rs_t3_validate_gc_abi(NULL, 1) == RS_T3_ABI_INVALID);
    {
        rs_t3_gc_abi bad = abi;
        bad.id[0] = '\0';
        CHECK(rs_t3_validate_gc_abi(&bad, 1) == RS_T3_ABI_INVALID);
        bad = abi;
        memset(bad.id, 'A', sizeof(bad.id));
        CHECK(rs_t3_validate_gc_abi(&bad, 1) == RS_T3_ABI_INVALID);
        bad = abi;
        bad.id[0] = (char)0x7f;
        CHECK(rs_t3_validate_gc_abi(&bad, 1) == RS_T3_ABI_INVALID);
        bad = abi;
        bad.vmid = 0;
        CHECK(rs_t3_validate_gc_abi(&bad, 1) == RS_T3_ABI_INVALID);
        bad = abi;
        bad.pm4_opcode = 0x10000u;
        CHECK(rs_t3_validate_gc_abi(&bad, 1) == RS_T3_ABI_INVALID);
        bad = abi;
        bad.pm4_max_dwords = 13;
        CHECK(rs_t3_validate_gc_abi(&bad, 1) == RS_T3_ABI_INVALID);
        bad = abi;
        bad.pm4_max_dwords = 65;
        CHECK(rs_t3_validate_gc_abi(&bad, 1) == RS_T3_ABI_INVALID);
        bad = abi;
        bad.verified = 0;
        CHECK(rs_t3_validate_gc_abi(&bad, 1) == RS_T3_ABI_INVALID);
        bad = abi;
        bad.verified_14_42 = 0;
        CHECK(rs_t3_validate_gc_abi(&bad, 1) == RS_T3_ABI_INVALID);
        bad = abi;
        strcpy(bad.provenance, "TODO later");
        bad.fixture_only = 0;
        CHECK(rs_t3_validate_gc_abi(&bad, 1) == RS_T3_ABI_INVALID);
        bad = abi;
        strcpy(bad.provenance, "not a mock string");
        bad.fixture_only = 1;
        CHECK(rs_t3_validate_gc_abi(&bad, 1) == RS_T3_ABI_INVALID);
        bad = abi;
        bad.fixture_only = 2;
        CHECK(rs_t3_validate_gc_abi(&bad, 1) == RS_T3_ABI_INVALID);
    }
    {
        rs_t3_region r = region;
        r.base = 0;
        CHECK(rs_t3_validate_inputs(&abi, &r, &inputs, 1) == RS_T3_ABI_INVALID);
        r = region;
        r.base = 0x1000000001ull;
        CHECK(rs_t3_validate_inputs(&abi, &r, &inputs, 1) == RS_T3_ABI_INVALID);
        r = region;
        r.base = 0x800ull;
        CHECK(rs_t3_validate_inputs(&abi, &r, &inputs, 1) == RS_T3_ABI_INVALID);
        r = region;
        r.base = RS_T3_USERLAND_LIMIT - RS_T3_OWN_REGION_BYTES;
        CHECK(rs_t3_validate_inputs(&abi, &r, &inputs, 1) == RS_T3_ABI_INVALID);
    }
    {
        rs_t3_inputs in = inputs;
        in.marker_a_offset = RS_T3_OWN_PAGE_BYTES - 8u;
        CHECK(rs_t3_validate_inputs(&abi, &region, &in, 1) == RS_T3_ABI_INVALID);
        in = inputs;
        in.marker_b_offset = in.marker_a_offset + 8u;
        CHECK(rs_t3_validate_inputs(&abi, &region, &in, 1) == RS_T3_ABI_INVALID);
        in = inputs;
        memset(in.marker_a, 0, sizeof(in.marker_a));
        CHECK(rs_t3_validate_inputs(&abi, &region, &in, 1) == RS_T3_ABI_INVALID);
        in = inputs;
        memset(in.guard, 0, sizeof(in.guard));
        CHECK(rs_t3_validate_inputs(&abi, &region, &in, 1) == RS_T3_ABI_INVALID);
        in = inputs;
        memcpy(in.marker_b, in.marker_a, sizeof(in.marker_b));
        CHECK(rs_t3_validate_inputs(&abi, &region, &in, 1) == RS_T3_ABI_INVALID);
        in = inputs;
        in.leaf_snapshot = 0;
        CHECK(rs_t3_validate_inputs(&abi, &region, &in, 1) == RS_T3_ABI_INVALID);
    }
}

static void test_pm4_and_report(void)
{
    rs_t3_gc_abi abi;
    rs_t3_region region;
    rs_t3_inputs inputs;
    uint32_t dw[RS_T3_PM4_DWORDS];
    uint32_t opcode = 0;
    uint64_t src = 0;
    uint64_t dst = 0;
    uint32_t len = 0;
    uint8_t ma[RS_T3_MARKER_BYTES];
    uint8_t mb[RS_T3_MARKER_BYTES];
    rs_t3_report report;
    rs_t3_report decoded;
    uint8_t bytes[RS_T3_REPORT_BYTES];
    uint8_t bad[RS_T3_REPORT_BYTES];

    fill_fixture(&abi, &region, &inputs);
    CHECK(rs_t3_pm4_encode(dw, &abi, &region, &inputs) == 0);
    CHECK(rs_t3_pm4_decode(dw, RS_T3_PM4_DWORDS, &opcode, &src, &dst, &len,
                           ma, mb) == 0);
    CHECK(opcode == abi.pm4_opcode);
    CHECK(src == region.base + RS_T3_DATA_PAGE_OFFSET + inputs.marker_a_offset);
    CHECK(dst == region.base + RS_T3_DATA_PAGE_OFFSET + inputs.marker_b_offset);
    CHECK(len == RS_T3_MARKER_BYTES);
    CHECK(memcmp(ma, inputs.marker_a, RS_T3_MARKER_BYTES) == 0);
    CHECK(memcmp(mb, inputs.marker_b, RS_T3_MARKER_BYTES) == 0);
    CHECK(rs_t3_pm4_decode(dw, RS_T3_PM4_DWORDS - 1u, NULL, NULL, NULL, NULL,
                           NULL, NULL) != 0);
    {
        uint32_t bad_dw[RS_T3_PM4_DWORDS];
        memcpy(bad_dw, dw, sizeof(bad_dw));
        bad_dw[0] = (bad_dw[0] & 0x3fffffffu) | (2u << 30);
        CHECK(rs_t3_pm4_decode(bad_dw, RS_T3_PM4_DWORDS, NULL, NULL, NULL,
                               NULL, NULL, NULL) != 0);
        memcpy(bad_dw, dw, sizeof(bad_dw));
        bad_dw[5] = 15;
        CHECK(rs_t3_pm4_decode(bad_dw, RS_T3_PM4_DWORDS, NULL, NULL, NULL,
                               NULL, NULL, NULL) != 0);
        memcpy(bad_dw, dw, sizeof(bad_dw));
        bad_dw[2] = 0xffffffffu;
        CHECK(rs_t3_pm4_decode(bad_dw, RS_T3_PM4_DWORDS, NULL, NULL, NULL,
                               NULL, NULL, NULL) != 0);
    }
    {
        rs_t3_inputs bad_in = inputs;
        bad_in.marker_a_offset = 0x3ff8u;
        CHECK(rs_t3_pm4_encode(dw, &abi, &region, &bad_in) != 0);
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
    CHECK(rs_t3_encode_report(bytes, &report) == 0);
    CHECK(sizeof(bytes) == 128);
    CHECK(rs_t3_decode_report(bytes, &decoded) == 0);
    CHECK(rs_t3_validate_report(&decoded, &abi, &inputs) == 0);
    CHECK(decoded.magic == RS_T3_MAGIC && decoded.report_bytes == 128);
    CHECK(decoded.status_code == 0 && decoded.phase_mask == 0x00ff);
    CHECK(decoded.flags == 0x0fff && decoded.tlb_invalidations == 1);

    memcpy(bad, bytes, sizeof(bad));
    bad[112] = 1;
    CHECK(rs_t3_decode_report(bad, &decoded) != 0);
    memcpy(bad, bytes, sizeof(bad));
    bad[0] ^= 1;
    CHECK(rs_t3_decode_report(bad, &decoded) != 0);
    memcpy(bad, bytes, sizeof(bad));
    bad[8] = 14;
    CHECK(rs_t3_decode_report(bad, &decoded) != 0);
    memcpy(bad, bytes, sizeof(bad));
    bad[96] ^= 1;
    CHECK(rs_t3_decode_report(bad, &decoded) == 0);
    CHECK(rs_t3_validate_report(&decoded, &abi, &inputs) != 0);
    {
        rs_t3_report badr = report;
        badr.flags &= ~1u;
        CHECK(rs_t3_validate_report(&badr, &abi, &inputs) != 0);
        badr = report;
        badr.phase_mask = 0x007f;
        CHECK(rs_t3_validate_report(&badr, &abi, &inputs) != 0);
        badr = report;
        badr.exit_code = 1;
        CHECK(rs_t3_validate_report(&badr, &abi, &inputs) != 0);
        badr = report;
        badr.vmid += 1u;
        CHECK(rs_t3_validate_report(&badr, &abi, &inputs) != 0);
        badr = report;
        badr.status_code = 3;
        badr.exit_code = 3;
        badr.phase_mask = 0x0080;
        badr.flags = 0;
        memcpy(badr.marker_b_readback, badr.marker_b, RS_T3_MARKER_BYTES);
        CHECK(rs_t3_validate_report(&badr, &abi, &inputs) == 0);
    }
}

static void test_success_and_dry_run(const char *out_dir)
{
    rs_t3_gc_abi abi;
    rs_t3_region region;
    rs_t3_inputs inputs;
    rs_t3_mock mock;
    rs_t3_ops ops;
    rs_t3_execution out;
    rs_t3_report decoded;

    fill_fixture(&abi, &region, &inputs);
    rs_t3_mock_init(&mock, region.base, inputs.leaf_snapshot, abi.vmid);
    rs_t3_mock_fill_ops(&ops, &mock);
    CHECK(rs_t3_execute(&ops, &abi, &region, &inputs, 1, &out) == 0);
    CHECK(out.ok == 1);
    CHECK(out.status_code == RS_T3_PASS);
    CHECK(out.phase_mask == RS_T3_PASS_PHASE_MASK);
    CHECK(out.flags == RS_T3_PASS_FLAGS);
    CHECK(out.emit_called == 1 && out.emit_ok == 1);
    CHECK(mock.emitted_calls == 1);
    CHECK(memcmp(mock.emitted, out.report_bytes, RS_T3_REPORT_BYTES) == 0);
    CHECK(mock.fd_open == 0 && mock.mapped == 0);
    CHECK(mock.tlb_count == 1);
    CHECK(mock.leaf_current == inputs.leaf_snapshot);
    CHECK(rs_t3_decode_report(out.report_bytes, &decoded) == 0);
    CHECK(rs_t3_validate_report(&decoded, &abi, &inputs) == 0);
    CHECK(decoded.marker_b_readback[0] == inputs.marker_b[0]);
    write_hex_file(out_dir, "pass.hex", out.report_bytes, RS_T3_REPORT_BYTES);

    /* Dry-run: no emit_report hook, never claims evidence was written. */
    rs_t3_mock_init(&mock, region.base, inputs.leaf_snapshot, abi.vmid);
    rs_t3_mock_fill_ops(&ops, &mock);
    ops.emit_report = NULL;
    CHECK(rs_t3_execute(&ops, &abi, &region, &inputs, 1, &out) == 0);
    CHECK(out.ok == 1 && out.emit_called == 0 && out.emit_ok == 1);
    CHECK(mock.emitted_calls == 0);
    CHECK(memcmp(mock.emitted, out.report_bytes, RS_T3_REPORT_BYTES) != 0 ||
          mock.emitted_calls == 0);

    /* Fixture-only ABI is rejected in a non-host context before syscalls. */
    rs_t3_mock_init(&mock, region.base, inputs.leaf_snapshot, abi.vmid);
    rs_t3_mock_fill_ops(&ops, &mock);
    CHECK(rs_t3_execute(&ops, &abi, &region, &inputs, 0, &out) != 0);
    CHECK(out.status_code == RS_T3_ABI_INVALID);
    CHECK(out.ok == 0);
    CHECK(mock.fd_open == 0 && mock.mapped == 0);
}

typedef struct fault_expect {
    uint32_t fault;
    int status;
    const char *name;
} fault_expect;

static void test_fault_matrix(const char *out_dir)
{
    static const fault_expect cases[] = {
        { RS_T3_MOCK_FAULT_OPEN, RS_T3_IOCTL_ERROR, "open" },
        { RS_T3_MOCK_FAULT_MAP, RS_T3_MAP_ERROR, "map" },
        { RS_T3_MOCK_FAULT_INIT, RS_T3_MAP_ERROR, "init" },
        { RS_T3_MOCK_FAULT_SUBMIT, RS_T3_IOCTL_ERROR, "submit" },
        { RS_T3_MOCK_FAULT_WAIT, RS_T3_TIMEOUT, "wait" },
        { RS_T3_MOCK_FAULT_GUARD_BEFORE, RS_T3_GUARD_CHANGED, "guard_before" },
        { RS_T3_MOCK_FAULT_GUARD_AFTER, RS_T3_GUARD_CHANGED, "guard_after" },
        { RS_T3_MOCK_FAULT_MARKER_MISMATCH, RS_T3_MARKER_MISMATCH, "marker" },
        { RS_T3_MOCK_FAULT_OTHER_VMID, RS_T3_VMID_MISMATCH, "vmid" },
        { RS_T3_MOCK_FAULT_RESTORE, RS_T3_RESTORE_FAILED, "restore" },
        { RS_T3_MOCK_FAULT_TLB, RS_T3_TLB_FAILED, "tlb" },
        { RS_T3_MOCK_FAULT_ZERO, RS_T3_RESTORE_FAILED, "zero" },
        { RS_T3_MOCK_FAULT_CLOSE, RS_T3_IOCTL_ERROR, "close" },
        { RS_T3_MOCK_FAULT_UNMAP, RS_T3_RESTORE_FAILED, "unmap" },
        { RS_T3_MOCK_FAULT_HEALTH, RS_T3_HEALTH_FAILED, "health" },
        { RS_T3_MOCK_FAULT_PANIC, RS_T3_HEALTH_FAILED, "panic" },
        { RS_T3_MOCK_FAULT_BYTE_CHANGED, RS_T3_BYTE_CHANGED, "byte_changed" },
    };
    rs_t3_gc_abi abi;
    rs_t3_region region;
    rs_t3_inputs inputs;
    int wrote_fail = 0;

    fill_fixture(&abi, &region, &inputs);
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        rs_t3_mock mock;
        rs_t3_ops ops;
        rs_t3_execution out;
        rs_t3_report decoded;
        rs_t3_mock_init(&mock, region.base, inputs.leaf_snapshot, abi.vmid);
        rs_t3_mock_set_faults(&mock, cases[i].fault);
        rs_t3_mock_fill_ops(&ops, &mock);
        CHECK(rs_t3_execute(&ops, &abi, &region, &inputs, 1, &out) != 0);
        if (out.status_code != cases[i].status || out.ok != 0) {
            printf("FAIL fault %s: got status %d want %d ok=%d\n",
                   cases[i].name, out.status_code, cases[i].status, out.ok);
            g_fails++;
        }
        g_checks++;
        CHECK(out.phase_mask != RS_T3_PASS_PHASE_MASK);
        CHECK(rs_t3_decode_report(out.report_bytes, &decoded) == 0);
        CHECK(decoded.status_code == (uint16_t)out.status_code);
        CHECK(decoded.exit_code == (uint32_t)out.status_code);
        CHECK(rs_t3_validate_report(&decoded, &abi, &inputs) == 0);
        if (!wrote_fail) {
            write_hex_file(out_dir, "fail.hex", out.report_bytes, RS_T3_REPORT_BYTES);
            wrote_fail = 1;
        }
        /* Failure observations must not be flipped to success. */
        if (cases[i].fault == RS_T3_MOCK_FAULT_CLOSE) {
            CHECK(mock.fd_open == 1);
            CHECK((out.flags & (1u << RS_T3_FLAG_FD_CLOSED_OK)) == 0);
        }
        if (cases[i].fault == RS_T3_MOCK_FAULT_UNMAP) {
            CHECK(mock.mapped == 1);
            CHECK((out.flags & (1u << RS_T3_FLAG_UNMAP_OK)) == 0);
        }
        if (cases[i].fault == RS_T3_MOCK_FAULT_RESTORE) {
            CHECK(mock.leaf_current != inputs.leaf_snapshot);
            CHECK((out.flags & (1u << RS_T3_FLAG_LEAF_RESTORE_OK)) == 0);
        }
        if (cases[i].fault == RS_T3_MOCK_FAULT_TLB) {
            CHECK(mock.tlb_count == 0);
        }
        if (cases[i].fault == RS_T3_MOCK_FAULT_ZERO) {
            CHECK((out.flags & (1u << RS_T3_FLAG_ZERO_PAGES_OK)) == 0);
        }
    }

    {
        rs_t3_mock mock;
        rs_t3_ops ops;
        rs_t3_execution out;
        rs_t3_mock_init(&mock, region.base, inputs.leaf_snapshot, abi.vmid);
        rs_t3_mock_set_faults(&mock, RS_T3_MOCK_FAULT_EMIT);
        rs_t3_mock_fill_ops(&ops, &mock);
        CHECK(rs_t3_execute(&ops, &abi, &region, &inputs, 1, &out) != 0);
        CHECK(out.status_code == RS_T3_INTERNAL_ERROR);
        CHECK(out.ok == 0 && out.emit_called == 1 && out.emit_ok == 0);
        CHECK(mock.emitted_calls == 0);
        CHECK(mock.fd_open == 0 && mock.mapped == 0);
    }
}

static int g_health_rc = 0;
static int g_health_value = 0;
static int g_panic_value = 0;

static int health_stub(void *ctx, int *health_ok, int *panic)
{
    (void)ctx;
    if (g_health_rc != 0) {
        return g_health_rc;
    }
    if (health_ok == NULL || panic == NULL) {
        return -1;
    }
    *health_ok = g_health_value;
    *panic = g_panic_value;
    return 0;
}

static void test_health_observation_fail_closed(void)
{
    rs_t3_gc_abi abi;
    rs_t3_region region;
    rs_t3_inputs inputs;
    rs_t3_mock mock;
    rs_t3_ops ops;
    rs_t3_execution out;
    const uint32_t health_bit = 1u << RS_T3_FLAG_HEALTH_OK;
    const uint32_t panic_bit = 1u << RS_T3_FLAG_NO_PANIC;

    fill_fixture(&abi, &region, &inputs);

    /* Missing health callback: cannot pass. */
    rs_t3_mock_init(&mock, region.base, inputs.leaf_snapshot, abi.vmid);
    rs_t3_mock_fill_ops(&ops, &mock);
    ops.health = NULL;
    CHECK(rs_t3_execute(&ops, &abi, &region, &inputs, 1, &out) != 0);
    CHECK(out.ok == 0 && out.status_code == RS_T3_HEALTH_FAILED);
    CHECK((out.flags & health_bit) == 0 && (out.flags & panic_bit) == 0);
    CHECK(out.phase_mask != RS_T3_PASS_PHASE_MASK);

    /* Health callback error: cannot pass. */
    rs_t3_mock_init(&mock, region.base, inputs.leaf_snapshot, abi.vmid);
    rs_t3_mock_fill_ops(&ops, &mock);
    ops.health = health_stub;
    g_health_rc = -1;
    CHECK(rs_t3_execute(&ops, &abi, &region, &inputs, 1, &out) != 0);
    CHECK(out.ok == 0 && out.status_code == RS_T3_HEALTH_FAILED);
    CHECK((out.flags & health_bit) == 0 && (out.flags & panic_bit) == 0);
    CHECK(out.phase_mask != RS_T3_PASS_PHASE_MASK);

    /* Observed unhealthy state: cannot pass even with no panic. */
    rs_t3_mock_init(&mock, region.base, inputs.leaf_snapshot, abi.vmid);
    rs_t3_mock_fill_ops(&ops, &mock);
    ops.health = health_stub;
    g_health_rc = 0;
    g_health_value = 0;
    g_panic_value = 0;
    CHECK(rs_t3_execute(&ops, &abi, &region, &inputs, 1, &out) != 0);
    CHECK(out.ok == 0 && out.status_code == RS_T3_HEALTH_FAILED);
    CHECK((out.flags & health_bit) == 0);
    CHECK(out.phase_mask != RS_T3_PASS_PHASE_MASK);

    /* Observed panic: cannot pass. */
    rs_t3_mock_init(&mock, region.base, inputs.leaf_snapshot, abi.vmid);
    rs_t3_mock_fill_ops(&ops, &mock);
    ops.health = health_stub;
    g_health_rc = 0;
    g_health_value = 1;
    g_panic_value = 1;
    CHECK(rs_t3_execute(&ops, &abi, &region, &inputs, 1, &out) != 0);
    CHECK(out.ok == 0 && out.status_code == RS_T3_HEALTH_FAILED);
    CHECK((out.flags & panic_bit) == 0);
    CHECK(out.phase_mask != RS_T3_PASS_PHASE_MASK);

    /* Observed healthy state is the only way to set both PASS flags. */
    rs_t3_mock_init(&mock, region.base, inputs.leaf_snapshot, abi.vmid);
    rs_t3_mock_fill_ops(&ops, &mock);
    ops.health = health_stub;
    g_health_rc = 0;
    g_health_value = 1;
    g_panic_value = 0;
    CHECK(rs_t3_execute(&ops, &abi, &region, &inputs, 1, &out) == 0);
    CHECK(out.ok == 1 && out.status_code == RS_T3_PASS);
    CHECK((out.flags & health_bit) != 0 && (out.flags & panic_bit) != 0);
}

int main(int argc, char **argv)
{
    const char *out_dir = argc > 1 ? argv[1] : "/tmp";
    test_fixture_and_validation();
    test_pm4_and_report();
    test_success_and_dry_run(out_dir);
    test_fault_matrix(out_dir);
    test_health_observation_fail_closed();
    printf("t3_host_test: %d checks, %d failures\n", g_checks, g_fails);
    if (g_fails != 0) {
        return 1;
    }
    return 0;
}
