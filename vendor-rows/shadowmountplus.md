# Vendor row — ShadowMountPlus (template)

Status: **OPEN release blocker** (template, not release-ready).

| Field | Value |
| --- | --- |
| Component | ShadowMountPlus `1.17beta13b` |
| Role | External runtime payload only; never copied into own trees |
| Upstream repository | `https://github.com/drakmor/ShadowMountPlus` (recorded release source in console-data inventory); exact commit/tag UNRESOLVED |
| Upstream commit / tag | UNRESOLVED — pldmgr slot label `repo/shadowmountplus@e8cce5d1` is a local folder name, not a verified upstream commit |
| Upstream licence | GPL-3.0 (exact licence text not yet attached; confirm exact text) |
| Local artifact | `ShadowMountPlus_1.17beta13b.elf` (console inventory path `/data/pldmgr/payloads/repo/shadowmountplus@e8cce5d1/ShadowMountPlus_1.17beta13b.elf`; no local binary copy found under `console-payloads/` or `console-data/`) |
| Local size | UNRESOLVED — no local binary artifact found to measure |
| Local SHA-256 | `ae28a25402ffa3d11edf0de835aab052d2514ac7b1a4b0a50c38ddb853b5986e` (from `console-data/2026-12-26-payload-cleanup/list_payloads-0130.json` and `inventory-20261226T015812Z.json`) |
| Modifications | UNRESOLVED — confirm none or record patch (no local artifact to compare) |
| Readiness rule | Serial start after kstuff; ~1 min apps/GTA VI wait is advisory UI only; readiness proof still required before `fpkg` profile |
| Credit text | UNRESOLVED — inventory `author` field is empty; do not guess exact credit |
| Ledger row | Root `BORROWED-LINES.md` ShadowMountPlus row |
| Reviewer / date | pending re-audit / 2026-12-28 |
