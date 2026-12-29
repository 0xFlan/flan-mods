# Vendor row — ftpsrv-1442 (template)

Status: **OPEN release blocker** — observed local facts filled; upstream release tag, fork patch commit and credit text UNRESOLVED.

| Field | Value |
| --- | --- |
| Component | ftpsrv 14.42 rebound (`ftpsrv-ps5-1442.elf`) |
| Role | External runtime / Route A calibration channel; never copied into own trees |
| Upstream repository | `ps5-payload-dev/ftpsrv` (`https://github.com/ps5-payload-dev/ftpsrv`; recorded in local `console-payloads/emu/transfer/ftpsrv-1442/README.md`) |
| Upstream commit / tag | `0bda5c683eb6f880a948ae3406f70db34cfee346` (master at build); exact release tag UNRESOLVED |
| Upstream licence | GPL-3.0-or-later |
| Local artifact | `ftpsrv-ps5-1442.elf` at `console-payloads/emu/transfer/ftpsrv-1442/ftpsrv-ps5-1442.elf` |
| Local size | 176,672 bytes (verified locally 2026-12-28) |
| Local SHA-256 | `334ae6f3ba82d242b994c098a3ab8d499f16a10925a25886798b98adc50c9b1c` (verified locally 2026-12-28) |
| Modifications | Local 14.42 fork snapshot in `console-payloads/emu/transfer/ftpsrv-1442/src/` (no fork git commit observed; fork patch commit UNRESOLVED): `src/src/self-prospero.c` SHA-256 `8b1df0f6ddc3da5757d55eb8053b52a99efda5cb3f3fb4a09af9b7e2251ddffb` adds `case 0x1440:` and `case 0x1442:` (L237) next to `case 0x1423:` for `KERNEL_ADDRESS_PAGER_TABLE` (`KERNEL_ADDRESS_DATA_BASE + 0xE13E00`); built with 14.42-aware `crt1.o` from ps5-payload-dev/sdk master; local `README.md` SHA-256 `e23fce9cf1ca966f44e97e95fda48ef76876d4ef6063cf5979d589365f71d9e7` |
| Route A rule | Kernel-assisted (`pagertab[2]` swap), not read-only; never fired in Rest Mode; untested on 14.42 console |
| Credit text | UNRESOLVED — exact upstream authors and fork patch author/credit; do not guess |
| Ledger row | Root `BORROWED-LINES.md` ftpsrv row |
| Reviewer / date | pending re-audit / 2026-12-28 |
