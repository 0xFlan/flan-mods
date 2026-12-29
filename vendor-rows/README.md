# Vendor-row templates (release blockers)

Status: 2026-12-28. One file per external runtime: `kstuff.md`,
`shadowmountplus.md`, `ftpsrv.md`. Keep the corresponding `LICENSE`,
`NOTICE.md` and `VENDOR.md` with the GPL console tree when the payload is
redistributed. Do not guess commits, tags or licence text: fill only observed
facts, and leave `UNRESOLVED` until checked.

Required fields per row:

- component and exact role (external runtime / build dependency / lab only);
- upstream repository URL, commit or tag, and upstream file/patch reference;
- local artifact name, byte size, full SHA-256, build date and build command;
- upstream licence, licence file copy and credit text;
- modifications (exact patch path and commit) or `none`;
- distribution status and linked `BORROWED-LINES.md` row;
- release-blocker status and reviewer/date.

Also see root `BORROWED-LINES.md` and `retail-stack/THIRD_PARTY_NOTICES.md`.
