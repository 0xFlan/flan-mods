# Notice — wake-supervisor

License: GNU General Public License, version 3.0 or later
(`GPL-3.0-or-later`). The full license text is in `LICENSE` in this
directory (copied from `retail-stack/xom/LICENSE`). This payload is
userland-only source under `retail-stack/xom/`, which is GPL-3.0-or-later.
It is kept separate from the MIT host tools and the MIT Galberik entry tree.

Design reference: `docs/xom-research-2026-12-26/boot-support-2026-12-27/08-restmode-rearm-design.md`
and `docs/xom-research-2026-12-26/full-jailbreak-swarm-2026-12-28/09-persistence-deepdive.md`.
No third-party source code was copied into these files. The SHA-256
implementation is a standard FIPS 180-4 implementation written for this
payload; it uses no external crypto library.

Pinned target hashes belong to their upstream projects: the unified
autoloader / eymenhuda v1.0.7 asset and Payload Manager 0.6.6. See
`../el_nino/NOTICE.md` and `../el_nino/VENDOR.md` for those licenses and
sources.

Source offer: the complete corresponding source for this payload is in this
directory. If redistributed as an ELF, keep this notice, the local `LICENSE`
file, and the source alongside it.
