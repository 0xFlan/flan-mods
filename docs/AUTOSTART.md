# El Nino one-tap autostart (PS5 14.42)

Date: 2026-12-27. This is the operating record for making the owned stack come
up with one homescreen tap after power-on.

**Console status at preparation time:** the PS5 at `192.168.4.103` was off /
unreachable (ping `Host is down`, pldmgr unreachable), so nothing was uploaded,
loaded or configured on the console yet. The tool, pinned asset and rollback
backup path are ready for the next time the console is on and jailbroken.

## 1. Honest scope

- **Our own WebKit exploit chain is not a complete jailbreak.** It has 0
  complete chains; the latest full-chain tap stalled at Stage 5
  (`arw-no-found iter-cap`) and produced no ARW/verify/native/rawsys rows. Our
  own 14.42 XOM path is also blocked: Stage 2 crashed inside the first remote
  `mprotect(7)`, the patched kstuff test panicked, and `force_rx` is prohibited
  by `STAGE2-FIX-PLAN.md`. It cannot be called El Nino-reliable today.
- **What this setup does:** uses El Nino's proven 14.42 WebKit + kernel entry
  as the entry, then automatically loads our payload stack (stock kstuff ->
  ShadowMountPlus -> ftpsrv) with the existing pldmgr 0.6.6.
- **Zero-tap cold boot is not possible on 14.42 with this entry.** The PS5
  does not auto-open the browser/User's Guide or auto-launch a homescreen tile
  at power-on. The minimum is **one tap on the ElNino tile**; everything after
  that tap is automatic. A true power-on trigger would need a persistent
  kernel-level mechanism, which does not exist for 14.42 here and would need
  its own safety review.

## 2. Chain that gets installed

```text
power on
  -> user taps "ElNino eymenhuda's Fork v1.0.7" tile (one tap)
  -> offline cached v1.0.7 El Nino WebKit + kernel chain (14.42)
  -> elfldr :9021
  -> /data/elnino_autoloader/autoload.elf (unified autoloader v0.1.8)
  -> no /data/ps5_autoloader*/autoload.txt, so embedded pldmgr 0.6.6 starts
  -> pldmgr :8084, 5 s countdown (PS button aborts), then pldmgr autoload:
       1. local/ftpsrv                   (ftpsrv 14.42, FTP :2121)
       2. local/kstuff                   (stock kstuff 14.42)
       3. wait 10 s                      (ShadowMountPlus starts 10 s after kstuff)
       4. repo/shadowmountplus@e8cce5d1  (ShadowMountPlus 1.17beta13b)
```

The autoload list has no 65 s wait after kstuff and no 60 s wait after
ShadowMountPlus. The long kstuff wait is only needed before a game or FPKG
launch right after a fresh jailbreak: wait at least 65 s after kstuff starts
before you open a game or FPKG. After ShadowMountPlus starts, wait about
1 minute before opening homebrew apps or GTA VI.

`AUTO_BROWSER_OPEN` is set to `false` so pldmgr does not open its own browser
UI on every boot. The pldmgr web UI still answers at `http://192.168.4.103:8084`
from the PC. The 5 s countdown shows "Autoloading in 5s / Press PS Button to
Abort" and watches `/dev/klog` for the PS button.

Do not add `/data/ps5_autoloader/autoload.txt` or `/data/autoload.txt`: the
unified autoloader would run that file instead of starting pldmgr. The tool
refuses to configure if any shadowing config is found.

## 3. Pinned hashes

| Item | Size | SHA-256 |
| --- | ---: | --- |
| `eymenhuda-elninoautoloader-v1.0.7.elf` (installer; slot is uploaded by tool) | 2,639,104 | `43b17b3bb177713469310ce7c7891b03273a78bf4c33eb5971d2440b1b028e81` |
| `/data/elnino_autoloader/autoload.elf` (installed by v1.0.7) | 2,961,104 | `33a76cb08647876d16524e0bae8253b90e507b45f159bb41dd7e894885851529` |
| `local/kstuff` -> `kstuff-1442.elf` (stock, must match) | 2,172,040 | `65bfd5554bbe4240145105533a29aa56199ff95270368032467a8d2491626186` |
| `repo/shadowmountplus@e8cce5d1` -> `ShadowMountPlus_1.17beta13b.elf` | 3,643,120 | `ae28a25402ffa3d11edf0de835aab052d2514ac7b1a4b0a50c38ddb853b5986e` |
| `local/ftpsrv` -> `ftpsrv-1442.elf` | 176,672 | `334ae6f3ba82d242b994c098a3ab8d499f16a10925a25886798b98adc50c9b1c` |

The tool verifies every hash over FTP before enabling autoload. Any mismatch
stops the setup; it never enables a sequence with an unverified slot. The
installer asset is checked against the v1.0.7 release digest and tag
`fed5eaa54d8d05d6d1c15aa203e8e21173b6a219` before upload. The stock kstuff
slot must be `65bfd555...6186`; the patched `62038456...236d` build stays off
the console.

## 4. Preconditions

1. PS5 14.42 at `192.168.4.103`, jailbroken on the **current boot** with
   pldmgr 0.6.6 answering on `:8084` (`X-PLDMGR-Request: 1`) and ftpsrv on
   `:2121`. The current browser El Nino flow can provide this; if FTP is not
   running, load `local/ftpsrv` first.
2. **GTA VI / `eboot.bin` must not be running.** Close GTA VI and return to
   the homescreen. The tool refuses if `eboot.bin` is in `/processes_list`.
3. No `/data/ps5_autoloader*/autoload.txt` or USB
   `ps5_autoloader*/autoload.txt` file.
4. Fresh save backup is still the rule before any later GTA VI test.

## 5. Install procedure (when console is on)

Run from the parent of `retail-stack`:

```sh
PY=python3.11
$PY retail-stack/tools/elnino_autostart.py status
$PY retail-stack/tools/elnino_autostart.py setup
```

`setup` does three things, in order:

1. **Upload** `eymenhuda-elninoautoloader-v1.0.7.elf` to a new pldmgr local
   slot with `mode=keep_both`, then downloads it back over FTP and verifies
   the pinned SHA-256. If a verified v1.0.7 slot already exists, it is reused.
2. **Load** the installer slot once via `/loadpayload:...`. The PS5 opens the
   installer browser page, caches the offline ElNino v1.0.7 page, installs the
   `ELNA00001` tile, writes `/data/elnino_autoloader/autoload.elf`, and exits.
   The tool polls until `autoload.elf` (hash pinned), `param.json`
   (`ElNino eymenhuda's Fork v1.0.7`), and `icon0.png` verify and the `elna.elf`
   installer process has exited.
3. **Configure** pldmgr: verifies the three required slots and their hashes,
   saves a rollback backup to
   `retail-stack/console-state/pldmgr-before-autostart.json`, then POSTs
   `/set_config` with `AUTOLOAD_LIST`, `AUTOLOAD_ENABLED=true`,
   `AUTO_BROWSER_OPEN=false`, `AUTOLOAD_DELAY=5`. It reads back both
   `/get_config` and `/data/pldmgr/autoload.txt` and fails on any mismatch.

The individual steps are also available as `upload`, `install`, `configure`,
`verify-boot` and `rollback`. `status` is read-only.

### After setup

1. Reboot the PS5 once (needed for the `ELNA00001` tile).
2. From the homescreen, tap **ElNino eymenhuda's Fork v1.0.7** once.
3. Wait through the offline El Nino chain, then the 5 s countdown and the
   autoload sequence (`ftpsrv`, `kstuff`, 10 s wait, `ShadowMountPlus`; about
   15-20 s). Do not open apps or GTA VI until the sequence is complete. Do not
   launch a game or FPKG until at least 65 s after kstuff starts.
4. Verify from the Mac:

```sh
$PY retail-stack/tools/elnino_autostart.py verify-boot
```

`verify-boot` waits for `/autoload_status` `state=done`,
`outcomes=sss` (3 successful payloads), checks that `pldmgr.elf`, `elfldr.elf`,
`kstuff.elf`, `shadowmountplus.elf` and `ftpsrv.elf` are running, and re-verifies
the installed El Nino files. Wait about one more minute after ShadowMountPlus
before opening homebrew apps or GTA VI.

## 6. Abort, failure and rollback

- **Abort during countdown:** press the PS button within the 5 s countdown.
  pldmgr stays up on `:8084`; load `local/ftpsrv` manually if you need FTP.
- **Installer page stops or shows a cache error:** keep the browser open and
  follow the page prompt (it offers a user-confirmed "clear WebKit data" retry).
  Rerun `install` (or `setup`) after the prompt is resolved. The installer is
  userland only; it does not touch saves or kernel memory.
- **Panic / hang / crash:** power-cycle the PS5. Do not retry the failed step
  in the same boot. Re-jailbreak on the next boot; if the autoload sequence is
  suspect, tap the El Nino tile and press PS within 5 s to abort it, then run:

```sh
$PY retail-stack/tools/elnino_autostart.py rollback
```

`rollback` restores the saved pldmgr config values and the previous
`/data/pldmgr/autoload.txt` (or deletes it if it did not exist). It does not
delete the `ELNA00001` app or the staged installer slot. To remove the app, use
PS5 Settings -> Storage -> delete "ElNino eymenhuda's Fork". Removing
`/data/elnino_autoloader/` over FTP is optional.

## 7. What this does not do

- It does not make the own WebKit exploit chain complete or reliable.
- It does not unlock XOM, make GTM work, or add a GTA VI menu.
- It does not start GTA VI, SaveMgr or any other optional payload.
- It does not give zero-tap power-on jailbreak; the first El Nino tile tap is
  still manual.
