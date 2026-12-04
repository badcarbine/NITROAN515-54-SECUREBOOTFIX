# Secure Boot 2023 certificates on the Acer Nitro AN515-54

Windows Security says *"Secure Boot is on, but your device does not support
the automated Secure Boot certificate update"*. Microsoft's 2011 Secure Boot
certificates expire in 2026. Windows can add the new database (db)
certificates by itself, but the new **KEK** (key exchange key) certificate
can only be added with an update signed by Acer's platform key, and Acer has
not published one for this model.

This folder does the update by hand, the way Microsoft documents for such
PCs: the firmware's keys are cleared ("Setup Mode"), which lets Windows write
them back **with the 2023 certificates added**.

- Nothing trusted today is removed: the 2011 certificates, Acer's keys, any
  "trusted file" hashes and the revocation list (dbx) are written back as
  they were.
- The one thing that changes owner is the **platform key**: Acer's private key
  is not available, so a new one is made for you. Practical effect: none for
  everyday use and Windows updates; Acer BIOS updates are signed separately.
- **Undo at any time:** firmware setup, *Restore Secure Boot to Factory
  Settings*, puts Acer's original keys back.

Contents: `Update-SecureBoot2023.ps1`, `certs\` (Microsoft's certificates
from github.com/microsoft/secureboot_objects; the script checks their
thumbprints before using them).

Time needed: about 15 minutes, three restarts.

---

## Part 1 - In Windows: check and back up

1. Copy this folder to `C:\SecureBoot2023` (a path without spaces is easiest).
2. If you use BitLocker, make sure you have your **recovery key**
   (account.microsoft.com/devices/recoverykey, or printed/saved earlier).
3. Start **Windows PowerShell as administrator** (Start, type `powershell`,
   right-click, *Run as administrator*), then:

   ```powershell
   cd C:\SecureBoot2023
   powershell -ExecutionPolicy Bypass -File .\Update-SecureBoot2023.ps1 -Step Check
   ```

   (`-ExecutionPolicy Bypass` allows this one script for this one run;
   without it Windows says *"running scripts is disabled on this system"*.
   If it still says so, `Get-ExecutionPolicy -List` shows whether a policy
   from an administrator enforces it.)

   It changes nothing. It lists the current keys and which 2023
   certificates are missing (expect at least the KEK 2023). **Take a photo
   or screenshot of this output.**

   **Shortcut:** Acer has given Microsoft signed KEK updates for some of its
   platform keys (copies in `acer\`). Check compares them with this PC's
   platform key. If one **MATCHES**, run

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\Update-SecureBoot2023.ps1 -Step AcerKek
   ```

   That is Acer's own update: no Setup Mode, no new platform key, nothing
   else changes. If the firmware refuses it, nothing changes either. When it
   says *Done*, you are finished - skip the rest of this checklist.
   Otherwise continue with step 4.

4. Back up the current keys (and suspend BitLocker when it asks):

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\Update-SecureBoot2023.ps1 -Step Backup
   ```

   This creates `backup\` with PK, KEK, db, dbx. **Copy the `backup` folder
   to a USB stick as well.**

## Part 2 - In the firmware setup: clear the keys

5. Restart and press **F2** repeatedly while the Acer logo appears.
6. **Security** tab: *Set Supervisor Password*. Acer only unlocks the Secure
   Boot options with one. Write it down.
7. Still on **Security** (on some versions under **Boot**): choose
   **Erase all Secure Boot Settings** and confirm.
   (Leave *Restore Secure Boot to Factory Settings* alone - that is the undo.)
8. **F10**, save and exit. Windows starts normally (Secure Boot is now in
   Setup Mode, i.e. not enforced for the moment).

## Part 3 - In Windows: write the keys

9. PowerShell as administrator again:

   ```powershell
   cd C:\SecureBoot2023
   powershell -ExecutionPolicy Bypass -File .\Update-SecureBoot2023.ps1 -Step Apply
   ```

   It writes db, dbx and KEK (each one read back and compared), then creates
   your platform key and enrolls it. When asked for a password you can save
   the key as `backup\OwnerPK.pfx` - keep that file private. You only need
   it to change the KEK yourself again in future.

   Expected end: *"Platform key enrolled; the firmware has left Setup Mode"*
   and *"Done"*. **Take a photo of the output.**

## Part 4 - Firmware setup: switch Secure Boot back on

10. Restart, **F2**, **Boot** tab: **Secure Boot: Enabled**. **F10**.
11. Keep the supervisor password for now (on some Acer firmware, removing
    it also changes the Secure Boot settings); write it down somewhere safe.
12. In Windows, PowerShell (admin): `Confirm-SecureBootUEFI` should say
    **True**, and the `-Step Check` command from step 3 should show the
    2023 certificates as present.
13. Windows' own Secure Boot servicing (it runs at startup and every 12
    hours) now finds the 2023 KEK and continues with its part (new boot
    manager signed by Windows UEFI CA 2023, revocation updates). The
    Windows Security warning should clear after that; a restart or two may
    be needed.

---

## If something goes differently

- **Check shows nothing missing:** nothing to do; don't continue.
- **Backup refuses ("already in Setup Mode")**: the keys are already
  cleared. If you have no backup from before, use *Restore Secure Boot to
  Factory Settings* in the firmware setup and start again at Part 1.
- **Apply stops while writing db, dbx or KEK:** nothing is lost - the
  firmware keeps refusing writes it doesn't like. Send a photo of the
  message. To go back: firmware setup, *Restore Secure Boot to Factory
  Settings*.
- **Apply stopped after "KEK written and verified"** without trying the
  platform key: run only that part again (it reuses the key it made):

  ```powershell
  powershell -ExecutionPolicy Bypass -File .\Update-SecureBoot2023.ps1 -Step PK
  ```

- **If the platform key is refused** (all three attempts): db, dbx and KEK
  are already updated, but without a platform key the PC stays in Setup
  Mode (boots fine, Secure Boot not enforced). Either:
  - enroll `backup\PK.auth` with a UEFI key tool (e.g. *KeyTool.efi* from
    efitools, started from a USB stick), or
  - go back to the start: *Restore Secure Boot to Factory Settings*.
  Send a photo of the output either way.
- **BitLocker asks for the recovery key** after a restart: enter it; it
  happens when key changes are made without BitLocker suspended.
- **AsmOS or another unsigned bootloader** you trusted with *Select an UEFI
  file as trusted for executing*: its hash is in db and is written back too.
