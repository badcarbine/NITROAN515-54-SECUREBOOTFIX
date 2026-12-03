# NITRO515-54-secureboot

Adds Microsoft's 2023 Secure Boot certificates (KEK 2K CA 2023, Windows UEFI
CA 2023, and the third-party UEFI and Option ROM CA 2023 where the 2011
third-party CA is trusted) on an **Acer Nitro AN515-54**, where Windows
Security reports that the device "does not support the automated Secure Boot
certificate update".

Acer has not published a platform-key-signed KEK update for this model, so
the keys are written from Windows in firmware Setup Mode: everything trusted
today is backed up and written back unchanged, with the 2023 certificates
added, and a new owner platform key is enrolled. The firmware's *Restore
Secure Boot to Factory Settings* undoes it.

- `Update-SecureBoot2023.ps1` - the script (`-Step Check`, `Backup`, `Apply`)
- `CHECKLIST.md` - step by step, including the firmware setup screens
- `certs/` - Microsoft's certificates from
  [microsoft/secureboot_objects](https://github.com/microsoft/secureboot_objects)
  (see the license file there); the script checks their SHA-1 thumbprints

Status: not yet run on the hardware. Start with `-Step Check`, which only
reads.
