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
- `acer/` - Acer's platform-key-signed KEK updates from the same repository;
  `-Step Check` tells whether one was signed by this PC's platform key, and
  `-Step AcerKek` applies it (no Setup Mode needed)
- `certs/` - Microsoft's certificates from
  [microsoft/secureboot_objects](https://github.com/microsoft/secureboot_objects)
  (see the license file there); the script checks their SHA-1 thumbprints

Run it from an administrator PowerShell window:

```powershell
powershell -ExecutionPolicy Bypass -File .\Update-SecureBoot2023.ps1 -Step Check
```

Status: **works on the AN515-54.** Its platform key ("Acer Platform Key",
thumbprint 57B2F689AAA05DDA5FDA8231800DA2FBC90F710C) did not sign any of
Acer's published KEK updates, so the Setup Mode route was used: Backup,
"Erase all Secure Boot Settings", Apply (db, dbx and KEK written and
verified, KEK 2023 added) and the owner platform key enrolled, after which
the firmware left Setup Mode.
