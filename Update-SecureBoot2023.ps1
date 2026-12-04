#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Adds Microsoft's 2023 Secure Boot certificates on a PC whose maker did not
    supply a signed KEK update (Windows Security: "your device does not support
    the automated Secure Boot certificate update").

.DESCRIPTION
    Start it as: powershell -ExecutionPolicy Bypass -File .\Update-SecureBoot2023.ps1 -Step ...
    (Windows blocks scripts by default.) Steps, as in CHECKLIST.md:

      .\Update-SecureBoot2023.ps1 -Step Check     look only, change nothing
      .\Update-SecureBoot2023.ps1 -Step AcerKek   try Acer's own signed KEK update (only
                                                  works if it was signed by this PC's
                                                  platform key; otherwise the firmware
                                                  refuses it and nothing changes)
      .\Update-SecureBoot2023.ps1 -Step Backup    save PK, KEK, db, dbx; suspend BitLocker
         (reboot, firmware setup: "Erase all Secure Boot Settings" -> Setup Mode)
      .\Update-SecureBoot2023.ps1 -Step Apply     write KEK, db, dbx back with the 2023
                                                  certificates added, then enroll a PK
      .\Update-SecureBoot2023.ps1 -Step PK        only enroll the PK (if Apply stopped there)

    Nothing already trusted is removed: the 2011 certificates, Acer's own keys,
    any "trusted file" hashes added in the firmware setup and the revocation
    list (dbx) are written back unchanged, with the 2023 certificates appended.

    The PK (platform key) cannot be Acer's again - its private key stays with
    Acer - so Apply creates a new one owned by you, stored in your certificate
    store and, if you give a password, in backup\OwnerPK.pfx. The firmware's
    "Restore Secure Boot to Factory Settings" returns everything to Acer's
    original keys at any time.

    The Microsoft certificates are read from the certs folder next to this
    script and checked against their known SHA-1 thumbprints before use.
#>
param(
    [ValidateSet('Check', 'AcerKek', 'Backup', 'Apply', 'PK')]
    [string]$Step = 'Check',
    [string]$Folder = $PSScriptRoot,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$CertDir   = Join-Path $Folder 'certs'
$BackupDir = Join-Path $Folder 'backup'

$EFI_CERT_X509   = [Guid]'a5c059a1-94e4-4aa7-87b5-ab155c2bf072'
$EFI_CERT_SHA256 = [Guid]'c1c41626-504c-4092-aca9-41f936934328'
$MicrosoftOwner  = [Guid]'77fa9abd-0359-4d32-bd60-28f4e78f784b'
$SetupModeTime   = '2015-08-28T00:00:00Z'   # as Microsoft's InstallSecureBootKeys.ps1

# Microsoft certificates: file, variable, SHA-1 thumbprint
$Certs = @(
    @{ File = 'microsoft corporation kek 2k ca 2023.der';  Var = 'KEK'; Thumb = '459AB6FB5E284D272D5E3E6ABC8ED663829D632B' }
    @{ File = 'windows uefi ca 2023.der';                  Var = 'db';  Thumb = '45A0FA32604773C82433C3B7D59E7466B3AC0C67' }
    @{ File = 'microsoft uefi ca 2023.der';                Var = 'db';  Thumb = 'B5EEB4A6706048073F0ED296E7F580A790B59EAA'; ThirdParty = $true }
    @{ File = 'microsoft option rom uefi ca 2023.der';     Var = 'db';  Thumb = '3FB39E2B8BD183BF9E4594E72183CA60AFCD4277'; ThirdParty = $true }
)
$UefiCa2011Thumb = '46DEF63B5CE61CF8BA0DE2E6639C1019D0ED14F3'   # third-party UEFI CA 2011

function Say([string]$Text, [string]$Color = 'Gray') { Write-Host $Text -ForegroundColor $Color }

# ---- EFI signature lists ---------------------------------------------------

function Get-VarBytes([string]$Name) {
    try {
        $v = Get-SecureBootUEFI -Name $Name
        if ($null -eq $v -or $null -eq $v.Bytes) { return ,([byte[]]@()) }
        return ,([byte[]]$v.Bytes)
    } catch {
        return ,([byte[]]@())
    }
}

function Read-SignatureLists([byte[]]$Bytes) {
    $entries = @()
    $o = 0
    while ($o + 28 -le $Bytes.Length) {
        $type     = [Guid]::new([byte[]]$Bytes[$o..($o + 15)])
        $listSize = [BitConverter]::ToUInt32($Bytes, $o + 16)
        $hdrSize  = [BitConverter]::ToUInt32($Bytes, $o + 20)
        $sigSize  = [BitConverter]::ToUInt32($Bytes, $o + 24)
        if ($listSize -lt 28 -or $sigSize -lt 16 -or $o + $listSize -gt $Bytes.Length) {
            throw "Malformed signature list at offset $o"
        }
        $p = $o + 28 + $hdrSize
        while ($p + $sigSize -le $o + $listSize) {
            $owner = [Guid]::new([byte[]]$Bytes[$p..($p + 15)])
            $data  = [byte[]]$Bytes[($p + 16)..($p + $sigSize - 1)]
            $e = [pscustomobject]@{ Type = $type; Owner = $owner; Data = $data; Name = ''; Thumb = '' }
            if ($type -eq $EFI_CERT_X509) {
                try {
                    $c = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($data)
                    $e.Name = $c.Subject; $e.Thumb = $c.Thumbprint
                } catch { $e.Name = '(unreadable certificate)' }
            } elseif ($type -eq $EFI_CERT_SHA256) {
                $e.Name = 'SHA-256 hash ' + ([BitConverter]::ToString($data) -replace '-', '').Substring(0, 16) + '...'
            } else {
                $e.Name = "entry of type $type"
            }
            $entries += $e
            $p += $sigSize
        }
        $o += $listSize
    }
    return $entries
}

function New-CertSignatureList([byte[]]$Der, [Guid]$Owner) {
    $sigSize  = 16 + $Der.Length
    $listSize = 28 + $sigSize
    $ms = [System.IO.MemoryStream]::new()
    $w = [System.IO.BinaryWriter]::new($ms)
    $w.Write($EFI_CERT_X509.ToByteArray())
    $w.Write([uint32]$listSize)
    $w.Write([uint32]0)
    $w.Write([uint32]$sigSize)
    $w.Write($Owner.ToByteArray())
    $w.Write($Der)
    $w.Flush()
    return ,($ms.ToArray())
}

function Show-Var([string]$Name, [byte[]]$Bytes) {
    if ($Bytes.Length -eq 0) { Say "  $Name : (empty)" 'Yellow'; return }
    $entries = @(Read-SignatureLists $Bytes)
    $hashes = @($entries | Where-Object { $_.Type -eq $EFI_CERT_SHA256 }).Count
    Say "  $Name : $($entries.Count) entries ($($Bytes.Length) bytes)"
    foreach ($e in $entries | Where-Object { $_.Type -ne $EFI_CERT_SHA256 }) {
        if ($Name.Trim() -eq 'PK' -and $e.Thumb) { Say "      $($e.Name)  [$($e.Thumb)]" } else { Say "      $($e.Name)" }
    }
    if ($hashes) { Say "      + $hashes SHA-256 hashes" }
}

function Get-Thumbs([byte[]]$Bytes) {
    if ($Bytes.Length -eq 0) { return @() }
    return @(Read-SignatureLists $Bytes | Where-Object { $_.Thumb } | ForEach-Object { $_.Thumb })
}

# The Microsoft certificates, checked against their thumbprints
function Get-CheckedCerts {
    foreach ($c in $Certs) {
        $path = Join-Path $CertDir $c.File
        if (-not (Test-Path $path)) { throw "Missing certificate file: $path" }
        $der = [System.IO.File]::ReadAllBytes($path)
        $x = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($der)
        if ($x.Thumbprint -ne $c.Thumb) {
            throw "Certificate $($c.File) has thumbprint $($x.Thumbprint), expected $($c.Thumb). Not using it."
        }
        $c.Der = $der
        $c.Subject = $x.Subject
    }
    return $Certs
}

# Which certificates still have to be added, given the current KEK and db
function Get-Missing([byte[]]$Kek, [byte[]]$Db) {
    $kekThumbs = Get-Thumbs $Kek
    $dbThumbs  = Get-Thumbs $Db
    $thirdParty = $dbThumbs -contains $UefiCa2011Thumb
    $missing = @()
    foreach ($c in (Get-CheckedCerts)) {
        $have = if ($c.Var -eq 'KEK') { $kekThumbs } else { $dbThumbs }
        if ($have -contains $c.Thumb) { continue }
        if ($c.ThirdParty -and -not $thirdParty) { continue }   # only where UEFI CA 2011 was trusted
        $missing += $c
    }
    return $missing
}

# ---- Acer's signed KEK updates (acer\*.bin, from microsoft/secureboot_objects) ----
# Each file is an authenticated variable: EFI_TIME, WIN_CERTIFICATE_UEFI_GUID
# with a PKCS#7 SignedData signed by an Acer platform key, then the new KEK entry.

function Get-DerLength([byte[]]$Len) {          # length in DER form
    $n = $Len.Length
    if ($n -lt 0x80) { return ,([byte[]]@($n)) }
    if ($n -lt 0x100) { return ,([byte[]]@(0x81, $n)) }
    return ,([byte[]]@(0x82, ($n -shr 8), ($n -band 0xFF)))
}

function Add-ContentInfo([byte[]]$SignedData) {  # SEQUENCE { OID signedData, [0] SignedData }
    $inner = [byte[]](@(0xA0) + (Get-DerLength $SignedData) + $SignedData)
    $body = [byte[]](@(0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02) + $inner)
    return ,([byte[]](@(0x30) + (Get-DerLength $body) + $body))
}

function Read-SignedUpdate([string]$Path) {
    $b = [System.IO.File]::ReadAllBytes($Path)
    $year = [BitConverter]::ToUInt16($b, 0)
    $ns = [BitConverter]::ToUInt32($b, 8)
    $time = '{0:D4}-{1:D2}-{2:D2}T{3:D2}:{4:D2}:{5:D2}Z' -f $year, $b[2], $b[3], $b[4], $b[5], $b[6]
    $dwLength = [BitConverter]::ToUInt32($b, 16)
    $sd = [byte[]]$b[40..(16 + $dwLength - 1)]
    $payload = [byte[]]$b[(16 + $dwLength)..($b.Length - 1)]
    Add-Type -AssemblyName System.Security
    $ci = Add-ContentInfo $sd
    $cms = [System.Security.Cryptography.Pkcs.SignedCms]::new()
    $cms.Decode($ci)
    $signer = $cms.SignerInfos[0].Certificate
    if ($null -eq $signer) { $signer = $cms.Certificates[0] }
    return [pscustomobject]@{
        File = Split-Path $Path -Leaf; Time = $time; TimeOk = ($ns -eq 0)
        SignedData = $sd; ContentInfo = $ci; Payload = $payload; Signer = $signer
    }
}

# Can this PC's platform key have signed it? (same certificate, same key,
# or the platform key is the certificate that issued the signer's)
function Test-PkMatch($Update, [byte[]]$Pk) {
    $pkCerts = @(Read-SignatureLists $Pk | Where-Object { $_.Type -eq $EFI_CERT_X509 })
    foreach ($e in $pkCerts) {
        $c = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($e.Data)
        if ($c.Thumbprint -eq $Update.Signer.Thumbprint) { return 'same certificate' }
        if ($c.GetPublicKeyString() -eq $Update.Signer.GetPublicKeyString()) { return 'same key' }
        if ($c.Subject -eq $Update.Signer.Issuer) { return 'issued by it' }
    }
    return $null
}

function Get-AcerUpdates {
    $dir = Join-Path $Folder 'acer'
    if (-not (Test-Path $dir)) { return @() }
    return @(Get-ChildItem $dir -Filter '*.bin' | ForEach-Object { Read-SignedUpdate $_.FullName })
}

function Get-SetupMode {
    $b = Get-VarBytes 'SetupMode'
    if ($b.Length -eq 0) { return $null }
    return [int]$b[0]
}

function Show-BitLocker {
    try {
        $v = Get-BitLockerVolume -MountPoint $env:SystemDrive
        Say "  BitLocker on $($env:SystemDrive): $($v.ProtectionStatus) ($($v.VolumeStatus))"
        return $v
    } catch {
        Say "  BitLocker: not available on this edition of Windows (nothing to suspend)."
        return $null
    }
}

# ---- Steps -----------------------------------------------------------------

function Step-Check {
    Say "Secure Boot state" 'Cyan'
    try { $on = Confirm-SecureBootUEFI } catch { throw "This PC is not booted in UEFI mode." }
    Say "  Secure Boot enforced: $on"
    $sm = Get-SetupMode
    Say "  Setup Mode: $(if ($sm -eq 1) { 'yes (keys cleared)' } elseif ($sm -eq 0) { 'no' } else { 'unknown' })"
    $pk = Get-VarBytes 'PK'; $kek = Get-VarBytes 'KEK'; $db = Get-VarBytes 'db'; $dbx = Get-VarBytes 'dbx'
    Show-Var 'PK ' $pk
    Show-Var 'KEK' $kek
    Show-Var 'db ' $db
    Show-Var 'dbx' $dbx
    Say ""
    Say "Microsoft 2023 certificates (files checked against their thumbprints)" 'Cyan'
    $missing = Get-Missing $kek $db
    foreach ($c in $Certs) {
        $state = if ($missing | Where-Object { $_.File -eq $c.File }) { 'MISSING - would be added' } else { 'present or not needed' }
        Say ("  {0,-4} {1,-45} {2}" -f $c.Var, ($c.Subject -replace ',.*$', ''), $state)
    }
    Say ""
    Say "Acer's signed KEK updates (they work only with the platform key that signed them)" 'Cyan'
    $match = $false
    foreach ($u in (Get-AcerUpdates)) {
        $m = if ($pk.Length) { Test-PkMatch $u $pk } else { $null }
        if ($m) { $match = $true }
        Say ("  {0}: signed by {1} [{2}] - {3}" -f $u.File, ($u.Signer.Subject -replace ',.*$', ''), $u.Signer.Thumbprint,
            $(if ($m) { "MATCHES this PC's platform key ($m)" } else { 'not this PC''s platform key' }))
    }
    Say ""
    Show-BitLocker | Out-Null
    Say ""
    $run = 'powershell -ExecutionPolicy Bypass -File .\Update-SecureBoot2023.ps1'
    if ($missing.Count -eq 0) {
        Say "Nothing to do: the 2023 certificates are already there." 'Green'
    } elseif ($match) {
        Say "Next: $run -Step AcerKek   (Acer's own update; no Setup Mode needed)" 'Green'
    } else {
        Say "Next: $run -Step Backup" 'Green'
    }
}

function Step-AcerKek {
    if ((Get-SetupMode) -eq 1) { throw "The firmware is in Setup Mode; use -Step Apply instead." }
    $kekThumb = ($Certs | Where-Object { $_.Var -eq 'KEK' }).Thumb
    if ((Get-Thumbs (Get-VarBytes 'KEK')) -contains $kekThumb) { Say "The KEK 2023 certificate is already there." 'Green'; return }
    $pk = Get-VarBytes 'PK'
    $tried = 0
    foreach ($u in (Get-AcerUpdates)) {
        $m = Test-PkMatch $u $pk
        if (-not $m -and -not $Force) { Say "  $($u.File): not signed by this PC's platform key, skipped (-Force tries it anyway)." 'DarkGray'; continue }
        if (-not $u.TimeOk) { Say "  $($u.File): its time stamp cannot be passed to Set-SecureBootUEFI, skipped." 'Yellow'; continue }
        $payload = Join-Path $env:TEMP 'acer_kek_payload.esl'
        [System.IO.File]::WriteAllBytes($payload, $u.Payload)
        foreach ($form in @(@{ N = 'SignedData'; B = $u.SignedData }, @{ N = 'ContentInfo'; B = $u.ContentInfo })) {
            $sig = Join-Path $env:TEMP 'acer_kek_signature.p7'
            [System.IO.File]::WriteAllBytes($sig, $form.B)
            foreach ($append in $true, $false) {
                $tried++
                Say "  $($u.File): $($form.N), $(if ($append) { 'append' } else { 'replace' })..."
                try {
                    if ($append) {
                        Set-SecureBootUEFI -Name KEK -ContentFilePath $payload -SignedFilePath $sig -Time $u.Time -AppendWrite | Out-Null
                    } else {
                        Set-SecureBootUEFI -Name KEK -ContentFilePath $payload -SignedFilePath $sig -Time $u.Time | Out-Null
                    }
                } catch { Say "    refused: $($_.Exception.Message)" 'DarkYellow' }
                $now = Get-VarBytes 'KEK'
                if ((Get-Thumbs $now) -contains $kekThumb) {
                    Say ""
                    Show-Var 'KEK' $now
                    Say ""
                    Say "Done: Acer's signed update added the KEK 2023 certificate. Nothing else changed." 'Green'
                    Say "Windows' Secure Boot servicing continues from here by itself (restart once or twice)." 'Green'
                    return
                }
            }
        }
    }
    Say ""
    if ($tried -eq 0) {
        Say "None of Acer's signed updates was made with this PC's platform key." 'Yellow'
    } else {
        Say "The firmware refused Acer's update (it checks the signature against its platform key); nothing changed." 'Yellow'
    }
    Say "Use the Setup Mode route instead: CHECKLIST.md, Part 1 step 4 onwards." 'Yellow'
}

function Step-Backup {
    if ((Get-SetupMode) -eq 1) {
        throw "The firmware is already in Setup Mode (keys cleared): a backup now would save empty keys. If you made the backup earlier, go on with -Step Apply."
    }
    if ((Test-Path (Join-Path $BackupDir 'KEK.esl')) -and -not $Force) {
        throw "A backup already exists in $BackupDir. It is kept so a good backup is never overwritten; use -Force to replace it."
    }
    New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
    $summary = @("Secure Boot key backup, $(Get-Date -Format s), $env:COMPUTERNAME")
    foreach ($n in 'PK', 'KEK', 'db', 'dbx') {
        $b = Get-VarBytes $n
        if ($b.Length -eq 0 -and $n -ne 'dbx') { throw "$n is empty: is Secure Boot set up on this PC? Not making a backup." }
        $f = Join-Path $BackupDir "$n.esl"
        [System.IO.File]::WriteAllBytes($f, $b)
        $hash = (Get-FileHash $f -Algorithm SHA256).Hash
        $summary += "$n.esl  $($b.Length) bytes  SHA256 $hash"
        foreach ($e in (Read-SignatureLists $b | Where-Object { $_.Type -ne $EFI_CERT_SHA256 })) { $summary += "    $($e.Name)  [$($e.Thumb)]" }
        Say "  saved $n ($($b.Length) bytes)"
    }
    $summary | Set-Content -Path (Join-Path $BackupDir 'backup.txt') -Encoding UTF8
    Say "  Backup in $BackupDir - copy this folder to a USB stick too." 'Green'
    Say ""
    $bl = Show-BitLocker
    if ($bl -and $bl.ProtectionStatus -eq 'On') {
        $a = Read-Host "  Suspend BitLocker for the next 3 restarts (strongly recommended)? [Y/n]"
        if ($a -ne 'n') {
            Suspend-BitLocker -MountPoint $env:SystemDrive -RebootCount 3 | Out-Null
            Say "  BitLocker suspended for 3 restarts." 'Green'
        } else {
            Say "  Not suspended: have your BitLocker recovery key ready." 'Yellow'
        }
    }
    Say ""
    Say "Next: restart into the firmware setup (F2) and follow CHECKLIST.md part 2." 'Green'
}

function Write-Var([string]$Name, [byte[]]$Bytes) {
    $f = Join-Path $BackupDir "new_$Name.esl"
    [System.IO.File]::WriteAllBytes($f, $Bytes)
    Say "  writing $Name ($($Bytes.Length) bytes)..."
    $r = Set-SecureBootUEFI -Name $Name -ContentFilePath $f -Time $SetupModeTime
    if ($null -eq $r) { throw "The firmware did not accept $Name." }
    $back = Get-VarBytes $Name
    if ([Convert]::ToBase64String($back) -ne [Convert]::ToBase64String($Bytes)) {
        throw "$Name reads back differently from what was written."
    }
    Say "  $Name written and verified." 'Green'
}

# Strip a CMS ContentInfo wrapper: SEQUENCE { OID signedData, [0] { SignedData } }
function Get-InnerSignedData([byte[]]$Der) {
    function Read-Len([byte[]]$b, [int]$i) {   # -> @(header length, content length)
        $l = $b[$i + 1]
        if ($l -lt 0x80) { return @(2, $l) }
        $n = $l -band 0x7F; $v = 0
        for ($k = 0; $k -lt $n; $k++) { $v = ($v -shl 8) -bor $b[$i + 2 + $k] }
        return @((2 + $n), $v)
    }
    $outer = Read-Len $Der 0
    $p = $outer[0]
    $oid = Read-Len $Der $p
    $p += $oid[0] + $oid[1]                    # skip the OID
    $ctx = Read-Len $Der $p                    # [0] EXPLICIT
    $p += $ctx[0]
    $sd = Read-Len $Der $p                     # SignedData SEQUENCE
    return ,([byte[]]$Der[$p..($p + $sd[0] + $sd[1] - 1)])
}

function Enroll-OwnerPK {
    Say ""
    Say "Platform key" 'Cyan'
    $subject = "CN=$env:COMPUTERNAME Secure Boot Platform Key (owner)"
    # A key made by an earlier run is used again rather than making another
    $cert = Get-ChildItem 'Cert:\CurrentUser\My' | Where-Object { $_.Subject -eq $subject -and $_.HasPrivateKey } |
        Sort-Object NotBefore -Descending | Select-Object -First 1
    $new = $false
    if ($cert) {
        Say "  Using the platform key made earlier: thumbprint $($cert.Thumbprint)"
    } else {
        $cert = New-SelfSignedCertificate -Subject $subject `
            -CertStoreLocation 'Cert:\CurrentUser\My' -Type Custom -KeyUsage DigitalSignature `
            -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 `
            -KeyExportPolicy Exportable -KeySpec Signature -NotAfter (Get-Date).AddYears(30) `
            -Provider 'Microsoft Enhanced RSA and AES Cryptographic Provider'
        Say "  New platform key: $($cert.Subject), thumbprint $($cert.Thumbprint)"
        $new = $true
    }
    $cer = Join-Path $BackupDir 'OwnerPK.cer'
    [System.IO.File]::WriteAllBytes($cer, $cert.RawData)
    $pfx = Join-Path $BackupDir 'OwnerPK.pfx'
    $pw = $null
    if ($new -or -not (Test-Path $pfx)) {
        $pw = Read-Host "  Password to also save it as backup\OwnerPK.pfx (empty = only in your certificate store)" -AsSecureString
    }
    if ($pw -and $pw.Length -gt 0) {
        Export-PfxCertificate -Cert $cert -FilePath (Join-Path $BackupDir 'OwnerPK.pfx') -Password $pw | Out-Null
        Say "  Saved OwnerPK.pfx (keep it safe; it controls this PC's Secure Boot keys)."
    }

    $utc = (Get-Date).ToUniversalTime()
    $now = $utc.ToString("yyyy-MM-ddTHH:mm:ssZ")
    $owner = [Guid]::NewGuid()
    $esl = Join-Path $BackupDir 'new_PK.esl'
    $signable = Join-Path $BackupDir 'new_PK_signable.bin'
    try {
        Format-SecureBootUEFI -Name PK -SignatureOwner $owner -CertificateFilePath $cer -FormatWithCert `
            -SignableFilePath $signable -ContentFilePath $esl -Time $now | Out-Null
        if (-not (Test-Path $esl) -or -not (Test-Path $signable)) { throw 'no output files' }
    } catch {
        # Build them directly (UEFI 2.x, 8.2.2): the data signed is
        # VariableName || VendorGuid || Attributes || TimeStamp || Data
        Say "  (building the PK data directly: $($_.Exception.Message))" 'DarkGray'
        $data = New-CertSignatureList $cert.RawData $owner
        [System.IO.File]::WriteAllBytes($esl, $data)
        $ms = [System.IO.MemoryStream]::new()
        $w = [System.IO.BinaryWriter]::new($ms)
        $w.Write([System.Text.Encoding]::Unicode.GetBytes('PK'))
        $w.Write(([Guid]'8be4df61-93ca-11d2-aa0d-00e098032b8c').ToByteArray())   # EFI global variable
        $w.Write([uint32]0x27)          # non-volatile, boot + runtime, time-based authenticated
        $w.Write([uint16]$utc.Year); $w.Write([byte]$utc.Month); $w.Write([byte]$utc.Day)
        $w.Write([byte]$utc.Hour); $w.Write([byte]$utc.Minute); $w.Write([byte]$utc.Second)
        $w.Write([byte]0); $w.Write([uint32]0); $w.Write([int16]0); $w.Write([byte]0); $w.Write([byte]0)
        $w.Write($data)
        $w.Flush()
        [System.IO.File]::WriteAllBytes($signable, $ms.ToArray())
    }

    # PKCS#7 detached signature over the signable data, made with the new key
    Add-Type -AssemblyName System.Security
    $content = [System.Security.Cryptography.Pkcs.ContentInfo]::new([System.IO.File]::ReadAllBytes($signable))
    $cms = [System.Security.Cryptography.Pkcs.SignedCms]::new($content, $true)
    $signer = [System.Security.Cryptography.Pkcs.CmsSigner]::new($cert)
    $signer.DigestAlgorithm = [System.Security.Cryptography.Oid]::new('2.16.840.1.101.3.4.2.1')   # SHA-256
    $signer.IncludeOption = [System.Security.Cryptography.X509Certificates.X509IncludeOption]::EndCertOnly
    $cms.ComputeSignature($signer)
    $p7full = $cms.Encode()
    $p7inner = Get-InnerSignedData $p7full
    $f1 = Join-Path $BackupDir 'new_PK.p7'
    $f2 = Join-Path $BackupDir 'new_PK_signeddata.p7'
    [System.IO.File]::WriteAllBytes($f1, $p7full)
    [System.IO.File]::WriteAllBytes($f2, $p7inner)

    # The same thing as one authenticated-variable file (PK.auth), for UEFI key
    # tools such as KeyTool.efi if Windows' enrollment is refused below:
    # EFI_TIME, WIN_CERTIFICATE_UEFI_GUID (PKCS#7), SignedData, signature list
    $sig = [System.IO.File]::ReadAllBytes($signable)
    $name = [System.Text.Encoding]::Unicode.GetBytes('PK')
    $time = [byte[]]$sig[($name.Length + 20)..($name.Length + 35)]
    $ms = [System.IO.MemoryStream]::new()
    $w = [System.IO.BinaryWriter]::new($ms)
    $w.Write($time)
    $w.Write([uint32](24 + $p7inner.Length))
    $w.Write([uint16]0x0200)
    $w.Write([uint16]0x0EF1)
    $w.Write(([Guid]'4aafd29d-68df-49ee-8aa9-347d375665a7').ToByteArray())
    $w.Write($p7inner)
    $w.Write([System.IO.File]::ReadAllBytes($esl))
    $w.Flush()
    [System.IO.File]::WriteAllBytes((Join-Path $BackupDir 'PK.auth'), $ms.ToArray())

    # The firmware decides which form it accepts; a refused write changes nothing
    $tries = @(
        @{ Text = 'signed (PKCS#7 ContentInfo)'; Signed = $f1 }
        @{ Text = 'signed (PKCS#7 SignedData)';  Signed = $f2 }
        @{ Text = 'unsigned (some firmware allows it in Setup Mode)'; Signed = $null }
    )
    foreach ($t in $tries) {
        Say "  enrolling, $($t.Text)..."
        try {
            if ($t.Signed) {
                $r = Set-SecureBootUEFI -Name PK -ContentFilePath $esl -SignedFilePath $t.Signed -Time $now
            } else {
                $r = Set-SecureBootUEFI -Name PK -ContentFilePath $esl -Time $now
            }
        } catch { $r = $null; Say "    refused: $($_.Exception.Message)" 'DarkYellow' }
        if ($null -ne $r -and (Get-SetupMode) -eq 0) {
            Say "  Platform key enrolled; the firmware has left Setup Mode." 'Green'
            return $true
        }
    }
    return $false
}

# Only the platform key (after Apply wrote db, dbx and KEK)
function Step-PK {
    if ((Get-SetupMode) -ne 1) { throw "The firmware is not in Setup Mode: a platform key is already enrolled." }
    $kekThumb = ($Certs | Where-Object { $_.Var -eq 'KEK' }).Thumb
    if (-not ((Get-Thumbs (Get-VarBytes 'KEK')) -contains $kekThumb)) {
        throw "The KEK 2023 certificate is not in KEK yet: run -Step Apply."
    }
    New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
    if (Enroll-OwnerPK) {
        Say ""
        Show-Var 'PK ' (Get-VarBytes 'PK')
        Show-Var 'KEK' (Get-VarBytes 'KEK')
        Say ""
        Say "Done. Restart, check in the firmware setup that Secure Boot is Enabled (CHECKLIST.md part 4)." 'Green'
    } else {
        Say ""
        Say "The firmware refused all forms of the platform key; still in Setup Mode." 'Yellow'
        Say "See CHECKLIST.md, 'If the platform key is refused'." 'Yellow'
    }
}

function Step-Apply {
    $sm = Get-SetupMode
    if ($sm -ne 1) {
        throw "The firmware is not in Setup Mode. In the firmware setup choose 'Erase all Secure Boot Settings' first (CHECKLIST.md part 2)."
    }
    foreach ($n in 'KEK', 'db') {
        if (-not (Test-Path (Join-Path $BackupDir "$n.esl"))) { throw "No backup of $n in $BackupDir. Run -Step Backup before clearing the keys." }
    }
    $kek = [System.IO.File]::ReadAllBytes((Join-Path $BackupDir 'KEK.esl'))
    $db  = [System.IO.File]::ReadAllBytes((Join-Path $BackupDir 'db.esl'))
    $dbxFile = Join-Path $BackupDir 'dbx.esl'
    [byte[]]$dbx = @()
    if (Test-Path $dbxFile) { $dbx = [System.IO.File]::ReadAllBytes($dbxFile) }
    Read-SignatureLists $kek | Out-Null    # the backups must parse
    Read-SignatureLists $db  | Out-Null
    if ($dbx.Length) { Read-SignatureLists $dbx | Out-Null }

    $missing = Get-Missing $kek $db
    Say "Adding:" 'Cyan'
    foreach ($c in $missing) {
        Say "  $($c.Var): $($c.Subject -replace ',.*$', '')"
        $list = New-CertSignatureList $c.Der $MicrosoftOwner
        if ($c.Var -eq 'KEK') { $kek = [byte[]]($kek + $list) } else { $db = [byte[]]($db + $list) }
    }
    if ($missing.Count -eq 0) { Say "  (nothing - writing the backed-up keys back as they were)" }
    Say ""
    Say "Writing the keys (db, dbx, KEK, then the platform key)" 'Cyan'
    Write-Var 'db' $db
    if ($dbx.Length) { Write-Var 'dbx' $dbx } else { Say "  dbx: no backup content, left as it is." 'Yellow' }
    Write-Var 'KEK' $kek

    if (Enroll-OwnerPK) {
        Say ""
        Show-Var 'KEK' (Get-VarBytes 'KEK')
        Show-Var 'db ' (Get-VarBytes 'db')
        Say ""
        Say "Done. Restart, check in the firmware setup that Secure Boot is Enabled (CHECKLIST.md part 4)." 'Green'
    } else {
        Say ""
        Say "The firmware accepted the new KEK and db but none of the platform key forms." 'Yellow'
        Say "Until a platform key is enrolled the PC stays in Setup Mode: it boots normally," 'Yellow'
        Say "but Secure Boot is not enforced. See CHECKLIST.md, 'If the platform key is refused'." 'Yellow'
    }
}

switch ($Step) {
    'Check'  { Step-Check }
    'AcerKek' { Step-AcerKek }
    'Backup' { Step-Backup }
    'Apply'  { Step-Apply }
    'PK'     { Step-PK }
}
