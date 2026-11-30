<#
.SYNOPSIS
    Hardens Windows NTFS permissions on Secret Guard vault files, optionally enables
    Windows Kernel Event ID 4663 (when elevated), and writes a zero-secret host
    OS audit snapshot (`data\os_audit_snapshot.json`) for the Dockerized Dashboard.

.PARAMETER Files
    Optional list of file paths. Defaults to watched_files in `data\protected_files.json`
    plus any secret files in `vault\` and `.env`.

.PARAMETER SkipSacl
    Only tighten NTFS DACLs and refresh the OS audit snapshot (works without Admin).
#>
param(
    [string[]]$Files,
    [switch]$SkipSacl
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$ConfigPath  = Join-Path $ProjectRoot "data\protected_files.json"
$VaultDir    = Join-Path $ProjectRoot "vault"

if (-not $Files -or $Files.Count -eq 0) {
    $list = New-Object System.Collections.Generic.List[string]
    if (Test-Path $ConfigPath) {
        $cfg = Get-Content $ConfigPath -Raw | ConvertFrom-Json
        foreach ($wf in @($cfg.watched_files)) { if ($wf) { [void]$list.Add([string]$wf) } }
    }
    if (Test-Path $VaultDir) {
        foreach ($vf in (Get-ChildItem -LiteralPath $VaultDir -File)) {
            if ($vf.Name -ne ".gitkeep") { [void]$list.Add($vf.FullName) }
        }
    }
    $envPath = Join-Path $ProjectRoot ".env"
    if (Test-Path $envPath) { [void]$list.Add($envPath) }
    $Files = @($list | Select-Object -Unique)
}

$Me = "$env:USERDOMAIN\$env:USERNAME"
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

Write-Host "=== Secret Guard Layer-3 Host OS Hardening ===" -ForegroundColor Cyan
Write-Host "User: $Me | Elevated Admin: $IsAdmin"

foreach ($f in $Files) {
    if (-not (Test-Path -LiteralPath $f)) {
        Write-Warning "Skipping missing file: $f"
        continue
    }
    Write-Host "[DACL] Restricting NTFS permissions on: $f"
    & icacls $f /inheritance:r /grant:r "${Me}:(F)" "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" | Out-Null
    if ($LASTEXITCODE -eq 0) {
        Write-Host "  -> Hardened to owner ($Me) + SYSTEM + Administrators only." -ForegroundColor Green
    } else {
        Write-Warning "  -> icacls returned exit code $LASTEXITCODE."
    }
}

if (-not $SkipSacl) {
    if (-not $IsAdmin) {
        Write-Warning "Kernel SACL Auditing (Event ID 4663) requires Administrator privileges."
        Write-Host "Re-run in an elevated PowerShell if IT authorizes Event ID 4663 auditing." -ForegroundColor Yellow
    } else {
        Write-Host "[SACL] Enabling Windows Audit Policy: File System (Success & Failure)..."
        & auditpol /set /subcategory:"File System" /success:enable /failure:enable | Out-Null
        foreach ($f in $Files) {
            if (-not (Test-Path -LiteralPath $f)) { continue }
            $acl = Get-Acl -LiteralPath $f -Audit
            $rule = New-Object System.Security.AccessControl.FileSystemAuditRule(
                "Everyone", "ReadData", "None", "None", "Success,Failure"
            )
            $acl.SetAuditRule($rule)
            Set-Acl -LiteralPath $f -AclObject $acl
            Write-Host "  -> Enabled Event ID 4663 ReadData audit on: $f" -ForegroundColor Green
        }
    }
}

if (Get-Command python -ErrorAction SilentlyContinue) {
    Write-Host "[SNAPSHOT] Publishing host OS audit snapshot for Docker dashboard..." -ForegroundColor Cyan
    Push-Location $ProjectRoot
    try {
        & python -m src.os_audit --write-snapshot | Out-Null
        Write-Host "  -> Updated data\os_audit_snapshot.json" -ForegroundColor Green
    } finally {
        Pop-Location
    }
}

Write-Host "Done. Reload http://127.0.0.1:8109/ to view updated Layer-3 status." -ForegroundColor Cyan
