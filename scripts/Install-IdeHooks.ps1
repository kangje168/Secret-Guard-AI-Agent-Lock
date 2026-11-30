<#
.SYNOPSIS
    Displays (or optionally installs) global Antigravity IDE Layer-1 Secret Guard hooks
    pointing to this standalone Secret-Guard folder.

.PARAMETER Apply
    Actually write the `secret-guard` hook entry into `%USERPROFILE%\.gemini\config\hooks.json`.
    Without `-Apply`, this script runs in safe dry-run mode and only prints the JSON snippet.
#>
param(
    [switch]$Apply
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$HookScript  = Join-Path $ProjectRoot "src\secret_guard.py"
$HooksFile   = Join-Path $env:USERPROFILE ".gemini\config\hooks.json"

$cmd = "python `"$HookScript`""
$entry = [ordered]@{
    enabled = $true
    PreToolUse = @(
        [ordered]@{
            matcher = "read_file|view_file|view_file_outline|view_code_item|edit_file|replace_file_content|multi_replace_file_content|grep_search|find_by_name"
            hooks   = @([ordered]@{ type = "command"; command = $cmd; timeout = 15 })
        }
    )
    PreInvocation = @(
        [ordered]@{
            hooks = @([ordered]@{ type = "command"; command = $cmd; timeout = 15 })
        }
    )
}

if (-not $Apply) {
    Write-Host "=== Secret Guard Layer-1 IDE Hook Snippet (Dry-Run) ===" -ForegroundColor Cyan
    Write-Host "Target file: $HooksFile" -ForegroundColor DarkGray
    Write-Host "Run with -Apply to write this hook entry into hooks.json." -ForegroundColor Yellow
    Write-Host ""
    ([ordered]@{ "secret-guard" = $entry } | ConvertTo-Json -Depth 6)
    exit 0
}

$parent = Split-Path -Parent $HooksFile
if (-not (Test-Path $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }

$existing = [ordered]@{}
if (Test-Path $HooksFile) {
    $parsed = Get-Content -LiteralPath $HooksFile -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($p in $parsed.PSObject.Properties) { $existing[$p.Name] = $p.Value }
}
$existing["secret-guard"] = $entry
$existing | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $HooksFile -Encoding UTF8
Write-Host "Updated $HooksFile -> secret-guard points to $HookScript" -ForegroundColor Green
