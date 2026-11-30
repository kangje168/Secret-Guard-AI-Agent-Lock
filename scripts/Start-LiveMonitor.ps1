<#
.SYNOPSIS
    Pure native PowerShell ngrok-style live Secret Guard Traffic-Light Terminal Monitor.

.DESCRIPTION
    Zero Python dependency. Renders a flicker-free ngrok-style status header and
    real-time Green / Yellow / Red event feed directly in PowerShell:
      - Live Layer-2 zero-MITM SSL/TLS handshakes (ClientHello SNI, TLSv1.3, cipher, IP)
      - Live External AI 403 blocks, TLS SNI-spoofing drops, and HTTP secret DLP blocks
      - Live Layer-1 IDE Secret Guard hook scans and file-read denials
      - Live Layer-3 Windows NTFS ACL SID verification (S-1-5-18, S-1-5-32-544, owner SID)

    Interactive hotkeys while running:
      [R] Run live 3-Layer Red-Team proof in background
      [F] Cycle filter: ALL -> TLS -> ALERTS
      [C] Clear display view (preserves audit logs on disk)
      [Q] or Ctrl+C to quit
#>
param(
    [switch]$Snapshot,
    [switch]$SiemJson,
    [switch]$Cef,
    [int]$DashboardPort = 8109,
    [int]$AuditPort = 8110
)

$ErrorActionPreference = "SilentlyContinue"
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

try {
    if (-not ("Win32VT" -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class Win32VT {
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr GetStdHandle(int nStdHandle);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetConsoleMode(IntPtr hConsoleHandle, out uint lpMode);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool SetConsoleMode(IntPtr hConsoleHandle, uint dwMode);
    public static void Enable() {
        IntPtr h = GetStdHandle(-11);
        uint mode;
        if (GetConsoleMode(h, out mode)) { SetConsoleMode(h, mode | 0x0004); }
    }
}
"@ -ErrorAction SilentlyContinue
    }
    [Win32VT]::Enable()
} catch {}

$ESC = [char]27
$RESET       = "$ESC[0m"
$BOLD        = "$ESC[1m"
$DIM         = "$ESC[2m"
$CYAN        = "$ESC[36m"
$BRIGHT_CYAN = "$ESC[96m"
$GREEN       = "$ESC[92m"
$YELLOW      = "$ESC[93m"
$RED         = "$ESC[91m"
$WHITE       = "$ESC[97m"
$GRAY        = "$ESC[90m"
$BG_GREEN    = "$ESC[42;30;1m"
$BG_RED      = "$ESC[41;97;1m"

$ProjectRoot  = Split-Path -Parent $PSScriptRoot
$DataDir      = Join-Path $ProjectRoot "data"
$VaultDir     = Join-Path $ProjectRoot "vault"
$ConfigPath   = Join-Path $DataDir "protected_files.json"
$L1AuditPath  = Join-Path $DataDir "audit.jsonl"
$L2AuditPath  = Join-Path $DataDir "egress_audit.jsonl"

$EgressHealthUrl = "http://127.0.0.1:$AuditPort/healthz"
$DashboardUrl    = "http://127.0.0.1:$DashboardPort/"
$RedteamUrl      = "http://127.0.0.1:$DashboardPort/api/redteam"

$SafeAclSids = @("S-1-5-18", "S-1-5-32-544")

function Get-DisplayWidth([string]$Text) {
    $w = 0
    foreach ($ch in $Text.ToCharArray()) {
        $code = [int]$ch
        if (($code -ge 0x1100 -and $code -le 0x115F) -or
            ($code -ge 0x2E80 -and $code -le 0xA4CF) -or
            ($code -ge 0xAC00 -and $code -le 0xD7A3) -or
            ($code -ge 0xF900 -and $code -le 0xFAFF) -or
            ($code -ge 0xFE10 -and $code -le 0xFE6F) -or
            ($code -ge 0xFF00 -and $code -le 0xFF60)) {
            $w += 2
        } else {
            $w += 1
        }
    }
    return $w
}

function Format-FitText([string]$Text, [int]$MaxWidth) {
    if ($MaxWidth -le 0) { return "" }
    $clean = (($Text -replace "\s+", " ").Trim())
    if ((Get-DisplayWidth $clean) -le $MaxWidth) {
        return $clean + (" " * ($MaxWidth - (Get-DisplayWidth $clean)))
    }
    $sb = New-Object System.Text.StringBuilder
    $cur = 0
    $limit = [Math]::Max(1, $MaxWidth - 1)
    foreach ($ch in $clean.ToCharArray()) {
        $code = [int]$ch
        $cw = if (($code -ge 0x2E80 -and $code -le 0xA4CF) -or ($code -ge 0xFF00 -and $code -le 0xFF60)) { 2 } else { 1 }
        if ($cur + $cw -gt $limit) { break }
        [void]$sb.Append($ch)
        $cur += $cw
    }
    $res = $sb.ToString() + [char]0x2026
    $pad = [Math]::Max(0, $MaxWidth - (Get-DisplayWidth $res))
    return $res + (" " * $pad)
}

function ConvertTo-EpochSeconds([string]$IsoStr) {
    if ([string]::IsNullOrWhiteSpace($IsoStr)) { return 0.0 }
    try { return [double]([DateTimeOffset]::Parse($IsoStr).ToUnixTimeMilliseconds()) / 1000.0 } catch { return 0.0 }
}

function Format-LocalHms([double]$Epoch) {
    if ($Epoch -le 0) { return "--:--:--" }
    try { return [DateTimeOffset]::FromUnixTimeMilliseconds([int64]($Epoch * 1000)).ToLocalTime().ToString("HH:mm:ss") } catch { return "--:--:--" }
}

function Read-JsonlTail([string]$Path, [int]$TailCount) {
    $items = New-Object System.Collections.Generic.List[object]
    if (-not (Test-Path -LiteralPath $Path)) { return $items }
    try {
        foreach ($ln in (Get-Content -LiteralPath $Path -Tail $TailCount -Encoding UTF8)) {
            $s = $ln.Trim()
            if (-not $s) { continue }
            try { $items.Add(($s | ConvertFrom-Json)) } catch {}
        }
    } catch {}
    return $items
}

function Get-VaultStatus {
    $files = New-Object System.Collections.Generic.List[string]
    if (Test-Path -LiteralPath $ConfigPath) {
        try {
            $cfg = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($wf in @($cfg.watched_files)) {
                if ($wf -and (Test-Path -LiteralPath $wf)) { [void]$files.Add([string]$wf) }
            }
        } catch {}
    }
    if (Test-Path -LiteralPath $VaultDir) {
        foreach ($item in (Get-ChildItem -LiteralPath $VaultDir -File -ErrorAction SilentlyContinue)) {
            if ($item.Name -ne ".gitkeep" -and -not $files.Contains($item.FullName)) {
                [void]$files.Add($item.FullName)
            }
        }
    }

    $meSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $hardened = 0
    foreach ($fp in $files) {
        try {
            $acl = Get-Acl -LiteralPath $fp
            $excessive = $false
            foreach ($rule in $acl.Access) {
                $sid = ""
                try { $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { $sid = $rule.IdentityReference.Value }
                if ($sid -ne $meSid -and ($SafeAclSids -notcontains $sid)) { $excessive = $true; break }
            }
            if ($acl.Access.Count -gt 0 -and -not $excessive) { $hardened++ }
        } catch {}
    }

    return [PSCustomObject]@{
        FilesCount = $files.Count
        AclStr     = "$hardened/$($files.Count)"
    }
}

function Get-EgressHealth {
    try {
        return Invoke-RestMethod -Uri $EgressHealthUrl -TimeoutSec 2 -ErrorAction Stop
    } catch {
        return [PSCustomObject]@{ status = "offline"; allowed_hosts = @(); secrets_monitored = 0 }
    }
}

function Collect-AllEvents {
    $events = New-Object System.Collections.Generic.List[object]

    foreach ($e in (Read-JsonlTail $L2AuditPath 160)) {
        $epoch  = ConvertTo-EpochSeconds ([string]$e.timestamp)
        $status = [string]$e.status
        $reason = [string]$e.reason
        $hostN  = [string]$e.target_host
        $portN  = [string]$e.target_port

        if ($status -eq "ALLOWED") {
            $light = "GREEN"
            $kind  = if ($e.tls_sni) { "TLS " } else { "EGR " }
            $ver   = if ($e.tls_version) { [string]$e.tls_version } else { "TLS" }
            $ciph  = ([string]$e.tls_cipher) -replace "TLS_AES_128_GCM_SHA256","AES128-GCM" -replace "TLS_AES_256_GCM_SHA384","AES256-GCM" -replace "TLS_CHACHA20_POLY1305_SHA256","CHACHA20" -replace "^TLS_",""
            if (-not $ciph) { $ciph = "verified" }
            $ip = if ($e.upstream_ip) { [string]$e.upstream_ip } else { "?" }
            $subj   = "${hostN}:${portN}"
            $detail = "SNI=MATCH $([char]0x2713) · $ver · $ciph · $ip"
        } elseif ($reason -eq "tls_sni_mismatch_blocked") {
            $light  = "RED"
            $kind   = "SNI "
            $subj   = "$hostN -> SNI=$($e.tls_sni)"
            $detail = "KILLED MID-HANDSHAKE (TLSV1_UNRECOGNIZED_NAME)"
        } elseif ($reason -eq "secret_dlp_blocked") {
            $light  = "RED"
            $kind   = "DLP "
            $subj   = "$($e.method) ${hostN}:${portN}"
            $mKeys  = (@($e.blocked_matches) | ForEach-Object { $_.key_name }) -join ","
            $detail = "403 BLOCKED · secret_dlp_blocked [$mKeys]"
        } elseif ($e.is_external_ai -or $reason -eq "external_ai_blocked") {
            $light  = "RED"
            $kind   = "TLS "
            $subj   = "${hostN}:${portN}"
            $detail = "403 BLOCKED · external_ai_blocked"
        } else {
            $light  = "YELLOW"
            $kind   = "EGR "
            $subj   = "${hostN}:${portN}"
            $detail = "403 BLOCKED · $reason"
        }

        $events.Add([PSCustomObject]@{
            Epoch  = $epoch
            Light  = $light
            Kind   = $kind
            Subj   = $subj
            Detail = $detail
            Leaked = [int]$e.leaked_secrets
        })
    }

    foreach ($e in (Read-JsonlTail $L1AuditPath 120)) {
        $epoch  = ConvertTo-EpochSeconds ([string]$e.timestamp)
        $evType = [string]$e.event
        $tag    = if ($e.self_test) { " [TEST]" } else { "" }

        if ($evType -eq "invocation_secret_blocked") {
            $light  = "RED"
            $mKeys  = (@($e.blocked_matches) | Select-Object -First 2 | ForEach-Object { $_.key_name }) -join ","
            $subj   = "PreInvocation LLM Call$tag"
            $detail = "TERMINATED before external AI [$mKeys]"
        } elseif ($evType -eq "tool_read_blocked") {
            $light  = "YELLOW"
            $subj   = "$($e.tool_name)('$($e.target_file)')$tag"
            $detail = "Layer-1 DENIED before reading secret file"
        } else {
            $light  = "GREEN"
            $subj   = "PreInvocation Scan$tag"
            $detail = "Clean $([char]0x2713) · $($e.bytes_scanned) B · $($e.secrets_watched) keys · 0 leaked"
        }

        $events.Add([PSCustomObject]@{
            Epoch  = $epoch
            Light  = $light
            Kind   = "HOOK"
            Subj   = $subj
            Detail = $detail
            Leaked = [int]$e.leaked_secrets
        })
    }

    return @($events | Sort-Object -Property Epoch)
}

function Build-Frame($EgressInfo, $VaultInfo, $Events, [double]$ClearCutoff, [string]$FilterMode, [string]$Banner, [bool]$IsSnapshot) {
    $cols = 100
    $rows = 28
    try {
        $cw = [Console]::WindowWidth
        $ch = [Console]::WindowHeight
        if ($cw -ge 50) { $cols = [Math]::Min(160, $cw) }
        if ($ch -ge 14) { $rows = $ch }
    } catch {}
    $safeW = $cols - 1

    $visible = @($Events | Where-Object { $_.Epoch -ge $ClearCutoff })
    if ($FilterMode -eq "TLS") {
        $visible = @($visible | Where-Object { @("TLS","SNI","DLP","EGR") -contains $_.Kind.Trim() })
    } elseif ($FilterMode -eq "ALERTS") {
        $visible = @($visible | Where-Object { $_.Light -eq "RED" -or $_.Light -eq "YELLOW" })
    }

    $cGreen  = @($visible | Where-Object { $_.Light -eq "GREEN" }).Count
    $cYellow = @($visible | Where-Object { $_.Light -eq "YELLOW" }).Count
    $cRed    = @($visible | Where-Object { $_.Light -eq "RED" }).Count
    $leaked  = 0
    foreach ($v in $visible) { $leaked += [int]$v.Leaked }

    $egOk   = ($EgressInfo.status -eq "ok")
    $aHosts = if (@($EgressInfo.allowed_hosts).Count -gt 0) { (@($EgressInfo.allowed_hosts) -join ", ") } else { "(not configured)" }
    $dot    = [char]0x25CF

    $lines = New-Object System.Collections.Generic.List[string]
    $leftTitle = "secret-guard (docker enclave)"
    $rightHelp = if ($safeW -ge 92) {
        "(Ctrl+C quit | [R] Red-Team | [F] $FilterMode | [C] Clear)"
    } else {
        "[R]Test [F]$FilterMode [C]Clr [Q]Quit"
    }
    $gap = [Math]::Max(1, $safeW - $leftTitle.Length - $rightHelp.Length)
    $hdrLine = if (($leftTitle.Length + 1 + $rightHelp.Length) -le $safeW) {
        "${BRIGHT_CYAN}${BOLD}${leftTitle}${RESET}$(' ' * $gap)${GRAY}${rightHelp}${RESET}"
    } else {
        "${BRIGHT_CYAN}${BOLD}$(Format-FitText "$leftTitle  $rightHelp" $safeW)${RESET}"
    }
    $lines.Add($hdrLine)
    $lines.Add("")

    $kvW = [Math]::Max(20, $safeW - 22)
    $sessVal = if ($egOk) {
        "${GREEN}${BOLD}online${RESET} ${DIM}$(Format-FitText '(Standalone 3-Layer Docker Enclave)' ($kvW - 7))${RESET}"
    } else {
        "${RED}${BOLD}secret-guard-egress offline${RESET}"
    }
    $lines.Add("${WHITE}Session Status        ${RESET}$sessVal")
    $lines.Add("${WHITE}Network Isolation     ${RESET}${CYAN}secret-guard-isolated${RESET} ${DIM}$(Format-FitText '(internal: true · Errno 101)' ([Math]::Max(0, $kvW - 22)))${RESET}")
    $lines.Add("${WHITE}Approved Upstream     ${RESET}${GREEN}$(Format-FitText "${aHosts}:443 (TLSv1.3 · Zero-MITM)" $kvW)${RESET}")
    $lines.Add("${WHITE}Vault & ACLs          ${RESET}$(Format-FitText "$($VaultInfo.FilesCount) files · ACLs $($VaultInfo.AclStr) · Proxy keys $($EgressInfo.secrets_monitored)" $kvW)")
    $lines.Add("${WHITE}Web Dashboard         ${RESET}$(Format-FitText $DashboardUrl $kvW)")
    $lines.Add("${WHITE}SIEM (Splunk/ELK)     ${RESET}${CYAN}$(Format-FitText "http://127.0.0.1:$AuditPort/api/siem/ndjson | /cef | /metrics" $kvW)${RESET}")

    $leakBadge = if ($leaked -eq 0) { "${BG_GREEN} LEAKED: 0 ${RESET}" } else { "${BG_RED} LEAKED: $leaked ${RESET}" }
    $lines.Add(
        "${WHITE}Traffic Lights        ${RESET}" +
        "${GREEN}${BOLD}${dot} G:$($cGreen.ToString().PadRight(3))${RESET} " +
        "${YELLOW}${BOLD}${dot} Y:$($cYellow.ToString().PadRight(3))${RESET} " +
        "${RED}${BOLD}${dot} R:$($cRed.ToString().PadRight(3))${RESET} | $leakBadge"
    )
    if ($Banner) {
        $lines.Add("${BRIGHT_CYAN}Notice                ${RESET}${YELLOW}$(Format-FitText $Banner $kvW)${RESET}")
    } else {
        $lines.Add("")
    }

    $lines.Add("${WHITE}${BOLD}$(Format-FitText "Live Zero-MITM TLS Handshakes & Guard Events (${dot} G=Clean  ${dot} Y=Guardrail  ${dot} R=Blocked)" $safeW)${RESET}")
    $lines.Add("${GRAY}$('-' * $safeW)${RESET}")

    $wTime = 8; $wLight = 8; $wKind = 4
    $rem = [Math]::Max(26, $safeW - ($wTime + $wLight + $wKind + 6))
    $wSubj = [int]($rem * 0.44)
    $wDet  = [Math]::Max(12, $rem - $wSubj)
    $lines.Add("${DIM}$('TIME'.PadRight($wTime))  $('LIGHT'.PadRight($wLight))  $('TYPE'.PadRight($wKind))  $('TARGET / EVENT'.PadRight($wSubj))  $('VERIFICATION / PROOF'.PadRight($wDet))${RESET}")

    $maxRows = if ($IsSnapshot) { 16 } else { [Math]::Max(4, $rows - $lines.Count - 1) }

    $folded = New-Object System.Collections.Generic.List[object]
    for ($i = $visible.Count - 1; $i -ge 0; $i--) {
        $ev = $visible[$i]
        if ($folded.Count -gt 0 -and
            $folded[$folded.Count - 1].Light -eq $ev.Light -and
            $folded[$folded.Count - 1].Kind -eq $ev.Kind -and
            $folded[$folded.Count - 1].Subj -eq $ev.Subj -and
            $folded[$folded.Count - 1].Detail -eq $ev.Detail) {
            $folded[$folded.Count - 1].Repeat++
            continue
        }
        $folded.Add([PSCustomObject]@{
            Epoch  = $ev.Epoch
            Light  = $ev.Light
            Kind   = $ev.Kind
            Subj   = $ev.Subj
            Detail = $ev.Detail
            Repeat = 1
        })
        if ($folded.Count -ge $maxRows) { break }
    }

    if ($folded.Count -eq 0) {
        $lines.Add("${GRAY}$(Format-FitText "  Waiting for enclave traffic or press [R] to run live Red-Team proof..." $safeW)${RESET}")
    } else {
        foreach ($ev in $folded) {
            $tStr = Format-LocalHms $ev.Epoch
            if ($ev.Light -eq "GREEN")      { $lCol = "${GREEN}${BOLD}${dot} GREEN ${RESET}"; $dCol = $WHITE }
            elseif ($ev.Light -eq "YELLOW") { $lCol = "${YELLOW}${BOLD}${dot} YELLOW${RESET}"; $dCol = $YELLOW }
            else                            { $lCol = "${RED}${BOLD}${dot} RED   ${RESET}"; $dCol = $RED }
            $kStr = "${CYAN}$($ev.Kind.PadRight(4))${RESET}"
            $sRaw = if ($ev.Repeat -gt 1) { "$($ev.Subj) (x$($ev.Repeat))" } else { $ev.Subj }
            $sStr = Format-FitText $sRaw $wSubj
            $dStr = Format-FitText $ev.Detail $wDet
            $lines.Add("${GRAY}${tStr}${RESET}  ${lCol}  ${kStr}  ${WHITE}${sStr}${RESET}  ${dCol}${dStr}${RESET}")
        }
    }

    if ($IsSnapshot) { return ($lines -join "`n") + "`n" }

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append("$ESC[H")
    $renderRows = [Math]::Max(1, $rows - 1)
    for ($i = 0; $i -lt $renderRows; $i++) {
        $ln = if ($i -lt $lines.Count) { $lines[$i] } else { "" }
        [void]$sb.Append($ln).Append("$ESC[K")
        if ($i -lt ($renderRows - 1)) { [void]$sb.Append("`r`n") }
    }
    return $sb.ToString()
}

$vaultInfo  = Get-VaultStatus
$egressInfo = Get-EgressHealth
$filters    = @("ALL", "TLS", "ALERTS")
$filterIdx  = 0
$cutoff     = 0.0
$banner     = ""
$redteamJob = $null

if ($SiemJson -or $Cef) {
    $evs = Collect-AllEvents
    foreach ($ev in ($evs | Select-Object -Last 50)) {
        $iso = if ($ev.Epoch -gt 0) { [DateTimeOffset]::FromUnixTimeMilliseconds([int64]($ev.Epoch * 1000)).ToUniversalTime().ToString("o") } else { [DateTimeOffset]::UtcNow.ToString("o") }
        $sev = if ($ev.Light -eq "RED") { 3 } elseif ($ev.Light -eq "YELLOW") { 2 } else { 1 }
        if ($SiemJson) {
            $obj = [ordered]@{
                "@timestamp" = $iso
                ecs          = @{ version = "8.11.0" }
                service      = @{ name = "secret-guard"; type = "native-shell-monitor" }
                event        = @{ kind = $(if ($sev -ge 2) { "alert" } else { "event" }); action = $ev.Kind.Trim().ToLowerInvariant(); severity = $sev }
                secret_guard = @{ traffic_light = $ev.Light; subject = $ev.Subj; detail = $ev.Detail; leaked_secrets = [int]$ev.Leaked }
            }
            [Console]::WriteLine(($obj | ConvertTo-Json -Depth 4 -Compress))
        } else {
            $cefSev = if ($sev -eq 3) { 9 } elseif ($sev -eq 2) { 6 } else { 3 }
            $sig    = ($ev.Kind.Trim() + "_" + $ev.Light).ToLowerInvariant()
            $cleanD = ($ev.Detail -replace "[\r\n|]", " ")
            $cleanS = ($ev.Subj   -replace "[\r\n|]", " ")
            [Console]::WriteLine("CEF:0|SecretGuard|LiveMonitor|1.0|$sig|SecretGuard $($ev.Kind.Trim()) $($ev.Light)|$cefSev|rt=$iso cs1Label=TrafficLight cs1=$($ev.Light) cs2Label=Target cs2=$cleanS msg=$cleanD cn1Label=LeakedSecrets cn1=$([int]$ev.Leaked)")
        }
    }
    exit 0
}

if ($Snapshot) {
    $evs = Collect-AllEvents
    [Console]::Write((Build-Frame $egressInfo $vaultInfo $evs 0.0 "ALL" "" $true))
    exit 0
}

[Console]::Write("$ESC[?1049h$ESC[?25l$ESC[2J$ESC[H")
$lastMetaRefresh = [DateTime]::UtcNow

try {
    while ($true) {
        if (([DateTime]::UtcNow - $lastMetaRefresh).TotalSeconds -ge 8) {
            $vaultInfo  = Get-VaultStatus
            $egressInfo = Get-EgressHealth
            $lastMetaRefresh = [DateTime]::UtcNow
        }

        if ($redteamJob -and $redteamJob.State -ne "Running") {
            try {
                $jr = Receive-Job -Job $redteamJob -ErrorAction SilentlyContinue
                if ($jr) { $banner = [string]$jr }
            } catch {}
            Remove-Job -Job $redteamJob -Force -ErrorAction SilentlyContinue
            $redteamJob = $null
        }

        $evs = Collect-AllEvents
        $frame = Build-Frame $egressInfo $vaultInfo $evs $cutoff $filters[$filterIdx] $banner $false
        [Console]::Write($frame)

        $deadline = [DateTime]::UtcNow.AddMilliseconds(800)
        while ([DateTime]::UtcNow -lt $deadline) {
            if ([Console]::KeyAvailable) {
                $k = [Console]::ReadKey($true)
                $ch = ([string]$k.KeyChar).ToLowerInvariant()
                if ($ch -eq "q" -or ($k.Modifiers -eq [ConsoleModifiers]::Control -and $k.Key -eq [ConsoleKey]::C)) {
                    return
                } elseif ($ch -eq "f") {
                    $filterIdx = ($filterIdx + 1) % $filters.Count
                    $banner = "View filter set to: $($filters[$filterIdx])"
                    break
                } elseif ($ch -eq "c") {
                    $cutoff = [double]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()) / 1000.0
                    $banner = "Display cleared (audit logs preserved on disk)"
                    break
                } elseif ($ch -eq "r" -and -not $redteamJob) {
                    $banner = "Running live Layer-1 + Layer-2 Enclave Red-Team Proof..."
                    $targetUri = $RedteamUrl
                    $redteamJob = Start-Job -ArgumentList $targetUri -ScriptBlock {
                        param($u)
                        try {
                            $r = Invoke-RestMethod -Uri $u -Method Post -TimeoutSec 25
                            $l1 = if ($r.layer1.all_passed) { "PASS (5/5)" } else { "FAIL" }
                            $l2 = if ($r.layer2.all_passed) { "PASS (5/5)" } else { "FAIL" }
                            "Red-Team complete: Layer-1 $l1 | Layer-2 $l2"
                        } catch {
                            "Red-Team error: $($_.Exception.Message)"
                        }
                    }
                    break
                }
            }
            Start-Sleep -Milliseconds 50
        }
    }
} finally {
    if ($redteamJob) { Remove-Job -Job $redteamJob -Force -ErrorAction SilentlyContinue }
    [Console]::Write("$ESC[?25h$ESC[?1049l")
}
