<#
.SYNOPSIS
    Live terminal-first Docker enclave isolation & Zero-MITM SSL/TLS proof.

.DESCRIPTION
    Executes five live, zero-mock proofs from inside `secret-guard-probe`
    (attached exclusively to the `secret-guard-isolated` internal: true network):
      1. Container kernel routing table has NO default internet gateway (Errno 101).
      2. Genuine SSL/TLS handshake & X.509 certificate verification via secret-guard-egress.
      3. External AI domains (OpenAI / Anthropic / Gemini) return HTTP 403 Forbidden.
      4. TLS SNI-spoofing attack is killed mid-handshake (TLSV1_UNRECOGNIZED_NAME).
      5. Synthetic fake-secret HTTP exfiltration returns HTTP 403 secret_dlp_blocked.

.PARAMETER Watch
    Stream real-time TLS handshake & block wire logs (`docker logs -f secret-guard-egress`).
#>
param(
    [switch]$Watch
)

$ErrorActionPreference = "Stop"

function Invoke-DockerCmd([string[]]$DockerArgs) {
    if (Get-Command docker -ErrorAction SilentlyContinue) {
        & docker @DockerArgs
    } else {
        & wsl.exe -e docker @DockerArgs
    }
}

if ($Watch) {
    Write-Host "=== SECRET GUARD LIVE TLS HANDSHAKE & EGRESS STREAM (Ctrl+C to stop) ===" -ForegroundColor Cyan
    Invoke-DockerCmd @("logs", "-f", "--tail", "25", "secret-guard-egress")
    exit $LASTEXITCODE
}

Write-Host ""
Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "  SECRET GUARD — DOCKER AIR-GAP & ZERO-MITM SSL/TLS LIVE PROOF" -ForegroundColor Cyan
Write-Host "========================================================================" -ForegroundColor Cyan

Invoke-DockerCmd @("exec", "secret-guard-probe", "python", "-m", "src.terminal_proof")
$proofCode = $LASTEXITCODE

Write-Host "`n[PROOF 5/5] Live Wire Log from secret-guard-egress (Last 10 Events)" -ForegroundColor Yellow
Invoke-DockerCmd @("logs", "--tail", "10", "secret-guard-egress")

Write-Host "`nTip: Run '.\scripts\Verify-SecretGuard.ps1 -Watch' to stream live TLS handshakes." -ForegroundColor Green
Write-Host "Dashboard : http://127.0.0.1:8109/" -ForegroundColor Green
Write-Host "SIEM API  : http://127.0.0.1:8110/api/siem/ndjson | /cef | /metrics" -ForegroundColor Green
exit $proofCode
