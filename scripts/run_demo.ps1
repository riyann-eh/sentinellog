<#
.SYNOPSIS
  Offline demo: replay a synthetic attack so the dashboard lights up live.

.DESCRIPTION
  A reliable fallback for presentations when the Kali VM isn't available. It
  regenerates a fresh attack log and replays it in near-real-time so you can
  watch incidents form and (if Telegram is configured) your phone buzz.

  Start the server and dashboard first, in separate terminals:
    .\scripts\run_server.ps1
    .\scripts\run_dashboard.ps1
  then run this script and watch the dashboard.

.PARAMETER Factor
  Real-time speed-up. 60 = one minute of log time per second (default).
#>
param(
    [double]$Factor = 60,
    [switch]$Reset
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    $py = ".\.venv\Scripts\python.exe"
    if ($Reset) {
        Write-Host "[*] Resetting database..." -ForegroundColor Cyan
        Remove-Item data\sentinel.db* -ErrorAction SilentlyContinue
    }
    Write-Host "[*] Generating fresh attack log..." -ForegroundColor Cyan
    & $py -m tools.generate_logs --out data\demo_attack.jsonl

    Write-Host "[*] Replaying in real-time (factor $Factor). Watch the dashboard." -ForegroundColor Green
    & $py -m tools.replay --file data\demo_attack.jsonl --speed realtime --factor $Factor
}
finally {
    Pop-Location
}
