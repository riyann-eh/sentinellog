<#
.SYNOPSIS
  Prepare a Windows machine to be monitored by SentinelLog.

.DESCRIPTION
  Must be run in an elevated (Administrator) PowerShell. It:
    1. Turns on the Windows audit policies SentinelLog's rules rely on
       (logon, account management, process creation).
    2. Enables command-line capture in 4688 and PowerShell script-block logging.
    3. Installs Sysmon with the bundled config (downloads Sysmon if missing).
    4. Creates the Python virtual environment and installs dependencies.

  Re-running is safe; every step is idempotent.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\install_windows.ps1
#>

[CmdletBinding()]
param(
    [switch]$SkipSysmon,
    [switch]$SkipPython
)

$ErrorActionPreference = "Stop"

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "This script must be run as Administrator."
    }
}

function Enable-AuditPolicies {
    Write-Host "[*] Enabling audit policies..." -ForegroundColor Cyan
    $subs = @(
        @{ Name = "Logon";                  Flags = "/success:enable /failure:enable" },
        @{ Name = "Logoff";                  Flags = "/success:enable" },
        @{ Name = "Special Logon";           Flags = "/success:enable" },
        @{ Name = "User Account Management"; Flags = "/success:enable /failure:enable" },
        @{ Name = "Security Group Management";Flags = "/success:enable /failure:enable" },
        @{ Name = "Process Creation";        Flags = "/success:enable /failure:enable" }
    )
    foreach ($s in $subs) {
        $cmd = "auditpol /set /subcategory:`"$($s.Name)`" $($s.Flags)"
        Invoke-Expression $cmd | Out-Null
        Write-Host "    - $($s.Name)"
    }
}

function Enable-CommandLineAndPowerShellLogging {
    Write-Host "[*] Enabling 4688 command-line capture..." -ForegroundColor Cyan
    $audit = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
    New-Item -Path $audit -Force | Out-Null
    New-ItemProperty -Path $audit -Name "ProcessCreationIncludeCmdLine_Enabled" `
        -Value 1 -PropertyType DWord -Force | Out-Null

    Write-Host "[*] Enabling PowerShell script-block logging..." -ForegroundColor Cyan
    $ps = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
    New-Item -Path $ps -Force | Out-Null
    New-ItemProperty -Path $ps -Name "EnableScriptBlockLogging" `
        -Value 1 -PropertyType DWord -Force | Out-Null
}

function Install-Sysmon {
    param([string]$ConfigPath)
    Write-Host "[*] Installing Sysmon..." -ForegroundColor Cyan
    $sysmon = Join-Path $env:TEMP "Sysmon64.exe"
    if (-not (Test-Path $sysmon)) {
        Write-Host "    downloading Sysmon from Sysinternals..."
        Invoke-WebRequest -Uri "https://live.sysinternals.com/Sysmon64.exe" `
            -OutFile $sysmon -UseBasicParsing
    }
    # -i installs, or we reconfigure if already installed
    $installed = Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue
    if ($installed) {
        & $sysmon -c $ConfigPath | Out-Null
        Write-Host "    reconfigured existing Sysmon."
    } else {
        & $sysmon -accepteula -i $ConfigPath | Out-Null
        Write-Host "    Sysmon installed."
    }
}

function Setup-Python {
    param([string]$Root)
    Write-Host "[*] Setting up Python environment..." -ForegroundColor Cyan
    Push-Location $Root
    try {
        if (-not (Test-Path ".venv")) {
            python -m venv .venv
        }
        & ".\.venv\Scripts\python.exe" -m pip install --upgrade pip | Out-Null
        & ".\.venv\Scripts\python.exe" -m pip install -r requirements.txt
        Write-Host "    dependencies installed."
    } finally {
        Pop-Location
    }
}

Assert-Admin
$root = Split-Path -Parent $PSScriptRoot
$sysmonConfig = Join-Path $PSScriptRoot "sysmon-config.xml"

Enable-AuditPolicies
Enable-CommandLineAndPowerShellLogging
if (-not $SkipSysmon) { Install-Sysmon -ConfigPath $sysmonConfig }
if (-not $SkipPython) { Setup-Python -Root $root }

Write-Host ""
Write-Host "[+] SentinelLog host setup complete." -ForegroundColor Green
Write-Host "    Next:"
Write-Host "      1. Copy config\secrets.example.yaml to config\secrets.yaml and fill it in."
Write-Host "      2. Start the server:    .\.venv\Scripts\python.exe -m uvicorn server.app:app --port 8000"
Write-Host "      3. Start the dashboard: .\.venv\Scripts\python.exe -m streamlit run dashboard\app.py"
Write-Host "      4. Start the agent:     .\.venv\Scripts\python.exe -m agent --source windows   (as Administrator)"
