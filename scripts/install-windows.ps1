<#
.SYNOPSIS
  Installs Syborf Sentinel™ (User-Mode Endpoint Monitor, Scanner & Web Console)
  into %LOCALAPPDATA%\Programs\SyborfSentinel on Windows 10/11.
#>
[CmdletBinding()]
param(
    [string]$SourceDir = "",
    [string]$InstallDir = "$env:LOCALAPPDATA\Programs\SyborfSentinel",
    [switch]$RegisterStartup
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($SourceDir)) {
    $here = Split-Path -Parent $MyInvocation.MyCommand.Path
    if (Test-Path (Join-Path $here "sentinel-cli.exe")) {
        $SourceDir = $here
    } elseif (Test-Path (Join-Path $here "..\target\release\sentinel-cli.exe")) {
        $SourceDir = (Resolve-Path (Join-Path $here "..\target\release")).Path
    } else {
        throw "Could not find sentinel-cli.exe. Build first with `cargo build --release --workspace --features sentinel-containment/real-enforcement` or pass -SourceDir."
    }
}

$cliSrc = Join-Path $SourceDir "sentinel-cli.exe"
$wrkSrc = Join-Path $SourceDir "sentinel-worker.exe"
if (-not (Test-Path $cliSrc)) { throw "Missing $cliSrc" }
if (-not (Test-Path $wrkSrc)) { throw "Missing $wrkSrc" }

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Force $cliSrc (Join-Path $InstallDir "sentinel-cli.exe")
Copy-Item -Force $wrkSrc (Join-Path $InstallDir "sentinel-worker.exe")

$dashBat = @"
@echo off
cd /d "%~dp0"
start "" /b "%~dp0sentinel-cli.exe" dashboard --with-monitor --open
"@
Set-Content -Path (Join-Path $InstallDir "Launch-Dashboard.bat") -Value $dashBat -Encoding ASCII

$monBat = @"
@echo off
cd /d "%~dp0"
"%~dp0sentinel-cli.exe" monitor --enforce
"@
Set-Content -Path (Join-Path $InstallDir "Start-Monitor.bat") -Value $monBat -Encoding ASCII

if ($RegisterStartup) {
    $exe = Join-Path $InstallDir "sentinel-cli.exe"
    $action = New-ScheduledTaskAction -Execute $exe -Argument "monitor --enforce --quiet"
    $trigger = New-ScheduledTaskTrigger -AtLogOn
    Register-ScheduledTask -TaskName "SyborfSentinelMonitor" -Action $action -Trigger $trigger -Description "Syborf Sentinel User-Mode Endpoint Monitor" -Force | Out-Null
    Write-Host "Registered Windows logon task: SyborfSentinelMonitor"
}

Write-Host ""
Write-Host "Syborf Sentinel installed cleanly to: $InstallDir" -ForegroundColor Green
Write-Host "  - Open Local Security Console + Live Monitor: $InstallDir\Launch-Dashboard.bat"
Write-Host "  - CLI Status Check: $InstallDir\sentinel-cli.exe status"
