<#
.SYNOPSIS
  Uninstalls Syborf Sentinel™ user-mode binaries and optional startup task.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = "$env:LOCALAPPDATA\Programs\SyborfSentinel",
    [switch]$PurgeData
)

$ErrorActionPreference = "SilentlyContinue"

Get-Process -Name "sentinel-cli","sentinel-worker" | Stop-Process -Force
Unregister-ScheduledTask -TaskName "SyborfSentinelMonitor" -Confirm:$false

if (Test-Path $InstallDir) {
    Remove-Item -Recurse -Force $InstallDir
    Write-Host "Removed binaries from $InstallDir"
}

if ($PurgeData) {
    $dataDir = Join-Path $env:LOCALAPPDATA "SyborfSentinel"
    if (Test-Path $dataDir) {
        Remove-Item -Recurse -Force $dataDir
        Write-Host "Purged vault, policy, and SQLite database at $dataDir"
    }
}

Write-Host "Syborf Sentinel uninstalled." -ForegroundColor Green
