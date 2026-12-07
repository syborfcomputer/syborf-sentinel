<#
.SYNOPSIS
  Packages release binaries (with real-enforcement vault moves enabled when explicitly flagged)
  into a client-ready Windows portable archive with SHA-256 checksum.
#>
[CmdletBinding()]
param(
    [string]$OutDir = "dist"
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$root = Resolve-Path (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) "..")
$releaseDir = Join-Path $root "target\release"
$cli = Join-Path $releaseDir "sentinel-cli.exe"
$wrk = Join-Path $releaseDir "sentinel-worker.exe"

if (-not (Test-Path $cli) -or -not (Test-Path $wrk)) {
    throw "Release binaries missing in $releaseDir. Run cargo build --release --workspace first."
}

$bundleName = "syborf-sentinel-windows-x86_64"
$stage = Join-Path (Join-Path $root $OutDir) $bundleName
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force -Path $stage | Out-Null

Copy-Item -Force $cli $stage
Copy-Item -Force $wrk $stage
Copy-Item -Force (Join-Path $root "scripts\install-windows.ps1") $stage
Copy-Item -Force (Join-Path $root "scripts\uninstall-windows.ps1") $stage
Copy-Item -Force (Join-Path $root "README.md") $stage
Copy-Item -Force (Join-Path $root "LICENSE") $stage
Copy-Item -Force (Join-Path $root "SECURITY.md") $stage
Copy-Item -Force (Join-Path $root "docs\DeploymentGuide.md") $stage

$quickDash = @"
@echo off
cd /d "%~dp0"
"%~dp0sentinel-cli.exe" dashboard --with-monitor --open
"@
Set-Content -Path (Join-Path $stage "Launch-Dashboard.bat") -Value $quickDash -Encoding ASCII

$zipPath = Join-Path (Join-Path $root $OutDir) "$bundleName.zip"
if (Test-Path $zipPath) { Remove-Item -Force $zipPath }
Compress-Archive -Path "$stage\*" -DestinationPath $zipPath

$hash = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -Path "$zipPath.sha256" -Value "$hash  $bundleName.zip" -Encoding ASCII

Write-Host "Packaged portable Windows bundle:" -ForegroundColor Green
Write-Host "  Archive : $zipPath"
Write-Host "  SHA-256 : $hash"
