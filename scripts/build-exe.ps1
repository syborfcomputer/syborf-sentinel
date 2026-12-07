<#
.SYNOPSIS
  Builds standalone, ready-to-run Windows executables in dist\:
    1. dist\SyborfSentinel.exe        (double-clickable app: local Web Console + live monitor)
    2. dist\SyborfSentinelSetup.exe   (single-file self-extracting installer with embedded payload)
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$root = Resolve-Path (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) "..")
Push-Location $root

try {
    cargo build --release --package sentinel-cli --features real-enforcement
    if ($LASTEXITCODE -ne 0) { throw "sentinel-cli release build failed" }

    cargo build --release --package sentinel-worker
    if ($LASTEXITCODE -ne 0) { throw "sentinel-worker release build failed" }

    $releaseDir = (Resolve-Path (Join-Path $root "target\release")).Path
    $env:SENTINEL_PAYLOAD_DIR = $releaseDir

    cargo build --release --package sentinel-installer
    if ($LASTEXITCODE -ne 0) { throw "sentinel-installer release build failed" }

    $dist = Join-Path $root "dist"
    New-Item -ItemType Directory -Force -Path $dist | Out-Null

    $appDst = Join-Path $dist "SyborfSentinel.exe"
    $setupDst = Join-Path $dist "SyborfSentinelSetup.exe"
    Copy-Item -Force (Join-Path $releaseDir "SyborfSentinel.exe") $appDst
    Copy-Item -Force (Join-Path $releaseDir "SyborfSentinelSetup.exe") $setupDst

    foreach ($file in @($appDst, $setupDst)) {
        $hash = (Get-FileHash -Path $file -Algorithm SHA256).Hash.ToLowerInvariant()
        $name = Split-Path -Leaf $file
        Set-Content -Path "$file.sha256" -Value "$hash  $name" -Encoding ASCII
        Write-Host "Built: $file (sha256=$hash)" -ForegroundColor Green
    }
}
finally {
    Remove-Item Env:\SENTINEL_PAYLOAD_DIR -ErrorAction SilentlyContinue
    Pop-Location
}
