<#
.SYNOPSIS
  Authenticode-signs Syborf Sentinel™ Windows executables using Windows SDK signtool.exe.
  Supports either a commercial/CI code-signing PFX (-PfxPath) or creating an internal
  pilot test certificate (-CreatePilotCert) exported as dist\SyborfSentinelPilot.cer
  for lab test VMs you administer.
#>
[CmdletBinding()]
param(
    [string]$PfxPath = "",
    [string]$PfxPassword = "",
    [string]$TimestampUrl = "http://timestamp.digicert.com",
    [switch]$CreatePilotCert
)

$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) "..")
$signtool = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
    Sort-Object FullName -Descending |
    Select-Object -First 1 -ExpandProperty FullName

if (-not $signtool) {
    throw "Windows SDK signtool.exe not found under C:\Program Files (x86)\Windows Kits\10\bin\*\x64\"
}

$targets = @(
    (Join-Path $root "target\release\sentinel-worker.exe"),
    (Join-Path $root "target\release\sentinel-cli.exe"),
    (Join-Path $root "target\release\SyborfSentinel.exe"),
    (Join-Path $root "dist\SyborfSentinel.exe"),
    (Join-Path $root "dist\SyborfSentinelSetup.exe")
) | Where-Object { Test-Path $_ }

if ($targets.Count -eq 0) {
    throw "No built executables found. Run scripts/build-exe.ps1 first."
}

if (-not [string]::IsNullOrWhiteSpace($PfxPath)) {
    foreach ($exe in $targets) {
        $args = @("sign", "/fd", "SHA256", "/f", $PfxPath)
        if (-not [string]::IsNullOrWhiteSpace($PfxPassword)) {
            $args += @("/p", $PfxPassword)
        }
        if (-not [string]::IsNullOrWhiteSpace($TimestampUrl)) {
            $args += @("/tr", $TimestampUrl, "/td", "SHA256")
        }
        $args += $exe
        & $signtool @args
        if ($LASTEXITCODE -ne 0) { throw "signtool failed for $exe" }
    }
    Write-Host "Signed $($targets.Count) executables with $PfxPath." -ForegroundColor Green
    exit 0
}

if (-not $CreatePilotCert) {
    Write-Host "Specify either -PfxPath <commercial.pfx> or -CreatePilotCert for internal lab VM testing."
    exit 2
}

$subject = "CN=Syborf Computer (Pilot Test Signing), O=Syborf Computer"
$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
    Where-Object { $_.Subject -eq $subject } |
    Select-Object -First 1

if (-not $cert) {
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $subject `
        -CertStoreLocation "Cert:\CurrentUser\My" `
        -NotAfter (Get-Date).AddYears(2)
}

$distDir = Join-Path $root "dist"
New-Item -ItemType Directory -Force -Path $distDir | Out-Null
$cerOut = Join-Path $distDir "SyborfSentinelPilot.cer"
Export-Certificate -Cert $cert -FilePath $cerOut | Out-Null

foreach ($exe in $targets) {
    & $signtool sign /fd SHA256 /sha1 $cert.Thumbprint $exe
    if ($LASTEXITCODE -ne 0) { throw "signtool failed for $exe" }
}

Write-Host ""
Write-Host "Pilot-signed $($targets.Count) binaries with thumbprint $($cert.Thumbprint)." -ForegroundColor Green
Write-Host "Public test cert exported to: $cerOut"
Write-Host "Note: For external/public client PCs without manual test-cert trust, sign with Microsoft Trusted Signing or a trusted CA certificate."
