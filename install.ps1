# oxcage installer for Windows (x86_64).
#
#   irm https://raw.githubusercontent.com/oxcorp-id/oxcage/main/install.ps1 | iex
#
# Environment:
#   OXCAGE_VERSION      release tag to install (default: latest), e.g. v0.1.0
#   OXCAGE_INSTALL_DIR  target directory (default: $env:USERPROFILE\.local\bin)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$Repo = 'oxcorp-id/oxcage'
$Version = if ($env:OXCAGE_VERSION) { $env:OXCAGE_VERSION } else { 'latest' }
$InstallDir = if ($env:OXCAGE_INSTALL_DIR) { $env:OXCAGE_INSTALL_DIR } else { Join-Path $env:USERPROFILE '.local\bin' }

if (-not [Environment]::Is64BitOperatingSystem) {
    throw 'oxcage-install: only 64-bit Windows is supported'
}

$Asset = 'oxcage-x86_64-pc-windows-msvc.zip'
$Base = if ($Version -eq 'latest') {
    "https://github.com/$Repo/releases/latest/download"
} else {
    "https://github.com/$Repo/releases/download/$Version"
}

$Tmp = Join-Path ([IO.Path]::GetTempPath()) ("oxcage-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $Tmp | Out-Null
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Write-Host "oxcage-install: downloading $Asset ($Version)"
    $Zip = Join-Path $Tmp $Asset
    Invoke-WebRequest -UseBasicParsing -Uri "$Base/$Asset" -OutFile $Zip
    Invoke-WebRequest -UseBasicParsing -Uri "$Base/$Asset.sha256" -OutFile "$Zip.sha256"

    $Expected = ((Get-Content "$Zip.sha256" -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
    $Actual = (Get-FileHash -Algorithm SHA256 $Zip).Hash.ToLowerInvariant()
    if ($Expected -ne $Actual) {
        throw "oxcage-install: checksum mismatch for $Asset (expected $Expected, got $Actual)"
    }

    Expand-Archive -Path $Zip -DestinationPath $Tmp -Force
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Copy-Item -Force (Join-Path $Tmp 'oxcage.exe') (Join-Path $InstallDir 'oxcage.exe')
} finally {
    Remove-Item -Recurse -Force $Tmp -ErrorAction SilentlyContinue
}

$UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$Entries = @($UserPath -split ';' | Where-Object { $_ })
if ($Entries -notcontains $InstallDir) {
    [Environment]::SetEnvironmentVariable('Path', (($Entries + $InstallDir) -join ';'), 'User')
    $env:Path = "$env:Path;$InstallDir"
    Write-Host "oxcage-install: added $InstallDir to the user PATH (new terminals pick it up)"
}

Write-Host "oxcage-install: installed $(Join-Path $InstallDir 'oxcage.exe')"
& (Join-Path $InstallDir 'oxcage.exe') --version
