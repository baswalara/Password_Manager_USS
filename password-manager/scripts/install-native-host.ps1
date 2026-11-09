# Registers the Aegis Vault native messaging host with Chrome, Edge, Brave and
# Chromium for the current Windows user (no administrator rights needed).
#
# Security notes
# * allowed_origins contains exactly one extension id (pinned by the public
#   key in apps\extension\static\manifest.json), so no other extension can
#   start the host.
# * The desktop app accepts bridge connections only from the native host
#   binary that sits NEXT TO the running app (it checks the pipe client's
#   executable path), and the host talks only to the aegis-vault.exe next to
#   it. This script therefore registers the host that belongs to the app you
#   actually run. Prefer the installed app (Program Files is admin-only
#   writable, so other programs cannot swap the binaries).
#
# Usage (PowerShell):
#   .\scripts\install-native-host.ps1                 # auto-detect the app
#   .\scripts\install-native-host.ps1 -App PATH       # app executable to pair with
#   .\scripts\install-native-host.ps1 -Uninstall      # remove the registrations
#   .\scripts\install-native-host.ps1 -Quiet          # no "next steps" text (used by start.bat)
param(
    [string]$App = '',
    [switch]$Uninstall,
    [switch]$Quiet
)
$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent $PSScriptRoot
$HostName = 'com.aegis_vault.bridge'
$bridgeRs = Get-Content (Join-Path $Root 'crates\ipc\src\bridge.rs') -Raw
if ($bridgeRs -notmatch 'pub const EXTENSION_ID: &str = "([a-p]{32})"') { throw 'Extension id not found in crates\ipc\src\bridge.rs' }
$ExtensionId = $Matches[1]
$ManifestDir = Join-Path $env:LOCALAPPDATA 'AegisVault\NativeMessagingHosts'
$ManifestPath = Join-Path $ManifestDir "$HostName.json"
$RegistryKeys = @(
    "HKCU:\Software\Google\Chrome\NativeMessagingHosts\$HostName",
    "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\$HostName",
    "HKCU:\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\$HostName",
    "HKCU:\Software\Chromium\NativeMessagingHosts\$HostName"
)

if ($Uninstall) {
    foreach ($k in $RegistryKeys) {
        if (Test-Path $k) { Remove-Item $k -Force; Write-Host "removed $k" }
    }
    if (Test-Path $ManifestPath) { Remove-Item $ManifestPath -Force; Write-Host "removed $ManifestPath" }
    exit 0
}

if (-not $App) {
    $candidates = @(
        (Join-Path $env:ProgramFiles 'Aegis Vault\aegis-vault.exe'),
        (Join-Path $env:LOCALAPPDATA 'Programs\Aegis Vault\aegis-vault.exe'),
        (Join-Path $Root 'target\release\aegis-vault.exe'),
        (Join-Path $Root 'target\debug\aegis-vault.exe')
    )
    $App = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $App) {
    Write-Host 'Could not find aegis-vault.exe. Install or build the app first (start.bat), or pass -App PATH.' -ForegroundColor Red
    exit 1
}
# An explicit -App may point at a build that does not exist yet (start.bat
# registers the bridge before the first development build).
$AppDir = Split-Path -Parent $App
New-Item -ItemType Directory -Force -Path $AppDir | Out-Null
$AppDir = (Resolve-Path $AppDir).Path
$App = Join-Path $AppDir (Split-Path -Leaf $App)
$HostBin = Join-Path $AppDir 'aegis-native-host.exe'

if (-not (Test-Path $HostBin)) {
    Write-Host 'Building the native host...'
    Push-Location $Root
    try { & cargo build --release -p aegis-native-host; if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' } } finally { Pop-Location }
    Copy-Item (Join-Path $Root 'target\release\aegis-native-host.exe') $HostBin
}

New-Item -ItemType Directory -Force -Path $ManifestDir | Out-Null
$manifest = [ordered]@{
    name            = $HostName
    description     = 'Aegis Vault native messaging bridge'
    path            = $HostBin
    type            = 'stdio'
    allowed_origins = @("chrome-extension://$ExtensionId/")
}
# UTF-8 without BOM: browsers reject a manifest that starts with a BOM.
[IO.File]::WriteAllText($ManifestPath, ($manifest | ConvertTo-Json), (New-Object Text.UTF8Encoding $false))

foreach ($k in $RegistryKeys) {
    New-Item -Path $k -Force | Out-Null
    Set-Item -Path $k -Value $ManifestPath
    Write-Host "registered: $k"
}

if ($Quiet) { exit 0 }
Write-Host ''
Write-Host "Native host:       $HostBin"
Write-Host "Paired with app:   $App"
Write-Host "Allowed extension: $ExtensionId"
Write-Host ''
Write-Host 'Next: open chrome://extensions (or edge://extensions), enable Developer mode, click'
Write-Host "      'Load unpacked' and pick $Root\apps\extension\dist"
Write-Host "Then enable 'Allow the browser extension' in Aegis Vault -> Settings."
