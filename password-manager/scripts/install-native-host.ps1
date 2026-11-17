# Registers the Aegis Vault native messaging host with Chrome, Edge, Brave,
# Chromium and Firefox for the current Windows user (no administrator rights
# needed).
#
# Security notes
# * allowed_origins (Chrome family) contains exactly one extension id, pinned
#   by the public key in apps\extension\static\manifest.chrome.json, and
#   allowed_extensions (Firefox) exactly one add-on id, pinned by
#   browser_specific_settings in manifest.firefox.json, so no other extension
#   can start the host. Both ids live in crates\ipc\src\bridge.rs.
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
if ($bridgeRs -notmatch 'pub const FIREFOX_EXTENSION_ID: &str = "([^"]+)"') { throw 'Firefox add-on id not found in crates\ipc\src\bridge.rs' }
$FirefoxId = $Matches[1]
$ManifestDir = Join-Path $env:LOCALAPPDATA 'AegisVault\NativeMessagingHosts'
$ManifestPath = Join-Path $ManifestDir "$HostName.json"
# Firefox gets its own manifest (allowed_extensions instead of allowed_origins).
$FirefoxManifestDir = Join-Path $ManifestDir 'firefox'
$FirefoxManifestPath = Join-Path $FirefoxManifestDir "$HostName.json"
$FirefoxRegistryKey = "HKCU:\Software\Mozilla\NativeMessagingHosts\$HostName"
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
    if (Test-Path $FirefoxRegistryKey) { Remove-Item $FirefoxRegistryKey -Force; Write-Host "removed $FirefoxRegistryKey" }
    if (Test-Path $ManifestPath) { Remove-Item $ManifestPath -Force; Write-Host "removed $ManifestPath" }
    if (Test-Path $FirefoxManifestPath) { Remove-Item $FirefoxManifestPath -Force; Write-Host "removed $FirefoxManifestPath" }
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
$App = [IO.Path]::GetFullPath($App)
$AppDir = Split-Path -Parent $App
New-Item -ItemType Directory -Force -Path $AppDir | Out-Null
$HostBin = Join-Path $AppDir 'aegis-native-host.exe'

if (-not (Test-Path $HostBin)) {
    Write-Host 'Building the native host...'
    Push-Location $Root
    try { & cargo build --release -p aegis-native-host; if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' } } finally { Pop-Location }
    $TargetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $Root 'target' }
    Copy-Item (Join-Path $TargetDir 'release\aegis-native-host.exe') $HostBin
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

New-Item -ItemType Directory -Force -Path $FirefoxManifestDir | Out-Null
$firefoxManifest = [ordered]@{
    name               = $HostName
    description        = 'Aegis Vault native messaging bridge'
    path               = $HostBin
    type               = 'stdio'
    allowed_extensions = @($FirefoxId)
}
[IO.File]::WriteAllText($FirefoxManifestPath, ($firefoxManifest | ConvertTo-Json), (New-Object Text.UTF8Encoding $false))
New-Item -Path $FirefoxRegistryKey -Force | Out-Null
Set-Item -Path $FirefoxRegistryKey -Value $FirefoxManifestPath
Write-Host "registered: $FirefoxRegistryKey"

Write-Host ''
Write-Host "Native host:              $HostBin"
Write-Host "Paired with app:          $App"
Write-Host "Allowed Chrome extension: $ExtensionId"
Write-Host "Allowed Firefox add-on:   $FirefoxId"
if ($Quiet) { exit 0 }
Write-Host ''
Write-Host 'Build the extension first: npm --prefix apps\extension install; npm --prefix apps\extension run build'
Write-Host ''
Write-Host 'Chrome / Edge / Brave: open chrome://extensions (or edge://extensions), enable Developer mode,'
Write-Host "      click 'Load unpacked' and pick $Root\apps\extension\dist\chrome"
Write-Host 'Firefox: open about:debugging#/runtime/this-firefox, click ''Load Temporary Add-on'' and pick'
Write-Host "      $Root\apps\extension\dist\firefox\manifest.json   (temporary add-ons are removed when Firefox quits)"
Write-Host ''
Write-Host "Then enable 'Allow the browser extension' in Aegis Vault -> Settings."
