# Aegis Vault - setup and launch on Windows 10/11 (called by start.bat).
#
# Installs whatever is missing with winget (Visual Studio C++ Build Tools,
# WebView2 runtime, Rust, Node.js LTS), installs the npm packages, builds the
# browser extension, then runs the app or builds the installer.
#
#   start.bat              run the app (development build)
#   start.bat --build      build the NSIS installer
#   start.bat --deps-only  only install dependencies
#   start.bat --demo       run with a throw-away vault

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Mode = 'run'
$Demo = $false
foreach ($a in $args) {
    switch ($a) {
        '--build' { $Mode = 'build' }
        '--deps-only' { $Mode = 'deps' }
        '--demo' { $Demo = $true }
        { $_ -in '-h', '--help', '/?' } {
            Get-Content $PSCommandPath | Select-Object -Skip 1 -First 10 | ForEach-Object { $_ -replace '^# ?', '' }
            exit 0
        }
        default { Write-Host "Unknown option: $a (see start.bat --help)" -ForegroundColor Red; exit 2 }
    }
}

$Pm = Split-Path -Parent $PSScriptRoot
$Desktop = Join-Path $Pm 'apps\desktop'
$Extension = Join-Path $Pm 'apps\extension'
$MinRust = [version]'1.90.0'

function Step($text) { Write-Host "`n==> $text" -ForegroundColor White }
function Ok($text) { Write-Host "    [ok] $text" -ForegroundColor Green }
function Fail($text) { Write-Host "Error: $text" -ForegroundColor Red; exit 1 }
function Have($cmd) { [bool](Get-Command $cmd -ErrorAction SilentlyContinue) }

function Refresh-Path {
    $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $user = [Environment]::GetEnvironmentVariable('Path', 'User')
    $env:Path = "$machine;$user;$env:USERPROFILE\.cargo\bin"
}

function Winget-Install($id, [string[]]$extra = @()) {
    if (-not (Have 'winget')) {
        Fail "winget is not available. Install 'App Installer' from the Microsoft Store, or install $id manually (see README.md), then run start.bat again."
    }
    Write-Host "    Installing $id with winget..."
    & winget install --id $id --exact --silent --accept-package-agreements --accept-source-agreements @extra
    # 0 = installed, -1978335189 = already installed / no newer version
    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne -1978335189) { Fail "winget could not install $id (exit code $LASTEXITCODE)." }
    Refresh-Path
}

if ([Environment]::OSVersion.Platform -ne 'Win32NT') { Fail 'This script is for Windows. On Linux/macOS run ./start.sh.' }
if (-not [Environment]::Is64BitOperatingSystem) { Fail 'A 64-bit Windows is required.' }

# --- 1. Microsoft C++ Build Tools (linker for Rust) ---------------------------
Step 'Microsoft C++ Build Tools'
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
function Have-VcTools {
    if (-not (Test-Path $vswhere)) { return $false }
    $found = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    return [bool]$found
}
if (Have-VcTools) { Ok 'already installed' } else {
    Write-Host '    This is a large download (about 2-4 GB) and can take a while.'
    Winget-Install 'Microsoft.VisualStudio.2022.BuildTools' @('--override', '--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended')
    if (-not (Have-VcTools)) { Fail 'The C++ build tools are still missing. Install "Desktop development with C++" from https://visualstudio.microsoft.com/visual-cpp-build-tools/ and run start.bat again.' }
    Ok 'installed'
}

# --- 2. WebView2 runtime (preinstalled on Windows 11) ------------------------
Step 'Microsoft Edge WebView2 runtime'
$wv2 = '{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}'
$wv2Keys = @(
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\$wv2",
    "HKLM:\SOFTWARE\Microsoft\EdgeUpdate\Clients\$wv2",
    "HKCU:\Software\Microsoft\EdgeUpdate\Clients\$wv2"
)
$hasWv2 = $wv2Keys | Where-Object { (Test-Path $_) -and ((Get-ItemProperty $_ -ErrorAction SilentlyContinue).pv -notin @($null, '', '0.0.0.0')) }
if ($hasWv2) { Ok 'already installed' } else { Winget-Install 'Microsoft.EdgeWebView2Runtime'; Ok 'installed' }

# --- 3. Rust -----------------------------------------------------------------
Step "Rust toolchain (minimum $MinRust)"
Refresh-Path
if (-not (Have 'cargo')) {
    Winget-Install 'Rustlang.Rustup'
    if (-not (Have 'rustup')) { Fail 'rustup was installed but is not on PATH yet. Open a new terminal and run start.bat again.' }
    & rustup default stable-msvc
}
$rustVersion = [version](((& rustc --version) -split ' ')[1] -replace '-.*$', '')
if ($rustVersion -lt $MinRust) {
    if (-not (Have 'rustup')) { Fail "Rust $rustVersion is older than $MinRust. Please upgrade it." }
    & rustup update stable
    & rustup default stable-msvc
    $rustVersion = [version](((& rustc --version) -split ' ')[1] -replace '-.*$', '')
}
$prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'; & rustup target add x86_64-pc-windows-msvc *> $null; $ErrorActionPreference = $prevEap
Ok "rustc $rustVersion"

# --- 4. Node.js --------------------------------------------------------------
Step 'Node.js (minimum 20.19 or 22.12)'
function Node-Ok {
    if (-not (Have 'node')) { return $false }
    $v = [version]((& node --version) -replace '^v', '')
    if ($v.Major -eq 20) { return $v -ge [version]'20.19.0' }
    if ($v.Major -eq 21) { return $false }
    if ($v.Major -eq 22) { return $v -ge [version]'22.12.0' }
    return $v.Major -gt 22
}
if (-not (Node-Ok)) { Winget-Install 'OpenJS.NodeJS.LTS' }
if (-not (Node-Ok)) { Fail 'Node.js is missing or too old. Install Node 22 LTS or newer from https://nodejs.org, open a new terminal and run start.bat again.' }
Ok "node $(& node --version), npm $(& npm --version)"

# --- 5. Project packages ------------------------------------------------------
Step 'Project packages'
function Npm-Ci($dir) {
    $lock = Join-Path $dir 'package-lock.json'
    $stamp = Join-Path $dir 'node_modules\.package-lock.json'
    if (-not (Test-Path $stamp) -or ((Get-Item $lock).LastWriteTime -gt (Get-Item $stamp).LastWriteTime)) {
        Push-Location $dir
        try { & npm ci --no-audit --no-fund; if ($LASTEXITCODE -ne 0) { Fail "npm ci failed in $dir" } } finally { Pop-Location }
    }
    Ok "$(Split-Path -Leaf $dir) packages ready"
}
Npm-Ci $Desktop
Npm-Ci $Extension
Push-Location $Extension
try { & npm run --silent build; if ($LASTEXITCODE -ne 0) { Fail 'extension build failed' } } finally { Pop-Location }
Ok 'browser extension built: password-manager\apps\extension\dist\chrome and dist\firefox'

# --- 6. Run or build ----------------------------------------------------------
switch ($Mode) {
    'deps' {
        Step 'All dependencies are installed.'
        Write-Host '    Run start.bat to start the app.'
    }
    'build' {
        Step 'Building the Windows installer (release build - takes several minutes)'
        Push-Location $Desktop
        try { & npm run app:build -- --bundles nsis; if ($LASTEXITCODE -ne 0) { Fail 'build failed' } } finally { Pop-Location }
        $installer = Get-ChildItem (Join-Path $Pm 'target\release\bundle\nsis') -Filter '*.exe' | Select-Object -First 1
        Ok "Installer: $($installer.FullName)"
        Write-Host '    Run it to install Aegis Vault (asks for administrator rights: it installs to Program Files).'
        Write-Host '    Then point the browser extension at the installed app: password-manager\scripts\install-native-host.ps1'
    }
    'run' {
        Step 'Browser extension bridge (Chrome, Edge, Brave, Firefox)'
        # The desktop app only talks to the native host next to the running app,
        # so the browsers are pointed at this development build.
        $regOk = $false
        try {
            & (Join-Path $PSScriptRoot 'install-native-host.ps1') -App (Join-Path $Pm 'target\debug\aegis-vault.exe') -Quiet
            $regOk = ($LASTEXITCODE -eq 0)
        } catch {
            Write-Host "    (browser bridge not registered: $($_.Exception.Message) - the app works without it)"
        }
        if ($regOk) {
            Ok 'native host registered for the development build'
            Write-Host '    One-time step: open chrome://extensions (or edge://extensions), turn on Developer mode,'
            Write-Host "    click 'Load unpacked' and choose: $Extension\dist\chrome"
            Write-Host "    Firefox: about:debugging#/runtime/this-firefox -> Load Temporary Add-on -> $Extension\dist\firefox\manifest.json"
            Write-Host '    Then in Aegis Vault: Settings -> Allow the browser extension.'
        }
        Step 'Starting Aegis Vault (development build - the first build takes several minutes)'
        if ($Demo) {
            $env:AEGIS_VAULT_DATA_DIR = Join-Path ([IO.Path]::GetTempPath()) ("aegis-demo-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
            Write-Host "    Demo mode: throw-away vault in $env:AEGIS_VAULT_DATA_DIR"
        }
        Push-Location $Desktop
        try { & npm run app:dev; exit $LASTEXITCODE } finally { Pop-Location }
    }
}
