# Aegis Vault — a local-first, security-by-design password manager

**CSE 347/652 | DES306/525 Usable Security and Privacy — Course Project (Monsoon 2026, IIIT-Delhi)**

Aegis Vault keeps every login in **one encrypted file on your own computer**. A memory-safe
**Rust security core** does all cryptography and every security decision; the React
interface (in a hardened Tauri webview) and the optional Chrome extension are treated as
untrusted and only ever ask the core for narrow operations.

<p align="center">
  <img src="password-manager/docs/screenshots/05-login-detail.png" width="49%" alt="Login detail" />
  <img src="password-manager/docs/screenshots/09-security-dashboard.png" width="49%" alt="Security dashboard" />
</p>

---

## Contents

1. [Quick start (one command)](#quick-start-one-command)
2. [Platform support](#platform-support)
3. [Features](#features)
4. [Security at a glance](#security-at-a-glance)
5. [Manual setup (Linux)](#manual-setup-linux)
6. [Windows](#windows)
7. [macOS](#macos)
8. [Run the app (development)](#run-the-app-development)
9. [Build the installable app](#build-the-installable-app)
10. [Browser extension](#browser-extension-optional)
11. [Biometric / security-key unlock](#biometric--security-key-unlock)
12. [Verify a download (signed releases)](#verify-a-download-signed-releases)
13. [Testing & security checks](#testing--security-checks)
14. [Project structure](#project-structure)
15. [Documentation](#documentation)
16. [Troubleshooting](#troubleshooting)

---

## Quick start (one command)

From the project folder, the start script installs everything that is missing (system
libraries, Rust, Node.js, npm packages), builds the browser extension and opens the app.
Run it again any time: already installed parts are skipped.

**Linux / macOS**

```bash
./start.sh
```

**Windows** (Command Prompt or PowerShell, in the project folder)

```bat
start.bat
```

Options (same for both scripts):

| Option | What it does |
|--------|--------------|
| *(none)* | Install dependencies, then run the app (development build, hot reload) |
| `--demo` | Same, but with a throw-away vault in a temporary folder – your real vault is never touched |
| `--build` | Install dependencies, then build the installable package (`.deb` / NSIS `.exe` installer / `.app` + `.dmg`) |
| `--deps-only` | Only install dependencies |

What the scripts install:

| | Linux (`start.sh`) | macOS (`start.sh`) | Windows (`start.bat`) |
|---|---|---|---|
| System | WebKitGTK 4.1, GTK 3, librsvg, libxdo, appindicator, C toolchain via `apt`, `dnf` or `pacman` (asks for your password) | Xcode command line tools | Visual Studio 2022 C++ Build Tools, WebView2 runtime (via `winget`) |
| Rust | rustup (official installer) if `cargo` is missing or older than 1.90 | same | `Rustlang.Rustup` via `winget`, `stable-msvc` toolchain |
| Node.js | nvm + current LTS if Node is missing or older than 20.19 / 22.12 | Homebrew `node` (or nvm) | `OpenJS.NodeJS.LTS` via `winget` |
| Project | `npm ci` for the desktop app and extension, extension build | same | same |

The first app build compiles the Rust core and takes a few minutes; later starts are fast.

### Hosting Aegis Vault for peer testing (VM guide)

The development build (`./start.sh`) is **not** hardened: it has the web inspector enabled (any IPC
command can be called from its console), loads the UI from the Vite dev server on `127.0.0.1:1420`,
and honours the debug-only variables `AEGIS_VAULT_DATA_DIR`, `AEGIS_SIMULATED_BIOMETRIC` and
`TAURI_WEBVIEW_AUTOMATION`. For a VM that other people will attack, set it up like this
(Ubuntu 22.04+ with the default **GNOME / Wayland** session; testers log in as the same desktop
user, without root):

```bash
# 1. Build the release package on the VM (installs Rust, Node and system libraries if missing)
./start.sh --build

# 2. Install it as root, so testers cannot replace the program files
sudo apt install ./password-manager/target/release/bundle/deb/Aegis\ Vault_1.0.0_amd64.deb

# 3. Check the machine (changes nothing), then fix what can be fixed. Re-run until it reports 0 warnings.
sudo bash password-manager/scripts/harden-vm.sh --user <desktop user>
sudo bash password-manager/scripts/harden-vm.sh --user <desktop user> --apply
sudo bash password-manager/scripts/harden-vm.sh --user <desktop user> --apply --disable-swap   # optional

# 4. As the desktop user: register the browser bridge for the installed app and build the extension
password-manager/scripts/install-native-host.sh
cd password-manager/apps/extension && npm ci && npm run build      # load apps/extension/dist/chrome in Chrome

# 5. Start the installed app (never `./start.sh` or `npm run app:dev` on this machine)
aegis-vault
```

What the hardening script does with `--apply`: sets `kernel.yama.ptrace_scope = 2` (no program can
attach a debugger to the app or its WebKit process) and `fs.suid_dumpable = 0`, re-enables Wayland in
GDM if it was switched off (on X11 any program can read keystrokes, screen and clipboard), and with
`--disable-swap` turns off unencrypted swap. Changed files are backed up as `<file>.aegis-bak`.
Without `--apply` it only reports: app binaries the user can overwrite, a browser bridge pointing at a
source checkout, plaintext password CSV exports, debug variables in login scripts.

Before testers arrive:

1. In the app open **Settings → How your vault is protected**: it must show **no** environment warnings.
2. Check the launch protection (release build only): `LD_PRELOAD=/nonexistent.so aegis-vault` starts
   normally (the variable is removed), `strace -f aegis-vault` refuses to start.
3. Give the demo vault a strong master password (≥ 4 random words). Testers logged in as the same
   user can copy `vault.enc` and guess offline – Argon2id is then the only defence.
4. Run `password-manager/scripts/security-check.sh` and `password-manager/scripts/run-e2e.sh` on the
   exact commit you deploy, and fill in the release-key fingerprint below before handing out signed builds.

Other desktops (XFCE, KDE, xrdp) work, but auto-lock then relies on activity in the app window only
(see [known limitations](password-manager/docs/security/known-limitations.md#auto-lock)).

## Platform support

| Feature | Linux | Windows 10/11 | macOS |
|---------|:-----:|:-------------:|:-----:|
| Encrypted vault, unlock, recovery key, throttling | ✅ | ✅ | ✅ |
| Logins, search, generator, TOTP, security dashboard | ✅ | ✅ | ✅ |
| Encrypted backup / restore / merge, CSV import | ✅ | ✅ | ✅ |
| Clipboard auto-clear + history exclusion | ✅ | ✅ (also excluded from cloud clipboard and clipboard monitors) | ✅ |
| Auto-lock: inactivity, sleep/hibernate, minimise | ✅ | ✅ | ✅ |
| Auto-lock when the screen locks | ✅ logind | ✅ input desktop | ❌ not detected |
| Process memory hardening | ✅ non-dumpable | ✅ restricted process ACL, no-heap crash dumps, DLL-injection mitigations | ⚠️ no core dumps, debugger attach denied (release) |
| Screenshot / screen-recording protection | ❌ (no OS support) | ✅ | ✅ |
| Browser extension bridge | ✅ Unix socket | ✅ named pipe | ❌ |
| Biometric / security-key unlock | ⚠️ FIDO2 security key, opt-in `fido2` build – **untested with real hardware** | ⚠️ Windows Hello (face / fingerprint / PIN) – **implemented, not yet tested on Windows** | ⚠️ FIDO2 build only, untested |
| Installer | `.deb` (+ AppImage) | NSIS `.exe` (installs to Program Files) | `.app`, `.dmg` |
| How it was verified | Full test suite, 49 end-to-end checks (incl. the extension in real Google Chrome and device unlock with a simulated provider), coverage-guided fuzzing, real desktop | Compiles and passes `clippy -D warnings` for `x86_64-pc-windows-msvc` in the security gate; 4 Windows-only tests (named pipe, peer identification, clocks) run with `cargo test` on Windows. **Not yet run on a Windows PC by the team.** | Not built or tested |

Windows tests to run on a Windows PC before submission are listed under [Windows](#windows).

## Features

* Create / unlock an encrypted vault; strength-checked master password with passphrase suggestions
* One-time **recovery key** (160-bit, typo-detecting) for forgotten passwords
* Logins with website, username, password, **TOTP 2FA codes**, secure notes, tags, favourites, password history
* Instant search, filters, keyboard shortcuts (`Ctrl+F`, `Ctrl+N`)
* **Copy** with automatic, verified clipboard clearing; reveal-on-demand that auto-hides
* Password & passphrase **generator** (OS CSPRNG, EFF wordlist)
* **Security dashboard**: weak, reused, old and empty passwords + encrypted activity log
* **Auto-lock** on inactivity, sleep, screen lock, minimise; brute-force throttling with alerts
* **Encrypted backup / restore / merge**, browser **CSV import** with plaintext warnings and safe deletion
* Crash-safe saving, damaged-file recovery, rollback detection
* Optional **Chrome / Edge / Chromium / Brave / Firefox extension** that copies logins for the exact site you are on (Linux and Windows)
* **Biometric / security-key unlock** only where hardware releases the key: Windows Hello, or a FIDO2 security key (experimental build). The master password is still required after every restart, every 72 h and after 3 failed attempts
* Runs on **Linux and Windows** (macOS builds, with the gaps listed above)

## Security at a glance

| Layer | Control |
|-------|---------|
| Key derivation | Argon2id, 256 MiB, 3 passes, 4 lanes (≈ 0.8 s per guess); parameters range-checked before use |
| Encryption | XChaCha20-Poly1305 (AEAD); random 256-bit data key wrapped by password- and recovery-derived keys; HKDF key separation |
| Integrity | Whole header bound as associated data — flipping *any* byte is detected (tested on every byte) |
| Keys in memory | Only in the Rust process while unlocked; kept in a memory-locked pool (never swapped, excluded from core dumps); zeroized on lock. Linux: process non-dumpable (no `ptrace`/`/proc/<pid>/mem` by other programs). Windows: process ACL blocks memory reads, thread injection and handle duplication by other programs; crash dumps exclude the heap |
| Brute force | Exponential delay after 3 failures, enforced before the KDF, persisted and mirrored outside the vault folder; deleting or resetting the counter gives the maximum delay (15 min) |
| UI / webview | Strict CSP (no inline scripts) + Trusted Types, Tauri isolation hook re-checks every call (command name and argument shapes), only 44 allow-listed commands, no file/shell/HTTP access, no navigation, secrets only on explicit reveal |
| Auto-lock | Inactivity (uses the OS idle time, so a script cannot keep the vault open), sleep, screen lock, minimise |
| Device unlock | Separate key slot released only by Windows Hello / a FIDO2 key; needs the master password to set up; master password again after restart, 72 h or 3 failures |
| Rollback | Generation counter checked against two records, one outside the vault folder |
| Supply chain | `cargo audit`, `cargo deny` (licences, sources), `npm audit`, npm install scripts disabled, fuzzing, SBOMs, signed release checksums |
| Clipboard | Copied by the core, excluded from clipboard history, auto-cleared only if unchanged, cleared on lock/exit |
| Storage | Atomic writes (temp + fsync + rename), previous generation kept, single-instance lock; `0700`/`0600` permissions (Linux), owner-only local AppData (Windows) |
| Browser bridge | No content scripts; pinned extension id; per-user Unix socket (Linux) or owner-only named pipe (Windows) with an executable check on both ends; per-site approval to list logins plus per-login approval before any password or 2FA code is copied; exact origin matching; secrets never cross the bridge |
| Assurance | 198 Rust tests (126 unit incl. the 4 Windows-only ones, 6 integration, 66 adversarial incl. 8 property fuzzers; counted in a Windows run – re-count on Linux), 49 end-to-end checks on the real app (18 UI, 17 bridge protocol, 6 device unlock, 8 in real Google Chrome), ≈ 122 M libFuzzer executions without a crash, clippy/fmt/audit/deny gates for Linux **and** Windows |

Details: [security architecture](password-manager/docs/security/security-architecture.md) ·
[threat model](password-manager/docs/security/threat-model.md) ·
[requirements & traceability](password-manager/docs/security/security-requirements.md).

---

## Manual setup (Linux)

`./start.sh` does all of this for you. Manual steps, tested on **Ubuntu 26.04 LTS** (also
Ubuntu 22.04+/Debian 12+):

| Software | Version tested | Minimum | Needed for |
|----------|----------------|---------|-----------|
| Rust toolchain (via rustup) | 1.99.0 | 1.90 | Rust security core, desktop app |
| Node.js + npm | 24.13 / 11.6 | Node 20.19 or 22.12+ (Vite 8) | UI build, Tauri CLI, extension build |
| System libraries (WebKitGTK 4.1, GTK 3, …) | WebKitGTK 2.52 | 4.1 API | Tauri desktop window |
| Google Chrome / Chromium / Brave | Chrome 154 | 116 | *Optional:* browser extension |
| cargo-audit, cargo-deny | 0.22.2, 0.20.2 | – | *Optional:* dependency audit and licence/source checks in the security gate |
| cargo-cyclonedx | – | – | *Optional:* SBOMs in `make-release.sh` |
| Rust nightly + cargo-fuzz | – | – | *Optional:* coverage-guided fuzzing |
| tauri-driver + WebKitWebDriver | 2.1 / 2.52 | – | *Optional:* end-to-end tests |

1. System packages:

   ```bash
   sudo apt update
   ```

   ```bash
   sudo apt install -y build-essential curl wget file pkg-config libssl-dev libgtk-3-dev libwebkit2gtk-4.1-dev libxdo-dev libayatana-appindicator3-dev librsvg2-dev
   ```

2. Rust:

   ```bash
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal -c rustfmt -c clippy
   ```

3. Node.js 22+ (if `node --version` is older than 20.19 or missing) – e.g. with
   [nvm](https://github.com/nvm-sh/nvm): `nvm install --lts`.

4. Project packages:

   ```bash
   cd password-manager/apps/desktop && npm install
   ```

   ```bash
   cd password-manager/apps/extension && npm install && npm run build
   ```

5. Optional tools (security gate and end-to-end tests):

   ```bash
   cargo install cargo-audit cargo-deny cargo-cyclonedx --locked
   ```

   ```bash
   rustup toolchain install nightly && cargo +nightly install cargo-fuzz --locked
   ```

   ```bash
   cargo install tauri-driver --locked
   ```

   ```bash
   sudo apt install -y webkitgtk-webdriver
   ```

   To include the Windows build check in `security-check.sh` on Linux:

   ```bash
   rustup target add x86_64-pc-windows-msvc
   ```

## Windows

**Easiest:** double-click or run `start.bat` in the project folder. It uses `winget` (built into
Windows 10 21H2+ and Windows 11; otherwise install *App Installer* from the Microsoft Store).

Manual setup, if you prefer:

1. [Visual Studio 2022 Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/)
   with the **Desktop development with C++** workload.
2. WebView2 runtime (preinstalled on Windows 11).
3. Rust via [rustup](https://rustup.rs) with the `stable-msvc` toolchain.
4. Node.js 22 LTS or newer from [nodejs.org](https://nodejs.org).
5. In PowerShell:

   ```powershell
   cd password-manager\apps\desktop; npm install; npm run app:dev
   ```

**Build the installer:**

```bat
start.bat --build
```

Output: `password-manager\target\release\bundle\nsis\Aegis Vault_1.0.0_x64-setup.exe`. It installs to
`C:\Program Files\Aegis Vault\` (asks for administrator rights once – this keeps other programs
from replacing the app or its browser bridge) and downloads the WebView2 runtime if missing.

**Where the vault lives on Windows:** `%LOCALAPPDATA%\in.ac.iiitd.aegisvault\vault\vault.enc`
(local, non-roaming profile – it is never copied to a domain server by roaming profiles).

**Windows-specific protections** (implemented in the audited crate
[`crates/winsys`](password-manager/crates/winsys/src/lib.rs)):

* the process ACL lets other programs of the same user only *see* and *end* Aegis Vault – not
  read or write its memory, inject threads or duplicate its handles;
* Windows Error Reporting dumps exclude heap memory; legacy DLL-injection points and DLLs
  from network shares / low-integrity folders are blocked;
* the window is excluded from screenshots and screen recording; copied secrets are excluded
  from clipboard history, cloud clipboard and clipboard monitors; WebView2 autofill is off;
* sleep/hibernate is detected with `QueryUnbiasedInterruptTime` vs `GetTickCount64`, a locked
  workstation by the input desktop (in doubt, the vault locks);
* the browser bridge is a named pipe `\\.\pipe\aegis-vault-bridge-<your SID>` that only your
  account can open, rejects network clients and cannot be squatted; the app accepts only the
  `aegis-native-host.exe` next to it, and the host talks only to the `aegis-vault.exe` next to it.

**Before submitting, run on a Windows PC** (the team has so far only compile-checked Windows):

```powershell
cd password-manager; cargo test --workspace
```

Then try: create/unlock/lock, Win+L locks the vault, sleep locks the vault, copy + clipboard
clear, backup/restore, and the extension (below). Note any problem in the bug register.

## macOS

`./start.sh` installs the Xcode command line tools, Rust and Node.js and runs the app;
`./start.sh --build` produces `.app` and `.dmg` bundles (unsigned – right-click → Open on first
start). The vault, auto-lock (inactivity, sleep, minimise), clipboard protection and
screenshot protection work; screen-lock detection and the browser bridge are not implemented
on macOS, and macOS builds have not been tested by the team.

---

## Run the app (development)

```bash
./start.sh
```

or, once dependencies are installed:

```bash
cd password-manager/apps/desktop && npm run app:dev
```

This builds the native-messaging sidecar, starts the Vite dev server on `127.0.0.1:1420` and
opens the app window. Your vault is created in `~/.local/share/in.ac.iiitd.aegisvault/`
(Linux), `%LOCALAPPDATA%\in.ac.iiitd.aegisvault\vault\` (Windows) or
`~/Library/Application Support/in.ac.iiitd.aegisvault/` (macOS).

To try things without touching your real vault (debug builds only):

```bash
./start.sh --demo
```

### Forgot the master password and lost the recovery key? (Linux / macOS)

If you still have the recovery key, use **Forgot your master password?** on the lock screen
instead. Otherwise, close Aegis Vault and run:

```bash
./start.sh --reset
```

After you type `RESET` to confirm, it:

1. saves the app's source and your current vault (still encrypted) as
   `vault-resets/aegis-vault-before-reset-<date-time>.zip`, and checks the zip;
2. removes the vault from this computer;
3. starts the app with the **Create your vault** screen.

To go back to the old vault later, unzip that file and run `./start.sh` inside the unzipped
folder. That copy opens the vault from its own `saved-vault/` folder and never touches the vault
on this computer (see `README-RESTORE.txt` inside the zip). The zip is not a way around the
encryption: the old vault still opens only with its master password or recovery key.

## Build the installable app

```bash
./start.sh --build
```

(on Windows: `start.bat --build`). The same works by hand with
`cd password-manager/apps/desktop && npm run app:build`.

| Platform | Output |
|----------|--------|
| Linux | `password-manager/target/release/bundle/deb/Aegis Vault_1.0.0_amd64.deb` |
| Windows | `password-manager\target\release\bundle\nsis\Aegis Vault_1.0.0_x64-setup.exe` |
| macOS | `password-manager/target/release/bundle/macos/Aegis Vault.app`, `bundle/dmg/*.dmg` |

Install and run on Linux:

```bash
sudo apt install ./password-manager/target/release/bundle/deb/Aegis\ Vault_1.0.0_amd64.deb
```

```bash
aegis-vault
```

A portable Linux AppImage can also be produced (Tauri downloads its AppImage tooling on first use):

```bash
cd password-manager/apps/desktop && npm run tauri -- build --bundles appimage
```

Installers must be built on their own platform (Windows installer on Windows, macOS bundles on
a Mac).

---

## Browser extension (optional)

Works with Chrome, Chromium, Brave and Firefox on Linux, and Chrome, Edge, Brave, Chromium and Firefox on Windows.
On Linux, Firefox must be Mozilla's `.deb` / tarball build – the Snap and Flatpak builds cannot start native hosts.

`./start.sh` / `start.bat` already build the extension **and** register the bridge for the
development build they start. Only step 3 below (loading the extension once) is manual – Chrome
does not allow programs to install extensions.

1. Build it: `cd password-manager/apps/extension && npm install && npm run build`
2. Register the native host for your user (no admin rights needed). The desktop app only talks to
   the native host that sits **next to the app binary that is running**, so register it for the
   build you use – after installing the `.deb`/installer, run it again without arguments:

   Linux:

   ```bash
   password-manager/scripts/install-native-host.sh
   ```

   Windows (PowerShell):

   ```powershell
   powershell -ExecutionPolicy Bypass -File password-manager\scripts\install-native-host.ps1
   ```

3. Open `chrome://extensions` (or `edge://extensions`) → enable **Developer mode** →
   **Load unpacked** → choose `password-manager/apps/extension/dist/chrome`.
   Firefox: `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on** →
   `password-manager/apps/extension/dist/firefox/manifest.json`.
4. In Aegis Vault: **Settings → Allow the browser extension**.
5. On a login page click the toolbar icon (or press **Alt+Shift+V**), approve the site in the
   desktop app once, and copy.

**Good to know:** when Aegis Vault asks for approval, the browser usually closes the popup as soon
as you click into the desktop window. Your approval is still kept (until the vault locks): click
the toolbar icon again and your logins appear immediately. Logins are offered only on the exact
site they were saved for – `www.example.com` and `example.com` are different sites.

---

## Biometric / security-key unlock

Optional. You set it up in **Settings → Biometric unlock** (needs your current master password).
The vault key for this unlock method is released only by hardware after *it* has checked you –
Aegis Vault never sees a fingerprint or face and never stores the master password. Your master
password is still required after every restart, at least every 72 hours, and after 3 failed
attempts; changing the master password or recovery key removes biometric unlock.

| Platform | Method | Status |
|----------|--------|--------|
| Windows 10/11 | **Windows Hello** (face, fingerprint or Hello PIN, TPM-backed) – built in | Implemented and compile-checked; **not yet tested on a Windows PC** |
| Linux / macOS | **FIDO2 security key** with PIN or built-in fingerprint (YubiKey 5, SoloKey, Nitrokey 3, …) – opt-in build below | Experimental; **not yet tested with a real key** |
| Linux (default build) | none – Linux has no hardware key release for fingerprints, and we do not fake it | – |

Build with FIDO2 support (Linux):

```bash
sudo apt install -y libudev-dev
```

```bash
cd password-manager/apps/desktop && npm run app:build -- --features fido2
```

(`npm run app:dev -- --features fido2` for a development build.) The FIDO2 build pulls in the
unmaintained `serde_cbor` crate (RUSTSEC-2021-0127, no known vulnerability) – see the
[test report](password-manager/docs/security/security-test-report.md#accepted-dependency-advisories).

---

## Verify a download (signed releases)

Every release folder contains `SHA256SUMS`, its signature `SHA256SUMS.sig`, the public key
`allowed_signers` and `VERIFY.txt`. The list is signed with the team's OpenSSH Ed25519 release
key; the private key never enters the repository.

**Release key fingerprint:** `SHA256:TODO-FILL-IN-AFTER-INIT-KEY` (identity `release@aegis-vault`)

1. Check the signature (Linux / macOS / Git Bash; Windows PowerShell: wrap in `cmd /c "…"`):

   ```bash
   ssh-keygen -Y verify -f allowed_signers -I release@aegis-vault -n file -s SHA256SUMS.sig < SHA256SUMS
   ```

   Expected: `Good "file" signature for release@aegis-vault with ED25519 key SHA256:…` – the
   fingerprint must match the one above. Use the `allowed_signers` from this repository
   ([`password-manager/release-signing/allowed_signers`](password-manager/release-signing/allowed_signers))
   if you do not trust the copy in the download.

2. Check your file against the signed list:

   ```bash
   sha256sum -c SHA256SUMS --ignore-missing
   ```

   (macOS: `shasum -a 256 -c SHA256SUMS --ignore-missing`; Windows:
   `Get-FileHash .\<file> -Algorithm SHA256` and compare.)

Each release also ships CycloneDX SBOMs (`sbom-*.cdx.json`) listing every Rust and npm
dependency.

**Making a release (team):** once, `password-manager/scripts/make-release.sh --init-key` (asks
for a passphrase; key stored in `~/.config/aegis-vault-release/`, commit only
`release-signing/allowed_signers`). Then `password-manager/scripts/make-release.sh` runs the
security gate, builds the `.deb`, writes SBOMs, checksums and signature to
`password-manager/release/aegis-vault-<version>/` and verifies its own output. Add the Windows
installer built on Windows with `--skip-build --include "<path to setup.exe>"`.

---

## Testing & security checks

Everything (formatting, clippy, all tests, Windows build check, release-binary hardening,
cargo audit, cargo deny, npm audit, npm install-script check, type checks, lint incl. security
rules, secret scan, IPC allow-list consistency, unsafe-code and no-logging scans). It is a bash
script: on Windows run it from Git Bash, or run `cargo test --workspace` directly.

```bash
password-manager/scripts/security-check.sh
```

Check a Linux machine that testers will use (read-only unless `--apply` is given; needs root; see
[Hosting Aegis Vault for peer testing](#hosting-aegis-vault-for-peer-testing-vm-guide)):

```bash
sudo bash password-manager/scripts/harden-vm.sh --user <desktop user>
```

Individual suites:

```bash
cd password-manager && cargo test --workspace
```

```bash
cd password-manager && cargo test -p aegis-tests --test security
```

End-to-end tests against the real app (Linux; needs the optional tools; uses a throw-away vault).
The script builds the debug app itself and runs four suites: the UI, the native-host protocol,
device unlock (with a simulated biometric provider – debug builds only), and the extension in a
**real Google Chrome** (temporary profile; skipped if Chrome or the Python
`websocket-client` module is missing – `sudo apt install python3-websocket`):

```bash
password-manager/scripts/run-e2e.sh
```

One suite only: `E2E_ONLY=chrome_extension_e2e password-manager/scripts/run-e2e.sh`.

Coverage-guided fuzzing of every untrusted-input parser (vault/backup files, CSV, TOTP URIs,
bridge messages, IPC arguments) with libFuzzer – needs Rust nightly and cargo-fuzz; 5 minutes
per target by default (`FUZZ_SECONDS=1800` for longer, or name one target):

```bash
password-manager/scripts/run-fuzz.sh
```

Argon2id benchmark on your machine:

```bash
cd password-manager && cargo run --release -p aegis-crypto --example kdf_bench
```

---

## Project structure

```
USS_Project/
├── README.md                      ← this file
├── start.sh                       one-command setup + run (Linux, macOS)
├── start.bat                      one-command setup + run (Windows)
├── course/                        course brief & team planning (not part of the app)
│   ├── project-brief.pdf          course project guidelines (deadlines, grading)
│   ├── execution-plan.txt         original all-round security/usability plan
│   ├── team-plan.md               phase checklist & developer rules
│   └── project-overview.md        plain-language explanation of the project
└── password-manager/              the product (everything that is built and submitted)
    ├── Cargo.toml                 Rust workspace
    ├── crates/
    │   ├── crypto/                Argon2id, HKDF, XChaCha20-Poly1305, CSPRNG, zeroizing secrets, mlock'd key pool
    │   ├── vault/                 file format, data model, validation, atomic storage
    │   ├── auth/                  throttling, device-unlock rules, recovery keys, policy, rollback witness
    │   ├── core/                  VaultService: lock state machine, CRUD, re-keying, bridge policy
    │   ├── password/              generator, passphrases, zxcvbn strength
    │   ├── totp/                  RFC 6238 TOTP
    │   ├── backup/                encrypted backups, hardened CSV import
    │   ├── clipboard/             history-excluded, verified auto-clearing clipboard
    │   ├── biometric/             device unlock providers: Windows Hello, FIDO2 (opt-in), none
    │   ├── ipc/                   typed DTOs, errors, origin matching, bridge protocol
    │   ├── native-host/           Chrome native-messaging host binary
    │   └── winsys/                audited Windows system calls (process ACL, named pipe, clocks)
    ├── apps/
    │   ├── desktop/               Tauri app: React UI (src/), Rust shell (src-tauri/), IPC isolation hook (isolation/)
    │   └── extension/             Chrome + Firefox MV3 extension (popup + background worker, no content scripts)
    ├── tests/
    │   ├── security/              adversarial tests + fuzzers
    │   ├── integration/           user-flow tests
    │   ├── e2e/                   WebDriver tests of the real app and bridge
    │   └── fuzz/                  cargo-fuzz targets (nightly Rust)
    ├── release-signing/           public release key (allowed_signers)
    ├── deny.toml                  cargo-deny policy (licences, sources)
    ├── scripts/                   security-check, run-e2e, run-fuzz, make-release, harden-vm (Linux test VMs), install-native-host (.sh/.ps1), start-windows.ps1
    └── docs/
        ├── README.md              index of all documentation
        ├── user-guide.md          end-user guide (submitted with the executable)
        ├── requirements.md        functional, usability & non-functional requirements
        ├── security/              threat model, SR-001…030, architecture, formats, tests, bug register
        ├── phase1/                usability study, design prototypes, report, poster 1
        └── screenshots/           app screenshots used in docs and posters
```

## Documentation

| Document | Purpose |
|----------|---------|
| [User guide](password-manager/docs/user-guide.md) | How to use every feature |
| [Requirements](password-manager/docs/requirements.md) | Functional, measurable usability and non-functional requirements, traced to design themes |
| [Phase I: user studies & design](password-manager/docs/phase1/README.md) | Study protocol, questionnaires, consent, secondary research, design prototypes, evaluation report, poster plan |
| [Security requirements & traceability](password-manager/docs/security/security-requirements.md) | SR-001…SR-030 → threat → control → code → test |
| [Threat model](password-manager/docs/security/threat-model.md) | Assets, attackers in/out of scope, residual risk |
| [Security architecture](password-manager/docs/security/security-architecture.md) | Components, key hierarchy, webview & bridge hardening, Argon2id benchmark |
| [Data flows](password-manager/docs/security/data-flow.md) | Step-by-step flows for every operation |
| [Vault format](password-manager/docs/security/vault-format.md) | Byte-level file specification |
| [IPC reference](password-manager/docs/security/ipc-api.md) | All 44 commands, events and the bridge protocol |
| [Security test report](password-manager/docs/security/security-test-report.md) | Test inventory, results, audits, accepted advisories |
| [Bug register](password-manager/docs/security/bug-register.md) | Every vulnerability found, root cause, fix, regression test |
| [Known limitations](password-manager/docs/security/known-limitations.md) | What is deliberately out of scope |
| [SECURITY.md](password-manager/SECURITY.md) | How to report a vulnerability |

---

## Troubleshooting

| Problem | Fix |
|---------|-----|
| Blank / white window on some GPUs | Run with `WEBKIT_DISABLE_DMABUF_RENDERER=1 aegis-vault` |
| "Aegis Vault is already running" | Only one instance may use a vault; close the other window |
| `error: linker cc not found` / missing `webkit2gtk-4.1` | Run `./start.sh` (or install the packages from [Manual setup](#manual-setup-linux)) |
| Windows: `link.exe not found` | The C++ Build Tools are missing – run `start.bat` again or install "Desktop development with C++" |
| Windows: `start.bat` says winget is missing | Install *App Installer* from the Microsoft Store, or follow the manual Windows steps |
| Windows: a command is "not recognized" right after installation | Close the terminal, open a new one and run `start.bat` again (PATH is refreshed for new terminals) |
| `npm run app:dev` says port 1420 is in use | Stop the other dev server (`lsof -i :1420`) |
| Extension says "Could not reach Aegis Vault" | Desktop app running and unlocked? "Allow the browser extension" on? Re-run `scripts/install-native-host.sh` (Linux) or `scripts\install-native-host.ps1` (Windows) for the build you are running |
| Forgot master password | Lock screen → "Use your recovery key" |
| Windows: the vault locks when a UAC prompt appears | Expected: the secure desktop counts as a locked screen. Turn off "Lock when my screen locks" if this bothers you |
| Vault reported as damaged | Use "Restore the previous version" or restore an encrypted backup — nothing is deleted. "Restore the previous version" is offered only when the current vault file is really damaged |
| Release build prints "refused to start: it is running under a debugger or tracer" | Start `aegis-vault` normally, without `strace`/`gdb`. Development builds (`./start.sh`) are not affected |
| Release build prints "refused to start: unsafe environment variables could not be removed" | Start it from a clean environment: `env -u LD_PRELOAD -u GTK_MODULES aegis-vault` (the app normally removes such variables and restarts itself) |
| Settings shows "This computer weakens some of these protections" | Log in with a Wayland session and run `sudo bash password-manager/scripts/harden-vm.sh --user <you> --apply` |
| `harden-vm.sh` reports warnings after `--apply` | Wayland needs a new login; a source-checkout binary needs the `.deb` installed; remove the listed CSV files and login-script variables yourself |
