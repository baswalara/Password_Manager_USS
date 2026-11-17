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
11. [Testing & security checks](#testing--security-checks)
12. [Project structure](#project-structure)
13. [Documentation](#documentation)
14. [Troubleshooting](#troubleshooting)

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
| Biometric unlock | ❌ no hardware key release | ❌ Windows Hello not implemented yet | ❌ |
| Installer | `.deb` (+ AppImage) | NSIS `.exe` (installs to Program Files) | `.app`, `.dmg` |
| How it was verified | Full test suite, 34 end-to-end checks, real desktop | Compiles and passes `clippy -D warnings` for `x86_64-pc-windows-msvc` in the security gate; 4 Windows-only tests (named pipe, peer identification, clocks) run with `cargo test` on Windows. **Not yet run on a Windows PC by the team.** | Not built or tested |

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
* Optional **Chrome / Edge / Chromium / Brave extension** that copies logins for the exact site you are on (Linux and Windows)
* Honest biometric handling: offered only where the OS can release a hardware-protected key (not available on Linux, not yet on Windows — see docs)
* Runs on **Linux and Windows** (macOS builds, with the gaps listed above)

## Security at a glance

| Layer | Control |
|-------|---------|
| Key derivation | Argon2id, 256 MiB, 3 passes, 4 lanes (≈ 0.8 s per guess); parameters range-checked before use |
| Encryption | XChaCha20-Poly1305 (AEAD); random 256-bit data key wrapped by password- and recovery-derived keys; HKDF key separation |
| Integrity | Whole header bound as associated data — flipping *any* byte is detected (tested on every byte) |
| Keys in memory | Only in the Rust process while unlocked; zeroized on lock. Linux: process non-dumpable (no `ptrace`/`/proc/<pid>/mem` by other programs). Windows: process ACL blocks memory reads, thread injection and handle duplication by other programs; crash dumps exclude the heap |
| Brute force | Exponential delay after 3 failures, enforced before the KDF, persisted, fail-closed if the counter is deleted |
| UI / webview | Strict CSP (no inline scripts), only 39 allow-listed commands, no file/shell/HTTP access, no navigation, secrets only on explicit reveal |
| Clipboard | Copied by the core, excluded from clipboard history, auto-cleared only if unchanged, cleared on lock/exit |
| Storage | Atomic writes (temp + fsync + rename), previous generation kept, single-instance lock; `0700`/`0600` permissions (Linux), owner-only local AppData (Windows) |
| Browser bridge | No content scripts; pinned extension id; per-user Unix socket (Linux) or owner-only named pipe (Windows) with an executable check on both ends; per-site approval; exact origin matching; secrets never cross the bridge |
| Assurance | 151 Rust tests (102 unit, 6 integration, 43 adversarial incl. 8 fuzzers) + 4 Windows-only tests, 34 end-to-end checks on the real app, clippy/fmt/audit gates for Linux **and** Windows |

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
| cargo-audit | 0.22.2 | – | *Optional:* dependency audit in the security gate |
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
   cargo install cargo-audit --locked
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

1. Build it (the start scripts already do this): `cd password-manager/apps/extension && npm install && npm run build`
2. Register the native host for your user (no admin rights needed; pairs with the app build you run):

   Linux:

   ```bash
   password-manager/scripts/install-native-host.sh
   ```

   Windows (PowerShell):

   ```powershell
   powershell -ExecutionPolicy Bypass -File password-manager\scripts\install-native-host.ps1
   ```

3. Load the extension (the build writes one folder per browser family):
   - **Chrome / Chromium / Brave / Edge:** open `chrome://extensions` (or `edge://extensions`) → enable
     **Developer mode** → **Load unpacked** → choose `password-manager/apps/extension/dist/chrome`.
   - **Firefox:** open `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on…** → choose
     `password-manager/apps/extension/dist/firefox/manifest.json`. Temporary add-ons are removed when Firefox
     quits; for a permanent install use Firefox Developer Edition, Nightly or ESR with
     `xpinstall.signatures.required` set to `false`, or have the add-on signed by Mozilla. Use Mozilla's own
     Firefox build: the Snap and Flatpak packages are sandboxed and cannot start native hosts.
4. In Aegis Vault: **Settings → Allow the browser extension**.
5. On a login page click the toolbar icon, approve the site in the desktop app once (until the vault locks),
   then use **Copy username / Copy password / Copy 2FA code** and paste into the page. The list stays open, so
   you can copy the username and then the password. If the browser closes the popup while you approve in the
   desktop app, click the toolbar icon again – your answer is remembered.

---

## Testing & security checks

Everything (formatting, clippy, all tests, Windows build check, cargo audit, npm audit, type
checks, lint incl. security rules, secret scan, unsafe-code and no-logging scans). It is a bash
script: on Windows run it from Git Bash, or run `cargo test --workspace` directly.

```bash
password-manager/scripts/security-check.sh
```

Individual suites:

```bash
cd password-manager && cargo test --workspace
```

```bash
cd password-manager && cargo test -p aegis-tests --test security
```

End-to-end tests against the real app (Linux; needs the optional tools; uses a throw-away vault):

```bash
cd password-manager/apps/desktop && npm run tauri -- build --debug --no-bundle && cd ../.. && scripts/run-e2e.sh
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
    │   ├── crypto/                Argon2id, HKDF, XChaCha20-Poly1305, CSPRNG, zeroizing secrets
    │   ├── vault/                 file format, data model, validation, atomic storage
    │   ├── auth/                  throttling, recovery keys, master-password policy
    │   ├── core/                  VaultService: lock state machine, CRUD, re-keying, bridge policy
    │   ├── password/              generator, passphrases, zxcvbn strength
    │   ├── totp/                  RFC 6238 TOTP
    │   ├── backup/                encrypted backups, hardened CSV import
    │   ├── clipboard/             history-excluded, verified auto-clearing clipboard
    │   ├── biometric/             provider abstraction (no fake biometrics)
    │   ├── ipc/                   typed DTOs, errors, origin matching, bridge protocol
    │   ├── native-host/           Chrome native-messaging host binary
    │   └── winsys/                audited Windows system calls (process ACL, named pipe, clocks)
    ├── apps/
    │   ├── desktop/               Tauri app: React UI (src/) + Rust shell (src-tauri/)
    │   └── extension/             Chrome MV3 extension (popup only)
    ├── tests/
    │   ├── security/              adversarial tests + fuzzers
    │   ├── integration/           user-flow tests
    │   ├── e2e/                   WebDriver tests of the real app and bridge
    │   └── fuzz/                  cargo-fuzz targets (nightly Rust)
    ├── scripts/                   security-check, run-e2e, install-native-host (.sh/.ps1), start-windows.ps1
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
| [IPC reference](password-manager/docs/security/ipc-api.md) | All 39 commands, events and the bridge protocol |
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
| Vault reported as damaged | Use "Restore the previous version" or restore an encrypted backup — nothing is deleted |
