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

1. [Features](#features)
2. [Security at a glance](#security-at-a-glance)
3. [Required software](#required-software-install-before-running)
4. [Run the app (development)](#run-the-app-development)
5. [Build the installable app](#build-the-installable-app-deb)
6. [Browser extension](#browser-extension-optional)
7. [Testing & security checks](#testing--security-checks)
8. [Project structure](#project-structure)
9. [Documentation](#documentation)
10. [Troubleshooting](#troubleshooting)

---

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
* Optional **Chrome / Chromium / Brave extension** that copies logins for the exact site you are on
* Honest biometric handling: offered only where the OS can release a hardware-protected key (not on Linux — see docs)

## Security at a glance

| Layer | Control |
|-------|---------|
| Key derivation | Argon2id, 256 MiB, 3 passes, 4 lanes (≈ 0.8 s per guess); parameters range-checked before use |
| Encryption | XChaCha20-Poly1305 (AEAD); random 256-bit data key wrapped by password- and recovery-derived keys; HKDF key separation |
| Integrity | Whole header bound as associated data — flipping *any* byte is detected (tested on every byte) |
| Keys in memory | Only in the Rust process while unlocked; zeroized on lock; process is non-dumpable (no `ptrace` by other programs) |
| Brute force | Exponential delay after 3 failures, enforced before the KDF, persisted, fail-closed if the counter is deleted |
| UI / webview | Strict CSP (no inline scripts), only 39 allow-listed commands, no file/shell/HTTP access, no navigation, secrets only on explicit reveal |
| Clipboard | Copied by the core, excluded from clipboard history, auto-cleared only if unchanged, cleared on lock/exit |
| Storage | Atomic writes (temp + fsync + rename), previous generation kept, `0700`/`0600` permissions, single-instance lock |
| Browser bridge | No content scripts; pinned extension id; same-user + executable check on the socket; per-site approval; exact origin matching; secrets never cross the bridge |
| Assurance | 149 Rust tests (100 unit, 6 integration, 43 adversarial incl. 8 fuzzers), 33 end-to-end checks on the real app, clippy/fmt/audit gates |

Details: [security architecture](password-manager/docs/security-architecture.md) ·
[threat model](password-manager/docs/threat-model.md) ·
[requirements & traceability](password-manager/docs/security-requirements.md).

---

## Required software (install before running)

Tested on **Ubuntu 26.04 LTS** (also works on Ubuntu 22.04+/Debian 12+). Exact versions used:

| Software | Version tested | Minimum | Needed for |
|----------|----------------|---------|-----------|
| Rust toolchain (via rustup) | 1.99.0 | 1.90 | Rust security core, desktop app |
| Node.js + npm | 24.13 / 11.6 | Node 20.19 or 22.12+ (Vite 8) | UI build, Tauri CLI, extension build |
| System libraries (WebKitGTK 4.1, GTK 3, …) | WebKitGTK 2.52 | 4.1 API | Tauri desktop window |
| Google Chrome / Chromium / Brave | Chrome 154 | 116 | *Optional:* browser extension |
| cargo-audit | 0.22.2 | – | *Optional:* dependency audit in the security gate |
| tauri-driver + WebKitWebDriver | 2.1 / 2.52 | – | *Optional:* end-to-end tests |

### 1. System packages (Ubuntu / Debian)

```bash
sudo apt update
```

```bash
sudo apt install -y build-essential curl wget file pkg-config libssl-dev libgtk-3-dev libwebkit2gtk-4.1-dev libxdo-dev libayatana-appindicator3-dev librsvg2-dev
```

### 2. Rust (rustup)

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal -c rustfmt -c clippy
```

```bash
source "$HOME/.cargo/env" && rustc --version
```

### 3. Node.js 22+ (if `node --version` is older than 20.19 or missing)

Install Node 24 LTS with [nvm](https://github.com/nvm-sh/nvm) or your distribution's
NodeSource packages, then check:

```bash
node --version && npm --version
```

### 4. Project dependencies

```bash
cd password-manager/apps/desktop && npm install
```

```bash
cd password-manager/apps/extension && npm install && npm run build
```

### 5. Optional tools (security gate & end-to-end tests)

```bash
cargo install cargo-audit --locked
```

```bash
cargo install tauri-driver --locked
```

```bash
sudo apt install -y webkitgtk-webdriver
```

---

## Run the app (development)

```bash
cd password-manager/apps/desktop && npm run app:dev
```

This builds the native-messaging sidecar, starts the Vite dev server on `127.0.0.1:1420` and
opens the app window. Your vault is created in `~/.local/share/in.ac.iiitd.aegisvault/`.

To try things without touching your real vault (debug builds only):

```bash
cd password-manager/apps/desktop && AEGIS_VAULT_DATA_DIR=/tmp/aegis-demo npm run app:dev
```

## Build the installable app (.deb)

```bash
cd password-manager/apps/desktop && npm run app:build
```

Output: `password-manager/target/release/bundle/deb/Aegis Vault_1.0.0_amd64.deb` (the
release binary alone is `password-manager/target/release/aegis-vault`). Install and run:

```bash
sudo apt install ./password-manager/target/release/bundle/deb/Aegis\ Vault_1.0.0_amd64.deb
```

```bash
aegis-vault
```

A portable AppImage can also be produced (Tauri downloads its AppImage tooling on first use):

```bash
cd password-manager/apps/desktop && npm run tauri -- build --bundles appimage
```

Windows and macOS builds must be produced on those systems (`npm run app:build`); the
browser bridge and process hardening are Linux-only in this version.

---

## Browser extension (optional)

1. Build it: `cd password-manager/apps/extension && npm install && npm run build`
2. Register the native host (no root needed; pairs with the app build you run):

   ```bash
   password-manager/scripts/install-native-host.sh
   ```

3. Open `chrome://extensions` → enable **Developer mode** → **Load unpacked** →
   choose `password-manager/apps/extension/dist`.
4. In Aegis Vault: **Settings → Allow the browser extension**.
5. On a login page click the toolbar icon, approve the site in the desktop app once, and copy.

---

## Testing & security checks

Everything (formatting, clippy, all tests, cargo audit, npm audit, type checks, lint incl.
security rules, secret scan, unsafe-code and no-logging scans):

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

End-to-end tests against the real app (needs the optional tools; uses a throw-away vault):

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
├── team_readme.md                 team execution plan & phase checklist
├── password_manager_all_rounder_execution_plan.txt
└── password-manager/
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
    │   └── native-host/           Chrome native-messaging host binary
    ├── apps/
    │   ├── desktop/               Tauri app: React UI (src/) + Rust shell (src-tauri/)
    │   └── extension/             Chrome MV3 extension (popup only)
    ├── tests/
    │   ├── security/              adversarial tests + fuzzers
    │   ├── integration/           user-flow tests
    │   └── e2e/                   WebDriver tests of the real app and bridge
    ├── scripts/                   security-check, run-e2e, install-native-host
    └── docs/                      security & user documentation
```

## Documentation

| Document | Purpose |
|----------|---------|
| [User guide](password-manager/docs/user-guide.md) | How to use every feature |
| [Security requirements & traceability](password-manager/docs/security-requirements.md) | SR-001…SR-030 → threat → control → code → test |
| [Threat model](password-manager/docs/threat-model.md) | Assets, attackers in/out of scope, residual risk |
| [Security architecture](password-manager/docs/security-architecture.md) | Components, key hierarchy, webview & bridge hardening, Argon2id benchmark |
| [Data flows](password-manager/docs/data-flow.md) | Step-by-step flows for every operation |
| [Vault format](password-manager/docs/vault-format.md) | Byte-level file specification |
| [IPC reference](password-manager/docs/ipc-api.md) | All 39 commands, events and the bridge protocol |
| [Security test report](password-manager/docs/security-test-report.md) | Test inventory, results, audits, accepted advisories |
| [Bug register](password-manager/docs/bug-register.md) | Every vulnerability found, root cause, fix, regression test |
| [Known limitations](password-manager/docs/known-limitations.md) | What is deliberately out of scope |
| [SECURITY.md](password-manager/SECURITY.md) | How to report a vulnerability |

---

## Troubleshooting

| Problem | Fix |
|---------|-----|
| Blank / white window on some GPUs | Run with `WEBKIT_DISABLE_DMABUF_RENDERER=1 aegis-vault` |
| "Aegis Vault is already running" | Only one instance may use a vault; close the other window |
| `error: linker cc not found` / missing `webkit2gtk-4.1` | Install the system packages from step 1 |
| `npm run app:dev` says port 1420 is in use | Stop the other dev server (`lsof -i :1420`) |
| Extension says "Could not reach Aegis Vault" | Desktop app running and unlocked? "Allow the browser extension" on? Re-run `scripts/install-native-host.sh` for the build you are running |
| Forgot master password | Lock screen → "Use your recovery key" |
| Vault reported as damaged | Use "Restore the previous version" or restore an encrypted backup — nothing is deleted |
