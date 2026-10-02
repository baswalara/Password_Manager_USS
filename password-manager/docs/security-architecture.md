# Security Architecture

## Components and trust boundaries

```
┌────────────────────────── Desktop app process (Rust, non-dumpable) ───────────────────────────┐
│                                                                                                 │
│  Tauri shell (apps/desktop/src-tauri)                                                           │
│   ├─ commands.rs     39 typed IPC commands (allow-listed in capabilities/main.json)              │
│   ├─ monitor.rs      auto-lock: idle · suspend · screen lock · minimise; bridge on/off            │
│   ├─ bridge_server   Unix socket, SO_PEERCRED + peer-exe check, rate limit, approvals            │
│   └─ platform.rs     PR_SET_DUMPABLE=0, RLIMIT_CORE=0, boot-time clock (only `unsafe` code)      │
│                                                                                                 │
│  Security core (crates/)                                                                         │
│   core ── lock state machine, transactional mutations, re-keying, reports, bridge policy        │
│   auth ── throttle (fail-closed), recovery keys, master-password policy                          │
│   vault ─ format (versioned, authenticated, padded), validation, atomic storage                  │
│   crypto  Argon2id · HKDF-SHA256 · XChaCha20-Poly1305 · OS CSPRNG · zeroizing secret types        │
│   password · totp · backup/CSV · clipboard · biometric · ipc (DTOs, origins, bridge protocol)    │
└───────────────▲─────────────────────────────────────────────────▲───────────────────────────────┘
                │ Tauri IPC (JSON, ACL-checked)                    │ Unix socket (one JSON line)
┌───────────────┴──────────────┐                    ┌──────────────┴────────────────┐
│ Webview: React UI (untrusted) │                    │ aegis-native-host (no secrets) │
│ strict CSP, no plugins,       │                    └──────────────▲────────────────┘
│ no secrets unless revealed    │                                   │ Chrome native messaging
└───────────────────────────────┘                    ┌──────────────┴────────────────┐
                                                     │ Chrome extension (popup only)  │
                                                     └────────────────────────────────┘
```

The Rust core is the **only trust anchor**. The UI and the extension are treated as untrusted
presentation layers: they can request high-level operations, never raw keys, files or commands.

## Key hierarchy

```
master password ──NFC──► Argon2id(salt₁, m=256 MiB, t=3, p=4) ──► master key
                                  ──HKDF-SHA256(salt=vault id, "aegis-vault/v1/kek/password")──► KEK_pw
recovery key (160-bit random) ──HKDF-SHA256(salt₂, "aegis-vault/v1/kek/recovery" ‖ vault id)──► KEK_rk

DEK (256-bit random) ──wrap XChaCha20-Poly1305 under KEK_pw──► password slot
                     ──wrap XChaCha20-Poly1305 under KEK_rk──► recovery slot
DEK ──HKDF-SHA256(salt=vault id, "aegis-vault/v1/payload")──► payload key ──► encrypted payload
```

* The DEK never changes with ordinary edits, so saving is fast (no KDF), but it **is rotated**
  whenever the master password changes, the recovery key is regenerated, or the vault is
  recovered. Old passwords, old recovery keys and old file copies therefore cannot decrypt
  newer data (SR-017).
* The recovery key has 160 bits of entropy, so HKDF (not a slow KDF) is sufficient.
* All derivations use distinct, versioned labels (key separation).

## Argon2id parameters

Benchmarked on the reference laptop (Dell Latitude 7480, Intel i7-7600U, 2 cores / 4 threads,
release build, `cargo run --release -p aegis-crypto --example kdf_bench`):

| Memory | Passes | Lanes | Median time |
|-------:|-------:|------:|------------:|
| 19 MiB | 2 | 1 | 40 ms (OWASP minimum, used only by tests) |
| 64 MiB | 3 | 4 | 206 ms |
| 128 MiB | 3 | 4 | 400 ms |
| **256 MiB** | **3** | **4** | **774 ms (default)** |
| 512 MiB | 2 | 4 | 1135 ms |

An attacker therefore needs 256 MiB of memory and ~0.8 CPU-seconds per guess; GPU/ASIC
parallelism is limited by memory. Parameters read from a vault file are accepted only within
19 MiB–1 GiB, 2–16 passes, 1–8 lanes and a total work cap, checked before allocation.

## Vault file

See [vault-format.md](vault-format.md). In short: magic + version + strict JSON header +
XChaCha20-Poly1305 payload whose associated data is the *entire* header, padded to 4 KiB.

## Lock state machine (core)

```
NoVault ─create─► Unlocked ─lock / auto-lock / exit─► Locked ─unlock / recover─► Unlocked
Damaged ─restore previous / restore backup / start over (file moved aside)─► Locked | NoVault
```

While locked, the process holds no DEK, no plaintext and no bridge approvals. Locking also
clears our clipboard content, pending approvals, the pending recovery key and pending imports,
and stops the bridge socket.

## Webview hardening (SR-023)

| Control | Setting |
|---------|---------|
| Content-Security-Policy | `default-src 'self'; script-src 'self'; style-src 'self'; connect-src ipc: http://ipc.localhost; object-src 'none'; base-uri 'none'; form-action 'none'; frame-src 'none'; frame-ancestors 'none'` |
| Capabilities | Only `core:event:allow-listen/unlisten` + the 39 app commands (`allow-*` generated by `tauri_build::AppManifest`). Dialog/opener plugins are *not* exposed to JavaScript. |
| Navigation | `on_navigation` allows only the app's own origin; `on_new_window` → deny; `on_download` → deny |
| DevTools | Disabled in release builds |
| Prototype pollution | `freezePrototype: true` |
| File access | The webview never supplies paths; Rust opens native file dialogs itself |
| Screen capture | `content_protected(true)` (effective on Windows/macOS) |
| Web storage | Incognito (ephemeral) WebKit context: no HTTP cache, local storage, cookies or HSTS database on disk; WebKit's own directory is `~/.cache/<app>/webview`, never the vault directory |
| Automation | Release builds always run incognito, which also stops WebDriver from attaching even if `TAURI_WEBVIEW_AUTOMATION=true` is set; only debug builds started by the E2E test driver are automatable |
| Form autofill | `general_autofill_enabled(false)` (WebView2 "suggestions" on Windows) |
| Code rules | ESLint forbids `innerHTML`, `dangerouslySetInnerHTML`, `eval`, `localStorage`, `navigator.clipboard`, `Math.random` |

## Browser bridge (SR-010, SR-011)

1. The user clicks the toolbar button; the popup reads the tab URL from the browser
   (`activeTab`), accepts only https (or http on loopback) and builds the origin.
2. `chrome.runtime.sendNativeMessage` starts `aegis-native-host` (Chrome checks
   `allowed_origins`; the host re-checks the caller origin argument).
3. The host validates the message (closed enum, ≤ 16 KiB) and connects to
   `$XDG_RUNTIME_DIR/aegis-vault/bridge.sock` after verifying the listener's uid.
4. The desktop app verifies the peer (same uid, executable = its own sibling `aegis-native-host`),
   rate-limits, parses strictly, and – for anything that reveals data – asks the user
   "Allow `https://site` to …" in the desktop window (deny is default; 60 s timeout).
5. Listing returns titles/usernames of credentials whose URL matches the origin **exactly**
   (host + port, IDNA-normalised; no sub-domain or look-alike matching).
6. Copy requests make the desktop app put the value on the OS clipboard itself. Passwords
   never travel through the socket, the native host or the extension.
7. The socket exists only while the vault is unlocked and the setting is enabled; approvals
   expire when the vault locks.

## Biometric unlock (SR-013)

Biometric unlock is only meaningful if the OS releases a stored key *exclusively* after a
successful biometric check inside secure hardware (Windows Hello key credential + TPM, Apple
Secure Enclave). Linux has fingerprint verification (fprintd) but no such key release; storing the
DEK in the login keyring would let any program of the user read it without a fingerprint. The
original prototype "unlocked" after an unverified WebAuthn call in the UI – a complete bypass.
The project therefore implements a `BiometricProvider` interface and a Linux provider that
reports itself unavailable with an explanation, rather than shipping security theatre.

## Memory hygiene

* `SecretKey` (boxed, zeroized on drop), `SecretString`, `Zeroizing` buffers for plaintext,
  decrypted payloads, normalised passwords and decoded TOTP seeds.
* The decrypted `VaultData` and every `Credential` implement `ZeroizeOnDrop`.
* `PR_SET_DUMPABLE=0` stops `ptrace`/`/proc/pid/mem` access by other non-root processes.
* Limitations (JS strings, serde intermediates, swap) are listed in
  [known-limitations.md](known-limitations.md).
