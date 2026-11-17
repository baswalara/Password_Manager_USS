# Threat Model

Aegis Vault is a local-first password manager: one encrypted vault file per user, a Rust
security core, a React UI in a Tauri webview, and an optional browser extension (Chrome family and Firefox) that talks to
the desktop app through a native-messaging host.

## Protected assets

| ID | Asset | Where it exists |
|----|-------|-----------------|
| A1 | Master password | Typed into the UI, passed once to the core for key derivation, never stored |
| A2 | Data-encryption key (DEK, 256-bit random) | Rust memory only while unlocked; wrapped twice in the vault header |
| A3 | Key-encryption keys (password-derived, recovery-derived) | Transient Rust memory during unlock / re-key |
| A4 | Credentials (passwords) | Encrypted payload; Rust memory while unlocked; UI only on explicit reveal |
| A5 | Usernames, titles, URLs, tags | Encrypted payload; shown in the UI while unlocked |
| A6 | TOTP seeds | Encrypted payload; never sent to the UI (only 6–8 digit codes) |
| A7 | Secure notes | Encrypted payload; UI only on explicit reveal |
| A8 | Recovery key (160-bit) | Shown once; never stored; only its wrap of the DEK is stored |
| A9 | Clipboard contents | OS clipboard for 5–120 s, history-excluded |
| A10 | Unlocked in-memory vault | Rust process memory (non-dumpable) |
| A11 | Encrypted backups | User-chosen location (same encryption as the vault) |
| A12 | Browser ↔ desktop channel | Native-messaging pipe + per-user Unix socket (Linux) / owner-only named pipe (Windows) |

## Attackers in scope and mitigations

| ID | Attacker / event | Main mitigations | Residual risk |
|----|------------------|------------------|---------------|
| T1 | Steals `vault.enc` (laptop theft, cloud-synced folder, malware exfiltration) | Argon2id (256 MiB, 3 passes) per guess; XChaCha20-Poly1305; random salts; no plaintext metadata; size padding | Offline guessing of a *weak* master password – mitigated by the enforced strength policy |
| T2 | Steals an encrypted backup | Backup is the same authenticated format; key rotation makes old backups useless for new data | Old backup + old password reveals data *as of the backup* |
| T3 | Modifies `vault.enc` (bit flips, header edits, KDF downgrade, slot swapping, rollback) | Header bound as AEAD associated data; slots bound to vault id / purpose / KDF params; range checks; exact length; generation counter | Rollback is detected and reported, not prevented (attacker with write access can also restore the counter file) |
| T4 | Guesses the master password through the app (walk-up attacker, script driving the UI) | Core-side exponential throttle checked before the KDF, persisted, serialised, fail-closed; Argon2id cost; failed-attempt alert | An attacker who can copy the file goes offline (T1) |
| T5 | Supplies malformed vault / backup files | Bounded, strict parser; parameters validated before allocation; fuzzing | – |
| T6 | Exploits the UI / IPC (XSS in the webview, malicious JS calling commands) | Strict CSP; React text rendering only (no `innerHTML`, enforced by lint); capability allow-list; no plugin or filesystem access; DTO validation; no secrets in list/detail data; dialogs opened by Rust | A full webview compromise could call the *allowed* commands while the vault is unlocked (e.g. reveal) – but cannot read files, run programs, open URLs or bypass the lock |
| T7 | Malicious web page attacks the extension | No content scripts, no `externally_connectable`, no host permissions (enforced by `apps/extension/scripts/verify-manifests.mjs` on every build); the background worker accepts messages only from the extension's own pages; origin taken from the browser; exact origin matching; per-site approval in the desktop app | User approves a phishing site despite the full-origin warning |
| T8 | Another extension / local process abuses the native host or socket | `allowed_origins` = one pinned extension id; host checks caller origin; socket in `$XDG_RUNTIME_DIR` (0700), 0600, `SO_PEERCRED` same uid (Windows: pipe ACL = owner SID only, no remote clients, first-instance creation, mutual executable check); peer must be our native-host binary; rate limit; user approval | Same-user malware can still drive our own native host binary; it then hits the approval prompt |
| T9 | Crash / power loss during a save | Atomic write protocol + previous generation + stale-temp cleanup | – |
| T10 | Malicious / malformed browser CSV, hostile field content (control characters, bidi spoofing, formulas, `javascript:` URLs) | Bounded CSV parser, sanitising, scheme allow-list, spoofing-character rejection, formula flagging, preview before import | – |
| T11 | Secret left on the clipboard | History exclusion hint, verified auto-clear, clear on lock/exit | Clipboard managers that ignore the hint; any same-user app can read the clipboard while the secret is on it |
| T12 | Secrets leak via logs, errors, panics, debug output | Redacted `Debug`, generic error messages, fixed panic message, no logging in security code (checked by `security-check.sh`) | – |
| T13 | Temporary / leftover files expose secrets | Only encrypted data is ever written; temp files are encrypted vault images, 0600, removed on failure and at start-up | Deleted CSV exports may survive on SSDs (user is warned) |
| T14 | Unattended unlocked computer | Inactivity auto-lock (cannot be disabled), lock on suspend / screen lock / minimise | Window contents visible until the timer fires |
| T15 | Same-user process reads the app's memory (`ptrace`, `/proc/pid/mem`) | `PR_SET_DUMPABLE=0`, core dumps disabled, secrets zeroized on lock | The webview process (separate, not hardened) briefly holds typed passwords and revealed values |

## Out of scope

| ID | Attacker | Why |
|----|----------|-----|
| O1 | Fully compromised operating system / root / admin | Can read any memory, install keyloggers, replace the app |
| O2 | Kernel-level malware | As above |
| O3 | Hardware keyloggers, cameras watching the screen | Physical attacks |
| O4 | Attacks on biometric sensors / secure hardware | No biometric unlock on Linux or (yet) Windows; platform responsibility elsewhere |
| O5 | User voluntarily discloses the master password or recovery key | Social engineering beyond UI warnings |
| O6 | Side channels (timing/power/EM) beyond constant-time comparisons in our code | Requires lab access |

"Out of scope" does not mean "safe": these are documented limits, see
[known-limitations.md](known-limitations.md).

## Security properties

* **Confidentiality** – without the master password or recovery key the vault file reveals
  nothing but its approximate size class (4 KiB padding).
* **Integrity** – any modification of any byte is detected before anything is decrypted or parsed.
* **Authentication** – only a correct password or recovery key unwraps the DEK.
* **Availability** – interrupted writes never destroy the last valid vault; damaged files can be
  rolled back to the previous generation or restored from a backup.
* **Least privilege** – the webview and the extension get only the narrow operations they need.
* **Secret minimisation** – secrets live in the Rust core, for the shortest practical time, and
  reach the UI only on explicit request.
