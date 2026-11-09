# Threat Model

Aegis Vault is a local-first password manager: one encrypted vault file per user, a Rust
security core, a React UI in a Tauri webview, and an optional Chrome extension that talks to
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
| A13 | Device unlock slots (optional) | Vault header: DEK wrapped under a key that only Windows Hello (TPM) or a FIDO2 security key can release; the provider handle is useless without that hardware |
| A14 | Release artefacts | `.deb` / installer, `SHA256SUMS` signed with the team's Ed25519 release key (private key never in the repository) |

## Attackers in scope and mitigations

| ID | Attacker / event | Main mitigations | Residual risk |
|----|------------------|------------------|---------------|
| T1 | Steals `vault.enc` (laptop theft, cloud-synced folder, malware exfiltration) | Argon2id (256 MiB, 3 passes) per guess; XChaCha20-Poly1305; random salts; no plaintext metadata; size padding | Offline guessing of a *weak* master password – mitigated by the enforced strength policy |
| T2 | Steals an encrypted backup | Backup is the same authenticated format; key rotation makes old backups useless for new data | Old backup + old password reveals data *as of the backup* |
| T3 | Modifies `vault.enc` (bit flips, header edits, KDF downgrade, slot swapping, rollback) | Header bound as AEAD associated data; slots (password, recovery, device) bound to vault id / purpose / KDF params / slot metadata; range checks; exact length; generation counter checked against the guard **and** a rollback witness outside the vault directory | Rollback is detected and reported, not prevented (an attacker who can write to both the vault folder and the config folder can restore both) |
| T4 | Guesses the master password through the app (walk-up attacker, script driving the UI) | Core-side exponential throttle checked before the KDF, persisted, serialised, fail-closed; Argon2id cost; failed-attempt alert | An attacker who can copy the file goes offline (T1) |
| T5 | Supplies malformed vault / backup files | Bounded, strict parser; parameters validated before allocation; fuzzing | – |
| T6 | Exploits the UI / IPC (XSS in the webview, malicious JS calling commands) | Strict CSP; Trusted Types (raw HTML sinks throw); React text rendering only (no `innerHTML`, enforced by lint); capability allow-list; Tauri isolation hook re-checks every call; no plugin or filesystem access; DTO validation; no secrets in list/detail data; dialogs opened by Rust; npm install scripts disabled | A full webview compromise could call the *allowed* commands while the vault is unlocked (e.g. reveal) – but cannot read files, run programs, open URLs or bypass the lock |
| T7 | Malicious web page attacks the extension | No content scripts, no `externally_connectable`, no host permissions; origin taken from the browser; exact origin matching; per-site approval in the desktop app | User approves a phishing site despite the full-origin warning |
| T8 | Another extension / local process abuses the native host or socket | `allowed_origins` = one pinned extension id; host checks caller origin; socket in `$XDG_RUNTIME_DIR` (0700), 0600, `SO_PEERCRED` same uid (Windows: pipe ACL = owner SID only, no remote clients, first-instance creation, mutual executable check); peer must be our native-host binary; rate limit; user approval | Same-user malware can still drive our own native host binary; it then hits the approval prompt |
| T9 | Crash / power loss during a save | Atomic write protocol + previous generation + stale-temp cleanup | – |
| T10 | Malicious / malformed browser CSV, hostile field content (control characters, bidi spoofing, formulas, `javascript:` URLs) | Bounded CSV parser, sanitising, scheme allow-list, spoofing-character rejection, formula flagging, preview before import | – |
| T11 | Secret left on the clipboard | History exclusion hint, verified auto-clear, clear on lock/exit | Clipboard managers that ignore the hint; any same-user app can read the clipboard while the secret is on it |
| T12 | Secrets leak via logs, errors, panics, debug output | Redacted `Debug`, generic error messages, fixed panic message, no logging in security code (checked by `security-check.sh`) | – |
| T13 | Temporary / leftover files expose secrets | Only encrypted data is ever written; temp files are encrypted vault images, 0600, removed on failure and at start-up | Deleted CSV exports may survive on SSDs (user is warned) |
| T14 | Unattended unlocked computer | Inactivity auto-lock (cannot be disabled; OS input idle time is used, so scripted UI "activity" cannot keep the vault open – BUG-023), lock on suspend / screen lock / minimise | Window contents visible until the timer fires; on desktops without an idle API we can query (e.g. KDE) only UI activity is measured |
| T15 | Same-user process reads the app's memory (`ptrace`, `/proc/pid/mem`) | `PR_SET_DUMPABLE=0` (Windows: protected process ACL), core dumps disabled, keys in an `mlock`ed / `MADV_DONTDUMP` pool, secrets zeroized on lock | The webview process (separate, not hardened) briefly holds typed passwords and revealed values; decrypted entries live in ordinary (swappable) heap memory |
| T16 | Abuses device unlock: someone with physical access tries the fingerprint/face of a sleeping user, copies the vault plus slot handle to another machine, or keeps the vault openable indefinitely without the password | Key released only by the platform's hardware after its own user check (Windows Hello/TPM; FIDO2 key + PIN/fingerprint); handle useless elsewhere; master password required after every restart, every 72 h and after 3 device failures; throttling also blocks device unlock; set-up needs the current master password; password change removes device slots | Coercion of the user's biometric while the 72 h window is open; providers not yet tested on real hardware |
| T17 | Supply chain: malicious or vulnerable dependency, tampered download | `cargo audit`/`npm audit` (zero advisories), `cargo deny` (licences, crates.io only), npm install scripts disabled, lock files, isolation hook between UI code and the core, fuzzing of parsers, CycloneDX SBOMs, signed `SHA256SUMS` with a published key fingerprint | A compromised dependency inside the Rust core itself; users who skip verification |

## Out of scope

| ID | Attacker | Why |
|----|----------|-----|
| O1 | Fully compromised operating system / root / admin | Can read any memory, install keyloggers, replace the app |
| O2 | Kernel-level malware | As above |
| O3 | Hardware keyloggers, cameras watching the screen | Physical attacks |
| O4 | Attacks on biometric sensors / secure hardware (fake fingerprints, TPM or security-key extraction) | Platform responsibility (Windows Hello, FIDO2 authenticator); our part is limiting *when* device unlock is allowed (T16) |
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
