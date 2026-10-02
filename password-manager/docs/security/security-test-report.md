# Security Test Report

Date: 2 October 2026 · Platform: Ubuntu 26.04 (Wayland/GNOME), Dell Latitude 7480
(i7-7600U, 14 GiB) · Rust 1.99 · Node 24 · Tauri 2.12 · WebKitGTK 2.52.

## Summary

| Suite | Command | Result |
|-------|---------|--------|
| Rust unit tests (11 crates) | `cargo test --workspace` | **102 passed** (Linux) |
| Integration tests (user flows) | `cargo test -p aegis-tests --test integration` | **6 passed** |
| Adversarial security tests | `cargo test -p aegis-tests --test security` | **43 passed** |
| Property-based fuzzing (8 parsers × 2 000 cases) | part of the security suite | **passed, 1 crash found & fixed (BUG-008)** |
| WebDriver E2E – UI (real app) | `scripts/run-e2e.sh` | **17/17 passed** |
| WebDriver E2E – browser bridge (real app + native host) | `scripts/run-e2e.sh` | **17/17 passed** |
| Formatting | `cargo fmt --all --check` | clean |
| Lints | `cargo clippy --workspace --all-targets -- -D warnings` | 0 warnings |
| Windows build check | `cargo clippy --target x86_64-pc-windows-msvc --workspace --all-targets -- -D warnings` | 0 warnings (compile only; Windows tests pending on Windows hardware) |
| Rust dependency advisories | `cargo audit --deny warnings` (570 crates) | 0 vulnerabilities; 2 accepted warnings (below) |
| npm advisories (app + extension) | `npm audit` | 0 vulnerabilities |
| TypeScript strict + ESLint (incl. security rules) | `npm run typecheck && npm run lint` | 0 errors, 0 warnings |
| Secret scan, unsafe-code scan, no-logging scan | `scripts/security-check.sh` | clean |

Everything above runs with one command: **`scripts/security-check.sh`** (plus
`scripts/run-e2e.sh` for the end-to-end suites).

## Adversarial test inventory (`tests/security/`)

| Area | Tests | What is attacked |
|------|-------|------------------|
| File attacks (T1–T3, T5, T9, T13) | 13 | plaintext scan of every file; **every single byte flipped**; KDF downgrade & DoS headers (6 variants, each rejected in < 1 s); in-range parameter substitution; key-slot transplant between vaults; truncation/extension/foreign files; interrupted saves (fail points + simulated crash); damaged-vault recovery; quarantine; rollback detection; backup tampering, wrong password, restore onto a fresh machine, export into the vault folder; temp-file hygiene |
| Lock & throttle (T4, T10) | 7 | 18 operations while locked; brute force incl. correct password during lockout; restart persistence; deleting the counter; failed-attempt reporting; **12 parallel unlock threads** (only 3 reach the KDF); settings bounds |
| Keys & recovery | 7 | unique salts/ids; weak/mismatched master passwords; DEK rotation (old password, old DEK and old previous-generation file all fail); recovery flow + key rotation; typo detection without consuming attempts; regenerated key invalidates the old; Unicode NFC equivalence |
| Input validation (T6, T10, T12) | 5 | 13 hostile field payloads (control chars, bidi override, zero-width, `javascript:`/`file:` URLs, credentials in URLs, oversize, bad TOTP, tag flooding); id path-traversal; 10 MiB password rejected without KDF; secrets in errors/Debug; hostile CSV end-to-end |
| Bridge access (T7, T8) | 3 | disabled by default; look-alike origins (`paypal.com.evil.example`, `evil.example/paypal.com`, Cyrillic `pаypal.com`, sub-domain, port); approval required; cross-site id; lock revokes approvals; disabling revokes access |
| Fuzzing (T5, T10) | 8 | vault parser (random + magic-prefixed), CSV (random + header), TOTP, bridge messages, origins, recovery keys |

## Platform coverage

| Platform | Evidence |
|----------|----------|
| Linux (Ubuntu 26.04) | Everything in this report |
| Windows 10/11 | `scripts/security-check.sh` step *Windows build check*: whole workspace compiles and passes `clippy -D warnings` for `x86_64-pc-windows-msvc`. Windows-only tests in `crates/winsys` (`current_user_has_a_sid`, `own_image_path_is_found`, `clocks_are_consistent`, `owner_only_pipe_roundtrip_and_peer_identification` – incl. second first-instance bind refused) plus the full suite run with `cargo test --workspace` on Windows – **pending: not yet executed on Windows hardware** |
| macOS | Not built or tested |

## End-to-end evidence (real application)

The WebDriver suites drive the **actual desktop binary** (real Rust core, IPC, CSP and
capability configuration) against a throw-away vault directory. Screenshots of every step
are written to `tests/e2e/screenshots/` (selected ones in `docs/screenshots/`).

UI suite (17): welcome · weak master password rejected by the core · create vault + recovery
key confirmation · dialog keeps the focused field while the app re-renders · add login with TOTP (URL normalised, password not displayed) · reveal
auto-hides + copy through the core · **stored XSS payload rendered as inert text**
(`<img onerror>` title; no element created, no script run) · reused/weak detection ·
generator · settings · **webview denied `dialog.open`, `opener.open_url`, `fs.read_text_file`**
· **CSP blocks an injected inline script** · manual lock wipes the UI · throttling after 3
wrong passwords · failed-attempt warning after unlock · recovery with key rotation · **vault directory contains only the vault's own files (0700/0600), no webview data**.

Bridge suite (17): bridge off by default (no socket) · socket mode 0600 · PING/STATUS through
the real native host · approval prompt shows the exact origin · matches contain no secrets ·
copy performed by the desktop (secret never in any response) · password verified on the OS
clipboard · **look-alike `https://github.com.evil.example` denied** · cross-site id refused ·
unknown command, http origin, foreign extension id and oversized frame rejected · **a script
connecting to the socket directly is denied (peer-executable check)** · LOCK from the
extension · socket removed while locked · nothing reachable while locked.

## Manual / platform checks

| Check | Result |
|-------|--------|
| Clipboard on the real desktop (GNOME Wayland): copy → value present; after 10 s → **empty**; copy then lock → **empty immediately** | Pass |
| Data directory permissions: `drwx------` (0700); files `0600` | Pass |
| Process hardening: `PR_GET_DUMPABLE` = 0 (shown as "Memory protection: active" in Settings) | Pass |
| Single instance: a second launch on the same vault shows "already running" | Pass (unit test `second_instance_lock_fails`) |
| Release build cannot be driven by WebDriver even with `TAURI_WEBVIEW_AUTOMATION=true` (session refused) | Pass |
| Release `.deb` contents: `/usr/bin/aegis-vault` + sibling `/usr/bin/aegis-native-host`, icons, desktop entry (4.6 MiB) | Pass |
| Argon2id benchmark (release build) | 774 ms median at 256 MiB / 3 / 4 |
| `strings vault.enc` shows no titles, usernames, URLs, passwords, notes or TOTP seeds | Pass (automated in `stolen_files_reveal_no_plaintext`) |

## Accepted dependency advisories

| Advisory | Crate | Why accepted |
|----------|-------|--------------|
| RUSTSEC-2024-0370 (unmaintained) | `proc-macro-error 1.0.4` | Compile-time macro only; arrives via Tauri's Linux GTK 0.18 stack (`tauri → muda → gtk → glib-macros`). No runtime code. |
| RUSTSEC-2024-0429 (unsound) | `glib 0.18.5` | Unsound `VariantStrIter` iterator; Aegis Vault never uses glib or that API. Same transitive path. Will disappear when Tauri moves to newer gtk-rs. |

Both are listed with justifications in `.cargo/audit.toml`; any *new* advisory fails the gate.

## Defects found by testing

See [bug-register.md](bug-register.md): 15 entries, including 2 critical authentication
bypasses in the original prototype, a fuzzer-found crash (BUG-008), a parser strictness gap
(BUG-007) and a visual-spoofing issue (BUG-009) – all fixed with regression tests.
