# Security Architecture

## Components and trust boundaries

```
┌──────────────────── Desktop app process (Rust, non-dumpable / ACL-protected) ──────────────────┐
│                                                                                                 │
│  Tauri shell (apps/desktop/src-tauri)                                                           │
│   ├─ commands.rs     44 typed IPC commands (allow-listed in capabilities/main.json)              │
│   ├─ monitor.rs      auto-lock: idle · suspend · screen lock · minimise; bridge on/off            │
│   ├─ bridge_server   Unix socket / named pipe, same-user + peer-exe check, rate limit, approvals │
│   └─ platform.rs     hardening, clocks, screen lock (Windows calls in crates/winsys)            │
│                                                                                                 │
│  Security core (crates/)                                                                         │
│   core ── lock state machine, transactional mutations, re-keying, reports, bridge policy        │
│   auth ── throttle (fail-closed), device-unlock rules, recovery keys, policy, rollback witness    │
│   vault ─ format (versioned, authenticated, padded), validation, atomic storage                  │
│   crypto  Argon2id · HKDF-SHA256 · XChaCha20-Poly1305 · OS CSPRNG · mlock'd key pool             │
│   password · totp · backup/CSV · clipboard · biometric · ipc (DTOs, origins, bridge protocol)    │
│   winsys  audited Windows system calls (process ACL, owner-only pipe, clocks, input desktop)    │
└───────────────▲─────────────────────────────────────────────────▲───────────────────────────────┘
                │ Tauri IPC (AES-GCM, ACL-checked)                 │ Unix socket / named pipe (JSON line)
┌───────────────┴────────────────┐                ┌───────────────┴────────────────┐
│ Isolation hook (sandboxed      │                │ aegis-native-host (no secrets) │
│ iframe): allow-list, size cap  │                └───────────────▲────────────────┘
└───────────────▲────────────────┘                                │ Chrome native messaging
┌───────────────┴────────────────┐                ┌───────────────┴────────────────┐
│ Webview: React UI (untrusted)  │                │ Chrome extension (popup only)  │
│ CSP + Trusted Types, no plugins│                └────────────────────────────────┘
│ no secrets unless revealed     │
└────────────────────────────────┘
```

The Rust core is the **only trust anchor**. The UI and the extension are treated as untrusted
presentation layers: they can request high-level operations, never raw keys, files or commands.

## Key hierarchy

```
master password ──NFC──► Argon2id(salt₁, m=256 MiB, t=3, p=4) ──► master key
                                  ──HKDF-SHA256(salt=vault id, "aegis-vault/v1/kek/password")──► KEK_pw
recovery key (160-bit random) ──HKDF-SHA256(salt₂, "aegis-vault/v1/kek/recovery" ‖ vault id)──► KEK_rk

device key K (256-bit random, optional) ──protected by Windows Hello / FIDO2──► provider handle
          ──HKDF-SHA256(slot salt, "aegis-vault/v1/kek/device" ‖ vault id ‖ slot id)──► KEK_dev

DEK (256-bit random) ──wrap XChaCha20-Poly1305 under KEK_pw──► password slot
                     ──wrap XChaCha20-Poly1305 under KEK_rk──► recovery slot
                     ──wrap XChaCha20-Poly1305 under KEK_dev─► device slot(s), 0–4
DEK ──HKDF-SHA256(salt=vault id, "aegis-vault/v1/payload")──► payload key ──► encrypted payload
```

* The DEK never changes with ordinary edits, so saving is fast (no KDF), but it **is rotated**
  whenever the master password changes, the recovery key is regenerated, or the vault is
  recovered. Old passwords, old recovery keys and old file copies therefore cannot decrypt
  newer data (SR-017).
* The recovery key has 160 bits of entropy, so HKDF (not a slow KDF) is sufficient; so has the
  random device key K.
* Every re-key (password change, recovery, new recovery key) drops all device slots – the user
  sets device unlock up again with the new password.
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
| Content-Security-Policy | `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src ipc: http://ipc.localhost; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; worker-src 'none'; media-src 'none'; manifest-src 'none'` |
| Trusted Types | `require-trusted-types-for 'script'; trusted-types 'none'` – no policy may be created, so every raw HTML / script sink (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, script `src` strings, …) throws instead of parsing attacker-controlled markup (E2E-tested) |
| IPC isolation | Tauri isolation pattern: every call passes `apps/desktop/isolation/index.js` in a sandboxed iframe, which allows only the 44 command names with a plain-object argument below a size cap whose argument names and types match the command (`ARG_SHAPES`), and rewrites everything else to a command the ACL rejects; messages are then AES-GCM-encrypted with a per-launch key, and the core refuses unencrypted ones (E2E: oversized, unknown and unencrypted calls never reach the core). Scope: the hook filters malformed calls; it does **not** stop a compromised UI script or npm dependency from calling allow-listed commands with well-formed arguments – every security decision (lock state, re-authentication, approvals, validation) is made in Rust (BUG-037) |
| Capabilities | Only `core:event:allow-listen/unlisten` + the 44 app commands (`allow-*` generated by `tauri_build::AppManifest`). Dialog/opener plugins are *not* exposed to JavaScript. |
| Navigation | `on_navigation` allows only the app's own origin; `on_new_window` → deny; `on_download` → deny |
| DevTools | Disabled in release builds |
| Dev server URL | Debug builds load exactly `http://127.0.0.1:1420` (`devUrl`, `devCsp`, `is_app_url`) – not `localhost`, which can resolve to `[::1]` where another local process could listen (BUG-038). Debug builds still have devtools, so only the release build is deployed on shared machines |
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
   `$XDG_RUNTIME_DIR/aegis-vault/bridge.sock` after verifying the listener's uid (Linux), or to
   `\\.\pipe\aegis-vault-bridge-<user SID>` with identification-only impersonation after
   verifying that the pipe server is the `aegis-vault.exe` next to the host (Windows).
4. The desktop app verifies the peer (same user – kernel `SO_PEERCRED` on Linux, the pipe's
   owner-only ACL on Windows – and executable = its own sibling `aegis-native-host`),
   rate-limits, parses strictly, and – for anything that reveals data – asks the user in the
   desktop window (deny is default; 60 s timeout). Approval has two levels (BUG-026): a
   **site** approval ("Allow `https://site` to see its logins") covers listing and copying
   usernames; copying a **password or 2FA code** needs a separate approval for that login
   (`ensure_secret_approved`), and the audit event names site and login. The prompt does not
   steal focus (window shown + attention request) and "Allow" is disabled for 1 s after it
   appears and after the window regains focus (BUG-029). The peer-executable check is not a
   boundary against same-user malware (`LD_PRELOAD`, `ptrace`, DLL injection – BUG-040); the
   per-login approval is what limits such a caller.
5. Listing returns titles/usernames of credentials whose URL matches the origin **exactly**
   (host + port, IDNA-normalised; no sub-domain or look-alike matching).
6. Copy requests make the desktop app put the value on the OS clipboard itself. Passwords
   never travel through the socket, the native host or the extension.
7. The socket exists only while the vault is unlocked and the setting is enabled; approvals
   expire when the vault locks.

## Platform layer

| Concern | Linux | Windows (`crates/winsys`) | macOS |
|---------|-------|---------------------------|-------|
| Memory scraping by same-user processes | `PR_SET_DUMPABLE=0` | Protected process DACL: SYSTEM full, own user only `SYNCHRONIZE`, `PROCESS_QUERY_LIMITED_INFORMATION`, `PROCESS_TERMINATE` – no `PROCESS_VM_READ/WRITE/OPERATION`, `CREATE_THREAD`, `DUP_HANDLE` | `PT_DENY_ATTACH` (release builds) |
| Crash dumps | `RLIMIT_CORE=0` | `WerSetFlags(NOHEAP)`, no crash dialog | `RLIMIT_CORE=0` |
| DLL / code injection | – | `ProcessExtensionPointDisablePolicy`, `ProcessImageLoadPolicy` (no remote, no low-label images) | – |
| Suspend detection | `CLOCK_BOOTTIME` vs `CLOCK_MONOTONIC` | `GetTickCount64` vs `QueryUnbiasedInterruptTime` | `CLOCK_MONOTONIC` vs `mach_absolute_time` |
| Screen lock | logind `LockedHint` | input desktop is not `Default` (lock screen, secure desktop) | not detected |
| Bridge transport | Unix socket 0600 in 0700 runtime dir, `SO_PEERCRED`, `/proc/<pid>/exe` | named pipe, ACL = owner SID, `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE` + one idle instance always held, client/server process image checked both ways, `SECURITY_IDENTIFICATION`, 5 s request watchdog | not available |
| Vault directory | `~/.local/share/<id>` (0700/0600) | `%LOCALAPPDATA%\<id>\vault` (owner-only profile ACL, non-roaming) | `~/Library/Application Support/<id>` |

`unsafe` code is confined to `apps/desktop/src-tauri/src/platform.rs` (Linux/macOS),
`crates/native-host/src/main.rs` (Linux peer credentials), `crates/winsys/src/lib.rs`
(Windows) and `crates/crypto/src/locked.rs` (locked key pool); `scripts/security-check.sh` fails if it appears anywhere else, and lints the whole
workspace for the Windows target as well.

## Device (biometric / security-key) unlock (SR-013)

Biometric unlock is only meaningful if the OS releases a stored key *exclusively* after a
successful user check inside secure hardware. The original prototype "unlocked" after an
unverified WebAuthn call in the UI – a complete bypass (BUG-002). The design now is:

1. **Set-up** (vault unlocked, current master password re-entered and verified, throttled): the
   core creates a random 256-bit device key K and asks the provider to protect it. The provider
   returns an opaque handle; the core stores a **device slot** = { random id, kind, label,
   created, salt, handle, DEK wrapped under `HKDF(K, salt, label ‖ vault id ‖ slot id)` }, with
   kind/label/handle bound as AEAD associated data. K itself is never stored. At most 4 slots.
2. **Unlock**: the core checks, *before* asking the hardware, that (a) password throttling is not
   active, (b) the computer has not restarted since the last master-password unlock (boot time
   comparison), (c) the last master-password unlock was < 72 h ago and (d) there were fewer than
   3 consecutive device failures. Then the provider prompts, releases K, and the core unwraps the
   DEK. A rejected prompt or a wrong key counts as a device failure; the audit log records which device was used.
   Because the guard file that feeds checks (b) and (c) is not authenticated, the core repeats
   them after decrypting against the **authenticated** record in the payload
   (`VaultData.password_unlock`: last master-password / recovery unlock time + boot epoch,
   `aegis_auth::password_unlock_is_recent`) and drops the DEK if they fail (BUG-028). A vault
   from an older version has no record yet, so its first device unlock after the upgrade needs
   one master-password unlock.
3. **Revocation**: removing a slot in Settings (requires the current master password, throttled –
   BUG-031), or any re-key, deletes the slot(s).

| Provider | Platform | How K is protected | Status |
|----------|----------|--------------------|--------|
| `WindowsHelloProvider` | Windows | Hello key credential (RSA, TPM-backed); Hello signs a stored random challenge after face/fingerprint/PIN; `W = HKDF(signature, challenge)`; handle = credential name + challenge + `XChaCha20-Poly1305(W, K)` (relies on deterministic PKCS#1 v1.5 signatures) | Compile-checked, **not run on Windows hardware** |
| `Fido2Provider` (feature `fido2`) | Linux / macOS | Non-resident ES256 credential with CTAP2 `hmac-secret`, user verification required (PIN or on-key fingerprint); `W = HKDF(hmac-secret output, salt)`; handle = credential id + salt + `XChaCha20-Poly1305(W, K)`. PIN asked by the desktop window (`device-pin-request` → `respond_device_pin`, 60 s, one at a time) | Compile/link-checked, **never tested with a real security key** |
| `SimulatedProvider` | debug builds with `AEGIS_SIMULATED_BIOMETRIC=1` | Software stand-in for the E2E suite; never selected by release builds | Tested (unit + 6 E2E checks) |
| `UnavailableProvider` | Linux default build, macOS | Never releases a key; explains why | Tested |

Linux has fingerprint verification (fprintd) but no hardware-bound key release; keeping K in the
login keyring would let any program of the user read it without a fingerprint, so the default
Linux build offers no biometric unlock. A FIDO2 security key provides real hardware key release
and is offered as an opt-in build (`--features fido2`).

## Rollback witness (SR-027)

Each vault carries an authenticated generation counter. The unlock guard (next to the vault)
remembers the newest generation seen, but an attacker or sync tool that restores an old copy of
the **whole folder** rolls that record back too. A second record – the *rollback witness*
(`vault id`, `generation`) – is therefore kept outside the vault directory, in the app's config
directory (`~/.config/<id>/rollback-witness.json`, Windows `%APPDATA%\<id>`; on macOS a sibling
file). Either record being newer than the opened vault reports a rollback. The vault payload
also records (authenticated) that a witness should exist (`VaultData.witness_expected`), so
deleting or damaging the witness is itself reported once as a rollback (BUG-032). It detects; it
cannot prevent a same-user attacker who rewrites both.

**Throttle fail-closed.** The unlock guard's failed-attempt counter is mirrored in the witness
file, and at start the larger of the two counts wins (`GenerationWitness::note_failures`,
`UnlockGuard::raise_failures`). A missing or corrupt counter counts as
`TAMPER_PENALTY_FAILURES` = 11 failures, i.e. the **maximum** delay (15 min), so deleting or
resetting the guard file can never shorten a wait (BUG-027). Rewriting both files remains
possible for a same-user attacker (see [known-limitations.md](known-limitations.md)).

## Supply chain and releases (SR-030)

| Control | Where |
|---------|-------|
| `cargo audit --deny warnings` (3 justified exceptions in `.cargo/audit.toml`), `npm audit` for app and extension | security gate |
| `cargo deny`: only permissive licences (+ MPL-2.0), only crates.io, no wildcard versions – found the AGPL `eff-wordlist` crate (BUG-021) | `deny.toml`, security gate |
| npm `ignore-scripts=true` – dependency install scripts never run | `apps/*/.npmrc`, checked by the gate |
| Isolation hook between all UI code (incl. npm dependencies) and the core | see *Webview hardening* |
| Coverage-guided fuzzing (`cargo-fuzz`, libFuzzer) of the vault parser, CSV import, TOTP URIs, bridge messages and IPC input – ≈ 122 M executions, no crash | `tests/fuzz/`, `scripts/run-fuzz.sh` |
| Release profile with overflow checks; PIE, full RELRO, NX verified on the built binaries | `Cargo.toml`, security gate |
| CycloneDX SBOMs (Rust app, native host, npm), `SHA256SUMS` signed with an OpenSSH Ed25519 key (`ssh-keygen -Y sign`, namespace `file`); public key in `release-signing/allowed_signers`, fingerprint in the README; the release script verifies its own output | `scripts/make-release.sh` |

## Memory hygiene

* Keys (`SecretKey`: DEK, KEKs, device keys) live in a page-aligned **locked pool**
  (`crates/crypto/src/locked.rs`): `mlock` / `VirtualLock` keeps it out of swap and the
  hibernation file, `MADV_DONTDUMP` out of core dumps; slots are zeroized when a key is dropped.
  If the memory-lock limit refuses, keys fall back to zeroizing heap memory and Settings shows
  "not available".
* `SecretString`, `Zeroizing` buffers for plaintext, decrypted payloads, normalised passwords
  and decoded TOTP seeds (zeroized, but ordinary heap memory – not locked).
* The decrypted `VaultData` and every `Credential` implement `ZeroizeOnDrop`.
* `PR_SET_DUMPABLE=0` stops `ptrace`/`/proc/pid/mem` access by other non-root processes; on
  Windows the protected process DACL stops `ReadProcessMemory` by other non-elevated processes.
* Limitations (JS strings, serde intermediates, swap) are listed in
  [known-limitations.md](known-limitations.md).
