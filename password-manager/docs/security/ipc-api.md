# IPC Command Reference

The webview can call **only** these 44 commands (plus `event.listen`/`unlisten`). Each is
generated as an `allow-<command>` permission by `src-tauri/build.rs` and granted in
`src-tauri/capabilities/main.json`; everything else – including every plugin command
(dialog, opener, filesystem, shell, HTTP…) – is denied by Tauri's access-control layer.

Calls first pass the **isolation hook** (`apps/desktop/isolation/index.js`, Tauri isolation
pattern): a sandboxed iframe that accepts only the same 44 command names with a plain-object
argument below a size cap, then encrypts the message (AES-GCM, per-launch key) for the core.
The core rejects unencrypted messages, so a malicious script in the main UI cannot bypass the
hook. The three lists (build.rs, capabilities, hook) must be identical –
`scripts/security-check.sh` fails otherwise. Adding a command means: typed Rust signature,
entry in all three lists, and a test.
JavaScript argument names are camelCase versions of the Rust parameter names.

All inputs are typed: structs use `deny_unknown_fields`, enums are closed, strings are
validated by the core. Errors are `{ code, message, retryAfterMs?, field?, strength? }`, where
`code` is one of `locked`, `no_vault`, `vault_exists`, `wrong_password`, `rate_limited`,
`tampered`, `damaged`, `unsupported`, `invalid_input`, `weak_password`, `mismatch`,
`not_found`, `busy`, `io`, `cancelled`, `recovery_key_invalid`, `limit_reached`,
`not_supported`, `password_required` (the change weakens protection – repeat with the current
master password) or `internal`.

The isolation hook also checks each command's argument **names and types** (`ARG_SHAPES`), so a
malformed call is dropped before it reaches the core. This is defence in depth only: a
compromised UI script can still call every allow-listed command with well-formed arguments, and
every security decision is made in Rust.

| Command | Arguments | Returns | Locked? | Notes |
|---------|-----------|---------|---------|-------|
| `app_status` | – | `AppStatus` | any | state, throttle delay, biometric availability |
| `create_vault` | `password, confirm` | `{recoveryKey}` | no vault | policy enforced in core; runs off the UI thread |
| `unlock` | `password` | `UnlockResult` | locked | throttled before Argon2id; serialised |
| `recover` | `recoveryKey, newPassword, confirm` | `{recoveryKey}` | locked | rotates DEK, issues new recovery key |
| `lock_vault` | – | – | any | wipes session, clipboard, approvals |
| `touch` | – | – | unlocked | activity heartbeat for auto-lock |
| `list_credentials` | – | `CredentialSummary[]` | unlocked | **no secrets** |
| `get_credential` | `id` | `CredentialDetail` | unlocked | **no secrets** |
| `reveal_secret` | `id, field: password\|notes\|totp` | `{value, expiresInSecs?}` | unlocked | explicit user action only |
| `copy_secret` | `id, field: username\|password\|totp` | `{clearsInSecs}` | unlocked | value never returned to the UI |
| `copy_generated` | `value` | `{clearsInSecs}` | unlocked | generator output via the secure clipboard path (BUG-039) |
| `add_credential` | `input: CredentialInput` | `id` | unlocked | full validation |
| `update_credential` | `id, input` | – | unlocked | `null` password/notes/totp = keep |
| `delete_credential` | `id` | – | unlocked | |
| `open_credential_url` | `id` | – | unlocked | Rust re-checks http(s) and opens the system browser |
| `get_settings` / `update_settings` | – / `settings, currentPassword: string \| null` | `SettingsDto` | unlocked | bounded ranges; a change that weakens protection (enable browser access, longer auto-lock, turn off lock-with-screen or lock-on-minimise) fails with `password_required` unless `currentPassword` is given and verified (throttled) |
| `security_report` | – | `SecurityReport` | unlocked | weak / reused / old / empty |
| `security_events` | – | `EventDto[]` | unlocked | non-secret audit log |
| `generate_password` | `policy` | `GeneratedDto` | any | OS CSPRNG |
| `generate_passphrase` | `policy` | `GeneratedDto` | any | EFF large wordlist |
| `check_strength` | `password, context[]` | `StrengthDto` | any | zxcvbn, input capped |
| `change_master_password` | `current, newPassword, confirm` | `{recoveryKey}` | unlocked | verifies current; rotates DEK |
| `regenerate_recovery_key` | `current` | `{recoveryKey}` | unlocked | rotates DEK |
| `copy_recovery_key` | – | `{clearsInSecs}` | after issue | only until acknowledged |
| `acknowledge_recovery_key` | – | – | any | forgets the pending key |
| `export_backup` | – | `bool` | unlocked | **Rust** opens the save dialog |
| `select_backup_file` | – | `fileName \| null` | any | **Rust** opens the file dialog; path kept in Rust |
| `restore_backup` | `password` | `UnlockResult` | no usable vault | verifies fully before writing |
| `merge_backup` | `password` | `ImportOutcome` | unlocked | skips duplicates |
| `select_csv_file` | – | `ImportPreview \| null` | unlocked | parse + preview (no passwords) |
| `import_csv_commit` / `import_csv_cancel` | – | `ImportOutcome` / – | unlocked | |
| `delete_imported_csv` | – | – | unlocked | overwrite + delete the last imported CSV; opened without following links and verified to be the same file; path forgotten on lock |
| `restore_previous_version` | – | – | damaged | refused (`vault_exists`) while the current vault is present and parses |
| `start_over_damaged` | – | – | damaged | moves the damaged file aside |
| `bridge_info` | – | `BridgeInfo` | any | status for the settings page |
| `pending_bridge_requests` | – | `BridgeApprovalRequest[]` | any | |
| `respond_bridge_request` | `requestId, allow` | – | unlocked | user's approval decision |
| `device_unlock_info` | – | `{slots: DeviceSlotDto[], passwordRequiredReason?}` | any | non-secret header data only; says why the master password is required (restart / 72 h / 3 failures) |
| `add_device_unlock` | `label` (≤ 64 chars), `currentPassword` | `DeviceSlotDto` | unlocked | verifies the current master password (throttled); provider shows its own face / fingerprint / PIN prompt; ≤ 4 slots |
| `remove_device_unlock` | `id, currentPassword` | – | unlocked | async; verifies the current master password (throttled); master password keeps working |
| `unlock_with_device` | `id` | `UnlockResult` | locked | refused after restart, after 72 h, after 3 device failures, and while throttled |
| `respond_device_pin` | `requestId, pin: string \| null` (≤ 255 bytes) | `bool` | any | answers a pending FIDO2 PIN request; `null` cancels; only the current request id is accepted |

## Events (Rust → UI)

| Event | Payload | Meaning |
|-------|---------|---------|
| `vault-locked` | `{reason: manual\|idle\|suspend\|screen_locked\|minimized\|browser\|exit}` | the UI must drop all vault state |
| `clipboard-cleared` | – | a copied secret was removed from the clipboard |
| `bridge-request` | `BridgeApprovalRequest` | show the approval dialog |
| `bridge-request-closed` | `requestId` | the request timed out / was answered |
| `device-pin-request` | `{requestId, retry, attemptsLeft?}` | a security key needs its PIN (FIDO2 builds only; 60 s timeout) |

## Browser bridge protocol

Extension → native host (Chrome native messaging, `u32` length + JSON, ≤ 16 KiB):

```json
{"type":"PING"} | {"type":"STATUS"} | {"type":"LOCK"}
{"type":"LIST_MATCHES","origin":"https://github.com"}
{"type":"COPY_FIELD","origin":"https://github.com","id":"<32 hex>","field":"username|password|totp"}
```

Native host → desktop (Linux: Unix socket `$XDG_RUNTIME_DIR/aegis-vault/bridge.sock`; Windows:
named pipe `\\.\pipe\aegis-vault-bridge-<user SID>`; one line): `{"v":1,"request":{…same…}}`.
Responses: `{"status":"ok","result":{"kind":"pong|status|matches|copied|locked",…}}` or
`{"status":"error","code":"locked|disabled|denied|not_found|invalid|rate_limited|unavailable|internal","message":"…"}`.
No response type contains a password, note or TOTP seed.

Approval is two-level (BUG-026), held in the core and revoked when the vault locks:

| Request | Approval needed |
|---------|-----------------|
| `LIST_MATCHES` | **site** approval for the origin ("Allow `https://site` to see its logins") |
| `COPY_FIELD` with `field: username` | site approval |
| `COPY_FIELD` with `field: password` or `totp` | a separate **per-login** approval naming the site and the login (`ensure_secret_approved` in `bridge_server.rs`); a site approval alone never releases a password or 2FA code |

The approval prompt does not take focus (the window requests attention instead) and its
"Allow" button is disabled for 1 s after it appears and after the window regains focus
(BUG-029). The audit event for a per-login approval names both the site and the login.
