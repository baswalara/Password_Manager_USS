# IPC Command Reference

The webview can call **only** these 39 commands (plus `event.listen`/`unlisten`). Each is
generated as an `allow-<command>` permission by `src-tauri/build.rs` and granted in
`src-tauri/capabilities/main.json`; everything else – including every plugin command
(dialog, opener, filesystem, shell, HTTP…) – is denied by Tauri's access-control layer.
JavaScript argument names are camelCase versions of the Rust parameter names.

All inputs are typed: structs use `deny_unknown_fields`, enums are closed, strings are
validated by the core. Errors are `{ code, message, retryAfterMs?, field?, strength? }`.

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
| `copy_generated` | `value` | `{clearsInSecs}` | any | generator output via the secure clipboard path |
| `add_credential` | `input: CredentialInput` | `id` | unlocked | full validation |
| `update_credential` | `id, input` | – | unlocked | `null` password/notes/totp = keep |
| `delete_credential` | `id` | – | unlocked | |
| `open_credential_url` | `id` | – | unlocked | Rust re-checks http(s) and opens the system browser |
| `get_settings` / `update_settings` | `settings` | `SettingsDto` | unlocked | bounded ranges |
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
| `delete_imported_csv` | – | – | any | overwrite + delete the last imported CSV |
| `restore_previous_version` | – | – | damaged | |
| `start_over_damaged` | – | – | damaged | moves the damaged file aside |
| `bridge_info` | – | `BridgeInfo` | any | status for the settings page |
| `pending_bridge_requests` | – | `BridgeApprovalRequest[]` | any | |
| `respond_bridge_request` | `requestId, allow` | – | unlocked | user's approval decision |

## Events (Rust → UI)

| Event | Payload | Meaning |
|-------|---------|---------|
| `vault-locked` | `{reason: manual\|idle\|suspend\|screen_locked\|minimized\|browser\|exit}` | the UI must drop all vault state |
| `clipboard-cleared` | – | a copied secret was removed from the clipboard |
| `bridge-request` | `BridgeApprovalRequest` | show the approval dialog |
| `bridge-request-closed` | `requestId` | the request timed out / was answered |

## Browser bridge protocol

Extension → native host (browser native messaging, `u32` length + JSON, ≤ 16 KiB). The host starts
only if the browser names the pinned extension: Chrome-family browsers pass the caller origin
`chrome-extension://<id>/` as the first argument, Firefox passes the host-manifest path and the
add-on id (`aegis-vault@aegis-vault.local`). The browser enforces `allowed_origins` /
`allowed_extensions` in the host manifest as well; the host's own check is a second layer.
The extension's background worker keeps one short-lived connection per request (so a pending
approval survives the popup closing) and sends nothing but the messages below:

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
