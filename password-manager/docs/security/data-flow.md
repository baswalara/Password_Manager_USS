# Data Flows

## Create vault

```
UI: password + confirmation ──IPC create_vault──► core
core: policy check (≥12 chars, zxcvbn ≥3) → NFC → random DEK, vault id, salts, recovery key
      → Argon2id → KEK_pw → wrap DEK (password slot) ; HKDF(recovery key) → wrap DEK (recovery slot)
      → encrypt empty payload → atomic write vault.enc (0600) → session = Unlocked
core ──recovery key (once)──► UI  → user saves it, re-types last group → acknowledge (forgotten)
```

## Unlock

```
UI: password ──IPC unlock──► core
core: throttle check (before any work) → read + strictly parse vault.enc (KDF params range-checked)
      → Argon2id → unwrap DEK (fails ⇒ record failure, exponential delay)
      → decrypt payload with header as AAD (fails ⇒ "tampered", no data shown)
      → validate payload → session = Unlocked → report failed attempts / rollback
```

## View & copy a password

```
UI ──list_credentials──► core ──► titles, usernames, hosts, strength scores (no secrets)
UI ──copy_secret(id, "password")──► core ──► OS clipboard (history-excluded) ──► timer
                                         └──► UI receives only { clearsInSecs }
timer expires → core compares clipboard hash → clears only if unchanged → event "clipboard-cleared"
UI ──reveal_secret(id, "password")──► core ──► value shown for 20 s, then dropped from UI state
```

## Save a change

```
UI ──add/update/delete──► core: validate fields → apply to a copy of the data
   → encrypt with DEK (fresh nonce, header as AAD, padded) → write temp file → fsync → rename
   → fsync dir → keep previous generation → swap the copy into memory
```

## Auto-lock

```
monitor thread (1 s): idle ≥ timeout? | suspend detected? | screen locked? | minimised?
   → core.lock(): drop & zeroize DEK + data + approvals → clear our clipboard
   → stop bridge socket → event "vault-locked" → UI unmounts the vault view
```

## Browser extension

```
Popup (user click) → tab origin from chrome.tabs (https only)
  → sendNativeMessage {type: LIST_MATCHES, origin}
  → aegis-native-host: caller-origin check, size cap, strict parse
  → Unix socket (uid-checked) / named pipe (owner-only ACL, server exe checked)
  → desktop: peer exe check, rate limit, strict parse
  → first time for this origin since unlock: approval dialog in the desktop app (deny default)
  → exact-origin matches → [{id, title, username, has_totp}] → popup
Popup "Copy password" → {type: COPY_FIELD, origin, id, field}
  → desktop re-checks approval + exact origin match → writes OS clipboard itself
  → popup gets {kind: copied, clears_in_secs}
```

## Backup / restore

```
Export: core reads the current encrypted vault.enc → user picks a path (native dialog, opened by Rust)
        → refuses the vault's own folder → atomic write 0600
Restore (no usable vault): Rust file dialog → strict parse → password → full authentication
        → damaged vault moved aside (never deleted) → write as vault.enc → Unlocked
Merge (unlocked): authenticate the backup → add entries that are not duplicates → save
```

## CSV import

```
Rust file dialog → read ≤ 5 MiB → CSV parser (≤ 5000 rows) → sanitise & validate → preview
   (no passwords) → user confirms → entries saved encrypted → UI offers to overwrite + delete the
   plaintext CSV file
```
