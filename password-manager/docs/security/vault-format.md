# Vault File Format (version 1)

Implementation: `crates/vault/src/format.rs`. Location: the OS application-data directory
(`~/.local/share/in.ac.iiitd.aegisvault/` on Linux, directory mode `0700`, files `0600`;
`%LOCALAPPDATA%\in.ac.iiitd.aegisvault\vault\` on Windows, protected by the owner-only profile ACL).

## Files in the data directory

| File | Content |
|------|---------|
| `vault.enc` | The encrypted vault (format below) |
| `vault.prev.enc` | Previous valid generation (same format, same key) for crash/corruption recovery |
| `unlock-guard.json` | Non-secret throttle state: failure count, lockout time, last seen generation |
| `instance.lock` | Empty file used for the single-instance lock |
| `vault.damaged-<time>.enc` | A damaged vault moved aside by "Start a new vault" (never deleted automatically) |

## Container layout

```
offset   size  field
0        8     magic "AEGISVLT"
8        2     format version, u16 little-endian = 1
10       4     header length H, u32 LE, 1 ≤ H ≤ 16 384
14       H     header: UTF-8 JSON, strict schema (unknown fields rejected)
14+H     4     payload length P, u32 LE, 16 ≤ P ≤ 64 MiB
18+H     P     payload: XChaCha20-Poly1305 ciphertext ‖ 16-byte tag
```

The file length must equal `18 + H + P` exactly. Anything else is rejected before any
cryptographic work.

## Header

```json
{
  "vault_id": "32 lowercase hex chars (128-bit random)",
  "generation": 42,
  "cipher": "xchacha20poly1305",
  "kdf": {
    "algorithm": "argon2id-v19",
    "m_cost_kib": 262144, "t_cost": 3, "p_cost": 4,
    "salt": "base64(32 random bytes)"
  },
  "password_slot": { "nonce": "base64(24 bytes)", "wrapped_key": "base64(48 bytes)" },
  "recovery_slot": { "salt": "base64(32 bytes)", "nonce": "base64(24 bytes)", "wrapped_key": "base64(48 bytes)" },
  "payload_nonce": "base64(24 bytes)",
  "device_slots": [            // optional, omitted when empty; at most 4
    { "id": "32 lowercase hex chars (128-bit random)", "kind": "windows-hello | fido2",
      "label": "1–64 chars, no control / spoofing characters", "created_at": 1790000000,
      "handle": "base64(1–2048 bytes, provider-specific, not secret on its own)",
      "salt": "base64(32 bytes)", "nonce": "base64(24 bytes)", "wrapped_key": "base64(48 bytes)" }
  ]
}
```

Validation on load: exact identifiers (`cipher`, `algorithm`), KDF parameters within
19 MiB–1 GiB, 2–16 passes, 1–8 lanes, memory ≥ 8 KiB × lanes, memory × passes ≤ 4 GiB;
canonical base64 of exact lengths; 32-hex vault id; device slots: ≤ 4, unique ids, kind
`[a-z0-9-]{1,32}`, label 1–64 characters without control or visual-spoofing characters, handle
1–2048 bytes. Unknown versions or algorithms are
refused ("created by an unsupported version"), never silently loaded.

## Keys and associated data

| Item | Key | Associated data |
|------|-----|-----------------|
| Password slot (wraps DEK) | `HKDF-SHA256(Argon2id(password, salt), salt=vault_id, info="aegis-vault/v1/kek/password")` | `"aegis-vault/v1/slot/password\0" ‖ vault_id ‖ m‖t‖p (LE u32) ‖ salt` |
| Recovery slot (wraps DEK) | `HKDF-SHA256(recovery_key, salt=recovery salt, info="aegis-vault/v1/kek/recovery" ‖ vault_id)` | `"aegis-vault/v1/slot/recovery\0" ‖ vault_id ‖ recovery salt` |
| Device slot (wraps DEK, optional) | `HKDF-SHA256(K, salt=slot salt, info="aegis-vault/v1/kek/device" ‖ vault_id ‖ slot id)`, where K is a random 256-bit key released only by the provider (Windows Hello / FIDO2) from `handle` after its own user verification | `"aegis-vault/v1/slot/device\0" ‖ vault_id ‖ slot id ‖ for each of kind, label, salt, handle: len (LE u32) ‖ bytes` |
| Payload | `HKDF-SHA256(DEK, salt=vault_id, info="aegis-vault/v1/payload")` | bytes `[0, 14+H)` – magic, version, header length and the exact header |

Consequences: changing *any* header byte breaks payload authentication; slots cannot be
transplanted between vaults or purposes; KDF parameters cannot be altered without breaking
the password slot; a device slot's kind, label or handle cannot be swapped; a fresh payload
nonce is generated on every save. Every DEK rotation drops all device slots.

## Payload plaintext

```
u32 LE  JSON length L
L       JSON (VaultData, strict schema)
...     zero bytes up to the next multiple of 4096
```

`VaultData` = `{ schema: 1, credentials: [...], settings: {...}, events: [...] }`, where each
credential holds `id, title, username, password, url, notes, tags, totp, favorite,
created_at, updated_at, password_changed_at, password_history[≤5]`. After decryption the
payload is validated again (ids unique and well-formed, all field limits, settings ranges).
Padding bytes must be zero.

## Write protocol

1. Encode + encrypt the complete new vault in memory (generation + 1).
2. If the current `vault.enc` parses, copy it atomically to `vault.prev.enc`.
3. Create `.aegis-vault.enc.<random>.tmp` with `O_CREAT|O_EXCL`, mode `0600`; write; `fsync`.
4. `rename()` over `vault.enc`; `fsync` the directory.
5. On any error the temp file is removed; on start-up stale `.aegis-*.tmp` files are deleted.

When the DEK is rotated (master-password change, recovery, new recovery key) the previous
generation file is rewritten with the new vault, so the old password cannot open it.

## Backups

An encrypted backup (`*.aegisbackup`) is a byte-for-byte copy of `vault.enc`. It is opened
with the master password (or recovery key) that was valid when it was exported.
