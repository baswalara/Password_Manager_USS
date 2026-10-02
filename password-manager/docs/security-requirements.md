# Security Requirements & Traceability

Every requirement maps to a threat (see [threat-model.md](threat-model.md)), the control that
satisfies it, where it is implemented, and the automated test(s) that prove it.
Test names refer to `cargo test` (crate unit tests, `tests/security/*`, `tests/integration/*`)
and the WebDriver end-to-end suite (`tests/e2e/e2e.py`, prefixed **E2E:**).

## Requirements

| ID | Requirement |
|----|-------------|
| SR-001 | The master password shall never be stored, logged or sent anywhere. |
| SR-002 | The vault key shall be derived with a memory-hard KDF (Argon2id) whose parameters are bounded from below (downgrade) and above (denial of service) and validated *before* any work is done. |
| SR-003 | Each vault and each key slot shall use a unique random salt; every key, nonce and id shall come from the OS CSPRNG. |
| SR-004 | Vault contents shall be protected with authenticated encryption (XChaCha20-Poly1305). |
| SR-005 | Any modification of the vault file (header or payload) shall be detected and the vault shall not be opened. |
| SR-006 | The application shall enforce a strict locked state in the Rust core; locking shall wipe keys and decrypted data. |
| SR-007 | Clipboard secrets shall be copied by the core, excluded from clipboard history, and cleared automatically. |
| SR-008 | Repeated failed unlock attempts shall be throttled in the core, persistently and fail-closed. |
| SR-009 | Vault writes shall be atomic and crash-safe; the previous good version shall be retained. |
| SR-010 | The browser extension shall never store vault data or receive secrets. |
| SR-011 | Native-messaging / bridge commands shall be allow-listed, validated, authenticated and approved by the user per site. |
| SR-012 | Secrets shall not appear in logs, error messages, panic output or `Debug` formatting. |
| SR-013 | Biometric unlock shall only use hardware-backed key release and shall never store the master password; it must not be faked. |
| SR-014 | Malformed vault, backup, CSV, TOTP or IPC input shall never crash the app or grant access. |
| SR-015 | Vault metadata (format version, cipher, KDF parameters, salts, slots) shall be cryptographically bound to the ciphertext. |
| SR-016 | A 160-bit recovery key shall be shown exactly once, protected by a checksum against typos, and replaced after use. |
| SR-017 | Changing the master password or recovery key shall rotate the data-encryption key so old credentials cannot open new data. |
| SR-018 | The vault shall auto-lock on inactivity (cannot be disabled), on suspend, on screen lock and optionally on minimise, enforced by the core. |
| SR-019 | The master password shall meet a strength policy (≥ 12 characters, zxcvbn score ≥ 3), enforced by the core. |
| SR-020 | Backups shall be encrypted; restore shall verify a backup before it replaces anything and shall never overwrite a healthy vault. |
| SR-021 | Browser CSV import shall be bounded, sanitised, warn about plaintext exports and offer to delete the file. |
| SR-022 | Every stored field shall be validated (length, control characters, visual-spoofing characters, URL scheme, id format). |
| SR-023 | The webview shall run with least privilege: strict CSP, capability allow-list, no plugin access, no navigation, no file paths from the UI. |
| SR-024 | The UI shall receive secrets only on an explicit "reveal" action, and revealed values shall auto-hide. |
| SR-025 | The process shall resist memory scraping by other same-user processes and shall not write core dumps. |
| SR-026 | Vault files shall be private to the user (0700 directory, 0600 files) and only one instance may write them. |
| SR-027 | Replacing the vault with an older copy (rollback) shall be detected and reported. |
| SR-028 | Users shall be told about failed unlock attempts and shall have a non-secret security audit log. |
| SR-029 | The vault file size shall not reveal the number of stored entries. |
| SR-030 | Dependencies shall be vetted and free of known vulnerabilities (cargo audit, npm audit). |

## Traceability matrix

| ID | Threat | Control | Implementation | Evidence (tests) |
|----|--------|---------|----------------|------------------|
| SR-001 | T1, T12 | Password only fed to Argon2id, normalised in a zeroizing buffer, dropped after key derivation | `crates/core/src/lib.rs` (`unlock`, `create_vault`), `crates/auth/src/policy.rs` | `file_attacks::stolen_files_reveal_no_plaintext` (scans every file in the data dir for the master password), `input_validation::errors_and_debug_output_never_contain_secrets` |
| SR-002 | T1, T3, T5 | Argon2id v1.3, 256 MiB / 3 passes / 4 lanes; accepted range 19 MiB–1 GiB, 2–16 passes, 1–8 lanes, work cap | `crates/crypto/src/kdf.rs` | `kdf::weak_params_are_rejected`, `kdf::dos_params_are_rejected_before_allocation`, `file_attacks::kdf_parameter_downgrade_and_dos_are_rejected` (rejected in < 1 s, no allocation) |
| SR-003 | T1 | 32-byte salts, 128-bit vault id, 256-bit DEK, 192-bit nonces from `getrandom` | `crates/crypto/src/random.rs`, `crates/vault/src/format.rs` | `keys_and_recovery::salts_and_keys_are_unique_per_vault`, `random::below_is_roughly_uniform`, `aead::nonces_are_fresh` |
| SR-004 | T1, T2 | XChaCha20-Poly1305 for payload and key wrapping | `crates/crypto/src/aead.rs` | `aead::roundtrip`, `format::file_contains_no_plaintext` |
| SR-005 | T3 | AEAD over the payload with the entire file prefix (magic, version, header) as associated data; exact length checks | `crates/vault/src/format.rs` | `aead::every_single_bit_flip_is_detected`, `file_attacks::every_single_byte_modification_is_rejected` (flips every byte of a real vault), `file_attacks::service_reports_tampering_without_counting_a_failure` |
| SR-006 | T4, T10 | Single `Option<Session>` holding DEK + data; every data method requires it; lock drops & zeroizes it; UI tree unmounted on lock | `crates/core/src/lib.rs`, `apps/desktop/src-tauri/src/state.rs` | `lock_and_throttle::every_operation_is_refused_while_locked` (18 operations), **E2E:** manual lock wipes the vault UI |
| SR-007 | T11 | Core writes the clipboard with `x-kde-passwordManagerHint` / Windows history+cloud+monitoring exclusion; verified clear (SHA-256 match) after 5–120 s, on lock and on exit | `crates/clipboard/src/lib.rs`, `apps/desktop/src-tauri/src/commands.rs` | `clipboard::copy_then_auto_clear`, `does_not_clear_values_copied_by_the_user_later`, `newer_copy_is_not_cleared_by_older_timer`, `clear_now_on_lock`, **E2E:** copy goes through the core |
| SR-008 | T4 | 3 free attempts, then 5 s doubling to 15 min; checked before the KDF; unlocks serialised; persisted counter; missing/corrupt counter ⇒ penalty; monotonic clock in-process | `crates/auth/src/guard.rs`, `crates/core/src/lib.rs` | `lock_and_throttle::brute_force_is_throttled_even_for_the_correct_password`, `throttle_survives_restart`, `deleting_the_attempt_counter_fails_closed`, `parallel_unlock_attempts_cannot_race_the_throttle`, `guard::clock_moved_backwards_reimposes_full_delay`, **E2E:** wrong passwords are throttled |
| SR-009 | T9 | Temp file (O_EXCL, 0600) → write → fsync → rename → fsync dir; previous valid generation kept; stale temps removed at start | `crates/vault/src/storage.rs` | `storage::failed_write_keeps_old_content`, `file_attacks::interrupted_save_keeps_the_last_good_vault`, `file_attacks::damaged_vault_can_be_restored_from_previous_generation`, `file_attacks::no_temp_files_remain_after_operations` |
| SR-010 | T7 | Extension has only `nativeMessaging` + `activeTab`, no content scripts, no storage; copy is executed by the desktop app | `apps/extension/` | Manifest review; `bridge_access::*`; secrets never cross the bridge (`BridgeResult` has no secret field) |
| SR-011 | T7, T8 | Closed `ExtensionRequest` enum with `deny_unknown_fields`; 16 KiB cap; pinned extension id; `SO_PEERCRED` same-uid + peer executable must be our native host; rate limit 30/10 s; ≤ 4 connections; per-origin approval (deny by default, 60 s timeout, ≤ 2 pending); exact origin match | `crates/ipc/src/bridge.rs`, `crates/ipc/src/origin.rs`, `crates/native-host/`, `apps/desktop/src-tauri/src/bridge_server.rs`, `approvals.rs` | `bridge::rejects_unknown_commands_fields_and_bad_values`, `origin::lookalikes_and_tricks_never_match`, `bridge_access::secrets_require_approval_matching_origin_and_unlocked_vault`, `bridge_access::only_exact_origin_matches_are_listed`, native-host `invalid_requests_never_reach_the_desktop` |
| SR-012 | T12 | `SecretKey`/`SecretString`/`RecoveryKey`/`Credential` print `[REDACTED]`; errors carry field names only; panic hook prints a fixed message; no logging in security code | `crates/crypto/src/secret.rs`, `keys.rs`, `apps/desktop/src-tauri/src/main.rs` | `secret::debug_is_redacted`, `keys::debug_output_is_redacted`, `input_validation::errors_and_debug_output_never_contain_secrets`, `scripts/security-check.sh` (no-logging scan) |
| SR-013 | — | `BiometricProvider` abstraction; Linux provider reports unavailable (no hardware key release) instead of faking it | `crates/biometric/src/lib.rs` | `biometric::unavailable_provider_never_releases_keys` |
| SR-014 | T5, T6, T10 | Strict parsers with size limits, `deny_unknown_fields`, no panics on untrusted input | `format.rs`, `csv_import.rs`, `totp/src/lib.rs`, `bridge.rs` | `fuzz::*` (8 property-based fuzzers, 2 000 cases each), `file_attacks::malformed_files_are_rejected_without_panicking`, `totp::multibyte_input_does_not_panic` |
| SR-015 | T3 | Slot AAD = purpose ‖ vault id ‖ KDF params ‖ salt; payload AAD = whole header | `crates/vault/src/format.rs` | `file_attacks::in_range_parameter_substitution_fails_authentication`, `file_attacks::key_slots_cannot_be_moved_between_vaults`, `aead::key_wrap_roundtrip_and_context_binding` |
| SR-016 | O5 | 160-bit CSPRNG key, Crockford base32 + 20-bit checksum, shown once, confirmation by re-typing the last group, rotated after recovery | `crates/auth/src/recovery.rs`, `RecoveryKeyScreen.tsx` | `recovery::single_character_typos_are_detected`, `keys_and_recovery::recovery_key_flow_rotates_keys`, `recovery_key_typos_do_not_consume_attempts`, **E2E:** recover with the recovery key |
| SR-017 | T1, T2 | New DEK + slots on password change / recovery / new recovery key; previous-generation file rewritten under the new key | `crates/core/src/lib.rs` (`rekey`) | `keys_and_recovery::password_change_rotates_the_vault_key`, `regenerated_recovery_key_replaces_the_old_one` |
| SR-018 | T10 | Rust monitor thread: idle (boot-time clock), suspend (boot vs monotonic jump), logind `LockedHint`, minimise; timeout bounded 30 s–1 h | `apps/desktop/src-tauri/src/monitor.rs`, `platform.rs`, `crates/vault/src/model.rs` | `lock_and_throttle::security_settings_cannot_be_weakened_beyond_bounds` |
| SR-019 | T1 | Length, control-character and zxcvbn checks; NFC normalisation | `crates/auth/src/policy.rs` | `policy::rejections`, `keys_and_recovery::weak_or_mismatched_master_passwords_are_refused`, `unicode_equivalent_passwords_unlock`, **E2E:** weak master password is rejected by the core |
| SR-020 | T2 | Backup = encrypted vault file; export refuses the data dir; restore authenticates fully before writing; refuses when a healthy vault exists | `crates/backup/src/backup.rs`, `crates/core/src/lib.rs` | `file_attacks::backups_are_encrypted_and_tamper_evident`, `integration::backup_merge_skips_duplicates` |
| SR-021 | T10 | 5 MiB / 5 000-row caps, real CSV parser, control & spoofing chars stripped, http(s)-only URLs, formula flagging, duplicate detection, plaintext warning, overwrite-and-delete offer | `crates/backup/src/csv_import.rs`, `ImportCsvDialog.tsx` | `csv_import::hostile_content_is_neutralised`, `limits_are_enforced`, `input_validation::csv_import_end_to_end_is_bounded_and_safe` |
| SR-022 | T6, T10 | Central validators; bidi/zero-width characters rejected in displayed fields | `crates/vault/src/validate.rs` | `validate::*`, `input_validation::hostile_credential_fields_are_rejected`, `ids_are_validated_before_lookup` |
| SR-023 | T6 | CSP `default-src 'self'` (no inline script/style), capability file grants only the 39 app commands + event listen, plugins not exposed, `on_navigation`/`on_new_window`/`on_download` deny, devtools off in release, `freezePrototype`, dialogs opened by Rust, incognito webview (nothing persisted, no automation in release) | `tauri.conf.json`, `capabilities/main.json`, `build.rs`, `main.rs` | **E2E:** webview cannot use plugins it was not granted; **E2E:** CSP blocks injected inline script; **E2E:** stored XSS payload is rendered as inert text; ESLint security rules |
| SR-024 | T11, T12 | Summary/detail DTOs contain no secrets; reveal is explicit, auto-hides after 20 s; copy never transits the webview | `crates/ipc/src/dto.rs`, `CredentialDetailPane.tsx` | **E2E:** reveal auto-hides and copy goes through the core; `integration::create_unlock_crud_lock_cycle` |
| SR-025 | O2 (partial) | `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`; window `content_protected` on Windows/macOS | `apps/desktop/src-tauri/src/platform.rs`, `main.rs` | Settings → "Memory protection: active" (`PR_GET_DUMPABLE`), manual check `cat /proc/<pid>/environ` → permission denied |
| SR-026 | T1, T13 | `0700` data dir, `0600` files, `O_EXCL` temp files, `flock`-style instance lock; WebKit data kept out of the vault directory | `crates/vault/src/storage.rs`, `main.rs` | `storage::files_and_dir_are_private`, `storage::second_instance_lock_fails`, **E2E:** vault directory holds only Aegis Vault's own files |
| SR-027 | T3 | Authenticated generation counter compared with the last generation seen on this device | `crates/auth/src/guard.rs`, `crates/core/src/lib.rs` | `guard::rollback_detection`, `file_attacks::rollback_to_an_older_vault_is_detected` |
| SR-028 | T4 | Failed-attempt count reported after unlock; encrypted audit log (no secrets) | `crates/core/src/lib.rs`, `SecurityView.tsx` | `lock_and_throttle::failed_attempts_are_reported_after_unlock`, **E2E:** unlock after the delay reports the failed attempts |
| SR-029 | T1 | Payload padded to a 4 KiB multiple | `crates/vault/src/format.rs` | `format::payload_is_padded` |
| SR-030 | — | Small dependency set of audited crates; `cargo audit` and `npm audit` in the security gate | `Cargo.toml`, `package.json`, `scripts/security-check.sh` | `scripts/security-check.sh` |
