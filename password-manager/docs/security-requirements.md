# Security Requirements

- **SR-001**: The master password shall never be stored.
- **SR-002**: The vault shall use a memory-hard password KDF (Argon2id).
- **SR-003**: Each vault shall have a unique random salt.
- **SR-004**: Vault contents shall use authenticated encryption (XChaCha20-Poly1305 or AES-256-GCM).
- **SR-005**: Vault modifications shall be detected and rejected.
- **SR-006**: The application shall enforce a strict locked state.
- **SR-007**: Clipboard secrets shall be automatically cleared.
- **SR-008**: Repeated failed unlock attempts shall be throttled.
- **SR-009**: Vault writes shall be atomic (crash-safe).
- **SR-010**: The Chrome extension shall not store a complete plaintext vault.
- **SR-011**: Native Messaging commands shall be explicitly allowlisted and validated.
- **SR-012**: Sensitive values shall not be present in application logs.
- **SR-013**: Biometric unlock shall not require storing the master password.
- **SR-014**: Malformed vault files shall not cause crashes or unauthorized access.
