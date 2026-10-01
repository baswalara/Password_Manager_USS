# Security Architecture

## Key Management & Cryptography
The application uses a dual-key hierarchy to protect user data while allowing for password rotation and biometric unlocking.
1. **Master Password** -> processed via **Argon2id** (with a random salt) -> **Master Key**.
2. **Master Key** -> processed via **HKDF** -> **Key Encryption Key (KEK)**.
3. A random **Data Encryption Key (DEK)** is generated using the OS's CSPRNG.
4. The **DEK** is encrypted (wrapped) by the **KEK** and stored in the vault header.
5. The **DEK** encrypts the vault payload using **AEAD (XChaCha20-Poly1305)**.

## Vault Storage
- A single versioned `.enc` file (e.g. `format_version = 1`).
- The header contains non-secret metadata required for unlocking (KDF parameters, salt, wrapped DEK).
- The payload contains all secrets (Website names, usernames, passwords, TOTP secrets, notes).
- AEAD ensures that any bit-flip or modification is instantly detected.

## Trust Boundaries
The desktop Rust application is the **absolute trust anchor**. The React frontend and Chrome extension communicate via strict, typed IPC/Native Messaging channels (e.g. `get_credential(id)`) and are never permitted to send raw system commands or access the raw DEK.
