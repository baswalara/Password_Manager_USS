# Data Flow Diagram

## Desktop Data Flow

User
|
v
Desktop UI (React/Vite)
|
v (Tauri IPC - Strict allowlist)
|
v
Rust Security Core
|
+--> Authentication (Verifies KEK, unwraps DEK)
|
+--> Crypto (Argon2id, HKDF, AEAD)
|
+--> Vault (Serialization, Atomic File I/O)
|
+--> Clipboard (OS integrations, clearing timers)
|
+--> Biometric Provider (OS hardware enclave interactions)
|
v
Encrypted Local Vault (`vault.enc`)

## Extension Data Flow

Browser Context (Webpage)
|
v (Limited injected DOM interaction)
|
Chrome Extension (Background Service Worker)
|
v (Chrome Native Messaging - `GET_CREDENTIAL` only)
|
Native Host Bridge (Rust)
|
v (Validated IPC internal command)
|
Security Core (Checks locked state, retrieves specific credential)
|
v
Vault
