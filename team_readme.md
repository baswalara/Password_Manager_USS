# Password Manager - Team Execution Plan

This document serves as the master execution plan for our Usable Security and Privacy course project. **Security by design** is our first-class requirement. 

## Core Project Guidelines
- **Local-first only**: No cloud backend, no remote syncing.
- **Strict Architecture**: React/TypeScript frontend (Tauri) interacting with a Rust security core.
- **Cryptography**: Argon2id for KDF, XChaCha20-Poly1305/AES-GCM for AEAD, HKDF for key separation.
- **Threat Model Driven**: Every feature must map to a defined threat and requirement before implementation.

---

## Phased Implementation Strategy

Our development must be incremental. We do not build everything at once. For every phase we must: Build -> Test -> Review Security Impact -> Document -> Commit.

### Pre-Development
- [x] **PHASE 1**: Requirements Documentation
- [x] **PHASE 2**: Threat Model Documentation
- [x] **PHASE 3**: Security Architecture & Data Flow

### Prototype & Core
- [ ] **PHASE 4**: UI wireframes/prototype (Minimal, vibrant, modern)
- [ ] **PHASE 5**: Cryptographic core (Argon2id, AEAD, HKDF, RNG)
- [ ] **PHASE 6**: Vault format (Versioned `.enc` header + payload)
- [ ] **PHASE 7**: Authentication (Derived keys handling)
- [ ] **PHASE 8**: Lock state (Session management)

### Features (Securely Built)
- [ ] **PHASE 9**: Credential CRUD (Create, Read, Update, Delete)
- [ ] **PHASE 10**: Search
- [ ] **PHASE 11**: Password generator & Passphrase generator
- [ ] **PHASE 12**: Clipboard security (Timeout clearing)
- [ ] **PHASE 13**: Auto-lock (Inactivity timeouts)
- [ ] **PHASE 14**: Atomic writes (Crash-safe saving)
- [ ] **PHASE 15**: TOTP (Parsing and generation)
- [ ] **PHASE 16**: Password reuse/weak-password analysis
- [ ] **PHASE 17**: Encrypted backup/restore
- [ ] **PHASE 18**: CSV import (with plaintext warnings)
- [ ] **PHASE 19**: Biometric provider (Native OS integrations only)
- [ ] **PHASE 20**: Chrome Native Messaging (Strict IPC bridging)

### Hardening & Usability
- [ ] **PHASE 21**: Security testing (Tamper, lock-bypass, input validation)
- [ ] **PHASE 22**: Usability study (Evaluate prototype with real users)
- [ ] **PHASE 23**: Bug fixing (From usability and security findings)
- [ ] **PHASE 24**: Regression testing
- [ ] **PHASE 25**: Final hardening & Demo Preparation

## Security Testing Requirements
The team must build tests for:
- Cryptographic round-trips & tamper rejection
- Lock bypass denial
- Clipboard clearing
- Crash recovery (simulated interrupts)
- Input validation & Fuzzing (CSV, Vault parser, IPC)

## Rules for Developers
1. **Never store the master password**.
2. **Never expose the DEK to the frontend**.
3. **Never log secrets**.
4. **Never write a feature without a test**.
