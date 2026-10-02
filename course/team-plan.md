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
- [x] **PHASE 4**: UI wireframes/prototype (Minimal, vibrant, modern)
- [x] **PHASE 5**: Cryptographic core (Argon2id, AEAD, HKDF, RNG)
- [x] **PHASE 6**: Vault format (Versioned `.enc` header + payload)
- [x] **PHASE 7**: Authentication (Derived keys handling)
- [x] **PHASE 8**: Lock state (Session management)

### Features (Securely Built)
- [x] **PHASE 9**: Credential CRUD (Create, Read, Update, Delete)
- [x] **PHASE 10**: Search
- [x] **PHASE 11**: Password generator & Passphrase generator
- [x] **PHASE 12**: Clipboard security (Timeout clearing)
- [x] **PHASE 13**: Auto-lock (Inactivity timeouts)
- [x] **PHASE 14**: Atomic writes (Crash-safe saving)
- [x] **PHASE 15**: TOTP (Parsing and generation)
- [x] **PHASE 16**: Password reuse/weak-password analysis
- [x] **PHASE 17**: Encrypted backup/restore
- [x] **PHASE 18**: CSV import (with plaintext warnings)
- [x] **PHASE 19**: Biometric provider (Native OS integrations only)
- [x] **PHASE 20**: Chrome Native Messaging (Strict IPC bridging)

### Hardening & Usability
- [x] **PHASE 21**: Security testing (Tamper, lock-bypass, input validation)
- [ ] **PHASE 22**: Usability study (Evaluate prototype with real users) – study designed and materials ready in `password-manager/docs/phase1/`; sessions still to run
- [x] **PHASE 23**: Bug fixing (From usability and security findings)
- [x] **PHASE 24**: Regression testing
- [ ] **PHASE 25**: Final hardening & Demo Preparation

## Security Testing Requirements
The team must build tests for:
- Cryptographic round-trips & tamper rejection
- Lock bypass denial
- Clipboard clearing
- Crash recovery (simulated interrupts)
- Input validation & Fuzzing (CSV, Vault parser, IPC)

## Status (2 Oct 2026)

Phases 1–21, 23 and 24 are implemented and tested (see `README.md` and `password-manager/docs/`).
Remaining: **Phase 22** (usability study with real participants – Phase I deliverable) and
**Phase 25** (final hardening & demo preparation). Before every submission run:

```bash
password-manager/scripts/security-check.sh
```

```bash
password-manager/scripts/run-e2e.sh
```

## Rules for Developers
1. **Never store the master password**.
2. **Never expose the DEK to the frontend**.
3. **Never log secrets**.
4. **Never write a feature without a test**.
5. **Never move a security decision into the UI** – the webview is untrusted.
6. **Every new IPC command** must be added to `src-tauri/build.rs` *and* `capabilities/main.json`, take typed input, and get a test.
7. **Every fixed bug** gets a row in `docs/security/bug-register.md` and a regression test.
