# Security Policy

## Reporting a vulnerability

Peer testers and anyone else: please report vulnerabilities to the team privately (course
Classroom thread or the team members' IIIT-Delhi e-mail) with

1. the affected version / commit and platform,
2. exact steps to reproduce (screenshots welcome),
3. the impact you observed.

We triage within 48 hours, add a row to [docs/security/bug-register.md](docs/security/bug-register.md), write a
regression test, fix, and credit the reporter.

## What we consider in scope

Everything in [docs/security/threat-model.md](docs/security/threat-model.md) under *Attackers in scope*: theft or
modification of vault/backup files, brute force through the app, malformed files and imports,
UI/IPC abuse, malicious web pages or extensions, the native-messaging bridge, clipboard and
memory leaks of secrets, and crash safety.

Known, documented limits are listed in [docs/security/known-limitations.md](docs/security/known-limitations.md).

## Design summary

* Argon2id (256 MiB / 3 / 4) → HKDF → key-encryption keys; random 256-bit data key;
  XChaCha20-Poly1305 with the whole header as associated data.
* All security decisions in the Rust core; the webview and extension are untrusted.
* No custom cryptography: RustCrypto `argon2`, `chacha20poly1305`, `hkdf`, `hmac`, `sha1`, `sha2`;
  OS randomness via `getrandom`.

## Verifying a build

```bash
scripts/security-check.sh
```

```bash
scripts/run-e2e.sh
```
