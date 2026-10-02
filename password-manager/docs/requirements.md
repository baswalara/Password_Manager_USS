# Requirements – Aegis Vault

Phase I deliverable. This document states **what** Aegis Vault must do and **how usable** it must
be. The security requirements (SR-001 … SR-030) and their traceability to code and tests live in
[security-requirements.md](security/security-requirements.md); this document references them rather than
repeating them.

Sources: the course brief, the [threat model](security/threat-model.md), the
[secondary research](phase1/secondary-research.md) (design themes DT1–DT8) and the usability
study ([protocol](phase1/study-protocol.md), [report](phase1/evaluation-report.md)).

## 1. Scope

A local-first desktop password manager for an individual user on a personal laptop.
Credentials are stored in one encrypted file on the user's computer; there is no server, account
or cloud sync. An optional Chrome extension lets the user copy a login for the site they are on.

## 2. Stakeholders and personas

| Stakeholder | Interest |
|-------------|----------|
| End user | Stores logins safely without effort; never locked out |
| Course instructors / TAs | Usability evidence, satisfied security requirements, working executable |
| Peer testers (18–25 Nov) | Try to break it; every bug found costs marks |
| Development team | Maintainable, testable code; requirements traceable to tests |

Personas (composites based on the study profiles in the protocol):

* **Riya, 20, design student (profile P-A/P-D).** Uses two or three variations of one password
  everywhere and has never installed a password manager. Afraid of "forgetting the one password
  that unlocks everything". Needs: a fast setup, a clear recovery story, no jargon.
* **Kabir, 22, CSE student (P-B).** Lets Chrome save everything and is used to autofill. Has had
  an account taken over after a breach. Needs: a quick way to import from Chrome, a quick way to
  get a password into a login form, a reason to accept copy-and-paste.
* **Ananya, 24, M.Tech security student (P-C/P-E).** Uses KeePassXC and an authenticator app;
  distrusts cloud vaults. Needs: verifiable local storage, strong cryptography, TOTP, encrypted
  backups, honest documentation of limits.

## 3. Functional requirements

| ID | Requirement | Priority | Theme | Related SR |
|----|-------------|----------|-------|------------|
| FR-01 | The user can create a vault protected by a master password. | Must | DT8 | SR-001, SR-002, SR-019 |
| FR-02 | On creation the app shows a one-time recovery key and requires the user to confirm it was saved. | Must | DT4 | SR-016 |
| FR-03 | The user can unlock the vault with the master password, or recover access with the recovery key and set a new master password. | Must | DT4 | SR-008, SR-016, SR-017 |
| FR-04 | The user can add, view, edit, favourite and delete logins (name, website, username, password, notes, TOTP key). | Must | DT6 | SR-022, SR-024 |
| FR-05 | The user can search logins by name, website and username, and filter All / Favourites / Needs attention. | Must | DT6 | – |
| FR-06 | The user can copy username, password and 2FA code; copied secrets are cleared from the clipboard automatically. | Must | DT2, DT3 | SR-007 |
| FR-07 | The user can reveal a password on demand; it hides again automatically. | Must | DT3 | SR-024 |
| FR-08 | The user can generate random passwords (length, character sets) and word passphrases, directly inside the password field and in a separate generator. | Must | DT5 | SR-003 |
| FR-09 | The app shows the current TOTP code with a countdown for logins that have a 2FA key. | Should | – | SR-014 |
| FR-10 | A security dashboard lists weak, reused, old and empty passwords with an overall score, and each entry links to the login so it can be fixed. | Must | DT5 | – |
| FR-11 | The user can lock the vault manually; it also locks after inactivity, on sleep, on screen lock and optionally on minimise. | Must | DT1, DT2 | SR-006, SR-018 |
| FR-12 | The user can export an encrypted backup and restore from it, or merge a backup into the current vault. | Must | DT4 | SR-020 |
| FR-13 | The user can import a CSV export from Chrome/Edge/Brave, Firefox or Bitwarden, with a preview, warnings, and an offer to delete the plaintext file. | Must | DT8, DT7 | SR-021 |
| FR-14 | The user can change the master password and generate a new recovery key. | Must | DT4 | SR-017 |
| FR-15 | The app shows failed unlock attempts since the last unlock and keeps a non-secret activity log. | Should | DT2 | SR-028 |
| FR-16 | An optional browser extension lets the user copy username, password or 2FA code for the exact site they are on, after approving that site in the desktop app. | Should | DT3 | SR-010, SR-011 |
| FR-17 | Biometric unlock is offered only where hardware-backed key release exists; otherwise the app says it is unavailable and why. | Should | DT7 | SR-013 |
| FR-18 | If the vault file is damaged, the app explains this and offers restore from the previous version or from a backup. | Must | DT4 | SR-005, SR-009, SR-027 |

## 4. Usability requirements (measurable)

Targets are checked in the usability study; results and pass/fail are recorded in
[phase1/evaluation-report.md](phase1/evaluation-report.md).

| ID | Requirement | Measure / target | Study task |
|----|-------------|------------------|-----------|
| UX-01 | First-time users can create a vault and save the recovery key without help. | ≥ 80 % complete T1 without hints; median time ≤ 3 min | T1 |
| UX-02 | Users understand why a master password is rejected and how to fix it. | Strength feedback names the problem; ≤ 2 rejected attempts per participant on average | T1 |
| UX-03 | Users actually keep the recovery key and can use it. | ≥ 80 % succeed at T8 with the key saved in T1 | T1, T8 |
| UX-04 | Getting a password into a login form is quick. | T3 median ≤ 30 s; mean SEQ ≥ 5.5 | T3 |
| UX-05 | Users create new passwords with the generator rather than inventing them. | ≥ 80 % use the generator in T4 without a hint | T4 |
| UX-06 | Users can find and fix a weak or reused password. | ≥ 80 % complete T5 | T5 |
| UX-07 | Users can lock and unlock, and know the app also locks by itself. | ≥ 90 % complete T7; ≥ 80 % correct on C5 | T7, C5 |
| UX-08 | Users understand where their data lives and what happens if both secrets are lost. | ≥ 80 % correct on C1 and C3 | C1, C3 |
| UX-09 | Users do not leave a plaintext CSV behind after importing. | ≥ 80 % delete the CSV in T2 without a hint | T2 |
| UX-10 | Overall perceived usability is at least average. | Mean SUS ≥ 68 (goal ≥ 75) | SUS |
| UX-11 | Every screen is usable at 125 % display scaling on a 14" 1080p laptop, by keyboard alone for core tasks (search `Ctrl+F`, new `Ctrl+N`, Enter to submit). | Heuristic check + E2E | – |
| UX-12 | Messages use plain language: no cryptographic terms in user-facing errors or required steps. | Heuristic check | – |
| UX-13 | Destructive actions (delete login, restore over data) require confirmation; nothing irreversible happens on a single click. | Heuristic check | – |

## 5. Security requirements

All 30 security requirements, with the threat each mitigates, the control, the implementation
and the tests that prove it, are in [security-requirements.md](security/security-requirements.md). They
are derived from the [threat model](security/threat-model.md) (attackers: thief of the laptop or vault
file, malicious website, malicious extension or local process, shoulder surfer, a user's own
mistakes).

## 6. Non-functional requirements and constraints

| ID | Requirement |
|----|-------------|
| NFR-01 | Runs on Ubuntu 22.04+ (reference: Ubuntu 26.04, Wayland); packaged as `.deb`. |
| NFR-02 | Unlock takes ≤ 2 s on the reference laptop (i7-7600U) despite the memory-hard KDF (measured ≈ 0.8 s). |
| NFR-03 | Works fully offline; makes no network connections. |
| NFR-04 | All security decisions are made in the Rust core; the web UI is treated as untrusted. |
| NFR-05 | Crash or power loss during a save never loses the last saved vault. |
| NFR-06 | At least 50 % original source code (course rule); dependencies audited. |
| NFR-07 | Every functional and security requirement is covered by an automated test or a documented manual check. |

## 7. Out of scope

Cloud sync and accounts, sharing between users, mobile apps, automatic form filling, Windows and
macOS browser bridge, biometric unlock on Linux. Reasons are given in
[known-limitations.md](security/known-limitations.md).

## 8. Traceability overview

| Theme | Functional | Usability | Security | Screens |
|-------|------------|-----------|----------|---------|
| DT1 Secure by default | FR-11 | UX-07 | SR-018, SR-019, SR-002 | Settings, Create vault |
| DT2 Make the invisible visible | FR-06, FR-11, FR-15 | UX-07, UX-08 | SR-007, SR-028 | Sidebar timers, Unlock banner |
| DT3 Explicit release of secrets | FR-06, FR-07, FR-16 | UX-04 | SR-010, SR-011, SR-024 | Login detail, Approval dialog, Extension popup |
| DT4 Recovery without a back door | FR-02, FR-03, FR-12, FR-14, FR-18 | UX-03, UX-08 | SR-016, SR-017, SR-020 | Recovery key, Recover, Restore, Damaged |
| DT5 Secure path is the shortest | FR-08, FR-10 | UX-05, UX-06 | SR-003 | Login form, Generator, Security |
| DT6 Familiar, calm layout | FR-04, FR-05 | UX-11 | – | Logins list/detail |
| DT7 Honest limits | FR-13, FR-17 | UX-09, UX-12 | SR-013, SR-021 | Import dialog, Settings |
| DT8 Fast start | FR-01, FR-13 | UX-01 | SR-019 | Welcome, Create vault, Import |
