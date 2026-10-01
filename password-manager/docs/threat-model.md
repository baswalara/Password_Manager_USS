# Threat Model

## Protected Assets
- **A1** Master password
- **A2** Data Encryption Key (DEK)
- **A3** Key Encryption Key (KEK) / protected key material
- **A4** Credentials
- **A5** Usernames
- **A6** TOTP secrets
- **A7** Notes
- **A8** Recovery key
- **A9** Clipboard contents
- **A10** Unlocked in-memory vault
- **A11** Encrypted backups
- **A12** Browser/native communication

## In-Scope Attackers
- **T1** Attacker steals `vault.enc`
- **T2** Attacker steals encrypted backup
- **T3** Attacker modifies `vault.enc`
- **T4** Attacker repeatedly guesses master password through application
- **T5** Attacker gives malformed vault data
- **T6** Attacker exploits IPC validation
- **T7** Malicious webpage attacks Chrome extension
- **T8** Untrusted extension attacks native host
- **T9** Crash/power loss during vault save
- **T10** Malicious/malformed browser CSV
- **T11** Credential remains in clipboard
- **T12** Application logs secrets
- **T13** Temporary files expose secrets

## Out-of-Scope
- **O1** Fully compromised operating system
- **O2** Kernel-level attacker
- **O3** Hardware keylogger
- **O4** Direct physical attacks against secure biometric hardware
- **O5** User voluntarily discloses master password/recovery key
