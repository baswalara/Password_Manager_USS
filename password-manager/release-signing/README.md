# Release signing

`allowed_signers` (created by `scripts/make-release.sh --init-key`) holds the **public** Ed25519
key that signs `SHA256SUMS` in every release folder. Commit it, and publish its fingerprint in
the project README so downloaders can check it.

The private key never enters the repository: it lives in
`~/.config/aegis-vault-release/release_ed25519` (or `$AEGIS_RELEASE_KEY`), protected by a
passphrase. Keep an offline backup; if it is lost, create a new key and announce the new
fingerprint.

Verification steps for downloaders are written into each release as `VERIFY.txt`.
