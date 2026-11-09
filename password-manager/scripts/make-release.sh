#!/usr/bin/env bash
# Builds a verifiable release folder:
#   release/aegis-vault-<version>/
#     Aegis Vault_<version>_amd64.deb   (+ any --include files, e.g. the Windows installer)
#     user-guide.md, SECURITY.md
#     sbom-rust-aegis-vault.cdx.json, sbom-rust-aegis-native-host.cdx.json, sbom-npm-desktop.cdx.json
#     SHA256SUMS, SHA256SUMS.sig, allowed_signers, VERIFY.txt
#
# Usage:
#   scripts/make-release.sh --init-key            # once: create the signing key (asks for a passphrase)
#   scripts/make-release.sh                       # build the .deb, collect, checksum, sign
#   scripts/make-release.sh --skip-build --include "path/to/Aegis Vault_1.0.0_x64-setup.exe"
#
# The private key lives outside the repository ($AEGIS_RELEASE_KEY, default
# ~/.config/aegis-vault-release/release_ed25519). Only the public key is committed
# (release-signing/allowed_signers) so anyone can verify a download.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
KEY="${AEGIS_RELEASE_KEY:-$HOME/.config/aegis-vault-release/release_ed25519}"
SIGNERS="$ROOT/release-signing/allowed_signers"
IDENTITY="release@aegis-vault"
VERSION="$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)"

SKIP_BUILD=0
INCLUDES=()
while [ $# -gt 0 ]; do
  case "$1" in
    --init-key)
      [ -e "$KEY" ] && { echo "Signing key already exists: $KEY" >&2; exit 1; }
      mkdir -p "$(dirname "$KEY")"; chmod 700 "$(dirname "$KEY")"
      ssh-keygen -q -t ed25519 -C "Aegis Vault release signing" -f "$KEY"
      printf '%s namespaces="file" %s\n' "$IDENTITY" "$(cut -d' ' -f1,2 "$KEY.pub")" > "$SIGNERS"
      echo "Private key: $KEY (keep it safe, never commit it)"
      echo "Public key written to $SIGNERS – commit that file."
      exit 0 ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --include) INCLUDES+=("$2"); shift 2 ;;
    -h|--help) sed -n '2,19p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

[ -f "$KEY" ] || { echo "No signing key at $KEY – run: scripts/make-release.sh --init-key" >&2; exit 1; }
[ -s "$SIGNERS" ] || { echo "Missing $SIGNERS" >&2; exit 1; }
grep -q "$(cut -d' ' -f2 "$KEY.pub")" "$SIGNERS" || { echo "$SIGNERS does not contain the public key of $KEY" >&2; exit 1; }

if [ "$SKIP_BUILD" -eq 0 ]; then
  echo "==> Security gate"
  scripts/security-check.sh
  echo "==> Building the .deb"
  (cd apps/desktop && npm run app:build -- --bundles deb)
fi

OUT="$ROOT/release/aegis-vault-$VERSION"
rm -rf "$OUT"; mkdir -p "$OUT"
cp target/release/bundle/deb/*.deb "$OUT/"
for f in "${INCLUDES[@]}"; do cp "$f" "$OUT/"; done
cp docs/user-guide.md SECURITY.md "$OUT/"

echo "==> SBOMs (CycloneDX)"
for crate in apps/desktop/src-tauri crates/native-host; do
  name="$(basename "$(cargo metadata --no-deps --format-version 1 --manifest-path "$crate/Cargo.toml" | python3 -c 'import json,sys; m=json.load(sys.stdin); print([p for p in m["packages"] if p["manifest_path"].endswith(sys.argv[1])][0]["targets"][0]["name"])' "$crate/Cargo.toml")")"
  cargo cyclonedx -q --manifest-path "$crate/Cargo.toml" -f json --override-filename "sbom-$name"
  mv "$crate/sbom-$name.json" "$OUT/sbom-rust-$name.cdx.json"
  # cargo-cyclonedx writes a file next to every workspace member; drop the rest.
  find . -name "sbom-$name.json" -not -path './release/*' -not -path './target/*' -delete
done
(cd apps/desktop && npm sbom --sbom-format cyclonedx --omit dev) > "$OUT/sbom-npm-desktop.cdx.json"

echo "==> Checksums and signature"
(cd "$OUT" && find . -maxdepth 1 -type f ! -name 'SHA256SUMS*' -printf '%f\0' | sort -z | xargs -0 sha256sum > SHA256SUMS)
ssh-keygen -q -Y sign -f "$KEY" -n file "$OUT/SHA256SUMS"
cp "$SIGNERS" "$OUT/allowed_signers"
cat > "$OUT/VERIFY.txt" <<TXT
Verify this Aegis Vault $VERSION download before installing it.

1. The checksum list is signed by the Aegis Vault team (OpenSSH Ed25519 signature):

   Linux / macOS / Git Bash:
     ssh-keygen -Y verify -f allowed_signers -I $IDENTITY -n file -s SHA256SUMS.sig < SHA256SUMS
   Windows PowerShell:
     cmd /c "ssh-keygen -Y verify -f allowed_signers -I $IDENTITY -n file -s SHA256SUMS.sig < SHA256SUMS"

   Expected: Good "file" signature for $IDENTITY with ED25519 key SHA256:$(ssh-keygen -lf "$KEY.pub" | awk '{print $2}' | cut -d: -f2)

2. Your file matches the signed list:

   Linux:              sha256sum -c SHA256SUMS --ignore-missing
   macOS:              shasum -a 256 -c SHA256SUMS --ignore-missing
   Windows PowerShell: Get-FileHash ".\\<file>" -Algorithm SHA256   (compare with SHA256SUMS)

Compare the key fingerprint above with the one published in the project README.
TXT
(cd "$OUT" && ssh-keygen -Y verify -f allowed_signers -I "$IDENTITY" -n file -s SHA256SUMS.sig < SHA256SUMS >/dev/null && sha256sum -c --quiet SHA256SUMS)
echo
echo "Release ready and self-verified: $OUT"
ls -1 "$OUT"
