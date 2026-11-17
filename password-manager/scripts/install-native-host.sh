#!/usr/bin/env bash
# Registers the Aegis Vault native messaging host with Chrome, Chromium, Brave
# and Firefox for the current user (no root needed).
#
# Security notes
# * `allowed_origins` (Chrome family) contains exactly one extension id,
#   pinned by the public key in apps/extension/static/manifest.chrome.json, and
#   `allowed_extensions` (Firefox) exactly one add-on id, pinned by
#   browser_specific_settings in manifest.firefox.json, so no other extension
#   can start the host. Both ids live in crates/ipc/src/bridge.rs.
# * The desktop app only accepts bridge connections from the native host
#   binary that sits NEXT TO the running app binary (it checks the peer's
#   executable path with SO_PEERCRED + /proc/<pid>/exe). This script therefore
#   registers the host that belongs to the app build you actually run.
#
# Usage:
#   scripts/install-native-host.sh               # auto-detect the app build
#   scripts/install-native-host.sh --app PATH    # app binary to pair with
#   scripts/install-native-host.sh --uninstall   # remove the registrations
#   scripts/install-native-host.sh --quiet       # no "next steps" text (used by start.sh)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HOST_NAME="com.aegis_vault.bridge"
EXTENSION_ID="$(grep -oE 'pub const EXTENSION_ID: &str = "[a-p]{32}"' "$ROOT/crates/ipc/src/bridge.rs" | grep -oE '[a-p]{32}')"
FIREFOX_ID="$(grep -oE 'pub const FIREFOX_EXTENSION_ID: &str = "[^"]+"' "$ROOT/crates/ipc/src/bridge.rs" | cut -d'"' -f2)"
if [ -z "$EXTENSION_ID" ] || [ -z "$FIREFOX_ID" ]; then
  echo "Could not read the extension ids from crates/ipc/src/bridge.rs" >&2
  exit 1
fi
# Firefox looks for host manifests in ~/.mozilla only (Snap/Flatpak builds are sandboxed
# and cannot start native hosts; use the Mozilla .deb/.tar.gz build instead).
FIREFOX_DIR="$HOME/.mozilla/native-messaging-hosts"
BROWSER_DIRS=(
  "$HOME/.config/google-chrome/NativeMessagingHosts"
  "$HOME/.config/chromium/NativeMessagingHosts"
  "$HOME/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts"
)

APP=""
UNINSTALL=0
QUIET=0
while [ $# -gt 0 ]; do
  case "$1" in
    --app) APP="$2"; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    --quiet) QUIET=1; shift ;;
    -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

if [ "$UNINSTALL" -eq 1 ]; then
  for d in "${BROWSER_DIRS[@]}"; do
    rm -f "$d/$HOST_NAME.json" && echo "removed $d/$HOST_NAME.json"
  done
  rm -f "$FIREFOX_DIR/$HOST_NAME.json" && echo "removed $FIREFOX_DIR/$HOST_NAME.json"
  exit 0
fi

if [ -z "$APP" ]; then
  for candidate in /usr/bin/aegis-vault "$ROOT/target/release/aegis-vault" "$ROOT/target/debug/aegis-vault"; do
    if [ -x "$candidate" ]; then APP="$candidate"; break; fi
  done
fi
if [ -z "$APP" ]; then
  echo "Could not find the Aegis Vault app binary. Build or install the app first, or pass --app PATH." >&2
  exit 1
fi
if [ ! -x "$APP" ]; then
  # An explicit --app may point at a build that does not exist yet (start.sh
  # registers the bridge before the first development build).
  mkdir -p "$(dirname "$APP")" 2>/dev/null || true
  [ -d "$(dirname "$APP")" ] || { echo "Directory of $APP does not exist." >&2; exit 1; }
fi
APP_DIR="$(cd "$(dirname "$APP")" && pwd)"
HOST_BIN="$APP_DIR/aegis-native-host"

if [ ! -x "$HOST_BIN" ]; then
  if [ ! -w "$APP_DIR" ]; then
    echo "$HOST_BIN is missing and $APP_DIR is not writable. Reinstall the app package." >&2
    exit 1
  fi
  echo "Building the native host…"
  (cd "$ROOT" && cargo build -q --release -p aegis-native-host)
  install -m 0755 "$ROOT/target/release/aegis-native-host" "$HOST_BIN"
fi

registered=0
for d in "${BROWSER_DIRS[@]}"; do
  browser_root="$(dirname "$d")"
  [ -d "$browser_root" ] || continue
  mkdir -p "$d"
  umask 022
  cat > "$d/$HOST_NAME.json" <<JSON
{
  "name": "$HOST_NAME",
  "description": "Aegis Vault native messaging bridge",
  "path": "$HOST_BIN",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://$EXTENSION_ID/"]
}
JSON
  chmod 0644 "$d/$HOST_NAME.json"
  echo "registered for $(basename "$browser_root"): $d/$HOST_NAME.json"
  registered=$((registered + 1))
done

if [ -d "$HOME/.mozilla" ]; then
  mkdir -p "$FIREFOX_DIR"
  umask 022
  cat > "$FIREFOX_DIR/$HOST_NAME.json" <<JSON
{
  "name": "$HOST_NAME",
  "description": "Aegis Vault native messaging bridge",
  "path": "$HOST_BIN",
  "type": "stdio",
  "allowed_extensions": ["$FIREFOX_ID"]
}
JSON
  chmod 0644 "$FIREFOX_DIR/$HOST_NAME.json"
  echo "registered for Firefox: $FIREFOX_DIR/$HOST_NAME.json"
  registered=$((registered + 1))
fi

if [ "$registered" -eq 0 ]; then
  echo "No Chrome, Chromium, Brave or Firefox profile directory found." >&2
  exit 1
fi
echo
echo "Native host: $HOST_BIN"
echo "Paired with app: $APP"
echo "Allowed Chrome extension: $EXTENSION_ID"
echo "Allowed Firefox add-on:   $FIREFOX_ID"
[ "$QUIET" -eq 1 ] && exit 0
echo
echo "Build the extension first:  npm --prefix apps/extension install && npm --prefix apps/extension run build"
echo
echo "Chrome / Chromium / Brave: open chrome://extensions, enable Developer mode, click 'Load unpacked'"
echo "      and pick $ROOT/apps/extension/dist/chrome"
echo "Firefox: open about:debugging#/runtime/this-firefox, click 'Load Temporary Add-on' and pick"
echo "      $ROOT/apps/extension/dist/firefox/manifest.json   (temporary add-ons are removed when Firefox quits)"
echo
echo "Then enable 'Allow the browser extension' in Aegis Vault → Settings."
