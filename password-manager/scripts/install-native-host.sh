#!/usr/bin/env bash
# Registers the Aegis Vault native messaging host with Chrome, Chromium and
# Brave for the current user (no root needed).
#
# Security notes
# * `allowed_origins` contains exactly one extension id (pinned by the public
#   key in apps/extension/static/manifest.json), so no other extension can
#   start the host.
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
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

if [ "$UNINSTALL" -eq 1 ]; then
  for d in "${BROWSER_DIRS[@]}"; do
    rm -f "$d/$HOST_NAME.json" && echo "removed $d/$HOST_NAME.json"
  done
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

if [ "$registered" -eq 0 ]; then
  echo "No Chrome, Chromium or Brave profile directory found." >&2
  exit 1
fi
echo
echo "Native host: $HOST_BIN"
echo "Paired with app: $APP"
echo "Allowed extension: $EXTENSION_ID"
echo
[ "$QUIET" -eq 1 ] && exit 0
echo "Next: open chrome://extensions, enable Developer mode, click 'Load unpacked' and pick"
echo "      $ROOT/apps/extension/dist   (build it first with: npm --prefix apps/extension run build)"
echo "Then enable 'Allow the browser extension' in Aegis Vault → Settings."
