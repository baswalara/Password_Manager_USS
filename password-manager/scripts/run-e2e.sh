#!/usr/bin/env bash
# Runs the WebDriver end-to-end suites against the real desktop app. Each suite
# gets a fresh throw-away vault directory (debug builds honour
# AEGIS_VAULT_DATA_DIR); your real vault is never touched.
#
# Requires tauri-driver (cargo install tauri-driver --locked) and WebKitWebDriver
# (sudo apt install webkitgtk-webdriver, or without root:
#   apt-get download webkitgtk-webdriver && dpkg -x webkitgtk-webdriver_*.deb ~/.local/share/aegis-e2e/root).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export AEGIS_APP="${AEGIS_APP:-$ROOT/target/debug/aegis-vault}"
if [ ! -x "$AEGIS_APP" ]; then
  echo "Build the app first: (cd apps/desktop && npm run tauri -- build --debug --no-bundle)" >&2
  exit 1
fi
NATIVE_ARGS=()
if ! command -v WebKitWebDriver >/dev/null 2>&1; then
  LOCAL_DRIVER="$HOME/.local/share/aegis-e2e/root/usr/bin/WebKitWebDriver"
  if [ -x "$LOCAL_DRIVER" ]; then NATIVE_ARGS=(--native-driver "$LOCAL_DRIVER"); else
    echo "WebKitWebDriver not found: sudo apt install webkitgtk-webdriver" >&2; exit 1; fi
fi
(cd "$ROOT" && cargo build -q -p aegis-clipboard --example read_clipboard)
rm -rf "$ROOT/tests/e2e/screenshots"

stop_drivers() {
  # tauri-driver starts WebKitWebDriver as a child; make sure neither lingers
  # (a stale native driver keeps port 4445 busy and breaks the next session).
  pkill -x tauri-driver 2>/dev/null || true
  pkill -x WebKitWebDriver 2>/dev/null || true
  for _ in $(seq 1 25); do
    pgrep -x WebKitWebDriver >/dev/null || pgrep -x tauri-driver >/dev/null || break
    sleep 0.2
  done
}
stop_drivers
trap stop_drivers EXIT

status=0
run_suite() {
  local script="$1" data driver_pid
  data="$(mktemp -d)"
  # XWayland: WebKitWebDriver input/screenshot support is most reliable there.
  GDK_BACKEND="${GDK_BACKEND:-x11}" AEGIS_VAULT_DATA_DIR="$data" \
    "${TAURI_DRIVER:-$HOME/.cargo/bin/tauri-driver}" --port 4444 "${NATIVE_ARGS[@]}" >"/tmp/aegis-driver-$(basename "$script" .py).log" 2>&1 &
  driver_pid=$!
  for _ in $(seq 1 50); do curl -sf http://127.0.0.1:4444/status >/dev/null && break; sleep 0.2; done
  echo "=== $(basename "$script") ==="
  E2E_DATA_DIR="$data" python3 "$script" || status=1
  kill "$driver_pid" 2>/dev/null || true
  wait "$driver_pid" 2>/dev/null || true
  stop_drivers
  rm -rf "$data"
}
run_suite "$ROOT/tests/e2e/e2e.py"
run_suite "$ROOT/tests/e2e/bridge_e2e.py"
exit "$status"
