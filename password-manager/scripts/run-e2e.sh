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
#
# Suites: e2e.py (UI), bridge_e2e.py (native host protocol), chrome_extension_e2e.py
# (real Google Chrome + extension popup; skipped without google-chrome and
# python3-websocket). E2E_ONLY=<suite name> runs one suite.
if [ -z "${AEGIS_APP:-}" ]; then
  # Always (re)build the bundled debug app: `npm run app:dev` / ./start.sh
  # overwrite target/debug/aegis-vault with a build that needs the Vite dev
  # server, which these tests cannot use. Incremental, so usually seconds.
  echo "Building the debug app with bundled UI…"
  (cd "$ROOT/apps/desktop" && npm run --silent tauri -- build --debug --no-bundle >/dev/null)
fi
export AEGIS_APP="${AEGIS_APP:-$ROOT/target/debug/aegis-vault}"
if [ ! -x "$AEGIS_APP" ]; then
  echo "App binary not found: $AEGIS_APP" >&2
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
run_suite_once() {
  local script="$1" log="$2" data driver_pid rc
  data="$(mktemp -d)"
  # XWayland: WebKitWebDriver input/screenshot support is most reliable there.
  # Suites may need extra environment for the app (SUITE_ENV="NAME=value").
  # shellcheck disable=SC2086
  env ${SUITE_ENV:-} GDK_BACKEND="${GDK_BACKEND:-x11}" AEGIS_VAULT_DATA_DIR="$data" \
    "${TAURI_DRIVER:-$HOME/.cargo/bin/tauri-driver}" --port 4444 "${NATIVE_ARGS[@]}" >"/tmp/aegis-driver-$(basename "$script" .py).log" 2>&1 &
  driver_pid=$!
  for _ in $(seq 1 50); do curl -sf http://127.0.0.1:4444/status >/dev/null && break; sleep 0.2; done
  E2E_DATA_DIR="$data" python3 "$script" 2>&1 | tee "$log"
  rc=${PIPESTATUS[0]}
  kill "$driver_pid" 2>/dev/null || true
  wait "$driver_pid" 2>/dev/null || true
  stop_drivers
  rm -rf "$data" "$data.rollback-witness.json"
  return "$rc"
}

run_suite() {
  local script="$1" log
  # E2E_ONLY=bridge_e2e (for example) runs a single suite.
  if [ -n "${E2E_ONLY:-}" ] && [ "$(basename "$script" .py)" != "$E2E_ONLY" ]; then return 0; fi
  log="$(mktemp)"
  echo "=== $(basename "$script") ==="
  if ! run_suite_once "$script" "$log"; then
    # WebKitWebDriver occasionally drops its connection mid-run (no app crash
    # is involved). Retry once for that infrastructure error only; any real
    # test failure fails the run.
    if grep -q -E "RemoteDisconnected|Remote end closed connection" "$log"; then
      echo "--- WebDriver connection dropped; retrying $(basename "$script") once ---"
      run_suite_once "$script" "$log" || status=1
    else
      status=1
    fi
  fi
  rm -f "$log"
}
run_suite "$ROOT/tests/e2e/e2e.py"
run_suite "$ROOT/tests/e2e/bridge_e2e.py"
SUITE_ENV="AEGIS_SIMULATED_BIOMETRIC=1" run_suite "$ROOT/tests/e2e/device_unlock_e2e.py"
if command -v "${CHROME:-google-chrome}" >/dev/null 2>&1 && python3 -c 'import websocket' 2>/dev/null; then
  run_suite "$ROOT/tests/e2e/chrome_extension_e2e.py"
else
  echo "=== chrome_extension_e2e.py skipped (needs google-chrome and python3-websocket) ==="
fi
exit "$status"
