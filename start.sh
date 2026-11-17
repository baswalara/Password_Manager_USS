#!/usr/bin/env bash
# Aegis Vault – one-command setup and launch for Linux and macOS.
#
# Installs whatever is missing (system libraries, Rust, Node.js, npm packages),
# builds the browser extension, then starts the app.
#
#   ./start.sh              install dependencies, then run the app (development build)
#   ./start.sh --build      install dependencies, then build the installable package
#                           (.deb on Linux, .app/.dmg on macOS)
#   ./start.sh --deps-only  only install dependencies
#   ./start.sh --demo       run with a throw-away vault in a temp folder (never touches your real vault)
#
# Windows: use start.bat instead.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PM="$ROOT/password-manager"
DESKTOP="$PM/apps/desktop"
EXTENSION="$PM/apps/extension"
MIN_RUST="1.90"
MIN_NODE_20="20.19"
MIN_NODE_22="22.12"
NVM_VERSION="v0.40.3"

MODE="run"
DEMO=0
for arg in "$@"; do
  case "$arg" in
    --build) MODE="build" ;;
    --deps-only) MODE="deps" ;;
    --demo) DEMO=1 ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *) echo "Unknown option: $arg (see ./start.sh --help)" >&2; exit 2 ;;
  esac
done

bold() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
ok() { printf '    \033[32m✓\033[0m %s\n' "$*"; }
die() { printf '\033[31mError:\033[0m %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

# version_ge A B  →  true if version A >= version B
version_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" = "$2" ]; }

OS="$(uname -s)"
case "$OS" in
  Linux) PLATFORM="linux" ;;
  Darwin) PLATFORM="macos" ;;
  *) die "Unsupported OS '$OS'. On Windows run start.bat." ;;
esac

as_root() {
  if [ "$(id -u)" -eq 0 ]; then "$@"; else
    have sudo || die "sudo is required to install system packages. Install them manually (see README.md)."
    sudo "$@"
  fi
}

# ---------------------------------------------------------------------------
# 1. System libraries
# ---------------------------------------------------------------------------
linux_libs_present() {
  have pkg-config || return 1
  have cc || return 1
  pkg-config --exists webkit2gtk-4.1 javascriptcoregtk-4.1 libsoup-3.0 gtk+-3.0 librsvg-2.0 openssl || return 1
  pkg-config --exists ayatana-appindicator3-0.1 || pkg-config --exists appindicator3-0.1 || return 1
  [ -e /usr/include/xdo.h ] || return 1
}

install_linux_libs() {
  bold "System libraries (WebKitGTK 4.1, GTK 3, build tools)"
  if linux_libs_present; then ok "already installed"; return; fi
  echo "    Missing libraries – installing them (you may be asked for your password)."
  if have apt-get; then
    as_root apt-get update
    as_root apt-get install -y build-essential curl wget file pkg-config libssl-dev libgtk-3-dev \
      libwebkit2gtk-4.1-dev libxdo-dev libayatana-appindicator3-dev librsvg2-dev
  elif have dnf; then
    as_root dnf install -y webkit2gtk4.1-devel openssl-devel curl wget file libxdo-devel \
      libappindicator-gtk3-devel librsvg2-devel gcc gcc-c++ make pkgconf-pkg-config
  elif have pacman; then
    as_root pacman -Syu --needed --noconfirm webkit2gtk-4.1 base-devel curl wget file openssl \
      appmenu-gtk-module libappindicator-gtk3 librsvg xdotool
  else
    die "Unknown package manager. Install WebKitGTK 4.1, GTK 3, librsvg, libxdo, appindicator and a C toolchain (see https://tauri.app/start/prerequisites/)."
  fi
  linux_libs_present || die "System libraries are still missing after installation (see the messages above)."
  ok "installed"
}

install_macos_tools() {
  bold "Xcode command line tools"
  if xcode-select -p >/dev/null 2>&1; then ok "already installed"; return; fi
  xcode-select --install || true
  die "Finish the Xcode command line tools installation in the dialog that opened, then run ./start.sh again."
}

# ---------------------------------------------------------------------------
# 2. Rust
# ---------------------------------------------------------------------------
install_rust() {
  bold "Rust toolchain (minimum $MIN_RUST)"
  # shellcheck disable=SC1091
  [ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
  if ! have cargo; then
    echo "    Installing Rust with rustup (official installer from https://sh.rustup.rs)…"
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal -c rustfmt -c clippy
    # shellcheck disable=SC1091
    . "$HOME/.cargo/env"
  fi
  local v
  v="$(rustc --version | awk '{print $2}')"
  if ! version_ge "$v" "$MIN_RUST"; then
    have rustup || die "Rust $v is older than $MIN_RUST and was not installed with rustup. Please upgrade it."
    echo "    Rust $v is too old – updating…"
    rustup update stable
    rustup default stable
    v="$(rustc --version | awk '{print $2}')"
  fi
  ok "rustc $v"
}

# ---------------------------------------------------------------------------
# 3. Node.js
# ---------------------------------------------------------------------------
node_ok() {
  have node || return 1
  local v
  v="$(node --version | sed 's/^v//')"
  case "$v" in
    20.*) version_ge "$v" "$MIN_NODE_20" ;;
    21.*) return 1 ;;
    22.*) version_ge "$v" "$MIN_NODE_22" ;;
    *) version_ge "$v" "23.0.0" ;;
  esac
}

load_nvm() {
  export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
  # shellcheck disable=SC1091
  [ -s "$NVM_DIR/nvm.sh" ] && . "$NVM_DIR/nvm.sh"
  return 0
}

install_node() {
  bold "Node.js (minimum $MIN_NODE_20 or $MIN_NODE_22)"
  load_nvm
  if have nvm && ! node_ok; then nvm use --lts >/dev/null 2>&1 || true; fi
  if ! node_ok; then
    if [ "$PLATFORM" = "macos" ] && have brew; then
      echo "    Installing Node.js with Homebrew…"
      brew install node
    else
      if ! have nvm; then
        echo "    Installing nvm $NVM_VERSION (official installer from github.com/nvm-sh/nvm)…"
        curl -o- "https://raw.githubusercontent.com/nvm-sh/nvm/$NVM_VERSION/install.sh" | PROFILE=/dev/null bash
        load_nvm
      fi
      echo "    Installing the current Node.js LTS with nvm…"
      nvm install --lts
      nvm use --lts
    fi
  fi
  node_ok || die "Node.js $(node --version 2>/dev/null || echo 'not found') is too old. Install Node 22 LTS or newer."
  ok "node $(node --version), npm $(npm --version)"
}

# ---------------------------------------------------------------------------
# 4. Project packages
# ---------------------------------------------------------------------------
npm_install() {
  local dir="$1"
  if [ ! -d "$dir/node_modules" ] || [ "$dir/package-lock.json" -nt "$dir/node_modules/.package-lock.json" ]; then
    (cd "$dir" && npm ci --no-audit --no-fund)
  fi
  ok "$(basename "$dir") packages ready"
}

install_project() {
  bold "Project packages"
  npm_install "$DESKTOP"
  npm_install "$EXTENSION"
  (cd "$EXTENSION" && npm run --silent build)
  ok "browser extension built: password-manager/apps/extension/dist/{chrome,firefox}"
}

# ---------------------------------------------------------------------------
# 5. Browser extension bridge (Linux; Chrome, Chromium, Brave, Firefox)
# ---------------------------------------------------------------------------
register_bridge() {
  local app="$1"
  [ "$PLATFORM" = "linux" ] || return 0
  bold "Browser extension bridge"
  # The desktop app only talks to the native host that sits next to the app
  # binary that is running, so the browser is pointed at *this* build.
  if "$PM/scripts/install-native-host.sh" --app "$app" --quiet; then
    ok "native host registered for $app"
    echo "    One-time step in Chrome/Brave: open chrome://extensions, turn on Developer mode,"
    echo "    click 'Load unpacked' and choose: $EXTENSION/dist/chrome"
    echo "    Firefox: about:debugging#/runtime/this-firefox → Load Temporary Add-on → $EXTENSION/dist/firefox/manifest.json"
    echo "    Then in Aegis Vault: Settings → Allow the browser extension."
  else
    echo "    (skipped – browser bridge not registered; the app works without it)"
  fi
}

# ---------------------------------------------------------------------------
if [ "$PLATFORM" = "linux" ]; then install_linux_libs; else install_macos_tools; fi
install_rust
install_node
install_project

case "$MODE" in
  deps)
    bold "All dependencies are installed."
    echo "    Run ./start.sh to start the app."
    ;;
  build)
    bold "Building the installable package (release build – takes a few minutes)"
    if [ "$PLATFORM" = "linux" ]; then
      (cd "$DESKTOP" && npm run app:build -- --bundles deb)
      echo
      ok "Package: $(ls "$PM"/target/release/bundle/deb/*.deb)"
      echo "    Install it with:  sudo apt install \"$(ls "$PM"/target/release/bundle/deb/*.deb)\""
      echo "    Then point the browser extension at the installed app:  password-manager/scripts/install-native-host.sh"
    else
      (cd "$DESKTOP" && npm run app:build -- --bundles app,dmg)
      echo
      ok "App bundle: $PM/target/release/bundle/macos/"
      ok "Disk image: $(ls "$PM"/target/release/bundle/dmg/*.dmg 2>/dev/null || echo 'not produced')"
    fi
    ;;
  run)
    register_bridge "$PM/target/debug/aegis-vault"
    bold "Starting Aegis Vault (development build – the first build takes a few minutes)"
    if [ "$DEMO" -eq 1 ]; then
      AEGIS_VAULT_DATA_DIR="$(mktemp -d "${TMPDIR:-/tmp}/aegis-demo-XXXXXX")"
      export AEGIS_VAULT_DATA_DIR
      echo "    Demo mode: throw-away vault in $AEGIS_VAULT_DATA_DIR"
    fi
    cd "$DESKTOP"
    exec npm run app:dev
    ;;
esac
