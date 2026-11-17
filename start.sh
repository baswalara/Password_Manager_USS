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
#   ./start.sh --reset      forgot the master password AND lost the recovery key? Saves the app and
#                           the current (locked) vault as a zip in vault-resets/, removes the vault,
#                           then starts the app fresh. Unzip that file and run ./start.sh inside it
#                           to get back to the old vault.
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
RESET=0
for arg in "$@"; do
  case "$arg" in
    --build) MODE="build" ;;
    --deps-only) MODE="deps" ;;
    --demo) DEMO=1 ;;
    --reset) RESET=1 ;;
    -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
    *) echo "Unknown option: $arg (see ./start.sh --help)" >&2; exit 2 ;;
  esac
done
if [ "$RESET" -eq 1 ] && { [ "$MODE" != "run" ] || [ "$DEMO" -eq 1 ]; }; then
  echo "--reset cannot be combined with other options." >&2; exit 2
fi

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

# ---------------------------------------------------------------------------
# 0. Where the vault lives, and --reset
# ---------------------------------------------------------------------------
APP_ID="in.ac.iiitd.aegisvault"
SAVED_VAULT="$ROOT/saved-vault"
if [ -d "$SAVED_VAULT" ]; then
  # This folder was unzipped from a --reset archive: it keeps its own vault in
  # saved-vault/ and never touches the vault installed on this computer. The
  # app (development build) keeps the rollback witness next to that folder.
  IN_ARCHIVE=1
  VAULT_DIR="$SAVED_VAULT"
  WITNESS="$ROOT/saved-vault.rollback-witness.json"
elif [ "$PLATFORM" = "linux" ]; then
  IN_ARCHIVE=0
  VAULT_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/$APP_ID"
  WITNESS="${XDG_CONFIG_HOME:-$HOME/.config}/$APP_ID/rollback-witness.json"
else
  IN_ARCHIVE=0
  VAULT_DIR="$HOME/Library/Application Support/$APP_ID"
  WITNESS="$VAULT_DIR.rollback-witness.json"
fi

app_running() { pgrep -x aegis-vault >/dev/null 2>&1; }

# NUL-separated list of the project's own files (no build output, no
# installers, no earlier reset archives), relative to $ROOT.
list_project_files() {
  if [ -d "$ROOT/.git" ] && have git; then
    git -C "$ROOT" ls-files -z --cached --others --exclude-standard
  else
    (cd "$ROOT" && find . \( -name .git -o -name target -o -name node_modules -o -name dist \
        -o -name .build -o -path ./saved-vault -o -path ./vault-resets \
        -o -path ./password-manager/release -o -path ./password-manager/apps/desktop/src-tauri/gen \
        -o -path ./password-manager/apps/desktop/src-tauri/binaries \) -prune \
      -o \( -type f -o -type l \) ! -name '*.deb' ! -name '*.exe' ! -name '*.dmg' \
         ! -name '*.msi' ! -name '*.AppImage' ! -name saved-vault.rollback-witness.json -print0)
  fi
}

reset_vault() {
  bold "Reset: save the current vault and the app as a zip, then start with a new vault"
  if app_running; then
    die "Aegis Vault is still running. Close its window (and Ctrl+C its terminal), then run ./start.sh --reset again."
  fi
  if [ ! -f "$VAULT_DIR/vault.enc" ] && [ ! -f "$VAULT_DIR/vault.prev.enc" ]; then
    ok "no vault found in $VAULT_DIR – nothing to reset"
    return
  fi
  have zip || die "'zip' is needed for --reset. Install it (for example: sudo apt install zip) and try again."
  have unzip || die "'unzip' is needed for --reset. Install it (for example: sudo apt install unzip) and try again."

  cat <<EOF
    Only for when you have forgotten the master password AND lost the recovery key.
    (Still have the recovery key? Cancel, run ./start.sh and use "Forgot your master password?".)

    1. This app and your current vault (still locked – nothing is decrypted) are saved as
       a zip file in: $ROOT/vault-resets/
    2. The vault is then removed from: $VAULT_DIR
    3. Aegis Vault starts with the "Create your vault" screen.

    To go back to the old vault later: unzip the file and run ./start.sh inside the unzipped folder.
EOF
  [ -t 0 ] || die "--reset asks for confirmation, so it must be run in a terminal."
  printf '\n    Type RESET to continue (anything else cancels): '
  local answer=""
  read -r answer || true
  [ "$answer" = "RESET" ] || die "Reset cancelled – nothing was changed."

  local stamp name tmp zipfile f
  stamp="$(date +%Y%m%d-%H%M%S)"
  name="aegis-vault-before-reset-$stamp"
  zipfile="$ROOT/vault-resets/$name.zip"
  mkdir -p "$ROOT/vault-resets"
  tmp="$(mktemp -d "${TMPDIR:-/tmp}/aegis-reset-XXXXXX")"
  trap 'rm -rf "$tmp"' EXIT
  mkdir "$tmp/$name" "$tmp/$name/saved-vault"

  echo "    Copying the app…"
  (cd "$ROOT" && list_project_files | while IFS= read -r -d '' f; do
      if [ -e "$f" ] || [ -L "$f" ]; then printf '%s\0' "$f"; fi
    done | tar -c -f - --null -T -) | tar -x -f - -C "$tmp/$name"
  [ -f "$tmp/$name/start.sh" ] || die "Could not copy the app – nothing was changed."

  echo "    Copying the vault…"
  for f in "$VAULT_DIR"/*; do
    [ -f "$f" ] || continue
    [ "$(basename "$f")" = "instance.lock" ] && continue
    cp -p "$f" "$tmp/$name/saved-vault/"
  done
  [ -f "$WITNESS" ] && cp -p "$WITNESS" "$tmp/$name/saved-vault.rollback-witness.json"

  cat > "$tmp/$name/README-RESTORE.txt" <<EOF
Aegis Vault – copy saved by "./start.sh --reset" on $(date '+%Y-%m-%d %H:%M')

This folder is the app exactly as it was, together with the vault that was reset
(saved-vault/). The vault is still encrypted: it opens only with its master
password or its recovery key.

To open the old vault again (Linux / macOS):
  1. unzip $name.zip
  2. cd $name
  3. ./start.sh
     (the first start installs packages and compiles the app – a few minutes)
  4. Enter the old master password, or use "Forgot your master password?" with
     the old recovery key.

This copy only ever uses the vault in its own saved-vault/ folder; it does not
touch the vault of the app installed on this computer. Close any other running
Aegis Vault window first – only one can run at a time.
EOF

  echo "    Writing the zip file…"
  (cd "$tmp" && zip -qry "$zipfile" "$name") || die "Could not write $zipfile – nothing was changed."

  # Check the zip before deleting anything.
  unzip -tq "$zipfile" >/dev/null || die "The zip file failed its check – nothing was changed. ($zipfile)"
  for f in "$tmp/$name/saved-vault"/* "$tmp/$name/start.sh"; do
    unzip -p "$zipfile" "${f#"$tmp"/}" | cmp -s - "$f" \
      || die "The zip file is missing $(basename "$f") – nothing was changed. ($zipfile)"
  done
  rm -rf "$tmp"
  trap - EXIT
  ok "saved: $zipfile ($(du -h "$zipfile" | cut -f1))"

  if [ "$IN_ARCHIVE" -eq 1 ]; then
    # Keep saved-vault/ (empty) so this copy keeps using its own folder.
    find "$VAULT_DIR" -mindepth 1 -delete
  else
    rm -rf "$VAULT_DIR"
  fi
  rm -f "$WITNESS"
  [ "$PLATFORM" = "linux" ] && [ "$IN_ARCHIVE" -eq 0 ] && rmdir "$(dirname "$WITNESS")" 2>/dev/null || true
  ok "old vault removed – the app will start with \"Create your vault\""
  echo "    Save the new recovery key this time!"
}

if [ "$RESET" -eq 1 ]; then reset_vault; fi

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
    elif [ "$IN_ARCHIVE" -eq 1 ]; then
      AEGIS_VAULT_DATA_DIR="$SAVED_VAULT"
      export AEGIS_VAULT_DATA_DIR
      echo "    Using the vault saved in this folder: $SAVED_VAULT"
    fi
    cd "$DESKTOP"
    exec npm run app:dev
    ;;
esac
