#!/usr/bin/env bash
# Aegis Vault – check (and optionally harden) a Linux machine that peer testers
# will attack while logged in as the same desktop user (BUG-043).
#
# The app cannot fix these system settings itself; each one closes an attack a
# same-user tester could otherwise demonstrate without root:
#
#   * kernel.yama.ptrace_scope = 2   – no debugger attachment to the app or to its
#                                      WebKit process (where the master password is typed),
#                                      not even to a copy the tester launches.
#   * fs.suid_dumpable = 0           – no core dumps of privileged processes.
#   * Wayland login session          – on X11 any program can read keystrokes, screen and clipboard.
#   * root-owned app binaries        – a user-writable build (e.g. ./start.sh from the repo) can
#                                      simply be replaced by a tester.
#   * no plaintext CSV exports, no debug variables in login scripts.
#   * optional: no unencrypted swap.
#
# Usage (as root):
#   sudo bash password-manager/scripts/harden-vm.sh --user alice            # check only, changes nothing
#   sudo bash password-manager/scripts/harden-vm.sh --user alice --apply    # apply the safe fixes
#   sudo bash password-manager/scripts/harden-vm.sh --user alice --apply --disable-swap
#
# Every changed system file is backed up next to itself as <file>.aegis-bak.
set -euo pipefail

TARGET_USER=""
APPLY=0
DISABLE_SWAP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --user) TARGET_USER="${2:-}"; shift 2 ;;
    --apply) APPLY=1; shift ;;
    --disable-swap) DISABLE_SWAP=1; shift ;;
    -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
    *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
  esac
done

[ "$(uname -s)" = "Linux" ] || { echo "This script is for Linux." >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "Run as root (sudo)." >&2; exit 2; }
[ -n "$TARGET_USER" ] || { echo "Pass --user <desktop user that runs Aegis Vault>." >&2; exit 2; }
USER_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
[ -n "$USER_HOME" ] && [ -d "$USER_HOME" ] || { echo "Unknown user or no home: $TARGET_USER" >&2; exit 2; }

PASS=0; WARN=0; FIXED=0
ok()    { printf '  \033[32mOK\033[0m    %s\n' "$*"; PASS=$((PASS + 1)); }
warn()  { printf '  \033[33mWARN\033[0m  %s\n' "$*"; WARN=$((WARN + 1)); }
fixed() { printf '  \033[36mFIXED\033[0m %s\n' "$*"; FIXED=$((FIXED + 1)); }
section() { printf '\n\033[1m%s\033[0m\n' "$*"; }
backup() { [ -e "$1" ] && [ ! -e "$1.aegis-bak" ] && cp -p "$1" "$1.aegis-bak"; return 0; }

# --------------------------------------------------------------------------- kernel
section "Kernel settings"
SYSCTL_FILE=/etc/sysctl.d/60-aegis-vault.conf
want_sysctl() { # key value description
  local key="$1" value="$2" what="$3" current
  current="$(sysctl -n "$key" 2>/dev/null || echo missing)"
  if [ "$current" = "$value" ]; then
    ok "$key = $value ($what)"
  elif [ "$APPLY" -eq 1 ] && [ "$current" != "missing" ]; then
    touch "$SYSCTL_FILE"
    sed -i "/^[[:space:]]*${key//./\\.}[[:space:]]*=/d" "$SYSCTL_FILE"
    echo "$key = $value" >>"$SYSCTL_FILE"
    sysctl -q -w "$key=$value"
    fixed "$key = $value (was $current; persisted in $SYSCTL_FILE)"
  else
    warn "$key is $current, should be $value ($what)"
  fi
}
want_sysctl kernel.yama.ptrace_scope 2 "only root may attach debuggers – protects the app and its WebKit process"
want_sysctl fs.suid_dumpable 0 "no core dumps of privileged processes"

# --------------------------------------------------------------------------- display server
section "Login session"
GDM_CONF=""
for f in /etc/gdm3/custom.conf /etc/gdm/custom.conf; do [ -f "$f" ] && GDM_CONF="$f" && break; done
if [ -n "$GDM_CONF" ] && grep -Eq '^[[:space:]]*WaylandEnable[[:space:]]*=[[:space:]]*false' "$GDM_CONF"; then
  if [ "$APPLY" -eq 1 ]; then
    backup "$GDM_CONF"
    sed -i -E 's/^([[:space:]]*WaylandEnable[[:space:]]*=[[:space:]]*false)/#\1  # disabled by harden-vm.sh/' "$GDM_CONF"
    fixed "Wayland re-enabled in $GDM_CONF (takes effect at the next login)"
  else
    warn "Wayland is disabled in $GDM_CONF – X11 lets any program read keystrokes, screen and clipboard"
  fi
elif [ -n "$GDM_CONF" ]; then
  ok "Wayland is not disabled in $GDM_CONF"
else
  warn "GDM not found – make sure the desktop session uses Wayland (Ubuntu's default)"
fi
session_types="$(loginctl list-sessions --no-legend 2>/dev/null | awk -v u="$TARGET_USER" '$3 == u { print $1 }' |
  while read -r s; do loginctl show-session "$s" -p Type --value 2>/dev/null; done | sort -u | tr '\n' ' ' || true)"
case "$session_types" in
  *x11*) warn "$TARGET_USER has an X11 session open ($session_types) – log out and choose the Wayland session" ;;
  *wayland*) ok "$TARGET_USER uses a Wayland session" ;;
  *) warn "no graphical session of $TARGET_USER found – check the session type after login" ;;
esac
desktop="$(loginctl list-sessions --no-legend 2>/dev/null | awk -v u="$TARGET_USER" '$3 == u { print $1 }' |
  while read -r s; do loginctl show-session "$s" -p Desktop --value 2>/dev/null; done | sort -u | tr '\n' ' ' || true)"
case "$desktop" in
  *GNOME*|*gnome*|*ubuntu*) ok "GNOME desktop (auto-lock can use the OS idle time)" ;;
  "") : ;;
  *) warn "desktop is '$desktop' – only GNOME reports idle time to apps; auto-lock then trusts window activity only" ;;
esac

# --------------------------------------------------------------------------- the app itself
section "Installed application"
check_root_owned() { # path label
  local path="$1" label="$2" owner mode
  if [ ! -e "$path" ]; then warn "$label not found at $path"; return; fi
  owner="$(stat -c %U "$path")"; mode="$(stat -c %a "$path")"
  if [ "$owner" = "root" ] && [ $((8#$mode & 8#022)) -eq 0 ]; then
    ok "$label is root-owned and not writable by others ($path, $mode)"
  else
    warn "$label at $path is owned by $owner with mode $mode – a tester could replace it; install the release .deb"
  fi
}
check_root_owned /usr/bin/aegis-vault "Aegis Vault binary"
check_root_owned /usr/bin/aegis-native-host "Browser bridge host"
if pgrep -u "$TARGET_USER" -f 'target/(debug|release)/aegis-vault' >/dev/null 2>&1; then
  warn "$TARGET_USER is running Aegis Vault from a source checkout – use /usr/bin/aegis-vault (release .deb)"
else
  ok "no Aegis Vault running from a source checkout"
fi
for b in google-chrome chromium BraveSoftware/Brave-Browser; do
  manifest="$USER_HOME/.config/$b/NativeMessagingHosts/com.aegis_vault.bridge.json"
  [ -f "$manifest" ] || continue
  host_path="$(sed -n 's/.*"path"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$manifest")"
  if [ "$host_path" = "/usr/bin/aegis-native-host" ]; then
    ok "$b bridge points at the installed host"
  else
    warn "$b bridge points at $host_path – re-run scripts/install-native-host.sh as $TARGET_USER after installing the .deb"
  fi
done
vault_dir="$USER_HOME/.local/share/in.ac.iiitd.aegisvault"
if [ -d "$vault_dir" ]; then
  mode="$(stat -c %a "$vault_dir")"
  if [ "$mode" = "700" ]; then ok "vault folder is private (700)"; else warn "vault folder mode is $mode (expected 700)"; fi
fi

# --------------------------------------------------------------------------- leftovers in the user's files
section "User files"
found_csv=0
while IFS= read -r -d '' f; do
  if head -n 1 "$f" 2>/dev/null | grep -qi 'password'; then
    warn "plaintext password export: $f – delete it (and empty the trash)"
    found_csv=1
  fi
done < <(find "$USER_HOME" -xdev -maxdepth 5 -type f -iname '*.csv' -size -6M -print0 2>/dev/null)
[ "$found_csv" -eq 0 ] && ok "no plaintext password CSV exports found in $USER_HOME"
leak=0
for f in .profile .bashrc .bash_profile .zshrc .pam_environment .config/environment.d; do
  p="$USER_HOME/$f"
  [ -e "$p" ] || continue
  if grep -rEqs 'AEGIS_VAULT_DATA_DIR|AEGIS_SIMULATED_BIOMETRIC|TAURI_WEBVIEW_AUTOMATION|LD_PRELOAD|GTK3?_MODULES|WEBKIT_INSPECTOR' "$p"; then
    warn "$p sets debug or code-loading variables – remove them"
    leak=1
  fi
done
[ "$leak" -eq 0 ] && ok "no debug or code-loading variables in $TARGET_USER's login scripts"

# --------------------------------------------------------------------------- swap
section "Swap (decrypted logins of an unlocked vault can be swapped out)"
plain_swap="$(swapon --show=NAME --noheadings 2>/dev/null | grep -Ev '^/dev/(zram|dm-|mapper/)' || true)"
if [ -z "$plain_swap" ]; then
  ok "no unencrypted swap"
elif [ "$APPLY" -eq 1 ] && [ "$DISABLE_SWAP" -eq 1 ]; then
  backup /etc/fstab
  for s in $plain_swap; do swapoff "$s"; done
  sed -i -E 's|^([^#].*[[:space:]]swap[[:space:]].*)$|#\1  # disabled by harden-vm.sh|' /etc/fstab
  fixed "unencrypted swap disabled ($(echo "$plain_swap" | tr '\n' ' ')) and commented out in /etc/fstab"
else
  warn "unencrypted swap in use: $(echo "$plain_swap" | tr '\n' ' ')(only root can read it; use --disable-swap or zram)"
fi

# --------------------------------------------------------------------------- summary
printf '\n%d ok, %d fixed, %d warnings.' "$PASS" "$FIXED" "$WARN"
if [ "$APPLY" -eq 0 ] && [ "$WARN" -gt 0 ]; then printf ' Re-run with --apply to fix what can be fixed automatically.'; fi
printf '\n'
[ "$WARN" -eq 0 ]
