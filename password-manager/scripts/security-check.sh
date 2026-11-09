#!/usr/bin/env bash
# One-shot security & quality gate. Run from anywhere:
#   scripts/security-check.sh
# Fails (non-zero exit) if any check fails.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
# shellcheck disable=SC1091
[ -f "$HOME/.cargo/env" ] && source "$HOME/.cargo/env"

failures=0
run() {
  local name="$1"; shift
  printf '\n\033[1m==> %s\033[0m\n' "$name"
  if "$@"; then
    printf '\033[32mPASS\033[0m %s\n' "$name"
  else
    printf '\033[31mFAIL\033[0m %s\n' "$name"
    failures=$((failures + 1))
  fi
}

run "Rust formatting"                cargo fmt --all --check
run "Rust lints (clippy, deny warnings)" cargo clippy --workspace --all-targets -- -D warnings
run "Rust unit, integration, security & fuzz tests" cargo test --workspace --quiet

windows_check() {
  # Compiles and lints the whole workspace (incl. the Windows-only crate
  # aegis-winsys, named-pipe bridge and process hardening) for Windows.
  # Needs: rustup target add x86_64-pc-windows-msvc, and llvm-rc (LLVM).
  local target=x86_64-pc-windows-msvc rc sidecar created=0 status
  if ! rustup target list --installed 2>/dev/null | grep -qx "$target"; then
    echo "skipped: rustup target add $target"; return 0
  fi
  rc="$(command -v llvm-rc || ls /usr/lib/llvm-*/bin/llvm-rc 2>/dev/null | sort -V | tail -n1)"
  if [ -z "$rc" ]; then echo "skipped: llvm-rc not found (install llvm)"; return 0; fi
  # tauri-build insists that the sidecar exists; an empty placeholder is
  # enough for type-checking (it is git-ignored and removed again).
  sidecar="apps/desktop/src-tauri/binaries/aegis-native-host-$target.exe"
  if [ ! -e "$sidecar" ]; then mkdir -p "$(dirname "$sidecar")"; : > "$sidecar"; created=1; fi
  PATH="$(dirname "$rc"):$PATH" cargo clippy --quiet --target "$target" --workspace --all-targets -- -D warnings
  status=$?
  [ "$created" -eq 1 ] && rm -f "$sidecar"
  return "$status"
}
run "Windows build check (clippy, x86_64-pc-windows-msvc)" windows_check

binary_hardening() {
  # Release binaries (if built): position-independent, full RELRO (immediate
  # binding), non-executable stack, release profile with overflow checks.
  grep -A3 '^\[profile.release\]' Cargo.toml | grep -q 'overflow-checks = true' || { echo "release profile lacks overflow-checks"; return 1; }
  local bin found=0
  for bin in target/release/aegis-vault target/release/aegis-native-host; do
    [ -f "$bin" ] || continue
    found=1
    readelf -hW "$bin" | grep -q 'DYN (Position-Independent' || { echo "$bin: not PIE"; return 1; }
    readelf -lW "$bin" | grep -q 'GNU_RELRO' || { echo "$bin: no RELRO"; return 1; }
    readelf -dW "$bin" | grep -q 'BIND_NOW' || { echo "$bin: RELRO is not full (no BIND_NOW)"; return 1; }
    readelf -lW "$bin" | grep 'GNU_STACK' | grep -q 'RWE' && { echo "$bin: executable stack"; return 1; }
  done
  [ "$found" -eq 1 ] || echo "no release binaries built yet: profile checked only"
  return 0
}
if command -v readelf >/dev/null 2>&1; then
  run "Release binary hardening (PIE, full RELRO, NX, overflow checks)" binary_hardening
fi
if command -v cargo-audit >/dev/null 2>&1; then
  run "Rust dependency advisories (cargo audit)" cargo audit --deny warnings
else
  echo "cargo-audit not installed: cargo install cargo-audit --locked"; failures=$((failures + 1))
fi
if command -v cargo-deny >/dev/null 2>&1; then
  run "Rust supply chain: licences, sources, bans (cargo deny)" cargo deny --log-level error check
else
  echo "cargo-deny not installed: cargo install cargo-deny --locked"; failures=$((failures + 1))
fi
npm_scripts_disabled() {
  local d
  for d in apps/desktop apps/extension; do
    grep -qx 'ignore-scripts=true' "$d/.npmrc" 2>/dev/null || { echo "$d/.npmrc must set ignore-scripts=true"; return 1; }
  done
}
run "npm dependency install scripts disabled" npm_scripts_disabled
run "Frontend dependency advisories (npm audit)" npm --prefix apps/desktop audit --audit-level=low
run "Extension dependency advisories (npm audit)" npm --prefix apps/extension audit --audit-level=low
run "Frontend type check (strict)"   npm --prefix apps/desktop run --silent typecheck
run "Frontend lint (incl. security rules)" npm --prefix apps/desktop run --silent lint
run "Extension type check (strict)"  npm --prefix apps/extension run --silent typecheck

secret_scan() {
  # Private keys, cloud tokens and obvious hard-coded credentials in tracked sources.
  local hits
  hits=$(grep -rInE --exclude-dir={target,node_modules,dist,gen,.git} \
    -e '-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----' \
    -e 'AKIA[0-9A-Z]{16}' \
    -e 'ghp_[0-9A-Za-z]{36}' \
    -e 'xox[baprs]-[0-9A-Za-z-]{10,}' \
    . || true)
  if [ -n "$hits" ]; then echo "$hits"; return 1; fi
}
run "Secret scan" secret_scan

command_lists_match() {
  # The IPC allow-list exists in three places that must agree exactly:
  # build.rs (permissions), capabilities/main.json (grants) and the isolation
  # hook (apps/desktop/isolation/index.js).
  python3 - <<'PY'
import json, re, sys
base = "apps/desktop"
build = set(re.findall(r'"([a-z_]+)"', open(f"{base}/src-tauri/build.rs").read().split("const COMMANDS")[1].split("];")[0]))
caps = {p[len("allow-"):].replace("-", "_") for p in json.load(open(f"{base}/src-tauri/capabilities/main.json"))["permissions"] if p.startswith("allow-")}
hook = set(re.findall(r"'([a-z_]+)'", open(f"{base}/isolation/index.js").read().split("const COMMANDS = [")[1].split("];")[0]))
ok = build == caps == hook
if not ok:
    print("build.rs vs capabilities:", sorted(build ^ caps))
    print("build.rs vs isolation hook:", sorted(build ^ hook))
sys.exit(0 if ok else 1)
PY
}
run "IPC allow-list identical in build.rs, capabilities and isolation hook" command_lists_match

unsafe_scan() {
  # `unsafe` is allowed only in the four audited modules (OS integration + locked key pool).
  local hits
  hits=$(grep -rln --include='*.rs' -E '\bunsafe\s*\{' crates apps tests | grep -vE 'apps/desktop/src-tauri/src/platform.rs|crates/native-host/src/main.rs|crates/winsys/src/lib.rs|crates/crypto/src/locked.rs' || true)
  if [ -n "$hits" ]; then echo "unexpected unsafe code in: $hits"; return 1; fi
}
run "Unsafe code confined to audited modules" unsafe_scan

no_secret_logging() {
  # No println!/eprintln!/dbg! of anything in the security crates.
  local hits
  hits=$(grep -rnE '(println!|eprintln!|dbg!)\(' crates/*/src apps/desktop/src-tauri/src | grep -v 'internal error and closed' || true)
  if [ -n "$hits" ]; then echo "$hits"; return 1; fi
}
run "No logging in security code" no_secret_logging

printf '\n'
if [ "$failures" -eq 0 ]; then
  printf '\033[32mAll security checks passed.\033[0m\n'
else
  printf '\033[31m%d check(s) failed.\033[0m\n' "$failures"
  exit 1
fi
