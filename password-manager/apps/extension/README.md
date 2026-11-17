# Aegis Vault browser extension

Chrome, Edge, Brave, Chromium and Firefox. The extension **copies** a login's username, password or
2FA code for the site you are on. It never sees a password: the desktop app puts the value on the OS
clipboard itself (history-excluded, auto-cleared). There is deliberately **no autofill** and no
content script, so a web page has no way to talk to the extension.

```
toolbar popup ──▶ background worker ──▶ aegis-native-host ──▶ Aegis Vault desktop app
  (UI only)      (owns native I/O)      (Rust, validates)      (vault, approval, clipboard)
```

The worker exists because the desktop app's approval prompt takes focus and browsers close a popup
that loses focus. The worker keeps the request alive, so your "Allow" is not lost; click the toolbar
icon again and the result is there. The toolbar badge shows `…` (waiting), a number (logins found),
`✓` (copied) or `!` (problem).

## Build, load, test

```bash
npm install
npm run build          # → dist/chrome and dist/firefox
npm run typecheck      # strict TypeScript
npm test               # build + unit tests (validation, worker against a fake browser API)
```

Register the native host once (`../../scripts/install-native-host.sh`, or the `.ps1` on Windows),
then:

* **Chrome / Edge / Brave:** `chrome://extensions` → Developer mode → Load unpacked → `dist/chrome`.
* **Firefox:** `about:debugging#/runtime/this-firefox` → Load Temporary Add-on → `dist/firefox/manifest.json`.

Then turn on **Settings → Allow the browser extension** in Aegis Vault.

## What the build enforces

`scripts/verify-manifests.mjs` runs on every build and fails it if:

* `permissions` is anything other than exactly `nativeMessaging` + `activeTab`;
* a manifest adds `content_scripts`, `host_permissions`, `externally_connectable`,
  `web_accessible_resources` or similar;
* the Chrome manifest `key` no longer produces the extension id pinned in
  `crates/ipc/src/bridge.rs` (`EXTENSION_ID`), or the Firefox `gecko.id` differs from
  `FIREFOX_EXTENSION_ID` there.

## Files

| File | Purpose |
|------|---------|
| `src/shared.ts` | Message types, strict validation, origin rules, user-facing error text |
| `src/background.ts` | Native-host calls, per-site result cache (memory only, 60 s), toolbar badge |
| `src/popup.ts` | UI: list logins, copy buttons, clipboard countdown, refresh, lock |
| `static/manifest.chrome.json` / `manifest.firefox.json` | Per-browser manifests (service worker vs. event page, pinned ids) |
| `tests/` | `node --test` suites for the validation layer and the worker |
