# Aegis Vault – User Guide

Aegis Vault keeps your logins in one encrypted file on this computer. Nothing is uploaded.

## 1. First start: create your vault

1. Click **Create a new vault**.
2. Choose a **master password** of at least 12 characters. The meter explains how strong it
   is; weak or common passwords are refused. Tip: click **Suggest a strong passphrase** for a
   memorable 5-word passphrase.
3. Type it again and click **Create vault** (takes about a second – that slowness is what
   protects you against password-guessing).
4. **Save your recovery key.** It is the only way back in if you forget the master password.
   Write it on paper or store it somewhere safe and offline, tick the box, type its last group
   to confirm, and continue. It is never shown again.

## 2. Everyday use

| Task | How |
|------|-----|
| Add a login | **+** (or `Ctrl+N`) → name, website, username, password → **Save**. Click ✦ in the password field to generate a strong one. |
| Find a login | Type in the search box (`Ctrl+F`). Filters: All · Favorites · Needs attention. |
| Copy a password | Open the login → **Copy**. The clipboard is cleared automatically (default 20 s); the timer is shown at the bottom left. |
| See a password | Click the eye icon. It hides again after 20 seconds. |
| Two-factor codes | Paste the "can't scan the QR code?" key or `otpauth://` link into **Two-factor authentication** when editing a login. The current code and its countdown appear on the login. |
| Secure notes | Stored encrypted; shown only when you click the eye icon. |
| Favourites | Click the ☆ on a login. |
| Delete | Trash icon → confirm. |
| Open the website | Arrow icon next to the website. |

## 3. Locking

* **Lock now** (padlock at the bottom left) locks immediately.
* The vault also locks by itself after inactivity (default 5 minutes – Settings → *Lock after
  inactivity*), when the computer sleeps, when you lock the screen, and optionally when the
  window is minimised.
* After 3 wrong passwords you must wait before trying again (5 s, then 10 s, 20 s …). If
  someone tried to guess your password, you are told how many attempts failed the next time
  you unlock.

## 4. Forgot the master password?

On the lock screen click **Forgot your master password? Use your recovery key**, enter the key
(dashes and lower/upper case do not matter; typos are detected) and choose a new master
password. You then receive a **new** recovery key – the old one stops working.

## 5. Security dashboard

**Security** shows a score and lists weak, reused, old and empty passwords. Click an entry to
open it, generate a new password, and save. The activity log lists security events (unlocks,
failed attempts, password changes, backups, imports) – never passwords.

## 6. Generator

**Generator** creates passphrases (random words from the EFF list) or passwords (choose length
and character types). **Copy** uses the same auto-clearing clipboard.

## 7. Backups and moving to a new computer

* Settings → **Export encrypted backup** saves an `.aegisbackup` file (keep one on a USB
  drive). It opens with the master password you have *at the time of the export*.
* New computer / damaged vault: on the welcome screen choose **Restore from an encrypted
  backup**, pick the file and enter its master password.
* Settings → **Import from an Aegis backup** adds entries from a backup to your current vault.

## 8. Importing from your browser

Settings → **Import from browser (CSV)**:

1. Export your passwords from Chrome/Brave/Edge (Settings → Passwords → Export), Firefox
   (about:logins → ⋯ → Export) or Bitwarden (.csv).
2. Choose the file. A preview shows what will be imported (passwords are not displayed) and any
   warnings.
3. Click **Import**, then **Delete the CSV file** – it contains all your passwords in plain text.

## 9. Browser extension (optional, Linux and Windows)

1. Install the bridge once (from the `password-manager` folder): Linux `scripts/install-native-host.sh`,
   Windows `powershell -ExecutionPolicy Bypass -File scripts\install-native-host.ps1`.
2. Chrome/Chromium/Brave (or Edge on Windows): open `chrome://extensions` / `edge://extensions`, enable **Developer mode**, click
   **Load unpacked** and select `apps/extension/dist/chrome`.
   Firefox: open `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on** and select
   `apps/extension/dist/firefox/manifest.json` (temporary add-ons disappear when Firefox quits).
3. In Aegis Vault: Settings → **Allow the browser extension**.
4. On a login page click the Aegis Vault toolbar icon. The first time for each site, Aegis
   Vault asks you to **Allow** – check that the address shown is the site you are on. Then use
   **Copy username / Copy password / Copy 2FA code** and paste into the page. The list stays open, so you can copy the
   username, paste it, then copy the password. A countdown shows when the clipboard will be cleared. If the browser
   closes the popup while you approve in the desktop app, just click the toolbar icon again.

The extension never sees your passwords: the desktop app copies them itself. Logins are offered
only on the exact website they were saved for (look-alike addresses get nothing).

## 10. Settings overview

| Setting | Default | Range |
|---------|---------|-------|
| Lock after inactivity | 5 min | 1 min – 1 h (cannot be disabled) |
| Clear copied secrets after | 20 s | 10 – 90 s |
| Lock when my screen locks | on | – |
| Lock when the window is minimised | off | – |
| Allow the browser extension | off | – |
| Change master password / new recovery key | – | both re-encrypt the vault with a new key |

## 11. Where is my data?

* Linux: `~/.local/share/in.ac.iiitd.aegisvault/vault.enc`
* Windows: `%LOCALAPPDATA%\in.ac.iiitd.aegisvault\vault\vault.enc`
* macOS: `~/Library/Application Support/in.ac.iiitd.aegisvault/vault.enc`

Only encrypted data is stored there.
Keep regular encrypted backups – if the file and all backups are lost, the data is gone.
