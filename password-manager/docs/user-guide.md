# Aegis Vault — User Guide

Aegis Vault is a **password manager**: it keeps all your logins in a single, strongly encrypted
file **on your own computer**. Nothing is ever uploaded to the internet or a cloud server. You
protect everything with one **master password**; Aegis Vault does the rest.

This guide is for a first-time user. Download the installer for your system from the link below,
then follow the matching install section:

| You are on | Installer file | Download |
|------------|----------------|----------|
| Linux (Ubuntu/Debian) | `Aegis Vault_1.0.0_amd64.deb` | **[Download for Linux](https://drive.google.com/drive/folders/1AWx4LVOX6MnoerzYqcVPj4a7aI8yL_q8?usp=sharing)** |
| Windows 10 / 11 | `Aegis Vault_1.0.0_x64-setup.exe` | **[Download for Windows](https://drive.google.com/drive/folders/1Z8WCNGYNeO1TugvG1XnKvLwViiuT9_Qp?usp=sharing)** |

> On Google Drive, click **Download** (Drive may warn it "can't scan this file for viruses"
> because it is a program — that is normal; click **Download anyway**). The file usually lands in
> your **Downloads** folder.

It covers **installing**, **finding your way around**, and **every feature in detail**.

> **A note on platforms:** Aegis Vault is developed and tested most thoroughly on **Linux**.
> The Windows build is complete and installs normally, but has had less real-world testing — if
> you have the choice, Linux is the most proven option. Either way, your data is encrypted the
> same way on both.

---

## Contents

1. [Install on Linux](#1-install-on-linux)
2. [Install on Windows](#2-install-on-windows)
3. [First launch: create your vault](#3-first-launch-create-your-vault)
4. [The main window at a glance](#4-the-main-window-at-a-glance)
5. [Logins — add, find, copy, edit](#5-logins--add-find-copy-edit)
6. [Two-factor (2FA / TOTP) codes](#6-two-factor-2fa--totp-codes)
7. [Password generator](#7-password-generator)
8. [Security dashboard](#8-security-dashboard)
9. [Locking, auto-lock and guessing protection](#9-locking-auto-lock-and-guessing-protection)
10. [Forgot your master password? (recovery key)](#10-forgot-your-master-password-recovery-key)
11. [Unlock with Windows Hello / a security key](#11-unlock-with-windows-hello--a-security-key)
12. [Backups and moving to a new computer](#12-backups-and-moving-to-a-new-computer)
13. [Import passwords from your browser](#13-import-passwords-from-your-browser)
14. [Browser extension (optional, advanced)](#14-browser-extension-optional-advanced)
15. [Settings reference](#15-settings-reference)
16. [Where your data is stored](#16-where-your-data-is-stored)
17. [Troubleshooting](#17-troubleshooting)

---

## 1. Install on Linux

**Download:** get **`Aegis Vault_1.0.0_amd64.deb`** from the Linux link —
**[Download for Linux](https://drive.google.com/drive/folders/1AWx4LVOX6MnoerzYqcVPj4a7aI8yL_q8?usp=sharing)**. It lands in your **Downloads**
folder.

### Easiest: the terminal

Open a terminal in the folder that contains the downloaded file (usually `~/Downloads`) and run:

```bash
cd ~/Downloads
```

```bash
sudo apt install "./Aegis Vault_1.0.0_amd64.deb"
```

`apt` installs the app and automatically pulls in the two system libraries it needs
(`libwebkit2gtk-4.1-0` and `libgtk-3-0`). Enter your password when asked.

### Alternative: double-click

Double-click the `.deb` file. If your system opens it in the **Software** app, click
**Install**. (On some Ubuntu versions the Software app cannot handle a local `.deb`; if so, use
the terminal command above — it always works.)

### Start the app

- Open your applications menu and click **Aegis Vault**, **or**
- run `aegis-vault` in a terminal.

The first window is the welcome screen (see [section 3](#3-first-launch-create-your-vault)).

### To uninstall later

```bash
sudo apt remove aegis-vault
```

Your vault file is **not** removed by uninstalling — see [section 16](#16-where-your-data-is-stored).

---

## 2. Install on Windows

**Download:** get **`Aegis Vault_1.0.0_x64-setup.exe`** from the Windows link —
**[Download for Windows](https://drive.google.com/drive/folders/1Z8WCNGYNeO1TugvG1XnKvLwViiuT9_Qp?usp=sharing)**. It lands in your **Downloads**
folder.

1. **Double-click** `Aegis Vault_1.0.0_x64-setup.exe`.
2. **Windows SmartScreen may warn you** ("Windows protected your PC"). This appears because the
   installer is not signed with a paid certificate — it does **not** mean the file is harmful.
   Click **More info → Run anyway**.
3. The installer asks for **administrator permission once** and installs to
   `C:\Program Files\Aegis Vault\`. (Installing there is deliberate: it stops other programs
   from tampering with the app.)
4. If the **WebView2 runtime** is missing (it is built into Windows 11 and most Windows 10),
   the installer downloads it automatically.
5. When it finishes, open **Aegis Vault** from the Start menu.

### To uninstall later

**Settings → Apps → Installed apps → Aegis Vault → Uninstall**, or use **Add or remove
programs**. Your vault file is left in place (see [section 16](#16-where-your-data-is-stored)).

---

## 3. First launch: create your vault

The very first time you open Aegis Vault you will see the welcome screen.

![Welcome screen](screenshots/01-welcome.png)

1. Click **Create a new vault**.
2. Choose a **master password** — at least **12 characters**. The strength meter explains how
   strong it is, and **weak or common passwords are refused** (you will see a message like the
   one below). Tip: click **Suggest a strong passphrase** for a memorable five-word passphrase
   that is both strong and easy to type.

   ![A weak password is rejected](screenshots/02-weak-password-rejected.png)

3. Type the password again to confirm, then click **Create vault**. This takes about a second —
   that deliberate slowness is the protection that makes your password extremely hard to guess.
4. **Save your recovery key.** This is the single most important step.

   ![Your recovery key](screenshots/03-recovery-key.png)

   - The recovery key is a long code that is the **only way back into your vault if you ever
     forget the master password**.
   - **Write it on paper** or save it somewhere safe and offline (not in the same place as your
     computer's login).
   - Tick the confirmation box, type the **last group** of the key to prove you have it, and
     continue.
   - It is **never shown again.** If you lose both the master password *and* the recovery key,
     your data cannot be recovered by anyone — that is the point of the design.

You now land on an empty **Logins** screen, ready to add your first login.

![Empty vault](screenshots/04-empty-vault.png)

---

## 4. The main window at a glance

The thin bar on the **left** is how you move around:

| Icon | Section | What it is |
|------|---------|------------|
| 🔑 | **Logins** | All your saved accounts (the main screen). |
| ✦ | **Generator** | Make strong new passwords and passphrases. |
| 🛡 | **Security** | A dashboard of weak/reused/old passwords and an activity log. |
| ⚙ | **Settings** | Auto-lock time, clipboard, backups, extension, master password, and more. |

At the **bottom left** you always see:

- **Auto-lock in m:ss** — a live countdown to automatic locking (resets whenever you use the
  computer).
- **Lock now** — locks the vault immediately; you will need your master password again.

The status near the top shows whether the vault is **Unlocked**.

---

## 5. Logins — add, find, copy, edit

### Add a login

Click the **+** button (or press **Ctrl + N**). Fill in:

- **Name** — e.g. "GitHub" (required).
- **Website** — e.g. `https://github.com/login`. Only `https://` (and `http://` for local
  testing) addresses are accepted.
- **Username or e-mail.**
- **Password** — type one, or click the **generate** icon (✦) in the field to create a strong
  one on the spot.
- **Two-factor authentication (TOTP)** — optional, see [section 6](#6-two-factor-2fa--totp-codes).
- **Notes** — optional free text (security questions, backup codes…); stored encrypted.
- **Tags** — optional labels separated by commas, e.g. `work, finance`.
- **Favourite** — the ☆ star next to the name marks a login as a favourite.

Click **Save**.

### Find a login

- **Search:** type in the search box (**Ctrl + F**) — it matches the name, username and website.
- **Filters** (tabs above the list):
  - **All** — everything.
  - **Favorites** — only logins you starred.
  - **Needs attention** — logins with a weak or reused password, or no password at all.

### View and use a login

Click a login to open its detail panel on the right.

![Login detail](screenshots/05-login-detail.png)

From here you can:

| Action | How | Notes |
|--------|-----|-------|
| **Copy the username** | Copy icon next to the username | — |
| **Copy the password** | **Copy** button | The clipboard is **cleared automatically** (default 20 s). A countdown is shown so you know how long you have. |
| **Show the password** | Eye icon | It reveals the password, then hides it again after about 20 seconds. |
| **Copy a 2FA code** | Copy icon next to the code | See [section 6](#6-two-factor-2fa--totp-codes). |
| **Show notes** | Eye icon on the notes | Hidden until you ask. |
| **Open the website** | The external-link (↗) icon | Opens the saved address in your browser. |
| **Favourite** | Star icon | Toggle on/off. |
| **Edit** | Pencil icon | Change any field. |
| **Delete** | Trash icon → confirm | — |

When you copy something, a message confirms it and shows the clipboard countdown:

![Password copied, clipboard clearing](screenshots/07-password-copied.png)

> **Why "Copy" instead of autofill?** Aegis Vault never types into web pages and has no access to
> what you are browsing. You stay in control: you copy, you paste. Copied secrets are also kept
> out of the clipboard history and are wiped automatically.

---

## 6. Two-factor (2FA / TOTP) codes

Aegis Vault can act as your authenticator app, generating the six-digit codes many sites ask for
after your password.

1. On the website's 2FA setup page, look for **"Can't scan the QR code?"** — it shows a text
   **secret key** (a string of letters and numbers), or an `otpauth://` link.
2. **Edit** the matching login in Aegis Vault and paste that key (or link) into the
   **Two-factor authentication (TOTP)** field. Save.
3. The login now shows the **current 6-digit code and a countdown**. Click the copy icon to copy
   it, then paste it into the website.

The code changes every 30 seconds, exactly like Google Authenticator or Authy.

---

## 7. Password generator

Open **Generator** to create a strong new secret without tying it to a login yet.

- **Passphrase** — several random words from the EFF word list (easy to type and remember):

  ![Generator — passphrase](screenshots/10-generator-passphrase.png)

- **Password** — choose the length and which character types to include (upper/lower case,
  digits, symbols):

  ![Generator — password](screenshots/11-generator-password.png)

Click **Copy** to put it on the clipboard (same auto-clearing protection as everywhere else).
You can also generate a password directly inside a login with the ✦ icon in its password field.

---

## 8. Security dashboard

Open **Security** to see the health of your vault at a glance.

![Security dashboard](screenshots/09-security-dashboard.png)

It shows a score and lists passwords that are **weak**, **reused** across several logins, **old**,
or **empty**. Click any entry to open that login, generate a stronger password, and save.

Below that is the **activity log** — a record of security events: unlocks (including which device
was used), failed attempts, master-password changes, backups, imports, and whenever a password,
note or 2FA code was copied or revealed. **The log never contains the secrets themselves** — only
that an action happened and when.

---

## 9. Locking, auto-lock and guessing protection

Your vault locks itself so that an unlocked screen can't be abused if you step away.

- **Lock now** (bottom left) locks immediately.
- The vault **locks automatically**:
  - after a period of **inactivity** (default **5 minutes**; change it in Settings — it cannot
    be turned off entirely),
  - when the computer **sleeps**,
  - when you **lock the screen**,
  - and, optionally, when the window is **minimised**.

  ![Locked](screenshots/13-locked.png)

- **Guessing protection:** after 3 wrong master passwords, Aegis Vault makes you **wait**, and
  the wait grows each time (5 s, then 10 s, 20 s, … up to 15 minutes). This is enforced even if
  you close and reopen the app.

  ![Throttled after wrong attempts](screenshots/14-throttled.png)

- The next time you unlock successfully, Aegis Vault **tells you if attempts failed** while you
  were away — a sign someone may have tried to get in.

  ![Failed-attempts warning](screenshots/15-failed-attempts-warning.png)

---

## 10. Forgot your master password? (recovery key)

If you forget the master password, your **recovery key** (from [section 3](#3-first-launch-create-your-vault))
is the way back in.

![Recover with your recovery key](screenshots/16-recover.png)

1. On the lock screen, click **Forgot your master password? Use your recovery key**.
2. Enter the recovery key. Upper/lower case and the dashes do not matter, and typos are detected.
3. Choose a **new master password**.
4. You are given a **brand-new recovery key** — save it; the old one stops working.

> If you have lost **both** the master password and the recovery key, there is no back door.
> The data cannot be decrypted. Keep your recovery key safe.

---

## 11. Unlock with Windows Hello / a security key

*(Optional.)* Instead of typing your master password every time, you can unlock with
**Windows Hello** (face, fingerprint or Hello PIN, on Windows) or a **FIDO2 security key** such
as a YubiKey (Linux/macOS, only in a build made with FIDO2 support).

1. Unlock the vault, open **Settings → Biometric unlock** and click **Set up…**.
2. Give it a name (e.g. "Work laptop" or "Blue YubiKey"), enter your **current master password**,
   and confirm. Windows Hello shows its own prompt; a security key will blink — touch it and
   enter its PIN if asked.
3. Next time, click **Unlock with…** on the lock screen.

Good to know:

- Your **master password is still required** after every restart, at least every 72 hours, and
  after 3 failed attempts — so do not forget it.
- Aegis Vault never sees your face or fingerprint. The hardware checks you and only then releases
  the key that opens the vault.
- Changing the master password or the recovery key removes biometric unlock; set it up again.
- Remove a device in the same Settings section (e.g. if you lose a security key — the master
  password keeps working).
- This feature is newer and has **not yet been tested on real Windows Hello or security-key
  hardware** by the team.

---

## 12. Backups and moving to a new computer

Because everything lives on your computer, **keep backups** — if the vault file and all backups
are lost, the data is gone.

- **Make a backup:** Settings → **Export encrypted backup** saves an `.aegisbackup` file (put
  one on a USB drive or another safe place). It is encrypted and opens with the master password
  you had **at the time of the export**.
- **New computer, or vault damaged:** on the welcome screen choose **Restore from an encrypted
  backup**, pick the file, and enter its master password.
- **Merge a backup into your current vault:** Settings → **Import from an Aegis backup** adds the
  entries from a backup to the vault you already have open.

---

## 13. Import passwords from your browser

Settings → **Import from browser (CSV)**:

1. Export your passwords from your browser:
   - **Chrome / Brave / Edge:** Settings → Passwords → Export.
   - **Firefox:** `about:logins` → ⋯ → Export.
   - **Bitwarden:** export as `.csv`.
2. In Aegis Vault, choose that file. A **preview** shows what will be imported (passwords are not
   displayed) and any warnings.
3. Click **Import**, then **Delete the CSV file** — that exported file contains **all your
   passwords in plain text**, so removing it right away is important. Aegis Vault offers to
   delete it for you.

---

## 14. Browser extension (optional, advanced)

Aegis Vault has an optional Chrome/Edge/Brave/Firefox extension that copies a login's username,
password or 2FA code for the exact site you are on. It never sees your passwords — the desktop app
puts the value on the clipboard itself, after you approve the site.

> **Note for installer users:** setting up the extension currently requires the **project source
> files** (to register the browser "bridge" and to load the extension), which are **not** part of
> the `.deb` / `.exe` installer. If you only installed from the installer, the simplest way to use
> Aegis Vault is to **copy and paste** straight from the app ([section 5](#5-logins--add-find-copy-edit)).
> If you do have the project folder, see its `README.md` → *Browser extension* for the full steps.

When it is set up, you click the Aegis Vault toolbar icon on a login page (or press
**Alt + Shift + V**), approve the site once in the desktop app, and then use **Copy username /
Copy password / Copy 2FA code**. Logins are offered only for the exact website they were saved
for — look-alike addresses get nothing.

---

## 15. Settings reference

| Setting | Default | Range / notes |
|---------|---------|---------------|
| Lock after inactivity | 5 min | 1 min – 1 h (cannot be disabled) |
| Clear copied secrets after | 20 s | 10 – 90 s |
| Lock when my screen locks | on | — |
| Lock when the window is minimised | off | — |
| Allow the browser extension | off | turns the bridge on/off |
| Biometric unlock | not set up | up to 4 devices / security keys |
| Change master password | — | re-encrypts the vault; gives a new recovery key |
| Generate a new recovery key | — | invalidates the old key |
| Import from browser (CSV) | — | see [section 13](#13-import-passwords-from-your-browser) |
| Export / restore / merge backup | — | see [section 12](#12-backups-and-moving-to-a-new-computer) |

![Settings](screenshots/12-settings.png)

Changes that **weaken** protection (e.g. a longer auto-lock, turning off a safeguard, removing a
device) ask you to re-enter your **master password** first.

---

## 16. Where your data is stored

One encrypted file, on your computer only:

- **Linux:** `~/.local/share/in.ac.iiitd.aegisvault/vault.enc`
- **Windows:** `%LOCALAPPDATA%\in.ac.iiitd.aegisvault\vault\vault.enc`
- **macOS:** `~/Library/Application Support/in.ac.iiitd.aegisvault/vault.enc`

Only encrypted data is kept there — even someone who copies the file cannot read it without your
master password or recovery key. Uninstalling the app does **not** delete this file. Keep regular
encrypted backups ([section 12](#12-backups-and-moving-to-a-new-computer)).

---

## 17. Troubleshooting

| Problem | What to do |
|---------|-----------|
| **Linux:** double-clicking the `.deb` does nothing useful | Use the terminal command in [section 1](#1-install-on-linux) — it always works and installs the needed libraries. |
| **Linux:** blank / white window on some graphics cards | Start it with `WEBKIT_DISABLE_DMABUF_RENDERER=1 aegis-vault`. |
| **Linux:** "error … libwebkit2gtk-4.1" | Install via `sudo apt install ./Aegis\ Vault_1.0.0_amd64.deb` so the libraries come with it. |
| **Windows:** "Windows protected your PC" | Click **More info → Run anyway**. The installer is unsigned, not harmful. |
| **Windows:** app won't start / blank window | Make sure the **WebView2 runtime** is installed (re-run the setup; it adds it). |
| **"Aegis Vault is already running"** | Only one window may use a vault at a time. Close the other one. |
| **Vault reported as damaged** | On the welcome screen choose **Restore the previous version** or restore an encrypted backup — nothing is deleted. |
| **Forgot the master password** | Use your recovery key — [section 10](#10-forgot-your-master-password-recovery-key). |
| **Locked out after wrong tries** | That is the guessing protection; wait for the countdown and try again. |

---

*Aegis Vault — CSE 347/652 | DES306/525 Usable Security and Privacy, IIIT-Delhi. Your secrets stay
on your machine.*
