# Secondary Research: Comparative Analysis and Literature

Method M1 of the [study protocol](study-protocol.md). Goal: learn from existing password
managers and published user studies **before** designing, and derive the design themes that
the prototype is built around ([design-prototypes.md](design-prototypes.md)).

Product facts are compiled from each product's public documentation and website. Features and
plans change often, so this table describes the general approach of each product, not every
plan or version; re-check any detail you quote on the poster against the current docs.

## 1. Comparative analysis of existing applications

| Aspect | Bitwarden | KeePassXC | 1Password | Google Password Manager (Chrome) |
|--------|-----------|-----------|-----------|----------------------------------|
| Where data lives | Encrypted vault synced through Bitwarden's cloud (self-hosting possible) | Local `.kdbx` file; user syncs it themselves | Encrypted vault in 1Password's cloud | Google account, synced across Chrome/Android |
| Unlock secret | Master password (PBKDF2 by default, Argon2id optional) | Master password, optional key file / hardware key; Argon2 KDF | Account password **plus** a 128-bit Secret Key stored on devices | Google account / device screen lock |
| Recovery if master password forgotten | None for the vault itself (emergency access for paid plans) | None | Printable "Emergency Kit"; family/team admins can recover | Google account recovery |
| Browser integration | Extension with autofill (inline menu, keyboard shortcuts) | KeePassXC-Browser extension over native messaging; the desktop app asks the user to allow each site | Extension with autofill | Built in; autofill and auto-save |
| Weak/reused password report | Vault health reports (some on paid plans) | Database "Health Check", optional breach check | Watchtower | Password Checkup |
| 2FA codes | Built-in authenticator (paid) | Built in | Built in | No (separate Google Authenticator app) |
| Learning curve | Moderate | Steep: many technical options shown up front | Low | Very low – nothing to install |
| Cost | Free tier + paid | Free, open source | Subscription | Free |

### What we take from each

* **Google Password Manager:** almost zero setup is why most people use it (it is already in
  the browser). Lesson: first-run must be short and the vault must be useful within minutes,
  which is why CSV import from browsers is a first-class feature.
* **1Password:** strong onboarding around the Emergency Kit makes the recovery secret
  understandable. Lesson: present the recovery key as a deliberate, guided step with a
  confirmation, not a dialog to dismiss.
* **KeePassXC:** local-first and per-site browser approval are the model closest to ours, but
  the interface exposes cryptographic settings and many options to every user. Lesson: keep
  local-first and per-site approval, hide cryptography behind safe defaults, explain in plain
  words.
* **Bitwarden:** a clean list/detail layout with search, favourites and a generator in the
  password field is familiar to most users. Lesson: adopt the familiar three-column layout and
  put generator, copy and reveal exactly where the user looks.

## 2. Published research

| Study | Key finding | Implication for Aegis Vault |
|-------|-------------|-----------------------------|
| Chiasson, van Oorschot & Biddle, *A Usability Study and Critique of Two Password Managers*, USENIX Security 2006 | Users held wrong mental models of what the managers did and sometimes believed they were protected when they were not | Make security state visible (lock state, clipboard timer, where data lives); test comprehension explicitly (C1–C7) |
| Whitten & Tygar, *Why Johnny Can't Encrypt*, USENIX Security 1999 | Good cryptography fails when the interface makes the secure action unclear or skippable | Secure defaults that cannot be switched off (auto-lock, strong master password); plain-language explanations |
| Silver et al., *Password Managers: Attacks and Defenses*, USENIX Security 2014 | Automatic autofill can be abused by malicious pages/networks to steal many credentials silently | No automatic autofill; values released only after an explicit user action |
| Oesch & Ruoti, *That Was Then, This Is Now: A Security Evaluation of Password Generation, Storage, and Autofill in Browser-Based Password Managers*, USENIX Security 2020 | Autofill in several managers still filled credentials in unsafe situations (e.g. without user interaction, in iframes) | Same as above; exact-origin matching; extension never receives the password |
| Lyastani et al., *Better Managing of Passwords? A Study of Password Managers' Impact on Password Strength and Reuse*, USENIX Security 2018 | Having a password manager alone did not stop reuse; users who actually used the generator had stronger, less reused passwords | Put the generator inside the password field and highlight reused/weak entries with a direct "fix" path |
| Pearman et al., *Why People (Don't) Use Password Managers Effectively*, SOUPS 2019 | Non-users cite trust in putting all passwords in one place, setup effort and fear of a single point of failure; browser-manager users value convenience | Local-only storage as a trust argument; quick setup with import; strong recovery story |
| Ray et al., *Why Older Adults (Don't) Use Password Managers*, USENIX Security 2021 | Lack of trust and fear of losing access are central barriers, especially for less technical users | Include a non-technical profile (P-D); explain consequences of losing both secrets in plain words |

## 3. Design themes derived

These themes connect the research above to concrete design decisions and to the requirements in
[../requirements.md](../requirements.md). The primary study (M2–M4) checks whether each holds.

| Theme | Statement | Evidence | Design decisions |
|-------|-----------|----------|------------------|
| **DT1 – Secure by default, not by configuration** | Users rarely change security settings, so defaults must already be safe and the unsafe options must not exist | Whitten & Tygar; KeePassXC's option-heavy UI | Auto-lock cannot be disabled (1 min–1 h); strong master-password policy enforced in the core; Argon2id parameters fixed and hidden |
| **DT2 – Make the invisible visible** | Users cannot protect what they cannot see: lock state, clipboard lifetime, where data lives | Chiasson et al. | Auto-lock countdown and clipboard countdown always shown; "Analysed locally" and "nothing is uploaded" messages; failed-attempt warning after unlock |
| **DT3 – Explicit release of secrets** | A password should leave the vault only because the user asked for this exact site, now | Silver et al.; Oesch & Ruoti | Copy instead of autofill; reveal auto-hides after 20 s; per-site approval in the desktop app; exact origin matching |
| **DT4 – Recovery without a back door** | Fear of lockout stops adoption, but server-side reset is a back door | Pearman et al.; Ray et al.; 1Password Emergency Kit | One-time 160-bit recovery key with typo checksum and guided confirmation; encrypted backups |
| **DT5 – The secure path is the shortest path** | People take the easiest path, so the secure action must be the easy one | Lyastani et al. | Generator inside the password field; passphrase suggestion on the master-password screen; dashboard links straight to the entry to fix |
| **DT6 – Familiar, calm layout** | A familiar list/detail layout lowers learning cost; alarm only when action is needed | Bitwarden/1Password conventions | Three-column layout, search with `Ctrl+F`, favourites, "Needs attention" filter; colour used only for risk |
| **DT7 – Honest limits** | Users trust tools that explain what they do *not* do | KeePassXC docs; our threat model | Biometric unlock shown as unavailable on Linux with the reason; plaintext-CSV warning and delete offer; [known-limitations.md](../security/known-limitations.md) |
| **DT8 – Fast start** | Value within minutes or users go back to the browser | Google Password Manager adoption; Pearman et al. | Two-step setup (password → recovery key); browser CSV import from Chrome, Firefox, Bitwarden; empty-state hints |
