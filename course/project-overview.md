Here is a simple breakdown of the entire project, how it works, and the intense security we’ve designed into the background.

### 1. What is this project?
At its core, we are building a **local-first, ultra-secure digital safe** (a password manager). Unlike LastPass or Bitwarden, this manager does not connect to a cloud server to store your passwords. Everything lives exclusively on your computer in a single, heavily encrypted file. 

The goal of this project isn't just to "store passwords"—it's to prove that the application is resilient against hackers, malware, and human error through rigorous **security by design**.

### 2. How it Works (The Architecture)
We’ve split the application into two completely separate worlds to prevent hacking:
* **The Frontend (The React/UI Layer):** This is the beautiful, minimal interface you interact with. It has buttons, search bars, and text fields. However, **this layer is totally "dumb."** It has no idea how to encrypt data, and it is never allowed to see your master password or core encryption keys.
* **The Backend (The Rust Security Core):** This is the "brain" running invisibly in the background. It is written in Rust (a language famous for preventing memory hacking/bugs). The frontend has to politely ask the backend to do things (e.g., "Can you unlock the vault?", "Can you give me the password for Google?"). The backend validates every single request before handing anything back to the UI.

### 3. The Security Checks We Implemented in the Background
To meet the strict evaluation criteria of your course, here are the heavy-duty security mechanisms we have laid out in the background architecture:

**A. We never store your Master Password**
When you type your Master Password, the system uses an algorithm called **Argon2id** (the current gold standard). Argon2id takes your password and intentionally churns it through your computer's memory and processor thousands of times to derive a "Master Key". This makes it practically impossible for a hacker to guess your password using brute-force speed software. The raw password is then instantly erased from the computer's memory.

**B. Key Separation (HKDF)**
Usually, poorly made apps use one key for everything. We use a mechanism called **HKDF**. It takes your Master Key and splits it into multiple different keys with distinct jobs. For example, one key is solely used to wrap/protect the vault data, while another entirely different key handles biometric authentication (like Face ID). If one process is compromised, the other keys remain safe.

**C. Tamper-Proof Vaults (Authenticated Encryption)**
The file that actually holds your passwords is encrypted using **AEAD (XChaCha20-Poly1305)**. What makes this special is that it provides both *encryption* (hiding the data) AND *authentication* (proving no one tampered with it). If a hacker opens your vault file on your hard drive and flips a single 0 to a 1 in an attempt to corrupt your passwords, the AEAD system will instantly detect the tampering and completely refuse to open the vault.

**D. Atomic Writes (Crash Protection)**
If your laptop loses power at the exact millisecond you are saving a new password, standard apps would corrupt your entire file, losing all your passwords. We implemented an "Atomic Write" strategy. It writes the new vault to a temporary file first. Only when it proves the temporary file is 100% perfect does it instantly swap it with the old file. You can never lose data to a crash.

**E. Honest Biometrics (No Fake Unlock)**
A biometric unlock is only safe if the operating system releases a stored key *only* after a fingerprint/face check done by secure hardware (Windows Hello with a TPM, Apple Secure Enclave). Linux can verify a fingerprint, but has no such key release – the key would have to sit in the login keyring, readable by any program of the user. So the app ships a biometric *provider interface* and, on Linux, honestly reports "not available" instead of offering a check that could be bypassed. (The first UI prototype "unlocked" after an unverified browser WebAuthn call – a complete bypass that has been removed; see password-manager/docs/security/bug-register.md, BUG-002.)

**F. Chrome Extension Walls**
Browser extensions are notoriously easy to hack via malicious websites. Our Chrome extension is designed so that it **cannot** store your vault. If a malicious website attacks the extension, there is nothing for it to steal. It asks the desktop Rust Core through a tightly restricted "Native Messaging" bridge; you approve each website in the desktop app, logins are offered only for the exact site, and the desktop app copies the password to the clipboard itself – the extension never sees it.

**G. More protections built in**
Brute-force throttling that survives restarts and cannot be reset by deleting a file; automatic locking on inactivity, sleep and screen lock; clipboard auto-clearing; a one-time recovery key; encrypted backups; a security dashboard for weak/reused passwords; and every vault key is replaced when the master password changes.

### Summary
In simple terms: You have a beautiful UI on top, but beneath it is a paranoid, highly-structured Rust backend that encrypts everything, checks for tampering, erases secrets from memory immediately, and assumes every request could be an attack.
