# Known Limitations

A strong design states precisely what it does **not** protect against. These are deliberate,
documented limits – not oversights.

## Memory and the operating system

* **A compromised OS, root, kernel malware or a hardware keylogger** can read the master
  password as it is typed and read memory directly (out of scope, O1–O3).
* **The webview process is not hardened.** `PR_SET_DUMPABLE=0` protects the Rust process,
  but the master password is typed into WebKit's separate web process, and revealed values are
  JavaScript strings there until garbage-collected. JavaScript strings cannot be zeroized.
* **Zeroization is best effort.** Keys and plaintext buffers are wiped on drop, but the JSON
  (de)serialiser and the allocator may leave copies in freed memory, and memory is not
  `mlock`ed, so it could be written to swap. Use encrypted swap or no swap on shared machines.
* **Clipboard.** Any program running as you can read the clipboard while a secret is on it.
  Clipboard managers that ignore the `x-kde-passwordManagerHint` / Windows exclusion flags may
  keep a copy that Aegis Vault cannot recall.
* **Screen capture protection** (`content_protected`) works only on Windows and macOS.
* **Windows process ACL is not a hard boundary.** The process owner can re-grant itself
  access (`WRITE_DAC` is implied for owners), and administrators/SYSTEM can always read the
  process. It stops casual memory scraping (`OpenProcess(PROCESS_VM_READ)`) by other programs
  of the same user; determined same-user malware is out of scope (O1).
* **Windows screen-lock detection** treats any secure desktop (e.g. a UAC prompt) as a locked
  screen, so the vault also locks then. This errs on the side of safety.
* **macOS:** no screen-lock detection and no browser bridge; `PT_DENY_ATTACH` only in release
  builds.

## Throttling and file attacks

* **Throttling protects the application path only.** Anyone who can copy `vault.enc` can guess
  offline at the Argon2id cost (≈ 0.8 s and 256 MiB per guess on the reference laptop). A
  strong master password is the real defence; the app enforces zxcvbn score ≥ 3.
* An attacker with **write access to your files** can restore an older attempt counter and an
  older vault. Rollback is *detected and reported* (generation counter), not prevented, because
  there is no trusted storage outside the user's home directory.
* Deleting the CSV export is best effort: on SSDs and copy-on-write filesystems old blocks can
  survive. Empty the trash and avoid exporting into cloud-synced folders.

## Features intentionally not provided

* **No biometric unlock on Linux** – there is no hardware-backed key release (see
  [security-architecture.md](security-architecture.md#biometric-unlock-sr-013)).
* **No automatic form filling** in the browser. The extension copies a value on request; this
  removes content scripts and any page-to-extension channel. Users must paste.
* **Strict origin matching:** `www.example.com` and `example.com` are different sites. Save
  the exact login address.
* **No cloud sync, sharing or accounts** – local-first by design; back up with encrypted
  exports.
* **The browser bridge works on Linux and Windows**, not on macOS.
* **Firefox:** the extension is unsigned, so it loads as a temporary add-on (or permanently only in
  Developer Edition, Nightly and ESR with `xpinstall.signatures.required=false`). Firefox from
  Snap/Flatpak cannot start native hosts; use Mozilla's own build.
* **The approval prompt takes the keyboard focus**, which makes the browser close the toolbar popup.
  The extension's background worker keeps the request alive and the answer is remembered, so the
  user only has to click the toolbar icon again.
* **No Windows Hello unlock yet** – the Windows build reports biometrics as unavailable.

## Platform verification

* **Linux** is fully tested: unit/integration/adversarial tests, 34 end-to-end checks against
  the real app, manual checks on a real desktop.
* **Windows** code is compiled and linted (`clippy -D warnings`) for `x86_64-pc-windows-msvc`
  by `scripts/security-check.sh`; its 4 Windows-only tests (owner-only named pipe round trip
  and peer identification, user SID, image path, clocks) and the rest of the suite run with
  `cargo test --workspace` **on a Windows machine**, which the team still has to do. The
  end-to-end WebDriver suites are Linux-only.
* **macOS** builds are untested.

## Recovery and backups

* Anyone holding the recovery key can open the vault and set a new password – store it offline.
* Backups open with the master password that was valid **when they were exported**. After a
  password change, old backups still open with the old password and contain the data as it was
  then.
* Losing both the master password and the recovery key means the data is unrecoverable. This
  is inherent to end-to-end encryption.

## Same-user malware and the bridge

Malware running as your user can start our own native-host binary and send it requests. It
then reaches the per-site approval prompt in the desktop window and cannot obtain anything
without your click. It could, however, read the clipboard after you copy a password
(see above).
