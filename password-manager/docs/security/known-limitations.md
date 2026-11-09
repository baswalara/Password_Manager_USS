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
  (de)serialiser and the allocator may leave copies in freed memory.
* **Only keys are memory-locked.** The DEK and wrapping keys live in an `mlock`ed pool, but the
  *decrypted entries* (passwords, notes, TOTP seeds of the unlocked vault) are ordinary heap
  memory and can be written to swap or the hibernation file. If the memory-lock limit
  (`ulimit -l`) is too low, keys fall back to heap memory as well (Settings then shows "not
  available"). Use encrypted swap or no swap on shared machines.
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
* **macOS:** no screen-lock detection, no browser bridge, no biometric unlock;
  `PT_DENY_ATTACH` only in release builds.

## Auto-lock

* **Scripted-activity protection needs an OS idle source.** Since BUG-023 the inactivity timer
  uses the operating system's input idle time. On Linux that is read from GNOME's Mutter idle
  monitor only; on **KDE Plasma, Xfce, Sway and other desktops** no idle time is available and
  the timer falls back to UI activity alone – so a malicious script inside the webview could
  again keep the vault unlocked there (locking on sleep, and on screen lock where logind reports
  it, still works).
* The E2E suites run with OS idle time disabled (the test driver is not a human at a keyboard);
  the combination logic is covered by unit tests, and the GNOME query was verified on the reference
  desktop (Ubuntu 26.04, GNOME Wayland, 3 Oct 2026).

## Throttling and file attacks

* **Throttling protects the application path only.** Anyone who can copy `vault.enc` can guess
  offline at the Argon2id cost (≈ 0.8 s and 256 MiB per guess on the reference laptop). A
  strong master password is the real defence; the app enforces zxcvbn score ≥ 3.
* An attacker with **write access to your files** can restore an older attempt counter and an
  older vault. Rollback is *detected and reported* (generation counter checked against the guard
  and against a witness file outside the vault folder), not prevented: someone who can write to
  both the vault folder and `~/.config` can roll both back. There is no trusted storage outside
  the user's home directory (TPM-backed monotonic counters are not used).
* **The attempt counter is not tamper-proof against someone who can write your files.**
  Deleting or corrupting `unlock-guard.json` now applies the *maximum* delay (BUG-027), and the
  counter is mirrored in the rollback-witness file outside the vault folder (the larger value
  wins). But someone who can write *both* files can replace them with valid files that say
  "0 failures". There is no secret available before unlock to authenticate them with. Such an
  attacker can also copy `vault.enc` and guess offline, so the counter only protects the in-app path.
* Deleting the CSV export is best effort: on SSDs and copy-on-write filesystems old blocks can
  survive. Empty the trash and avoid exporting into cloud-synced folders.

## Features intentionally not provided

* **No biometric unlock in the default Linux build** – there is no hardware-backed key release
  for fingerprints (see
  [security-architecture.md](security-architecture.md#device-biometric--security-key-unlock-sr-013)).
  A FIDO2 security key can be used with a build that enables the experimental `fido2` feature.
* **No automatic form filling** in the browser. The extension copies a value on request; this
  removes content scripts and any page-to-extension channel. Users must paste.
* **Strict origin matching:** `www.example.com` and `example.com` are different sites. Save
  the exact login address.
* **No cloud sync, sharing or accounts** – local-first by design; back up with encrypted
  exports.
* **The browser bridge works on Linux and Windows**, not on macOS.
* **Device unlock is a convenience, not a second factor.** It replaces typing the master
  password for up to 72 hours; anyone who can make the hardware approve (e.g. a coerced
  fingerprint) within that window can unlock. The master password is still needed after every
  restart, every 72 h and after 3 device failures.
* **The 72 h / restart rules are enforced by the app, not by cryptography.** Since BUG-028 the
  time and boot of the last master-password unlock are kept inside the *encrypted* vault and
  re-checked after a device unlock, so editing `unlock-guard.json` no longer helps. However, the
  device slot's secret is static: Windows Hello signs the same challenge every time, and a FIDO2
  key returns the same `hmac-secret`. Malware running as you that gets you to approve **one**
  Hello / security-key prompt for the credential named in the vault header can then unwrap that
  slot offline at any later time. Remove device unlock (Settings) if you suspect malware;
  changing the master password also removes it.

## Untested code (honest status)

* **Windows Hello provider** – compiled and linted for Windows, **never run on Windows
  hardware**. It assumes Windows Hello key-credential signatures are deterministic
  (RSASSA-PKCS1-v1_5); if a device produced randomised signatures, unlock would fail safely
  (wrong key), not open the vault.
* **FIDO2 provider and its PIN dialog** – compiled and linked (feature `fido2`), **never tested
  with a real security key**. The PIN dialog is covered by a unit test of the request/response
  logic only; the simulated provider used in the E2E suite never asks for a PIN.
  `serde_cbor` (unmaintained, RUSTSEC-2021-0127) is pulled in only by this feature.
* The device-unlock flow itself (rules, slots, UI) is tested end-to-end with a **simulated**
  provider (debug builds only).

## Platform verification

* **Linux** is fully tested (before the BUG-025…040 hardening round: 182 unit/integration/adversarial
  tests; that round added 16 – 198 pass in a Windows run, Linux and the end-to-end suites still to be
  re-run): 49 end-to-end checks
  against the real app (UI, bridge, device unlock with a simulated provider, real Chrome),
  coverage-guided fuzzing, manual checks on a real GNOME desktop.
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

Malware running as your user can start our own native-host binary and send it requests. The
desktop app's "is this our native host?" check (the peer's executable path) is **not** a
security boundary against such malware (BUG-040). It can load its own code into a host process
it starts (`LD_PRELOAD` or `ptrace` of its own child on Linux, DLL injection on Windows), and
the path check still passes. A check inside the host cannot help either, because preloaded
code runs before the host's `main`. What protects your secrets is the approval in the desktop
window. Since BUG-026, each **password or 2FA code** needs its own approval (per login, until
the vault locks), so approving "show the logins for this site" no longer allows silent copying.
Malware could still read the clipboard after *you* copy a password (see above).

The extension id is pinned, but it is not a secret. It is derived from the public `key` in the
extension manifest, so any *unpacked* extension with the same key gets the same id. Only someone
who can install unpacked extensions in your browser (developer mode, i.e. local access) can use
this.
