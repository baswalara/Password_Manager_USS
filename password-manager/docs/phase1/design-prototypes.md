# Design Themes, Workflows and Prototypes

Phase I deliverable. Shows how the design research ([secondary-research.md](secondary-research.md))
turned into design themes, workflows and screens, and how the prototype evolved. The usability
study ([study-protocol.md](study-protocol.md)) evaluates this prototype; its findings drive the
Phase II changes recorded in [evaluation-report.md](evaluation-report.md).

## 1. Design methodology

```mermaid
flowchart LR
  R[Research<br/>comparative analysis,<br/>literature, threat model] --> T[Design themes<br/>DT1–DT8]
  T --> W[Low-fidelity<br/>wireframes & flows]
  W --> P0[v0 clickable prototype<br/>1 Oct – UI only]
  P0 --> REV[Design + security review<br/>BUG-001…005, 010]
  REV --> P1[v1 working prototype<br/>2 Oct – Rust core + UI]
  P1 --> S[Usability study<br/>survey + moderated test]
  S --> P2[v2 – Phase II changes<br/>by 17 Nov]
  P2 -.->|peer testing 18–25 Nov| S
```

Every iteration is checked against both the usability requirements (UX-01 … UX-13) and the
security requirements (SR-001 … SR-030) in [../requirements.md](../requirements.md). A design
change that weakens a security requirement is not accepted, so the design question is always
"how do we make the secure behaviour easier?", never "which protection can we drop?".

## 2. Design themes

| Theme | One-line rule | Where it shows in the UI |
|-------|---------------|--------------------------|
| DT1 Secure by default | No unsafe setting exists to switch on | Auto-lock range 1 min–1 h, no "never"; core rejects weak master passwords |
| DT2 Make the invisible visible | Show lock and clipboard state at all times | Sidebar countdowns (auto-lock, clipboard); failed-attempt banner; "Analysed locally" |
| DT3 Explicit release of secrets | Secrets leave only on a click, for one site | Copy buttons, eye icon with 20 s auto-hide, per-site approval dialog |
| DT4 Recovery without a back door | You can always get back in, nobody else can | Recovery key screen with confirmation, Recover screen, encrypted backup/restore |
| DT5 Secure path is the shortest path | Strong choice = fewest clicks | ✦ generator inside the password field; passphrase suggestion; dashboard → entry → generate |
| DT6 Familiar, calm layout | Look like the tools people know; red only for risk | Three-column list/detail; search + filters; neutral dark palette with one accent |
| DT7 Honest limits | Say what we do not do, and why | "Biometrics not available on this system – Why?"; plaintext-CSV warning |
| DT8 Fast start | Useful within two minutes | Two-step setup; empty state points to *Add a login* and browser import |

## 3. Information architecture

```mermaid
flowchart TD
  A[App start] -->|no vault| W[Welcome]
  A -->|vault exists| U[Unlock]
  A -->|vault damaged| D[Damaged vault]
  W --> C[Create vault] --> K[Recovery key] --> V
  W --> RB[Restore from backup] --> U
  D --> RB
  D -->|previous version| U
  U -->|correct password| V[Vault shell]
  U --> RC[Recover with key] --> K
  V --> L[Logins: list + detail + form]
  V --> G[Generator]
  V --> S[Security dashboard + activity log]
  V --> ST[Settings: lock, clipboard, import, backup, extension, password]
  V -->|lock now / idle / sleep / screen lock| U
  X[Browser extension popup] -.->|approval dialog| V
```

## 4. Key workflows

### 4.1 First run (T1)

```mermaid
sequenceDiagram
  actor User
  participant UI as Desktop UI (untrusted)
  participant Core as Rust core
  User->>UI: Create a new vault
  User->>UI: Master password ×2 (or "Suggest a strong passphrase")
  UI->>Core: check_strength (live, debounced)
  Core-->>UI: score + plain-language warning
  User->>UI: Create vault
  UI->>Core: create_vault
  Core->>Core: policy check, Argon2id, new keys, atomic write
  Core-->>UI: recovery key (shown once)
  User->>UI: Writes key down, ticks box, re-types last group
  UI->>Core: confirm
  Core-->>UI: unlocked, empty vault
```

### 4.2 Everyday login (T3) – copy, not autofill

1. `Ctrl+F` → type a few letters → select the login.
2. **Copy** on the password row. The core writes the clipboard (excluded from clipboard
   history) and starts the timer; the sidebar shows "18 s".
3. Paste into the site. After 20 s (configurable 10–90 s) the core clears the clipboard if it
   still holds that password.

With the extension (T10): toolbar icon → desktop app asks "Allow *https://example.com*?" the
first time → **Copy password** in the popup → the desktop app copies it; the extension never
receives the value.

### 4.3 Leaving and returning (T7, T8)

Lock now / idle timeout / suspend / screen lock → the vault UI is unmounted and keys are wiped →
Unlock screen. Wrong passwords: 3 free attempts, then a visible countdown (5 s, 10 s, 20 s …).
Forgotten password → *Use your recovery key* → new master password → a **new** recovery key is
shown (the old one stops working).

### 4.4 Fixing risky passwords (T5)

Security → weak / reused cards → click an entry → edit → ✦ generate → save → score updates.
The "Needs attention" filter in the login list leads to the same entries.

## 5. Low-fidelity wireframe (main window)

```
┌────┬───────────────────────┬──────────────────────────────────────┐
│ ⛨  │ [🔍 Search  Ctrl+F ][+]│  (G)  GitHub                ☆  ✎  🗑 │
│    │  All · Favorites ·     │       github.com                     │
│ 🔑 │  Needs attention       │ ┌──────────────────────────────────┐ │
│ ✦  │ ───────────────────── │ │ USERNAME   octocat          [⧉]  │ │
│ ⛨  │ (G) GitHub      ◀ sel │ │ PASSWORD   ••••••••   [👁] [Copy] │ │
│ ⚙  │ (O) Old Forum   ● weak│ │ 2FA CODE   528 189  ◔        [⧉]  │ │
│    │ (C) College Portal    │ │ WEBSITE    https://github.com [↗]│ │
│    │                       │ └──────────────────────────────────┘ │
│ ⏱18s│                       │ ┌ Password health ── Very strong ──┐ │
│ 🔒4:59│                      │ └──────────────────────────────────┘ │
│ [🔒]│                       │                                      │
└────┴───────────────────────┴──────────────────────────────────────┘
 nav   list (search, filters)   detail (copy is the primary action)
```

Decisions shown in the wireframe:

* **Copy is the only filled (primary) button** in the detail pane, because it is the most
  frequent action and the safe way to use a password (DT3, DT5).
* The password is masked by default; the eye reveals it for 20 s (SR-024).
* Lock state and clipboard timer sit permanently in the bottom of the sidebar (DT2).
* Risk badges (weak/reused) appear in the list, so problems are seen without opening the
  dashboard (DT5).

## 6. High-fidelity prototype – screen inventory

Screens of the working prototype (v1) at 125 % display scaling. Images are captured
automatically by the end-to-end suite (`scripts/run-e2e.sh`).

| # | Screen | Purpose / design notes | Themes | Image |
|---|--------|------------------------|--------|-------|
| 1 | Welcome | Two clear choices: create a new vault, or restore from a backup | DT8 | [01](../screenshots/01-welcome.png) |
| 2 | Create vault – weak password | The core refuses and explains *why* (e.g. "common word"); passphrase suggestion offered | DT1, DT5 | [02](../screenshots/02-weak-password-rejected.png) |
| 3 | Recovery key | Shown once in 4-character groups; warning card; checkbox + re-type last group before continuing | DT4 | [03](../screenshots/03-recovery-key.png) |
| 4 | Empty vault | Empty state points to *Add a login* and browser import | DT8 | [04](../screenshots/04-empty-vault.png) |
| 5 | Login detail | Masked password, primary Copy, live 2FA code with countdown, password health | DT3, DT6 | [05](../screenshots/05-login-detail.png) |
| 6 | Password copied | Toast + sidebar timer show when the clipboard will be cleared | DT2 | [07](../screenshots/07-password-copied.png) |
| 7 | Security dashboard | Score, weak/reused/old/empty cards, each entry clickable; hostile titles rendered as plain text | DT5, DT2 | [09](../screenshots/09-security-dashboard.png), [08](../screenshots/08-xss-rendered-as-text.png) |
| 8 | Generator – passphrase | EFF word list, word count, separator; copy uses the auto-clearing clipboard | DT5 | [10](../screenshots/10-generator-passphrase.png) |
| 9 | Generator – password | Length and character sets with strength estimate | DT5 | [11](../screenshots/11-generator-password.png) |
| 10 | Settings | Auto-lock, clipboard timeout, lock on screen lock/minimise, import, backup, extension, biometric status with reason | DT1, DT7 | [12](../screenshots/12-settings.png) |
| 11 | Locked | Single field; biometric shown as unavailable with *Why?*; recovery link | DT2, DT7 | [13](../screenshots/13-locked.png) |
| 12 | Throttled | After 3 failures a countdown replaces the button – no guessing during the delay | DT2 | [14](../screenshots/14-throttled.png) |
| 13 | Failed attempts warning | Next successful unlock reports how many attempts failed | DT2 | [15](../screenshots/15-failed-attempts-warning.png) |
| 14 | Recover | Recovery key + new password; typos detected without counting as an attempt; new key issued after | DT4 | [16](../screenshots/16-recover.png) |

Still to capture before the poster (manual screenshots, dummy data only): add/edit form with ✦
generator, CSV import preview, browser approval dialog, extension popup, damaged-vault screen,
restore from backup.

**Visual language:** dark neutral background (Tailwind `neutral-950`), one indigo accent
(`#4f46e5`) for primary actions, green/amber/red used only for strength and risk, Inter or the
system sans-serif for text and a monospace font for codes and keys, 160 ms fade-in. Every
action has a text label or tooltip and an accessible name.

## 7. Prototype evolution (v0 → v1)

The first clickable prototype (commit `204a926`, 1 Oct) had three screens (Welcome, Unlock,
Vault) implemented only in React. A combined design and security review found that its
*interaction design* encouraged insecure behaviour, and the v1 design changed accordingly:

| v0 behaviour | Problem | v1 design | Ref |
|--------------|---------|-----------|-----|
| Any password "unlocked" the vault | Security theatre: the lock screen looked secure but wasn't | Unlock decided by the core; UI only shows core state; throttling countdown | BUG-001 |
| "Unlock with biometrics" button | Gave a false sense of security (bypassable) | Shown greyed with an honest *Why?* explanation | BUG-002, DT7 |
| "Copied!" label for 2 s, clipboard never cleared | Users believed the password was gone | Visible clipboard countdown; core clears it | BUG-003, DT2 |
| Passwords visible in the list state, sample `password123` | Shoulder-surfing, bad example | Masked by default, explicit reveal with auto-hide | BUG-004 |
| Create vault accepted any (even empty) password, no confirmation | Users could lock themselves into a weak vault | Live strength feedback with reasons, confirmation field, passphrase suggestion | BUG-005, DT5 |
| No recovery path | Fear of lockout (top barrier in the literature) | Guided recovery-key step + Recover screen | DT4 |
| Fixed-width columns | Broke at 125 % scaling (one letter per line) | Responsive three-column layout, compact sidebar under 1024 px | BUG-010 |

## 8. Open design questions for the study

These are the decisions we are least sure about; the study tasks are built to test them.

1. Will users accept **copy-and-paste instead of autofill** for daily use? (T3, T10, S11, I3)
2. Will users **really keep the recovery key**, or tick the box without saving it? (T1, T8)
3. Is the **icon-only sidebar** at default window size discoverable enough to find the Security
   dashboard and Generator? (T4, T5)
4. Do users notice the **plaintext-CSV warning** and delete the file? (T2)
5. Do users understand that a backup opens with the master password **valid at export time**?
   (T9, I1)
6. Is the 5-minute default auto-lock acceptable, or annoying enough to be a reason not to use
   the app? (S12, I4)
