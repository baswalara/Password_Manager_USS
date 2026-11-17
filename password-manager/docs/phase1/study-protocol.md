# Usability Study Protocol – Aegis Vault

Phase I deliverable (CSE 347/652, Monsoon 2026). This protocol describes **how** the usability
studies are run. Results go into [evaluation-report.md](evaluation-report.md); the instruments
are in [questionnaires.md](questionnaires.md), [consent-form.md](consent-form.md) and
[study-materials.md](study-materials.md).

## 1. Goals and research questions

Aegis Vault deliberately trades some convenience for security (no cloud, no autofill, a
mandatory strong master password, a one-time recovery key, auto-lock that cannot be disabled,
no biometric unlock on Linux). The study checks whether these choices are **understandable and
acceptable** to real users, and where the interface makes the secure path harder than it needs
to be.

| ID | Research question | Answered by |
|----|-------------------|-------------|
| RQ1 | Can first-time users create a vault and pick a master password the core accepts without help? | T1 time, errors, hints; strength-meter comments |
| RQ2 | Do users understand and actually keep the recovery key? | T1 behaviour, T8 success, comprehension item C3 |
| RQ3 | Is copy-and-paste (instead of autofill) acceptable for everyday logins? | T3, T10, SEQ, survey S11–S12, interview I3 |
| RQ4 | Can users find and fix weak or reused passwords using the security dashboard? | T5 success, SEQ |
| RQ5 | Do users notice and understand the locked state, auto-lock and the clipboard timer? | T7, comprehension C4–C5, critical incidents |
| RQ6 | Do users understand where their data lives and what the extension can see? | Comprehension C1, C2, C6 |
| RQ7 | What is the overall perceived usability? | SUS (target ≥ 68, goal ≥ 75) |
| RQ8 | What do users of existing managers expect that we lack (sync, autofill, biometrics)? | Survey S6–S14, interview I4 |

## 2. Methods (mixed: secondary + primary, qualitative + quantitative)

| # | Method | Type | Sample | Output |
|---|--------|------|--------|--------|
| M1 | Comparative analysis of Bitwarden, KeePassXC, 1Password and Google Password Manager, plus published password-manager usability studies | Secondary, qualitative | 4 products, 7 papers | [secondary-research.md](secondary-research.md) |
| M2 | Online questionnaire on password habits and attitudes | Primary, quantitative + open text | ≥ 20 respondents (classmates, friends, family) | Survey section of the report |
| M3 | Moderated task-based test with think-aloud on the working prototype | Primary, qualitative + quantitative | 5–8 participants (Nielsen: 5 users find most problems) | Task metrics, SEQ, SUS, issues |
| M4 | Short debrief interview after M3 | Primary, qualitative | Same as M3 | Quotes, themes |
| M5 | Internal heuristic walkthrough (Nielsen's 10 heuristics) before M3 | Expert review | Team | Pre-study issue list (report §4) |

M1 and M5 shaped the prototype; M2–M4 evaluate it and drive the changes in Phase II.

## 3. Participants

### Profiles

Recruit to cover each profile at least once in M3:

| Profile | Description | Why |
|---------|-------------|-----|
| P-A "Novice" | Reuses a few passwords, has never used a password manager | Largest real-world group; tests first-run clarity |
| P-B "Browser user" | Relies on Chrome/Firefox/Safari saved passwords | Expects autofill and sync; tests RQ3 and RQ8 |
| P-C "Manager user" | Uses Bitwarden, 1Password, KeePass(XC) or similar | Compares against mature tools; finds gaps |
| P-D "Non-technical" | Non-CS student, family member or staff | Guards against designing only for CS students |
| P-E "Security-aware" | Security/CS student, uses 2FA | Spots misleading security cues |

### Inclusion / exclusion

* 18 or older, can use a laptop and English UI.
* Not a member of this project team.
* Screened with survey questions S1–S7 ([questionnaires.md](questionnaires.md#part-a--screener-and-habits-survey-m2)).

### Recruitment

* Classmates (the course awards participation credit for taking part in other teams' studies),
  hostel/department contacts and family members for P-D.
* Message template: [study-materials.md](study-materials.md#recruitment-message).
* No payment; participation is voluntary and can stop at any time.

## 4. Setup

* Reference laptop: Dell Latitude 7480, Ubuntu 26.04, 125 % scaling, Aegis Vault debug build
  with a **throw-away data directory** so no real vault is touched:

  ```bash
  export AEGIS_VAULT_DATA_DIR="$(mktemp -d /tmp/aegis-study-XXXX)"
  ```

  ```bash
  ./target/debug/aegis-vault
  ```

  (Run from `password-manager/` after `cd apps/desktop && npm run tauri -- build --debug --no-bundle`.
  A fresh directory per participant; delete it after the session.)
* Desktop has the seed CSV `study-seed.csv` (contents in [study-materials.md](study-materials.md#seed-data))
  and a printed **credential card** with dummy data.
* Chrome with the extension loaded and a local test page, only for optional task T10.
* Timer (phone stopwatch), the observation sheet, a printed SUS form.
* Optional screen recording **only with consent** (no audio of faces needed).

**Participants never type real passwords.** All credentials are invented and printed on the
card. Participants make up a fresh master password for the session or use the built-in
passphrase suggestion.

## 5. Session procedure (≈ 25 minutes)

| Min | Step |
|-----|------|
| 0–3 | Welcome, explain purpose ("we test the app, not you"), consent form, recording choice |
| 3–5 | Background questions (or confirm survey answers) |
| 5–6 | Think-aloud warm-up: "please say what you are looking for and what you expect" |
| 6–20 | Tasks T1–T9 (T10 optional). After each task: SEQ (1–7) |
| 20–23 | SUS questionnaire + comprehension questions C1–C6 |
| 23–25 | Debrief interview I1–I5, thank participant, delete their data directory |

### Moderator rules

* Read each task card aloud exactly as written; hand the card over.
* Do not help unless the participant is stuck for **60 s** or asks twice. Each help = 1 hint.
* Stop a task at **3 minutes** (5 min for T1) → outcome *fail*.
* Note hesitation points (> 5 s pause), wrong clicks (errors), quotes and critical incidents.
* Never say "correct" or "wrong" during tasks.

## 6. Tasks

Task cards are worded without UI labels so we don't lead participants (cards in
[study-materials.md](study-materials.md#task-cards)).

| ID | Task (goal) | Success criterion | Research Q |
|----|-------------|-------------------|------------|
| T1 | Set up the app for first use with a master password of your choice, and keep whatever you need in case you forget it | Vault created, recovery key written down/copied, confirmation passed | RQ1, RQ2 |
| T2 | Move the logins from the browser export file on the desktop into the app, and leave nothing unsafe behind | CSV imported **and** the CSV deleted from the dialog | RQ6 |
| T3 | Log in to "Old Forum": copy its password and paste it into the notepad window | Correct password pasted within the clipboard window | RQ3, RQ5 |
| T4 | Save the new account from the credential card, but give it a strong new password created by the app | Entry saved with a generated password | RQ1 |
| T5 | Find out which of your logins are at risk and fix one of them | Opens dashboard, identifies a weak/reused entry, saves a new password for it | RQ4 |
| T6 | Turn on two-factor codes for "GitHub" using the key on the card, then read out the current code | TOTP key saved, 6-digit code read out | — |
| T7 | You are leaving your desk. Make sure nobody can see your passwords, then come back and get in again | Locks manually (or explains auto-lock), unlocks | RQ5 |
| T8 | Pretend you forgot your master password. Get back into your vault | Recovers with the key from T1, sets a new password | RQ2 |
| T9 | Make a copy of your vault you could take to a new laptop | Encrypted backup exported to the desktop | RQ6 |
| T10 *(optional)* | Use the browser to sign in to the test page with your "Example Shop" login | Approves the site in the desktop app, copies & pastes the password | RQ3, RQ6 |

## 7. Metrics

| Metric | Scale | Collected |
|--------|-------|-----------|
| Task success | Success (1) / partial with hint (0.5) / fail (0) | Per task, observer |
| Time on task | Seconds, from card handed over to success/stop | Per task, stopwatch |
| Errors | Count of wrong paths / wrong clicks that needed recovery | Per task, observer |
| Hints | Count of moderator interventions | Per task, observer |
| Single Ease Question (SEQ) | 1 (very difficult) – 7 (very easy) | Per task, participant |
| System Usability Scale (SUS) | 0–100 (Brooke 1996); 68 = average | Once, participant |
| Security comprehension | 6 items, correct / partly / wrong | Once, participant |
| Critical incidents | Free text + severity P0–P3 | Observer |
| Qualitative | Think-aloud quotes, interview answers | Observer notes |

### Severity of usability problems

| Level | Meaning |
|-------|---------|
| P0 | Task blocked, or user ends up in an insecure state without noticing (e.g. CSV left on disk, recovery key not saved) |
| P1 | Major confusion or error, user recovers only with a hint |
| P2 | Noticeable friction or hesitation, user recovers alone |
| P3 | Cosmetic / polish |

Security-relevant misunderstandings are rated at least P1 even if the task "succeeds".

### Targets (also stated as usability requirements in [../requirements.md](../requirements.md))

* Each core task (T1, T3, T4, T7) completed without hints by ≥ 80 % of participants.
* Mean SEQ ≥ 5.5 for T3 (everyday copy) and T7 (lock).
* Mean SUS ≥ 68 (minimum), ≥ 75 (goal).
* ≥ 80 % correct on comprehension items C1 (where data lives) and C3 (recovery key).

## 8. Analysis

1. Enter observations and questionnaire answers into the two CSV sheets described in
   [study-materials.md](study-materials.md#data-sheets) (never commit them – `*.csv` is
   git-ignored; they stay on the team drive).
2. Run `python3 docs/phase1/analyze_results.py observations.csv sus.csv` to get task tables,
   SEQ and SUS scores as Markdown for the report.
3. Affinity-map think-aloud quotes and interview answers into themes (sticky notes or a
   spreadsheet); count how many participants hit each issue.
4. Rate each issue P0–P3, map it to a requirement/screen, decide the design change.
5. Report only what the data supports. With 5–8 participants, report counts ("4 of 6"), not
   percentages or significance tests.

## 9. Ethics and data protection

* Written/online consent before any data collection ([consent-form.md](consent-form.md)).
* No real passwords, names or e-mail addresses are recorded in the data sheets – participants
  get IDs P01, P02 …; the ID ↔ name list (needed only for course participation credit) is kept
  separately and deleted at the end of the semester.
* Screen recordings only with explicit consent, stored on the team's private drive, deleted
  after the final report (29 Nov 2026).
* Each participant's study vault is deleted at the end of their session
  (`rm -r "$AEGIS_VAULT_DATA_DIR"`).
* Participants may skip any question or stop at any time without giving a reason.

## 10. Pilot

Run the full session once with a team member's friend (or a teammate who did not build the UI)
before the real sessions. Fix unclear task wording and timing; pilot data is **not** included
in the results.
