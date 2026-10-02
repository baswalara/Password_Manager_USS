# User Study Evaluation Report – Aegis Vault

Phase I deliverable, CSE 347/652 Usable Security & Privacy, Monsoon 2026.
Team: _<names>_ · Version: _<date>_

> **Status: template.** Sections 1–4 are complete. Sections 5–9 must be filled with the data
> actually collected; every `⟨…⟩` is a placeholder. Do not report numbers that were not
> measured, and do not claim an improvement the data does not show.

## 1. Goal

Evaluate whether first-time and experienced users can use Aegis Vault's security features
correctly and comfortably, with special attention to its deliberately secure-but-unusual choices
(no cloud, copy instead of autofill, mandatory strong master password, one-time recovery key,
non-optional auto-lock, no biometric unlock on Linux). Research questions RQ1–RQ8 are listed in
the [study protocol](study-protocol.md#1-goals-and-research-questions).

## 2. Methods

| Method | What we did | When | n |
|--------|-------------|------|---|
| M1 Comparative analysis + literature | 4 products, 7 papers → design themes DT1–DT8 ([secondary-research.md](secondary-research.md)) | 1 Oct | – |
| M5 Heuristic walkthrough | Team walkthrough of v1 against Nielsen's 10 heuristics (§4) | 3 Oct | team |
| M2 Online survey | Habits and attitudes, 17 questions ([questionnaires.md](questionnaires.md#part-a--screener-and-habits-survey-m2)) | ⟨dates⟩ | ⟨n⟩ |
| M3 Moderated usability test | 9 (+1 optional) tasks, think-aloud, SEQ, SUS, comprehension ([protocol](study-protocol.md)) | ⟨dates⟩ | ⟨n⟩ |
| M4 Debrief interview | 5 semi-structured questions | with M3 | ⟨n⟩ |

Pilot: ⟨who, date, what was changed in the protocol⟩.

## 3. Participants

### Survey respondents (M2)

| Question | Result |
|----------|--------|
| Respondents | ⟨n⟩ |
| Background (S2) | ⟨e.g. 14 CS/IT, 5 other engineering, 3 design, 2 non-tech⟩ |
| Reuse passwords on many / a few / no sites (S5) | ⟨…⟩ |
| Use a dedicated manager / browser only / none (S4, S6) | ⟨…⟩ |
| Top reasons for not using a manager (S7) | ⟨…⟩ |
| Comfort: local-only (S8) vs cloud (S9), median 1–5 | ⟨…⟩ vs ⟨…⟩ |
| Top-3 priorities (S10) | ⟨…⟩ |
| Accept copy instead of autofill (S11) | ⟨…⟩ |
| Auto-lock after 5 min is… (S12) | ⟨…⟩ |
| Preferred recovery (S13) | ⟨…⟩ |

Insert one or two charts (bar charts of S5, S10, S11) for the poster.

### Moderated test participants (M3)

| ID | Profile | Background | Current method | Session date |
|----|---------|------------|----------------|--------------|
| P01 | ⟨P-B⟩ | ⟨CSE, 3rd year⟩ | ⟨Chrome⟩ | ⟨…⟩ |
| P02 | | | | |
| P03 | | | | |
| P04 | | | | |
| P05 | | | | |

## 4. Pre-study heuristic walkthrough (M5)

The team walked through every v1 screen at 125 % scaling against Nielsen's ten heuristics before
the participant sessions. Findings are hypotheses for the study, not results; the study confirms
or rejects them (§7).

| # | Screen | Heuristic | Observation | Severity (est.) | Watch in task |
|---|--------|-----------|-------------|-----------------|---------------|
| H1 | Sidebar | Recognition rather than recall | At the default window width the navigation shows icons only; names (Logins, Generator, Security, Settings) appear only as tooltips | P2 | T4, T5 |
| H2 | Empty vault / Settings | Flexibility, efficiency | Browser import lives in Settings; the empty state mentions it but has no direct button | P2 | T2 |
| H3 | Login detail | Match with real world | No autofill: getting a password into a site takes copy → switch window → paste. Deliberate (DT3), but may be the biggest adoption risk | P1? | T3, T10 |
| H4 | Extension | Help users recover from errors | Exact-origin matching means `www.example.com` ≠ `example.com`; the popup says "No saved login matches this exact site" and tells the user to add the address, but doesn't name the near-miss | P2 | T10 |
| H5 | Recovery key | Error prevention | The key can be copied (clipboard clears in 30 s); users may paste it into an unprotected notes file instead of writing it down | P2 | T1 |
| H6 | Sidebar | Visibility of system status | The auto-lock countdown ("4:59" with a padlock) may not be read as "time until the app locks" | P3 | T7, C5 |
| H7 | Settings → backup | Help and documentation | "Backups open with the master password in use when they were made" is small grey text | P2 | T9 |
| H8 | Create vault | Error prevention | Strength feedback is good, but users may not know a *passphrase* is allowed or recommended until they see the suggestion button | P3 | T1 |

Positive findings: one primary action per screen; secure defaults need no configuration;
plain-language errors (no cryptographic jargon); destructive actions confirmed; throttling shown
as a countdown, not a silent failure.

## 5. Results – task performance (M3)

Paste the output of `python3 docs/phase1/analyze_results.py observations.csv sus.csv comprehension.csv`.

⟨Task results table⟩

Short commentary per task (2–3 lines each, with counts, e.g. "4 of 5 completed T1 without help;
P03 did not find the passphrase suggestion and was rejected twice").

| Task | Commentary |
|------|-----------|
| T1 Create vault | ⟨…⟩ |
| T2 Import CSV | ⟨…⟩ |
| T3 Copy password | ⟨…⟩ |
| T4 Generate password | ⟨…⟩ |
| T5 Fix risky password | ⟨…⟩ |
| T6 TOTP | ⟨…⟩ |
| T7 Lock / unlock | ⟨…⟩ |
| T8 Recover | ⟨…⟩ |
| T9 Backup | ⟨…⟩ |
| T10 Extension | ⟨…⟩ |

## 6. Results – questionnaires and comprehension

### SUS

⟨SUS table and mean from the script⟩

### Security comprehension

⟨Comprehension table from the script⟩ – note any misconceptions verbatim (anonymised).

### Qualitative themes (affinity mapping of think-aloud + interviews)

| Theme | Participants | Representative quote |
|-------|--------------|----------------------|
| ⟨e.g. "Copy-paste is fine for a few sites, tedious for daily use"⟩ | ⟨P01, P03, P04⟩ | "⟨…⟩" |
| | | |

## 7. Usability problems found

Severity scale: P0 blocked or silently insecure · P1 major, needed hint · P2 friction · P3 polish.

| ID | Problem | Evidence (who, task) | Severity | Heuristic finding confirmed? | Requirement |
|----|---------|----------------------|----------|------------------------------|-------------|
| U-01 | ⟨…⟩ | ⟨P02, P04 – T2⟩ | ⟨P1⟩ | ⟨H2 yes/no⟩ | ⟨UX-09⟩ |
| U-02 | | | | | |

## 8. Design changes for Phase II

Every change must keep all security requirements satisfied (see
[security-requirements.md](../security/security-requirements.md)); security-relevant changes also get a
row in the [bug register](../security/bug-register.md) and a regression test.

| Change | Fixes | Theme | Security impact checked | Status |
|--------|-------|-------|--------------------------|--------|
| ⟨e.g. Show labels in the sidebar at ≥ 900 px⟩ | ⟨U-01⟩ | DT6 | none | ⟨planned / done⟩ |
| | | | | |

## 9. Requirement targets

| Req | Target | Measured | Met? |
|-----|--------|----------|------|
| UX-01 | ≥ 80 % complete T1 unassisted; median ≤ 3 min | ⟨…⟩ | ⟨…⟩ |
| UX-02 | ≤ 2 rejected master passwords on average | ⟨…⟩ | |
| UX-03 | ≥ 80 % succeed at T8 | ⟨…⟩ | |
| UX-04 | T3 median ≤ 30 s, SEQ ≥ 5.5 | ⟨…⟩ | |
| UX-05 | ≥ 80 % use generator in T4 unassisted | ⟨…⟩ | |
| UX-06 | ≥ 80 % complete T5 | ⟨…⟩ | |
| UX-07 | ≥ 90 % complete T7; ≥ 80 % correct C5 | ⟨…⟩ | |
| UX-08 | ≥ 80 % correct C1 and C3 | ⟨…⟩ | |
| UX-09 | ≥ 80 % delete CSV in T2 unassisted | ⟨…⟩ | |
| UX-10 | SUS ≥ 68 (goal 75) | ⟨…⟩ | |

## 10. Limitations of this study

* Small, convenient sample (mostly IIIT-Delhi students); results are formative, not
  statistically generalisable.
* Lab setting on the team's laptop with invented data; real use (many accounts, daily logins
  over weeks) may differ, especially for auto-lock and copy-and-paste fatigue.
* Moderators are the developers, which may bias participants towards positive answers; we
  mitigated this by the "we test the app, not you" script and neutral prompts.
* ⟨Anything else that went differently from the protocol⟩.

## 11. Conclusion

⟨3–5 sentences: what works, the most important problems, what changes in Phase II, and which
design themes the data supported or challenged.⟩
