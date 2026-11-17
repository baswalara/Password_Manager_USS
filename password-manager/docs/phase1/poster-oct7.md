# Poster 1 (7 Oct 2026) – Usability Studies & Design Themes

Content and layout plan for the first poster. Fill the `⟨…⟩` values from
[evaluation-report.md](evaluation-report.md) once the study data is in. Keep total text under
~350 words; let screenshots and charts carry the poster.

**Format:** A1 portrait (594 × 841 mm), 3 columns. Title ≥ 90 pt, headings ≥ 40 pt, body ≥ 24 pt
so it is readable from 1.5 m. Dark-on-light print version of the app's indigo accent (`#4f46e5`).

```
┌──────────────────────────────────────────────────────────────┐
│ AEGIS VAULT – a password manager that makes the secure path  │
│ the easy path              team names · CSE 347/652 · IIITD  │
├────────────────────┬────────────────────┬────────────────────┤
│ 1 The problem      │ 4 Design themes    │ 6 What users told  │
│ 2 How we studied   │   (8 tiles)        │   us (findings)    │
│ 3 What others do   │ 5 Prototype        │ 7 What we changed  │
│   (comparison)     │   (annotated       │ 8 Next steps       │
│                    │    screenshots)    │   + references     │
└────────────────────┴────────────────────┴────────────────────┘
```

---

## Title

**Aegis Vault – making the secure path the easy path**
A local-first password manager, designed from user research
⟨Team names⟩ · CSE 347/652 Usable Security & Privacy · IIIT-Delhi · Monsoon 2026

## 1. The problem

* People reuse passwords because remembering many strong ones is hard. ⟨Survey: X of N reuse
  passwords on many sites (S5).⟩
* Password managers fix this, but non-users distrust "all eggs in one basket", fear getting
  locked out, and find setup tedious (Pearman et al., SOUPS 2019).
* Autofill, the most convenient feature, is also an attack surface (Silver et al., 2014;
  Oesch & Ruoti, 2020).

**Question:** can a password manager with *no cloud and no autofill* still be easy enough to use?

## 2. How we studied it

| Secondary | Primary |
|-----------|---------|
| Comparison of Bitwarden, KeePassXC, 1Password, Google Password Manager | Online survey, ⟨N⟩ respondents |
| 7 published password-manager user studies | Moderated think-aloud test, ⟨n⟩ participants, 9 tasks |
| Heuristic walkthrough (Nielsen) | SUS + per-task ease (SEQ) + security-comprehension check |

Five participant profiles: novice · browser-manager user · password-manager user ·
non-technical · security-aware.

## 3. What others do (mini comparison)

| | Local-only | Recovery | Autofill | Per-site approval |
|---|:---:|:---:|:---:|:---:|
| Google PM | ✗ | account reset | ✓ | ✗ |
| Bitwarden | ✗ (self-host) | ✗ | ✓ | ✗ |
| 1Password | ✗ | Emergency Kit | ✓ | ✗ |
| KeePassXC | ✓ | ✗ | via extension | ✓ |
| **Aegis Vault** | **✓** | **recovery key** | **copy on click** | **✓** |

## 4. Design themes (8 tiles, icon + one line each)

1. **Secure by default** – no unsafe setting exists to switch on.
2. **Make the invisible visible** – lock and clipboard timers always on screen.
3. **Explicit release** – a password leaves only on your click, for that exact site.
4. **Recovery without a back door** – one-time recovery key, encrypted backups.
5. **Secure path = shortest path** – generator inside the password field.
6. **Familiar, calm layout** – list + detail; red only for real risk.
7. **Honest limits** – "no fingerprint unlock on Linux – here's why".
8. **Fast start** – usable in two minutes; import from your browser.

## 5. Prototype (annotated screenshots)

Use 4 screenshots from [../screenshots](../screenshots), each with 2–3 callout arrows:

* `03-recovery-key.png` – "shown once · re-type last group to confirm" (DT4)
* `05-login-detail.png` – "Copy is the primary action · password masked · live 2FA code" (DT3, DT5)
* `09-security-dashboard.png` – "weak & reused, each one click from a fix" (DT5)
* `14-throttled.png` – "guessing slowed down, and you are told about it" (DT2)

Small inset: v0 → v1 – "Our first prototype's lock screen accepted *any* password. The
design review turned security theatre into real, visible protection."

## 6. What users told us

⟨Fill from the report – 3 to 4 findings, each with a number and a short quote, e.g.:⟩

* ⟨**4 of 6** found the recovery-key step clear; **2** ticked the box without writing it down.⟩
* ⟨Copy instead of autofill: **X of N** survey respondents would accept it "if it is quick".⟩
* ⟨Mean SUS **⟨score⟩** (68 = average).⟩
* ⟨Biggest stumbling block: … (T⟨n⟩).⟩

Chart: horizontal bar chart of task success per task (unassisted / with hint / failed).

## 7. What we changed (or will change)

| Finding | Design change |
|---------|---------------|
| ⟨Sidebar icons not recognised⟩ | ⟨Labels shown next to icons⟩ |
| ⟨…⟩ | ⟨…⟩ |

## 8. Next steps & references

Next: Phase II changes · second study round · peer security testing 18–25 Nov · live demo 26 Nov.

References: Chiasson et al., USENIX Sec 2006 · Silver et al., USENIX Sec 2014 · Lyastani et
al., USENIX Sec 2018 · Pearman et al., SOUPS 2019 · Oesch & Ruoti, USENIX Sec 2020 · Brooke,
SUS 1996.

---

## Talking points (2-minute pitch at the poster)

1. *Problem* (15 s): reuse is the real-world problem; managers help, but people don't trust or
   adopt them, and autofill is an attack surface.
2. *Research* (30 s): what we compared, how many people we surveyed and tested, which profiles.
3. *Themes* (30 s): pick 2–3 themes and point at the screenshot that shows each.
4. *Findings* (30 s): the one surprising finding and the change it caused.
5. *Ask* (15 s): "Would you accept copy instead of autofill?" – keep a tally sheet at the
   poster as extra data (record answers only, no names).
