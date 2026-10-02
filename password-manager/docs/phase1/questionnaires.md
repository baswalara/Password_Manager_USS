# Questionnaires and Interview Guide

Instruments for the study in [study-protocol.md](study-protocol.md). Part A can be pasted
straight into Google Forms / Microsoft Forms. Parts B–E are filled in during the moderated
session (paper or a second form).

**Never ask for, or accept, a real password in any answer.**

---

## Part A – Screener and habits survey (M2)

*Intro text for the form:*
> We are a student team at IIIT-Delhi building a password manager for the course Usable
> Security & Privacy. This 5-minute anonymous survey asks how you manage passwords today.
> We never ask for any password. You can skip any question. By continuing you agree that your
> anonymous answers may be used in our course report and poster.

| # | Question | Type / options |
|---|----------|----------------|
| S1 | Your age group | 18–22 · 23–30 · 31–45 · 46–60 · 60+ |
| S2 | Your main background | CS/IT student · Other engineering/science student · Design/humanities/social science student · Working professional (tech) · Working professional (non-tech) · Other |
| S3 | Roughly how many online accounts do you have? | < 10 · 10–30 · 31–60 · 60+ · No idea |
| S4 | How do you mostly remember your passwords? (choose all that apply) | Memory · Same/similar password on many sites · Browser saves them (Chrome, Safari, Firefox, Edge) · Password manager app (Bitwarden, 1Password, KeePass, …) · Notes app / file · Paper notebook · "Forgot password" every time |
| S5 | Do you use the same or a slightly changed password on more than one site? | Never · On a few sites · On many sites · Prefer not to say |
| S6 | Which password manager(s) have you used? | None · Chrome/Google · Apple/iCloud Keychain · Firefox · Microsoft Edge · Bitwarden · 1Password · KeePass/KeePassXC · LastPass · Dashlane · Proton Pass · Other: ___ |
| S7 | If you have *never* used a dedicated password manager app, why not? (choose all that apply) | Didn't know about them · Too much effort to set up · Don't trust putting all passwords in one place · Worried about the company being hacked · Afraid of forgetting the master password · Costs money · Browser is good enough · Other: ___ |
| S8 | How comfortable would you be storing all your passwords **only on your own laptop** (no cloud copy)? | 1 Very uncomfortable … 5 Very comfortable |
| S9 | How comfortable are you storing your passwords **in a company's cloud** (encrypted)? | 1 Very uncomfortable … 5 Very comfortable |
| S10 | What matters most to you in a password manager? Rank top 3 | Security of my data · Works on all my devices (sync) · Fills in logins automatically · Easy to set up · Free / open source · Warns me about weak/reused passwords · Can recover if I forget the master password · Biometric (fingerprint/face) unlock |
| S11 | Instead of filling logins automatically, an app makes you click "copy" and paste the password yourself, because automatic filling can be tricked by malicious pages. Would you accept this? | Yes, happily · Yes, if it is quick · Only for important accounts · No, I'd stop using it |
| S12 | The app locks itself after 5 minutes of inactivity and you must type your master password again. This is… | Reassuring · Fine · Slightly annoying · Very annoying – I'd turn it off if I could |
| S13 | If you forgot your master password, which recovery option would you prefer? | A one-time recovery key I write down/print · Security questions · E-mail/SMS reset by the company · No recovery (maximum security) · Don't know |
| S14 | Have you ever lost access to an account or had an account hacked? | Lost access · Hacked · Both · Neither · Prefer not to say |
| S15 | Do you use two-factor authentication (codes from an app or SMS) anywhere? | Yes, authenticator app · Yes, SMS only · No · Don't know what that is |
| S16 | What annoys you most about passwords today? | Open text |
| S17 | Would you take part in a 25-minute hands-on test of our app (on our laptop, no real passwords)? If yes, leave a contact (stored separately, deleted after the semester). | Open text (optional) |

Profile mapping for recruitment: S6 = None & S4 has no browser → **P-A**; S4 includes
"Browser saves them" and S6 has no dedicated app → **P-B**; S6 includes a dedicated app →
**P-C**; S2 non-CS → **P-D**; S2 CS/IT and S15 authenticator → **P-E**.

---

## Part B – Single Ease Question (after each task)

> Overall, how difficult or easy was this task to complete?
>
> 1 Very difficult · 2 · 3 · 4 · 5 · 6 · 7 Very easy

Ask "Why?" for any answer ≤ 4 and note the reason.

---

## Part C – System Usability Scale (SUS)

Standard SUS (Brooke, 1996), with "system" replaced by "Aegis Vault". Scale: 1 = Strongly
disagree … 5 = Strongly agree. Do not change the item order or wording – the alternating
positive/negative items are part of the instrument.

| # | Statement |
|---|-----------|
| 1 | I think that I would like to use Aegis Vault frequently. |
| 2 | I found Aegis Vault unnecessarily complex. |
| 3 | I thought Aegis Vault was easy to use. |
| 4 | I think that I would need the support of a technical person to be able to use Aegis Vault. |
| 5 | I found the various functions in Aegis Vault were well integrated. |
| 6 | I thought there was too much inconsistency in Aegis Vault. |
| 7 | I would imagine that most people would learn to use Aegis Vault very quickly. |
| 8 | I found Aegis Vault very cumbersome to use. |
| 9 | I felt very confident using Aegis Vault. |
| 10 | I needed to learn a lot of things before I could get going with Aegis Vault. |

**Scoring:** odd items → (answer − 1); even items → (5 − answer); sum × 2.5 = 0–100.
`analyze_results.py` does this automatically. Interpretation (Bangor, Kortum & Miller, 2009):
< 51 poor · 51–68 below average/OK · 68 average · 68–80.3 good · > 80.3 excellent.

---

## Part D – Security comprehension (after SUS)

Open questions; the moderator codes each answer as correct / partly / wrong using the key.

| # | Question | Correct answer (key) |
|---|----------|---------------------|
| C1 | Where are your passwords stored when you use Aegis Vault? | Only on this computer, in one encrypted file (no cloud) |
| C2 | If someone copies that file to a USB stick, can they read your passwords? | Not without the master password (or recovery key); guessing is slow, so a strong master password matters |
| C3 | What happens if you forget your master password **and** lose the recovery key? | The data cannot be recovered by anyone, including the developers |
| C4 | What happens to a copied password after a while? | The clipboard is cleared automatically (timer shown) |
| C5 | When does the app lock by itself? | After inactivity, on sleep, on screen lock (optionally on minimise) |
| C6 | *(only if T10 done)* Does the browser extension see or store your password? | No – the desktop app copies it; the extension never receives it |
| C7 | Why do you think there is no fingerprint unlock on this laptop? | Any answer; record misconceptions (expected: Linux has no secure hardware key release) |

---

## Part E – Debrief interview (semi-structured, 2–3 minutes)

| # | Question |
|---|----------|
| I1 | What was the most confusing moment, and what did you expect to happen instead? |
| I2 | Did anything make you feel *more* or *less* safe? Which screen? |
| I3 | How do you feel about copying passwords instead of automatic filling? Would you use it daily? |
| I4 | Compared with what you use now, what is missing that would stop you switching? |
| I5 | If you could change one thing, what would it be? |

---

## References

* Brooke, J. (1996). *SUS: A "quick and dirty" usability scale.* In Usability Evaluation in
  Industry, Taylor & Francis.
* Bangor, A., Kortum, P., & Miller, J. (2009). Determining what individual SUS scores mean:
  Adding an adjective rating scale. *Journal of Usability Studies*, 4(3).
* Sauro, J., & Dumas, J. S. (2009). Comparison of three one-question, post-task usability
  questionnaires. *CHI 2009* (Single Ease Question).
