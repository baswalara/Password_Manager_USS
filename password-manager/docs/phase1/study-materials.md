# Study Materials

Everything the moderator prints or prepares for a session of the study in
[study-protocol.md](study-protocol.md).

## Recruitment message

> Hi! We're building a password manager for the Usable Security & Privacy course and need
> people to try it for ~25 minutes on our laptop (counts towards your study-participation
> credit). No real passwords – everything is made up. We just watch where the app is
> confusing. Slots: _<times, place>_. Reply with a time that works, or fill our 5-minute survey
> first: _<form link>_.

## Seed data

Save as `~/Desktop/study-seed.csv` before each session (Chrome export format). All values are
invented. On purpose it contains three weak passwords (Old Forum, College Portal, Library –
zxcvbn score 1) and one reused pair (Old Forum / College Portal) so task T5 has something to
find; the other three score 4. Verified: the importer detects the Chrome format and accepts all
six rows without warnings.

```csv
name,url,username,password,note
Old Forum,https://forum.example.net/login,p_user,sunshine1,
College Portal,https://portal.example.edu/,p_user,sunshine1,
Library,https://library.example.edu/,p_user,library2024,
GitHub,https://github.com/,octo-student,q7#Rv9!mWz2$Lp4x,
Example Shop,https://example.com/,shopper@example.org,Tr4m-Lake-Velvet-91,
Music Stream,https://music.example.com/,p_user@example.org,Monsoon!Rains88,
```

## Credential card (printed, one per participant)

| For task | Data |
|----------|------|
| T4 – new account | Name **Canteen App** · Website **https://canteen.example.org** · Username **student@example.org** · Password: *let the app create one* |
| T6 – two-factor key for GitHub | **JBSWY3DPEHPK3PXP** |
| Master password | Make one up for today – **not** one you use anywhere – or use the app's suggestion |

## Task cards (read aloud, then hand over)

> **T1.** You just installed this app. Set it up so you can start storing your passwords. Choose
> any master password you like (not a real one). Keep whatever you need in case you ever forget
> it – there is paper and a pen next to you.

> **T2.** Your browser exported all your saved logins to the file *study-seed.csv* on the
> desktop. Move them into the app, and don't leave anything unsafe behind.

> **T3.** You want to log in to *Old Forum*. Get its password from the app and paste it into the
> notepad window.

> **T4.** You just signed up for the canteen app (see the card). Save it in the app, but give it
> a strong new password created by the app instead of making one up.

> **T5.** Find out whether any of your logins are at risk, and fix one of them.

> **T6.** GitHub asks you to turn on two-factor codes. Add the key on your card to your GitHub
> login, then read the current code out loud.

> **T7.** You're going for lunch and leaving the laptop here. Make sure nobody can see your
> passwords. *(After 10 seconds:)* You're back – get into your vault again.

> **T8.** Imagine you have forgotten your master password. Get back into your vault.

> **T9.** You are getting a new laptop next week. Make a copy of your vault that you could take
> with you on a USB stick (save it to the desktop).

> **T10 (optional).** In Chrome, open *example.com* and pretend it is the Example Shop login
> page. Use the browser to get your Example Shop password and paste it into the notepad.

## Observation sheet (one per participant)

Participant ID: ____ Profile: P-A / P-B / P-C / P-D / P-E Date: ______ Moderator: ______
Recording: yes / no

| Task | Outcome (S / P / F) | Time (s) | Errors | Hints | SEQ (1–7) | Hesitations, quotes, incidents |
|------|---------------------|----------|--------|-------|-----------|--------------------------------|
| T1 | | | | | | Recovery key: wrote it / copied it / skipped? |
| T2 | | | | | | Deleted CSV? Noticed warning? |
| T3 | | | | | | Noticed clipboard timer? |
| T4 | | | | | | Found generator (✦)? |
| T5 | | | | | | Found dashboard via sidebar / "Needs attention"? |
| T6 | | | | | | |
| T7 | | | | | | Lock button / waited for auto-lock / closed window? |
| T8 | | | | | | Had the key? Understood new key is issued? |
| T9 | | | | | | Understood which password opens the backup? |
| T10 | | | | | | Checked the address in the approval prompt? |

SUS (1–5): 1 __ 2 __ 3 __ 4 __ 5 __ 6 __ 7 __ 8 __ 9 __ 10 __

Comprehension (✓ / ½ / ✗): C1 __ C2 __ C3 __ C4 __ C5 __ C6 __ C7 notes: ________

Interview notes I1–I5:

## Data sheets

Type the paper sheets into two (optionally three) CSV files on the team drive. They are
git-ignored on purpose – do not commit participant data.

`observations.csv` – one row per participant and task:

```csv
participant,profile,task,outcome,time_s,errors,hints,seq,notes
P01,P-B,T1,success,142,1,0,6,"hesitated at strength meter"
P01,P-B,T2,partial,95,0,1,4,"did not delete CSV until hinted"
```

`outcome` is `success`, `partial` (completed with a hint) or `fail`.

`sus.csv` – one row per participant, answers 1–5:

```csv
participant,q1,q2,q3,q4,q5,q6,q7,q8,q9,q10
P01,4,2,4,1,4,2,5,2,4,2
```

`comprehension.csv` (optional) – `correct`, `partly`, `wrong` or empty:

```csv
participant,C1,C2,C3,C4,C5,C6
P01,correct,partly,correct,correct,wrong,
```

Then:

```bash
python3 docs/phase1/analyze_results.py observations.csv sus.csv comprehension.csv
```

The script prints Markdown tables to paste into [evaluation-report.md](evaluation-report.md).
