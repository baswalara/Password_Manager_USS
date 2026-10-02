# Phase I – User Studies, Requirements and Design Prototypes

Deliverables for Phase I (due 4 Oct 2026) and the first poster (7 Oct 2026).

| Deliverable (course brief) | Document | State |
|----------------------------|----------|-------|
| User study evaluation report | [evaluation-report.md](evaluation-report.md) | Template + heuristic walkthrough; fill with collected data |
| – study design | [study-protocol.md](study-protocol.md) | Ready |
| – instruments | [questionnaires.md](questionnaires.md) (survey, SEQ, SUS, comprehension, interview), [consent-form.md](consent-form.md) | Ready |
| – session materials | [study-materials.md](study-materials.md) (seed data, task cards, observation sheet, data sheets) | Ready |
| – analysis | [analyze_results.py](analyze_results.py) | Ready |
| – secondary research | [secondary-research.md](secondary-research.md) (comparative analysis, literature, design themes) | Ready |
| Requirements | [../requirements.md](../requirements.md) (functional, usability, NFR) + [../security/security-requirements.md](../security/security-requirements.md) | Ready |
| Design prototypes | [design-prototypes.md](design-prototypes.md) (themes, IA, flows, wireframe, screen inventory, v0 → v1) and [../screenshots](../screenshots) | Ready; a few screens still to capture |
| Poster 1 (7 Oct) | [poster-oct7.md](poster-oct7.md) | Content plan; numbers come from the report |

## Fastest path to a complete submission

1. **Publish the survey** (Part A of [questionnaires.md](questionnaires.md)) as a Google Form and
   share it in the class and hostel groups. Aim for ≥ 20 responses.
2. **Pilot** one session with a friend who is not on the team; fix task wording if needed.
3. **Run 5+ moderated sessions** (25 min each) covering the profiles in the protocol. Classmates
   earn study-participation credit, which helps recruitment.
4. Type the sheets into `observations.csv`, `sus.csv`, `comprehension.csv` (kept on the team
   drive – never committed) and run:

   ```bash
   python3 docs/phase1/analyze_results.py observations.csv sus.csv comprehension.csv
   ```

5. Fill sections 3 and 5–11 of [evaluation-report.md](evaluation-report.md), then the `⟨…⟩`
   values in [poster-oct7.md](poster-oct7.md).
6. Export the Markdown files to PDF for submission if Classroom needs PDFs, for example:

   ```bash
   pandoc docs/phase1/evaluation-report.md -o evaluation-report.pdf
   ```

If fewer sessions are possible before the deadline, submit what was actually done, state the
real *n*, and list the remaining sessions as planned work. Do not invent data.
