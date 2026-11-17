#!/usr/bin/env python3
"""Summarise usability-study data sheets as Markdown tables for the evaluation report.

Usage: analyze_results.py observations.csv sus.csv [comprehension.csv]

File formats are described in docs/phase1/study-materials.md. Standard library only.
"""

import csv
import statistics
import sys
from collections import defaultdict

OUTCOME_SCORE = {"success": 1.0, "partial": 0.5, "fail": 0.0}


def read_rows(path):
    with open(path, newline="", encoding="utf-8") as f:
        return [{k.strip(): (v or "").strip() for k, v in row.items()} for row in csv.DictReader(f)]


def num(value):
    return float(value) if value not in ("", None) else None


def mean_sd(values):
    values = [v for v in values if v is not None]
    if not values:
        return "–"
    if len(values) == 1:
        return f"{values[0]:.1f}"
    return f"{statistics.mean(values):.1f} ± {statistics.stdev(values):.1f}"


def task_key(task):
    digits = "".join(c for c in task if c.isdigit())
    return (int(digits) if digits else 0, task)


def tasks_table(rows):
    by_task = defaultdict(list)
    for row in rows:
        outcome = row["outcome"].lower()
        if outcome not in OUTCOME_SCORE:
            sys.exit(f"unknown outcome {row['outcome']!r} for {row['participant']} {row['task']}")
        by_task[row["task"]].append(row)

    print("### Task results\n")
    print("| Task | n | Success | Partial | Fail | Unassisted success | Time (s) mean ± SD | Median time | Errors mean | Hints total | SEQ mean ± SD |")
    print("|------|---|---------|---------|------|--------------------|--------------------|-------------|-------------|-------------|---------------|")
    for task in sorted(by_task, key=task_key):
        group = by_task[task]
        n = len(group)
        counts = {k: sum(1 for r in group if r["outcome"].lower() == k) for k in OUTCOME_SCORE}
        times = [num(r["time_s"]) for r in group]
        known_times = [t for t in times if t is not None]
        errors = [num(r["errors"]) for r in group]
        hints = sum(num(r["hints"]) or 0 for r in group)
        seq = [num(r["seq"]) for r in group]
        median = f"{statistics.median(known_times):.0f}" if known_times else "–"
        known_errors = [e for e in errors if e is not None]
        err = f"{statistics.mean(known_errors):.1f}" if known_errors else "–"
        print(
            f"| {task} | {n} | {counts['success']} | {counts['partial']} | {counts['fail']} "
            f"| {counts['success']}/{n} | {mean_sd(times)} | {median} | {err} | {hints:.0f} | {mean_sd(seq)} |"
        )
    print()

    notes = [(r["participant"], r["task"], r["notes"]) for r in rows if r.get("notes")]
    if notes:
        print("### Observer notes\n")
        for participant, task, note in sorted(notes, key=lambda x: (task_key(x[1]), x[0])):
            print(f"* **{task} / {participant}:** {note}")
        print()


def sus_score(row):
    total = 0
    for i in range(1, 11):
        answer = int(row[f"q{i}"])
        if not 1 <= answer <= 5:
            sys.exit(f"SUS answer out of range for {row['participant']} q{i}: {answer}")
        total += (answer - 1) if i % 2 else (5 - answer)
    return total * 2.5


def sus_adjective(score):
    # Bangor, Kortum & Miller (2009)
    if score > 80.3:
        return "excellent"
    if score >= 68:
        return "good"
    if score >= 51:
        return "OK / below average"
    return "poor"


def sus_table(rows):
    scores = [(r["participant"], sus_score(r)) for r in rows]
    print("### System Usability Scale\n")
    print("| Participant | SUS |")
    print("|-------------|-----|")
    for participant, score in scores:
        print(f"| {participant} | {score:.1f} |")
    values = [s for _, s in scores]
    if values:
        mean = statistics.mean(values)
        sd = f" ± {statistics.stdev(values):.1f}" if len(values) > 1 else ""
        print(
            f"\n**Mean SUS {mean:.1f}{sd}** (median {statistics.median(values):.1f}, "
            f"range {min(values):.1f}–{max(values):.1f}, n = {len(values)}) – "
            f"{sus_adjective(mean)} (68 = average).\n"
        )


def comprehension_table(rows):
    items = [k for k in rows[0] if k != "participant"] if rows else []
    print("### Security comprehension\n")
    print("| Item | Correct | Partly | Wrong | Answered |")
    print("|------|---------|--------|-------|----------|")
    for item in items:
        answers = [r[item].lower() for r in rows if r[item]]
        c, p, w = (sum(1 for a in answers if a == k) for k in ("correct", "partly", "wrong"))
        print(f"| {item} | {c} | {p} | {w} | {len(answers)} |")
    print()


def main(argv):
    if len(argv) not in (3, 4):
        sys.exit(__doc__.strip())
    tasks_table(read_rows(argv[1]))
    sus_table(read_rows(argv[2]))
    if len(argv) == 4:
        comprehension_table(read_rows(argv[3]))


if __name__ == "__main__":
    main(sys.argv)
