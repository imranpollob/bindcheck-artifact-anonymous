#!/usr/bin/env python3
"""Checks the Section 6.3 counts against newflaws/*.csv.   python3 newflaws/check.py"""
import csv, os, sys
H = os.path.dirname(os.path.abspath(__file__))
rd = lambda n: list(csv.DictReader(open(os.path.join(H, n), encoding="utf-8")))
apps, t5, s = rd("app_list.csv"), rd("table5.csv"), rd("scan_summary.csv")
sets = {k: sum(r["set"] == k for r in apps) for k in ("A", "B", "C1", "C2")}
bench = lambda n: list(csv.DictReader(open(os.path.join(H, "..", "evaluation", "benchmarks", n), encoding="utf-8")))
dev_rows, bm_rows = bench("development.csv"), bench("benchmark.csv")
dev_repos, bm_repos = ({r["repo"].lower() for r in x if r["repo"]} for x in (dev_rows, bm_rows))
audited = [r for r in apps if r["set"] in ("C1", "C2")]
same_commit = any(r["repo"].lower() == a["repository"].lower() and r["commit"].startswith(a["commit"]) for a in audited for r in dev_rows + bm_rows)
overlap = (sum(a["repository"].lower() in dev_repos for a in audited), sum(a["repository"].lower() in bm_repos for a in audited), not same_commit)
outside = sum(a["repository"].lower() in dev_repos | bm_repos for a in apps if a["set"] in ("A", "B", "C2"))
checks = [("applications of sets A and B", sets["A"] + sets["B"], 16),
          ("applications of sets C1 and C2 (audited)", sets["C1"] + sets["C2"], 32),
          ("most-starred applications (set B)", sets["B"], 15),
          ("flaws in Table 5", len(t5), 6),
          ("of which in code covered by a published audit", sum(r["in_code_covered_by_published_audit"] == "Y" for r in t5), 2),
          ("findings raised in sets A and B", int(s[0]["findings"]), 38),
          ("applications with findings", int(s[0]["applications_with_findings"]), 12),
          ("sets A and B: confirmed (new + known) / likely false / undecided", (int(s[0]["confirmed_new"]) + int(s[0]["confirmed_known"]), int(s[0]["likely_false"]), int(s[0]["undecided"])), (8, 6, 24)),
          ("sets A and B: undecided judged likely real at triage", int(s[0]["undecided_likely_real"]), 13),
          ("sets A and B: confirmed share", f"{100 * (int(s[0]['confirmed_new']) + int(s[0]['confirmed_known'])) / int(s[0]['findings']):.0f}%", "21%"),
          ("sets C1 and C2: findings / confirmed / likely false / undecided", (int(s[1]["findings"]), int(s[1]["confirmed_new"]) + int(s[1]["confirmed_known"]), int(s[1]["likely_false"]), int(s[1]["undecided"])), (59, 4, 0, 55)),
          ("sets C1 and C2: share a family with the development set / the benchmark / at another commit", overlap, (14, 2, True)),
          ("sets A, B and C2: share a family with the development set or the benchmark", outside, 0),
          ("every finding has a status", all(int(r["confirmed_new"]) + int(r["confirmed_known"]) + int(r["likely_false"]) + int(r["undecided"]) == int(r["findings"]) for r in s), True)]
bad = 0
for what, got, want in checks:
    ok = got == want
    bad += not ok
    print(f"  {'ok  ' if ok else 'DIFF'} {what}: {got}" + ("" if ok else f" (paper: {want})"))
sys.exit(1 if bad else 0)
