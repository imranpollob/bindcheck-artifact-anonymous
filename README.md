# BindCheck: artifact

BindCheck finds *binding flaws* in zero-knowledge applications: a contract acts on a value that the proven statement
does not constrain (for example the recipient of a payment), so an attacker can reuse an honest user's proof with a
different value. This repository contains the tool (paper Section 5), the benchmarks and results of the evaluation
(Section 6), the labels and scripts of the audit study (Section 4) and the summary of the previously unknown flaws
(Table 5). Every number of Sections 4 and 6 is recomputed and checked against the paper by the scripts of the quick start,
without a model and without network access; the model-driven parts (the analysis itself, the mechanism judge) are provided as code, and their recorded
outputs are provided as data.

## Layout

```
bindcheck/            the tool: scan (ledger session), reconcile (dropped suspicions, two-sided reports), coverage report
  inventory/bc.py       deterministic helpers: inventory (checklist) and code navigation
  prompts/              workflow, exclusions and one playbook per pattern, given to the model
  genericity_check.py   checks that no prompt names a project, file, function or flaw of the benchmarks
tests/                smoke test with a stub model, inventory check against the reported run
evaluation/
  benchmarks/           17-case benchmark, development set, injected set (ground truth, pinned commits, fetch scripts)
  scoring/              location matching, judge prompts, scorer, Wilson intervals
  baselines/            commands and harnesses of the baselines
  results/              per-item outputs behind Table 4 and the numbers of Section 6
  make_tables.py        recomputes every number of Section 6
study/                Section 4: labels of the 255 findings, incidents, forgeable-key counts, scripts and figure
newflaws/             Section 6.3: scanned applications, selection rule, Table 5 at table level
```

## Requirements
Python 3.10 or newer; the standard library only. `git` for fetching benchmark snapshots. To run the analysis on real
code: a tool-using model CLI that accepts the options used in `bindcheck/scan.py` (the reported run used the command
`claude` with the model `claude-sonnet-5-5`; any other tool-using model can be substituted with `--model-cmd` and `--model`).

## Quick start (no model, no network)
```sh
sh tests/smoke_test.sh                  # scan -> reconcile -> coverage on a toy project with a stub model
python3 evaluation/make_tables.py       # recomputes reported evaluation scores from the recorded outputs
python3 study/analysis.py               # recomputes every number and the figure data of Section 4
python3 newflaws/check.py               # the counts of Section 6.3
python3 -m bindcheck genericity         # the prompts name no project, file, function or flaw of the benchmarks
python3 evaluation/scoring/judge.py render-check   # hashes of the two judge prompts
```

## Running BindCheck
```sh
python3 evaluation/benchmarks/fetch_snapshots.py --out snapshots      # rebuild benchmark snapshots from public repositories
python3 tests/check_inventory.py snapshots                            # inventory sizes equal those of the reported run
python3 -m bindcheck scan snapshots/S-3ffea78f --out run/S-3ffea78f.json --log run/S-3ffea78f.jsonl 2> run/S-3ffea78f.err
python3 -m bindcheck reconcile snapshots/S-3ffea78f --scan run/S-3ffea78f --out run/S-3ffea78f.final.json --cache run/cache
python3 -m bindcheck coverage snapshots/S-3ffea78f run/S-3ffea78f.jsonl --out run/S-3ffea78f.coverage.json
```
The artifact includes the recorded warnings and judge decisions used to compute the reported scores.
`evaluation/make_tables.py` recomputes those scores offline. The recorded scans used a cost-gate multiplier
of 1000. The released CLI uses the same multiplier by default, configurable with `--cost-scale`.

`scan` runs one ledger session on a read-only copy of the code (no network, tools `Read`, `Grep`, `Glob` and the helper
script), with the defaults of the reported run: 40 minutes per target, 36 for the session, `--effort high`. `reconcile` makes
tool-less model calls and caches them in `--cache`, so a repeated call costs nothing. In the reported run the scan of one
target took 2 to 16 minutes (median 7) and cost 0.3 to 3.2 US dollars (median 1.0) with the reported model;
reconciliation added at most 0.2 US dollars per target (`evaluation/results/final/run_info.csv`).

## Paper element to files

BindCheck detected 13 of the 15 core binding flaws of the benchmark in one run (15 of 17 including the 2 soundness flaws
inside a proof system, L027 and L085, which the paper places outside the class). The final rules were developed on the development set only; the
17-case benchmark is held out (no shared project family, and no rule was changed in response to a result on it). Before
the rules were final, an earlier version (the *initial ledger procedure*) was scored once on 7 benchmark flaws and the 3
benchmark hard negatives; these results did not inform any rule and are reported as such (`evaluation/results/ablation/`).

| Paper element | File(s) |
|---|---|
| Definition, patterns P1 to P5, ordered decision procedure (Section 3) | `bindcheck/prompts/WORKFLOW.md` (Definitions, Procedure steps 4 and 5), `bindcheck/prompts/playbook-P*.md`; labels: `study/data/labels.csv` |
| Algorithm 1, line 1 (inventory of entry points and statement producers) | `bindcheck/inventory/bc.py`: `cmd_checklist`, `entries`, `statements`, `extra_entries` |
| Algorithm 1, lines 2 to 5 (rows per statement producer and entry point, re-queries until covered or budget spent) | `bindcheck/scan.py`: `Controller`, `PASS2`, `COMPLETE`, coverage prompts, `run_brain`; time budget `--total-min`, `--session-min` |
| Statement ledger (rows `BINDCHECK_STMT`) | `bindcheck/scan.py` (`PASS2`), `bindcheck/prompts/WORKFLOW.md` step 6; reader: `bindcheck/ledger_rows.py` |
| Effect ledger (rows `BINDCHECK_LEDGER`) and policy defaults | `bindcheck/prompts/WORKFLOW.md` steps 3 and 4, `bindcheck/prompts/EXCLUSIONS.md` items 4, 6, 8, `FINAL` in `bindcheck/scan.py` |
| Fixed sequence of passes, adversary's final pass | `bindcheck/scan.py`: `Controller._choose`, `PASS2`, `COMPLETE`, `DEEPEN`, `DEEPEN2`, `FINAL` |
| Algorithm 1, model verdicts and deterministic candidate collection | The model applies the binding criteria when assigning verdicts under [WORKFLOW.md](bindcheck/prompts/WORKFLOW.md). The `step_nodrop` function in [reconcile.py](bindcheck/reconcile.py) selects candidate rows and collects withdrawn warnings. B3 is part of the formal definition and has no dedicated checker. |
| Withdrawn warnings and their review, Algorithm 1 lines 8–9 | `bindcheck/reconcile.py`: `step_nodrop`, `NODROP`; recorded decisions: `evaluation/results/final/reconcile/cache/*/nodrop.json` |
| Two-sided reports and grouping by root cause, line 10 | `bindcheck/reconcile.py`: `step_multiloc`, `compose`, `circom_enclosing`, `sol_consumers`; recorded: `evaluation/results/final/reconcile/cache/*/multiloc-*.json` |
| Coverage report (Section 5.3) | Across 22 scans of the 17-case benchmark, all 176 required inventory items received a ledger row. This check measures coverage of inventory items. An individual row may cover only some of the values relevant to that item. See `bindcheck/coverage.py`, `evaluation/results/final/coverage/*.json`, and `evaluation/make_tables.py`. |
| Inventory parsers: Solidity, Rust, Circom, Noir, halo2, gnark | `bindcheck/inventory/bc.py`: Solidity `sol_model`, `verifier_calls`, `effects_in`; Circom, Noir, Rust guests, halo2, gnark in `statements`; fallback when the inventory is small: `bindcheck/prompts/WORKFLOW.md` (Inventory fallback) |
| Implementation, model and settings (Section 5.4) | header and `run_brain` of `bindcheck/scan.py` (read-only copy, no network, tools, model `claude-sonnet-5-5`, `--model-cmd`) |
| Development protocol: benchmark held out, prompts name no project, file, function or flaw of either set (Section 6.1) | `bindcheck/genericity_check.py` (`python3 -m bindcheck genericity`) |
| Section 4: 8,578 reports, 311 in scope, 255 findings, 103 binding, 87 core, patterns, severity, 55 of 311 | `study/analysis.py`; data: `study/data/labels.csv`, `reports_in_scope.csv`, `funnel.csv`, `funnel_sources.csv`, `completeness_check.csv` |
| Section 4.3: 50 incidents, 4 of 6, 9.5 and 11.7 million (2.27 for the two forgeable keys, 7.28 for the other two), forgeable keys (18 of 142, 56 of 344, 43 of 1,027) | `study/data/incidents.csv`, `incident_sources.csv`, `forgeable_keys.csv` (counts only, no addresses); `study/analysis.py` |
| Section 4.4: rate over time, auditors, layers, fixes | `study/analysis.py`; `layer`, `fix_class`, `fix_subtype` columns of `study/data/labels.csv` |
| Figure 5 | `study/figure5.tex` (source), `study/figure5_data.csv` (`python3 study/analysis.py --figure`) |
| Figure 7, condensed excerpts | [Recorded transcript](evaluation/results/final/scan/S-871b9a74.jsonl) and [reconciled output](evaluation/results/final/reconcile/S-871b9a74.json), warning `F0`. |
| 17-case benchmark: 17 flaws (15 core, 2 proof-system soundness flaws), 8 fixed versions, 3 hard negatives | `evaluation/benchmarks/benchmark.csv`, `snapshots.csv`, `fetch_snapshots.py` |
| Development set: 28 flaws, 16 fixed versions, 28 hard negatives | `evaluation/benchmarks/development.csv` |
| Injected set: 27 flaws in three hosts | `evaluation/benchmarks/injected/` (`hosts.csv`, `make_injected.py`, `injected.csv`, `matching.md`) |
| Scoring: strict, location, mechanism, fixed versions, hard negatives, Wilson intervals | `evaluation/scoring/` (`matching.py`, `scorer.py`, `wilson.py`, `judge.py`, `prompts/`) |
| Table 4, BindCheck rows (13 of 15 core, 14, 15; 15 of 17 with the soundness flaws; 7 of 8, 1 of 3) | `evaluation/results/final/` (warnings, judge verdicts, coverage), `evaluation/make_tables.py` |
| Table 4, Slither, Mythril, circomspect, Picus | `evaluation/results/baselines/static_benchmark.csv`, `static_injected.csv`; commands: `evaluation/baselines/` |
| Table 4, fuzzing (0/13 generic, 5/13 assisted) | [Per-case results](evaluation/results/baselines/fuzzer.csv) and [setup](evaluation/baselines/README.md). The assisted setup used hand-written binding invariants, target-specific harnesses, and a mock verifier. |
| Table 4, plain-model row (5 of 15 core strict, 8 location, 5 mechanism; 5 of 17 with the soundness flaws; fixed 8 of 8, 1 of 3, 1.9 warnings per target) | `evaluation/baselines/plain_model/` (prompt, runner), `evaluation/results/baselines/plain_model/` |
| What the design contributes (10 to 14 of 28 per run on average, 12 to 18 in at least one of two runs, 22 of 27); initial procedure on the benchmark (2 of 7, Section 6.1) | `evaluation/results/ablation/` |
| RQ3 (12 of 12, 12 of 14, 1.7 findings per target, 1.1 times the warnings, 4.0 findings per target, 1 of 8, 1 of 3) | `evaluation/results/ablation/`, `evaluation/results/final/`; `evaluation/make_tables.py` |
| Section 6.3: selection rule, 16 and 32 applications, Table 5 | `newflaws/` |

## Notes and limits
* The benchmark snapshots are rebuilt from the public repositories; no third-party code is stored here. The hashes in
  `snapshots.csv` are those of the snapshots of the reported run. The snapshot of one repository (`zkonduit/ezkl`) includes
  a large file stored with Git LFS; rebuilding it needs `git-lfs` and the network.
* The recorded transcripts in `evaluation/results/final/scan/` contain only the model's messages, with local paths removed.
* The judge verdicts of the reported run are stored; `evaluation/scoring/judge.py judge` re-asks the model and may differ
  from them, as any model call may.
* The release includes the six finding summaries, aggregate scan counts and the triage counts of all findings (confirmed,
  likely false, undecided). Case-level confirmation records
  are withheld. See [Table 5 data](newflaws/table5.csv) and [scan summary](newflaws/scan_summary.csv).
