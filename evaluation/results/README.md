# Results

Everything here is recorded output. `../make_tables.py` recomputes the numbers of Section 6 from it.

```
final/              the reported run on the 17-case benchmark (22 scans)
  scan/<snapshot>.json|.jsonl         warnings of the ledger session, the model's messages
  reconcile/<snapshot>.json           warnings after reconciliation (these are scored)
  reconcile/cache/<snapshot>.d/        the model calls of the reconciliation (dropped suspicions, grouping)
  coverage/<snapshot>.json            coverage report: inventory items without rows
  judge_verdicts.json                 the mechanism judge's accepted warnings per scored unit
  run_info.csv                        time, cost, passes, rows and coverage per scan
ablation/
  development_reconciliation.csv      development set: strict, location, mechanism detections per unit, two runs, without and with reconciliation
  development_volume.csv              warnings and findings per snapshot, two runs, without and with reconciliation
  initial_procedure_real.csv          the initial ledger procedure (an earlier version, scored once before the rules were final)
                                      on development cases and on 7 benchmark flaws and 3 benchmark hard negatives; not used to change rules
  initial_procedure_injected.csv      the initial ledger procedure on the 27 injected flaws
baselines/
  plain_model/                        same model, plain prompt, 22 snapshots: warnings/, transcripts/, run_info.csv, judge_verdicts.json
  static_benchmark.csv                  Slither, Mythril, circomspect per benchmark flaw, snapshot and build-enabled copy
  static_injected.csv                 static and circuit analyzers on the injected set, per pattern
  fuzzer.csv                          Foundry, generic properties and binding invariant, per target
```

Detection levels: *strict* = the warning names the flaw's location and the judge accepts its mechanism; *location* = location only;
*mechanism* = the judge accepts the warning at any location. A fixed version is a false alarm if the original flaw is
reported again (strict); a hard negative is flagged if the hard-negative judge accepts a warning as describing the decoy
issue. The scoring code is in `../scoring/`.
