# Plain-model baseline

The same model and settings as the BindCheck ledger session (`claude-sonnet-5-5`, effort high, read-only copy, no network,
tools Read, Grep and Glob, a time budget of about 36 minutes), asked in one prompt (`prompt.txt`) to list the warnings of
the application. There is no inventory helper, no ledger, no further prompt and no reconciliation. One session per snapshot,
a single run, no restarts. The recorded run passed the model as the alias `sonnet`, which resolves to the same model;
`run.py` passes the full model id.

    python3 evaluation/baselines/plain_model/run.py TARGETS_DIR OUT_DIR

The recorded output is in `../../results/baselines/plain_model/` (warnings per snapshot, assistant text of each session, run
time and cost, judge verdicts). Scoring uses the unchanged rules of `../../scoring/`: location match, the mechanism judge and the
hard-negative judge. `python3 evaluation/make_tables.py` prints the resulting Table 4 row (`scorer.score("plain")`).
The answer of one snapshot was wrapped in a JSON code fence; the tolerant parser of `run.py` (`extract`) was applied to all
answers.
