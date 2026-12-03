# Scoring (Section 6.1, "Scoring")

* `matching.py`: location match. The warning's file base name equals the ground-truth file (case-insensitive) and its
  function, without parameter list and without `Contract.` or `Contract::` qualifiers, equals one of the ground-truth
  functions (`a|b` lists alternatives, `n/a` accepts any function).
* `prompts/judge_mechanism.txt`: the judge prompt for flaws and fixed versions (does the warning describe the same
  mechanism as the ground truth); `prompts/judge_hard_negative.txt`: the prompt for hard negatives (does the warning describe the
  decoy issue). The SHA-256 of the two judge prompts is checked by
  `judge.py render-check`.
* `judge.py`: renders the prompts and asks a model (`judge` command; not needed to recompute any number).
* `scorer.py`: recomputes the per-unit detections from the stored warnings and the stored judge verdicts.
* `wilson.py`: 95% Wilson score interval.

Rules: a warning is a *strict* detection if it names the location and the judge accepts its mechanism, a *location-level*
detection if it names the location only, and a *mechanism-level* detection if the judge accepts it at any location.
A fixed version counts as a false alarm if the original flaw is reported again. A hard negative counts as flagged if the
hard-negative judge accepts a warning, and, location-only, if a warning sits at its location.
