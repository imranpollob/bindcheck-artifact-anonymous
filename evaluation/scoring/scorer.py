"""Scoring of the 17-case benchmark (paper Section 6.1, "Scoring"), recomputed from the stored warnings.

A warning is a strict detection if it names the flaw's location and its mechanism, a location-level detection if it
names the location only, and a mechanism-level detection if the judge accepts its mechanism at any location. A fixed
version counts as a false alarm if the original flaw is reported again (same three levels), and a hard negative if a
warning describes its decoy issue (judge) or, location-only, if a warning sits at its location.
"""
import csv, json, os

from matching import loc_match
from wilson import wilson

EVAL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = {"reconcile": os.path.join(EVAL, "results", "final"),
           "plain": os.path.join(EVAL, "results", "baselines", "plain_model")}


def load_units():
    return list(csv.DictReader(open(os.path.join(EVAL, "benchmarks", "benchmark.csv"), encoding="utf-8")))


def load_verdicts(stage="reconcile"):
    return {u["unit"]: u for u in json.load(open(os.path.join(RESULTS[stage], "judge_verdicts.json")))["units"]}


def warnings_of(snapshot, stage="reconcile"):
    """Warnings of a snapshot: the reconciled warnings of the final run, or the answer of the plain-model baseline."""
    sub = "reconcile" if stage == "reconcile" else "warnings"
    return json.load(open(os.path.join(RESULTS[stage], sub, snapshot + ".json")))


def score(stage="reconcile"):
    """-> list of per-unit result dicts (stage: "reconcile" = BindCheck final run, "plain" = plain-model baseline)"""
    V = load_verdicts(stage)
    out = []
    for u in load_units():
        ws = warnings_of(u["snapshot"], stage)
        yes = set(V[u["unit"]]["judge_yes"])
        loc = [j for j, w in enumerate(ws) if loc_match(w, u["consumer_file"], u["consumer_function"])]
        r = dict(unit=u["unit"], item=u["item"], kind=u["kind"], snapshot=u["snapshot"], stack=u["stack"],
                 n_warnings=len(ws), loc_idx=loc)
        if u["kind"] == "hn":
            r.update(flagged_location=bool(loc), flagged_judge=bool(yes), judge_idx=sorted(yes))
        else:
            r.update(strict=bool(set(loc) & yes), loose=bool(loc), mech=bool(yes), judge_idx=sorted(yes))
        out.append(r)
    return out


def volume(results, stage="reconcile"):
    """Warnings, findings (distinct finding_id) and findings with no match to a positive of the snapshot, per snapshot."""
    by = {}
    for r in results:
        by.setdefault(r["snapshot"], []).append(r)
    vol = {}
    for s, rs in by.items():
        ws = warnings_of(s, stage)
        matched = set()
        for r in rs:
            if r["kind"] == "pos":
                matched |= set(r["loc_idx"]) | set(r["judge_idx"])
        fids = {}
        for j, w in enumerate(ws):
            fids.setdefault(str(w.get("finding_id") or f"w{j}"), []).append(j)
        vol[s] = dict(warnings=len(ws), findings=len(fids),
                      other_findings=sum(not (set(js) & matched) for js in fids.values()))
    return vol
