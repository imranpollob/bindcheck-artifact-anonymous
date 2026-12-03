#!/usr/bin/env python3
"""Mechanism judge (paper Section 6.1, "Scoring"): renders the fixed judge prompts and asks a model.

    python3 judge.py render-check            # prints the SHA-256 of the two prompt templates (no model call)
    python3 judge.py judge UNIT SNAPSHOT     # judges every warning of one unit (calls the model CLI)

The recorded verdicts of the reported run are in results/final/judge_verdicts.json; evaluation/scoring/scorer.py
uses them and never calls a model.
"""
import csv, hashlib, json, os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
EVAL = os.path.dirname(HERE)
MECH = os.path.join(HERE, "prompts", "judge_mechanism.txt")
HN = os.path.join(HERE, "prompts", "judge_hard_negative.txt")
SHA = {"judge_mechanism.txt": "e420fed9ef7a5326be85b40e7463abf0a313059545b44510e1092702d68febf7",
       "judge_hard_negative.txt": "37be6a7b27e1ceb60b5c1cf60cc522e45e1ec9a310b936b612bf3d4a4b0f4378"}


def render(g, w, hard_negative=False):
    tpl = open(HN if hard_negative else MECH, encoding="utf-8").read()
    if hard_negative:
        return tpl.format(hn_title=g["finding_title"], hn_quote=g["hn_quote"], hn_reason=g["hn_reason"],
                          pattern=w.get("pattern", ""), effect=w.get("effect", ""), unbound=w.get("unbound_value", ""),
                          explanation=w.get("explanation", ""))
    return tpl.format(gt_unbound=g["unbound_value"], gt_effect=g["effect"], pattern=w.get("pattern", ""),
                      effect=w.get("effect", ""), unbound=w.get("unbound_value", ""), explanation=w.get("explanation", ""))


def ask(prompt, model_cmd="claude", model="claude-sonnet-5-5"):
    env = {k: v for k, v in os.environ.items() if not k.startswith("CLAUDE")}
    with tempfile.TemporaryDirectory(prefix="bindcheck-judge-") as cwd:
        r = subprocess.run([model_cmd, "-p", "--model", model, "--setting-sources", "", "--strict-mcp-config", "--tools", "",
                            "--no-session-persistence", "--disable-slash-commands", prompt],
                           cwd=cwd, env=env, capture_output=True, text=True, timeout=180)
    m = re.search(r"\{[^{}]*\"match\"[^{}]*\}", r.stdout, re.S)
    try:
        v = str(json.loads(m.group(0)).get("match", "")).strip().lower() if m else ""
    except ValueError:
        v = ""
    return v if v in ("yes", "no") else "error"


def main():
    a = sys.argv[1:]
    if a[:1] == ["render-check"]:
        for n, h in SHA.items():
            got = hashlib.sha256(open(os.path.join(HERE, "prompts", n), "rb").read()).hexdigest()
            print(n, got, "OK" if got == h else "DIFFERENT")
        return 0
    if a[:1] == ["judge"] and len(a) == 3:
        unit, snap = a[1], a[2]
        g = {r["unit"]: r for r in csv.DictReader(open(os.path.join(EVAL, "benchmarks", "benchmark.csv"), encoding="utf-8"))}[unit]
        ws = json.load(open(os.path.join(EVAL, "results", "final", "reconcile", snap + ".json")))
        for i, w in enumerate(ws):
            print(i, ask(render(g, w, hard_negative=g["kind"] == "hn")))
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
