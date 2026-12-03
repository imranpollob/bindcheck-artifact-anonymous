#!/usr/bin/env python3
"""The inventory helper reproduces the checklist sizes of the reported run on benchmark snapshots (no model call).

    python3 evaluation/benchmarks/fetch_snapshots.py --out snapshots            # once
    python3 tests/check_inventory.py snapshots [S-xxxxxxxx ...]

For each snapshot it counts the effect entries and statement producers the inventory finds and compares them with the
counts the reported run was required to cover (evaluation/results/final/coverage/<snapshot>.json).
Without snapshot names it checks every snapshot found in the directory.
"""
import json, os, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HELPER = os.path.join(ROOT, "bindcheck", "inventory", "bc.py")
COV = os.path.join(ROOT, "evaluation", "results", "final", "coverage")


def counts(target):
    cl = json.loads(subprocess.run([sys.executable, "-B", HELPER, "checklist"], cwd=target, capture_output=True, text=True, timeout=600).stdout)
    ents = cl.get("entries", [])
    req = [e for e in ents if e.get("effects", 0) > 0] or ents      # same requirement as the controller and the coverage report
    return len(req), len(cl.get("statements", []))


def main(argv):
    if not argv:
        print(__doc__)
        return 2
    d = argv[0]
    names = argv[1:] or sorted(n for n in os.listdir(d) if os.path.isfile(os.path.join(COV, n + ".json")))
    bad = 0
    for n in names:
        want = json.load(open(os.path.join(COV, n + ".json")))
        got = counts(os.path.join(d, n))
        w = (want["entries_required"], want["statements_required"])
        ok = got == w
        bad += not ok
        print(f"  {'ok  ' if ok else 'DIFF'} {n}: E {got[0]}, S {got[1]}" + ("" if ok else f"   (reported run: E {w[0]}, S {w[1]})"))
    print(f"{len(names) - bad} of {len(names)} snapshots equal")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
