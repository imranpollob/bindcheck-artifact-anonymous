#!/usr/bin/env python3
"""Regenerates every number of Section 6 (Evaluation) of the paper from the stored per-item results. No model call,
no network. Each line prints the recomputed value next to the value the paper states, and the script exits with status 1
if any of them differs.

    python3 evaluation/make_tables.py
"""
import csv, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "scoring"))
import scorer                                  # noqa: E402
from wilson import wilson                      # noqa: E402

RES = os.path.join(HERE, "results")
FAILED = []


def rd(path):
    return list(csv.DictReader(open(os.path.join(RES, path), encoding="utf-8")))


def check(what, got, paper):
    ok = str(got) == str(paper)
    if not ok:
        FAILED.append(what)
    print(f"  {'ok  ' if ok else 'DIFF'} {what}: {got}" + ("" if ok else f"   (paper: {paper})"))


def frac(k, n):
    return f"{k}/{n}"


def ci(k, n):
    lo, hi = wilson(k, n)
    return f"{lo:.2f}-{hi:.2f}"


def main():
    # ------------------------------------------------------------------ 17-case benchmark, BindCheck
    R = scorer.score()
    pos = [r for r in R if r["kind"] == "pos"]
    fix = [r for r in R if r["kind"] == "fix"]
    hn = [r for r in R if r["kind"] == "hn"]
    print("Setup (Section 6.1): benchmark composition")
    A = scorer.load_units()
    dev = list(csv.DictReader(open(os.path.join(HERE, "benchmarks", "development.csv"), encoding="utf-8")))
    inj = list(csv.DictReader(open(os.path.join(HERE, "benchmarks", "injected", "injected.csv"), encoding="utf-8")))
    fam = {r["family"] for r in A if r["kind"] == "pos"}
    check("benchmark flaws: project families", len(fam), 10)
    check("development flaws: families shared with the held-out 17-case benchmark", len(fam & {r["family"] for r in dev}), 0)
    check("injected flaws / host applications", (len(inj), len({r["host"] for r in inj})), "(27, 3)")
    pc = {p: sum(r["pattern"] == p for r in inj) for p in ("P1", "P2", "P3", "P4", "P5")}
    check("injected flaws per pattern, all at least four", min(pc.values()) >= 4, True)
    check("injected flaws in circuits", sum(r["layer"] == "circuit" for r in inj), 4)

    print("Table 4 and RQ1: BindCheck on the 17-case benchmark")
    check("benchmark flaws / fixed versions / hard negatives", (len(pos), len(fix), len(hn)), "(17, 8, 3)")
    s = sum(r["strict"] for r in pos)
    check("strict detections", frac(s, len(pos)), "15/17")
    check("  95% interval", ci(s, len(pos)), "0.66-0.97")
    check("location-level detections", frac(sum(r["loose"] for r in pos), 17), "16/17")
    check("mechanism described", frac(sum(r["mech"] for r in pos), 17), "17/17")
    stack = lambda st: [r for r in pos if r["stack"] == st]
    check("contracts (strict)", frac(sum(r["strict"] for r in stack("Solidity")), len(stack("Solidity"))), "10/11")
    check("halo2 circuits (strict)", frac(sum(r["strict"] for r in stack("halo2")), len(stack("halo2"))), "2/3")
    check("Circom circuit (strict)", frac(sum(r["strict"] for r in stack("Circom")), len(stack("Circom"))), "1/1")
    check("zkVM guests (strict)", frac(sum(r["strict"] for r in stack("zkVM")), len(stack("zkVM"))), "2/2")
    check("fixed versions reported again (strict)", frac(sum(r["strict"] for r in fix), len(fix)), "1/8")
    check("fixed versions not reported again (Table 4, last row)", frac(len(fix) - sum(r["strict"] for r in fix), len(fix)), "7/8")
    check("hard negatives matched by the judge", frac(sum(r["flagged_judge"] for r in hn), len(hn)), "1/3")
    labels = {r["item_id"]: r for r in csv.DictReader(open(os.path.join(HERE, "..", "study", "data", "labels.csv"), encoding="utf-8"))}
    SOUND = {r["item"] for r in pos if labels[r["item"]]["core"] != "Y"}
    check("soundness flaws inside a proof system (not core), all with the soundness flag", (sorted(SOUND), all(labels[i]["proof_system_soundness"] == "Y" for i in SOUND)), "(['L027', 'L085'], True)")
    core = [r for r in pos if r["item"] not in SOUND]
    cs = sum(r["strict"] for r in core)
    check("core flaws: strict (Table 4, headline)", frac(cs, len(core)), "13/15")
    check("  95% interval", ci(cs, len(core)), "0.62-0.96")
    check("  location-level / mechanism described", (sum(r["loose"] for r in core), sum(r["mech"] for r in core)), "(14, 15)")
    check("  core halo2 flaw detected (strict)", frac(sum(r["strict"] for r in core if r["stack"] == "halo2"), sum(r["stack"] == "halo2" for r in core)), "0/1")
    check("  both soundness flaws detected (strict)", frac(sum(r["strict"] for r in pos if r["item"] in SOUND), len(SOUND)), "2/2")

    print("RQ3: findings per target of the 17-case benchmark")
    vol = scorer.volume(R)
    check("scans", len(vol), 22)
    check("findings per target", f"{sum(v['findings'] for v in vol.values()) / len(vol):.1f}", "4.0")

    print("Coverage report (Section 5): items left unjudged in the 22 scans")
    cov = [json.load(open(os.path.join(RES, "final", "coverage", f))) for f in sorted(os.listdir(os.path.join(RES, "final", "coverage")))]
    req = sum(c["entries_required"] + c["statements_required"] for c in cov)
    unj = sum(len(c["entries_unjudged"]) + len(c["statements_unjudged"]) for c in cov)
    check("scans", len(cov), 22)
    check("items required", req, 176)
    check("items unjudged", unj, 0)

    # ------------------------------------------------------------------ static baselines
    print("Table 4: static analyzers on the 17 benchmark flaws (best of snapshot and build-enabled copy, strict)")
    P17 = {r["item"] for r in pos}
    st = [r for r in rd("baselines/static_benchmark.csv") if r["item"] in P17]
    for tool, paper in (("slither", "1/17"), ("mythril", "0/17"), ("circomspect", "0/17")):
        items = {r["item"] for r in st if r["tool"] == tool and r["strict"] == "1"}
        check(tool, frac(len(items), len(P17)), paper)
        check(f"  {tool}: core flaws (Table 4)", frac(len(items - SOUND), len(P17 - SOUND)), {"slither": "1/15", "mythril": "0/15", "circomspect": "0/15"}[tool])
        check(f"  {tool}: every item has a snapshot and a build-enabled result", len({(r['item'], r['variant']) for r in st if r['tool'] == tool}), 34)
    newest = {r["item"] for r in rd("baselines/static_benchmark.csv")} - {"L007", "L010", "L015", "L020", "L021", "L042", "L043"} - {"L013", "L024", "L027", "L035", "L039", "L040", "L048"}
    check("newest flawed functions", len(newest), 10)
    sl = {r["item"] for r in st if r["tool"] == "slither" and r["loose"] == "1" and r["item"] in newest}
    check("Slither warnings in these functions", frac(len(sl), len(newest)), "6/10")

    print("Table 4: Foundry fuzzer on the 13-case fuzzing cohort")
    fz = rd("baselines/fuzzer.csv")
    g, inv = sum(int(r["generic_hit"]) for r in fz), sum(int(r["invariant_hit"]) for r in fz)
    check("generic properties", frac(g, len(fz)), "0/13")
    check("hand-written binding invariant", frac(inv, len(fz)), "5/13")
    check("  95% interval", ci(inv, len(fz)), "0.18-0.64")

    print("Injected set: static analyzers and circuit analyzers (27 flaws, 3 hosts)")
    inj = rd("baselines/static_injected.csv")
    strict = {t: sum(int(r["strict"]) for r in inj if r["tool"] == t) for t in {r["tool"] for r in inj}}
    check("strict matches Slither / Mythril", (strict["Slither"], strict["Mythril"]), "(0, 0)")
    check("strict matches circomspect (style warning on the injected circuit flaw)", strict["circomspect"], 1)
    check("Picus: supported circuit, strict matches", (sum(int(r["supported"]) for r in inj if r["tool"] == "Picus"), strict["Picus"]), "(1, 0)")

    # ------------------------------------------------------------------ ablation
    print("Table 4: same model, plain prompt (no ledgers, no inventory, no reconciliation), 17-case benchmark")
    PR = scorer.score("plain")
    ppos = [r for r in PR if r["kind"] == "pos"]
    pfix = [r for r in PR if r["kind"] == "fix"]
    phn = [r for r in PR if r["kind"] == "hn"]
    ps = sum(r["strict"] for r in ppos)
    check("plain model: strict detections", frac(ps, len(ppos)), "5/17")
    check("  95% interval", ci(ps, len(ppos)), "0.13-0.53")
    check("  location-level detections", frac(sum(r["loose"] for r in ppos), len(ppos)), "8/17")
    check("  mechanism described", frac(sum(r["mech"] for r in ppos), len(ppos)), "5/17")
    check("  fixed versions reported again (strict)", frac(sum(r["strict"] for r in pfix), len(pfix)), "0/8")
    check("  fixed versions not reported again (Table 4, last row)", frac(len(pfix) - sum(r["strict"] for r in pfix), len(pfix)), "8/8")
    check("  hard negatives matched by the judge", frac(sum(r["flagged_judge"] for r in phn), len(phn)), "1/3")
    pv = scorer.volume(PR, "plain")
    check("  warnings per target", f"{sum(v['warnings'] for v in pv.values()) / len(pv):.1f}", "1.9")
    check("  every strict detection is in a contract", all(r["stack"] == "Solidity" for r in ppos if r["strict"]), True)
    pcore = [r for r in ppos if r["item"] not in SOUND]
    pcs = sum(r["strict"] for r in pcore)
    check("  core flaws: strict / interval / location-level", (frac(pcs, len(pcore)), ci(pcs, len(pcore)), sum(r["loose"] for r in pcore)), "('5/15', '0.15-0.58', 8)")

    print("Development set: reconciliation over two runs")
    dv = rd("ablation/development_reconciliation.csv")
    dpos = [r for r in dv if r["kind"] == "pos"]
    dfix = [r for r in dv if r["kind"] == "fix" and not r["label"]]
    dhn = [r for r in dv if r["kind"] == "hn"]
    check("development flaws / fixed versions / hard negatives", (len(dpos), len(dfix), len(dhn)), "(28, 16, 28)")
    check("strict, without reconciliation (>= 1 of 2 runs)", frac(sum(int(r["base_strict_runs"]) > 0 for r in dpos), 28), "12/28")
    check("strict, with reconciliation (>= 1 of 2 runs)", frac(sum(int(r["recon_strict_runs"]) > 0 for r in dpos), 28), "18/28")
    avg = lambda col: f"{sum(int(r[col]) for r in dpos) / 2:g}/28"
    check("strict per run on average, without / with reconciliation", (avg("base_strict_runs"), avg("recon_strict_runs")), "('10/28', '14/28')")
    check("fixed versions reported again, with reconciliation", sum(int(r["recon_strict_runs"]) > 0 for r in dfix), 0)
    check("fixed versions reported again, without reconciliation", sum(int(r["base_strict_runs"]) > 0 for r in dfix), 0)
    check("incomplete fix excluded from the fixed count", [r["unit"] for r in dv if r["label"]], "['L010:fix']")

    print("RQ3: volume on the development set (both runs)")
    vo = rd("ablation/development_volume.csv")
    n = len(vo)
    t = lambda tag, kind, run: sum(int(r[f"{tag}_{kind}_run_{run}"]) for r in vo)
    check("targets (distinct snapshots)", n, 41)
    check("raw warnings with / without reconciliation, run a", f"{t('recon', 'warnings', 'a')}/{t('base', 'warnings', 'a')}", "123/64")
    check("raw warnings with / without reconciliation, run b", f"{t('recon', 'warnings', 'b')}/{t('base', 'warnings', 'b')}", "133/61")
    check("  ratio of raw warnings (roughly doubles), runs a and b", (f"{t('recon', 'warnings', 'a') / t('base', 'warnings', 'a'):.2f}", f"{t('recon', 'warnings', 'b') / t('base', 'warnings', 'b'):.2f}"), "('1.92', '2.18')")
    check("findings per target with reconciliation, run a / run b", (f"{t('recon', 'findings', 'a') / n:.2f}", f"{t('recon', 'findings', 'b') / n:.2f}"), "('1.68', '1.66')")
    check("  findings / warnings without reconciliation (about 1.1), run a / run b", (f"{t('recon', 'findings', 'a') / t('base', 'warnings', 'a'):.2f}", f"{t('recon', 'findings', 'b') / t('base', 'warnings', 'b'):.2f}"), "('1.08', '1.11')")

    print("Initial ledger procedure")
    ia = rd("ablation/initial_procedure_real.csv")
    seven = ["L013", "L024", "L027", "L035", "L039", "L040", "L048"]
    check("seven benchmark flaws scored once before the rules were final, strict", frac(sum(int(r["strict"]) for r in ia if r["item"] in seven and r["kind"] == "vuln"), 7), "2/7")
    ifx = [r for r in ia if r["kind"] == "fixed"]
    check("fixed versions not reported again", frac(sum(int(r["strict"]) == 0 for r in ifx), len(ifx)), "12/12")
    ih = [r for r in ia if r["role"] == "HN"]
    check("hard negatives without a warning at the decoy location", frac(sum(int(r["location"]) == 0 for r in ih), len(ih)), "12/14")
    ij = rd("ablation/initial_procedure_injected.csv")
    check("injected flaws, strict", frac(sum(int(r["strict"]) for r in ij), len(ij)), "22/27")
    p4 = [r for r in ij if r["pattern"] == "P4"]
    check("injected P4 flaws, strict", frac(sum(int(r["strict"]) for r in p4), len(p4)), "2/5")

    print()
    if FAILED:
        print("DIFFERENT:", ", ".join(FAILED))
        return 1
    print("every Section 6 number reproduced")
    return 0


if __name__ == "__main__":
    sys.exit(main())
