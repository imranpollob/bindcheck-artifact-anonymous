#!/usr/bin/env python3
"""Regenerates every number and the data of Figure 5 of Section 4 (the audit study) from study/data. No network.

    python3 study/analysis.py            # prints each recomputed value next to the value in the paper; exit 1 on a difference
    python3 study/analysis.py --figure   # also writes figure5_data.csv

The labels are in data/labels.csv (one row per finding); the in-scope reports in data/reports_in_scope.csv; the incident list in
data/incidents.csv; the forgeable-key counts in data/forgeable_keys.csv; the funnel in data/funnel.csv.
"""
import collections as C, csv, math, os, random, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
D = os.path.join(HERE, "data")
FAILED = []


def rd(n):
    return list(csv.DictReader(open(os.path.join(D, n), encoding="utf-8")))


def check(what, got, paper):
    ok = str(got) == str(paper)
    if not ok:
        FAILED.append(what)
    print(f"  {'ok  ' if ok else 'DIFF'} {what}: {got}" + ("" if ok else f"   (paper: {paper})"))


def wilson(k, n, z=1.959964):
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def cochran_armitage(ks, ns, scores=(0, 1, 2)):
    N, K = sum(ns), sum(ks)
    p = K / N
    t = sum(s * (k - n * p) for s, k, n in zip(scores, ks, ns))
    v = p * (1 - p) * (sum(s * s * n for s, n in zip(scores, ns)) - sum(s * n for s, n in zip(scores, ns)) ** 2 / N)
    z = t / math.sqrt(v)
    return z, math.erfc(abs(z) / math.sqrt(2))


def severity(s):
    s = s.lower()
    for k, v in (("crit", "Critical"), ("high", "High"), ("med", "Medium"), ("low", "Low"), ("info", "Info"), ("warn", "Info"), ("note", "Info")):
        if k in s:
            return v
    return "Unrated"          # includes "see report", "UNKNOWN", "Soundness" and the CertiK-style "Major"


def year_bin(y):
    if y is None:
        return "undated"
    y = int(y)
    return "2021-22" if y <= 2022 else ("2026" if y == 2026 else str(y))


def main(figure=False):
    L = rd("labels.csv")
    Y = [r for r in L if r["binding"] == "Y"]
    core = [r for r in Y if r["core"] == "Y"]

    print("Collecting and labeling (Section 4.1)")
    F = {r["stage"]: int(r["count"]) for r in rd("funnel.csv")}
    check("public reports enumerated", f"{F['reports enumerated']:,}", "8,578")
    check("reports in scope", F["reports in scope"], 343)
    check("findings logged / after deduplication", (F["findings logged"], F["findings after deduplication"]), "(698, 662)")
    check("candidates after screening", F["candidates after screening"], 300)
    check("labeled candidates", F["labeled candidates (incl. 14 sampled from the screened-out)"], 264)
    check("duplicates / undecidable removed", (F["duplicates removed"], F["undecidable removed"]), "(4, 5)")
    check("findings", len(L), 255)
    rep = rd("reports_in_scope.csv")
    byurl = C.defaultdict(list)
    for r in rep:
        byurl[r["report_url"]].append(r)
    nonpub = {u for u, rs in byurl.items() if any(r["findings_public"] == "N" for r in rs)}
    inscope = [u for u in byurl if u not in nonpub]
    check("unique in-scope report URLs", len(byurl), 322)
    check("reports with published findings (the denominator)", len(inscope), 311)
    norm = lambda s: re.sub(r"[^a-z0-9]", "", re.sub(r"\(.*", "", s.lower()))
    srcs = {norm(r["source"]) for r in rd("funnel_sources.csv")}
    check("audit sources (distinct after merging spelling variants)", len(srcs), 65)
    cc = {r["recovered"] + "/" + r["of"] for r in rd("completeness_check.csv")}
    check("census findings recovered: first pass, final", sorted(cc), "['40/50', '49/50']")

    print("Result (Section 4.1)")
    check("binding flaws", len(Y), 103)
    check("adjacent (soundness bugs inside a proof system)", sum(r["proof_system_soundness"] == "Y" for r in Y), 16)
    check("core", len(core), 87)
    pat = C.Counter(r["pattern"] for r in core)
    check("core by pattern P1 P2 P3 P4 P5", [pat[p] for p in ("P1", "P2", "P3", "P4", "P5")], "[24, 23, 15, 17, 8]")
    check("every core finding has exactly one of P1..P5", sum(pat.values()), 87)

    print("Prevalence, severity and patterns (Section 4.2)")
    fam = {r["family"] for r in core}
    check("project families with a core finding", len(fam), 43)
    check("project families in the data", len({r["family"] for r in L}), 68)
    urls = {r["report_url"] for r in core}
    n_rep = len(urls & set(inscope))
    check("in-scope reports with >= 1 core finding", f"{n_rep} of {len(inscope)} ({100 * n_rep / len(inscope):.0f}%)", "55 of 311 (18%)")
    sv = C.Counter(severity(r["severity"]) for r in core)
    rated = sum(v for k, v in sv.items() if k != "Unrated")
    check("rated core findings", rated, 59)
    check("Critical or High", f"{sv['Critical'] + sv['High']} ({100 * (sv['Critical'] + sv['High']) / rated:.0f}% of rated)", "46 (78% of rated)")
    check("Low or Informational", sv["Low"] + sv["Info"], 7)
    aud = C.Counter(r["auditor"] for r in core)
    check("auditors and sources / largest contribution", (len(aud), max(aud.values())), "(21, 21)")

    print("Exploited losses (Section 4.3)")
    I = rd("incidents.csv")
    exploited = [r for r in I if r["exploited"] in ("yes", "whitehat")]
    evm = [r for r in exploited if r["evm_consumer"] == "Y"]
    inclass = [r for r in evm if r["in_class"] == "Y"]
    usd = lambda rs: sum(int(r["loss_claimed_usd"]) for r in rs if r["loss_claimed_usd"].isdigit())
    check("ZK incidents", len(I), 50)
    check("exploited or drained by a white-hat", len(exploited), 7)
    check("with a consumer outside the EVM", len(exploited) - len(evm), 1)
    check("binding flaws among the remaining", f"{len(inclass)} of {len(evm)}", "4 of 6")
    check("  of which P4 (verifier integration)", sum(r["binding_pattern"] == "P4" for r in inclass), 3)
    check("claimed losses of the four, in $M", f"{usd(inclass) / 1e6:.1f}", "9.5")
    check("claimed losses of the six, in $M", f"{usd(evm) / 1e6:.1f}", "11.7")
    keys = [r for r in inclass if "gamma2 == delta2" in r["mechanism"]]
    check("  forgeable-key incidents / their losses / the other two, in $M", (len(keys), f"{usd(keys) / 1e6:.2f}", f"{(usd(inclass) - usd(keys)) / 1e6:.2f}"), "(2, '2.27', '7.28')")
    az = next(r for r in I if r["project"].startswith("Aztec Connect"))
    check("Aztec Connect: confirmed and claimed loss in $M", (int(az["loss_confirmed_usd"]) / 1e6, int(az["loss_claimed_usd"]) / 1e6), "(2.1, 2.28)")
    src = {r["source"]: r["events_searched"] for r in rd("incident_sources.csv")}
    check("incident databases: DefiLlama / SlowMist events", (src["DefiLlama hacks database"], src["SlowMist hacked database"]), "('1360', '2372')")
    check("Immunefi bug-fix reviews read", src["Immunefi bug-fix reviews"], "90")
    check("replay and aliasing flaws reported but not exploited", sum(r["binding_pattern"] == "P3" and r["exploited"] == "no" for r in I), 7)
    K = rd("forgeable_keys.csv")
    g = lambda unit, col: next(int(r[col]) for r in K if r["unit"] == unit)
    check("families sampled / with a parsed key / with gamma = delta", (g("families", "total"), g("families", "with_key_parsed"), g("families", "gamma_equals_delta")), "(277, 142, 18)")
    check("parsed verification keys with gamma = delta", f"{g('parsed verification keys', 'gamma_equals_delta')} of {g('parsed verification keys', 'with_key_parsed')}", "56 of 344")
    check("deployed verifier contracts embedding such a key", f"{g('deployed verifier contracts', 'gamma_equals_delta')} of {g('deployed verifier contracts', 'total')}", "43 of 1027")
    check("  of those holding a balance", g("of those, holding a native balance", "gamma_equals_delta"), 0)

    print("Finding and fixing (Section 4.4)")
    date = {u: next((m.group(1) for r in rs for m in [re.search(r"\b(20(?:1[5-9]|2\d))\b", r["report_date"] or "")] if m), None) for u, rs in byurl.items()}
    lab_date = {}
    for r in L:      # undated in the sweep: use the date of the label's report
        m = re.search(r"\b(20(?:1[5-9]|2\d))\b", r["report_date"] or "")
        if m:
            lab_date.setdefault(r["report_url"], m.group(1))
    for u in date:
        date[u] = date[u] or lab_date.get(u)
    per = C.Counter(r["report_url"] for r in core)
    bins = ["2021-22", "2023", "2024", "2025", "2026"]
    res = {}
    for b in bins:
        us = [u for u in inscope if year_bin(date[u]) == b]
        res[b] = (sum(per[u] > 0 for u in us), len(us), sum(per[u] for u in us))
    check("core findings per year 2023 / 2024 / 2025", [sum(1 for r in core if year_bin(date.get(r["report_url"])) == b) for b in ("2023", "2024", "2025")], "[11, 19, 32]")
    check("share of reports with a core finding 2023 / 2024 / 2025", [f"{res[b][0] / res[b][1]:.2f}" for b in ("2023", "2024", "2025")], "['0.15', '0.16', '0.22']")
    z, p = cochran_armitage([res[b][0] for b in ("2023", "2024", "2025")], [res[b][1] for b in ("2023", "2024", "2025")])
    check("Cochran-Armitage p", f"{p:.2f}", "0.22")
    ly = C.Counter(r["layer"] for r in core)
    pc = lambda k: f"{round(100 * k / len(core))}%"
    check("layers: consumer only / circuit or guest / both / verifier, recursion, framework", [pc(ly["CONTRACT-ONLY"]), pc(ly["CIRCUIT-ONLY"]), pc(ly["BOTH"]), pc(ly["VERIFIER/OFFCHAIN"])], "['49%', '23%', '8%', '20%']")
    check("consumer-only share if statement-adding fixes count as cross-layer", pc(sum(r["layer_if_fix_counts"] == "CONTRACT-ONLY" for r in core)), "32%")
    fx = C.Counter(r["fix_class"] for r in core)
    a = fx["ADD-TO-STATEMENT"] + fx["CONTEXT-CHECK"] + fx["REPLAY-KEY"]
    b = fx["PIN/CHECK-VERIFIER"] + fx["ENCODING"]
    c = sum(r["fix_subtype"] == "constrain-value" for r in core)
    check("fixes: add value / bind context / unique replay key", f"{a} ({round(100 * a / 87)}%)", "49 (56%)")
    check("fixes: pin key or program / check result / canonical encoding", f"{b} ({round(100 * b / 87)}%)", "30 (34%)")
    check("fixes: constrain a value the circuit already exposed", c, 6)

    # ------------------------------------------------------------ Figure 5
    sevcols = ["Critical", "High", "Medium", "Low/Info", "Unrated"]
    cell = lambda r: {"Low": "Low/Info", "Info": "Low/Info"}.get(severity(r["severity"]), severity(r["severity"]))
    fa = []
    for pp in ("P1", "P2", "P3", "P4", "P5"):
        cnt = C.Counter(cell(r) for r in core if r["pattern"] == pp)
        fa.append(dict(panel="a", label=pp, **{c: cnt[c] for c in sevcols}, adjacent=sum(r["pattern"] == pp and r["proof_system_soundness"] == "Y" for r in Y)))
    fb = []
    for bn in bins:
        k, n, _ = res[bn]
        lo, hi = wilson(k, n)
        fb.append(dict(panel="b", label=bn, k=k, n=n, lo=f"{lo:.2f}", hi=f"{hi:.2f}"))
    tex = open(os.path.join(HERE, "figure5.tex"), encoding="utf-8").read()
    drawn = [tuple(map(int, m.groups())) for m in re.finditer(r"\\sbar\{[^}]*\}\{(\d+)\}\{(\d+)\}\{(\d+)\}\{(\d+)\}\{(\d+)\}", tex)]
    p4 = tuple(int(x) for x in re.search(r"\\seg\{-48pt\}\{0\}\{(\d+)\}\{sC\}\\seg\{-48pt\}\{\d+\}\{(\d+)\}\{sH\}\\seg\{-48pt\}\{\d+\}\{(\d+)\}\{sM\}\\seg\{-48pt\}\{\d+\}\{(\d+)\}\{sL\}\\seg\{-48pt\}\{\d+\}\{(\d+)\}\{sU\}", tex).groups())
    want = {r["label"]: tuple(r[c] for c in sevcols) for r in fa}
    check("Figure 5a bars equal the labels (P1, P2, P3, P5 as drawn)", drawn, [want["P1"], want["P2"], want["P3"], want["P5"]])
    check("Figure 5a P4 bar", p4, want["P4"])
    drawnb = [(int(m.group(1)), int(m.group(2))) for m in re.finditer(r"/(\d+)/(\d+)/[0-9.]+/[0-9.]+", tex)]
    check("Figure 5b k/n per year", drawnb, [(res[b][0], res[b][1]) for b in bins])
    if figure:
        out = os.path.join(HERE, "figure5_data.csv")
        keys = ["panel", "label"] + sevcols + ["adjacent", "k", "n", "lo", "hi"]
        with open(out, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, keys, lineterminator="\n")
            w.writeheader()
            for r in fa + fb:
                w.writerow(r)
        print("wrote", out)
    print()
    if FAILED:
        print("DIFFERENT:", ", ".join(FAILED))
        return 1
    print("every Section 4 number reproduced")
    return 0


if __name__ == "__main__":
    sys.exit(main("--figure" in sys.argv))
