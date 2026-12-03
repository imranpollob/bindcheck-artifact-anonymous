#!/usr/bin/env python3
"""Coverage report for one BindCheck scan (read-only, deterministic).

Recomputes the deterministic checklist (E# entry points with effects, S# statement producers)
on the scanned target and lists every item for which the scan log holds no ledger row
(BINDCHECK_LEDGER for E#, BINDCHECK_STMT for S#). It never calls a model and never changes
the scan's warnings; it only adds a list of unjudged items.

Usage: python3 -m bindcheck coverage <target_dir> <scan.jsonl> [--out report.json]
"""
import json, os, re, subprocess, sys

TOOL = os.path.dirname(os.path.abspath(__file__))
HELPER = os.path.join(TOOL, "inventory", "bc.py")


def ids(text, tag):  # same rule as the scan controller (bindcheck::_ids)
    got = set()
    for m in re.finditer(tag + r"\s*(\{.*\})", text):
        mm = re.search(r'"id"\s*:\s*"([^"]*)"', m.group(1))
        if mm:
            got |= set(re.findall(r"[ES]\d+", mm.group(1)))
    return got


def assistant_text(jsonl):
    out = []
    for line in open(jsonl, errors="replace"):
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("type") != "assistant":
            continue
        for blk in (ev.get("message") or {}).get("content") or []:
            if isinstance(blk, dict) and blk.get("type") == "text":
                out.append(blk.get("text", ""))
    return "\n".join(out)


def checklist(target):
    r = subprocess.run(["python3", HELPER, "checklist"], cwd=target, capture_output=True, text=True, timeout=300)
    return json.loads(r.stdout)


def add_arguments(p):
    p.add_argument("target")
    p.add_argument("log")
    p.add_argument("--out")


def run(a):
    cl = checklist(a.target)
    ents = cl.get("entries", [])
    req_e = [e for e in ents if e.get("effects", 0) > 0] or ents  # same requirement as the controller
    req_s = cl.get("statements", [])
    text = assistant_text(a.log)
    got_e, got_s = ids(text, "BINDCHECK_LEDGER"), ids(text, "BINDCHECK_STMT")
    item = lambda x: {"id": x["id"], "file": x.get("file"), "name": x.get("function") or x.get("name")}
    rep = {
        "entries_required": len(req_e),
        "entries_unjudged": [item(e) for e in req_e if e["id"] not in got_e],
        "statements_required": len(req_s),
        "statements_unjudged": [item(s) for s in req_s if s["id"] not in got_s],
    }
    rep["complete"] = not rep["entries_unjudged"] and not rep["statements_unjudged"]
    s = json.dumps(rep, indent=1)
    if a.out:
        open(a.out, "w").write(s + "\n")
    print(s)
    return 0
