#!/usr/bin/env python3
"""Reader of a ledger session: its warnings file, its stream-json transcript and its stderr log (no model call).

The ledger lives in the transcript as `BINDCHECK_LEDGER {...}` lines (consumer pass) and `BINDCHECK_STMT {...}` lines
(statement pass). A row may be re-emitted later in the session; the last emission wins.
"""
import json, os, re


def transcript_text(jsonl):
    out = []
    if not jsonl or not os.path.isfile(jsonl):
        return ""
    for line in open(jsonl, errors="replace"):
        try:
            o = json.loads(line)
        except ValueError:
            continue
        if o.get("type") == "assistant":
            for c in (o.get("message") or {}).get("content") or []:
                if c.get("type") == "text":
                    out.append(c["text"])
    return "\n".join(out)


def _json_lines(text, tag):
    for m in re.finditer(tag + r"\s+(\{.*\})", text):
        try:
            yield json.loads(m.group(1))
        except ValueError:
            continue


def ledger_rows(text):
    """Pass-1 rows, last emission wins per (id, fn, value); order = first appearance, grouped by entry id."""
    rows, first, ids = {}, {}, []
    for k, r in enumerate(_json_lines(text, "BINDCHECK_LEDGER")):
        key = (str(r.get("id")), str(r.get("fn")), str(r.get("value")))
        rows[key] = r
        first.setdefault(key, k)
        if key[0] not in ids:
            ids.append(key[0])
    return [rows[k] for k in sorted(rows, key=lambda k: (ids.index(k[0]), first[k]))]


def stmt_rows(text):
    rows = {}
    for r in _json_lines(text, "BINDCHECK_STMT"):
        rows[(str(r.get("id")), str(r.get("public")))] = r
    return list(rows.values())


def scan_cost(errf):
    """Sum of the `cost=` of every model-session attempt in the stderr log."""
    if not errf or not os.path.isfile(errf):
        return None
    return round(sum(float(x) for x in re.findall(r"cost=([0-9.]+)", open(errf, errors="replace").read())), 4)


def load(prefix):
    """prefix = <dir>/<snapshot> of a scan run (...json, ...jsonl, ...err) or a directory with warnings.json + scan.jsonl."""
    if os.path.isdir(prefix):
        wf, jf, ef = (os.path.join(prefix, x) for x in ("warnings.json", "scan.jsonl", "scan.err"))
    else:
        wf, jf, ef = prefix + ".json", prefix + ".jsonl", prefix + ".err"
    if not os.path.isfile(wf):
        raise FileNotFoundError(f"scan warnings missing: {wf}")
    text = transcript_text(jf)
    st = open(ef, errors="replace").read() if os.path.isfile(ef) else ""
    status = re.findall(r"\(status (\d+)\)", st)
    return {"warnings": json.load(open(wf)), "ledger": ledger_rows(text), "stmt": stmt_rows(text),
            "cost_usd": scan_cost(ef), "status": int(status[-1]) if status else None,
            "files": {"warnings": wf, "transcript": jf, "err": ef}}
