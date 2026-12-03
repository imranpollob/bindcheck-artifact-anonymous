#!/usr/bin/env python3
"""A fake model CLI for the smoke test: it speaks the same protocol as the real command but contains no model.

`bindcheck scan` starts a tool-using session (stream-json in and out); `bindcheck reconcile` makes tool-less calls
(`--output-format json`). The stub answers a session deterministically: it reads the inventory checklist with the helper,
emits one effect-ledger row per entry (the first one UNBOUND, the others BOUND) and one statement row per producer, and
finishes with a single warning. Every answer is canned; it exists to exercise the controller, the parsers, the
normalization, the post stage and the coverage report end to end without a model.
"""
import json, re, subprocess, sys


def helper_path():
    for i, a in enumerate(sys.argv):
        m = re.search(r"python3 (\S+bc\.py)", a)
        if m:
            return m.group(1)
    return None


def checklist():
    h = helper_path()
    if not h:
        return {"entries": [], "statements": []}
    try:
        return json.loads(subprocess.run(["python3", h, "checklist"], capture_output=True, text=True, timeout=120).stdout)
    except (ValueError, OSError, subprocess.TimeoutExpired):
        return {"entries": [], "statements": []}


def say(text, cost):
    print(json.dumps({"type": "assistant", "message": {"content": [{"type": "text", "text": text}]}}), flush=True)
    print(json.dumps({"type": "result", "is_error": False, "total_cost_usd": cost, "result": text}), flush=True)


def session():
    cl = checklist()
    ents, sts = cl.get("entries", []), cl.get("statements", [])
    cost = 0.0
    for line in sys.stdin:
        try:
            msg = json.loads(line)["message"]["content"]
        except (ValueError, KeyError):
            continue
        cost += 0.01
        head = msg[:40]
        if head.startswith("PASS 2 "):
            body = "\n".join('BINDCHECK_STMT ' + json.dumps({"id": s["id"], "public": "root", "consumer_meaning": "stored root",
                                                             "constrained": "yes", "how": f"{s['file']}:{s.get('line', 1)}"}) for s in sts)
            say(body + "\nPASS2 DONE", cost)
        elif head.startswith("PASS 2b"):
            say("PASS2B DONE", cost)
        elif head.startswith("PASS 3b"):
            say("PASS3B DONE", cost)
        elif head.startswith("PASS 3"):
            say("PASS3 DONE", cost)
        elif head.startswith("FINAL PASS") or head.startswith("Time or budget"):
            w = []
            if ents:
                e = ents[0]
                w.append({"pattern": "P1", "consumer_file": e["file"], "consumer_function": e["function"].split(".")[-1],
                          "effect": "pays the caller-supplied address", "unbound_value": "recipient",
                          "explanation": "The proof does not fix the recipient (stub answer).", "confidence": "high", "related": []})
            say("BINDCHECK_FINAL " + json.dumps(w), cost)
        else:                                     # first pass and coverage checks
            rows = []
            for k, e in enumerate(ents):
                rows.append('BINDCHECK_LEDGER ' + json.dumps({"id": e["id"], "fn": e["function"], "effect": "transfer", "value": "recipient",
                                                              "source": "calldata", "verdict": "UNBOUND" if k == 0 else "BOUND",
                                                              "why": "not in the public inputs (stub)"}))
            say("\n".join(rows) + "\nPASS1 DONE", cost)


def oneshot():
    sys.stdin.read()
    print(json.dumps({"result": '{"decisions": [], "findings": []}', "total_cost_usd": 0.0001, "is_error": False}))


if __name__ == "__main__":
    if "--output-format" in sys.argv and sys.argv[sys.argv.index("--output-format") + 1] == "json" and "--input-format" not in sys.argv:
        oneshot()
    else:
        session()
