#!/usr/bin/env python3
"""Plain-model baseline (paper Section 6.1, Baselines): the same model and settings as the BindCheck ledger session, with a
plain prompt (`prompt.txt`) and nothing else: no inventory helper, no ledgers, no re-prompts, no reconciliation.

    python3 evaluation/baselines/plain_model/run.py TARGETS_DIR OUT_DIR [--jobs 4] [--model-cmd claude]

Every subdirectory of TARGETS_DIR (a snapshot of evaluation/benchmarks) is one session. The session gets Read, Grep and Glob
on a read-only copy without network (Bash is listed but not allowed, so every call is denied), one run per snapshot.
Output: OUT_DIR/scan/<name>.jsonl (session stream), OUT_DIR/warnings/<name>.json (the answer, a JSON list of warnings),
OUT_DIR/scan/<name>.meta.json. Score the warnings with evaluation/scoring/ (same location rule and judge prompts).
"""
import argparse, json, os, re, subprocess, sys, threading, time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
MODEL, EFFORT, HARD_MIN = "claude-sonnet-5-5", "high", 40


def extract(text):
    """The answer is a JSON list. Tolerant parse: the whole text, a fenced block, else the outermost [...]."""
    t = text.strip()
    cands = [t]
    m = re.search(r"```(?:json|JSON)?\s*(.*?)```", t, re.S)
    if m:
        cands.insert(0, m.group(1).strip())
    i, j = t.find("["), t.rfind("]")
    if i != -1 and j > i:
        cands.append(t[i:j + 1])
    for c in cands:
        try:
            v = json.loads(c)
            if isinstance(v, list):
                return v, ("ok" if c == t else "tolerant")
        except ValueError:
            pass
    return [], "invalid"


def run(snap, targets, out, claude, model, effort, prompt):
    settings = {"permissions": {"deny": ["WebFetch", "WebSearch", "Edit", "Write", "NotebookEdit"]}}
    cmd = [claude, "-p", "--model", model, "--effort", effort, "--restricted", "--strict-mcp-config",
           "--setting-sources", "", "--settings", json.dumps(settings), "--no-session-persistence",
           "--permission-prompts", "none", "--disable-slash-commands", "--tools", "Read,Grep,Glob,Bash",
           "--allowedTools", "Read,Grep,Glob", "--output-format", "stream-json", "--verbose"]
    env = {k: v for k, v in os.environ.items() if not k.startswith("CLAUDE")}
    t0 = time.time()
    path = f"{out}/scan/{snap}.jsonl"
    with open(path, "w") as f:
        p = subprocess.Popen(cmd, cwd=f"{targets}/{snap}", env=env, stdin=subprocess.PIPE, stdout=f,
                             stderr=subprocess.PIPE, text=True)
        err = []
        th = threading.Thread(target=lambda: err.append(p.stderr.read()))
        th.start()
        try:
            p.stdin.write(prompt)
            p.stdin.close()
        except OSError:
            pass
        killed = False
        try:
            p.wait(timeout=HARD_MIN * 60)
        except subprocess.TimeoutExpired:
            killed = True
            p.kill()
            p.wait()
        th.join()
    result = None
    for line in open(path, errors="replace"):
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("type") == "result":
            result = e
    if result is not None and isinstance(result.get("result"), str):
        warnings, note = extract(result["result"])
    else:
        warnings, note = [], "no_result"
    json.dump(warnings, open(f"{out}/warnings/{snap}.json", "w"), indent=1)
    json.dump({"snapshot": snap, "exit": p.returncode, "seconds": round(time.time() - t0, 1), "killed": killed,
               "answer_parse": note, "warnings": len(warnings), "cost_usd": (result or {}).get("total_cost_usd")},
              open(f"{out}/scan/{snap}.meta.json", "w"), indent=1)
    print(f"{snap}: exit={p.returncode} warnings={len(warnings)} parse={note}", flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("targets")
    ap.add_argument("out")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--model-cmd", default="claude", help="model CLI (default claude)")
    ap.add_argument("--model", default=MODEL)
    ap.add_argument("--effort", default=EFFORT)
    ap.add_argument("--only", nargs="*", help="snapshot names (default: all subdirectories of TARGETS_DIR)")
    a = ap.parse_args()
    prompt = open(os.path.join(HERE, "prompt.txt")).read()
    for d in ("scan", "warnings"):
        os.makedirs(os.path.join(a.out, d), exist_ok=True)
    snaps = a.only or sorted(n for n in os.listdir(a.targets) if os.path.isdir(os.path.join(a.targets, n)))
    with ThreadPoolExecutor(a.jobs) as ex:
        list(ex.map(lambda s: run(s, a.targets, a.out, a.model_cmd, a.model, a.effort, prompt), snaps))


if __name__ == "__main__":
    sys.exit(main())
