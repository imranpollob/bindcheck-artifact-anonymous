#!/usr/bin/env python3
"""BindCheck reconciliation (paper Section 5.3): additive passes after the ledger session.

    python3 -m bindcheck reconcile <target_dir> --scan PREFIX --out OUT.json --cache DIR

PREFIX is a ledger session run (`PREFIX.json` warnings, `PREFIX.jsonl` transcript, `PREFIX.err`), i.e.
`bindcheck scan --out PREFIX.json --log PREFIX.jsonl`. Each model call caches its result in --cache, so a repeated call
is free.

Steps (the output is the session's own warnings verbatim, followed by the new ones):
  nodrop    "Dropped suspicions" (Algorithm 1, line 9): every UNBOUND ledger row, unconstrained statement row and
            withdrawn warning that has a concrete attack and no warning of its own becomes a warning (tool-less model
            decision over the transcript, with the admissible reasons to drop a candidate).
  multiloc  "Two-sided reports" (Algorithm 1, line 10): one warning per root-cause location (proof side, consumer
            that acts, helper with the flawed check, check site), all sharing one `finding_id`; warnings of the same
            root cause are grouped into one finding. Enclosing circuit templates and consuming entry points are
            added as further locations.
Output keys added to each warning: `finding_id`, `source` (ledger | nodrop | multiloc | expand), `location_role`
(primary | proof-side | consumer | helper | check-site | enclosing).
"""
import hashlib, json, os, re, shutil, subprocess, sys, tempfile, time

sys.dont_write_bytecode = True
from . import ledger_rows  # noqa: E402
from . import scan as BC  # noqa: E402
from .inventory import bc as BC_H  # noqa: E402  (inventory helpers, used for location expansion)

HELPER = BC.HELPER
SKILLS = BC.PROMPTS
STEPS = ("nodrop", "multiloc")
FIELDS = ["pattern", "consumer_file", "consumer_function", "effect", "unbound_value", "explanation", "confidence", "related"]


def log(msg):
    print(f"[bindcheck-reconcile {time.strftime('%H:%M:%S')}] {msg}", file=sys.stderr, flush=True)


# ------------------------------------------------------------------ LLM plumbing
def _env(budget_min):
    env = BC.child_env(time.time())
    env["BINDCHECK_BUDGET_MIN"] = str(budget_min)
    return env


def oneshot(prompt, model, effort, timeout=900):
    """Tool-less call (no repo access): returns (text, info)."""
    cmd = [BC.CLAUDE, "-p", "--model", model, "--effort", effort, "--setting-sources", "", "--strict-mcp-config",
           "--tools", "", "--no-session-persistence", "--disable-slash-commands", "--output-format", "json"]
    t0 = time.time()
    with tempfile.TemporaryDirectory(prefix="bindcheck-oneshot-") as cwd:
        try:
            r = subprocess.run(cmd, input=prompt, cwd=cwd, env=_env(10), capture_output=True, text=True,
                               timeout=timeout)
            out = json.loads(r.stdout)
        except (subprocess.TimeoutExpired, ValueError) as e:
            return None, {"error": type(e).__name__, "seconds": round(time.time() - t0, 1), "cost_usd": 0.0}
    return out.get("result") or "", {"seconds": round(time.time() - t0, 1),
                                     "cost_usd": float(out.get("total_cost_usd") or 0.0),
                                     "is_error": bool(out.get("is_error"))}


class LimitFail(SystemExit):
    """A failed brain call (usage limit, API error, empty answer): never cached, never a result (exit 3)."""


def check_call(step, text, info):
    """Limit guard: a call under ~10 s at $0, an error, or an empty answer/transcript is a failure, not a result."""
    bad = (info.get("error") or info.get("is_error") or not (text or "").strip()
           or (float(info.get("seconds") or 0) < 10 and not float(info.get("cost_usd") or 0)))
    if bad:
        log(f"LIMIT-GUARD: {step} failed ({ {k: info.get(k) for k in ('seconds', 'cost_usd', 'is_error', 'error')} }); "
            "no cache entry written")
        raise LimitFail(3)


def last_json(text, key):
    """The longest parseable JSON object in text that has `key` (the answer object, not one of its members)."""
    dec = json.JSONDecoder()
    best, span = None, -1
    for m in re.finditer(r"\{", text):
        try:
            v, end = dec.raw_decode(text[m.start():])
        except ValueError:
            continue
        if isinstance(v, dict) and key in v and end > span:
            best, span = v, end
    return best


# ------------------------------------------------------------------ ledger session artefacts
def load_scan(prefix):
    A = ledger_rows.load(prefix)
    text = ledger_rows.transcript_text(prefix + ".jsonl")
    A["text"] = text
    A["emitted"] = list(ledger_rows._json_lines(text, "BINDCHECK_WARNING"))
    return A


def checklist(workdir):
    try:
        r = subprocess.run(["python3", HELPER, "checklist"], cwd=workdir, capture_output=True, text=True, timeout=180,
                           env=_env(10))
        cl = json.loads(r.stdout)
    except (subprocess.TimeoutExpired, OSError, ValueError):
        cl = {"entries": [], "statements": []}
    return cl


def cl_text(cl):
    return "\n".join([f"  {e['id']}  {e['file']}::{e['function']}" for e in cl.get("entries", [])]
                     + [f"  {x['id']}  {x['file']}::{x['name']}  ({x['kind']})" for x in cl.get("statements", [])])


def short(r, keys):
    return json.dumps({k: (str(r.get(k))[:220] if r.get(k) is not None else None) for k in keys if k in r},
                      ensure_ascii=False)


# ------------------------------------------------------------------ location validation
DEF_RE = r"(?:\bfunction|\bfn|\btemplate|\bfunc(?:\s*\([^)]*\))?|\bdef|\bmodifier|\bcontract|\blibrary)\s+{}\b"


def resolve_loc(target, f, fn):
    """(file relative to target, bare function) if the function is defined in that file (or a unique basename match)."""
    f = (f or "").strip().lstrip("./")
    f = re.sub(r":\d+(-\d+)?$", "", f)
    fn = re.sub(r"\(.*$", "", (fn or "").strip())
    fn = re.split(r"::|\.", fn)[-1].strip()
    if not f or not fn or not re.fullmatch(r"[A-Za-z_]\w*", fn):
        return None
    cands = []
    if os.path.isfile(os.path.join(target, f)):
        cands = [f]
    else:
        base = os.path.basename(f)
        for d, ds, fs in os.walk(target):
            ds[:] = [x for x in ds if x not in BC.SKIP_DIRS]
            if base in fs:
                cands.append(os.path.relpath(os.path.join(d, base), target))
        if len(cands) > 1:  # prefer the candidate whose path ends with the given path
            tail = [c for c in cands if c.endswith(f)]
            cands = tail if len(tail) == 1 else cands
    rx = re.compile(DEF_RE.format(re.escape(fn)))
    hits = []
    for c in cands:
        try:
            if rx.search(open(os.path.join(target, c), errors="replace").read()):
                hits.append(c)
        except OSError:
            pass
    return (hits[0], fn) if len(hits) == 1 else None


def norm_w(w, target):
    ws = BC.normalize([w], target, target)
    return ws[0] if ws else None


def loc_key(w):
    return (os.path.basename(w.get("consumer_file") or "").lower(),
            re.split(r"::|\.", (w.get("consumer_function") or "").lower())[-1])


# ------------------------------------------------------------------ prompts
NODROP = (
    "You are the no-drop check of a ZK binding review. Below are (A) the review's FINAL warnings, (B) candidate "
    "findings that were found during the review but have no final warning of their own: warnings that were emitted and "
    "later withdrawn or folded, effect-ledger rows whose last verdict is UNBOUND, and statement rows whose last "
    "verdict is constrained=no, and (C) the review's closing reasoning.\n"
    "Candidate kinds also include `statement-row-partial` (a statement row with constrained=partial whose "
    "text names an omission, a missing or unchecked field, or a value that is not part of a commitment) and "
    "`excluded-row` (a ledger row dismissed under EXCLUSIONS item 1, 3 or 8). For these: a field omitted from a digest "
    "that the circuit, guest or consumer still reads or exposes (even as a constant) is NOT a valid drop; a private "
    "flag or witness that gates which data is hashed or enforced is NOT covered by item 1; an older proven record that "
    "can overwrite a head pointer or restart a timer is NOT covered by items 3 or 8. Quote the EXCLUSIONS text to drop.\n"
    "For every candidate decide `drop_ok` (true/false):\n"
    "- drop_ok=true ONLY if (1) a final warning already reports the same unbound value AT THE SAME primary location "
    "(file + function), or (2) the review later cited a concrete check (file:line) that binds the value on every path, "
    "or showed the attack only makes verification fail, or (3) a numbered EXCLUSIONS item genuinely applies (quote it), "
    "or (4) the row has no concrete attacker action at all (nothing the attacker changes while keeping a valid proof).\n"
    "- drop_ok=false for every other reason, in particular: the consumer contract is not in the repository (report at "
    "the circuit, guest or library); it needs another flaw as well; it was folded into or \"adds to\" another finding "
    "whose primary location differs; it is \"secondary\" to a bigger issue; it could not be traced to an effect "
    "function in this repository although the circuit/guest leaves a value the consumer acts on unconstrained.\n"
    "For each candidate with drop_ok=false, write one warning in this JSON shape: {\"cand\": \"<id>\", \"pattern\": "
    "\"P1..P5|OTHER\", \"consumer_file\": \"<path as in the candidate>\", \"consumer_function\": \"<one bare function or "
    "template name>\", \"effect\": \"...\", \"unbound_value\": \"...\", \"explanation\": \"1-3 sentences: attacker path, "
    "why the proof does not fix it, consequence\", \"confidence\": \"H|M|L\", \"related\": [\"path::fn\"]}. Location: "
    "where the unbound value enters the effect path (the consumer function for a ledger row; the circuit template or "
    "guest/library function for a statement row). Use only file paths and function names that appear in the material "
    "below. If a withdrawn warning is restored, copy its fields. If several candidates are the same unbound value "
    "through the same missing check (the same template or function instantiated in several files, or one row per "
    "index of the same array), write ONE warning for them, at the definition (the template or library function), not "
    "one per copy.\n"
    "Answer with ONE JSON object and nothing else: {\"decisions\": [{\"cand\": \"<id>\", \"drop_ok\": true|false, "
    "\"reason\": \"...\"}], \"warnings\": [...]}\n")

MULTILOC = (
    "You are the location step of a ZK binding review. Below are the review's warnings (numbered), the checklist of "
    "entry points (E#) and statement producers (S#), and the ledger rows. Do two things.\n"
    "1. GROUP: put warnings that describe the same root cause (the same unbound value through the same missing or "
    "wrong check) into one finding. Different unbound values or different missing checks are different findings.\n"
    "2. LOCATIONS: for every finding, list each ROOT-CAUSE LOCATION that applies, at most one per role:\n"
    "   - proof-side: the circuit template, zkVM guest function or proof-side library function where the value is left "
    "unconstrained or uncommitted, or where the incomplete commitment/check is computed (only if the statement side is "
    "part of the root cause);\n"
    "   - consumer: the externally callable function that acts on the unbound value (where it enters the effect path "
    "without being tied to the proof);\n"
    "   - helper: the helper that implements the flawed check itself (an encoding, hash-to-field, packing, hashing, "
    "aggregation/Merkle, message-digest, comparison, decoding, parsing or verification helper), if the flaw is inside "
    "such a helper rather than only in its caller; for a commitment that omits fields, the function that computes it;\n"
    "   - check-site: when the value is missing from the statement, the consumer-side function that checks the "
    "statement's other context fields (a statement, journal, environment or anchor validation function) - the place "
    "where the missing comparison belongs - if it differs from the consumer role.\n"
    "   Use only (file, function) pairs that appear in the warnings' locations, their `related` lists, the ledger rows "
    "or the checklist, or that a warning's explanation names together with its file. A role that does not apply is "
    "omitted. Never add a location that is merely nearby (a getter, a "
    "constructor, a test, the verifier contract itself unless the flaw is in it).\n"
    "Answer with ONE JSON object and nothing else: {\"findings\": [{\"warnings\": [<indices>], \"locations\": "
    "[{\"role\": \"proof-side|consumer|helper|check-site\", \"file\": \"<path>\", \"function\": \"<bare name>\"}]}]}. Every "
    "warning index appears in exactly one finding.\n")

# ------------------------------------------------------------------ steps
OMIT_RE = re.compile(r"omit|not part of|not in the|not included|missing|absent|never (?:checked|compared|constrained|hashed)|"
                     r"unchecked|not covered|not constrained|not hashed|free|private (?:witness|load)|not boolean|"
                     r"not bound|unconstrained", re.I)
EXCL_RE = re.compile(r"\bexcl(?:usions?|\.)?\s*(?:items?\s*)?(?:#|no\.?\s*)?(1|3|8)\b(?!\d)", re.I)


def step_nodrop(A, cl, ctx):
    path = os.path.join(ctx["work"], "nodrop.json")
    if os.path.exists(path):
        return json.load(open(path))
    finals = {(loc_key(w), (w.get("unbound_value") or "").lower()[:60]) for w in A["warnings"]}
    fin_locs = {loc_key(w) for w in A["warnings"]}
    cands = []
    seen = set()
    for w in A["emitted"]:  # emitted, not in final
        k = (loc_key(w), (w.get("unbound_value") or "").lower()[:60])
        if k in finals or k in seen:
            continue
        seen.add(k)
        cands.append({"cand": f"W{len(cands)}", "kind": "withdrawn-warning", "warning": {x: w.get(x) for x in FIELDS}})
    for r in A["ledger"]:
        if str(r.get("verdict", "")).upper() == "UNBOUND":
            cands.append({"cand": f"L{len(cands)}", "kind": "ledger-row", "row": r})
    for r in A["stmt"]:
        if str(r.get("constrained", "")).lower() == "no":
            cands.append({"cand": f"S{len(cands)}", "kind": "statement-row", "row": r})
        elif str(r.get("constrained", "")).lower() == "partial" and OMIT_RE.search(str(r.get("how", ""))):
            cands.append({"cand": f"P{len(cands)}", "kind": "statement-row-partial", "row": r})
    for r in A["ledger"]:
        if str(r.get("verdict", "")).upper() == "EXCLUDED" and EXCL_RE.search(str(r.get("why", ""))):
            cands.append({"cand": f"X{len(cands)}", "kind": "excluded-row", "row": r})
    out = {"step": "nodrop", "candidates": cands, "warnings": [], "decisions": [], "info": {"cost_usd": 0.0}}
    if cands:
        tail = A["text"][-9000:]
        prompt = (NODROP + "\n=== EXCLUSIONS ===\n" + open(os.path.join(SKILLS, "EXCLUSIONS.md")).read()
                  + "\n=== Checklist ===\n" + cl_text(cl)
                  + "\n=== (A) final warnings ===\n" + json.dumps([{k: w.get(k) for k in FIELDS} for w in A["warnings"]],
                                                                    ensure_ascii=False)
                  + "\n=== (B) candidates ===\n" + "\n".join(json.dumps(c, ensure_ascii=False) for c in cands)
                  + "\n=== (C) closing reasoning of the review ===\n" + tail)
        text, info = oneshot(prompt, ctx["model"], ctx["effort"])
        check_call("nodrop", text, info)
        out["info"] = info
        out["raw"] = (text or "")[-20000:]
        obj = last_json(text or "", "decisions") or {}
        out["decisions"] = obj.get("decisions") or []
        out["warnings"] = [w for w in (obj.get("warnings") or []) if isinstance(w, dict)]
        log(f"nodrop: {len(cands)} candidates, {len(out['warnings'])} restored, ${info.get('cost_usd', 0):.3f}")
    json.dump(out, open(path, "w"), indent=1)
    return out


def step_multiloc(ws, A, cl, ctx):
    key = hashlib.sha256(json.dumps([{k: w.get(k) for k in FIELDS} for w in ws], sort_keys=True).encode()).hexdigest()[:12]
    path = os.path.join(ctx["work"], f"multiloc-{key}.json")
    if os.path.exists(path):
        return json.load(open(path))
    L = "\n".join(short(r, ["id", "fn", "effect", "value", "verdict"]) for r in A["ledger"])
    S = "\n".join(short(r, ["id", "public", "constrained"]) for r in A["stmt"])
    W = "\n".join(f"[{i}] " + json.dumps({k: w.get(k) for k in FIELDS}, ensure_ascii=False) for i, w in enumerate(ws))
    prompt = (MULTILOC + "\n=== Warnings ===\n" + W + "\n=== Checklist ===\n" + cl_text(cl)
              + "\n=== Effect ledger ===\n" + L + "\n=== Statement ledger ===\n" + S)
    text, info = oneshot(prompt, ctx["model"], ctx["effort"])
    check_call("multiloc", text, info)
    obj = last_json(text or "", "findings") or {}
    out = {"step": "multiloc", "findings": obj.get("findings") or [], "info": info, "raw": (text or "")[-20000:]}
    json.dump(out, open(path, "w"), indent=1)
    log(f"multiloc: {len(ws)} warnings -> {len(out['findings'])} findings, ${info.get('cost_usd', 0):.3f}")
    return out


def circom_enclosing(target, f, fn, limit=3):
    """Templates of the same file that (transitively) instantiate template `fn`, nearest first."""
    if not f.endswith(".circom"):
        return []
    try:
        src = BC_H.strip_comments(open(os.path.join(target, f), errors="replace").read())
    except OSError:
        return []
    tpl = [(m.group(1), m.start()) for m in re.finditer(r"\btemplate\s+(?:custom\s+|parallel\s+)*(\w+)\s*\(", src)]
    bodies = {}
    for i, (n, st) in enumerate(tpl):
        bodies[n] = src[st:(tpl[i + 1][1] if i + 1 < len(tpl) else len(src))]
    out, frontier, seen = [], [fn], {fn}
    for _ in range(3):
        nxt = []
        for x in frontier:
            rx = re.compile(r"=\s*(?:parallel\s+)?" + re.escape(x) + r"\s*\(")
            for n, b in bodies.items():
                if n not in seen and rx.search(b):
                    seen.add(n); out.append(n); nxt.append(n)
        frontier = nxt
    return out[:limit]


def sol_consumers(target, f, fn, limit=4):
    """Externally callable Solidity functions that (transitively, 3 hops) call the helper `fn`; [] if fn is itself
    external or the name is too short/ambiguous."""
    if not f.endswith(".sol") or len(fn) < 5:
        return []
    cwd = os.getcwd()
    try:
        os.chdir(target)
        H = BC_H
        H._sol.clear(); H._cache.clear()
        ms = [g for g in H.sol_model(f)[2] if g.name == fn]
        if not ms or any(H.is_external(g) for g in ms):
            return []
        out, frontier, seen = [], [fn], {fn}
        files = [q for q in H.sol_files() if H.kind(q) == "src"]
        for _ in range(3):
            nxt = []
            for pn in frontier:
                rx = re.compile(r"(?<![\w])" + re.escape(pn) + r"\s*\(")
                for q in files:
                    s, raw, fns, _ = H.sol_model(q)
                    if pn not in s:
                        continue
                    for g in fns:
                        if g.ctype == "interface" or g.name in seen or not rx.search(g.body):
                            continue
                        seen.add(g.name); nxt.append(g.name)
                        if H.is_external(g):
                            out.append((q, g.name))
            frontier = nxt[:12]
        return out[:limit]
    except Exception:
        return []
    finally:
        os.chdir(cwd)


def compose(A, results, ctx, cl):
    target = ctx["target"]
    final = []
    for w in A["warnings"]:
        final.append(dict(w, source="ledger", location_role="primary"))
    have = {(loc_key(w), (w.get("unbound_value") or "").lower()[:60]) for w in final}
    copies = {}
    for step in ("nodrop",):
        for w in results[step].get("warnings", []):
            if not isinstance(w, dict):
                continue
            nw = norm_w({k: w.get(k) for k in FIELDS}, target)
            if not nw or not nw.get("consumer_file") or not nw.get("consumer_function"):
                continue
            r = resolve_loc(target, nw["consumer_file"], nw["consumer_function"])
            if r:
                nw["consumer_file"], nw["consumer_function"] = r
            k = (loc_key(nw), (nw.get("unbound_value") or "").lower()[:60])
            # copies of one template/function in several FILES (same step, name and pattern) collapse to the first
            kc = (step, loc_key(nw)[1], nw.get("pattern"))
            if k in have or (kc in copies and loc_key(nw)[0] not in copies[kc]):
                continue
            have.add(k)
            copies.setdefault(kc, set()).add(loc_key(nw)[0])
            final.append(dict(nw, source=step, location_role="primary"))
    # finding ids: default one per warning
    for i, w in enumerate(final):
        w["finding_id"] = f"F{i}"
    if final:
        ml = step_multiloc(final, A, cl, ctx)
        used = set()
        extra = []
        for fi, f in enumerate(ml.get("findings", [])):
            idxs = [i for i in f.get("warnings", []) if isinstance(i, int) and 0 <= i < len(final) and i not in used]
            if not idxs:
                continue
            used |= set(idxs)
            fid = f"F{idxs[0]}"
            for i in idxs:
                final[i]["finding_id"] = fid
            present = {loc_key(final[i]) for i in idxs}
            parent = final[idxs[0]]
            for loc in (f.get("locations") or [])[:4]:
                if not isinstance(loc, dict):
                    continue
                r = resolve_loc(target, loc.get("file"), loc.get("function"))
                if not r:
                    continue
                sib = dict(parent, consumer_file=r[0], consumer_function=r[1], finding_id=fid,
                           location_role=str(loc.get("role") or "other"), source="multiloc",
                           parent_source=parent.get("source"))
                if loc_key(sib) in present:
                    continue
                present.add(loc_key(sib))
                sib["related"] = [f"{parent['consumer_file']}::{parent['consumer_function']}"] + [
                    x for x in (parent.get("related") or []) if x != f"{r[0]}::{r[1]}"][:11]
                extra.append(sib)
        final += extra
    # enclosing circuit templates and consuming entry points: one warning per function that carries the obligation
    have2 = {loc_key(w) for w in final}
    more = []
    for w in list(final):
        if w.get("location_role") not in ("primary", "proof-side", "helper", "consumer"):
            continue
        cands2 = [(w["consumer_file"], n, "enclosing") for n in circom_enclosing(target, w["consumer_file"], w["consumer_function"])]
        cands2 += [(q, n, "consumer") for q, n in sol_consumers(target, w["consumer_file"], w["consumer_function"])]
        for q, n, role in cands2:
            r = resolve_loc(target, q, n)
            if not r:
                continue
            sib = dict(w, consumer_file=r[0], consumer_function=r[1], location_role=role, source="expand",
                       parent_source=w.get("source"))
            if loc_key(sib) in have2:
                continue
            have2.add(loc_key(sib))
            sib["related"] = [f"{w['consumer_file']}::{w['consumer_function']}"] + [
                x for x in (w.get("related") or []) if x != f"{r[0]}::{r[1]}"][:11]
            more.append(sib)
    final += more
    return final


def post(a):
    t0 = time.time()
    target = os.path.realpath(a.target_dir)
    os.makedirs(a.work, exist_ok=True)
    A = load_scan(a.scan)
    tmp = tempfile.mkdtemp(prefix="bindcheck-reconcile-")
    try:
        workdir = os.path.join(tmp, "target")
        BC.copy_target(target, workdir)
        cl = checklist(workdir)
        json.dump(cl, open(os.path.join(a.work, "checklist.json"), "w"))
        ctx = {"target": target, "workdir": workdir, "work": a.work, "model": a.model, "effort": a.effort}
        results = {"nodrop": step_nodrop(A, cl, ctx)}
        final = compose(A, results, ctx, cl)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    # additivity: every warning of the ledger session is kept verbatim
    for w in A["warnings"]:
        if not any(all(x.get(k) == w.get(k) for k in FIELDS) for x in final):
            log("ADDITIVITY_FAILED")
            return 4
    cost = sum(r.get("info", {}).get("cost_usd", 0) or 0 for r in results.values())
    cost += sum(json.load(open(os.path.join(a.work, f))).get("info", {}).get("cost_usd", 0) or 0
                for f in os.listdir(a.work) if f.startswith("multiloc-"))
    json.dump(final, open(a.out, "w"), indent=2)
    meta = {"steps": list(STEPS), "scan": a.scan, "model": a.model, "effort": a.effort, "seconds": round(time.time() - t0),
            "reconcile_cost_usd_cached_total": round(cost, 4), "scan_cost_usd": A.get("cost_usd"),
            "n_scan": len(A["warnings"]), "n_final": len(final),
            "by_source": {s: sum(w["source"] == s for w in final) for s in ("ledger",) + STEPS + ("expand",)},
            "findings": len({w["finding_id"] for w in final})}
    json.dump(meta, open(a.out[:-5] + ".meta.json" if a.out.endswith(".json") else a.out + ".meta.json", "w"), indent=1)
    log(f"wrote {len(final)} warnings ({meta['findings']} findings) to {a.out}: {meta['by_source']}")
    return 0


def add_arguments(p):
    p.add_argument("target_dir")
    p.add_argument("--scan", required=True, help="prefix of a scan run: PREFIX.json, PREFIX.jsonl (and PREFIX.err)")
    p.add_argument("--out", required=True)
    p.add_argument("--cache", dest="work", required=True, help="directory for the cached model calls")
    p.add_argument("--model", default=BC.MODEL)
    p.add_argument("--effort", default="high")
    p.add_argument("--model-cmd", default=BC.CLAUDE, help="model CLI (default claude)")


def run(a):
    if not os.path.isdir(a.target_dir):
        print(f"not a directory: {a.target_dir}", file=sys.stderr)
        return 2
    BC.CLAUDE = a.model_cmd
    return post(a)
