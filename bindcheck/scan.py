#!/usr/bin/env python3
"""BindCheck ledger session: LLM-driven detector for proof-to-effect binding flaws (paper Section 5).

    python3 -m bindcheck scan <target_dir> --out <warnings.json> [--log <transcript.jsonl>]

- Read-only on target_dir: the target is copied (filtered) into a private temp dir, and the model session runs there.
- The model session is a headless tool-using CLI session (default command `claude`, default model claude-sonnet-5-5)
  with a fixed, hermetic configuration: no user or project settings, no MCP servers, no slash commands, tools =
  Read/Grep/Glob plus Bash limited to the inventory helper script. No network and no write tools.
- A controller sends the fixed sequence of passes (consumer pass, statement pass, completeness pass, follow-through
  passes, final pass) and re-queries the model for every inventory item that has no ledger row (Algorithm 1, lines 2-5).
- Hard cap per target: --total-min minutes.
Exit code: 0 ok (out file written, may be []); 2 usage error;
3 incomplete: if warnings were salvaged (e.g. timeout mid-review) they are written; if nothing was salvaged
  (model session failed, e.g. API rate limit) NO out file is written, meaning "not analyzed".
"""
import json, os, re, shutil, subprocess, sys, tempfile, threading, time

TOOL = os.path.dirname(os.path.realpath(__file__))
HELPER = os.path.join(TOOL, "inventory", "bc.py")
PROMPTS = os.path.join(TOOL, "prompts")

# ---- configuration (normal command-line options override the defaults) ----
CLAUDE = "claude"                # tool-using model CLI that runs the ledger session (--model-cmd)
MODEL = "claude-sonnet-5-5"      # --model
EFFORT = "high"                  # --effort
TOTAL_MIN = 40.0                 # --total-min: hard cap per target, minutes
BRAIN_MIN = 36.0                 # --session-min: wall-clock deadline of the model session (first attempt)
BRAIN_BUDGET_MIN = 30            # --budget-min: time budget the model is told about
RETRY_IF_FAILED_BEFORE_MIN = 6.0
COST_SOFT = 1.3           # USD (cumulative per session): above this, skip optional passes (re-prompts, second deepen)
COST_HARD = 2.6           # USD: above this, go straight to the final answer
MAX_COVERAGE_PROMPTS = 2  # re-prompts per checklist kind (entries, statements) for uncovered items
MAX_FILE = 1_000_000
SKIP_DIRS = {".git", "node_modules", "cache", "coverage", "typechain-types", ".next", "broadcast", "__pycache__",
             ".venv", ".idea", ".vscode"}
BIN_EXT = {".zkey", ".ptau", ".wasm", ".r1cs", ".bin", ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".ico", ".svg", ".zip",
           ".gz", ".tar", ".so", ".dylib", ".a", ".o", ".pk", ".vk", ".srs", ".params", ".dat", ".woff", ".woff2",
           ".ttf", ".mp4", ".sym", ".elf", ".lock", ".db", ".sqlite", ".xz", ".bz2", ".7z", ".parquet", ".npy"}
PATTERNS = {"P1", "P2", "P3", "P4", "P5", "OTHER"}
FIELDS = ["pattern", "consumer_file", "consumer_function", "effect", "unbound_value", "explanation", "confidence"]
# extra output field: "related" = list of "path::function" strings (other locations of the same root cause)


def log(msg):
    print(f"[bindcheck {time.strftime('%H:%M:%S')}] {msg}", file=sys.stderr, flush=True)


def copy_target(src, dst):
    n = 0
    for d, dirs, files in os.walk(src, followlinks=False):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and not os.path.islink(os.path.join(d, x)))
        rel = os.path.relpath(d, src)
        od = os.path.join(dst, rel) if rel != "." else dst
        os.makedirs(od, exist_ok=True)
        for f in sorted(files):
            p = os.path.join(d, f)
            if os.path.islink(p) or os.path.splitext(f)[1].lower() in BIN_EXT:
                continue
            try:
                if os.path.getsize(p) > MAX_FILE:
                    continue
                with open(p, "rb") as fh:
                    head = fh.read(4096)
                if b"\0" in head:
                    continue
                shutil.copyfile(p, os.path.join(od, f))
                n += 1
            except OSError:
                continue
    return n


def build_system_prompt():
    order = ["WORKFLOW.md", "playbook-P1.md", "playbook-P2.md", "playbook-P3.md", "playbook-P4.md", "playbook-P5.md",
             "playbook-OTHER.md", "EXCLUSIONS.md"]
    txt = "\n\n".join(open(os.path.join(PROMPTS, f), encoding="utf-8").read() for f in order)
    return txt.replace("<HELPERS>", os.path.dirname(HELPER)).replace("<BUDGET_MIN>", str(BRAIN_BUDGET_MIN))


def child_env(start):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("CLAUDE")}
    env["BINDCHECK_START"] = str(start)
    env["BINDCHECK_BUDGET_MIN"] = str(BRAIN_BUDGET_MIN)
    env["BC_ROOT_GUARD"] = "1"
    return env


def _ids(text, tag):
    got = set()
    for m in re.finditer(tag + r"\s*(\{.*\})", text):
        mm = re.search(r'"id"\s*:\s*"([^"]*)"', m.group(1))
        if mm:
            got |= set(re.findall(r"[ES]\d+", mm.group(1)))
    return got


def _fmt_items(items):
    return "; ".join(f"{x['id']} {x['file']}::{x.get('function') or x.get('name')}" for x in items)


PASS2 = (
    "PASS 2 (statement side). Cover every statement producer S# in the checklist (and any other circuit/guest behind an "
    "entry point you covered). For each one, open the circuit or zkVM guest and FOLLOW THE CODE INTO THE FUNCTIONS IT "
    "CALLS, across files and crates/packages (use `def`, `callees`, `callers`, `func`): libraries, SDK helpers, parsers, "
    "header/anchor/environment checks, signature/key/domain checks, nullifier and commitment templates. For EVERY public "
    "input/output, emit one line\n"
    'BINDCHECK_STMT {"id":"S#","public":"<name>","consumer_meaning":"<what the consumer assumes>","constrained":"yes|no|partial",'
    '"how":"<the constraint, or the branch/mode/input that escapes it, with file:line>"}\n'
    "Look specifically for: values committed straight from program inputs or witnesses next to verification logic that "
    "never compares them; checks that run only in some branch or mode (a flag, a zero key, a no-call or logs-only mode, "
    "an empty list, an optional field) - for each conditional constraint name the gating signal and whether the prover "
    "chooses it; key/domain/registry lookups keyed by an unconstrained value; a value verified in "
    "one encoding or by one parser but exposed from another; chain ID, environment, program ID or inner-proof vkey not "
    "committed; nullifiers not unique per spent item; starting state taken from input and not linked to a trusted public "
    "input. Then update any ledger rows whose verdict changes (re-emit the BINDCHECK_LEDGER line) and emit "
    "BINDCHECK_WARNING lines for new findings. Do not print BINDCHECK_FINAL yet. End with the line PASS2 DONE.")
DEEPEN = (
    "PASS 3 (follow-through: use the remaining time; do not stop early). Your BOUND / constrained=yes verdicts are only "
    "as good as the code you actually read. List every verdict that rests on a function you have not opened yet: a "
    "library or SDK call, an inherited or base-contract function, a verifier wrapper, a parser, a precompile, a "
    "validation helper, a value written to storage by ANOTHER function. Open each of them now (`def NAME`, `callees FILE "
    "FN`, `callers NAME`, `func FILE FN`) and check that it really enforces what you assumed, on every branch and mode, "
    "for the exact value the consumer uses (not a sibling value, a placeholder, or a value overwritten after "
    "verification). Also check where every stored value the proof is compared against was WRITTEN. For every value "
    "taken out of an authenticated blob (email headers/body, JSON or transcript fields, block headers, logs, receipts, "
    "journals), check that the bytes handed to the consumer are the bytes the signature/hash actually covered: a second "
    "parse of the raw input with different rules (line separators, canonicalization, duplicate keys or headers, "
    "offsets, optional fields) can expose content that was never authenticated. Re-emit any "
    "BINDCHECK_LEDGER / BINDCHECK_STMT row whose verdict changes, and BINDCHECK_WARNING lines for new findings. "
    "Do not print BINDCHECK_FINAL yet. End with the line PASS3 DONE.")
DEEPEN2 = (
    "PASS 3b (attacker's second look). Take the two or three effects with the most value at stake (payouts, mints, "
    "stored roots/headers/heights, spent marks, registrations) and try concretely to break each one: write down the "
    "attacker's transaction and the exact value they would change while keeping a valid proof, then confirm or refute it "
    "in the code. Re-emit changed rows and new BINDCHECK_WARNING lines. Do not print BINDCHECK_FINAL yet. End with the "
    "line PASS3B DONE.")
COMPLETE = (
    "PASS 2b (statement completeness and verdict discipline). Go through step 6 of the workflow (statement "
    "completeness) for every statement producer and consumer you covered: commitment field coverage (open each hashing "
    "function and list covered and omitted fields), program and witness inputs, action and actor binding, domain "
    "separation, zero/empty/optional paths, mode and path parity, order and pairing, interface labels, replay keys. "
    "For each question that applies, emit or re-emit the BINDCHECK_STMT or BINDCHECK_LEDGER row it implies, with "
    "evidence (file:line). Also answer, for every producer and consumer: omitted-from-the-digest fields that are still "
    "read or exposed, lossy normalization before a comparison (v and v + modulus), hand-written parsers whose bytes are "
    "also forwarded to another decoder (build the crafted encoding), completeness of every root or sum over a list the "
    "prover supplies, context that the journal or public values do not contain at all (source anchor, inclusion or "
    "finality policy, domain), pointers and timers that an older proven record can overwrite, and the payer of every "
    "pull of funds. Run `grep` for modulus reductions and narrowing (`%`, `mod`, `addmod`, `mulmod`, masks, shifts, casts to a "
    "narrower type, field-element conversion helpers) in code that prepares values for a verifier or compares them with "
    "public inputs, and for every sibling variant of an entry point list the checks it lacks compared with the others. "
    "One row, and one warning, per distinct unbound value; never merge different values. Then re-read every row you marked BOUND, constrained=yes/partial, EXCLUDED or UNKNOWN whose "
    "reason matches one of the reasons in the workflow's VERDICT DISCIPLINE list, re-open the code, and decide again. "
    "Emit BINDCHECK_WARNING lines for new findings (one per root-cause location). Do not print BINDCHECK_FINAL yet. "
    "End with the line PASS2B DONE.")
FINAL = (
    "FINAL PASS (adversarial review, then final answer). Re-check these two shapes before finalizing:\n"
    "(a) Any effect that pays, credits, refunds, rewards, registers or assigns to msg.sender or a caller-supplied address "
    "after proof verification in a function a third party can call: can someone copy the observed proof/calldata and "
    "submit it first? If yes and that address is not inside the proved statement, it IS binding (P1). Do not dismiss "
    "this as 'policy' or 'intended reward'.\n"
    "(b) Any stored value that the proof is checked against or that seeds the statement (prior root, parent header, "
    "batch header fields, registered key, anchor): was it validated when it was written? A value stored from caller "
    "input without a check against the previous trusted state leaves the proof bound to an unvalidated claim (P2).\n"
    "(c) Every UNBOUND row and every warning you emitted earlier: it stays in the final answer unless a valid reason of "
    "the VERDICT DISCIPLINE list applies (a cited binding check, or a numbered EXCLUSIONS item). Not independently "
    "exploitable, needs another flaw, consumer not in the repository, or folded into a finding at another location "
    "are not reasons to drop it.\n"
    "(d) One warning per distinct unbound value and per entry point or verifier call that consumes a proof result: "
    "do not fold different values into one warning, and give each function that verifies or consumes a result its own "
    "warning when its own value is unbound.\n"
    "Then drop every candidate that matches an EXCLUSIONS item or that you could not trace to a concrete effect. Merge "
    "duplicates of the same root cause AT THE SAME PRIMARY LOCATION only; distinct root causes stay separate warnings. "
    "Set each warning's location by the LOCATION RULE in the workflow (exactly one function in consumer_function; other "
    "places go in `related`); when the rule names several root-cause locations, give one warning per location. "
    "Print BINDCHECK_FINAL followed by the JSON array on one line.")
FINALIZE_NOW = ("Time or budget is up. Do not run more tools. Print BINDCHECK_FINAL followed by the JSON array of your "
                "final warnings on one line, applying the EXCLUSIONS and the LOCATION RULE.")


class Controller:
    """Chooses the next user message after each completed turn, from coverage, time left and cost so far."""

    def __init__(self, checklist, deadline):
        self.deadline = deadline
        ents = checklist.get("entries", [])
        req = [e for e in ents if e.get("effects", 0) > 0] or ents
        self.req_e = {e["id"]: e for e in req}
        self.req_s = {x["id"]: x for x in checklist.get("statements", [])}
        self.stage = "p1"
        self.cov_e = self.cov_s = 0
        self.deepened = 0
        self.history = []

    def next(self, text, cost):
        left = self.deadline - time.time()
        if self.stage in ("final", "done"):  # the final prompt was already sent: stop after its answer
            msg, st = None, "done"
        elif cost > COST_HARD or left < 2.5 * 60:
            msg, st = FINALIZE_NOW, "final"
        else:
            msg, st = self._choose(text, cost, left)
        if st != "done":
            self.stage = st
        self.history.append(st)
        return msg

    def _choose(self, text, cost, left):
        soft = cost > COST_SOFT
        if self.stage in ("p1", "cov_e"):
            miss = [e for k, e in self.req_e.items() if k not in _ids(text, "BINDCHECK_LEDGER")]
            if miss and self.cov_e < MAX_COVERAGE_PROMPTS and left > 7 * 60 and not (soft and self.cov_e >= 1):
                self.cov_e += 1
                return ("COVERAGE CHECK: there are no BINDCHECK_LEDGER rows yet for these checklist entries: "
                        + _fmt_items(miss) + ". Cover each one now: list its effects after verification and every value "
                        "each effect uses, one ledger row per value (or one row with verdict NO-EFFECT if the function "
                        "has no effect reachable after a verification). Follow helpers and inherited code across "
                        "files. End with the line PASS1 DONE."), "cov_e"
            if left > 6 * 60:
                return PASS2, "p2"
            return FINAL, "final"
        if self.stage in ("p2", "cov_s"):
            miss = [x for k, x in self.req_s.items() if k not in _ids(text, "BINDCHECK_STMT")]
            if miss and self.cov_s < MAX_COVERAGE_PROMPTS and left > 6 * 60 and not (soft and self.cov_s >= 1):
                self.cov_s += 1
                return ("COVERAGE CHECK: no BINDCHECK_STMT rows yet for these statement producers: " + _fmt_items(miss)
                        + ". Cover each one now (one row per public input/output; if a producer is not behind any "
                        "consumer path, emit one row with constrained \"n/a\" and say why). End with the line "
                        "PASS2 DONE."), "cov_s"
            if left > 6 * 60 and cost < COST_HARD * 0.8:
                return COMPLETE, "complete"
            if left > 5 * 60 and cost < COST_HARD * 0.8:
                return DEEPEN, "deepen"
            return FINAL, "final"
        if self.stage == "complete":
            if left > 5 * 60 and cost < COST_HARD * 0.8:
                return DEEPEN, "deepen"
            return FINAL, "final"
        if self.stage == "deepen":
            if left > 6 * 60 and not soft:
                return DEEPEN2, "deepen2"
            return FINAL, "final"
        return FINAL, "final"


def run_brain(workdir, prompt, sysprompt, deadline, logf, start, checklist):
    settings = {"permissions": {"deny": ["WebFetch", "WebSearch", "Edit", "Write", "NotebookEdit"]}}
    cmd = [CLAUDE, "-p", "--model", MODEL, "--effort", EFFORT,
           "--restricted", "--strict-mcp-config", "--setting-sources", "", "--settings", json.dumps(settings),
           "--no-session-persistence", "--permission-prompts", "none", "--disable-slash-commands",
           "--tools", "Read,Grep,Glob,Bash",
           "--allowedTools", f"Read,Grep,Glob,Bash(python3 {HELPER} *),Bash(python3 {HELPER})",
           "--append-system-prompt", sysprompt,
           "--input-format", "stream-json", "--output-format", "stream-json", "--verbose"]
    proc = subprocess.Popen(cmd, cwd=workdir, env=child_env(start), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            stdin=subprocess.PIPE, text=True, bufsize=1)
    texts, result, errbuf, sent = [], {}, [], []
    cost = [0.0]
    ctl = Controller(checklist, deadline)

    def send(t):
        try:
            proc.stdin.write(json.dumps({"type": "user", "message": {"role": "user", "content": t}}) + "\n")
            proc.stdin.flush()
            sent.append(t[:20])
        except (BrokenPipeError, ValueError, OSError):
            pass

    def close():
        try:
            proc.stdin.close()
        except OSError:
            pass

    def pump():
        for line in proc.stdout:
            if logf:
                logf.write(line)
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if ev.get("type") == "assistant":
                for b in ev.get("message", {}).get("content", []) or []:
                    if b.get("type") == "text":
                        texts.append(b.get("text", ""))
            elif ev.get("type") == "result":
                result.clear(); result.update(ev)
                # total_cost_usd is cumulative over the session (it grows with every pass)
                cost[0] = max(cost[0], float(ev.get("total_cost_usd") or 0))
                if ev.get("is_error"):
                    close(); continue
                msg = ctl.next("\n".join(texts), cost[0])
                if msg:
                    send(msg)
                else:
                    close()

    send(prompt)
    t = threading.Thread(target=pump, daemon=True)
    t.start()
    threading.Thread(target=lambda: errbuf.append(proc.stderr.read()), daemon=True).start()
    timed_out = False
    while proc.poll() is None:
        if time.time() > deadline:
            timed_out = True
            proc.terminate()
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                proc.kill()
            break
        time.sleep(1)
    t.join(15)
    result["passes"] = len(sent)
    result["stages"] = ctl.history
    result["sum_cost"] = cost[0]
    full = "\n".join(texts)
    result["ledger_rows"] = len(re.findall(r"BINDCHECK_LEDGER", full))
    result["stmt_rows"] = len(re.findall(r"BINDCHECK_STMT", full))
    result["covered"] = (f"E {len(set(ctl.req_e) & _ids(full, 'BINDCHECK_LEDGER'))}/{len(ctl.req_e)}, "
                         f"S {len(set(ctl.req_s) & _ids(full, 'BINDCHECK_STMT'))}/{len(ctl.req_s)}")
    return full, result, timed_out, "".join(errbuf)[-2000:]


def parse_warnings(text):
    final = None
    for m in re.finditer(r"BINDCHECK_FINAL\s*(?:```(?:json)?\s*)?(\[.*?\])\s*(?:```)?\s*$", text, re.S | re.M):
        try:
            final = json.loads(m.group(1))
        except ValueError:
            pass
    if final is None:  # try a greedy parse of the last FINAL marker
        i = text.rfind("BINDCHECK_FINAL")
        if i >= 0:
            j = text.find("[", i)
            if j >= 0:
                try:
                    final = json.JSONDecoder().raw_decode(text[j:])[0]
                except ValueError:
                    final = None
    if final is not None:
        return final, True
    inc = []
    for m in re.finditer(r"BINDCHECK_WARNING\s*(\{.*\})", text):
        try:
            inc.append(json.loads(m.group(1)))
        except ValueError:
            continue
    return inc, False


def normalize(ws, target, workdir):
    out, seen = [], set()
    for w in ws if isinstance(ws, list) else []:
        if not isinstance(w, dict):
            continue
        rel = w.get("related")
        w = dict({k: ("" if w.get(k) is None else str(w.get(k))).strip() for k in FIELDS})
        if isinstance(rel, str):
            rel = [x.strip() for x in re.split(r"[;,]", rel) if x.strip()]
        rel = [str(x).strip() for x in (rel if isinstance(rel, list) else []) if str(x).strip()]
        # exactly one primary function; any extra names move to `related`
        parts = [x.strip() for x in re.split(r"\s*(?:,|/|;|\band\b|\|)\s*", w["consumer_function"]) if x.strip()]
        if len(parts) > 1:
            w["consumer_function"] = parts[0]
            rel += [f"{w['consumer_file']}::{x}" for x in parts[1:]]
        w["consumer_function"] = re.sub(r"\(.*$", "", w["consumer_function"]).strip()
        w["pattern"] = w["pattern"].upper()
        if w["pattern"] not in PATTERNS:
            w["pattern"] = "OTHER"
        w["confidence"] = (w["confidence"][:1] or "M").upper()
        if w["confidence"] not in "HML":
            w["confidence"] = "M"
        f = w["consumer_file"]
        for pre in (workdir.rstrip("/") + "/", os.path.realpath(workdir).rstrip("/") + "/", target.rstrip("/") + "/", "./"):
            if f.startswith(pre):
                f = f[len(pre):]
        f = re.sub(r":\d+(-\d+)?$", "", f)
        if f and not os.path.exists(os.path.join(target, f)):
            base = os.path.basename(f)
            hits = [os.path.relpath(os.path.join(d, base), target) for d, _, fs in os.walk(target) if base in fs
                    and "/node_modules" not in d and "/.git" not in d]
            if len(hits) == 1:
                f = hits[0]
        w["consumer_file"] = f
        clean = []
        for r in rel:
            for pre in (workdir.rstrip("/") + "/", os.path.realpath(workdir).rstrip("/") + "/", "./"):
                if r.startswith(pre):
                    r = r[len(pre):]
            if r not in clean:
                clean.append(r)
        w["related"] = clean[:12]
        key = (w["consumer_file"], w["consumer_function"], w["unbound_value"].lower()[:60])
        if key in seen:
            continue
        seen.add(key)
        out.append(w)
    return out


def scan(target, out_path, log_path):
    start = time.time()
    hard_deadline = start + TOTAL_MIN * 60 - 45
    target = os.path.realpath(target)
    tmp = tempfile.mkdtemp(prefix="bindcheck-")
    workdir = os.path.join(tmp, "target")
    status = 0
    warnings, got_final = [], False
    try:
        n = copy_target(target, workdir)
        log(f"copied {n} files to private workdir")
        try:
            ov = subprocess.run(["python3", HELPER, "overview"], cwd=workdir, capture_output=True, text=True,
                                timeout=240, env=child_env(start)).stdout
        except (subprocess.TimeoutExpired, OSError) as e:
            log(f"prepass failed: {type(e).__name__}")
            ov = "(overview unavailable: the prepass helper failed or timed out; run the helper commands individually)\n"
        if len(ov) > 45000:
            ov = ov[:45000] + "\n... [overview truncated; use the helpers for more]"
        try:
            checklist = json.loads(subprocess.run(["python3", HELPER, "checklist"], cwd=workdir, capture_output=True,
                                                  text=True, timeout=180, env=child_env(start)).stdout)
        except (subprocess.TimeoutExpired, OSError, ValueError) as e:
            log(f"checklist failed: {type(e).__name__}")
            checklist = {"entries": [], "statements": []}
        cl_txt = "\n".join(
            [f"  {e['id']}  {e['file']}::{e['function']}  (line {e['line']}, {e['effects']} effect sites"
             + (f", caller context: {', '.join(e['caller_context'])}" if e.get("caller_context") else "") + ")"
             for e in checklist.get("entries", [])]
            + [f"  {x['id']}  {x['file']}::{x['name']}  ({x['kind']}, line {x['line']})"
               for x in checklist.get("statements", [])]) or "  (helper found no entries or statements; find them yourself)"
        if checklist.get("dropped_entries") or checklist.get("dropped_statements"):
            cl_txt += (f"\n  (+{checklist.get('dropped_entries', 0)} entries and {checklist.get('dropped_statements', 0)} "
                       "statements not listed; use `entries` / `publics` if they matter)")
        sysprompt = build_system_prompt()
        small_inv = (len(checklist.get("entries", [])) + len(checklist.get("statements", [])) < 4)
        prompt = (
            "Audit the ZK application in the current working directory (a read-only copy of the target) for "
            "proof-to-effect binding flaws, following the BindCheck workflow in your system prompt. "
            f"Helper: `python3 {HELPER} <command>` (run `python3 {HELPER} help` for commands). "
            "Paths you report must be relative to the current working directory.\n\n"
            "=== Prepass: helper overview ===\n" + ov +
            "\n=== End of prepass ===\n\n=== Coverage checklist (E# = entry points reaching a verification, "
            "S# = statement producers) ===\n" + cl_txt + "\n=== End of checklist ===\n\n"
            "PASS 1 (consumer side, effect ledger): do steps 1-4 of the workflow for EVERY checklist entry E# (and any "
            "other entry point with an effect after a verification that you find). For each entry, list every effect "
            "after verification and, for each effect, EVERY value it uses (who, how much, what, which state/chain/"
            "config, how often), following internal, inherited and library calls across files. Emit one "
            "BINDCHECK_LEDGER line per value (format in the workflow). Note which statement producer S# backs each "
            "verification. Emit BINDCHECK_WARNING lines as you go. Do not print BINDCHECK_FINAL yet; more passes follow. "
            "End with the line PASS1 DONE.")
        if small_inv:
            prompt = prompt.replace("PASS 1 (consumer side, effect ledger):", (
                "PASS 0 (inventory): the checklist is empty or small, so the helper probably missed parts of this repository. "
                "Before the ledger, build the inventory yourself with the helper commands (`files`, `verifiers --all`, "
                "`publics`, `grep`): every entry point or function that verifies or consumes a proof result (including calls "
                "through wrappers, interfaces, libraries, assembly or low-level calls; Rust host code that calls a prover or "
                "verifier; halo2 `verify_proof` and `create_proof`), and every circuit or guest that produces a statement "
                "(halo2 circuits with instance columns and `constrain_instance`, Go circuits with a `Define` method and "
                "public variables, Circom or Noir mains, zkVM guests). Print one line per item: "
                "`BINDCHECK_INVENTORY {\"id\":\"X1\",\"kind\":\"entry|statement\",\"file\":\"...\","
                "\"function\":\"...\",\"why\":\"...\"}`. Then do PASS 1 for every checklist entry and every inventory item, "
                "with ledger rows for the inventory items too.\n\nPASS 1 (consumer side, effect ledger):"), 1)
        logf = open(log_path, "w") if log_path else None
        warnings, got_final, attempts = [], False, 0
        while attempts < 2:
            attempts += 1
            deadline = min(hard_deadline, time.time() + BRAIN_MIN * 60)
            t0 = time.time()
            text, result, timed_out, err = run_brain(workdir, prompt, sysprompt, deadline, logf, start, checklist)
            ws, final = parse_warnings(text)
            usage = result.get("modelUsage") or {}
            log(f"attempt {attempts}: {time.time() - t0:.0f}s, timed_out={timed_out}, final={final}, "
                f"warnings={len(ws)}, is_error={result.get('is_error')}, turns={result.get('num_turns')}, "
                f"models={list(usage.keys())}, passes={result.get('passes')}, stages={result.get('stages')}, "
                f"ledger={result.get('ledger_rows')}, stmt={result.get('stmt_rows')}, covered={result.get('covered')}, "
                f"cost={result.get('sum_cost'):.3f}")
            bad_model = usage and not all(MODEL in k or "haiku" in k for k in usage)
            if bad_model:
                log(f"WARNING: unexpected model in usage: {list(usage)}")
            if final or (ws and timed_out):
                warnings, got_final = ws, final
                break
            failed = result.get("is_error") or not result or not final
            if ws:
                warnings = ws
            if failed and not timed_out and (time.time() - t0) < RETRY_IF_FAILED_BEFORE_MIN * 60 \
                    and time.time() < hard_deadline - 300:
                log(f"brain failed early ({(result.get('result') or err or '')[:300]!r}); retrying once")
                continue
            break
        if logf:
            logf.close()
        if not got_final:
            status = 3
        warnings = normalize(warnings, target, workdir)
    except Exception as e:  # never die without telling the caller
        log(f"scan error: {type(e).__name__}: {e}")
        status = 3
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if status != 0 and not warnings:
        # Not analyzed (brain failed, e.g. rate limit) and nothing salvaged: write no file, so a failure is never
        # mistaken for a clean empty result.
        log(f"NOT ANALYZED: no final answer and nothing salvaged; {out_path} not written (status 3)")
        return status
    with open(out_path, "w") as f:
        json.dump(warnings, f, indent=2)
    log(f"wrote {len(warnings)} warnings to {out_path} in {time.time() - start:.0f}s (status {status})")
    return status


def add_arguments(p):
    p.add_argument("target_dir")
    p.add_argument("--out", required=True)
    p.add_argument("--log", default=None, help="write the model session's stream-json transcript here")
    p.add_argument("--model", default=MODEL, help=f"model of the ledger session (default {MODEL})")
    p.add_argument("--effort", default=EFFORT, help="reasoning effort of the ledger session (default high)")
    p.add_argument("--model-cmd", default=CLAUDE, help="tool-using model CLI (default claude)")
    p.add_argument("--total-min", type=float, default=TOTAL_MIN, help="hard cap per target in minutes (default 40)")
    p.add_argument("--session-min", type=float, default=BRAIN_MIN, help="deadline of the model session (default 36)")
    p.add_argument("--budget-min", type=int, default=BRAIN_BUDGET_MIN, help="time budget told to the model (default 30)")
    p.add_argument("--cost-scale", type=float, default=1000.0,
                   help="multiplies the cost gates of the controller, 1.3 and 2.6 USD per session (default 1000: "
                        "the time gates decide)")


def run(a):
    global MODEL, EFFORT, CLAUDE, TOTAL_MIN, BRAIN_MIN, BRAIN_BUDGET_MIN, COST_SOFT, COST_HARD
    if not os.path.isdir(a.target_dir):
        print(f"not a directory: {a.target_dir}", file=sys.stderr)
        return 2
    MODEL, EFFORT, CLAUDE = a.model, a.effort, a.model_cmd
    TOTAL_MIN, BRAIN_MIN, BRAIN_BUDGET_MIN = a.total_min, a.session_min, a.budget_min
    COST_SOFT, COST_HARD = COST_SOFT * a.cost_scale, COST_HARD * a.cost_scale
    log(f"config: model={MODEL} effort={EFFORT} total_min={TOTAL_MIN:g} session_min={BRAIN_MIN:g} "
        f"cost_soft={COST_SOFT:.2f} cost_hard={COST_HARD:.2f}")
    return scan(a.target_dir, a.out, a.log)
