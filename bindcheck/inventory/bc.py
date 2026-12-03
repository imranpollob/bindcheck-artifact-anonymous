#!/usr/bin/env python3
"""BindCheck helper analyses: deterministic, grep/regex-level, read-only.

Usage (run from the target root, paths are relative to it):
  python3 bc.py overview            # everything below, condensed (used as the scan prepass)
  python3 bc.py files               # source stats and the most relevant files
  python3 bc.py verifiers           # proof-verification call sites + args + enclosing function
  python3 bc.py entries             # externally callable functions that reach a verifier, with effects
  python3 bc.py effects [FILE]      # effect sites (transfers, mints, storage writes, spent marks)
  python3 bc.py publics             # circuit / zkVM public outputs (Circom, Noir, gnark, halo2, SP1, RISC Zero)
  python3 bc.py decode              # where the consumer decodes/builds public inputs (abi.decode, input[i] = ...)
  python3 bc.py pins                # verifier address / vkey / program ID / image ID definitions and setters
  python3 bc.py replay              # nullifier / spent / used mappings: writes, checks, key types, field range checks
  python3 bc.py p4                  # verifier implementations: pairing result use, input < field checks
  python3 bc.py func FILE NAME      # print a function/template (Solidity, Rust, Noir, Circom, Go, TS) with line numbers
  python3 bc.py def NAME            # where NAME is defined (function/template/struct/contract/modifier), any language, any file
  python3 bc.py callees FILE NAME   # functions called by FILE::NAME, each resolved to its definition(s) across files
  python3 bc.py callers NAME        # call sites of NAME across all source files, with the enclosing function
  python3 bc.py checklist           # JSON: entry points with effects (E#) and statement producers (S#) to cover
  python3 bc.py grep REGEX [GLOB]   # multiline-safe regex search over source files (max 200 hits)
  python3 bc.py clock               # minutes elapsed since the scan started (BINDCHECK_START)
"""
import os, re, sys, time, fnmatch

SKIP_DIRS = {"node_modules", ".git", "cache", "coverage", "typechain", "typechain-types", ".next", "broadcast",
             "__pycache__", ".venv"}
SRC_EXT = {".sol", ".circom", ".nr", ".rs", ".go", ".ts", ".js", ".py", ".cairo", ".move", ".vy", ".zok", ".leo"}
LIB_HINT = re.compile(r"(^|/)(vendor|third[-_]party|forge-std|ds-test|openzeppelin[^/]*|solmate|solady|murky|"
                      r"sp1-contracts|risc0-ethereum|@openzeppelin|@\w+)(/|$)", re.I)
TEST_HINT = re.compile(r"(^|/)(tests?|testing|mocks?|scripts?|script|e2e|bench(es)?|[\w-]*benchmarks?[\w-]*|examples?|fixtures?|docs?)(/|$)|"
                       r"(\.t\.sol|Test\.sol|Mock\w*\.sol|_test\.go|\.test\.ts|\.spec\.ts|test_\w+\.py)$", re.I)
MAXOUT = int(os.environ.get("BC_MAXOUT", "60000"))
_out = []


def emit(s=""):
    _out.append(s)


def flush():
    txt = "\n".join(_out)
    if len(txt) > MAXOUT:
        txt = txt[:MAXOUT] + f"\n... [truncated at {MAXOUT} chars; narrow the query]"
    sys.stdout.write(txt + "\n")


def walk(exts=None):
    for d, dirs, files in os.walk("."):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and not x.startswith("."))
        for f in sorted(files):
            p = os.path.join(d, f)[2:]
            if exts and os.path.splitext(f)[1] not in exts:
                continue
            try:
                if os.path.getsize(p) > 1_500_000:
                    continue
            except OSError:
                continue
            yield p


_cache = {}


def read(p):
    if p not in _cache:
        try:
            _cache[p] = open(p, encoding="utf-8", errors="replace").read()
        except OSError:
            _cache[p] = ""
    return _cache[p]


def kind(p):
    if LIB_HINT.search(p):
        return "lib"
    if TEST_HINT.search(p):
        return "test"
    return "src"


def strip_comments(src, char_lits=True):
    """Blank out comments (keep newlines) and string contents so brace matching works.
    char_lits=False: a single quote starts a literal only for 'x' / '\\n' (Rust lifetimes, Noir, Go runes)."""
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if c == "'" and not char_lits:
            m = re.match(r"'(\\.[^']{0,8}|[^'\\\n])'", src[i:i + 12])
            if not m:
                out.append(c); i += 1; continue
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i)); i = j
        elif c == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", src[i:j])); i = j
        elif c in "\"'":
            j = i + 1
            while j < n and src[j] != c and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            j = min(j + 1, n)
            out.append(c + re.sub(r"[^\n]", " ", src[i + 1:j - 1]) + (c if j - 1 > i else "")); i = j
        else:
            out.append(c); i += 1
    return "".join(out)


def lineno(src, pos):
    return src.count("\n", 0, pos) + 1


def match_close(s, i, o="(", c=")"):
    depth = 0
    for j in range(i, len(s)):
        if s[j] == o:
            depth += 1
        elif s[j] == c:
            depth -= 1
            if depth == 0:
                return j
    return -1


def squash(t, n=260):
    t = re.sub(r"\s+", " ", t).strip()
    return t if len(t) <= n else t[:n] + "…"


# ---------------------------------------------------------------- Solidity model
FN_RE = re.compile(r"\b(function\s+([A-Za-z_]\w*)|constructor|fallback|receive|modifier\s+([A-Za-z_]\w*))\s*\(")
CT_RE = re.compile(r"\b(abstract\s+contract|contract|library|interface)\s+([A-Za-z_]\w*)[^{;]*\{")


class Fn:
    __slots__ = ("file", "contract", "ctype", "name", "params", "header", "start", "end", "body", "bstart", "line", "endline")


_sol = {}


def sol_model(p):
    if p in _sol:
        return _sol[p]
    raw = read(p)
    s = strip_comments(raw)
    contracts = []
    for m in CT_RE.finditer(s):
        b = m.end() - 1
        e = match_close(s, b, "{", "}")
        contracts.append((m.start(), e if e > 0 else len(s), m.group(2), m.group(1).split()[-1]))
    fns = []
    for m in FN_RE.finditer(s):
        name = m.group(2) or m.group(3) or m.group(1)
        po = m.end() - 1
        pc = match_close(s, po)
        if pc < 0:
            continue
        k = pc + 1
        while k < len(s) and s[k] not in "{;":
            k += 1
        if k >= len(s) or s[k] == ";":
            continue
        e = match_close(s, k, "{", "}")
        if e < 0:
            continue
        f = Fn()
        f.file, f.name, f.params = p, name, squash(s[po + 1:pc], 400)
        f.header = squash(s[m.start():k], 400)
        f.start, f.end, f.bstart = m.start(), e, k
        f.body = s[k:e + 1]
        f.line, f.endline = lineno(s, m.start()), lineno(s, e)
        f.contract, f.ctype = "?", "contract"
        for cs, ce, cn, ct in contracts:
            if cs <= m.start() <= ce:
                f.contract, f.ctype = cn, ct
        fns.append(f)
    _sol[p] = (s, raw, fns, contracts)
    return _sol[p]


def sol_files():
    return [p for p in walk({".sol"})]


# proof-verification call detection
VCALL_RE = re.compile(r"(?<![\w.])((?:[A-Za-z_][\w\[\]]*(?:\([^()]*\))?\s*\.\s*)*([A-Za-z_]\w*))\s*(\{[^{}]*\})?\s*\(")
VNAME_RE = re.compile(r"(?i:verif|validat\w*proof|checkproof|submitproof|attest)|^_?prove(?:[A-Z_]\w*)?$|^_?[a-z]\w*Prove[A-Z]?\w*$")
NOT_PROOF = re.compile(r"signature|sig\b|ecdsa|merkle|isvalidsignature|permit|eip712|ecrecover|_verifycallresult|verifycallresult|"
                       r"verifyingcontract|onlyverifier", re.I)


def verifier_calls(p):
    s, raw, fns, _ = sol_model(p)
    res = []
    for m in VCALL_RE.finditer(s):
        full, name = m.group(1), m.group(2)
        if not VNAME_RE.search(name) or NOT_PROOF.search(full):
            continue
        if name[0].isupper() and "." not in full:  # type cast like IVerifier(addr) or contract type
            continue
        pre = s[max(0, m.start() - 12):m.start()]
        if re.search(r"function\s*$|event\s*$|error\s*$|modifier\s*$|emit\s*$|revert\s*$", pre):
            continue
        po = m.end() - 1
        pc = match_close(s, po)
        args = s[po + 1:pc] if pc > 0 else ""
        if NOT_PROOF.search(args) and not re.search(r"proof|seal|journal|public", args, re.I):
            continue
        enc = next((f for f in fns if f.bstart <= m.start() <= f.end), None)
        res.append({"file": p, "line": lineno(s, m.start()), "call": squash(full, 120), "name": name,
                    "args": squash(raw[po + 1:pc] if pc > 0 else "", 300), "fn": enc})
    return res


EFFECTS = [
    ("transfer", re.compile(r"\.\s*(safeTransfer|safeTransferFrom|transfer|transferFrom|send|sendValue|safeTransferETH|forceSafeTransferETH)\s*\(|\.call\s*\{\s*value|\bpayable\s*\([^)]*\)\s*\.\s*(transfer|send|call)")),
    ("mint/burn", re.compile(r"\b_?(safe)?(mint|burn)\w*\s*\(", re.I)),
    ("spent/replay", re.compile(r"\b\w*(nullif|spent|used|consumed|claimed|processed|executed|redeemed|seen)\w*\s*\[[^\]]*\]\s*=(?!=)", re.I)),
    ("delete", re.compile(r"\bdelete\s+[\w.\[\]]+")),
    ("push", re.compile(r"\b[\w.\[\]]+\s*\.\s*push\s*\(")),
    ("storage-write", re.compile(r"(?m)^[ \t]*(?!(?:uint|int|bytes|bool|address|string|mapping|memory|storage|calldata|return|require|emit|if|for|while)\b)[A-Za-z_][\w.]*(\s*\[[^\]]*\])+(\s*\.\s*\w+)*\s*([+\-*/|&]?=)(?!=)")),
    ("state-assign", re.compile(r"(?m)^[ \t]*(?!(?:uint\d*|int\d*|bytes\d*|bool|address|string|var|return|require|emit|if|for|while|unchecked|assembly|let|else)\b)(?:[A-Z_][A-Z0-9_]*|[a-z_]\w*|s_\w+|_\w+)(\s*\.\s*\w+)*\s*([+\-]?=)(?!=)")),
    ("external-call", re.compile(r"\b[A-Za-z_]\w*\s*\(\s*[\w.\[\]]+\s*\)\s*\.\s*(execute|execTransaction\w*|call|deposit|withdraw|swap\w*|exchange\w*|claim\w*|register\w*|finalize\w*)\s*\(")),
]
CALLER = re.compile(r"\bmsg\.sender\b|\bmsg\.value\b|\btx\.origin\b|_msgSender\(\)|\bblock\.chainid\b")


def effects_in(fn, raw_lines):
    out = []
    body = fn.body
    base = lineno(sol_model(fn.file)[0], fn.bstart)
    locals_ = set(re.findall(r"\b(?:uint\d*|int\d*|bytes\d*|bool|address|string|[A-Z]\w*)(?:\[\d*\])*\s+(?:memory\s+|calldata\s+)?([a-z_]\w*)\s*[=;]", body))
    locals_ |= set(re.findall(r"\b(?:uint\d*|int\d*|bytes\d*|bool|address|string|[A-Z]\w*)(?:\[\d*\])*\s+(?:memory|calldata)\s+([a-z_]\w*)", fn.params))
    locals_ -= set(re.findall(r"\bstorage\s+([A-Za-z_]\w*)", body + " " + fn.params))
    params = set(re.findall(r"\b([a-z_]\w*)\s*(?:,|$)", fn.params)) - set(re.findall(r"\bstorage\s+([A-Za-z_]\w*)", fn.params))
    for tag, rx in EFFECTS:
        for m in rx.finditer(body):
            ln = base + body.count("\n", 0, m.start())
            if tag in ("state-assign", "storage-write", "push", "delete"):
                lm = re.match(r"\s*(?:delete\s+)?([A-Za-z_]\w*)", m.group(0))
                lhs = lm.group(1) if lm else ""
                if lhs in locals_ or lhs in params:
                    continue
            text = raw_lines[ln - 1].strip() if ln - 1 < len(raw_lines) else ""
            if not text:
                continue
            out.append((ln, tag, squash(text, 160)))
    seen, res = set(), []
    for ln, tag, t in sorted(out):
        if ln in seen:
            continue
        seen.add(ln); res.append((ln, tag, t))
    return res


def caller_uses(fn):
    return sorted(set(m.group(0) for m in CALLER.finditer(fn.body)))


def is_external(fn):
    h = fn.header
    return bool(re.search(r"\b(external|public)\b", h)) and not re.search(r"\b(view|pure)\b", h)


def callers_of(name, fns):
    rx = re.compile(r"(?<![\w.])" + re.escape(name) + r"\s*\(|\bthis\s*\.\s*" + re.escape(name) + r"\s*\(")
    return [f for f in fns if f.name != name and rx.search(f.body)]


# ---------------------------------------------------------------- commands
def cmd_files():
    stats, rel = {}, []
    for p in walk(SRC_EXT | {".toml"}):
        ext = os.path.splitext(p)[1]
        k = kind(p)
        stats.setdefault(ext, {"src": 0, "lib": 0, "test": 0})[k] += 1
    emit("## Source files by extension (src / lib / test):")
    for ext, d in sorted(stats.items(), key=lambda x: -sum(x[1].values())):
        emit(f"  {ext:8} {d['src']:5} / {d['lib']:5} / {d['test']:5}")
    score = []
    for p in walk({".sol", ".circom", ".nr", ".rs", ".go"}):
        if kind(p) != "src":
            continue
        t = read(p)
        sc = 0
        sc += 6 * len(re.findall(r"verifyProof|verifyTx|\.verify\s*\(|ISP1Verifier|IRiscZeroVerifier|IVerifier|Groth16|Plonk|ecPairing|0x08\b|imageId|programVKey|vkey", t))
        sc += 3 * len(re.findall(r"nullifier|publicValues|publicInputs|pubSignals|journal|commit_slice|io::commit|env::commit|component main|\bpub\b\s+\w+\s*:", t))
        sc += 1 * len(re.findall(r"msg\.sender|safeTransfer|_mint\(|\.transfer\(", t))
        if sc:
            score.append((sc, p))
    score.sort(key=lambda x: (-x[0], x[1]))
    emit("\n## Most proof-relevant non-test, non-lib files (score = keyword density):")
    for sc, p in score[:40]:
        emit(f"  {sc:5}  {p}")


def cmd_verifiers(only_src=True, brief=False):
    emit("## Proof-verification call sites (name contains verif/validate*proof/prove; signature & merkle checks filtered):")
    n = 0
    for p in sol_files():
        if only_src and kind(p) != "src":
            continue
        for c in verifier_calls(p):
            f = c["fn"]
            where = f"{f.contract}.{f.name}" if f else "?"
            vis = ("ext" if f and is_external(f) else "int") if f else "?"
            emit(f"- {p}:{c['line']}  in {where} [{vis}]  {c['call']}({c['args']})")
            n += 1
    if not n:
        emit("  (none in Solidity src; see `publics` for zkVM/Rust consumers, or `grep verify`)")


_gidx = None


def global_index():
    global _gidx
    if _gidx is None:
        _gidx = {}
        for q in sol_files():
            if kind(q) != "src":
                continue
            for g in sol_model(q)[2]:
                if g.ctype != "interface" and not g.name.startswith(("constructor", "fallback", "receive")):
                    _gidx.setdefault(g.name, []).append(g)
    return _gidx


def is_verifier_impl(p):
    return bool(re.search(r"staticcall\s*\([^;\n]*?,\s*(0x0?8|8|0x0?5|PRECOMPILE\w*)\s*,|\bpairing\s*\(|Pairing\.pairing|ecPairing|"
                          r"function\s+verifyingKey\s*\(|PRECOMPILE_VERIFY", read(p)))


def entries(only_src=True):
    """External functions that (transitively, up to 3 hops inside the same file) reach a verifier call."""
    res = []
    for p in sol_files():
        if only_src and kind(p) != "src":
            continue
        if is_verifier_impl(p):
            continue
        calls = verifier_calls(p)
        if not calls:
            continue
        s, raw, fns, _ = sol_model(p)
        vfns = {}
        for c in calls:
            if c["fn"]:
                vfns.setdefault(id(c["fn"]), (c["fn"], []))[1].append(c)
        reach = {id(f): (f, [f.name]) for f, _ in vfns.values()}
        frontier = list(reach.values())
        for _ in range(3):
            nxt = []
            for f, path in frontier:
                for g in callers_of(f.name, fns):
                    if id(g) not in reach:
                        reach[id(g)] = (g, [g.name] + path)
                        nxt.append(reach[id(g)])
            frontier = nxt
        lines = raw.splitlines()
        for f, path in reach.values():
            if f.ctype in ("interface",) or f.name.startswith("modifier"):
                continue
            if not is_external(f) and callers_of(f.name, fns):
                continue  # only report roots
            chain_fns = [x for x, _ in reach.values() if x.name in path]
            names = {x.name for x in chain_fns}
            gidx = global_index()
            for _ in range(2):
                for x in list(chain_fns):
                    for cm in re.finditer(r"(?<![\w.])(_?[a-z]\w*)\s*\(", x.body):
                        nm = cm.group(1)
                        if nm in names or nm not in gidx:
                            continue
                        cands = [g for g in gidx[nm] if g.file == p] or gidx[nm]
                        if len(cands) > 3:
                            continue
                        for g in cands:
                            chain_fns.append(g)
                        names.add(nm)
            eff, cu = [], set()
            for x in chain_fns:
                xl = lines if x.file == p else read(x.file).splitlines()
                eff += [((x.name if x.file == p else f"{x.name}@{x.file}"),) + e for e in effects_in(x, xl)]
                cu |= set(caller_uses(x))
            vc = [c for c in calls if c["fn"] and c["fn"].name in path]
            res.append((p, f, path + [x.name for x in chain_fns if x.name not in path], vc, eff, sorted(cu)))
    return res


def cmd_entries(limit_effects=25):
    emit("## Entry points reaching a proof verification (caller-chosen inputs = every parameter, msg.sender, msg.value):")
    ents = entries()
    if not ents:
        emit("  (no Solidity entry points found reaching a verifier call)")
    for p, f, path, vc, eff, cu in ents:
        emit(f"\n### {p}:{f.line}-{f.endline}  {f.contract}.{f.name}  [{'external/public' if is_external(f) else 'internal'}]")
        emit(f"  header: {f.header}")
        emit(f"  functions on path / called: {', '.join(path)}")
        for c in vc:
            emit(f"  VERIFY {p}:{c['line']}  {c['call']}({c['args']})")
        if cu:
            emit(f"  caller-controlled context used: {', '.join(cu)}")
        for fn_name, ln, tag, t in eff[:limit_effects]:
            emit(f"  effect[{tag}] line {ln} in {fn_name}: {t}")
        if len(eff) > limit_effects:
            emit(f"  ... {len(eff) - limit_effects} more effects (use `effects {p}`)")


def cmd_effects(target=None):
    files = [target] if target else [p for p in sol_files() if kind(p) == "src"]
    for p in files:
        s, raw, fns, _ = sol_model(p)
        lines = raw.splitlines()
        for f in fns:
            if not is_external(f) and not target:
                continue
            eff = effects_in(f, lines)
            if not eff:
                continue
            emit(f"\n### {p}:{f.line} {f.contract}.{f.name}({squash(f.params, 120)})")
            cu = caller_uses(f)
            if cu:
                emit(f"  caller-controlled: {', '.join(cu)}")
            for ln, tag, t in eff[:30]:
                emit(f"  [{tag}] {ln}: {t}")


def cmd_publics():
    emit("## Circuit / guest public outputs")
    # Circom
    mains = []
    templates = {}
    circom = [p for p in walk({".circom"})]
    for p in circom:
        t = strip_comments(read(p))
        for m in re.finditer(r"\btemplate\s+(\w+)\s*\(([^)]*)\)\s*\{", t):
            e = match_close(t, m.end() - 1, "{", "}")
            templates.setdefault(m.group(1), (p, lineno(t, m.start()), t[m.end():e]))
        for m in re.finditer(r"component\s+main\s*(\{\s*public\s*\[([^\]]*)\]\s*\})?\s*=\s*(\w+)\s*\(([^;]*)\)\s*;", t):
            mains.append((p, lineno(t, m.start()), m.group(2) or "", m.group(3), squash(m.group(4), 80)))
    if circom:
        emit(f"\n### Circom ({len(circom)} files, {len(mains)} main components)")
        emit("  snarkjs public signal order = [outputs in declaration order] + [public inputs in declaration order]")
    for p, ln, pubs, tname, targs in mains[:40]:
        pubset = [x.strip() for x in pubs.split(",") if x.strip()]
        emit(f"- {p}:{ln}  main = {tname}({targs})  public inputs listed: [{', '.join(pubset)}]")
        if tname in templates:
            tp, tl, body = templates[tname]
            outs = re.findall(r"signal\s+output\s+(\w+)(\s*\[[^\]]*\])*", body)
            ins = re.findall(r"signal\s+input\s+(\w+)(\s*\[[^\]]*\])*", body)
            emit(f"    template {tname} @ {tp}:{tl}")
            emit(f"    outputs (public): {', '.join(a + b for a, b in outs) or '-'}")
            emit(f"    public inputs (decl order): {', '.join(a + b for a, b in ins if a in pubset) or '-'}")
            priv = [a + b for a, b in ins if a not in pubset]
            emit(f"    private inputs: {', '.join(priv[:30]) or '-'}{' …' if len(priv) > 30 else ''}")
    # Noir
    noir = [p for p in walk({".nr"})]
    if noir:
        emit(f"\n### Noir ({len(noir)} files)")
    for p in noir:
        t = strip_comments(read(p))
        for m in re.finditer(r"\bfn\s+main\s*\(", t):
            pc = match_close(t, m.end() - 1)
            params = t[m.end():pc]
            pubs = re.findall(r"(\w+)\s*:\s*pub\s+([^,]+)", params)
            ret = re.match(r"\s*->\s*pub\s+([^{]+)", t[pc + 1:pc + 200])
            parts, depth, cur = [], 0, ""
            for ch in params:
                if ch in "<([{": depth += 1
                if ch in ">)]}": depth -= 1
                if ch == "," and depth == 0:
                    parts.append(cur); cur = ""
                else:
                    cur += ch
            parts.append(cur)
            pubs = [re.match(r"\s*(\w+)\s*:\s*pub\s+(.+)", x, re.S).groups() for x in parts if re.match(r"\s*\w+\s*:\s*pub\s", x)]
            priv = [x.split(":")[0].strip() for x in parts if ":" in x and not re.match(r"\s*\w+\s*:\s*pub\s", x)]
            emit(f"- {p}:{lineno(t, m.start())} main: pub params [{', '.join(a + ': ' + squash(b, 40) for a, b in pubs)}]"
                 + (f" returns pub {squash(ret.group(1), 60)}" if ret else "") + f"; private: [{', '.join(priv)}]")
    # gnark / halo2
    for p in walk({".go"}):
        t = read(p)
        if ',public"' not in t:
            continue
        hits = [m.group(1) for l in t.splitlines() if ',public"' in l
                for m in [re.match(r"[ \t]*(\w+)[ \t]+[\w.\[\]*]+[ \t]+`gnark:\"[^\"`]*,public\"`", l)] if m]
        if hits:
            emit(f"- gnark {p}: public fields {', '.join(hits)}")
    # Rust zkVM guests and halo2
    rs = [p for p in walk({".rs"})]
    commit_rx = re.compile(r"\b(sp1_zkvm::io::commit\w*|io::commit\w*|env::commit\w*|commit_slice|commit_public\w*|"
                           r"set_public_values|journal\.write|\.commit\s*\(|constrain_instance|expose_public|public_values\.write)\b\s*[(<:]")
    guests = []
    for p in rs:
        t = read(p)
        if not commit_rx.search(t):
            continue
        g = bool(re.search(r"entrypoint!|guest::entry!|#!\[no_main\]|risc0_zkvm::guest|sp1_zkvm", t))
        guests.append((0 if g else 1, kind(p) != "src", p, g))
    guests.sort()
    if guests:
        emit(f"\n### Rust public-output sites ({len(guests)} files; zkVM guests first)")
    for _, _, p, g in guests[:30]:
        t = read(p)
        lines = t.splitlines()
        emit(f"- {p}{'  [zkVM guest]' if g else ''}")
        shown = 0
        for i, l in enumerate(lines):
            if commit_rx.search(l) and shown < 12:
                emit(f"    {i + 1}: {squash(l, 180)}")
                shown += 1
    # sol! / ABI public value structs in Rust
    for p in rs:
        t = read(p)
        for m in re.finditer(r"sol!\s*\{", t):
            e = match_close(t, m.end() - 1, "{", "}")
            for sm in re.finditer(r"struct\s+(\w+)\s*\{([^}]*)\}", t[m.end():e]):
                emit(f"- sol! struct {sm.group(1)} @ {p}:{lineno(t, m.start())}: {squash(sm.group(2), 300)}")


def cmd_decode():
    emit("## Consumer-side public input decoding / construction (Solidity src)")
    rx = re.compile(r"abi\.decode\s*\(\s*([\w.\[\]]+)|\b(\w*(?:input|Input|signal|Signal|public|Public|pub)\w*)\s*\[\s*(\d+|\w+)\s*\]\s*=(?!=)|"
                    r"\bsha256\s*\(|\bkeccak256\s*\(\s*abi\.encode\w*\s*\(\s*\w*(?:public|journal|input)", re.I)
    for p in sol_files():
        if kind(p) != "src":
            continue
        s, raw, fns, _ = sol_model(p)
        lines = raw.splitlines()
        hits = []
        for m in rx.finditer(s):
            ln = lineno(s, m.start())
            hits.append(ln)
        if not hits:
            continue
        # only files that also verify proofs or are referenced as public-input structs
        if not verifier_calls(p) and not re.search(r"publicValues|publicInputs|journal|pubSignals|PublicValues", raw):
            continue
        emit(f"\n### {p}")
        for ln in sorted(set(hits))[:40]:
            emit(f"  {ln}: {squash(lines[ln - 1], 200)}")


def cmd_pins():
    emit("## Verifier / verification-key / program-ID pins (Solidity src)")
    rx = re.compile(r"\b(\w*(?:verifier|Verifier|vkey|vKey|VKey|vk\b|VK\b|verificationKey|programV?Key|program_vkey|imageId|ImageId|IMAGE_ID|"
                    r"programId|ProgramId|PROGRAM|circuitId|verifierRegistry|guestId|\w*Digest\b))\w*")
    for p in sol_files():
        if kind(p) != "src":
            continue
        s, raw, fns, _ = sol_model(p)
        lines = raw.splitlines()
        rows = []
        for i, l in enumerate(s.splitlines()):
            if not rx.search(l):
                continue
            if re.search(r"\b(immutable|constant)\b|^\s*(address|bytes32|uint256|I\w+)\s+(public\s+|internal\s+|private\s+)?\w+\s*[;=]|"
                         r"^\s*\w+\s*=(?!=)|\bfunction\s+set\w*|mapping\s*\(", l):
                rows.append(i + 1)
        if rows:
            emit(f"\n### {p}")
            for ln in rows[:30]:
                emit(f"  {ln}: {squash(lines[ln - 1], 200)}")


def cmd_replay():
    emit("## Replay protection (nullifier / spent / used keys) in Solidity src")
    key_rx = re.compile(r"\b(\w*(?:nullif|spent|used|consumed|claimed|processed|executed|redeemed|seen|nonce)\w*)\s*\[", re.I)
    field_rx = re.compile(r"SNARK_SCALAR_FIELD|SCALAR_FIELD|FIELD_SIZE|FIELD_MODULUS|PRIME_Q|\bR_MOD\b|\bQ\b\s*=|"
                          r"21888242871839275222246405745257275088548364400416034343698204186575808495617|"
                          r"0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001")
    for p in sol_files():
        if kind(p) != "src":
            continue
        s, raw, fns, _ = sol_model(p)
        lines = raw.splitlines()
        decl = re.findall(r"mapping\s*\(\s*(\w+)\s*=>\s*bool\s*\)\s*(?:public\s+|internal\s+|private\s+)?(\w+)", s)
        hits = [(lineno(s, m.start()), m.group(1)) for m in key_rx.finditer(s)]
        fhits = [lineno(s, m.start()) for m in field_rx.finditer(s)]
        if not hits and not decl:
            continue
        emit(f"\n### {p}")
        for kt, name in decl:
            emit(f"  mapping({kt} => bool) {name}")
        for ln, name in hits[:25]:
            l = lines[ln - 1]
            role = "WRITE" if re.search(r"\]\s*=(?!=)", l) else ("CHECK" if re.search(r"require|if\s*\(|revert|!", l) else "use")
            emit(f"  {role:5} {ln}: {squash(l, 180)}")
        emit(f"  field-modulus range checks in file: {'lines ' + ', '.join(map(str, fhits[:10])) if fhits else 'NONE'}")


def cmd_p4():
    emit("## Verifier implementations (pairing / precompile use) in Solidity (src + lib)")
    for p in sol_files():
        t = read(p)
        if not re.search(r"staticcall\s*\([^;\n]*?,\s*(0x0?8|8)\s*,|ecPairing|\bpairing\s*\(|Pairing\.|PRECOMPILE_VERIFY|verifyProof\s*\(\s*uint", t):
            continue
        s, raw, fns, _ = sol_model(p)
        lines = raw.splitlines()
        emit(f"\n### {p}  [{kind(p)}]")
        for f in fns:
            if re.search(r"verif", f.name, re.I):
                emit(f"  fn {f.name} @ {f.line}-{f.endline}: {squash(f.header, 160)}")
        for i, l in enumerate(lines):
            if re.search(r"staticcall|success|return\s+(true|false)|require\s*\(.*(<|>=)\s*\w*(FIELD|Q|R|PRIME|MOD)|"
                         r"input\[\w+\]\s*<|checkField|SNARK_SCALAR_FIELD|revert\s+\w+Field|gamma|delta", l):
                emit(f"  {i + 1}: {squash(l, 170)}")


# ---------------------------------------------------------------- multi-language definitions (cross-file)
DEF_RX = {
    ".rs": re.compile(r"\bfn\s+([A-Za-z_]\w*)\s*(?:<[^{;]*?>)?\s*\(|\b(?:struct|enum|trait)\s+([A-Za-z_]\w*)\b|"
                      r"\bimpl(?:\s*<[^{]*?>)?\s+(?:[\w:]+\s+for\s+)?([A-Za-z_]\w*)"),
    ".nr": re.compile(r"\bfn\s+([A-Za-z_]\w*)\s*(?:<[^{;]*?>)?\s*\(|\bstruct\s+([A-Za-z_]\w*)\b|\bimpl(?:<[^{]*?>)?\s+([A-Za-z_]\w*)"),
    ".circom": re.compile(r"\b(?:template|function)\s+([A-Za-z_]\w*)\s*\("),
    ".go": re.compile(r"\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*\(|\btype\s+([A-Za-z_]\w*)\s+(?:struct|interface)\b"),
    ".ts": re.compile(r"\bfunction\s+([A-Za-z_]\w*)\s*[<(]|^[ \t]*(?:public\s+|private\s+|protected\s+|static\s+|async\s+)*([A-Za-z_]\w*)\s*\([^;{]*\)\s*(?::\s*[^{;=]+)?\{|\bclass\s+([A-Za-z_]\w*)", re.M),
    ".py": re.compile(r"^[ \t]*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(|^[ \t]*class\s+([A-Za-z_]\w*)", re.M),
    ".sol": re.compile(r"\b(?:function|modifier)\s+([A-Za-z_]\w*)\s*\(|\b(?:contract|library|interface|struct|enum)\s+([A-Za-z_]\w*)\b"),
}
DEF_RX[".js"] = DEF_RX[".ts"]
KW = {"if", "for", "while", "match", "return", "switch", "catch", "require", "assert", "assert_eq", "revert", "emit",
      "keccak256", "abi", "sha256", "new", "function", "fn", "Some", "Ok", "Err", "None", "vec", "format", "println",
      "panic", "unwrap", "expect", "into", "clone", "len", "push", "map", "iter", "to_vec", "as_ref", "from", "Self",
      "super", "type", "uint256", "address", "bytes32", "bytes", "uint", "int", "bool", "string", "log", "assert_ne",
      "debug_assert", "todo", "unimplemented", "unreachable", "else", "loop", "let", "mut", "await", "typeof", "constructor"}
_defs = {}


def defs_in(p):
    """[(name, kind_word, start, body_start, body_end, line)] for one file (body_end = -1 when no body)."""
    if p in _defs:
        return _defs[p]
    ext = os.path.splitext(p)[1]
    rx = DEF_RX.get(ext)
    res = []
    if rx is not None:
        raw = read(p)
        s = strip_comments(raw, char_lits=(ext in (".sol", ".ts", ".js", ".circom")))
        for m in rx.finditer(s):
            name = next((g for g in m.groups() if g), None)
            if not name or name in KW:
                continue
            kw = re.match(r"\s*(\w+)", m.group(0)).group(1)
            b, e = -1, -1
            if ext == ".py":
                ln0 = lineno(s, m.start())
                lines = s.splitlines()
                ind = len(lines[ln0 - 1]) - len(lines[ln0 - 1].lstrip())
                k = ln0
                while k < len(lines) and (not lines[k].strip() or len(lines[k]) - len(lines[k].lstrip()) > ind):
                    k += 1
                b = m.start()
                e = len("\n".join(lines[:k]))
            else:
                k = m.end() - 1 if m.group(0).endswith("(") else m.end()
                if s[k:k + 1] == "(":
                    pc = match_close(s, k)
                    k = pc + 1 if pc > 0 else k
                depth = 0
                while k < len(s) and (s[k] not in "{;" or depth):
                    if s[k] in "(<[":
                        depth += 1
                    elif s[k] in ")]" or (s[k] == ">" and s[k - 1] != "-" and s[k - 1] != "="):
                        depth = max(0, depth - 1)
                    k += 1
                    if k - m.end() > 600:
                        break
                if k < len(s) and s[k] == "{":
                    ee = match_close(s, k, "{", "}")
                    if ee > 0:
                        b, e = k, ee
            res.append((name, kw, m.start(), b, e, lineno(s, m.start())))
    _defs[p] = res
    return res


def all_src_files():
    return list(walk(set(DEF_RX)))


def find_defs(name):
    out = []
    for p in all_src_files():
        if name not in read(p):
            continue
        for d in defs_in(p):
            if d[0] == name:
                out.append((p, d))
    out.sort(key=lambda x: ({"src": 0, "lib": 1, "test": 2}[kind(x[0])], x[0]))
    return out


def enclosing(p, pos):
    best = None
    for d in defs_in(p):
        if d[3] >= 0 and d[2] <= pos <= d[4] and d[1] not in ("contract", "library", "interface", "impl", "class", "trait"):
            if best is None or d[2] > best[2]:
                best = d
    return best


def cmd_def(name):
    ds = find_defs(name)
    if not ds:
        emit(f"no definition of {name} found (try `grep`)")
    for p, d in ds[:40]:
        raw = read(p).splitlines()
        end = lineno(read(p), d[4]) if d[4] > 0 else d[5]
        emit(f"{p}:{d[5]}-{end}  [{kind(p)}] {d[1]} {name}: {squash(raw[d[5] - 1], 160)}")
    if len(ds) > 40:
        emit(f"... {len(ds) - 40} more")


def cmd_callees(path, name):
    ds = [d for d in defs_in(path) if d[0] == name and d[3] >= 0]
    if not ds:
        emit(f"no function {name} with a body in {path}"); return
    raw = read(path)
    s = strip_comments(raw, char_lits=path.endswith((".sol", ".ts", ".js", ".circom")))
    for d in ds:
        body = s[d[3]:d[4] + 1]
        emit(f"### callees of {path}:{d[5]} {name}")
        seen = set()
        for m in re.finditer(r"(?<![\w])((?:[\w]+\s*(?:::|\.)\s*)*)([A-Za-z_]\w*)\s*(?:::<[^>]*>)?\s*(?=\()", body):
            nm = m.group(2)
            if nm in KW or nm in seen or (nm == name and not m.group(1)):
                continue
            seen.add(nm)
            cands = find_defs(nm)
            qual = [q for q in re.split(r"\s*(?:::|\.)\s*", m.group(1)) if q and q not in ("self", "Self", "super", "crate", "this")]
            if qual:  # prefer definitions whose path or container mentions the qualifier (module/crate/contract)
                qn = qual[-1].lower().replace("-", "_")
                cands.sort(key=lambda c: 0 if qn in c[0].lower().replace("-", "_") or qn in read(c[0])[:0] else 1)
            ln = lineno(s, d[3] + m.start())
            if not cands:
                continue
            locs = ", ".join(f"{p}:{x[5]}[{kind(p)}]" for p, x in cands[:3]) + (f" (+{len(cands) - 3})" if len(cands) > 3 else "")
            emit(f"  line {ln}: {nm} -> {locs}")
        if not seen:
            emit("  (no calls)")


def cmd_callers(name):
    rx = re.compile(r"(?<![\w])" + re.escape(name) + r"\s*(?:::<[^>]*>)?\s*\(")
    n = 0
    for p in all_src_files():
        raw = read(p)
        if name not in raw:
            continue
        s = strip_comments(raw, char_lits=p.endswith((".sol", ".ts", ".js", ".circom")))
        dstarts = {d[2] for d in defs_in(p)}
        for m in rx.finditer(s):
            pre = s[max(0, m.start() - 40):m.start()]
            if re.search(r"\b(fn|function|func|template|def|modifier)\s+$", pre):
                continue
            enc = enclosing(p, m.start())
            ln = lineno(s, m.start())
            emit(f"{p}:{ln} [{kind(p)}] in {enc[0] if enc else '?'}: {squash(raw.splitlines()[ln - 1], 150)}")
            n += 1
            if n >= 120:
                emit("... (120 hits cap)"); return
    if not n:
        emit(f"no call sites of {name}")


def statements():
    """Statement producers: Circom mains, Noir mains, zkVM guests / public-output sites, gnark public circuits."""
    out = []
    TESTISH = re.compile(r"(^|/)(tests?|testing|dev)\.rs$|_tests?\.rs$|test_?util\w*\.rs$|(^|/)(tests?|testdata|mock)/")
    for p in walk({".circom"}):
        if kind(p) == "test":
            continue
        t = strip_comments(read(p))
        for m in re.finditer(r"component\s+main\s*(?:\{[^}]*\})?\s*=\s*(\w+)", t):
            out.append({"kind": "circom-main", "file": p, "name": m.group(1), "line": lineno(t, m.start())})
    for p in walk({".nr"}):
        if kind(p) == "test":
            continue
        t = strip_comments(read(p), char_lits=False)
        for m in re.finditer(r"\bfn\s+main\s*\(", t):
            out.append({"kind": "noir-main", "file": p, "name": "main", "line": lineno(t, m.start())})
    commit_rx = re.compile(r"\b(sp1_zkvm::io::commit\w*|io::commit\w*|env::commit\w*|commit_slice|commit_public\w*|"
                           r"journal\.write|set_public_values)\b")
    for p in walk({".rs"}):
        if kind(p) == "test":
            continue
        t = read(p)
        if commit_rx.search(t):
            g = bool(re.search(r"entrypoint!|guest::entry!|#!\[no_main\]|risc0_zkvm::guest|sp1_zkvm::entrypoint", t))
            m = commit_rx.search(t)
            out.append({"kind": "zkvm-guest" if g else "rust-public-output", "file": p, "name": "main" if g else "?",
                        "line": lineno(t, m.start())})
    for p in walk({".go"}):
        if kind(p) == "test":
            continue
        t = read(p)
        dm = re.search(r"func\s*\(\s*\w+\s+\*?(\w+)\s*\)\s*Define\s*\(\s*\w+\s+frontend\.API", t)
        if dm:
            out.append({"kind": "gnark-circuit", "file": p, "name": dm.group(1) + ".Define", "line": lineno(t, dm.start())})
        elif ',public"' in t:
            out.append({"kind": "gnark-circuit", "file": p, "name": "Define", "line": 1})
    # halo2 circuits: `impl ... Circuit<F> for X` with a synthesize, instance columns, constrain_instance
    for p in walk({".rs"}):
        if kind(p) == "test" or TESTISH.search(p):
            continue
        t = strip_comments(read(p), char_lits=False)
        if not re.search(r"\bconstrain_instance\b|\binstance_column\b|\bColumn<Instance>|\bimpl\s*(?:<[^{]*>)?\s*(?:Sub)?Circuit<", t):
            continue
        ci = len(re.findall(r"\bconstrain_instance\b", t))
        m = re.search(r"\bimpl\s*(?:<[^{]*?>)?\s*(?:halo2_proofs::plonk::|plonk::)?(?:Sub)?Circuit<[^>]*>\s*for\s+(\w+)", t)
        if m and re.match(r"(Test|Mock|My|Dummy|Example|Bad|Fake)\w*|\w*(Tester|TestCircuit)$", m.group(1)):
            continue
        rel = len(re.findall(r"\binstance\b|public_input|pi_hash|public_data|PublicData", t))
        if m:
            out.append({"kind": "halo2-circuit", "file": p, "name": m.group(1), "line": lineno(t, m.start()), "ci": ci * 1000 + min(rel, 999)})
        elif ci:
            mm = re.search(r"\bconstrain_instance\b", t)
            out.append({"kind": "halo2-instance", "file": p, "name": "constrain_instance", "line": lineno(t, mm.start()), "ci": ci * 1000})
    rank = {"zkvm-guest": 0, "circom-main": 1, "noir-main": 1, "gnark-circuit": 1, "halo2-circuit": 1, "halo2-instance": 2,
            "rust-public-output": 2}
    cfiles = {x["file"] for x in out if x["kind"] == "halo2-circuit"}
    out = [x for x in out if not (x["kind"] == "halo2-instance" and x["file"] in cfiles)]
    out.sort(key=lambda x: (rank[x["kind"]], -x.get("ci", 0), x["file"]))
    for x in out:
        x.pop("ci", None)
    return out


RUST_VERIFY_RE = re.compile(r"\b(?:verify_proof|create_proof|verify_snark|verify_groth16|verify_plonk|"
                            r"receipt\s*\.\s*verify|\w*verifier\w*\s*\.\s*verify\w*|\bverify_with_\w+|"
                            r"\.verify_journal|verify_aggregation\w*|verify_evm_proof\w*)\s*\(")
SOL_RAW_VERIFY_RE = re.compile(r"\bstaticcall\s*\(|\.staticcall\s*\(|\.call\s*\(|\bdelegatecall\s*\(")
PROOFISH = re.compile(r"proof|seal|journal|instances|publicinputs|pubsignals|calldataload", re.I)


def extra_entries():
    """Entry points the Solidity verifier-call detector misses: Rust host/consumer code that calls a verifier or prover
    (halo2 verify_proof/create_proof, zkVM receipt verification), and Solidity functions that reach a verifier through
    a raw low-level call, assembly staticcall, wrapper or interface with proof-like arguments."""
    res, seen = [], set()
    have = set()
    try:
        for p, f, path, vc, eff, cu in entries():
            have.add((p, f.name))
    except Exception:
        pass
    for p in walk({".rs", ".go"}):
        if kind(p) != "src" or re.search(r"(^|/)(tests?|testing)\.rs$|_tests?\.rs$|(^|/)(tests?|testdata|mock)/", p):
            continue
        t = strip_comments(read(p), char_lits=False)
        for m in RUST_VERIFY_RE.finditer(t):
            enc = None
            for d in defs_in(p):
                if d[1] in ("fn", "func") and d[2] <= m.start() and d[4] > 0 and m.start() <= d[4]:
                    enc = d
            if enc and (re.search(r"#\[(?:tokio::|async_std::)?test\]|#\[cfg\(test\)\]", t[max(0, enc[2] - 160):enc[2]])
                        or enc[0].startswith("test_")):
                continue
            if not enc or (p, enc[0]) in seen:
                continue
            seen.add((p, enc[0]))
            res.append({"file": p, "function": enc[0], "line": enc[5], "effects": 1, "caller_context": ["rust verifier/prover call"]})
    for p in sol_files():
        if kind(p) != "src" or is_verifier_impl(p):
            continue
        s, raw, fns, _ = sol_model(p)
        for f in fns:
            if f.ctype == "interface" or (p, f.name) in have or (p, f.name) in seen:
                continue
            if not is_external(f) and not re.search(r"\bassembly\b", f.body):
                continue
            if not SOL_RAW_VERIFY_RE.search(f.body):
                continue
            if not (PROOFISH.search(f.params) or PROOFISH.search(f.body)):
                continue
            if re.search(r"\bonlyOwner\b|\bonlyRole\b", f.header):
                continue
            seen.add((p, f.name))
            res.append({"file": p, "function": f"{f.contract}.{f.name}", "line": f.line,
                        "effects": max(1, len(effects_in(f, raw.splitlines()))),
                        "caller_context": ["raw/wrapper verifier call"]})
    return res


def cmd_checklist(max_e=24, max_s=16):
    import json as _json
    es = []
    for p, f, path, vc, eff, cu in entries():
        es.append({"file": p, "function": f"{f.contract}.{f.name}", "line": f.line, "effects": len(eff),
                   "caller_context": cu})
    es.sort(key=lambda x: (-min(x["effects"], 10), x["file"], x["line"]))
    try:
        xs = extra_entries()
    except Exception:
        xs = []
    xs.sort(key=lambda x: (-min(x["effects"], 10), x["file"], x["line"]))
    es += xs[:max(0, 8)]
    dropped_e = max(0, len(es) - max_e)
    es = es[:max_e]
    ss = statements()
    dropped_s = max(0, len(ss) - max_s)
    ss = ss[:max_s]
    for i, e in enumerate(es):
        e["id"] = f"E{i + 1}"
    for i, x in enumerate(ss):
        x["id"] = f"S{i + 1}"
    emit(_json.dumps({"entries": es, "statements": ss, "dropped_entries": dropped_e, "dropped_statements": dropped_s}))


def cmd_func(path, name):
    if not path.endswith(".sol"):
        raw = read(path)
        lines = raw.splitlines()
        ds = [d for d in defs_in(path) if d[0] == name]
        if not ds:
            emit(f"no {name} in {path}; definitions: {', '.join(sorted(set(d[0] for d in defs_in(path))))[:3000]}")
        for d in ds:
            end = lineno(raw, d[4]) if d[4] > 0 else min(len(lines), d[5] + 40)
            emit(f"### {path}:{d[5]}-{end} {d[1]} {name}")
            for i in range(d[5] - 1, min(end, len(lines), d[5] + 400)):
                emit(f"{i + 1:5}  {lines[i]}")
        return
    s, raw, fns, _ = sol_model(path)
    lines = raw.splitlines()
    found = [f for f in fns if f.name == name]
    if not found:
        emit(f"no function {name} in {path}; functions: {', '.join(sorted(set(f.name for f in fns)))}")
    for f in found:
        emit(f"### {path}:{f.line}-{f.endline} {f.contract}.{f.name}")
        for i in range(f.line - 1, min(f.endline, len(lines))):
            emit(f"{i + 1:5}  {lines[i]}")


def cmd_grep(rx, glob=None):
    r = re.compile(rx, re.M)
    n = 0
    for p in walk(SRC_EXT | {".toml", ".json", ".md"}):
        if glob and not fnmatch.fnmatch(p, glob):
            continue
        t = read(p)
        for m in r.finditer(t):
            ln = lineno(t, m.start())
            emit(f"{p}:{ln}: {squash(t.splitlines()[ln - 1] if t.splitlines() else '', 200)}")
            n += 1
            if n >= 200:
                emit("... (200 hits cap)"); return


def cmd_clock():
    st = float(os.environ.get("BINDCHECK_START", "0") or 0)
    if not st:
        emit("clock unavailable"); return
    el = (time.time() - st) / 60
    budget = float(os.environ.get("BINDCHECK_BUDGET_MIN", "15"))
    emit(f"elapsed {el:.1f} min of {budget:.0f} min budget; remaining {budget - el:.1f} min")


def cmd_overview():
    cmd_files()
    emit("")
    cmd_entries(limit_effects=14)
    emit("")
    cmd_publics()
    emit("")
    cmd_replay()


def guard(path):
    """Helpers only read inside the scan root (the current directory)."""
    root = os.path.realpath(".")
    rp = os.path.realpath(path)
    if rp != root and not rp.startswith(root + os.sep):
        print(f"refused: {path} is outside the scan root"); sys.exit(1)
    return os.path.relpath(rp, root)


def main():
    a = sys.argv[1:]
    if len(a) > 1 and a[0] in ("func", "effects", "callees"):
        a[1] = guard(a[1])
    if not a or a[0] in ("-h", "--help", "help"):
        print(__doc__); return
    c = a[0]
    try:
        if c == "overview": cmd_overview()
        elif c == "files": cmd_files()
        elif c == "verifiers": cmd_verifiers(only_src=("--all" not in a))
        elif c == "entries": cmd_entries()
        elif c == "effects": cmd_effects(a[1] if len(a) > 1 else None)
        elif c == "publics": cmd_publics()
        elif c == "decode": cmd_decode()
        elif c == "pins": cmd_pins()
        elif c == "replay": cmd_replay()
        elif c == "p4": cmd_p4()
        elif c == "func": cmd_func(a[1], a[2])
        elif c == "grep": cmd_grep(a[1], a[2] if len(a) > 2 else None)
        elif c == "def": cmd_def(a[1])
        elif c == "callees": cmd_callees(a[1], a[2])
        elif c == "callers": cmd_callers(a[1])
        elif c == "checklist": cmd_checklist()
        elif c == "clock": cmd_clock()
        else:
            print(__doc__); return
    except Exception as e:  # helpers must never crash the scan
        emit(f"[helper error: {type(e).__name__}: {e}]")
    flush()


if __name__ == "__main__":
    main()
