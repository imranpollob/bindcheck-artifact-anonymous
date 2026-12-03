#!/usr/bin/env python3
"""Rebuild the 17-case benchmark snapshots from the public repositories (no third-party code is
shipped with this repository).

    python3 fetch_snapshots.py --out DIR [--only S-3ffea78f,...] [--mirror owner/repo=PATH ...]

For every row of snapshots.csv the script
  1. fetches the pinned commit of the repository (a shallow fetch by commit id, or a full clone when the host does not
     serve it, e.g. for an abbreviated commit id),
  2. exports the tree without version history and without submodules (`git archive`),
  3. removes everything that describes the audit: `.git`, directories named `audit` or `audits`, audit PDFs, and every
     line (or whole section, for a heading) of a Markdown file that mentions an audit, an auditor, an audit firm or an
     audit finding id,
  4. computes the content hash of the result and compares it with the hash in snapshots.csv.
`--mirror owner/repo=PATH` takes the repository from a local clone instead of the network (used for offline checks).
Exit status 0 if every requested snapshot was rebuilt with the expected hash.
"""
import argparse, csv, hashlib, io, os, re, shutil, subprocess, sys, tarfile, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PAT = re.compile(r"\baudit(s|ed|or|ors|ing)?\b|\bzellic\b|trail of bits|\bveridise\b|\bhexens\b|\bzksecurity\b|"
                 r"consensys diligence|\bTOB-\d+|\b[A-Z]{2,5}-VUL-\d+|\bbailsec\b", re.I)
HDR = re.compile(r"^(#+)\s")


def clean(root):
    """Cleaning rules of the benchmark (applied to the exported tree `root`)."""
    log = []
    for dp, dns, fns in os.walk(root):
        for d in list(dns):
            if d == ".git" or d.lower() in ("audits", "audit"):
                p = os.path.join(dp, d)
                shutil.rmtree(p)
                dns.remove(d)
                log.append(f"removed dir {os.path.relpath(p, root)}")
        for f in fns:
            if f.lower().endswith(".pdf") and "audit" in (f + os.path.relpath(dp, root)).lower():
                os.remove(os.path.join(dp, f))
                log.append(f"removed file {os.path.relpath(os.path.join(dp, f), root)}")
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in ("node_modules", ".yarn")]
        for f in fns:
            if not f.lower().endswith(".md"):
                continue
            p = os.path.join(dp, f)
            try:
                lines = open(p, encoding="utf-8").read().split("\n")
            except Exception:
                continue
            out, skip, changed = [], None, False
            for l in lines:
                m = HDR.match(l)
                if skip is not None:
                    if m and len(m.group(1)) <= skip:
                        skip = None
                    else:
                        changed = True
                        continue
                if m and PAT.search(l):
                    skip = len(m.group(1))
                    changed = True
                    continue
                if PAT.search(l):
                    changed = True
                    continue
                out.append(l)
            if changed:
                open(p, "w", encoding="utf-8").write("\n".join(out))
    return log


def dirhash(p):
    h = hashlib.sha256()
    for d, ds, fs in os.walk(p):
        ds.sort()
        for f in sorted(fs):
            fp = os.path.join(d, f)
            if os.path.islink(fp):
                continue
            h.update(os.path.relpath(fp, p).encode())
            h.update(open(fp, "rb").read())
    return h.hexdigest()[:16]


NO_LFS = ["-c", "filter.lfs.smudge=", "-c", "filter.lfs.process=", "-c", "filter.lfs.required=false"]


def git(*a, cwd=None, check=True, lfs=True):
    return subprocess.run(["git", *([] if lfs else NO_LFS), *a], cwd=cwd, check=check, capture_output=True)


def export(repo, commit, dest, mirrors):
    with tempfile.TemporaryDirectory(prefix="bindcheck-fetch-") as tmp:
        url = mirrors.get(repo) or f"https://github.com/{repo}.git"
        git("init", "-q", tmp)
        ok = False
        if len(commit) >= 40:
            ok = git("fetch", "-q", "--depth", "1", url, commit, cwd=tmp, check=False).returncode == 0
        if not ok:
            if git("fetch", "-q", url, "+refs/heads/*:refs/remotes/o/*", "+refs/tags/*:refs/tags/*", "+refs/pull/*/head:refs/remotes/pr/*",
                   cwd=tmp, check=False).returncode != 0:
                git("fetch", "-q", url, cwd=tmp)
            rev = git("rev-parse", commit, cwd=tmp).stdout.decode().strip()
        else:
            rev = "FETCH_HEAD"
        r = git("archive", "--format=tar", rev, cwd=tmp, check=False)
        if r.returncode != 0:  # large-file objects (git-lfs) not downloadable: keep the pointer files, hash will differ
            print("  note: large files could not be downloaded; the snapshot keeps pointer files", file=sys.stderr)
            r = git("archive", "--format=tar", rev, cwd=tmp, lfs=False)
        data = r.stdout
        os.makedirs(dest)
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            t.extractall(dest, filter="data")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--only", default="")
    ap.add_argument("--mirror", action="append", default=[], help="owner/repo=PATH of a local clone")
    a = ap.parse_args()
    mirrors = dict(m.split("=", 1) for m in a.mirror)
    want = set(x for x in a.only.split(",") if x)
    bad = 0
    for r in csv.DictReader(open(os.path.join(HERE, "snapshots.csv"), encoding="utf-8")):
        if want and r["snapshot"] not in want:
            continue
        dest = os.path.join(a.out, r["snapshot"])
        if os.path.exists(dest):
            shutil.rmtree(dest)
        try:
            export(r["repo"], r["commit"], dest, mirrors)
        except Exception as e:
            print(f"{r['snapshot']} FAILED to fetch {r['repo']}@{r['commit'][:10]}: {e}", file=sys.stderr)
            bad += 1
            continue
        clean(dest)
        h = dirhash(dest)
        ok = h == r["hash"]
        bad += not ok
        print(f"{r['snapshot']} {'OK' if ok else 'HASH MISMATCH ' + h} {r['repo']}@{r['commit'][:10]}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
