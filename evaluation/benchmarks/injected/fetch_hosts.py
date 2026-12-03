#!/usr/bin/env python3
"""Fetch the three host repositories of the injected set at their pinned commits (hosts.csv).

    python3 fetch_hosts.py --out DIR
"""
import argparse, csv, os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    for r in csv.DictReader(open(os.path.join(HERE, "hosts.csv"), encoding="utf-8")):
        dest = os.path.join(a.out, r["host"])
        if os.path.exists(dest):
            print(f"{dest} exists, skipped")
            continue
        os.makedirs(dest)
        run = lambda *c: subprocess.run(c, cwd=dest, check=True, capture_output=True)
        run("git", "init", "-q")
        run("git", "fetch", "-q", "--depth", "1", f"https://github.com/{r['repo']}.git", r["commit"])
        run("git", "checkout", "-q", "FETCH_HEAD")
        shutil.rmtree(os.path.join(dest, ".git"))
        print(f"{r['host']}: {r['repo']}@{r['commit'][:10]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
