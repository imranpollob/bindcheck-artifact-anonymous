"""Command line: python3 -m bindcheck {scan,reconcile,coverage,genericity} ..."""
import argparse
import sys

from . import coverage, genericity_check, reconcile, scan


def main(argv=None):
    ap = argparse.ArgumentParser(prog="bindcheck", description=__doc__)
    sub = ap.add_subparsers(dest="cmd")
    scan.add_arguments(sub.add_parser("scan", help="ledger session: statement and effect ledgers, warnings"))
    reconcile.add_arguments(sub.add_parser("reconcile", help="dropped suspicions and two-sided reports (post-session)"))
    coverage.add_arguments(sub.add_parser("coverage", help="list inventory items that have no ledger row"))
    genericity_check.add_arguments(sub.add_parser("genericity", help="check that the prompts name no project or flaw"))
    a = ap.parse_args(argv)
    mod = {"scan": scan, "reconcile": reconcile, "coverage": coverage, "genericity": genericity_check}.get(a.cmd)
    if mod is None:
        ap.print_help()
        return 2
    return mod.run(a)


if __name__ == "__main__":
    sys.exit(main())
