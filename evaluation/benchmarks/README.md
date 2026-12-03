# Benchmarks

| File | Content |
|---|---|
| `benchmark.csv` | the 17-case benchmark: one row per scored unit (`<item>:pos` = flawed version, `:fix` = fixed version, `:hn` = hard negative), 17 + 8 + 3 units. Of the 17 flaws, 15 are core binding flaws; L027 and L085 are soundness flaws inside a proof system (`proof_system_soundness = Y` in `study/data/labels.csv`), reported separately |
| `snapshots.csv` | the 22 snapshots the units are scanned in: repository, pinned commit, content hash, units |
| `fetch_snapshots.py` | rebuilds the snapshots from the public repositories (shallow fetch, export without history, cleaning rules, hash check) |
| `development.csv` | the development set: 28 flaws (`:pos`), 17 fixed versions (`:fix`), 28 hard negatives (`:hn`) |
| `injected/` | the 27 injected flaws (see its README) |

## Columns of `benchmark.csv`
`unit`, `item` (identifier shared with `study/data/labels.csv`), `kind` (`pos`, `fix`, `hn`), `family`, `repo`, `commit`
(the scanned commit), `vuln_commit`, `fix_commit`, `pattern`, `stack` (Solidity, halo2, Circom, zkVM), `snapshot`,
`consumer_file` and `consumer_function` (the ground-truth location; `a|b` lists alternatives, `n/a` accepts any
function), `unbound_value` and `effect` (the ground-truth mechanism, the text the mechanism judge compares with),
`auditor`, `severity`, `report_url`, `finding_title`, and for hard negatives `hn_quote` and `hn_reason` (the decoy issue
that the hard-negative judge compares with).

## Snapshots
A snapshot is the repository at the pinned revision for the flawed or fixed version,
without version history and without anything that describes the audit: `.git`, directories named `audit` or `audits`, audit
PDFs, and every line (every section, for a heading) of a Markdown file that mentions an audit, an auditor, an audit firm or an
audit finding identifier. The identity of a snapshot is the hash of its files (`hash` in `snapshots.csv`). Submodules are not
included. No third-party code is stored in this repository.

## Development set
`development.csv` has the same columns as far as they apply (`label` marks units whose fix does not fully remove the flaw:
the fixed version of `L010` is labelled "fix incomplete (excluded from fixed count)", so 16 of the 17 fixed versions
count as fixed versions). The procedure and its rules were developed on this set only. It shares no project families with the 17-case
benchmark, which is held out.
