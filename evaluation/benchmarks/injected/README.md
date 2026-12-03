# Injected set: 27 binding flaws in three host applications

Each flaw removes a single binding (a public input, a domain separator, a key check, a replay key, ...) from otherwise
correct code of one of three open-source applications that are outside every family of the study. The set covers all
five patterns with at least four flaws each, and four of its flaws lie in circuits (`-C` ids; the verifier contract is not
regenerated for them, so they are targets for circuit analyzers).

| Pattern | n | Flaws |
|---|---|---|
| P1 unbound effect | 4 | RP-S01, PV-S01, PV-S11, OR-S01 |
| P2 context | 8 | RP-S02, RP-C01, PV-S02, PV-S03, PV-C01, OR-S02, OR-S03, OR-S04 |
| P3 replay and alias | 5 | RP-S03, PV-S04, PV-C02, PV-C03, OR-S06 |
| P4 verifier integration | 5 | RP-S04, RP-S05, PV-S06, OR-S05, OR-S10 |
| P5 interface mismatch | 5 | RP-S06, PV-S08, PV-S09, OR-S08, OR-S09 |

* `hosts.csv`: repository and pinned commit of the three hosts (`redpacket`, `privacyvaults`, `orc`). No host code is
  stored here; `fetch_hosts.py --out hosts` fetches it.
* `make_injected.py`: every flaw is a list of exact-match edits (file, old text, new text, expected number of occurrences)
  of an unmodified host tree; generation aborts if a replacement does not occur exactly as often as expected.
  `python3 make_injected.py --hosts hosts --out injected-trees` writes one tree per flaw.
* `injected.csv`, `mutants/<ID>.md`: ground truth (consumer file and function, unbound value, effect, operator).
* `matching.md`: how BindCheck and the baselines are matched against the ground truth.

Limits: the hosts are small (one is a proof of concept); the flaws are predictions of binding flaws and were not
confirmed with real proofs; RP-S05, RP-S06, OR-S09 are weak or need grinding; the circuit flaws leave the committed
verifier unchanged. All 27 flawed trees compile; for `orc` the host's own tests pass on the unmodified host and each flaw
breaks only the tests that assert the removed check.
