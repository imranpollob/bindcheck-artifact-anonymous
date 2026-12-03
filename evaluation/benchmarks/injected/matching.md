# Matching rules for the injected set

Ground truth of each injected flaw is in `injected.csv` (consumer file and function, unbound value, effect) and in
`mutants/<ID>.md` (operator, binding that is broken, edits).

## BindCheck
Same three levels as the 17-case benchmark (`../../scoring/README.md`). Location: the warning's file base name and
function equal the ground-truth consumer file and function (case-insensitive, qualifiers stripped). Additional accepted
locations: `Verifier.sol::verify` and `RedPacket.sol::open` for RP-S04 and RP-S05; for the circuit flaws (`-C`) any
function of the edited circuit file. Mechanism level: the judge (`../../scoring/prompts/judge_mechanism.txt`) accepts the
warning's mechanism against the flaw's `unbound_value` and `effect`.

## Static analyzers and circuit checkers (Slither, Mythril, circomspect, Picus, `nargo check`)
* A tool is run on the flawed tree and on the unmodified host with the same flags. Only warnings that are *new* relative to
  the unmodified host (same tool, detector, file and function or circuit line region) can match.
* Capability gate: Slither and Mythril analyse the Solidity consumer only; circuit flaws are unsupported for them.
  circomspect and Picus analyse Circom only (RP-C01); `nargo check` Noir only (PV-C01 to PV-C03). A build failure or crash
  makes a target unsupported, a timeout without finding is unknown; neither is counted as a miss.
* Loose match: a new warning in the ground-truth consumer file and function (Solidity), or within three lines of an edited
  line (circuits). For RP-S04 and RP-S05 the accepted functions are `Verifier.verify` and `RedPacket.open`.
* Strict match: loose match whose detector is on the fixed mechanism list of the pattern:

| Pattern | Slither | Mythril (SWC) | circomspect | Picus |
|---|---|---|---|---|
| P1 | `arbitrary-send-eth`, `arbitrary-send-erc20` | SWC-105 | n/a | n/a |
| P2 | `unused-return`, `missing-zero-check` | none | warnings on `<--` assignments, unused signals | verdict "unsafe" or "not uniquely determined" where the unmodified circuit is "safe" |
| P3 | none | none | none | as P2 |
| P4 | `unused-return`, `unchecked-lowlevel`, `unprotected-upgrade` | SWC-104, SWC-105 | n/a | n/a |
| P5 | none | none | n/a | n/a |

"none" means no detector is listed for the pattern; only a loose match is possible.

## Tool settings
Slither 0.11.6 with the pinned compiler binary and the host's remappings, default detectors, JSON output. Mythril 0.24.8,
`myth analyze <file> --solv <version> --execution-timeout 300 --max-depth 22 --no-onchain-data -o json`, one run per
consumer contract. circomspect and Picus at the revisions in `../../baselines/README.md`, Picus under `timeout 600` per circuit.
`nargo check` 1.0.0-beta.14 in each Noir package.
