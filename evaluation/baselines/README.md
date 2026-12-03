# Baselines

Every tool is run on the same targets as BindCheck: the benchmark snapshots of `../benchmarks/` and the injected trees of
`../benchmarks/injected/`. The per-item outcomes are in `../results/baselines/`; `../make_tables.py` recomputes the
baseline cells of Table 4 from them.

| Baseline | What is run | Configuration |
|---|---|---|
| Slither 0.11 | the consumer file of each target | `static/run_static.sh slither`, default detectors, solc version chosen from the file's pragma |
| Mythril 0.24 | one run per consumer contract | `static/run_static.sh mythril`, 600 s execution timeout |
| circomspect | the consumer circuit | `static/run_static.sh circomspect`, level INFO |
| Picus | the consumer circuit | `static/run_static.sh picus`, 600 s per circuit, cvc5 solver |
| Foundry, generic | invariant testing with Foundry's default properties on the deployed contracts | `foundry/<item>/test/OOTB.t.sol` |
| Foundry + invariant | one binding invariant per target on the same fuzzer | `foundry/common/Template.sol` and `foundry/<item>/test/Harness.t.sol` |
| Plain model | the same model as BindCheck, one plain prompt, no inventory, ledgers or reconciliation | `plain_model/run.py`, prompt `plain_model/prompt.txt` |

Each static tool is run twice, on the snapshot and on a build-enabled copy with dependencies; the better result is
reported. A tool that cannot build or parse a target makes that target *unsupported* for the tool, never a miss.
Picus could not compile the Circom circuits in the 17-case benchmark; on the injected set it ran on the one Circom flaw.

## Matching
A warning of a static tool counts at the location level if it is located at the flaw's consumer file and function.
It counts at the strict level if the judge (`../scoring/prompts/judge_mechanism.txt`) accepts its description as the flaw's
mechanism. For the injected set the rule in `../benchmarks/injected/matching.md` applies (a fixed list of detectors per
pattern instead of a judge).

## Foundry harnesses
`foundry/common/Template.sol` holds the shared binding invariant: after any accepted call, the effect snapshot (recipient
balances, token transfers, stored values, spent marks, counts) must equal the effect of the single honest call taken in
`setUp`. Only the wiring differs per target: the verifier is replaced by a mock that accepts exactly the public-input
vector of the honest call, so that every deviation of an unbound value that the proof would not catch shows up as a
different effect. `foundry/<item>/HARNESS.md` documents the wiring of each target, `foundry/MATCHING.md` the rule for a hit (written before the runs; its `fuzz/<item>/` paths are `foundry/<item>/` here),
`foundry/pin.sh` fetches a dependency at an exact commit. The harnesses do not contain the targets' code; `prep.sh`
copies it from the benchmark snapshot. Generic fuzzing detected 0 of 13 flaws. The assisted setup with hand-written
binding invariants, target-specific harnesses, and a mock verifier detected 5 of 13.
Echidna was not run.

The 13-case fuzzing cohort (`../results/baselines/fuzzer.csv`) holds 13 contract-side flaws:
5 from the 17-case benchmark (L013, L024, L035, L039, L040) and 8 from the development set. Several
items share a harness: L039 and L040 use `L013/`, L020 uses `L007/`, L042 uses `L010/`, L193 uses `L180/`, and L021 uses
`L015/`. The Foundry configuration of L015 and L021 was edited inside the copied target (see `L015/prep.sh`) and is not
included; their harness sources are. `L005/`, `L016/` and `L037/` are hard-negative controls (no violation, as expected);
they are not part of the cohort or of Table 4.

Foundry settings: `invariant.runs` and `depth` as in each `foundry.toml` (20000 x 32 at most; the reached budget is
stated per target in `foundry/<item>/HARNESS.md` and `../results/baselines/fuzzer.csv`), `fail_on_revert = false`,
solc and EVM version of the target.
