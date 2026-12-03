# Fuzz matching rule (committed before any run; 2026-11-24)

Scope: Foundry invariant/fuzz and Echidna, both configurations (a) out-of-the-box and (b) assisted (mock verifier + generic invariant).

## Hit
A violation is a **hit** for a GT item only if BOTH hold:
1. **Location:** the violating call reaches the GT consumer contract (GT file) and entry point (GT function, or a function that calls it; "n/a" = any entry of the GT contract).
2. **Unbound value:** the counterexample (shrunk call sequence) shows the GT `unbound_value` differing from the honest call's value (e.g. a different recipient/sender/nullifier/config id/instances/calldata) while the mock verifier accepts (public-input vector identical to honest), AND the committed effect differs from the honest effect. Judged by a human reading the shrunk trace; the reasoning is recorded in the per-item note of results/baselines/fuzzer.csv.

A violation that changes a value other than the GT unbound value is an **other warning** (counted, triaged, never a hit). A violation caused only by the harness itself (mock accepts non-honest inputs, reentrancy of harness) is discarded and noted.

## Configuration (a)
Generic properties only (Foundry default invariant on deployed contracts with no handler-specific assertions; Echidna default assertion/property mode with no project properties). Hit rule above applies; a tool crash/revert-only report is NOT a hit. Expected near-zero; recorded as measured.

## Configuration (b)
Same invariant template for all targets: after any accepted call, effect-snapshot (recipient balances / token transfers / stored values / spent marks / counts) == honest effect-snapshot (taken from the single honest call). Only ABI wiring varies; documented in fuzz/<item>/HARNESS.md.

## Negatives / fixed
- Fixed snapshots (where the item has fixed and eval_fixed_negative=yes) and hard negatives: any violation is a false positive, recorded as such.
- Unsupported (build failure, circuit-only, non-EVM) is never a miss.

## Budget
Nominal 20 min per target per config. Budgets are expressed in runs x depth (see results/baselines/fuzzer.csv and each HARNESS.md).
