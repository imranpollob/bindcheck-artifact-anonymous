# L180 / L193 harness (identical vuln and fixed snapshots for both items)
Wiring reuses the project's own test scaffolding (BoundlessMarketTest: RiscZeroMockVerifier + set verifier, Client helpers). Deps rebuilt in target/lib: OZ 5.1.0, risc0-ethereum v1.3.1, solmate, OZ foundry-upgrades, forge-std (pins inferred from Cargo.toml; snapshot submodules are empty). Run with `prep.sh` then `forge test --match-contract FuzzInvariant` in target/.
Honest statement: prover locks and fulfills batch [R1(client1), R2(client2)] with journals [J1, J2]. Honest effect (balances, fulfilled flags, hash of market logs) via snapshot-simulate-revert. Only the first accepted call per sequence is judged.
Fuzz: permute claims between fills (keeping ids/digests in order), overwrite fills[0].id with another request id, submitter.
Run: 300 runs x depth 10 (~100 s). Larger budgets not run. Only the vuln snapshot was run; fixed not run.

## Dependency pinning (re-done per t3z)
Pinned by exact submodule SHAs read from GitHub at the audited commits (vuln f0e5fc49..., fixed fd501d01...): forge-std 1eea5bae, OZ contracts 01ef4489, OZ upgradeable 06e5433e, OZ foundry-upgrades 16e0ae21 (+ its nested solidity-stringutils 4b2fcc43), solmate c93f7716, risc0-ethereum 65dfa795 (vuln) / 38591d7a (fixed). pin.sh does the exact-commit fetch. Deviation: `solidity-stringutils/=lib/solidity-stringutils/` appended to remappings.txt of the target copies (nested submodule). The earlier unpinned build (OZ 5.1.0, risc0 v1.3.1) gave the same results as the pinned build.
Pinned results (300 runs x depth 10): vuln = L193 flavour FAIL (hit), permutedClaims/other PASS; fixed = all four invariants PASS (clean).
