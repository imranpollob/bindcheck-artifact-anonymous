# L010 / L031 / L042 harness (identical vuln snapshot for all three; L010 has a fixed snapshot differing only in BoundlessRouter: assessor classes must be curated)
Scope/wiring (disclosed limitation): only the router + OnChainAssessor (`src/router`, `src/types`) are wired — snapshot submodules are stripped, the market and its deps (steel, zkc, risc0 verifiers) are not built (deps cloned at latest OZ v5.4.0 / risc0-ethereum HEAD; versions unpinned). BoundlessMarket (the actual payer of batch.prover, GT L193/L180/L031 locations) is NOT covered.
Setup: router behind ERC1967 proxy; assessor class A (permissionless if the snapshot accepts it, else curated), verifier class V (permissionless, default) requiring A; entries: honest verifier mock (accepts iff claimDigest == honest), real OnChainAssessor.
Honest statement: claim digest C, prover P0 (signs the assessor seal), signed selector = class V, honest verifier entry.
Fuzz: prover among 3 keys (harness signs), verifier entry honest/open, claim honest/fuzzed, signed selector (class/entry/default), assessor entry honest/open, permissionless registration of open verifier/assessor entries by non-admin accounts.
Invariant: accepted batch must have (prover, verifier entry, assessor entry, claim) == honest. Flavours: prover, verifierEntry (by design here), assessorEntry (L042), other.
Run budget: 3000 runs x depth 32 (96k calls, ~16 s).

## Dependency pinning (re-done per t3z)
Re-run with libpin/: OZ contracts c64a1edb, OZ upgradeable 06e5433e, risc0-ethereum 365e7b2d (SHAs at e2bc0cc / 14ee8aa). forge-std is still the clone used for L035 (HEAD, test lib only; pinned SHA 1eea5bae not used). Results identical to the unpinned run.
